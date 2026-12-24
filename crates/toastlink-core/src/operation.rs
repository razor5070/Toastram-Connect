//! Contract V2 operations (ToastRAM docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md):
//! discovery (`/capabilities`, `/services`), and one operation over the POST
//! binding (flow `after_input`) or the WebSocket binding (flow `concurrent`).
//!
//! The caller side is blocking with an explicit wait (section 9.2); the
//! network side runs on a small tokio runtime. Between them sit fixed
//! buffers per direction (section 9.5): the SDK never sizes a buffer from a
//! server value, never retries, and never reports `ok` without `STATUS`.
use super::{failure_error, record_failure, Error, Session};
use crate::frames::{self, Decoder, Frame};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};
use zeroize::Zeroizing;

/// In-memory cap for one bounded value or one message (section 9.5).
pub const MAX_VALUE: usize = 128 * 1024 * 1024;
/// Buffer per direction (section 9.5).
pub const BUFFER: usize = 4 * 1024 * 1024;
/// The transport version this SDK speaks.
pub const TRANSPORT: u64 = 2;
/// Size of `DATA` frames the SDK sends (section 4.2: 64 KiB to 1 MiB).
const CHUNK: usize = 256 * 1024;
const MAX_META: usize = 64 * 1024;
const MAX_REFUSAL: usize = 64 * 1024;
const MAX_STATUS: usize = 128 * 1024;
const MAX_DISCOVERY: usize = 4 * 1024 * 1024;
const MAX_NAME: usize = 128;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(20);
const CANCEL_GRACE: Duration = Duration::from_secs(2);
const DEFAULT_KEEPALIVE_MS: u64 = 20_000;
const DEFAULT_IDLE_MS: u64 = 60_000;
const MEDIA_TYPE: &str = "application/vnd.toastram.frames";

/// Piece kinds returned by `read` (section 9.2). Append-only.
pub const KIND_META: u32 = 1;
pub const KIND_BYTES: u32 = 2;
pub const KIND_MESSAGE: u32 = 3;
pub const KIND_PROGRESS: u32 = 4;

/// `write` flag bit 0: the data is one whole message.
pub const WRITE_MESSAGE: u32 = 1;

/// Refusals after which cached discovery is re-read (section 3.3).
const REDISCOVER: &[&str] = &[
    "unsupported_transport",
    "unsupported_feature",
    "unsupported_schema",
    "unsupported_media_type",
    "service_unavailable",
    "insufficient_scope",
];

static RUNTIME: LazyLock<Result<tokio::runtime::Runtime, String>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("toastram-op")
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
});

fn runtime() -> Result<&'static tokio::runtime::Runtime, Error> {
    RUNTIME.as_ref().map_err(|_| Error::Storage)
}

// ---------------------------------------------------------------- key style

/// Plugin data: passed through untouched in both directions (section 3).
const OPAQUE: &[&str] = &["args", "options", "result", "extensions", "schemas"];

fn camel(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut upper = false;
    for c in key.chars() {
        if c == '_' && !out.is_empty() {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn snake(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    for c in key.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn translate(value: Value, style: fn(&str) -> String) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    let value = if OPAQUE.contains(&key.as_str()) {
                        value
                    } else {
                        translate(value, style)
                    };
                    (style(&key), value)
                })
                .collect(),
        ),
        Value::Array(items) => {
            Value::Array(items.into_iter().map(|v| translate(v, style)).collect())
        }
        other => other,
    }
}

/// Server wire JSON (snake_case) to what developers see (camelCase).
pub fn to_developer(value: Value) -> Value {
    translate(value, camel)
}

/// Developer JSON (camelCase) to the server's wire style.
pub fn to_wire(value: Value) -> Value {
    translate(value, snake)
}

// ------------------------------------------------------- session transport

/// Per signed-in session: cached discovery, network clients, and the open
/// operations. A credential refresh carries it over; when the session ends
/// (sign-out, another account, a refused refresh) its operations end with
/// `session_changed` (section 5.5).
pub struct SessionTransport {
    base: String,
    ca_pem: Option<Arc<Vec<u8>>>,
    /// The application's in-memory cap, at most MAX_VALUE (section 9.5).
    max_value: usize,
    http: Mutex<Option<reqwest::Client>>,
    tls: Mutex<Option<Arc<rustls::ClientConfig>>>,
    capabilities: Mutex<Option<Value>>,
    services: Mutex<Option<Value>>,
    operations: Mutex<Vec<Weak<Shared>>>,
}

impl Drop for SessionTransport {
    fn drop(&mut self) {
        let operations = std::mem::take(&mut *lock(&self.operations));
        for shared in operations.iter().filter_map(Weak::upgrade) {
            shared.finish(local("error", Some("session_changed")));
            shared.cancel();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl SessionTransport {
    pub(super) fn new(base: &str, ca_pem: Option<Arc<Vec<u8>>>, max_value: usize) -> Arc<Self> {
        Arc::new(Self {
            base: base.to_owned(),
            ca_pem,
            max_value: max_value.min(MAX_VALUE),
            http: Mutex::new(None),
            tls: Mutex::new(None),
            capabilities: Mutex::new(None),
            services: Mutex::new(None),
            operations: Mutex::new(Vec::new()),
        })
    }

    fn http(&self) -> Result<reqwest::Client, Error> {
        let mut slot = lock(&self.http);
        if let Some(client) = &*slot {
            return Ok(client.clone());
        }
        // No overall timeout: operations last up to the server's limits.
        // Liveness comes from KEEPALIVE (section 5.4).
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .http1_only()
            .connect_timeout(CONNECT_TIMEOUT);
        if let Some(pem) = &self.ca_pem {
            builder = builder.tls_built_in_root_certs(false).add_root_certificate(
                reqwest::Certificate::from_pem(pem).map_err(|_| Error::Origin)?,
            );
        }
        let client = builder.build().map_err(|_| Error::Transport)?;
        *slot = Some(client.clone());
        Ok(client)
    }

    fn tls(&self) -> Result<Arc<rustls::ClientConfig>, Error> {
        let mut slot = lock(&self.tls);
        if let Some(config) = &*slot {
            return Ok(config.clone());
        }
        let mut roots = rustls::RootCertStore::empty();
        match &self.ca_pem {
            // The operator's CA replaces the system roots, as for HTTPS.
            Some(pem) => {
                for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                    roots
                        .add(cert.map_err(|_| Error::Origin)?)
                        .map_err(|_| Error::Origin)?;
                }
            }
            None => {
                for cert in rustls_native_certs::load_native_certs().certs {
                    let _ = roots.add(cert);
                }
            }
        }
        if roots.is_empty() {
            return Err(Error::Origin);
        }
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Transport)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        *slot = Some(config.clone());
        Ok(config)
    }

    fn forget_discovery(&self) {
        *lock(&self.capabilities) = None;
        *lock(&self.services) = None;
    }

    fn register(&self, shared: &Arc<Shared>) {
        let mut operations = lock(&self.operations);
        operations.retain(|weak| weak.strong_count() > 0);
        operations.push(Arc::downgrade(shared));
    }
}

/// What an operation needs from its session, taken under the account lock
/// and used without it.
struct Target {
    access: Zeroizing<String>,
    transport: Weak<SessionTransport>,
    base: String,
    http: reqwest::Client,
}

impl Target {
    fn session(&self) -> Result<Arc<SessionTransport>, Value> {
        self.transport
            .upgrade()
            .ok_or_else(|| local("error", Some("session_changed")))
    }
}

// --------------------------------------------------------------- discovery

/// How a request that got no usable answer ended, as a status value.
fn local(status: &str, error: Option<&str>) -> Value {
    let mut value = json!({"status": status, "local": true});
    if let Some(error) = error {
        value["error"] = json!(error);
    }
    value
}

/// A refusal before accept (section 8): `{"error":CODE,...}` with its HTTP
/// status, as a terminal status in developer style.
fn refusal(status: u16, bytes: &[u8]) -> Value {
    let parsed = crate::payload::parse_json_strict(bytes, MAX_REFUSAL)
        .ok()
        .filter(|v| v.get("error").is_some_and(Value::is_string));
    let mut value = match parsed {
        Some(Value::Object(map)) => to_developer(Value::Object(map)),
        _ => json!({"error": "temporarily_unavailable"}),
    };
    value["status"] = json!("error");
    value["httpStatus"] = json!(status);
    value
}

async fn read_limited(response: reqwest::Response, max: usize) -> Result<Vec<u8>, ()> {
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if bytes.len() + chunk.len() > max {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

enum Fetch {
    Ok(Value),
    Refused(u16, Vec<u8>),
    Failed,
}

async fn fetch(request: reqwest::RequestBuilder) -> Fetch {
    let Ok(response) = request.timeout(DISCOVERY_TIMEOUT).send().await else {
        return Fetch::Failed;
    };
    let status = response.status().as_u16();
    let limit = if status == 200 {
        MAX_DISCOVERY
    } else {
        MAX_REFUSAL
    };
    let Ok(bytes) = read_limited(response, limit).await else {
        return Fetch::Failed;
    };
    if status != 200 {
        return Fetch::Refused(status, bytes);
    }
    match crate::payload::parse_json_strict(&bytes, MAX_DISCOVERY) {
        Ok(value @ Value::Object(_)) if value["revision"].is_string() => Fetch::Ok(value),
        _ => Fetch::Failed,
    }
}

async fn capabilities_wire(target: &Target) -> Result<Value, Value> {
    let session = target.session()?;
    if let Some(cached) = lock(&session.capabilities).clone() {
        return Ok(cached);
    }
    match fetch(target.http.get(format!("{}/capabilities", target.base))).await {
        Fetch::Ok(value) if value["transport"].is_object() && value["limits"].is_object() => {
            *lock(&session.capabilities) = Some(value.clone());
            Ok(value)
        }
        Fetch::Refused(status, bytes) => Err(refusal(status, &bytes)),
        _ => Err(local("error", Some("unreachable"))),
    }
}

async fn services_wire(target: &Target) -> Result<Value, Value> {
    let session = target.session()?;
    if let Some(cached) = lock(&session.services).clone() {
        return Ok(cached);
    }
    let request = target
        .http
        .post(format!("{}/services", target.base))
        .bearer_auth(&*target.access)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{}");
    match fetch(request).await {
        Fetch::Ok(value) if value["services"].is_array() => {
            *lock(&session.services) = Some(value.clone());
            Ok(value)
        }
        Fetch::Refused(status, bytes) => Err(refusal(status, &bytes)),
        _ => Err(local("error", Some("unreachable"))),
    }
}

fn blocking_discovery(target: Target, services: bool) -> Result<Value, Error> {
    let session = target.session().map_err(|_| Error::LoginRequired)?;
    // An explicit read always asks the server again (section 3.3).
    if services {
        *lock(&session.services) = None;
    } else {
        *lock(&session.capabilities) = None;
    }
    let result = runtime()?.block_on(async {
        if services {
            services_wire(&target).await
        } else {
            capabilities_wire(&target).await
        }
    });
    match result {
        Ok(value) => Ok(to_developer(value)),
        Err(status) => {
            let code = status["error"].as_str().unwrap_or_default().to_owned();
            match status["httpStatus"]
                .as_u64()
                .and_then(|s| u16::try_from(s).ok())
            {
                Some(http) => {
                    let body = json!({"error": code});
                    Err(failure_error(http, body.to_string().as_bytes()))
                }
                None if code == "session_changed" => Err(Error::LoginRequired),
                None => Err(Error::Transport),
            }
        }
    }
}

/// One operation's entry in the discovery answer, checked against what this
/// SDK understands (section 3.2: unknown required semantics make it
/// unavailable).
struct Declared {
    flow_concurrent: bool,
    input_none: bool,
    input_messages: bool,
    output_messages: bool,
    output_bounded: bool,
    max_message: usize,
    keepalive_ms: u64,
    idle_ms: u64,
    version: u64,
    schema_revision: u64,
}

fn declared(
    capabilities: &Value,
    services: &Value,
    service: &str,
    operation: &str,
) -> Result<Declared, Value> {
    let transport = &capabilities["transport"];
    let understood = |list: &Value| list.as_array().is_none_or(|l| l.is_empty());
    if !transport["versions"]
        .as_array()
        .is_some_and(|v| v.contains(&json!(TRANSPORT)))
    {
        return Err(local("error", Some("unsupported_transport")));
    }
    if !understood(&transport["must_understand"]) {
        return Err(local("error", Some("unsupported_feature")));
    }
    let entry = services["services"]
        .as_array()
        .and_then(|all| all.iter().find(|s| s["service"] == json!(service)))
        .ok_or_else(|| local("error", Some("service_unavailable")))?;
    let op = entry["operations"]
        .as_array()
        .and_then(|all| all.iter().find(|o| o["name"] == json!(operation)))
        .ok_or_else(|| local("error", Some("service_unavailable")))?;
    if !understood(&op["must_understand"]) {
        return Err(local("error", Some("unsupported_feature")));
    }
    let io = &op["io"];
    let side = |side: &Value| -> Option<(bool, bool, bool)> {
        let shape = side["shape"].as_str()?;
        let content = side["content"].as_str();
        let none = shape == "none";
        let messages = match content {
            Some("messages") => true,
            Some("bytes") => false,
            None if none => false,
            _ => return None,
        };
        matches!(shape, "none" | "bounded" | "stream").then_some((
            none,
            messages,
            shape == "bounded",
        ))
    };
    let unavailable = || local("error", Some("unsupported_feature"));
    let (input_none, input_messages, _) = side(&io["input"]).ok_or_else(unavailable)?;
    let (_, output_messages, output_bounded) = side(&io["output"]).ok_or_else(unavailable)?;
    let flow_concurrent = match io["flow"].as_str() {
        Some("after_input") => false,
        Some("concurrent") => true,
        _ => return Err(unavailable()),
    };
    if !matches!(io["lifetime"].as_str(), Some("transfer" | "channel"))
        || !matches!(
            op["retention"].as_str(),
            None | Some("none" | "temporary" | "core")
        )
    {
        return Err(unavailable());
    }
    let limit = |key: &str, fallback: u64| {
        io["limits"][key]
            .as_u64()
            .or_else(|| capabilities["limits"][key].as_u64())
            .unwrap_or(fallback)
    };
    let max_message = io["output"]["max_message_bytes"]
        .as_u64()
        .or_else(|| io["output"]["max_bytes"].as_u64())
        .map_or(MAX_VALUE, |n| {
            usize::try_from(n).unwrap_or(MAX_VALUE).min(MAX_VALUE)
        });
    Ok(Declared {
        flow_concurrent,
        input_none,
        input_messages,
        output_messages,
        output_bounded,
        max_message,
        keepalive_ms: transport["keepalive_ms"]
            .as_u64()
            .unwrap_or(DEFAULT_KEEPALIVE_MS)
            .clamp(1_000, 300_000),
        idle_ms: limit("idle_timeout_ms", DEFAULT_IDLE_MS).clamp(5_000, 3_600_000),
        version: entry["versions"]
            .as_array()
            .and_then(|v| v.iter().filter_map(Value::as_u64).max())
            .unwrap_or(1),
        schema_revision: op["schema_revision"].as_u64().unwrap_or(1),
    })
}

// --------------------------------------------------------------- operation

enum Chunk {
    Bytes(Vec<u8>),
    Message(Vec<u8>),
}

#[derive(Default)]
struct State {
    input: VecDeque<Chunk>,
    input_bytes: usize,
    input_total: u64,
    input_length: Option<u64>,
    input_finished: bool,
    pieces: VecDeque<(u32, Vec<u8>)>,
    output_bytes: usize,
    output_ended: bool,
    status: Option<Value>,
    cancelled: bool,
}

struct Shared {
    state: Mutex<State>,
    /// Woken when pieces, the end of output or the status arrive.
    readers: Condvar,
    /// Woken when input space frees up or the input side closes.
    writers: Condvar,
    /// Wakes the network task: input arrived or finished.
    input_ready: Notify,
    /// Wakes the network task: the caller took output.
    output_space: Notify,
    cancel: watch::Sender<bool>,
    reading: AtomicBool,
    writing: AtomicBool,
    /// One bounded value or message, at most (section 9.5).
    max_value: usize,
}

impl Shared {
    /// Record the terminal status once; later ones are ignored.
    fn finish(&self, status: Value) {
        let mut state = lock(&self.state);
        if state.status.is_none() {
            state.status = Some(status);
        }
        state.output_ended = true;
        state.input_finished = true;
        state.input.clear();
        state.input_bytes = 0;
        drop(state);
        self.readers.notify_all();
        self.writers.notify_all();
        self.input_ready.notify_one();
    }

    fn cancel(&self) {
        lock(&self.state).cancelled = true;
        let _ = self.cancel.send(true);
        self.writers.notify_all();
        self.input_ready.notify_one();
        self.output_space.notify_one();
    }

    fn terminal(&self) -> bool {
        lock(&self.state).status.is_some()
    }

    fn deliver(&self, kind: u32, payload: Vec<u8>) {
        let mut state = lock(&self.state);
        state.output_bytes += payload.len();
        state.pieces.push_back((kind, payload));
        drop(state);
        self.readers.notify_all();
    }

    async fn wait_for_space(&self, cancel: &mut watch::Receiver<bool>) -> bool {
        loop {
            {
                let state = lock(&self.state);
                if state.cancelled {
                    return false;
                }
                if state.output_bytes < BUFFER {
                    return true;
                }
            }
            tokio::select! {
                _ = self.output_space.notified() => {}
                _ = cancel.changed() => return false,
            }
        }
    }
}

/// The result of a blocking call with a wait.
pub enum Wait<T> {
    Ready(T),
    /// Nothing within the wait.
    Later,
    /// The direction has already ended.
    Ended,
}

/// One V2 operation. Dropping it cancels it if it is still open.
pub struct Operation {
    shared: Arc<Shared>,
}

impl Drop for Operation {
    fn drop(&mut self) {
        if !self.shared.terminal() {
            self.shared.cancel();
        }
    }
}

fn until(wait_ms: u32) -> Instant {
    Instant::now() + Duration::from_millis(u64::from(wait_ms))
}

/// Held while one caller reads or writes (section 9.6).
struct Turn<'a>(&'a AtomicBool);

impl<'a> Turn<'a> {
    fn take(flag: &'a AtomicBool) -> Result<Self, Error> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Protocol)?;
        Ok(Self(flag))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Operation {
    /// Write input. `message`: the data is one whole message. Bytes may be
    /// accepted in part; a message is accepted whole or not at all.
    pub fn write(&self, data: &[u8], message: bool, wait_ms: u32) -> Result<Wait<usize>, Error> {
        let _turn = Turn::take(&self.shared.writing)?;
        if message && data.len() > self.shared.max_value {
            return Err(Error::Protocol);
        }
        if !message && data.is_empty() {
            return Ok(Wait::Ready(0));
        }
        let deadline = until(wait_ms);
        let mut state = lock(&self.shared.state);
        loop {
            if state.input_finished || state.status.is_some() || state.cancelled {
                return Ok(Wait::Ended);
            }
            let free = BUFFER.saturating_sub(state.input_bytes);
            let fits = if message {
                state.input_bytes == 0 || data.len() <= free
            } else {
                free > 0
            };
            if fits {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(Wait::Later);
            }
            state = self
                .shared
                .writers
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        let take = if message {
            data.len()
        } else {
            data.len().min(BUFFER - state.input_bytes)
        };
        let total = state
            .input_total
            .checked_add(take as u64)
            .ok_or(Error::Protocol)?;
        if state.input_length.is_some_and(|length| total > length) {
            return Err(Error::Protocol);
        }
        state.input_total = total;
        state.input_bytes += take;
        let piece = data[..take].to_vec();
        state.input.push_back(if message {
            Chunk::Message(piece)
        } else {
            Chunk::Bytes(piece)
        });
        drop(state);
        self.shared.input_ready.notify_one();
        Ok(Wait::Ready(take))
    }

    /// End the input. A declared length must have been written in full.
    pub fn finish_input(&self) -> Result<Wait<()>, Error> {
        let mut state = lock(&self.shared.state);
        if state.input_finished || state.status.is_some() || state.cancelled {
            return Ok(Wait::Ended);
        }
        if state
            .input_length
            .is_some_and(|length| length != state.input_total)
        {
            return Err(Error::Protocol);
        }
        state.input_finished = true;
        drop(state);
        self.shared.input_ready.notify_one();
        Ok(Wait::Ready(()))
    }

    /// The next output piece: `(kind, payload)`.
    pub fn read(&self, wait_ms: u32) -> Result<Wait<(u32, Vec<u8>)>, Error> {
        let _turn = Turn::take(&self.shared.reading)?;
        let deadline = until(wait_ms);
        let mut state = lock(&self.shared.state);
        loop {
            if let Some((kind, payload)) = state.pieces.pop_front() {
                state.output_bytes -= payload.len();
                drop(state);
                self.shared.output_space.notify_one();
                return Ok(Wait::Ready((kind, payload)));
            }
            if state.output_ended {
                return Ok(Wait::Ended);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(Wait::Later);
            }
            state = self
                .shared
                .readers
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    /// The terminal status, in developer style.
    pub fn status(&self, wait_ms: u32) -> Wait<Value> {
        let deadline = until(wait_ms);
        let mut state = lock(&self.shared.state);
        loop {
            if let Some(status) = &state.status {
                return Wait::Ready(status.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return Wait::Later;
            }
            state = self
                .shared
                .readers
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    /// Cancel from any thread, any time; repeating it is harmless.
    pub fn cancel(&self) {
        self.shared.cancel();
    }
}

fn name_ok(name: &str, extra: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// A discovery read, built under the account lock and sent without it.
pub struct DiscoveryRequest {
    target: Target,
    services: bool,
}

impl DiscoveryRequest {
    /// The answer in developer style; always read again from the server.
    pub fn wait(self) -> Result<Value, Error> {
        blocking_discovery(self.target, self.services)
    }
}

impl Session {
    /// `GET /capabilities` (false) or `POST /services` (true).
    pub fn transport_discovery(&mut self, services: bool) -> Result<DiscoveryRequest, Error> {
        Ok(DiscoveryRequest {
            target: self.operation_target()?,
            services,
        })
    }

    fn operation_target(&mut self) -> Result<Target, Error> {
        self.ready()?;
        Ok(Target {
            access: Zeroizing::new(self.access.to_string()),
            transport: Arc::downgrade(&self.transport),
            base: self.transport.base.clone(),
            http: self.transport.http()?,
        })
    }

    /// Begin an operation (section 9.2). `meta` is the developer's `META`
    /// plus `service` and `operation`. Returns at once; discovery, connect
    /// and refusals all arrive through `status`.
    pub fn begin_operation(&mut self, meta: &[u8]) -> Result<Operation, Error> {
        if meta.len() > MAX_META {
            return Err(Error::Protocol);
        }
        let parsed =
            crate::payload::parse_json_strict(meta, MAX_META).map_err(|_| Error::Protocol)?;
        let Value::Object(mut meta) = parsed else {
            return Err(Error::Protocol);
        };
        let service = match meta.remove("service") {
            Some(Value::String(s))
                if name_ok(&s, b".-") && s.bytes().all(|b| !b.is_ascii_uppercase()) =>
            {
                s
            }
            _ => return Err(Error::Protocol),
        };
        let operation = match meta.remove("operation") {
            Some(Value::String(s)) if name_ok(&s, b"_") => s,
            _ => return Err(Error::Protocol),
        };
        let input_length = match meta.get("input").map(|i| &i["length"]) {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => Some(n.as_u64().ok_or(Error::Protocol)?),
            Some(_) => return Err(Error::Protocol),
        };
        if meta
            .get("transport")
            .is_some_and(|t| t != &json!(TRANSPORT))
        {
            return Err(Error::Protocol);
        }
        let target = self.operation_target()?;
        let (cancel, cancelled) = watch::channel(false);
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                input_length,
                ..State::default()
            }),
            readers: Condvar::new(),
            writers: Condvar::new(),
            input_ready: Notify::new(),
            output_space: Notify::new(),
            cancel,
            reading: AtomicBool::new(false),
            writing: AtomicBool::new(false),
            max_value: self.transport.max_value,
        });
        self.transport.register(&shared);
        let task = shared.clone();
        runtime()?.spawn(async move {
            let status = run(&task, target, service, operation, meta, cancelled).await;
            task.finish(status);
        });
        Ok(Operation { shared })
    }
}

// ------------------------------------------------------------ network task

async fn run(
    shared: &Arc<Shared>,
    target: Target,
    service: String,
    operation: String,
    meta: Map<String, Value>,
    mut cancel: watch::Receiver<bool>,
) -> Value {
    let resolved = tokio::select! {
        resolved = async {
            let capabilities = capabilities_wire(&target).await?;
            let services = services_wire(&target).await?;
            declared(&capabilities, &services, &service, &operation)
        } => resolved,
        _ = cancel.changed() => return local("cancelled", None),
    };
    let declared = match resolved {
        Ok(declared) => declared,
        Err(status) => return status,
    };
    if declared.input_none && meta.get("input").is_some() {
        return local("error", Some("protocol"));
    }
    let mut wire = match to_wire(Value::Object(meta)) {
        Value::Object(map) => map,
        _ => return local("error", Some("protocol")),
    };
    wire.insert("transport".into(), json!(TRANSPORT));
    wire.entry("version").or_insert(json!(declared.version));
    wire.entry("schema_revision")
        .or_insert(json!(declared.schema_revision));
    let Ok(meta) = serde_json::to_vec(&wire) else {
        return local("error", Some("protocol"));
    };
    if meta.len() > frames::MAX_FRAME {
        return local("error", Some("protocol"));
    }
    if declared.input_none {
        // Nothing to write: the input ends right after META.
        lock(&shared.state).input_finished = true;
    }
    let path = format!("/services/{service}/{operation}");
    let status = if declared.flow_concurrent {
        websocket(shared, &target, &path, meta, &declared, cancel).await
    } else {
        post(shared, &target, &path, meta, &declared, cancel).await
    };
    if REDISCOVER.contains(&status["error"].as_str().unwrap_or_default()) {
        if let Ok(session) = target.session() {
            session.forget_discovery();
        }
    }
    status
}

/// Output-side state shared by both bindings.
struct Receiver<'a> {
    shared: &'a Shared,
    declared: &'a Declared,
    meta_seen: bool,
    ended: bool,
    length: Option<u64>,
    received: u64,
    message: Vec<u8>,
    any_message: bool,
}

impl<'a> Receiver<'a> {
    fn new(shared: &'a Shared, declared: &'a Declared) -> Self {
        Self {
            shared,
            declared,
            meta_seen: false,
            ended: false,
            length: None,
            received: 0,
            message: Vec::new(),
            any_message: false,
        }
    }

    /// Ok(Some(status)) when the terminal STATUS arrived.
    fn frame(&mut self, frame: Frame) -> Result<Option<Value>, ()> {
        if !frame.known() {
            return Ok(None); // IGNORABLE extension frame (section 4.2)
        }
        match frame.kind {
            frames::KEEPALIVE => {}
            frames::META => {
                let value =
                    crate::payload::parse_json_strict(&frame.payload, MAX_META).map_err(|_| ())?;
                if self.meta_seen || self.ended || !value.is_object() {
                    return Err(());
                }
                self.meta_seen = true;
                self.length = value["output"]["length"].as_u64();
                let bytes = serde_json::to_vec(&to_developer(value)).map_err(|_| ())?;
                self.shared.deliver(KIND_META, bytes);
            }
            frames::DATA => {
                if self.ended || self.declared.output_messages {
                    return Err(());
                }
                self.received = self
                    .received
                    .checked_add(frame.payload.len() as u64)
                    .ok_or(())?;
                if self.length.is_some_and(|l| self.received > l)
                    || (self.declared.output_bounded
                        && self.received > self.shared.max_value as u64)
                {
                    return Err(());
                }
                if !frame.payload.is_empty() {
                    self.shared.deliver(KIND_BYTES, frame.payload);
                }
            }
            frames::MSG => {
                if self.ended || !self.declared.output_messages {
                    return Err(());
                }
                if self.message.len() + frame.payload.len()
                    > self.declared.max_message.min(self.shared.max_value)
                {
                    return Err(());
                }
                self.any_message = true;
                self.message.extend_from_slice(&frame.payload);
                if !frame.continues() {
                    self.shared
                        .deliver(KIND_MESSAGE, std::mem::take(&mut self.message));
                }
            }
            frames::END => {
                if self.ended
                    || !self.message.is_empty()
                    || self.length.is_some_and(|l| l != self.received)
                {
                    return Err(());
                }
                self.ended = true;
                lock(&self.shared.state).output_ended = true;
                self.shared.readers.notify_all();
            }
            frames::PROGRESS => {
                if let Ok(value @ Value::Object(_)) =
                    crate::payload::parse_json_strict(&frame.payload, MAX_META)
                {
                    if let Ok(bytes) = serde_json::to_vec(&to_developer(value)) {
                        self.shared.deliver(KIND_PROGRESS, bytes);
                    }
                }
            }
            frames::STATUS => {
                let value = crate::payload::parse_json_strict(&frame.payload, MAX_STATUS)
                    .map_err(|_| ())?;
                let known = matches!(value["status"].as_str(), Some("ok" | "error" | "cancelled"));
                if !known && !value["status"].is_string() {
                    return Err(());
                }
                // ok comes after the whole output (section 4.4), or with no
                // output at all: a repeated operationId returns only the
                // original STATUS (section 5.6).
                let untouched = !self.meta_seen && self.received == 0 && !self.any_message;
                if value["status"] == json!("ok") && !self.ended && !untouched {
                    return Err(());
                }
                return Ok(Some(to_developer(value)));
            }
            _ => return Err(()), // CANCEL is client-to-server only
        }
        Ok(None)
    }
}

/// The next frames to send from the input buffer, or None when there is
/// nothing yet. Sets `*ended` once END has been produced.
#[derive(Clone, Copy)]
struct InputSide {
    none: bool,
    messages: bool,
}

fn next_input(
    shared: &Shared,
    side: InputSide,
    frame_cap: usize,
    ended: &mut bool,
) -> Option<Vec<Vec<u8>>> {
    if *ended {
        return None;
    }
    let mut state = lock(&shared.state);
    if let Some(chunk) = state.input.pop_front() {
        let (data, kind) = match chunk {
            Chunk::Bytes(d) => (d, frames::DATA),
            Chunk::Message(d) => (d, frames::MSG),
        };
        state.input_bytes -= data.len();
        drop(state);
        shared.writers.notify_all();
        if (kind == frames::MSG) != side.messages || side.none {
            return Some(Vec::new()); // caller treats an empty batch as misuse
        }
        let size = frame_cap.min(CHUNK);
        let mut out = Vec::new();
        if data.is_empty() {
            out.push(frames::encode(kind, 0, b""));
        }
        let mut pieces = data.chunks(size).peekable();
        while let Some(piece) = pieces.next() {
            let flags = if kind == frames::MSG && pieces.peek().is_some() {
                frames::CONTINUES
            } else {
                0
            };
            out.push(frames::encode(kind, flags, piece));
        }
        return Some(out);
    }
    if state.input_finished {
        *ended = true;
        return Some(vec![frames::encode(frames::END, 0, b"")]);
    }
    None
}

/// POST binding (flow `after_input`).
async fn post(
    shared: &Arc<Shared>,
    target: &Target,
    path: &str,
    meta: Vec<u8>,
    declared: &Declared,
    mut cancel: watch::Receiver<bool>,
) -> Value {
    let frame_cap = frames::MAX_FRAME;
    let keepalive = Duration::from_millis(declared.keepalive_ms);
    let misuse = Arc::new(AtomicBool::new(false));
    // Set when the response head arrives: the server sends 200 once it has
    // accepted META, and refuses before that (section 4.4).
    let accepted = Arc::new((AtomicBool::new(false), Notify::new()));
    // The request body: META, then nothing until the server accepts (a
    // refusal must not race our bytes into a closing socket), then the input
    // as the caller writes it, KEEPALIVE while the caller is quiet, then END.
    let body = {
        let shared = shared.clone();
        let misuse = misuse.clone();
        let accepted = accepted.clone();
        let side = InputSide {
            none: declared.input_none,
            messages: declared.input_messages,
        };
        let first = frames::encode(frames::META, 0, &meta);
        futures_util::stream::unfold((Some(first), false), move |(first, ended)| {
            let shared = shared.clone();
            let misuse = misuse.clone();
            let accepted = accepted.clone();
            async move {
                if let Some(first) = first {
                    return Some((Ok::<_, std::io::Error>(first), (None, ended)));
                }
                while !accepted.0.load(Ordering::Acquire) {
                    if lock(&shared.state).cancelled {
                        return Some((Err(std::io::Error::other("cancelled")), (None, true)));
                    }
                    let _ = tokio::time::timeout(keepalive, accepted.1.notified()).await;
                }
                let mut ended = ended;
                loop {
                    if lock(&shared.state).cancelled {
                        return Some((Err(std::io::Error::other("cancelled")), (None, true)));
                    }
                    match next_input(&shared, side, frame_cap, &mut ended) {
                        Some(batch) if batch.is_empty() => {
                            misuse.store(true, Ordering::Release);
                            return Some((Err(std::io::Error::other("misuse")), (None, true)));
                        }
                        Some(batch) => return Some((Ok(batch.concat()), (None, ended))),
                        None if ended => return None,
                        None => {}
                    }
                    if tokio::time::timeout(keepalive, shared.input_ready.notified())
                        .await
                        .is_err()
                    {
                        let ping = frames::encode(frames::KEEPALIVE, 0, b"");
                        return Some((Ok(ping), (None, ended)));
                    }
                }
            }
        })
    };
    // Section 4.1: Content-Length when the input is bounded and its size is
    // known. With no input that is the whole body, META then END, up front.
    let body = if declared.input_none {
        let mut fixed = frames::encode(frames::META, 0, &meta);
        fixed.extend(frames::encode(frames::END, 0, b""));
        reqwest::Body::from(fixed)
    } else {
        reqwest::Body::wrap_stream(body)
    };
    let request = target
        .http
        .post(format!("{}{path}", target.base))
        .bearer_auth(&*target.access)
        .header(reqwest::header::CONTENT_TYPE, MEDIA_TYPE)
        .header(reqwest::header::ACCEPT, MEDIA_TYPE)
        .body(body);
    let response = tokio::select! {
        response = request.send() => response,
        _ = cancel.changed() => return local("cancelled", None),
    };
    let mut response = match response {
        Ok(response) => {
            accepted.0.store(true, Ordering::Release);
            accepted.1.notify_one();
            response
        }
        Err(_) if misuse.load(Ordering::Acquire) => return local("error", Some("protocol")),
        Err(error) if error.is_connect() => return local("error", Some("unreachable")),
        Err(_) => return local("uncertain", None),
    };
    let status = response.status().as_u16();
    if status != 200 {
        let bytes = read_limited(response, MAX_REFUSAL)
            .await
            .unwrap_or_default();
        if status == 401 {
            record_failure(401, Some("invalid_token"));
        }
        return refusal(status, &bytes);
    }
    let silence = Duration::from_millis(declared.idle_ms.max(declared.keepalive_ms * 3) + 5_000);
    let mut decoder = Decoder::new(frame_cap);
    let mut receiver = Receiver::new(shared, declared);
    loop {
        if !shared.wait_for_space(&mut cancel).await {
            return local("cancelled", None);
        }
        let chunk = tokio::select! {
            chunk = tokio::time::timeout(silence, response.chunk()) => chunk,
            _ = cancel.changed() => return local("cancelled", None),
        };
        let chunk = match chunk {
            Ok(Ok(Some(chunk))) => chunk,
            _ if misuse.load(Ordering::Acquire) => return local("error", Some("protocol")),
            // Ended or broke without STATUS: never reported as ok (5.6).
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return local("uncertain", None),
        };
        if decoder.push(&chunk).is_err() {
            return local("error", Some("protocol"));
        }
        loop {
            match decoder.next_frame() {
                Ok(Some(frame)) => match receiver.frame(frame) {
                    Ok(Some(status)) => return status,
                    Ok(None) => {}
                    Err(()) => return local("error", Some("protocol")),
                },
                Ok(None) => break,
                Err(_) => return local("error", Some("protocol")),
            }
        }
    }
}

/// WebSocket binding (flow `concurrent`).
async fn websocket(
    shared: &Arc<Shared>,
    target: &Target,
    path: &str,
    meta: Vec<u8>,
    declared: &Declared,
    mut cancel: watch::Receiver<bool>,
) -> Value {
    use tokio_tungstenite::tungstenite::{
        client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig, Error as WsError,
        Message,
    };
    let Some(host) = target.base.strip_prefix("https://") else {
        return local("error", Some("protocol"));
    };
    let Ok(mut request) = format!("wss://{host}{path}").into_client_request() else {
        return local("error", Some("protocol"));
    };
    let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {}", *target.access)) else {
        return local("error", Some("protocol"));
    };
    request.headers_mut().insert("authorization", bearer);
    let tls = match target
        .session()
        .and_then(|s| s.tls().map_err(|_| local("error", Some("unreachable"))))
    {
        Ok(tls) => tls,
        Err(status) => return status,
    };
    let frame_cap = frames::MAX_FRAME;
    let config = WebSocketConfig::default()
        .max_message_size(Some(frame_cap + frames::HEADER))
        .max_frame_size(Some(frame_cap + frames::HEADER));
    let connect = tokio_tungstenite::connect_async_tls_with_config(
        request,
        Some(config),
        true,
        Some(tokio_tungstenite::Connector::Rustls(tls)),
    );
    let connected = tokio::select! {
        connected = tokio::time::timeout(CONNECT_TIMEOUT, connect) => connected,
        _ = cancel.changed() => return local("cancelled", None),
    };
    let socket = match connected {
        Ok(Ok((socket, _))) => socket,
        Ok(Err(WsError::Http(response))) => {
            let status = response.status().as_u16();
            let body = response.body().as_deref().unwrap_or_default().to_vec();
            if status == 401 {
                record_failure(401, Some("invalid_token"));
            }
            return refusal(status, &body);
        }
        // No 101: nothing started.
        Ok(Err(_)) | Err(_) => return local("error", Some("unreachable")),
    };
    let (mut sink, mut stream) = socket.split();
    let keepalive = Duration::from_millis(declared.keepalive_ms);
    let silence = Duration::from_millis(declared.idle_ms.max(declared.keepalive_ms * 3) + 5_000);
    let mut last_sent = Instant::now();
    let mut last_heard = Instant::now();
    let mut ended = false;
    let mut receiver = Receiver::new(shared, declared);
    if sink
        .send(Message::Binary(
            frames::encode(frames::META, 0, &meta).into(),
        ))
        .await
        .is_err()
    {
        return local("uncertain", None);
    }
    let side = InputSide {
        none: declared.input_none,
        messages: declared.input_messages,
    };
    let outcome = loop {
        // Send whatever input is ready.
        let mut misuse = false;
        loop {
            match next_input(shared, side, frame_cap, &mut ended) {
                Some(batch) if batch.is_empty() => {
                    misuse = true;
                    break;
                }
                Some(batch) => {
                    for frame in batch {
                        if sink.send(Message::Binary(frame.into())).await.is_err() {
                            return local("uncertain", None);
                        }
                    }
                    last_sent = Instant::now();
                }
                None => break,
            }
        }
        if misuse {
            break Some(local("error", Some("protocol")));
        }
        let space = lock(&shared.state).output_bytes < BUFFER;
        let ping_in = keepalive.saturating_sub(last_sent.elapsed());
        let silent_in = silence.saturating_sub(last_heard.elapsed());
        tokio::select! {
            message = stream.next(), if space => {
                let frame = match message {
                    Some(Ok(Message::Binary(bytes))) => frames::decode_one(&bytes, frame_cap),
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {
                        last_heard = Instant::now();
                        continue;
                    }
                    Some(Ok(Message::Text(_))) => break Some(local("error", Some("protocol"))),
                    // Closed or broken without STATUS: uncertain (5.6).
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break None,
                };
                last_heard = Instant::now();
                match frame.map_err(|_| ()).and_then(|f| receiver.frame(f)) {
                    Ok(Some(status)) => break Some(status),
                    Ok(None) => {}
                    Err(()) => break Some(local("error", Some("protocol"))),
                }
            }
            _ = shared.input_ready.notified() => {}
            _ = shared.output_space.notified(), if !space => {}
            _ = tokio::time::sleep(ping_in) => {
                if sink.send(Message::Binary(frames::encode(frames::KEEPALIVE, 0, b"").into())).await.is_err() {
                    break None;
                }
                last_sent = Instant::now();
            }
            _ = tokio::time::sleep(silent_in) => break None,
            _ = cancel.changed() => {
                // CANCEL, then close; take STATUS cancelled if it comes.
                let _ = sink.send(Message::Binary(frames::encode(frames::CANCEL, 0, b"").into())).await;
                let deadline = tokio::time::Instant::now() + CANCEL_GRACE;
                let mut answer = local("cancelled", None);
                while let Ok(Some(Ok(Message::Binary(bytes)))) =
                    tokio::time::timeout_at(deadline, stream.next()).await
                {
                    if let Ok(frame) = frames::decode_one(&bytes, frame_cap) {
                        if frame.kind == frames::STATUS {
                            if let Ok(value) = crate::payload::parse_json_strict(&frame.payload, MAX_STATUS) {
                                if value["status"] == json!("cancelled") {
                                    answer = to_developer(value);
                                }
                            }
                            break;
                        }
                    }
                }
                let _ = sink.close().await;
                return answer;
            }
        }
    };
    let _ = tokio::time::timeout(CANCEL_GRACE, sink.close()).await;
    outcome.unwrap_or_else(|| local("uncertain", None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_translate_both_ways_but_plugin_data_stays() {
        let wire = json!({"schema_revision": 1, "persona_id": null,
                          "args": {"keep_me": 1}, "result": {"also_kept": 2},
                          "io": {"input": {"media_types": ["a"], "max_bytes": 3}},
                          "extensions": {"razglass.model": {"model_callable": true}},
                          "must_understand": ["toastram.some_feature"]});
        let developer = to_developer(wire.clone());
        assert_eq!(developer["schemaRevision"], json!(1));
        assert_eq!(developer["args"]["keep_me"], json!(1));
        assert_eq!(developer["result"]["also_kept"], json!(2));
        assert_eq!(developer["io"]["input"]["maxBytes"], json!(3));
        assert_eq!(
            developer["extensions"]["razglass.model"]["model_callable"],
            json!(true)
        );
        assert_eq!(
            developer["mustUnderstand"][0],
            json!("toastram.some_feature")
        );
        assert_eq!(to_wire(developer), wire);
    }

    fn discovery(flow: &str, input: Value, output: Value) -> (Value, Value) {
        let capabilities = json!({"revision": "c-1", "transport": {"versions": [2],
            "keepalive_ms": 20000, "must_understand": []}, "limits": {"idle_timeout_ms": 60000}});
        let services = json!({"revision": "s-1", "services": [{"service": "loopback",
            "versions": [1], "operations": [{"name": "echo", "schema_revision": 1,
            "must_understand": [], "retention": "none",
            "io": {"input": input, "output": output, "flow": flow, "lifetime": "transfer",
                   "limits": {}}}]}]});
        (capabilities, services)
    }

    #[test]
    fn declarations_are_checked() {
        let bytes = json!({"shape": "bounded", "content": "bytes"});
        let (c, s) = discovery("after_input", bytes.clone(), bytes.clone());
        let d = declared(&c, &s, "loopback", "echo").ok().unwrap();
        assert!(!d.flow_concurrent && !d.input_messages && d.output_bounded);
        assert_eq!(
            declared(&c, &s, "loopback", "nope").err().unwrap()["error"],
            json!("service_unavailable")
        );
        let (c, s) = discovery("sideways", bytes.clone(), bytes.clone());
        assert_eq!(
            declared(&c, &s, "loopback", "echo").err().unwrap()["error"],
            json!("unsupported_feature")
        );
        let (c, s) = discovery(
            "after_input",
            json!({"shape": "pipe", "content": "bytes"}),
            bytes.clone(),
        );
        assert!(declared(&c, &s, "loopback", "echo").is_err());
        let (mut c, s) = discovery("after_input", bytes.clone(), bytes);
        c["transport"]["versions"] = json!([3]);
        assert_eq!(
            declared(&c, &s, "loopback", "echo").err().unwrap()["error"],
            json!("unsupported_transport")
        );
    }

    #[test]
    fn refusals_become_statuses() {
        let status = refusal(
            409,
            br#"{"error":"conflict","reason":"revision_conflict","retry_after_ms":5}"#,
        );
        assert_eq!(status["status"], json!("error"));
        assert_eq!(status["httpStatus"], json!(409));
        assert_eq!(status["retryAfterMs"], json!(5));
        assert_eq!(
            refusal(502, b"<html>")["error"],
            json!("temporarily_unavailable")
        );
    }
}
