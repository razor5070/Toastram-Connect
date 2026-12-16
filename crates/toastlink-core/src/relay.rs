//! Native inference relay client (ToastRAM docs/TOASTRAM_RELAY_CONTRACT.md,
//! decisions 10, 11 and 13).
//!
//! The account server lists the relay at `/v1/auth/endpoints`; the SDK pins
//! the relay's CA from that entry and exchanges the account token for a
//! short relay token. Nothing is typed in and no pairing file is used. The
//! relay is inference only: requests never carry a `toastram` memory block.
//! Memory goes through the account client.
//!
//! Chat streams run on a small shared runtime. `ChatStream::cancel` closes
//! the connection at once, from any thread; the caller then sees one
//! `done` event with `finish: cancelled`.
use crate::account::{record_failure, Error, Session};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, LazyLock, Mutex,
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Renew the relay token when less than this is left.
const RENEW_BEFORE: Duration = Duration::from_secs(60);
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LINE: usize = 4 * 1024 * 1024;
const MAX_STREAM: usize = 256 * 1024 * 1024;
const MAX_REPLY: usize = 2 * 1024 * 1024;
const QUEUE: usize = 256;
const MAX_REQUEST: usize = 64 * 1024 * 1024;

static RUNTIME: LazyLock<Result<tokio::runtime::Runtime, String>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("toastram-relay")
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
});

fn runtime() -> Result<&'static tokio::runtime::Runtime, Error> {
    RUNTIME.as_ref().map_err(|_| Error::Storage)
}

/// One published service, checked: canonical https origin, and a single
/// CA certificate whose SHA-256 matches the one the server gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub service: String,
    pub origin: String,
    pub ca_pem: Option<String>,
    pub ca_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEndpoint {
    service: String,
    origin: String,
    ca_pem: Option<String>,
    ca_sha256: Option<String>,
}

pub(crate) fn endpoints_from(value: Value) -> Result<Vec<Endpoint>, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct List {
        endpoints: Vec<RawEndpoint>,
    }
    let list: List = serde_json::from_value(value).map_err(|_| Error::Protocol)?;
    if list.endpoints.len() > 16 {
        return Err(Error::Protocol);
    }
    let mut out = Vec::new();
    for raw in list.endpoints {
        if raw.service.is_empty()
            || raw.service.len() > 32
            || !raw
                .service
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err(Error::Protocol);
        }
        let origin = crate::account::origin(&raw.origin)?;
        if origin != raw.origin {
            return Err(Error::Origin);
        }
        match (&raw.ca_pem, &raw.ca_sha256) {
            (None, None) => {}
            (Some(pem), Some(digest)) => {
                if ca_digest(pem)? != *digest {
                    return Err(Error::Protocol);
                }
            }
            _ => return Err(Error::Protocol),
        }
        if out.iter().any(|e: &Endpoint| e.service == raw.service) {
            return Err(Error::Protocol);
        }
        out.push(Endpoint {
            service: raw.service,
            origin,
            ca_pem: raw.ca_pem,
            ca_sha256: raw.ca_sha256,
        });
    }
    Ok(out)
}

fn ca_digest(pem: &str) -> Result<String, Error> {
    if pem.len() > 8192 {
        return Err(Error::Protocol);
    }
    let certs = rustls_pemfile::certs(&mut std::io::Cursor::new(pem.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Protocol)?;
    if certs.len() != 1 {
        return Err(Error::Protocol);
    }
    Ok(format!("{:x}", Sha256::digest(certs[0].as_ref())))
}

pub(crate) struct RelayToken {
    pub(crate) bearer: Zeroizing<String>,
    pub(crate) expires: Instant,
}

pub(crate) fn token_from(value: Value) -> Result<RelayToken, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Grant {
        token_type: String,
        access_token: String,
        expires_in: u64,
    }
    let grant: Grant = serde_json::from_value(value).map_err(|_| Error::Protocol)?;
    let bearer = Zeroizing::new(grant.access_token);
    if grant.token_type != "Bearer"
        || !(60..=900).contains(&grant.expires_in)
        || bearer.len() > 2048
        || bearer.matches('.').count() != 2
        || !bearer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(Error::Protocol);
    }
    Ok(RelayToken {
        bearer,
        expires: Instant::now() + Duration::from_secs(grant.expires_in),
    })
}

/// The inference relay the account server published.
pub struct Relay {
    endpoint: Endpoint,
    client: reqwest::Client,
    token: Arc<Mutex<Option<RelayToken>>>,
}

/// What `ChatStream::next` found.
#[derive(Debug, PartialEq)]
pub enum Next {
    Event(Value),
    /// Nothing arrived within the wait; ask again.
    Timeout,
    /// The stream has ended; its terminal event was already returned.
    End,
}

impl Relay {
    /// Find the account's inference relay. `NotFound` when the server
    /// publishes none, or this device lacks the `inference` scope.
    pub fn discover(session: &mut Session) -> Result<Self, Error> {
        let endpoint = session
            .endpoints()?
            .into_iter()
            .find(|e| e.service == "inference")
            .ok_or(Error::NotFound)?;
        Self::new(endpoint)
    }

    pub fn new(endpoint: Endpoint) -> Result<Self, Error> {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .no_proxy();
        if let Some(pem) = &endpoint.ca_pem {
            // Only the published CA: never the system roots as well.
            builder = builder.tls_built_in_root_certs(false).add_root_certificate(
                reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|_| Error::Protocol)?,
            );
        }
        let _guard = runtime()?.enter();
        let client = builder.build().map_err(|_| Error::Transport)?;
        Ok(Self {
            endpoint,
            client,
            token: Arc::new(Mutex::new(None)),
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// A relay token with at least a minute left, renewed through the
    /// account session when needed.
    fn bearer(&self, session: &mut Session) -> Result<Zeroizing<String>, Error> {
        let mut slot = self.token.lock().map_err(|_| Error::Storage)?;
        let fresh = slot
            .as_ref()
            .is_some_and(|t| t.expires.saturating_duration_since(Instant::now()) > RENEW_BEFORE);
        if !fresh {
            *slot = Some(session.relay_token(&self.endpoint.origin)?);
        }
        slot.as_ref()
            .map(|t| t.bearer.clone())
            .ok_or(Error::Storage)
    }

    fn forget_token(token: &Mutex<Option<RelayToken>>) {
        if let Ok(mut slot) = token.lock() {
            *slot = None;
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/relay/{path}", self.endpoint.origin)
    }

    /// One short call; on 401 the token is renewed and the call made once more.
    fn call(
        &self,
        session: &mut Session,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, Error> {
        let mut retried = false;
        loop {
            let bearer = self.bearer(session)?;
            let mut request = match body {
                Some(b) => self.client.post(self.url(path)).json(b),
                None => self.client.get(self.url(path)),
            };
            request = request.bearer_auth(&*bearer).timeout(CALL_TIMEOUT);
            let (status, bytes) = runtime()?.block_on(async move {
                let response = request.send().await.map_err(|_| Error::Transport)?;
                let status = response.status().as_u16();
                let bytes = read_bounded(response, MAX_REPLY).await?;
                Ok::<_, Error>((status, bytes))
            })?;
            if status == 401 && !retried {
                Self::forget_token(&self.token);
                retried = true;
                continue;
            }
            if status != 200 {
                return Err(relay_failure(status, &bytes));
            }
            return serde_json::from_slice(&bytes).map_err(|_| Error::Protocol);
        }
    }

    /// The models this account may use: `{"models": [...]}` with
    /// `context_window`, capabilities and `reasoning_modes` as the server
    /// reports them.
    pub fn models(&self, session: &mut Session) -> Result<Value, Error> {
        let value = self.call(session, "models", None)?;
        if !value["models"].is_array() {
            return Err(Error::Protocol);
        }
        Ok(value)
    }

    /// One model's entry; `NotFound` when it is not offered.
    pub fn model(&self, session: &mut Session, name: &str) -> Result<Value, Error> {
        if name.is_empty() || name.len() > 128 {
            return Err(Error::Protocol);
        }
        let value = self.call(session, "model", Some(&json!({"model": name})))?;
        if value["name"] != json!(name) {
            return Err(Error::Protocol);
        }
        Ok(value)
    }

    /// Start a streamed chat. Returns at once; the first events (or a
    /// refusal, as an `error` event with `http_status`) arrive by `next`.
    pub fn chat(&self, session: &mut Session, request: &Value) -> Result<ChatStream, Error> {
        let body = chat_body(request)?;
        let bearer = self.bearer(session)?;
        let (sender, receiver) = tokio::sync::mpsc::channel(QUEUE);
        let request = self
            .client
            .post(self.url("chat"))
            .bearer_auth(&*bearer)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/x-ndjson")
            .body(body);
        let token = self.token.clone();
        let task = runtime()?.spawn(async move {
            let terminal = run(request, &sender, &token).await;
            if let Err(error) = terminal {
                let _ = sender.send(error).await;
            }
        });
        Ok(ChatStream {
            receiver,
            task,
            cancelled: Arc::new(AtomicBool::new(false)),
            state: StreamState::Open,
        })
    }
}

/// Check the caller's core request: an object with a model, no memory
/// block (decision 11), streamed.
fn chat_body(request: &Value) -> Result<Vec<u8>, Error> {
    let object = request.as_object().ok_or(Error::Protocol)?;
    if object.contains_key("toastram")
        || !object.get("model").is_some_and(Value::is_string)
        || !object.get("messages").is_some_and(Value::is_array)
        || object.get("stream").is_some_and(|s| s != &json!(true))
    {
        return Err(Error::Protocol);
    }
    let mut body = object.clone();
    body.insert("stream".into(), json!(true));
    let raw = serde_json::to_vec(&body).map_err(|_| Error::Protocol)?;
    if raw.len() > MAX_REQUEST {
        return Err(Error::Protocol);
    }
    Ok(raw)
}

fn relay_failure(status: u16, bytes: &[u8]) -> Error {
    let code = serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|v| v["error"]["code"].as_str().map(str::to_owned));
    record_failure(status, code.as_deref());
    match status {
        401 => Error::LoginRequired,
        403 => Error::Denied,
        404 => Error::NotFound,
        429 => Error::SlowDown,
        _ => Error::Rejected(status),
    }
}

async fn read_bounded(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
        if bytes.len() + chunk.len() > max {
            return Err(Error::Protocol);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn error_event(code: &str, message: &str, http_status: Option<u16>) -> Value {
    let mut event = json!({"type": "error", "error": {"code": code, "message": message,
                                                       "retryable": code == "relay_unavailable"}});
    if let Some(status) = http_status {
        event["http_status"] = json!(status);
    }
    event
}

/// Read the NDJSON stream into the queue. Returns Err(event) for a
/// terminal error the SDK makes itself.
async fn run(
    request: reqwest::RequestBuilder,
    sender: &tokio::sync::mpsc::Sender<Value>,
    token: &Mutex<Option<RelayToken>>,
) -> Result<(), Value> {
    let mut response = request
        .send()
        .await
        .map_err(|_| error_event("relay_unavailable", "The relay could not be reached.", None))?;
    let status = response.status().as_u16();
    if status != 200 {
        if status == 401 {
            Relay::forget_token(token);
        }
        let bytes = read_bounded(response, 65536).await.unwrap_or_default();
        let parsed = serde_json::from_slice::<Value>(&bytes).ok();
        let mut event = match parsed {
            Some(v) if v["error"]["code"].is_string() => {
                json!({"type": "error", "error": v["error"].clone()})
            }
            _ => error_event("relay_error", "The relay refused the request.", None),
        };
        event["http_status"] = json!(status);
        return Err(event);
    }
    let mut buffer: Vec<u8> = Vec::new();
    let mut total = 0usize;
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(_) => {
                return Err(error_event(
                    "relay_unavailable",
                    "The relay connection was lost.",
                    None,
                ))
            }
        };
        total += chunk.len();
        if total > MAX_STREAM {
            return Err(error_event("relay_error", "The reply was too large.", None));
        }
        buffer.extend_from_slice(&chunk);
        while let Some(end) = buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=end).collect();
            let line = &line[..line.len() - 1];
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let event: Value = serde_json::from_slice(line).map_err(|_| {
                error_event("relay_error", "The relay sent an unreadable event.", None)
            })?;
            let kind = event["type"].as_str().unwrap_or_default().to_owned();
            if kind.is_empty() {
                return Err(error_event(
                    "relay_error",
                    "The relay sent an unreadable event.",
                    None,
                ));
            }
            if sender.send(event).await.is_err() {
                return Ok(()); // released by the caller
            }
            if kind == "done" || kind == "error" {
                return Ok(());
            }
        }
        if buffer.len() > MAX_LINE {
            return Err(error_event(
                "relay_error",
                "The relay sent an event that is too large.",
                None,
            ));
        }
    }
    Err(error_event(
        "relay_unavailable",
        "The stream ended before it finished.",
        None,
    ))
}

enum StreamState {
    Open,
    Finished,
}

/// One streamed chat. `next` blocks for at most the given wait; `cancel`
/// may be called from any thread.
pub struct ChatStream {
    receiver: tokio::sync::mpsc::Receiver<Value>,
    task: tokio::task::JoinHandle<()>,
    cancelled: Arc<AtomicBool>,
    state: StreamState,
}

impl ChatStream {
    /// A handle that cancels this stream from another thread.
    pub fn canceller(&self) -> Canceller {
        Canceller {
            cancelled: self.cancelled.clone(),
            abort: self.task.abort_handle(),
        }
    }

    pub fn cancel(&self) {
        self.canceller().cancel();
    }

    /// The next event. Must not be called from inside an async runtime.
    pub fn next(&mut self, wait: Duration) -> Result<Next, Error> {
        if matches!(self.state, StreamState::Finished) {
            return Ok(Next::End);
        }
        if self.cancelled.load(Ordering::SeqCst) {
            self.state = StreamState::Finished;
            return Ok(Next::Event(json!({"type": "done", "finish": "cancelled"})));
        }
        let received =
            runtime()?.block_on(async { tokio::time::timeout(wait, self.receiver.recv()).await });
        match received {
            Err(_) => {
                if self.cancelled.load(Ordering::SeqCst) {
                    self.state = StreamState::Finished;
                    return Ok(Next::Event(json!({"type": "done", "finish": "cancelled"})));
                }
                Ok(Next::Timeout)
            }
            Ok(None) => {
                self.state = StreamState::Finished;
                if self.cancelled.load(Ordering::SeqCst) {
                    return Ok(Next::Event(json!({"type": "done", "finish": "cancelled"})));
                }
                Ok(Next::End)
            }
            Ok(Some(event)) => {
                if self.cancelled.load(Ordering::SeqCst) {
                    self.state = StreamState::Finished;
                    return Ok(Next::Event(json!({"type": "done", "finish": "cancelled"})));
                }
                if matches!(event["type"].as_str(), Some("done" | "error")) {
                    self.state = StreamState::Finished;
                }
                Ok(Next::Event(event))
            }
        }
    }
}

impl Drop for ChatStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Cancels a stream from any thread: the connection closes at once.
#[derive(Clone)]
pub struct Canceller {
    cancelled: Arc<AtomicBool>,
    abort: tokio::task::AbortHandle,
}

impl Canceller {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.abort.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The SDK checks the PEM framing and the digest; TLS checks the rest.
    const CA: &str = "-----BEGIN CERTIFICATE-----\nAAECAwQFBgcICQ==\n-----END CERTIFICATE-----\n";

    fn entry(ca: Option<(&str, String)>) -> Value {
        let (pem, digest) = match ca {
            Some((p, d)) => (json!(p), json!(d)),
            None => (Value::Null, Value::Null),
        };
        json!({"endpoints": [{"service": "inference", "origin": "https://relay.example.net:8443",
                              "ca_pem": pem, "ca_sha256": digest}]})
    }

    #[test]
    fn endpoints_are_checked() {
        let list = endpoints_from(entry(None)).unwrap();
        assert_eq!(list[0].origin, "https://relay.example.net:8443");
        let digest = ca_digest(CA).unwrap();
        assert_eq!(
            endpoints_from(entry(Some((CA, digest.clone())))).unwrap()[0].ca_sha256,
            Some(digest)
        );
        assert!(endpoints_from(entry(Some((CA, "00".repeat(32))))).is_err());
        let mut bad = entry(None);
        bad["endpoints"][0]["ca_pem"] = json!(CA);
        assert!(endpoints_from(bad).is_err()); // a certificate without its digest
        for origin in [
            "http://relay.example.net",
            "https://relay.example.net/path",
            "https://RELAY.example.net",
            "https://relay.example.net:443",
        ] {
            let mut bad = entry(None);
            bad["endpoints"][0]["origin"] = json!(origin);
            assert!(endpoints_from(bad).is_err(), "{origin}");
        }
        let mut extra = entry(None);
        extra["endpoints"][0]["token"] = json!("x");
        assert!(endpoints_from(extra).is_err());
        let mut twice = entry(None);
        let first = twice["endpoints"][0].clone();
        twice["endpoints"].as_array_mut().unwrap().push(first);
        assert!(endpoints_from(twice).is_err());
        assert_eq!(endpoints_from(json!({"endpoints": []})).unwrap(), vec![]);
    }

    #[test]
    fn tokens_are_checked() {
        let good = json!({"token_type": "Bearer", "access_token": "a.b.c", "expires_in": 600});
        assert!(token_from(good.clone()).is_ok());
        for (key, value) in [
            ("token_type", json!("Basic")),
            ("expires_in", json!(5)),
            ("expires_in", json!(3600)),
            ("access_token", json!("nodots")),
            ("access_token", json!("a.b.c d")),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(token_from(bad).is_err(), "{key}");
        }
    }

    #[test]
    fn chat_requests_never_carry_memory() {
        let ok = json!({"model": "qwen3:4b", "messages": []});
        let body: Value = serde_json::from_slice(&chat_body(&ok).unwrap()).unwrap();
        assert_eq!(body["stream"], json!(true));
        for bad in [
            json!({"model": "m", "messages": [], "toastram": {}}),
            json!({"model": "m", "messages": [], "stream": false}),
            json!({"messages": []}),
            json!({"model": "m"}),
            json!([]),
        ] {
            assert!(chat_body(&bad).is_err(), "{bad}");
        }
    }
}
