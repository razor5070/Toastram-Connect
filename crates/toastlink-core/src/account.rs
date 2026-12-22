use reqwest::blocking::{Client, RequestBuilder};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::{
    io::Read,
    time::{Duration, Instant},
};
use url::Url;
use zeroize::Zeroizing;

#[path = "announcements.rs"]
mod announcements;
#[path = "generic.rs"]
mod generic;
pub use announcements::{AnnouncementRequest, AnnouncementResponse};
pub use generic::{GenericDiscovery, GenericLimits};
#[path = "services.rs"]
mod services;
pub use services::{ServiceRequest, ServiceResponse};
#[path = "operation.rs"]
pub mod operation;

pub const HOSTED_ORIGIN: &str = "https://accounts.raznet.online";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Origin,
    Protocol,
    Transport,
    Pending,
    SlowDown,
    Denied,
    Expired,
    LoginRequired,
    Conflict,
    Quota,
    ResyncRequired,
    StaleSession,
    NoActivePersona,
    NotFound,
    Storage,
    Rejected(u16),
}

const LEGACY_SCOPES: &[&str] = &["profile", "persona", "memory"];
const ALL_SCOPES: &[&str] = &[
    "profile",
    "persona",
    "memory",
    "conversation.read",
    "conversation.write",
    "conversation.generate",
    "conversation.delete",
    "payload.read",
    "payload.write",
    "payload.delete",
    "conversation.checkpoint.read",
    "conversation.checkpoint.write",
    "memory.private",
    // Plain inference through the published relay (relay contract decision 13).
    "inference",
];
const MAX_SCOPES: usize = 64;

// Server plugins register namespaced scopes (`<service>.<name>`). Their
// dependencies are enforced by the server; the SDK knows no plugin names.
fn valid_scopes(scopes: &[&str]) -> bool {
    !scopes.is_empty()
        && scopes.len() <= MAX_SCOPES
        && scopes.iter().enumerate().all(|(i, s)| {
            (ALL_SCOPES.contains(s) || services::plugin_scope(s)) && !scopes[..i].contains(s)
        })
        && scopes.contains(&"profile")
        && (!scopes.contains(&"conversation.write") || scopes.contains(&"conversation.read"))
        && (!(scopes.contains(&"conversation.generate") || scopes.contains(&"conversation.delete"))
            || scopes.contains(&"conversation.write"))
        && (!scopes.contains(&"memory.private") || scopes.contains(&"memory"))
        && (!scopes.contains(&"payload.read") || scopes.contains(&"persona"))
        && (!scopes.contains(&"payload.write") || scopes.contains(&"payload.read"))
        && (!scopes.contains(&"payload.delete") || scopes.contains(&"payload.write"))
        && (!scopes.contains(&"conversation.checkpoint.read")
            || (scopes.contains(&"conversation.read") && scopes.contains(&"payload.read")))
        && (!scopes.contains(&"conversation.checkpoint.write")
            || (scopes.contains(&"conversation.checkpoint.read")
                && scopes.contains(&"conversation.write")
                && scopes.contains(&"payload.write")))
}

// OAuth scopes are a set. Reject malformed or duplicate entries before comparing.
fn same_scopes(left: &str, right: &str) -> bool {
    let left: Vec<_> = left.split_whitespace().collect();
    let right: Vec<_> = right.split_whitespace().collect();
    valid_scopes(&left)
        && valid_scopes(&right)
        && left.len() == right.len()
        && left.iter().all(|scope| right.contains(scope))
}

pub(crate) fn origin(raw: &str) -> Result<String, Error> {
    let url = Url::parse(raw).map_err(|_| Error::Origin)?;
    let canonical = url.origin().ascii_serialization();
    if url.scheme() != "https"
        || raw.trim_end_matches('/') != canonical
        || raw.len() > canonical.len() + 1
    {
        return Err(Error::Origin);
    }
    Ok(canonical)
}

fn credential_binding(base: &str, ca_pem: Option<&[u8]>) -> String {
    use sha2::{Digest, Sha256};
    format!("{base}|{:x}", Sha256::digest(ca_pem.unwrap_or_default()))
}

fn receive<T: DeserializeOwned>(request: RequestBuilder, expected: u16) -> Result<T, Error> {
    receive_bounded(request, expected, 2_097_152)
}

fn receive_bounded<T: DeserializeOwned>(
    request: RequestBuilder,
    expected: u16,
    max: usize,
) -> Result<T, Error> {
    let response = request.send().map_err(|_| Error::Transport)?;
    let status = response.status().as_u16();
    let mut bytes = Zeroizing::new(Vec::new());
    response
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Transport)?;
    if bytes.len() > max {
        return Err(Error::Protocol);
    }
    if status != expected {
        return Err(failure_error(status, &bytes));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Protocol)
}

std::thread_local! {
    static LAST_FAILURE: std::cell::RefCell<Option<(u16, Option<String>)>> =
        const { std::cell::RefCell::new(None) };
}

/// Forget this thread's last server failure (before a new ABI call).
pub fn clear_last_failure() {
    LAST_FAILURE.with(|f| *f.borrow_mut() = None);
}

/// This thread's last server failure: HTTP status and the server's own
/// `error` string when it is a short identifier (never free text).
pub fn last_failure() -> Option<(u16, Option<String>)> {
    LAST_FAILURE.with(|f| f.borrow().clone())
}

pub(crate) fn record_failure(status: u16, error: Option<&str>) {
    let error = error
        .filter(|e| {
            !e.is_empty()
                && e.len() <= 64
                && e.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(str::to_owned);
    LAST_FAILURE.with(|f| *f.borrow_mut() = Some((status, error)));
}

fn failure_error(status: u16, bytes: &[u8]) -> Error {
    #[derive(Deserialize)]
    struct Failure {
        error: String,
    }
    let failure = serde_json::from_slice::<Failure>(bytes).ok();
    record_failure(status, failure.as_ref().map(|f| f.error.as_str()));
    {
        match (status, failure.as_ref().map(|f| f.error.as_str())) {
            (400, Some("authorization_pending")) => Error::Pending,
            (400 | 429, Some("slow_down")) => Error::SlowDown,
            (400, Some("access_denied")) => Error::Denied,
            (400, Some("expired_token")) => Error::Expired,
            (400, Some("invalid_grant")) | (401, _) => Error::LoginRequired,
            (409, Some("revision_conflict" | "conflict")) => Error::Conflict,
            (409, Some("quota_exhausted")) | (507, Some("storage_full")) => Error::Quota,
            (403, _) => Error::Denied,
            (429, _) => Error::SlowDown,
            (409, Some("no_active_persona")) => Error::NoActivePersona,
            (404, _) => Error::NotFound,
            _ => Error::Rejected(status),
        }
    }
}

#[derive(Deserialize, Clone)]
struct Discovery {
    protocol: String,
    version: u32,
    issuer: String,
    device_authorization_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: String,
    user_endpoint: String,
    verification_uri: String,
    grant_types_supported: Vec<String>,
    scopes_supported: Vec<String>,
}
impl Discovery {
    fn validate(&self, base: &str) -> Result<(), Error> {
        if self.protocol != "toastram.account-device"
            || self.version != 1
            || ![GRANT, "refresh_token"]
                .iter()
                .all(|x| self.grant_types_supported.iter().any(|s| s == x))
            || !["profile", "persona", "memory"]
                .iter()
                .all(|x| self.scopes_supported.iter().any(|s| s == x))
        {
            return Err(Error::Protocol);
        }
        if self.issuer != base {
            return Err(Error::Origin);
        }
        for (endpoint, path) in [
            (&self.device_authorization_endpoint, "/v1/auth/device"),
            (&self.token_endpoint, "/v1/auth/token"),
            (&self.revocation_endpoint, "/v1/auth/revoke"),
            (&self.user_endpoint, "/v1/auth/me"),
            (&self.verification_uri, "/device"),
        ] {
            if *endpoint != format!("{base}{path}") {
                return Err(Error::Origin);
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct AccountClient {
    client: Client,
    config: Discovery,
    binding: String,
    /// The operator's CA, kept for the V2 WebSocket binding's TLS.
    ca_pem: Option<std::sync::Arc<Vec<u8>>>,
    /// In-memory cap for one V2 bounded value or message (section 9.5).
    max_value: usize,
}
impl AccountClient {
    /// Optional CA comes from the operator, independently of discovery.
    pub fn discover(server: &str, ca_pem: Option<&[u8]>) -> Result<Self, Error> {
        let base = origin(server)?;
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(20));
        if let Some(pem) = ca_pem {
            builder = builder.tls_built_in_root_certs(false).add_root_certificate(
                reqwest::Certificate::from_pem(pem).map_err(|_| Error::Origin)?,
            );
        }
        let client = builder.build().map_err(|_| Error::Transport)?;
        let config: Discovery = receive(
            client.get(format!("{base}/.well-known/toastram-configuration")),
            200,
        )?;
        config.validate(&base)?;
        let binding = credential_binding(&base, ca_pem);
        Ok(Self {
            client,
            config,
            binding,
            ca_pem: ca_pem.map(|pem| std::sync::Arc::new(pem.to_vec())),
            max_value: operation::MAX_VALUE,
        })
    }
    /// Lower the in-memory cap for one V2 bounded value or message
    /// (contract section 9.5). It can only be lowered: 1 up to the SDK's
    /// own 128 MiB. Applies to sessions started after this call.
    pub fn limit_values(&mut self, max: u64) -> Result<(), Error> {
        match usize::try_from(max) {
            Ok(max) if (1..=operation::MAX_VALUE).contains(&max) => {
                self.max_value = max;
                Ok(())
            }
            _ => Err(Error::Protocol),
        }
    }
    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }
    pub fn authorize(&self, name: &str) -> Result<DeviceGrant, Error> {
        self.authorize_impl(name, None)
    }
    /// Explicit browser-approved permissions; never silently upgrade a legacy device.
    pub fn authorize_scoped(&self, name: &str, scopes: &[String]) -> Result<DeviceGrant, Error> {
        let requested: Vec<&str> = scopes.iter().map(String::as_str).collect();
        if !valid_scopes(&requested)
            || !scopes
                .iter()
                .all(|s| self.config.scopes_supported.contains(s))
        {
            return Err(Error::Protocol);
        }
        self.authorize_impl(name, Some(scopes))
    }
    fn authorize_impl(&self, name: &str, scopes: Option<&[String]>) -> Result<DeviceGrant, Error> {
        if !(1..=100).contains(&name.trim().chars().count()) {
            return Err(Error::Protocol);
        }
        let reply: DeviceReply = receive(
            self.client
                .post(&self.config.device_authorization_endpoint)
                .json(&match scopes {
                    Some(scopes) => json!({"device_name":name,"scopes":scopes}),
                    None => json!({"device_name":name}),
                }),
            200,
        )?;
        let code = reply.user_code.as_bytes();
        if code.len() != 9
            || code[4] != b'-'
            || !code
                .iter()
                .enumerate()
                .all(|(i, c)| i == 4 || c.is_ascii_uppercase() || c.is_ascii_digit())
            || !(32..=256).contains(&reply.device_code.len())
            || reply.verification_uri != self.config.verification_uri
            || reply.verification_uri_complete
                != format!("{}?code={}", self.config.verification_uri, reply.user_code)
            || !(1..=86400).contains(&reply.expires_in)
            || reply.interval > 86400
        {
            return Err(Error::Protocol);
        }
        let now = Instant::now();
        let interval = Duration::from_secs(reply.interval.max(5));
        Ok(DeviceGrant {
            client: self.clone(),
            secret: Zeroizing::new(reply.device_code),
            user_code: reply.user_code,
            verification_url: reply.verification_uri_complete,
            deadline: now + Duration::from_secs(reply.expires_in),
            interval,
            next: now + interval,
            finished: false,
            requested: scopes
                .map(|s| s.to_vec())
                .unwrap_or_else(|| LEGACY_SCOPES.iter().map(|s| s.to_string()).collect()),
        })
    }
}
#[derive(Deserialize)]
struct DeviceReply {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: u64,
    interval: u64,
}
pub struct DeviceGrant {
    client: AccountClient,
    secret: Zeroizing<String>,
    pub user_code: String,
    pub verification_url: String,
    pub deadline: Instant,
    pub interval: Duration,
    next: Instant,
    finished: bool,
    requested: Vec<String>,
}
#[derive(Deserialize)]
pub struct Tokens {
    #[serde(skip)]
    binding: String,
    access_token: String,
    refresh_token: String,
    token_type: String,
    device_id: String,
    scope: String,
    expires_in: u64,
}
impl Drop for Tokens {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}
impl Tokens {
    fn validate(&self) -> Result<(), Error> {
        if self.token_type != "Bearer"
            || !(1..=86400).contains(&self.expires_in)
            || uuid::Uuid::parse_str(&self.device_id).is_err()
            || !valid_scopes(&self.scope.split_whitespace().collect::<Vec<_>>())
            || [&self.access_token, &self.refresh_token].iter().any(|s| {
                !(32..=256).contains(&s.len())
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            })
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}
/// A successfully issued login awaiting local verification and durable storage.
/// Acceptance is bounded to five minutes or the access-token lifetime.
/// Expired values are dropped by the host on its next operation or handle release.
/// Dropping this value zeroizes its token strings; it never redeems a grant again.
pub struct IssuedLogin {
    tokens: Tokens,
    deadline: Instant,
    access_deadline: Instant,
}
impl IssuedLogin {
    pub fn new(tokens: Tokens) -> Self {
        let now = Instant::now();
        let access_deadline = now + Duration::from_secs(tokens.expires_in.min(86400));
        let deadline = access_deadline.min(now + Duration::from_secs(300));
        Self {
            tokens,
            deadline,
            access_deadline,
        }
    }
    pub fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
    pub fn retryable(error: Error) -> bool {
        matches!(
            error,
            Error::Storage | Error::Transport | Error::SlowDown | Error::Rejected(500..=599)
        )
    }
}
impl DeviceGrant {
    pub fn poll(&mut self) -> Result<Tokens, Error> {
        let now = Instant::now();
        if self.finished || now >= self.deadline {
            return Err(Error::Expired);
        }
        if now < self.next {
            return Err(Error::Pending);
        }
        #[derive(serde::Serialize)]
        struct Poll<'a> {
            grant_type: &'a str,
            device_code: &'a str,
        }
        let result = receive::<Tokens>(
            self.client
                .client
                .post(&self.client.config.token_endpoint)
                .json(&Poll {
                    grant_type: GRANT,
                    device_code: &self.secret,
                }),
            200,
        );
        match &result {
            Err(Error::SlowDown) => self.interval += Duration::from_secs(5),
            Err(Error::Pending) => (),
            _ => self.finished = true,
        }
        self.next = Instant::now() + self.interval;
        let mut tokens = result?;
        tokens.validate()?;
        if !tokens
            .scope
            .split_whitespace()
            .all(|s| self.requested.iter().any(|r| r == s))
        {
            return Err(Error::Protocol);
        }
        tokens.binding = self.client.binding.clone();
        Ok(tokens)
    }
}
#[derive(serde::Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Identity {
    pub account_id: uuid::Uuid,
    pub device_id: uuid::Uuid,
    pub username: String,
    pub scope: String,
}

#[derive(serde::Serialize, Deserialize)]
struct Stored {
    issuer: String,
    account_id: uuid::Uuid,
    device_id: uuid::Uuid,
    refresh: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_verification: Option<PendingVerification>,
}
#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingVerification {
    version: u8,
    issued_at: u64,
    expires_at: u64,
    access: String,
}
impl Drop for PendingVerification {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.access.zeroize();
    }
}
fn unix_seconds() -> Result<u64, Error> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Storage)
}
impl PendingVerification {
    fn remaining(&self, now: u64) -> Result<Option<u64>, Error> {
        if self.version != 1
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > 86400
        {
            return Err(Error::Storage);
        }
        // A clock rollback must not extend an access token's validity.
        if now < self.issued_at || now >= self.expires_at {
            return Ok(None);
        }
        Ok(Some(self.expires_at - now))
    }
}
impl Drop for Stored {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.refresh.zeroize();
    }
}

pub struct Session {
    continuity: uuid::Uuid,
    client: AccountClient,
    identity: Identity,
    access: Zeroizing<String>,
    expires: Instant,
    verified_visual: Option<(uuid::Uuid, Visuals)>,
    generic_discovery: Option<(generic::GenericDiscovery, Zeroizing<String>)>,
    announcement_epoch: u64,
    announcement_candidates: std::collections::BTreeMap<uuid::Uuid, announcements::Candidate>,
    /// V2 transport: discovery cache and open operations (operation.rs).
    transport: std::sync::Arc<operation::SessionTransport>,
}
impl AccountClient {
    fn identity(&self, tokens: &Tokens) -> Result<Identity, Error> {
        tokens.validate()?;
        let identity: Identity = receive(
            self.client
                .get(&self.config.user_endpoint)
                .bearer_auth(&tokens.access_token),
            200,
        )?;
        if identity.device_id.to_string() != tokens.device_id
            || !same_scopes(&identity.scope, &tokens.scope)
        {
            return Err(Error::Protocol);
        }
        Ok(identity)
    }
    fn session(&self, identity: Identity, tokens: &Tokens) -> Session {
        Session {
            continuity: uuid::Uuid::new_v4(),
            client: self.clone(),
            identity,
            access: Zeroizing::new(tokens.access_token.clone()),
            expires: Instant::now() + Duration::from_secs(tokens.expires_in.saturating_sub(15)),
            verified_visual: None,
            generic_discovery: None,
            announcement_epoch: 0,
            announcement_candidates: std::collections::BTreeMap::new(),
            transport: operation::SessionTransport::new(
                self.issuer(),
                self.ca_pem.clone(),
                self.max_value,
            ),
        }
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod platform_store {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs::{File, OpenOptions};
    struct Vault {
        entry: keyring::Entry,
        _lock: File,
    }
    impl Vault {
        fn open(binding: &str) -> Result<Self, Error> {
            let id = format!("{:x}", Sha256::digest(binding.as_bytes()));
            #[cfg(windows)]
            let root = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from);
            #[cfg(target_os = "macos")]
            let root = std::env::var_os("HOME")
                .map(|p| std::path::PathBuf::from(p).join("Library/Application Support"));
            #[cfg(target_os = "linux")]
            let root = std::env::var_os("XDG_DATA_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .map(|p| std::path::PathBuf::from(p).join(".local/share"))
                });
            let dir = root
                .ok_or(Error::Storage)?
                .join("ToastRAMConnect")
                .join("account-locks");
            std::fs::create_dir_all(&dir).map_err(|_| Error::Storage)?;
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(dir.join(&id))
                .map_err(|_| Error::Storage)?;
            file.try_lock().map_err(|_| Error::Storage)?;
            Ok(Vault {
                entry: keyring::Entry::new("ToastRAM.Connect.Account.v1", &id)
                    .map_err(|_| Error::Storage)?,
                _lock: file,
            })
        }
    }
    impl AccountClient {
        fn vault(&self) -> Result<Vault, Error> {
            Vault::open(&self.binding)
        }
        pub fn forget_offline(server: &str, ca_pem: Option<&[u8]>) -> Result<(), Error> {
            let binding = credential_binding(&origin(server)?, ca_pem);
            match Vault::open(&binding)?.entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(_) => Err(Error::Storage),
            }
        }
        fn persist(&self, v: &Vault, identity: &Identity, tokens: &Tokens) -> Result<(), Error> {
            let record = Stored {
                issuer: self.binding.clone(),
                account_id: identity.account_id,
                device_id: identity.device_id,
                refresh: tokens.refresh_token.clone(),
                scope: Some(identity.scope.clone()),
                pending_verification: None,
            };
            let bytes = Zeroizing::new(serde_json::to_string(&record).map_err(|_| Error::Storage)?);
            v.entry.set_password(&bytes).map_err(|_| Error::Storage)
        }
        fn persist_refresh_successor(
            &self,
            v: &Vault,
            prior: &Stored,
            tokens: &Tokens,
        ) -> Result<Stored, Error> {
            tokens.validate()?;
            let scope = prior.scope.as_deref().unwrap_or("profile persona memory");
            if tokens.device_id != prior.device_id.to_string() || !same_scopes(&tokens.scope, scope)
            {
                return Err(Error::LoginRequired);
            }
            let issued_at = unix_seconds()?;
            let record = Stored {
                issuer: self.binding.clone(),
                account_id: prior.account_id,
                device_id: prior.device_id,
                refresh: tokens.refresh_token.clone(),
                scope: Some(tokens.scope.clone()),
                pending_verification: Some(PendingVerification {
                    version: 1,
                    issued_at,
                    expires_at: issued_at
                        .checked_add(tokens.expires_in)
                        .ok_or(Error::Storage)?,
                    access: tokens.access_token.clone(),
                }),
            };
            let bytes = Zeroizing::new(serde_json::to_string(&record).map_err(|_| Error::Storage)?);
            v.entry.set_password(&bytes).map_err(|_| Error::Storage)?;
            Ok(record)
        }
        fn verify_refresh_successor(
            &self,
            v: &Vault,
            record: &Stored,
        ) -> Result<Option<Session>, Error> {
            let pending = record.pending_verification.as_ref().ok_or(Error::Storage)?;
            let Some(remaining) = pending.remaining(unix_seconds()?)? else {
                return Ok(None);
            };
            let expires = Instant::now() + Duration::from_secs(remaining.saturating_sub(15));
            let tokens = Tokens {
                binding: self.binding.clone(),
                access_token: pending.access.clone(),
                refresh_token: record.refresh.clone(),
                token_type: "Bearer".into(),
                device_id: record.device_id.to_string(),
                scope: record.scope.clone().ok_or(Error::Storage)?,
                expires_in: remaining,
            };
            let identity = match self.identity(&tokens) {
                Ok(identity)
                    if identity.account_id == record.account_id
                        && identity.device_id == record.device_id
                        && same_scopes(&identity.scope, &tokens.scope) =>
                {
                    identity
                }
                Ok(_) => {
                    v.entry
                        .set_password("rotating")
                        .map_err(|_| Error::Storage)?;
                    return Err(Error::LoginRequired);
                }
                Err(error) => {
                    if !IssuedLogin::retryable(error) {
                        v.entry
                            .set_password("rotating")
                            .map_err(|_| Error::Storage)?;
                    }
                    return Err(error);
                }
            };
            self.persist(v, &identity, &tokens)?;
            let mut session = self.session(identity, &tokens);
            session.expires = session.expires.min(expires);
            Ok(Some(session))
        }
        pub fn accept(&self, tokens: Tokens) -> Result<Session, Error> {
            self.accept_tokens(&tokens)
        }
        /// Retry verification/storage of already-issued credentials, never issuance.
        pub fn accept_issued(&self, issued: &IssuedLogin) -> Result<Session, Error> {
            if issued.expired() {
                return Err(Error::Expired);
            }
            let mut session = self.accept_tokens(&issued.tokens)?;
            session.expires = session.expires.min(
                issued
                    .access_deadline
                    .checked_sub(Duration::from_secs(15))
                    .unwrap_or_else(Instant::now),
            );
            Ok(session)
        }
        fn accept_tokens(&self, tokens: &Tokens) -> Result<Session, Error> {
            if tokens.binding != self.binding {
                return Err(Error::Origin);
            }
            let v = self.vault()?;
            let identity = self.identity(tokens)?;
            self.persist(&v, &identity, tokens)?;
            Ok(self.session(identity, tokens))
        }
        pub fn restore(&self) -> Result<Session, Error> {
            self.rotate(None)
        }
        fn rotate(&self, expected: Option<&Identity>) -> Result<Session, Error> {
            let v = self.vault()?;
            let data = Zeroizing::new(v.entry.get_password().map_err(|e| {
                if matches!(e, keyring::Error::NoEntry) {
                    Error::LoginRequired
                } else {
                    Error::Storage
                }
            })?);
            if *data == "rotating" {
                return Err(Error::LoginRequired);
            }
            let stored: Stored = serde_json::from_str(&data).map_err(|_| Error::Storage)?;
            if stored.issuer != self.binding
                || expected.is_some_and(|i| {
                    i.account_id != stored.account_id
                        || i.device_id != stored.device_id
                        || !same_scopes(
                            &i.scope,
                            stored.scope.as_deref().unwrap_or("profile persona memory"),
                        )
                })
            {
                return Err(Error::LoginRequired);
            }
            if stored.pending_verification.is_some() {
                if let Some(session) = self.verify_refresh_successor(&v, &stored)? {
                    return Ok(session);
                }
                // Expired/clock-shifted pending access: rotate only the saved successor.
            }
            // Persist the in-flight state before transmission. A crash or lost response
            // requires a new browser approval; replaying the predecessor is unsafe.
            v.entry
                .set_password("rotating")
                .map_err(|_| Error::Storage)?;
            #[derive(serde::Serialize)]
            struct Refresh<'a> {
                grant_type: &'a str,
                refresh_token: &'a str,
            }
            let tokens: Tokens = receive(
                self.client
                    .post(&self.config.token_endpoint)
                    .json(&Refresh {
                        grant_type: "refresh_token",
                        refresh_token: &stored.refresh,
                    }),
                200,
            )?;
            let successor = self.persist_refresh_successor(&v, &stored, &tokens)?;
            self.verify_refresh_successor(&v, &successor)?
                .ok_or(Error::LoginRequired)
        }

        pub fn forget_device(&self, identity: &Identity) -> Result<(), Error> {
            let vault = self.vault()?;
            let data = match vault.entry.get_password() {
                Ok(s) => Zeroizing::new(s),
                Err(keyring::Error::NoEntry) => return Ok(()),
                Err(_) => return Err(Error::Storage),
            };
            if *data == "rotating" {
                return Ok(());
            }
            let record: Stored = serde_json::from_str(&data).map_err(|_| Error::Storage)?;
            if record.device_id == identity.device_id
                && record.account_id == identity.account_id
                && record.issuer == self.binding
            {
                vault
                    .entry
                    .delete_credential()
                    .map_err(|_| Error::Storage)?;
            }
            Ok(())
        }
        pub fn forget_local(&self) -> Result<(), Error> {
            match self.vault()?.entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(_) => Err(Error::Storage),
            }
        }
    }
    impl Session {
        pub(super) fn ready(&mut self) -> Result<(), Error> {
            if self.access.is_empty() {
                return Err(Error::LoginRequired);
            }
            if Instant::now() >= self.expires {
                let refreshed = self.client.rotate(Some(&self.identity))?;
                self.adopt_verified_refresh(refreshed)?;
            }
            Ok(())
        }
    }
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
impl Session {
    fn ready(&mut self) -> Result<(), Error> {
        Err(Error::Storage)
    }
}

impl Session {
    /// Carry verified session-local state across credential rotation only when
    /// issuer, trust binding, owner, device and the complete permission set agree.
    fn adopt_verified_refresh(&mut self, mut refreshed: Session) -> Result<(), Error> {
        if self.client.binding != refreshed.client.binding
            || self.client.config.issuer != refreshed.client.config.issuer
            || self.identity.account_id != refreshed.identity.account_id
            || self.identity.device_id != refreshed.identity.device_id
            || !same_scopes(&self.identity.scope, &refreshed.identity.scope)
        {
            return Err(Error::LoginRequired);
        }
        refreshed.continuity = self.continuity;
        refreshed.verified_visual = self.verified_visual.take();
        refreshed.generic_discovery =
            self.generic_discovery
                .take()
                .and_then(|(discovery, token)| {
                    // Do not revive discovery that was already stale before rotation.
                    (token.as_str() == self.access.as_str())
                        .then(|| (discovery, Zeroizing::new(refreshed.access.to_string())))
                });
        refreshed.announcement_epoch = self.announcement_epoch;
        refreshed.announcement_candidates = std::mem::take(&mut self.announcement_candidates);
        // Same account, device and scopes: open operations carry over.
        refreshed.transport = self.transport.clone();
        *self = refreshed;
        Ok(())
    }
}

const MAX_AVATAR_BYTES: usize = 2 * 1024 * 1024;
const MAX_ATLAS_BYTES: usize = 8 * 1024 * 1024;
const VISUAL_STATES: [&str; 17] = [
    "idle",
    "thinking",
    "happy",
    "upset",
    "searching",
    "approval_wait",
    "listening",
    "talking",
    "memory",
    "eye_roll",
    "facepalm",
    "laughing",
    "smug",
    "surprised",
    "yawning",
    "waving",
    "arms_crossed",
];
const VISUAL_FRAME_MS: [u32; 17] = [
    155, 180, 130, 175, 190, 210, 165, 135, 170, 170, 200, 125, 190, 140, 230, 150, 200,
];
const ANIMATION_VERSION: &str = "toastram.avatar-animation-selection.v2";
const PLAYBACK_VERSION: &str = "toastram.avatar-playback.v2";
const REVIEW_SCHEMA: &str = "toastram.avatar-owner-review.v2";

#[cfg(test)]
fn unified_manifest() -> serde_json::Value {
    unified_manifest_size(144, 180)
}
fn unified_manifest_size(width: usize, height: usize) -> serde_json::Value {
    let mut frames = serde_json::Map::new();
    for (column, state) in VISUAL_STATES.iter().enumerate() {
        let cells: Vec<_> = (0..8)
            .map(|row| {
                json!({
                    "x": column * width, "y": row * height, "w": width, "h": height,
                    "ms": VISUAL_FRAME_MS[column]
                })
            })
            .collect();
        frames.insert((*state).into(), json!(cells));
    }
    json!({"states": VISUAL_STATES, "custom": [], "fallback": "idle", "frames": frames})
}

fn unified_playback() -> serde_json::Value {
    let timing: serde_json::Map<String, serde_json::Value> = VISUAL_STATES
        .iter()
        .zip(VISUAL_FRAME_MS.iter())
        .map(|(state, ms)| ((*state).into(), json!(ms)))
        .collect();
    let one_shot: Vec<_> = VISUAL_STATES
        .iter()
        .copied()
        .filter(|s| *s == "happy" || *s == "upset" || VISUAL_STATES[9..].contains(s))
        .collect();
    let loops: Vec<_> = VISUAL_STATES
        .iter()
        .copied()
        .filter(|s| !one_shot.contains(s))
        .collect();
    json!({
        "version": PLAYBACK_VERSION, "frame_count_per_state": 8, "frame_ms": timing,
        "blend_ms": 120, "one_shot": one_shot, "loop": loops,
        "interrupt": "host_priority_immediate_cut", "clock": "host_monotonic_integer_ms",
        "transition": "two_existing_atlas_frames_crossfade"
    })
}

fn unified_selection() -> serde_json::Value {
    let mut affects = vec![
        "neutral",
        "joy",
        "amusement",
        "warmth",
        "curiosity",
        "confusion",
        "annoyance",
        "sadness",
        "sarcasm",
        "excitement",
    ];
    affects.extend_from_slice(&VISUAL_STATES[9..]);
    json!({
        "version": ANIMATION_VERSION, "states": VISUAL_STATES, "fallback": "idle",
        "profiles": ["balanced", "reserved", "playful", "expressive"],
        "default_profile": "balanced",
        "host_phases": ["idle", "listening", "thinking", "searching", "memory", "approval_wait", "responding"],
        "cue": {"version": ANIMATION_VERSION, "affect": affects},
        "cue_scope": "current_response_only",
        "model_instruction": "Optionally supply one structured affect cue alongside your normal response using the advertised enum. Choose an affect consistent with your own persona and this response. Never insert the cue into visible reply text. Do not claim tool or approval states.",
        "max_cues_per_response": 1, "extra_inference_required": false
    })
}

fn visual_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VisualKind {
    Avatar,
    Sprites,
}
impl VisualKind {
    fn max_bytes(&self) -> usize {
        match self {
            Self::Avatar => MAX_AVATAR_BYTES,
            Self::Sprites => MAX_ATLAS_BYTES,
        }
    }

    fn path(&self) -> &'static str {
        match self {
            Self::Avatar => "avatar",
            Self::Sprites => "sprites",
        }
    }
}

#[derive(Clone, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisualAsset {
    pub sha256: String,
    pub mime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_size: Option<[u32; 2]>,
}
impl VisualAsset {
    fn valid(&self) -> bool {
        visual_hash(&self.sha256) && self.mime == "image/png"
    }
}

#[derive(Clone, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Visuals {
    pub revision: u64,
    pub avatar: Option<VisualAsset>,
    pub sprites: Option<VisualAsset>,
    pub manifest: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub studio_review: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portable_import: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_upload: Option<serde_json::Value>,
}

impl Visuals {
    fn hd(&self) -> bool {
        self.sprites
            .as_ref()
            .is_some_and(|a| a.quality.as_deref() == Some("hd") && a.frame_size == Some([576, 720]))
    }
    fn valid(&self, persona: uuid::Uuid) -> bool {
        let receipts = [
            self.studio_review.as_ref(),
            self.portable_import.as_ref(),
            self.owner_upload.as_ref(),
        ];
        if self.avatar.is_none() && self.sprites.is_none() && self.manifest.is_none() {
            return receipts.iter().all(|p| p.is_none());
        }
        let (Some(a), Some(s), Some(m)) = (&self.avatar, &self.sprites, &self.manifest) else {
            return false;
        };
        if self.revision == 0
            || !a.valid()
            || !s.valid()
            || a.quality.is_some()
            || a.frame_size.is_some()
            || receipts.iter().filter(|p| p.is_some()).count() != 1
        {
            return false;
        }
        let hd = self.hd();
        if !hd && (s.quality.is_some() || s.frame_size.is_some())
            || m != &unified_manifest_size(if hd { 576 } else { 144 }, if hd { 720 } else { 180 })
        {
            return false;
        }
        let p = receipts.iter().flatten().next().unwrap();
        if !p.is_object()
            || p["preview_sha256"] != a.sha256
            || p["atlas_sha256"] != s.sha256
            || p["animation_selection"] != unified_selection()
            || p["animation_playback"] != unified_playback()
        {
            return false;
        }
        if self.portable_import.is_some() {
            // Portable v1 has no persona_id: binding is the authenticated
            // requested resource, session identity, and pinned asset hashes.
            return p.as_object().is_some_and(|o| o.len() == 5)
                && p["schema"] == "toastram.avatar-portable.v1";
        }
        if p["persona_id"] != persona.to_string() {
            return false;
        }
        if self.owner_upload.is_some() {
            return p.as_object().is_some_and(|o| o.len() == 7)
                && p["schema"] == "toastram.avatar-owner-upload.v1"
                && p["package_sha256"].as_str().is_some_and(visual_hash);
        }
        p["schema"] == REVIEW_SCHEMA
            && p["report_sha256"].as_str().is_some_and(visual_hash)
            && p["policy_sha256"].as_str().is_some_and(visual_hash)
            && p["revision"].as_u64().is_some()
            && p["policy_revision"].as_u64().is_some_and(|n| n > 0)
            && p["project"].is_string()
            && p["job"].is_string()
    }
}

/// The server re-encodes look photos as JPEG of at most 1.5 MiB.
const LOOK_PHOTO_MAX: usize = 1536 * 1024;
fn valid_jpeg(bytes: &[u8]) -> bool {
    bytes.len() > 4 && bytes.starts_with(b"\xff\xd8\xff") && bytes.ends_with(b"\xff\xd9")
}
fn valid_profile_png(bytes: &[u8]) -> bool {
    bytes.len() >= 33
        && bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        && &bytes[12..16] == b"IHDR"
        && u32::from_be_bytes(bytes[8..12].try_into().unwrap()) == 13
        && (1..=512).contains(&u32::from_be_bytes(bytes[16..20].try_into().unwrap()))
        && (1..=512).contains(&u32::from_be_bytes(bytes[20..24].try_into().unwrap()))
        && bytes[24] == 8
        && bytes[25] == 6
}

#[derive(serde::Serialize, Deserialize)]
pub struct Persona {
    pub id: uuid::Uuid,
    pub name: String,
    pub profile: String,
    pub state: String,
    pub revision: u64,
    #[serde(default)]
    pub photo_revision: u64,
    #[serde(default)]
    pub photo_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// A promotional copy from the server's operator (Persona Studio device
    /// API section 25): locked, and leaving the account at `expires_at`.
    /// Absent or null for every other persona and on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotional: Option<Promotional>,
}
#[derive(serde::Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Promotional {
    pub locked: bool,
    /// UTC, ISO 8601, as the server sends it.
    pub expires_at: String,
}
#[derive(serde::Serialize, Deserialize)]
pub struct Memory {
    pub id: uuid::Uuid,
    pub body: String,
    pub weight: f64,
    pub score: f64,
}
#[derive(serde::Serialize, Deserialize)]
pub struct RetrievedMemory {
    pub id: uuid::Uuid,
    pub created_at: String,
    pub retrieval_score: f64,
    pub retrieval_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_ref: Option<String>,
}
/// Keep omitted origin fields absent, so legacy writes retain their wire format.
/// What the host knows about this turn (ToastRAM docs/MEMORY_CONTRACT.md
/// section 3). Leave out what is unknown; the server records it as reported.
#[derive(Clone, Debug, Default, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Turn {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work: Option<bool>,
    /// Who else is there besides the person and this character; empty: nobody.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub present: Option<Vec<String>>,
}
const TURN_MAX_PRESENT: usize = 8;
const TURN_MAX_NAME: usize = 80;
impl Turn {
    fn valid(&self) -> bool {
        self.present.as_ref().is_none_or(|names| {
            names.len() <= TURN_MAX_PRESENT
                && names
                    .iter()
                    .all(|n| !n.trim().is_empty() && n.trim().chars().count() <= TURN_MAX_NAME)
        })
    }
}

/// The turn a memory comes from: the `turn_id` that context v2 returned, and
/// who said it (`user`, `character` or `other`). Nothing known: the default.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemorySource<'a> {
    pub turn_id: Option<uuid::Uuid>,
    pub said_by: Option<&'a str>,
}
impl MemorySource<'_> {
    fn add_to(&self, body: &mut serde_json::Value) -> Result<(), Error> {
        if let Some(turn) = self.turn_id {
            body["turn_id"] = json!(turn);
        }
        if let Some(speaker) = self.said_by {
            if self.turn_id.is_none() || !matches!(speaker, "user" | "character" | "other") {
                return Err(Error::Protocol);
            }
            body["said_by"] = json!(speaker);
        }
        Ok(())
    }
}

fn memory_save_request(
    persona: uuid::Uuid,
    content: &str,
    weight: f64,
    origin_kind: Option<&str>,
    origin_ref: Option<&str>,
) -> serde_json::Value {
    let mut request = json!({"persona_id":persona,"content":content,"weight":weight});
    if let Some(kind) = origin_kind {
        request["origin_kind"] = json!(kind);
    }
    if let Some(reference) = origin_ref {
        request["origin_ref"] = json!(reference);
    }
    request
}

#[derive(serde::Serialize, Deserialize)]
pub struct Prepared {
    pub messages: Vec<serde_json::Value>,
    pub persona_id: Option<uuid::Uuid>,
    pub memory_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persona_revision: Option<u32>,
    // Old servers omit this; new servers return an array, including [].
    // Preserve the difference when crossing the JSON FFI boundary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retrieved_memories: Option<Vec<RetrievedMemory>>,
}

#[derive(Deserialize)]
struct RestoredMemory {
    // serde normally treats missing Option<T> as None. That would mistake an
    // invalid {} response for an explicitly empty restore queue.
    #[serde(deserialize_with = "deserialize_required_memory_id")]
    memory_id: Option<uuid::Uuid>,
}

fn deserialize_required_memory_id<'de, D>(deserializer: D) -> Result<Option<uuid::Uuid>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<uuid::Uuid>::deserialize(deserializer)
}
#[derive(Deserialize)]
struct OnePersona {
    persona: Persona,
}
#[derive(serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Actor {
    User,
    Model,
}
impl Session {
    fn api<T: DeserializeOwned>(
        &mut self,
        path: &str,
        body: Option<serde_json::Value>,
        status: u16,
    ) -> Result<T, Error> {
        self.ready()?;
        let url = format!("{}/v1/auth/{path}", self.client.issuer());
        let req = if let Some(data) = body {
            let raw = serde_json::to_vec(&data).map_err(|_| Error::Protocol)?;
            // The client-wide 20 s limit is too short for large bodies (full
            // conversation history in `prepare`, evidence uploads) on slow links.
            let timeout = upload_timeout(raw.len());
            self.client
                .client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(raw)
                .timeout(timeout)
        } else {
            self.client.client.get(url)
        };
        let result = receive(req.bearer_auth(&*self.access), status);
        if matches!(result, Err(Error::LoginRequired)) {
            zeroize::Zeroize::zeroize(&mut *self.access);
        }
        result
    }
    pub fn personas(&mut self) -> Result<Vec<Persona>, Error> {
        #[derive(Deserialize)]
        struct List {
            personas: Vec<Persona>,
        }
        Ok(self.api::<List>("personas", None, 200)?.personas)
    }
    pub fn active_persona(&mut self) -> Result<Option<Persona>, Error> {
        #[derive(Deserialize)]
        struct Active {
            persona: Option<Persona>,
        }
        Ok(self.api::<Active>("personas/active", None, 200)?.persona)
    }
    pub fn persona(&mut self, id: uuid::Uuid) -> Result<Persona, Error> {
        Ok(self
            .api::<OnePersona>(&format!("personas/{id}"), None, 200)?
            .persona)
    }
    /// Independent owner-authorized profile photo. Does not select a persona.
    pub fn persona_photo(&mut self, id: uuid::Uuid, sha256: &str) -> Result<Vec<u8>, Error> {
        self.pinned_image(
            &format!("personas/{id}/photo"),
            sha256,
            "image/png",
            2_097_152,
            valid_profile_png,
        )
    }
    /// One reference photo of a look (Persona Studio rev 4, section 14):
    /// `id` and `sha256` as listed in the `appearance` object's `photos`.
    pub fn persona_look_photo(
        &mut self,
        id: uuid::Uuid,
        photo_id: uuid::Uuid,
        sha256: &str,
    ) -> Result<Vec<u8>, Error> {
        self.pinned_image(
            &format!("personas/{id}/photos/{photo_id}"),
            sha256,
            "image/jpeg",
            LOOK_PHOTO_MAX,
            valid_jpeg,
        )
    }
    /// An image whose digest the caller already knows from metadata.
    fn pinned_image(
        &mut self,
        path: &str,
        sha256: &str,
        mime: &str,
        max: usize,
        valid: fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, Error> {
        use sha2::{Digest, Sha256};
        if !visual_hash(sha256) {
            return Err(Error::Protocol);
        }
        self.ready()?;
        let response = self
            .client
            .client
            .get(format!("{}/v1/auth/{path}", self.client.issuer()))
            .bearer_auth(&*self.access)
            .send()
            .map_err(|_| Error::Transport)?;
        match response.status().as_u16() {
            200 => (),
            401 => {
                zeroize::Zeroize::zeroize(&mut *self.access);
                return Err(Error::LoginRequired);
            }
            404 => return Err(Error::NotFound),
            status => return Err(Error::Rejected(status)),
        }
        let etag = format!("\"{sha256}\"");
        if response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some(mime)
            || response
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                != Some(etag.as_str())
            || response.content_length().is_some_and(|n| n > max as u64)
        {
            return Err(Error::Protocol);
        }
        let mut bytes = Vec::new();
        response
            .take((max + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Transport)?;
        if bytes.len() > max || format!("{:x}", Sha256::digest(&bytes)) != sha256 || !valid(&bytes)
        {
            return Err(Error::Protocol);
        }
        Ok(bytes)
    }

    /// Read-only canonical account metadata; never consult legacy adapter identity.
    pub fn visuals(&mut self, id: uuid::Uuid) -> Result<Visuals, Error> {
        self.verified_visual = None;
        #[derive(Deserialize)]
        struct Envelope {
            visuals: Visuals,
        }
        let response = self
            .api::<Envelope>(&format!("personas/{id}/visuals"), None, 200)?
            .visuals;
        if !response.valid(id) {
            return Err(Error::Protocol);
        }
        self.verified_visual = Some((id, response.clone()));
        Ok(response)
    }

    /// Fetch only the bytes pinned by the caller's previously observed metadata.
    /// Redirects are disabled by the existing AccountClient. No bearer is exposed.
    pub fn visual_asset(
        &mut self,
        id: uuid::Uuid,
        kind: VisualKind,
        sha256: &str,
        mime: &str,
    ) -> Result<Vec<u8>, Error> {
        use sha2::{Digest, Sha256};
        if !visual_hash(sha256) || mime != "image/png" {
            return Err(Error::Protocol);
        }
        self.ready()?;
        let hd = matches!(kind, VisualKind::Sprites)
            && self.verified_visual.as_ref().is_some_and(|(persona, v)| {
                *persona == id && v.hd() && v.sprites.as_ref().is_some_and(|s| s.sha256 == sha256)
            });
        let max_bytes = if hd {
            64 * 1024 * 1024
        } else {
            kind.max_bytes()
        };
        let url = format!(
            "{}/v1/auth/personas/{id}/visuals/{}",
            self.client.issuer(),
            kind.path()
        );
        let response = self
            .client
            .client
            .get(url)
            .bearer_auth(&*self.access)
            .send()
            .map_err(|_| Error::Transport)?;
        match response.status().as_u16() {
            200 => (),
            401 => {
                zeroize::Zeroize::zeroize(&mut *self.access);
                return Err(Error::LoginRequired);
            }
            404 => return Err(Error::NotFound),
            status => return Err(Error::Rejected(status)),
        }
        let etag = format!("\"{sha256}\"");
        if response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some(mime)
            || response
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                != Some(etag.as_str())
            || response
                .content_length()
                .is_some_and(|n| n > max_bytes as u64)
        {
            return Err(Error::Protocol);
        }
        let mut bytes = Vec::new();
        let capacity = response
            .content_length()
            .map_or(max_bytes, |n| n as usize)
            .min(max_bytes)
            + 1;
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Transport)?;
        response
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Transport)?;
        if bytes.is_empty()
            || bytes.len() > max_bytes
            || format!("{:x}", Sha256::digest(&bytes)) != sha256
            || !bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        {
            return Err(Error::Protocol);
        }
        if hd
            && (bytes.len() < 33
                || &bytes[12..16] != b"IHDR"
                || u32::from_be_bytes(bytes[16..20].try_into().unwrap()) != 9792
                || u32::from_be_bytes(bytes[20..24].try_into().unwrap()) != 5760
                || bytes[24] != 8
                || bytes[25] != 6)
        {
            return Err(Error::Protocol);
        }
        Ok(bytes)
    }

    fn change(
        &mut self,
        path: &str,
        data: serde_json::Value,
        status: u16,
    ) -> Result<Persona, Error> {
        Ok(self.api::<OnePersona>(path, Some(data), status)?.persona)
    }
    pub fn blank(&mut self, activate: bool) -> Result<Persona, Error> {
        self.change(
            "personas/create",
            json!({"mode":"blank","activate":activate}),
            201,
        )
    }
    pub fn generate(&mut self, model: &str, activate: bool) -> Result<Persona, Error> {
        self.change(
            "personas/create",
            json!({"mode":"generate","model":model,"activate":activate}),
            201,
        )
    }
    pub fn activate(&mut self, id: uuid::Uuid) -> Result<Persona, Error> {
        self.change("personas/activate", json!({"persona_id":id}), 200)
    }
    pub fn update(
        &mut self,
        id: uuid::Uuid,
        name: &str,
        profile: &str,
        revision: u64,
        actor: Actor,
    ) -> Result<Persona, Error> {
        self.change("personas/update",json!({"persona_id":id,"name":name,"profile":profile,"expected_revision":revision,"actor":actor}),200)
    }
    pub fn delete_persona(
        &mut self,
        id: uuid::Uuid,
        revision: u64,
        confirmation: &str,
    ) -> Result<bool, Error> {
        if confirmation != "DELETE" {
            return Err(Error::Protocol);
        }
        self.deleted(
            "personas/delete",
            json!({"persona_id":id,"expected_revision":revision,"confirm":confirmation}),
        )
    }
    fn deleted(&mut self, path: &str, data: serde_json::Value) -> Result<bool, Error> {
        #[derive(Deserialize)]
        struct Deleted {
            deleted: bool,
        }
        Ok(self.api::<Deleted>(path, Some(data), 200)?.deleted)
    }
    pub fn save_memory(
        &mut self,
        persona: uuid::Uuid,
        content: &str,
        weight: f64,
    ) -> Result<uuid::Uuid, Error> {
        self.save_memory_with_origin(persona, content, weight, None, None)
    }
    pub fn save_memory_with_origin(
        &mut self,
        persona: uuid::Uuid,
        content: &str,
        weight: f64,
        origin_kind: Option<&str>,
        origin_ref: Option<&str>,
    ) -> Result<uuid::Uuid, Error> {
        self.save_memory_from(
            persona,
            content,
            weight,
            origin_kind,
            origin_ref,
            MemorySource::default(),
        )
    }
    /// `source`: send only to a server whose capabilities list
    /// `memory_sources`. A turn the server no longer knows does not fail the
    /// save; the memory's source is then unknown (see `memory_sources`).
    pub fn save_memory_from(
        &mut self,
        persona: uuid::Uuid,
        content: &str,
        weight: f64,
        origin_kind: Option<&str>,
        origin_ref: Option<&str>,
        source: MemorySource<'_>,
    ) -> Result<uuid::Uuid, Error> {
        #[derive(Deserialize)]
        struct Saved {
            saved: bool,
            memory_id: uuid::Uuid,
        }
        let mut body = memory_save_request(persona, content, weight, origin_kind, origin_ref);
        source.add_to(&mut body)?;
        let saved: Saved = self.api("memories/save", Some(body), 201)?;
        if !saved.saved {
            return Err(Error::Protocol);
        }
        Ok(saved.memory_id)
    }
    /// Where memories came from, by memory id: `known`, `shareable` and the
    /// `source` record. An id that is not an ordinary memory of this persona
    /// is left out. Needs a server whose capabilities list `memory_sources`.
    pub fn memory_sources(
        &mut self,
        persona: uuid::Uuid,
        memories: &[uuid::Uuid],
    ) -> Result<serde_json::Value, Error> {
        if !(1..=MEMORY_SOURCES_MAX).contains(&memories.len()) {
            return Err(Error::Protocol);
        }
        let raw = serde_json::to_vec(&json!({"persona_id": persona, "memory_ids": memories}))
            .map_err(|_| Error::Protocol)?;
        self.post_parsed(
            "memories/sources",
            raw,
            MEMORY_SOURCES_RESPONSE_MAX,
            memory_sources_result,
        )
    }
    pub fn search(
        &mut self,
        persona: uuid::Uuid,
        query: &str,
        limit: u8,
    ) -> Result<Vec<Memory>, Error> {
        #[derive(Deserialize)]
        struct Rows {
            memories: Vec<Memory>,
            count: usize,
        }
        let rows: Rows = self.api(
            "memories/search",
            Some(json!({"persona_id":persona,"query":query,"limit":limit})),
            200,
        )?;
        if rows.count != rows.memories.len() {
            return Err(Error::Protocol);
        }
        Ok(rows.memories)
    }
    pub fn delete_memory(
        &mut self,
        persona: uuid::Uuid,
        memory: uuid::Uuid,
    ) -> Result<bool, Error> {
        self.deleted(
            "memories/delete",
            json!({"persona_id":persona,"memory_id":memory}),
        )
    }
    pub fn restore_last_memory(
        &mut self,
        persona: uuid::Uuid,
    ) -> Result<Option<uuid::Uuid>, Error> {
        let result: RestoredMemory = self.api(
            "memories/restore-last",
            Some(json!({"persona_id":persona})),
            200,
        )?;
        Ok(result.memory_id)
    }

    pub fn store_evidence(
        &mut self,
        persona: uuid::Uuid,
        answer: uuid::Uuid,
        revision: u32,
        evidence: &serde_json::Value,
    ) -> Result<serde_json::Value, Error> {
        self.api("evidence/store", Some(json!({"persona_id": persona, "answer_id": answer, "revision": revision, "evidence": evidence})), 200)
    }
    pub fn load_evidence(
        &mut self,
        persona: uuid::Uuid,
        answer: uuid::Uuid,
        revision: u32,
    ) -> Result<serde_json::Value, Error> {
        self.api(
            "evidence/load",
            Some(json!({"persona_id": persona, "answer_id": answer, "revision": revision})),
            200,
        )
    }
    pub fn prepare(
        &mut self,
        persona: Option<uuid::Uuid>,
        messages: &[serde_json::Value],
        query: &str,
        limit: u8,
    ) -> Result<Prepared, Error> {
        self.prepare_with_retrieval_mode(persona, messages, query, limit, None)
    }
    /// Persona Studio (ToastRAM docs/PERSONA_STUDIO.md): the published
    /// sectioned persona, read-only. `studio:false` for a simple persona.
    /// A server without Persona Studio answers NotFound.
    pub fn persona_studio(&mut self, id: uuid::Uuid) -> Result<serde_json::Value, Error> {
        let value: serde_json::Value = self.api(&format!("personas/{id}/studio"), None, 200)?;
        persona_studio_shape(&value, id, &["studio", "profile_revision"])?;
        Ok(value)
    }
    /// Persona Studio selective context: the always-sent core plus the
    /// sections and examples relevant to `query`, within `budget_tokens`.
    /// For a simple persona the core is its whole text and nothing else.
    /// A server without Persona Studio answers NotFound; keep `{[persona]}`.
    pub fn persona_context(
        &mut self,
        id: uuid::Uuid,
        query: &str,
        budget_tokens: Option<u32>,
        examples: Option<u8>,
    ) -> Result<serde_json::Value, Error> {
        if query.chars().count() > PERSONA_CONTEXT_MAX_QUERY
            || budget_tokens.is_some_and(|b| b > PERSONA_CONTEXT_MAX_BUDGET)
            || examples.is_some_and(|e| e > PERSONA_CONTEXT_MAX_EXAMPLES)
        {
            return Err(Error::Protocol);
        }
        let mut body = json!({ "query": query });
        if let Some(budget) = budget_tokens {
            body["budget_tokens"] = json!(budget);
        }
        if let Some(count) = examples {
            body["examples"] = json!(count);
        }
        let value: serde_json::Value =
            self.api(&format!("personas/{id}/context"), Some(body), 200)?;
        persona_studio_shape(
            &value,
            id,
            &[
                "studio", "core", "sections", "examples", "omitted", "semantic",
            ],
        )?;
        if !value["core"].is_string()
            || !value["sections"].is_array()
            || !value["examples"].is_array()
            || !value["omitted"].is_array()
        {
            return Err(Error::Protocol);
        }
        Ok(value)
    }
    /// Persona Studio rev 4 (ToastRAM docs/PERSONA_STUDIO_V4_API.md section 1).
    /// NotFound or Rejected(503) means a legacy server: context v1 only.
    pub fn persona_capabilities(&mut self) -> Result<serde_json::Value, Error> {
        let value: serde_json::Value = self.api("personas/capabilities", None, 200)?;
        if !value["persona_context_versions"]
            .as_array()
            .is_some_and(|v| v.iter().all(serde_json::Value::is_u64))
        {
            return Err(Error::Protocol);
        }
        Ok(value)
    }
    /// Context v2 (section 2): the base for the system prompt plus the
    /// knowledge relevant to `query`. Send only to a server that lists 2.
    /// `with_personas` (section 17), `work` (section 19) and `turn` (the answer
    /// then has a `turn_id` for `MemorySource`, or null) are sent only when
    /// given: an older server refuses them (capabilities `context_fields`).
    pub fn persona_context_v2(
        &mut self,
        id: uuid::Uuid,
        query: &str,
        knowledge_budget_tokens: Option<u32>,
        with_personas: &[uuid::Uuid],
        work: Option<&str>,
        turn: Option<&Turn>,
    ) -> Result<serde_json::Value, Error> {
        if query.chars().count() > PERSONA_CONTEXT_MAX_QUERY
            || knowledge_budget_tokens.is_some_and(|b| b > PERSONA_CONTEXT_MAX_BUDGET)
            || with_personas.len() > PERSONA_CONTEXT_MAX_PRESENT
            || work.is_some_and(|w| !work_request(w))
            || turn.is_some_and(|t| !t.valid())
        {
            return Err(Error::Protocol);
        }
        let mut body = json!({"version": 2, "query": query});
        if !with_personas.is_empty() {
            body["with_personas"] = json!(with_personas);
        }
        if let Some(work) = work {
            body["work"] = json!(work);
        }
        if let Some(turn) = turn {
            body["turn"] = json!(turn);
        }
        if let Some(budget) = knowledge_budget_tokens {
            body["knowledge_budget_tokens"] = json!(budget);
        }
        let value: serde_json::Value =
            self.api(&format!("personas/{id}/context"), Some(body), 200)?;
        persona_runtime_shape(&value, id, &["base", "knowledge", "revisions", "character"])?;
        if value["version"] != json!(2)
            || !value["base"]["text"].is_string()
            || !value["knowledge"].is_array()
            || !value["revisions"].is_object()
            || (turn.is_some()
                && !value["turn_id"].is_null()
                && !value["turn_id"]
                    .as_str()
                    .is_some_and(|t| uuid::Uuid::parse_str(t).is_ok()))
            || (work.is_some() && !value["work"].is_null() && !value["work"]["text"].is_string())
        {
            return Err(Error::Protocol);
        }
        Ok(value)
    }
    /// The persona card (section 7).
    pub fn persona_card(&mut self, id: uuid::Uuid) -> Result<serde_json::Value, Error> {
        let value: serde_json::Value = self.api(&format!("personas/{id}/card"), None, 200)?;
        persona_runtime_shape(&value, id, &["name", "revisions"])?;
        Ok(value)
    }
    /// Explicit lookup in the character sheet (section 24): also finds the
    /// sections the owner keeps "on request". Read-only. Send only to a
    /// server whose capabilities list `lookup`.
    pub fn persona_lookup(
        &mut self,
        id: uuid::Uuid,
        query: &str,
        knowledge_budget_tokens: Option<u32>,
    ) -> Result<serde_json::Value, Error> {
        let body = lookup_body(query, knowledge_budget_tokens)?;
        let value: serde_json::Value =
            self.api(&format!("personas/{id}/lookup"), Some(body), 200)?;
        persona_runtime_shape(&value, id, &["character", "knowledge", "omitted"])?;
        if !value["knowledge"].is_array() || !value["omitted"].is_array() {
            return Err(Error::Protocol);
        }
        Ok(value)
    }
    /// The offline cache (section 8). With `if_cache_key`, an unchanged
    /// persona answers `{"unchanged": true, "cache_key": ...}`.
    pub fn persona_offline(
        &mut self,
        id: uuid::Uuid,
        if_cache_key: Option<&str>,
    ) -> Result<serde_json::Value, Error> {
        if if_cache_key.is_some_and(|k| !cache_key(k)) {
            return Err(Error::Protocol);
        }
        self.ready()?;
        let url = format!("{}/v1/auth/personas/{id}/offline", self.client.issuer());
        let mut request = self.client.client.get(url).bearer_auth(&*self.access);
        if let Some(key) = if_cache_key {
            request = request.header(reqwest::header::IF_NONE_MATCH, format!("\"{key}\""));
        }
        let response = request.send().map_err(|_| Error::Transport)?;
        let status = response.status().as_u16();
        let mut bytes = Zeroizing::new(Vec::new());
        response
            .take((PERSONA_OFFLINE_MAX + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Transport)?;
        if bytes.len() > PERSONA_OFFLINE_MAX {
            return Err(Error::Protocol);
        }
        if status == 304 {
            return match if_cache_key {
                Some(key) => Ok(json!({"unchanged": true, "cache_key": key})),
                None => Err(Error::Protocol),
            };
        }
        if status != 200 {
            let error = failure_error(status, &bytes);
            if error == Error::LoginRequired {
                zeroize::Zeroize::zeroize(&mut *self.access);
            }
            return Err(error);
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::Protocol)?;
        persona_runtime_shape(&value, id, &["cache", "cache_key"])?;
        if !value["cache_key"].as_str().is_some_and(cache_key)
            || !matches!(value["cache"].as_str(), Some("allowed" | "off"))
            || (value["cache"] == "allowed"
                && (!value["base"]["text"].is_string() || !value["categories"].is_array()))
        {
            return Err(Error::Protocol);
        }
        Ok(value)
    }
    /// Report this device's model and context window (section 6). Write.
    pub fn report_context_window(
        &mut self,
        model: &str,
        context_window: u32,
        tokenizer: Option<&str>,
    ) -> Result<serde_json::Value, Error> {
        let model_chars = model.trim().chars().count();
        if !(1..=200).contains(&model_chars)
            || !(1024..=2_000_000).contains(&context_window)
            || tokenizer.is_some_and(|t| {
                !t.bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    || t.len() > 40
                    || !t.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
                    })
            })
        {
            return Err(Error::Protocol);
        }
        let mut body = json!({"model": model, "context_window": context_window});
        if let Some(name) = tokenizer {
            body["tokenizer"] = json!(name);
        }
        let value: serde_json::Value = self.api("runtime/context-window", Some(body), 200)?;
        if value["stored"] != json!(true) || !value["window"].is_u64() {
            return Err(Error::Protocol);
        }
        Ok(value)
    }
    /// One persona write whose refusal (409) is an outcome: `parse` tells them apart.
    fn persona_write(
        &mut self,
        id: uuid::Uuid,
        route: &str,
        raw: Vec<u8>,
        response_max: usize,
        parse: fn(u16, &[u8]) -> Result<serde_json::Value, Error>,
    ) -> Result<serde_json::Value, Error> {
        self.post_parsed(&format!("personas/{id}/{route}"), raw, response_max, parse)
    }
    fn post_parsed(
        &mut self,
        path: &str,
        raw: Vec<u8>,
        response_max: usize,
        parse: fn(u16, &[u8]) -> Result<serde_json::Value, Error>,
    ) -> Result<serde_json::Value, Error> {
        self.ready()?;
        let url = format!("{}/v1/auth/{path}", self.client.issuer());
        let response = self
            .client
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(raw)
            .bearer_auth(&*self.access)
            .send()
            .map_err(|_| Error::Transport)?;
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        response
            .take((response_max + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Transport)?;
        if bytes.len() > response_max {
            return Err(Error::Protocol);
        }
        let result = parse(status, &bytes);
        if matches!(result, Err(Error::LoginRequired)) {
            zeroize::Zeroize::zeroize(&mut *self.access);
        }
        result
    }
    /// Private and adult memories (ToastRAM docs/MEMORY_CONTRACT.md section
    /// 2). Needs the `memory.private` scope and a server whose capabilities
    /// list `private_memories`. A refusal (409) is a normal outcome: never
    /// save the text as an ordinary memory instead.
    pub fn private_memory(
        &mut self,
        id: uuid::Uuid,
        request: &PrivateMemory<'_>,
    ) -> Result<serde_json::Value, Error> {
        let (route, raw) = private_memory_body(id, request)?;
        self.post_parsed(
            &format!("memories/private/{route}"),
            raw,
            PRIVATE_MEMORY_RESPONSE_MAX,
            private_memory_result,
        )
    }
    /// Propose a change to the character's sheet (section 13). Write; the
    /// server stores it pending for the owner. A refusal (409
    /// `proposal_refused`) is a normal outcome, not an error.
    pub fn persona_propose(
        &mut self,
        id: uuid::Uuid,
        proposal: &Proposal<'_>,
    ) -> Result<serde_json::Value, Error> {
        let raw = proposal_body(proposal)?;
        self.persona_write(id, "proposals", raw, PROPOSAL_RESPONSE_MAX, proposal_result)
    }
    /// Switch the character's look from the device answering this turn
    /// (section 15): the persona's choice (`look_id`, autonomous mode) or
    /// this device's local time (`local_time`, scheduled mode), exactly one.
    /// Write. A refusal (409 `look_refused`) is a normal outcome.
    pub fn persona_switch_look(
        &mut self,
        id: uuid::Uuid,
        look_id: Option<uuid::Uuid>,
        local_time: Option<&str>,
    ) -> Result<serde_json::Value, Error> {
        let raw = switch_look_body(look_id, local_time)?;
        self.persona_write(
            id,
            "appearance",
            raw,
            SWITCH_LOOK_RESPONSE_MAX,
            switch_look_result,
        )
    }
    /// The character reports one existing step of its goal as done (section
    /// 22), when the owner allowed that. Write. `expected_revision` is the
    /// goal's revision the character read. A refusal (409
    /// `goal_step_refused`) is a normal outcome and carries the goal as it is.
    pub fn persona_report_step(
        &mut self,
        id: uuid::Uuid,
        goal_id: uuid::Uuid,
        step_id: uuid::Uuid,
        expected_revision: u32,
        operation_id: uuid::Uuid,
    ) -> Result<serde_json::Value, Error> {
        let raw = report_step_body(goal_id, step_id, expected_revision, operation_id)?;
        self.persona_write(
            id,
            "goal-steps",
            raw,
            REPORT_STEP_RESPONSE_MAX,
            report_step_result,
        )
    }
    pub fn prepare_with_retrieval_mode(
        &mut self,
        persona: Option<uuid::Uuid>,
        messages: &[serde_json::Value],
        query: &str,
        limit: u8,
        retrieval_mode: Option<&str>,
    ) -> Result<Prepared, Error> {
        let mut request = json!({
            "persona_id": persona, "messages": messages,
            "memory_query": query, "memory_limit": limit,
        });
        if let Some(mode) = retrieval_mode {
            request["retrieval_mode"] = json!(mode);
        }
        self.api("prepare", Some(request), 200)
    }
    pub fn revoke(&mut self) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct Revoked {
            revoked: bool,
        }
        let revoked: Revoked = self.api(
            "revoke",
            Some(json!({"device_id":self.identity.device_id})),
            200,
        )?;
        if !revoked.revoked {
            return Err(Error::Protocol);
        }
        zeroize::Zeroize::zeroize(&mut *self.access);
        Ok(())
    }
}

impl Session {
    /// Services the account server publishes for this device (ToastRAM
    /// relay contract decision 10), already checked. Only those the
    /// device's scopes allow are listed.
    pub fn endpoints(&mut self) -> Result<Vec<crate::relay::Endpoint>, Error> {
        let value: serde_json::Value = self.api("endpoints", None, 200)?;
        crate::relay::endpoints_from(value)
    }
    /// Exchange the account token for a short relay token for one
    /// published relay (decision 13). Needs the `inference` scope.
    pub(crate) fn relay_token(&mut self, origin: &str) -> Result<crate::relay::RelayToken, Error> {
        let value: serde_json::Value =
            self.api("endpoints/token", Some(json!({"origin": origin})), 200)?;
        crate::relay::token_from(value)
    }
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn me(&mut self) -> Result<Identity, Error> {
        let found: Identity = self.api("me", None, 200)?;
        if found.account_id != self.identity.account_id
            || found.device_id != self.identity.device_id
        {
            zeroize::Zeroize::zeroize(&mut *self.access);
            return Err(Error::LoginRequired);
        }
        Ok(found)
    }
}

const PERSONA_CONTEXT_MAX_QUERY: usize = 4000;
const PERSONA_CONTEXT_MAX_BUDGET: u32 = 8000;
const PERSONA_CONTEXT_MAX_EXAMPLES: u8 = 12;
const PERSONA_CONTEXT_MAX_PRESENT: usize = 8;
const PERSONA_CONTEXT_MAX_WORK: usize = 60;

/// A `work` request: a category, a profile id, "default" or "auto".
fn work_request(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= PERSONA_CONTEXT_MAX_WORK
}

/// Minimal response check: an object for the requested persona, with the
/// named keys and a boolean `studio`. Content is passed through unchanged.
fn persona_studio_shape(
    value: &serde_json::Value,
    id: uuid::Uuid,
    keys: &[&str],
) -> Result<(), Error> {
    let map = value.as_object().ok_or(Error::Protocol)?;
    if map.get("persona_id").and_then(serde_json::Value::as_str) != Some(id.to_string().as_str())
        || !map.get("studio").is_some_and(serde_json::Value::is_boolean)
        || !keys.iter().all(|k| map.contains_key(*k))
    {
        return Err(Error::Protocol);
    }
    Ok(())
}

const PERSONA_OFFLINE_MAX: usize = 4 * 1024 * 1024;

const PROPOSAL_RESPONSE_MAX: usize = 16 * 1024;
// A full checklist in any script; the server accepts as much.
const PROPOSAL_BODY_MAX: usize = 16 * 1024;
const REPORT_STEP_RESPONSE_MAX: usize = 64 * 1024;

/// One step of a suggested checklist: an existing one by its id, or a new one.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalStep {
    pub step_id: Option<uuid::Uuid>,
    pub text: String,
}

/// A proposal from chat (ToastRAM docs/PERSONA_STUDIO_V4_API.md sections 13 and 22).
pub struct Proposal<'a> {
    /// Kind `steps` only: a goal's whole suggested checklist, in order.
    pub steps: Option<&'a [ProposalStep]>,
    /// Kind `steps` only: the goal's revision the checklist was made from.
    pub expected_revision: Option<u32>,
    pub kind: &'a str,
    pub category: Option<&'a str>,
    pub group: Option<&'a str>,
    pub value: Option<&'a str>,
    pub item_id: Option<uuid::Uuid>,
    pub note: Option<&'a str>,
    pub operation_id: uuid::Uuid,
}

/// Request bounds per kind; the server makes every other decision.
fn proposal_body(p: &Proposal<'_>) -> Result<Vec<u8>, Error> {
    let text = |t: Option<&str>, max: usize| {
        t.is_some_and(|t| (1..=max).contains(&t.trim().chars().count()))
    };
    let fits = match p.kind {
        "add" => {
            text(p.category, 100) && text(p.group, 60) && text(p.value, 500) && p.item_id.is_none()
        }
        "edit" => p.item_id.is_some() && text(p.value, 500),
        "remove" => p.item_id.is_some() && p.value.is_none(),
        "steps" => {
            p.item_id.is_some()
                && p.value.is_none()
                && p.expected_revision.is_some_and(|r| r > 0)
                && p.steps.is_some_and(|s| {
                    (1..=12).contains(&s.len()) && s.iter().all(|s| text(Some(&s.text), 120))
                })
        }
        _ => false,
    } && (p.kind == "steps") == (p.steps.is_some() || p.expected_revision.is_some());
    if !fits || p.operation_id.is_nil() || p.note.is_some_and(|n| n.chars().count() > 300) {
        return Err(Error::Protocol);
    }
    let mut body = json!({"kind": p.kind, "operation_id": p.operation_id.to_string()});
    for (key, field) in [
        ("category", p.category),
        ("group", p.group),
        ("value", p.value),
        ("note", p.note),
    ] {
        if let Some(text) = field {
            body[key] = json!(text);
        }
    }
    if let Some(item) = p.item_id {
        body["item_id"] = json!(item.to_string());
    }
    if let (Some(steps), Some(revision)) = (p.steps, p.expected_revision) {
        body["expected_revision"] = json!(revision);
        body["steps"] = steps
            .iter()
            .map(|s| match s.step_id {
                Some(id) => json!({"step_id": id.to_string(), "text": s.text}),
                None => json!({"text": s.text}),
            })
            .collect();
    }
    let raw = serde_json::to_vec(&body).map_err(|_| Error::Protocol)?;
    if raw.len() > PROPOSAL_BODY_MAX {
        return Err(Error::Protocol);
    }
    Ok(raw)
}

fn short_identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// One request about private and adult memories.
pub enum PrivateMemory<'a> {
    Save {
        kind: &'a str,
        content: &'a str,
        origin_kind: Option<&'a str>,
        source: MemorySource<'a>,
    },
    /// `private_chat` states that only the person and this character are in
    /// the chat; anything but true is refused before any request.
    Recall {
        query: &'a str,
        private_chat: bool,
        limit: Option<u8>,
        /// Tells the server which turn was given these memories.
        turn_id: Option<uuid::Uuid>,
    },
    List {
        limit: Option<u8>,
        before: Option<uuid::Uuid>,
    },
    Delete {
        memory_id: uuid::Uuid,
    },
    SetAside {
        memory_id: uuid::Uuid,
        kind: &'a str,
    },
    MarkChat {
        conversation_id: uuid::Uuid,
        mark: &'a str,
    },
}

const MEMORY_SOURCES_MAX: usize = 100;
const MEMORY_SOURCES_RESPONSE_MAX: usize = 2 * 1024 * 1024;

fn memory_sources_result(status: u16, bytes: &[u8]) -> Result<serde_json::Value, Error> {
    if status != 200 {
        return Err(failure_error(status, bytes));
    }
    let mut value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| Error::Protocol)?;
    let valid = value["sources"].as_object().is_some_and(|rows| {
        rows.iter().all(|(id, r)| {
            uuid::Uuid::parse_str(id).is_ok()
                && r["known"].as_bool() == Some(r["source"].is_object())
                && r["shareable"].is_boolean()
        })
    });
    if !valid {
        return Err(Error::Protocol);
    }
    Ok(value["sources"].take())
}

const PRIVATE_MEMORY_MAX_TEXT: usize = 4000;
// 50 memories of 16384 characters, as the largest set-aside ones can be.
const PRIVATE_MEMORY_RESPONSE_MAX: usize = 8 * 1024 * 1024;

fn private_memory_body(
    id: uuid::Uuid,
    request: &PrivateMemory<'_>,
) -> Result<(&'static str, Vec<u8>), Error> {
    let kind_ok = |kind: &str| matches!(kind, "private" | "adult");
    let (route, valid, mut body) = match request {
        PrivateMemory::Save {
            kind,
            content,
            origin_kind,
            source,
        } => {
            let mut body = json!({"kind": kind, "content": content});
            source.add_to(&mut body)?;
            if let Some(origin) = origin_kind {
                body["origin_kind"] = json!(origin);
            }
            let valid = kind_ok(kind)
                && !content.trim().is_empty()
                && content.trim().chars().count() <= PRIVATE_MEMORY_MAX_TEXT
                && origin_kind.is_none_or(|o| matches!(o, "user_saved" | "assistant_saved"));
            ("save", valid, body)
        }
        PrivateMemory::Recall {
            query,
            private_chat,
            limit,
            turn_id,
        } => {
            let mut body = json!({"query": query, "private_chat": true});
            if let Some(turn) = turn_id {
                body["turn_id"] = json!(turn);
            }
            if let Some(limit) = limit {
                body["limit"] = json!(limit);
            }
            let valid = *private_chat
                && query.chars().count() <= PERSONA_CONTEXT_MAX_QUERY
                && limit.is_none_or(|l| (1..=10).contains(&l));
            ("recall", valid, body)
        }
        PrivateMemory::List { limit, before } => {
            let mut body = json!({});
            if let Some(limit) = limit {
                body["limit"] = json!(limit);
            }
            if let Some(before) = before {
                body["before"] = json!(before);
            }
            ("list", limit.is_none_or(|l| (1..=50).contains(&l)), body)
        }
        PrivateMemory::Delete { memory_id } => ("delete", true, json!({"memory_id": memory_id})),
        PrivateMemory::SetAside { memory_id, kind } => (
            "set-aside",
            kind_ok(kind),
            json!({"memory_id": memory_id, "kind": kind}),
        ),
        PrivateMemory::MarkChat {
            conversation_id,
            mark,
        } => (
            "mark-chat",
            matches!(*mark, "ordinary" | "private" | "adult"),
            json!({"conversation_id": conversation_id, "mark": mark}),
        ),
    };
    if !valid {
        return Err(Error::Protocol);
    }
    body["persona_id"] = json!(id);
    Ok((
        route,
        serde_json::to_vec(&body).map_err(|_| Error::Protocol)?,
    ))
}

fn private_memory_result(status: u16, bytes: &[u8]) -> Result<serde_json::Value, Error> {
    match status {
        200 | 201 => {
            let value: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| Error::Protocol)?;
            let is_id = |v: &serde_json::Value| {
                v.as_str().is_some_and(|i| uuid::Uuid::parse_str(i).is_ok())
            };
            let known = is_id(&value["memory_id"])
                || value["deleted"] == json!(true)
                || value["mark"].is_string()
                || value["memories"].as_array().is_some_and(|rows| {
                    rows.iter()
                        .all(|m| is_id(&m["id"]) && m["kind"].is_string() && m["body"].is_string())
                });
            if !known {
                return Err(Error::Protocol);
            }
            let mut value = value;
            value["outcome"] = json!("ok");
            Ok(value)
        }
        409 => {
            let value: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
            match value["error"].as_str() {
                Some(
                    reason @ ("adult_unavailable"
                    | "about_minor"
                    | "private_memory_limit"
                    | "conversation_not_found"),
                ) => Ok(json!({"outcome": "refused", "reason": reason})),
                _ => Err(failure_error(status, bytes)),
            }
        }
        _ => Err(failure_error(status, bytes)),
    }
}

/// 201/200 stored (or repeat), 409 `proposal_refused` refused; anything
/// else is the usual failure mapping.
fn proposal_result(status: u16, bytes: &[u8]) -> Result<serde_json::Value, Error> {
    match status {
        200 | 201 => {
            let value: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| Error::Protocol)?;
            let proposal = &value["proposal"];
            if value["created"] != json!(status == 201)
                || !proposal["proposal_id"]
                    .as_str()
                    .is_some_and(|i| uuid::Uuid::parse_str(i).is_ok())
                || !matches!(
                    proposal["kind"].as_str(),
                    Some("add" | "edit" | "remove" | "steps")
                )
                || !proposal["status"].is_string()
            {
                return Err(Error::Protocol);
            }
            Ok(json!({"outcome": "stored", "created": status == 201, "proposal": proposal}))
        }
        409 => {
            let value: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
            match (value["error"].as_str(), value["reason"].as_str()) {
                (Some("proposal_refused"), Some(reason)) if short_identifier(reason) => {
                    Ok(json!({"outcome": "refused", "reason": reason}))
                }
                _ => Err(failure_error(status, bytes)),
            }
        }
        _ => Err(failure_error(status, bytes)),
    }
}

// The look object carries up to five looks' lines when autonomous.
const SWITCH_LOOK_RESPONSE_MAX: usize = 64 * 1024;

/// Exactly one of the persona's choice or the device's local time (ISO 8601
/// with a UTC offset; the server checks the clock).
fn report_step_body(
    goal_id: uuid::Uuid,
    step_id: uuid::Uuid,
    expected_revision: u32,
    operation_id: uuid::Uuid,
) -> Result<Vec<u8>, Error> {
    if goal_id.is_nil() || step_id.is_nil() || operation_id.is_nil() || expected_revision == 0 {
        return Err(Error::Protocol);
    }
    serde_json::to_vec(&json!({
        "goal_id": goal_id.to_string(), "step_id": step_id.to_string(),
        "expected_revision": expected_revision, "operation_id": operation_id.to_string(),
    }))
    .map_err(|_| Error::Protocol)
}

fn report_step_result(status: u16, bytes: &[u8]) -> Result<serde_json::Value, Error> {
    let is_goal = |goal: &serde_json::Value| {
        goal["id"]
            .as_str()
            .is_some_and(|i| uuid::Uuid::parse_str(i).is_ok())
            && goal["revision"].is_u64()
            && goal["steps"].is_array()
    };
    match status {
        200 => {
            let value: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| Error::Protocol)?;
            let outcome = value["outcome"].as_str();
            if !matches!(outcome, Some("completed" | "unchanged")) || !is_goal(&value["goal"]) {
                return Err(Error::Protocol);
            }
            Ok(json!({"outcome": outcome, "goal": value["goal"]}))
        }
        409 => {
            let value: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
            let goal = &value["goal"];
            match (value["error"].as_str(), value["reason"].as_str()) {
                (Some("goal_step_refused"), Some(reason))
                    if short_identifier(reason) && (goal.is_null() || is_goal(goal)) =>
                {
                    Ok(json!({"outcome": "refused", "reason": reason, "goal": goal}))
                }
                _ => Err(failure_error(status, bytes)),
            }
        }
        _ => Err(failure_error(status, bytes)),
    }
}

fn switch_look_body(
    look_id: Option<uuid::Uuid>,
    local_time: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let body = match (look_id, local_time) {
        (Some(look), None) if !look.is_nil() => json!({"look_id": look.to_string()}),
        (None, Some(time))
            if (16..=40).contains(&time.len()) && time.bytes().all(|b| b.is_ascii_graphic()) =>
        {
            json!({"local_time": time})
        }
        _ => return Err(Error::Protocol),
    };
    serde_json::to_vec(&body).map_err(|_| Error::Protocol)
}

/// 200 switched/unchanged with the look object (or null), 409 `look_refused`
/// refused; anything else is the usual failure mapping.
fn switch_look_result(status: u16, bytes: &[u8]) -> Result<serde_json::Value, Error> {
    match status {
        200 => {
            let value: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| Error::Protocol)?;
            let outcome = value["outcome"].as_str();
            let look = &value["appearance"];
            if !matches!(outcome, Some("switched" | "unchanged"))
                || !(look.is_null()
                    || look["look_id"]
                        .as_str()
                        .is_some_and(|i| uuid::Uuid::parse_str(i).is_ok()))
            {
                return Err(Error::Protocol);
            }
            Ok(json!({"outcome": outcome, "appearance": look}))
        }
        409 => {
            let value: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
            match (value["error"].as_str(), value["reason"].as_str()) {
                (Some("look_refused"), Some(reason)) if short_identifier(reason) => {
                    Ok(json!({"outcome": "refused", "reason": reason}))
                }
                _ => Err(failure_error(status, bytes)),
            }
        }
        _ => Err(failure_error(status, bytes)),
    }
}

/// `profile.sheet.base.cache_policy`: four decimal revisions.
fn cache_key(key: &str) -> bool {
    let parts: Vec<&str> = key.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 18 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Rev 4 runtime responses: an object for the requested persona with the
/// named keys. Content is passed through unchanged.
fn lookup_body(query: &str, budget: Option<u32>) -> Result<serde_json::Value, Error> {
    if query.trim().is_empty()
        || query.chars().count() > PERSONA_CONTEXT_MAX_QUERY
        || budget.is_some_and(|b| b > PERSONA_CONTEXT_MAX_BUDGET)
    {
        return Err(Error::Protocol);
    }
    let mut body = json!({ "query": query });
    if let Some(budget) = budget {
        body["knowledge_budget_tokens"] = json!(budget);
    }
    Ok(body)
}
fn persona_runtime_shape(
    value: &serde_json::Value,
    id: uuid::Uuid,
    keys: &[&str],
) -> Result<(), Error> {
    let map = value.as_object().ok_or(Error::Protocol)?;
    if map.get("persona_id").and_then(serde_json::Value::as_str) != Some(id.to_string().as_str())
        || !keys.iter().all(|k| map.contains_key(*k))
    {
        return Err(Error::Protocol);
    }
    Ok(())
}

const CONVERSATION_MAX: usize = 9 * 1024 * 1024;

/// 20 s base plus 1 s per 64 KiB of request body, capped at 2 minutes.
fn upload_timeout(bytes: usize) -> Duration {
    Duration::from_secs((20 + (bytes / (64 * 1024)) as u64).min(120))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationOp {
    List,
    Get,
    Messages,
    ActivePath,
    Changes,
    Selection,
    Storage,
    GenerationStatus,
    GenerationDraft,
    ToolRecord,
    Create,
    Append,
    Rename,
    Transition,
    Purge,
    Select,
    SelectPath,
    GenerationStart,
    GenerationHeartbeat,
    GenerationCheckpoint,
    GenerationComplete,
    GenerationHandover,
    GenerationRelease,
    ToolClaim,
    ToolConfirm,
    ToolReview,
    OfflineImport,
    GenericCapabilities,
    PayloadAppend,
    PayloadComplete,
    PayloadMessages,
    PayloadActivePath,
    RecordCreate,
    RecordGet,
    RecordList,
    RecordDelete,
    CheckpointCreate,
    CheckpointGet,
    CheckpointList,
    CheckpointExpand,
    CheckpointResolve,
    CheckpointReceipt,
    CheckpointDelete,
    GenericChanges,
    GenericSyncState,
    GenericReceipt,
}
impl ConversationOp {
    fn spec(
        self,
    ) -> (
        &'static str,
        &'static str,
        bool,
        &'static [&'static str],
        &'static [&'static str],
    ) {
        match self {
            op if op.is_generic() => op.generic_spec(),
            Self::List => (
                "",
                "conversation.read",
                false,
                &["persona_id", "view", "after_id", "limit"],
                &[],
            ),
            Self::Get => (
                "/get",
                "conversation.read",
                false,
                &["conversation_id"],
                &["conversation_id"],
            ),
            Self::Messages => (
                "/messages",
                "conversation.read",
                false,
                &["conversation_id", "after", "limit"],
                &["conversation_id"],
            ),
            Self::ActivePath => (
                "/active-path",
                "conversation.read",
                false,
                &["conversation_id", "expected_revision", "before", "limit"],
                &["conversation_id", "expected_revision"],
            ),
            Self::Changes => (
                "/changes",
                "conversation.read",
                false,
                &["after", "limit"],
                &[],
            ),
            Self::Selection => (
                "/selection",
                "conversation.read",
                false,
                &["persona_id", "latest"],
                &["persona_id"],
            ),
            Self::Storage => ("/storage", "conversation.read", false, &[], &[]),
            Self::GenerationStatus => (
                "/generation/status",
                "conversation.read",
                false,
                &["conversation_id"],
                &["conversation_id"],
            ),
            Self::GenerationDraft => (
                "/generation/draft",
                "conversation.generate",
                false,
                &["conversation_id", "generation_id"],
                &["conversation_id", "generation_id"],
            ),
            Self::ToolRecord => (
                "/tool/record",
                "conversation.read",
                false,
                &["conversation_id", "execution_id"],
                &["conversation_id", "execution_id"],
            ),
            Self::Create => (
                "/create",
                "conversation.write",
                true,
                &["operation_id", "conversation_id", "persona_id", "title"],
                &["operation_id", "conversation_id", "persona_id", "title"],
            ),
            Self::Append => (
                "/append",
                "conversation.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "message_id",
                    "turn_id",
                    "parent_id",
                    "expected_revision",
                    "content",
                    "fork",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "message_id",
                    "turn_id",
                    "parent_id",
                    "expected_revision",
                    "content",
                ],
            ),
            Self::Rename => (
                "/rename",
                "conversation.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "title",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "title",
                ],
            ),
            Self::Transition => (
                "/transition",
                "conversation.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "action",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "action",
                ],
            ),
            Self::Purge => (
                "/purge",
                "conversation.delete",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "confirm",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "confirm",
                ],
            ),
            Self::Select => (
                "/select",
                "conversation.write",
                true,
                &["operation_id", "conversation_id"],
                &["operation_id", "conversation_id"],
            ),
            Self::SelectPath => (
                "/select-path",
                "conversation.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "head_id",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "expected_revision",
                    "head_id",
                ],
            ),
            Self::GenerationStart => (
                "/generation/start",
                "conversation.generate",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "expected_revision",
                    "force",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "expected_revision",
                ],
            ),
            Self::GenerationHeartbeat => (
                "/generation/heartbeat",
                "conversation.generate",
                true,
                &["conversation_id", "generation_id", "fence"],
                &["conversation_id", "generation_id", "fence"],
            ),
            Self::GenerationCheckpoint => (
                "/generation/checkpoint",
                "conversation.generate",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "version",
                    "content",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "version",
                    "content",
                ],
            ),
            Self::GenerationComplete => (
                "/generation/complete",
                "conversation.generate",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "message_id",
                    "content",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "message_id",
                    "content",
                ],
            ),
            Self::GenerationHandover => (
                "/generation/handover",
                "conversation.generate",
                true,
                &["conversation_id", "generation_id", "fence"],
                &["conversation_id", "generation_id", "fence"],
            ),
            Self::GenerationRelease => (
                "/generation/release",
                "conversation.generate",
                true,
                &["conversation_id", "generation_id", "fence", "handover"],
                &["conversation_id", "generation_id", "fence"],
            ),
            Self::ToolClaim => (
                "/tool/claim",
                "conversation.generate",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "execution_id",
                    "call",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "execution_id",
                    "call",
                ],
            ),
            Self::ToolConfirm => (
                "/tool/confirm",
                "conversation.generate",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "execution_id",
                    "result",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "execution_id",
                    "result",
                ],
            ),
            Self::ToolReview => (
                "/tool/review",
                "conversation.generate",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "execution_id",
                    "acknowledge",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "execution_id",
                    "acknowledge",
                ],
            ),
            Self::OfflineImport => (
                "/offline/import",
                "conversation.generate",
                true,
                &[
                    "operation_id",
                    "account_id",
                    "device_id",
                    "persona_id",
                    "destination_id",
                    "title",
                    "messages",
                    "source_id",
                    "base_revision",
                    "base_head",
                ],
                &[
                    "operation_id",
                    "account_id",
                    "device_id",
                    "persona_id",
                    "destination_id",
                    "title",
                    "messages",
                ],
            ),
            _ => unreachable!("generic operations handled above"),
        }
    }
    fn validate(self, args: &serde_json::Map<String, serde_json::Value>) -> Result<(), Error> {
        if self.is_generic() {
            return self.validate_generic(args);
        }
        let (_, _, post, allowed, required) = self.spec();
        if args.keys().any(|k| !allowed.contains(&k.as_str()))
            || required.iter().any(|k| !args.contains_key(*k))
        {
            return Err(Error::Protocol);
        }
        for (key, val) in args {
            let nullable = matches!(
                key.as_str(),
                "parent_id" | "head_id" | "source_id" | "base_head" | "base_revision"
            );
            if nullable && val.is_null() && post {
                continue;
            }
            let valid = match key.as_str() {
                "after" | "limit" | "expected_revision" | "base_revision" | "fence" | "version" => {
                    val.as_u64().is_some_and(|n| {
                        n < i64::MAX as u64
                            && if key == "limit" {
                                (1..=if matches!(self, Self::Messages | Self::ActivePath) {
                                    4
                                } else {
                                    100
                                })
                                    .contains(&n)
                            } else if key == "after" {
                                true
                            } else {
                                n > 0
                            }
                    })
                }
                "latest" | "fork" | "force" | "handover" | "acknowledge" => val.is_boolean(),
                "messages" => val.is_array(),
                "call" | "result" => true,
                "before" | "base_head" | "after_id" => val
                    .as_str()
                    .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok()),
                k if k.ends_with("_id") => val
                    .as_str()
                    .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok()),
                _ => val.is_string(),
            };
            if !valid {
                return Err(Error::Protocol);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct ConversationReply {
    // Value (not Option) requires an explicit result field, including null.
    result: serde_json::Value,
}

#[derive(serde::Serialize, Debug, PartialEq, Eq)]
pub struct ConversationEvent {
    pub cursor: Option<u64>,
}
pub struct ConversationEventRequest {
    request: RequestBuilder,
    after: u64,
}
fn parse_event(bytes: &[u8], after: u64) -> Result<ConversationEvent, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Protocol)?;
    let mut cursor = None;
    let mut event = None;
    for line in text.lines() {
        if line.is_empty() {
            if event.take().is_some() && cursor.is_none() {
                return Err(Error::Protocol);
            }
        } else if line == "event: invalidate" {
            if event.is_some() || cursor.is_some() {
                return Err(Error::Protocol);
            }
            event = Some(());
        } else if let Some(data) = line.strip_prefix("data: ") {
            if event.is_none() || cursor.is_some() {
                return Err(Error::Protocol);
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Notice {
                cursor: u64,
            }
            let n: Notice = serde_json::from_str(data).map_err(|_| Error::Protocol)?;
            if n.cursor <= after || n.cursor >= i64::MAX as u64 {
                return Err(Error::Protocol);
            }
            cursor = Some(n.cursor);
        } else if !(line.starts_with(':') || line == "retry: 2000") {
            return Err(Error::Protocol);
        }
    }
    if event.is_some() || !text.ends_with("\n\n") {
        return Err(Error::Protocol);
    }
    Ok(ConversationEvent { cursor })
}
impl ConversationEventRequest {
    /// A finite notification wait; no mutable session borrow or global ABI lock.
    /// Never use the returned hint as the applied change cursor.
    pub fn wait(self) -> Result<ConversationEvent, Error> {
        let response = self.request.send().map_err(|_| Error::Transport)?;
        match response.status().as_u16() {
            200 => (),
            401 => return Err(Error::LoginRequired),
            403 => return Err(Error::Denied),
            404 => return Err(Error::NotFound),
            429 => return Err(Error::SlowDown),
            n => return Err(Error::Rejected(n)),
        }
        if !response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(';').next() == Some("text/event-stream"))
        {
            return Err(Error::Protocol);
        }
        let mut bytes = Vec::new();
        response
            .take(16385)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Transport)?;
        if bytes.len() > 16384 {
            return Err(Error::Protocol);
        }
        parse_event(&bytes, self.after)
    }
}

/// One validated request, detached from the mutable session while doing I/O.
/// No refresh, retry, or session mutation is performed by the network wait.
pub struct ConversationRequest {
    continuity: uuid::Uuid,
    request: RequestBuilder,
    op: ConversationOp,
    execution_id: Option<serde_json::Value>,
    generic_binding: Option<generic::ResponseExpectation>,
    response_max: usize,
    access: Zeroizing<String>,
}
impl ConversationRequest {
    pub fn wait(
        self,
    ) -> (
        ConversationResponseBinding,
        Result<serde_json::Value, Error>,
    ) {
        let ConversationRequest {
            continuity,
            request,
            op,
            execution_id,
            access,
            generic_binding,
            response_max,
        } = self;
        let result = if op.is_generic() {
            generic::receive_generic(request, response_max)
        } else {
            receive_bounded::<ConversationReply>(request, 200, CONVERSATION_MAX)
        }
        .and_then(|r| {
            let value = r.result;
            if let Some(expected) = &generic_binding {
                expected.validate(op, &value)?;
            }
            if op == ConversationOp::ToolClaim
                && (value.get("dispatch").and_then(|v| v.as_bool()).is_none()
                    || value.get("execution_id") != execution_id.as_ref())
            {
                return Err(Error::Protocol);
            }
            Ok(value)
        });
        (
            ConversationResponseBinding {
                continuity,
                access,
                discovery: op == ConversationOp::GenericCapabilities,
            },
            result,
        )
    }
}
pub struct ConversationResponseBinding {
    continuity: uuid::Uuid,
    access: Zeroizing<String>,
    discovery: bool,
}
fn finish_bound_conversation(
    continuity: uuid::Uuid,
    access: &mut Zeroizing<String>,
    binding: ConversationResponseBinding,
    result: Result<serde_json::Value, Error>,
) -> Result<serde_json::Value, Error> {
    if access.is_empty() {
        return Err(Error::LoginRequired);
    }
    if continuity != binding.continuity {
        return Err(Error::StaleSession);
    }
    if matches!(&result, Err(Error::LoginRequired)) {
        if access.as_str() != binding.access.as_str() {
            return Err(Error::StaleSession);
        }
        zeroize::Zeroize::zeroize(&mut **access);
    }
    result
}
impl Session {
    /// Explicit, allowlisted conversation call; caller owns operation UUIDs and retry policy.
    pub fn conversation(
        &mut self,
        op: ConversationOp,
        args: serde_json::Map<String, serde_json::Value>,
    ) -> Result<serde_json::Value, Error> {
        let request = self.conversation_request(op, args)?;
        let (binding, result) = request.wait();
        self.finish_conversation(binding, result)
    }
    pub fn conversation_request(
        &mut self,
        op: ConversationOp,
        args: serde_json::Map<String, serde_json::Value>,
    ) -> Result<ConversationRequest, Error> {
        op.validate(&args)?;
        self.ready()?;
        if op.is_generic() && op != ConversationOp::GenericCapabilities {
            let (discovery, token) = self.generic_discovery.as_ref().ok_or(Error::Protocol)?;
            if token.as_str() != self.access.as_str() {
                return Err(Error::Protocol);
            }
            discovery.validate_operation(op, &args)?;
        }
        let (path, scope, post, _, _) = op.spec();
        if op.is_generic() {
            op.authorize_generic(&args, &self.identity.scope)?;
        }
        let granted: Vec<_> = self.identity.scope.split_whitespace().collect();
        if !granted.contains(&scope)
            || (op == ConversationOp::Transition
                && matches!(
                    args.get("action").and_then(|v| v.as_str()),
                    Some("delete" | "restore")
                )
                && !granted.contains(&"conversation.delete"))
        {
            return Err(Error::Denied);
        }
        if op == ConversationOp::OfflineImport
            && (args
                .get("account_id")
                .and_then(|v| v.as_str())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                != Some(self.identity.account_id)
                || args
                    .get("device_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| uuid::Uuid::parse_str(s).ok())
                    != Some(self.identity.device_id))
        {
            return Err(Error::Denied);
        }
        let mut url = Url::parse(&format!(
            "{}/v1/auth/conversations{}",
            self.client.issuer(),
            path
        ))
        .map_err(|_| Error::Origin)?;
        let request = if post {
            let raw = serde_json::to_vec(&args).map_err(|_| Error::Protocol)?;
            if raw.len() > CONVERSATION_MAX {
                return Err(Error::Protocol);
            }
            self.client
                .client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(raw)
        } else {
            {
                let mut query = url.query_pairs_mut();
                for (k, v) in &args {
                    let value = v
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string());
                    query.append_pair(k, &value);
                }
            }
            self.client.client.get(url)
        };
        Ok(ConversationRequest {
            continuity: self.continuity,
            request: request
                .bearer_auth(&*self.access)
                .timeout(Duration::from_secs(60)),
            response_max: if op.is_generic() {
                self.generic_discovery
                    .as_ref()
                    .map_or(CONVERSATION_MAX, |(d, _)| d.limits.response_bytes)
            } else {
                CONVERSATION_MAX
            },
            generic_binding: if op.is_generic() {
                Some(generic::ResponseExpectation::new(
                    op,
                    &args,
                    &self.identity,
                    self.generic_discovery.as_ref().map(|(d, _)| d),
                )?)
            } else {
                None
            },
            op,
            execution_id: args.get("execution_id").cloned(),
            access: Zeroizing::new(self.access.to_string()),
        })
    }
    /// Deliver results only within a verified logical session. A refreshed
    /// credential keeps continuity; an older 401 must not erase a newer token. A write with a lost result remains
    /// uncertain; callers must reconcile, not replay blindly.
    pub fn finish_conversation(
        &mut self,
        binding: ConversationResponseBinding,
        result: Result<serde_json::Value, Error>,
    ) -> Result<serde_json::Value, Error> {
        let discovery = binding.discovery;
        // An older discovery reply must not overwrite capabilities explicitly
        // discovered using the successor token, even within the same session.
        if discovery && !self.access.is_empty() && binding.access.as_str() != self.access.as_str() {
            return Err(Error::StaleSession);
        }
        let result = finish_bound_conversation(self.continuity, &mut self.access, binding, result);
        if discovery && !matches!(&result, Err(Error::StaleSession)) {
            self.generic_discovery = None;
            if let Ok(value) = &result {
                let parsed: generic::GenericDiscovery =
                    serde_json::from_value(value.clone()).map_err(|_| Error::Protocol)?;
                parsed.validate(&self.identity.scope)?;
                self.generic_discovery = Some((parsed, Zeroizing::new(self.access.to_string())));
            }
        }
        result
    }
    pub fn conversation_event_request(
        &mut self,
        after: u64,
    ) -> Result<ConversationEventRequest, Error> {
        if after >= i64::MAX as u64 {
            return Err(Error::Protocol);
        }
        self.ready()?;
        if !self
            .identity
            .scope
            .split_whitespace()
            .any(|s| s == "conversation.read")
        {
            return Err(Error::Denied);
        }
        let request = self
            .client
            .client
            .get(format!(
                "{}/v1/auth/conversations/events",
                self.client.issuer()
            ))
            .query(&[("after", after)])
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .bearer_auth(&*self.access)
            .timeout(Duration::from_secs(30));
        Ok(ConversationEventRequest { request, after })
    }
}

#[cfg(test)]
mod studio_rev4_tests {
    use super::*;
    #[test]
    fn work_request_bounds() {
        for good in ["auto", "programming", "Plants", &"é".repeat(60)] {
            assert!(work_request(good), "{good}");
        }
        for bad in ["", "  ", &"x".repeat(61)] {
            assert!(!work_request(bad), "{bad}");
        }
    }
    #[test]
    fn cache_keys_and_failure_detail() {
        assert!(cache_key("1.0.0.0") && cache_key("32.58.5.2"));
        for bad in ["", "1.2.3", "1.2.3.4.5", "1..3.4", "a.b.c.d", "1.2.3.-4"] {
            assert!(!cache_key(bad), "{bad}");
        }
        clear_last_failure();
        assert_eq!(last_failure(), None);
        assert_eq!(
            failure_error(507, br#"{"error":"storage_full"}"#),
            Error::Quota
        );
        assert_eq!(last_failure(), Some((507, Some("storage_full".into()))));
        assert_eq!(failure_error(507, b"{}"), Error::Rejected(507));
        assert_eq!(last_failure(), Some((507, None)));
        // Only short identifiers pass; free text never does.
        failure_error(400, br#"{"error":"Bad thing: secret"}"#);
        assert_eq!(last_failure(), Some((400, None)));
        assert_eq!(
            failure_error(403, br#"{"error":"insufficient_scope"}"#),
            Error::Denied
        );
        assert_eq!(
            last_failure(),
            Some((403, Some("insufficient_scope".into())))
        );
        let id = uuid::Uuid::new_v4();
        let ok = json!({"persona_id": id.to_string(), "name": "Wren", "revisions": {}});
        assert!(persona_runtime_shape(&ok, id, &["name", "revisions"]).is_ok());
        assert!(persona_runtime_shape(&ok, uuid::Uuid::new_v4(), &[]).is_err());
        assert!(persona_runtime_shape(&ok, id, &["base"]).is_err());
    }
    #[test]
    fn report_step_bounds_and_outcomes() {
        let (goal, step, op) = (
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
        );
        let nil = uuid::Uuid::nil();
        let sent: serde_json::Value =
            serde_json::from_slice(&report_step_body(goal, step, 4, op).unwrap()).unwrap();
        assert_eq!(
            sent,
            json!({"goal_id": goal.to_string(), "step_id": step.to_string(),
                   "expected_revision": 4, "operation_id": op.to_string()})
        );
        for (g, s, r, o) in [
            (nil, step, 4, op),
            (goal, nil, 4, op),
            (goal, step, 0, op),
            (goal, step, 4, nil),
        ] {
            assert_eq!(report_step_body(g, s, r, o).unwrap_err(), Error::Protocol);
        }
        let state = json!({"id": goal.to_string(), "revision": 5, "steps": []});
        let body = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
        assert_eq!(
            report_step_result(200, &body(json!({"outcome": "completed", "goal": state}))),
            Ok(json!({"outcome": "completed", "goal": state}))
        );
        for bad in [
            json!({"outcome": "verified", "goal": state}),
            json!({"outcome": "completed", "goal": null}),
            json!({"outcome": "completed", "goal": {"id": "x", "revision": 5, "steps": []}}),
        ] {
            assert_eq!(
                report_step_result(200, &body(bad)).unwrap_err(),
                Error::Protocol
            );
        }
        for seen in [state.clone(), serde_json::Value::Null] {
            assert_eq!(
                report_step_result(
                    409,
                    &body(json!({"error": "goal_step_refused", "reason": "stale", "goal": seen}))
                ),
                Ok(json!({"outcome": "refused", "reason": "stale", "goal": seen}))
            );
        }
        assert!(report_step_result(
            409,
            &body(json!({"error": "goal_step_refused", "reason": "Free text!", "goal": null}))
        )
        .is_err());
        assert_eq!(report_step_result(429, b"{}").unwrap_err(), Error::SlowDown);
    }
    #[test]
    fn proposal_bounds_and_outcomes() {
        let op = uuid::Uuid::new_v4();
        let item = uuid::Uuid::new_v4();
        let add = Proposal {
            kind: "add",
            category: Some("goals"),
            group: Some("short_term"),
            value: Some("Learn to sail"),
            item_id: None,
            note: Some("from chat"),
            operation_id: op,
            steps: None,
            expected_revision: None,
        };
        let sent: serde_json::Value =
            serde_json::from_slice(&proposal_body(&add).unwrap()).unwrap();
        assert_eq!(
            sent,
            json!({"kind": "add", "category": "goals", "group": "short_term", "value": "Learn to sail",
                   "note": "from chat", "operation_id": op.to_string()})
        );
        let edit = Proposal {
            kind: "edit",
            category: None,
            group: None,
            item_id: Some(item),
            ..add
        };
        assert!(proposal_body(&edit).is_ok());
        let remove = Proposal {
            kind: "remove",
            value: None,
            note: None,
            ..edit
        };
        assert!(proposal_body(&remove).is_ok());
        let list = [
            ProposalStep {
                step_id: Some(item),
                text: "Read".into(),
            },
            ProposalStep {
                step_id: None,
                text: "Bind".into(),
            },
        ];
        let steps = Proposal {
            kind: "steps",
            steps: Some(&list),
            expected_revision: Some(4),
            ..remove
        };
        let sent: serde_json::Value =
            serde_json::from_slice(&proposal_body(&steps).unwrap()).unwrap();
        assert_eq!(
            sent,
            json!({"kind": "steps", "item_id": item.to_string(), "expected_revision": 4,
                   "steps": [{"step_id": item.to_string(), "text": "Read"}, {"text": "Bind"}],
                   "operation_id": op.to_string()})
        );
        let wide = [ProposalStep {
            step_id: None,
            text: "x".repeat(121),
        }];
        let many = vec![list[1].clone(); 13];
        let full = vec![
            ProposalStep {
                step_id: Some(item),
                text: "\u{1f600}".repeat(120),
            };
            12
        ];
        assert!(proposal_body(&Proposal {
            steps: Some(&full),
            ..steps
        })
        .is_ok());
        for bad in [
            Proposal {
                steps: None,
                ..steps
            },
            Proposal {
                expected_revision: None,
                ..steps
            },
            Proposal {
                expected_revision: Some(0),
                ..steps
            },
            Proposal {
                steps: Some(&[]),
                ..steps
            },
            Proposal {
                steps: Some(&wide),
                ..steps
            },
            Proposal {
                steps: Some(&many),
                ..steps
            },
            Proposal {
                value: Some("x"),
                ..steps
            },
            Proposal {
                item_id: None,
                ..steps
            },
            Proposal {
                steps: Some(&list),
                ..remove
            },
            Proposal {
                expected_revision: Some(4),
                ..edit
            },
        ] {
            assert_eq!(proposal_body(&bad).unwrap_err(), Error::Protocol);
        }
        let long = "x".repeat(501);
        let over = "n".repeat(301);
        for bad in [
            Proposal {
                kind: "rename",
                ..add
            },
            Proposal { group: None, ..add },
            Proposal {
                value: Some("  "),
                ..add
            },
            Proposal {
                value: Some(&long),
                ..add
            },
            Proposal {
                item_id: Some(item),
                ..add
            },
            Proposal {
                item_id: None,
                ..edit
            },
            Proposal {
                value: Some("x"),
                ..remove
            },
            Proposal {
                note: Some(&over),
                ..add
            },
            Proposal {
                operation_id: uuid::Uuid::nil(),
                ..add
            },
        ] {
            assert_eq!(proposal_body(&bad).unwrap_err(), Error::Protocol);
        }
        let pid = uuid::Uuid::new_v4().to_string();
        let stored = format!(
            r#"{{"proposal":{{"proposal_id":"{pid}","kind":"edit","status":"pending","created_at":"t"}},"created":true}}"#
        );
        let value = proposal_result(201, stored.as_bytes()).unwrap();
        assert_eq!(
            (
                value["outcome"].as_str(),
                value["proposal"]["kind"].as_str()
            ),
            (Some("stored"), Some("edit"))
        );
        // Private memories: refusals are outcomes, bad requests never leave.
        let id = uuid::Uuid::from_u128(7);
        assert_eq!(
            private_memory_result(409, br#"{"error":"about_minor"}"#).unwrap(),
            json!({"outcome": "refused", "reason": "about_minor"})
        );
        assert!(private_memory_result(409, br#"{"error":"conflict"}"#).is_err());
        assert!(private_memory_result(200, b"{}").is_err());
        let (route, raw) = private_memory_body(
            id,
            &PrivateMemory::Recall {
                query: "lake",
                private_chat: true,
                limit: None,
                turn_id: None,
            },
        )
        .unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(route, "recall");
        assert_eq!(
            sent,
            json!({"persona_id": id, "query": "lake", "private_chat": true})
        );
        for bad in [
            PrivateMemory::Recall {
                query: "lake",
                private_chat: false,
                limit: None,
                turn_id: None,
            },
            PrivateMemory::Save {
                kind: "work",
                content: "x",
                origin_kind: None,
                source: MemorySource::default(),
            },
            PrivateMemory::Save {
                kind: "private",
                content: "x",
                origin_kind: None,
                source: MemorySource {
                    turn_id: None,
                    said_by: Some("user"),
                },
            },
            PrivateMemory::Save {
                kind: "private",
                content: " ",
                origin_kind: None,
                source: MemorySource::default(),
            },
            PrivateMemory::List {
                limit: Some(51),
                before: None,
            },
            PrivateMemory::MarkChat {
                conversation_id: id,
                mark: "open",
            },
        ] {
            assert!(private_memory_body(id, &bad).is_err());
        }
        // Sources: only what is known is sent, and answers are checked.
        let mut body = json!({});
        let source = |turn_id, said_by| MemorySource { turn_id, said_by };
        source(None, None).add_to(&mut body).unwrap();
        assert_eq!(body, json!({}));
        source(Some(id), Some("other")).add_to(&mut body).unwrap();
        assert_eq!(body, json!({"turn_id": id, "said_by": "other"}));
        assert!(source(Some(id), Some("me")).add_to(&mut body).is_err());
        let turn = |present: Option<Vec<String>>| Turn {
            present,
            ..Turn::default()
        };
        assert_eq!(json!(turn(None)), json!({}));
        assert_eq!(json!(turn(Some(vec![]))), json!({"present": []}));
        assert!(turn(Some(vec!["Ada".into()])).valid());
        assert!(!turn(Some(vec![" ".into()])).valid());
        assert!(!turn(Some(vec!["a".into(); 9])).valid());
        let row = |known: bool, source: &str| {
            format!(
                r#"{{"sources":{{"{id}":{{"known":{known},"shareable":false,"source":{source}}}}}}}"#
            )
        };
        assert!(memory_sources_result(200, row(false, "null").as_bytes()).is_ok());
        assert!(memory_sources_result(200, row(true, "{}").as_bytes()).is_ok());
        assert!(memory_sources_result(200, row(true, "null").as_bytes()).is_err());
        assert!(memory_sources_result(200, b"{}").is_err());
        assert!(valid_scopes(&["profile", "memory", "memory.private"]));
        assert!(!valid_scopes(&["profile", "memory.private"]));
        // 200 must say created false; a mismatch is a protocol error.
        assert_eq!(
            proposal_result(200, stored.as_bytes()).unwrap_err(),
            Error::Protocol
        );
        assert_eq!(
            proposal_result(409, br#"{"error":"proposal_refused","reason":"locked"}"#).unwrap(),
            json!({"outcome": "refused", "reason": "locked"})
        );
        assert_eq!(
            proposal_result(
                409,
                br#"{"error":"proposal_refused","reason":"Free text!"}"#
            )
            .unwrap_err(),
            Error::Rejected(409)
        );
        assert_eq!(
            proposal_result(409, br#"{"error":"conflict"}"#).unwrap_err(),
            Error::Conflict
        );
        assert_eq!(
            proposal_result(404, br#"{"error":"persona_not_found"}"#).unwrap_err(),
            Error::NotFound
        );
        assert_eq!(
            last_failure(),
            Some((404, Some("persona_not_found".into())))
        );
        assert_eq!(proposal_result(429, b"{}").unwrap_err(), Error::SlowDown);
    }
    #[test]
    fn lookup_bounds_and_photo_bytes() {
        assert_eq!(
            super::lookup_body("fish", Some(8000)).unwrap(),
            serde_json::json!({"query": "fish", "knowledge_budget_tokens": 8000})
        );
        assert_eq!(
            super::lookup_body("fish", None).unwrap(),
            serde_json::json!({"query": "fish"})
        );
        assert!(super::lookup_body("  ", None).is_err());
        assert!(super::lookup_body(&"x".repeat(4001), None).is_err());
        assert!(super::lookup_body("fish", Some(8001)).is_err());
        assert!(super::valid_jpeg(b"\xff\xd8\xff\xe0data\xff\xd9"));
        assert!(!super::valid_jpeg(b"\xff\xd8\xff\xe0cut off"));
        assert!(!super::valid_jpeg(b"\x89PNG\r\n\x1a\n"));
    }
    #[test]
    fn switch_look_bounds_and_outcomes() {
        let look = uuid::Uuid::new_v4();
        let sent: serde_json::Value =
            serde_json::from_slice(&switch_look_body(Some(look), None).unwrap()).unwrap();
        assert_eq!(sent, json!({"look_id": look.to_string()}));
        let sent: serde_json::Value = serde_json::from_slice(
            &switch_look_body(None, Some("2026-12-14T09:05:00-05:00")).unwrap(),
        )
        .unwrap();
        assert_eq!(sent, json!({"local_time": "2026-12-14T09:05:00-05:00"}));
        for (id, time) in [
            (None, None),
            (Some(look), Some("2026-12-14T09:05:00-05:00")),
            (Some(uuid::Uuid::nil()), None),
            (None, Some("09:05")),
            (None, Some("2026-12-14T09:05:00 -05:00")),
            (None, Some("2026-12-14T09:05:00-05:00 and much more text")),
        ] {
            assert_eq!(switch_look_body(id, time).unwrap_err(), Error::Protocol);
        }
        let ok = format!(
            r#"{{"outcome":"switched","appearance":{{"look_id":"{look}","name":"Work","mode":"scheduled"}}}}"#
        );
        let value = switch_look_result(200, ok.as_bytes()).unwrap();
        assert_eq!(
            (
                value["outcome"].as_str(),
                value["appearance"]["name"].as_str()
            ),
            (Some("switched"), Some("Work"))
        );
        assert_eq!(
            switch_look_result(200, br#"{"outcome":"unchanged","appearance":null}"#).unwrap(),
            json!({"outcome": "unchanged", "appearance": null})
        );
        for bad in [
            &br#"{"outcome":"refused","appearance":null}"#[..],
            br#"{"outcome":"switched","appearance":{"look_id":"x"}}"#,
            b"not json",
        ] {
            assert_eq!(switch_look_result(200, bad).unwrap_err(), Error::Protocol);
        }
        assert_eq!(
            switch_look_result(409, br#"{"error":"look_refused","reason":"manual"}"#).unwrap(),
            json!({"outcome": "refused", "reason": "manual"})
        );
        assert!(
            switch_look_result(409, br#"{"error":"look_refused","reason":"Free text!"}"#).is_err()
        );
        assert_eq!(switch_look_result(429, b"{}").unwrap_err(), Error::SlowDown);
    }
}

#[cfg(test)]
mod persona_studio_tests {
    use super::*;
    #[test]
    fn persona_studio_shapes() {
        let id = uuid::Uuid::new_v4();
        let ok = json!({"persona_id": id.to_string(), "studio": true, "core": "Name: Sona",
                        "sections": [], "examples": [], "omitted": [], "semantic": "used"});
        assert!(persona_studio_shape(&ok, id, &["core", "sections"]).is_ok());
        let other = json!({"persona_id": uuid::Uuid::new_v4().to_string(), "studio": true});
        assert!(persona_studio_shape(&other, id, &[]).is_err());
        let no_flag = json!({"persona_id": id.to_string(), "studio": "yes"});
        assert!(persona_studio_shape(&no_flag, id, &[]).is_err());
        let missing = json!({"persona_id": id.to_string(), "studio": false});
        assert!(persona_studio_shape(&missing, id, &["core"]).is_err());
        assert!(persona_studio_shape(&json!([1]), id, &[]).is_err());
    }
}

#[cfg(test)]
mod account_tests {
    #[test]
    fn pending_refresh_time_bounds_fail_closed_without_extending_validity() {
        let mut pending = PendingVerification {
            version: 1,
            issued_at: 100,
            expires_at: 1000,
            access: "synthetic".into(),
        };
        assert_eq!(pending.remaining(100).unwrap(), Some(900));
        assert_eq!(pending.remaining(999).unwrap(), Some(1));
        assert_eq!(pending.remaining(1000).unwrap(), None);
        assert_eq!(pending.remaining(99).unwrap(), None);
        pending.version = 2;
        assert!(matches!(pending.remaining(100), Err(Error::Storage)));
        pending.version = 1;
        pending.expires_at = 100;
        assert!(matches!(pending.remaining(100), Err(Error::Storage)));
        pending.expires_at = 86501;
        assert!(matches!(pending.remaining(100), Err(Error::Storage)));
    }
    #[test]
    fn legacy_refresh_records_remain_readable_without_pending_verification() {
        let record: Stored = serde_json::from_value(json!({
            "issuer":"synthetic", "account_id":uuid::Uuid::new_v4(),
            "device_id":uuid::Uuid::new_v4(), "refresh":"synthetic"
        }))
        .unwrap();
        assert!(record.pending_verification.is_none());
        assert!(record.scope.is_none());
        assert!(serde_json::to_value(&record)
            .unwrap()
            .get("pending_verification")
            .is_none());
    }
    #[test]
    fn issued_login_retries_only_transient_acceptance_failures() {
        for error in [
            Error::Transport,
            Error::Storage,
            Error::SlowDown,
            Error::Rejected(503),
        ] {
            assert!(IssuedLogin::retryable(error));
        }
        for error in [
            Error::Origin,
            Error::Protocol,
            Error::Denied,
            Error::Expired,
            Error::LoginRequired,
            Error::Rejected(400),
            Error::Rejected(403),
        ] {
            assert!(!IssuedLogin::retryable(error));
        }
        let tokens = Tokens {
            binding: "synthetic".into(),
            access_token: "access".into(),
            refresh_token: "refresh".into(),
            token_type: "Bearer".into(),
            device_id: uuid::Uuid::new_v4().to_string(),
            scope: "profile".into(),
            expires_in: 900,
        };
        let mut issued = IssuedLogin::new(tokens);
        assert!(!issued.expired());
        assert!(issued.deadline <= Instant::now() + Duration::from_secs(300));
        issued.deadline = Instant::now();
        assert!(issued.expired());
    }
    #[test]
    fn sd_hd_provenance_and_geometry_are_independently_strict() {
        let persona = uuid::Uuid::new_v4();
        for hd in [false, true] {
            let sprite = if hd {
                json!({"sha256":"b".repeat(64),"mime":"image/png","quality":"hd","frame_size":[576,720]})
            } else {
                json!({"sha256":"b".repeat(64),"mime":"image/png"})
            };
            for kind in ["studio_review", "portable_import", "owner_upload"] {
                let mut p = json!({"schema":if kind=="studio_review"{REVIEW_SCHEMA}else if kind=="portable_import"{"toastram.avatar-portable.v1"}else{"toastram.avatar-owner-upload.v1"},"preview_sha256":"a".repeat(64),"atlas_sha256":"b".repeat(64),"animation_selection":unified_selection(),"animation_playback":unified_playback()});
                if kind != "portable_import" {
                    p["persona_id"] = json!(persona);
                }
                if kind == "owner_upload" {
                    p["package_sha256"] = json!("c".repeat(64));
                }
                if kind == "studio_review" {
                    for (k, v) in [
                        ("report_sha256", json!("c".repeat(64))),
                        ("policy_sha256", json!("d".repeat(64))),
                        ("revision", json!(0)),
                        ("policy_revision", json!(1)),
                        ("project", json!("fixture")),
                        ("job", json!("fixture")),
                    ] {
                        p[k] = v;
                    }
                }
                let mut value = json!({"revision":1,"avatar":{"sha256":"a".repeat(64),"mime":"image/png"},"sprites":sprite,"manifest":unified_manifest_size(if hd{576}else{144},if hd{720}else{180})});
                value[kind] = p;
                let valid = |v: serde_json::Value| {
                    serde_json::from_value::<Visuals>(v).is_ok_and(|v| v.valid(persona))
                };
                assert!(valid(value.clone()), "{kind} hd={hd}");
                let mut bad = value.clone();
                bad[kind]["atlas_sha256"] = json!("e".repeat(64));
                assert!(!valid(bad));
                let mut bad = value.clone();
                bad[kind]["animation_playback"]["blend_ms"] = json!(121);
                assert!(!valid(bad));
                let mut bad = value.clone();
                bad["manifest"]["frames"]["idle"][0]["w"] = json!(145);
                assert!(!valid(bad));
                let mut bad = value.clone();
                bad["unknown_provenance"] = json!({});
                assert!(!valid(bad));
                let mut bad = value.clone();
                bad["sprites"]["quality"] = json!("unknown");
                assert!(!valid(bad));
                if kind != "portable_import" {
                    let mut bad = value.clone();
                    bad[kind]["persona_id"] = json!(uuid::Uuid::new_v4());
                    assert!(!valid(bad));
                }
            }
        }
    }
    #[test]
    fn conversation_response_binding_tracks_logical_session_not_token_text() {
        let continuity = uuid::Uuid::new_v4();
        let mut current = Zeroizing::new("current".to_owned());
        let bound = |token: &str, id| ConversationResponseBinding {
            continuity: id,
            access: Zeroizing::new(token.to_owned()),
            discovery: false,
        };
        assert_eq!(
            finish_bound_conversation(
                continuity,
                &mut current,
                bound("old", continuity),
                Ok(json!({"revision":3}))
            )
            .unwrap(),
            json!({"revision":3})
        );
        assert!(matches!(
            finish_bound_conversation(
                continuity,
                &mut current,
                bound("old", continuity),
                Err(Error::LoginRequired)
            ),
            Err(Error::StaleSession)
        ));
        let other = uuid::Uuid::new_v4();
        for result in [Ok(json!(3)), Err(Error::LoginRequired)] {
            assert!(matches!(
                finish_bound_conversation(
                    continuity,
                    &mut current,
                    bound("current", other),
                    result
                ),
                Err(Error::StaleSession)
            ));
        }
        assert_eq!(current.as_str(), "current");
        assert!(matches!(
            finish_bound_conversation(
                continuity,
                &mut current,
                bound("current", continuity),
                Err(Error::Transport)
            ),
            Err(Error::Transport)
        ));
        assert_eq!(current.as_str(), "current");
        assert!(matches!(
            finish_bound_conversation(
                continuity,
                &mut current,
                bound("current", continuity),
                Err(Error::LoginRequired)
            ),
            Err(Error::LoginRequired)
        ));
        assert!(current.is_empty());
        assert!(matches!(
            finish_bound_conversation(
                continuity,
                &mut current,
                bound("", continuity),
                Ok(json!(3))
            ),
            Err(Error::LoginRequired)
        ));
    }
    #[test]
    fn conversation_scopes_and_requests() {
        assert!(valid_scopes(&["profile", "conversation.read"]));
        assert!(!valid_scopes(&["profile", "conversation.generate"]));
        assert!(!valid_scopes(&["profile", "profile"]));
        let args = json!({"conversation_id":uuid::Uuid::new_v4(),"limit":4});
        assert!(ConversationOp::Messages
            .validate(args.as_object().unwrap())
            .is_ok());
        let args = json!({"conversation_id":uuid::Uuid::new_v4(),"limit":100});
        assert!(ConversationOp::Messages
            .validate(args.as_object().unwrap())
            .is_err());
        assert!(ConversationOp::Create
            .validate(
                json!({"account_id":uuid::Uuid::new_v4()})
                    .as_object()
                    .unwrap()
            )
            .is_err());
        assert!(serde_json::from_str::<ConversationReply>("{}").is_err());
        assert!(serde_json::from_str::<ConversationReply>(r#"{"result":null}"#).is_ok());
    }
    #[test]
    fn conversation_sse_is_a_hint_not_a_receipt() {
        assert_eq!(
            parse_event(
                b"retry: 2000\n: connected\n\nevent: invalidate\ndata: {\"cursor\":4}\n\n",
                3
            )
            .unwrap()
            .cursor,
            Some(4)
        );
        assert_eq!(
            parse_event(b": connected\n\n: heartbeat\n\n", 3)
                .unwrap()
                .cursor,
            None
        );
        assert!(parse_event(b"event: invalidate\ndata: {\"cursor\":3}\n\n", 3).is_err());
        assert!(parse_event(b"id: 4\nevent: invalidate\ndata: {\"cursor\":4}\n\n", 3).is_err());
        assert!(parse_event(b"event: invalidate\ndata: {\"cursor\":4}\n", 3).is_err());
    }

    use super::*;

    #[test]
    fn unified_visual_metadata_is_atomic_and_bound() {
        let id = uuid::Uuid::new_v4();
        let avatar = "a".repeat(64);
        let atlas = "b".repeat(64);
        let fixture = json!({
            "revision": 1,
            "avatar": {"sha256": avatar, "mime": "image/png"},
            "sprites": {"sha256": atlas, "mime": "image/png"},
            "manifest": unified_manifest(),
            "studio_review": {
                "schema": REVIEW_SCHEMA, "persona_id": id,
                "report_sha256":"c".repeat(64),"policy_sha256":"d".repeat(64),"revision":0,"policy_revision":1,"project":"fixture","job":"fixture",
                "preview_sha256": avatar, "atlas_sha256": atlas,
                "animation_selection": unified_selection(),
                "animation_playback": unified_playback()
            }
        });
        let valid = |value| serde_json::from_value::<Visuals>(value).unwrap().valid(id);
        assert!(valid(fixture.clone()));
        for (path, replacement) in [
            ("/revision", json!(0)),
            ("/sprites", json!(null)),
            ("/avatar/mime", json!("image/webp")),
            ("/manifest/frames/waving/7/x", json!(0)),
            ("/manifest/states/16", json!("custom")),
            (
                "/studio_review/schema",
                json!("toastram.avatar-owner-review.v1"),
            ),
            ("/studio_review/persona_id", json!(uuid::Uuid::new_v4())),
            ("/studio_review/atlas_sha256", json!("c".repeat(64))),
            ("/studio_review/animation_selection/version", json!("v1")),
            ("/studio_review/animation_playback/blend_ms", json!(0)),
        ] {
            let mut bad = fixture.clone();
            *bad.pointer_mut(path).unwrap() = replacement;
            assert!(!valid(bad), "{path}");
        }
        for revision in [0, 7] {
            assert!(valid(json!({
                "revision": revision, "avatar": null,
                "sprites": null, "manifest": null
            })));
        }
        assert_eq!(VisualKind::Avatar.max_bytes(), 2 * 1024 * 1024);
        assert_eq!(VisualKind::Sprites.max_bytes(), 8 * 1024 * 1024);
    }
    #[test]
    fn save_memory_request_forwards_optional_provenance() {
        let persona = uuid::Uuid::new_v4();
        let legacy = memory_save_request(persona, "memory", 0.5, None, None);
        assert_eq!(
            legacy,
            json!({"persona_id":persona,"content":"memory","weight":0.5})
        );
        assert!(legacy.get("origin_kind").is_none());
        assert!(legacy.get("origin_ref").is_none());
        let supplied = memory_save_request(
            persona,
            "memory",
            0.5,
            Some("assistant_saved"),
            Some("turn:123"),
        );
        assert_eq!(
            supplied,
            json!({
                "persona_id":persona,"content":"memory","weight":0.5,
                "origin_kind":"assistant_saved","origin_ref":"turn:123"
            })
        );
        let partial = memory_save_request(persona, "memory", 0.5, Some("user_saved"), None);
        assert_eq!(partial.get("origin_kind"), Some(&json!("user_saved")));
        assert!(partial.get("origin_ref").is_none());
    }
    #[test]
    fn only_canonical_https_origins() {
        for value in [
            "http://example.com",
            "https://name@example.com",
            "https://example.com/x",
            "https://example.com?foo",
            "https://example.com/#x",
            "https://example.com//",
            "https://example.com:443",
        ] {
            assert_eq!(origin(value), Err(Error::Origin));
        }
        assert_eq!(
            origin("https://example.com:444/").unwrap(),
            "https://example.com:444"
        );
    }
    #[test]
    fn restore_memory_response_requires_explicit_id_or_null() {
        let id = uuid::Uuid::new_v4();
        let found: RestoredMemory = serde_json::from_value(json!({"memory_id": id})).unwrap();
        assert_eq!(found.memory_id, Some(id));
        let empty: RestoredMemory = serde_json::from_value(json!({"memory_id": null})).unwrap();
        assert!(empty.memory_id.is_none());
        for invalid in [
            json!({}),
            json!({"memory_id": "not-a-uuid"}),
            json!({"memory_id": 7}),
            json!({"memory_id": false}),
        ] {
            assert!(serde_json::from_value::<RestoredMemory>(invalid).is_err());
        }
    }

    #[test]
    fn prepared_provenance_survives_typed_roundtrip_and_legacy_omission() {
        let persona = uuid::Uuid::new_v4();
        let memory = uuid::Uuid::new_v4();
        let input = json!({
            "messages": [{"role":"system","content":"untrusted references"}],
            "persona_id":persona,
            "memory_count":1,
            "retrieved_memories":[{
                "id":memory,
                "created_at":"2026-11-22T00:00:00Z",
                "retrieval_score":0.25,
                "retrieval_method":"postgresql_ts_rank_cd",
                "origin_kind":"assistant_saved",
                "origin_ref":"turn:123"
            }]
        });
        let parsed: Prepared = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), input);
        let no_origin = json!({
            "messages":[], "persona_id":persona, "memory_count":1,
            "retrieved_memories":[{
                "id":memory, "created_at":"2026-11-22T00:00:00Z",
                "retrieval_score":0.1, "retrieval_method":"postgresql_ts_rank_cd"
            }]
        });
        let parsed: Prepared = serde_json::from_value(no_origin.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), no_origin);
        let empty = json!({
            "messages":[], "persona_id":null,
            "memory_count":0, "retrieved_memories":[]
        });
        let parsed: Prepared = serde_json::from_value(empty.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), empty);
        let old = json!({"messages":[], "persona_id":null, "memory_count":0});
        let parsed: Prepared = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), old);
    }

    #[test]
    fn established_empty_persona_with_optional_status() {
        let value =
            json!({"id":uuid::Uuid::new_v4(),"profile":"","name":"","revision":1,"state":"blank"});
        let p: Persona = serde_json::from_value(value).unwrap();
        assert!(p.name.is_empty() && p.profile.is_empty() && p.active.is_none());
        assert!(p.promotional.is_none());
        assert!(serde_json::to_value(&p)
            .unwrap()
            .get("promotional")
            .is_none());
    }

    #[test]
    fn promotional_persona_keeps_its_tag() {
        let tag = json!({"locked": true, "expires_at": "2027-01-05T18:00:00Z"});
        let value = json!({"id": uuid::Uuid::new_v4(), "profile": "x", "name": "Wren", "revision": 3,
                           "state": "initialized", "promotional": tag});
        let p: Persona = serde_json::from_value(value).unwrap();
        assert_eq!(
            p.promotional,
            Some(Promotional {
                locked: true,
                expires_at: "2027-01-05T18:00:00Z".into()
            })
        );
        assert_eq!(serde_json::to_value(&p).unwrap()["promotional"], tag);
        let plain = json!({"id": uuid::Uuid::new_v4(), "profile": "", "name": "", "revision": 1,
                           "state": "blank", "promotional": null});
        assert!(serde_json::from_value::<Persona>(plain)
            .unwrap()
            .promotional
            .is_none());
    }
}

#[cfg(test)]
mod profile_photo_tests {
    use super::*;
    #[test]
    fn bounded_profile_geometry_and_optional_metadata() {
        let p: Persona = serde_json::from_value(serde_json::json!({"id":uuid::Uuid::nil(),"name":"p","profile":"","state":"initialized","revision":1})).unwrap();
        assert_eq!(p.photo_revision, 0);
        assert!(p.photo_sha256.is_none());
        let mut png = vec![0u8; 33];
        png[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        png[8..12].copy_from_slice(&13u32.to_be_bytes());
        png[12..16].copy_from_slice(b"IHDR");
        png[16..20].copy_from_slice(&512u32.to_be_bytes());
        png[20..24].copy_from_slice(&512u32.to_be_bytes());
        png[24] = 8;
        png[25] = 6;
        assert!(valid_profile_png(&png));
        png[16..20].copy_from_slice(&513u32.to_be_bytes());
        assert!(!valid_profile_png(&png));
        assert!(!valid_profile_png(&png[..24]));
    }
}
