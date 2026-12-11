//! Generic plugin service transport. See ToastRAM docs/SHARED_PLUGIN_CONTRACT_DRAFT.md.
//!
//! The SDK carries no plugin-specific operations, schemas or types. It validates
//! identifiers, sizes and UUIDs, builds URLs from validated segments only, never
//! retries, and returns plugin results as bounded JSON without interpreting them.
use super::{failure_error, ConversationResponseBinding, Error, Session};
use reqwest::blocking::RequestBuilder;
use serde_json::{json, Map, Value};
use std::io::Read;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const MAX_REQUEST: usize = 16 * 1024;
pub const MAX_RESPONSE: usize = 64 * 1024 + 1024;
pub const MAX_WAIT_MS: u64 = 25_000;
const MAX_CURSOR: usize = 64;
const MAX_EVENTS: usize = 64;

/// `^[a-z][a-z0-9_]{0,31}$`
pub fn identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

const CORE_NAMESPACES: &[&str] = &["profile", "persona", "memory", "conversation", "payload"];

/// A server-plugin scope `<service>.<name>`. Dependencies are server-enforced.
pub fn plugin_scope(value: &str) -> bool {
    value.split_once('.').is_some_and(|(service, name)| {
        identifier(service) && identifier(name) && !CORE_NAMESPACES.contains(&service)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Discovery,
    Call,
    Events,
}

pub struct ServiceRequest {
    continuity: Uuid,
    request: RequestBuilder,
    access: Zeroizing<String>,
    kind: Kind,
}

pub struct ServiceResponse {
    binding: ConversationResponseBinding,
    result: Result<Value, Error>,
}

impl ServiceRequest {
    /// Runs without the account session lock held.
    pub fn wait(self) -> ServiceResponse {
        let kind = self.kind;
        let result = (|| {
            let response = self.request.send().map_err(|_| Error::Transport)?;
            let status = response.status().as_u16();
            let mut bytes = Zeroizing::new(Vec::new());
            response
                .take((MAX_RESPONSE + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Transport)?;
            interpret(kind, status, &bytes)
        })();
        ServiceResponse {
            binding: ConversationResponseBinding {
                continuity: self.continuity,
                access: self.access,
                discovery: false,
            },
            result,
        }
    }
}

fn object<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Map<String, Value>> {
    let map = value.as_object()?;
    (map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k))).then_some(map)
}

fn interpret(kind: Kind, status: u16, bytes: &[u8]) -> Result<Value, Error> {
    if bytes.len() > MAX_RESPONSE {
        return Err(Error::Protocol);
    }
    let parsed =
        || crate::payload::parse_json_strict(bytes, MAX_RESPONSE).map_err(|_| Error::Protocol);
    match status {
        200 => {
            let value = parsed()?;
            match kind {
                Kind::Discovery => {
                    let map = value.as_object().ok_or(Error::Protocol)?;
                    if map.get("version") != Some(&json!(1))
                        || !map.get("services").is_some_and(Value::is_array)
                    {
                        return Err(Error::Protocol);
                    }
                    Ok(value)
                }
                Kind::Call => {
                    let map = object(&value, &["result"]).ok_or(Error::Protocol)?;
                    if !map["result"].is_object() {
                        return Err(Error::Protocol);
                    }
                    Ok(json!({"outcome": "ok", "result": map["result"]}))
                }
                Kind::Events => {
                    let map =
                        object(&value, &["cursor", "reset", "events"]).ok_or(Error::Protocol)?;
                    if !map["cursor"]
                        .as_str()
                        .is_some_and(|c| !c.is_empty() && c.len() <= MAX_CURSOR)
                        || !map["reset"].is_boolean()
                        || !map["events"].as_array().is_some_and(|e| {
                            e.len() <= MAX_EVENTS && e.iter().all(Value::is_object)
                        })
                    {
                        return Err(Error::Protocol);
                    }
                    Ok(value)
                }
            }
        }
        // A declared conflict is a definite outcome, not a transport failure.
        409 if kind == Kind::Call => {
            super::record_failure(409, Some("conflict"));
            let value = parsed()?;
            let map = object(&value, &["error", "reason"]).ok_or(Error::Conflict)?;
            match (map["error"].as_str(), map["reason"].as_str()) {
                (Some("conflict"), Some(reason)) if identifier(reason) => {
                    Ok(json!({"outcome": "conflict", "reason": reason}))
                }
                _ => Err(Error::Conflict),
            }
        }
        // An unserved version is equivalent to an absent service.
        400 if parsed()
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .as_deref()
            == Some("unsupported_version") =>
        {
            super::record_failure(400, Some("unsupported_version"));
            Err(Error::NotFound)
        }
        _ => Err(failure_error(status, bytes)),
    }
}

fn nonnil(id: Option<Uuid>) -> Result<Option<Uuid>, Error> {
    match id {
        Some(id) if id.is_nil() => Err(Error::Protocol),
        other => Ok(other),
    }
}

impl Session {
    fn service_request(
        &self,
        path: &str,
        body: Value,
        kind: Kind,
        timeout: Option<Duration>,
    ) -> Result<ServiceRequest, Error> {
        // Optional endpoints never rotate or invalidate shared credentials.
        if self.access.is_empty() || Instant::now() >= self.expires {
            return Err(Error::LoginRequired);
        }
        let raw = serde_json::to_vec(&body).map_err(|_| Error::Protocol)?;
        if raw.len() > MAX_REQUEST {
            return Err(Error::Protocol);
        }
        let mut request = self
            .client
            .client
            .post(format!("{}/v1/auth/services{path}", self.client.issuer()))
            .bearer_auth(&*self.access)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(raw);
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        Ok(ServiceRequest {
            continuity: self.continuity,
            request,
            access: Zeroizing::new(self.access.to_string()),
            kind,
        })
    }

    pub fn service_discovery_request(&self) -> Result<ServiceRequest, Error> {
        self.service_request("", json!({}), Kind::Discovery, None)
    }

    /// `operation_id` is generated by the host for mutating operations; the
    /// SDK never generates or replays it.
    pub fn service_call_request(
        &self,
        service: &str,
        operation: &str,
        version: u32,
        persona_id: Option<Uuid>,
        args: Map<String, Value>,
        operation_id: Option<Uuid>,
    ) -> Result<ServiceRequest, Error> {
        if !identifier(service) || !identifier(operation) || version == 0 {
            return Err(Error::Protocol);
        }
        let body = json!({
            "version": version,
            "persona_id": nonnil(persona_id)?,
            "args": args,
            "operation_id": nonnil(operation_id)?,
        });
        self.service_request(&format!("/{service}/{operation}"), body, Kind::Call, None)
    }

    pub fn service_events_request(
        &self,
        cursor: Option<String>,
        wait_ms: u64,
    ) -> Result<ServiceRequest, Error> {
        if wait_ms > MAX_WAIT_MS
            || cursor.as_ref().is_some_and(|c| {
                c.is_empty() || c.len() > MAX_CURSOR || !c.bytes().all(|b| b.is_ascii_graphic())
            })
        {
            return Err(Error::Protocol);
        }
        let timeout = Duration::from_millis(wait_ms) + Duration::from_secs(15);
        self.service_request(
            "/events",
            json!({"cursor": cursor, "wait_ms": wait_ms}),
            Kind::Events,
            Some(timeout),
        )
    }

    pub fn finish_service(&self, response: ServiceResponse) -> Result<Value, Error> {
        if self.access.is_empty() {
            return Err(Error::LoginRequired);
        }
        if self.continuity != response.binding.continuity
            || self.access.as_str() != response.binding.access.as_str()
        {
            return Err(Error::StaleSession);
        }
        response.result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_plugin_scopes() {
        assert!(identifier("dreaming") && identifier("a_1"));
        for bad in ["", "A", "1a", "a-b", "a.b", &"a".repeat(33)] {
            assert!(!identifier(bad), "{bad}");
        }
        assert!(plugin_scope("dreaming.read"));
        for bad in [
            "dreaming",
            "memory.read",
            "conversation.read",
            "payload.x",
            "a.b.c",
            "Dream.read",
        ] {
            assert!(!plugin_scope(bad), "{bad}");
        }
    }

    #[test]
    fn call_results_and_conflicts() {
        let ok = interpret(Kind::Call, 200, br#"{"result":{"enabled":true}}"#).unwrap();
        assert_eq!(ok, json!({"outcome":"ok","result":{"enabled":true}}));
        let conflict = interpret(
            Kind::Call,
            409,
            br#"{"error":"conflict","reason":"revision_conflict"}"#,
        )
        .unwrap();
        assert_eq!(
            conflict,
            json!({"outcome":"conflict","reason":"revision_conflict"})
        );
        assert!(matches!(
            interpret(
                Kind::Call,
                409,
                br#"{"error":"conflict","reason":"Bad Reason"}"#
            ),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            interpret(Kind::Call, 200, br#"{"result":1}"#),
            Err(Error::Protocol)
        ));
        assert!(matches!(
            interpret(Kind::Call, 200, br#"{"result":{},"extra":1}"#),
            Err(Error::Protocol)
        ));
        assert!(matches!(
            interpret(Kind::Call, 200, br#"{"result":{"a":1,"a":2}}"#),
            Err(Error::Protocol)
        ));
    }

    #[test]
    fn error_mapping() {
        assert!(matches!(
            interpret(Kind::Call, 400, br#"{"error":"unsupported_version"}"#),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            interpret(Kind::Call, 403, br#"{"error":"insufficient_scope"}"#),
            Err(Error::Denied)
        ));
        assert!(matches!(
            interpret(Kind::Call, 404, br#"{"error":"service_unavailable"}"#),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            interpret(Kind::Events, 429, br#"{"error":"stream_busy"}"#),
            Err(Error::SlowDown)
        ));
        assert!(matches!(
            interpret(
                Kind::Discovery,
                409,
                br#"{"error":"conflict","reason":"x"}"#
            ),
            Err(Error::Conflict)
        ));
        let huge = vec![b' '; MAX_RESPONSE + 1];
        assert!(matches!(
            interpret(Kind::Call, 200, &huge),
            Err(Error::Protocol)
        ));
    }

    #[test]
    fn discovery_and_events_shapes() {
        assert!(interpret(
            Kind::Discovery,
            200,
            br#"{"version":1,"events":{},"services":[]}"#
        )
        .is_ok());
        assert!(interpret(Kind::Discovery, 200, br#"{"version":2,"services":[]}"#).is_err());
        let events = br#"{"cursor":"b:1","reset":false,"events":[{"service":"dreaming"}]}"#;
        assert!(interpret(Kind::Events, 200, events).is_ok());
        assert!(interpret(
            Kind::Events,
            200,
            br#"{"cursor":"","reset":false,"events":[]}"#
        )
        .is_err());
        assert!(interpret(
            Kind::Events,
            200,
            br#"{"cursor":"x","reset":false,"events":[1]}"#
        )
        .is_err());
    }
}
