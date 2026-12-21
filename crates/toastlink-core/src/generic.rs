//! Revision-2 generic HTTP allowlist. No feature cache, inference or retries.
use super::*;
use crate::payload::{self, Capabilities, Payload};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenericLimits {
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub payload_bytes: usize,
    pub blocks: usize,
    pub depth: usize,
    pub extensions: usize,
    pub namespace_bytes: usize,
    pub coverage_records: usize,
    pub content_page: usize,
    pub metadata_page: usize,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenericDiscovery {
    pub capabilities: Capabilities,
    pub features: BTreeSet<String>,
    pub limits: GenericLimits,
    pub coverage_algorithm: String,
    pub payload_commitment_algorithm: String,
    pub sync_strategy: String,
    pub content_crypto: String,
    pub granted_scopes: BTreeSet<String>,
}
impl GenericDiscovery {
    pub fn validate(&self, scope: &str) -> Result<(), Error> {
        let l = &self.limits;
        if self.coverage_algorithm != "toastram.context-coverage.v1"
            || self.payload_commitment_algorithm != "toastram.salted-jcs-sha256.v1"
            || self.sync_strategy != "separate_cursor_poll_v1"
            || self.content_crypto != "server-aes256gcm-v1"
            || self.granted_scopes != scope.split_whitespace().map(str::to_owned).collect()
            || (!self.capabilities.protocol_versions.is_empty()
                && !self.capabilities.protocol_versions.contains(&1))
            || !self.features.iter().all(|f| {
                matches!(
                    f.as_str(),
                    "generic_messages"
                        | "application_records"
                        | "context_checkpoints"
                        | "generic_changes"
                        | "generic_write_receipts"
                )
            })
            || l.request_bytes == 0
            || l.request_bytes > CONVERSATION_MAX
            || l.response_bytes == 0
            || l.response_bytes > CONVERSATION_MAX
            || l.payload_bytes == 0
            || l.payload_bytes > 1048576
            || l.blocks == 0
            || l.blocks > 256
            || l.depth == 0
            || l.depth > 32
            || l.extensions > 64
            || l.namespace_bytes == 0
            || l.namespace_bytes > 128
            || l.coverage_records == 0
            || l.coverage_records > 4096
            || l.content_page == 0
            || l.content_page > 4
            || l.metadata_page == 0
            || l.metadata_page > 100
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}
fn shape(o: &Map<String, Value>, allowed: &[&str], required: &[&str]) -> bool {
    o.keys().all(|k| allowed.contains(&k.as_str())) && required.iter().all(|k| o.contains_key(*k))
}
fn integer(v: &Value, positive: bool) -> bool {
    v.as_u64()
        .is_some_and(|n| n < i64::MAX as u64 && (!positive || n > 0))
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl ConversationOp {
    pub fn is_generic(self) -> bool {
        matches!(
            self,
            Self::GenericCapabilities
                | Self::PayloadAppend
                | Self::PayloadComplete
                | Self::PayloadMessages
                | Self::PayloadActivePath
                | Self::RecordCreate
                | Self::RecordGet
                | Self::RecordList
                | Self::RecordDelete
                | Self::CheckpointCreate
                | Self::CheckpointGet
                | Self::CheckpointList
                | Self::CheckpointExpand
                | Self::CheckpointResolve
                | Self::CheckpointReceipt
                | Self::CheckpointDelete
                | Self::GenericChanges
                | Self::GenericSyncState
                | Self::GenericReceipt
        )
    }
    pub(super) fn generic_spec(
        self,
    ) -> (
        &'static str,
        &'static str,
        bool,
        &'static [&'static str],
        &'static [&'static str],
    ) {
        match self {
            Self::GenericCapabilities => ("/generic/capabilities", "profile", false, &[], &[]),
            Self::PayloadAppend => (
                "/generic/append",
                "payload.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "message_id",
                    "turn_id",
                    "parent_id",
                    "expected_revision",
                    "fork",
                    "payload",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "message_id",
                    "turn_id",
                    "parent_id",
                    "expected_revision",
                    "fork",
                    "payload",
                ],
            ),
            Self::PayloadComplete => (
                "/generic/generation/complete",
                "payload.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "message_id",
                    "payload",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "generation_id",
                    "fence",
                    "message_id",
                    "payload",
                ],
            ),
            Self::PayloadMessages => (
                "/generic/messages",
                "payload.read",
                false,
                &["conversation_id", "after", "limit"],
                &["conversation_id"],
            ),
            Self::PayloadActivePath => (
                "/generic/active-path",
                "payload.read",
                false,
                &["conversation_id", "expected_revision", "after", "limit"],
                &["conversation_id", "expected_revision"],
            ),
            Self::RecordCreate => (
                "/generic/records/create",
                "payload.write",
                true,
                &[
                    "operation_id",
                    "record_id",
                    "persona_id",
                    "conversation_id",
                    "record_type",
                    "record_version",
                    "payload",
                ],
                &[
                    "operation_id",
                    "record_id",
                    "persona_id",
                    "conversation_id",
                    "record_type",
                    "record_version",
                    "payload",
                ],
            ),
            Self::RecordGet => (
                "/generic/records/get",
                "payload.read",
                false,
                &["record_id"],
                &["record_id"],
            ),
            Self::RecordList => (
                "/generic/records/list",
                "payload.read",
                false,
                &["persona_id", "after", "limit", "through"],
                &["persona_id"],
            ),
            Self::RecordDelete => (
                "/generic/records/delete",
                "payload.delete",
                true,
                &["operation_id", "record_id", "confirm"],
                &["operation_id", "record_id", "confirm"],
            ),
            Self::CheckpointCreate => (
                "/generic/checkpoints/create",
                "conversation.checkpoint.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "checkpoint_id",
                    "source_revision",
                    "source_head_id",
                    "coverage",
                    "coverage_commitment",
                    "dependencies",
                    "format",
                    "payload",
                    "payload_salt",
                    "payload_commitment",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "checkpoint_id",
                    "source_revision",
                    "source_head_id",
                    "coverage",
                    "coverage_commitment",
                    "dependencies",
                    "format",
                    "payload",
                    "payload_salt",
                    "payload_commitment",
                ],
            ),
            Self::CheckpointGet => (
                "/generic/checkpoints/get",
                "conversation.checkpoint.read",
                false,
                &["conversation_id", "checkpoint_id"],
                &["conversation_id", "checkpoint_id"],
            ),
            Self::CheckpointList => (
                "/generic/checkpoints/list",
                "conversation.checkpoint.read",
                false,
                &["conversation_id", "after", "limit", "through"],
                &["conversation_id"],
            ),
            Self::CheckpointExpand => (
                "/generic/checkpoints/expand",
                "conversation.checkpoint.read",
                false,
                &["conversation_id", "checkpoint_id", "after", "limit"],
                &["conversation_id", "checkpoint_id"],
            ),
            Self::CheckpointResolve => (
                "/generic/checkpoints/resolve",
                "conversation.checkpoint.read",
                false,
                &["conversation_id", "expected_revision", "format"],
                &["conversation_id", "expected_revision", "format"],
            ),
            Self::CheckpointReceipt => (
                "/generic/checkpoints/receipt",
                "conversation.checkpoint.write",
                false,
                &["conversation_id", "operation_id"],
                &["conversation_id", "operation_id"],
            ),
            Self::CheckpointDelete => (
                "/generic/checkpoints/delete",
                "conversation.checkpoint.write",
                true,
                &[
                    "operation_id",
                    "conversation_id",
                    "checkpoint_id",
                    "confirm",
                ],
                &[
                    "operation_id",
                    "conversation_id",
                    "checkpoint_id",
                    "confirm",
                ],
            ),
            Self::GenericChanges => (
                "/generic/changes",
                "payload.read",
                false,
                &["after", "limit"],
                &[],
            ),
            Self::GenericSyncState => ("/generic/sync-state", "payload.read", false, &[], &[]),
            Self::GenericReceipt => (
                "/generic/receipt",
                "profile",
                false,
                &["operation_id"],
                &["operation_id"],
            ),
            _ => unreachable!("not a generic operation"),
        }
    }
    pub(super) fn validate_generic(self, args: &Map<String, Value>) -> Result<(), Error> {
        let (_, _, _, allowed, required) = self.generic_spec();
        if !shape(args, allowed, required) {
            return Err(Error::Protocol);
        }
        for (k, v) in args {
            let valid = match k.as_str() {
                "parent_id" => v.is_null() || payload::canonical_uuid(v),
                "conversation_id" if self == Self::RecordCreate => {
                    v.is_null() || payload::canonical_uuid(v)
                }
                k if k.ends_with("_id") => payload::canonical_uuid(v),
                "after" | "through" => integer(v, false),
                "limit" => {
                    integer(v, true)
                        && v.as_u64().unwrap()
                            <= if matches!(self, Self::CheckpointList | Self::GenericChanges) {
                                100
                            } else {
                                4
                            }
                }
                "expected_revision" | "source_revision" | "fence" => integer(v, true),
                "record_version" => v.as_u64().is_some_and(|n| (1..=65535).contains(&n)),
                "fork" => v.is_boolean(),
                "confirm" => v.as_str() == Some("DELETE"),
                "record_type" => v
                    .as_str()
                    .is_some_and(|s| payload::namespace(s) && !s.starts_with("core.")),
                "format" => v.as_str().is_some_and(format_identifier),
                "coverage_commitment" | "payload_commitment" | "payload_salt" => {
                    v.as_str().is_some_and(|s| hex(s, 64))
                }
                "payload" => validate_payload(v).is_ok(),
                "coverage" => validate_coverage(v).is_ok(),
                "dependencies" => v.as_array().is_some_and(|a| {
                    a.len() <= 1
                        && a.iter().all(payload::canonical_uuid)
                        && !a.iter().any(|v| Some(v) == args.get("checkpoint_id"))
                }),
                _ => false,
            };
            if !valid {
                return Err(Error::Protocol);
            }
        }
        if let Some(t) = args.get("through").and_then(Value::as_u64) {
            if args.get("after").and_then(Value::as_u64).unwrap_or(0) > t {
                return Err(Error::Protocol);
            }
        }
        if self == Self::CheckpointCreate {
            let p = validate_payload(&args["payload"])?;
            let salt = decode_salt(args["payload_salt"].as_str().ok_or(Error::Protocol)?)?;
            if payload::payload_commitment(&p, &salt).map_err(|_| Error::Protocol)?
                != args["payload_commitment"].as_str().unwrap()
            {
                return Err(Error::Protocol);
            }
        }
        Ok(())
    }
    pub(super) fn authorize_generic(
        self,
        args: &Map<String, Value>,
        scope: &str,
    ) -> Result<(), Error> {
        let grants: Vec<_> = scope.split_whitespace().collect();
        let mut required = vec![self.generic_spec().1];
        match self {
            Self::PayloadMessages | Self::PayloadActivePath => required.push("conversation.read"),
            Self::PayloadAppend => required.push("conversation.write"),
            Self::PayloadComplete => required.push("conversation.generate"),
            Self::CheckpointDelete => required.push("conversation.delete"),
            Self::RecordCreate if !args["conversation_id"].is_null() => {
                required.push("conversation.write")
            }
            _ => (),
        }
        // Record get/delete and historical receipts need server-side association
        // lookup to enforce the original bound-conversation and actor grants.
        if !required.iter().all(|s| grants.contains(s)) {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
fn format_identifier(s: &str) -> bool {
    s.rsplit_once('@').is_some_and(|(name, v)| {
        payload::namespace(name) && v.parse::<u16>().is_ok_and(|n| n > 0 && n.to_string() == v)
    })
}
fn decode_salt(s: &str) -> Result<[u8; 32], Error> {
    if !hex(s, 64) {
        return Err(Error::Protocol);
    }
    let mut bytes = [0; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Protocol)?;
    }
    Ok(bytes)
}
fn validate_payload(v: &Value) -> Result<Payload, Error> {
    let p: Payload = serde_json::from_value(v.clone()).map_err(|_| Error::Protocol)?;
    // Required namespaced semantics need discovery/host negotiation separately;
    // this shape validator does not pretend to authorize server capabilities.
    let c = Capabilities {
        protocol_versions: [1].into(),
        block_types: p
            .blocks
            .iter()
            .map(|b| format!("{}@{}", b.kind, b.version))
            .collect(),
        checkpoint_formats: BTreeSet::new(),
    };
    p.validate(&c, 1048576).map_err(|_| Error::Protocol)?;
    Ok(p)
}
fn validate_coverage(v: &Value) -> Result<Vec<payload::CoverageRecord>, Error> {
    let a = v.as_array().ok_or(Error::Protocol)?;
    if a.is_empty() || a.len() > 4096 {
        return Err(Error::Protocol);
    }
    for r in a {
        if !payload::canonical_uuid(&r["message_id"]) {
            return Err(Error::Protocol);
        }
    }
    let records: Vec<payload::CoverageRecord> =
        serde_json::from_value(v.clone()).map_err(|_| Error::Protocol)?;
    // Function also checks count, unique IDs, sequence ordering and versions.
    let u = uuid::Uuid::from_u128(1);
    payload::coverage_commitment(u, u, u, &records).map_err(|_| Error::Protocol)?;
    Ok(records)
}

pub(super) fn receive_generic(
    request: RequestBuilder,
    max: usize,
) -> Result<ConversationReply, Error> {
    let response = request.send().map_err(|_| Error::Transport)?;
    let status = response.status().as_u16();
    if !response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            s.split(';')
                .next()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(Error::Protocol);
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    response
        .take((max.min(CONVERSATION_MAX) + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Transport)?;
    if bytes.len() > max.min(CONVERSATION_MAX) {
        return Err(Error::Protocol);
    }
    let parsed = payload::parse_json_strict(&bytes, max.min(CONVERSATION_MAX));
    if status != 200 {
        // A malformed error body never acquires a more specific meaning from
        // duplicate keys; retain the established HTTP-status-only fallback.
        return Err(generic_error(
            status,
            parsed.as_ref().unwrap_or(&Value::Null),
        ));
    }
    let value = parsed.map_err(|_| Error::Protocol)?;
    if !value
        .as_object()
        .is_some_and(|o| shape(o, &["result"], &["result"]))
    {
        return Err(Error::Protocol);
    }
    serde_json::from_value(value).map_err(|_| Error::Protocol)
}
pub(super) fn generic_error(status: u16, value: &Value) -> Error {
    match (status, value.get("error").and_then(Value::as_str)) {
        (401, _) => Error::LoginRequired,
        (403, _) => Error::Denied,
        (404, _) => Error::NotFound,
        (429, _) => Error::SlowDown,
        (409, Some("conflict")) => Error::Conflict,
        (409, Some("quota_exhausted")) => Error::Quota,
        (409, Some("resync_required")) => Error::ResyncRequired,
        _ => Error::Rejected(status),
    }
}

pub(super) struct ResponseExpectation {
    args: Map<String, Value>,
    account: uuid::Uuid,
    device: uuid::Uuid,
    scope: String,
    discovery: Option<GenericDiscovery>,
}
impl ResponseExpectation {
    pub(super) fn new(
        op: ConversationOp,
        args: &Map<String, Value>,
        identity: &Identity,
        discovery: Option<&GenericDiscovery>,
    ) -> Result<Self, Error> {
        if op == ConversationOp::CheckpointCreate {
            let records = validate_coverage(&args["coverage"])?;
            let conversation =
                uuid::Uuid::parse_str(args["conversation_id"].as_str().ok_or(Error::Protocol)?)
                    .map_err(|_| Error::Protocol)?;
            // Persona is deliberately not asserted by request. Coverage is
            // verified when returned binding supplies the authorized persona.
            if conversation.is_nil() || records.is_empty() {
                return Err(Error::Protocol);
            }
        }
        Ok(Self {
            args: args.clone(),
            account: identity.account_id,
            device: identity.device_id,
            scope: identity.scope.clone(),
            discovery: discovery.cloned(),
        })
    }
    pub(super) fn validate(&self, op: ConversationOp, v: &Value) -> Result<(), Error> {
        let same = |k: &str| {
            self.args
                .get(k)
                .is_none_or(|expected| v.get(k) == Some(expected))
        };
        let object = || v.as_object().ok_or(Error::Protocol);
        match op {
            ConversationOp::GenericCapabilities => {
                let d: GenericDiscovery =
                    serde_json::from_value(v.clone()).map_err(|_| Error::Protocol)?;
                d.validate(&self.scope)?;
            }
            ConversationOp::GenericSyncState => {
                let o = object()?;
                if !shape(o, &["cursor"], &["cursor"]) || !integer(&v["cursor"], false) {
                    return Err(Error::Protocol);
                }
            }
            ConversationOp::CheckpointCreate | ConversationOp::CheckpointReceipt => {
                if v.is_null() && op == ConversationOp::CheckpointReceipt {
                    return Ok(());
                }
                let receipt: payload::CheckpointReceipt =
                    serde_json::from_value(v.clone()).map_err(|_| Error::Protocol)?;
                let b = &receipt.binding;
                if ![
                    "operation_id",
                    "account_id",
                    "device_id",
                    "persona_id",
                    "conversation_id",
                    "checkpoint_id",
                ]
                .iter()
                .all(|k| payload::canonical_uuid(&v["binding"][*k]))
                {
                    return Err(Error::Protocol);
                }
                if b.account_id != self.account
                    || b.device_id != self.device
                    || b.persona_id.is_nil()
                    || self
                        .args
                        .get("operation_id")
                        .is_some_and(|x| x.as_str() != Some(&b.operation_id.to_string()))
                    || self
                        .args
                        .get("conversation_id")
                        .is_some_and(|x| x.as_str() != Some(&b.conversation_id.to_string()))
                    || self
                        .args
                        .get("persona_id")
                        .is_some_and(|x| x.as_str() != Some(&b.persona_id.to_string()))
                {
                    return Err(Error::Protocol);
                }
                receipt.validate(b).map_err(|_| Error::Protocol)?;
                if op == ConversationOp::CheckpointCreate {
                    let records = validate_coverage(&self.args["coverage"])?;
                    let expected = payload::coverage_commitment(
                        self.account,
                        b.persona_id,
                        b.conversation_id,
                        &records,
                    )
                    .map_err(|_| Error::Protocol)?;
                    if expected != b.coverage_commitment
                        || Some(&Value::String(b.payload_commitment.clone()))
                            != self.args.get("payload_commitment")
                        || Some(&Value::String(b.checkpoint_id.to_string()))
                            != self.args.get("checkpoint_id")
                        || receipt.committed_revision
                            < self.args["source_revision"].as_u64().unwrap()
                    {
                        return Err(Error::Protocol);
                    }
                }
            }
            ConversationOp::GenericReceipt => self.validate_historical(v)?,
            ConversationOp::GenericChanges => {
                let o = object()?;
                if !shape(
                    o,
                    &["items", "next_after", "has_more"],
                    &["items", "next_after", "has_more"],
                ) || !integer(&v["next_after"], false)
                    || !v["has_more"].is_boolean()
                {
                    return Err(Error::Protocol);
                }
                let items = v["items"].as_array().ok_or(Error::Protocol)?;
                let mut previous = self.args.get("after").and_then(Value::as_u64).unwrap_or(0);
                let next = v["next_after"].as_u64().unwrap();
                if items.len() > self.page_limit(true)
                    || next < previous
                    || v["has_more"] == true && next == previous
                {
                    return Err(Error::Protocol);
                }
                for item in items {
                    let o = item.as_object().ok_or(Error::Protocol)?;
                    if !shape(
                        o,
                        &[
                            "cursor",
                            "kind",
                            "persona_id",
                            "conversation_id",
                            "resource_id",
                        ],
                        &[
                            "cursor",
                            "kind",
                            "persona_id",
                            "conversation_id",
                            "resource_id",
                        ],
                    ) || !integer(&item["cursor"], true)
                        || !payload::canonical_uuid(&item["persona_id"])
                        || !payload::canonical_uuid(&item["resource_id"])
                        || !(item["conversation_id"].is_null()
                            || payload::canonical_uuid(&item["conversation_id"]))
                        || !matches!(
                            item["kind"].as_str(),
                            Some(
                                "record_created"
                                    | "record_deleted"
                                    | "checkpoint_created"
                                    | "checkpoint_invalidated"
                                    | "conversation_invalidated"
                            )
                        )
                    {
                        return Err(Error::Protocol);
                    }
                    let cursor = item["cursor"].as_u64().unwrap();
                    if cursor <= previous || cursor > next {
                        return Err(Error::Protocol);
                    }
                    previous = cursor;
                    if item["kind"] == "conversation_invalidated"
                        && item["resource_id"] != item["conversation_id"]
                    {
                        return Err(Error::Protocol);
                    }
                }
            }
            ConversationOp::RecordCreate
            | ConversationOp::RecordDelete
            | ConversationOp::CheckpointDelete => {
                let fields: &[&str] = if op == ConversationOp::RecordCreate {
                    &[
                        "record_id",
                        "persona_id",
                        "conversation_id",
                        "record_type",
                        "record_version",
                        "cursor",
                    ]
                } else if op == ConversationOp::RecordDelete {
                    &["record_id", "cursor", "deleted"]
                } else {
                    &["checkpoint_id", "cursor", "deleted"]
                };
                if !shape(object()?, fields, fields) {
                    return Err(Error::Protocol);
                }
                if !same("record_type") || !same("record_version") {
                    return Err(Error::Protocol);
                }
                let key = if op == ConversationOp::CheckpointDelete {
                    "checkpoint_id"
                } else {
                    "record_id"
                };
                if !payload::canonical_uuid(&v[key]) {
                    return Err(Error::Protocol);
                }
                if op == ConversationOp::RecordCreate
                    && (!payload::canonical_uuid(&v["persona_id"])
                        || !(v["conversation_id"].is_null()
                            || payload::canonical_uuid(&v["conversation_id"]))
                        || !v["record_type"].as_str().is_some_and(payload::namespace)
                        || !v["record_version"]
                            .as_u64()
                            .is_some_and(|n| (1..=65535).contains(&n)))
                {
                    return Err(Error::Protocol);
                }
                if !same("record_id")
                    || !same("checkpoint_id")
                    || (op == ConversationOp::RecordCreate
                        && (!same("persona_id") || !same("conversation_id")))
                    || !integer(&v["cursor"], true)
                {
                    return Err(Error::Protocol);
                }
                if matches!(
                    op,
                    ConversationOp::RecordDelete | ConversationOp::CheckpointDelete
                ) && v["deleted"] != true
                {
                    return Err(Error::Protocol);
                }
            }
            ConversationOp::PayloadAppend | ConversationOp::PayloadComplete => {
                let mut fields = vec![
                    "conversation_id",
                    "message_id",
                    "sequence",
                    "revision",
                    "cursor",
                    "active_head",
                ];
                if op == ConversationOp::PayloadComplete {
                    fields.push("generation_id");
                }
                if !shape(object()?, &fields, &fields) {
                    return Err(Error::Protocol);
                }
                if !same("message_id")
                    || !same("conversation_id")
                    || !same("generation_id")
                    || !["sequence", "revision", "cursor"]
                        .iter()
                        .all(|k| integer(&v[*k], true))
                    || !payload::canonical_uuid(&v["active_head"])
                {
                    return Err(Error::Protocol);
                }
            }
            ConversationOp::PayloadMessages => {
                self.validate_messages(v.as_array().ok_or(Error::Protocol)?)?
            }
            ConversationOp::RecordGet => {
                self.validate_record(v)?;
                if !same("record_id") {
                    return Err(Error::Protocol);
                }
            }
            ConversationOp::RecordList => {
                let a = v.as_array().ok_or(Error::Protocol)?;
                if a.len() > self.page_limit(false) {
                    return Err(Error::Protocol);
                }
                let mut previous = self.args.get("after").and_then(Value::as_u64).unwrap_or(0);
                for r in a {
                    self.validate_record(r)?;
                    if !same_value(&self.args, r, "persona_id") {
                        return Err(Error::Protocol);
                    }
                    let cursor = r["cursor"].as_u64().unwrap();
                    if cursor <= previous
                        || self
                            .args
                            .get("through")
                            .and_then(Value::as_u64)
                            .is_some_and(|t| cursor > t)
                    {
                        return Err(Error::Protocol);
                    }
                    previous = cursor;
                }
            }
            // Checkpoint read/path response validation is completed below.
            _ => self.validate_context(op, v)?,
        }
        Ok(())
    }

    fn page_limit(&self, metadata: bool) -> usize {
        let default = if metadata { 100 } else { 4 };
        let negotiated = self.discovery.as_ref().map_or(default, |d| {
            if metadata {
                d.limits.metadata_page
            } else {
                d.limits.content_page
            }
        });
        (self
            .args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(default as u64) as usize)
            .min(negotiated)
    }
    fn received_payload(&self, v: &Value) -> Result<Payload, Error> {
        self.discovery
            .as_ref()
            .ok_or(Error::Protocol)?
            .validate_payload_limits(v)
    }
    fn validate_record(&self, v: &Value) -> Result<(), Error> {
        let o = v.as_object().ok_or(Error::Protocol)?;
        let fields = [
            "record_id",
            "persona_id",
            "conversation_id",
            "record_type",
            "record_version",
            "cursor",
            "payload",
        ];
        if !shape(o, &fields, &fields)
            || !["record_id", "persona_id"]
                .iter()
                .all(|k| payload::canonical_uuid(&v[*k]))
            || !(v["conversation_id"].is_null() || payload::canonical_uuid(&v["conversation_id"]))
            || !v["record_type"].as_str().is_some_and(payload::namespace)
            || !v["record_version"]
                .as_u64()
                .is_some_and(|n| (1..=65535).contains(&n))
            || !integer(&v["cursor"], true)
        {
            return Err(Error::Protocol);
        }
        self.received_payload(&v["payload"])?;
        Ok(())
    }
    fn validate_messages(&self, a: &[Value]) -> Result<(), Error> {
        if a.len() > self.page_limit(false) {
            return Err(Error::Protocol);
        }
        let mut previous = if self.args.contains_key("expected_revision")
            || self.args.contains_key("checkpoint_id")
        {
            0
        } else {
            self.args.get("after").and_then(Value::as_u64).unwrap_or(0)
        };
        for m in a {
            let fields = [
                "conversation_id",
                "message_id",
                "parent_id",
                "turn_id",
                "role",
                "sequence",
                "record_version",
                "payload",
            ];
            if !m.as_object().is_some_and(|o| shape(o, &fields, &fields))
                || !["conversation_id", "message_id", "turn_id"]
                    .iter()
                    .all(|k| payload::canonical_uuid(&m[*k]))
                || !(m["parent_id"].is_null() || payload::canonical_uuid(&m["parent_id"]))
                || !matches!(
                    m["role"].as_str(),
                    Some("user" | "assistant" | "tool_call" | "tool_result" | "event")
                )
                || !integer(&m["sequence"], true)
                || m["record_version"] != 1
                || !same_value(&self.args, m, "conversation_id")
            {
                return Err(Error::Protocol);
            }
            let seq = m["sequence"].as_u64().unwrap();
            if seq <= previous {
                return Err(Error::Protocol);
            }
            previous = seq;
            self.received_payload(&m["payload"])?;
        }
        Ok(())
    }
    fn validate_historical(&self, v: &Value) -> Result<(), Error> {
        if v.is_null() {
            return Ok(());
        }
        let fields = [
            "operation_id",
            "action",
            "account_id",
            "device_id",
            "persona_id",
            "conversation_id",
            "resource_id",
            "status",
            "resource_state",
            "receipt",
        ];
        if !v.as_object().is_some_and(|o| shape(o, &fields, &fields))
            || !same_value(&self.args, v, "operation_id")
            || v["account_id"] != self.account.to_string()
            || v["device_id"] != self.device.to_string()
            || !payload::canonical_uuid(&v["persona_id"])
            || !payload::canonical_uuid(&v["resource_id"])
            || !(v["conversation_id"].is_null() || payload::canonical_uuid(&v["conversation_id"]))
            || v["status"] != "committed"
            || !matches!(
                v["resource_state"].as_str(),
                Some("active" | "deleted" | "invalidated")
            )
        {
            return Err(Error::Protocol);
        }
        let action = v["action"].as_str().ok_or(Error::Protocol)?;
        if !matches!(
            action,
            "payload_append"
                | "payload_complete"
                | "record_create"
                | "record_delete"
                | "checkpoint_create"
                | "checkpoint_delete"
        ) {
            return Err(Error::Protocol);
        }
        if action.ends_with("delete") {
            let key = if action == "record_delete" {
                "record_id"
            } else {
                "checkpoint_id"
            };
            let r = &v["receipt"];
            if !r
                .as_object()
                .is_some_and(|o| shape(o, &[key, "cursor", "deleted"], &[key, "cursor", "deleted"]))
            {
                return Err(Error::Protocol);
            }
            if v["resource_state"] != "deleted"
                || r[key] != v["resource_id"]
                || r["deleted"] != true
                || !integer(&r["cursor"], true)
            {
                return Err(Error::Protocol);
            }
        } else if v["resource_state"] != "active" {
            if !v["receipt"].is_null() {
                return Err(Error::Protocol);
            }
        } else {
            let op: ConversationOp = serde_json::from_value(Value::String(action.to_owned()))
                .map_err(|_| Error::Protocol)?;
            let mut args = Map::new();
            args.insert("operation_id".into(), v["operation_id"].clone());
            args.insert("persona_id".into(), v["persona_id"].clone());
            if op == ConversationOp::RecordCreate || !v["conversation_id"].is_null() {
                args.insert("conversation_id".into(), v["conversation_id"].clone());
            }
            let key = match op {
                ConversationOp::RecordCreate => "record_id",
                ConversationOp::CheckpointCreate => "checkpoint_id",
                _ => "message_id",
            };
            args.insert(key.into(), v["resource_id"].clone());
            let expected = Self {
                args,
                account: self.account,
                device: self.device,
                scope: self.scope.clone(),
                discovery: self.discovery.clone(),
            };
            expected.validate(
                if op == ConversationOp::CheckpointCreate {
                    ConversationOp::CheckpointReceipt
                } else {
                    op
                },
                &v["receipt"],
            )?;
            if op == ConversationOp::CheckpointCreate
                && v["receipt"]["binding"]["checkpoint_id"] != v["resource_id"]
            {
                return Err(Error::Protocol);
            }
        }
        Ok(())
    }
}
fn same_value(args: &Map<String, Value>, v: &Value, k: &str) -> bool {
    args.get(k)
        .is_none_or(|expected| v.get(k) == Some(expected))
}

impl ResponseExpectation {
    fn metadata(&self, v: &Value) -> Result<(), Error> {
        let fields = [
            "checkpoint_id",
            "conversation_id",
            "persona_id",
            "source_revision",
            "source_head_id",
            "coverage_commitment",
            "payload_commitment",
            "covered_count",
            "last_message_id",
            "dependencies",
            "format",
            "committed_revision",
            "cursor",
        ];
        if !v.as_object().is_some_and(|o| shape(o, &fields, &fields))
            || ![
                "checkpoint_id",
                "conversation_id",
                "persona_id",
                "source_head_id",
                "last_message_id",
            ]
            .iter()
            .all(|k| payload::canonical_uuid(&v[*k]))
            || ![
                "source_revision",
                "committed_revision",
                "covered_count",
                "cursor",
            ]
            .iter()
            .all(|k| integer(&v[*k], true))
            || v["covered_count"].as_u64().unwrap() > 4096
            || v["committed_revision"].as_u64() < v["source_revision"].as_u64()
            || !["coverage_commitment", "payload_commitment"]
                .iter()
                .all(|k| v[*k].as_str().is_some_and(|s| hex(s, 64)))
            || !v["format"].as_str().is_some_and(format_identifier)
            || !v["dependencies"].as_array().is_some_and(|a| {
                a.len() <= 1
                    && a.iter().all(payload::canonical_uuid)
                    && !a.iter().any(|id| id == &v["checkpoint_id"])
            })
            || !same_value(&self.args, v, "conversation_id")
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    fn validate_context(&self, op: ConversationOp, v: &Value) -> Result<(), Error> {
        match op {
            ConversationOp::CheckpointGet => {
                let fields = ["metadata", "coverage", "payload", "payload_salt"];
                if !v.as_object().is_some_and(|o| shape(o, &fields, &fields)) {
                    return Err(Error::Protocol);
                }
                let m = &v["metadata"];
                self.metadata(m)?;
                if !same_value(&self.args, m, "checkpoint_id") {
                    return Err(Error::Protocol);
                }
                let records = validate_coverage(&v["coverage"])?;
                let p = self.received_payload(&v["payload"])?;
                let salt = decode_salt(v["payload_salt"].as_str().ok_or(Error::Protocol)?)?;
                let uuid = |k: &str| {
                    uuid::Uuid::parse_str(m[k].as_str().unwrap()).map_err(|_| Error::Protocol)
                };
                if records.len() as u64 != m["covered_count"].as_u64().unwrap()
                    || records.last().unwrap().message_id.to_string()
                        != m["last_message_id"].as_str().unwrap()
                    || payload::coverage_commitment(
                        self.account,
                        uuid("persona_id")?,
                        uuid("conversation_id")?,
                        &records,
                    )
                    .map_err(|_| Error::Protocol)?
                        != m["coverage_commitment"].as_str().unwrap()
                    || payload::payload_commitment(&p, &salt).map_err(|_| Error::Protocol)?
                        != m["payload_commitment"].as_str().unwrap()
                {
                    return Err(Error::Protocol);
                }
            }
            ConversationOp::CheckpointList => {
                let a = v.as_array().ok_or(Error::Protocol)?;
                if a.len() > self.page_limit(true) {
                    return Err(Error::Protocol);
                }
                let mut after = self.args.get("after").and_then(Value::as_u64).unwrap_or(0);
                for m in a {
                    self.metadata(m)?;
                    let c = m["cursor"].as_u64().unwrap();
                    if c <= after
                        || self
                            .args
                            .get("through")
                            .and_then(Value::as_u64)
                            .is_some_and(|t| c > t)
                    {
                        return Err(Error::Protocol);
                    }
                    after = c;
                }
            }
            ConversationOp::CheckpointResolve => {
                let fields = ["revision", "head_id", "checkpoint", "tail_after"];
                if !v.as_object().is_some_and(|o| shape(o, &fields, &fields))
                    || v["revision"] != self.args["expected_revision"]
                    || !(v["head_id"].is_null() || payload::canonical_uuid(&v["head_id"]))
                    || !integer(&v["tail_after"], false)
                {
                    return Err(Error::Protocol);
                }
                if v["checkpoint"].is_null() {
                    if v["tail_after"] != 0 {
                        return Err(Error::Protocol);
                    }
                } else {
                    self.metadata(&v["checkpoint"])?;
                    if v["checkpoint"]["format"] != self.args["format"]
                        || v["tail_after"] != v["checkpoint"]["covered_count"]
                    {
                        return Err(Error::Protocol);
                    }
                }
            }
            ConversationOp::PayloadActivePath | ConversationOp::CheckpointExpand => {
                let fields: &[&str] = if op == ConversationOp::PayloadActivePath {
                    &["revision", "head_id", "items", "next_after"]
                } else {
                    &["items", "next_after"]
                };
                if !v.as_object().is_some_and(|o| shape(o, fields, fields)) {
                    return Err(Error::Protocol);
                }
                if op == ConversationOp::PayloadActivePath
                    && (v["revision"] != self.args["expected_revision"]
                        || !(v["head_id"].is_null() || payload::canonical_uuid(&v["head_id"])))
                {
                    return Err(Error::Protocol);
                }
                let items = v["items"].as_array().ok_or(Error::Protocol)?;
                self.validate_messages(items)?;
                if !v["next_after"].is_null() {
                    let start = self.args.get("after").and_then(Value::as_u64).unwrap_or(0);
                    if items.is_empty()
                        || v["next_after"].as_u64() != start.checked_add(items.len() as u64)
                        || !integer(&v["next_after"], true)
                    {
                        return Err(Error::Protocol);
                    }
                }
                for pair in items.windows(2) {
                    if pair[1]["parent_id"] != pair[0]["message_id"] {
                        return Err(Error::Protocol);
                    }
                }
                if self.args.get("after").and_then(Value::as_u64).unwrap_or(0) == 0
                    && items.first().is_some_and(|m| !m["parent_id"].is_null())
                {
                    return Err(Error::Protocol);
                }
            }
            _ => return Err(Error::Protocol),
        }
        Ok(())
    }
}

impl GenericDiscovery {
    pub fn validate_operation(
        &self,
        op: ConversationOp,
        args: &Map<String, Value>,
    ) -> Result<(), Error> {
        if !op.is_generic() || op == ConversationOp::GenericCapabilities {
            return Err(Error::Protocol);
        }
        let feature = match op {
            ConversationOp::PayloadAppend
            | ConversationOp::PayloadComplete
            | ConversationOp::PayloadMessages
            | ConversationOp::PayloadActivePath => "generic_messages",
            ConversationOp::RecordCreate
            | ConversationOp::RecordGet
            | ConversationOp::RecordList
            | ConversationOp::RecordDelete => "application_records",
            ConversationOp::GenericReceipt => "generic_write_receipts",
            ConversationOp::GenericChanges | ConversationOp::GenericSyncState => "generic_changes",
            _ => "context_checkpoints",
        };
        if !self.features.contains(feature)
            || (op.generic_spec().2 && !self.features.contains("generic_write_receipts"))
            || !self.capabilities.protocol_versions.contains(&1)
        {
            return Err(Error::Protocol);
        }
        op.validate_generic(args)?;
        if let Some(p) = args.get("payload") {
            self.validate_payload_limits(p)?;
        }
        if let Some(f) = args.get("format").and_then(Value::as_str) {
            if !self.capabilities.checkpoint_formats.contains(f) {
                return Err(Error::Protocol);
            }
        }
        if args
            .get("coverage")
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() > self.limits.coverage_records)
        {
            return Err(Error::Protocol);
        }
        if let Some(n) = args.get("limit").and_then(Value::as_u64) {
            let max = if matches!(
                op,
                ConversationOp::CheckpointList | ConversationOp::GenericChanges
            ) {
                self.limits.metadata_page
            } else {
                self.limits.content_page
            };
            if n > max as u64 {
                return Err(Error::Protocol);
            }
        }
        if serde_json::to_vec(args).map_err(|_| Error::Protocol)?.len() > self.limits.request_bytes
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    fn validate_payload_limits(&self, v: &Value) -> Result<Payload, Error> {
        let p = validate_payload(v)?;
        p.validate(&self.capabilities, self.limits.payload_bytes)
            .map_err(|_| Error::Protocol)?;
        if p.blocks.len() > self.limits.blocks
            || p.extensions.len() > self.limits.extensions
            || p.blocks.iter().any(|b| {
                b.kind.len() > self.limits.namespace_bytes
                    || !payload::depth(&b.data, self.limits.depth)
            })
            || p.extensions.iter().any(|(k, v)| {
                k.len() > self.limits.namespace_bytes || !payload::depth(v, self.limits.depth)
            })
        {
            return Err(Error::Protocol);
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    fn u(n: u128) -> uuid::Uuid {
        uuid::Uuid::parse_str(&format!("00000000-0000-4000-8000-{n:012x}")).unwrap()
    }
    fn payload() -> Value {
        json!({"protocol_version":1,"blocks":[{"kind":"core.text","version":1,"required":true,"data":{"text":"synthetic"}}],"extensions":{}})
    }
    fn scope() -> String {
        ALL_SCOPES.join(" ")
    }
    fn discovery() -> Value {
        json!({
            "capabilities":{"protocol_versions":[1],"block_types":["core.text@1","core.tool_call@1","core.tool_result@1"],"checkpoint_formats":["core.context@1"]},
            "features":["generic_messages","application_records","context_checkpoints","generic_changes","generic_write_receipts"],
            "limits":{"request_bytes":9437184,"response_bytes":9437184,"payload_bytes":1048576,"blocks":256,"depth":32,"extensions":64,"namespace_bytes":128,"coverage_records":4096,"content_page":4,"metadata_page":100},
            "coverage_algorithm":"toastram.context-coverage.v1","payload_commitment_algorithm":"toastram.salted-jcs-sha256.v1","sync_strategy":"separate_cursor_poll_v1","content_crypto":"server-aes256gcm-v1","granted_scopes":ALL_SCOPES
        })
    }
    fn identity() -> Identity {
        Identity {
            account_id: u(1),
            device_id: u(2),
            username: "synthetic".into(),
            scope: scope(),
        }
    }
    fn expected(op: ConversationOp, args: Value) -> ResponseExpectation {
        ResponseExpectation::new(
            op,
            args.as_object().unwrap(),
            &identity(),
            Some(&serde_json::from_value(discovery()).unwrap()),
        )
        .unwrap()
    }
    fn checkpoint() -> Value {
        json!({"operation_id":u(6),"conversation_id":u(4),"checkpoint_id":u(5),"source_revision":2,"source_head_id":u(7),"coverage":[{"message_id":u(7),"sequence":1,"record_version":1}],"coverage_commitment":"5747884bc3ffabcb941ec8fd0b194f0cb200e576957703d82ccd567260d704b7","dependencies":[],"format":"core.context@1","payload":payload(),"payload_salt":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","payload_commitment":"5dcb3850a6bb1a2430b664efdb46adb224dd2b4bff749fb1869b751d2d2a24ca"})
    }
    fn receipt() -> Value {
        json!({"binding":{"operation_id":u(6),"account_id":u(1),"device_id":u(2),"persona_id":u(3),"conversation_id":u(4),"checkpoint_id":u(5),"coverage_commitment":"5747884bc3ffabcb941ec8fd0b194f0cb200e576957703d82ccd567260d704b7","payload_commitment":"5dcb3850a6bb1a2430b664efdb46adb224dd2b4bff749fb1869b751d2d2a24ca"},"committed_revision":2})
    }
    #[test]
    fn new_scope_dependencies_are_closed_and_never_assumed() {
        assert!(valid_scopes(ALL_SCOPES));
        for (scope, dependency) in [
            ("payload.read", "persona"),
            ("payload.write", "payload.read"),
            ("payload.delete", "payload.write"),
            ("conversation.checkpoint.read", "conversation.read"),
            ("conversation.checkpoint.write", "conversation.write"),
        ] {
            let mut s = ALL_SCOPES.to_vec();
            s.retain(|x| *x != dependency);
            assert!(s.contains(&scope));
            assert!(!valid_scopes(&s));
        }
        assert_eq!(
            ConversationOp::PayloadAppend.authorize_generic(
                checkpoint().as_object().unwrap(),
                "profile persona payload.read payload.write"
            ),
            Err(Error::Denied)
        );
        assert_eq!(
            ConversationOp::CheckpointDelete
                .authorize_generic(&Map::new(), "profile conversation.checkpoint.write"),
            Err(Error::Denied)
        );
        assert!(ConversationOp::RecordCreate
            .authorize_generic(
                json!({"conversation_id":null}).as_object().unwrap(),
                "profile persona payload.read payload.write"
            )
            .is_ok());
    }
    #[test]
    fn checkpoint_receipt_requires_write_grant_and_recovers_bound_receipt() {
        let args = json!({"conversation_id":u(4),"operation_id":u(6)});
        let read_only =
            "profile persona conversation.read payload.read conversation.checkpoint.read";
        assert_eq!(
            ConversationOp::CheckpointReceipt
                .authorize_generic(args.as_object().unwrap(), read_only),
            Err(Error::Denied)
        );
        assert!(ConversationOp::CheckpointReceipt
            .authorize_generic(args.as_object().unwrap(), &scope())
            .is_ok());
        let expectation = expected(ConversationOp::CheckpointReceipt, args);
        assert!(expectation
            .validate(ConversationOp::CheckpointReceipt, &receipt())
            .is_ok());
        assert!(expectation
            .validate(ConversationOp::CheckpointReceipt, &Value::Null)
            .is_ok());
        let mut foreign = receipt();
        foreign["binding"]["device_id"] = json!(u(99));
        assert!(expectation
            .validate(ConversationOp::CheckpointReceipt, &foreign)
            .is_err());
    }
    #[test]
    fn nineteen_actions_have_fixed_same_origin_paths() {
        let actions = [
            "generic_capabilities",
            "payload_append",
            "payload_complete",
            "payload_messages",
            "payload_active_path",
            "record_create",
            "record_get",
            "record_list",
            "record_delete",
            "checkpoint_create",
            "checkpoint_get",
            "checkpoint_list",
            "checkpoint_expand",
            "checkpoint_resolve",
            "checkpoint_receipt",
            "checkpoint_delete",
            "generic_changes",
            "generic_sync_state",
            "generic_receipt",
        ];
        for a in actions {
            let op: ConversationOp = serde_json::from_value(json!(a)).unwrap();
            assert!(op.is_generic());
            assert!(op.spec().0.starts_with("/generic/"));
        }
        assert!(
            serde_json::from_value::<ConversationOp>(json!("https://example.invalid")).is_err()
        );
    }
    #[test]
    fn args_reject_foreign_owner_nil_noncanonical_and_invalid_pagination() {
        let op = ConversationOp::RecordList;
        assert!(op
            .validate(
                json!({"persona_id":u(3),"after":0,"through":0,"limit":4})
                    .as_object()
                    .unwrap()
            )
            .is_ok());
        for bad in [
            json!({"persona_id":u(3),"account_id":u(1)}),
            json!({"persona_id":uuid::Uuid::nil()}),
            json!({"persona_id":u(3).simple().to_string()}),
            json!({"persona_id":u(3),"after":5,"through":4}),
            json!({"persona_id":u(3),"limit":5}),
            json!({"persona_id":u(3),"after":1.0}),
        ] {
            assert!(op.validate(bad.as_object().unwrap()).is_err());
        }
    }
    #[test]
    fn checkpoint_request_rejects_mismatched_commitment_and_invalid_lineage() {
        let op = ConversationOp::CheckpointCreate;
        let mut a = checkpoint();
        assert!(op.validate(a.as_object().unwrap()).is_ok());
        a["payload"]["blocks"][0]["data"]["text"] = json!("different");
        assert!(op.validate(a.as_object().unwrap()).is_err());
        a = checkpoint();
        a["dependencies"] = json!([u(5)]);
        assert!(op.validate(a.as_object().unwrap()).is_err());
        a = checkpoint();
        a["coverage"][0]["record_version"] = json!(2);
        assert!(op.validate(a.as_object().unwrap()).is_err());
    }
    #[test]
    fn discovery_rejects_scope_or_algorithm_drift_and_unadvertised_semantics() {
        let d: GenericDiscovery = serde_json::from_value(discovery()).unwrap();
        assert!(d.validate(&scope()).is_ok());
        assert!(d.validate("profile").is_err());
        let mut bad = discovery();
        bad["coverage_algorithm"] = json!("unknown");
        assert!(serde_json::from_value::<GenericDiscovery>(bad)
            .unwrap()
            .validate(&scope())
            .is_err());
        let mut a = checkpoint();
        a["payload"]["blocks"][0]["kind"] = json!("example.unknown");
        assert!(d.validate_payload_limits(&a["payload"]).is_err());
        a["payload"]["blocks"][0]["required"] = json!(false);
        assert!(d.validate_payload_limits(&a["payload"]).is_ok());
        let mut d = d;
        d.features.clear();
        assert!(d
            .validate_operation(ConversationOp::GenericSyncState, &Map::new())
            .is_err());
    }
    #[test]
    fn checkpoint_receipt_binds_actor_coverage_content_and_revision() {
        let e = expected(ConversationOp::CheckpointCreate, checkpoint());
        assert!(e
            .validate(ConversationOp::CheckpointCreate, &receipt())
            .is_ok());
        for pointer in [
            "/binding/device_id",
            "/binding/account_id",
            "/binding/persona_id",
            "/binding/checkpoint_id",
            "/binding/operation_id",
            "/binding/conversation_id",
        ] {
            let mut r = receipt();
            *r.pointer_mut(pointer).unwrap() = json!(u(20));
            assert!(e.validate(ConversationOp::CheckpointCreate, &r).is_err());
        }
        let mut r = receipt();
        r["committed_revision"] = json!(1);
        assert!(e.validate(ConversationOp::CheckpointCreate, &r).is_err());
        let mut r = receipt();
        r["binding"]["payload_commitment"] = json!("c".repeat(64));
        assert!(e.validate(ConversationOp::CheckpointCreate, &r).is_err());
    }
    #[test]
    fn historical_status_cannot_restore_deleted_content() {
        let e = expected(ConversationOp::GenericReceipt, json!({"operation_id":u(6)}));
        let mut r = json!({"operation_id":u(6),"action":"checkpoint_create","account_id":u(1),"device_id":u(2),"persona_id":u(3),"conversation_id":u(4),"resource_id":u(5),"status":"committed","resource_state":"deleted","receipt":null});
        assert!(e.validate(ConversationOp::GenericReceipt, &r).is_ok());
        r["receipt"] = receipt();
        assert!(e.validate(ConversationOp::GenericReceipt, &r).is_err());
        r["resource_state"] = json!("active");
        assert!(e.validate(ConversationOp::GenericReceipt, &r).is_ok());
        r["receipt"] = json!({});
        assert!(e.validate(ConversationOp::GenericReceipt, &r).is_err());
    }
    #[test]
    fn filtered_empty_feed_pages_advance_scanned_cursor_without_skipping_items() {
        let e = expected(ConversationOp::GenericChanges, json!({"after":4}));
        assert!(e
            .validate(
                ConversationOp::GenericChanges,
                &json!({"items":[],"next_after":6,"has_more":true})
            )
            .is_ok());
        assert!(e
            .validate(
                ConversationOp::GenericChanges,
                &json!({"items":[],"next_after":4,"has_more":true})
            )
            .is_err());
        let r = json!({"items":[{"cursor":5,"kind":"record_created","persona_id":u(3),"conversation_id":null,"resource_id":u(8)}],"next_after":4,"has_more":false});
        assert!(e.validate(ConversationOp::GenericChanges, &r).is_err());
    }
    // HTTP transport fixtures bind loopback only, use no account credentials,
    // disable proxies, and do not weaken AccountClient's HTTPS-only constructor.
    fn fixture(
        status: u16,
        body: &str,
        chunked: bool,
    ) -> (RequestBuilder, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = body.to_owned();
        let thread = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = Vec::new();
            let mut b = [0u8; 1024];
            loop {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&b[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let frame = if chunked {
                format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",body.len())
            } else {
                format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())
            };
            s.write_all(frame.as_bytes()).unwrap();
            String::from_utf8(request).unwrap()
        });
        (
            Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap()
                .get(format!(
                    "http://{addr}/v1/auth/conversations/generic/sync-state"
                )),
            thread,
        )
    }
    #[test]
    fn chunked_response_and_distinct_error_codes_use_real_http() {
        let (req, t) = fixture(200, r#"{"result":{"cursor":4}}"#, true);
        assert_eq!(
            receive_generic(req, 4096).unwrap().result,
            json!({"cursor":4})
        );
        assert!(t
            .join()
            .unwrap()
            .starts_with("GET /v1/auth/conversations/generic/sync-state "));
        for (code, expected) in [
            ("resync_required", Error::ResyncRequired),
            ("conflict", Error::Conflict),
            ("quota_exhausted", Error::Quota),
            ("unknown", Error::Rejected(409)),
        ] {
            let (req, t) = fixture(409, &format!(r#"{{"error":"{code}"}}"#), false);
            assert!(matches!(receive_generic(req,4096),Err(e) if e==expected));
            t.join().unwrap();
        }
    }
    #[test]
    fn malformed_error_bodies_keep_status_fallback_without_fabricating_resync() {
        for (status, body, expected) in [
            (409, "not json", Error::Rejected(409)),
            (
                409,
                r#"{"error":"resync_required","error":"conflict"}"#,
                Error::Rejected(409),
            ),
            (401, "", Error::LoginRequired),
        ] {
            let (req, t) = fixture(status, body, false);
            assert!(matches!(receive_generic(req,4096),Err(e)if e==expected));
            t.join().unwrap();
        }
    }
    #[test]
    fn duplicate_response_and_decoded_size_limit_are_enforced() {
        for (body, max) in [
            (r#"{"result":{"x":1,"x":2}}"#, 4096),
            (r#"{"result":null}"#, 4),
        ] {
            let (req, t) = fixture(200, body, true);
            assert!(matches!(receive_generic(req, max), Err(Error::Protocol)));
            t.join().unwrap();
        }
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use serde_json::json;
    fn u(n: u128) -> uuid::Uuid {
        uuid::Uuid::from_u128(n)
    }
    fn discovery(scope: &str) -> GenericDiscovery {
        serde_json::from_value(json!({
            "capabilities":{"protocol_versions":[1],"block_types":["core.text@1"],"checkpoint_formats":["core.context@1"]},
            "features":["generic_messages","application_records","context_checkpoints","generic_changes","generic_write_receipts"],
            "limits":{"request_bytes":9437184,"response_bytes":9437184,"payload_bytes":1048576,"blocks":256,"depth":32,"extensions":64,"namespace_bytes":128,"coverage_records":4096,"content_page":4,"metadata_page":100},
            "coverage_algorithm":"toastram.context-coverage.v1","payload_commitment_algorithm":"toastram.salted-jcs-sha256.v1","sync_strategy":"separate_cursor_poll_v1","content_crypto":"server-aes256gcm-v1","granted_scopes":scope.split_whitespace().collect::<Vec<_>>()
        })).unwrap()
    }
    fn session() -> Session {
        let issuer = "https://synthetic.invalid";
        let config:Discovery=serde_json::from_value(json!({"protocol":"toastram.account-device","version":1,"issuer":issuer,
            "device_authorization_endpoint":format!("{issuer}/v1/auth/device"),"token_endpoint":format!("{issuer}/v1/auth/token"),"revocation_endpoint":format!("{issuer}/v1/auth/revoke"),"user_endpoint":format!("{issuer}/v1/auth/me"),"verification_uri":format!("{issuer}/device"),"grant_types_supported":[GRANT,"refresh_token"],"scopes_supported":ALL_SCOPES})).unwrap();
        let scope = ALL_SCOPES.join(" ");
        Session {
            continuity: uuid::Uuid::new_v4(),
            client: AccountClient {
                client: Client::builder()
                    .https_only(true)
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .build()
                    .unwrap(),
                config,
                binding: "synthetic".into(),
                ca_pem: None,
                max_value: super::operation::MAX_VALUE,
            },
            identity: Identity {
                account_id: u(1),
                device_id: u(2),
                username: "fixture".into(),
                scope: scope.clone(),
            },
            access: Zeroizing::new("synthetic-only".into()),
            expires: Instant::now() + Duration::from_secs(300),
            verified_visual: None,
            generic_discovery: Some((discovery(&scope), Zeroizing::new("synthetic-only".into()))),
            announcement_epoch: 0,
            announcement_candidates: Default::default(),
            transport: super::operation::SessionTransport::new(
                issuer,
                None,
                super::operation::MAX_VALUE,
            ),
        }
    }
    #[test]
    fn verified_refresh_preserves_discovery_and_rebinds_its_token() {
        let mut current = session();
        current.announcement_epoch = 7;
        let continuity = current.continuity;
        let mut refreshed = session();
        refreshed.access = Zeroizing::new("rotated-only".into());
        refreshed.identity.scope = ALL_SCOPES
            .iter()
            .rev()
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        current.adopt_verified_refresh(refreshed).unwrap();
        assert_eq!(current.announcement_epoch, 7);
        assert_eq!(current.continuity, continuity);
        assert_eq!(
            current.generic_discovery.as_ref().unwrap().1.as_str(),
            "rotated-only"
        );
        assert!(current
            .conversation_request(ConversationOp::GenericSyncState, Map::new())
            .is_ok());
    }
    #[test]
    fn refresh_rejects_changed_security_binding_without_mutating_current_session() {
        for field in 0..5 {
            let mut current = session();
            let mut refreshed = session();
            match field {
                0 => refreshed.client.binding = "other-trust".into(),
                1 => refreshed.client.config.issuer = "https://other.invalid".into(),
                2 => refreshed.identity.account_id = u(99),
                3 => refreshed.identity.device_id = u(99),
                _ => refreshed.identity.scope = "profile persona memory".into(),
            }
            assert!(matches!(
                current.adopt_verified_refresh(refreshed),
                Err(Error::LoginRequired)
            ));
            assert_eq!(current.access.as_str(), "synthetic-only");
            assert!(current.generic_discovery.is_some());
        }
    }
    #[test]
    fn refresh_does_not_revive_stale_discovery() {
        let mut current = session();
        current.generic_discovery.as_mut().unwrap().1 = Zeroizing::new("obsolete".into());
        current.adopt_verified_refresh(session()).unwrap();
        assert!(current.generic_discovery.is_none());
    }
    #[test]
    fn scope_comparison_is_order_independent_but_strict() {
        assert!(same_scopes(
            "profile persona memory",
            "memory profile persona"
        ));
        assert!(!same_scopes("profile persona", "profile persona memory"));
        assert!(!same_scopes("profile persona", "profile persona persona"));
        assert!(!same_scopes("profile mystery", "mystery profile"));
        assert!(!same_scopes("", ""));
    }
    #[test]
    fn exact_allowlisted_requests_have_no_lease_and_preserve_operation_id() {
        let mut s = session();
        let args = json!({"operation_id":u(6),"record_id":u(8),"persona_id":u(3),"conversation_id":null,"record_type":"example.plugin","record_version":1,"payload":{"protocol_version":1,"blocks":[{"kind":"core.text","version":1,"required":true,"data":{"text":"synthetic"}}],"extensions":{}}});
        let req = s
            .conversation_request(
                ConversationOp::RecordCreate,
                args.as_object().unwrap().clone(),
            )
            .unwrap()
            .request
            .build()
            .unwrap();
        assert_eq!(req.method(), reqwest::Method::POST);
        assert_eq!(
            req.url().as_str(),
            "https://synthetic.invalid/v1/auth/conversations/generic/records/create"
        );
        assert_eq!(
            req.headers()[reqwest::header::AUTHORIZATION],
            "Bearer synthetic-only"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(req.body().unwrap().as_bytes().unwrap()).unwrap(),
            args
        );
        assert!(req.url().query().is_none());
        let req = s
            .conversation_request(
                ConversationOp::RecordList,
                json!({"persona_id":u(3),"after":2,"through":10,"limit":4})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap()
            .request
            .build()
            .unwrap();
        assert_eq!(req.method(), reqwest::Method::GET);
        assert!(req
            .url()
            .query_pairs()
            .any(|(k, v)| k == "through" && v == "10"));
    }
    #[test]
    fn missing_discovery_or_replaced_token_blocks_optional_routes() {
        let mut s = session();
        s.generic_discovery = None;
        assert!(matches!(
            s.conversation_request(ConversationOp::GenericSyncState, Map::new()),
            Err(Error::Protocol)
        ));
        assert!(s
            .conversation_request(ConversationOp::GenericCapabilities, Map::new())
            .is_ok());
        let mut s = session();
        *s.access = "replacement".into();
        assert!(matches!(
            s.conversation_request(ConversationOp::GenericSyncState, Map::new()),
            Err(Error::Protocol)
        ));
        assert!(s
            .conversation_request(ConversationOp::List, Map::new())
            .is_ok());
    }
    #[test]
    fn smaller_negotiated_limits_are_enforced_before_send() {
        let mut s = session();
        s.generic_discovery.as_mut().unwrap().0.limits.content_page = 2;
        assert!(matches!(
            s.conversation_request(
                ConversationOp::RecordList,
                json!({"persona_id":u(3),"limit":4})
                    .as_object()
                    .unwrap()
                    .clone()
            ),
            Err(Error::Protocol)
        ));
    }
    #[test]
    fn old_token_discovery_cannot_replace_current_capabilities_after_refresh() {
        let mut s = session();
        let before = s.generic_discovery.as_ref().unwrap().0.clone();
        for result in [Ok(json!({})), Err(Error::LoginRequired)] {
            let binding = ConversationResponseBinding {
                continuity: s.continuity,
                access: Zeroizing::new("old-token".into()),
                discovery: true,
            };
            assert!(matches!(
                s.finish_conversation(binding, result),
                Err(Error::StaleSession)
            ));
            let preserved = &s.generic_discovery.as_ref().unwrap().0;
            assert_eq!(preserved.features, before.features);
            assert_eq!(preserved.granted_scopes, before.granted_scopes);
            assert_eq!(preserved.limits.content_page, before.limits.content_page);
            assert_eq!(s.access.as_str(), "synthetic-only");
        }
    }
    #[test]
    fn discovery_results_are_bound_and_do_not_mutate_new_credentials() {
        let mut s = session();
        *s.access = "new-token".into();
        let result = s.finish_conversation(
            ConversationResponseBinding {
                continuity: uuid::Uuid::new_v4(),
                access: Zeroizing::new("old-token".into()),
                discovery: true,
            },
            Ok(json!({})),
        );
        assert!(matches!(result, Err(Error::StaleSession)));
        assert_eq!(s.access.as_str(), "new-token");
        assert!(s.generic_discovery.is_some());
    }
    #[test]
    fn active_path_pages_reject_wrong_revision_parent_or_progress() {
        let args = json!({"conversation_id":u(4),"expected_revision":5,"after":0});
        let s = session();
        let e = ResponseExpectation::new(
            ConversationOp::PayloadActivePath,
            args.as_object().unwrap(),
            &s.identity,
            Some(&s.generic_discovery.as_ref().unwrap().0),
        )
        .unwrap();
        let message = json!({"conversation_id":u(4),"message_id":u(7),"parent_id":null,"turn_id":u(6),"role":"user","sequence":1,"record_version":1,"payload":{"protocol_version":1,"blocks":[{"kind":"core.text","version":1,"required":true,"data":{"text":"synthetic"}}],"extensions":{}}});
        let mut r = json!({"revision":5,"head_id":u(7),"items":[message],"next_after":null});
        assert!(e.validate(ConversationOp::PayloadActivePath, &r).is_ok());
        r["revision"] = json!(6);
        assert!(e.validate(ConversationOp::PayloadActivePath, &r).is_err());
        r["revision"] = json!(5);
        r["next_after"] = json!(2);
        assert!(e.validate(ConversationOp::PayloadActivePath, &r).is_err());
        r["next_after"] = json!(null);
        r["items"][0]["parent_id"] = json!(u(9));
        assert!(e.validate(ConversationOp::PayloadActivePath, &r).is_err());
    }
}
