//! Provider-neutral local validation primitives. Wire endpoints remain unassigned.
//! These types confer neither authorization nor durable persistence.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const MAX_PAYLOAD_BYTES: usize = 9 * 1024 * 1024;
pub const MAX_BLOCKS: usize = 256;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    Unsupported,
    Invalid,
    TooLarge,
    Binding,
}

/// Host-supported semantics intersect server-advertised semantics. Missing
/// discovery means no optional capabilities, never inferred support or consent.
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub protocol_versions: BTreeSet<u16>,
    pub block_types: BTreeSet<String>,
    pub checkpoint_formats: BTreeSet<String>,
}
impl Capabilities {
    pub fn negotiate(&self, server: Option<&Self>) -> Self {
        let Some(server) = server else {
            return Self::default();
        };
        Self {
            protocol_versions: self
                .protocol_versions
                .intersection(&server.protocol_versions)
                .copied()
                .collect(),
            block_types: self
                .block_types
                .intersection(&server.block_types)
                .cloned()
                .collect(),
            checkpoint_formats: self
                .checkpoint_formats
                .intersection(&server.checkpoint_formats)
                .cloned()
                .collect(),
        }
    }
}

/// Unknown optional block content is retained as JSON without interpretation.
/// Names and shape are a proposed SDK contract, not a deployed server schema.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBlock {
    pub kind: String,
    pub version: u16,
    pub required: bool,
    pub data: Value,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub protocol_version: u16,
    pub blocks: Vec<ContentBlock>,
    pub extensions: BTreeMap<String, Value>,
}
fn namespace(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && s.split('.').all(|part| !part.is_empty())
}
fn depth(v: &Value, remaining: usize) -> bool {
    if remaining == 0 {
        return false;
    }
    match v {
        Value::Array(a) => a.iter().all(|v| depth(v, remaining - 1)),
        Value::Object(o) => o.values().all(|v| depth(v, remaining - 1)),
        _ => true,
    }
}
impl Payload {
    /// Validate on the host before giving a payload to a provider or plugin.
    /// Does not validate tool execution rights or interpret extension content.
    pub fn validate(
        &self,
        negotiated: &Capabilities,
        max_bytes: usize,
    ) -> Result<(), ValidationError> {
        if !negotiated
            .protocol_versions
            .contains(&self.protocol_version)
        {
            return Err(ValidationError::Unsupported);
        }
        if self.blocks.is_empty() || self.blocks.len() > MAX_BLOCKS {
            return Err(ValidationError::Invalid);
        }
        if self.extensions.keys().any(|k| !namespace(k)) {
            return Err(ValidationError::Invalid);
        }
        for block in &self.blocks {
            if block.version == 0 || !namespace(&block.kind) {
                return Err(ValidationError::Invalid);
            }
            // Version is part of the negotiated identifier; v1 support cannot
            // accidentally authorize an unknown version of required semantics.
            let semantic = format!("{}@{}", block.kind, block.version);
            if block.required && !negotiated.block_types.contains(&semantic) {
                return Err(ValidationError::Unsupported);
            }
            if !depth(&block.data, MAX_DEPTH) {
                return Err(ValidationError::TooLarge);
            }
        }
        if self.extensions.values().any(|v| !depth(v, MAX_DEPTH)) {
            return Err(ValidationError::TooLarge);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| ValidationError::Invalid)?;
        if bytes.len() > max_bytes.min(MAX_PAYLOAD_BYTES) {
            return Err(ValidationError::TooLarge);
        }
        Ok(())
    }
    /// Bounded parsing before allocating arbitrary application content. Serde's
    /// own recursion guard also applies. Never include input in error strings.
    pub fn parse(
        bytes: &[u8],
        negotiated: &Capabilities,
        max_bytes: usize,
    ) -> Result<Self, ValidationError> {
        if bytes.len() > max_bytes.min(MAX_PAYLOAD_BYTES) {
            return Err(ValidationError::TooLarge);
        }
        let payload: Self = serde_json::from_slice(bytes).map_err(|_| ValidationError::Invalid)?;
        payload.validate(negotiated, max_bytes)?;
        Ok(payload)
    }
}

/// Local expected binding, populated from the exact retained request. A matching
/// receipt is necessary, not sufficient: authenticated transport and server
/// commit semantics must also be established before activating a checkpoint.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointBinding {
    pub operation_id: Uuid,
    pub account_id: Uuid,
    pub device_id: Uuid,
    pub persona_id: Uuid,
    pub conversation_id: Uuid,
    pub checkpoint_id: Uuid,
    pub coverage_commitment: String,
    pub payload_commitment: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointReceipt {
    pub binding: CheckpointBinding,
    pub committed_revision: u64,
}
impl CheckpointReceipt {
    pub fn validate(&self, expected: &CheckpointBinding) -> Result<(), ValidationError> {
        let digest = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.committed_revision == 0
            || self.committed_revision >= i64::MAX as u64
            || !digest(&self.binding.coverage_commitment)
            || !digest(&self.binding.payload_commitment)
        {
            return Err(ValidationError::Invalid);
        }
        if &self.binding != expected {
            return Err(ValidationError::Binding);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn caps() -> Capabilities {
        Capabilities {
            protocol_versions: [1].into(),
            block_types: ["core.text@1".to_owned()].into(),
            checkpoint_formats: BTreeSet::new(),
        }
    }
    fn payload() -> Payload {
        Payload {
            protocol_version: 1,
            blocks: vec![ContentBlock {
                kind: "core.text".into(),
                version: 1,
                required: true,
                data: json!({"text":"synthetic"}),
            }],
            extensions: BTreeMap::new(),
        }
    }
    #[test]
    fn missing_discovery_never_enables_optional_support() {
        assert!(caps().negotiate(None).protocol_versions.is_empty());
        assert_eq!(
            payload().validate(&caps().negotiate(None), 4096),
            Err(ValidationError::Unsupported)
        );
        let mut server = caps();
        server.protocol_versions.insert(2);
        assert_eq!(
            caps().negotiate(Some(&server)).protocol_versions,
            [1].into()
        );
    }
    #[test]
    fn unknown_optional_extensions_round_trip_without_execution() {
        let mut p = payload();
        p.blocks.push(ContentBlock {
            kind: "example.future".into(),
            version: 7,
            required: false,
            data: json!({"tool":"do not execute", "nested":[null,42]}),
        });
        p.extensions
            .insert("example.plugin".into(), json!({"opaque":true}));
        let raw = serde_json::to_vec(&p).unwrap();
        let parsed = Payload::parse(&raw, &caps(), 4096).unwrap();
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::to_value(p).unwrap()
        );
    }
    #[test]
    fn required_unknown_semantics_and_versions_fail_closed() {
        let mut p = payload();
        p.blocks[0].version = 2;
        assert_eq!(p.validate(&caps(), 4096), Err(ValidationError::Unsupported));
        p.blocks[0].version = 1;
        p.blocks[0].kind = "example.future".into();
        assert_eq!(p.validate(&caps(), 4096), Err(ValidationError::Unsupported));
    }
    #[test]
    fn bounds_and_namespaces_are_enforced() {
        let mut p = payload();
        assert_eq!(p.validate(&caps(), 1), Err(ValidationError::TooLarge));
        p.extensions.insert("not namespaced".into(), json!(0));
        assert_eq!(p.validate(&caps(), 4096), Err(ValidationError::Invalid));
        p.extensions.clear();
        let mut nested = json!(0);
        for _ in 0..MAX_DEPTH {
            nested = json!([nested]);
        }
        p.blocks[0].data = nested;
        assert_eq!(
            p.validate(&caps(), MAX_PAYLOAD_BYTES),
            Err(ValidationError::TooLarge)
        );
    }
    #[test]
    fn parser_rejects_oversize_and_unknown_envelope_fields() {
        assert!(matches!(
            Payload::parse(b"1234", &caps(), 3),
            Err(ValidationError::TooLarge)
        ));
        let mut value = serde_json::to_value(payload()).unwrap();
        value["url"] = json!("https://untrusted.invalid");
        assert!(matches!(
            Payload::parse(&serde_json::to_vec(&value).unwrap(), &caps(), 4096),
            Err(ValidationError::Invalid)
        ));
    }
    #[test]
    fn receipt_must_match_exact_request_not_just_checkpoint_id() {
        let binding = CheckpointBinding {
            operation_id: Uuid::new_v4(),
            account_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            persona_id: Uuid::new_v4(),
            conversation_id: Uuid::new_v4(),
            checkpoint_id: Uuid::new_v4(),
            coverage_commitment: "a".repeat(64),
            payload_commitment: "b".repeat(64),
        };
        let mut receipt = CheckpointReceipt {
            binding: binding.clone(),
            committed_revision: 2,
        };
        assert_eq!(receipt.validate(&binding), Ok(()));
        receipt.binding.operation_id = Uuid::new_v4();
        assert_eq!(receipt.validate(&binding), Err(ValidationError::Binding));
        receipt.binding = binding.clone();
        receipt.committed_revision = 0;
        assert_eq!(receipt.validate(&binding), Err(ValidationError::Invalid));
    }
}
