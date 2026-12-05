//! Provider-neutral V1 payload validation and interoperable checkpoint commitments.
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
pub(crate) fn namespace(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && s.split('.').all(|part| !part.is_empty())
}
pub(crate) fn depth(v: &Value, remaining: usize) -> bool {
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
    /// Validates core block schemas but never grants tool execution rights.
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
        if self.extensions.len() > 64 || self.extensions.keys().any(|k| !namespace(k)) {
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
        for block in &self.blocks {
            validate_core_block(block)?;
            validate_numbers(&block.data)?;
        }
        if self.extensions.values().any(|v| !depth(v, MAX_DEPTH)) {
            return Err(ValidationError::TooLarge);
        }
        for value in self.extensions.values() {
            validate_numbers(value)?;
        }
        let bytes = canonical_payload(self)?;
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
        let payload: Self =
            serde_json::from_value(parse_json_strict(bytes, max_bytes.min(MAX_PAYLOAD_BYTES))?)
                .map_err(|_| ValidationError::Invalid)?;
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

/// Strict JSON parser rejecting duplicate object keys at every depth. Metadata
/// integers remain exact i64/u64; the narrower JCS rule applies inside payloads.
pub fn parse_json_strict(bytes: &[u8], max: usize) -> Result<Value, ValidationError> {
    use serde::de::{self, MapAccess, SeqAccess, Visitor};
    use std::fmt;
    struct Strict(Value);
    impl<'de> Deserialize<'de> for Strict {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Strict;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("strict JSON")
                }
                fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| Strict(Value::Number(n)))
                        .ok_or_else(|| E::custom("invalid number"))
                }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_none<E: de::Error>(self) -> Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                    let mut values = Vec::new();
                    while let Some(Strict(v)) = a.next_element::<Strict>()? {
                        values.push(v);
                    }
                    Ok(Strict(Value::Array(values)))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                    let mut values = serde_json::Map::new();
                    while let Some(k) = a.next_key::<String>()? {
                        if values.contains_key(&k) {
                            return Err(de::Error::custom("duplicate key"));
                        }
                        let Strict(v) = a.next_value::<Strict>()?;
                        values.insert(k, v);
                    }
                    Ok(Strict(Value::Object(values)))
                }
            }
            d.deserialize_any(V)
        }
    }
    if bytes.len() > max {
        return Err(ValidationError::TooLarge);
    }
    serde_json::from_slice::<Strict>(bytes)
        .map(|s| s.0)
        .map_err(|_| ValidationError::Invalid)
}

fn validate_numbers(v: &Value) -> Result<(), ValidationError> {
    match v {
        Value::Number(n) => {
            if n.as_i64()
                .is_some_and(|n| !(-9007199254740991..=9007199254740991).contains(&n))
                || n.as_u64().is_some_and(|n| n > 9007199254740991)
            {
                return Err(ValidationError::Invalid);
            }
        }
        Value::Array(a) => {
            for v in a {
                validate_numbers(v)?;
            }
        }
        Value::Object(o) => {
            for v in o.values() {
                validate_numbers(v)?;
            }
        }
        _ => (),
    }
    Ok(())
}
fn validate_core_block(b: &ContentBlock) -> Result<(), ValidationError> {
    if b.version != 1 {
        return Ok(());
    } // unknown optional versions stay opaque
    let keys = |expected: &[&str]| {
        b.data.as_object().is_some_and(|o| {
            o.len() == expected.len() && expected.iter().all(|k| o.contains_key(*k))
        })
    };
    let valid = match b.kind.as_str() {
        "core.text" => keys(&["text"]) && b.data["text"].is_string(),
        "core.tool_call" => {
            keys(&["call_id", "name", "arguments"])
                && canonical_uuid(&b.data["call_id"])
                && b.data["name"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 128)
                && b.data["arguments"].is_object()
        }
        "core.tool_result" => {
            keys(&["call_id", "status", "result"])
                && canonical_uuid(&b.data["call_id"])
                && matches!(b.data["status"].as_str(), Some("ok" | "error" | "unknown"))
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(ValidationError::Invalid)
    }
}
pub(crate) fn canonical_uuid(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| Uuid::parse_str(s).is_ok_and(|u| !u.is_nil() && u.to_string() == s))
}
/// RFC8785 canonical payload bytes. Not a general serializer for exact database
/// integers outside the JCS safe integer range.
pub fn canonical_payload(p: &Payload) -> Result<Vec<u8>, ValidationError> {
    let v = serde_json::to_value(p).map_err(|_| ValidationError::Invalid)?;
    validate_numbers(&v)?;
    serde_json_canonicalizer::to_vec(&v).map_err(|_| ValidationError::Invalid)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageRecord {
    pub message_id: Uuid,
    pub sequence: u64,
    pub record_version: u32,
}
/// Stable binary coverage commitment, never ordinary JSON hashing.
pub fn coverage_commitment(
    account: Uuid,
    persona: Uuid,
    conversation: Uuid,
    records: &[CoverageRecord],
) -> Result<String, ValidationError> {
    use sha2::{Digest, Sha256};
    if [account, persona, conversation].iter().any(Uuid::is_nil)
        || records.is_empty()
        || records.len() > 4096
    {
        return Err(ValidationError::Invalid);
    }
    let mut ids = BTreeSet::new();
    let mut h = Sha256::new();
    h.update(b"ToastRAM:context-coverage:v1\0");
    for u in [account, persona, conversation] {
        h.update(u.as_bytes());
    }
    h.update((records.len() as u32).to_be_bytes());
    let mut previous = 0;
    for r in records {
        if r.message_id.is_nil()
            || !ids.insert(r.message_id)
            || r.sequence <= previous
            || r.sequence >= i64::MAX as u64
            || r.record_version != 1
        {
            return Err(ValidationError::Invalid);
        }
        previous = r.sequence;
        h.update(r.message_id.as_bytes());
        h.update(r.sequence.to_be_bytes());
        h.update(r.record_version.to_be_bytes());
    }
    Ok(format!("{:x}", h.finalize()))
}
/// Caller supplies fresh 32-byte CSPRNG salt once and retains it for exact retry.
pub fn payload_commitment(p: &Payload, salt: &[u8; 32]) -> Result<String, ValidationError> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"ToastRAM:checkpoint-payload:v1\0");
    h.update(salt);
    h.update(canonical_payload(p)?);
    Ok(format!("{:x}", h.finalize()))
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use serde_json::json;
    fn uid(n: u128) -> Uuid {
        Uuid::parse_str(&format!("00000000-0000-4000-8000-{n:012x}")).unwrap()
    }
    fn p() -> Payload {
        serde_json::from_value(json!({"protocol_version":1,"blocks":[{"kind":"core.text","version":1,"required":true,"data":{"text":"synthetic"}}],"extensions":{}})).unwrap()
    }
    #[test]
    fn published_commitment_vectors_match() {
        let mut salt = [0u8; 32];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(
            payload_commitment(&p(), &salt).unwrap(),
            "5dcb3850a6bb1a2430b664efdb46adb224dd2b4bff749fb1869b751d2d2a24ca"
        );
        let records = [CoverageRecord {
            message_id: uid(7),
            sequence: 1,
            record_version: 1,
        }];
        assert_eq!(
            coverage_commitment(uid(1), uid(3), uid(4), &records).unwrap(),
            "5747884bc3ffabcb941ec8fd0b194f0cb200e576957703d82ccd567260d704b7"
        );
        assert_ne!(
            coverage_commitment(uid(2), uid(3), uid(4), &records).unwrap(),
            coverage_commitment(uid(1), uid(3), uid(4), &records).unwrap()
        );
    }
    #[test]
    fn duplicate_keys_surrogates_and_trailing_data_are_rejected() {
        for raw in [
            br#"{"data":{"x":1,"x":2}}"#.as_slice(),
            br#"{"x":[{"a":1,"\u0061":2}]}"#,
            br#"{"x":"\ud800"}"#,
            b"{} null",
            b"NaN",
        ] {
            assert!(parse_json_strict(raw, 4096).is_err());
        }
        assert_eq!(
            parse_json_strict(b"9223372036854775806", 4096)
                .unwrap()
                .as_u64(),
            Some(9223372036854775806)
        );
    }
    #[test]
    fn jcs_utf16_sort_numbers_and_safe_integer_policy() {
        let mut p = p();
        p.extensions.insert(
            "example.numbers".into(),
            json!({"\u{e000}":1,"\u{10000}":2,"negative_zero":-0.0,"small":1e-7,"large":1e20}),
        );
        let canonical = String::from_utf8(canonical_payload(&p).unwrap()).unwrap();
        assert!(canonical.find('\u{10000}').unwrap() < canonical.find('\u{e000}').unwrap());
        assert!(canonical.contains("\"negative_zero\":0"));
        assert!(canonical.contains("\"small\":1e-7"));
        assert!(canonical.contains("\"large\":100000000000000000000"));
        p.extensions
            .insert("example.unsafe".into(), json!(9007199254740992u64));
        assert!(canonical_payload(&p).is_err());
    }
    #[test]
    fn optional_core_blocks_still_require_valid_core_schema() {
        let mut p = p();
        p.blocks[0].required = false;
        p.blocks[0].data = json!({"text":7});
        let c = Capabilities {
            protocol_versions: [1].into(),
            ..Capabilities::default()
        };
        assert_eq!(p.validate(&c, 4096), Err(ValidationError::Invalid));
    }
    #[test]
    fn coverage_rejects_duplicate_unordered_and_invalid_versions() {
        let mut records = vec![
            CoverageRecord {
                message_id: uid(7),
                sequence: 1,
                record_version: 1,
            },
            CoverageRecord {
                message_id: uid(8),
                sequence: 2,
                record_version: 1,
            },
        ];
        assert!(coverage_commitment(uid(1), uid(3), uid(4), &records).is_ok());
        records[1].sequence = 1;
        assert!(coverage_commitment(uid(1), uid(3), uid(4), &records).is_err());
        records[1].sequence = 2;
        records[1].message_id = uid(7);
        assert!(coverage_commitment(uid(1), uid(3), uid(4), &records).is_err());
        records[1].message_id = uid(8);
        records[1].record_version = 2;
        assert!(coverage_commitment(uid(1), uid(3), uid(4), &records).is_err());
    }
}
