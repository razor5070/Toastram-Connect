//! Plugin scopes. Plugin services themselves travel as contract V2
//! operations (`operation.rs`); the V1 service calls were removed in the SDK
//! reset (ToastRAM docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md, section 12).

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
}
