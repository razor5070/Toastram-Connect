//! JSON seen by developers is camelCase (ToastRAM contract V2, section 9.3;
//! rename table decision D1, approved 2026-12-24). The server's wire JSON
//! keeps snake_case: requests are translated on the way in, results on the
//! way out. There is no compatibility layer: a snake_case key or an old op
//! name in a request is refused.
use serde_json::{Map, Value};
use toastlink_core::account::Error;

/// Data that belongs to someone else passes through untouched, both ways:
/// plugin data, application data, provider-format chat messages and
/// conversation payload content. The key itself is still translated.
const UNTOUCHED: &[&str] = &[
    "args",
    "options",
    "result",
    "extensions",
    "schemas",
    "evidence",
    "messages",
    "payload",
    "content",
    "call",
    // Avatar animation maps are keyed by state names ("arms_crossed"),
    // which are data, not fields.
    "frames",
    "frame_ms",
    "frameMs",
];

/// Descriptive op names (decision D4): the public name and the wire name.
/// The wire names are refused as public names.
const OPS: &[(&str, &str)] = &[
    ("pollAuthorization", "poll"),
    ("restoreSession", "restore"),
    ("getIdentity", "identity"),
    ("signOut", "disconnect"),
    ("getPersona", "persona"),
    ("personaVisuals", "visuals"),
    ("createBlankPersona", "blank"),
    ("generatePersona", "generate"),
    ("activatePersona", "activate"),
    ("updatePersona", "update"),
    ("searchMemories", "search"),
    ("prepareChat", "prepare"),
];

fn is_word(key: &str) -> bool {
    key.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && key.chars().all(|c| c.is_ascii_alphanumeric())
}

/// `personaId` to `persona_id`. Refuses anything that is not a camelCase
/// identifier (underscores included).
fn snake(key: &str) -> Result<String, Error> {
    if !is_word(key) {
        return Err(Error::Protocol);
    }
    let mut out = String::with_capacity(key.len() + 4);
    for c in key.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// `persona_id` to `personaId`. Keys that are not snake_case identifiers
/// (IDs, names, keys that are already one word) stay as they are.
fn camel(key: &str) -> String {
    let snake_id = key.contains('_')
        && key.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !key.ends_with('_')
        && !key.contains("__");
    if !snake_id {
        return key.to_owned();
    }
    let mut out = String::with_capacity(key.len());
    let mut upper = false;
    for c in key.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn request_value(value: Value) -> Result<Value, Error> {
    Ok(match value {
        Value::Object(map) => Value::Object(request_map(map)?),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(request_value)
                .collect::<Result<_, _>>()?,
        ),
        other => other,
    })
}

fn request_map(map: Map<String, Value>) -> Result<Map<String, Value>, Error> {
    let mut out = Map::with_capacity(map.len());
    for (key, value) in map {
        let wire = snake(&key)?;
        let value = if UNTOUCHED.contains(&key.as_str()) {
            value
        } else {
            request_value(value)?
        };
        if out.insert(wire, value).is_some() {
            return Err(Error::Protocol);
        }
    }
    Ok(out)
}

/// The public op name to the wire's.
fn op_name(name: &str) -> Result<String, Error> {
    if let Some((_, wire)) = OPS.iter().find(|(public, _)| *public == name) {
        return Ok((*wire).to_owned());
    }
    if OPS.iter().any(|(_, wire)| *wire == name) {
        return Err(Error::Protocol);
    }
    snake(name)
}

/// An account request (`toastAccountCall`) in the wire's spelling: keys,
/// the op name and a conversation's action. The conversation op's `args`
/// are first-party fields and are translated too, except payload content.
pub(crate) fn account_request(value: Value) -> Result<Value, Error> {
    let Value::Object(mut map) = value else {
        return Err(Error::Protocol);
    };
    let op = match map.remove("op") {
        Some(Value::String(op)) => op_name(&op)?,
        _ => return Err(Error::Protocol),
    };
    let conversation = op == "conversation";
    let action = if conversation {
        match map.remove("action") {
            Some(Value::String(action)) => Some(snake(&action)?),
            Some(_) => return Err(Error::Protocol),
            None => None,
        }
    } else {
        None
    };
    let args = if conversation {
        map.remove("args")
    } else {
        None
    };
    let mut wire = request_map(map)?;
    wire.insert("op".to_owned(), Value::String(op));
    if let Some(action) = action {
        wire.insert("action".to_owned(), Value::String(action));
    }
    if let Some(args) = args {
        wire.insert("args".to_owned(), request_value(args)?);
    }
    Ok(Value::Object(wire))
}

/// Any other request object (open options, relay calls).
pub(crate) fn request(value: Value) -> Result<Value, Error> {
    match value {
        Value::Object(_) => request_value(value),
        _ => Err(Error::Protocol),
    }
}

/// A result in the public spelling.
pub(crate) fn result(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    let value = if UNTOUCHED.contains(&key.as_str()) {
                        value
                    } else {
                        result(value)
                    };
                    (camel(&key), value)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(result).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requests_take_camel_case_only() {
        let wire = account_request(json!({
            "op": "saveMemory", "personaId": "p", "originKind": "chat",
            "content": {"keep_me": 1}
        }))
        .unwrap();
        assert_eq!(
            wire,
            json!({"op": "save_memory", "persona_id": "p", "origin_kind": "chat",
                   "content": {"keep_me": 1}})
        );
        assert!(account_request(json!({"op": "save_memory"})).is_err());
        assert!(account_request(json!({"op": "saveMemory", "persona_id": "p"})).is_err());
        assert!(account_request(json!({"op": "saveMemory", "PersonaId": "p"})).is_err());
    }

    #[test]
    fn descriptive_names_replace_the_old_ones() {
        assert_eq!(
            account_request(json!({"op": "searchMemories"})).unwrap()["op"],
            "search"
        );
        assert_eq!(
            account_request(json!({"op": "signOut"})).unwrap()["op"],
            "disconnect"
        );
        for old in ["search", "disconnect", "poll", "blank", "prepare"] {
            assert!(account_request(json!({"op": old})).is_err(), "{old}");
        }
        assert_eq!(
            account_request(json!({"op": "forgetLocal"})).unwrap()["op"],
            "forget_local"
        );
    }

    #[test]
    fn conversations_translate_action_and_args_but_not_payloads() {
        let wire = account_request(json!({
            "op": "conversation", "action": "payloadAppend",
            "args": {"conversationId": "c", "payload": {"user_data": [1]}}
        }))
        .unwrap();
        assert_eq!(wire["action"], "payload_append");
        assert_eq!(
            wire["args"],
            json!({"conversation_id": "c", "payload": {"user_data": [1]}})
        );
        assert!(account_request(json!({"op": "conversation", "action": "active_path"})).is_err());
    }

    #[test]
    fn nested_fields_are_translated() {
        let wire = account_request(json!({
            "op": "personaContext", "turn": {"conversationId": "c"},
            "messages": [{"tool_calls": []}]
        }))
        .unwrap();
        assert_eq!(wire["turn"], json!({"conversation_id": "c"}));
        assert_eq!(wire["messages"], json!([{"tool_calls": []}]));
    }

    #[test]
    fn results_become_camel_case_except_data() {
        let out = result(json!({
            "user_code": "X", "data_base64": "AA", "sha256": "h",
            "items": [{"persona_id": "p", "result": {"raw_key": 1}}],
            "4f0e-uuid": {"next_after": 2}, "Mixed_Key": 1,
            "manifest": {"frames": {"arms_crossed": [{"x": 0}]}},
            "playback": {"frame_ms": {"eye_roll": 170}}
        }));
        assert_eq!(
            out,
            json!({
                "userCode": "X", "dataBase64": "AA", "sha256": "h",
                "items": [{"personaId": "p", "result": {"raw_key": 1}}],
                "4f0e-uuid": {"nextAfter": 2}, "Mixed_Key": 1,
                "manifest": {"frames": {"arms_crossed": [{"x": 0}]}},
                "playback": {"frameMs": {"eye_roll": 170}}
            })
        );
    }

    #[test]
    fn round_trips_are_exact() {
        for key in [
            "persona_id",
            "knowledge_budget_tokens",
            "data_base64",
            "ca_pem",
            "if_cache_key",
        ] {
            assert_eq!(snake(&camel(key)).unwrap(), key);
        }
    }
}
