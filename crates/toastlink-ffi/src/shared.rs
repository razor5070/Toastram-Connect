//! Functions shared by every area (include/toast.h): the build's identity,
//! and the one copy and release pair for the whole handle table
//! (ToastRAM contract V2, sections 9.2 and 9.4).
#![allow(non_snake_case)]

use crate::account::{boundary, insert, Object};
use serde_json::{json, Value};
use std::sync::LazyLock;
use toastlink_core::account::Error;

/// The function schema generated from the public headers
/// (scripts/function_schema.py); CI fails when it is stale or when this
/// library's exports differ from it.
pub(crate) const FUNCTION_SCHEMA: &str = include_str!("../../../schema/function-schema.json");

static SCHEMA_ID: LazyLock<String> = LazyLock::new(|| {
    serde_json::from_str::<Value>(FUNCTION_SCHEMA)
        .ok()
        .and_then(|schema| schema["schemaId"].as_str().map(str::to_owned))
        .unwrap_or_default()
});

fn version() -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "schemaId": *SCHEMA_ID,
        "transports": [toastlink_core::account::operation::TRANSPORT],
    })
}

/// This build: `{"version","schemaId","transports"}` as a result handle.
#[no_mangle]
pub unsafe extern "C" fn toastVersion(result: *mut u64) -> i32 {
    if result.is_null() {
        return 3;
    }
    unsafe {
        *result = 0;
    }
    boundary(|| {
        let bytes = serde_json::to_vec(&version()).map_err(|_| Error::Protocol)?;
        let handle = insert(Object::Bytes(bytes))?;
        unsafe {
            *result = handle;
        }
        Ok(())
    })
}

/// Copy a result handle's bytes. Capacity zero asks for the size.
#[no_mangle]
pub unsafe extern "C" fn toastCopy(
    result: u64,
    destination: *mut u8,
    capacity: usize,
    size: *mut usize,
) -> i32 {
    unsafe { crate::account::toast_account_v2_copy(result, destination, capacity, size) }
}

/// Release any handle exactly once. Releasing an open operation cancels it.
#[no_mangle]
pub extern "C" fn toastRelease(handle: u64) -> i32 {
    crate::account::toast_account_v2_release(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// The embedded schema's ID is the hash of its own ABI content, computed
    /// as scripts/function_schema.py does: a hand edit cannot slip through.
    #[test]
    fn schema_id_matches_the_schema() {
        let schema: Value = serde_json::from_str(FUNCTION_SCHEMA).unwrap();
        let functions: Vec<Value> = schema["functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let params: Vec<Value> = f["params"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p["type"].clone())
                    .collect();
                json!({"name": f["name"], "returns": f["returns"], "params": params})
            })
            .collect();
        let constants: Vec<Value> = schema["constants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| json!({"name": c["name"], "value": c["value"]}))
            .collect();
        let identity = json!({"functions": functions, "constants": constants});
        let canonical = serde_json_canonicalizer::to_string(&identity).unwrap();
        let digest = format!("{:x}", Sha256::digest(canonical.as_bytes()));
        assert_eq!(schema["schemaId"], json!(format!("fs-{}", &digest[..16])));
        assert_eq!(schema["sdkVersion"], json!(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn version_names_the_schema_and_transport() {
        let value = version();
        assert!(value["schemaId"].as_str().unwrap().starts_with("fs-"));
        assert_eq!(value["transports"], json!([2]));
    }
}
