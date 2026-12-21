//! Contract V2 operation ABI (ToastRAM docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md,
//! section 9.2; include/toast_op.h). Polling only: no callbacks cross the
//! boundary, and blocking happens only inside a call's `waitMs`.
//!
//! Operation handles share the account ABI's handle table. Every piece and
//! status is a result handle, read with `toastCopy` and released with
//! `toastRelease` like every other handle.
#![allow(non_snake_case)]

use crate::account::{boundary, insert, remember, Object, State, OBJECTS};
use std::sync::{Arc, Mutex};
use toastlink_core::account::operation::{Operation, Wait, WRITE_MESSAGE};
use toastlink_core::account::Error;

/// Nothing within `waitMs`; call again.
pub const TOAST_OP_WAIT: i32 = 18;
/// This direction has already ended.
pub const TOAST_OP_END: i32 = 19;
/// Longest single wait; callers loop for longer.
const MAX_WAIT_MS: u32 = 60_000;
/// Largest `META` a caller may pass.
const MAX_META: usize = 64 * 1024;

fn account(handle: u64) -> Result<Arc<Mutex<State>>, Error> {
    match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&handle) {
        Some(Object::Client(c)) => Ok(c.clone()),
        _ => Err(Error::Protocol),
    }
}

fn operation(handle: u64) -> Result<Arc<Operation>, Error> {
    match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&handle) {
        Some(Object::Operation(op)) => Ok(op.clone()),
        _ => Err(Error::Protocol),
    }
}

/// Run `f`; WAIT and END come back as their own codes.
fn waiting(f: impl FnOnce() -> Result<i32, Error>) -> i32 {
    let mut code = 0;
    let outcome = boundary(|| {
        code = f()?;
        Ok(())
    });
    if outcome != 0 {
        outcome
    } else {
        code
    }
}

/// Begin an operation. `meta` is the request `META` (camelCase) plus
/// `"service"` and `"operation"`. Returns at once with an operation handle;
/// refusals and failures arrive through `toastOpStatus`.
#[no_mangle]
pub unsafe extern "C" fn toastOpBegin(
    account_handle: u64,
    meta: *const u8,
    metaSize: usize,
    op: *mut u64,
) -> i32 {
    if op.is_null() {
        return 3;
    }
    unsafe {
        *op = 0;
    }
    toastlink_core::account::clear_last_failure();
    let code = boundary(|| {
        if meta.is_null() || metaSize == 0 || metaSize > MAX_META {
            return Err(Error::Protocol);
        }
        let meta = unsafe { std::slice::from_raw_parts(meta, metaSize) };
        let state = account(account_handle)?;
        let begun = {
            let mut guard = state.lock().map_err(|_| Error::Storage)?;
            guard
                .session
                .as_mut()
                .ok_or(Error::LoginRequired)?
                .begin_operation(meta)?
        };
        unsafe {
            *op = insert(Object::Operation(Arc::new(begun)))?;
        }
        Ok(())
    });
    remember(account_handle, code);
    code
}

/// Write input. `flags` bit 0: the data is one whole message (other bits
/// are ignored). Bytes may be accepted in part; `accepted` says how many.
#[no_mangle]
pub unsafe extern "C" fn toastOpWrite(
    op: u64,
    data: *const u8,
    dataSize: usize,
    flags: u32,
    waitMs: u32,
    accepted: *mut usize,
) -> i32 {
    if accepted.is_null() {
        return 3;
    }
    unsafe {
        *accepted = 0;
    }
    waiting(|| {
        if data.is_null() && dataSize != 0 {
            return Err(Error::Protocol);
        }
        let bytes: &[u8] = if dataSize == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data, dataSize) }
        };
        let handle = operation(op)?;
        match handle.write(bytes, flags & WRITE_MESSAGE != 0, waitMs.min(MAX_WAIT_MS))? {
            Wait::Ready(n) => {
                unsafe {
                    *accepted = n;
                }
                Ok(0)
            }
            Wait::Later => Ok(TOAST_OP_WAIT),
            Wait::Ended => Ok(TOAST_OP_END),
        }
    })
}

/// End the input side.
#[no_mangle]
pub extern "C" fn toastOpFinishInput(op: u64) -> i32 {
    waiting(|| match operation(op)?.finish_input()? {
        Wait::Ready(()) | Wait::Later => Ok(0),
        Wait::Ended => Ok(TOAST_OP_END),
    })
}

/// The next output piece. `kind`: 1 output metadata, 2 bytes, 3 one whole
/// message, 4 progress. Release a piece of a kind you do not handle.
#[no_mangle]
pub unsafe extern "C" fn toastOpRead(op: u64, waitMs: u32, piece: *mut u64, kind: *mut u32) -> i32 {
    if piece.is_null() || kind.is_null() {
        return 3;
    }
    unsafe {
        *piece = 0;
        *kind = 0;
    }
    waiting(|| match operation(op)?.read(waitMs.min(MAX_WAIT_MS))? {
        Wait::Ready((k, payload)) => {
            let handle = insert(Object::Bytes(payload))?;
            unsafe {
                *piece = handle;
                *kind = k;
            }
            Ok(0)
        }
        Wait::Later => Ok(TOAST_OP_WAIT),
        Wait::Ended => Ok(TOAST_OP_END),
    })
}

/// The terminal status JSON (`status`, `error`, `reason`, `result`, ...),
/// or `TOAST_OP_WAIT` until it is known.
#[no_mangle]
pub unsafe extern "C" fn toastOpStatus(op: u64, waitMs: u32, status: *mut u64) -> i32 {
    if status.is_null() {
        return 3;
    }
    unsafe {
        *status = 0;
    }
    waiting(|| match operation(op)?.status(waitMs.min(MAX_WAIT_MS)) {
        Wait::Ready(value) => {
            let bytes = serde_json::to_vec(&value).map_err(|_| Error::Protocol)?;
            let handle = insert(Object::Bytes(bytes))?;
            unsafe {
                *status = handle;
            }
            Ok(0)
        }
        Wait::Later | Wait::Ended => Ok(TOAST_OP_WAIT),
    })
}

/// Cancel from any thread, at any time. Repeating it is harmless.
#[no_mangle]
pub extern "C" fn toastOpCancel(op: u64) -> i32 {
    boundary(|| {
        operation(op)?.cancel();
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
