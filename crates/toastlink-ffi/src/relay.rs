//! The relay area (include/toast_relay.h): the account-published inference
//! relay. Handles share the one table: results are copied with toastCopy
//! and every handle released with toastRelease. Call results are camelCase;
//! chat requests and stream events are provider format and pass untouched.
#![allow(non_snake_case)]
use crate::account::{boundary, input, insert, remember, Object, State, OBJECTS};
use serde::Deserialize;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use toastlink_core::account::Error;
use toastlink_core::relay::{Next, Relay};

/// No event arrived within the wait; call next again (TOAST_WAIT).
pub const TOAST_WAIT: i32 = 18;
/// The stream has ended; its terminal event was already returned (TOAST_END).
pub const TOAST_END: i32 = 19;
const MAX_WAIT_MS: u32 = 60_000;
const MAX_CHAT: usize = 64 * 1024 * 1024;

fn account(handle: u64) -> Result<Arc<Mutex<State>>, Error> {
    match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&handle) {
        Some(Object::Client(c)) => Ok(c.clone()),
        _ => Err(Error::Protocol),
    }
}

fn relay(handle: u64) -> Result<(Arc<Relay>, Arc<Mutex<State>>), Error> {
    match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&handle) {
        Some(Object::Relay(r, a)) => Ok((r.clone(), a.clone())),
        _ => Err(Error::Protocol),
    }
}

fn bytes(value: &Value) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::Protocol)
}

/// Find the account's published inference relay. 12: none published, or
/// this device has no `inference` scope.
#[no_mangle]
pub unsafe extern "C" fn toastRelayOpen(account_handle: u64, out: *mut u64) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    toastlink_core::account::clear_last_failure();
    let code = boundary(|| {
        let state = account(account_handle)?;
        let relay = {
            let mut guard = state.lock().map_err(|_| Error::Storage)?;
            Relay::discover(guard.session.as_mut().ok_or(Error::LoginRequired)?)?
        };
        unsafe {
            *out = insert(Object::Relay(Arc::new(relay), state))?;
        }
        Ok(())
    });
    remember(account_handle, code);
    code
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Endpoint,
    Models,
    Model { model: String },
}

/// `{"op":"endpoint"}`, `{"op":"models"}` or `{"op":"model","model":name}`.
#[no_mangle]
pub unsafe extern "C" fn toastRelayCall(
    handle: u64,
    data: *const u8,
    len: usize,
    out: *mut u64,
) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    toastlink_core::account::clear_last_failure();
    let code = boundary(|| {
        let raw: Value =
            serde_json::from_slice(unsafe { input(data, len)? }).map_err(|_| Error::Protocol)?;
        let op: Op =
            serde_json::from_value(crate::keys::request(raw)?).map_err(|_| Error::Protocol)?;
        let (relay, state) = relay(handle)?;
        let result = match op {
            Op::Endpoint => {
                let e = relay.endpoint();
                serde_json::json!({"service": e.service, "origin": e.origin,
                                   "ca_sha256": e.ca_sha256})
            }
            Op::Models | Op::Model { .. } => {
                let mut guard = state.lock().map_err(|_| Error::Storage)?;
                let session = guard.session.as_mut().ok_or(Error::LoginRequired)?;
                match op {
                    Op::Model { model } => relay.model(session, &model)?,
                    _ => relay.models(session)?,
                }
            }
        };
        unsafe {
            *out = insert(Object::Bytes(bytes(&crate::keys::result(result))?))?;
        }
        Ok(())
    });
    remember(handle, code);
    code
}

/// Start a streamed chat with a core request (no `toastram` block). Returns
/// at once with a stream handle; read it with toastRelayNext.
#[no_mangle]
pub unsafe extern "C" fn toastRelayChat(
    handle: u64,
    data: *const u8,
    len: usize,
    out: *mut u64,
) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    toastlink_core::account::clear_last_failure();
    let code = boundary(|| {
        if data.is_null() || len == 0 || len > MAX_CHAT {
            return Err(Error::Protocol);
        }
        let raw = unsafe { std::slice::from_raw_parts(data, len) };
        let request = toastlink_core::payload::parse_json_strict(raw, MAX_CHAT)
            .map_err(|_| Error::Protocol)?;
        let (relay, state) = relay(handle)?;
        let stream = {
            let mut guard = state.lock().map_err(|_| Error::Storage)?;
            relay.chat(
                guard.session.as_mut().ok_or(Error::LoginRequired)?,
                &request,
            )?
        };
        let canceller = stream.canceller();
        unsafe {
            *out = insert(Object::Stream(Arc::new(Mutex::new(stream)), canceller))?;
        }
        Ok(())
    });
    remember(handle, code);
    code
}

/// Wait up to `waitMs` (at most 60000) for the next event. 0 with an
/// event handle; TOAST_WAIT when none arrived yet; TOAST_END after the
/// terminal event.
#[no_mangle]
pub unsafe extern "C" fn toastRelayNext(stream: u64, waitMs: u32, out: *mut u64) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    let mut status = 0;
    let code = boundary(|| {
        if waitMs > MAX_WAIT_MS {
            return Err(Error::Protocol);
        }
        let stream = match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&stream) {
            Some(Object::Stream(s, _)) => s.clone(),
            _ => return Err(Error::Protocol),
        };
        // One reader at a time; a second concurrent reader is refused.
        let mut guard = stream.try_lock().map_err(|_| Error::Protocol)?;
        match guard.next(Duration::from_millis(u64::from(waitMs)))? {
            Next::Event(event) => unsafe {
                *out = insert(Object::Bytes(bytes(&event)?))?;
            },
            Next::Timeout => status = TOAST_WAIT,
            Next::End => status = TOAST_END,
        }
        Ok(())
    });
    if code != 0 {
        code
    } else {
        status
    }
}

/// Cancel from any thread: the connection closes at once and the next
/// event is `done` with `finish: cancelled`. Repeating it is harmless.
#[no_mangle]
pub extern "C" fn toastRelayCancel(stream: u64) -> i32 {
    boundary(
        || match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&stream) {
            Some(Object::Stream(_, canceller)) => {
                canceller.cancel();
                Ok(())
            }
            _ => Err(Error::Protocol),
        },
    )
}
