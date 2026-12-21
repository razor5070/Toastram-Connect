//! C ABI bridge for ToastRAM Connect: the account ABI (toast_account_v2.h)
//! and the relay ABI (toast_relay_v1.h). Language wrappers should only wrap
//! these functions, not reimplement trust.

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod account;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod operation;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod relay;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod shared;
