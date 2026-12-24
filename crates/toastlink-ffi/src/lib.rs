//! C ABI bridge for ToastRAM Connect (include/toastram.h): the account,
//! relay and operation areas and the shared functions. Language wrappers
//! should only wrap these functions, not reimplement trust.

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod account;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod keys;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod operation;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod relay;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod shared;
