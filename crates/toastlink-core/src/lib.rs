//! ToastRAM Connect: the account client (device sign-in, account data,
//! memories and services) and the native inference relay client.

pub mod account;
/// Native inference relay client (account-published, token-authenticated).
pub mod relay;

/// Optional generic payload and checkpoint validation (no network operations).
pub mod payload;
