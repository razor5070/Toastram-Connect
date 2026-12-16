# Retirement review: Toastram-Connect SDK

Owner decisions 6 and 7 (2026-12-15) in ToastRAM's
`docs/TOASTRAM_RELAY_CONTRACT.md` retire the old desktop path. Devices sign in
through their account and use the account-published inference relay. This
file lists what went, so nothing is built on it again, and what is left for
the owner to review.

## Already removed (2026-12-16)

| Removed | Replaced by |
|---|---|
| Pairing client (`crates/toastlink-core/src/pairing.rs`) and the `toastlink` command-line helper (`preflight`, `pair`, `pair-dialog`, `resume`, `inspect`) | Account device sign-in (account ABI v2) |
| `.toastlink` connection-file import: `ConnectionFile` in the core, the `toastlink_import_json`, `toastlink_metadata_json` and `toastlink_free` exports, `include/toastlink.h`, and the import wrappers in `include/toastlink.hpp` | Account ABI v2 and relay ABI v1 |
| `include/toastlink_win_http.hpp` (applying a paired binding to cpp-httplib requests) | The SDK makes its own requests |
| Pairing docs: `docs/ENROLLMENT-API-v1.md`, `docs/PROTOCOL.md`, `TRANSPORT_FORMAT.md` (memory transport v1.6, removed from the server too) | `docs/ACCOUNT-ABI-v2.md`, `docs/RELAY-ABI-v1.md` |
| Tests and fixtures: `tests/disposable_tls.py`, `tests/cpp_import.cpp`, `tests/fixtures/ca.pem`, `non-ca.pem`, `enrollment-v1/` | `tests/account_tls.py`, `generic_tls.py`, `relay_tls.py` |
| Dependencies only the import used: `x509-parser`, `tempfile` | None |

`include/toastlink.hpp` keeps its relay C++ wrappers (`toastlink::relay`).
razGlass includes it for the relay provider.

## Left for review

- **The name.** The library is still `toastlink_ffi`, and the C++ namespace is still
  `toastlink`. Renaming them is a breaking change for every host, so it is the
  owner's call.
- **Passing mentions of enrollment** in docs that are otherwise current:
  `CRYPTO_AGILITY_ROADMAP.md`, `CONVERSATION-CONCURRENCY.md`,
  `GENERIC_PAYLOADS_SDK_V1.md` and `APPLICATION_SERVICES_DRAFT.md`. Most of them mean
  account device enrollment, which stays. Trim them when those docs are next
  revised.
- **The legacy authorize payload in the account ABI** ("legacy authorize
  payload", "legacy request limit" in `CONVERSATION-ABI-v1.md`). It is
  account-side, not pairing, so it was left alone. Decide separately
  whether it is still needed.
