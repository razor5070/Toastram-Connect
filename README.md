# ToastRAM Connect SDK

Cross-platform native client SDK for ToastRAM. A device signs in to a
ToastRAM account and then uses the account (personas, conversations,
memories), the inference relay the account publishes, and any service the
server offers through contract V2 operations. ToastRAM remains the server;
client wrappers call the native library.

## The public API

One C library, `toastram_connect` (`toastram_connect.dll`,
`libtoastram_connect.so`, `libtoastram_connect.dylib`), and its headers:

| Header | What it holds | Reference |
|---|---|---|
| `include/toast.h` | `toastVersion`, `toastCopy`, `toastRelease` and every return code | this page |
| `include/toast_account.h` | `toastAccountOpen`, `toastAccountCall`, `toastAccountForgetLocal`, `toastConversationEvents`, `toastLastError` | [the account area](docs/ACCOUNT.md) |
| `include/toast_relay.h` | `toastRelayOpen`, `toastRelayCall`, `toastRelayChat`, `toastRelayNext`, `toastRelayCancel` | [the relay area](docs/RELAY.md) |
| `include/toast_op.h` | `toastOpBegin`, `toastOpWrite`, `toastOpFinishInput`, `toastOpRead`, `toastOpStatus`, `toastOpCancel` | the header, and ToastRAM `docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md` |
| `include/toastram.h` | includes all of the above | |
| `include/toastram.hpp` | C++ owning wrappers: `toast::account`, `toast::relay`, `toast::op` | |

Rules that hold everywhere:

- **Names:** functions are camelCase with the `toast` prefix, types
  PascalCase, constants `TOAST_` upper case (ToastRAM contract V2, section 9.1).
- **JSON:** every key you send or receive is camelCase; the SDK translates
  to the server's wire spelling. Data that belongs to someone else passes
  through untouched (see [the account area](docs/ACCOUNT.md#json-spelling)).
  A snake_case key or an old op name is refused: there is no compatibility
  layer.
- **Handles:** every handle (account, relay, operation, result) lives in one
  table. Copy result bytes out with `toastCopy` (capacity 0 asks for the
  size) and release every handle exactly once with `toastRelease`.
- **Return codes:** one list in `toast.h`, append-only, never reused. An
  unknown code is a general failure.
- **Identity:** `toastVersion` returns `{"version","schemaId","transports"}`.
  `schemaId` names this build's exact public C API; the machine-readable
  function schema (`schema/function-schema.json`) ships with every package.
- **Security:** never disable TLS validation. Credentials stay in the
  platform credential store; no token ever crosses the API.

The SDK was reset on 2026-12-24 (version 0.2.0, the frozen baseline): see
[the rename table](docs/SDK_RENAME_TABLE.md) for every old name and its new
one.

## Development

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
python scripts/function_schema.py check --library target/release/toastram_connect.dll
```

End-to-end tests use Python with `cryptography` installed and a build of the
library, against disposable HTTPS servers and vault entries:

```bash
python tests/account_tls.py target/debug/toastram_connect.dll
python tests/relay_tls.py target/debug/toastram_connect.dll
python tests/generic_tls.py target/debug/toastram_connect.dll
python tests/operation_tls.py target/debug/toastram_connect.dll <ToastRAM checkout>
```

`operation_tls.py` runs ToastRAM's own transport host with the `loopback`
service, so it needs a ToastRAM checkout. Packages: [SDK_PACKAGES.md](docs/SDK_PACKAGES.md).

## More references

- [Conversations](docs/CONVERSATION-ABI-v1.md) and
  [generic payloads and checkpoints](docs/GENERIC_PAYLOADS_SDK_V1.md)
- [Announcements](docs/ANNOUNCEMENT-ABI-v1.md),
  [profile photos](docs/PROFILE-PHOTO-ABI-v1.md),
  [SD and HD avatars](docs/AVATAR_HD_COMPATIBILITY.md)
- [Disposable server interop](docs/GENERIC_SERVER_INTEROP.md)
- [Cryptographic agility](docs/CRYPTO_AGILITY_ROADMAP.md) and the
  [roadmap](docs/ROADMAP.md) (plans, not contracts)

## Integration goals

Windows, macOS, Linux, iOS and Android share the same core. Operating
system credential stores and platform binaries are adapters, not separate
protocol implementations.

License is pending owner selection.
