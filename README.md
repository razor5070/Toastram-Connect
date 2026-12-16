# ToastRAM Connect SDK

Cross-platform native client SDK for ToastRAM. A device signs in to a
ToastRAM account and then uses the account (personas, conversations,
memories, services) and the inference relay the account publishes.
ToastRAM remains the server; client wrappers call the native library.

## Project boundaries

- **Rust core:** the account client (device authorization, the account
  session, account APIs) and the native inference relay client.
- **C ABI:** the account ABI ([ACCOUNT-ABI-v2](docs/ACCOUNT-ABI-v2.md),
  `include/toast_account_v2.h`) and the relay ABI
  ([RELAY-ABI-v1](docs/RELAY-ABI-v1.md), `include/toast_relay_v1.h`).
  `include/toastlink.hpp` has thin C++ wrappers for the relay.
- **Security rule:** never disable TLS validation. Credentials stay in the
  platform credential store.

The older `.toastlink` connection files, pairing (enrollment) and the
`toastlink` command-line helper were retired; devices sign in through their
account instead.

## Development

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

The Windows end-to-end tests use Python with `cryptography` installed and a
release build of `toastlink_ffi.dll`:
`tests/account_tls.py`, `tests/generic_tls.py` and `tests/relay_tls.py`.

## Integration goals

Windows, macOS, Linux, iOS, and Android will share the same core. Operating-
system-specific credential stores and platform binaries will be implemented
as adapters, not separate protocol implementations.

License is pending owner selection.

### Account memory provenance

The optional `retrieved_memories` array of `POST /v1/auth/prepare` is passed
through to the host application unchanged. The host must display it only
when the corresponding injected memory block remains in the final model
prompt after context budgeting. This SDK does not make claims about memory
usage or source verification.

### SDK protocol hardening (development)

Restore responses require an explicit `memory_id` member: a UUID indicates
a restored memory and JSON `null` means the queue is empty. Missing keys
or malformed UUIDs are protocol errors and must **not** be interpreted as
a successful empty restore.

The typed `Prepared` response now preserves the optional
`retrieved_memories` array across the account FFI JSON boundary, including
its exact row order and metadata (`id`, `created_at`, `retrieval_score`,
`retrieval_method`, and optional `origin_kind`/`origin_ref`).
An older server's omitted field remains omitted; an explicit empty array
remains an empty array. No memory bodies are duplicated into provenance.
The client is responsible for dropping provenance if context budgeting
drops the corresponding injected memory block.

### Restore the last non-relevant memory

The existing account FFI entry point `toast_account_v2_call` accepts:

```json
{"op":"restore_last_memory","persona_id":"00000000-0000-4000-8000-000000000001"}
```

The SDK uses the authenticated account session to POST
`/v1/auth/memories/restore-last` to the verified ToastRAM origin.
It returns result JSON as `{"memory_id":"<uuid>"}` or
`{"memory_id":null}` if there is nothing to restore.
Only a `MEM_NON` record from that account/persona is eligible;
`MEM_STALE` remains excluded.
This is the operation used by Sona's `/memrestore` command.
Deploy the updated server before using the new SDK command.

## Published persona visual retrieval (account ABI v2)

Read-only operations use the already authenticated, issuer-bound device
session with persona scope; no credentials or arbitrary URLs are passed to
the host. They never call legacy bearer-fingerprint endpoints.

```json
{"op":"visuals","persona_id":"00000000-0000-4000-8000-000000000001"}
```

Returns the visual metadata object directly (revision, avatar, sprites,
manifest, studio_review). Unpublished or retired packages return null for
avatar, sprites and manifest, possibly with a nonzero revision. A published
package must contain both PNG assets and a matching V2 owner-review receipt.
The SDK validates the exact 17-state, 136-frame manifest, the V2 selection
and playback contracts, persona ID, and the receipt's asset hashes.
Use the selected persona UUID, not a display name. Cache only verified
assets scoped to the authenticated issuer, account and persona.

```json
{"op":"visual_asset","persona_id":"00000000-0000-4000-8000-000000000001","kind":"sprites","sha256":"<64 lowercase hex from metadata>","mime":"image/png"}
```

Returns sha256, mime, data_base64. Only avatar/sprites kinds are permitted.
The SDK checks exact PNG MIME, ETag, SHA-256 and image signature, with
a 2 MiB portrait limit and an 8 MiB unified atlas limit. The SD atlas is
2448×1440 (17 columns × 8 rows of 144×180 frames). The old expansion
manifest operation and expansion asset kind are removed; old visual
packages are not accepted. The C ABI signatures are unchanged, but
desktop callers must accommodate base64 expansion: an 8 MiB PNG produces
11,184,812 base64 bytes plus JSON overhead. Use the two-call size query
and a bounded 12 MiB result allowance for SD visual_asset (96 MiB for HD sprites); keep existing
limits for other operations. A changed hash is a protocol failure:
refresh metadata, never display mismatched bytes. The desktop must
additionally decode pixels, verify dimensions and frame bounds, reject
stale persona/connection generations, and atomically swap matching
visual sets. No visual writes or publication are exposed here.

The Rust validation workflow runs on development as well as main. Its
Windows job builds the locked dependency graph, runs the disposable TLS
tests, and retains the DLL, MSVC import library, CLI and account ABI header
as a commit-specific artifact only after successful validation. It does
not deploy, publish a release, or modify any live account.


## Shared application service design (draft, December 2, 2026)

See [Connect review](docs/APPLICATION_SERVICES_DRAFT.md) and the canonical
`ToastRAM/docs/SHARED_PLUGIN_CONTRACT_DRAFT.md`. The proposal adds generic
authenticated service transport while preserving existing account/enrollment
interfaces. Accent-only Settings Sync is the first planned consumer. Core
functions precede avatar work and any 3D renderer. This is design documentation,
not a claim that service endpoints or a new ABI are implemented.

Overall scheduling follows the older Desktop roadmap: distribution/setup,
existing integrations, continuity, orchestration, remote workers and controlled
autonomy first. Implement only a demonstrated shared-service prerequisite early;
do not make the newer application-plugin host or Settings Sync a dependency of
all existing Desktop work. See the linked Connect review for the unified order.

## Generic payloads and context-checkpoint SDK V1

[SDK integration and validation](docs/GENERIC_PAYLOADS_SDK_V1.md) implements the
revision-2 server proposal on development through the existing account JSON ABI.
It adds explicit capability discovery, scoped rich messages/application records,
checkpoint and historical write receipts, separate-cursor polling, strict JSON,
RFC8785 commitments and resync code 16. Capability discovery must succeed for
the current credential before optional operations. The SDK performs no inference,
compaction decisions, plugin execution or automatic synchronization/retries.
Server implementation and joint interoperability qualification are still required
before Desktop integration. V1 retains server-side encryption; V2 key custody
remains deferred. This work neither deploys nor changes live user data.


## SD and HD avatar compatibility

[HD visual contract](docs/AVATAR_HD_COMPATIBILITY.md) adds strict Studio, portable
and owner-upload provenance, the exact 576x720 HD cells and metadata-pinned
64 MiB atlas reads. SD stays compatible. Existing ABI symbols remain unchanged;
sprites-only host buffers must accommodate the larger base64 result. This is
SDK compatibility work, not server deployment or installer publication.

## Near-term cryptographic agility review

See [the coordinated SDK roadmap](docs/CRYPTO_AGILITY_ROADMAP.md) for the owner-approved late December / early January design review. No cryptographic changes are implemented by this entry.

## Roadmap

See the [SDK roadmap](docs/ROADMAP.md). It describes plans, not implemented or
frozen API contracts.
