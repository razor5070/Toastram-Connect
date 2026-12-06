# Generic payload SDK V1 (HTTP contract revision 2)

Implemented on development against ToastRAM commit b5ca2e4, document
`docs/GENERIC_PAYLOADS_HTTP_V1.md` revision 2. Ownership: GPT implements server;
Codex implements SDK and subsequent Desktop work. No server/Desktop code changes
or production deployment belong to this SDK stage. Actual server interoperability
remains pending disposable SDK/server end-to-end qualification. Server candidate
qualification baseline is now 512a971; see GENERIC_SERVER_INTEROP.md for the
prepared staging-only runner and provisioning handoff.

## Implemented interface and scope

Stable account C ABI v2 symbols/signatures/result handles are retained. Use
`toast_account_v2_call` with
`{"op":"conversation","action":"generic_capabilities","args":{}}` first.
No optional operation is admitted until discovery succeeds for the current
credential. Capabilities are tied to the access token. Verified refresh preserves
and rebinds discovery only for the same issuer, trust, account, device and complete
scope set. Session replacement still requires explicit rediscovery. Missing/disabled discovery
(404) leaves legacy operations usable. Errors/malformed discovery do not become
successful capability discovery. No automatic retries, fallback, re-enrollment
or inference. The host must still intersect server semantics with its own
supported semantics, plugin grants and user consent before interpretation.

Added exact actions (paths/methods/fields are pinned in the server contract):

| Group | Actions |
|---|---|
| Discovery | generic_capabilities |
| Messages | payload_append, payload_complete, payload_messages, payload_active_path |
| Application records | record_create, record_get, record_list, record_delete |
| Context checkpoints | checkpoint_create, checkpoint_get, checkpoint_list, checkpoint_expand, checkpoint_resolve, checkpoint_receipt, checkpoint_delete |
| Recovery/sync | generic_receipt, generic_sync_state, generic_changes |

Use only trusted-origin allowlisted endpoints. No arbitrary URL, caller-selected
owner or plugin bearer strings. Generic mutations also require the advertised
generic_write_receipts capability. Fixed local ceilings and smaller negotiated
limits are enforced. Requests use buffered JSON with a known Content-Length;
standard chunked response framing is accepted. Reads/writes run on caller
workers. Existing session lock is released during network I/O; result delivery
rejects stale credentials and preserves a newer token on a stale 401.

Explicit new scopes: payload.read (requires persona), payload.write (requires
payload.read), payload.delete (requires payload.write), conversation.checkpoint.read
(requires conversation.read and payload.read), conversation.checkpoint.write
(requires checkpoint.read, conversation.write and payload.write). profile remains
required. Existing conversation scopes additionally apply per action. Record
get/delete and historical receipt lookup require server-side resource association
checks for bound-conversation/original-operation scopes. SDK cannot infer those
associations from an ID. Namespace ownership, plugin grants, revocation and
transactional authorization remain server/host duties, not grants inferred from
payload syntax. Existing presets never silently request additional scopes.

## Validation and commitments

`toastlink_core::payload` validates the provider-neutral hybrid envelope, known
core block schemas (even optional core blocks), namespaced opaque extensions,
version-qualified required semantics and bounded structure/bytes. Unknown
optional block/extension JSON values round-trip without interpretation or
execution. Unknown required semantics are rejected against advertised support;
the consuming host must separately check its own semantic support. Strict JSON
parsing rejects duplicate keys at every depth, invalid Unicode, trailing data
and nonfinite numbers. Database metadata integers stay exact; payload integer
literals outside the JCS safe range are rejected.

RFC8785 canonicalization uses serde_json_canonicalizer plus round-trip float
parsing, not sorted ordinary JSON. Tests cover UTF-16 key order, negative zero,
exponent notation and published server vectors. Payload canonical ceiling is
1 MiB, 256 blocks, depth 32, 64 extensions and 128-byte namespace names, reduced
by discovery limits. Full request/response ceiling is 9 MiB. No attachment
storage, rich drafts, generic offline import or plugin host ABI is implied.

`coverage_commitment` implements the specified domain-separated binary encoding
of account/persona/conversation and ordered immutable coverage versions. It
rejects nil IDs, duplicate message IDs, invalid versions/order and >4096 entries;
only the server can establish actual current ancestry and authorized ownership.
`payload_commitment` uses a caller-supplied fresh 32-byte CSPRNG salt and JCS.
Retain the exact salt/request for retries; never use the test salt in production.
The SDK does not own summary inference or generate operation IDs for the host.

Checkpoint creates/reads verify returned actor/resource/content/coverage bindings,
commit revision bounds and payload commitments. Results remain ordinary JSON;
accepting them is not automatic context activation. The host must retain its
expected authorized persona, source metadata and requested checkpoint format,
compare those too, re-resolve current path, and atomically activate checkpoint
plus uncovered tail only after an authenticated matching durable receipt.
No checkpoint helper proves summary truth or database durability.

## Uncertain writes and synchronization

Keep the exact request and operation UUID until reconciliation. Transport failure
means uncertain, not uncommitted. `generic_receipt` returns content-free historical
status or null; null can still race an in-flight write. Active receipts are
structurally and identity validated. Deleted/invalidated create status must carry
null receipt and must never restore content. Idempotent deletion replay and
historical deletion status retain the original response. Current authorization
and original actor checks are enforced by the server, including after purge.

The SDK exposes separate generic sync operations; the host owns local cache and
atomic applied-cursor writes. Capture H via generic_sync_state, enumerate live
keyset lists bounded by through=H, then catch up generic_changes strictly after H.
Filtered empty pages can advance next_after; it is last scanned, not necessarily
last returned. Never apply it before applying all delivered invalidations.
Conversation sync has an independent cursor. Scope/session changes invalidate
associated derived caches. No SSE background thread or automatic bootstrap.

ABI 16 / Error::ResyncRequired is HTTP 409 error=resync_required, only for new
generic transport. It requires the bounded bootstrap above. Conflict remains
10 and quota remains 15. HTTP malformed error bodies keep rejection behavior;
no new symbols or changes to existing numeric values.

## Qualification and remaining gates

Commands:

```
cargo test --workspace --locked
cargo build --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
python tests/generic_tls.py target/debug/toastlink_ffi.dll
python tests/account_tls.py target/debug/toastlink_ffi.dll
python tests/disposable_tls.py target/debug/toastlink.exe
```

The new Rust fixtures test strict shapes/scopes/bounds, absent discovery, stale
credential bindings, commitment vectors, path pages, receipt mismatches, filtered
feed pages, real chunked HTTP and distinct errors. Disposable HTTPS tests exercise
the public Windows ABI with synthetic enrolled devices and credentials, dropped
response recovery without automatic replay, cross-device denial, deletion/replay,
checkpoint binding and resync. Credential entries and server instances are cleaned
up. The fixture's in-memory state does NOT prove server transaction durability,
nonce safety, lifecycle correctness or actual plugin isolation.

Before Desktop work: GPT implements server revision 2; both sides run shared
fixtures against the actual disposable server/database, including concurrent
append/fork, deletion/transitive lineage, crash/ACK recovery, nonce/restore,
legacy feeds and plugin authorization; reconcile discrepancies and pin a tested
contract revision. V1 preserves existing encryption/access controls and makes no
privileged-operator unreadability claim. Client-held custody remains V2 work.

### Checkpoint receipt permission alignment

Checkpoint receipt recovery (`checkpoint_receipt`, HTTP GET) requires
`conversation.checkpoint.write`, matching server baseline `512a971`. Read-only
checkpoint access does not confer operation receipt recovery. Existing scope
dependencies, actor binding and no-automatic-replay behavior remain unchanged.
See [disposable server interop](GENERIC_SERVER_INTEROP.md) for the next gate.
