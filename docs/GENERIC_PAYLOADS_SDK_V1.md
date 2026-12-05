# Generic payload SDK foundation (V1, proposed contract)

Ownership: GPT implements ToastRAM server endpoints; Codex implements this SDK
and later Sona Desktop integration. No Desktop changes belong to this stage.

Implemented in toastlink_core::payload: bounded provider-neutral JSON payload
validation, namespaced opaque extensions, required-block semantic/version checks,
intersection of advertised/client-supported capabilities, and exact local
checkpoint receipt binding checks. Missing discovery enables no optional
capability. These helpers perform no I/O, inference, execution, memory writes,
credential access or encryption. Content types deliberately do not implement
Debug to reduce accidental content logging. Errors contain no private input.

This is a local proposed contract, NOT an assertion of deployed server routes
or canonical wire schemas. Account C ABI v2, its errors/limits, existing text
operations, draft checkpoints and consent behavior are unchanged. No arbitrary
URLs, guessed scopes, automatic retries or fallback transports were added.
Existing encryption stays in place; client-held key custody is deferred to V2.

Capabilities negotiate protocol versions and version-qualified block identifiers
(e.g. core.text@1). Applications must independently enforce grants and consent,
semantic block schemas, attachment identity, and server-advertised limits.
Payload validation has a local 9 MiB ceiling, 256 blocks and JSON depth 32;
callers supply a smaller negotiated byte limit. Namespaced optional blocks and
extensions preserve JSON values, not original JSON whitespace or key order.
Do not use ordinary JSON serialization as a canonical coverage hash algorithm.

Receipt validation checks exact operation/account/device/persona/conversation/
checkpoint/source commitment/payload commitment and a positive bounded revision.
It does not authenticate a receipt or prove durability. Only accept receipts
from the existing authenticated, session-bound transport once the server's
commit contract is implemented. Do not activate context based on this helper
alone. The commitment fields currently accept lowercase 64-hex digests; their
canonical algorithm and domain separation remain a server/SDK agreement gate.

## Server handoff needed to finish authenticated integration

Before adding allowlisted network operations, GPT must publish:

- Exact capability endpoint, response envelope, versions and negotiated limits.
- Generic record and checkpoint paths/methods, complete field/error schemas,
  required scopes and plugin grant mapping. No SDK interpretation of namespaces
  as permission grants. No generation lease for generic application records.
- Canonical coverage/commitment vectors, ordered source versions, lineage rules,
  append-tolerant conflict predicate and deletion/invalidation behavior.
- Durable receipt wire schema, replay lookup, actor binding, revision semantics
  and idempotency mismatch behavior, plus negotiated change-feed compatibility.
- Synthetic request/response fixtures for accepted/rejected operations and a
  disposable server test target. No production account data needed.

Then Codex will implement those exact allowlisted operations through the stable
JSON account ABI, maintaining session binding, scopes and no automatic retries;
qualify HTTP fixtures and two-device round trips; update public ABI docs; and
only afterward move to Desktop manual/automatic compaction. Until then the
network and C ABI support for generic payloads/context checkpoints is pending.

Validation: cargo test --workspace --locked; cargo build -p toastlink-ffi --locked.
The new regression cases cover absent discovery, intersection, unknown optional
round trips, unknown required versions, depth/byte/namespace bounds, unknown
envelope fields and mismatched/lost-binding receipt rejection.
