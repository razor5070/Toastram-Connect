# Disposable SDK/server interoperability gate

Prepared against server qualification baseline `8bb4770eb33ff3cde7a8e4a56947e32f4d830f3a` (Jenkins #89, exact commit verified, 1,127 passed, zero failures/skips). This is **not** an SDK/server interoperability pass. No production service, schema, grant, feature flag, Desktop route or main branch is activated. Server implementation remains owned by the server project.

## Ready checks

`CheckpointReceipt` requires `conversation.checkpoint.write`, even though its HTTP method is GET. Scope dependency closure remains unchanged. The Rust fixture covers read-only denial, writer authorization, nullable lookup and foreign-device binding rejection. `tests/generic_tls.py` exercises public-ABI read-only rejection before HTTP, a committed checkpoint with a deliberately lost ACK, authorized narrow/general receipt recovery without mutation replay, and denial to a different writer device. This is synthetic HTTPS, not the PostgreSQL server.

## Provisioner handoff

The server owner must provision a fresh per-run **disposable** database/schema and account, using the existing restricted-runtime/nonce-custody fixture from `tests/test_checkpoint_store_live.py`. Pin server checkout `8bb4770eb33ff3cde7a8e4a56947e32f4d830f3a`. Use random HTTPS loopback port and a fresh CA/certificate (localhost or 127.0.0.1 SAN); an isolated SSH port forward is acceptable with that certificate. Never point this harness at the installed server or reuse an installed persona, token, issuer, database, credential-vault entry or nonce lineage. Do not use the regular compose database volume.

Enable only `generic_messages`, `context_checkpoints`, `generic_changes`, `generic_write_receipts` on the disposable store instance. Leave `application_records` absent and its routes disabled. Expose actual account device enrollment/discovery/identity/revocation endpoints plus the real ConversationHTTPMixin and CheckpointStore; do not substitute synthetic conversation routes. Approve only the two freshly named test devices with exactly the runner's requested grants. Server fixture owns final device revocation and database/key/nonce-directory teardown, including interrupted tests.

Supply a fresh JSON manifest (no bearer or refresh tokens):

- `disposable_run_id`: new UUID; `server_commit`: `8bb4770eb33ff3cde7a8e4a56947e32f4d830f3a`; `expires_at`: timezone-aware ISO UTC, within two hours.
- `origin`: explicit-port loopback HTTPS origin, no path; `ca_pem`: disposable CA PEM.
- `account_id`, `persona_id`, `conversation_id`: disposable seeded identities.
- `features`: alphabetically sorted array of exactly the four names above.
- `append_request`: complete valid `payload_append` arguments, new operation/message/turn UUIDs, current expected revision, seeded parent, `fork: false` and synthetic V1 payload. Seed at most three existing messages so this append appears in the first four-row page.
- `checkpoint_request`: complete valid `checkpoint_create` arguments, new operation/checkpoint UUIDs, same conversation, source revision equal to append expected revision + 1, source head equal to append message UUID. Coverage must include that new message with correct sequence/version and all required dependencies. Compute account/persona/conversation-bound coverage commitment and salted payload commitment using the server's canonical routines. No real user content.

## Commands on the SDK test machine

```powershell
cargo build --locked -p toastlink-ffi
python tests/generic_server_interop.py disposable-fixture.json
python tests/generic_server_interop.py disposable-fixture.json --execute --dll target/debug/toastram_connect.dll
```

Default invocation validates and prints a plan without loading the DLL, enrolling or making network calls. `--execute` enrolls a writer and read-only device, discovers exact candidate features, appends/reads generic content through the SDK, creates a checkpoint, denies read-only receipt lookup, recovers the writer's narrow/general receipts and consumes the generic change feed. It does not retry mutations, import credentials, enable application records or delete installed data. Best-effort device revocation/local credential cleanup runs in finally; the disposable provisioner must still perform unconditional teardown.

Record SDK/server commit IDs, platform, exact feature/grant inventories and each step's result without credentials or payload dumps. This prepared runner has not yet executed against a real server fixture. It does not inject a real-server ACK loss, test crash/nonce durability, concurrent append/fork, transitive lineage, restore, legacy feeds or plugin namespace isolation. Those remain separate qualification gates before any Desktop activation. Synthetic HTTPS lost-ACK coverage does not replace them.

For the server-owned CI fixture, `run(fixture_path, dll, approve=callback)` uses the same validated public ABI path. The callback may approve only the exact fresh fixture device name and requested scopes using the real server grant store. It is not exposed as a CLI flag. Linux builds use `target/debug/libtoastram_connect.so`; Windows uses the DLL. The server checkout running the fixture must verify that its runtime implementation is unchanged from the pinned baseline and record its actual full checkout separately.
