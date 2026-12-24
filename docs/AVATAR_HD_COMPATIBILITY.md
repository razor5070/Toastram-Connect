# HD artwork SDK compatibility

Development implementation, 2026-12-05. Same account/device authentication and
read-only personaVisuals/visualAsset ops. No new ABI symbols or uploads.

Two allowed layouts: SD cells 144x180, 2448x1440 atlas, 8 MiB PNG; HD cells
576x720, 9792x5760 atlas, 64 MiB PNG. Portrait remains 2 MiB. Validate the full
canonical frame table and original animation/playback contracts. HD declaration
requires both quality=hd and frame_size=[576,720]. Reject other geometries.

Exactly one provenance: studio_review (owner-review.v2), portable_import
(avatar-portable.v1), owner_upload (avatar-owner-upload.v1), using the full
schema names from ToastRAM/docs/AVATAR_HD.md. Studio requires review/policy
metadata plus persona/hash bindings. Upload requires persona/both asset/package
hashes. Portable v1 intentionally lacks persona_id: trust the authenticated
requested persona resource, account/session and exact hashes, not an invented
field. Unknown provenance or ambiguous receipts fail closed. Empty/unpublished
metadata is still allowed but does not authorize artwork.

A successful visuals call pins validated metadata in that Session. The larger
sprites limit requires matching persona and SHA-256 with a valid HD pin. Any
new visuals call clears the old pin before validation; session refresh/replacement
also clears it. If refresh occurs between metadata and HD transfer, rediscover
metadata and explicitly retry as appropriate; no silent privilege/limit upgrade.
Assets still verify MIME, ETag, SHA-256 and PNG signature; HD checks IHDR dimensions
and RGBA fields. Desktop must additionally decode and check actual dimensions,
strides/size, GPU support and rendering. No metadata is permission to execute.

The base64 HD result can be 89,478,488 bytes plus envelope. Retain size-query/copy/
release ownership and bound sprite results to 96 MiB in the host. Other request,
chat, response and portrait limits stay unchanged. No arbitrary URL forwarding,
key access or silent substitution. Cache only scoped, hash-verified content.
A missing atlas must not invalidate the entire persona when the host has a
verified static portrait. HD geometry classification is independent of hardware
animation availability. No feature-level promise guarantees allocation success.

Tests: cargo test --workspace --locked; cargo clippy --workspace --all-targets
--locked -- -D warnings; cargo fmt --all -- --check; cargo build --workspace
--release --locked; python tests/account_tls.py target/debug/toastram_connect.dll.
The synthetic HTTPS suite exercises the full 64 MiB transfer, limit gating,
metadata provenance and SD compatibility. No live user records are accessed.
Actual server/proxy package import, visible artwork acceptance and deployment
remain separate qualification gates owned by their respective projects.
