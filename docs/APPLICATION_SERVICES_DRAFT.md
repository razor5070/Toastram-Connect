# Shared application services — Connect review

Status: design draft, December 2, 2026. Update 2026-12-08: the generic plugin
service pathway (discovery, call, events) is specified in the canonical
contract below and implemented as SDK ops `service_discovery`, `service_call`
and `service_events` (see ACCOUNT-ABI-v2.md, Plugin services V1).

The canonical cross-project proposal is
[ToastRAM's shared plugin contract draft](../../ToastRAM/docs/SHARED_PLUGIN_CONTRACT_DRAFT.md).
This relative link assumes the current sibling repository layout. Canonical path:
`ToastRAM/docs/SHARED_PLUGIN_CONTRACT_DRAFT.md`. Keep a single shared specification.

Connect supplies authenticated, bounded, application-agnostic service discovery,
request/status/cancellation and event/subscription transport. Plugins supply
business schemas, settings merge policy and owned storage semantics. Host-derived
identity, namespace/operation grants, verified issuer/TLS binding, revocation and
redacted audit metadata remain transport responsibilities.

The proposal reserves additive service operations through the existing JSON
account API where compatible. Existing account ABI v2 symbols, result handles,
return-code meanings and byte limits remain unchanged. A dedicated versioned
service ABI is required if cancellable concurrent waits need new symbols; do not
reuse conversation-event cursors as service acknowledgements. Finite blocking
waits run on host workers, never the UI thread.

Existing account-device and `.toastlink` enrollment bindings are not silently
equivalent. Their convergence needs a reviewed adapter and explicit scope upgrade,
without exposing credentials to plugins or granting broader authority to legacy
tokens. Preserve [account ABI v2](ACCOUNT-ABI-v2.md) and
[enrollment v1](ENROLLMENT-API-v1.md) behavior throughout.

Accent-only Settings Sync is the first service consumer. Native callback/stream
extensions and larger assets follow only when needed and separately reviewed.
Avatar/3D-renderer transport is deferred until the core functions are qualified.

Scheduling follows the older
[Desktop commitments](../../SonaAIDesktop/ROADMAP.md#ordered-delivery-plan):
distribution/setup, existing integrations, conversation continuity, orchestration,
remote workers and controlled autonomy take priority over the newer application
plugin ecosystem. Existing continuity protocol work does not depend on that host.
Bring forward only the shared service primitives actually needed by an earlier
milestone; Settings Sync remains the first application-plugin reference, not a
new prerequisite for all Desktop work.

## Android dual-mode and Remote Link (2026-12-07)

Owner-approved roadmap: ToastRAM development,
`docs/REMOTE_LINK_ANDROID_ROADMAP.md` (d15aa44). Native Android can operate
independently through existing account/SDK interfaces or attach to a running
Desktop session. Remote Link and Screen Capture are independently enabled
optional plugins. Connect owns authenticated device discovery, scoped session
attachment, request/status/cancel, ordered snapshot/delta delivery and bounded
attachment transport, not inference or arbitrary remote execution. Transfer
actual image bytes and validated metadata for native Android rendering, not
screen mirroring, clipboard or prompt injection. Distinct grants and explicit
pairing, revocation, idempotency, reconnect reconciliation, host approval
binding and ephemeral sensitive attachments are required. Memory scopes do
not grant remote control. Evaluate direct private-network vs self-hosted
relay transport; align sensitive payload encryption with crypto agility review.
Reuse existing services where compatible; no wire schema/ABI freeze yet.
Independent Android first, then read-only attachment, scoped interaction and
Screen Capture. Preserve existing delivery priorities and ABI compatibility.
No implementation or deployment authorized by this roadmap entry.
