# Conversation concurrency

Allowlisted conversation requests are prepared under the session mutex, perform
HTTPS without that mutex, and validate their session binding before delivery.
Refresh and legacy account operations remain serialized.

Each accepted/restored session gets a fresh in-memory continuity ID. Only a
verified refresh with the same issuer, trust binding, account, device and complete
scope set preserves it. A successful ordinary conversation response from before
that refresh may complete within the same logical session. An old-token 401
returns `TOAST_ACCOUNT_STALE_SESSION` (17) without erasing the successor token.
A current-token 401 still clears access and returns login-required (9).

A response from a replaced session is rejected with 17 even if token strings
match. Stale capability-discovery responses never clear or replace current
discovery; discovery replies tied to a predecessor token also return 17.
Optional announcement replies remain conservatively token-bound and never rotate
or invalidate shared access credentials. Stale announcement bindings return 17.

Error 17 is not an instruction to sign in, replay a write, or trust a lost result.
An in-flight write may already have committed; callers must explicitly reconcile
by operation UUID/receipt or revision in the current authorized session. A stale
read can be explicitly requested again if still wanted. No automatic replay,
additional enrollment or changed ABI symbols were introduced.

This does not guarantee that a slow refresh/legacy operation cannot delay request
preparation or completion. Public Windows ABI tests hold authenticated HTTPS
responses while another call refreshes or restores the same handle, checking
successful completion, stale 401 isolation, discovery preservation and continued
use of the current credentials. These use disposable identities, not live data.
