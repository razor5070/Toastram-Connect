# SDK audit hardening — 2026-12-05

The supplied audit is a static review. These are potential failure cases, not
incidents reported by the owner. Changes remain on development.

## Completed first pass

- Compare validated OAuth scope sets independently of serialization order.
  Duplicate, unknown, missing and additional scopes still fail comparison.
- Preserve verified visual metadata, generic capability discovery and announcement
  state across a verified refresh of the same issuer, trust binding, account,
  device and complete scope set. Rebind preserved discovery to the successor access
  token. Previously stale discovery is discarded.
- Reject a changed security binding before transferring or replacing current state.
- Regression tests cover reordered scopes, changed identity/trust/grants, preserved
  discovery usable by subsequent requests, and stale discovery rejection.

No credential replay, automatic write retry, schema relaxation or server changes
were introduced. Detached response handling is qualified separately below.

## Remaining reliability work

1. Completed in the fourth pass: save an issued refresh successor plus temporary
   access token in the OS credential store before `/me`, bound to the prior
   identity/trust/grants. Recover verification after reopening or from a separate
   process without another redemption. Expired pending access rotates only the
   saved successor; terminal rejection quarantines the record. Rust tests cover
   time bounds, clock rollback and legacy records. Disposable HTTPS tests cover
   repeated 503s, separate-process recovery, expiry and terminal 401. Lost refresh
   responses still leave the non-replay marker. A crash or storage failure before
   the successor is saved still requires sign-in; storage-write faults have not
   been injected at the OS credential-store boundary.
2. Completed in the second pass: retain issued device-grant tokens in memory
   after transient verification/storage failure, with an acceptance deadline and
   cancellation cleanup. Public ABI TLS tests inject repeated `/me` 503s,
   terminal 401s and access expiration, checking no token-endpoint replay.
   Still pending: distinguish safe polling failures before issuance from ambiguous
   issuance; honor server retry timing where available. Process-crash recovery
   of issued-but-unaccepted device tokens is not implemented.
3. Model vault contention separately from permanent storage failure, without
   stranding a consumed grant or blocking callers indefinitely.
4. Completed in the third pass: verified refresh preserves logical session
   continuity; old-token 401s and replaced-session replies return distinct ABI
   error 17 without clearing successor credentials or capability discovery.
   Unknown write outcomes remain uncertain and require receipt reconciliation.
   Timed public-ABI HTTPS tests cover refresh success, refresh 401 and a stale
   discovery response following restore. No automatic replay was added.
5. Review pairing redemption recovery and explicit corrupt-profile/trust recovery.
   Do not bypass trust validation or silently discard unrelated credentials.
6. Qualify supported operating systems and toolchains, fixture expiration,
   bounded-copy locking, documentation and remaining input-validation findings.

The pre-transmission `rotating` marker remains. Transport errors, HTTP 429 and
HTTP 503 alone do not prove that a refresh token was not consumed. Recovery uses
only a completely returned, validated and securely saved successor, never the
predecessor. The SDK uses the unverified successor only for the `/me` check until its
account, device and complete permissions have been confirmed.
