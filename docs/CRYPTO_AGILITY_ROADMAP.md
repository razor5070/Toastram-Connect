# Connect: cryptographic agility review

Owner-approved roadmap item, 2026-12-07. Target design review late December
2026 / early January 2027. Canonical coordinated roadmap:
ToastRAM development, docs/CRYPTO_AGILITY_ROADMAP.md (9f78bdd).
No implementation, production changes, live key replacement or main work.

- Inventory actual Rust/native TLS, certificate validation, pinned CA identity,
  enrollment, secure credential storage, commitments and supported platform
  libraries. Include the desktop HTTP path and any clients bypassing the SDK
  transport. Verify versions and features rather than assuming PQ support.
- Evaluate standardized hybrid classical + ML-KEM key establishment and
  migration of certificate/signature authentication as distinct concerns.
  Use maintained library implementations, not custom cryptography.
- Coordinate authenticated version/suite negotiation, downgrade resistance,
  explicit legacy policy and independently verified trust-anchor transitions
  with ToastRAM. Never silently weaken TLS or accept changed pinned identities.
- Preserve existing enrollment and account/session ABI where feasible.
  Bound larger certificate, handshake and signature inputs; document any
  deliberate protocol incompatibility. Test mixed versions, revocation,
  malformed negotiation, stripping, offline enrollment and recovery across
  supported platforms.
- Coordinate Desktop and Sona-Web signed-release consumers with the separate
  publisher-trust migration; do not conflate release signing with TLS.
- Deliver an inventory, dependency and interoperability matrix, measured
  migration costs and staged acceptance plan before any activation.

The public 2026-12-05 OpenAI/Anthropic statement reports mathematical
weaknesses in some existing cryptography without naming the affected
primitives. It states NIST post-quantum standards are not affected. Recheck
official guidance during review; no claim that an installed primitive
has been broken. Existing security contracts remain mandatory.

Source: https://openai.com/index/joint-statement-recent-advances-cryptography/
