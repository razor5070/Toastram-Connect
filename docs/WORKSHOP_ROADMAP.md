# Workshop SDK coordination roadmap

Planning baseline, 2026-12-12. Part of the
[SDK roadmap](ROADMAP.md). The server side is in the ToastRAM repository,
`docs/ROADMAP_V3.md`; the interface is in the razGlass repository, `ROADMAP.md`.
No API is frozen or claimed implemented by this document.

- Coordinate portable versioned capability discovery and project-scoped reads,
  writes, revisions, deterministic resume, notepads and typed work knowledge.
- Evaluate independent timestamped work-history records, supersession/lineage,
  explicit project sharing and binary artifact transport with provenance.
- Keep actual artifact bytes separate from metadata where appropriate; negotiate
  quotas, formats, resumable/range access, cancellation and offline behavior.
- Preserve credentials outside model-visible data, existing authorization,
  private/project boundaries and ordinary recall compatibility.
- Define idempotent write receipts, revision conflict behavior and reconnect
  recovery before Desktop relies on persistent Work sessions. Saved plans and
  recorded assertions must remain distinct from executed and verified actions.
- Keep the SDK generic across clients and module languages. Module UI, selected
  speaking persona and worker orchestration belong to the host, not the SDK.

Server contracts, schemas, history granularity, storage backend and worker
architecture remain open. Use existing qualified transport where suitable;
coordinate server/SDK/Desktop tests before activation. No implementation,
priority change or deployment authorized by this roadmap update.
