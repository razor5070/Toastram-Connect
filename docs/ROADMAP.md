# Toastram-Connect: SDK roadmap

Recorded 2026-12-14. The order of work is in the ToastRAM repository,
`docs/ROADMAP.md`; this page lists what the SDK needs for it. Planning only: no
API here is frozen, built or approved for release.

## Rules

- **Any front end can use the SDK.** Nothing in it assumes razGlass. Interface,
  personality and execution belong to the app.
- People run their own server, so apps and servers of different versions will
  meet. Every addition is announced in the server's capabilities, is optional,
  and can be ignored safely by an older app.
- The server's contract comes first. The SDK then follows it, and the interop job
  proves both together.

## Done

- [x] Persona Studio reference photos and explicit sheet lookups (5612a53).
- [x] Private and adult memories, and chat marks (990733c).
- [x] Where a memory came from: turn id, work and who else was present (3179fe1).
- [x] Relay ABI v1: the account's published inference relay, with streaming
  (bc6bdac, 2026-12-15).
- [x] Pairing and the `.toastlink` connection-file import retired; the SDK now
  has only the account, relay and payload modules (89c70f2, 2026-12-16). See
  [RETIREMENT_REVIEW.md](RETIREMENT_REVIEW.md).

## Memory (ToastRAM stages 3 and 4)

- [x] Return the server's turn id when saving a memory, and report whether the
  turn was work and who else was present. The server marks these as reported by
  the app.
- [x] Private mark (990733c).
- [ ] Use in chat, work or both, pin, and one free tag field.
- [ ] Two search modes, `associative` and `exact`. Exact results carry source,
  date and whether the entry was replaced, and an empty answer is a normal answer.
- [ ] Corrections: list the "is this still true?" questions and send the answer.
- [ ] Diary: read and delete entries, always marked as summaries with a reference
  to the conversation. Read and set the character's switch.

## Image memories (stage 5)

- [ ] Image upload and download as binary data, not base64 inside ordinary
  memories, with limits, cancellation and resume.

## Release (stage 7)

- [ ] Say which server versions each SDK version supports.
- [ ] A small example front end that is not razGlass, and a neutral set of memory
  test questions anyone can run against their own server.
- [ ] Documentation for someone who has never seen razGlass.
- [ ] License: the server is free to use and closed source for now. Whether the SDK
  is open is the owner's decision.

## Elsewhere

- [Storage for long work sessions](WORKSHOP_ROADMAP.md) (ToastRAM V3).
- [Cryptographic agility review](CRYPTO_AGILITY_ROADMAP.md).
