# The account area

`include/toast_account.h` (or the umbrella `toastram.h`). The account client
speaks the ToastRAM account-device v1 protocol. Link the import library of
`toastram_connect` and run network calls on a worker: they block.

The caller owns every handle a successful open or call returns. Ask
`toastCopy` for the size, provide a buffer of that size, then release the
handle with `toastRelease`. Unknown or released handles return
`TOAST_MISUSE` (3). Output is UTF-8 JSON without a trailing NUL. Return
codes are listed once, in `toast.h`.

## JSON spelling

Every key you send and every key you get back is camelCase (`personaId`,
`expectedRevision`, `dataBase64`). The SDK translates to and from the
server's own spelling. A snake_case key or an old op name is refused with
3; there is no compatibility layer. Data that belongs to someone else passes
through untouched: `args`, `options`, `result`, `extensions`, `schemas`,
`evidence`, `messages`, a conversation's `payload`, `content` and `call`, and
the avatar animation maps `frames` and `frameMs` (keyed by state name).
Values are never translated: enum values such as `semantic_hybrid` or
refusal reasons such as `proposal_refused` keep their spelling.

## Opening

`toastAccountOpen` takes `{"origin":"https://...","caPem":null,"maxValueBytes":null}`.
`caPem` must come from an independent operator trust channel. Default
trust uses the native system roots and verifies the HTTPS host name.
Redirects and transparent HTTP retries are disabled. Use a configurable
default of `https://accounts.raznet.online`. Only account v1 endpoint paths
on the discovered issuer are accepted. `maxValueBytes` lowers the SDK's
128 MiB cap for one bounded operation value ([operations](OPERATIONS.md#10-limits-timeouts-and-memory)).

## Calls

Every `toastAccountCall` takes an object with an `op` field:

| Op | Fields | Result |
|---|---|---|
| authorize | deviceName | userCode, verificationUrl, expiresIn, interval |
| authorizeScoped | deviceName, scopes | the same |
| pollAuthorization, restoreSession, getIdentity | | accountId, username, deviceId, scope |
| signOut | | null after remote revocation and local cleanup |
| forgetLocal | | null after local cleanup only |
| capabilities | | the server's transport support and limits ([operations](OPERATIONS.md#2-finding-services)) |
| services | | the services, operations and schemas this device may use ([operations](OPERATIONS.md#2-finding-services)) |
| listPersonas, activePersona | | array, or the active persona or null |
| getPersona, activatePersona | personaId | persona |
| personaVisuals | personaId | unified V2 visual metadata (or empty assets) |
| personaPhoto | personaId, sha256 | sha256, mime, dataBase64 |
| visualAsset | personaId, kind (avatar or sprites), sha256, mime (image/png) | sha256, mime, dataBase64 |
| createBlankPersona | activate | persona |
| generatePersona | model, activate | persona |
| updatePersona | personaId, name, profile, expectedRevision, actor | persona |
| deletePersona | personaId, expectedRevision, confirm (DELETE) | boolean |
| saveMemory | personaId, content, weight, optional originKind, originRef, turnId, saidBy (user, character, other) | memory UUID |
| memorySources | personaId, memoryIds (1–100) | object by memory UUID: known, shareable, source |
| searchMemories | personaId, query, limit | memory array |
| deleteMemory | personaId, memoryId | boolean |
| restoreLastMemory | personaId | the restored memory |
| privateMemorySave | personaId, kind (private, adult), content (1–4000 characters), optional originKind, turnId, saidBy | memoryId, kind (write) |
| privateMemoryRecall | personaId, query, privateChat (must be true), optional limit (1–10), turnId | memories, adultAvailable |
| privateMemoryList | personaId, optional limit (1–50), before | memories, nextBefore, adultAvailable, hidden |
| privateMemoryDelete | personaId, memoryId | deleted; 12 when there is none (write) |
| privateMemorySetAside | personaId, memoryId, kind | memoryId, kind; 12 when there is none (write) |
| markChat | personaId, conversationId, mark (ordinary, private, adult) | mark (write) |
| storeEvidence, loadEvidence | personaId, answerId, revision (and evidence to store) | `{"stored":true}`, `{"evidence":...}` |
| prepareChat | personaId (nullable), messages, memoryQuery, memoryLimit, optional retrievalMode | server-prepared messages, personaId, memoryCount |
| personaStudio | personaId | published Persona Studio version, or `studio: false` for a simple persona |
| personaContext | personaId, query, optional budgetTokens (0–8000), optional examples (0–12) | core text plus relevant sections and examples |
| personaContext (v2) | personaId, query, version 2, optional knowledgeBudgetTokens (0–8000), withPersonas (at most 8 UUIDs), work (1–60 characters), turn | base plus relevant knowledge, relationships and the work prompt (Persona Studio rev 4) |
| personaCapabilities | | server capabilities, or 12 (legacy server) |
| personaCard | personaId | persona card |
| personaOffline | personaId, optional ifCacheKey | offline data, `{"cache":"off",...}`, or `{"unchanged":true,"cacheKey":...}` |
| personaLookPhoto | personaId, photoId, sha256 | sha256, mime (image/jpeg), dataBase64 |
| personaLookup | personaId, query (1–4000 characters), optional knowledgeBudgetTokens (0–8000) | entries of the character sheet, "on request" sections included |
| reportContextWindow | model, contextWindow (1024–2000000), optional tokenizer | `{"stored":true,"window":N}` (write) |
| personaPropose | personaId, kind (add, edit, remove, steps), operationId, optional category, group, value, itemId, note, steps, expectedRevision | `{"outcome":"stored","created":bool,"proposal":{...}}` or `{"outcome":"refused","reason":"..."}` (write) |
| personaReportStep | personaId, goalId, stepId, expectedRevision, operationId | `{"outcome":"completed"\|"unchanged","goal":{...}}` or `{"outcome":"refused","reason":"...","goal":{...}\|null}` (write) |
| personaSwitchLook | personaId, exactly one of lookId or localTime | `{"outcome":"switched"\|"unchanged","appearance":{...}}` or `{"outcome":"refused","reason":"..."}` (write) |
| announcementPoll, announcementClaim, announcementAck | see [Announcements](ANNOUNCEMENT-ABI-v1.md) | |
| conversation | action, args | see [Conversations](CONVERSATION-ABI-v1.md) |

`listPersonas` entries carry `promotional` only for a promotional copy from
the server's operator: `{"locked": true, "expiresAt": "<UTC ISO 8601>"}`; it
is absent otherwise and on older servers. Such a copy is locked: hide its
text, offer no editing, export or sharing, and still send its base as usual
(ToastRAM `docs/PERSONA_STUDIO_V4_API.md`, section 25). The card, context v2
and offline data carry the same tag.

`personaStudio` and `personaContext` need the `persona` scope and a server
with Persona Studio enabled (ToastRAM `docs/PERSONA_STUDIO.md`); otherwise
they return 12 (not found) and the host keeps using `{[persona]}` in
`prepareChat`. `personaContext` is read-only and called per message: put
`core`, the selected `sections` and `examples` in the host's own trusted
prompt and omit the `{[persona]}` tag. Content is passed through unchanged;
the SDK checks only the request bounds, the persona id and the response
shape.

Persona Studio revision 4 (ToastRAM `docs/PERSONA_STUDIO_V4_API.md`, the
contract Desktop follows): call `personaCapabilities` first; 12 or 1503 means
a legacy server, so keep context v1. Send `version: 2` only to a server whose
`personaContextVersions` lists 2. The v1 fields (`budgetTokens`, `examples`)
and the v2 fields (`knowledgeBudgetTokens`, `withPersonas`, `work`) are never
mixed (3). Send `withPersonas` (contract section 17) and `work` (section 19)
only when the capabilities' `contextFields` list them: an older server
refuses the request (3). `personaOffline` sends `ifCacheKey` as
`If-None-Match`; an unchanged persona returns `unchanged: true`.

Persona and proposal change hints arrive on the `persona` service's
`subscribe` channel (an event feed: [operations](OPERATIONS.md#8-channels-and-events)):
messages `{"type":"personaChanged"|"proposalsChanged","persona_id":...,"revision":...}`.
Operation messages are the service's own data and keep the server's
spelling. Hints prove nothing: re-read. A memory save at the account's
storage limit returns 15, the same code as other quota errors; the error
detail below tells them apart.

`personaPropose` (contract section 13) suggests a change to the character's
sheet; the server only stores it pending for the owner. add needs category,
group and value; edit needs itemId and value; remove needs itemId and no
value. value is 1–500 characters, note at most 300, `operationId` a fresh
UUID per proposal (a repeat returns the stored one with `created: false`).
Other shapes return 3 before any request. A server refusal
(`proposal_refused`: disabled, not_a_character, locked, duplicate,
invalid_target, too_many_pending) returns 0 with `outcome: "refused"`; never
retry it.

Kind `steps` (contract section 22) suggests another checklist for a goal:
itemId, `steps` (1–12 of `{"stepId":"UUID","text":"..."}`, `stepId` only for
an existing step, text 1–120 characters) and `expectedRevision`, the goal's
revision it was made from; no value. Refusals add `stale`. Use it only when
the capabilities' `proposalKinds` list `steps`.

`personaReportStep` (contract section 22) records that the character says an
existing step of its goal is done. Offer it only when the card's
`goalDetails.mayReportSteps` is true. `expectedRevision` is the goal's
revision the character read and `operationId` a fresh UUID per report; the
same request again after a transport error is safe. A server refusal
(`goal_step_refused`: disabled, not_permitted, not_a_character,
invalid_target, locked, stale) returns 0 with `outcome: "refused"` and the
goal as it stands; never retry it on your own.

`personaLookPhoto` (contract section 14) fetches one reference photo listed
in an `appearance` object's `photos`; the bytes are checked against `sha256`
(3 on a mismatch), and a removed photo returns 12. `personaLookup` (section
24) is for a question the persona asks on purpose, never for every message.
Both need a server whose capabilities list `look_photos` and `lookup`.

The `inference` scope (ask for it with `authorizeScoped`; ticked on the
approval page) lets the device use the inference relay its account server
publishes, through [the relay area](RELAY.md). It never grants memory.

The `privateMemory*` ops and `markChat` follow ToastRAM
`docs/MEMORY_CONTRACT.md` section 2. They need the `memory.private` scope,
asked for explicitly with `authorizeScoped` and unticked by default on the
approval page, and a server whose capabilities list `private_memories`.
Results carry `outcome: "ok"`. A server refusal (adult_unavailable,
about_minor, private_memory_limit, conversation_not_found) returns 0 with
`outcome: "refused"` and a `reason`: never save that text as an ordinary
memory instead. Set `privateChat` only when nobody but the person and this
character is in the chat or can see it.

Sources (same document, section 3) need a server whose capabilities list
`memory_sources`; an older one refuses the fields. Add `turn` to a version 2
`personaContext`: an object with any of `conversationId`, `work` (boolean)
and `present` (at most 8 names; `[]` means nobody else), `{}` when nothing
is known. The answer has `turnId` (null when the server could not store it).
Send it back with `saveMemory`, `privateMemorySave` and
`privateMemoryRecall`. `saidBy` needs a `turnId`. A turn the server no
longer knows never fails a save: that memory's source is unknown. When
anyone else is in the chat or can see it, use only memories that
`memorySources` calls `shareable`.

`personaSwitchLook` (contract section 15) is called only by the device
answering the user's current turn, never from background work. In
scheduled mode send `localTime`: this device's local time, ISO 8601 with its
UTC offset (16–40 characters, no spaces); the server picks the look. In
autonomous mode send the `lookId` the persona chose from
`appearance.choices`. Both or neither returns 3 before any request. A server
refusal (`look_refused`: manual, scheduled, autonomous, no_looks, disabled)
returns 0 with `outcome: "refused"`; never retry it.

## Error detail

`toastLastError(handle, &result)` returns, for the calling thread, the
detail of its last failed call on that account or relay handle:
`{"code":N,"httpStatus":S,"error":"..."}`. `httpStatus` and `error` are null
when the failure was local; `error` is the server's own short error
identifier (for example `storage_full`, `insufficient_scope`,
`persona_not_found`) and never free text, credentials or content. After a
successful call the result is `null`. Details are kept per handle and per
thread, so concurrent workers never see each other's; releasing the handle
drops the calling thread's detail. Copy and release the result as usual; an
unknown handle or one of another kind returns 3.

## Signing in

Display only the verification URL and user code returned by `authorize`.
Poll on a monotonic timer, increasing the interval after `TOAST_SLOW_DOWN`.
Polling too soon returns `TOAST_PENDING` locally.

After successful device-token issuance, `pollAuthorization` retains
credentials in memory if account verification or secure storage fails with
transport (4), slow down (6), storage (13), or HTTP 5xx (1500–1599). A
subsequent explicit `pollAuthorization` retries only verification and
storage; it never redeems that device grant again. Follow a bounded backoff
rather than a tight retry loop. The acceptance window is at most five
minutes and never exceeds the issued access-token lifetime. Terminal errors
clear retained tokens. Success, a successful new authorization,
`restoreSession`, `signOut`, `forgetLocal`, or releasing the handle also
discard them. Expired credentials are dropped on the next state operation
(there is no background timer). Closing the handle or process loses this
recovery state; it is not a crash-recovery record. No credentials are
exposed through result JSON or logs.

The OS credential store (Windows Credential Manager, macOS Keychain or Linux
Secret Service) stores a refresh record bound to issuer, trust
configuration, account and device. A per-binding OS file lock serializes
rotation. A durable marker replaces the predecessor before refresh. After
the complete token response is validated, the returned successor refresh
credential and temporary access credential are saved together as a
pending-verification record in the same OS credential store, bound to the
prior issuer, trust, account, device and scope set. Only `/me` verification
can activate that record. Transient verification failures leave it available
across handle closure and process restart; the next explicit operation
verifies it without another token redemption. After successful verification
the pending access credential is removed from durable storage and the normal
refresh-only record is retained.

An expired pending access credential (or a backward clock adjustment) is
never reused: only its saved successor refresh token may be rotated.
Version and time bounds, token format, device and scope sets are checked. A
terminal verification failure or owner or device mismatch quarantines the
record and requires sign-in.

If the refresh response is lost, or the process crashes or secure storage
fails before the returned successor is durably saved, the marker remains and
sign-in is required. No predecessor is replayed. There is no guarantee of
recovery across that response-to-storage window, and no automatic retry of
writes. Forgetting locally cannot guarantee revocation when the server
cannot be reached; use the account portal to revoke in that case.

`toastAccountForgetLocal` takes the same options as `toastAccountOpen` and
erases the bound local credential without contacting the server.

## Visual assets

Published visual assets use a single 17-state atlas (2448×1440, 136 frames).
The SDK validates the V2 manifest and owner-review bindings before returning
metadata. Portrait downloads are bounded to 2 MiB; atlas downloads to 8 MiB.
For SD `visualAsset` results, a 12 MiB host copy ceiling accommodates the
base64 JSON envelope. Query the actual result length before allocating. The
host must decode and check image dimensions and atomically apply matching
persona-scoped assets.

HD visual support: published SD and HD metadata validates exactly one of
`studioReview`, `portableImport` or `ownerUpload` against its own schema. HD
cells are 576x720 (9792x5760 atlas); SD geometry stays unchanged. Fetch
`personaVisuals` first: the SDK permits 64 MiB sprites only for pinned
same-persona, same-hash HD metadata; SD and unpinned sprites remain 8 MiB,
portraits 2 MiB. Host result copying for sprites must allow base64 overhead
(89,478,488 bytes at the HD maximum); use a bounded 96 MiB allowance for
that operation only. See [HD compatibility](AVATAR_HD_COMPATIBILITY.md) for
trust and fallback rules.

## Generic payloads and optional context checkpoints

The conversation actions in [the generic payload contract](GENERIC_PAYLOADS_SDK_V1.md)
use `toastAccountCall` and the same result ownership. `TOAST_RESYNC_REQUIRED`
(16) distinguishes generic bounded bootstrap from conflict (10) and quota
(15). New scopes require explicit scoped enrollment; older credentials do
not gain generic content or checkpoint permission automatically.

## Plugin services

Optional ToastRAM server plugins (Dreaming is the first) are ordinary
services: discover them with the `services` op and run their operations with
`toastOpBegin` (see [operations](OPERATIONS.md)). The SDK contains no
plugin-specific operations or types. Plugin scopes are namespaced
`<service>.<name>` (two lowercase identifiers, not a core namespace); the SDK
accepts them in `authorizeScoped` and the server enforces their
dependencies. Presets never gain plugin scopes; request them only after
explicit user opt-in, which renews the device login.
