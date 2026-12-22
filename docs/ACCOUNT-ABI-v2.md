# Account ABI v2

The account client speaks the ToastRAM account-device v1 protocol. (The older toastlink import ABI and pairing were retired.)
Link the DLL import library and include `toast_account_v2.h`. Calls are blocking. Run network operations on a worker.
The caller owns every successful open or call handle. Query the byte size with copy, provide a buffer of that size, then release the handle.
Unknown or previously released handles return protocol error. Output is UTF-8 JSON without a trailing NUL.

Open takes an object with origin and optional ca_pem. The latter must come from an independent operator trust channel.
Default trust uses native system roots and verifies the HTTPS hostname. Redirects and transparent HTTP retries are disabled.
Use a configurable default of https://accounts.raznet.online. Only account v1 endpoint paths on the discovered issuer are accepted.

Every call takes an object with an op field. The operations and other fields are:

| Operation | Fields | Result |
|---|---|---|
| authorize | device_name | user_code, verification_url, expires_in, interval |
| poll, restore, identity | | account_id, username, device_id, scope |
| disconnect | | null after remote revocation and local cleanup |
| forget_local | | null after local cleanup only |
| list_personas, active_persona | | array, or active object/null |
| persona, activate | persona_id | persona |
| visuals | persona_id | unified V2 visual metadata (or empty assets) |
| visual_asset | persona_id, kind (avatar or sprites), sha256, mime (image/png) | sha256, mime, data_base64 |
| blank | activate | persona |
| generate | model, activate | persona |
| update | persona_id, name, profile, expected_revision, actor | persona |
| delete_persona | persona_id, expected_revision, confirm (DELETE) | boolean |
| save_memory | persona_id, content, weight, optional origin_kind, origin_ref, turn_id, said_by (user, character, other) | memory UUID |
| memory_sources | persona_id, memory_ids (1–100) | object by memory UUID: known, shareable, source |
| search | persona_id, query, limit | memory array |
| delete_memory | persona_id, memory_id | boolean |
| private_memory_save | persona_id, kind (private, adult), content (1–4000 characters), optional origin_kind, turn_id, said_by | memory_id, kind (write) |
| private_memory_recall | persona_id, query, private_chat (must be true), optional limit (1–10), turn_id | memories, adult_available |
| private_memory_list | persona_id, optional limit (1–50), before | memories, next_before, adult_available, hidden |
| private_memory_delete | persona_id, memory_id | deleted; 12 when there is none (write) |
| private_memory_set_aside | persona_id, memory_id, kind | memory_id, kind; 12 when there is none (write) |
| mark_chat | persona_id, conversation_id, mark (ordinary, private, adult) | mark (write) |
| prepare | persona_id (nullable), messages, memory_query, memory_limit | server-prepared messages, persona_id, memory_count |
| persona_studio | persona_id | published Persona Studio version, or `studio: false` for a simple persona |
| persona_context | persona_id, query, optional budget_tokens (0–8000), optional examples (0–12) | core text plus relevant sections and examples |
| persona_context (v2) | persona_id, query, version 2, optional knowledge_budget_tokens (0–8000), with_personas (at most 8 UUIDs), work (1–60 characters), turn | base plus relevant knowledge, relationships and the work prompt (Persona Studio rev 4) |
| persona_capabilities | | server capabilities, or 12 (legacy server) |
| persona_card | persona_id | persona card |
| persona_offline | persona_id, optional if_cache_key | offline data, `{"cache":"off",...}`, or `{"unchanged":true,"cache_key":...}` |
| persona_look_photo | persona_id, photo_id, sha256 | sha256, mime (image/jpeg), data_base64 |
| persona_lookup | persona_id, query (1–4000 characters), optional knowledge_budget_tokens (0–8000) | entries of the character sheet, "on request" sections included |
| report_context_window | model, context_window (1024–2000000), optional tokenizer | `{"stored":true,"window":N}` (write) |
| persona_propose | persona_id, kind (add, edit, remove, steps), operation_id, optional category, group, value, item_id, note, steps, expected_revision | `{"outcome":"stored","created":bool,"proposal":{...}}` or `{"outcome":"refused","reason":"..."}` (write) |
| persona_report_step | persona_id, goal_id, step_id, expected_revision, operation_id | `{"outcome":"completed"\|"unchanged","goal":{...}}` or `{"outcome":"refused","reason":"...","goal":{...}\|null}` (write) |
| persona_switch_look | persona_id, exactly one of look_id or local_time | `{"outcome":"switched"\|"unchanged","appearance":{...}}` or `{"outcome":"refused","reason":"..."}` (write) |

`list_personas` entries carry `promotional` (the typed `Persona` record keeps
it) only for a promotional copy from the server's operator:
`{"locked": true, "expires_at": "<UTC ISO 8601>"}`; it is absent otherwise and
on older servers. Such a copy is locked: hide its text, offer no editing,
export or sharing, and still send its base as usual (ToastRAM
`docs/PERSONA_STUDIO_V4_API.md`, section 25). The card, context v2 and offline
data carry the same tag, passed through unchanged.

`persona_studio` and `persona_context` need the `persona` scope and a server
with Persona Studio enabled (ToastRAM `docs/PERSONA_STUDIO.md`); otherwise they
return 12 (not found) and the host keeps using `{[persona]}` in `prepare`.
`persona_context` is read-only and called per message: put `core`, the
selected `sections` and `examples` in the host's own trusted prompt and omit
the `{[persona]}` tag. Content is passed through unchanged; the SDK checks only
the request bounds, the persona id and the response shape.

Persona Studio revision 4 (ToastRAM `docs/PERSONA_STUDIO_V4_API.md`, the
contract Desktop follows): call `persona_capabilities` first; 12 or 1503
means a legacy server, so keep context v1. Send `version: 2` only to a
server whose `persona_context_versions` lists 2. v1 fields (`budget_tokens`,
`examples`) and the v2 fields (`knowledge_budget_tokens`, `with_personas`,
`work`) are never mixed (3). Send `with_personas` (contract section 17) and
`work` (section 19) only when the capabilities' `context_fields` list them:
an older server refuses the request (3). `persona_offline` sends `if_cache_key` as `If-None-Match`; an
unchanged persona returns `unchanged: true`. Persona change hints arrive on
`service_events` as events with `"service":"persona"` and the persona's
current cache key as `revision`. A memory save at the account's storage
limit returns 15, the same code as other quota errors; the error detail
below tells them apart.

`persona_propose` (contract section 13) suggests a change to the
character's sheet; the server only stores it pending for the owner. add
needs category, group and value; edit needs item_id and value; remove
needs item_id and no value. value is 1–500 characters, note at most 300,
`operation_id` a fresh UUID per proposal (a repeat returns the stored one
with `created: false`). Other shapes return 3 before any request. A
server refusal (`proposal_refused`: disabled, not_a_character, locked,
duplicate, invalid_target, too_many_pending) returns 0 with
`outcome: "refused"`; never retry it. Proposal changes arrive on
`service_events` with `"service":"persona_proposals"`.

Kind `steps` (contract section 22) suggests another checklist for a goal:
item_id, `steps` (1–12 of `{"step_id":"UUID","text":"..."}`, `step_id` only
for an existing step, text 1–120 characters) and `expected_revision`, the
goal's revision it was made from; no value. Refusals add `stale`. Use it only
when the capabilities' `proposal_kinds` list `steps`.

`persona_report_step` (contract section 22) records that the character says
an existing step of its goal is done. Offer it only when the card's
`goal_details.may_report_steps` is true. `expected_revision` is the goal's
revision the character read and `operation_id` a fresh UUID per report; the
same request again after a transport error is safe. A server refusal
(`goal_step_refused`: disabled, not_permitted, not_a_character,
invalid_target, locked, stale) returns 0 with `outcome: "refused"` and the
goal as it stands; never retry it on your own.

`persona_look_photo` (contract section 14) fetches one reference photo listed
in an `appearance` object's `photos`; the bytes are checked against `sha256`
(3 on a mismatch), and a removed photo returns 12. `persona_lookup` (section
24) is for a question the persona asks on purpose, never for every message.
Both need a server whose capabilities list `look_photos` and `lookup`.

The `inference` scope (ask for it with `authorize_scoped`; ticked on the
approval page) lets the device use the inference relay its account server
publishes, through [Relay ABI v1](RELAY-ABI-v1.md). It never grants memory.

The `private_memory_*` operations and `mark_chat` follow ToastRAM
`docs/MEMORY_CONTRACT.md` section 2. They need the `memory.private` scope, asked
for explicitly with `authorize_scoped` and unticked by default on the approval
page, and a server whose capabilities list `private_memories`. Results carry
`outcome: "ok"`. A server refusal (adult_unavailable, about_minor,
private_memory_limit, conversation_not_found) returns 0 with
`outcome: "refused"` and a `reason`: never save that text as an ordinary memory
instead. Set `private_chat` only when nobody but the person and this character
is in the chat or can see it.

Sources (same document, section 3) need a server whose capabilities list
`memory_sources`; an older one refuses the fields. Add `turn` to a version 2
`persona_context`: an object with any of `conversation_id`, `work` (boolean) and
`present` (at most 8 names; `[]` means nobody else), `{}` when nothing is
known. The answer has `turn_id` (null when the server could not store it). Send
it back with `save_memory`, `private_memory_save` and `private_memory_recall`.
`said_by` needs a `turn_id`. A turn the server no longer knows never fails a
save: that memory's source is unknown. When anyone else is in the chat or can
see it, use only memories that `memory_sources` calls `shareable`.

`persona_switch_look` (contract section 15) is called only by the device
answering the user's current turn, never from background work. In
scheduled mode send `local_time`: this device's local time, ISO 8601 with
its UTC offset (16–40 characters, no spaces); the server picks the look. In
autonomous mode send the `look_id` the persona chose from
`appearance.choices`. Both or neither returns 3 before any request. A
server refusal (`look_refused`: manual, scheduled, autonomous, no_looks,
disabled) returns 0 with `outcome: "refused"`; never retry it.

**Error detail.** `int32_t toast_account_v2_last_error(uint64_t client,
uint64_t* result)` returns, for the calling thread, the detail of its last
failed `toast_account_v2_call` on that client:
`{"code":N,"http_status":S,"error":"..."}`. `http_status` and `error` are
null when the failure was local; `error` is the server's own short error
identifier (for example `storage_full`, `insufficient_scope`,
`persona_not_found`) and never free text, credentials or content. After a
successful call the result is `null`. Details are kept per client and per
thread, so concurrent workers never see each other's; releasing the client
drops the calling thread's detail. Copy and release the result as usual;
an unknown or non-client handle returns 3.

Return codes: 0 success, 2 origin/trust policy, 3 protocol/input/handle, 4 transport/TLS, 5 pending, 6 slowdown, 7 denied, 8 expired, 9 login required, 10 revision conflict, 11 no active persona, 12 not found, 13 secure storage, 14 internal failure, 15 quota exhausted, 16 generic resync required, 17 stale session result (reconcile rather than sign in or automatically replay). Other HTTP statuses return 1000 plus the status.
Display only the verification URL and user code returned by authorize. Poll on a monotonic timer, increasing the interval after slowdown. Polling too soon returns pending locally.
After successful device-token issuance, `poll` retains credentials in memory if
account verification or secure storage fails with transport (4), slowdown (6),
storage (13), or HTTP 5xx (1500–1599). A subsequent explicit `poll` retries only
verification and storage; it never redeems that device grant again. Follow a
bounded backoff rather than a tight retry loop. The acceptance window is at most
five minutes and never exceeds the issued access-token lifetime. Terminal errors
clear retained tokens. Success, a successful new authorization, restore,
disconnect, forget-local, or releasing the client also discard them. Expired
credentials are dropped on the next state operation (there is no background timer).
Closing the client/process loses this recovery state; it is not a crash-recovery
record. No credentials are exposed through result JSON or logs.

The OS credential store (Windows Credential Manager, macOS Keychain or Linux Secret Service) stores a refresh record bound to issuer, trust configuration, account and device. A per-binding OS file lock serializes rotation.
A durable marker replaces the predecessor before refresh. After the complete token
response is validated, the returned successor refresh credential and temporary
access credential are saved together as a pending-verification record in the same
OS credential store, bound to the prior issuer/trust/account/device/scope set.
Only `/me` verification can activate that record. Transient verification failures
leave it available across handle closure and process restart; the next explicit
operation verifies it without another token redemption. After successful
verification the pending access credential is removed from durable storage and
the normal refresh-only record is retained.

An expired pending access credential (or a backward clock adjustment) is never
reused: only its saved successor refresh token may be rotated. Version/time bounds,
token format, device and scope sets are checked. A terminal verification failure
or owner/device mismatch quarantines the record and requires sign-in. Old
refresh-only records remain readable without migration or silent scope upgrades.

If the refresh response is lost, or the process crashes/secure storage fails before
the returned successor is durably saved, the marker remains and sign-in is
required. No predecessor is replayed. There is no guarantee of recovery across
that response-to-storage window, and no automatic retry of writes.
Forgetting locally cannot guarantee revocation when the server cannot be reached. Use the account portal to revoke in that case.

The standalone toast_account_v2_forget_local function accepts the same origin and CA options as open and erases the bound local credential without contacting the server.

Published visual assets use a single 17-state atlas (2448×1440, 136 frames). The SDK validates the V2 manifest and owner-review bindings before returning metadata. The former expansion operations are rejected. Portrait downloads are bounded to 2 MiB; atlas downloads to 8 MiB. For SD visual_asset results, a 12 MiB host copy ceiling accommodates the base64 JSON envelope; HD sprites require 96 MiB as specified below; the input limit and nonvisual operations are unchanged. Query the actual result length before allocating. The host must decode and check image dimensions and atomically apply matching persona-scoped assets.

Server announcements: see [Announcement ABI v1](ANNOUNCEMENT-ABI-v1.md). The new operations use existing account ABI symbols.

## Generic payloads and optional context checkpoints (V1)

The additive conversation actions in [the SDK contract](GENERIC_PAYLOADS_SDK_V1.md)
use the same `toast_account_v2_call` symbol and result ownership. Numeric error
16 (`TOAST_ACCOUNT_RESYNC_REQUIRED`) specifically distinguishes generic bounded
bootstrap from conflict (10) and quota (15). Existing numbers are unchanged.
No new ABI symbols. New scopes require explicit scoped enrollment; legacy
credentials do not gain generic content or checkpoint permission automatically.


HD visual support (2026-12-05): published SD/HD metadata now validates exactly
one of studio_review, portable_import or owner_upload against its own schema.
HD cells are 576x720 (9792x5760 atlas); SD geometry stays unchanged. The same
visuals/visual_asset operations and ABI symbols apply. Fetch visuals first:
the SDK permits 64 MiB sprites only for pinned same-persona/hash HD metadata;
SD/unpinned sprites remain 8 MiB, portraits 2 MiB. Host result copying for sprites
must allow base64 overhead (89,478,488 bytes at the HD maximum); use a bounded
96 MiB allowance for that operation only, keeping other limits unchanged.
See [HD compatibility](AVATAR_HD_COMPATIBILITY.md) for trust and fallback rules.


## Plugin services V1

Generic transport for optional ToastRAM server plugins, specified by ToastRAM
`docs/SHARED_PLUGIN_CONTRACT_DRAFT.md`. The SDK contains no plugin-specific
operations or types; a plugin's schema lives in the server plugin and in the
client that supports it. Dreaming is the first such service.

Plugin scopes are namespaced `<service>.<name>` (two lowercase identifiers,
not a core namespace). The SDK accepts them in `authorize_scoped`; the server
enforces their dependencies. Presets never gain plugin scopes; request them
only after explicit user opt-in, which renews the device login.

```json
{"op":"service_discovery"}
{"op":"service_call","service":"dreaming","operation":"status","version":1,"persona_id":"UUID","args":{},"operation_id":null}
{"op":"service_events","cursor":null,"wait_ms":10000}
```

- `service_discovery` returns the server document (version 1, services,
  operations, scopes, `granted`, `min_interval_ms`, conflict reasons).
- `service_call` returns `{"outcome":"ok","result":{...}}` or, for a declared
  409, `{"outcome":"conflict","reason":"..."}`. The host generates
  `operation_id` for mutating operations; the SDK never retries. Transport
  error (4) on a mutation is uncertain: read state and reconcile.
- `service_events` long-polls up to 25 s and returns
  `{"cursor","reset","events"}`; events are invalidation hints only.

All three are sent without holding the account session lock and never rotate
or invalidate credentials. Error codes: 7 insufficient scope, 9 login
required, 12 service unavailable or unsupported version, 6 slow down or
stream busy, 3 malformed response, 1000+status otherwise. Request body at most
16 KiB, response at most 65 KiB. Older servers answer 404 (12): treat as
unavailable, never as disabled.
