# SDK reset: rename table

**Applied.** The owner approved this table and decisions D1–D6 on
2026-12-24 (Toastram-Connect #14, comment 368) and the SDK reset applied it
(version 0.2.0). It is kept as the record of every old name and its new
one; it is no longer generated (`scripts/rename_table.py` was removed with
the reset). Every name before the reset has a row. The mechanical rule (section 9.1: `toast` prefix and camelCase for
C functions, `TOAST_` upper case for constants, camelCase for JSON) is
applied unless a decision below says otherwise.

There is no compatibility layer: old names stop working at the reset
(owner decision 2026-12-17). razGlass changes in the same batch.

## Decisions to review

- **D1. Result JSON becomes camelCase too.** Section 9.3 says JSON returned
  by the SDK uses camelCase. Today account results pass the server's
  snake_case through. Proposal: the SDK translates every key in every
  account and relay result, and accepts camelCase in every request,
  except inside data that belongs to someone else, which passes untouched:
  `args`, `options`, `result`, `extensions`, `schemas` (plugin data, as in
  operations), `evidence` (application data), `messages` (chat messages
  in the provider's format), and the relay chat request and its stream
  deltas (provider format). Conversation payload content is the
  application's and stays untouched too. **Question: anything else that
  must not be translated?**
- **D2. Area words.** `toastAccount…`, `toastRelay…`, `toastOp…` as the
  contract shows. Two calls do not fit the account area:
  `toastConversationEvents` (the conversation ABI has its own document
  and its actions already live under the `conversation` op) and
  `toastLastError` (it takes account and relay handles alike).
- **D3. One list of return codes for every area,** each with a name
  (section 9.1: constants upper case). `TOAST_OP_WAIT`/`TOAST_RELAY_WAIT`
  are both 18 and `…_END` both 19, so each pair becomes one constant.
  Code 3 is named `TOAST_MISUSE`: it covers bad input, a wrong handle
  kind and a second concurrent reader. Code 1 is unused and stays unused
  (values are never reused, section 9.7).
- **D4. Descriptive op names** where the mechanical name is vague next to
  everything else (`blank` → `createBlankPersona`, `search` →
  `searchMemories`, `disconnect` → `signOut`, …): 12 rows marked D4.
  Everything else is the mechanical camelCase. The `forgetLocal` op
  stays beside the `toastAccountForgetLocal` function (one needs an open
  handle, the other does not).
- **D5. Headers:** `toast.h` (shared functions and every return code),
  `toast_account.h`, `toast_relay.h`, `toast_op.h`, and the umbrella
  `toastram.h` that includes them all. The C++ wrapper `toastlink.hpp`
  becomes `toastram.hpp` with `toast::account`, `toast::relay`,
  `toast::op`.
- **D6. The library file** is still `toastlink_ffi` (`.dll`/`.so`/`.dylib`)
  from the project's old name. Rename it to `toastram_connect` in the same
  batch? The section 9.1 rules do not cover file names; it is your call.

## C functions (21)

| Today | After the reset | Note |
|---|---|---|
| `toastCopy` | `toastCopy` | new in V2; unchanged |
| `toastOpBegin` | `toastOpBegin` | new in V2; unchanged |
| `toastOpCancel` | `toastOpCancel` | new in V2; unchanged |
| `toastOpFinishInput` | `toastOpFinishInput` | new in V2; unchanged |
| `toastOpRead` | `toastOpRead` | new in V2; unchanged |
| `toastOpStatus` | `toastOpStatus` | new in V2; unchanged |
| `toastOpWrite` | `toastOpWrite` | new in V2; unchanged |
| `toastRelease` | `toastRelease` | new in V2; unchanged |
| `toastVersion` | `toastVersion` | new in V2; unchanged |
| `toast_account_v2_call` | `toastAccountCall` |  |
| `toast_account_v2_conversation_events` | `toastConversationEvents` | D2: conversations get their own area word |
| `toast_account_v2_copy` | **removed** | replaced by toastCopy (same signature) |
| `toast_account_v2_forget_local` | `toastAccountForgetLocal` |  |
| `toast_account_v2_last_error` | `toastLastError` | D2: works on account and relay handles, so no area word |
| `toast_account_v2_open` | `toastAccountOpen` |  |
| `toast_account_v2_release` | **removed** | replaced by toastRelease (same signature) |
| `toast_relay_v1_call` | `toastRelayCall` |  |
| `toast_relay_v1_cancel` | `toastRelayCancel` |  |
| `toast_relay_v1_chat` | `toastRelayChat` |  |
| `toast_relay_v1_next` | `toastRelayNext` |  |
| `toast_relay_v1_open` | `toastRelayOpen` |  |

## Constants (11)

| Today | After the reset | Value | Note |
|---|---|---|---|
| `TOAST_ACCOUNT_RESYNC_REQUIRED` | `TOAST_RESYNC_REQUIRED` | `16` | return code; one list for every area (D3) |
| `TOAST_ACCOUNT_STALE_SESSION` | `TOAST_STALE_SESSION` | `17` | return code; one list for every area (D3) |
| `TOAST_OP_END` | `TOAST_END` | `19` | same value 19 as TOAST_RELAY_END: merged (D3) |
| `TOAST_OP_PIECE_BYTES` | `TOAST_OP_PIECE_BYTES` | `2` | unchanged |
| `TOAST_OP_PIECE_MESSAGE` | `TOAST_OP_PIECE_MESSAGE` | `3` | unchanged |
| `TOAST_OP_PIECE_META` | `TOAST_OP_PIECE_META` | `1` | unchanged |
| `TOAST_OP_PIECE_PROGRESS` | `TOAST_OP_PIECE_PROGRESS` | `4` | unchanged |
| `TOAST_OP_WAIT` | `TOAST_WAIT` | `18` | same value 18 as TOAST_RELAY_WAIT: merged (D3) |
| `TOAST_OP_WRITE_MESSAGE` | `TOAST_OP_WRITE_MESSAGE` | `1` | unchanged |
| `TOAST_RELAY_END` | `TOAST_END` | `19` | same value 19 as TOAST_OP_END: merged (D3) |
| `TOAST_RELAY_WAIT` | `TOAST_WAIT` | `18` | same value 18 as TOAST_OP_WAIT: merged (D3) |

## Return codes (D3)

Values unchanged and append-only (section 9.7).

| Value | Name | Meaning |
|---|---|---|
| `0` | `TOAST_OK` | success |
| `2` | `TOAST_ORIGIN` | untrusted or invalid origin / CA |
| `3` | `TOAST_MISUSE` | invalid input, wrong handle kind, or misuse |
| `4` | `TOAST_TRANSPORT` | network or TLS failure |
| `5` | `TOAST_PENDING` | sign-in not approved yet |
| `6` | `TOAST_SLOW_DOWN` | slow down |
| `7` | `TOAST_DENIED` | denied |
| `8` | `TOAST_EXPIRED` | expired |
| `9` | `TOAST_LOGIN_REQUIRED` | sign in again |
| `10` | `TOAST_CONFLICT` | conflict |
| `11` | `TOAST_NO_ACTIVE_PERSONA` | no active persona |
| `12` | `TOAST_NOT_FOUND` | not found |
| `13` | `TOAST_STORAGE` | local storage (vault) failure |
| `14` | `TOAST_INTERNAL` | internal failure (a caught panic) |
| `15` | `TOAST_QUOTA` | quota |
| `16` | `TOAST_RESYNC_REQUIRED` | resync required |
| `17` | `TOAST_STALE_SESSION` | stale session |
| `18` | `TOAST_WAIT` | nothing within waitMs |
| `19` | `TOAST_END` | direction ended |
| `1000` | `TOAST_HTTP_BASE` | 1000 + HTTP status: any other refusal (TOAST_HTTP_BASE + status) |

## Account call ops (52): `{"op": …}` of `toastAccountCall`

| Today | After the reset | Note |
|---|---|---|
| `authorize` | `authorize` |  |
| `authorize_scoped` | `authorizeScoped` |  |
| `conversation` | `conversation` |  |
| `poll` | `pollAuthorization` | D4: more descriptive |
| `announcement_poll` | `announcementPoll` |  |
| `announcement_claim` | `announcementClaim` |  |
| `announcement_ack` | `announcementAck` |  |
| `restore` | `restoreSession` | D4: more descriptive |
| `identity` | `getIdentity` | D4: more descriptive |
| `disconnect` | `signOut` | D4: more descriptive |
| `forget_local` | `forgetLocal` | kept as an op beside toastAccountForgetLocal (offline variant); see D4 |
| `list_personas` | `listPersonas` |  |
| `active_persona` | `activePersona` |  |
| `capabilities` | `capabilities` |  |
| `services` | `services` |  |
| `service_discovery` | **removed** | removed: superseded by capabilities/services and toastOp* (contract V2) |
| `service_call` | **removed** | removed: superseded by toastOp* (contract V2) |
| `service_events` | **removed** | removed: superseded by subscription channels (contract V2, section 5.7) |
| `persona` | `getPersona` | D4: more descriptive |
| `visuals` | `personaVisuals` | D4: more descriptive |
| `persona_photo` | `personaPhoto` |  |
| `visual_asset` | `visualAsset` |  |
| `blank` | `createBlankPersona` | D4: more descriptive |
| `generate` | `generatePersona` | D4: more descriptive |
| `activate` | `activatePersona` | D4: more descriptive |
| `update` | `updatePersona` | D4: more descriptive |
| `delete_persona` | `deletePersona` |  |
| `save_memory` | `saveMemory` |  |
| `memory_sources` | `memorySources` |  |
| `search` | `searchMemories` | D4: more descriptive |
| `delete_memory` | `deleteMemory` |  |
| `restore_last_memory` | `restoreLastMemory` |  |
| `private_memory_save` | `privateMemorySave` |  |
| `private_memory_recall` | `privateMemoryRecall` |  |
| `private_memory_list` | `privateMemoryList` |  |
| `private_memory_delete` | `privateMemoryDelete` |  |
| `private_memory_set_aside` | `privateMemorySetAside` |  |
| `mark_chat` | `markChat` |  |
| `store_evidence` | `storeEvidence` |  |
| `load_evidence` | `loadEvidence` |  |
| `prepare` | `prepareChat` | D4: more descriptive |
| `persona_studio` | `personaStudio` |  |
| `persona_context` | `personaContext` |  |
| `persona_capabilities` | `personaCapabilities` |  |
| `persona_card` | `personaCard` |  |
| `persona_offline` | `personaOffline` |  |
| `persona_look_photo` | `personaLookPhoto` |  |
| `persona_lookup` | `personaLookup` |  |
| `report_context_window` | `reportContextWindow` |  |
| `persona_propose` | `personaPropose` |  |
| `persona_report_step` | `personaReportStep` |  |
| `persona_switch_look` | `personaSwitchLook` |  |

## Request fields (71 change, 50 already one word)

Mechanical camelCase; only the fields that change are listed.

| Op | Today | After the reset |
|---|---|---|
| `authorize` | `device_name` | `deviceName` |
| `authorizeScoped` | `device_name` | `deviceName` |
| `getPersona` | `persona_id` | `personaId` |
| `personaVisuals` | `persona_id` | `personaId` |
| `personaPhoto` | `persona_id` | `personaId` |
| `visualAsset` | `persona_id` | `personaId` |
| `activatePersona` | `persona_id` | `personaId` |
| `updatePersona` | `persona_id` | `personaId` |
| `updatePersona` | `expected_revision` | `expectedRevision` |
| `deletePersona` | `persona_id` | `personaId` |
| `deletePersona` | `expected_revision` | `expectedRevision` |
| `saveMemory` | `persona_id` | `personaId` |
| `saveMemory` | `origin_kind` | `originKind` |
| `saveMemory` | `origin_ref` | `originRef` |
| `saveMemory` | `turn_id` | `turnId` |
| `saveMemory` | `said_by` | `saidBy` |
| `memorySources` | `persona_id` | `personaId` |
| `memorySources` | `memory_ids` | `memoryIds` |
| `searchMemories` | `persona_id` | `personaId` |
| `deleteMemory` | `persona_id` | `personaId` |
| `deleteMemory` | `memory_id` | `memoryId` |
| `restoreLastMemory` | `persona_id` | `personaId` |
| `privateMemorySave` | `persona_id` | `personaId` |
| `privateMemorySave` | `origin_kind` | `originKind` |
| `privateMemorySave` | `turn_id` | `turnId` |
| `privateMemorySave` | `said_by` | `saidBy` |
| `privateMemoryRecall` | `persona_id` | `personaId` |
| `privateMemoryRecall` | `private_chat` | `privateChat` |
| `privateMemoryRecall` | `turn_id` | `turnId` |
| `privateMemoryList` | `persona_id` | `personaId` |
| `privateMemoryDelete` | `persona_id` | `personaId` |
| `privateMemoryDelete` | `memory_id` | `memoryId` |
| `privateMemorySetAside` | `persona_id` | `personaId` |
| `privateMemorySetAside` | `memory_id` | `memoryId` |
| `markChat` | `persona_id` | `personaId` |
| `markChat` | `conversation_id` | `conversationId` |
| `storeEvidence` | `persona_id` | `personaId` |
| `storeEvidence` | `answer_id` | `answerId` |
| `loadEvidence` | `persona_id` | `personaId` |
| `loadEvidence` | `answer_id` | `answerId` |
| `prepareChat` | `persona_id` | `personaId` |
| `prepareChat` | `memory_query` | `memoryQuery` |
| `prepareChat` | `memory_limit` | `memoryLimit` |
| `prepareChat` | `retrieval_mode` | `retrievalMode` |
| `personaStudio` | `persona_id` | `personaId` |
| `personaContext` | `persona_id` | `personaId` |
| `personaContext` | `budget_tokens` | `budgetTokens` |
| `personaContext` | `knowledge_budget_tokens` | `knowledgeBudgetTokens` |
| `personaContext` | `with_personas` | `withPersonas` |
| `personaCard` | `persona_id` | `personaId` |
| `personaOffline` | `persona_id` | `personaId` |
| `personaOffline` | `if_cache_key` | `ifCacheKey` |
| `personaLookPhoto` | `persona_id` | `personaId` |
| `personaLookPhoto` | `photo_id` | `photoId` |
| `personaLookup` | `persona_id` | `personaId` |
| `personaLookup` | `knowledge_budget_tokens` | `knowledgeBudgetTokens` |
| `reportContextWindow` | `context_window` | `contextWindow` |
| `personaPropose` | `persona_id` | `personaId` |
| `personaPropose` | `item_id` | `itemId` |
| `personaPropose` | `operation_id` | `operationId` |
| `personaPropose` | `expected_revision` | `expectedRevision` |
| `personaReportStep` | `persona_id` | `personaId` |
| `personaReportStep` | `goal_id` | `goalId` |
| `personaReportStep` | `step_id` | `stepId` |
| `personaReportStep` | `expected_revision` | `expectedRevision` |
| `personaReportStep` | `operation_id` | `operationId` |
| `personaSwitchLook` | `persona_id` | `personaId` |
| `personaSwitchLook` | `look_id` | `lookId` |
| `personaSwitchLook` | `local_time` | `localTime` |
| `personaContext.turn` | `conversation_id` | `conversationId` |
| `personaPropose.steps[]` | `step_id` | `stepId` |

## Conversation actions (46, 34 change)

The `action` of the `conversation` op. Its `args` follow D1.

| Today | After the reset |
|---|---|
| `active_path` | `activePath` |
| `generation_status` | `generationStatus` |
| `generation_draft` | `generationDraft` |
| `tool_record` | `toolRecord` |
| `select_path` | `selectPath` |
| `generation_start` | `generationStart` |
| `generation_heartbeat` | `generationHeartbeat` |
| `generation_checkpoint` | `generationCheckpoint` |
| `generation_complete` | `generationComplete` |
| `generation_handover` | `generationHandover` |
| `generation_release` | `generationRelease` |
| `tool_claim` | `toolClaim` |
| `tool_confirm` | `toolConfirm` |
| `tool_review` | `toolReview` |
| `offline_import` | `offlineImport` |
| `generic_capabilities` | `genericCapabilities` |
| `payload_append` | `payloadAppend` |
| `payload_complete` | `payloadComplete` |
| `payload_messages` | `payloadMessages` |
| `payload_active_path` | `payloadActivePath` |
| `record_create` | `recordCreate` |
| `record_get` | `recordGet` |
| `record_list` | `recordList` |
| `record_delete` | `recordDelete` |
| `checkpoint_create` | `checkpointCreate` |
| `checkpoint_get` | `checkpointGet` |
| `checkpoint_list` | `checkpointList` |
| `checkpoint_expand` | `checkpointExpand` |
| `checkpoint_resolve` | `checkpointResolve` |
| `checkpoint_receipt` | `checkpointReceipt` |
| `checkpoint_delete` | `checkpointDelete` |
| `generic_changes` | `genericChanges` |
| `generic_sync_state` | `genericSyncState` |
| `generic_receipt` | `genericReceipt` |

Unchanged: `list`, `get`, `messages`, `changes`, `selection`, `storage`, `create`, `append`, `rename`, `transition`, `purge`, `select`.

## Relay call ops (3): `{"op": …}` of `toastRelayCall`

| Today | After the reset | Fields |
|---|---|---|
| `endpoint` | `endpoint` | none |
| `models` | `models` | none |
| `model` | `model` | model → model |

## Other JSON

The open options (also taken by `toastAccountForgetLocal`) and the
last-error detail.

| Where | Today | After the reset |
|---|---|---|
| `toastAccountOpen options` | `origin` | `origin` |
| `toastAccountOpen options` | `ca_pem` | `caPem` |
| `toastAccountOpen options` | `maxValueBytes` | `maxValueBytes` |
| `toastLastError result` | `code` | `code` |
| `toastLastError result` | `http_status` | `httpStatus` |
| `toastLastError result` | `error` | `error` |

## Unchanged values

Enum values that are already one lowercase word keep their spelling:
visual kinds (`avatar`, `sprites`), actors (`user`, `model`), operation
piece kinds and flags (`toast_op.h`).
