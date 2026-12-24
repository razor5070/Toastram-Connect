# Conversations

Part of [the account area](ACCOUNT.md). Errors: 15 quota exhausted, 10
conflict, 7 denied, 6 slow down, 9 login required (`toast.h`).

Enrollment: `{"op":"authorizeScoped","deviceName":"Sona Desktop","scopes":["profile","persona","memory","conversation.read","conversation.write","conversation.generate"]}`;
add `conversation.delete` only on explicit user request. The browser may
approve a subset. The SDK validates dependencies, the returned subset and the
refresh scope identity. Scope is persisted with the OS credential. No silent
upgrade.

Call `toastAccountCall` with
`{"op":"conversation","action":"changes","args":{"after":0,"limit":100}}`.
The result is the server's result field unwrapped, including an explicit
null. The action and the keys of `args` are camelCase; message `content`,
tool `call` and `result`, `messages` and generic `payload` values are
application data and pass untouched. Actions and their args:

- list: personaId view afterId limit
- get: conversationId
- messages: conversationId after limit
- activePath: conversationId expectedRevision before limit
- changes: after limit
- selection: personaId latest
- storage: (none)
- generationStatus: conversationId
- generationDraft: conversationId generationId
- toolRecord: conversationId executionId
- create: operationId conversationId personaId title
- append: operationId conversationId messageId turnId parentId expectedRevision content fork
- rename: operationId conversationId expectedRevision title
- transition: operationId conversationId expectedRevision action
- purge: operationId conversationId expectedRevision confirm
- select: operationId conversationId
- selectPath: operationId conversationId expectedRevision headId
- generationStart: operationId conversationId generationId expectedRevision force
- generationHeartbeat: conversationId generationId fence
- generationCheckpoint: operationId conversationId generationId fence version content
- generationComplete: operationId conversationId generationId fence messageId content
- generationHandover: conversationId generationId fence
- generationRelease: conversationId generationId fence handover
- toolClaim: operationId conversationId generationId fence executionId call
- toolConfirm: operationId conversationId generationId fence executionId result
- toolReview: operationId conversationId generationId fence executionId acknowledge
- offlineImport: operationId accountId deviceId personaId destinationId title messages sourceId baseRevision baseHead

Same trusted HTTPS origin, no redirects or automatic retries. The caller
creates stable UUIDs and retains the exact request until its receipt.
Content pages hold at most 4. The conversation request and response limit is
9 MiB (the call allows 4096 additional bytes); other ops are unchanged.
Normal conversation calls serialize on the account session lock: keep
inference on a separate worker, schedule heartbeats independently and avoid
long concurrent mutations on the same session. A tool claim returns an
explicit dispatch boolean and the matching execution id; never dispatch a
restored record or a retry receipt. The caller validates leases and user
authorization before external effects.

`toastConversationEvents(account, after, &result)` blocks: run it on a
separate worker. The session lock is held only while the authenticated
request is created, not during the network wait. It returns `{"cursor":N}`
or `{"cursor":null}`. The hint is never an applied cursor: fetch changes
after the last durably applied cursor, persist only after local application,
and reconnect with the applied cursor. On a stream timeout or error, poll
every 10 s. No autonomous thread, cancellation, local cache, outbox or
replay. If the session changes while the wait is in flight, discard the
stale hint using local identity or a session epoch. The server allows one
stream per device.

Generic V1 adds 19 explicitly allowlisted actions through the same call; see
[generic payloads](GENERIC_PAYLOADS_SDK_V1.md). `generationCheckpoint` remains
a running-answer draft; `checkpointCreate` is a separate durable-context
sidecar. Call `genericCapabilities` explicitly after login or refresh before
using optional generic routes. No automatic discovery, scope upgrade, retry
or fallback for rich writes. Generic feeds have an independent applied
cursor.
