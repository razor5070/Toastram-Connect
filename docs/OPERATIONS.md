# Operations

An operation is one call to an action that a ToastRAM server advertises:
a plugin's status check, an upload, a download, a live event feed. Every
service a server offers, today's and future ones, is reached the same way,
through six functions in `include/toast_op.h`. The SDK has no
service-specific functions, so a service that did not exist when your SDK
was built works without a new SDK.

Before you start, open an account and sign in (see [the account area](ACCOUNT.md)).
Every operation runs under that signed-in account.

## Contents

1. [What an operation looks like](#1-what-an-operation-looks-like)
2. [Finding services](#2-finding-services)
3. [Beginning an operation](#3-beginning-an-operation)
4. [Writing input](#4-writing-input)
5. [Reading output](#5-reading-output)
6. [The final status](#6-the-final-status)
7. [Cancelling and releasing](#7-cancelling-and-releasing)
8. [Channels and events](#8-channels-and-events)
9. [Operations that change things](#9-operations-that-change-things)
10. [Limits, timeouts and memory](#10-limits-timeouts-and-memory)
11. [Threads and event loops](#11-threads-and-event-loops)
12. [Worked examples](#12-worked-examples)

## 1. What an operation looks like

Each operation has an **input side** and an **output side**. Discovery
(section 2) tells you both before you begin.

| `shape` | Meaning |
|---|---|
| `none` | Nothing flows this way. |
| `bounded` | Exactly one value, whole, up to a stated size. |
| `stream` | Any amount, until the sender ends it. |

| `content` | Meaning |
|---|---|
| `bytes` | An ordered stream of bytes. Where one piece ends and the next begins means nothing. |
| `messages` | An ordered sequence of separate messages, each delivered whole. |

It also has a **flow** and a **lifetime**:

- `flow`: `after_input` means the output starts once your input has ended.
  `concurrent` means both directions run at once.
- `lifetime`: `transfer` ends when its data is done. `channel` stays open
  until either side closes it (section 8).

Small parameters always go in `args`, never on the input side. So an
ordinary call (send a few parameters, get an answer) has input `none` and
puts its answer on the output side.

| Use | input | output | flow | lifetime |
|---|---|---|---|---|
| Ordinary call | none | bounded messages | after_input | transfer |
| Upload a file for analysis | stream bytes | bounded messages | after_input | transfer |
| Download a file | none | stream bytes | after_input | transfer |
| Event feed | none | stream messages | after_input | channel |
| Two-way conversation with a server plugin | stream messages | stream messages | concurrent | channel |

Every operation ends with exactly one **final status**: `ok`, `error`,
`cancelled`, or `uncertain` (section 6). Only `ok` means success. A finished
upload does not mean the service succeeded.

## 2. Finding services

Two account calls describe the server. Both go through `toastAccountCall`,
and both answer in camelCase.

| Request | Answers |
|---|---|
| `{"op":"capabilities"}` | What the server's transport supports, and its limits. No sign-in needed. |
| `{"op":"services"}` | The services and operations this signed-in device can see. |

### Capabilities

```json
{"revision":"c-41",
 "transport":{"versions":[2],"retiring":[],
              "frames":{"maxFrameBytes":1048576},
              "bindings":["post","websocket"],"keepaliveMs":20000,
              "extensions":[],"mustUnderstand":[]},
 "limits":{"maxBoundedBytes":67108864,"maxStreamBytes":17179869184,
           "maxDurationMs":21600000,"maxChannelMs":86400000,
           "maxConcurrentPerDevice":4,"maxChannelsPerDevice":8,
           "idleTimeoutMs":60000}}
```

The server's administrator sets every value under `limits`; the numbers
above are the defaults. `maxConcurrentPerDevice` counts open transfers and
`maxChannelsPerDevice` counts open channels; the two are separate, so open
channels never block transfers. `retiring` lists transport versions the
server will stop serving, each with its end date
(`{"version":2,"until":"2027-06-30"}`), so you can warn users in time.

### Services

```json
{"revision":"s-1187",
 "services":[{
   "service":"com.example.video","title":"Video notes",
   "description":"Summarises a video you upload.","versions":[1],
   "operations":[
     {"name":"summarise","schemaRevision":1,"schemaRevisions":[1],
      "scopes":["com.example.video.use"],"granted":true,
      "persona":true,"mutating":false,"reasons":[],
      "io":{"input":{"shape":"stream","content":"bytes",
                     "mediaTypes":["video/mp4"],"maxBytes":1073741824},
            "output":{"shape":"bounded","content":"messages",
                      "mediaTypes":["application/json"],"maxBytes":65536},
            "flow":"after_input","lifetime":"transfer",
            "limits":{"maxDurationMs":600000,"idleTimeoutMs":30000}},
      "retention":"none",
      "schemas":{"args":{},"result":{}},
      "mustUnderstand":[]}]}]}
```

What each operation field tells you:

| Field | Meaning |
|---|---|
| `name` | The operation name you pass to `toastOpBegin`. |
| `schemaRevision`, `schemaRevisions` | The newest revision, and every revision the server serves, of this operation's `args`, messages and `result`. |
| `scopes`, `granted` | The permissions it needs, and whether this device holds them. Discovery only describes; the server checks again when you call. |
| `persona` | When true, `personaId` is required. |
| `mutating` | When true, it changes something, and `operationId` is required (section 9). |
| `reasons` | The `reason` values a `conflict` error from this operation can carry. |
| `io` | The input and output sides (section 1), the media types each accepts, their size caps (`maxBytes`), the flow, the lifetime and the operation's own limits. A `messages` side may also give `maxMessageBytes`. |
| `retention` | What the server keeps: `none`, `temporary` (with `retentionMs`), or `core` (a core feature keeps it under its own rules). Show this to users wherever their data leaves the machine. |
| `schemas` | Optional JSON Schema documents for `args`, messages and `result`. Use them or ignore them. |
| `extensions` | Optional metadata for particular kinds of client, keyed by a namespaced name. The SDK passes it through untouched. Ignore entries you do not know. |
| `mustUnderstand` | Feature names you must implement before using this operation (below). |

**Spelling.** Discovery keys are camelCase, like every key the SDK hands
you. Plugin data inside it (`schemas`, `extensions`) is passed through as
the service wrote it.

**Unknown things.** Ignore fields you do not know. If an operation (or the
transport, in capabilities) lists a name in `mustUnderstand` that you do
not implement, treat that operation (or the whole transport) as
unavailable. An unknown value in `shape`, `content`, `flow`, `lifetime` or
`retention` also makes that operation unavailable.

**Names.** First-party services use one lowercase word (`dreaming`,
`server`). Every other service uses a reverse-DNS name of at least three
labels (`com.example.video`). A scope is `<service>.<name>`.

**Keeping it fresh.** Both answers carry a `revision` that changes whenever
anything in them changes. The SDK reads discovery itself when you begin an
operation, keeps it for the session, and reads it again after a session
change or after any of these refusals: `unsupported_transport`,
`unsupported_feature`, `unsupported_schema`, `unsupported_media_type`,
`service_unavailable`, `insufficient_scope`. A `{"op":"services"}` or
`{"op":"capabilities"}` call always asks the server again and refreshes
what the SDK holds.

**Being told about changes.** The built-in `server` service is always
there, needs no scope and no persona, and has one operation, `subscribe`:
an event feed (section 8) whose messages are

```json
{"type":"capabilitiesChanged","revision":"..."}
{"type":"servicesChanged","revision":"..."}
```

A message proves nothing by itself; when one arrives, call the matching
discovery request again. Long-running applications keep this feed open. It
counts as one of your channels.

**Permissions for a service.** A service's scopes are requested at sign-in
with `authorizeScoped` (see [the account area](ACCOUNT.md#signing-in)) and
only after the user has opted in. A scope may depend on others (the server
enforces that); requesting new scopes renews the device's sign-in.

## 3. Beginning an operation

```c
int32_t toastOpBegin(uint64_t account, const uint8_t *meta, size_t metaSize,
                     uint64_t *op);
```

`meta` is UTF-8 JSON, at most 64 KiB:

```json
{"service":"com.example.video","operation":"summarise",
 "personaId":"3f2c9a7e-1b4d-4e8a-9c21-6d5f0b7e8a14",
 "operationId":null,
 "args":{"language":"en"},
 "input":{"mediaType":"video/mp4","length":48211337},
 "options":{}}
```

| Key | Rule |
|---|---|
| `service`, `operation` | Required. Which operation to run. |
| `personaId` | A persona UUID when the operation says `persona: true`; otherwise leave it out or `null`. |
| `operationId` | A fresh UUID you choose when the operation says `mutating: true`; otherwise leave it out or `null` (section 9). |
| `args` | The operation's parameters, at most 16 KiB, in the shape its schema revision defines. Passed to the service untouched. |
| `input` | Only when the input side is not `none`: `mediaType` (one the operation lists) and, when you know it, `length` in bytes. A `length` above the operation's `maxBytes` is refused before any data moves. Leave `input` out when the input is `none`. |
| `options` | Service-defined; passed untouched. |
| `version`, `schemaRevision` | Optional. Default: the newest the server offers. Set them to pin the shape your code was written for. |
| `mustUnderstand` | Optional list of request features the server must implement, or refuse. |

The SDK sets `transport` itself. Keys you send must be camelCase; `args`
and `options` are the service's own data and are never translated.

`toastOpBegin` returns at once with an operation handle. Discovery,
connecting and any refusal all arrive later, through the final status
(section 6). It returns an error code only for problems it can see
straight away:

| Code | Meaning |
|---|---|
| `TOAST_MISUSE` | `meta` is not valid JSON, is over 64 KiB, or `service` or `operation` is missing or malformed. |
| `TOAST_LOGIN_REQUIRED` | The account is not signed in. |

## 4. Writing input

```c
int32_t toastOpWrite(uint64_t op, const uint8_t *data, size_t dataSize,
                     uint32_t flags, uint32_t waitMs, size_t *accepted);
int32_t toastOpFinishInput(uint64_t op);
```

Only for operations whose input side is not `none`. With input `none`, the
SDK ends the input for you.

- **Bytes** (flags `0`): the SDK may accept part of `data`; `*accepted`
  says how much. Write the rest on the next call. The pieces you write
  mean nothing on their own; only the order of the bytes matters.
- **Messages** (flags `TOAST_OP_WRITE_MESSAGE`): one call is one whole
  message, accepted entirely or not at all.
- `TOAST_WAIT`: the SDK's input buffer stayed full for `waitMs`. Nothing
  was accepted; try again.
- `TOAST_END`: the input has already ended, or the operation is over. Read
  its status.
- `TOAST_MISUSE`: you wrote more than a declared `length`, a message over
  the SDK's 128 MiB cap, or a second thread is already writing.

Writing bytes to a `messages` side, or a message to a `bytes` side, ends the
operation with status `error`, `protocol`.

When your input is complete, call `toastOpFinishInput`. If you declared a
`length` and wrote less, it returns `TOAST_MISUSE` and the input stays open.
`TOAST_END` means the input had already ended or the operation is over.
For an `after_input` operation, output starts only after this.

## 5. Reading output

```c
int32_t toastOpRead(uint64_t op, uint32_t waitMs, uint64_t *piece,
                    uint32_t *kind);
```

Each call returns the next **piece** of output and its kind. A piece is a
result handle: copy it out with `toastCopy` (capacity 0 first to ask for
the size), then release it with `toastRelease`.

| Kind | Constant | Content |
|---|---|---|
| 1 | `TOAST_OP_PIECE_META` | Output metadata, JSON: `{"output":{"mediaType":"...","length":N}}` (`length` may be `null`). At most once, before the output. |
| 2 | `TOAST_OP_PIECE_BYTES` | The next part of a `bytes` output. The output is exactly these parts joined in order. |
| 3 | `TOAST_OP_PIECE_MESSAGE` | One whole message, exactly as the service sent it. |
| 4 | `TOAST_OP_PIECE_PROGRESS` | Advisory progress, JSON: `{"done":N,"total":N,"stage":"..."}` (`total` may be `null`). It proves nothing; it is for showing the user. |

A kind you do not know: release the piece and keep reading. New kinds may
be added.

- `TOAST_WAIT`: nothing arrived within `waitMs`. Call again.
- `TOAST_END`: no more output will come, and you have read every piece.
  This happens both when the output finished normally and when the
  operation ended early. Now read the final status.

Read promptly. The SDK holds at most 4 MiB of unread output; while that
buffer is full, the server is slowed down, not dropped.

## 6. The final status

```c
int32_t toastOpStatus(uint64_t op, uint32_t waitMs, uint64_t *status);
```

Returns `TOAST_WAIT` until the operation has ended, then a result handle
holding the final status JSON. Copy it out and release it. You may ask
again; you get the same status.

```json
{"status":"ok","result":{"summary":"..."}}
{"status":"error","error":"insufficient_scope","httpStatus":403}
{"status":"error","error":"conflict","reason":"revision_conflict"}
{"status":"error","error":"slow_down","httpStatus":429,"retryAfterMs":2000}
{"status":"cancelled"}
{"status":"uncertain","local":true}
```

| Status | Meaning |
|---|---|
| `ok` | Success. `result` (optional, at most 64 KiB) is the service's answer, in its own spelling. |
| `error` | Refused or failed; see `error`. |
| `cancelled` | You cancelled it (section 7). |
| `uncertain` | The connection ended without a final answer, after the request may have reached the server. The SDK never retries and never reports `ok` without the server saying so. Read the service's own state to find out what happened (section 9). |

Treat an unknown `status` value as `error`.

`"local":true` marks a status the SDK decided itself, without a final
answer from the server.

`httpStatus` is present when the server refused the request before it
started. Nothing ran. Other fields may come with it, such as `reason`,
`retryAfterMs` or `names`.

**Errors** (new codes may be added; treat an unknown one as a general
failure):

| `error` | When | Meaning |
|---|---|---|
| `invalid_request` | refused (400) | `meta` or `args` broke the operation's rules. |
| `unsupported_transport` | refused (400) | The server does not serve this SDK's transport version. |
| `unsupported_feature` | refused (400) | A `mustUnderstand` name the server does not implement. `names` lists them. |
| `unsupported_version` | refused (400) | The service version is not served. |
| `unsupported_schema` | refused (400) | The `schemaRevision` is not served. |
| `unsupported_media_type` | refused (400) | The `mediaType` is not one the operation lists. |
| `invalid_token` | refused (401) | The sign-in is no longer valid. Sign in again. |
| `insufficient_scope` | refused (403) | This device lacks a scope the operation needs. |
| `service_unavailable` | refused (404) | No such service or operation here, or it is switched off. |
| `persona_not_found` | refused (404) | The persona does not exist or is not this account's. |
| `conflict` | refused (409) or after start | The service refused this request. `reason` says why; the operation's `reasons` lists the possible values. |
| `in_progress` | refused (409) | The same `operationId` is still running (section 9). |
| `too_large` | refused (413) or after start | More data than the operation allows. |
| `slow_down` | refused (429) | Too many requests. Wait `retryAfterMs` when given. |
| `busy` | refused (503) | The server is at capacity. Try again later. |
| `temporarily_unavailable` | refused or after start | The server or service failed. No detail is given. |
| `duration_exceeded` | after start | The operation ran past its time limit. |
| `idle_timeout` | after start | One side stopped sending for too long. |
| `session_changed` | after start, or local | The sign-in changed (sign-out, token change, revoked), which ends that session's operations. |
| `protocol` | after start, or local | The data broke the rules: the wrong content kind written, a size that did not match, a malformed reply. |
| `unreachable` | local | The server could not be reached. |

## 7. Cancelling and releasing

```c
int32_t toastOpCancel(uint64_t op);
int32_t toastRelease(uint64_t handle);
```

`toastOpCancel` works from any thread, in any state; repeating it is
harmless. The final status becomes `cancelled`. If cancelling races with
the end, you get whichever came first.

Release every handle exactly once with `toastRelease`: the operation itself,
every piece and every status. Releasing an operation that is still open
cancels it first. Releasing the operation does not release pieces you
already took; release each of those on its own.

## 8. Channels and events

An operation with lifetime `channel` stays open with no fixed end, up to the
server's `maxChannelMs`. The client always opens it; the server never
connects to you.

An **event feed** is a channel with input `none` and output
`stream messages`. Read it like any output: each message is one event, and
`TOAST_WAIT` simply means nothing happened yet. Events are **hints**: they
say something changed, not what it is now. When one arrives, read the
current state again with an ordinary call. Hints may be merged when
several arrive close together, so never count them.

When a feed ends (`TOAST_END`, then the status), open a new one with a short
delay that grows on repeated failures, and wait `retryAfterMs` when the
status gives it. Events sent while you were not connected are **not**
replayed, so after reopening, read the state you care about once.

A `concurrent` channel carries messages both ways at once: write with
`toastOpWrite` and read with `toastOpRead` at the same time (one reader and
one writer). What the messages mean is the service's own format.

The SDK keeps an idle channel alive by itself. You do not send anything to
keep it open.

## 9. Operations that change things

An operation with `mutating: true` needs an `operationId`, a fresh UUID you
create for each new action.

- Sending the **same** `operationId` with the **same** `meta` again returns
  the original final status without running the action twice. The output
  is not sent again.
- While the first attempt is still running, a repeat is refused with
  `in_progress`.
- The same `operationId` with **different** `meta` is refused with
  `conflict`, reason `operation_id_reused`.

The server remembers an `operationId` for a limited time only (up to a day,
and not across a server restart). After that, the same request runs again
as a new one.

After an `uncertain` status you do not know whether the action happened.
Read the service's state through its own status operation, then decide.
Repeating soon with the same `operationId` and the same `meta` is also
safe while the server still remembers it. Nothing is retried for you.

## 10. Limits, timeouts and memory

The server enforces its administrator's limits and each operation's own:
bytes per side, duration, idle time, open transfers and channels per device.
A limit reached after the operation started ends it with `too_large`,
`duration_exceeded` or `idle_timeout`.

While a service is working with nothing to send (a long analysis, a quiet
feed), the connection is kept alive automatically, so slow work is not
mistaken for a dead connection.

The SDK also protects your process, whatever the server advertises:

- One bounded value (a whole message, or a bounded output) is capped at
  128 MiB in memory. Lower that cap with `maxValueBytes` when you open the
  account (see [the account area](ACCOUNT.md#opening)); you cannot raise it.
  A value over the cap ends the operation with `protocol`.
- Unread output and unsent input are each held in a fixed 4 MiB buffer.
  Streams are never held whole, so streams have no size cap in the SDK.

## 11. Threads and event loops

Every function is thread-safe. Each operation allows one reader and one
writer at a time; a second one at the same time gets `TOAST_MISUSE`.
`toastOpCancel` and `toastRelease` may be called from any thread at any time.

No callbacks cross into your code. A call waits only within its own
`waitMs` (at most 60000; loop for longer), then returns `TOAST_WAIT`.

Two ways to use this:

- **A worker thread** per operation (or per direction) calls with a
  generous `waitMs` and blocks there. Good for C, C++, C#, Java.
- **A single-threaded event loop** (Node.js, a UI thread) never blocks: call
  with `waitMs` 0 from a timer or idle callback, and on `TOAST_WAIT` try
  again on the next tick. Or move the blocking calls to a worker thread and
  send the results back.

```c
/* Event loop: run from a timer every few milliseconds. */
void pump(uint64_t op) {
    uint64_t piece; uint32_t kind;
    for (;;) {
        int32_t rc = toastOpRead(op, 0, &piece, &kind);
        if (rc == TOAST_WAIT) return;            /* nothing yet; come back */
        if (rc == TOAST_END) { finish(op); return; }
        if (rc != TOAST_OK) { fail(op, rc); return; }
        handle_piece(piece, kind);               /* copy out, then release */
        toastRelease(piece);
    }
}
```

## 12. Worked examples

Error handling is shortened. `copy_json` stands for copying a result
handle out with `toastCopy` (ask for the size with capacity 0, then copy).

### An ordinary call

```c
const char *meta =
    "{\"service\":\"com.example.notes\",\"operation\":\"status\","
    "\"personaId\":\"3f2c9a7e-1b4d-4e8a-9c21-6d5f0b7e8a14\",\"args\":{}}";
uint64_t op;
if (toastOpBegin(account, (const uint8_t *)meta, strlen(meta), &op) != TOAST_OK)
    return;
uint64_t piece; uint32_t kind; int32_t rc;
while ((rc = toastOpRead(op, 30000, &piece, &kind)) != TOAST_END) {
    if (rc == TOAST_WAIT) continue;
    if (rc != TOAST_OK) break;
    if (kind == TOAST_OP_PIECE_MESSAGE) show(copy_json(piece));
    toastRelease(piece);
}
uint64_t status;
while (toastOpStatus(op, 30000, &status) == TOAST_WAIT) {}
check(copy_json(status));   /* {"status":"ok",...} or an error */
toastRelease(status);
toastRelease(op);
```

### Uploading a stream of bytes

```c
/* meta has "input":{"mediaType":"video/mp4","length":file_size} */
toastOpBegin(account, meta, meta_size, &op);
while (have_more_data()) {
    const uint8_t *chunk = next_chunk(&chunk_size);
    size_t offset = 0;
    while (offset < chunk_size) {
        size_t accepted = 0;
        int32_t rc = toastOpWrite(op, chunk + offset, chunk_size - offset,
                                  0, 30000, &accepted);
        if (rc == TOAST_WAIT) continue;
        if (rc != TOAST_OK) goto done;   /* TOAST_END: read the status */
        offset += accepted;
    }
}
toastOpFinishInput(op);
/* then read the output and the status as above */
```

### Downloading

Begin with input `none`, then read pieces of kind `TOAST_OP_PIECE_BYTES`
and append each to your file in order. If a `TOAST_OP_PIECE_META` arrives
with a `length`, you can show progress against it. Only a final status of
`ok` means the file is complete.

### Following an event feed

Begin `{"service":"server","operation":"subscribe","args":{}}`, then read
messages (kind 3) for as long as you want updates. On each
`servicesChanged`, call `{"op":"services"}` again. When the feed ends, read
its status, wait a little and begin a new one.
