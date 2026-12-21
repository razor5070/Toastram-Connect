/* ToastRAM Connect: contract V2 operations.
 *
 * ToastRAM docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md, section 9.2. One
 * operation of any server service: bounded or streamed input and output,
 * bytes or messages, over a POST or a WebSocket (the SDK picks the binding
 * from the server's discovery answer).
 *
 * Polling only: no callbacks cross this boundary, and a call blocks only
 * within its own waitMs (at most 60000; loop for longer). Single-thread
 * event loops call with waitMs 0 or from a worker.
 *
 * Handles: toastOpBegin returns an operation handle. Every piece from
 * toastOpRead and every status from toastOpStatus is a result handle: copy
 * it out with toastCopy (capacity 0 asks for the size), then release it.
 * Release every handle exactly once with toastRelease. Releasing an open
 * operation cancels it. Account handles come from toast_account_v2_open and
 * share the same table; toastCopy and toastRelease work on all of them.
 *
 * Thread safety: every function is thread-safe. One reader and one writer
 * per operation at a time (a second concurrent one gets 3); toastOpCancel
 * and toastRelease may be called from any thread at any time.
 *
 * Discovery: toast_account_v2_call with {"op":"capabilities"} (GET
 * /capabilities) or {"op":"services"} (POST /services), answered in
 * camelCase. Operations read discovery themselves; these are for showing
 * what exists.
 *
 * Names are provisional until the SDK reset's rename table (contract
 * section 12, step 3); signatures and values are not.
 *
 * Values are append-only (section 9.7). Expect ones you do not know: an
 * unknown return code is a general failure, an unknown piece kind is a
 * piece to release and skip, an unknown status string is a general error.
 */
#ifndef TOAST_OP_H
#define TOAST_OP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes beyond the account ABI's (0 ok, 3 protocol or misuse, ...). */
#define TOAST_OP_WAIT 18 /* nothing within waitMs; call again           */
#define TOAST_OP_END 19  /* this direction has already ended            */

/* toastOpWrite flags. Other bits are ignored. */
#define TOAST_OP_WRITE_MESSAGE 1u /* the data is one whole message      */

/* toastOpRead kinds. */
#define TOAST_OP_PIECE_META 1u     /* output metadata, JSON              */
#define TOAST_OP_PIECE_BYTES 2u    /* part of a bytes output             */
#define TOAST_OP_PIECE_MESSAGE 3u  /* one whole message                  */
#define TOAST_OP_PIECE_PROGRESS 4u /* advisory progress, JSON            */

/* Begin an operation. meta: UTF-8 JSON, at most 64 KiB, the request META
 * in camelCase plus the routing keys:
 *   {"service":"loopback","operation":"echo",
 *    "personaId":null,"operationId":null,"args":{},
 *    "input":{"mediaType":"application/octet-stream","length":12345},
 *    "options":{}}
 * "version" and "schemaRevision" default to the newest the server offers;
 * "transport" is set by the SDK. Returns at once: discovery, connecting and
 * refusals all arrive through toastOpStatus. 9: sign in first. */
int32_t toastOpBegin(uint64_t account, const uint8_t *meta, size_t metaSize,
                     uint64_t *op);

/* Write input. Bytes may be accepted in part (*accepted says how many); a
 * message (flag TOAST_OP_WRITE_MESSAGE) is accepted whole or not at all.
 * TOAST_OP_WAIT: the buffer stayed full for waitMs. TOAST_OP_END: the input
 * has ended or the operation is over (read its status). 3: more than a
 * declared length, a message over the SDK's 128 MiB cap, or a second
 * concurrent writer. Writing bytes to a message side (or the reverse) ends
 * the operation with status error "protocol". */
int32_t toastOpWrite(uint64_t op, const uint8_t *data, size_t dataSize,
                     uint32_t flags, uint32_t waitMs, size_t *accepted);

/* End the input. 3: a declared length was not written in full. */
int32_t toastOpFinishInput(uint64_t op);

/* The next output piece and its kind. TOAST_OP_END once the output has
 * ended and every piece was read; then read the status. */
int32_t toastOpRead(uint64_t op, uint32_t waitMs, uint64_t *piece,
                    uint32_t *kind);

/* The terminal status JSON, or TOAST_OP_WAIT until it is known:
 *   {"status":"ok","result":{...}}
 *   {"status":"error","error":"too_large","httpStatus":413}
 *   {"status":"error","error":"conflict","reason":"revision_conflict"}
 *   {"status":"cancelled"}
 *   {"status":"uncertain","local":true}
 * "uncertain": the connection ended without a STATUS after the request may
 * have reached the server; nothing is retried. Read state to reconcile.
 * "local":true marks a status the SDK decided itself (not reachable,
 * session ended, protocol violation, operation not offered). */
int32_t toastOpStatus(uint64_t op, uint32_t waitMs, uint64_t *status);

/* Cancel, from any thread, at any time. Repeating it is harmless. */
int32_t toastOpCancel(uint64_t op);

/* Copy a result handle's bytes; capacity 0 asks for the size. */
int32_t toastCopy(uint64_t result, uint8_t *destination, size_t capacity,
                  size_t *size);

/* Release any handle, exactly once. */
int32_t toastRelease(uint64_t handle);

#ifdef __cplusplus
}
#endif

#endif /* TOAST_OP_H */
