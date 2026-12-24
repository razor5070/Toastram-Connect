/* ToastRAM Connect: the relay area, the inference relay the account server
 * publishes (docs/RELAY.md).
 *
 * No address, file or credential is handled by the caller: the SDK reads
 * the published entry, pins its CA and exchanges the account token for
 * short relay tokens. Inference only: requests never carry a "toastram"
 * memory block; memory stays in the account area.
 *
 * Handles share the one table (toast.h): copy results with toastCopy and
 * release every handle with toastRelease (releasing a stream closes its
 * connection). Error detail: toastLastError on the relay handle. Call
 * results are camelCase; chat requests and stream events are provider
 * format and pass through untouched.
 */
#ifndef TOAST_RELAY_H
#define TOAST_RELAY_H

#include "toast.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Find the account's published inference relay (the account must be signed
 * in with the "inference" scope). TOAST_NOT_FOUND: none published or no
 * scope. Blocking. */
int32_t toastRelayOpen(uint64_t account, uint64_t *relay);

/* {"op":"endpoint"} | {"op":"models"} | {"op":"model","model":name}.
 * Blocking; run on a worker. */
int32_t toastRelayCall(uint64_t relay, const uint8_t *request,
                       size_t requestSize, uint64_t *result);

/* Start a streamed chat with a core request. Returns at once. */
int32_t toastRelayChat(uint64_t relay, const uint8_t *request,
                       size_t requestSize, uint64_t *stream);

/* Wait at most waitMs (0..60000) for the next event: TOAST_OK and an event
 * handle, TOAST_WAIT, or TOAST_END. One reader per stream. */
int32_t toastRelayNext(uint64_t stream, uint32_t waitMs, uint64_t *event);

/* Any thread. Closes the connection; the next event is
 * {"type":"done","finish":"cancelled"}. Repeating it is harmless. */
int32_t toastRelayCancel(uint64_t stream);

#ifdef __cplusplus
}
#endif

#endif /* TOAST_RELAY_H */
