/* ToastRAM Connect: the account area.
 *
 * Inputs are bounded UTF-8 JSON (camelCase keys, toast.h), never
 * NUL-terminated. All non-null pointers must denote valid caller-owned
 * storage of the given size. Results are result handles: copy them with
 * toastCopy and release every handle exactly once with toastRelease.
 * Calls may block on HTTPS: run them on a worker.
 *
 * Reference: docs/ACCOUNT.md.
 */
#ifndef TOAST_ACCOUNT_H
#define TOAST_ACCOUNT_H

#include "toast.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Open an account client. options:
 *   {"origin":"https://...","caPem":null,"maxValueBytes":null} */
int32_t toastAccountOpen(const uint8_t *options, size_t optionsSize,
                         uint64_t *account);

/* One account call: {"op":"...", ...} (docs/ACCOUNT.md lists every op). */
int32_t toastAccountCall(uint64_t account, const uint8_t *request,
                         size_t requestSize, uint64_t *result);

/* Offline deletion for exactly this origin and trust selection (the same
 * options as toastAccountOpen). No server revocation. */
int32_t toastAccountForgetLocal(const uint8_t *options, size_t optionsSize);

/* Finite conversation-change wait, run on a separate worker. Result is
 * {"cursor":N|null}; cursor is an invalidation hint, not an acknowledged
 * change cursor. Other account calls may run while waiting. No automatic
 * retries. */
int32_t toastConversationEvents(uint64_t account, uint64_t after,
                                uint64_t *result);

/* After a non-zero return: detail of the failed call on this account or
 * relay handle, from the same thread, as
 *   {"code":N,"httpStatus":S|null,"error":"..."|null}
 * null after a success. Copy and release the result as usual. */
int32_t toastLastError(uint64_t handle, uint64_t *result);

#ifdef __cplusplus
}
#endif

#endif /* TOAST_ACCOUNT_H */
