#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define TOAST_ACCOUNT_RESYNC_REQUIRED 16
#define TOAST_ACCOUNT_STALE_SESSION 17
/* Windows account ABI v2. Inputs are bounded UTF-8 JSON, never NUL-terminated.
   All non-null pointers must denote valid caller-owned storage of the given size.
   On success release every returned ID exactly once. A null destination with
   capacity zero queries the result byte length. Calls may block on HTTPS. */
int32_t toast_account_v2_open(const uint8_t*, size_t, uint64_t* client);
int32_t toast_account_v2_call(uint64_t client,const uint8_t*,size_t,uint64_t* result);
int32_t toast_account_v2_copy(uint64_t result,uint8_t* destination,size_t capacity,size_t* size);
/* Offline deletion for exactly this origin and trust selection. No server revocation. */
int32_t toast_account_v2_forget_local(const uint8_t* options, size_t size);
/* Finite SSE wait, run on a separate worker. Result is {"cursor":N|null};
   cursor is an invalidation hint, not an acknowledged change cursor.
   Existing account calls may run while waiting. No automatic retries. */
int32_t toast_account_v2_conversation_events(uint64_t client, uint64_t after, uint64_t* result);
/* After a non-zero return: detail of the failed call on this client, from
   the same thread, as {"code":N,"http_status":S|null,"error":"..."|null};
   null after a success. Copy and release the result as usual. */
int32_t toast_account_v2_last_error(uint64_t client, uint64_t* result);
int32_t toast_account_v2_release(uint64_t handle);
#ifdef __cplusplus
}
#endif
