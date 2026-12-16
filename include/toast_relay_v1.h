#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Relay ABI v1 (docs/RELAY-ABI-v1.md): the inference relay the account
   server publishes. No address, file or credential is handled by the caller:
   the SDK reads the published entry, pins its CA and exchanges the account
   token for short relay tokens. Inference only: requests never carry a
   "toastram" memory block; memory stays on the account ABI.
   Handles share the account ABI's table: copy results with
   toast_account_v2_copy and release every handle with
   toast_account_v2_release (releasing a stream closes its connection).
   Error detail: toast_account_v2_last_error on the relay handle. */
#define TOAST_RELAY_WAIT 18 /* next: nothing arrived within the wait */
#define TOAST_RELAY_END 19  /* next: the terminal event was already returned */
/* Find the account's published inference relay (account must be signed in
   with the "inference" scope). 12: none published or no scope. Blocking. */
int32_t toast_relay_v1_open(uint64_t account, uint64_t* relay);
/* {"op":"endpoint"} | {"op":"models"} | {"op":"model","model":name}.
   Blocking; run on a worker. */
int32_t toast_relay_v1_call(uint64_t relay, const uint8_t* request, size_t size, uint64_t* result);
/* Start a streamed chat with a core request. Returns at once. */
int32_t toast_relay_v1_chat(uint64_t relay, const uint8_t* request, size_t size, uint64_t* stream);
/* Wait at most wait_ms (0..60000) for the next event: 0 and an event
   handle, TOAST_RELAY_WAIT, or TOAST_RELAY_END. One reader per stream. */
int32_t toast_relay_v1_next(uint64_t stream, uint32_t wait_ms, uint64_t* event);
/* Any thread. Closes the connection; the next event is
   {"type":"done","finish":"cancelled"}. Repeating it is harmless. */
int32_t toast_relay_v1_cancel(uint64_t stream);
#ifdef __cplusplus
}
#endif
