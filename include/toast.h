/* ToastRAM Connect: functions shared by every area of the SDK.
 *
 * ToastRAM docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md, sections 9.2 and 9.4.
 * Every handle (account, relay, operation, result) lives in one table:
 * copy any result handle out with toastCopy and release every handle,
 * exactly once, with toastRelease.
 *
 * Names are provisional until the SDK reset's rename table (contract
 * section 12, step 3).
 */
#ifndef TOAST_H
#define TOAST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* This build: a result handle with
 *   {"version":"0.1.0","schemaId":"fs-...","transports":[2]}
 * schemaId identifies this build's exact public C API; the matching
 * machine-readable function schema (schema/function-schema.json) ships
 * with every package. Never fails except with a null out pointer (3). */
int32_t toastVersion(uint64_t *result);

/* Copy a result handle's bytes; capacity 0 asks for the size. */
int32_t toastCopy(uint64_t result, uint8_t *destination, size_t capacity,
                  size_t *size);

/* Release any handle, exactly once. Releasing an open operation or stream
 * cancels it. */
int32_t toastRelease(uint64_t handle);

#ifdef __cplusplus
}
#endif

#endif /* TOAST_H */
