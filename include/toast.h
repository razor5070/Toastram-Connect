/* ToastRAM Connect: functions shared by every area of the SDK, and the one
 * list of return codes.
 *
 * ToastRAM docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md, sections 9.2 and 9.4.
 * Every handle (account, relay, operation, result) lives in one table:
 * copy any result handle out with toastCopy and release every handle,
 * exactly once, with toastRelease.
 *
 * JSON passed to or returned by the SDK uses camelCase keys (section 9.3).
 * Data that belongs to someone else passes through untouched: "args",
 * "options", "result", "extensions", "schemas", "evidence", "messages",
 * conversation "payload", "content" and "call", relay chat requests and
 * their stream events.
 */
#ifndef TOAST_H
#define TOAST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes for every function in every area. Values are append-only
 * and never reused (section 9.7); 1 is unused. Treat a code you do not know
 * as a general failure. */
#define TOAST_OK 0
#define TOAST_ORIGIN 2              /* untrusted or invalid origin or CA     */
#define TOAST_MISUSE 3              /* invalid input, wrong handle, misuse   */
#define TOAST_TRANSPORT 4           /* network or TLS failure                */
#define TOAST_PENDING 5             /* sign-in not approved yet              */
#define TOAST_SLOW_DOWN 6           /* poll more slowly                      */
#define TOAST_DENIED 7
#define TOAST_EXPIRED 8
#define TOAST_LOGIN_REQUIRED 9      /* sign in again                         */
#define TOAST_CONFLICT 10
#define TOAST_NO_ACTIVE_PERSONA 11
#define TOAST_NOT_FOUND 12
#define TOAST_STORAGE 13            /* local storage (vault) failure         */
#define TOAST_INTERNAL 14           /* internal failure (a caught panic)     */
#define TOAST_QUOTA 15
#define TOAST_RESYNC_REQUIRED 16
#define TOAST_STALE_SESSION 17
#define TOAST_WAIT 18               /* nothing within waitMs; call again     */
#define TOAST_END 19                /* this direction has already ended      */
#define TOAST_HTTP_BASE 1000        /* any other refusal: 1000 + HTTP status */

/* This build: a result handle with
 *   {"version":"0.2.0","schemaId":"fs-...","transports":[2]}
 * schemaId identifies this build's exact public C API; the matching
 * machine-readable function schema (schema/function-schema.json) ships
 * with every package. Never fails except with a null out pointer
 * (TOAST_MISUSE). */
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
