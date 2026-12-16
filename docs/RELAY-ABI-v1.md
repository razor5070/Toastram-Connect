# Relay ABI v1

Chat with the models a ToastRAM server offers, through the inference relay
its account server publishes. Contract: ToastRAM
`docs/TOASTRAM_RELAY_CONTRACT.md` (decisions 10, 11 and 13).

Include `toast_relay_v1.h`, or `toastlink.hpp` for the C++ wrappers in
`toastlink::relay`. Link the same DLL as the account ABI.

## What the host does not do

* No address, connection file or credential. The account must be signed in
  (account ABI v2) with the `inference` scope. Ask for it with
  `authorize_scoped`; existing devices approve it once in the browser.
* No context size, sampling defaults or model list of its own. The server
  reports each model's `context_window`, capabilities and `reasoning_modes`.
  Fit prompts to `context_window`; a prompt that does not fit is refused with
  `context_too_long`, never trimmed.
* No memory. The relay is inference only: a request with a `toastram` block
  is refused (3) before anything is sent. Recall, memory saves (ordinary,
  private and 18+) and chat marks stay on the account ABI. A turn is:
  account `prepare`, then relay `chat`, then account saves if any.

## How it connects

1. `toast_relay_v1_open` reads `GET /v1/auth/endpoints` on the account
   server and takes the `inference` entry: its canonical https origin, and
   its CA certificate with the SHA-256 the SDK checks. With a CA, only that
   CA is trusted for the relay; without one, the system roots are.
2. Before each request the SDK makes sure it holds a relay token with at
   least a minute left, from `POST /v1/auth/endpoints/token`. Tokens last
   about ten minutes, carry only the `inference` scope and work only for that
   relay. A 401 from the relay drops the token; a call is retried once with
   a new one.
3. Signing out, or removing the device, stops new tokens; the last one runs
   out within minutes.

## Calls

Handles share the account ABI's table. Copy every result with
`toast_account_v2_copy` and release every handle with
`toast_account_v2_release`. `toast_account_v2_last_error` on a relay handle
gives the last failure's detail. Codes are the account ABI's codes plus:

| Code | Name | Meaning |
|---|---|---|
| 18 | `TOAST_RELAY_WAIT` | `next`: nothing arrived within the wait |
| 19 | `TOAST_RELAY_END` | `next`: the terminal event was already returned |

| Function | Notes |
|---|---|
| `toast_relay_v1_open(account, &relay)` | Blocking. 9: not signed in. 12: no relay published, or no `inference` scope. 3: the published entry is invalid (bad origin, or the CA does not match its digest). |
| `toast_relay_v1_call(relay, json, size, &result)` | Blocking. `{"op":"endpoint"}` gives `service`, `origin`, `ca_sha256`. `{"op":"models"}` gives `{"models":[...]}`, only the models the admin offers to Desktop. `{"op":"model","model":name}` gives one entry; 12 when it is not offered. 4: the relay could not be reached, including a certificate that does not match the published CA. |
| `toast_relay_v1_chat(relay, json, size, &stream)` | Returns at once. The core request: `model`, `messages` (content blocks), optional `tools`, `output`, `reasoning`. `stream` may be left out or `true`. |
| `toast_relay_v1_next(stream, wait_ms, &event)` | Waits at most `wait_ms` (0–60000). One reader per stream. |
| `toast_relay_v1_cancel(stream)` | Any thread. Closes the connection at once; the next event is `{"type":"done","finish":"cancelled"}`. Repeating it is harmless. |

Releasing a stream that is still running closes its connection too.

## Events

The relay's NDJSON core events, unchanged: `start` (`request_id`, `model`,
`context_window`, `toastram.route`), `reasoning`, `content`, `tool_call`
(complete, with `arguments` as an object), `done` (`finish`: `stop`,
`length`, `tool_calls`, `filtered` or `cancelled`; `usage` and `timing` when
reported) and `error`. Exactly one `done` or `error` ends a stream; after it
`next` returns 19.

A refusal before any output (for example `context_too_long`, `busy`,
`model_not_found`) is one `error` event with the server's error body and an
added `http_status`. Failures the SDK sees itself are `error` events too:

| Code | When |
|---|---|
| `relay_unavailable` | The relay could not be reached, or the connection dropped before the stream finished. `retryable: true`. |
| `relay_error` | The relay sent something unreadable or too large. |

## Limits

Requests up to 64 MiB; one event up to 4 MiB; one reply up to 256 MiB;
`models` and `model` replies up to 2 MiB with a 20-second limit. Streams have
no overall time limit; cancel them instead.
