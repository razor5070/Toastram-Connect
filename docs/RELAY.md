# The relay area

Chat with the models a ToastRAM server offers, through the inference relay
its account server publishes. Contract: ToastRAM
`docs/TOASTRAM_RELAY_CONTRACT.md` (decisions 10, 11 and 13).

Include `toast_relay.h` (or `toastram.h`), or `toastram.hpp` for the C++
wrappers in `toast::relay`. Link the same library as the account area,
`toastram_connect`.

## What the host does not do

* No address, connection file or credential. The account must be signed in
  ([the account area](ACCOUNT.md)) with the `inference` scope. Ask for it with
  `authorizeScoped`; existing devices approve it once in the browser.
* No context size, sampling defaults or model list of its own. The server
  reports each model's `contextWindow`, capabilities and `reasoningModes`.
  Fit prompts to `contextWindow`; a prompt that does not fit is refused with
  `context_too_long`, never trimmed.
* No memory. The relay is inference only: a request with a `toastram` block
  is refused (`TOAST_MISUSE`) before anything is sent. Recall, memory saves
  (ordinary, private and 18+) and chat marks stay in the account area. A turn
  is: account `prepareChat`, then relay chat, then account saves if any.

## How it connects

1. `toastRelayOpen` reads `GET /v1/auth/endpoints` on the account server and
   takes the `inference` entry: its canonical https origin, and its CA
   certificate with the SHA-256 the SDK checks. With a CA, only that CA is
   trusted for the relay; without one, the system roots are.
2. Before each request the SDK makes sure it holds a relay token with at
   least a minute left, from `POST /v1/auth/endpoints/token`. Tokens last
   about ten minutes, carry only the `inference` scope and work only for that
   relay. A 401 from the relay drops the token; a call is retried once with a
   new one.
3. Signing out, or removing the device, stops new tokens; the last one runs
   out within minutes.

## Calls

Handles share the one table. Copy every result with `toastCopy` and release
every handle with `toastRelease`. `toastLastError` on a relay handle gives
the last failure's detail. Return codes are the ones in `toast.h`.

| Function | Notes |
|---|---|
| `toastRelayOpen(account, &relay)` | Blocking. `TOAST_LOGIN_REQUIRED`: not signed in. `TOAST_NOT_FOUND`: no relay published, or no `inference` scope. `TOAST_MISUSE`: the published entry is invalid (bad origin, or the CA does not match its digest). |
| `toastRelayCall(relay, json, size, &result)` | Blocking. `{"op":"endpoint"}` gives `service`, `origin`, `caSha256`. `{"op":"models"}` gives `{"models":[...]}`, only the models the admin offers to Desktop. `{"op":"model","model":name}` gives one entry; `TOAST_NOT_FOUND` when it is not offered. `TOAST_TRANSPORT`: the relay could not be reached, including a certificate that does not match the published CA. Results are camelCase. |
| `toastRelayChat(relay, json, size, &stream)` | Returns at once. The core request, in the provider format and passed untouched: `model`, `messages` (content blocks), optional `tools`, `output`, `reasoning`. `stream` may be left out or `true`. |
| `toastRelayNext(stream, waitMs, &event)` | Waits at most `waitMs` (0–60000): `TOAST_OK` with an event, `TOAST_WAIT`, or `TOAST_END`. One reader per stream. |
| `toastRelayCancel(stream)` | Any thread. Closes the connection at once; the next event is `{"type":"done","finish":"cancelled"}`. Repeating it is harmless. |

Releasing a stream that is still running closes its connection too.

## Events

The relay's NDJSON core events, unchanged (provider format, not translated):
`start` (`request_id`, `model`, `context_window`, `toastram.route`),
`reasoning`, `content`, `tool_call` (complete, with `arguments` as an
object), `done` (`finish`: `stop`, `length`, `tool_calls`, `filtered` or
`cancelled`; `usage` and `timing` when reported) and `error`. Exactly one
`done` or `error` ends a stream; after it `toastRelayNext` returns
`TOAST_END`.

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
