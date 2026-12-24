"""Relay ABI v1 through the public C ABI: account-published relay, pinned CA,
relay tokens, streaming and cancellation. Disposable TLS and vault only.

Usage: python tests/relay_tls.py target/release/toastlink_ffi.dll
"""

import ctypes as c
from public_json import public
import hashlib
import http.server
import json
import pathlib
import secrets
import ssl
import sys
import tempfile
import threading
import time
import uuid
from tls_identity import identity, pem, serialization

dll = c.CDLL(str(pathlib.Path(sys.argv[1]).resolve()))
u64, size = c.c_uint64, c.c_size_t
open_client, call, copy, release = (
    dll.toastAccountOpen, dll.toastAccountCall, dll.toastCopy, dll.toastRelease)
relay_open, relay_call, relay_chat, relay_next, relay_cancel = (
    dll.toastRelayOpen, dll.toastRelayCall, dll.toastRelayChat, dll.toastRelayNext,
    dll.toastRelayCancel)
open_client.argtypes = [c.c_char_p, size, c.POINTER(u64)]
call.argtypes = [u64, c.c_char_p, size, c.POINTER(u64)]
copy.argtypes = [u64, c.c_void_p, size, c.POINTER(size)]
release.argtypes = [u64]
relay_open.argtypes = [u64, c.POINTER(u64)]
relay_call.argtypes = [u64, c.c_char_p, size, c.POINTER(u64)]
relay_chat.argtypes = [u64, c.c_char_p, size, c.POINTER(u64)]
relay_next.argtypes = [u64, c.c_uint32, c.POINTER(u64)]
relay_cancel.argtypes = [u64]
WAIT, END = 18, 19  # TOAST_WAIT, TOAST_END


def take(handle):
    length = size()
    assert copy(handle, None, 0, c.byref(length)) == 0
    buf = c.create_string_buffer(length.value)
    assert copy(handle, buf, length.value, c.byref(length)) == 0
    assert release(handle) == 0
    return json.loads(buf.raw)


def account_op(client, op, status=0, **fields):
    raw = json.dumps(dict(op=op, **fields)).encode()
    out = u64(7)
    got = call(client, raw, len(raw), c.byref(out))
    assert got == status, (op, got, status)
    return None if status else take(out.value)


def relay_op(relay, op, status=0, **fields):
    raw = json.dumps(dict(op=op, **fields)).encode()
    out = u64(7)
    got = relay_call(relay, raw, len(raw), c.byref(out))
    assert got == status, (op, got, status)
    return None if status else take(out.value)


def open_relay(client, status=0):
    out = u64(7)
    got = relay_open(client, c.byref(out))
    assert got == status, ("relay open", got, status)
    assert bool(out.value) == (status == 0)
    return out.value


def chat(relay, request, status=0):
    raw = json.dumps(request).encode()
    out = u64(7)
    got = relay_chat(relay, raw, len(raw), c.byref(out))
    assert got == status, ("chat", got, status)
    return out.value


def next_event(stream, wait_ms=5000):
    out = u64(7)
    got = relay_next(stream, wait_ms, c.byref(out))
    if got in (WAIT, END):
        assert out.value == 0
        return got
    assert got == 0, got
    return take(out.value)


def read_all(stream):
    events = []
    while True:
        event = next_event(stream)
        if event == END:
            return events
        assert event != WAIT
        events.append(event)


def uid():
    return str(uuid.uuid4())


device, device_secret = uid(), secrets.token_urlsafe(32)
state = dict(access=secrets.token_urlsafe(32), refresh=secrets.token_urlsafe(32),
             token_ttl=600, tokens_issued=0, relay_401=0, closed=[], relay_bearers=[])
HELLO = {"model": "qwen3:4b", "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")


class Account(Handler):
    def authed(self):
        return self.headers.get("Authorization") == "Bearer " + state["access"]

    def do_GET(self):
        if self.path == "/.well-known/toastram-configuration":
            return self.send(200, dict(
                protocol="toastram.account-device", version=1, issuer=origin,
                verification_uri=origin + "/device", token_endpoint=origin + "/v1/auth/token",
                user_endpoint=origin + "/v1/auth/me",
                device_authorization_endpoint=origin + "/v1/auth/device",
                revocation_endpoint=origin + "/v1/auth/revoke",
                scopes_supported=["profile", "persona", "memory", "inference"],
                grant_types_supported=["refresh_token", "urn:ietf:params:oauth:grant-type:device_code"]))
        if not self.authed():
            return self.send(401, {"error": "invalid_token"})
        if self.path == "/v1/auth/me":
            return self.send(200, dict(account_id=account_id, device_id=device, username="fixture",
                                       scope="profile inference"))
        if self.path == "/v1/auth/endpoints":
            return self.send(200, {"endpoints": state["endpoints"]})
        self.send(404, {"error": "not_found"})

    def do_POST(self):
        data = self.body()
        if self.path == "/v1/auth/device":
            return self.send(200, dict(device_code=device_secret, user_code="ABCD-EFGH",
                                       verification_uri=origin + "/device",
                                       verification_uri_complete=origin + "/device?code=ABCD-EFGH",
                                       expires_in=30, interval=1))
        if self.path == "/v1/auth/token":
            return self.send(200, dict(access_token=state["access"], refresh_token=state["refresh"],
                                       device_id=device, token_type="Bearer", expires_in=900,
                                       scope="profile inference"))
        if not self.authed():
            return self.send(401, {"error": "invalid_token"})
        if self.path == "/v1/auth/endpoints/token":
            assert data == {"origin": relay_origin}, data
            state["tokens_issued"] += 1
            state["relay_token"] = "h.%s.s" % secrets.token_urlsafe(16)
            return self.send(200, dict(token_type="Bearer", access_token=state["relay_token"],
                                       expires_in=state["token_ttl"]))
        self.send(404, {"error": "not_found"})


MODELS = {"models": [{"name": "qwen3:4b", "capabilities": ["completion", "tools"],
                      "context_window": 8192, "reasoning_modes": ["off", "on"], "loaded": True}]}


class Relay(Handler):
    def authed(self):
        bearer = self.headers.get("Authorization", "")
        state["relay_bearers"].append(bearer)
        if state["relay_401"]:
            state["relay_401"] -= 1
            return False
        return bearer == "Bearer " + state.get("relay_token", "-")

    def refuse(self, status, code):
        self.send(status, {"error": {"code": code, "message": code, "retryable": False}})

    def do_GET(self):
        if not self.authed():
            return self.refuse(401, "unauthorized")
        if self.path == "/relay/models":
            return self.send(200, MODELS)
        self.refuse(404, "not_found")

    def do_POST(self):
        data = self.body()
        if not self.authed():
            return self.refuse(401, "unauthorized")
        if self.path == "/relay/model":
            entry = next((m for m in MODELS["models"] if m["name"] == data.get("model")), None)
            return self.send(200, entry) if entry else self.refuse(404, "model_not_found")
        if self.path != "/relay/chat":
            return self.refuse(404, "not_found")
        assert "toastram" not in data and data["stream"] is True, data
        mode = data["messages"][-1]["content"][0]["text"]
        if mode == "too long":
            return self.send(400, {"error": {"code": "context_too_long", "message": "too long",
                                             "retryable": False,
                                             "details": {"prompt_tokens": 9011, "context_window": 8192}}})
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def emit(event):
            line = json.dumps(event).encode() + b"\n"
            self.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
            self.wfile.flush()
        try:
            emit({"type": "start", "request_id": uid(), "model": "qwen3:4b", "context_window": 8192,
                  "toastram": {"route": {"engine": "openai_compatible", "node": "gpu"}}})
            if mode == "slow":
                for i in range(400):
                    emit({"type": "content", "text": "%d " % i})
                    time.sleep(0.02)
            elif mode == "broken":
                emit({"type": "content", "text": "half"})
                self.close_connection = True
                return
            else:
                emit({"type": "reasoning", "text": "thinking"})
                emit({"type": "content", "text": "Hello"})
                emit({"type": "tool_call", "id": "call_1", "name": "look", "arguments": {"q": 1}})
            emit({"type": "done", "finish": "stop", "usage": {"prompt_tokens": 3, "output_tokens": 2}})
            self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLError, OSError):
            state["closed"].append(time.monotonic())


def serve(handler, cert, key, root, label):
    (root / (label + ".cert")).write_bytes(cert.public_bytes(pem))
    (root / (label + ".key")).write_bytes(key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.handle_error = lambda *args: None  # refused TLS handshakes are expected
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / (label + ".cert"), root / (label + ".key"))
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


account_id = uid()
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    account_ca, relay_ca, stranger_ca = (identity("Account CA"), identity("Relay CA"),
                                         identity("Stranger CA"))
    account_server = serve(Account, *reversed(identity("Account", account_ca)), root, "account")
    relay_server = serve(Relay, *reversed(identity("Relay", relay_ca)), root, "relay")
    origin = f"https://127.0.0.1:{account_server.server_port}"
    relay_origin = f"https://127.0.0.1:{relay_server.server_port}"

    def published(ca):
        text = ca[1].public_bytes(pem).decode()
        der = ca[1].public_bytes(serialization.Encoding.DER)
        return {"service": "inference", "origin": relay_origin, "ca_pem": text,
                "ca_sha256": hashlib.sha256(der).hexdigest()}
    state["endpoints"] = [published(relay_ca)]

    options = json.dumps(dict(origin=origin, caPem=account_ca[1].public_bytes(pem).decode())).encode()
    client = u64()
    assert open_client(options, len(options), c.byref(client)) == 0
    client = client.value
    try:
        open_relay(client, 9)  # not signed in
        account_op(client, "authorizeScoped", deviceName="relay fixture", scopes=["profile", "inference"])
        time.sleep(5.1)
        account_op(client, "pollAuthorization")

        # Published, pinned, token-authenticated.
        relay = open_relay(client)
        assert relay_op(relay, "endpoint")["origin"] == relay_origin
        assert relay_op(relay, "models") == public(MODELS)
        assert state["tokens_issued"] == 1
        assert relay_op(relay, "model", model="qwen3:4b")["contextWindow"] == 8192
        relay_op(relay, "model", 12, model="missing")
        assert state["tokens_issued"] == 1  # reused while fresh

        # A refused token is renewed once, then the call goes through.
        state["relay_401"] = 1
        assert relay_op(relay, "models") == public(MODELS)
        assert state["tokens_issued"] == 2

        # Streaming: every event in order, then the end.
        stream = chat(relay, HELLO)
        events = read_all(stream)
        assert [e["type"] for e in events] == ["start", "reasoning", "content", "tool_call", "done"], events
        assert events[3]["arguments"] == {"q": 1}
        assert next_event(stream) == END
        assert release(stream) == 0 and release(stream) != 0

        # Inference only: a memory block never leaves the SDK.
        chat(relay, dict(HELLO, toastram={"memory_limit": 5}), 3)
        chat(relay, dict(HELLO, stream=False), 3)

        # A refusal before output arrives as one error event with its status.
        stream = chat(relay, dict(HELLO, messages=[{"role": "user", "content": [{"type": "text", "text": "too long"}]}]))
        events = read_all(stream)
        assert len(events) == 1 and events[0]["http_status"] == 400, events
        assert events[0]["error"]["details"]["context_window"] == 8192
        release(stream)

        # A connection that drops mid-reply ends with an SDK error event.
        stream = chat(relay, dict(HELLO, messages=[{"role": "user", "content": [{"type": "text", "text": "broken"}]}]))
        events = read_all(stream)
        assert events[-1]["type"] == "error" and events[-1]["error"]["code"] == "relay_unavailable", events
        release(stream)

        # Cancel from another thread: done/cancelled at once, connection closed.
        slow = dict(HELLO, messages=[{"role": "user", "content": [{"type": "text", "text": "slow"}]}])
        stream = chat(relay, slow)
        assert next_event(stream)["type"] == "start"
        assert next_event(stream)["type"] == "content"
        before = len(state["closed"])
        started = time.monotonic()
        threading.Thread(target=relay_cancel, args=(stream,)).start()
        event = next_event(stream)
        while event != END and event["type"] == "content":
            event = next_event(stream)
        assert event["type"] == "done" and event["finish"] == "cancelled", event
        assert next_event(stream) == END
        assert relay_cancel(stream) == 0  # repeating is harmless
        deadline = time.monotonic() + 2
        while len(state["closed"]) == before and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(state["closed"]) > before, "the relay never saw the connection close"
        assert state["closed"][-1] - started < 0.25 + 0.05, state["closed"][-1] - started
        release(stream)

        # Releasing a live stream closes its connection too.
        stream = chat(relay, slow)
        assert next_event(stream)["type"] == "start"
        before = len(state["closed"])
        assert release(stream) == 0
        deadline = time.monotonic() + 2
        while len(state["closed"]) == before and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(state["closed"]) > before
        assert relay_cancel(stream) != 0  # released handles are gone

        # A short wait returns WAIT, not an event, while nothing has arrived.
        stream = chat(relay, slow)
        assert next_event(stream)["type"] == "start"
        got = next_event(stream, 0)
        assert got == WAIT or got["type"] == "content"
        relay_cancel(stream)
        release(stream)
        out = u64(7)
        assert relay_next(relay, 10, c.byref(out)) == 3  # a relay is not a stream

        # Tokens close to expiry are renewed before use.
        state["token_ttl"] = 61
        state["relay_401"] = 1  # the next call takes a new, short token
        relay_op(relay, "models")
        issued = state["tokens_issued"]
        time.sleep(1.2)
        relay_op(relay, "models")
        assert state["tokens_issued"] == issued + 1, (state["tokens_issued"], issued)
        state["token_ttl"] = 600
        release(relay)

        # Pinning: a published certificate that does not match the relay's
        # chain fails the connection; a wrong digest is refused up front.
        state["endpoints"] = [published(stranger_ca)]
        relay = open_relay(client)
        relay_op(relay, "models", 4)
        release(relay)
        bad = published(relay_ca)
        bad["ca_sha256"] = "00" * 32
        state["endpoints"] = [bad]
        open_relay(client, 3)
        state["endpoints"] = []
        open_relay(client, 12)
    finally:
        account_op(client, "forgetLocal")
        release(client)
        account_server.shutdown()
        relay_server.shutdown()
print("relay area: ok")
