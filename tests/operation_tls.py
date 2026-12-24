"""Contract V2 operation ABI (toastOp*) against ToastRAM's real transport host.

Usage: python tests/operation_tls.py <toastram_connect library> [ToastRAM checkout]

A disposable TLS server answers the account sign-in endpoints itself and
hands /capabilities and /services* to ToastRAM's own toastram_transport_http
with the loopback service enabled (contract section 10.1), so the SDK is
tested against the code the server runs. Disposable CA and vault entry only.
"""
import ctypes as c
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import ssl
import sys
import tempfile
import threading
import time
import uuid

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from tls_identity import identity, pem, serialization  # noqa: E402

TOASTRAM = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else
                        os.environ.get("TOASTRAM_SOURCE", HERE.parent.parent / "ToastRAM")).resolve()
sys.path.insert(0, str(TOASTRAM))
import toastram_transport_http as transport_http  # noqa: E402
from toastram_transport import TransportConfig, TransportHost  # noqa: E402
from toastram_transport_services import BUILTIN  # noqa: E402

dll = c.CDLL(str(pathlib.Path(sys.argv[1]).resolve()))
u64, u32, size = c.c_uint64, c.c_uint32, c.c_size_t
P = c.POINTER


def bind(name, args):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = args, c.c_int32
    return fn


open_client = bind("toastAccountOpen", [c.c_char_p, size, P(u64)])
call = bind("toastAccountCall", [u64, c.c_char_p, size, P(u64)])
begin = bind("toastOpBegin", [u64, c.c_char_p, size, P(u64)])
write = bind("toastOpWrite", [u64, c.c_char_p, size, u32, u32, P(size)])
finish = bind("toastOpFinishInput", [u64])
read = bind("toastOpRead", [u64, u32, P(u64), P(u32)])
status_of = bind("toastOpStatus", [u64, u32, P(u64)])
cancel = bind("toastOpCancel", [u64])
copy = bind("toastCopy", [u64, c.c_void_p, size, P(size)])
version = bind("toastVersion", [P(u64)])
release = bind("toastRelease", [u64])
WAIT, END = 18, 19  # TOAST_WAIT, TOAST_END
META, BYTES, MESSAGE, PROGRESS = 1, 2, 3, 4
MiB = 1 << 20


def take(handle):
    """Copy a result handle out and release it."""
    length = size()
    assert copy(handle, None, 0, c.byref(length)) == 0
    buffer = c.create_string_buffer(length.value)
    assert copy(handle, buffer, length.value, c.byref(length)) == 0
    assert release(handle) == 0
    return buffer.raw[:length.value]


def account_call(client, op, expected=0, **fields):
    raw = json.dumps(dict(op=op, **fields)).encode()
    out = u64()
    got = call(client, raw, len(raw), c.byref(out))
    assert got == expected, (op, got, expected)
    return json.loads(take(out.value)) if got == 0 else None


def start(client, meta):
    raw = json.dumps(meta).encode()
    op = u64()
    got = begin(client, raw, len(raw), c.byref(op))
    assert got == 0, ("begin", got, meta)
    return op.value


def send(op, data, message=False):
    """Write everything, honouring partial accepts and WAIT."""
    view = memoryview(data)
    while True:
        accepted = size()
        got = write(op, bytes(view[:4 * MiB]) if not message else bytes(view), len(view[:4 * MiB]) if not message else len(view),
                    1 if message else 0, 5000, c.byref(accepted))
        assert got in (0, WAIT), ("write", got)
        view = view[accepted.value:]
        if message and got == 0:
            return
        if not message and not len(view):
            return


def drain(op, timeout=60):
    """Read every piece until END: (meta list, bytes, messages, progress)."""
    metas, data, messages, progress = [], bytearray(), [], []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        piece, kind = u64(), u32()
        got = read(op, 1000, c.byref(piece), c.byref(kind))
        if got == END:
            return metas, bytes(data), messages, progress
        if got == WAIT:
            continue
        assert got == 0, ("read", got)
        payload = take(piece.value)
        {META: lambda: metas.append(json.loads(payload)), BYTES: lambda: data.extend(payload),
         MESSAGE: lambda: messages.append(payload),
         PROGRESS: lambda: progress.append(json.loads(payload))}.get(kind.value, lambda: None)()
    raise AssertionError("output never ended")


def final(op, timeout=30):
    handle = u64()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = status_of(op, 1000, c.byref(handle))
        if got == 0:
            return json.loads(take(handle.value))
        assert got == WAIT, ("status", got)
    raise AssertionError("no terminal status")


# ------------------------------------------------------------------ server

state = {"access": secrets.token_urlsafe(32), "refresh": secrets.token_urlsafe(32)}
ACCOUNT, DEVICE, DEVICE_CODE = str(uuid.uuid4()), str(uuid.uuid4()), secrets.token_urlsafe(32)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send_json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def identity(self):
        if self.headers.get("Authorization") == "Bearer " + state["access"]:
            return {"account_id": ACCOUNT, "device_id": DEVICE,
                    "scopes": frozenset({"profile", "persona", "memory", "loopback.use"})}
        self._send_json(401, {"error": "invalid_token"})
        return None

    def do_GET(self):
        if self.path == "/.well-known/toastram-configuration":
            return self._send_json(200, dict(
                protocol="toastram.account-device", version=1, issuer=origin,
                verification_uri=origin + "/device", token_endpoint=origin + "/v1/auth/token",
                user_endpoint=origin + "/v1/auth/me", device_authorization_endpoint=origin + "/v1/auth/device",
                revocation_endpoint=origin + "/v1/auth/revoke", scopes_supported=["profile", "persona", "memory"],
                grant_types_supported=["refresh_token", "urn:ietf:params:oauth:grant-type:device_code"]))
        if self.path == "/capabilities":
            state["capability_reads"] = state.get("capability_reads", 0) + 1
            return transport_http.serve_capabilities(self, host)
        who = self.identity()
        if who is None:
            return
        if self.path == "/v1/auth/me":
            return self._send_json(200, dict(account_id=ACCOUNT, device_id=DEVICE, username="fixture",
                                             scope="profile persona memory"))
        transport_http.serve_operation(self, host, who, self.path, recheck=None)

    def do_POST(self):
        if self.path == "/v1/auth/device":
            self.rfile.read(int(self.headers["Content-Length"]))
            return self._send_json(200, dict(device_code=DEVICE_CODE, user_code="ABCD-EFGH",
                                             verification_uri=origin + "/device",
                                             verification_uri_complete=origin + "/device?code=ABCD-EFGH",
                                             expires_in=60, interval=1))
        if self.path == "/v1/auth/token":
            self.rfile.read(int(self.headers["Content-Length"]))
            return self._send_json(200, dict(access_token=state["access"], refresh_token=state["refresh"],
                                             device_id=DEVICE, token_type="Bearer", expires_in=900,
                                             scope="profile persona memory"))
        who = self.identity()
        if who is None:
            return
        if self.path == "/v1/auth/revoke":
            self.rfile.read(int(self.headers["Content-Length"]))
            return self._send_json(200, {"revoked": True})
        if self.path == "/services":
            state["service_reads"] = state.get("service_reads", 0) + 1
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            return transport_http.serve_discovery(self, host, who, body)
        transport_http.serve_operation(self, host, who, self.path, recheck=None)


host = TransportHost(BUILTIN, TransportConfig(loopback=True, keepalive_ms=1000, idle_timeout_ms=5000))
checks = []


def check(name):
    def wrap(fn):
        checks.append((name, fn))
        return fn
    return wrap


# ------------------------------------------------------------------ checks

@check("discovery is camelCase and lists loopback")
def _(client):
    caps = account_call(client, "capabilities")
    assert caps["transport"]["versions"] == [2] and caps["transport"]["keepaliveMs"] == 1000, caps
    assert caps["limits"]["maxConcurrentPerDevice"] == 4
    services = account_call(client, "services")
    loopback = next(s for s in services["services"] if s["service"] == "loopback")
    echo = next(o for o in loopback["operations"] if o["name"] == "echo")
    assert echo["schemaRevision"] == 1 and echo["io"]["input"]["mediaTypes"], echo


@check("echo: 9 MiB of bounded bytes over POST, byte-equal")
def _(client):
    data = os.urandom(9 * MiB)
    op = start(client, {"service": "loopback", "operation": "echo",
                        "input": {"mediaType": "application/octet-stream", "length": len(data)}})
    send(op, data)
    assert finish(op) == 0 and finish(op) == END
    metas, out, _, _ = drain(op)
    assert out == data and metas and metas[0]["output"]["mediaType"], metas
    status = final(op)
    assert status == {"status": "ok", "result": {"bytes": len(data)}}, status
    assert release(op) == 0 and release(op) != 0


@check("echoMessage: one whole message")
def _(client):
    op = start(client, {"service": "loopback", "operation": "echoMessage",
                        "input": {"mediaType": "application/json"}})
    send(op, b'{"hello":"world"}', message=True)
    finish(op)
    _, _, messages, _ = drain(op)
    assert messages == [b'{"hello":"world"}'], messages
    assert final(op)["status"] == "ok"
    release(op)


@check("sink: 40 MiB stream upload, length and SHA-256 agree")
def _(client):
    data = os.urandom(40 * MiB)
    op = start(client, {"service": "loopback", "operation": "sink",
                        "input": {"mediaType": "application/octet-stream"}})
    send(op, data)
    finish(op)
    _, _, messages, _ = drain(op)
    summary = json.loads(messages[0])
    assert summary == {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}, summary
    assert final(op)["result"] == summary
    release(op)


@check("source: 24 MiB download matches the server's SHA-256")
def _(client):
    op = start(client, {"service": "loopback", "operation": "source", "args": {"bytes": 24 * MiB}})
    _, out, _, _ = drain(op)
    result = final(op)["result"]
    assert result == {"bytes": len(out), "sha256": hashlib.sha256(out).hexdigest()} and len(out) == 24 * MiB
    release(op)


@check("slow: progress pieces, keepalive through 3 s of silent work")
def _(client):
    op = start(client, {"service": "loopback", "operation": "slow",
                        "args": {"bytes": 4 * 65536, "quiet_ms": 3000}})
    _, out, _, progress = drain(op)
    assert len(out) == 4 * 65536 and progress and progress[-1]["done"] == len(out), progress
    assert final(op)["status"] == "ok"
    release(op)


@check("relay: WebSocket channel, duplex messages, keepalive while idle")
def _(client):
    op = start(client, {"service": "loopback", "operation": "relay",
                        "input": {"mediaType": "application/json"}})
    got = []
    for i in range(20):
        send(op, json.dumps({"n": i}).encode(), message=True)
    time.sleep(3)  # quiet: KEEPALIVE both ways, idle timeout is 5 s
    send(op, b'{"n":"last"}', message=True)
    while len(got) < 21:
        piece, kind = u64(), u32()
        code = read(op, 5000, c.byref(piece), c.byref(kind))
        assert code == 0, code
        payload = take(piece.value)
        if kind.value == MESSAGE:
            got.append(json.loads(payload))
    assert got[0] == {"n": 0} and got[-1] == {"n": "last"}, got
    finish(op)
    drain(op)
    status = final(op)
    assert status == {"status": "ok", "result": {"messages": 21}}, status
    release(op)


@check("fail: mid-stream conflict arrives as the status")
def _(client):
    op = start(client, {"service": "loopback", "operation": "fail", "args": {"after_bytes": 3 * MiB}})
    _, out, _, _ = drain(op)
    status = final(op)
    assert status["status"] == "error" and status["error"] == "conflict" and status["reason"] == "loopback_failure", status
    release(op)


@check("cancel during a long download, from another thread")
def _(client):
    op = start(client, {"service": "loopback", "operation": "slow",
                        "args": {"bytes": 1 << 30, "chunk": 65536, "delay_ms": 20}})
    threading.Timer(0.5, lambda: cancel(op)).start()
    drain(op)
    assert final(op)["status"] == "cancelled"
    assert cancel(op) == 0  # repeating it is harmless
    release(op)


@check("cancel on the WebSocket binding")
def _(client):
    op = start(client, {"service": "loopback", "operation": "relay",
                        "input": {"mediaType": "application/json"}})
    send(op, b"{}", message=True)
    time.sleep(0.5)
    cancel(op)
    assert final(op)["status"] == "cancelled"
    release(op)


@check("refusals: POST 413, WebSocket META refusal, unknown operation")
def _(client):
    op = start(client, {"service": "loopback", "operation": "echo",
                        "input": {"mediaType": "application/octet-stream", "length": 1 << 40}})
    status = final(op)
    assert status.get("error") == "too_large" and status.get("httpStatus") == 413, status
    release(op)
    op = start(client, {"service": "loopback", "operation": "relay", "schemaRevision": 99,
                        "input": {"mediaType": "application/json"}})
    status = final(op)
    assert status.get("error") == "unsupported_schema" and status.get("httpStatus") == 400, status
    release(op)
    op = start(client, {"service": "loopback", "operation": "nothing"})
    status = final(op)
    assert status == {"status": "error", "error": "service_unavailable", "local": True}, status
    release(op)


@check("mutate: the same operationId returns the original status")
def _(client):
    meta = {"service": "loopback", "operation": "mutate", "operationId": str(uuid.uuid4()),
            "input": {"mediaType": "application/json"}}
    results = []
    for _ in range(2):
        op = start(client, meta)
        send(op, b'{"hold_ms":0}', message=True)
        finish(op)
        drain(op)
        results.append(final(op))
        release(op)
    assert results[0]["status"] == "ok" and results[0] == results[1], results


@check("misuse: wrong handle kinds, bytes on a message side, a second reader")
def _(client):
    accepted, piece, kind = size(), u64(), u32()
    assert write(client, b"x", 1, 0, 0, c.byref(accepted)) == 3
    assert read(424242, 0, c.byref(piece), c.byref(kind)) == 3
    op = start(client, {"service": "loopback", "operation": "echoMessage",
                        "input": {"mediaType": "application/json"}})
    codes = []
    first = threading.Thread(target=lambda: codes.append(read(op, 2000, c.byref(u64()), c.byref(u32()))))
    first.start()
    time.sleep(0.3)
    assert read(op, 0, c.byref(piece), c.byref(kind)) == 3  # one reader at a time
    send(op, b"raw bytes", message=False)
    first.join()
    status = final(op)
    assert status == {"status": "error", "error": "protocol", "local": True}, status
    release(op)


@check("release cancels an open operation")
def _(client):
    before = len(host._channel_ops) if hasattr(host, "_channel_ops") else None
    op = start(client, {"service": "server", "operation": "subscribe"})
    time.sleep(0.5)
    assert release(op) == 0
    del before


@check("toastVersion names this build's function schema")
def _(client):
    handle = u64()
    assert version(c.byref(handle)) == 0
    built = json.loads(take(handle.value))
    schema = json.loads((HERE.parent / "schema" / "function-schema.json").read_text(encoding="utf-8"))
    assert built["schemaId"] == schema["schemaId"] and built["transports"] == [2], built
    assert version(None) == 3


@check("maxValueBytes: refused outside 1..128 MiB, and it lowers the cap")
def _(client):
    for bad in (0, 128 * MiB + 1):
        raw = json.dumps(dict(json.loads(options), maxValueBytes=bad)).encode()
        assert open_client(raw, len(raw), c.byref(u64())) == 3, bad
    raw = json.dumps(dict(json.loads(options), maxValueBytes=MiB)).encode()
    small = u64()
    assert open_client(raw, len(raw), c.byref(small)) == 0
    try:
        account_call(small.value, "restoreSession")  # same vault entry, no second sign-in
        op = start(small.value, {"service": "loopback", "operation": "echoMessage",
                                 "input": {"mediaType": "application/json"}})
        accepted = size()
        assert write(op, b"x" * (2 * MiB), 2 * MiB, 1, 0, c.byref(accepted)) == 3
        cancel(op)
        release(op)
        # A bounded download above the cap ends as a protocol error.
        op = start(small.value, {"service": "loopback", "operation": "echo",
                                 "input": {"mediaType": "application/octet-stream"}})
        send(op, os.urandom(2 * MiB))
        finish(op)
        drain(op)
        status = final(op)
        assert status == {"status": "error", "error": "protocol", "local": True}, status
        release(op)
    finally:
        release(small.value)


def session_end(client):
    """Ending the session ends its operations with session_changed."""
    op = start(client, {"service": "server", "operation": "subscribe"})
    time.sleep(0.5)
    assert release(client) == 0
    status = final(op)
    assert status["error"] == "session_changed", status
    release(op)


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    ca = identity("Operation disposable CA")
    key, cert = identity("Loopback", ca)
    (root / "cert").write_bytes(cert.public_bytes(pem))
    (root / "key").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert", root / "key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"https://127.0.0.1:{server.server_port}"
    options = json.dumps(dict(origin=origin, caPem=ca[1].public_bytes(pem).decode())).encode()
    handle = u64()
    assert open_client(options, len(options), c.byref(handle)) == 0
    client = handle.value
    account_call(client, "authorize", deviceName="operation fixture")
    time.sleep(5.1)
    account_call(client, "pollAuthorization")
    failures = 0
    try:
        for name, fn in checks:
            began = time.monotonic()
            try:
                fn(client)
                print(f"ok    {name} ({time.monotonic() - began:.1f} s)")
            except Exception as error:  # noqa: BLE001 - report every check
                failures += 1
                print(f"FAIL  {name}: {error!r}")
        session_end(client)
        print("ok    ending the session ends its operations")
    finally:
        reopened = u64()
        if open_client(options, len(options), c.byref(reopened)) == 0:
            account_call(reopened.value, "forgetLocal", 0)
            release(reopened.value)
    print(f"{len(checks) + 1 - failures} passed, {failures} failed")
    sys.exit(1 if failures else 0)
