"""Revision-2 generic SDK transport qualification; synthetic HTTPS server only.

The in-memory fixture is NOT a test of ToastRAM database durability or grants.
Uses a disposable issuer/vault entry and deletes that entry in finally.
"""
import ctypes as c
import copy
import http.server
import json
import pathlib
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit, parse_qs
from tls_identity import identity, pem, serialization
from public_json import public

dll = c.CDLL(str(pathlib.Path(sys.argv[1]).resolve()))
u64, size = c.c_uint64, c.c_size_t
open_client, call, copy_result, release = dll.toastAccountOpen, dll.toastAccountCall, dll.toastCopy, dll.toastRelease
open_client.argtypes = [c.c_char_p, size, c.POINTER(u64)]
call.argtypes = [u64, c.c_char_p, size, c.POINTER(u64)]
copy_result.argtypes = [u64, c.c_void_p, size, c.POINTER(size)]
release.argtypes = [u64]


def invoke(fn, args, data, expected=0):
    raw = json.dumps(data).encode()
    result = u64(123)
    code = fn(*args, raw, len(raw), c.byref(result))
    assert code == expected, (data.get("action", data.get("op")), code, expected)
    if expected:
        assert result.value == 0
        return None
    return result.value


def op(client, action, args=None, expected=0):
    handle = invoke(call, [client], {"op": "conversation", "action": action, "args": args or {}}, expected)
    if expected:
        return None
    length = size()
    assert copy_result(handle, None, 0, c.byref(length)) == 0
    buf = c.create_string_buffer(length.value)
    assert copy_result(handle, buf, length.value, c.byref(length)) == 0
    assert release(handle) == 0
    return json.loads(buf.raw)


def account(client, name, **fields):
    handle = invoke(call, [client], {"op": name, **fields})
    assert release(handle) == 0


def uid(n):
    return str(uuid.UUID(f"00000000-0000-4000-8000-{n:012x}"))


SCOPES = ["profile", "persona", "conversation.read", "conversation.write", "conversation.generate", "conversation.delete", "payload.read", "payload.write", "payload.delete", "conversation.checkpoint.read", "conversation.checkpoint.write"]
READ_SCOPES = ["profile", "persona", "conversation.read", "payload.read", "conversation.checkpoint.read"]
PAYLOAD = {"protocol_version": 1, "blocks": [{"kind": "core.text", "version": 1, "required": True, "data": {"text": "synthetic"}}], "extensions": {}}
CAPS = {"capabilities": {"protocol_versions": [1], "block_types": ["core.text@1", "core.tool_call@1", "core.tool_result@1"], "checkpoint_formats": ["core.context@1"]}, "features": ["generic_messages", "application_records", "context_checkpoints", "generic_changes", "generic_write_receipts"], "limits": {"request_bytes": 9437184, "response_bytes": 9437184, "payload_bytes": 1048576, "blocks": 256, "depth": 32, "extensions": 64, "namespace_bytes": 128, "coverage_records": 4096, "content_page": 4, "metadata_page": 100}, "coverage_algorithm": "toastram.context-coverage.v1", "payload_commitment_algorithm": "toastram.salted-jcs-sha256.v1", "sync_strategy": "separate_cursor_poll_v1", "content_crypto": "server-aes256gcm-v1", "granted_scopes": SCOPES}
BASE = "/v1/auth/conversations/generic"
state = {"devices": {}, "grants": {}, "receipts": {}, "records": {}, "checkpoints": {}, "cursor": 0, "writes": 0, "drop_next": False, "device_scopes": {}, "checkpoint_receipt_requests": 0}


class Server(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send(self, status, obj, chunked=False):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(f"{len(raw):x}\r\n".encode() + raw + b"\r\n0\r\n\r\n" if chunked else raw)
        self.close_connection = True

    def delayed(self, path):
        gate = state.get("gate")
        if not gate or gate["path"] != path:
            return False
        del state["gate"]
        gate["started"].set()
        if not gate["release"].wait(20):
            self.send(503, {"error": "fixture_timeout"})
            return True
        if gate["status"] != 200:
            self.send(gate["status"], {"error": "invalid_token"})
            return True
        return False

    def device(self):
        return state["devices"].get(self.headers.get("Authorization", "").removeprefix("Bearer "))

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        q = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        if path == "/.well-known/toastram-configuration":
            return self.send(200, {"protocol": "toastram.account-device", "version": 1, "issuer": origin, "verification_uri": origin + "/device", "token_endpoint": origin + "/v1/auth/token", "user_endpoint": origin + "/v1/auth/me", "device_authorization_endpoint": origin + "/v1/auth/device", "revocation_endpoint": origin + "/v1/auth/revoke", "scopes_supported": SCOPES + ["memory"], "grant_types_supported": ["refresh_token", "urn:ietf:params:oauth:grant-type:device_code"]})
        dev = self.device()
        if not dev:
            return self.send(401, {"error": "invalid_token"})
        if path == "/v1/auth/me":
            return self.send(200, {"account_id": uid(1), "device_id": dev, "username": "fixture", "scope": " ".join(state["device_scopes"][dev])})
        if path == BASE + "/capabilities":
            if self.delayed(path):
                return
            return self.send(200, {"result": {**CAPS, "granted_scopes": state["device_scopes"][dev]}}, chunked=True)
        if path == BASE + "/checkpoints/receipt":
            state["checkpoint_receipt_requests"] += 1
            if "conversation.checkpoint.write" not in state["device_scopes"][dev]:
                return self.send(403, {"error": "insufficient_scope"})
            entry = state["receipts"].get(q["operation_id"])
            if entry is None:
                return self.send(200, {"result": None})
            if entry["actor"] != dev or entry["resource"]["conversation_id"] != q["conversation_id"]:
                return self.send(403, {"error": "access_denied"})
            return self.send(200, {"result": entry["response"]})
        if path == BASE + "/sync-state":
            if self.delayed(path):
                return
            return self.send(200, {"result": {"cursor": state["cursor"]}})
        if path == BASE + "/changes":
            return self.send(409, {"error": "resync_required"})
        if path == BASE + "/receipt":
            entry = state["receipts"].get(q["operation_id"])
            if not entry:
                return self.send(200, {"result": None})
            if entry["actor"] != dev:
                return self.send(403, {"error": "access_denied"})
            resource = entry["resource"]
            active = resource["active"]
            action = entry["action"]
            receipt = entry["response"] if active or action.endswith("delete") else None
            return self.send(200, {"result": {"operation_id": q["operation_id"], "action": action, "account_id": uid(1), "device_id": dev, "persona_id": uid(3), "conversation_id": resource["conversation_id"], "resource_id": resource["id"], "status": "committed", "resource_state": "active" if active else "deleted", "receipt": receipt}})
        return self.send(404, {"error": "not_found"})

    def do_POST(self):
        assert self.headers.get("Transfer-Encoding") is None
        assert self.headers.get("Content-Length") is not None
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        path = self.path
        if path == "/v1/auth/device":
            assert data["scopes"] in (SCOPES, READ_SCOPES)
            code = secrets.token_urlsafe(24)
            dev = uid(2) if not state["grants"] else uid(20 + len(state["grants"]))
            state["grants"][code] = dev
            state["device_scopes"][dev] = data["scopes"]
            return self.send(200, {"device_code": code, "user_code": "ABCD-EFGH", "verification_uri": origin + "/device", "verification_uri_complete": origin + "/device?code=ABCD-EFGH", "expires_in": 30, "interval": 1})
        if path == "/v1/auth/token":
            token = secrets.token_urlsafe(32)
            if data.get("grant_type") == "refresh_token":
                dev = state.setdefault("refresh_tokens", {}).pop(data["refresh_token"], None)
                if not dev:
                    return self.send(400, {"error": "invalid_grant"})
                state["rotations"] = state.get("rotations", 0) + 1
            else:
                dev = state["grants"][data["device_code"]]
            state["devices"][token] = dev
            refresh = secrets.token_urlsafe(32)
            state.setdefault("refresh_tokens", {})[refresh] = dev
            return self.send(200, {"access_token": token, "refresh_token": refresh, "device_id": dev, "token_type": "Bearer", "expires_in": state.pop("next_ttl", 900), "scope": " ".join(state["device_scopes"][dev])})
        dev = self.device()
        if not dev:
            return self.send(401, {"error": "invalid_token"})
        if path == "/v1/auth/revoke":
            return self.send(200, {"revoked": True})
        action = {BASE + "/records/create": "record_create", BASE + "/records/delete": "record_delete", BASE + "/checkpoints/create": "checkpoint_create", BASE + "/checkpoints/delete": "checkpoint_delete"}.get(path)
        if not action:
            return self.send(404, {"error": "not_found"})
        existing = state["receipts"].get(data["operation_id"])
        if existing:
            if existing["actor"] != dev:
                return self.send(403, {"error": "access_denied"})
            if existing["request"] != data or existing["action"] != action or (not existing["resource"]["active"] and not action.endswith("delete")):
                return self.send(409, {"error": "conflict"})
            return self.send(200, {"result": existing["response"]})
        state["cursor"] += 1
        state["writes"] += 1
        key = "record_id" if action.startswith("record") else "checkpoint_id"
        collection = state["records"] if action.startswith("record") else state["checkpoints"]
        if action.endswith("create"):
            resource = {"id": data[key], "active": True, "conversation_id": data.get("conversation_id")}
            collection[data[key]] = resource
            if key == "record_id":
                response = {k: data[k] for k in ["record_id", "persona_id", "conversation_id", "record_type", "record_version"]}
                response["cursor"] = state["cursor"]
            else:
                response = {"binding": {"operation_id": data["operation_id"], "account_id": uid(1), "device_id": dev, "persona_id": uid(3), "conversation_id": data["conversation_id"], "checkpoint_id": data[key], "coverage_commitment": data["coverage_commitment"], "payload_commitment": data["payload_commitment"]}, "committed_revision": 2}
        else:
            resource = collection[data[key]]
            resource["active"] = False
            response = {key: data[key], "cursor": state["cursor"], "deleted": True}
        state["receipts"][data["operation_id"]] = {"actor": dev, "action": action, "request": copy.deepcopy(data), "response": response, "resource": resource}
        if state["drop_next"]:
            state["drop_next"] = False
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        return self.send(200, {"result": response})


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    ca = identity("Generic test CA")
    key, cert = identity("Generic test server", ca)
    (root / "cert").write_bytes(cert.public_bytes(pem))
    (root / "key").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert", root / "key")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    origin = f"https://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    clients = []
    try:
        for _ in range(2):
            client = invoke(open_client, [], {"origin": origin, "caPem": ca[1].public_bytes(pem).decode()})
            clients.append(client)
            account(client, "authorizeScoped", deviceName="generic fixture", scopes=SCOPES)
            time.sleep(5.1)
            account(client, "pollAuthorization")
            op(client, "genericSyncState", expected=3)  # discovery is explicit
            assert op(client, "genericCapabilities") == public(CAPS)
        first, second = clients
        request = {"operationId": uid(6), "recordId": uid(8), "personaId": uid(3), "conversationId": None, "recordType": "example.plugin", "recordVersion": 1, "payload": PAYLOAD}
        state["drop_next"] = True
        op(first, "recordCreate", request, expected=4)
        assert state["writes"] == 1  # never automatically replay uncertain writes
        status = op(first, "genericReceipt", {"operationId": uid(6)})
        assert status["status"] == "committed" and status["resourceState"] == "active"
        assert op(first, "recordCreate", request) == status["receipt"]
        assert state["writes"] == 1
        op(second, "genericReceipt", {"operationId": uid(6)}, expected=7)
        deletion = {"operationId": uid(9), "recordId": uid(8), "confirm": "DELETE"}
        result = op(first, "recordDelete", deletion)
        assert op(first, "recordDelete", deletion) == result
        assert op(first, "genericReceipt", {"operationId": uid(6)})["receipt"] is None
        op(first, "recordCreate", request, expected=10)
        checkpoint = {"operationId": uid(10), "conversationId": uid(4), "checkpointId": uid(5), "sourceRevision": 2, "sourceHeadId": uid(7), "coverage": [{"messageId": uid(7), "sequence": 1, "recordVersion": 1}], "coverageCommitment": "5747884bc3ffabcb941ec8fd0b194f0cb200e576957703d82ccd567260d704b7", "dependencies": [], "format": "core.context@1", "payload": PAYLOAD, "payloadSalt": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "payloadCommitment": "5dcb3850a6bb1a2430b664efdb46adb224dd2b4bff749fb1869b751d2d2a24ca"}
        reader = invoke(open_client, [], {"origin": origin, "caPem": ca[1].public_bytes(pem).decode()})
        clients.append(reader)
        account(reader, "authorizeScoped", deviceName="read-only receipt fixture", scopes=READ_SCOPES)
        time.sleep(5.1)
        account(reader, "pollAuthorization")
        op(reader, "genericCapabilities")
        query = {"conversationId": uid(4), "operationId": uid(10)}
        before = state["checkpoint_receipt_requests"]
        op(reader, "checkpointReceipt", query, expected=7)
        assert state["checkpoint_receipt_requests"] == before  # SDK denies before HTTP
        assert op(first, "checkpointReceipt", query) is None
        state["drop_next"] = True
        writes = state["writes"]
        op(first, "checkpointCreate", checkpoint, expected=4)
        assert state["writes"] == writes + 1
        ack = op(first, "checkpointReceipt", query)
        assert state["writes"] == writes + 1  # recovery never repeats the mutation
        op(second, "checkpointReceipt", query, expected=7)
        assert ack["binding"]["deviceId"] == uid(2)
        assert op(first, "genericReceipt", {"operationId": uid(10)})["receipt"] == ack
        deleted = op(first, "checkpointDelete", {"operationId": uid(11), "conversationId": uid(4), "checkpointId": uid(5), "confirm": "DELETE"})
        assert deleted["deleted"] is True
        assert op(first, "genericReceipt", {"operationId": uid(10)})["receipt"] is None
        op(first, "genericChanges", {"after": 999}, expected=16)
        # Hold real HTTPS responses while another ABI call rotates/replaces
        # the same handle's session. No timing assumptions about network ordering:
        # the handler signals when it has authenticated the detached request.
        for scenario, status, expected in [("refresh_success", 200, 0), ("refresh_401", 401, 17), ("replacement", 200, 17)]:
            account(first, "authorizeScoped", deviceName="concurrency fixture", scopes=SCOPES)
            time.sleep(5.1)
            state["next_ttl"] = 17
            account(first, "pollAuthorization")
            op(first, "genericCapabilities")
            action = "genericCapabilities" if scenario == "replacement" else "genericSyncState"
            gate = {"path": BASE + ("/capabilities" if scenario == "replacement" else "/sync-state"), "status": status, "started": threading.Event(), "release": threading.Event()}
            state["gate"] = gate
            outcomes = []
            def detached():
                try:
                    op(first, action, expected=expected)
                    outcomes.append("ok")
                except BaseException as error:
                    outcomes.append(error)
            worker = threading.Thread(target=detached)
            worker.start()
            try:
                assert gate["started"].wait(5), scenario
                before = state.get("rotations", 0)
                if scenario == "replacement":
                    account(first, "restoreSession")
                    op(first, "genericCapabilities")
                else:
                    time.sleep(2.1)  # expires_in minus the SDK's 15-second margin
                    account(first, "getIdentity")
                assert state["rotations"] == before + 1
            finally:
                gate["release"].set()
                worker.join(5)
            assert not worker.is_alive(), scenario
            assert outcomes == ["ok"], (scenario, outcomes)
            account(first, "getIdentity")
            assert op(first, "genericSyncState")["cursor"] == state["cursor"]
            assert state["rotations"] == before + 1  # stale 401 never logs out/rotates again
        print("PASS: detached HTTPS success/401 across refresh and stale discovery across session replacement")
    finally:
        for client in clients:
            try:
                account(client, "forgetLocal")
            finally:
                release(client)
        server.shutdown()
        server.server_close()
print("PASS: generic ABI over disposable HTTPS; explicit discovery, two devices, lost ACK, receipts, deletion, checkpoint binding and resync code")
