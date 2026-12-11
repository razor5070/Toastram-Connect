"""Opt-in public-ABI probe for a separately provisioned disposable real server.
Default is validation/plan only. No production URL, token import or automatic retry.
"""
import argparse
import ctypes as c
import datetime as dt
import json
import pathlib
import sys
import time
import uuid
from urllib.parse import urlsplit

FEATURES = {"generic_messages", "context_checkpoints", "generic_changes", "generic_write_receipts"}
READ = ["profile", "persona", "conversation.read", "payload.read", "conversation.checkpoint.read"]
WRITE = READ + ["conversation.write", "payload.write", "conversation.checkpoint.write"]


def load_fixture(path):
    fixture = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    uuid.UUID(fixture["disposable_run_id"])
    if fixture["server_commit"] != "8bb4770eb33ff3cde7a8e4a56947e32f4d830f3a":
        raise ValueError("Fixture must pin the qualified server baseline 8bb4770eb33ff3cde7a8e4a56947e32f4d830f3a")
    origin = urlsplit(fixture["origin"])
    if (origin.scheme != "https" or origin.hostname not in ("127.0.0.1", "localhost", "::1")
            or origin.username or origin.password or origin.path or origin.query or origin.fragment or not origin.port):
        raise ValueError("Only an explicit-port loopback HTTPS disposable issuer is accepted")
    now = dt.datetime.now(dt.timezone.utc)
    expires = dt.datetime.fromisoformat(fixture["expires_at"].replace("Z", "+00:00"))
    if not now < expires <= now + dt.timedelta(hours=2):
        raise ValueError("Disposable manifest must expire within two hours")
    if not fixture["ca_pem"].startswith("-----BEGIN CERTIFICATE-----"):
        raise ValueError("Require the per-run disposable CA, not TLS bypass")
    for key in ("account_id", "persona_id", "conversation_id"):
        uuid.UUID(fixture[key])
    append, checkpoint = fixture["append_request"], fixture["checkpoint_request"]
    if append["conversation_id"] != fixture["conversation_id"] or checkpoint["conversation_id"] != fixture["conversation_id"]:
        raise ValueError("Requests must target only the seeded disposable conversation")
    if checkpoint["source_head_id"] != append["message_id"] or checkpoint["source_revision"] != append["expected_revision"] + 1:
        raise ValueError("Checkpoint must cover the new SDK append")
    if fixture.get("features") != sorted(FEATURES):
        raise ValueError("Enable exactly the four candidates; application records stay disabled")
    return fixture


class SDK:
    def __init__(self, path):
        self.dll = c.CDLL(str(pathlib.Path(path).resolve()))
        self.open, self.call, self.copy, self.release = [getattr(self.dll, "toast_account_v2_" + name)
            for name in ("open", "call", "copy", "release")]
        self.open.argtypes = [c.c_char_p, c.c_size_t, c.POINTER(c.c_uint64)]
        self.call.argtypes = [c.c_uint64, c.c_char_p, c.c_size_t, c.POINTER(c.c_uint64)]
        self.copy.argtypes = [c.c_uint64, c.c_void_p, c.c_size_t, c.POINTER(c.c_size_t)]
        self.release.argtypes = [c.c_uint64]

    def last_error(self, client):
        """Detail of this thread's last failed call on ``client`` (or None)."""
        fn = self.dll.toast_account_v2_last_error
        fn.argtypes = [c.c_uint64, c.POINTER(c.c_uint64)]
        handle = c.c_uint64()
        assert fn(client, c.byref(handle)) == 0
        try:
            length = c.c_size_t()
            assert self.copy(handle, None, 0, c.byref(length)) == 0
            buf = c.create_string_buffer(length.value)
            assert self.copy(handle, buf, length.value, c.byref(length)) == 0
            return json.loads(buf.raw)
        finally:
            self.release(handle)

    def invoke(self, fn, args, value, expected=0, decode=True):
        raw = json.dumps(value).encode()
        handle = c.c_uint64()
        code = fn(*args, raw, len(raw), c.byref(handle))
        if code != expected:
            raise RuntimeError(f"SDK {value.get('action', value.get('op', 'open'))}: code {code}, expected {expected}; do not retry writes")
        if code:
            assert handle.value == 0
            return None
        if not decode:
            return handle.value
        try:
            length = c.c_size_t()
            assert self.copy(handle, None, 0, c.byref(length)) == 0
            assert length.value <= 9437184 + 4096
            buf = c.create_string_buffer(length.value)
            assert self.copy(handle, buf, length.value, c.byref(length)) == 0
            return json.loads(buf.raw)
        finally:
            self.release(handle)

    def account(self, client, op, **fields):
        return self.invoke(self.call, [client], {"op": op, **fields})

    def op(self, client, action, args=None, expected=0):
        return self.invoke(self.call, [client], {"op": "conversation", "action": action, "args": args or {}}, expected)

    def enroll(self, fixture, scopes, clients, *, approve=None):
        client = self.invoke(self.open, [], {"origin": fixture["origin"], "ca_pem": fixture["ca_pem"]}, decode=False)
        clients.append(client)
        role = "writer" if set(scopes) == set(WRITE) else "reader"
        name = "SDK disposable interop " + fixture["disposable_run_id"] + " " + role
        grant = self.account(client, "authorize_scoped", device_name=name, scopes=scopes)
        if approve is None:
            print("Approve only this disposable test device:", grant["verification_url"], flush=True)
        else:
            # Fixture owner verifies the exact fresh grant name and scopes.
            approve(grant, name, tuple(scopes))
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            time.sleep(max(5, grant.get("interval", 5)))
            raw = json.dumps({"op": "poll"}).encode()
            result = c.c_uint64()
            code = self.call(client, raw, len(raw), c.byref(result))
            if code in (5, 6):
                continue
            if code != 0:
                raise RuntimeError(f"Disposable enrollment failed: {code}")
            self.release(result)
            identity = self.account(client, "identity")
            if identity["account_id"] != fixture["account_id"] or set(identity["scope"].split()) != set(scopes):
                raise ValueError("Disposable account or exact grants do not match")
            return client
        raise TimeoutError("Disposable device approval expired")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", help="Fresh manifest supplied by disposable server fixture owner")
    parser.add_argument("--execute", action="store_true", help="Enroll fresh devices and write synthetic test resources")
    parser.add_argument("--dll")
    options = parser.parse_args()
    fixture = load_fixture(options.fixture)
    if not options.execute:
        print("PLAN: fresh writer/reader -> discovery -> SDK append/read -> checkpoint create/recover -> read-only denial -> changes; fixture owner tears down database")
        return
    if not options.dll:
        parser.error("--execute requires --dll")
    run(options.fixture, options.dll)


def run(fixture_path, dll, *, approve=None):
    """Execute the same validated public ABI path for CLI and private CI."""
    fixture = load_fixture(fixture_path)
    sdk, clients = SDK(dll), []
    try:
        writer = sdk.enroll(fixture, WRITE, clients, approve=approve)
        reader = sdk.enroll(fixture, READ, clients, approve=approve)
        for client in clients:
            caps = sdk.op(client, "generic_capabilities")
            assert set(caps["features"]) == FEATURES  # application records must not be advertised
        baseline = sdk.op(writer, "generic_sync_state")["cursor"]
        appended = sdk.op(writer, "payload_append", fixture["append_request"])
        page = sdk.op(reader, "payload_messages", {"conversation_id": fixture["conversation_id"], "limit": 4})
        assert any(item["message_id"] == appended["message_id"] for item in page)
        checkpoint = fixture["checkpoint_request"]
        created = sdk.op(writer, "checkpoint_create", checkpoint)
        query = {"conversation_id": fixture["conversation_id"], "operation_id": checkpoint["operation_id"]}
        visible = sdk.op(reader, "checkpoint_get", {"conversation_id": fixture["conversation_id"], "checkpoint_id": checkpoint["checkpoint_id"]})
        assert visible["payload"] == checkpoint["payload"]  # read permission remains useful
        sdk.op(reader, "checkpoint_receipt", query, expected=7)
        assert sdk.op(writer, "checkpoint_receipt", query) == created
        recovered = sdk.op(writer, "generic_receipt", {"operation_id": checkpoint["operation_id"]})
        assert recovered["receipt"] == created and recovered["status"] == "committed"
        changes = sdk.op(writer, "generic_changes", {"after": baseline, "limit": 100})
        assert changes["next_after"] > baseline
        print("PASS: disposable SDK/server candidate roundtrip; not production activation or crash-durability qualification")
    finally:
        cleanup_errors = []
        for client in clients:
            for action in ("disconnect", "forget_local"):
                try:
                    sdk.account(client, action)
                except Exception:
                    cleanup_errors.append(action)
            sdk.release(client)
        if cleanup_errors:
            print("Cleanup incomplete; fixture owner must revoke test devices and destroy the disposable database.", file=sys.stderr)
            if sys.exc_info()[0] is None:
                raise RuntimeError("Disposable cleanup failed")


if __name__ == "__main__":
    main()
