"""Account SDK integration via its public Windows ABI. Disposable TLS and vault only."""

import ctypes as c
import base64
import copy as deepcopy_module
import struct
import zlib
import hashlib
import http.server
import json
import pathlib
import secrets
import ssl
import sys
import subprocess
import tempfile
import threading
import time
import uuid
from tls_identity import identity, pem, serialization
from public_json import public

dll = c.CDLL(str(pathlib.Path(sys.argv[1]).resolve()))
u64, size = c.c_uint64, c.c_size_t
open_client, call, copy, release = (
    dll.toastAccountOpen, dll.toastAccountCall, dll.toastCopy, dll.toastRelease
)
open_client.argtypes = [c.c_char_p, size, c.POINTER(u64)]
call.argtypes = [u64, c.c_char_p, size, c.POINTER(u64)]
copy.argtypes = [u64, c.c_void_p, size, c.POINTER(size)]
release.argtypes = [u64]


def invoke(fn, args, data, status=0):
    raw = json.dumps(data).encode()
    result = u64(123)
    got = fn(*args, raw, len(raw), c.byref(result))
    assert got == status, (data.get("op"), got, status)
    if status:
        assert not result.value
        return
    return result.value


def operation(client, op, status=0, **fields):
    result = invoke(call, [client], dict(op=op, **fields), status)
    if status:
        return
    length = size()
    assert copy(result, None, 0, c.byref(length)) == 0
    buf = c.create_string_buffer(length.value)
    assert copy(result, buf, length.value, c.byref(length)) == 0
    assert release(result) == 0 and release(result) != 0
    return json.loads(buf.raw)


def uid():
    return str(uuid.uuid4())


def token():
    return secrets.token_urlsafe(32)


class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def auth(self):
        return (
            self.headers.get("Authorization") == "Bearer " + state["access"]
            and not state["revoked"]
        )

    def do_GET(self):
        if self.path == "/.well-known/toastram-configuration":
            return self.send(
                200,
                dict(
                    protocol="toastram.account-device",
                    version=1,
                    issuer=origin,
                    verification_uri=origin + "/device",
                    token_endpoint=state.get("endpoint", origin + "/v1/auth/token"),
                    user_endpoint=origin + "/v1/auth/me",
                    device_authorization_endpoint=origin + "/v1/auth/device",
                    revocation_endpoint=origin + "/v1/auth/revoke",
                    scopes_supported=["profile", "persona", "memory"],
                    grant_types_supported=[
                        "refresh_token",
                        "urn:ietf:params:oauth:grant-type:device_code",
                    ],
                ),
            )
        if not self.auth():
            return self.send(401, {"error": "invalid_token"})
        if self.path.endswith("/me"):
            if state.get("me_failure"):
                return self.send(state["me_failure"], {"error": "fixture_failure"})
            return self.send(
                200,
                dict(
                    account_id=state["account"],
                    device_id=device,
                    username="fixture",
                    scope="profile persona memory",
                ),
            )
        if self.path.endswith("/personas"):
            return self.send(200, {"personas": [persona]})
        if self.path.endswith("/personas/" + persona["id"]):
            return self.send(200, {"persona": persona})
        if self.path.endswith("/personas/active"):
            return self.send(200, {"persona": persona})
        if self.path == "/v1/auth/personas/"+persona["id"]+"/photo":
            body=photo_bytes+(b"changed" if state.get("bad_photo") else b"")
            self.send_response(200);self.send_header("Content-Type","image/png");self.send_header("ETag",'"'+photo_hash+'"');self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
        visual_base="/v1/auth/personas/"+persona["id"]+"/visuals"
        if self.path == visual_base:
            return self.send(200, {"visuals":state.get("visual_metadata", visual_metadata)})
        if self.path in (visual_base+"/avatar", visual_base+"/sprites"):
            is_atlas = self.path.endswith("/sprites")
            body, digest = (state.get("atlas_bytes",atlas_bytes), state.get("atlas_hash",atlas_hash)) if is_atlas else (visual_bytes, visual_hash)
            body += b"changed" if state.get("bad_visual") else b""
            self.send_response(200)
            self.send_header("Content-Type","image/png")
            self.send_header("ETag",'"'+digest+'"')
            if state.get("oversize_visual"):
                self.send_header("Content-Length",str(len(body) + 8*1024*1024))
                self.end_headers()
                return
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return self.send(404, {"error": "persona_not_found"})

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("/device"):
            return self.send(
                200,
                dict(
                    device_code=device_secret,
                    user_code="ABCD-EFGH",
                    verification_uri=origin + "/device",
                    verification_uri_complete=origin + "/device?code=ABCD-EFGH",
                    expires_in=state.get("ttl", 30),
                    interval=1,
                ),
            )
        if self.path.endswith("/token"):
            state["polls"] += 1
            if data.get("grant_type") == "refresh_token":
                if data["refresh_token"] != state["refresh"] or state["revoked"]:
                    return self.send(400, {"error": "invalid_grant"})
                if state.get("interrupt"):
                    state["refresh"] = token()
                    self.close_connection = True
                    return
            else:
                assert data["device_code"] == device_secret
                if state.get("decision"):
                    code = state["decision"]
                    return self.send(
                        429 if code == "slow_down" else 400, {"error": code}
                    )
            state.update(access=token(), refresh=token())
            return self.send(
                200,
                dict(
                    access_token=state["access"],
                    refresh_token=state["refresh"],
                    device_id=device,
                    token_type="Bearer",
                    expires_in=state.pop("access_ttl", 900),
                    scope="profile persona memory",
                ),
            )
        if not self.auth():
            return self.send(401, {"error": "invalid_token"})
        if self.path.endswith("/revoke"):
            assert data["device_id"] == device
            state["revoked"] = True
            return self.send(200, {"revoked": True})
        if self.path.endswith("/prepare"):
            if data["memory_limit"]:
                assert data["memory_limit"] == 20
                if data["memory_query"] == "classic fixture":
                    assert "retrieval_mode" not in data
                else:
                    assert data["retrieval_mode"] == "semantic_hybrid"
            else:
                assert "retrieval_mode" not in data
            items = data["messages"] or [{"role": "system", "content": "{[persona]}"}]
            messages = [
                dict(item, content="server prepared")
                if item["role"] == "system"
                else item
                for item in items
            ]
            return self.send(
                200, dict(messages=messages, persona_id=persona["id"], memory_count=0)
            )
        if self.path.endswith("/personas/create"):
            assert data["mode"] == "blank" or (
                data["mode"] == "generate" and data["model"] == "fixture"
            )
            return self.send(201, {"persona": persona})
        if data.get("persona_id") != persona["id"]:
            if "/memories/" in self.path:
                return self.send(400, {"error": "invalid_query_or_persona"})
            return self.send(404, {"error": "persona_not_found"})
        if self.path.endswith("/evidence/store") or self.path.endswith("/evidence/load"):
            key = ("answer_evidence", state["account"], data["persona_id"],
                   data["answer_id"], data["revision"])
            if self.path.endswith("/store"):
                existing = rows.setdefault(key, data["evidence"])
                return self.send(200, {"stored": existing == data["evidence"]})
            return self.send(200, {"evidence": rows.get(key)})
        if self.path.endswith("/activate"):
            return self.send(200, {"persona": dict(persona, active=True)})
        if self.path.endswith("/update"):
            if data["expected_revision"] != 1:
                return self.send(409, {"error": "revision_conflict"})
            return self.send(
                200, {"persona": dict(persona, revision=2, profile=data["profile"])}
            )
        if self.path.endswith("/save"):
            rows[(state["account"], data["persona_id"])] = dict(
                id=memory, body=data["content"], score=1, weight=data["weight"]
            )
            return self.send(201, dict(saved=True, memory_id=memory))
        if self.path.endswith("/search"):
            hit = rows.get((state["account"], data["persona_id"]))
            return self.send(
                200, dict(count=int(hit is not None), memories=[hit] if hit else [])
            )
        if self.path.endswith("/memories/delete"):
            slot = (state["account"], data["persona_id"])
            hit = rows.get(slot)
            deleted = bool(hit and hit["id"] == data["memory_id"])
            if deleted:
                del rows[slot]
            return self.send(200, dict(deleted=deleted))
        if self.path.endswith("/delete"):
            return self.send(200, dict(deleted=True))
        return self.send(404, {})


rows = {}
device, memory, device_secret = uid(), uid(), token()
persona = dict(id=uid(), name="", profile="", state="blank", revision=1, photo_revision=0, photo_sha256=None)
visual_bytes=base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2uoAAAAASUVORK5CYII=")
visual_hash=hashlib.sha256(visual_bytes).hexdigest()
def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind+data))
# Valid RGBA PNG with a private ancillary chunk to exercise the full 8 MiB transfer.
photo_bytes=b"\x89PNG\r\n\x1a\n"+png_chunk(b"IHDR",struct.pack(">IIBBBBB",1,1,8,6,0,0,0))+png_chunk(b"IDAT",zlib.compress(b"\x00\xff\x00\x00\xff"))+png_chunk(b"IEND",b"")
photo_hash=hashlib.sha256(photo_bytes).hexdigest()
atlas_header = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB",2448,1440,8,6,0,0,0))
atlas_data = png_chunk(b"IDAT", zlib.compress((b"\0"+b"\x01\x02\x03\xff"*2448)*1440))
atlas_end = png_chunk(b"IEND", b"")
atlas_bytes = atlas_header + atlas_data + png_chunk(b"raNd", b"\0"*(8*1024*1024-len(atlas_header+atlas_data+atlas_end)-12)) + atlas_end
assert len(atlas_bytes)==8*1024*1024
atlas_hash=hashlib.sha256(atlas_bytes).hexdigest()
states = "idle thinking happy upset searching approval_wait listening talking memory eye_roll facepalm laughing smug surprised yawning waving arms_crossed".split()
timing = dict(zip(states, (155,180,130,175,190,210,165,135,170,170,200,125,190,140,230,150,200)))
manifest = dict(states=states,custom=[],fallback="idle",frames={
    s:[dict(x=i*144,y=r*180,w=144,h=180,ms=timing[s]) for r in range(8)]
    for i,s in enumerate(states)})
one_shot = ["happy","upset"]+states[9:]
version = "toastram.avatar-animation-selection.v2"
selection = dict(version=version,states=states,fallback="idle",
    profiles=["balanced","reserved","playful","expressive"],default_profile="balanced",
    host_phases=["idle","listening","thinking","searching","memory","approval_wait","responding"],
    cue=dict(version=version,affect="neutral joy amusement warmth curiosity confusion annoyance sadness sarcasm excitement".split()+states[9:]),
    cue_scope="current_response_only",
    model_instruction="Optionally supply one structured affect cue alongside your normal response using the advertised enum. Choose an affect consistent with your own persona and this response. Never insert the cue into visible reply text. Do not claim tool or approval states.",
    max_cues_per_response=1,extra_inference_required=False)
playback = dict(version="toastram.avatar-playback.v2",frame_count_per_state=8,frame_ms=timing,
    blend_ms=120,one_shot=one_shot,loop=[s for s in states if s not in one_shot],
    interrupt="host_priority_immediate_cut",clock="host_monotonic_integer_ms",
    transition="two_existing_atlas_frames_crossfade")
visual_metadata = dict(revision=1,avatar=dict(sha256=visual_hash,mime="image/png"),
    sprites=dict(sha256=atlas_hash,mime="image/png"),manifest=manifest,
    studio_review=dict(schema="toastram.avatar-owner-review.v2",persona_id=persona["id"],
        preview_sha256=visual_hash,atlas_sha256=atlas_hash,report_sha256="c"*64,policy_sha256="d"*64,revision=0,policy_revision=1,project="fixture",job="fixture",
        animation_selection=selection,animation_playback=playback))
state = dict(account=uid(), access=token(), refresh=token(), revoked=False, polls=0)
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    ca = identity("Account disposable CA")
    key, cert = identity("Loopback", ca)
    (root / "cert").write_bytes(cert.public_bytes(pem))
    (root / "key").write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert", root / "key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"https://127.0.0.1:{server.server_port}"
    options = dict(origin=origin, caPem=ca[1].public_bytes(pem).decode())
    invoke(open_client, [], dict(options, origin=origin.replace("https", "http")), 2)
    invoke(
        open_client,
        [],
        dict(options, origin=origin.replace("127.0.0.1", "localhost")),
        4,
    )
    invoke(open_client, [], dict(origin=origin), 4)
    state["endpoint"] = "https://other.invalid/v1/auth/token"
    invoke(open_client, [], options, 2)
    del state["endpoint"]
    client = invoke(open_client, [], options)
    try:
        operation(client, "restoreSession", 9)

        def authorize():
            meta = operation(client, "authorize", deviceName="disposable fixture")
            assert device_secret not in str(meta) and meta["interval"] == 5
            before = state["polls"]
            operation(client, "pollAuthorization", 5)
            assert before == state["polls"]
            time.sleep(5.1)

        state["ttl"] = 1
        operation(client, "authorize", deviceName="expiring")
        time.sleep(1.1)
        operation(client, "pollAuthorization", 8)
        state.pop("ttl")
        for decision, expected in [
            ("authorization_pending", 5),
            ("access_denied", 7),
            ("expired_token", 8),
            ("slow_down", 6),
        ]:
            authorize()
            state["decision"] = decision
            operation(client, "pollAuthorization", expected)
            if decision == "slow_down":
                operation(client, "pollAuthorization", 5)
        state.pop("decision")

        # Once issuance succeeds, retries must verify/store the same tokens,
        # never redeem the consumed device grant a second time.
        authorize()
        state["me_failure"] = 503
        before = state["polls"]
        operation(client, "pollAuthorization", 1503)
        assert state["polls"] == before + 1
        operation(client, "pollAuthorization", 1503)
        assert state["polls"] == before + 1
        state.pop("me_failure")
        recovered = operation(client, "pollAuthorization")
        assert recovered["accountId"] == state["account"]
        assert state["polls"] == before + 1
        operation(client, "pollAuthorization", 8)

        # Terminal authorization failures discard retained credentials.
        authorize()
        state["me_failure"] = 401
        before = state["polls"]
        operation(client, "pollAuthorization", 9)
        state.pop("me_failure")
        operation(client, "pollAuthorization", 8)
        assert state["polls"] == before + 1

        # A transient error cannot extend the issued credential's lifetime.
        authorize()
        state["access_ttl"] = 1
        state["me_failure"] = 503
        before = state["polls"]
        operation(client, "pollAuthorization", 1503)
        state.pop("me_failure")
        time.sleep(1.1)
        operation(client, "pollAuthorization", 8)
        assert state["polls"] == before + 1

        authorize()
        state["access_ttl"] = 10
        account = operation(client, "pollAuthorization")
        assert account["accountId"] == state["account"] and set(account) == {
            "accountId",
            "deviceId",
            "scope",
            "username",
        }
        previous_refresh = state["refresh"]
        assert operation(client, "getIdentity") == account
        assert previous_refresh != state["refresh"], (
            "near-expiry access did not rotate automatically"
        )
        assert operation(client, "listPersonas") == public([persona])
        assert operation(client, "getPersona", personaId=persona["id"]) == public(persona)
        metadata=operation(client,"personaVisuals",personaId=persona["id"])
        assert metadata==public(visual_metadata)
        atlas_args=dict(personaId=persona["id"],kind="sprites",sha256=atlas_hash,mime="image/png")
        atlas_result=operation(client,"visualAsset",**atlas_args)
        assert base64.b64decode(atlas_result["dataBase64"],validate=True)==atlas_bytes
        assert len(atlas_result["dataBase64"])==4*((len(atlas_bytes)+2)//3)
        assert atlas_result["sha256"]==atlas_hash and atlas_result["mime"]=="image/png"
        state["oversize_visual"]=True
        operation(client,"visualAsset",3,**atlas_args)
        state.pop("oversize_visual")
        operation(client,"visualAsset",3,**dict(atlas_args,kind="expansion"))
        operation(client,"expansionManifest",3,personaId=persona["id"])
        state["visual_metadata"]=dict(revision=7,avatar=None,sprites=None,manifest=None)
        assert operation(client,"personaVisuals",personaId=persona["id"])["revision"]==7
        for field in ("manifest","studio_review"):
            broken=deepcopy_module.deepcopy(visual_metadata)
            broken[field]=None
            state["visual_metadata"]=broken
            operation(client,"personaVisuals",3,personaId=persona["id"])
        broken=deepcopy_module.deepcopy(visual_metadata)
        broken["manifest"]["frames"]["arms_crossed"][7]["x"]=0
        state["visual_metadata"]=broken
        operation(client,"personaVisuals",3,personaId=persona["id"])
        state.pop("visual_metadata")
        photo=operation(client,"personaPhoto",personaId=persona["id"],sha256=photo_hash)
        assert base64.b64decode(photo["dataBase64"],validate=True)==photo_bytes
        operation(client,"personaPhoto",3,personaId=persona["id"],sha256="0"*64)
        state["bad_photo"]=True
        operation(client,"personaPhoto",3,personaId=persona["id"],sha256=photo_hash)
        state["bad_photo"]=False
        operation(client,"personaPhoto",12,personaId=uid(),sha256=photo_hash)
        visual_args=dict(personaId=persona["id"],kind="avatar",sha256=visual_hash,mime="image/png")
        result=operation(client,"visualAsset",**visual_args)
        assert base64.b64decode(result["dataBase64"],validate=True)==visual_bytes
        assert result["sha256"]==visual_hash and result["mime"]=="image/png"
        operation(client,"visualAsset",3,**dict(visual_args,sha256="0"*64))
        state["bad_visual"]=True
        operation(client,"visualAsset",3,**visual_args)
        state["bad_visual"]=False
        operation(client,"visualAsset",12,**dict(visual_args,personaId=uid()))
        operation(client,"personaVisuals",12,personaId=uid())
        operation(client,"visualAsset",3,**dict(visual_args,kind="../avatar"))
        operation(client,"visualAsset",3,**dict(visual_args,mime="text/html"))
        # HD is allowed only after verified same-persona/same-hash metadata.
        compressor=zlib.compressobj()
        hd_stream=[]
        row=b"\0"+b"\x01\x02\x03\xff"*9792
        for _ in range(5760):
            part=compressor.compress(row)
            if part:hd_stream.append(part)
        hd_stream.append(compressor.flush())
        header=b"\x89PNG\r\n\x1a\n"+png_chunk(b"IHDR",struct.pack(">IIBBBBB",9792,5760,8,6,0,0,0))
        compressed=png_chunk(b"IDAT",b"".join(hd_stream));end=png_chunk(b"IEND",b"")
        hd_bytes=header+compressed+png_chunk(b"raNd",b"\0"*(64*1024*1024-len(header+compressed+end)-12))+end
        hd_hash=hashlib.sha256(hd_bytes).hexdigest()
        state["atlas_bytes"]=hd_bytes;state["atlas_hash"]=hd_hash
        state["oversize_visual"]=True
        operation(client,"visualAsset",3,personaId=persona["id"],kind="sprites",sha256=hd_hash,mime="image/png")
        state.pop("oversize_visual")
        hd=deepcopy_module.deepcopy(visual_metadata);hd["sprites"].update(sha256=hd_hash,quality="hd",frame_size=[576,720])
        for frames in hd["manifest"]["frames"].values():
            for cell in frames:
                for k in ("x","y","w","h"):cell[k]*=4
        original=hd.pop("studio_review")
        for kind in ("portable_import","owner_upload"):
            metadata=deepcopy_module.deepcopy(hd)
            provenance=dict(schema="toastram.avatar-portable.v1" if kind=="portable_import" else "toastram.avatar-owner-upload.v1",preview_sha256=visual_hash,atlas_sha256=hd_hash,animation_selection=selection,animation_playback=playback)
            if kind=="owner_upload":provenance.update(persona_id=persona["id"],package_sha256="c"*64)
            metadata[kind]=provenance;state["visual_metadata"]=metadata
            assert operation(client,"personaVisuals",personaId=persona["id"])==public(metadata)
        result=operation(client,"visualAsset",personaId=persona["id"],kind="sprites",sha256=hd_hash,mime="image/png")
        assert len(result["dataBase64"])==89478488
        assert hashlib.sha256(base64.b64decode(result["dataBase64"],validate=True)).hexdigest()==hd_hash
        state["oversize_visual"]=True
        operation(client,"visualAsset",3,personaId=persona["id"],kind="sprites",sha256=hd_hash,mime="image/png")
        state.pop("oversize_visual")
        for k in ("visual_metadata","atlas_bytes","atlas_hash"):state.pop(k)
        assert operation(client,"personaVisuals",personaId=persona["id"])==public(visual_metadata)
        assert operation(client, "createBlankPersona", activate=True)["name"] == ""
        assert (
            operation(client, "generatePersona", model="fixture", activate=True)["id"]
            == persona["id"]
        )
        assert operation(client, "activatePersona", personaId=persona["id"])["active"]
        assert (
            operation(
                client,
                "updatePersona",
                personaId=persona["id"],
                name="",
                profile="edited",
                expectedRevision=1,
                actor="user",
            )["revision"]
            == 2
        )
        operation(
            client,
            "deletePersona",
            3,
            personaId=persona["id"],
            expectedRevision=2,
            confirm="no",
        )
        assert operation(
            client,
            "deletePersona",
            personaId=persona["id"],
            expectedRevision=2,
            confirm="DELETE",
        )
        assert operation(client, "activePersona") == public(persona)
        answer = uid()
        key = dict(personaId=persona["id"], answerId=answer, revision=1)
        evidence = {"answer_id": answer, "revision": 1, "sources": []}
        assert operation(client, "storeEvidence", evidence=evidence, **key) == {"stored": True}
        assert operation(client, "loadEvidence", **key) == {"evidence": evidence}
        assert operation(client, "loadEvidence", **dict(key, revision=2)) == {"evidence": None}

        assert (
            operation(
                client, "saveMemory", personaId=persona["id"], content="m", weight=0.5
            )
            == memory
        )
        assert (
            operation(client, "searchMemories", personaId=persona["id"], query="m", limit=1)[
                0
            ]["id"]
            == memory
        )
        operation(client, "searchMemories", 1400, personaId=uid(), query="m", limit=1)
        operation(
            client,
            "updatePersona",
            10,
            personaId=persona["id"],
            name="x",
            profile="",
            expectedRevision=0,
            actor="user",
        )
        assert (
            operation(
                client,
                "prepareChat",
                personaId=persona["id"],
                messages=[],
                memoryQuery="",
                memoryLimit=0,
            )["messages"][0]["content"]
            == "server prepared"
        )
        for query, extra in (
            ("classic fixture", {}),
            ("hybrid fixture", {"retrievalMode": "semantic_hybrid"}),
        ):
            prepared = operation(client, "prepareChat", personaId=persona["id"],
                                 messages=[], memoryQuery=query, memoryLimit=20, **extra)
            assert prepared["messages"][0]["content"] == "server prepared"
        # Another issuer (even with the same CA) cannot restore this device.
        old_origin = origin
        other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        other.socket = tls.wrap_socket(other.socket, server_side=True)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        try:
            origin = f"https://127.0.0.1:{other.server_port}"
            foreign = invoke(open_client, [], dict(options, origin=origin))
            operation(foreign, "restoreSession", 9)
            release(foreign)
        finally:
            origin = old_origin
            other.shutdown()
            other.server_close()
        if len(sys.argv) > 2:
            prefs = root / "account-selection.json"
            prefs.write_text(json.dumps(options), encoding="utf-8")
            subprocess.run(
                [
                    str(pathlib.Path(sys.argv[2]).resolve()),
                    "--account-loopback",
                    str(prefs),
                ],
                cwd=tmp,
                check=True,
                timeout=60,
            )
        old = state["refresh"]
        release(client)
        client = invoke(open_client, [], options)
        operation(client, "restoreSession")
        assert old != state["refresh"]
        # A successful rotation followed by failed /me verification keeps a
        # secure successor journal. Retrying never consumes the predecessor again.
        state["me_failure"] = 503
        before = state["polls"]
        predecessor = state["refresh"]
        operation(client, "restoreSession", 1503)
        assert state["refresh"] != predecessor
        successor = state["refresh"]
        operation(client, "restoreSession", 1503)
        assert state["polls"] == before + 1 and state["refresh"] == successor
        release(client)
        client = invoke(open_client, [], options)
        state.pop("me_failure")
        # A distinct process recovers solely from the OS credential store.
        recovery_script = r"""
import ctypes as c, json, pathlib, sys
lib = c.CDLL(str(pathlib.Path(sys.argv[1]).resolve()))
lib.toastAccountOpen.argtypes = [c.c_char_p, c.c_size_t, c.POINTER(c.c_uint64)]
lib.toastAccountCall.argtypes = [c.c_uint64, c.c_char_p, c.c_size_t, c.POINTER(c.c_uint64)]
lib.toastRelease.argtypes = [c.c_uint64]
raw = sys.stdin.buffer.read()
client, result = c.c_uint64(), c.c_uint64()
assert lib.toastAccountOpen(raw, len(raw), c.byref(client)) == 0
try:
    command = b'{"op":"restoreSession"}'
    assert lib.toastAccountCall(client.value, command, len(command), c.byref(result)) == 0
    assert lib.toastRelease(result.value) == 0
finally:
    lib.toastRelease(client.value)
"""
        subprocess.run([sys.executable, "-c", recovery_script, str(pathlib.Path(sys.argv[1]).resolve())],
                       input=json.dumps(options).encode(), check=True, timeout=30)
        assert state["polls"] == before + 1 and state["refresh"] == successor
        operation(client, "restoreSession")  # A verified normal record rotates normally.

        # Expired pending access rotates its saved successor, not its predecessor.
        state["access_ttl"] = 1
        state["me_failure"] = 503
        before = state["polls"]
        operation(client, "restoreSession", 1503)
        time.sleep(1.1)
        state.pop("me_failure")
        operation(client, "restoreSession")
        assert state["polls"] == before + 2

        # A terminal verification rejection quarantines the journal.
        state["me_failure"] = 401
        before = state["polls"]
        operation(client, "restoreSession", 9)
        state.pop("me_failure")
        operation(client, "restoreSession", 9)
        assert state["polls"] == before + 1
        authorize()
        operation(client, "pollAuthorization")
        # Simulate another process already consuming the stored predecessor.
        state["refresh"] = token()
        operation(client, "restoreSession", 9)
        authorize()
        operation(client, "pollAuthorization")
        state["revoked"] = True
        operation(client, "activePersona", 9)
        operation(client, "restoreSession", 9)
        state["revoked"] = False
        authorize()
        operation(client, "pollAuthorization")
        assert operation(
            client, "deleteMemory", personaId=persona["id"], memoryId=memory
        )
        operation(
            client,
            "saveMemory",
            personaId=persona["id"],
            content="account one",
            weight=0.5,
        )
        state["interrupt"] = True
        operation(client, "restoreSession", 4)
        release(client)
        client = invoke(open_client, [], options)
        before = state["polls"]
        operation(client, "restoreSession", 9)
        assert state["polls"] == before
        state.pop("interrupt")
        authorize()
        operation(client, "pollAuthorization")
        state["account"] = uid()
        operation(client, "restoreSession", 9)
        authorize()
        operation(client, "pollAuthorization")
        assert (
            operation(
                client, "searchMemories", personaId=persona["id"], query="account one", limit=1
            )
            == []
        )
        assert not operation(
            client, "deleteMemory", personaId=persona["id"], memoryId=memory
        )
        operation(client, "signOut")
        assert state["revoked"]
        operation(client, "getIdentity", 9)
        operation(client, "restoreSession", 9)
    finally:
        operation(client, "forgetLocal")
        release(client)
        server.shutdown()
        server.server_close()
print("PASS: account ABI and disposable HTTPS session lifecycle")
