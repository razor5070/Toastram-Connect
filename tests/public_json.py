"""What the SDK returns for a wire (snake_case) object: camelCase keys,
except inside data that belongs to someone else (crates/toastlink-ffi/src/keys.rs;
rename table decision D1). The fake servers in these tests speak the wire
format; compare SDK results with public(expected)."""
import re

UNTOUCHED = {"args", "options", "result", "extensions", "schemas", "evidence", "messages",
             "payload", "content", "call", "frames", "frame_ms", "frameMs"}
_SNAKE = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+")


def camel(key):
    if not _SNAKE.fullmatch(key):
        return key
    head, *rest = key.split("_")
    return head + "".join(part[:1].upper() + part[1:] for part in rest)


def public(value):
    if isinstance(value, dict):
        return {camel(k): (v if k in UNTOUCHED else public(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [public(v) for v in value]
    return value
