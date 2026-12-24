"""The SDK's machine-readable function schema (ToastRAM contract V2, section 9.4).

    python scripts/function_schema.py generate
        Rewrite schema/function-schema.json from the public C headers.
    python scripts/function_schema.py check [--library PATH]
        Fail if the committed schema differs from the headers, or (with
        --library) if the built library's exported toast* functions differ
        from the schema. CI runs this after every release build.

The schema lists every public C function (return type, parameter types and
names) and every numeric constant. Each entry carries "since": the SDK
version that introduced it, kept across regenerations (section 9.7, values
are append-only). "schemaId" identifies the exact ABI: a hash over names,
types and constant values only, so documentation and parameter names never
change it. toastVersion() returns the same ID.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schema" / "function-schema.json"
# The C ABI's public headers (toastram.h includes them all; toastram.hpp
# wraps them and adds nothing).
HEADERS = ("toast.h", "toast_account.h", "toast_relay.h", "toast_op.h")
TYPE_WORDS = {"const", "unsigned", "signed", "char", "void", "int", "size_t",
              "int32_t", "uint8_t", "uint32_t", "uint64_t", "int64_t"}
FORMAT = 1


class SchemaError(Exception):
    pass


def sdk_version() -> str:
    with (ROOT / "crates/toastlink-ffi/Cargo.toml").open("rb") as f:
        return tomllib.load(f)["package"]["version"]


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def _param(raw: str) -> dict:
    raw = re.sub(r"\s*\*\s*", "* ", raw.strip()).strip()
    tokens = raw.split()
    if not tokens or raw == "void":
        raise SchemaError("empty parameter")
    name = None
    if len(tokens) > 1 and re.fullmatch(r"[A-Za-z_]\w*", tokens[-1]) and tokens[-1] not in TYPE_WORDS:
        name = tokens.pop()
    kind = " ".join(tokens).replace(" *", "*").strip()
    return {"name": name, "type": kind}


def parse_header(name: str, text: str) -> tuple[list, list]:
    code = _strip_comments(text)
    constants = [
        {"name": m.group(1), "value": int(m.group(2)), "header": name}
        for m in re.finditer(r"^[ \t]*#define[ \t]+(TOAST_[A-Z0-9_]+)[ \t]+([0-9]+)u?\b", code, re.M)
    ]
    flat = " ".join(code.split())
    functions = []
    for m in re.finditer(r"\b(int32_t|uint32_t|uint64_t|void)\s+(toast\w*)\s*\(([^()]*)\)\s*;", flat):
        params = [] if m.group(3).strip() in ("", "void") else [_param(p) for p in m.group(3).split(",")]
        functions.append({"name": m.group(2), "header": name, "returns": m.group(1), "params": params})
    return functions, constants


def schema_id(functions: list, constants: list) -> str:
    """The ABI identity: names, types and values, canonical JSON (keys
    sorted, no spaces; the same bytes as RFC 8785 for this content)."""
    identity = {
        "functions": [{"name": f["name"], "returns": f["returns"],
                       "params": [p["type"] for p in f["params"]]} for f in functions],
        "constants": [{"name": c["name"], "value": c["value"]} for c in constants],
    }
    raw = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "fs-" + hashlib.sha256(raw.encode()).hexdigest()[:16]


def build(previous: dict | None) -> dict:
    version = sdk_version()
    since = {}
    if previous:
        for entry in previous.get("functions", []) + previous.get("constants", []):
            since[entry["name"]] = entry["since"]
    functions, constants = [], []
    for header in HEADERS:
        f, c = parse_header(header, (ROOT / "include" / header).read_text(encoding="utf-8"))
        functions += f
        constants += c
    names = [x["name"] for x in functions + constants]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise SchemaError("declared twice: " + ", ".join(duplicates))
    functions.sort(key=lambda f: f["name"])
    constants.sort(key=lambda c: c["name"])
    for entry in functions + constants:
        entry["since"] = since.get(entry["name"], version)
    return {"format": FORMAT, "sdkVersion": version, "schemaId": schema_id(functions, constants),
            "headers": list(HEADERS), "functions": functions, "constants": constants}


def render(schema: dict) -> str:
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def _cstring(data: bytes, offset: int) -> str:
    return data[offset:data.index(b"\0", offset)].decode("ascii")


def pe_exports(path: Path) -> set[str]:
    """Exported names of a Windows DLL, read from its export directory."""
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise SchemaError("not a PE file")
    sections, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    directories = optional + (96 if struct.unpack_from("<H", data, optional)[0] == 0x10B else 112)
    export_rva = struct.unpack_from("<I", data, directories)[0]
    table = []
    for i in range(sections):
        at = optional + optional_size + 40 * i
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, at + 8)
        table.append((virtual_address, max(virtual_size, raw_size), raw_pointer))

    def offset(rva: int) -> int:
        for address, length, raw in table:
            if address <= rva < address + length:
                return raw + rva - address
        raise SchemaError("address outside every section")

    if not export_rva:
        return set()
    directory = offset(export_rva)
    count, names = struct.unpack_from("<I", data, directory + 24)[0], struct.unpack_from("<I", data, directory + 32)[0]
    base = offset(names)
    return {_cstring(data, offset(struct.unpack_from("<I", data, base + 4 * i)[0])) for i in range(count)}


def exports(path: Path) -> set[str]:
    if path.suffix.lower() == ".dll":
        return pe_exports(path)
    flags = ["-gU"] if path.suffix == ".dylib" else ["-D", "--defined-only"]
    out = subprocess.check_output(["nm", *flags, str(path)], text=True)
    symbols = {line.split()[-1] for line in out.splitlines() if line.split() and line.split()[-2:-1] == ["T"]}
    return {s[1:] if path.suffix == ".dylib" and s.startswith("_") else s for s in symbols}


def check(library: Path | None) -> list[str]:
    problems = []
    committed_text = SCHEMA.read_text(encoding="utf-8") if SCHEMA.exists() else ""
    committed = json.loads(committed_text) if committed_text else None
    fresh = build(committed)
    if render(fresh) != committed_text:
        problems.append("schema/function-schema.json is out of date: run scripts/function_schema.py generate")
    if library is not None:
        exported = {name for name in exports(library) if name.startswith("toast")}
        declared = {f["name"] for f in fresh["functions"]}
        for name in sorted(declared - exported):
            problems.append(f"declared but not exported by {library.name}: {name}")
        for name in sorted(exported - declared):
            problems.append(f"exported by {library.name} but in no public header: {name}")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("generate", "check"))
    parser.add_argument("--library", type=Path)
    args = parser.parse_args(argv)
    if args.command == "generate":
        previous = json.loads(SCHEMA.read_text(encoding="utf-8")) if SCHEMA.exists() else None
        schema = build(previous)
        SCHEMA.parent.mkdir(exist_ok=True)
        SCHEMA.write_text(render(schema), encoding="utf-8", newline="\n")
        print(f"{SCHEMA.relative_to(ROOT)}: {len(schema['functions'])} functions, "
              f"{len(schema['constants'])} constants, {schema['schemaId']}")
        return 0
    problems = check(args.library)
    for problem in problems:
        print("FAIL", problem)
    if not problems:
        print("function schema matches the headers" + (" and the library" if args.library else ""))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
