"""The SDK reset's rename table (ToastRAM contract V2, section 12, step 3).

    python scripts/rename_table.py            write docs/SDK_RENAME_TABLE.md
    python scripts/rename_table.py --check    fail if it is out of date

Generated from what the SDK exposes today, so nothing can be missed: the C
functions and constants (schema/function-schema.json), the return codes (the
C ABI's error mapping), the account call's ops and their fields, the
conversation actions and the relay call's ops (the Rust enums the JSON is
parsed into). Every old name gets a row. New names follow section 9.1; the
mechanical rule (snake_case to camelCase) applies unless OVERRIDES says
otherwise, and every override is listed as a decision for the owner.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "SDK_RENAME_TABLE.md"
FFI = ROOT / "crates" / "toastlink-ffi" / "src"
CORE = ROOT / "crates" / "toastlink-core" / "src"

# C functions: area word after the prefix (section 9.1). None = removed.
FUNCTIONS = {
    "toast_account_v2_open": ("toastAccountOpen", ""),
    "toast_account_v2_call": ("toastAccountCall", ""),
    "toast_account_v2_forget_local": ("toastAccountForgetLocal", ""),
    "toast_account_v2_conversation_events": ("toastConversationEvents",
                                             "D2: conversations get their own area word"),
    "toast_account_v2_last_error": ("toastLastError",
                                    "D2: works on account and relay handles, so no area word"),
    "toast_account_v2_copy": (None, "replaced by toastCopy (same signature)"),
    "toast_account_v2_release": (None, "replaced by toastRelease (same signature)"),
    "toast_relay_v1_open": ("toastRelayOpen", ""),
    "toast_relay_v1_call": ("toastRelayCall", ""),
    "toast_relay_v1_chat": ("toastRelayChat", ""),
    "toast_relay_v1_next": ("toastRelayNext", ""),
    "toast_relay_v1_cancel": ("toastRelayCancel", ""),
}

CONSTANTS = {
    "TOAST_ACCOUNT_RESYNC_REQUIRED": ("TOAST_RESYNC_REQUIRED", "return code; one list for every area (D3)"),
    "TOAST_ACCOUNT_STALE_SESSION": ("TOAST_STALE_SESSION", "return code; one list for every area (D3)"),
    "TOAST_OP_WAIT": ("TOAST_WAIT", "same value 18 as TOAST_RELAY_WAIT: merged (D3)"),
    "TOAST_RELAY_WAIT": ("TOAST_WAIT", "same value 18 as TOAST_OP_WAIT: merged (D3)"),
    "TOAST_OP_END": ("TOAST_END", "same value 19 as TOAST_RELAY_END: merged (D3)"),
    "TOAST_RELAY_END": ("TOAST_END", "same value 19 as TOAST_OP_END: merged (D3)"),
}

# Return codes (crates/toastlink-ffi/src/account.rs, fn error). Today only
# 16 and 17 have names; section 9.1 wants every value named (D3).
CODE_NAMES = {
    0: "TOAST_OK", 2: "TOAST_ORIGIN", 3: "TOAST_MISUSE", 4: "TOAST_TRANSPORT",
    5: "TOAST_PENDING", 6: "TOAST_SLOW_DOWN", 7: "TOAST_DENIED", 8: "TOAST_EXPIRED",
    9: "TOAST_LOGIN_REQUIRED", 10: "TOAST_CONFLICT", 11: "TOAST_NO_ACTIVE_PERSONA",
    12: "TOAST_NOT_FOUND", 13: "TOAST_STORAGE", 14: "TOAST_INTERNAL", 15: "TOAST_QUOTA",
    16: "TOAST_RESYNC_REQUIRED", 17: "TOAST_STALE_SESSION", 18: "TOAST_WAIT", 19: "TOAST_END",
    1000: "TOAST_HTTP_BASE",
}
CODE_MEANING = {
    0: "success", 2: "untrusted or invalid origin / CA", 3: "invalid input, wrong handle kind, or misuse",
    4: "network or TLS failure", 5: "sign-in not approved yet", 6: "slow down", 7: "denied",
    8: "expired", 9: "sign in again", 10: "conflict", 11: "no active persona", 12: "not found",
    13: "local storage (vault) failure", 14: "internal failure (a caught panic)", 15: "quota",
    16: "resync required", 17: "stale session", 18: "nothing within waitMs", 19: "direction ended",
    1000: "1000 + HTTP status: any other refusal (TOAST_HTTP_BASE + status)",
}

# Account ops whose mechanical name is vague once ops from every feature
# sit side by side (section 9.1: choose a more descriptive name). D4.
OPS = {
    "blank": "createBlankPersona",
    "generate": "generatePersona",
    "activate": "activatePersona",
    "update": "updatePersona",
    "persona": "getPersona",
    "visuals": "personaVisuals",
    "search": "searchMemories",
    "prepare": "prepareChat",
    "identity": "getIdentity",
    "poll": "pollAuthorization",
    "restore": "restoreSession",
    "disconnect": "signOut",
    "service_discovery": None,
    "service_call": None,
    "service_events": None,
}
OP_NOTES = {
    "service_discovery": "removed: superseded by capabilities/services and toastOp* (contract V2)",
    "service_call": "removed: superseded by toastOp* (contract V2)",
    "service_events": "removed: superseded by subscription channels (contract V2, section 5.7)",
    "forget_local": "kept as an op beside toastAccountForgetLocal (offline variant); see D4",
}

NAME_FUNCTION = re.compile(r"toast[A-Z][A-Za-z0-9]*")
NAME_CONSTANT = re.compile(r"TOAST_[A-Z0-9_]+")
NAME_JSON = re.compile(r"[a-z][A-Za-z0-9]*")


def camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part[:1].upper() + part[1:] for part in rest)


def snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def enum_body(text: str, header: str) -> str:
    start = text.index(header)
    depth, i = 0, text.index("{", start)
    for j in range(i, len(text)):
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        if depth == 0:
            return text[i + 1:j]
    raise ValueError("unbalanced " + header)


def variants(body: str) -> list[tuple[str, list[str]]]:
    """Variants of a serde enum and their field names (comments dropped)."""
    body = re.sub(r"//[^\n]*", "", body)
    out, i = [], 0
    pattern = re.compile(r"\s*([A-Z][A-Za-z0-9]*)\s*(\{|,|$)")
    while i < len(body):
        m = pattern.match(body, i)
        if not m:
            break
        name, after = m.group(1), m.group(2)
        i = m.end()
        fields = []
        if after == "{":
            depth, j = 1, i
            while depth:
                depth += {"{": 1, "}": -1}.get(body[j], 0)
                j += 1
            fields = re.findall(r"(?:^|,)\s*(?:#\[[^\]]*\]\s*)*([a-z_][a-z0-9_]*)\s*:", body[i:j - 1])
            i = j
            while i < len(body) and body[i] in " \t\r\n,":
                i += 1
        out.append((name, fields))
    return out


def struct_fields(text: str, header: str) -> list[str]:
    return re.findall(r"pub\s+([a-z_][a-z0-9_]*)\s*:", enum_body(text, header))


def gather() -> dict:
    schema = json.loads((ROOT / "schema" / "function-schema.json").read_text(encoding="utf-8"))
    account = (FFI / "account.rs").read_text(encoding="utf-8")
    relay = (FFI / "relay.rs").read_text(encoding="utf-8")
    core = (CORE / "account.rs").read_text(encoding="utf-8")
    codes = sorted({int(n) for n in re.findall(r"=>\s*(\d+)", enum_body(account, "fn error(e: Error) -> i32"))})
    return {
        "functions": schema["functions"],
        "constants": schema["constants"],
        "codes": codes,
        "ops": [(snake(n), [f for f in fs]) for n, fs in variants(enum_body(account, "enum Op {"))],
        "relay_ops": [(snake(n), fs) for n, fs in variants(enum_body(relay, "enum Op {"))],
        "actions": [snake(n) for n, _ in variants(enum_body(core, "pub enum ConversationOp {"))],
        "turn": struct_fields(core, "pub struct Turn {"),
        # Field names as the JSON spells them (serde renames applied).
        "open": [m.group(1) or m.group(2) for m in re.finditer(
            r'(?:#\[serde\(rename = "([^"]+)"\)\]\s*)?\b([a-z_][a-z0-9_]*)\s*:',
            re.sub(r"//[^\n]*", "", enum_body(account, "struct Open {")))],
        "last_error": re.findall(r'"([a-z_]+)":', re.search(r'json!\(\{"code": code.*?\}\)', account).group(0)),
        "step": struct_fields(core, "pub struct ProposalStep {"),
    }


def build() -> tuple[str, list[str]]:
    data = gather()
    problems: list[str] = []
    rows: dict[str, list] = {k: [] for k in ("functions", "constants", "codes", "ops", "fields", "actions", "relay", "other")}
    new_functions = set()

    for f in data["functions"]:
        old = f["name"]
        if NAME_FUNCTION.fullmatch(old):
            new, note = old, "new in V2; unchanged"
        elif old in FUNCTIONS:
            new, note = FUNCTIONS[old]
        else:
            problems.append(f"no rename decided for function {old}")
            continue
        if new is not None:
            if not NAME_FUNCTION.fullmatch(new):
                problems.append(f"bad function name {new}")
            if new in new_functions:
                problems.append(f"function name used twice: {new}")
            new_functions.add(new)
        rows["functions"].append((old, new, note))

    for c in data["constants"]:
        old = c["name"]
        new, note = CONSTANTS.get(old, (old, "unchanged"))
        if not NAME_CONSTANT.fullmatch(new):
            problems.append(f"bad constant name {new}")
        rows["constants"].append((old, new, c["value"], note))

    for code in [0] + data["codes"] + [18, 19]:
        if code not in CODE_NAMES:
            problems.append(f"no name for return code {code}")
    for code in sorted(CODE_NAMES):
        rows["codes"].append((code, CODE_NAMES[code], CODE_MEANING[code]))

    seen_ops = set()
    for old, fields in data["ops"]:
        new = OPS.get(old, camel(old))
        note = OP_NOTES.get(old, "D4: more descriptive" if old in OPS and OPS[old] else "")
        if new is not None:
            if not NAME_JSON.fullmatch(new):
                problems.append(f"bad op name {new}")
            if new in seen_ops:
                problems.append(f"op name used twice: {new}")
            seen_ops.add(new)
        rows["ops"].append((old, new, note))
        if new is not None:
            for field in fields:
                rows["fields"].append((new, field, camel(field)))
    for field in data["turn"]:
        rows["fields"].append(("personaContext.turn", field, camel(field)))
    for field in data["step"]:
        rows["fields"].append(("personaPropose.steps[]", field, camel(field)))
    for field in data["open"]:
        rows["other"].append(("toastAccountOpen options", field, field if field[0].islower() and "_" not in field else camel(field)))
    for field in data["last_error"]:
        rows["other"].append(("toastLastError result", field, camel(field)))
    for old in data["actions"]:
        rows["actions"].append((old, camel(old)))
    for old, fields in data["relay_ops"]:
        rows["relay"].append((old, camel(old), ", ".join(f"{f} → {camel(f)}" for f in fields) or "none"))
    return render(rows, data), problems


def table(header: list[str], items, code: int) -> str:
    """The first `code` columns are names (code formatting); the rest prose."""
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    for item in items:
        cells = []
        for column, value in enumerate(item):
            if value is None:
                cells.append("**removed**")
            elif column < code and value != "":
                cells.append(f"`{value}`")
            else:
                cells.append(str(value))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def render(rows: dict, data: dict) -> str:
    changed_fields = [r for r in rows["fields"] if r[1] != r[2]]
    unchanged = len(rows["fields"]) - len(changed_fields)
    changed_actions = [r for r in rows["actions"] if r[0] != r[1]]
    out = [
        "# SDK reset: rename table",
        "",
        "Generated by `scripts/rename_table.py` from what the SDK exposes at this",
        "commit (ToastRAM contract V2, section 12, step 3). **For the owner's",
        "review: nothing is renamed until it is approved.** Every current name has",
        "a row. The mechanical rule (section 9.1: `toast` prefix and camelCase for",
        "C functions, `TOAST_` upper case for constants, camelCase for JSON) is",
        "applied unless a decision below says otherwise.",
        "",
        "There is no compatibility layer: old names stop working at the reset",
        "(owner decision 2026-12-17). razGlass changes in the same batch.",
        "",
        "## Decisions to review",
        "",
        "- **D1. Result JSON becomes camelCase too.** Section 9.3 says JSON returned",
        "  by the SDK uses camelCase. Today account results pass the server's",
        "  snake_case through. Proposal: the SDK translates every key in every",
        "  account and relay result, and accepts camelCase in every request,",
        "  except inside data that belongs to someone else, which passes untouched:",
        "  `args`, `options`, `result`, `extensions`, `schemas` (plugin data, as in",
        "  operations), `evidence` (application data), `messages` (chat messages",
        "  in the provider's format), and the relay chat request and its stream",
        "  deltas (provider format). Conversation payload content is the",
        "  application's and stays untouched too. **Question: anything else that",
        "  must not be translated?**",
        "- **D2. Area words.** `toastAccount…`, `toastRelay…`, `toastOp…` as the",
        "  contract shows. Two calls do not fit the account area:",
        "  `toastConversationEvents` (the conversation ABI has its own document",
        "  and its actions already live under the `conversation` op) and",
        "  `toastLastError` (it takes account and relay handles alike).",
        "- **D3. One list of return codes for every area,** each with a name",
        "  (section 9.1: constants upper case). `TOAST_OP_WAIT`/`TOAST_RELAY_WAIT`",
        "  are both 18 and `…_END` both 19, so each pair becomes one constant.",
        "  Code 3 is named `TOAST_MISUSE`: it covers bad input, a wrong handle",
        "  kind and a second concurrent reader. Code 1 is unused and stays unused",
        "  (values are never reused, section 9.7).",
        "- **D4. Descriptive op names** where the mechanical name is vague next to",
        "  everything else (`blank` → `createBlankPersona`, `search` →",
        "  `searchMemories`, `disconnect` → `signOut`, …): 12 rows marked D4.",
        "  Everything else is the mechanical camelCase. The `forgetLocal` op",
        "  stays beside the `toastAccountForgetLocal` function (one needs an open",
        "  handle, the other does not).",
        "- **D5. Headers:** `toast.h` (shared functions and every return code),",
        "  `toast_account.h`, `toast_relay.h`, `toast_op.h`, and the umbrella",
        "  `toastram.h` that includes them all. The C++ wrapper `toastlink.hpp`",
        "  becomes `toastram.hpp` with `toast::account`, `toast::relay`,",
        "  `toast::op`.",
        "- **D6. The library file** is still `toastlink_ffi` (`.dll`/`.so`/`.dylib`)",
        "  from the project's old name. Rename it to `toastram_connect` in the same",
        "  batch? The section 9.1 rules do not cover file names; it is your call.",
        "",
        f"## C functions ({len(rows['functions'])})",
        "",
        table(["Today", "After the reset", "Note"], rows["functions"], 2),
        "",
        f"## Constants ({len(rows['constants'])})",
        "",
        table(["Today", "After the reset", "Value", "Note"], rows["constants"], 3),
        "",
        "## Return codes (D3)",
        "",
        "Values unchanged and append-only (section 9.7).",
        "",
        table(["Value", "Name", "Meaning"], rows["codes"], 2),
        "",
        f"## Account call ops ({len(rows['ops'])}): `{{\"op\": …}}` of `toastAccountCall`",
        "",
        table(["Today", "After the reset", "Note"], rows["ops"], 2),
        "",
        f"## Request fields ({len(changed_fields)} change, {unchanged} already one word)",
        "",
        "Mechanical camelCase; only the fields that change are listed.",
        "",
        table(["Op", "Today", "After the reset"], changed_fields, 3),
        "",
        f"## Conversation actions ({len(rows['actions'])}, {len(changed_actions)} change)",
        "",
        "The `action` of the `conversation` op. Its `args` follow D1.",
        "",
        table(["Today", "After the reset"], changed_actions, 2),
        "",
        f"Unchanged: {', '.join('`' + r[0] + '`' for r in rows['actions'] if r[0] == r[1])}.",
        "",
        f"## Relay call ops ({len(rows['relay'])}): `{{\"op\": …}}` of `toastRelayCall`",
        "",
        table(["Today", "After the reset", "Fields"], rows["relay"], 2),
        "",
        "## Other JSON",
        "",
        "The open options (also taken by `toastAccountForgetLocal`) and the",
        "last-error detail.",
        "",
        table(["Where", "Today", "After the reset"], rows["other"], 3),
        "",
        "## Unchanged values",
        "",
        "Enum values that are already one lowercase word keep their spelling:",
        "visual kinds (`avatar`, `sprites`), actors (`user`, `model`), operation",
        "piece kinds and flags (`toast_op.h`).",
        "",
    ]
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text, problems = build()
    for problem in problems:
        print("FAIL", problem)
    if problems:
        return 1
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print("FAIL docs/SDK_RENAME_TABLE.md is out of date")
            return 1
        print("rename table is current")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"{OUT.relative_to(ROOT)} written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
