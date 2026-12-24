"""Build a versioned Connect SDK archive and explicitly publish it to Gitea."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "toastram-connect"
REGISTRY = "https://git.raznet.online"
OWNER = "razor5070"
HEADERS = ("toast.h", "toast_account.h", "toast_relay.h", "toast_op.h", "toastram.h", "toastram.hpp")
# The machine-readable function schema (contract V2, section 9.4).
SCHEMA = "schema/function-schema.json"
# The guides a package user gets: everything needed without the repositories.
DOCS = ("ACCOUNT.md", "RELAY.md", "OPERATIONS.md")
LIBRARIES = {
    "windows": ("toastram_connect.dll", "toastram_connect.dll.lib"),
    "linux": ("libtoastram_connect.so",),
    "macos": ("libtoastram_connect.dylib",),
}
ARCHES = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}


def digest_file(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def identity(root: Path) -> tuple[str, str]:
    """(source commit, package version) of a clean checkout."""
    if git(root, "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("tracked SDK files must be clean before packaging")
    commit = git(root, "rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected a full source commit SHA")
    with (root / "crates/toastlink-ffi/Cargo.toml").open("rb") as f:
        crate_version = tomllib.load(f)["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", crate_version):
        raise ValueError("expected a numeric crate version")
    return commit, f"{crate_version}-dev.{commit}"


def reference_files(root: Path) -> dict:
    """What a developer reads: README, guides, headers and the function schema."""
    files = {f"include/{name}": root / "include" / name for name in HEADERS}
    files["README.md"] = root / "README.md"
    files[SCHEMA] = root / SCHEMA
    for name in DOCS:
        files[f"docs/{name}"] = root / "docs" / name
    return files


def write_archive(path: Path, files: dict, manifest: dict) -> None:
    for source in files.values():
        if not source.is_file() or source.stat().st_size == 0:
            raise ValueError(f"missing or empty SDK file: {source}")
    manifest = {**manifest, "sha256": {name: digest_file(source) for name, source in sorted(files.items())}}
    path.parent.mkdir(parents=True, exist_ok=True)
    # Never silently replace an existing archive.
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, source in sorted(files.items()):
            archive.write(source, name)
        archive.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def docs(root: Path, output: Path) -> Path:
    """The documentation alone, for handing to developers before they get a
    native package: no library, so it is the same on every platform."""
    commit, version = identity(root)
    path = output / f"{PACKAGE}-docs-{version}.zip"
    write_archive(path, reference_files(root),
                  {"package": PACKAGE + "-docs", "version": version, "source_commit": commit})
    return path


def build(root: Path, release: Path, output: Path) -> Path:
    """Package native *host* release output after the caller has built/tested it."""
    commit, version = identity(root)
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}.get(platform.system())
    arch = ARCHES.get(platform.machine().lower())
    if system is None or arch is None:
        raise ValueError("unsupported native packaging host")
    # The caller must have built for this host architecture, not a cross target.
    files = reference_files(root)
    files.update({f"lib/{name}": release / name for name in LIBRARIES[system]})
    path = output / f"{PACKAGE}-{version}-{system}-{arch}.zip"
    write_archive(path, files, {"package": PACKAGE, "version": version, "source_commit": commit,
                                "platform": system, "architecture": arch})
    return path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_archive(path: Path) -> dict:
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        commit = manifest["source_commit"]
        version = manifest["version"]
        system = manifest["platform"]
        arch = manifest["architecture"]
        expected = f"{PACKAGE}-{version}-{system}-{arch}.zip"
        if (manifest["package"] != PACKAGE or not re.fullmatch(r"[0-9a-f]{40}", commit)
                or not re.fullmatch(rf"[0-9]+\.[0-9]+\.[0-9]+-dev\.{commit}", version)
                or system not in LIBRARIES or arch not in ARCHES.values() or path.name != expected):
            raise ValueError("unexpected SDK package identity")
        required = {f"include/{name}" for name in HEADERS}
        required.update(f"lib/{name}" for name in LIBRARIES[system])
        required.update(("README.md", SCHEMA, *(f"docs/{name}" for name in DOCS)))
        hashes = manifest["sha256"]
        if set(hashes) != required or sorted(archive.namelist()) != sorted(required | {"manifest.json"}):
            raise ValueError("unexpected archive contents")
        for name, expected_hash in hashes.items():
            with archive.open(name) as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != expected_hash:
                    raise ValueError(f"checksum mismatch: {name}")
    return manifest


def publish(path: Path, token: str) -> str:
    manifest = validate_archive(path)
    if not token:
        raise ValueError("set TOASTRAM_PACKAGE_TOKEN in the local environment")
    url = f"{REGISTRY}/api/packages/{OWNER}/generic/{PACKAGE}/{manifest['version']}/{path.name}"
    auth = base64.b64encode(f"{OWNER}:{token}".encode()).decode("ascii")
    headers = {"Authorization": f"Basic {auth}"}
    opener = urllib.request.build_opener(NoRedirect())
    local_sha = digest_file(path)
    try:
        with path.open("rb") as source:
            request = urllib.request.Request(url, source, method="PUT", headers={
                **headers, "Content-Type": "application/zip",
                "Content-Length": str(path.stat().st_size),
            })
            with opener.open(request, timeout=300) as response:
                if response.status != 201:
                    raise ValueError(f"unexpected package upload status: {response.status}")
        with opener.open(urllib.request.Request(url, headers=headers), timeout=300) as response:
            if response.status != 200 or hashlib.file_digest(response, "sha256").hexdigest() != local_sha:
                raise ValueError("package uploaded but readback verification failed")
    except urllib.error.HTTPError as exc:
        raise ValueError(f"Gitea returned HTTP {exc.code}; no automatic retry. Check package before retrying.") from None
    except OSError:
        raise ValueError("package transfer outcome uncertain; check registry before retrying") from None
    return url


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    pack = sub.add_parser("build", help="package already-built native release libraries")
    pack.add_argument("--release-dir", type=Path, default=ROOT / "target/release")
    pack.add_argument("--output-dir", type=Path, default=ROOT / "target/sdk-packages")
    reference = sub.add_parser("docs", help="package the documentation alone (no library)")
    reference.add_argument("--output-dir", type=Path, default=ROOT / "target/sdk-packages")
    send = sub.add_parser("publish", help="upload one archive and verify its readback")
    send.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "build":
            path = build(ROOT, args.release_dir, args.output_dir)
            print(f"{digest_file(path)}  {path}")
        elif args.command == "docs":
            path = docs(ROOT, args.output_dir)
            print(f"{digest_file(path)}  {path}")
        else:
            print("Verified:", publish(args.archive, os.environ.get("TOASTRAM_PACKAGE_TOKEN", "")))
    except (ValueError, OSError, KeyError, zipfile.BadZipFile) as exc:
        print(f"Package error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
