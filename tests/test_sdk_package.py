import importlib.util
import io
from pathlib import Path
import tempfile
import json
import unittest
from unittest.mock import patch
import zipfile

SPEC = importlib.util.spec_from_file_location(
    "package_sdk", Path(__file__).resolve().parents[1] / "scripts/package_sdk.py"
)
pkg = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pkg)


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.release = self.root / "target/release"
        self.release.mkdir(parents=True)
        self.out = self.root / "target/packages"
        self.write("crates/toastlink-ffi/Cargo.toml", '[package]\nversion = "0.1.0"')
        self.write("README.md", "SDK")
        self.write(pkg.SCHEMA, "{}")
        for name in pkg.HEADERS:
            self.write("include/" + name, "header")
        for name in pkg.DOCS:
            self.write("docs/" + name, "docs")
        for name in pkg.LIBRARIES["windows"]:
            self.write("target/release/" + name, "test fixture, not native binary")
        self.git = patch.object(pkg, "git", side_effect=["", "a" * 40])
        self.system = patch.object(pkg.platform, "system", return_value="Windows")
        self.machine = patch.object(pkg.platform, "machine", return_value="AMD64")
        for p in (self.git, self.system, self.machine):
            p.start()
            self.addCleanup(p.stop)

    def write(self, name, body):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")

    def test_packaged_sources_exist_in_this_checkout(self):
        # The fixture above writes fake files; this catches a renamed or
        # missing real doc, header or schema before a package build does.
        for path in ([pkg.ROOT / "README.md", pkg.ROOT / pkg.SCHEMA]
                     + [pkg.ROOT / "include" / name for name in pkg.HEADERS]
                     + [pkg.ROOT / "docs" / name for name in pkg.DOCS]):
            self.assertTrue(path.is_file() and path.stat().st_size > 0, str(path))

    def test_complete_archive(self):
        archive = pkg.build(self.root, self.release, self.out)
        result = pkg.validate_archive(archive)
        self.assertEqual(result["source_commit"], "a" * 40)
        self.assertEqual(result["architecture"], "x86_64")
        self.assertEqual(result["platform"], "windows")
        self.assertEqual(len(result["sha256"]), 13)
        with zipfile.ZipFile(archive) as z:
            self.assertIsNone(z.testzip())

    def test_docs_archive_has_no_library(self):
        archive = pkg.docs(self.root, self.out)
        self.assertEqual(archive.name, "toastram-connect-docs-0.1.0-dev." + "a" * 40 + ".zip")
        with zipfile.ZipFile(archive) as z:
            names = set(z.namelist())
            manifest = json.loads(z.read("manifest.json"))
        self.assertEqual(names, set(manifest["sha256"]) | {"manifest.json"})
        self.assertIn("docs/OPERATIONS.md", names)
        self.assertFalse(any(n.startswith("lib/") for n in names))
        self.assertEqual(len(manifest["sha256"]), 11)

    def test_missing_library_is_rejected(self):
        (self.release / "toastram_connect.dll").unlink()
        with self.assertRaisesRegex(ValueError, "missing or empty"):
            pkg.build(self.root, self.release, self.out)

    def test_wrong_name_blocks_publish(self):
        archive = pkg.build(self.root, self.release, self.out)
        wrong = archive.with_name("wrong.zip")
        archive.rename(wrong)
        with self.assertRaisesRegex(ValueError, "identity"):
            pkg.validate_archive(wrong)

    def test_tamper_is_rejected(self):
        archive = pkg.build(self.root, self.release, self.out)
        with zipfile.ZipFile(archive) as z:
            data = {name: z.read(name) for name in z.namelist()}
        data["lib/toastram_connect.dll"] = b"wrong"
        with zipfile.ZipFile(archive, "w") as z:
            for name, contents in data.items():
                z.writestr(name, contents)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            pkg.validate_archive(archive)

    def test_publish_verifies_uploaded_bytes(self):
        archive = pkg.build(self.root, self.release, self.out)
        class Reply(io.BytesIO):
            def __init__(self, status, body=b""):
                super().__init__(body)
                self.status = status
        calls = []
        def open_request(request, timeout):
            calls.append(request.get_method())
            self.assertTrue(request.full_url.startswith(pkg.REGISTRY + "/api/packages/"))
            self.assertEqual(request.get_header("Authorization"), "Basic " +
                             pkg.base64.b64encode(b"razor5070:fixture-token").decode())
            if request.get_method() == "PUT":
                self.assertEqual(request.data.read(), archive.read_bytes())
                return Reply(201)
            return Reply(200, archive.read_bytes())
        with patch.object(pkg.urllib.request, "build_opener") as factory:
            factory.return_value.open.side_effect = open_request
            self.assertTrue(pkg.publish(archive, "fixture-token").endswith(archive.name))
        self.assertEqual(calls, ["PUT", "GET"])

    def test_missing_credentials(self):
        archive = pkg.build(self.root, self.release, self.out)
        with self.assertRaisesRegex(ValueError, "TOASTRAM_PACKAGE_TOKEN"):
            pkg.publish(archive, "")


if __name__ == "__main__":
    unittest.main()
