import copy
import datetime as dt
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import uuid
from generic_server_interop import FEATURES, load_fixture

class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.path = pathlib.Path(self.root.name) / "fixture.json"
        self.fixture = {"disposable_run_id":str(uuid.uuid4()), "server_commit":"512a971",
            "origin":"https://127.0.0.1:49123", "ca_pem":"-----BEGIN CERTIFICATE-----\nfixture",
            "expires_at":(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=30)).isoformat(),
            "features":sorted(FEATURES), "account_id":str(uuid.uuid4()), "persona_id":str(uuid.uuid4()),
            "conversation_id":str(uuid.uuid4())}
        message = str(uuid.uuid4())
        self.fixture["append_request"] = {"conversation_id":self.fixture["conversation_id"], "message_id":message, "expected_revision":2}
        self.fixture["checkpoint_request"] = {"conversation_id":self.fixture["conversation_id"], "source_head_id":message, "source_revision":3}

    def load(self, fixture):
        self.path.write_text(json.dumps(fixture))
        return load_fixture(self.path)

    def test_plan_accepts_only_pinned_disposable_candidates(self):
        self.assertEqual(self.load(self.fixture), self.fixture)

    def test_default_cli_is_plan_only_without_loading_sdk(self):
        self.load(self.fixture)
        result = subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name("generic_server_interop.py")), str(self.path)], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("PLAN:"))

    def test_production_features_expired_or_cross_resource_fixtures_rejected(self):
        for key, value in [("origin","https://accounts.raznet.online"), ("origin","http://127.0.0.1:1"),
                ("origin","https://user@localhost:1"), ("origin","https://localhost:1/path"),
                ("server_commit","main"), ("features",sorted(FEATURES|{"application_records"})),
                ("expires_at","2020-01-01T00:00:00Z")]:
            fixture = copy.deepcopy(self.fixture)
            fixture[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.load(fixture)
        fixture = copy.deepcopy(self.fixture)
        fixture["checkpoint_request"]["conversation_id"] = str(uuid.uuid4())
        with self.assertRaises(ValueError):
            self.load(fixture)

if __name__ == "__main__":
    unittest.main()
