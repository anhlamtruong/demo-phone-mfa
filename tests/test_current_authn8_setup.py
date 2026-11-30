import tempfile
import unittest
import hashlib
import json
from types import SimpleNamespace
from pathlib import Path

from scripts.setup_current_authn8 import read_authn8_env, existing_assignment_link


class CurrentAuthN8SetupTest(unittest.TestCase):
    def test_only_required_values_are_loaded_without_expansion(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.env"
            path.write_text('AUTHN8_USERNAME="one@example.invalid"\nAUTHN8_PASSWORD=literal$(not-executed)\n'
                            'AUTHN8_API_KEY=ak_fixture\nAUTHN8_MCP_KEY=pat_unused\nAWS_SECRET_ACCESS_KEY=unused\n')
            values = read_authn8_env(path)
            self.assertEqual(values["AUTHN8_PASSWORD"], "literal$(not-executed)")
            self.assertEqual(set(values), {"AUTHN8_USERNAME", "AUTHN8_PASSWORD", "AUTHN8_API_KEY"})

    def test_missing_credentials_rejected_without_echo(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.env"
            path.write_text("AUTHN8_USERNAME=one@example.invalid\n")
            with self.assertRaisesRegex(ValueError, "^incomplete_credentials_file$"):
                read_authn8_env(path)

    def fixture(self):
        run = "00000000-0000-4000-8000-000000000001"
        tester = "00000000-0000-4000-8000-000000000002"
        token = "A" * 43
        record = {"version": 1, "run_id": run, "tester_id": tester,
                  "issued_at": 1000, "expires_at": 2000, "expected_team": "Fixture",
                  "enrollment_token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                  "authn8": {"email": "fixture@example.invalid", "password": "PUBLIC-FIXTURE"}}
        delivery = {"version": 1, "run_id": run, "tester_id": tester, "expires_at": 2000,
                    "invitation_url": "mfademo://enroll/" + run + "#" + token}
        calls = []
        def get_secret_value(**kwargs):
            calls.append(kwargs)
            source = delivery if "-delivery/" in kwargs["SecretId"] else record
            return {"SecretString": json.dumps(source)}
        issuer = SimpleNamespace(prefix="fixture/testers", delivery_prefix="fixture/testers-delivery",
                                 client=SimpleNamespace(get_secret_value=get_secret_value), clock=lambda: 1500)
        return issuer, run, record, delivery, calls

    def test_redelivery_preserves_assignment_without_exposing_ticket(self):
        issuer, run, _, delivery, calls = self.fixture()
        result = existing_assignment_link(issuer, run, "Fixture")
        self.assertEqual(result.url, delivery["invitation_url"])
        self.assertEqual(repr(result), "PrivateAssignmentLink(redacted)")
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(call["VersionStage"] == "AWSCURRENT" for call in calls))

    def test_redelivery_rejects_revoked_expired_or_wrong_team(self):
        issuer, run, record, _, _ = self.fixture()
        with self.assertRaises(ValueError):
            existing_assignment_link(issuer, run, "Another team")
        issuer.clock = lambda: 2001
        with self.assertRaises(ValueError):
            existing_assignment_link(issuer, run, "Fixture")
        issuer.clock = lambda: 1500
        record["enrollment_token_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            existing_assignment_link(issuer, run, "Fixture")

    def test_redelivery_rejects_an_untrusted_destination(self):
        issuer, run, _, delivery, _ = self.fixture()
        delivery["invitation_url"] = delivery["invitation_url"].replace("mfademo://enroll/", "https://example.invalid/")
        with self.assertRaises(ValueError):
            existing_assignment_link(issuer, run, "Fixture")
