"""Offline checks: no browser launches, model requests or real credentials."""

import contextlib
import io
import json
import unittest
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

from backend.extract_secrets import (
    SecretExtractorAgent, credential_matches_account, extract_secrets, main, require_local_model_url,
)


PUBLIC_TEST_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def tool(name, **arguments):
    return NS(id=name, function=NS(name=name, arguments=json.dumps(arguments)))


def response(*calls):
    return NS(choices=[NS(message=NS(tool_calls=list(calls), content=None))])


class LocalModelTest(unittest.TestCase):
    def test_one_service_credential_cannot_target_another_email_card(self):
        self.assertFalse(credential_matches_account(
            "Google - Third-Party :: second@example.invalid", "first@example.invalid"))
        self.assertTrue(credential_matches_account(
            "Google - Third-Party :: first@example.invalid #2", "FIRST@example.invalid"))

    def test_skipped_accounts_produce_a_nonzero_cli_exit(self):
        with patch("sys.argv", ["extract_secrets.py", "--accounts", "Example :: test"]), \
                patch("backend.extract_secrets.load_dotenv"), \
                patch("backend.extract_secrets.extract_secrets", return_value={
                    "Example :: test": {"status": "skipped", "reason": "unknown login URL"}}), \
                self.assertRaises(SystemExit) as result:
            main()
        self.assertEqual(result.exception.code, 1)

    def test_loopback_addresses_are_accepted(self):
        for url in ("http://localhost:8000/v1", "http://127.0.0.1:1234/v1",
                    "http://[::1]:8080/v1"):
            with self.subTest(url=url):
                self.assertEqual(require_local_model_url(url), url)

    def test_remote_and_disguised_endpoints_are_rejected(self):
        for url in ("https://api.fireworks.ai/inference/v1",
                    "http://localhost.example.invalid/v1",
                    "http://localhost@remote.example.invalid/v1",
                    "http://127.0.0.1:bad/v1", "file:///local/model",
                    "http://127.0.0.1/v1?forward=remote", ""):
            with self.subTest(url=url), self.assertRaises(ValueError):
                require_local_model_url(url)

    def test_remote_endpoint_is_rejected_before_client_or_browser_creation(self):
        with patch.dict("os.environ", {"AI_BASE_URL": "https://api.fireworks.ai/v1"}), \
                patch("backend.extract_secrets.OpenAI") as client, \
                patch("backend.extract_secrets.sync_playwright") as browser:
            with self.assertRaisesRegex(ValueError, "no model request was sent"):
                extract_secrets(["Example :: synthetic@example.invalid"])
        client.assert_not_called()
        browser.assert_not_called()


class VerificationTest(unittest.TestCase):
    def agent(self, snapshots, *batches):
        page = Mock()
        page.locator.return_value.aria_snapshot.side_effect = snapshots
        client = Mock()
        client.chat.completions.create.side_effect = list(batches) + [
            response(tool("report_failure", reason="test stopped"))]
        return SecretExtractorAgent(page, client, "mock", "Example", "TEST_PASSWORD", "user@example.invalid")

    def verify(self, agent):
        with contextlib.redirect_stdout(io.StringIO()), \
                patch("backend.extract_secrets.time.sleep"):
            result = agent._verify_and_complete(PUBLIC_TEST_SEED, [])
        self.assertFalse(agent._verification_active)
        self.assertIsNone(agent._pending_code)
        return result

    def test_filling_without_submission_or_snapshot_is_not_success(self):
        agent = self.agent(["Set up authenticator"], response(
            tool("browser_fill", field="Code", value="__CODE__"),
            tool("confirm_verification", evidence="success")))
        self.assertFalse(self.verify(agent))

    def test_failed_fill_cannot_enable_confirmation(self):
        agent = self.agent(["Set up authenticator"], response(
            tool("browser_fill", field="Code", value="__CODE__"),
            tool("browser_click", text="Verify"),
            tool("browser_snapshot"),
            tool("confirm_verification", evidence="success")))
        agent.page.locator.return_value.aria_snapshot.side_effect = [
            "Set up authenticator", "Authenticator app added"]
        for name in ("get_by_label", "get_by_placeholder", "get_by_role"):
            getattr(agent.page, name).return_value.first.fill.side_effect = RuntimeError("field unavailable")
        self.assertFalse(self.verify(agent))

    def test_click_without_post_action_snapshot_is_not_success(self):
        agent = self.agent(["Set up authenticator"], response(
            tool("browser_fill", field="Code", value="__CODE__"),
            tool("browser_click", text="Verify"),
            tool("confirm_verification", evidence="Authenticator app added")))
        self.assertFalse(self.verify(agent))

    def test_new_page_acceptance_after_fill_and_action_is_required(self):
        agent = self.agent(["Set up authenticator", 'status "Authenticator app added"'], response(
            tool("browser_fill", field="Code", value="__CODE__"),
            tool("browser_click", text="Verify"), tool("browser_snapshot"),
            tool("confirm_verification", evidence="ignored model claim")))
        self.assertTrue(self.verify(agent))

    def test_preexisting_success_banner_does_not_prove_new_enrollment(self):
        agent = self.agent(["Authenticator app added", "Authenticator app added"], response(
            tool("browser_fill", field="Code", value="__CODE__"),
            tool("browser_click", text="Cancel"), tool("browser_snapshot"),
            tool("confirm_verification", evidence="success")))
        self.assertFalse(self.verify(agent))

    def test_rejected_code_is_not_overridden_by_model(self):
        agent = self.agent(["Set up authenticator", "Invalid code. Try again."], response(
            tool("browser_fill", field="Code", value="__CODE__"),
            tool("browser_click", text="Verify"), tool("browser_snapshot"),
            tool("confirm_verification", evidence="Verification successful")))
        self.assertFalse(self.verify(agent))

    def test_case_variants_of_public_seed_are_redacted(self):
        agent = self.agent([])
        for secret in (PUBLIC_TEST_SEED, PUBLIC_TEST_SEED.lower(),
                       "GeZdGnBvGy3tQoJqGeZdGnBvGy3tQoJq"):
            self.assertEqual(agent.redact("Key: " + secret), "Key: [SECRET_REDACTED]")

    def test_unproven_verification_does_not_start_another_enrollment(self):
        agent = self.agent(["Set up authenticator"], response(
            tool("report_secret_visible", location_hint="test fixture")))
        with patch.object(agent, "_read_secret_from_page", return_value=PUBLIC_TEST_SEED), \
                patch.object(agent, "_verify_and_complete", return_value=False), \
                patch("backend.extract_secrets.time.sleep"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(agent.run("https://example.invalid", max_steps=3))
        self.assertEqual(agent.client.chat.completions.create.call_count, 1)
