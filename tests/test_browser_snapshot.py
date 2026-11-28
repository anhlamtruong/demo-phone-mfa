"""Check that browser snapshots show the UI with current Playwright releases."""

import unittest
from unittest.mock import Mock, patch

from playwright.sync_api import sync_playwright

from backend.demo import BrowserAgent


class BrowserSnapshotTest(unittest.TestCase):
    def test_snapshot_contains_form_instead_of_document_head(self):
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.set_content(
                    "<html><head><script>/*" + "x" * 9000 + "*/</script></head>"
                    '<body><h1>Sign in</h1><label>Email<input type="email"></label>'
                    '<label>Password<input type="password" value="synthetic-secret"></label>'
                    "<button>Continue</button></body></html>"
                )
                agent = BrowserAgent(page, "facebook", None, "test")
                snapshot = agent.snapshot()
                self.assertIn('heading "Sign in"', snapshot)
                self.assertIn('textbox "Email"', snapshot)
                self.assertIn('button "Continue"', snapshot)
                self.assertNotIn("<script>", snapshot)
                self.assertNotIn("synthetic-secret", snapshot)
                self.assertIn("[REDACTED]", snapshot)
                self.assertNotIn("synthetic-secret", agent.redact_passwords(
                    'Call log: fill("synthetic-secret") timed out'
                ))

                # A footer link can precede the real submit button in DOM order.
                page.set_content(
                    '<a href="#" onclick="window.selected=\'link\'">Log In</a>'
                    '<button onclick="window.selected=\'button\'">Log In</button>'
                )
                with patch("backend.demo.time.sleep"):
                    agent.execute_tool("browser_click", {"text": "Log In"})
                self.assertEqual(page.evaluate("window.selected"), "button")
            finally:
                browser.close()

    def test_facebook_success_requires_session_and_non_login_url(self):
        page = Mock()
        page.context.cookies.return_value = [
            {"name": "c_user", "value": "synthetic-user"},
            {"name": "xs", "value": "synthetic-session"},
        ]
        agent = BrowserAgent(page, "facebook", None, "test")
        page.url = "https://www.facebook.com/login"
        self.assertFalse(agent.facebook_logged_in())
        page.url = "https://www.facebook.com/checkpoint/123"
        self.assertFalse(agent.facebook_logged_in())
        page.url = "https://www.facebook.com/"
        self.assertTrue(agent.facebook_logged_in())
        page.context.cookies.return_value = []
        self.assertFalse(agent.facebook_logged_in())

    def test_model_done_cannot_override_logged_out_browser(self):
        client = Mock()
        client.chat.completions.create.return_value.choices = [Mock(message=Mock(content="DONE"))]
        agent = BrowserAgent(Mock(), "facebook", client, "test")
        with patch.object(agent, "snapshot", return_value='- button "Log In"'), \
                patch.object(agent, "facebook_logged_in", return_value=False):
            self.assertFalse(agent.run(max_steps=1))


if __name__ == "__main__":
    unittest.main()
