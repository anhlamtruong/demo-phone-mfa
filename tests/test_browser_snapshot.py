"""Check that browser snapshots show the UI with current Playwright releases."""

import unittest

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
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
