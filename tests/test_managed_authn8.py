import io
import json
import unittest
from unittest.mock import patch

from backend.managed_authn8 import AuthN8Browser, main, source_url_allowed, trusted


class ManagedBrowserTests(unittest.TestCase):
    def test_enrollment_fill_never_submits_the_new_factor(self):
        browser = AuthN8Browser()
        class Field:
            value = ""
            def filter(self, **kw): return self
            def count(self): return 1
            def fill(self, value): self.value = value
            def input_value(self): return self.value
            def is_disabled(self): return False
            def get_attribute(self, name): return None
        field = Field()
        class Page:
            url = "https://github.com/settings/two_factor_authentication/configure"
            def get_by_label(self, *args, **kw): return field
            def get_by_role(self, *args, **kw): raise AssertionError("Clicked Save")
        browser.source_page = Page(); browser.source_run = "fixture"; browser.source_service = "github"
        browser.source_form = lambda: None
        request = {"op":"source_fill_confirmation", "run":"fixture", "code":"123456"}
        with self.assertRaises(ValueError): browser.source_call(request)
        browser.source_setup_seen = True
        self.assertEqual(browser.source_call(request), {"ok":True})
        self.assertEqual(field.value,"123456")

    def test_locked_confirmation_requires_complete_code_and_enabled_save(self):
        browser = AuthN8Browser()
        class Control:
            value = "123456"
            disabled = True
            enabled = True
            total = 1
            def filter(self, **kw): return self
            def count(self): return self.total
            def input_value(self): return self.value
            def is_disabled(self): return self.disabled
            def is_enabled(self): return self.enabled
            def get_attribute(self, name): return None
            def fill(self, value): raise AssertionError("Overwrote a frozen verification")
        field, save = Control(), Control()
        class Page:
            url = "https://github.com/settings/two_factor_authentication/configure"
            def get_by_label(self, *args, **kw): return field
            def get_by_role(self, *args, **kw): return save
        browser.source_page = Page(); browser.source_run = "fixture"; browser.source_service = "github"
        browser.source_form = lambda: None
        self.assertFalse(browser.confirmation_locked_for_save())
        browser.source_setup_seen = True
        self.assertEqual(browser.source_call({"op":"source_confirmation_locked", "run":"fixture"}), {"locked":True})
        self.assertEqual(browser.source_call({"op":"source_fill_confirmation", "run":"fixture", "code":"654321"}), {"ok":False, "locked":True})
        self.assertEqual(field.value, "123456")
        for change in ("incomplete", "save_disabled", "multiple_save", "editable"):
            field.value = "12345" if change == "incomplete" else "123456"
            field.disabled = change != "editable"
            save.enabled = change != "save_disabled"
            save.total = 2 if change == "multiple_save" else 1
            self.assertFalse(browser.confirmation_locked_for_save(), change)

    def test_otp_auto_submission_does_not_click_a_detached_verify_button(self):
        browser = AuthN8Browser()
        class Page:
            url = "https://github.com/sessions/two-factor/app"
            def locator(self, selector): return self
            def inner_text(self): return "Signed in"
        class Field:
            def fill(self, value):
                browser.source_page.url = "https://github.com/"
                browser.source_form = lambda: None
        class DetachedButton:
            def click(self, **kw): raise AssertionError("Clicked the completed login form")
        browser.source_page = Page()
        browser.source_service = "github"
        browser.source_run = "fixture-run"
        browser.source_form = lambda: ("totp", [Field()], DetachedButton())
        result = browser.source_call({"op": "source_submit", "run": "fixture-run", "kind": "totp", "values": ["123456"]})
        self.assertEqual(result, {"ok": True})

    def test_destination_scope(self):
        self.assertTrue(trusted("https://authn8.com/profile"))
        for value in ("http://authn8.com/profile", "https://authn8.com.attacker.invalid/", "https://user@authn8.com/", "https://authn8.com:444/"):
            self.assertFalse(trusted(value))
        self.assertTrue(source_url_allowed("https://github.com/login", "github"))
        self.assertFalse(source_url_allowed("https://github.com.attacker.invalid/login", "github"))
        self.assertFalse(source_url_allowed("https://user@github.com/login", "github"))
        self.assertFalse(source_url_allowed("https://github.com:444/login", "github"))

    def test_pause_interrupts_credential_submission(self):
        browser = AuthN8Browser()
        calls = []
        class Field:
            def __init__(self, name): self.name = name
            def fill(self, value):
                calls.append(self.name)
                browser.cancelled.set()
        class Page:
            url = "https://authn8.com/signin"
            def get_by_label(self, name, **kw): return Field(name)
            def get_by_role(self, *args, **kw): self.fail_if_submitted()
            def fail_if_submitted(self): raise AssertionError("Submitted after pause")
        browser.page = Page()
        browser.observe = lambda: {"state": "primary"}
        with self.assertRaises(ValueError):
            browser.call({"op": "primary", "email": "fixture@example.invalid", "password": "private-fixture"})
        self.assertEqual(calls, ["Email Address"])

    def test_rpc_does_not_serialize_errors_or_secret_fields(self):
        source = io.StringIO(json.dumps({"id": 7, "op": "primary", "password": "DO-NOT-LOG-THIS"}) + "\n")
        output = io.StringIO()
        with patch("sys.stdin", source), patch("sys.stdout", output): main()
        self.assertNotIn("DO-NOT-LOG-THIS", output.getvalue())
        self.assertEqual(json.loads(output.getvalue()), {"id": 7, "error": "operation_unavailable", "stage": "idle"})


if __name__ == "__main__": unittest.main()
