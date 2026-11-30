import io
import json
import unittest
from unittest.mock import patch

from backend.managed_authn8 import AuthN8Browser, main, source_url_allowed, trusted


class ManagedBrowserTests(unittest.TestCase):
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
