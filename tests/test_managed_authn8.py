import hashlib
import io
import json
import unittest
from unittest.mock import patch

from backend.managed_authn8 import AuthN8Browser, main, safe_failure_reason, source_url_allowed, trusted, validate_aws_account


class ManagedBrowserTests(unittest.TestCase):
    def test_replacement_credentials_clear_only_the_owned_runs_old_error(self):
        browser = AuthN8Browser(); browser.source_run = "fixture"; browser.source_service = "github"
        class Field:
            def fill(self, value): self.value = value
        field = Field()
        class Page:
            url = "https://github.com/login"
            text = "Incorrect password"
            submitted = False
            def locator(self, value): return self
            def inner_text(self): return self.text
            def click(self, **kw): self.submitted = True; self.text = "Signed in"
        page = Page(); browser.source_page = page
        browser.source_form = lambda: None if page.submitted else ("password", [field], page)
        browser.source_submission_issue = "credentialsRejected"
        self.assertEqual(browser.source_observe("fixture"), {"state":"attention", "issue":"credentialsRejected"})
        with self.assertRaises(ValueError): browser.source_call({"op":"source_prepare_credential_retry", "run":"other"})
        self.assertEqual(browser.source_call({"op":"source_prepare_credential_retry", "run":"fixture"}), {"ok":True})
        self.assertEqual(browser.source_observe("fixture"), {"state":"form", "kind":"password"})
        with patch("backend.managed_authn8.time.monotonic", return_value=100):
            self.assertEqual(browser.source_call({"op":"source_submit", "run":"fixture", "kind":"password", "values":["public-replacement"]}), {"ok":True})
            self.assertEqual(browser.source_observe("fixture"), {"state":"waiting"})
        with patch("backend.managed_authn8.time.monotonic", return_value=103):
            self.assertEqual(browser.source_observe("fixture"), {"state":"session"})
        self.assertFalse(browser.source_retrying_credentials)

    def aws_fixture(self):
        browser = AuthN8Browser(); browser.source_service = "aws"; browser.source_run = "fixture"
        browser.aws_account = {"kind":"iamUser", "accountID":"123456789012", "username":"tester"}
        browser.source_form = lambda: None
        class Field:
            value = ""
            def count(self): return 1
            def filter(self, **kw): return self
            def input_value(self): return self.value
            def fill(self, value): self.value = value
        class Button:
            def count(self): return 1
            def filter(self, **kw): return self
            def is_enabled(self): return True
            def click(self): page.saves += 1
        class Body:
            def inner_text(self): return "User ARN arn:aws:iam::123456789012:user/team/tester Scan QR code"
        class Page:
            url = "https://console.aws.amazon.com/iam/home#/security_credentials"
            saves = 0
            def locator(self, selector): return Body()
            def get_by_label(self, expression): return first if "1" in expression.pattern else second
            def get_by_role(self, role, **kw):
                assert kw == {"name":"Add MFA", "exact":True}
                return Button()
        page = Page(); first = Field(); second = Field(); browser.source_page = page
        return browser, page, first, second

    def test_aws_two_codes_are_bound_to_the_selected_identity(self):
        browser, page, first, second = self.aws_fixture()
        self.assertEqual(browser.source_call({"op":"source_observe", "run":"fixture", "identity":""}),
                         {"state":"observed_identity", "identity":"aws:iamUser:123456789012:tester"})
        browser.source_setup_seen = True
        self.assertEqual(browser.source_call({"op":"source_save_confirmation", "run":"fixture"}), {"ok":False})
        request = {"op":"source_fill_confirmation_codes", "run":"fixture", "codes":["123456", "654321"]}
        self.assertEqual(browser.source_call({**request, "codes":["123456", "123456"]}), {"ok":False})
        self.assertEqual(browser.source_call(request), {"ok":True})
        self.assertEqual([first.value, second.value], ["123456", "654321"])
        self.assertEqual(browser.source_call({"op":"source_save_confirmation", "run":"fixture"}), {"ok":True})
        self.assertEqual(browser.source_call({"op":"source_save_confirmation", "run":"fixture"}), {"ok":False})
        self.assertEqual(page.saves, 1)
        page.url = "https://999999999999.signin.aws.amazon.com/console/"
        with self.assertRaises(ValueError): browser.source_call(request)

    def test_aws_target_and_origins_do_not_accept_other_accounts_or_supplied_hosts(self):
        target = {"kind":"root", "accountID":"123456789012", "username":"owner@example.invalid"}
        self.assertEqual(validate_aws_account(target), target)
        for bad in [{**target, "accountID":123456789012}, {**target, "kind":"admin"}, {**target, "username":"not-an-email"}]:
            with self.assertRaises(ValueError): validate_aws_account(bad)
        for url in ["http://console.aws.amazon.com/", "https://console.aws.amazon.com.evil.invalid/", "https://user@console.aws.amazon.com/"]:
            self.assertFalse(source_url_allowed(url, "aws"))

    def google_confirmation_fixture(self):
        browser = AuthN8Browser()
        browser.source_service = "google"; browser.source_run = "fixture"
        material = "otpauth://totp/Google:fixture?secret=GEZDGNBVGY3TQOJQ&issuer=Google"
        browser.source_setup_seen = True; browser.source_material_digest = hashlib.sha256(material.encode()).hexdigest()
        browser.capture_source_material = lambda: material
        browser.source_form = lambda: None
        class Field:
            value = ""
            def filter(self, **kw): return self
            def count(self): return int(page.step == "confirmation")
            def input_value(self): return self.value
            def fill(self, value): self.value = value
            def is_disabled(self): return False
            def get_attribute(self, name): return None
        class Button:
            def __init__(self, name): self.name = name
            def filter(self, **kw): return self
            def count(self):
                if self.name == "Next": return int(page.step == "qr")
                return page.verify_count if page.step == "confirmation" else 0
            def is_enabled(self): return True
            def click(self):
                if self.name == "Next": page.nexts += 1; page.step = "confirmation"
                else: page.saves += 1; page.step = "done"
        class Body:
            def inner_text(self): return "Authenticator added successfully" if page.step == "done" else "Scan QR code" if page.step == "qr" else "Enter code"
        class Page:
            url = "https://myaccount.google.com/signinoptions/two-step-verification/authenticator"
            step = "qr"; nexts = 0; saves = 0; verify_count = 1
            def get_by_label(self, *args, **kw): return field
            def get_by_role(self, role, **kw): return Button(kw["name"])
            def locator(self, selector):
                if selector == "body": return Body()
                return field
        page = Page(); field = Field(); browser.source_page = page
        return browser, page, field

    def test_google_next_preserves_captured_setup_binding_and_saves_once(self):
        browser, page, field = self.google_confirmation_fixture()
        digest = browser.source_material_digest
        request = {"op":"source_prepare_confirmation", "run":"fixture", "material_digest":digest}
        self.assertEqual(browser.source_call({**request, "material_digest":"b"*64}), {"ok":False})
        self.assertEqual(page.nexts, 0)
        self.assertEqual(browser.source_call(request), {"ok":True})
        self.assertEqual(browser.source_call(request), {"ok":True})
        self.assertEqual(page.nexts, 1)
        self.assertEqual(browser.source_call({"op":"source_setup", "run":"fixture"}),
                         {"state":"confirmation", "material_digest":digest})
        self.assertEqual(browser.source_call({"op":"source_fill_confirmation", "run":"fixture", "code":"123456"}), {"ok":True})
        self.assertEqual(browser.source_call({"op":"source_save_confirmation", "run":"fixture"}), {"ok":True})
        self.assertEqual(browser.source_call({"op":"source_save_confirmation", "run":"fixture"}), {"ok":False})
        self.assertEqual(page.saves, 1)

    def test_google_confirmation_rejects_navigation_ambiguous_fields_and_pause(self):
        browser, page, field = self.google_confirmation_fixture()
        request = {"op":"source_prepare_confirmation", "run":"fixture", "material_digest":browser.source_material_digest}
        self.assertEqual(browser.source_call(request), {"ok":True})
        page.verify_count = 2
        with self.assertRaises(ValueError): browser.source_call({"op":"source_fill_confirmation", "run":"fixture", "code":"123456"})
        self.assertEqual(field.value, "")
        page.verify_count = 1
        browser.cancelled.set()
        with self.assertRaises(ValueError): browser.source_call(request)
        browser.cancelled.clear()
        page.url = "https://myaccount.google.com/"
        self.assertEqual(browser.source_call(request), {"ok":False})
        self.assertIsNone(browser.source_confirmation_binding)
        self.assertIsNone(browser.source_material_digest)

    def test_google_rechecks_qr_before_entering_confirmation(self):
        browser, page, _ = self.google_confirmation_fixture()
        digest = browser.source_material_digest
        browser.capture_source_material = lambda: "otpauth://totp/Google:changed?secret=JBSWY3DPEHPK3PXP&issuer=Google"
        self.assertEqual(browser.source_call({"op":"source_prepare_confirmation", "run":"fixture", "material_digest":digest}), {"ok":False})
        self.assertEqual(page.nexts, 0)
        self.assertIsNone(browser.source_confirmation_binding)

    def test_password_setup_only_clicks_the_requested_slack_workspace(self):
        browser = AuthN8Browser()
        browser.source_service = "slack"; browser.source_workspace_host = "fixture.slack.com"; browser.source_run = "fixture"
        class Page:
            url = "https://fixture.slack.com/account/settings/2fa_choose"
            clicks = 0
            def get_by_role(self, role, **kw):
                assert role == "link" and kw == {"name":"Need to create or reset your Slack password?", "exact":True}
                return self
            def filter(self, **kw): return self
            def count(self): return 1
            def click(self): self.clicks += 1
        page = Page(); browser.source_page = page
        self.assertEqual(browser.source_call({"op":"source_password_setup", "run":"fixture"}), {"ok":True})
        self.assertEqual(page.clicks, 1)
        page.url = "https://other.slack.com/account/settings/2fa_choose"
        with self.assertRaises(ValueError): browser.source_call({"op":"source_password_setup", "run":"fixture"})
        self.assertEqual(page.clicks, 1)

    def test_slack_rejects_observed_password_error_before_any_navigation(self):
        browser = AuthN8Browser()
        browser.source_service = "slack"
        class Page:
            url = "https://fixture.slack.com/sudo"
            def locator(self, selector): return self
            def inner_text(self): return "That password is incorrect. Please try again."
        browser.source_page = Page()
        self.assertEqual(browser.source_observe("fixture@example.invalid"), {"state":"attention", "issue":"credentialsRejected"})

    def test_meta_email_confirmation_is_not_an_authenticator_code(self):
        browser = AuthN8Browser()
        browser.source_service = "facebook"
        class Page:
            url = "https://accountscenter.facebook.com/password_and_security/two_factor"
            def locator(self, selector):
                self.test_selector = selector
                return self
            def inner_text(self):
                return "Authenticity Verification We've sent a confirmation code to f*****e@example.invalid."
        browser.source_page = Page()
        self.assertIsNone(browser.source_form())
        self.assertEqual(browser.source_observe("fixture@example.invalid"), {"state":"email_verification"})

    def test_shared_meta_scope_requires_explicit_approval(self):
        browser = AuthN8Browser()
        browser.source_service = "facebook"; browser.source_run = "fixture"
        class Page:
            url = "https://accountscenter.facebook.com/password_and_security/two_factor"
            def locator(self, selector): return self
            def inner_text(self): return "Meta Account Your two-factor authentication is set up"
            def get_by_role(self, role, **kw):
                self.match = role == "heading" and kw == {"name":"Meta Account", "exact":True}
                return self
            def count(self): return 1 if self.match else 0
        browser.source_page = Page(); browser.source_form = lambda: None
        self.assertEqual(browser.source_observe("fixture@example.invalid"), {"state":"attention", "issue":"sharedMetaAccount"})
        self.assertEqual(browser.source_call({"op":"source_approve_meta_scope", "run":"fixture"}), {"ok":True})
        self.assertEqual(browser.source_observe("fixture@example.invalid"), {"state":"mfa"})

    def test_failure_diagnostics_keep_only_fixed_reason_codes(self):
        self.assertEqual(safe_failure_reason(ValueError("group_accounts_unavailable")), "group_accounts_unavailable")
        self.assertEqual(safe_failure_reason(TimeoutError("secret DOM contents")), "page_not_ready")
        self.assertIsNone(safe_failure_reason(ValueError("password=private-value")))
        self.assertIsNone(safe_failure_reason(RuntimeError("group_accounts_unavailable")))

    def test_save_requires_locked_verification_and_runs_once(self):
        browser = AuthN8Browser()
        class Page:
            url = "https://github.com/settings/security"
            clicks = 0
            def get_by_role(self, role, **kw):
                self.expected_button = (role, kw)
                return self
            def filter(self, **kw): return self
            def click(self): self.clicks += 1
        page = Page()
        browser.source_page = page; browser.source_service = "github"; browser.source_run = "fixture"
        browser.confirmation_locked_for_save = lambda: False
        request = {"op":"source_save_confirmation", "run":"fixture"}
        self.assertEqual(browser.source_call(request), {"ok":False})
        self.assertEqual(page.clicks, 0)
        browser.confirmation_locked_for_save = lambda: True
        self.assertEqual(browser.source_call(request), {"ok":True})
        self.assertEqual(browser.source_call(request), {"ok":False})
        self.assertEqual(page.clicks, 1)
        self.assertEqual(page.expected_button, ("button", {"name":"Save", "exact":True}))

    def test_paused_or_rebound_run_cannot_save(self):
        browser = AuthN8Browser()
        class Page:
            url = "https://github.com/settings/security"
            def get_by_role(self, *args, **kw): raise AssertionError("Unexpected Save")
        browser.source_page = Page(); browser.source_service = "github"; browser.source_run = "fixture"
        browser.confirmation_locked_for_save = lambda: True
        with self.assertRaises(ValueError): browser.source_call({"op":"source_save_confirmation", "run":"other"})
        browser.cancelled.set()
        with self.assertRaises(ValueError): browser.source_call({"op":"source_save_confirmation", "run":"fixture"})

    def group_fixture(self):
        browser = AuthN8Browser()
        browser.expected_team, browser.expected_email = "Fixture Team", "member@example.invalid"
        browser.check_identity = lambda *args: True
        browser.team = lambda: "Fixture Team"
        group = {"id": "00000000-0000-4000-8000-000000000003", "name": "Private tester"}
        name = "GitHub · MFA transfer 12345678"
        class Page:
            stored = {"Existing account"}
            selected = set()
            saves = 0
            options = 1
            extra = False
            group_name = group["name"]
            def goto(self, url, **kw): self.selected = set(self.stored)
            def get_by_label(self, *args, **kw): return self
            def get_by_text(self, value, *, exact):
                if value != name or not exact: raise AssertionError("Group record name was not matched exactly")
                return ("account-name-child", value)
            def input_value(self): return self.group_name
            def get_by_role(self, role, **kw):
                if role == "combobox": return Control()
                if role == "option": return Option()
                if role == "button": return Save()
                raise AssertionError(role)
            def wait_for_url(self, url): pass
        class Control:
            def filter(self, **kw): return self
            def wait_for(self, **kw): self.ready = True
            def count(self): return 1 if getattr(self, "ready", False) else 0
            def locator(self, selector): return self
            def inner_text(self): return "\n×\n".join(sorted(page.selected))
            def fill(self, query): self.query = query
        class Option:
            def filter(self, **kw):
                if kw != {"has": ("account-name-child", name), "visible": True}:
                    raise AssertionError("Combined option text includes logo/domain and cannot be name-matched")
                return self
            def wait_for(self, **kw): pass
            def count(self): return page.options
            def click(self):
                page.selected.add(name)
                if page.extra: page.selected.add("Unexpected account")
        class Save:
            def click(self): page.saves += 1; page.stored = set(page.selected)
        page = Page(); browser.page = page
        return browser, page, name, group

    def test_group_assignment_preserves_other_accounts_and_is_idempotent(self):
        browser, page, name, group = self.group_fixture()
        self.assertTrue(browser.assign_record_group(name, group))
        self.assertEqual(page.stored, {"Existing account", name})
        self.assertEqual(page.saves, 1)
        self.assertTrue(browser.assign_record_group(name, group))
        self.assertEqual(page.saves, 1)

    def test_group_mismatch_or_changed_selection_is_never_saved(self):
        for case in ("wrong_group", "multiple_records", "extra_selection"):
            browser, page, name, group = self.group_fixture()
            if case == "wrong_group": page.group_name = "Another group"
            if case == "multiple_records": page.options = 2
            if case == "extra_selection": page.extra = True
            with self.assertRaises(ValueError): browser.assign_record_group(name, group)
            self.assertEqual(page.saves, 0)
            self.assertEqual(page.stored, {"Existing account"})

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
