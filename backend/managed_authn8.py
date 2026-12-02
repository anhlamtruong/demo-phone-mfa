"""Private line-delimited RPC for a visible, app-owned AuthN8 browser.

No arbitrary evaluation/navigation endpoint. No trace, screenshot, HAR, cookie
export or credential-bearing log is produced. All values travel over stdio.
"""
import hashlib
import json
import os
import re
import sys
import queue
import threading
import time
from urllib.parse import urlsplit


def safe_failure_reason(error):
    allowed = {"invalid_record_group", "wrong_identity", "wrong_record_group", "group_accounts_unavailable",
               "group_record_not_unique", "group_selection_changed"}
    if isinstance(error, ValueError) and str(error) in allowed:
        return str(error)
    if type(error).__name__ == "TimeoutError":
        return "page_not_ready"
    return None


def method_picker_trace(choices, menus, page):
    """Retain structural diagnostics only, never page text or field values."""
    path = os.environ.get("MFA_FLOW_LOG_FILE") or os.path.expanduser("~/Library/Application Support/MFAOnboarding/Logs/flow.jsonl")
    # HTML field attributes identify a changed form without exposing values.
    fields = []
    for field in page.locator("input").filter(visible=True).all():
        record = {}
        for key in ("type", "name", "id", "autocomplete", "inputmode"):
            value = field.get_attribute(key)
            if value and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,39}", value):
                record[key] = value
        fields.append(record)
    route = urlsplit(page.url).path
    route = route if re.fullmatch(r"/sessions/[a-z/-]{1,70}", route) else "other"
    data = (json.dumps({"time": time.time(), "component": "browser", "event": "methodPicker",
                        "counts": {"authenticator_choices": choices, "method_menus": menus},
                        "route": route, "fields": fields}, separators=(",", ":")) + "\n").encode()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if os.fstat(fd).st_size < 5_000_000:
                os.write(fd, data)
        finally:
            os.close(fd)
    except OSError:
        pass

SOURCE_HOSTS = {"github": {"github.com"}, "google": {"accounts.google.com", "myaccount.google.com"},
                "facebook": {"facebook.com", "www.facebook.com", "accountscenter.facebook.com", "m.facebook.com"}}


def source_url_allowed(url, service):
    value = urlsplit(url)
    allowed = value.hostname in SOURCE_HOSTS.get(service, set())
    if service == "slack": allowed = value.hostname == "slack.com" or bool(re.fullmatch(r"[a-z0-9][a-z0-9-]*\.slack\.com", value.hostname or ""))
    if service == "aws":
        allowed = value.hostname in {"console.aws.amazon.com", "signin.aws.amazon.com"} or bool(re.fullmatch(
            r"(?:[a-z]{2}(?:-gov)?-[a-z]+-[0-9]\.(?:console|signin)|[0-9]{12}\.signin)\.aws\.amazon\.com", value.hostname or ""))
    return value.scheme == "https" and allowed and not value.username and not value.password and value.port in (None, 443)


def trusted(url):
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname == "authn8.com" and not parts.username and not parts.password and parts.port in (None, 443)


def validate_aws_account(target):
    if (not isinstance(target, dict) or set(target) != {"kind", "accountID", "username"} or
            target["kind"] not in {"root", "iamUser"} or not isinstance(target["accountID"], str) or
            not re.fullmatch(r"[0-9]{12}", target["accountID"]) or not isinstance(target["username"], str) or
            not 0 < len(target["username"]) <= 320):
        raise ValueError("invalid_aws_account")
    if (target["kind"] == "iamUser" and not re.fullmatch(r"[A-Za-z0-9_+=,.@-]{1,64}", target["username"]) or
            target["kind"] == "root" and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", target["username"])):
        raise ValueError("invalid_aws_account")
    return dict(target)


class AuthN8Browser:
    def __init__(self):
        self.runtime = self.browser = self.context = self.page = None
        self.expected_email = None
        self.expected_team = None
        self.cancelled = threading.Event()
        self.phase = "idle"
        self.source_page = self.source_context = None
        self.source_run = self.source_service = None
        self.source_setup_seen = False
        self.source_material_digest = None
        self.source_confirmation_binding = None
        self.source_advanced = set()
        self.source_submission_issue = None
        self.source_retrying_credentials = False
        self.source_settle_until = 0
        self.source_save_attempted = False
        self.source_meta_scope_approved = False
        self.source_workspace_host = None
        self.source_plan = None
        self.aws_account = None
        self.aws_identity_verified = False

    def aws_security_page(self):
        value = urlsplit(self.source_page.url)
        return (source_url_allowed(self.source_page.url, "aws") and
                (value.hostname == "console.aws.amazon.com" or value.hostname.endswith(".console.aws.amazon.com")) and
                ("security_credentials" in value.fragment or "security_credentials" in value.path))

    def aws_identity_match(self, body):
        arns = set(re.findall(r"arn:aws(?:-us-gov|-cn)?:iam::[0-9]{12}:(?:root|user/[A-Za-z0-9_+=,.@/-]+)", body))
        if not arns: return None
        if len(arns) != 1 or not self.aws_account: return False
        arn = next(iter(arns)); target = self.aws_account
        if target["kind"] == "root": return arn == "arn:aws:iam::" + target["accountID"] + ":root"
        return arn.startswith("arn:aws:iam::" + target["accountID"] + ":user/") and arn.rsplit("/", 1)[-1] == target["username"]

    def check(self):
        if self.cancelled.is_set(): raise ValueError("paused")

    def start(self, url):
        self.check()
        if not trusted(url) or urlsplit(url).path != "/signin":
            raise ValueError("invalid_start")
        if self.runtime: self.close()
        # DEBUG/PWDEBUG can print request payloads, so never inherit them.
        os.environ.pop("DEBUG", None)
        os.environ.pop("PWDEBUG", None)
        self.phase = "library"
        from playwright.sync_api import sync_playwright
        self.runtime = sync_playwright().start()
        self.phase = "browser_launch"
        self.browser = self.runtime.chromium.launch(channel="chrome", headless=False, chromium_sandbox=True, timeout=30000)
        self.phase = "context"
        self.context = self.browser.new_context(no_viewport=True, accept_downloads=False)
        self.page = self.context.new_page()
        def navigation_scope(route):
            request = route.request
            if request.is_navigation_request() and request.frame == self.page.main_frame and not trusted(request.url): route.abort()
            else: route.continue_()
        self.page.route("**/*", navigation_scope)
        self.page.set_default_timeout(7000)
        self.check()
        self.phase = "navigation"
        self.page.goto(url, wait_until="domcontentloaded")
        self.phase = "ready"
        return {"ok": True}

    def ensure(self):
        self.check()
        if not self.page or not trusted(self.page.url):
            raise ValueError("untrusted_page")

    def text(self):
        self.ensure()
        return self.page.locator("body").inner_text(timeout=5000)

    def team(self):
        self.ensure()
        # textContent includes both hidden mobile and desktop branding; use
        # only the visible label of the observed accessible brand link.
        links = self.page.get_by_role("link", name=re.compile(r"^Authn8\b", re.I)).all()
        values = [" ".join(link.inner_text().split()) for link in links if link.is_visible()]
        candidates = list({v[7:].strip() for v in values if v.lower().startswith("authn8 ")})
        return candidates[0] if len(candidates) == 1 else None

    def observe(self):
        self.ensure()
        path = urlsplit(self.page.url).path
        body = self.text()
        if "verify you are human" in body.lower() or "captcha" in body.lower():
            return {"state": "human"}
        if any(t in body.lower() for t in ("invalid email or password", "invalid credentials", "incorrect email or password")):
            return {"state": "rejected"}
        if path == "/signin" or path.startswith("/signin/"):
            if self.page.get_by_role("heading", name="2FA Verification", exact=True).count():
                return {"state": "otp"}
            if self.page.get_by_label("Email Address", exact=True).count() == 1 and self.page.get_by_label("Password", exact=True).count() == 1:
                return {"state": "primary"}
            return {"state": "waiting"}
        if path.rstrip("/") == "/dashboard":
            return {"state": "dashboard", "team": self.team()}
        if path == "/profile" and self.expected_email:
            # An exact displayed profile email, never editable form values.
            email_lines = [line.strip() for line in body.splitlines()]
            pattern = re.compile(r"^(?:Email(?: Address)?\s*:?\s*)?([A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+)$", re.I)
            emails = {m.group(1).lower() for line in email_lines if (m := pattern.fullmatch(line))}
            return {"state": "identity", "team": self.team(), "matches": len(emails) == 1 and self.expected_email.lower() in emails}
        return {"state": "waiting"}

    def check_identity(self, team, email):
        self.ensure()
        self.expected_email, self.expected_team = email, team
        self.page.goto("https://authn8.com/profile", wait_until="domcontentloaded")
        state = self.observe()
        return state.get("state") == "identity" and state.get("team") == team and state.get("matches") is True

    @staticmethod
    def selected_group_accounts(control):
        # Read the visible chips around the Accounts input, not hidden form
        # state or application storage. The input's search text is excluded
        # from inner_text by the browser.
        return {line.strip().removesuffix("×").strip()
                for line in control.locator("xpath=..").inner_text().splitlines()
                if line.strip().removesuffix("×").strip()}

    def assign_record_group(self, name, group):
        from uuid import UUID
        if (not isinstance(group, dict) or set(group) != {"id", "name"}
                or not isinstance(group["id"], str) or str(UUID(group["id"])) != group["id"]
                or not isinstance(group["name"], str) or not 0 < len(group["name"]) <= 128
                or group["name"] != group["name"].strip()
                or any(ord(c) < 32 or ord(c) == 127 for c in group["name"])
                or re.fullmatch(r"(?:GitHub|Slack|Facebook|Google) · MFA transfer [0-9a-f]{8}", name) is None):
            raise ValueError("invalid_record_group")
        if not self.expected_email or not self.check_identity(self.expected_team, self.expected_email):
            raise ValueError("wrong_identity")
        url = "https://authn8.com/group/edit/" + group["id"]

        def open_group():
            self.check()
            self.page.goto(url, wait_until="domcontentloaded")
            if (self.team() != self.expected_team or
                    self.page.get_by_label("Name", exact=True).input_value() != group["name"]):
                raise ValueError("wrong_record_group")
            control = self.page.get_by_role("combobox", name="Accounts", exact=True).filter(visible=True)
            control.wait_for(state="visible")
            if control.count() != 1:
                raise ValueError("group_accounts_unavailable")
            return control

        control = open_group()
        before = self.selected_group_accounts(control)
        if name in before:
            return True
        self.check()
        control.fill(name.rsplit(" ", 1)[-1])
        # The option's full text includes a leading logo initial and a trailing
        # domain. Match its exact account-name child, not the combined text.
        option = self.page.get_by_role("option").filter(has=self.page.get_by_text(name, exact=True), visible=True)
        option.wait_for(state="visible")
        if option.count() != 1:
            raise ValueError("group_record_not_unique")
        self.check(); option.click()
        if self.selected_group_accounts(control) != before | {name}:
            raise ValueError("group_selection_changed")
        self.check()
        self.page.get_by_role("button", name="Save Changes", exact=True).click()
        self.page.wait_for_url("https://authn8.com/group/list")
        control = open_group()
        return self.selected_group_accounts(control) == before | {name}

    def call(self, request):
        op = request["op"]
        if op == "start": return self.start(request["url"])
        if op == "close": self.close(); return {"ok": True}
        if op.startswith("source_"): return self.source_call(request)
        self.ensure()
        if op == "observe": return self.observe()
        if op == "focus": self.page.bring_to_front(); return {"ok": True}
        if op == "primary":
            if self.observe()["state"] != "primary": raise ValueError("changed_form")
            self.page.get_by_label("Email Address", exact=True).fill(request["email"])
            self.ensure()
            self.page.get_by_label("Password", exact=True).fill(request["password"])
            self.ensure()
            self.page.get_by_role("button", name="Sign In", exact=True).click()
            return {"ok": True}
        if op == "otp":
            if self.observe()["state"] != "otp" or not re.fullmatch(r"\d{6}", request["code"]): raise ValueError("changed_form")
            self.page.get_by_label("Authenticator Code", exact=True).fill(request["code"])
            self.ensure()
            self.page.get_by_role("button", name="Verify", exact=True).click()
            return {"ok": True}
        if op == "clear":
            if self.observe()["state"] == "primary": self.page.get_by_label("Password", exact=True).fill("")
            return {"ok": True}
        if op == "identity":
            return {"ok": self.check_identity(request["team"], request["email"])}
        if op == "open_import":
            self.page.bring_to_front()
            if not self.expected_email or not self.check_identity(request["team"], self.expected_email): raise ValueError("wrong_identity")
            self.page.goto("https://authn8.com/account/manual-add", wait_until="domcontentloaded")
            return {"ok": True}
        if request.get("team") != self.expected_team or self.team() != self.expected_team:
            raise ValueError("wrong_team")
        name = request.get("name", "")
        if not isinstance(name, str) or not 1 <= len(name) <= 128: raise ValueError("invalid_name")
        if op == "assign_group":
            return {"ok": self.assign_record_group(name, request.get("group"))}
        if op == "observe_import":
            path = urlsplit(self.page.url).path
            if path == "/account/manual-add": return {"state": "form"}
            body = self.text()
            return {"state": "created" if name in body and ("Account Setup" in body or path == "/account/list" or re.search(r"[0-9a-f]{8}-[0-9a-f-]{27,}", path)) else "waiting"}
        if op == "import":
            self.page.bring_to_front()
            if urlsplit(self.page.url).path != "/account/manual-add": raise ValueError("changed_form")
            uri = request.get("uri", "")
            if len(uri) > 4096 or not uri.startswith("otpauth://totp/"): raise ValueError("invalid_material")
            self.page.get_by_label("Account Name", exact=True).fill(name)
            self.ensure()
            self.page.get_by_label("Secret Key or OTP URI", exact=True).fill(uri)
            self.ensure()
            self.page.get_by_role("button", name="Add Account", exact=True).click()
            return {"ok": True}
        if op == "open_record":
            self.page.bring_to_front()
            if "Account Setup" in self.text():
                skip = self.page.get_by_role("button", name=re.compile(r"^Skip(?: for now)?$"))
                if skip.count() == 1: skip.click()
            # Account management is a table of edit links. OTP cards, headings
            # and Reveal controls are on Dashboard.
            self.page.goto("https://authn8.com/dashboard", wait_until="domcontentloaded")
            self.page.get_by_role("heading", name=name, exact=True).wait_for(state="visible")
            return {"ok": True}
        if op == "read_code":
            heading = self.page.get_by_role("heading", name=name, exact=True)
            if heading.count() != 1: raise ValueError("record_not_unique")
            parent = heading
            for _ in range(8):
                parent = parent.locator("xpath=..")
                reveal = parent.get_by_role("button", name="Reveal code for " + name, exact=True)
                hide = parent.get_by_role("button", name="Hide code for " + name, exact=True)
                if reveal.count() + hide.count() == 1:
                    if reveal.count(): reveal.click()
                    values = {re.sub(r"\s", "", t) for t in parent.locator("*").all_text_contents()}
                    codes = {v for v in values if re.fullmatch(r"\d{6}", v)}
                    if len(codes) != 1: return {"state": "waiting"}
                    return {"code": codes.pop()}
            return {"state": "waiting"}
        raise ValueError("unsupported_operation")

    def source_ensure(self, request):
        self.check()
        if request.get("run") != self.source_run or not self.source_page: raise ValueError("wrong_source_run")
        if not source_url_allowed(self.source_page.url, self.source_service):
            raise ValueError("untrusted_source")
        if self.source_service == "slack" and urlsplit(self.source_page.url).hostname not in {self.source_workspace_host, "slack.com", "app.slack.com"}:
            raise ValueError("untrusted_source")
        if self.source_service == "aws":
            host = urlsplit(self.source_page.url).hostname or ""
            account = host.split(".")[0]
            if re.fullmatch(r"[0-9]{12}", account) and account != self.aws_account["accountID"]:
                raise ValueError("untrusted_source")
            if self.aws_security_page() and self.aws_identity_match(self.source_page.locator("body").inner_text()) is False:
                self.aws_identity_verified = False
                raise ValueError("untrusted_source")
        if self.source_confirmation_binding and self.source_confirmation_binding["url"] != self.source_page.url:
            self.source_confirmation_binding = None
            self.source_material_digest = None

    def source_form(self):
        page = self.source_page
        body = page.locator("body").inner_text().lower()
        if self.source_email_verification(body): return None
        path = urlsplit(page.url).path.lower()
        login = (self.source_service == "github" and (path in ("/login", "/session") or path.startswith("/sessions/two-factor") or "confirm access" in body)) or \
            (self.source_service == "google" and urlsplit(page.url).hostname == "accounts.google.com") or \
            (self.source_service == "facebook" and any(p in path for p in ("login", "checkpoint", "two_step", "auth_platform"))) or \
            (self.source_service == "slack" and ("signin" in path or "checkcookie" in path or path == "/sudo" or ("2fa" in path and "confirm your password" in body))) or \
            (self.source_service == "aws" and (urlsplit(page.url).hostname or "").endswith("signin.aws.amazon.com"))
        if not login or "scan the qr" in body or "set up your authenticator" in body: return None
        def one(selectors):
            for selector in selectors:
                loc = page.locator(selector).filter(visible=True)
                if loc.count() == 1: return loc
            return None
        user = one(["input#login_field", "input[name=email]", "input[type=email]", "input[autocomplete=username]", "input[name=username]", "input#username"])
        password = one(["input[type=password]"])
        code = one(["input[autocomplete=one-time-code]", "input[name=otp]", "input[name=app_otp]", "input[name=approvals_code]", "input[name=mfaCode]", "input#mfaCode"])
        if code is None:
            loc = page.get_by_role("textbox", name=re.compile(r"^(?:Enter (?:the )?(?:verification )?code|Authentication code|Verification code|Code|Login code|6.digit code|MFA code|MFA token)$", re.I)).filter(visible=True)
            if loc.count() == 1: code = loc
        submit_scope = page
        anchor = code if code is not None else password if password is not None else user
        if anchor is not None:
            form = anchor.locator("xpath=ancestor::form[1]")
            if form.count() == 1: submit_scope = form
        submit = submit_scope.get_by_role("button", name=re.compile(r"^(?:Sign in|Sign In With Email|Log in|Login|Next|Continue|Verify(?: code)?|Confirm(?: Password)?)$", re.I)).filter(visible=True)
        if submit.count() != 1: return None
        if user is not None and password is not None: return ("primary", [user, password], submit)
        if user is not None and password is None and code is None: return ("username", [user], submit)
        if password is not None and user is None: return ("password", [password], submit)
        if code is not None and user is None and password is None: return ("totp", [code], submit)
        return None

    def source_email_verification(self, body=None):
        if self.source_service != "facebook" or urlsplit(self.source_page.url).hostname != "accountscenter.facebook.com":
            return False
        body = body if body is not None else self.source_page.locator("body").inner_text().lower()
        return "we've sent a confirmation code" in body and "@" in body

    def source_shared_meta_account(self):
        return (self.source_service == "facebook" and
                urlsplit(self.source_page.url).hostname == "accountscenter.facebook.com" and
                re.search(r"\bMeta Account\b", self.source_page.locator("body").inner_text(), re.I) is not None)

    def source_observe(self, identity):
        page = self.source_page
        body = page.locator("body").inner_text()
        lower = body.lower()
        if time.monotonic() < self.source_settle_until: return {"state": "waiting"}
        if self.source_email_verification(lower): return {"state": "email_verification"}
        if self.source_submission_issue: return {"state": "attention", "issue": self.source_submission_issue}
        if "verify you are human" in lower or "captcha" in lower: return {"state": "attention", "issue": "humanCheck"}
        if not self.source_retrying_credentials and any(x in lower for x in ("incorrect password", "password is incorrect", "wrong password", "incorrect username", "invalid username or password")): return {"state": "attention", "issue": "credentialsRejected"}
        if "incorrect code" in lower or "invalid authentication code" in lower: return {"state": "attention", "issue": "codeRejected"}
        if "verify your device" in lower or "device verification" in lower: return {"state": "attention", "issue": "unsupportedStep"}
        if self.source_service == "aws" and (urlsplit(page.url).hostname or "").endswith("signin.aws.amazon.com"):
            kind = "Root user" if self.aws_account["kind"] == "root" else "IAM user"
            radio = page.get_by_role("radio", name=kind, exact=True).filter(visible=True)
            if radio.count() == 1 and not radio.is_checked():
                radio.check(); return {"state":"waiting"}
        if self.source_service == "slack":
            password_path = page.get_by_role("link", name=re.compile(r"sign in with (?:a |your )?password|use (?:a |your )?password", re.I)).filter(visible=True)
            if password_path.count() == 1 and "password-method" not in self.source_advanced:
                self.source_advanced.add("password-method"); password_path.click(); self.source_settle_until=time.monotonic()+1
                return {"state":"waiting"}
        form = self.source_form()
        if form: return {"state": "form", "kind": form[0]}
        url = urlsplit(page.url)
        if self.source_service == "aws":
            if self.aws_security_page():
                match = self.aws_identity_match(body)
                if match is False:
                    self.aws_identity_verified = False
                    return {"state":"attention", "issue":"identityMismatch"}
                if match is True:
                    self.aws_identity_verified = True
                    target = self.aws_account
                    return {"state":"observed_identity", "identity":"aws:"+target["kind"]+":"+target["accountID"]+":"+target["username"].lower()}
                return {"state":"mfa"} if self.aws_identity_verified else {"state":"waiting"}
            return {"state":"waiting"} if (url.hostname or "").endswith("signin.aws.amazon.com") else {"state":"session"}
        if self.source_service == "slack":
            if "single sign-on" in lower and ("required" in lower or "sign in with" in lower):
                return {"state":"attention", "issue":"managedBySSO"}
            if url.hostname == self.source_workspace_host and url.path == "/account/settings":
                section = page.locator("#change_email")
                if section.count() == 1:
                    emails = set(re.findall(r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+", section.inner_text(), re.I))
                    if len(emails) == 1: return {"state":"observed_identity", "identity":emails.pop()}
            if url.hostname == self.source_workspace_host and url.path.startswith("/account/settings/2fa"):
                return {"state":"mfa"}
            return {"state":"waiting"} if "signin" in url.path or "checkcookie" in url.path else {"state":"session"}
        if self.source_service == "github" and (url.path.startswith("/sessions/two-factor") or "confirm access" in lower):
            choice_label = re.compile(r"(?:authenticator|authentication) (?:app|code)", re.I)
            choices = page.get_by_role("button", name=choice_label).or_(
                page.get_by_role("link", name=choice_label)).or_(
                page.get_by_role("menuitem", name=choice_label)).or_(
                page.locator('a[href="/sessions/two-factor/app"], a[href^="/sessions/two-factor/app?"]')).filter(visible=True)
            menu_label = re.compile(r"Having problems\?|More options|Try another method|Use (?:a )?different (?:method|verification method)", re.I)
            menus = page.get_by_role("button", name=menu_label).or_(page.locator("summary").filter(has_text=menu_label)).filter(visible=True)
            method_picker_trace(choices.count(), menus.count(), page)
            if choices.count() == 1 and "login-authenticator" not in self.source_advanced:
                self.check(); choices.click(); self.source_advanced.add("login-authenticator")
                self.source_settle_until = time.monotonic() + 1
                return {"state": "waiting"}
            if not choices.count() and menus.count() == 1 and "login-methods" not in self.source_advanced:
                self.check(); menus.click(); self.source_advanced.add("login-methods")
                self.source_settle_until = time.monotonic() + 0.5
                return {"state": "waiting"}
            if url.path.startswith("/sessions/two-factor"): return {"state": "waiting"}
        identity_paths = {"github": "/settings/emails" if "@" in identity else "/settings/profile", "google": "/", "facebook": "/personal_info/contact_points"}
        security_paths = {"github": "/settings/security", "google": "/signinoptions/two-step-verification", "facebook": "/password_and_security/two_factor"}
        if url.path.rstrip("/") == security_paths[self.source_service].rstrip("/"):
            if self.source_shared_meta_account() and not self.source_meta_scope_approved:
                return {"state": "attention", "issue": "sharedMetaAccount"}
            return {"state": "mfa"}
        if url.path.rstrip("/") == identity_paths[self.source_service].rstrip("/"):
            if not identity and self.source_service in {"github", "google"}:
                if self.source_service == "github":
                    links = page.get_by_role("link", name=re.compile(r"^(?:Go to your personal profile|Your profile)$", re.I)).filter(visible=True)
                    destinations = [urlsplit(node.get_attribute("href") or "") for node in links.all()]
                    profiles = {url.path.strip("/") for url in destinations if url.hostname in (None, "github.com") and url.scheme in ("", "https")}
                    profiles = {name for name in profiles if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", name)}
                    if len(profiles) == 1: return {"state":"observed_identity", "identity":profiles.pop()}
                if self.source_service == "google":
                    labels = [node.get_attribute("aria-label") or "" for node in page.locator('[aria-label*="Google Account"]').filter(visible=True).all()]
                    emails = {value.lower() for value in re.findall(r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+", " ".join(labels), re.I)}
                    if len(emails) == 1: return {"state":"observed_identity", "identity":emails.pop()}
                return {"state":"attention", "issue":"identityNeeded"}
            if "@" in identity:
                emails = set(re.findall(r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+", body, re.I))
                return {"state": "identity", "matches": identity.lower() in {v.lower() for v in emails}}
            heading = page.get_by_role("heading", level=1).all_text_contents()
            return {"state": "identity", "matches": any("(" + identity.lower() + ")" in v.lower() for v in heading)}
        return {"state": "session"}

    def confirmation_field(self):
        field = self.source_page.get_by_label(re.compile(
            r"^(?:Verify the code from the app|Verification code|Authentication code|Code|Enter code|Enter the 6-digit code)$", re.I)).filter(visible=True)
        if field.count() == 0:
            field = self.source_page.locator(
                'input[autocomplete="one-time-code"], input[name="otp"], input[name="app_otp"], input[inputmode="numeric"]').filter(visible=True)
        return field if field.count() == 1 else None

    def confirmation_button_name(self):
        return "Verify Code" if self.source_service == "slack" else "Verify" if self.source_service == "google" else "Add MFA" if self.source_service == "aws" else "Save"

    def aws_confirmation_fields(self):
        if not self.aws_identity_verified or not self.aws_security_page(): return None
        first = self.source_page.get_by_label(re.compile(r"^MFA code 1$", re.I)).filter(visible=True)
        second = self.source_page.get_by_label(re.compile(r"^MFA code 2$", re.I)).filter(visible=True)
        return [first, second] if first.count() == second.count() == 1 else None

    def google_confirmation_ready(self):
        binding = self.source_confirmation_binding
        if self.source_service != "google" or not binding or binding["run"] != self.source_run or binding["url"] != self.source_page.url:
            return False
        return (self.confirmation_field() is not None and
                self.source_page.get_by_role("button", name="Verify", exact=True).filter(visible=True).count() == 1)

    def capture_source_material(self):
        import Foundation
        import Vision
        data = self.source_page.screenshot()
        image = Foundation.NSData.dataWithBytes_length_(data, len(data))
        reader = Vision.VNDetectBarcodesRequest.alloc().init()
        reader.setSymbologies_([Vision.VNBarcodeSymbologyQR])
        handler = Vision.VNImageRequestHandler.alloc().initWithData_options_(image, None)
        ok, error = handler.performRequests_error_([reader], None)
        values = [str(v.payloadStringValue()) for v in (reader.results() or []) if str(v.payloadStringValue()).startswith("otpauth://totp/")]
        return values[0] if ok and error is None and len(values) == 1 else None

    def prepare_confirmation(self, material_digest):
        if self.source_service != "google": return True
        if not isinstance(material_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", material_digest): return False
        location = urlsplit(self.source_page.url)
        if location.hostname != "myaccount.google.com" or not location.path.startswith("/signinoptions/two-step-verification"):
            return False
        binding = self.source_confirmation_binding
        if binding:
            return binding == {"run": self.source_run, "url": self.source_page.url, "digest": material_digest}
        if not self.source_setup_seen or self.source_material_digest != material_digest: return False
        # Re-read the current QR before Next; the service may have regenerated it
        # while the app was importing the first observation into AuthN8.
        current = self.source_call({"op": "source_setup", "run": self.source_run})
        if current.get("state") != "material" or hashlib.sha256(current["uri"].encode()).hexdigest() != material_digest:
            return False
        self.source_confirmation_binding = {"run": self.source_run, "url": self.source_page.url, "digest": material_digest}
        if self.google_confirmation_ready(): return True
        button = self.source_page.get_by_role("button", name="Next", exact=True).filter(visible=True)
        if button.count() != 1 or not button.is_enabled():
            self.source_confirmation_binding = None
            return False
        button.click()
        return True

    def confirmation_locked_for_save(self):
        # A disabled field alone can mean loading or an error. Require the
        # same captured setup, a complete code, and an enabled final Save.
        # This is only readiness for the tester's Save, never success proof.
        if self.source_service == "aws":
            fields = self.aws_confirmation_fields()
            button = self.source_page.get_by_role("button", name="Add MFA", exact=True).filter(visible=True)
            return (self.source_setup_seen and fields is not None and
                    all(re.fullmatch(r"\d{6}", f.input_value()) for f in fields) and button.count() == 1 and button.is_enabled())
        if not self.source_setup_seen or self.source_service not in {"github","slack","google"} or self.source_form() is not None:
            return False
        if self.source_service == "google" and not self.google_confirmation_ready(): return False
        field = self.confirmation_field()
        if field is None or not re.fullmatch(r"\d{6}", field.input_value().replace(" ", "")):
            return False
        if self.source_service == "github" and not field.is_disabled() and field.get_attribute("readonly") is None:
            return False
        save = self.source_page.get_by_role("button", name=self.confirmation_button_name(), exact=True).filter(visible=True)
        return save.count() == 1 and save.is_enabled()

    def source_call(self, request):
        op = request["op"]
        if op == "source_open":
            self.check()
            from uuid import UUID
            run = str(UUID(request["run"]))
            if request["service"] not in {"github", "google", "facebook", "slack", "aws"}: raise ValueError("invalid_service")
            if not source_url_allowed(request["url"], request["service"]): raise ValueError("untrusted_destination")
            aws = validate_aws_account(request.get("aws_account")) if request["service"] == "aws" else None
            if self.source_context: self.source_context.close()
            self.source_run, self.source_service = run, request["service"]
            self.source_setup_seen = False; self.source_advanced = set()
            self.source_material_digest = None; self.source_confirmation_binding = None
            self.source_submission_issue = None; self.source_settle_until = 0
            self.source_retrying_credentials = False
            self.source_save_attempted = False
            self.source_meta_scope_approved = False
            self.source_workspace_host = request.get("workspace_host")
            self.aws_account = aws; self.aws_identity_verified = False
            if self.source_service == "slack" and not re.fullmatch(r"[a-z0-9][a-z0-9-]*\.slack\.com", self.source_workspace_host or ""):
                raise ValueError("invalid_workspace")
            self.source_context = self.browser.new_context(no_viewport=True, accept_downloads=False)
            self.source_page = self.source_context.new_page()
            def navigation(frame):
                if frame == self.source_page.main_frame:
                    self.source_material_digest = None
                    self.source_confirmation_binding = None
                    self.aws_identity_verified = False
            self.source_page.on("framenavigated", navigation)
            self.source_page.set_default_timeout(7000)
            def scope(route):
                value = route.request
                if value.is_navigation_request() and value.frame == self.source_page.main_frame and not source_url_allowed(value.url, self.source_service): route.abort()
                else: route.continue_()
            self.source_page.route("**/*", scope)
            self.source_page.goto(request["url"], wait_until="domcontentloaded")
        self.source_ensure(request)
        page = self.source_page
        if op == "source_open": return {"ok": True}
        if op == "source_focus": page.bring_to_front(); return {"ok": True}
        if op == "source_observe": return self.source_observe(request["identity"])
        if op == "source_prepare_credential_retry":
            self.source_submission_issue = None; self.source_settle_until = 0
            self.source_retrying_credentials = True
            return {"ok":True}
        if op == "source_password_setup":
            if self.source_service != "slack" or urlsplit(page.url).hostname != self.source_workspace_host: return {"ok": False}
            link = page.get_by_role("link", name="Need to create or reset your Slack password?", exact=True).filter(visible=True)
            if link.count() != 1: return {"ok": False}
            link.click()
            return {"ok": True}
        if op == "source_plan_controls":
            from uuid import uuid4
            forbidden = re.compile(r"delete|deactivate|disable|remove|reset|sign out|log out|purchase|buy|pay|upgrade|save|\bverify\b|add mfa|enable mfa|password|passkey", re.I)
            controls, nodes = [], {}
            for role in ("button", "link"):
                for node in page.get_by_role(role).filter(visible=True).all():
                    label = node.inner_text().strip()
                    if (not label or len(label) > 100 or "@" in label or re.search(r"\d{4,}", label) or forbidden.search(label)
                            or not node.is_enabled()): continue
                    if role == "link":
                        from urllib.parse import urljoin
                        if not source_url_allowed(urljoin(page.url, node.get_attribute("href") or ""), self.source_service): continue
                    ident = "c" + str(len(controls))
                    controls.append({"id":ident,"role":role,"label":label}); nodes[ident] = node
                    if len(controls) == 30: break
                if len(controls) == 30: break
            screen = str(uuid4())
            self.source_plan = {"id":screen,"url":page.url,"created":time.monotonic(),"nodes":nodes,"controls":controls}
            return {"screen_id":screen,"controls":controls}
        if op == "source_apply_plan":
            plan = self.source_plan
            if not plan or request.get("screen_id") != plan["id"] or page.url != plan["url"] or time.monotonic()-plan["created"] > 20:
                return {"ok":False}
            ident = request.get("control_id")
            node = plan["nodes"].get(ident)
            expected = next((c["label"] for c in plan["controls"] if c["id"] == ident), None)
            self.source_plan = None
            if node is None or node.count()!=1 or not node.is_visible() or not node.is_enabled() or node.inner_text().strip()!=expected:
                return {"ok":False}
            self.source_ensure(request); node.click(); return {"ok":True}
        if op == "source_approve_meta_scope":
            if not self.source_shared_meta_account(): return {"ok": False}
            self.source_meta_scope_approved = True
            return {"ok": True}
        if op == "source_navigate":
            if not source_url_allowed(request["url"], self.source_service): raise ValueError("untrusted_destination")
            self.source_material_digest = None; self.source_confirmation_binding = None
            page.goto(request["url"], wait_until="domcontentloaded")
            self.source_ensure(request); return {"ok": True}
        if op == "source_submit":
            form = self.source_form()
            if not form or form[0] != request["kind"] or len(form[1]) != len(request["values"]): raise ValueError("changed_form")
            for field, value in zip(form[1], request["values"]):
                self.source_ensure(request)
                if not isinstance(value, str) or len(value) > 4096: raise ValueError("invalid_value")
                field.fill(value)
            self.source_ensure(request)
            # GitHub may submit an OTP as soon as its last digit is filled.
            # Reacquire the form so we do not wait on its detached Verify button.
            current = self.source_form()
            if current is not None:
                if current[0] != request["kind"]: return {"ok": True}
                from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
                try:
                    current[2].click(timeout=2000)
                except PlaywrightTimeoutError:
                    self.source_ensure(request)
                    if self.source_form() is not None: raise
            self.source_submission_issue = None
            self.source_retrying_credentials = False
            self.source_settle_until = time.monotonic() + 2
            return {"ok": True}
        if op == "source_clear":
            passwords = page.locator("input[type=password]").filter(visible=True)
            if passwords.count() == 1: passwords.fill("")
            return {"ok": True}
        if op in ("source_authenticator", "source_next"):
            if self.source_service == "aws":
                if not self.aws_identity_verified or not self.aws_security_page(): return {"ok":False}
                name = page.get_by_label(re.compile(r"^Device name$", re.I)).filter(visible=True)
                if name.count() == 1 and not name.input_value():
                    name.fill("AuthN8-"+self.source_run[:8]); return {"ok":True}
                radio = page.get_by_role("radio", name="Authenticator app", exact=True).filter(visible=True)
                if radio.count() == 1 and not radio.is_checked(): radio.check(); return {"ok":True}
                choices = r"^(?:Assign MFA device|Show QR code|Next)$"
                action = page.get_by_role("button", name=re.compile(choices, re.I)).filter(visible=True)
                if action.count() != 1: return {"ok":False}
                action.click(); return {"ok":True}
            labels = r"^(?:Edit Authenticator app|Authenticator|Authenticator app|Authentication app)$" if op == "source_authenticator" else r"^(?:Set up authenticator|Set up authenticator app|Add authenticator app|Change authenticator app|Use your authenticator app)$"
            if self.source_service == "facebook" and op == "source_authenticator":
                if self.source_shared_meta_account() and not self.source_meta_scope_approved: return {"ok": False}
                labels = r"^(?:Authentication app|Authenticator app|Manage authentication)$"
            if self.source_service == "slack": labels = r"^(?:Use an app|Set Up Two-Factor Authentication)$"
            buttons = page.get_by_role("button", name=re.compile(labels, re.I)).or_(page.get_by_role("link", name=re.compile(labels, re.I))).filter(visible=True)
            if buttons.count() != 1: return {"ok": False}
            name = buttons.inner_text().strip()
            if op == "source_next" and name in self.source_advanced: return {"ok": False}
            self.source_advanced.add(name)
            buttons.click(); return {"ok": True}
        if op == "source_contains":
            code = request["code"]
            if not self.source_setup_seen or not re.fullmatch(r"\d{6}", code): return {"matches": False}
            if self.source_service == "google" and not self.google_confirmation_ready(): return {"matches": False}
            values = page.locator("input:visible").evaluate_all("els => els.map(el => el.value)")
            return {"matches": sum(v.replace(" ", "") == code for v in values) == 1}
        if op in ("source_contains_codes", "source_fill_confirmation_codes"):
            codes = request.get("codes")
            fields = self.aws_confirmation_fields() if self.source_service == "aws" else None
            if (not self.source_setup_seen or fields is None or not isinstance(codes, list) or len(codes) != 2 or
                    codes[0] == codes[1] or not all(isinstance(c, str) and re.fullmatch(r"\d{6}", c) for c in codes)):
                return {"matches":False} if op == "source_contains_codes" else {"ok":False}
            if op == "source_fill_confirmation_codes":
                for field, code in zip(fields, codes): self.source_ensure(request); field.fill(code)
            matches = all(field.input_value() == code for field, code in zip(fields, codes))
            return {"matches":matches} if op == "source_contains_codes" else {"ok":matches}
        if op == "source_confirmation_locked":
            return {"locked": self.confirmation_locked_for_save()}
        if op == "source_prepare_confirmation":
            return {"ok": self.prepare_confirmation(request.get("material_digest"))}
        if op == "source_save_confirmation":
            if self.source_save_attempted or not self.confirmation_locked_for_save():
                return {"ok": False}
            # One submission per browser run. The native controller journals
            # savePending first and verifies through a separate private login.
            self.source_save_attempted = True
            self.source_ensure(request)
            page.get_by_role("button", name=self.confirmation_button_name(), exact=True).filter(visible=True).click()
            return {"ok": True}
        if op == "source_fill_confirmation":
            code = request.get("code", "")
            if not self.source_setup_seen or not re.fullmatch(r"\d{6}", code) or self.source_form() is not None:
                raise ValueError("not_an_enrollment_confirmation")
            if self.source_service == "google" and not self.google_confirmation_ready():
                raise ValueError("not_an_enrollment_confirmation")
            field = self.confirmation_field()
            if field is None: raise ValueError("confirmation_not_unique")
            if field.is_disabled() or field.get_attribute("readonly") is not None:
                return {"ok": False, "locked": self.confirmation_locked_for_save()}
            self.source_ensure(request); field.fill(code)
            return {"ok": field.input_value().replace(" ", "") == code}
        if op == "source_setup":
            body = page.locator("body").inner_text().lower()
            if self.source_service == "aws":
                if not self.aws_identity_verified or not self.aws_security_page() or self.aws_identity_match(page.locator("body").inner_text()) is False:
                    return {"state":"waiting"}
                if self.source_save_attempted and "mfa" in body and ("successfully" in body or "assigned" in body):
                    return {"state":"accepted"}
            if self.source_email_verification(body): return {"state": "email_verification"}
            if self.source_setup_seen and ("two-factor authentication updated" in body or ("successfully" in body and ("authenticator" in body or "two-factor" in body))): return {"state": "accepted"}
            if self.source_save_attempted and self.source_service == "slack" and ("backup codes" in body or "two-factor authentication is active" in body):
                return {"state":"accepted"}
            if (self.source_save_attempted and self.source_service == "github"
                    and urlsplit(page.url).path.rstrip("/") == "/settings/security"
                    and "authenticator app" in body and "configured" in body
                    and self.confirmation_field() is None):
                return {"state": "accepted"}
            form = self.source_form()
            if form: return {"state": "form", "kind": form[0]}
            if self.source_confirmation_binding:
                return ({"state": "confirmation", "material_digest": self.source_confirmation_binding["digest"]}
                        if self.google_confirmation_ready() else {"state": "waiting"})
            if "qr" not in body and "scan" not in body: return {"state": "waiting"}
            material = self.capture_source_material()
            if material is not None:
                self.source_setup_seen = True
                self.source_material_digest = hashlib.sha256(material.encode()).hexdigest()
                return {"state": "material", "uri": material}
            return {"state": "waiting"}
        raise ValueError("unsupported_source_operation")

    def close(self):
        try:
            if self.context: self.context.close()
            if self.browser: self.browser.close()
        finally:
            if self.runtime: self.runtime.stop()
            self.page = self.context = self.browser = self.runtime = None
            self.source_page = self.source_context = None


def main():
    browser = AuthN8Browser()
    requests = queue.Queue()
    def receive():
        try:
            for line in sys.stdin:
                try:
                    if len(line) > 65536: raise ValueError()
                    request = json.loads(line)
                    if type(request.get("id")) is not int: raise ValueError()
                    if request.get("op") == "pause": browser.cancelled.set(); continue
                    if request.get("op") == "resume": browser.cancelled.clear(); continue
                    if request.get("op") == "stop": browser.cancelled.set(); break
                    requests.put(request)
                except (ValueError, TypeError): requests.put({"id": None, "op": "invalid"})
        finally:
            browser.cancelled.set(); requests.put(None)
    threading.Thread(target=receive, daemon=True).start()
    try:
        while True:
            request = requests.get()
            if request is None: break
            try:
                value = browser.call(request)
                result = {"id": request["id"], **value}
            except Exception as error:
                # Library errors can contain form values. Never serialize them.
                result = {"id": request.get("id"), "error": "operation_unavailable", "stage": browser.phase}
                reason = safe_failure_reason(error)
                if reason is not None: result["reason"] = reason
            print(json.dumps(result, separators=(",", ":")), flush=True)
            if request.get("op") == "close": break
    finally:
        try: browser.close()
        except Exception: pass


if __name__ == "__main__": main()
