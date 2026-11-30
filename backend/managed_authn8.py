"""Private line-delimited RPC for a visible, app-owned AuthN8 browser.

No arbitrary evaluation/navigation endpoint. No trace, screenshot, HAR, cookie
export or credential-bearing log is produced. All values travel over stdio.
"""
import json
import os
import re
import sys
import queue
import threading
from urllib.parse import urlsplit


def trusted(url):
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname == "authn8.com" and not parts.username and not parts.password and parts.port in (None, 443)


class AuthN8Browser:
    def __init__(self):
        self.runtime = self.browser = self.context = self.page = None
        self.expected_email = None
        self.expected_team = None
        self.cancelled = threading.Event()
        self.phase = "idle"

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
        values = self.page.locator("#sidebar a").all_text_contents()
        values = [" ".join(v.split()) for v in values]
        candidates = [v[7:].strip() for v in values if v.lower().startswith("authn8 ")]
        if len(candidates) != 1:
            # The brand/team link is also used in the mobile sidebar.
            values = self.page.get_by_role("link").all_text_contents()
            values = [" ".join(v.split()) for v in values]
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

    def call(self, request):
        op = request["op"]
        if op == "start": return self.start(request["url"])
        if op == "close": self.close(); return {"ok": True}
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
            self.page.goto("https://authn8.com/account/list", wait_until="domcontentloaded")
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

    def close(self):
        try:
            if self.context: self.context.close()
            if self.browser: self.browser.close()
        finally:
            if self.runtime: self.runtime.stop()
            self.page = self.context = self.browser = self.runtime = None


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
            except Exception:
                # Library errors can contain form values. Never serialize them.
                result = {"id": request.get("id"), "error": "operation_unavailable", "stage": browser.phase}
            print(json.dumps(result, separators=(",", ":")), flush=True)
            if request.get("op") == "close": break
    finally:
        try: browser.close()
        except Exception: pass


if __name__ == "__main__": main()
