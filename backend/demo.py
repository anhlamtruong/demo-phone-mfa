#!/usr/bin/env python3
"""MFA Demo backend — drives a headed browser with an AI agent that can fetch
2FA codes from a real iPhone via phone-harness."""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from openai import OpenAI
from playwright.sync_api import sync_playwright

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def log(msg: str) -> None:
    print(msg, flush=True)


def get_env(key: str) -> str:
    val = os.environ.get(key)
    if not val:
        log(f"❌ Thiếu biến môi trường: {key}")
        sys.exit(1)
    return val


# ---------------------------------------------------------------------------
# phone-harness: get 2FA code from Duo Mobile on the real iPhone
# ---------------------------------------------------------------------------

DUO_SCRIPT_TEMPLATE = r'''
open_app("Duo Mobile")
wait_stable()
import re, time
SERVICE = "__SERVICE__"
def grab():
    boxes = screen()
    hit = [b for b in boxes if SERVICE.lower() in b["text"].lower()]
    codes = [(b, "".join(m.groups())) for b in boxes
             if (m := re.fullmatch(r"(\d{3})\s?(\d{3})", b["text"].strip()))]
    if not codes:
        return None
    if hit:
        codes.sort(key=lambda c: abs(c[0]["y"] - hit[0]["y"]))
    return codes[0][1]
code = grab()
for _ in range(5):
    if code: break
    scroll("down", 0.5); time.sleep(1.2)
    code = grab()
if code:
    time.sleep(1.0)
    code = grab() or code
print("CODE:" + code if code else "FAIL")
'''


def get_code_from_duo(service: str) -> str | None:
    """Run phone-harness to read a TOTP code from Duo Mobile on the iPhone."""
    script = DUO_SCRIPT_TEMPLATE.replace("__SERVICE__", service)
    try:
        result = subprocess.run(
            ["phone-harness"],
            input=script,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except FileNotFoundError:
        log("❌ phone-harness chưa cài. Chạy: uv tool install phone-harness")
        return None
    except subprocess.TimeoutExpired:
        log("❌ phone-harness hết thời gian chờ (120s)")
        return None

    stdout = result.stdout
    m = re.search(r"CODE:(\d{6})", stdout)
    if m:
        return m.group(1)

    if "FAIL" in stdout:
        log("⚠️  Không tìm thấy code trên Duo Mobile. Kiểm tra iPhone đã khóa và Duo đã mở.")
    if result.stderr:
        for line in result.stderr.strip().splitlines()[-3:]:
            log(f"  phone-harness: {line}")
    return None


# ---------------------------------------------------------------------------
# AI tool definitions & dispatch
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "browser_snapshot",
            "description": "Take an accessibility snapshot of the current page. Returns the page's aria tree as text.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_click",
            "description": "Click an element on the page by its visible text or aria label.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "The visible text or aria label of the element to click."},
                },
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_fill",
            "description": "Fill a form field. For password fields, the value is fetched from the environment automatically — pass field='password' and value='__FROM_ENV__'.",
            "parameters": {
                "type": "object",
                "properties": {
                    "field": {"type": "string", "description": "The label, placeholder, or aria label of the field."},
                    "value": {"type": "string", "description": "The text to type. Use '__FROM_ENV__' for passwords."},
                },
                "required": ["field", "value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_code_from_duo",
            "description": "Get a 6-digit 2FA/TOTP code from the Duo Mobile app on the connected iPhone. Call this when the site asks for a verification code.",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {
                        "type": "string",
                        "enum": ["Facebook", "Google"],
                        "description": "Which service's TOTP code to read from Duo.",
                    },
                },
                "required": ["service"],
            },
        },
    },
]


class BrowserAgent:
    """Thin wrapper around a Playwright page + AI model."""

    def __init__(self, page, scenario: str, client: OpenAI, model: str):
        self.page = page
        self.scenario = scenario
        self.client = client
        self.model = model
        self.password_env_key = "FB_PASSWORD" if scenario == "facebook" else "GOOGLE_PASSWORD"
        self.messages: list[dict] = []

    def redact_passwords(self, text: str) -> str:
        passwords = {
            os.environ.get("FB_PASSWORD", ""),
            os.environ.get("GOOGLE_PASSWORD", ""),
        }
        try:
            passwords.update(self.page.locator('input[type="password"]').evaluate_all(
                "elements => elements.map(element => element.value).filter(Boolean)"
            ))
        except Exception:
            pass
        for password in sorted(passwords - {""}, key=len, reverse=True):
            # ARIA snapshots and Playwright error messages can quote/escape values.
            for value in {password, json.dumps(password)[1:-1],
                          json.dumps(password, ensure_ascii=False)[1:-1]}:
                text = text.replace(value, "[REDACTED]")
        return text

    def snapshot(self) -> str:
        try:
            snapshot = self.page.locator("body").aria_snapshot(timeout=5000)
        except Exception:
            snapshot = self.page.locator("body").inner_text(timeout=5000)
        return self.redact_passwords(snapshot)[:8000]

    def facebook_logged_in(self) -> bool:
        url = urlsplit(self.page.url)
        if url.scheme != "https" or url.hostname not in {"facebook.com", "www.facebook.com", "m.facebook.com"}:
            return False
        if url.path.startswith(("/login", "/checkpoint", "/two_step_verification", "/recover", "/auth_platform")):
            return False
        cookies = {c["name"]: c["value"] for c in self.page.context.cookies("https://www.facebook.com")}
        return bool(cookies.get("c_user") and cookies.get("xs"))

    def execute_tool(self, name: str, args: dict) -> str:
        if name == "browser_snapshot":
            snap = self.snapshot()
            return snap

        elif name == "browser_click":
            text = args["text"]
            log(f"AI đang bấm: {text}")
            try:
                loc = self.page.get_by_role("button", name=text, exact=True).first
                loc.click(timeout=5000)
            except Exception:
                try:
                    loc = self.page.get_by_role("link", name=text, exact=True).first
                    loc.click(timeout=5000)
                except Exception:
                    try:
                        loc = self.page.get_by_text(text, exact=True).first
                        loc.click(timeout=5000)
                    except Exception as e:
                        return f"Could not click '{text}': {e}"
            time.sleep(1.5)
            return "Clicked."

        elif name == "browser_fill":
            field = args["field"]
            value = args["value"]
            if value == "__FROM_ENV__" or "password" in field.lower():
                value = os.environ.get(self.password_env_key, "")
                log("AI đang điền mật khẩu…")
            else:
                log(f"AI đang điền: {field}")
            try:
                loc = self.page.get_by_label(field, exact=False).first
                loc.fill(value, timeout=5000)
            except Exception:
                try:
                    loc = self.page.get_by_placeholder(field, exact=False).first
                    loc.fill(value, timeout=5000)
                except Exception as e:
                    return f"Could not fill '{field}': {e}"
            time.sleep(0.5)
            return "Filled."

        elif name == "get_code_from_duo":
            service = args["service"]
            log("Đang lấy code từ Duo trên iPhone…")
            code = get_code_from_duo(service)
            if code:
                log("Đã có code, đang điền…")
                return f"The 6-digit code is: {code}"
            else:
                return "FAIL: could not read the code from the iPhone. The user should check that the iPhone is locked and on the desk."

        return f"Unknown tool: {name}"

    def build_system_prompt(self) -> str:
        service = "Facebook" if self.scenario == "facebook" else "Google"
        email_key = "FB_EMAIL" if self.scenario == "facebook" else "GOOGLE_EMAIL"
        email = os.environ.get(email_key, "user@example.com")
        return (
            f"You are an AI agent logging into {service}. "
            f"The email is: {email}. "
            f"For the password field, call browser_fill with value='__FROM_ENV__' — the system fills it securely. "
            f"NEVER put the actual password in your messages or tool calls. "
            f"When the site asks for a 2FA / verification code, call get_code_from_duo(service='{service}'). "
            f"Start by calling browser_snapshot to see the page, then proceed step by step. "
            f"After each action, take another snapshot to see the result. "
            f"When you see the logged-in home page or dashboard, respond with DONE."
        )

    def run(self, max_steps: int = 25) -> bool:
        self.messages = [{"role": "system", "content": self.build_system_prompt()}]

        snap = self.snapshot()
        self.messages.append({"role": "user", "content": f"Here is the current page:\n{snap}\n\nPlease log in."})

        for step in range(max_steps):
            try:
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=self.messages,
                    tools=TOOLS,
                    tool_choice="auto",
                    temperature=0,
                )
            except Exception as e:
                log(f"❌ Lỗi AI: {e}")
                return False

            msg = response.choices[0].message

            if msg.content and msg.content.strip() == "DONE":
                if self.scenario == "facebook" and not self.facebook_logged_in():
                    log("❌ AI báo DONE nhưng chưa xác nhận được phiên đăng nhập Facebook.")
                    return False
                log("Đăng nhập thành công ✅")
                return True

            if not msg.tool_calls:
                if msg.content:
                    log(f"AI: {msg.content[:200]}")
                self.messages.append({"role": "assistant", "content": msg.content or ""})
                continue

            self.messages.append(msg)

            for tc in msg.tool_calls:
                fn_name = tc.function.name
                try:
                    fn_args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    fn_args = {}

                result = self.execute_tool(fn_name, fn_args)
                self.messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": self.redact_passwords(result),
                })

        log("⚠️  Hết bước AI mà chưa đăng nhập xong.")
        return False


# ---------------------------------------------------------------------------
# Main scenarios
# ---------------------------------------------------------------------------

def run_facebook(client: OpenAI, model: str) -> bool:
    log("Đang mở trình duyệt (Facebook — persistent profile)…")
    app_support = Path.home() / "Library" / "Application Support" / "MFADemo"
    profile_dir = str(app_support / "fb-profile")

    with sync_playwright() as pw:
        ctx = pw.chromium.launch_persistent_context(
            profile_dir,
            headless=False,
            viewport={"width": 1280, "height": 900},
            args=["--disable-blink-features=AutomationControlled"],
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()

        log("Đang truy cập facebook.com/login…")
        page.goto("https://www.facebook.com/login", wait_until="domcontentloaded", timeout=30000)
        time.sleep(2)

        log("AI đang phân tích trang…")
        agent = BrowserAgent(page, "facebook", client, model)
        success = agent.run()

        if success:
            time.sleep(3)
        ctx.close()
    return success


def run_google(client: OpenAI, model: str) -> bool:
    log("Đang mở trình duyệt (Google — Chrome, phiên mới)…")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=False,
            channel="chrome",
            args=["--disable-blink-features=AutomationControlled"],
        )
        ctx = browser.new_context(viewport={"width": 1280, "height": 900})
        page = ctx.new_page()

        log("Đang truy cập accounts.google.com…")
        page.goto("https://accounts.google.com", wait_until="domcontentloaded", timeout=30000)
        time.sleep(2)

        log("AI đang phân tích trang…")
        agent = BrowserAgent(page, "google", client, model)
        success = agent.run()

        if success:
            time.sleep(3)
        ctx.close()
        browser.close()
    return success


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="MFA Demo backend — AI-driven browser login with iPhone 2FA",
    )
    parser.add_argument(
        "--scenario",
        choices=["facebook", "google"],
        required=True,
        help="Which login flow to demo.",
    )
    args = parser.parse_args()

    load_dotenv()

    ai_base_url = get_env("AI_BASE_URL")
    ai_api_key = get_env("AI_API_KEY")
    ai_model = get_env("AI_MODEL")

    client = OpenAI(base_url=ai_base_url, api_key=ai_api_key)

    if args.scenario == "facebook":
        success = run_facebook(client, ai_model)
    else:
        success = run_google(client, ai_model)

    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
