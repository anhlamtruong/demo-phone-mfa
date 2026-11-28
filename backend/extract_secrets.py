#!/usr/bin/env python3
"""Extract TOTP secrets from service 2FA settings and store in AuthN8.

The AI agent logs into each service, navigates to 2FA/authenticator setup,
reads the TOTP secret key, stores it in AuthN8, and verifies by entering
an AuthN8-generated code back into the service.

Usage:
    python extract_secrets.py --accounts "Facebook :: user@email.com"
    python extract_secrets.py --all         # all accounts from AuthN8 vault
"""

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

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
# phone-harness: read current 2FA code from Duo during login
# ---------------------------------------------------------------------------

def get_code_from_duo(service: str) -> str | None:
    from migrate import get_code_from_duo as _get
    return _get(service)


# ---------------------------------------------------------------------------
# AI Tools for secret extraction
# ---------------------------------------------------------------------------

EXTRACT_TOOLS = [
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
            "description": (
                "Fill a form field. For password fields, pass value='__FROM_ENV__'. "
                "For TOTP verification codes, pass value='__CODE__' — the system generates and fills the real code."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "field": {"type": "string", "description": "The label, placeholder, or aria label of the field."},
                    "value": {"type": "string", "description": "The text to type. Use '__FROM_ENV__' for passwords, '__CODE__' for TOTP codes."},
                },
                "required": ["field", "value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_navigate",
            "description": "Navigate to a URL.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "The URL to navigate to."},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_duo_code",
            "description": (
                "Read a fresh TOTP code from Duo Mobile on the iPhone for login verification. "
                "Use this when the service asks for a 2FA code during login. "
                "The code is filled into the verification field and submitted automatically."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "The service name to find in Duo (e.g. 'Facebook', 'Google')."},
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_secret",
            "description": (
                "Report the TOTP secret key you found on the page. "
                "The secret is a base32 string (letters A-Z, digits 2-7, usually 16-32 chars) "
                "shown near a QR code when setting up an authenticator app. "
                "After reporting, the system will verify it by generating a code."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "secret": {
                        "type": "string",
                        "description": "The TOTP secret key (base32 string).",
                    },
                },
                "required": ["secret"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_failure",
            "description": "Report that you could not extract the TOTP secret.",
            "parameters": {
                "type": "object",
                "properties": {
                    "reason": {"type": "string", "description": "Why extraction failed."},
                },
                "required": ["reason"],
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Secret Extractor Agent
# ---------------------------------------------------------------------------

class SecretExtractorAgent:
    """AI agent that logs into a service, navigates to 2FA settings,
    and extracts the TOTP secret key."""

    def __init__(self, page, client: OpenAI, model: str, account_name: str,
                 password_env_key: str, email: str):
        self.page = page
        self.client = client
        self.model = model
        self.account_name = account_name
        self.password_env_key = password_env_key
        self.email = email
        self.sensitive_values: set[str] = set()
        self._extracted_secret: str | None = None
        self._pending_code: str | None = None

    def redact(self, text: str) -> str:
        passwords = {os.environ.get(self.password_env_key, "")}
        passwords.update(self.sensitive_values)
        for pw in sorted(passwords - {""}, key=len, reverse=True):
            text = text.replace(pw, "[REDACTED]")
        return text

    def snapshot(self) -> str:
        try:
            snap = self.page.locator("body").aria_snapshot(timeout=5000)
        except Exception:
            snap = self.page.locator("body").inner_text(timeout=5000)
        return self.redact(snap)[:8000]

    def execute_tool(self, name: str, args: dict) -> str:
        if name == "browser_snapshot":
            return self.snapshot()

        elif name == "browser_click":
            text = args["text"]
            log(f"    AI click: {text}")
            try:
                self.page.get_by_role("button", name=text, exact=True).first.click(timeout=5000)
            except Exception:
                try:
                    self.page.get_by_role("link", name=text, exact=True).first.click(timeout=5000)
                except Exception:
                    try:
                        self.page.get_by_text(text, exact=True).first.click(timeout=5000)
                    except Exception as e:
                        return f"Could not click '{text}': {e}"
            time.sleep(1.5)
            return "Clicked."

        elif name == "browser_fill":
            field, value = args["field"], args["value"]
            if value == "__FROM_ENV__" or "password" in field.lower():
                value = os.environ.get(self.password_env_key, "")
                log(f"    AI fill: {field} (password filled securely)")
            elif value == "__CODE__":
                if self._pending_code:
                    value = self._pending_code
                    self._pending_code = None
                    log(f"    AI fill: {field} (verification code filled securely)")
                else:
                    return "No pending code available. Use get_duo_code first or wait for report_secret verification."
            else:
                log(f"    AI fill: {field}")
            try:
                loc = self.page.get_by_label(field, exact=False).first
                loc.fill(value, timeout=5000)
            except Exception:
                try:
                    loc = self.page.get_by_placeholder(field, exact=False).first
                    loc.fill(value, timeout=5000)
                except Exception:
                    try:
                        loc = self.page.get_by_role("textbox", name=re.compile(field, re.I)).first
                        loc.fill(value, timeout=5000)
                    except Exception as e:
                        return f"Could not fill '{field}': {e}"
            time.sleep(0.5)
            return "Filled."

        elif name == "browser_navigate":
            url = args["url"]
            log(f"    AI navigate: {url}")
            self.page.goto(url, wait_until="domcontentloaded", timeout=30000)
            time.sleep(2)
            return "Navigated."

        elif name == "get_duo_code":
            service = args["service"]
            log(f"    Đang lấy code từ Duo ({service})…")
            code = get_code_from_duo(service)
            if code:
                self.sensitive_values.add(code)
                log(f"    Đã có mã, đang điền…")
                try:
                    field = self.page.get_by_role("textbox", name=re.compile(r"code|mã|verify", re.I)).first
                    field.fill(code, timeout=5000)
                    self.page.get_by_role("button", name=re.compile(
                        r"^(Continue|Next|Verify|Confirm|Submit|Tiếp|Xác minh)$", re.I
                    )).first.click(timeout=5000)
                    time.sleep(2)
                    return "Duo code filled and submitted. Take a snapshot to check."
                except Exception as e:
                    return self.redact(f"Could not auto-submit Duo code: {e}. Try filling manually with browser_fill.")
            return "FAIL: could not read code from iPhone."

        elif name == "report_secret":
            secret = args["secret"].strip().upper().replace(" ", "")
            log(f"    AI found secret: {secret[:4]}…{secret[-4:]}")
            self._extracted_secret = secret
            return f"SECRET_EXTRACTED:{secret}"

        elif name == "report_failure":
            reason = args["reason"]
            log(f"    AI report failure: {reason}")
            return f"EXTRACTION_FAILED:{reason}"

        return f"Unknown tool: {name}"

    def build_system_prompt(self) -> str:
        issuer = self.account_name.split(" :: ")[0] if " :: " in self.account_name else self.account_name
        return (
            f"You are an AI agent extracting the TOTP secret key from {issuer}'s 2FA settings.\n\n"
            f"Account: {self.account_name}\n"
            f"Email: {self.email}\n\n"
            f"Your goal:\n"
            f"1. Log into {issuer} (use browser_fill with value='__FROM_ENV__' for the password)\n"
            f"2. If the site asks for a 2FA/verification code during login, call get_duo_code(service='{issuer}')\n"
            f"3. Navigate to Security / 2FA / Authenticator app settings\n"
            f"4. Find the option to 'Set up authenticator app' or 'Change authenticator' or 'Show secret key'\n"
            f"5. Look for the TOTP secret key — it's a base32 string (letters+digits, 16-32 chars) shown "
            f"near the QR code, often labeled 'secret key', 'setup key', 'manual entry key', or similar\n"
            f"6. Call report_secret(secret=<the key>) when you find it\n"
            f"7. After reporting, the system will generate a verification code — fill it with value='__CODE__'\n\n"
            f"SECURITY RULES:\n"
            f"- NEVER put actual passwords in your messages — use '__FROM_ENV__'\n"
            f"- NEVER put actual TOTP codes in your messages — use '__CODE__' or get_duo_code\n"
            f"- If you can't find the secret, call report_failure with the reason\n\n"
            f"Start by calling browser_snapshot to see the current page."
        )

    def run(self, start_url: str, max_steps: int = 40) -> str | None:
        """Run the extraction. Returns the TOTP secret or None."""
        self.page.goto(start_url, wait_until="domcontentloaded", timeout=30000)
        time.sleep(2)

        messages = [
            {"role": "system", "content": self.build_system_prompt()},
            {"role": "user", "content": f"Page loaded: {start_url}\n\n{self.snapshot()}\n\nPlease proceed."},
        ]

        for step in range(max_steps):
            try:
                response = self.client.chat.completions.create(
                    model=self.model, messages=messages, tools=EXTRACT_TOOLS,
                    tool_choice="auto", temperature=0,
                )
            except Exception as e:
                log(f"    ❌ AI error: {e}")
                return None

            msg = response.choices[0].message
            if not msg.tool_calls:
                if msg.content:
                    log(f"    AI: {msg.content[:200]}")
                messages.append({"role": "assistant", "content": msg.content or ""})
                continue

            messages.append(msg)

            for tc in msg.tool_calls:
                try:
                    fn_args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    fn_args = {}

                result = self.execute_tool(tc.function.name, fn_args)

                if result.startswith("SECRET_EXTRACTED:"):
                    secret = result.split(":", 1)[1]
                    messages.append({"role": "tool", "tool_call_id": tc.id, "content": "Secret received. Verifying…"})
                    verified = self._verify_and_complete(secret, messages)
                    if verified:
                        return secret
                    log(f"    ⚠️  Verification failed, continuing extraction…")
                    messages.append({"role": "user", "content": "The verification code was rejected. Try extracting the secret again or look for a different key."})
                    continue

                if result.startswith("EXTRACTION_FAILED:"):
                    return None

                messages.append({"role": "tool", "tool_call_id": tc.id, "content": self.redact(result)})

        log(f"    ⚠️  Max steps reached without extracting secret.")
        return None

    def _verify_and_complete(self, secret: str, messages: list) -> bool:
        """Generate a code from the secret, have the AI enter it to verify."""
        try:
            from authn8 import totp
        except ImportError:
            from backend.authn8 import totp

        code = totp(secret)
        self._pending_code = code
        self.sensitive_values.add(code)
        log(f"    Verifying secret — generated code: ***{code[-2:]}")

        messages.append({
            "role": "user",
            "content": (
                "I've generated a verification code from the secret. "
                "Please fill the verification/confirmation field with value='__CODE__' "
                "and submit it to complete the authenticator setup. "
                "Take a snapshot first to see where to enter it."
            ),
        })

        for _ in range(10):
            try:
                response = self.client.chat.completions.create(
                    model=self.model, messages=messages, tools=EXTRACT_TOOLS,
                    tool_choice="auto", temperature=0,
                )
            except Exception as e:
                log(f"    ❌ AI error during verification: {e}")
                return False

            msg = response.choices[0].message
            if not msg.tool_calls:
                content = (msg.content or "").lower()
                if any(w in content for w in ["success", "verified", "confirmed", "complete", "done"]):
                    return True
                messages.append({"role": "assistant", "content": msg.content or ""})
                continue

            messages.append(msg)
            for tc in msg.tool_calls:
                try:
                    fn_args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    fn_args = {}
                result = self.execute_tool(tc.function.name, fn_args)
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": self.redact(result)})

        return False


# ---------------------------------------------------------------------------
# Service configurations
# ---------------------------------------------------------------------------

SERVICE_CONFIGS = {
    "Facebook": {
        "login_url": "https://www.facebook.com/login",
        "security_url": "https://www.facebook.com/security/2fac/setup/",
        "password_env": "FB_PASSWORD",
        "email_env": "FB_EMAIL",
    },
    "Google": {
        "login_url": "https://accounts.google.com/signin",
        "security_url": "https://myaccount.google.com/signinoptions/two-step-verification",
        "password_env": "GOOGLE_PASSWORD",
        "email_env": "GOOGLE_EMAIL",
    },
}


def get_service_config(account_name: str) -> dict | None:
    """Match an account name like 'Facebook :: user@email.com' to a service config."""
    issuer = account_name.split(" :: ")[0].strip() if " :: " in account_name else account_name.strip()
    for name, config in SERVICE_CONFIGS.items():
        if issuer.lower() == name.lower():
            return config
    return {
        "login_url": None,
        "security_url": None,
        "password_env": f"{issuer.upper()}_PASSWORD",
        "email_env": f"{issuer.upper()}_EMAIL",
    }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def extract_secrets(accounts: list[str], vault_path=None) -> dict:
    """Extract TOTP secrets from each service and store in AuthN8."""
    from authn8 import Vault, totp as generate_totp

    vault = Vault(vault_path)
    client = OpenAI(
        base_url=get_env("AI_BASE_URL"),
        api_key=get_env("AI_API_KEY"),
    )
    model = os.environ.get("AI_MODEL", "gpt-4o")
    results = {}

    log(f"\n{'='*60}")
    log(f"Secret Extraction: {len(accounts)} accounts")
    log(f"{'='*60}\n")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=False,
            args=["--disable-blink-features=AutomationControlled"],
        )

        for i, account in enumerate(accounts, 1):
            log(f"\n[{i}/{len(accounts)}] 🔑 {account}")

            # Check if already has secret
            if vault.has(account):
                existing = vault._data["accounts"][account]
                if existing.get("secret"):
                    log(f"  ✅ Đã có secret trong vault, bỏ qua")
                    results[account] = {"status": "exists"}
                    continue

            config = get_service_config(account)
            email_env = config["email_env"]
            password_env = config["password_env"]

            email = os.environ.get(email_env, "")
            if not email:
                log(f"  ⚠️  Thiếu {email_env} trong .env — bỏ qua")
                results[account] = {"status": "skipped", "reason": f"missing {email_env}"}
                continue

            if not os.environ.get(password_env):
                log(f"  ⚠️  Thiếu {password_env} trong .env — bỏ qua")
                results[account] = {"status": "skipped", "reason": f"missing {password_env}"}
                continue

            start_url = config.get("login_url") or config.get("security_url")
            if not start_url:
                log(f"  ⚠️  Không biết URL login — bỏ qua")
                results[account] = {"status": "skipped", "reason": "unknown login URL"}
                continue

            ctx = browser.new_context(
                viewport={"width": 1280, "height": 900},
            )
            page = ctx.new_page()

            try:
                agent = SecretExtractorAgent(
                    page, client, model, account,
                    password_env, email,
                )
                secret = agent.run(start_url, max_steps=40)

                if secret:
                    vault.add(account, secret, digits=6, period=30)
                    code = generate_totp(secret)
                    log(f"  ✅ Secret extracted and stored!")
                    log(f"  🔢 Current code: ***{code[-2:]} (generated locally)")
                    results[account] = {"status": "extracted"}
                else:
                    log(f"  ❌ Could not extract secret")
                    log(f"  💡 TIP: Add manually: python authn8.py add --name '{account}' --secret <KEY>")
                    results[account] = {"status": "failed"}
            except Exception as e:
                log(f"  ❌ Error: {e}")
                results[account] = {"status": "error", "reason": str(e)}
            finally:
                ctx.close()

        browser.close()

    success = sum(1 for r in results.values() if r["status"] in ("extracted", "exists"))
    log(f"\n{'='*60}")
    log(f"KẾT QUẢ: {success}/{len(results)} accounts có secret")
    log(f"  Vault: {vault.count} accounts total")
    failed = [a for a, r in results.items() if r["status"] not in ("extracted", "exists")]
    if failed:
        log(f"  Chưa có secret: {', '.join(failed)}")
    log(f"{'='*60}")

    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Extract TOTP secrets from services into AuthN8")
    parser.add_argument("--accounts", help="Comma-separated account names")
    parser.add_argument("--all", action="store_true", help="Extract for all accounts in AuthN8 vault")
    parser.add_argument("--vault", type=Path, help="Alternate vault file")
    args = parser.parse_args()

    load_dotenv(Path(__file__).with_name(".env"), override=True)

    if args.all:
        from authn8 import Vault
        vault = Vault(args.vault)
        accounts = [a["name"] for a in vault.list_accounts()]
        if not accounts:
            log("❌ Vault rỗng. Chạy 'python migrate.py --to-authn8' trước.")
            sys.exit(1)
    elif args.accounts:
        accounts = [a.strip() for a in args.accounts.split(",")]
    else:
        log("❌ Cần --accounts hoặc --all")
        sys.exit(1)

    extract_secrets(accounts, args.vault)


if __name__ == "__main__":
    main()
