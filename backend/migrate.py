#!/usr/bin/env python3
"""Batch 2FA migration: read TOTP codes from Duo Mobile on the iPhone and
enter them into Auth8 via browser automation.

Usage:
    python migrate.py --auth8-url https://app.auth8.com/migrate
    python migrate.py --auth8-url https://app.auth8.com/migrate --accounts "Facebook,Google,GitHub"
    python migrate.py --list-only          # just list Duo accounts, no migration
"""

import argparse
import json
import os
import re
import shutil
import subprocess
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
# phone-harness: list accounts and read codes from Duo Mobile
# ---------------------------------------------------------------------------

def run_phone_script(script_text: str, timeout: int = 120) -> subprocess.CompletedProcess:
    executable = shutil.which("phone-harness") or str(Path.home() / ".local/bin/phone-harness")
    try:
        return subprocess.run(
            [executable],
            input=script_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            # Account selectors and CLI stdout may contain private labels/OTPs.
            # Override inherited telemetry settings for this invocation only.
            env={**os.environ, "PHONE_HARNESS_PLATFORM": "ios", "PHONE_HARNESS_BACKGROUND": "0",
                 "DO_NOT_TRACK": "1", "PHONE_HARNESS_TELEMETRY": "0"},
        )
    except FileNotFoundError:
        log("❌ phone-harness chưa cài. Chạy: uv tool install phone-harness")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        log("❌ phone-harness hết thời gian chờ")
        return subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="TIMEOUT")


def list_duo_accounts() -> list[str]:
    """List all TOTP account names visible in Duo Mobile."""
    lister = Path(__file__).with_name("duo_lister.py").read_text()
    script = ("# task: List all accounts in Duo Mobile\n"
              + lister + "\nrun()\n")
    result = run_phone_script(script, timeout=180)
    for line in result.stdout.splitlines():
        if line.startswith("SCAN_STATUS:"):
            log(line)
    if result.returncode != 0:
        log("❌ Không quét được Duo Mobile.")
        if result.stderr:
            for line in result.stderr.strip().splitlines()[-3:]:
                log(f"  phone-harness: {line}")
        return []
    for line in result.stdout.splitlines():
        if line.startswith("ACCOUNTS:"):
            try:
                accounts = json.loads(line[len("ACCOUNTS:"):])
                if isinstance(accounts, list) and all(isinstance(name, str) for name in accounts):
                    return accounts
            except json.JSONDecodeError:
                pass
    log("⚠️  Không lấy được danh sách account từ Duo.")
    if result.stderr:
        for line in result.stderr.strip().splitlines()[-3:]:
            log(f"  phone-harness: {line}")
    return []


def get_code_from_duo(service: str) -> str | None:
    """Read a fresh TOTP code for a specific service from Duo Mobile."""
    reader = Path(__file__).with_name("duo_reader.py").read_text()
    navigation = Path(__file__).with_name("duo_lister.py").read_text()
    script = ("# task: Read a fresh code from Duo Mobile\n"
              + navigation + "\n" + reader + "\nrun(" + json.dumps(service) + ")\n")
    result = run_phone_script(script, timeout=300 if " :: " in service else 180)

    for line in result.stdout.splitlines():
        if line.startswith("DUO_STATUS:"):
            log(line)

    m = re.search(r"CODE:(\d{6})", result.stdout)
    if m and result.returncode == 0:
        return m.group(1)

    if result.stderr:
        for line in result.stderr.strip().splitlines()[-3:]:
            log(f"  phone-harness: {line}")
    return None


# ---------------------------------------------------------------------------
# Auth8 browser automation with AI agent
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "browser_snapshot",
            "description": "Take an accessibility snapshot of the current page.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_click",
            "description": "Click an element by its visible text or aria label.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "The visible text or aria label to click."},
                },
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_fill",
            "description": "Fill a form field by its label or placeholder.",
            "parameters": {
                "type": "object",
                "properties": {
                    "field": {"type": "string", "description": "The label or placeholder of the field."},
                    "value": {"type": "string", "description": "The text to type."},
                },
                "required": ["field", "value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_done",
            "description": "Call this when the TOTP code has been successfully entered and confirmed in Auth8.",
            "parameters": {
                "type": "object",
                "properties": {
                    "success": {"type": "boolean"},
                    "message": {"type": "string"},
                },
                "required": ["success"],
            },
        },
    },
]


class Auth8Agent:
    """AI agent that enters a TOTP code into Auth8's web interface."""

    def __init__(self, page, client: OpenAI, model: str):
        self.page = page
        self.client = client
        self.model = model

    def snapshot(self) -> str:
        try:
            return self.page.locator("body").aria_snapshot(timeout=5000)[:8000]
        except Exception:
            return self.page.locator("body").inner_text(timeout=5000)[:8000]

    def execute_tool(self, name: str, args: dict) -> str:
        if name == "browser_snapshot":
            return self.snapshot()
        elif name == "browser_click":
            text = args["text"]
            log(f"  AI click: {text}")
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
            time.sleep(1)
            return "Clicked."
        elif name == "browser_fill":
            field, value = args["field"], args["value"]
            if value == "__CODE__" or "code" in field.lower() or "totp" in field.lower():
                value = getattr(self, "_pending_code", "")
                log(f"  AI fill: {field} (code filled securely)")
            else:
                log(f"  AI fill: {field}")
            try:
                self.page.get_by_label(field, exact=False).first.fill(value, timeout=5000)
            except Exception:
                try:
                    self.page.get_by_placeholder(field, exact=False).first.fill(value, timeout=5000)
                except Exception:
                    try:
                        self.page.get_by_role("textbox", name=re.compile(field, re.I)).first.fill(value, timeout=5000)
                    except Exception as e:
                        return f"Could not fill '{field}': {e}"
            return "Filled."
        elif name == "report_done":
            return "DONE"
        return f"Unknown tool: {name}"

    def enter_code(self, account_name: str, code: str, max_steps: int = 15) -> bool:
        self._pending_code = code
        system_prompt = (
            f"You are entering a TOTP code into Auth8 for the account '{account_name}'. "
            f"Look at the page, find the right field for the TOTP/verification code, "
            f"and call browser_fill with value='__CODE__' — the system fills the real code securely. "
            f"NEVER put the actual code in your messages or tool calls. "
            f"If you see an 'account name' or 'service' field, enter '{account_name}'. "
            f"When done successfully, call report_done(success=true). "
            f"If something goes wrong, call report_done(success=false, message='what went wrong')."
        )
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Here is the page:\n{self.snapshot()}\n\nPlease enter the code."},
        ]

        for _ in range(max_steps):
            try:
                response = self.client.chat.completions.create(
                    model=self.model, messages=messages, tools=TOOLS,
                    tool_choice="auto", temperature=0,
                )
            except Exception as e:
                log(f"  ❌ AI error: {e}")
                return False

            msg = response.choices[0].message
            if not msg.tool_calls:
                messages.append({"role": "assistant", "content": msg.content or ""})
                continue

            messages.append(msg)
            for tc in msg.tool_calls:
                try:
                    fn_args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    fn_args = {}
                result = self.execute_tool(tc.function.name, fn_args)
                if result == "DONE":
                    return fn_args.get("success", True)
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": result})

        return False


# ---------------------------------------------------------------------------
# Migration orchestration
# ---------------------------------------------------------------------------

def migrate_accounts(auth8_url: str, accounts: list[str], client: OpenAI, model: str) -> dict:
    """Migrate a list of Duo accounts to Auth8. Returns results per account."""
    results = {}

    log(f"\n{'='*60}")
    log(f"Bắt đầu migration {len(accounts)} accounts → Auth8")
    log(f"{'='*60}\n")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=False,
            args=["--disable-blink-features=AutomationControlled"],
        )
        ctx = browser.new_context(viewport={"width": 1280, "height": 900})
        page = ctx.new_page()

        for i, account in enumerate(accounts, 1):
            log(f"\n[{i}/{len(accounts)}] 📱 {account}")
            log(f"  Đang lấy code từ Duo…")

            code = get_code_from_duo(account)

            if not code:
                log(f"  ⚠️  FALLBACK: Không lấy được code tự động cho {account}.")
                log(f"  👉 Hãy đọc code từ Duo Mobile trên iPhone và nhập thủ công vào Auth8")
                page.goto(auth8_url, wait_until="domcontentloaded", timeout=30000)
                time.sleep(2)
                log(f"  ⏸️  Auth8 đã mở — chờ 60 giây để nhập code thủ công…")
                time.sleep(60)
                results[account] = {"status": "manual"}
                continue

            log(f"  ✅ Code: ***{code[-2:]}")
            log(f"  Đang mở Auth8 và nhập code…")

            # Navigate to Auth8 migration page
            page.goto(auth8_url, wait_until="domcontentloaded", timeout=30000)
            time.sleep(2)

            agent = Auth8Agent(page, client, model)
            success = agent.enter_code(account, code)

            if success:
                log(f"  ✅ {account} → Auth8 OK")
                results[account] = {"status": "success"}
            else:
                log(f"  ❌ {account} → Auth8 AI failed")
                log(f"  👉 FALLBACK: Đọc code từ Duo trên iPhone và nhập thủ công (60 giây)…")
                time.sleep(60)
                results[account] = {"status": "manual"}

            time.sleep(1)

        ctx.close()
        browser.close()

    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def migrate_to_authn8(accounts: list[str], vault_path=None) -> dict:
    """Scan Duo for each account, grab current code to verify, register in AuthN8 vault."""
    if __package__:
        from .authn8 import Vault
    else:
        from authn8 import Vault

    vault = Vault(vault_path)
    results = {}

    log(f"\n{'='*60}")
    log(f"Migration: {len(accounts)} accounts → AuthN8 vault")
    log(f"{'='*60}\n")

    for i, account in enumerate(accounts, 1):
        log(f"[{i}/{len(accounts)}] 📱 {account}")

        existing = vault._data["accounts"].get(account, {})
        if existing.get("secret") or existing.get("phone_read_confirmed"):
            log(f"  = Đã có trong AuthN8, bỏ qua")
            results[account] = {"status": "exists"}
            continue

        log(f"  Đang lấy code từ Duo để verify…")
        code = get_code_from_duo(account)

        if code:
            log("  ✅ Đọc được mã từ Duo (chưa xác minh với dịch vụ)")
            vault.add(account, "", digits=6, period=30, phone_read_confirmed=True)
            log(f"  → Đã thêm vào AuthN8 (proxy mode — sẽ dùng phone-harness lấy code)")
            results[account] = {"status": "added_proxy"}
        else:
            log(f"  ⚠️  Không verify được — thêm vào AuthN8 không verify")
            vault.add(account, "", digits=6, period=30)
            results[account] = {"status": "added_unverified"}

    success = sum(1 for r in results.values() if r["status"] in ("added_proxy", "exists"))
    log(f"\n{'='*60}")
    log(f"KẾT QUẢ: {success}/{len(results)} accounts OK")
    log(f"  Vault: {vault.count} accounts total")
    log(f"  Dùng: python authn8.py list (xem tất cả)")
    log(f"  Agent: GET http://127.0.0.1:8028/code/<name>")
    log(f"{'='*60}")

    return results


def main():
    parser = argparse.ArgumentParser(description="Batch 2FA migration: Duo → Auth8/AuthN8")
    parser.add_argument("--auth8-url", help="Auth8 migration page URL (browser automation)")
    parser.add_argument("--to-authn8", action="store_true", help="Import Duo accounts into local AuthN8 vault")
    parser.add_argument("--vault", type=Path, help="Use an alternate local AuthN8 vault file")
    parser.add_argument("--accounts", help="Comma-separated account names (default: auto-detect from Duo)")
    parser.add_argument("--list-only", action="store_true", help="Just list Duo accounts, don't migrate")
    args = parser.parse_args()

    load_dotenv(Path(__file__).with_name(".env"), override=True)

    if args.list_only:
        log("📱 Đang quét Duo Mobile…")
        accounts = list_duo_accounts()
        if accounts:
            log(f"\nTìm thấy {len(accounts)} accounts:")
            for i, name in enumerate(accounts, 1):
                log(f"  {i}. {name}")
        else:
            log("Không tìm thấy account nào.")
            sys.exit(1)
        return

    # Determine target
    if args.to_authn8:
        if args.accounts:
            account_list = [a.strip() for a in args.accounts.split(",")]
        else:
            log("📱 Đang quét Duo Mobile…")
            account_list = list_duo_accounts()
            if not account_list:
                log("❌ Không tìm thấy account nào trên Duo.")
                sys.exit(1)
            log(f"Tìm thấy {len(account_list)} accounts")
        results = migrate_to_authn8(account_list, args.vault)
        if any(r["status"] == "added_unverified" for r in results.values()):
            sys.exit(1)
        return

    if not args.auth8_url:
        log("❌ Cần --auth8-url hoặc --to-authn8")
        log("   python migrate.py --to-authn8                    # → local AuthN8 vault")
        log("   python migrate.py --auth8-url https://...        # → Auth8 web")
        sys.exit(1)

    # Discover accounts
    if args.accounts:
        accounts = [a.strip() for a in args.accounts.split(",")]
    else:
        log("📱 Đang quét Duo Mobile để tìm accounts…")
        accounts = list_duo_accounts()
        if not accounts:
            log("❌ Không tìm thấy account nào trên Duo.")
            sys.exit(1)
        log(f"Tìm thấy {len(accounts)} accounts: {', '.join(accounts)}")

    # AI client
    client = OpenAI(
        base_url=get_env("AI_BASE_URL"),
        api_key=get_env("AI_API_KEY"),
    )
    model = get_env("AI_MODEL")

    results = migrate_accounts(args.auth8_url, accounts, client, model)

    # Summary
    log(f"\n{'='*60}")
    log("KẾT QUẢ MIGRATION")
    log(f"{'='*60}")
    success = sum(1 for r in results.values() if r["status"] == "success")
    manual = sum(1 for r in results.values() if r["status"] == "manual")
    failed = sum(1 for r in results.values() if r["status"] not in ("success", "manual"))
    log(f"  ✅ Tự động: {success}")
    log(f"  👤 Thủ công: {manual}")
    log(f"  ❌ Thất bại: {failed}")
    log(f"  Tổng: {len(results)}")

    for name, r in results.items():
        icon = {"success": "✅", "manual": "👤"}.get(r["status"], "❌")
        log(f"  {icon} {name}: {r['status']}")

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
