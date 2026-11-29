#!/usr/bin/env python3
"""AuthN8 — Local TOTP vault for storing secrets and generating codes on demand.

Stores accounts in a permission-restricted local JSON file (not encrypted).
Agents call get_code() instead
of phone-harness each time they need a 2FA code.

Usage:
    # Add a secret manually
    python authn8.py add --name "Facebook :: user@example.com" --secret JBSWY3DPEHPK3PXP

    # Register Duo account metadata as phone-backed proxies (no secret extraction)
    python authn8.py import-duo

    # Get current code for an account
    python authn8.py code --name "Facebook :: user@example.com"

    # List all stored accounts
    python authn8.py list

    # Start API server (for agent integration)
    python authn8.py serve --port 8028

    # Remove an account
    python authn8.py remove --name "Facebook :: user@example.com"
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import tempfile
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from threading import Lock
from urllib.parse import unquote, urlsplit

# ---------------------------------------------------------------------------
# TOTP implementation (no external dependency)
# ---------------------------------------------------------------------------

def decode_base32(secret: str) -> bytes:
    padding = 8 - (len(secret) % 8)
    if padding != 8:
        secret += "=" * padding
    return base64.b32decode(secret.upper())


def totp(secret: str, digits: int = 6, period: int = 30, algorithm: str = "sha1") -> str:
    key = decode_base32(secret)
    counter = int(time.time()) // period
    counter_bytes = struct.pack(">Q", counter)
    if algorithm == "sha256":
        h = hmac.new(key, counter_bytes, hashlib.sha256).digest()
    elif algorithm == "sha512":
        h = hmac.new(key, counter_bytes, hashlib.sha512).digest()
    else:
        h = hmac.new(key, counter_bytes, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def time_remaining(period: int = 30) -> int:
    return period - (int(time.time()) % period)


# ---------------------------------------------------------------------------
# Vault — permission-restricted local storage
# ---------------------------------------------------------------------------

class Vault:
    """Local JSON storage with owner-only permissions, without encryption."""

    def __init__(self, path: str | Path | None = None):
        if path is None:
            app_support = Path.home() / "Library" / "Application Support" / "MFADemo"
            app_support.mkdir(parents=True, exist_ok=True)
            path = app_support / "authn8_vault.json"
        self.path = Path(path)
        self._lock = Lock()
        self._data: dict = self._load()

    def _load(self) -> dict:
        if self.path.exists():
            text = self.path.read_text().strip()
            if not text:
                return {"accounts": {}, "meta": {"version": 1}}
            data = json.loads(text)
            if not isinstance(data, dict) or not isinstance(data.get("accounts"), dict):
                raise ValueError("Invalid AuthN8 vault; refusing to replace existing data")
            return data
        return {"accounts": {}, "meta": {"version": 1}}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Write with mode 0600 from creation, then replace atomically. Never
        # truncate the current vault or briefly expose new secrets via umask.
        descriptor, temporary = tempfile.mkstemp(prefix=".authn8-", dir=self.path.parent)
        try:
            with os.fdopen(descriptor, "w") as stream:
                json.dump(self._data, stream, indent=2, ensure_ascii=False)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def add(self, name: str, secret: str, digits: int = 6, period: int = 30,
            algorithm: str = "sha1", issuer: str = "", account: str = "",
            phone_read_confirmed: bool = False) -> None:
        with self._lock:
            self._data["accounts"][name] = {
                "secret": secret,
                "digits": digits,
                "period": period,
                "algorithm": algorithm,
                "issuer": issuer or name.split(" :: ", 1)[0],
                "account": account or (name.split(" :: ", 1)[1] if " :: " in name else ""),
                "added_at": int(time.time()),
                "phone_read_confirmed": phone_read_confirmed,
            }
            self._save()

    def remove(self, name: str) -> bool:
        with self._lock:
            if name in self._data["accounts"]:
                del self._data["accounts"][name]
                self._save()
                return True
            return False

    def get_code(self, name: str, use_phone: bool = True) -> str | None:
        with self._lock:
            acct = self._data["accounts"].get(name)
        if not acct:
            return None
        if acct["secret"]:
            return totp(acct["secret"], acct["digits"], acct["period"], acct["algorithm"])
        if use_phone:
            return self._phone_fallback(name)
        return None

    def get_code_with_ttl(self, name: str, use_phone: bool = True) -> tuple[str | None, int]:
        with self._lock:
            acct = self._data["accounts"].get(name)
        if not acct:
            return None, 0
        if acct["secret"]:
            code = totp(acct["secret"], acct["digits"], acct["period"], acct["algorithm"])
            ttl = time_remaining(acct["period"])
            return code, ttl
        if use_phone:
            code = self._phone_fallback(name)
            return code, 30 if code else 0
        return None, 0

    @staticmethod
    def _phone_fallback(name: str) -> str | None:
        try:
            if __package__:
                from .migrate import get_code_from_duo
            else:
                from migrate import get_code_from_duo
            return get_code_from_duo(name)
        except Exception:
            return None

    def list_accounts(self) -> list[dict]:
        with self._lock:
            result = []
            for name, acct in self._data["accounts"].items():
                result.append({
                    "name": name,
                    "issuer": acct.get("issuer", ""),
                    "account": acct.get("account", ""),
                    "digits": acct.get("digits", 6),
                    "period": acct.get("period", 30),
                    "phone_read_confirmed": acct.get("phone_read_confirmed", False),
                })
            return result

    def has(self, name: str) -> bool:
        with self._lock:
            return name in self._data["accounts"]

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._data["accounts"])


# ---------------------------------------------------------------------------
# API server for agent integration
# ---------------------------------------------------------------------------

class AuthN8Handler(BaseHTTPRequestHandler):
    vault: Vault

    def log_message(self, format, *args):
        pass

    def _json_response(self, data: dict, status: int = 200):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/accounts":
            accounts = self.vault.list_accounts()
            self._json_response({"accounts": accounts, "count": len(accounts)})

        elif path.startswith("/code/"):
            name = unquote(path[6:])
            code, ttl = self.vault.get_code_with_ttl(name)
            if code:
                self._json_response({"name": name, "code": code, "ttl": ttl})
            else:
                self._json_response({"error": f"Account '{name}' not found"}, 404)

        elif path == "/health":
            self._json_response({"status": "ok", "accounts": self.vault.count})

        else:
            self._json_response({"error": "Not found"}, 404)

    def do_POST(self):
        if self.path == "/add":
            body = self._read_body()
            name = body.get("name", "")
            secret = body.get("secret", "")
            if not name or not secret:
                self._json_response({"error": "name and secret required"}, 400)
                return
            self.vault.add(
                name, secret,
                digits=body.get("digits", 6),
                period=body.get("period", 30),
                algorithm=body.get("algorithm", "sha1"),
                issuer=body.get("issuer", ""),
                account=body.get("account", ""),
            )
            self._json_response({"status": "added", "name": name})

        elif self.path == "/remove":
            body = self._read_body()
            name = body.get("name", "")
            if self.vault.remove(name):
                self._json_response({"status": "removed", "name": name})
            else:
                self._json_response({"error": f"Account '{name}' not found"}, 404)

        else:
            self._json_response({"error": "Not found"}, 404)


def run_server(vault: Vault, port: int = 8028):
    AuthN8Handler.vault = vault
    server = HTTPServer(("127.0.0.1", port), AuthN8Handler)
    print(f"AuthN8 server running on http://127.0.0.1:{port}", flush=True)
    print(f"  GET  /accounts        — list all accounts", flush=True)
    print(f"  GET  /code/<name>     — get current TOTP code", flush=True)
    print(f"  POST /add             — add account (name, secret)", flush=True)
    print(f"  POST /remove          — remove account (name)", flush=True)
    print(f"  GET  /health          — health check", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
    finally:
        server.server_close()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="AuthN8 — Local TOTP vault")
    parser.add_argument("--vault", type=Path, help="Use an alternate local vault file")
    sub = parser.add_subparsers(dest="command")

    p_add = sub.add_parser("add", help="Add a TOTP account")
    p_add.add_argument("--name", required=True, help="Account name (e.g. 'Facebook :: user@email.com')")
    p_add.add_argument("--secret", required=True, help="TOTP secret (base32)")
    p_add.add_argument("--digits", type=int, default=6)
    p_add.add_argument("--period", type=int, default=30)
    p_add.add_argument("--algorithm", default="sha1", choices=["sha1", "sha256", "sha512"])

    p_code = sub.add_parser("code", help="Get current TOTP code")
    p_code.add_argument("--name", required=True, help="Account name")

    p_list = sub.add_parser("list", help="List all accounts")

    p_remove = sub.add_parser("remove", help="Remove an account")
    p_remove.add_argument("--name", required=True, help="Account name")

    p_serve = sub.add_parser("serve", help="Start API server")
    p_serve.add_argument("--port", type=int, default=8028)

    p_import = sub.add_parser("import-duo", help="Import accounts from Duo scan")

    p_export = sub.add_parser("export", help="Export vault (names only, no secrets)")

    args = parser.parse_args()
    vault = Vault(args.vault)

    if args.command == "add":
        try:
            decode_base32(args.secret)
        except Exception:
            print(f"❌ Invalid base32 secret", flush=True)
            sys.exit(1)
        vault.add(args.name, args.secret, args.digits, args.period, args.algorithm)
        code, ttl = vault.get_code_with_ttl(args.name)
        print(f"✅ Added: {args.name}", flush=True)
        print(f"   Current code: {code} (expires in {ttl}s)", flush=True)

    elif args.command == "code":
        code, ttl = vault.get_code_with_ttl(args.name)
        if code:
            print(f"{code}", flush=True)
            print(f"TTL:{ttl}", flush=True)
        else:
            print(f"❌ Account not found: {args.name}", flush=True)
            sys.exit(1)

    elif args.command == "list":
        accounts = vault.list_accounts()
        if not accounts:
            print("Vault is empty.", flush=True)
            return
        print(f"AuthN8 Vault — {len(accounts)} accounts:\n", flush=True)
        for i, acct in enumerate(accounts, 1):
            print(f"  {i:2d}. {acct['name']}", flush=True)

    elif args.command == "remove":
        if vault.remove(args.name):
            print(f"✅ Removed: {args.name}", flush=True)
        else:
            print(f"❌ Not found: {args.name}", flush=True)
            sys.exit(1)

    elif args.command == "serve":
        run_server(vault, args.port)

    elif args.command == "import-duo":
        print("📱 Importing accounts from Duo scan into AuthN8 (proxy mode)…", flush=True)
        if __package__:
            from .migrate import list_duo_accounts
        else:
            from migrate import list_duo_accounts
        accounts = list_duo_accounts()
        if not accounts:
            print("❌ No accounts found on Duo.", flush=True)
            sys.exit(1)
        added = 0
        for name in accounts:
            if not vault.has(name):
                vault.add(name, "", digits=6, period=30)
                added += 1
                print(f"  + {name} (proxy — no secret, will use phone-harness)", flush=True)
            else:
                print(f"  = {name} (already in vault)", flush=True)
        print(f"\n✅ Imported {added} new accounts ({vault.count} total in vault)", flush=True)
        print(f"   Accounts without secrets use phone-harness as proxy.", flush=True)
        print(f"   Add secrets later: python authn8.py add --name '<name>' --secret <base32>", flush=True)

    elif args.command == "export":
        accounts = vault.list_accounts()
        for acct in accounts:
            print(f"{acct['name']}", flush=True)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
