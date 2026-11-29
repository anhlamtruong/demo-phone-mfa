"""AuthN8 checks use public RFC vectors and temporary, synthetic vaults."""

import base64
import contextlib
import io
import json
from http.server import HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase
from unittest.mock import Mock, patch
from urllib.parse import quote
from urllib.request import urlopen

from backend import authn8
from backend import migrate


class AuthN8Test(TestCase):
    def test_rfc6238_vectors(self):
        # https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B
        seeds = [b"12345678901234567890", b"12345678901234567890123456789012",
                 b"1234567890123456789012345678901234567890123456789012345678901234"]
        for timestamp, outputs in [(59, ["94287082", "46119246", "90693936"]),
                                   (1111111109, ["07081804", "68084774", "25091201"])]:
            for algorithm, seed, expected in zip(["sha1", "sha256", "sha512"], seeds, outputs):
                with self.subTest(timestamp=timestamp, algorithm=algorithm), \
                        patch.object(authn8.time, "time", return_value=timestamp):
                    self.assertEqual(authn8.totp(base64.b32encode(seed).decode(), 8, algorithm=algorithm), expected)

    def test_proxy_keeps_the_full_account_selector(self):
        phone = Mock(return_value="123456")
        name = "Google - Third-Party :: second@example.invalid"
        with patch.dict("sys.modules", {"migrate": Mock(get_code_from_duo=phone)}), \
                patch("backend.migrate.get_code_from_duo", phone):
            self.assertEqual(authn8.Vault._phone_fallback(name), "123456")
        phone.assert_called_once_with(name)

    def test_list_does_not_read_or_print_codes(self):
        with TemporaryDirectory() as folder:
            vault = authn8.Vault(Path(folder) / "vault.json")
            vault.add("Synthetic :: user@example.invalid", "")
            output = io.StringIO()
            with patch.object(authn8, "Vault", return_value=vault), \
                    patch.object(vault, "get_code_with_ttl", side_effect=AssertionError("List must not access OTPs")), \
                    patch("sys.argv", ["authn8.py", "list"]), contextlib.redirect_stdout(output):
                authn8.main()
            self.assertIn("Synthetic", output.getvalue())
            self.assertNotIn("Code:", output.getvalue())

    def test_http_health_accounts_and_encoded_name(self):
        with TemporaryDirectory() as folder:
            vault = authn8.Vault(Path(folder) / "vault.json")
            name = "Synthetic :: person+tag@example.invalid/团队"
            secret = base64.b32encode(b"12345678901234567890").decode()
            vault.add(name, secret)
            handler = type("TestHandler", (authn8.AuthN8Handler,), {"vault": vault})
            server = HTTPServer(("127.0.0.1", 0), handler)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            root = f"http://127.0.0.1:{server.server_port}"
            try:
                with urlopen(root + "/health", timeout=5) as response:
                    self.assertEqual(json.load(response), {"status": "ok", "accounts": 1})
                with urlopen(root + "/accounts", timeout=5) as response:
                    listing = json.load(response)
                    self.assertEqual(listing["count"], 1)
                    self.assertNotIn("secret", listing["accounts"][0])
                with patch.object(authn8.time, "time", return_value=59):
                    with urlopen(root + "/code/" + quote(name, safe=""), timeout=5) as response:
                        result = json.load(response)
                        self.assertEqual(result["name"], name)
                        self.assertEqual(result["code"], "287082")
                        self.assertEqual(result["ttl"], 1)
            finally:
                server.shutdown()
                thread.join(timeout=5)
                server.server_close()

    def test_corrupt_vault_is_not_silently_replaced(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "vault.json"
            path.write_text("{broken")
            with self.assertRaises((ValueError, OSError)):
                authn8.Vault(path)
            self.assertEqual(path.read_text(), "{broken")

    def test_vault_round_trip_uses_owner_only_permissions(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "vault.json"
            authn8.Vault(path).add("Synthetic :: account", "")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(authn8.Vault(path).count, 1)

    def test_batch_import_registers_every_synthetic_account(self):
        with TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            path = Path(folder) / "vault.json"
            names = [f"Synthetic :: account-{i}" for i in range(25)]
            with patch.object(migrate, "get_code_from_duo", return_value="123456") as phone:
                results = migrate.migrate_to_authn8(names, path)
            self.assertEqual(phone.call_count, 25)
            self.assertTrue(all(r["status"] == "added_proxy" for r in results.values()))
            self.assertEqual(authn8.Vault(path).count, 25)
            self.assertTrue(all(not value["secret"] for value in json.loads(path.read_text())["accounts"].values()))

    def test_failed_phone_verification_is_nonzero(self):
        with patch("sys.argv", ["migrate.py", "--to-authn8", "--accounts", "Synthetic"]), \
                patch.object(migrate, "migrate_to_authn8", return_value={"Synthetic": {"status": "added_unverified"}}), \
                self.assertRaises(SystemExit) as result:
            migrate.main()
        self.assertEqual(result.exception.code, 1)

    def test_import_retries_unconfirmed_existing_proxy(self):
        with TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            path = Path(folder) / "vault.json"
            name = "Synthetic :: account"
            authn8.Vault(path).add(name, "")
            with patch.object(migrate, "get_code_from_duo", return_value="123456") as phone:
                result = migrate.migrate_to_authn8([name], path)
            phone.assert_called_once_with(name)
            self.assertEqual(result[name]["status"], "added_proxy")
            with patch.object(migrate, "get_code_from_duo") as phone:
                result = migrate.migrate_to_authn8([name], path)
            phone.assert_not_called()
            self.assertEqual(result[name]["status"], "exists")

    def test_import_keeps_existing_secret_without_overwriting(self):
        with TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            path = Path(folder) / "vault.json"
            name, secret = "Synthetic :: account", "JBSWY3DPEHPK3PXP"
            authn8.Vault(path).add(name, secret)
            with patch.object(migrate, "get_code_from_duo") as phone:
                result = migrate.migrate_to_authn8([name], path)
            phone.assert_not_called()
            self.assertEqual(result[name]["status"], "exists")
            self.assertEqual(json.loads(path.read_text())["accounts"][name]["secret"], secret)
