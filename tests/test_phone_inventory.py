import json
import unittest
from unittest.mock import patch

from backend import duo_lister
from backend.onboarding import parse_inventory, inventory_source
from backend.phone_inventory import duo_accounts, inventory_duo


def card(label="GitHub - Third-Party", account="fixture@example.invalid"):
    return {"label": label, "account": account, "position": 100, "confidence": 1}


def event(accounts):
    return {"source": "duo", "status": "ready", "reason": "complete_inventory", "phone_state": "ready", "accounts": accounts}


def wire(data):
    return "PHONE_INVENTORY:" + json.dumps(data)


class PhoneInventoryTests(unittest.TestCase):
    def test_complete_duplicate_cards_keep_distinct_selectors(self):
        accounts = duo_accounts([card(), card(), card("University", "fixture-member")])
        parsed = parse_inventory(wire(event(accounts)))
        self.assertEqual([a["id"] for a in parsed["accounts"]], ["duo-1", "duo-2", "duo-3"])
        self.assertTrue(parsed["accounts"][1]["selector"].endswith(" #2"))
        self.assertEqual(parsed["accounts"][2]["kind"], "unknown")
        self.assertEqual(parsed["accounts"][2]["service"], "unsupported")

    def test_no_inference_of_secret_from_current_otp(self):
        for value in ["123456", "Passcode 123456", "otpauth://totp/example", "secret", "fixture\nmember"]:
            with self.assertRaises(ValueError):
                duo_accounts([card(account=value)])

    def test_missing_issuer_does_not_discard_other_identified_accounts(self):
        accounts = duo_accounts([card(), card("Third-Party", "unidentified@example.invalid")])
        parsed = parse_inventory(wire(event(accounts)))
        self.assertEqual(parsed["accounts"][0]["service"], "github")
        unknown = parsed["accounts"][1]
        self.assertEqual((unknown["issuer"], unknown["kind"], unknown["service"]), ("Unknown issuer", "unknown", "unsupported"))
        self.assertEqual(unknown["selector"], "Third-Party :: unidentified@example.invalid")
        unknown["service"] = "google"
        with self.assertRaises(ValueError):
            parse_inventory(wire(event(parsed["accounts"])))

    def test_malformed_metadata_cannot_enable_wrong_service_or_card(self):
        for key, bad in [("service", "google"), ("occurrence", 3), ("id", "duo-2"),
                         ("selector", "GitHub - Third-Party :: other"), ("source", "google")]:
            accounts = duo_accounts([card()])
            accounts[0][key] = bad
            with self.assertRaises(ValueError):
                parse_inventory(wire(event(accounts)))

    def test_lost_connection_discards_even_successful_inventory(self):
        data = event(duo_accounts([card()]))
        data["phone_state"] = "unavailable"
        self.assertEqual(parse_inventory(wire(data))["accounts"], [])

    def test_source_must_be_verified_before_account_scan(self):
        calls = []
        api = {"connection_state": lambda: "ready", "activate": lambda: calls.append("activate")}
        result = inventory_duo(api, lambda: ("locked", "tester_unlock_required"), lambda: calls.append("scan"))
        self.assertEqual(calls, ["activate"])
        self.assertEqual(result["status"], "locked")
        self.assertEqual(result["accounts"], [])

    def test_disconnected_does_not_activate_or_scan(self):
        api = {"connection_state": lambda: "blocked"}
        result = inventory_duo(api, lambda: self.fail("opened"), lambda: self.fail("scanned"))
        self.assertEqual(result["status"], "unavailable")

    def test_raw_scan_error_never_escapes(self):
        api = {"connection_state": lambda: "ready", "activate": lambda: None}
        def fail():
            raise RuntimeError("private@example.invalid 123456 otpauth://private")
        result = inventory_duo(api, lambda: ("detected", "app_identity_verified"), fail)
        self.assertEqual(result["status"], "needs_tester")
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(result["accounts"], [])

    def test_prepared_empty_list_does_not_reopen_or_read_codes(self):
        view = ([{"text": "Accounts (0)"}], {"y": 0, "h": 1000}, [])
        with patch.object(duo_lister, "read_view", return_value=view), \
                patch.object(duo_lister, "rewind_accounts"), \
                patch.object(duo_lister, "open_accounts", side_effect=AssertionError("reopened")), \
                patch.object(duo_lister, "ensure_device", create=True, side_effect=AssertionError("reconnected")):
            self.assertEqual(duo_lister.scan_cards(prepared=True, emit_status=False), [])

    def test_generated_script_uses_verified_app_and_prepared_scanner(self):
        with patch("backend.onboarding.run_phone_script", return_value=wire(event([]))) as run:
            self.assertEqual(inventory_source()["accounts"], [])
            source = run.call_args.args[0]
            compile(source, "<inventory fixture>", "exec")
            self.assertIn("prepared=True, emit_status=False", source)
            self.assertIn("PhoneSourceDiscovery(globals()).one", source)


if __name__ == "__main__":
    unittest.main()
