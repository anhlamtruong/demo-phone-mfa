import unittest
from unittest.mock import Mock, patch

from backend.duo_reader import read_fresh_code, select_code
from backend.demo import PhoneSetupRequired, get_code_from_duo


def boxes(code="123 456"):
    return [
        {"text": "999 999", "y": 90, "confidence": 1},
        {"text": "Facebook", "y": 100, "confidence": 1},
        {"text": code, "y": 145, "confidence": 1},
    ]


class DuoReaderTest(unittest.TestCase):
    def test_macos_permission_dialog_stops_phone_retry_loop(self):
        result = Mock(stdout="", stderr="universalAccessAuthWarn still has focus", returncode=1)
        with patch("backend.demo.subprocess.run", return_value=result):
            with self.assertRaises(PhoneSetupRequired):
                get_code_from_duo("Facebook")

    def test_does_not_take_preceding_accounts_closer_code(self):
        value, info = select_code(boxes(), "Facebook")
        self.assertEqual(value, "123456")
        self.assertEqual(info["vertical_distance"], 45)

    def test_never_returns_unrelated_or_low_confidence_code(self):
        self.assertIsNone(select_code(boxes(), "Google")[0])
        data = boxes()
        data[-1]["confidence"] = 0.6
        self.assertIsNone(select_code(data, "Facebook")[0])

    def test_duo_passcode_prefix_and_ios_backlink(self):
        data = [
            {"text": "• Facebook", "y": 270, "confidence": 1},
            {"text": "Accounts (25)", "y": 376, "confidence": 1},
            {"text": "Facebook - Third-Party", "y": 604, "confidence": 1},
            {"text": "Passcode 123456", "y": 684, "confidence": 1},
        ]
        value, info = select_code(data, "Facebook")
        self.assertEqual(value, "123456")
        self.assertEqual(info["service_labels"], 1)
        self.assertEqual(info["vertical_distance"], 80)

    def test_code_in_next_account_card_is_not_selected(self):
        data = [
            {"text": "Facebook - Third-Party", "y": 100, "confidence": 1},
            {"text": "Google - Third-Party", "y": 180, "confidence": 1},
            {"text": "Passcode 123456", "y": 240, "confidence": 1},
        ]
        self.assertIsNone(select_code(data, "Facebook")[0])

    def test_waits_for_rollover_and_confirms_new_code(self):
        reads = iter([boxes(), boxes(), boxes("654 321"), boxes("654 321")])
        now = [0.0]
        value, info = read_fresh_code(
            "Facebook", lambda: next(reads),
            pause=lambda seconds: now.__setitem__(0, now[0] + seconds),
            clock=lambda: now[0],
        )
        self.assertEqual(value, "654321")
        self.assertTrue(info["fresh_cycle"])
        self.assertNotIn(value, str(info))

    def test_static_code_is_not_reused(self):
        now = [0.0]
        value, info = read_fresh_code(
            "Facebook", boxes,
            pause=lambda seconds: now.__setitem__(0, now[0] + seconds),
            clock=lambda: now[0],
        )
        self.assertIsNone(value)
        self.assertEqual(info["reason"], "code_did_not_refresh")
