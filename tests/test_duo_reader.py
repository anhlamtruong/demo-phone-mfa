import unittest
from unittest.mock import Mock, patch

from backend import duo_lister, duo_reader
from backend.duo_reader import locate_card, occurrence_card, read_fresh_code, select_code
from backend.demo import PhoneSetupRequired, get_code_from_duo


def boxes(code="123 456"):
    return [
        {"text": "999 999", "y": 90, "confidence": 1},
        {"text": "Facebook", "y": 100, "confidence": 1},
        {"text": code, "y": 145, "confidence": 1},
    ]


class DuoReaderTest(unittest.TestCase):
    def test_aws_alias_still_requires_the_exact_account(self):
        rows = [{"label":"Amazon Web Services - Third-Party", "account":"tester@example.invalid"}]
        self.assertEqual(duo_reader.target_cards(rows, "aws", "tester@example.invalid"), rows)
        self.assertEqual(duo_reader.target_cards(rows, "aws", "another@example.invalid"), [])

    def test_numbered_duplicate_needs_verified_physical_position(self):
        data = [
            {"text": "Example - Third-Party", "y": 100},
            {"text": "same@example.invalid", "y": 120},
            {"text": "Passcode 111111", "y": 150, "confidence": 1},
        ]
        value, info = select_code(data, "Example - Third-Party :: same@example.invalid #2")
        self.assertIsNone(value)
        self.assertEqual(info["reason"], "occurrence_not_resolved")

    def test_verified_row_selects_second_card_instead_of_first(self):
        data = [
            {"text": "Example - Third-Party", "y": 100},
            {"text": "same@example.invalid", "y": 120},
            {"text": "Passcode 111111", "y": 150, "confidence": 1},
            {"text": "Example - Third-Party", "y": 250},
            {"text": "same@example.invalid", "y": 270},
            {"text": "Passcode 222222", "y": 300, "confidence": 1},
        ]
        service = "Example - Third-Party :: same@example.invalid"
        self.assertEqual(select_code(data, service + " #2", label_y=250)[0], "222222")
        self.assertIsNone(select_code(data, service)[0])
        self.assertIsNone(select_code(data, service + " #2", label_y=175)[0])

    def test_duplicate_occurrence_uses_order_in_complete_scan(self):
        first = {"label": "Example", "account": "same", "position": 100}
        second = {**first, "position": 500}
        self.assertIs(occurrence_card([second, first], "Example :: same #2"), second)
        self.assertIs(occurrence_card([second, first], "Example :: same"), first)
        with self.assertRaisesRegex(RuntimeError, "absent"):
            occurrence_card([first], "Example :: same #2")

    def test_duplicate_location_tracks_scroll_distance_not_first_visible_name(self):
        window = {"x": 0, "y": 0, "h": 1000}
        target = {"label": "Example", "account": "same", "position": 500}
        before = [{"text": "Unique issuer", "y": 700}, {"text": "Unique account", "y": 720}]
        after = [{**b, "y": b["y"] - 200} for b in before]
        record = {"label": "Example", "account": "same", "y": 300}
        with patch.object(duo_reader, "rewind_accounts", create=True), \
                patch.object(duo_reader, "read_view", side_effect=[
                    (before, window, [record]), (after, window, [record])], create=True), \
                patch.object(duo_reader, "content_boxes", side_effect=lambda boxes, _: boxes, create=True), \
                patch.object(duo_reader, "scroll_distance", side_effect=duo_lister.scroll_distance, create=True), \
                patch.object(duo_reader, "scroll", create=True) as scroll, \
                patch.object(duo_reader, "settle", create=True):
            self.assertEqual(locate_card(target), (window, 300))
            scroll.assert_called_once_with("down", 0.3)

    def test_lost_scroll_alignment_refuses_duplicate_selection(self):
        window = {"y": 0, "h": 1000}
        target = {"label": "Example", "account": "same", "position": 500}
        with patch.object(duo_reader, "rewind_accounts", create=True), \
                patch.object(duo_reader, "read_view", return_value=([], window, []), create=True), \
                patch.object(duo_reader, "content_boxes", return_value=[], create=True), \
                patch.object(duo_reader, "scroll_distance", return_value=None, create=True), \
                patch.object(duo_reader, "scroll", create=True), \
                patch.object(duo_reader, "settle", create=True), \
                self.assertRaisesRegex(RuntimeError, "align Duo pages"):
            locate_card(target)

    def test_duplicate_run_binds_reader_to_the_scanned_second_card(self):
        import contextlib
        import io
        service = "Example :: same #2"
        first = {"label": "Example", "account": "same", "position": 100}
        second = {**first, "position": 500}
        with patch.object(duo_reader, "scan_cards", return_value=[first, second], create=True), \
                patch.object(duo_reader, "locate_card", return_value=({"x": 0, "w": 300}, 250)) as locate, \
                patch.object(duo_reader, "screen", return_value=[], create=True), \
                patch.object(duo_reader, "select_code", return_value=("222222", {})), \
                patch.object(duo_reader, "read_fresh_code", return_value=("333333", {"fresh_cycle": True})) as fresh, \
                contextlib.redirect_stdout(io.StringIO()):
            duo_reader.run(service)
            locate.assert_called_once_with(second)
            fresh.assert_called_once_with(service, duo_reader.screen, label_y=250)

    def test_expansion_relocates_duplicate_in_the_new_card_layout(self):
        import contextlib
        import io
        service = "Example :: same #2"
        first = {"label": "Example", "account": "same", "position": 100}
        second = {**first, "position": 500}
        moved_second = {**second, "position": 350}
        window = {"x": 0, "w": 300}
        with patch.object(duo_reader, "scan_cards", side_effect=[
                    [first, second], [first, moved_second]], create=True) as scan, \
                patch.object(duo_reader, "locate_card", side_effect=[
                    (window, 250), (window, 150)]) as locate, \
                patch.object(duo_reader, "screen", return_value=[], create=True), \
                patch.object(duo_reader, "select_code", return_value=(None, {})), \
                patch.object(duo_reader, "service_labels", return_value=[{"y": 250, "h": 12}]), \
                patch.object(duo_reader, "tap", create=True), \
                patch.object(duo_reader, "settle", create=True), \
                patch.object(duo_reader, "read_fresh_code", return_value=("333333", {})) as fresh, \
                contextlib.redirect_stdout(io.StringIO()):
            duo_reader.run(service)
            self.assertEqual(scan.call_count, 2)
            self.assertEqual(locate.call_args.args[0], moved_second)
            fresh.assert_called_once_with(service, duo_reader.screen, label_y=150)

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
