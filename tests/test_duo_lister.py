import unittest
from unittest.mock import patch

from backend import duo_lister
from backend.duo_reader import service_labels


def box(text, y, width=200):
    return {"text": text, "x": 150, "y": y, "w": width, "h": 14, "confidence": 1}


class DuoListerTest(unittest.TestCase):
    def test_expanded_card_icons_do_not_form_a_phantom_account(self):
        title = {**box("Example - Third-Party", 350, 300), "x": 350}
        account = {**box("public@example.invalid", 370, 600), "x": 500}
        right_glyph = {**box(">>>", 500, 64), "x": 856}
        left_logo = {**box("aws", 520, 40), "x": 188}
        cards = duo_lister.list_accounts(
            [title, account, right_glyph, left_logo], {"x": 0, "y": 0, "w": 1000, "h": 1000})
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0]["account"], "public@example.invalid")

    def test_only_account_cards_are_reported(self):
        boxes = [
            box("Face ID turned off", 200), box("Device notice", 220),
            box("Accounts (3)", 250), box("Add", 250, 20),
            box("Amazon Web Services - Third-Party", 350), box("aws", 356, 12),
            box("synthetic-aws", 370),
            box("Google - Third-Party", 430), box("synthetic-google", 450),
            box("Synthetic University", 510), box("synthetic-student", 530),
            box("Passcode 123456", 590), box("Copy", 590, 30),
            box("23s until refresh", 630), box("Search", 900),
        ]
        cards = duo_lister.list_accounts(boxes, {"y": 0, "h": 1000})
        self.assertEqual([c["label"] for c in cards], [
            "Amazon Web Services - Third-Party", "Google - Third-Party", "Synthetic University"
        ])
        self.assertNotIn("123456", str(cards))

    def test_same_issuer_and_username_on_two_cards_remain_separate(self):
        cards = []
        first = {"label": "Google", "account": "synthetic", "y": 200, "confidence": 1}
        second = {**first, "y": 280}
        duo_lister.remember_cards(cards, [first, second], 0)
        duo_lister.remember_cards(cards, [{**second, "y": 180}], 100)
        self.assertEqual(len(cards), 2)
        self.assertEqual(duo_lister.account_selectors(cards), [
            "Google :: synthetic", "Google :: synthetic #2"])

    def test_scroll_alignment_is_measured_instead_of_assumed(self):
        before = [box("Unique issuer", 400), box("Unique account", 420)]
        after = [box("Unique issuer", 230), box("Unique account", 250)]
        self.assertEqual(duo_lister.scroll_distance(before, after), 170)
        self.assertIsNone(duo_lister.scroll_distance(before, [box("Unrelated screen", 400)]))

    def test_verified_app_selection_rejects_search_results(self):
        with patch.object(duo_lister, "read_view", return_value=([], {"y": 0, "h": 1000}, [])), \
                patch.object(duo_lister, "home", create=True), \
                patch.object(duo_lister, "press", create=True), \
                patch.object(duo_lister, "type_text", create=True), \
                patch.object(duo_lister, "settle"), \
                self.assertRaisesRegex(RuntimeError, "refusing to scan search results"):
            duo_lister.open_accounts()

    def test_account_selector_disambiguates_one_service(self):
        boxes = [box("Google - Third-Party", 400), box("first@example.invalid", 418),
                 box("Google - Third-Party", 500), box("second@example.invalid", 518)]
        result = service_labels(boxes, "Google - Third-Party :: second@example.invalid")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["y"], 500)

    def test_app_may_reopen_below_the_accounts_header(self):
        window = {"y": 0, "h": 1000}
        cards = [{"label": "Google - Third-Party"}, {"label": "Third-Party"}]
        views = [([], window, []), ([], window, []),
                 ([box("Duo Mobile", 400)], window, []), ([], window, cards)]
        with patch.object(duo_lister, "read_view", side_effect=views), \
                patch.object(duo_lister, "home", create=True), \
                patch.object(duo_lister, "press", create=True), \
                patch.object(duo_lister, "tap", create=True), \
                patch.object(duo_lister, "settle"):
            duo_lister.open_accounts()
