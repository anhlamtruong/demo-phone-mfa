import json
import subprocess
import unittest
from unittest.mock import patch

from backend import onboarding
from backend.phone_sources import PhoneSourceDiscovery, SOURCES, app_identity, library_header, search_evidence


WINDOW = {"x": 0, "y": 0, "w": 400, "h": 900}


def box(text, y, confidence=1):
    return {"text": text, "x": 200, "y": y, "w": 180, "h": 20, "confidence": confidence}


def search(spec, *results):
    return [box(spec["query"], 180), box("Cancel", 180), *[box(text, 430) for text in results]]


class SourceEvidenceTest(unittest.TestCase):
    def test_library_search_anchor_requires_both_category_positions(self):
        left, right = box("Suggestions", 370), box("Recently Added", 371)
        left["x"], right["x"] = 90, 310
        anchor = library_header([left, right], WINDOW)
        self.assertIsNotNone(anchor)
        self.assertTrue(130 < anchor["y"] < 180)
        right["x"] = 100
        self.assertIsNone(library_header([left, right], WINDOW))

    def test_first_result_just_below_search_bar_is_not_discarded(self):
        boxes = search(SOURCES[0]) + [box("Duo Mobile", 250)]
        self.assertEqual(search_evidence(boxes, WINDOW, SOURCES[0])[0], "candidate")

    def test_search_query_echo_is_not_an_installed_app(self):
        state, _ = search_evidence(search(SOURCES[0]), WINDOW, SOURCES[0])
        self.assertEqual(state, "uncertain")

    def test_candidate_requires_separate_result_row(self):
        state, result = search_evidence(search(SOURCES[0], "Duo Mobile"), WINDOW, SOURCES[0])
        self.assertEqual(state, "candidate")
        self.assertEqual(result["y"], 430)

    def test_blank_or_low_confidence_is_not_missing(self):
        for boxes in [[], search(SOURCES[1]), [box("No Results", 430)],
                      [box("Microsoft Authenticator", 180, 0.2), box("Cancel", 180), box("No Results", 430)]]:
            self.assertEqual(search_evidence(boxes, WINDOW, SOURCES[1])[0], "uncertain")

    def test_only_explicit_verified_empty_library_search_is_missing(self):
        self.assertEqual(search_evidence(search(SOURCES[2], "No Results"), WINDOW, SOURCES[2])[0], "not_installed")

    def test_conflicting_empty_state_and_candidate_is_unknown(self):
        self.assertEqual(search_evidence(search(SOURCES[0], "Duo Mobile", "No Results"), WINDOW, SOURCES[0])[0], "uncertain")

    def test_ambiguous_authenticator_result_needs_provider_brand_verification(self):
        self.assertFalse(app_identity([box("Authenticator", 180)], WINDOW, "google"))
        self.assertFalse(app_identity([box("Authenticator", 180)], WINDOW, "microsoft"))
        self.assertTrue(app_identity([box("Google Authenticator", 180)], WINDOW, "google"))
        self.assertFalse(app_identity([box("Google Authenticator", 180)], WINDOW, "microsoft"))

    def test_disconnected_phone_does_not_navigate_or_mark_apps_missing(self):
        calls = []
        discovery = PhoneSourceDiscovery({"connection_state": lambda: "blocked", "home": lambda: calls.append("home")})
        report = discovery.discover()
        self.assertEqual(calls, [])
        self.assertTrue(all(s["status"] == "unavailable" for s in report["sources"]))

    def test_navigation_error_cannot_leak_private_screen_text(self):
        def fail():
            raise RuntimeError("private@example.invalid Passcode 123456")
        discovery = PhoneSourceDiscovery({"connection_state": lambda: "ready", "activate": lambda: None, "home": fail})
        text = json.dumps(discovery.discover())
        self.assertNotIn("private@example", text)
        self.assertNotIn("123456", text)
        self.assertNotIn("not_installed", text)

    def test_absence_needs_two_matching_frames(self):
        discovery = PhoneSourceDiscovery({"type_text": lambda *a, **kw: None})
        discovery.open_library_search = lambda: True
        discovery.settle = lambda: None
        frames = iter([(search(SOURCES[0], "No Results"), WINDOW), (search(SOURCES[0]), WINDOW)])
        discovery.view = lambda: next(frames)
        self.assertEqual(discovery.one(SOURCES[0]), ("needs_tester", "search_changed"))

    def test_candidate_is_opened_and_identity_verified_before_detected(self):
        taps = []
        discovery = PhoneSourceDiscovery({"type_text": lambda *a, **kw: None, "tap": lambda *p: taps.append(p)})
        discovery.open_library_search = lambda: True
        discovery.settle = lambda: None
        frames = iter([(search(SOURCES[2], "Authenticator"), WINDOW), ([box("Microsoft Authenticator", 180)], WINDOW)])
        discovery.view = lambda: next(frames)
        self.assertEqual(discovery.one(SOURCES[2]), ("needs_tester", "app_identity_not_verified"))
        self.assertEqual(len(taps), 1)

    def test_google_is_not_skipped_from_publisher_query_alone(self):
        queries = []
        discovery = PhoneSourceDiscovery({"type_text": lambda text, **kw: queries.append(text), "tap": lambda *p: None})
        discovery.open_library_search = lambda: True
        discovery.settle = lambda: None
        generic = {**SOURCES[2], "query": "Authenticator"}
        frames = iter([(search(SOURCES[2], "No Results"), WINDOW),
                       (search(generic, "Authenticator"), WINDOW),
                       ([box("Microsoft Authenticator", 180)], WINDOW)])
        discovery.view = lambda: next(frames)
        self.assertEqual(discovery.one(SOURCES[2]), ("needs_tester", "app_identity_not_verified"))
        self.assertEqual(queries, ["Google Authenticator", "Authenticator"])

    def test_missing_ambiguous_authenticator_requires_generic_empty_search_too(self):
        discovery = PhoneSourceDiscovery({"type_text": lambda *a, **kw: None})
        discovery.open_library_search = lambda: True
        discovery.settle = lambda: None
        generic = {**SOURCES[1], "query": "Authenticator"}
        frames = iter([(search(SOURCES[1], "No Results"), WINDOW),
                       (search(generic, "No Results"), WINDOW),
                       (search(generic, "No Results"), WINDOW)])
        discovery.view = lambda: next(frames)
        self.assertEqual(discovery.one(SOURCES[1]), ("not_installed", "app_library_no_results"))


def payload():
    return {"phone_state": "ready", "sources": [
        {"id": "duo", "status": "detected", "reason": "app_identity_verified"},
        {"id": "microsoft", "status": "locked", "reason": "tester_unlock_required"},
        {"id": "google", "status": "not_installed", "reason": "app_library_no_results"}]}


def wire(data):
    return "PHONE_SOURCES:" + json.dumps(data) + "\n"


class DiscoveryBridgeTest(unittest.TestCase):
    def test_strips_unexpected_fields_and_other_stdout(self):
        data = payload()
        data["unexpected_secret"] = "private"
        data["sources"][0]["account"] = "private"
        report = onboarding.parse_discovery("private noise\n" + wire(data))
        self.assertNotIn("private", json.dumps(report))

    def test_loss_of_phone_connection_clears_earlier_ready_results(self):
        data = payload()
        data["phone_state"] = "unavailable"
        report = onboarding.parse_discovery(wire(data))
        self.assertEqual(report["sources"][0]["status"], "unavailable")

    def test_rejects_missing_duplicate_unknown_or_wrong_order_sources(self):
        for mutation in [lambda x: x["sources"].pop(),
                         lambda x: x["sources"].reverse(),
                         lambda x: x["sources"][0].update(id="other"),
                         lambda x: x["sources"][0].update(status="not_installed"),
                         lambda x: x["sources"][0].update(reason="app_library_no_results")]:
            data = payload()
            mutation(data)
            with self.assertRaises(ValueError):
                onboarding.parse_discovery(wire(data))

    def test_rejects_two_reports_instead_of_guessing_the_latest(self):
        with self.assertRaises(ValueError):
            onboarding.parse_discovery(wire(payload()) + wire(payload()))

    def test_real_caller_forces_telemetry_opt_out_and_never_reconnects(self):
        child = unittest.mock.Mock()
        child.communicate.return_value = (wire(payload()), "private stderr")
        child.returncode = 0
        child.poll.return_value = 0
        with patch.object(onboarding.subprocess, "Popen", return_value=child) as launch:
            report = onboarding.discover_sources()
        env = launch.call_args.kwargs["env"]
        self.assertEqual(env["DO_NOT_TRACK"], "1")
        self.assertEqual(env["PHONE_HARNESS_TELEMETRY"], "0")
        self.assertEqual(env["PHONE_HARNESS_BACKGROUND"], "0")
        script = child.communicate.call_args.args[0]
        self.assertNotIn("ensure_device(", script)
        self.assertNotIn("open_app(", script)
        self.assertEqual(report["sources"][0]["status"], "detected")

    def test_timeout_kills_and_reaps_only_the_owned_child(self):
        child = unittest.mock.Mock()
        child.communicate.side_effect = [subprocess.TimeoutExpired("phone-harness", 1), ("", "")]
        child.poll.return_value = -9
        with patch.object(onboarding.subprocess, "Popen", return_value=child), self.assertRaisesRegex(ValueError, "discovery_timeout"):
            onboarding.discover_sources(timeout=1)
        child.kill.assert_called_once()
        self.assertEqual(child.communicate.call_count, 2)


if __name__ == "__main__":
    unittest.main()
