import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from backend import onboarding
from backend.phone_sources import PhoneSourceDiscovery, SOURCES, app_identity, library_header, search_evidence, spotlight_app_icon
from backend.phone_connection import observe_connection


WINDOW = {"x": 0, "y": 0, "w": 400, "h": 900}


def box(text, y, confidence=1):
    return {"text": text, "x": 200, "y": y, "w": 180, "h": 20, "confidence": confidence}


def search(spec, *results):
    return [box(spec["query"], 180), box("Cancel", 180), *[box(text, 430) for text in results]]


class SourceEvidenceTest(unittest.TestCase):
    def spotlight_results(self):
        return [box("Duo Mobile — Open", 110), {**box("Duo Mobile", 257), "x": 75},
                box("Settings", 292), box("Duo Mobile", 333)]

    def test_spotlight_targets_app_icon_above_caption_not_settings_result(self):
        target = spotlight_app_icon(self.spotlight_results(), WINDOW, SOURCES[0])
        self.assertEqual(target, {"x": 75, "y": 215})

    def test_spotlight_rejects_settings_only_and_ambiguous_app_tiles(self):
        results = self.spotlight_results()
        self.assertIsNone(spotlight_app_icon([results[0], *results[2:]], WINDOW, SOURCES[0]))
        self.assertIsNone(spotlight_app_icon([*results, results[1]], WINDOW, SOURCES[0]))
        self.assertIsNone(spotlight_app_icon(results[1:], WINDOW, SOURCES[0]))

    def test_native_spotlight_requires_actual_duo_after_opening_icon(self):
        views = iter([(self.spotlight_results(), WINDOW), ([box("Duo Mobile", 180), box("Camera", 400)], WINDOW)])
        taps = []
        scanner = PhoneSourceDiscovery({"activate": lambda: None, "native_spotlight": lambda: True,
            "press": lambda *_: None, "type_text": lambda *a, **kw: None,
            "tap": lambda *a: taps.append(a), "connection_state": lambda: "blocked"})
        scanner.view = lambda: next(views)
        scanner.settle = lambda: None
        self.assertIsNone(scanner.open_spotlight_app(SOURCES[0]))
        self.assertEqual(taps, [(75, 215)])

    def test_native_spotlight_waits_for_duo_header_after_launch(self):
        views = iter([(self.spotlight_results(), WINDOW), ([], WINDOW),
                      ([box("Duo Mobile", 180), box("Accounts (25)", 230)], WINDOW)])
        scanner = PhoneSourceDiscovery({"activate": lambda: None, "native_spotlight": lambda: True,
            "press": lambda *_: None, "type_text": lambda *a, **kw: None,
            "tap": lambda *a: None, "connection_state": lambda: "ready", "find_window": lambda: WINDOW})
        scanner.view = lambda: next(views)
        scanner.settle = lambda: None
        self.assertIsNotNone(scanner.open_spotlight_app(SOURCES[0]))

    def test_library_search_accepts_ocr_magnifier_prefix(self):
        header = box("Q App Library", 180)
        self.assertIs(library_header([header], WINDOW), header)
        spec = SOURCES[0]
        state, target = search_evidence([box("Q Duo Mobile", 180), box("Cancel", 180), box("Duo Mobile", 430)], WINDOW, spec)
        self.assertEqual(state, "candidate")
        self.assertEqual(target["y"], 430)

    def test_scrolled_duo_is_rewound_before_identity_is_accepted(self):
        scrolls = []
        candidate = [box("First - Third-Party", 250), box("Second - Third-Party", 400), box("Search", 840)]
        header = [box("Duo Mobile", 180), box("Accounts (2)", 230)]
        views = iter([(candidate, WINDOW), (header, WINDOW)])
        scanner = PhoneSourceDiscovery({"connection_state": lambda: "ready", "find_window": lambda: WINDOW,
            "scroll": lambda *args: scrolls.append(args), "open_app": lambda name: self.fail("Already-open Duo was relaunched")})
        scanner.view = lambda: next(views)
        scanner.settle = lambda: None
        self.assertEqual(scanner.one(SOURCES[0]), ("detected", "app_identity_verified"))
        self.assertEqual(scrolls, [("up", 0.5)])

    def test_scrolled_candidate_without_header_is_not_app_proof(self):
        scrolls = []
        candidate = [box("First - Third-Party", 250), box("Second - Third-Party", 400), box("Search", 840)]
        scanner = PhoneSourceDiscovery({"connection_state": lambda: "ready", "find_window": lambda: WINDOW,
            "scroll": lambda *args: scrolls.append(args)})
        scanner.view = lambda: (candidate, WINDOW)
        scanner.settle = lambda: None
        scanner.open_library_search = lambda: False
        self.assertEqual(scanner.one(SOURCES[0]), ("needs_tester", "app_library_not_verified"))
        self.assertEqual(len(scrolls), 8)

    def test_search_result_opens_then_rewinds_duo_before_detection(self):
        partial = [box("First - Third-Party", 250), box("Second - Third-Party", 400), box("Search", 840)]
        views = iter([([], WINDOW), (search(SOURCES[0], "Duo Mobile"), WINDOW), (partial, WINDOW),
                      ([box("Duo Mobile", 180), box("Accounts (2)", 230)], WINDOW)])
        taps, scrolls = [], []
        scanner = PhoneSourceDiscovery({"connection_state": lambda: "ready", "find_window": lambda: WINDOW,
            "type_text": lambda *a, **kw: None, "tap": lambda *a: taps.append(a), "scroll": lambda *a: scrolls.append(a)})
        scanner.view = lambda: next(views)
        scanner.settle = lambda: None
        scanner.open_library_search = lambda: True
        self.assertEqual(scanner.one(SOURCES[0]), ("detected", "app_identity_verified"))
        self.assertEqual(len(taps), 1)
        self.assertEqual(scrolls, [("up", 0.5)])

    def test_off_desktop_phone_does_not_activate_or_open_any_app(self):
        discovery = PhoneSourceDiscovery({"connection_state": lambda: "ready", "find_window": lambda: None,
            "activate": lambda: self.fail("Activated a phone on another desktop"),
            "open_app": lambda name: self.fail("Opened an app on another desktop")})
        report = discovery.discover(skipped=("microsoft", "google"))
        self.assertEqual(report["phone_state"], "unavailable")
        self.assertEqual([row["status"] for row in report["sources"]], ["unavailable", "skipped", "skipped"])

    def test_tester_skip_never_opens_that_authenticator(self):
        visited = []
        discovery = PhoneSourceDiscovery({"connection_state": lambda: "ready", "find_window": lambda: WINDOW, "activate": lambda: None})
        def inspect(spec):
            visited.append(spec["id"])
            return "detected", "app_identity_verified"
        discovery.one = inspect
        report = discovery.discover(skipped=("microsoft",))
        self.assertEqual(visited, ["duo", "google"])
        self.assertEqual(report["sources"][1], {"id": "microsoft", "status": "skipped", "reason": "tester_skipped"})

    def test_skip_remains_a_tester_choice_when_phone_is_disconnected(self):
        discovery = PhoneSourceDiscovery({"connection_state": lambda: "blocked"})
        report = discovery.discover(skipped=("microsoft",))
        self.assertEqual(report["sources"][1]["status"], "skipped")
        self.assertEqual(report["sources"][0]["status"], "unavailable")

    def test_connection_diagnostic_excludes_private_labels(self):
        scanner = PhoneSourceDiscovery({"connection_state": lambda: "blocked",
            "connection_detail": lambda: "Home Screen Home Screen private@example.invalid 123456"})
        value = scanner.diagnostic()
        self.assertEqual(value, {"last_step": "start", "connection_kind": "toolbar-controls"})
        self.assertNotIn("private", json.dumps(value))

    def test_already_open_authenticator_is_not_navigated_away_from(self):
        launches = []
        api = {"open_app": lambda name: launches.append(name), "connection_state": lambda: "ready", "find_window": lambda: WINDOW}
        discovery = PhoneSourceDiscovery(api)
        discovery.settle = lambda: None
        discovery.view = lambda: ([box("Duo Mobile", 180), box("Accounts (2)", 230)], WINDOW)
        self.assertEqual(discovery.one(SOURCES[0]), ("detected", "app_identity_verified"))
        self.assertEqual(launches, [])

    def test_named_launch_requires_visible_identity(self):
        launches = []
        discovery = PhoneSourceDiscovery({"open_app": lambda name: launches.append(name), "connection_state": lambda: "ready", "find_window": lambda: WINDOW})
        discovery.settle = lambda: None
        views = iter([([box("Microsoft Authenticator", 180)], WINDOW)])
        discovery.view = lambda: next(views)
        self.assertEqual(discovery.one(SOURCES[1]), ("detected", "app_identity_verified"))
        self.assertEqual(launches, ["Microsoft Authenticator"])

    def test_duo_does_not_use_spotlight_settings_result(self):
        discovery = PhoneSourceDiscovery({"open_app": lambda name: self.fail("Spotlight is ambiguous for Duo"),
            "connection_state": lambda: "ready", "find_window": lambda: WINDOW})
        discovery.view = lambda: ([], WINDOW)
        discovery.open_library_search = lambda: False
        self.assertEqual(discovery.one(SOURCES[0]), ("needs_tester", "app_library_not_verified"))

    def test_capture_precedes_geometry_read(self):
        calls = []
        discovery = PhoneSourceDiscovery({"screen": lambda: calls.append("capture") or [],
            "find_window": lambda: calls.append("geometry") or WINDOW})
        discovery.view()
        self.assertEqual(calls, ["capture", "geometry"])

    def test_observed_duo_image_logo_layout_requires_all_markers(self):
        header, add = box("Accounts (25)", 374), box("Add", 373)
        header["x"], add["x"] = 85, 330
        boxes = [header, add, box("Search", 844), box("GitHub - Third-Party", 430), box("Google - Third-Party", 550)]
        self.assertTrue(app_identity(boxes, WINDOW, "duo"))
        for index in range(3):
            self.assertFalse(app_identity(boxes[:index] + boxes[index + 1:], WINDOW, "duo"))
        self.assertTrue(app_identity(boxes[:4], WINDOW, "duo"))
        self.assertFalse(app_identity(boxes[:3], WINDOW, "duo"))
        boxes[0]["x"] = 350
        self.assertFalse(app_identity(boxes, WINDOW, "duo"))

    def test_wrong_named_launch_cannot_mark_an_app_detected(self):
        api = {"open_app": lambda name: None, "connection_state": lambda: "ready", "find_window": lambda: WINDOW}
        discovery = PhoneSourceDiscovery(api)
        discovery.settle = lambda: None
        discovery.view = lambda: ([box("Microsoft Authenticator", 180)], WINDOW)
        discovery.open_library_search = lambda: False
        self.assertEqual(discovery.one(SOURCES[0]), ("needs_tester", "app_library_not_verified"))

    def test_lost_connection_after_named_launch_stops_navigation(self):
        api = {"open_app": lambda name: None, "connection_state": lambda: "blocked"}
        discovery = PhoneSourceDiscovery(api)
        discovery.settle = lambda: None
        discovery.view = lambda: ([], WINDOW)
        discovery.open_library_search = lambda: self.fail("Navigated after losing connection")
        self.assertEqual(discovery.one(SOURCES[0]), ("unavailable", "phone_not_ready"))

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
        discovery = PhoneSourceDiscovery({"connection_state": lambda: "ready", "find_window": lambda: WINDOW, "activate": lambda: None, "home": fail})
        text = json.dumps(discovery.discover())
        self.assertNotIn("private@example", text)
        self.assertNotIn("123456", text)
        self.assertNotIn("not_installed", text)

    def test_absence_needs_two_matching_frames(self):
        discovery = PhoneSourceDiscovery({"type_text": lambda *a, **kw: None})
        discovery.ready = lambda: True
        discovery.open_library_search = lambda: True
        discovery.settle = lambda: None
        frames = iter([([], WINDOW), (search(SOURCES[0], "No Results"), WINDOW), (search(SOURCES[0]), WINDOW)])
        discovery.view = lambda: next(frames)
        self.assertEqual(discovery.one(SOURCES[0]), ("needs_tester", "search_changed"))

    def test_candidate_is_opened_and_identity_verified_before_detected(self):
        taps = []
        discovery = PhoneSourceDiscovery({"type_text": lambda *a, **kw: None, "tap": lambda *p: taps.append(p)})
        discovery.ready = lambda: True
        discovery.open_library_search = lambda: True
        discovery.settle = lambda: None
        frames = iter([(search(SOURCES[2], "Authenticator"), WINDOW), ([box("Microsoft Authenticator", 180)], WINDOW)])
        discovery.view = lambda: next(frames)
        self.assertEqual(discovery.one(SOURCES[2]), ("needs_tester", "app_identity_not_verified"))
        self.assertEqual(len(taps), 1)

    def test_google_is_not_skipped_from_publisher_query_alone(self):
        queries = []
        discovery = PhoneSourceDiscovery({"type_text": lambda text, **kw: queries.append(text), "tap": lambda *p: None})
        discovery.ready = lambda: True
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
        discovery.ready = lambda: True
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
    def test_owned_phone_workspace_is_private_and_removed_after_use(self):
        child = unittest.mock.Mock(returncode=0)
        child.poll.return_value = 0
        observed = {}
        def launch(*args, **kwargs):
            env = kwargs["env"]
            root = Path(env["TMPDIR"])
            helpers = Path(env["PH_AGENT_WORKSPACE"])
            observed.update(root=root, helpers=helpers)
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            self.assertEqual(helpers.parent, root)
            self.assertEqual(list(helpers.iterdir()), [])
            (root / "private-capture.png").write_bytes(b"private fixture")
            return child
        child.communicate.return_value = (wire(payload()), "")
        with patch.dict(os.environ, {"PH_AGENT_WORKSPACE": "/untrusted-global-helpers"}), \
                patch.object(onboarding.subprocess, "Popen", side_effect=launch):
            onboarding.discover_sources()
            self.assertEqual(os.environ["PH_AGENT_WORKSPACE"], "/untrusted-global-helpers")
        self.assertFalse(observed["root"].exists())
        self.assertFalse(observed["helpers"].exists())

    def test_skip_must_match_the_requested_source_selection(self):
        data = payload()
        data["phone_state"] = "unavailable"
        data["sources"][1] = {"id": "microsoft", "status": "skipped", "reason": "tester_skipped"}
        with self.assertRaises(ValueError):
            onboarding.parse_discovery(wire(data))
        report = onboarding.parse_discovery(wire(data), skipped=("microsoft",))
        self.assertEqual(report["sources"][1]["status"], "skipped")
        self.assertEqual(report["sources"][0]["status"], "unavailable")
        data["sources"][1]["status"] = "locked"
        data["sources"][1]["reason"] = "tester_unlock_required"
        with self.assertRaises(ValueError):
            onboarding.parse_discovery(wire(data), skipped=("microsoft",))

    def test_only_fixed_diagnostic_fields_leave_the_bridge(self):
        data = payload()
        data["diagnostic"] = {"last_step": "open_app", "connection_kind": "toolbar-controls", "raw": "private 123456"}
        report = onboarding.parse_discovery(wire(data))
        self.assertEqual(report["diagnostic"], {"last_step": "open_app", "connection_kind": "toolbar-controls"})
        self.assertNotIn("private", json.dumps(report))
        data["diagnostic"]["last_step"] = []
        self.assertNotIn("diagnostic", onboarding.parse_discovery(wire(data)))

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
        self.assertTrue(all(source["status"] == "unavailable" for source in report["sources"]))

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


class ConnectionProbeTest(unittest.TestCase):
    def run_stub(self, directory, child_code, operation="--check-phone", diagnostic_path=None):
        root = Path(directory)
        child = root / "stub.py"
        child.write_text(child_code)
        wrapper = root / "phone-harness"
        wrapper.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -u " + shlex.quote(str(child)) + "\n")
        wrapper.chmod(0o755)
        bridge = Path(onboarding.__file__).resolve()
        env = {**os.environ, "PATH": str(root) + os.pathsep + os.environ.get("PATH", "")}
        if diagnostic_path is not None:
            env["MFA_ONBOARDING_DIAGNOSTIC_FILE"] = str(diagnostic_path)
        return subprocess.Popen([sys.executable, str(bridge), operation],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=env)

    def test_source_diagnostic_file_contains_only_filtered_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "diagnostics/result.json"
            data = payload()
            data["diagnostic"] = {"last_step": "screen", "connection_kind": "ready", "private": "123456"}
            child = "import sys\nsys.stdin.read()\nprint(" + repr(wire(data)) + ")\n"
            process = self.run_stub(directory, child, "--discover-sources", target)
            stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0)
            saved = json.loads(target.read_text())
            self.assertEqual(saved["diagnostic"], {"last_step": "screen", "connection_kind": "ready"})
            self.assertNotIn("123456", target.read_text() + stdout + stderr)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_cli_filters_real_subprocess_output_without_using_a_phone(self):
        with tempfile.TemporaryDirectory() as directory:
            process = self.run_stub(directory, '''import json, os, sys
sys.stdin.read()
assert os.environ["DO_NOT_TRACK"] == "1"
assert os.environ["PHONE_HARNESS_TELEMETRY"] == "0"
assert os.environ["PHONE_HARNESS_PLATFORM"] == "ios"
assert os.environ["PHONE_HARNESS_BACKGROUND"] == "0"
print("PUBLIC_FIXTURE_PRIVATE_NOISE")
print("PUBLIC_FIXTURE_PRIVATE_STDERR", file=sys.stderr)
print("PHONE_STATE:" + json.dumps({"state":"ready", "private":"PUBLIC_FIXTURE_PRIVATE_VALUE"}))
''')
            stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0)
            self.assertEqual(json.loads(stdout.removeprefix("ONBOARDING_EVENT:")), {"type":"phone_state", "state":"ready"})
            self.assertNotIn("PRIVATE", stdout + stderr)

    def test_cli_cancel_terminates_its_owned_child(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = self.run_stub(directory, '''import signal, sys, time
from pathlib import Path
root = Path(__file__).parent
def stop(signum, frame):
    (root / "terminated").touch()
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
sys.stdin.read()
(root / "started").touch()
until = time.monotonic() + 5
while time.monotonic() < until:
    time.sleep(0.01)
''')
            try:
                until = time.monotonic() + 3
                while not (root / "started").exists() and time.monotonic() < until:
                    time.sleep(0.01)
                self.assertTrue((root / "started").exists())
                process.terminate()
                stdout, stderr = process.communicate(timeout=3)
                self.assertEqual(process.returncode, 130)
                self.assertTrue((root / "terminated").exists())
                self.assertNotIn("PRIVATE", stdout + stderr)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_ready_needs_a_window_on_the_current_desktop_without_input(self):
        calls = []
        def state():
            calls.append("state")
            return "ready"
        def window():
            calls.append("window")
            return WINDOW
        self.assertEqual(observe_connection({"connection_state": state, "find_window": window}), "ready")
        self.assertEqual(calls, ["state", "window"])
        self.assertEqual(observe_connection({"connection_state": state, "find_window": lambda: None}), "not-visible")
        for malformed in ({}, {"w": 0, "h": 1}, {"w": float("nan"), "h": 1}, {"w": True, "h": 1}):
            self.assertEqual(observe_connection({"connection_state": state, "find_window": lambda: malformed}), "unavailable")
        class BridgedFloat(float):
            pass
        bridged = {"w": BridgedFloat(321), "h": BridgedFloat(709)}
        self.assertEqual(observe_connection({"connection_state": state, "find_window": lambda: bridged}), "ready")

    def test_only_known_states_escape_the_probe(self):
        for state in ("ready", "blocked", "no-window", "not-running"):
            self.assertEqual(observe_connection({"connection_state": lambda: state, "find_window": lambda: WINDOW}), state)
        for state in ("private raw phone text", [], {"private": "value"}, True, None):
            self.assertEqual(observe_connection({"connection_state": lambda: state}), "unavailable")
        def private_error():
            raise RuntimeError("private@example.invalid 123456")
        self.assertEqual(observe_connection({"connection_state": private_error}), "unavailable")

    def test_blocked_native_labels_become_fixed_instructions_only(self):
        for detail, expected in [
            ("iPhone in Use. Lock your iPhone to connect. private@example.invalid", "iphone-in-use"),
            ("Connecting to iPhone", "connecting"),
            ("Use Touch ID or enter your password. private text", "authentication-required"),
            ("unrecognized private text 123456", "blocked")]:
            actual = observe_connection({"connection_state": lambda: "blocked", "connection_detail": lambda: detail})
            self.assertEqual(actual, expected)
            self.assertNotIn("private", actual)
        def forbidden_detail():
            raise AssertionError("Do not read labels from a ready phone")
        self.assertEqual(observe_connection({"connection_state": lambda: "ready", "find_window": lambda: WINDOW,
                                            "connection_detail": forbidden_detail}), "ready")

    def test_connection_wire_strips_all_other_data_and_noise(self):
        report = onboarding.parse_connection('private\nPHONE_STATE:{"state":"ready","private":"123456"}\n')
        self.assertEqual(report, {"state": "ready"})
        for raw in ('PHONE_STATE:{"state":[]}\n', 'PHONE_STATE:{"state":"unexpected"}\n',
                    'PHONE_STATE:{"state":"ready"}\nPHONE_STATE:{"state":"blocked"}\n', '{}'):
            with self.assertRaises(ValueError):
                onboarding.parse_connection(raw)

    def test_probe_forces_telemetry_opt_out_and_contains_no_actions(self):
        child = unittest.mock.Mock()
        child.communicate.return_value = ('PHONE_STATE:{"state":"blocked"}\n', "private stderr")
        child.returncode = 0
        child.poll.return_value = 0
        with patch.object(onboarding.subprocess, "Popen", return_value=child) as launch:
            self.assertEqual(onboarding.check_connection(), {"state": "blocked"})
        env = launch.call_args.kwargs["env"]
        self.assertEqual(env["PHONE_HARNESS_PLATFORM"], "ios")
        self.assertEqual(env["PHONE_HARNESS_BACKGROUND"], "0")
        self.assertEqual(env["PHONE_HARNESS_TELEMETRY"], "0")
        self.assertEqual(env["DO_NOT_TRACK"], "1")
        script = child.communicate.call_args.args[0]
        for action in ("ensure_device(", "activate(", "screen(", "screenshot(", "home(", "tap(", "open_app("):
            self.assertNotIn(action, script)
        self.assertEqual(child.communicate.call_args.kwargs["timeout"], 8)

    def test_connection_timeout_reaps_owned_child(self):
        child = unittest.mock.Mock()
        child.communicate.side_effect = [subprocess.TimeoutExpired("phone-harness", 1), ("", "")]
        child.poll.return_value = -9
        with patch.object(onboarding.subprocess, "Popen", return_value=child), self.assertRaisesRegex(ValueError, "readiness_timeout"):
            onboarding.check_connection(timeout=1)
        child.kill.assert_called_once()
        self.assertEqual(child.communicate.call_count, 2)


if __name__ == "__main__":
    unittest.main()
