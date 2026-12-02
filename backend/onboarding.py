"""Privacy-filtered native-app bridge for phone onboarding observations."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

try:
    from .phone_log import phone_trace
except ImportError:
    from phone_log import phone_trace

SOURCE_IDS = ("duo", "microsoft", "google")
SOURCE_STATES = {"detected", "not_installed", "needs_tester", "locked", "unavailable", "skipped"}
REASONS = {"app_library_not_verified", "app_library_no_results", "search_changed", "search_result_uncertain",
           "tester_unlock_required", "app_identity_verified", "app_identity_not_verified", "phone_not_ready",
           "phone_observation_failed", "tester_skipped"}
STATE_REASONS = {
    "detected": {"app_identity_verified"},
    "not_installed": {"app_library_no_results"},
    "locked": {"tester_unlock_required"},
    "unavailable": {"phone_not_ready"},
    "skipped": {"tester_skipped"},
    "needs_tester": REASONS - {"app_identity_verified", "app_library_no_results", "tester_unlock_required", "phone_not_ready", "tester_skipped"},
}
CONNECTION_STATES = {"ready", "blocked", "no-window", "not-running", "unavailable",
                     "iphone-in-use", "connecting", "authentication-required", "not-visible"}


def parse_discovery(stdout, skipped=()):
    skipped = set(skipped)
    if not skipped.issubset(SOURCE_IDS):
        raise ValueError("invalid_discovery")
    lines = [line[len("PHONE_SOURCES:"):] for line in stdout.splitlines() if line.startswith("PHONE_SOURCES:")]
    if len(lines) != 1:
        raise ValueError("invalid_discovery")
    data = json.loads(lines[0])
    if (not isinstance(data, dict) or not isinstance(data.get("phone_state"), str)
            or data["phone_state"] not in {"ready", "unavailable"}):
        raise ValueError("invalid_discovery")
    sources = data.get("sources")
    if not isinstance(sources, list) or len(sources) != len(SOURCE_IDS):
        raise ValueError("invalid_discovery")
    cleaned = []
    for expected, source in zip(SOURCE_IDS, sources):
        if (not isinstance(source, dict) or source.get("id") != expected or
                not isinstance(source.get("status"), str) or not isinstance(source.get("reason"), str) or
                source["status"] not in SOURCE_STATES or source["reason"] not in REASONS):
            raise ValueError("invalid_discovery")
        if source["reason"] not in STATE_REASONS[source["status"]]:
            raise ValueError("invalid_discovery")
        if (source["status"] == "skipped") != (expected in skipped):
            raise ValueError("invalid_discovery")
        if data["phone_state"] == "unavailable" and expected not in skipped:
            # Lost observations cannot justify either detection or a missing-app
            # skip on a phone that may have changed before resumption.
            cleaned.append({"id": expected, "status": "unavailable", "reason": "phone_not_ready"})
        else:
            cleaned.append({k: source[k] for k in ("id", "status", "reason")})
    result = {"phone_state": data["phone_state"], "sources": cleaned}
    diagnostic = data.get("diagnostic")
    if isinstance(diagnostic, dict) and isinstance(diagnostic.get("last_step"), str) \
            and isinstance(diagnostic.get("connection_kind"), str) and diagnostic.get("last_step") in {
            "start", "activate", "open_app", "wait_stable", "screen", "find_window", "home", "tap", "swipe", "scroll", "type_text"} \
            and diagnostic.get("connection_kind") in {"ready", "not-running", "no-window", "blocked-other", "iphone-in-use", "connecting", "authentication-required", "toolbar-controls"}:
        result["diagnostic"] = {k: diagnostic[k] for k in ("last_step", "connection_kind")}
    return result


def parse_connection(stdout):
    lines = [line[len("PHONE_STATE:"):] for line in stdout.splitlines() if line.startswith("PHONE_STATE:")]
    if len(lines) != 1:
        raise ValueError("invalid_readiness")
    data = json.loads(lines[0])
    if (not isinstance(data, dict) or not isinstance(data.get("state"), str)
            or data["state"] not in CONNECTION_STATES):
        raise ValueError("invalid_readiness")
    return {"state": data["state"]}


def parse_inventory(stdout):
    try:
        from .phone_inventory import safe_label
    except ImportError:
        from phone_inventory import safe_label
    lines = [line[len("PHONE_INVENTORY:"):] for line in stdout.splitlines() if line.startswith("PHONE_INVENTORY:")]
    if len(lines) != 1:
        raise ValueError("invalid_inventory")
    data = json.loads(lines[0])
    reasons = {"ready": "complete_inventory", "locked": "tester_unlock_required",
               "unavailable": "phone_not_ready", "needs_tester": {"source_not_verified", "inventory_incomplete"}}
    if (not isinstance(data, dict) or data.get("source") != "duo"
            or not isinstance(data.get("phone_state"), str) or data["phone_state"] not in {"ready", "unavailable"}
            or not isinstance(data.get("status"), str) or data["status"] not in reasons or not isinstance(data.get("accounts"), list)
            or not isinstance(data.get("reason"), str) or len(data["accounts"]) > 500):
        raise ValueError("invalid_inventory")
    allowed = reasons[data["status"]]
    if data.get("reason") not in (allowed if isinstance(allowed, set) else {allowed}):
        raise ValueError("invalid_inventory")
    if data["phone_state"] != "ready":
        return {"source": "duo", "phone_state": "unavailable", "status": "unavailable", "reason": "phone_not_ready", "accounts": []}
    if data["status"] != "ready" and data["accounts"]:
        raise ValueError("invalid_inventory")
    clean, seen = [], {}
    for index, account in enumerate(data["accounts"]):
        if (not isinstance(account, dict) or account.get("id") != "duo-" + str(index + 1)
                or account.get("source") != "duo" or type(account.get("occurrence")) is not int
                or account["occurrence"] < 1 or not isinstance(account.get("kind"), str)
                or account["kind"] not in {"third_party_otp", "unknown"}
                or not isinstance(account.get("service"), str)
                or account["service"] not in {"github", "facebook", "google", "unsupported"}):
            raise ValueError("invalid_inventory")
        for field in ("issuer", "account", "selector"):
            safe_label(account.get(field)) if field != "selector" else None
        issuer, name = account["issuer"], account["account"]
        # The exact selector is retained for later card re-identification; it
        # must reproduce the validated issuer/account and duplicate occurrence.
        selector = account.get("selector")
        suffix = " #" + str(account["occurrence"]) if account["occurrence"] > 1 else ""
        if (not isinstance(selector, str) or len(selector) > 450
                or not selector.endswith(" :: " + name + suffix)
                or any(ord(c) < 32 for c in selector)):
            raise ValueError("invalid_inventory")
        title = selector[:len(selector) - len(" :: " + name + suffix)]
        normalized = re.sub(r"(?:\s*[-–—]\s*)?Third-Party$", "", title, flags=re.I).strip()
        third_party = bool(re.search(r"Third-Party$", title, re.I))
        unidentified = not normalized and third_party and issuer == "Unknown issuer" and account["kind"] == "unknown"
        if not unidentified and (normalized != issuer or (account["kind"] == "third_party_otp") != third_party):
            raise ValueError("invalid_inventory")
        expected_service = {"github": "github", "facebook": "facebook", "google": "google"}.get(issuer.casefold(), "unsupported")
        if account["service"] != expected_service:
            raise ValueError("invalid_inventory")
        key = (issuer, name)
        seen[key] = seen.get(key, 0) + 1
        if account["occurrence"] != seen[key]:
            raise ValueError("invalid_inventory")
        clean.append({key: account[key] for key in ("id", "source", "issuer", "account", "selector", "occurrence", "kind", "service")})
    return {key: data[key] for key in ("source", "phone_state", "status", "reason")} | {"accounts": clean}


def harness_command(script_path=None, executable=None):
    runtime = Path(script_path or __file__).resolve().parent.parent / "PhoneRuntime"
    if runtime.exists():
        entry = runtime / "entry.py"
        python = Path(executable or sys.executable).resolve()
        if not entry.is_file() or not python.is_relative_to((runtime / "python").resolve()):
            raise ValueError("readiness_unavailable")
        return [str(python), "-I", "-B", str(entry), "--harness"]
    # Explicit development builds retain the old host-runtime adapter.
    return [shutil.which("phone-harness") or str(Path.home() / ".local/bin/phone-harness")]


def run_phone_script(script, *, timeout, operation):
    script = Path(__file__).with_name("phone_log.py").read_text() + "\n" + script
    with tempfile.TemporaryDirectory(prefix="mfa-phone-") as workspace:
        Path(workspace, "helpers").mkdir(mode=0o700)
        return _run_phone_script(script, timeout=timeout, operation=operation, workspace=workspace)


def _run_phone_script(script, *, timeout, operation, workspace):
    process = subprocess.Popen(harness_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env={**os.environ, "PHONE_HARNESS_PLATFORM": "ios", "PHONE_HARNESS_BACKGROUND": "0",
                        "DO_NOT_TRACK": "1", "PHONE_HARNESS_TELEMETRY": "0",
                        "TMPDIR": workspace, "PH_AGENT_WORKSPACE": str(Path(workspace, "helpers"))})
    # The native app terminates this bridge on Cancel. Propagate that only to
    # the child we own; never send a signal to the Mirroring app/session.
    previous = None
    if __name__ == "__main__":
        def cancel(signum, frame):
            process.terminate()
            raise SystemExit(130)
        previous = signal.signal(signal.SIGTERM, cancel)
    try:
        stdout, _ = process.communicate(script, timeout=timeout)
        if process.returncode != 0:
            raise ValueError(operation + "_failed")
        return stdout
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise ValueError(operation + "_timeout") from None
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def discover_sources(timeout=180, skipped=()):
    skipped = tuple(sorted(set(skipped)))
    if not set(skipped).issubset(SOURCE_IDS):
        raise ValueError("invalid_discovery")
    library = Path(__file__).with_name("phone_sources.py").read_text()
    script = ("# task: Discover the tester's installed authenticator apps\n"
              "# step: Verify existing connection and inspect App Library searches\n"
              + library + '\nimport json\nprint("PHONE_SOURCES:" + json.dumps(PhoneSourceDiscovery(globals()).discover('
              + repr(skipped) + ')), flush=True)\n')
    return parse_discovery(run_phone_script(script, timeout=timeout, operation="discovery"), skipped=skipped)


def inventory_source(timeout=240):
    root = Path(__file__).parent
    script = ("# task: Read Duo account labels for tester selection\n"
              "# step: Verify the app and scan account metadata without revealing passcodes\n"
              + (root / "phone_sources.py").read_text()
              + "\n_lister = dict(globals())\nexec(" + repr((root / "duo_lister.py").read_text()) + ", _lister)\n"
              + (root / "phone_inventory.py").read_text()
              + '\nimport json\nprint("PHONE_INVENTORY:" + json.dumps(inventory_duo(globals(), '
                'lambda: PhoneSourceDiscovery(globals()).one(SOURCES[0]), '
                'lambda: _lister["scan_cards"](prepared=True, emit_status=False))), flush=True)\n')
    return parse_inventory(run_phone_script(script, timeout=timeout, operation="inventory"))


def check_connection(timeout=8):
    library = Path(__file__).with_name("phone_connection.py").read_text()
    script = ("# task: Observe the existing iPhone connection\n"
              "# step: Read structural connection state without changing focus or the phone\n"
              + library + '\nimport json\nprint("PHONE_STATE:" + json.dumps({"state": observe_connection(globals())}), flush=True)\n')
    return parse_connection(run_phone_script(script, timeout=timeout, operation="readiness"))


def source_card_binding(request):
    """Read only a tester-approved alias for this service/login on this Mac."""
    path = Path.home() / "Library/Application Support/MFAOnboarding/duo-selections.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077 or meta.st_size > 16384:
                return None
            data = json.load(stream)
        if data.get("version") != 1 or not isinstance(data.get("selections"), list):
            return None
        login_digest = hashlib.sha256(request["account"].strip().casefold().encode()).hexdigest()
        matches = [row for row in data["selections"] if isinstance(row, dict) and row.get("service") == request["service"]
                   and row.get("login_digest") == login_digest and row.get("position") == "first"
                   and isinstance(row.get("duo_account_digest"), str) and re.fullmatch(r"[a-f0-9]{64}", row["duo_account_digest"])]
        return matches[0]["duo_account_digest"] if len(matches) == 1 else None
    except (OSError, ValueError, AttributeError):
        return None


def read_source_code(request, timeout=300):
    from uuid import UUID
    if not isinstance(request, dict) or set(request) != {"request_id", "service", "account"}:
        raise ValueError("invalid_code_request")
    if (not isinstance(request["request_id"], str) or not isinstance(request["service"], str)
            or str(UUID(request["request_id"])) != request["request_id"] or request["service"] not in {"facebook", "github", "google", "aws"}
            or not isinstance(request["account"], str) or not 0 < len(request["account"]) <= 320
            or any(ord(c) < 32 for c in request["account"])):
        raise ValueError("invalid_code_request")
    root = Path(__file__).parent
    payload = json.dumps(request)
    script = (root / "phone_sources.py").read_text() + "\n" + (root / "duo_lister.py").read_text() + "\n" + (root / "duo_reader.py").read_text()
    script += "\nREQUEST = json.loads(" + repr(payload) + ")\nBINDING = " + repr(source_card_binding(request)) + "\n" + '''
ensure_device()
if connection_state() != 'ready':
    raise ValueError('phone_not_ready')
activate()
state, _ = PhoneSourceDiscovery(globals()).one(SOURCES[0])
if state != 'detected':
    raise ValueError('duo_not_ready')
phone_trace('source_app_ready')
run_target(REQUEST['service'], REQUEST['account'], BINDING)
'''
    output = run_phone_script(script, timeout=timeout, operation="source_code")
    codes = [line[5:] for line in output.splitlines() if line.startswith("CODE:")]
    statuses = [json.loads(line[len("DUO_STATUS:"):]) for line in output.splitlines() if line.startswith("DUO_STATUS:")]
    if len(codes) != 1 or re.fullmatch(r"[0-9]{6}", codes[0]) is None or len(statuses) != 1 or statuses[0].get("fresh_cycle") is not True:
        raise ValueError("source_code_unavailable")
    phone_trace("source_code_ready", fresh=True)
    return {"request_id": request["request_id"], "service": request["service"],
            "account_digest": hashlib.sha256(request["account"].strip().encode()).hexdigest(),
            "code": codes[0], "expires_at": int(time.time()) + 15}


def main():
    parser = argparse.ArgumentParser(description="MFA onboarding phone bridge")
    operations = parser.add_mutually_exclusive_group(required=True)
    operations.add_argument("--discover-sources", action="store_true")
    operations.add_argument("--check-phone", action="store_true")
    operations.add_argument("--inventory-duo", action="store_true")
    operations.add_argument("--read-source-code", action="store_true")
    parser.add_argument("--skip-source", action="append", choices=SOURCE_IDS, default=[])
    args = parser.parse_args()
    if args.skip_source and not args.discover_sources:
        parser.error("--skip-source requires --discover-sources")
    started = time.monotonic()
    phone_trace("bridge_start")
    try:
        request = json.loads(sys.stdin.read(4097)) if args.read_source_code else None
        result = read_source_code(request) if args.read_source_code else inventory_source() if args.inventory_duo else discover_sources(skipped=args.skip_source) if args.discover_sources else check_connection()
        kind = "source_code" if args.read_source_code else "inventory" if args.inventory_duo else "sources" if args.discover_sources else "phone_state"
        diagnostic_path = os.environ.get("MFA_ONBOARDING_DIAGNOSTIC_FILE") if args.discover_sources else None
        if diagnostic_path:
            # Only the already filtered source report is retained. Never write
            # raw harness stdout, images, account labels or exception text.
            target = Path(diagnostic_path)
            temporary = None
            try:
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                fd, temporary = tempfile.mkstemp(prefix=".source-", dir=target.parent)
                with os.fdopen(fd, "w") as stream:
                    json.dump({"completed_at": int(time.time()), "app_pid": os.getppid(), **result}, stream)
                os.replace(temporary, target)
            except OSError:
                pass
            finally:
                if temporary and os.path.exists(temporary): os.unlink(temporary)
        phone_trace("bridge_done", duration_ms=int((time.monotonic() - started) * 1000))
        print("ONBOARDING_EVENT:" + json.dumps({"type": kind, **result}), flush=True)
    except (OSError, ValueError) as error:
        phone_trace("bridge_failed", duration_ms=int((time.monotonic() - started) * 1000), failed=True)
        code = str(error) if isinstance(error, ValueError) and str(error) in {
            "discovery_failed", "discovery_timeout", "invalid_discovery", "readiness_failed", "readiness_timeout",
            "invalid_readiness", "inventory_failed", "inventory_timeout", "invalid_inventory", "invalid_code_request", "source_code_failed", "source_code_timeout", "source_code_unavailable"} else (
            "source_code_unavailable" if args.read_source_code else "inventory_unavailable" if args.inventory_duo else "discovery_unavailable" if args.discover_sources else "readiness_unavailable")
        print("ONBOARDING_EVENT:" + json.dumps({"type": "error", "code": code}), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
