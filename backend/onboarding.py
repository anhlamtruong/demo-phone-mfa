"""Privacy-filtered native-app bridge for phone onboarding observations."""

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys

SOURCE_IDS = ("duo", "microsoft", "google")
SOURCE_STATES = {"detected", "not_installed", "needs_tester", "locked", "unavailable"}
REASONS = {"app_library_not_verified", "app_library_no_results", "search_changed", "search_result_uncertain",
           "tester_unlock_required", "app_identity_verified", "app_identity_not_verified", "phone_not_ready",
           "phone_observation_failed"}
STATE_REASONS = {
    "detected": {"app_identity_verified"},
    "not_installed": {"app_library_no_results"},
    "locked": {"tester_unlock_required"},
    "unavailable": {"phone_not_ready"},
    "needs_tester": REASONS - {"app_identity_verified", "app_library_no_results", "tester_unlock_required", "phone_not_ready"},
}
CONNECTION_STATES = {"ready", "blocked", "no-window", "not-running", "unavailable",
                     "iphone-in-use", "connecting", "authentication-required"}


def parse_discovery(stdout):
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
        if data["phone_state"] == "unavailable":
            # Lost observations cannot justify either detection or a missing-app
            # skip on a phone that may have changed before resumption.
            cleaned.append({"id": expected, "status": "unavailable", "reason": "phone_not_ready"})
        else:
            cleaned.append({k: source[k] for k in ("id", "status", "reason")})
    return {"phone_state": data["phone_state"], "sources": cleaned}


def parse_connection(stdout):
    lines = [line[len("PHONE_STATE:"):] for line in stdout.splitlines() if line.startswith("PHONE_STATE:")]
    if len(lines) != 1:
        raise ValueError("invalid_readiness")
    data = json.loads(lines[0])
    if (not isinstance(data, dict) or not isinstance(data.get("state"), str)
            or data["state"] not in CONNECTION_STATES):
        raise ValueError("invalid_readiness")
    return {"state": data["state"]}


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
    process = subprocess.Popen(harness_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env={**os.environ, "PHONE_HARNESS_PLATFORM": "ios", "PHONE_HARNESS_BACKGROUND": "0",
                        "DO_NOT_TRACK": "1", "PHONE_HARNESS_TELEMETRY": "0"})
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


def discover_sources(timeout=180):
    library = Path(__file__).with_name("phone_sources.py").read_text()
    script = ("# task: Discover the tester's installed authenticator apps\n"
              "# step: Verify existing connection and inspect App Library searches\n"
              + library + '\nimport json\nprint("PHONE_SOURCES:" + json.dumps(PhoneSourceDiscovery(globals()).discover()), flush=True)\n')
    return parse_discovery(run_phone_script(script, timeout=timeout, operation="discovery"))


def check_connection(timeout=8):
    library = Path(__file__).with_name("phone_connection.py").read_text()
    script = ("# task: Observe the existing iPhone connection\n"
              "# step: Read structural connection state without changing focus or the phone\n"
              + library + '\nimport json\nprint("PHONE_STATE:" + json.dumps({"state": observe_connection(globals())}), flush=True)\n')
    return parse_connection(run_phone_script(script, timeout=timeout, operation="readiness"))


def main():
    parser = argparse.ArgumentParser(description="MFA onboarding phone bridge")
    operations = parser.add_mutually_exclusive_group(required=True)
    operations.add_argument("--discover-sources", action="store_true")
    operations.add_argument("--check-phone", action="store_true")
    args = parser.parse_args()
    try:
        result = discover_sources() if args.discover_sources else check_connection()
        kind = "sources" if args.discover_sources else "phone_state"
        print("ONBOARDING_EVENT:" + json.dumps({"type": kind, **result}), flush=True)
    except (OSError, ValueError) as error:
        code = str(error) if isinstance(error, ValueError) and str(error) in {
            "discovery_failed", "discovery_timeout", "invalid_discovery", "readiness_failed", "readiness_timeout",
            "invalid_readiness"} else ("discovery_unavailable" if args.discover_sources else "readiness_unavailable")
        print("ONBOARDING_EVENT:" + json.dumps({"type": "error", "code": code}), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
