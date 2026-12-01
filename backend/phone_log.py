"""Fixed-field diagnostics; never write phone text, labels, secrets or codes."""
import json
import os
import time


def phone_trace(event, **counts):
    allowed = {"activate", "open_app", "native_spotlight", "press", "home", "tap", "scroll", "swipe", "screen", "find_window", "wait_stable", "type_text",
               "connection_state", "connection_detail", "inventory_frame", "source_code_ready", "source_app_ready", "source_scan_complete", "source_match", "bridge_start", "bridge_done", "bridge_failed"}
    if event not in allowed:
        return
    path = os.environ.get("MFA_FLOW_LOG_FILE")
    if not path:
        return
    metrics = {key: value for key, value in counts.items() if key in {"cards", "expected", "duration_ms", "failed", "fresh", "issuer_matches", "account_matches"} and type(value) in (int, bool)}
    data = (json.dumps({"time": time.time(), "component": "phone", "event": event, "counts": metrics}, separators=(",", ":")) + "\n").encode()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if os.fstat(fd).st_size < 5_000_000:
                os.write(fd, data)
        finally:
            os.close(fd)
    except OSError:
        pass
