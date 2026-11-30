"""Read-only connection observation injected into phone-harness.

No screen capture, OCR, focus change, launch, reconnect, input or raw detail
leaves this probe. The existing backend's structural state is the evidence.
"""


CONNECTION_STATES = {"ready", "blocked", "no-window", "not-running", "unavailable"}


def observe_connection(api):
    try:
        state = api["connection_state"]()
    except Exception:
        # Backend exceptions may contain private interstitial text.
        return "unavailable"
    return state if isinstance(state, str) and state in CONNECTION_STATES else "unavailable"
