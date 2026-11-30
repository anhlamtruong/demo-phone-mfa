"""Read-only connection observation injected into phone-harness.

No screen capture, OCR, focus change, launch, reconnect, input or raw detail
leaves this probe. Native interstitial text is reduced to fixed reason codes.
"""


CONNECTION_STATES = {"ready", "blocked", "no-window", "not-running", "unavailable"}


def observe_connection(api):
    try:
        state = api["connection_state"]()
    except Exception:
        # Backend exceptions may contain private interstitial text.
        return "unavailable"
    if not isinstance(state, str) or state not in CONNECTION_STATES:
        return "unavailable"
    if state != "blocked":
        return state
    try:
        detail = api.get("connection_detail", lambda: "")()
    except Exception:
        return "blocked"
    if not isinstance(detail, str):
        return "blocked"
    detail = detail.casefold()
    if "iphone in use" in detail or "lock your iphone" in detail:
        return "iphone-in-use"
    if "connecting" in detail:
        return "connecting"
    if any(text in detail for text in ("touch id", "enter your password", "unlock your mac", "mac login")):
        return "authentication-required"
    return "blocked"
