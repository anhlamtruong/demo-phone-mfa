"""Metadata-only Duo inventory. Never emit OCR frames, codes or setup material."""

import re


def safe_label(value):
    if not isinstance(value, str):
        raise ValueError("invalid_account_metadata")
    value = value.strip()
    if (not value or len(value) > 200 or any(ord(c) < 32 for c in value)
            or re.search(r"\b\d{6,8}\b|otpauth(?:-migration)?://|\b(?:secret|passcode)\b", value, re.I)):
        raise ValueError("invalid_account_metadata")
    return value


def duo_accounts(cards):
    if not isinstance(cards, list) or len(cards) > 500:
        raise ValueError("invalid_account_metadata")
    seen = {}
    accounts = []
    for index, card in enumerate(cards):
        label = safe_label(card.get("label"))
        account = safe_label(card.get("account"))
        third_party = re.search(r"(?:\s*[-–—]\s*)?Third-Party$", label, re.I)
        issuer = label[:third_party.start()].strip() if third_party else label
        unidentified = not issuer
        if unidentified:
            issuer = "Unknown issuer"
        kind = "third_party_otp" if third_party and not unidentified else "unknown"
        service = {"github": "github", "facebook": "facebook", "google": "google"}.get(issuer.casefold(), "unsupported")
        base = label + " :: " + account
        seen[base] = seen.get(base, 0) + 1
        ordinal = seen[base]
        selector = base if ordinal == 1 else base + " #" + str(ordinal)
        accounts.append({"id": "duo-" + str(index + 1), "source": "duo", "issuer": issuer,
                         "account": account, "selector": selector, "occurrence": ordinal,
                         "kind": kind, "service": service})
    return accounts


def inventory_duo(api, open_source, scan_cards):
    def report(status, reason, accounts=None):
        return {"source": "duo", "phone_state": "ready" if api["connection_state"]() == "ready" else "unavailable",
                "status": status, "reason": reason, "accounts": accounts or []}
    if api["connection_state"]() != "ready":
        return report("unavailable", "phone_not_ready")
    try:
        api["activate"]()
        state, _ = open_source()
        if state == "locked":
            return report("locked", "tester_unlock_required")
        if state != "detected":
            return report("needs_tester", "source_not_verified")
        accounts = duo_accounts(scan_cards())
        if api["connection_state"]() != "ready":
            return report("unavailable", "phone_not_ready")
        return report("ready", "complete_inventory", accounts)
    except Exception:
        # The scanner can raise with private screen contents. Only fixed codes
        # and complete, validated account metadata cross the bridge.
        if api["connection_state"]() != "ready":
            return report("unavailable", "phone_not_ready")
        return report("needs_tester", "inventory_incomplete")
