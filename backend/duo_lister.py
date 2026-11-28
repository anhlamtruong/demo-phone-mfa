"""List all TOTP accounts visible in Duo Mobile, executed by phone-harness."""

import json
import re


def list_accounts(boxes):
    """Return a list of account names visible on the Duo Mobile screen."""
    accounts = []
    skip = {"accounts", "duo mobile", "settings", "back"}
    for box in boxes:
        text = box["text"].strip()
        if not text or text.casefold() in skip:
            continue
        if re.fullmatch(r"[\d\s:]+", text):
            continue
        if re.fullmatch(r"(?:passcode\s*:?\s*)?\d{3}\s?\d{3}", text, re.I):
            continue
        if len(text) < 3 or len(text) > 80:
            continue
        if box.get("confidence", 1) < 0.7:
            continue
        accounts.append(text)
    return accounts


def run():
    ensure_device()
    open_app("Duo Mobile")
    wait_stable()

    all_accounts = []
    seen = set()
    max_scrolls = 8

    for _ in range(max_scrolls):
        boxes = screen()
        for name in list_accounts(boxes):
            if name not in seen:
                seen.add(name)
                all_accounts.append(name)
        scroll("down", 0.3)
        wait_stable()

    print("ACCOUNTS:" + json.dumps(all_accounts), flush=True)
