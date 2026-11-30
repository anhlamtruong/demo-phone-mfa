"""Read account cards from Duo, preserving separate accounts for one issuer."""

import json
import re
from collections import Counter
from statistics import median


def account_count(boxes):
    for box in boxes:
        match = re.fullmatch(r"Accounts\s*\((\d+)\)", box["text"].strip(), re.I)
        if match:
            return int(match.group(1))
    return None


def content_boxes(boxes, window):
    # Exclude status/navigation chrome and the floating Search bar. OCR can
    # otherwise join "Search" to a partially obscured account at the bottom.
    top = window["y"] + window["h"] * 0.18
    bottom = window["y"] + window["h"] * 0.91
    for box in boxes:
        if account_count([box]) is not None:
            top = max(top, box["y"] + 20)
    return [box for box in boxes if top < box["y"] < bottom
            and box["text"].strip() and "search" not in box["text"].casefold()
            and not re.search(r"(?:passcode|\d+\s*s\s+until|\b\d{3}\s?\d{3}\b)", box["text"], re.I)]


def list_accounts(boxes, window):
    """Return issuer/subtitle pairs, not every OCR string on the screen."""
    lines = []
    for box in sorted(content_boxes(boxes, window), key=lambda b: b["y"]):
        if lines and abs(box["y"] - lines[-1]["y"]) < 8:
            if box.get("w", 0) > lines[-1].get("w", 0):
                lines[-1] = box
        else:
            lines.append(box)
    groups = []
    for box in lines:
        if not groups or box["y"] - groups[-1][-1]["y"] > 30:
            groups.append([])
        groups[-1].append(box)
    records = []
    for group in groups:
        if len(group) < 2:
            continue
        title, subtitle = group[:2]
        if not 8 < subtitle["y"] - title["y"] < 30:
            continue
        # A right-hand chevron and a left-hand brand logo can form a vertical
        # OCR pair inside an expanded card. Real issuer/account lines overlap
        # horizontally in the card's text column (OCR x is the box centre).
        left = max(box["x"] - box.get("w", 0) / 2 for box in (title, subtitle))
        right = min(box["x"] + box.get("w", 0) / 2 for box in (title, subtitle))
        if right <= left:
            continue
        if account_count([title]) is not None or title["text"].strip().casefold() in {
                "duo mobile", "accounts", "settings", "back", "add", "copy"}:
            continue
        # Native Duo organizations also have issuer/subtitle cards, without
        # the "Third-Party" suffix used by imported authenticators.
        label = title["text"].strip()
        label = re.sub(r"Third-Darty$", "Third-Party", label, flags=re.I)
        records.append({"label": label, "account": subtitle["text"].strip(),
                        "y": title["y"] - window["y"],
                        "confidence": min(title.get("confidence", 1), subtitle.get("confidence", 1))})
    return records


def scroll_distance(before, after):
    """Measure motion using unique text anchors shared by consecutive frames."""
    ca = Counter(b["text"] for b in before)
    cb = Counter(b["text"] for b in after)
    distances = [a["y"] - b["y"] for a in before for b in after
                 if len(a["text"]) > 4 and a["text"] == b["text"]
                 and ca[a["text"]] == cb[b["text"]] == 1
                 and -2 < a["y"] - b["y"] < 600]
    if not distances:
        return None
    distance = median(distances)
    agreeing = [d for d in distances if abs(d - distance) < 6]
    if len(agreeing) < min(2, len(distances)):
        return None
    return median(agreeing)


def remember_cards(cards, visible, offset):
    # Position in the measured scroll content preserves two visually
    # identical cards; deduplication by issuer or username loses accounts.
    for record in visible:
        position = record["y"] + offset
        old = next((card for card in cards if abs(card["position"] - position) < 10), None)
        if old is None:
            cards.append({**record, "position": position})
        elif record["confidence"] > old["confidence"]:
            old.update(record)


def settle():
    wait_stable(timeout=1.5, interval=0.25)


def read_view():
    boxes = screen()
    window = find_window()
    cards = list_accounts(boxes, window)
    globals().get("phone_trace", lambda *a, **kw: None)("inventory_frame", cards=len(cards), expected=account_count(boxes) or 0)
    return boxes, window, cards


def is_accounts_view(boxes, records):
    return account_count(boxes) is not None or (len(records) >= 2 and
            any("third-party" in row["label"].casefold() for row in records))


def open_accounts():
    boxes, window, records = read_view()
    if is_accounts_view(boxes, records):
        return
    home()
    settle()
    boxes, window, _ = read_view()
    search = [b for b in boxes if b["text"].strip().casefold() in {"search", "q search"}
              and b["y"] > window["y"] + window["h"] / 2]
    if search:
        target = max(search, key=lambda b: b["y"])
        tap(target["x"], target["y"])
    else:
        press("cmd+3")
    settle()
    for attempt in range(3):
        boxes, _, _ = read_view()
        icons = [b for b in boxes if b["text"].strip().casefold() == "duo mobile"]
        if icons:
            # Spotlight/Home Screen labels sit below their app icon.
            tap(icons[0]["x"], icons[0]["y"] - 35)
            settle()
            boxes, _, records = read_view()
            if is_accounts_view(boxes, records):
                return
            raise RuntimeError("Duo app selection did not open the Accounts screen")
        if attempt == 0:
            type_text("duo", keystrokes=True)
        settle()
    raise RuntimeError("Could not verify the Duo Accounts screen; refusing to scan search results")


def rewind_accounts():
    # Begin at the top even if a prior session left Duo near the bottom.
    previous = None
    for _ in range(25):
        boxes, window, records = read_view()
        signature = [(r["label"], r["account"], round(r["y"] / 5)) for r in records]
        if signature == previous:
            break
        previous = signature
        scroll("up", 0.5)
        settle()
    else:
        raise RuntimeError("Could not reach the top of the Duo account list")


def scan_cards(*, prepared=False, emit_status=True):
    if not prepared:
        ensure_device()
        open_accounts()
    else:
        boxes, _, records = read_view()
        if not is_accounts_view(boxes, records):
            raise RuntimeError("Duo Accounts screen is not verified")
    rewind_accounts()

    boxes, window, _ = read_view()
    expected = account_count(boxes)
    if expected is None:
        raise RuntimeError("Duo account count is not visible at the top of the list")
    if expected == 0:
        if emit_status:
            print("SCAN_STATUS:" + json.dumps({"expected": 0, "found": 0}), flush=True)
        return []
    cards, offset, previous, stationary = [], 0.0, None, 0
    for _ in range(40):
        boxes, window, records = read_view()
        anchors = content_boxes(boxes, window)
        if previous is not None:
            distance = scroll_distance(previous, anchors)
            if distance is None:
                raise RuntimeError("Could not align consecutive Duo pages; scan is incomplete")
            offset += distance
            stationary = stationary + 1 if abs(distance) < 2 else 0
        remember_cards(cards, records, offset)
        if stationary >= 2:
            break
        previous = anchors
        scroll("down", 0.3)
        settle()
    else:
        raise RuntimeError("Duo scan exceeded its scroll limit")
    if emit_status:
        print("SCAN_STATUS:" + json.dumps({"expected": expected, "found": len(cards)}), flush=True)
    if len(cards) != expected:
        raise RuntimeError("Duo scan coverage does not match its Accounts count")
    cards.sort(key=lambda card: card["position"])
    return cards


def account_selectors(cards):
    seen: dict[str, int] = {}
    selectors = []
    for card in cards:
        base = card["label"] + " :: " + card["account"]
        seen[base] = seen.get(base, 0) + 1
        selectors.append(base if seen[base] == 1 else f"{base} #{seen[base]}")
    return selectors


def run():
    print("ACCOUNTS:" + json.dumps(account_selectors(scan_cards())), flush=True)
