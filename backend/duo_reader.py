"""Duo screen reader, executed by phone-harness with its helpers in scope."""

import json
import hashlib
import re
import time


def card_account_digest(account):
    return hashlib.sha256(account.strip().casefold().encode()).hexdigest()


def target_cards(records, service, account, binding=None):
    """Match the requested account, or an explicit tester-selected alias."""
    def issuer(card):
        value = re.sub(r"(?:\s*[-–—]\s*)?Third-Party$", "", card["label"], flags=re.I).strip().casefold()
        return "aws" if value in {"aws", "amazon web services", "amazonwebservices"} else value
    if binding:
        # A top-row selection is scoped to this login by the bridge. A changed
        # list order or account label invalidates it; never silently rebind.
        return [records[0]] if records and issuer(records[0]) == service and card_account_digest(records[0]["account"]) == binding else []
    return [card for card in records if issuer(card) == service and card["account"].strip().casefold() == account.strip().casefold()]


def run_target(service, account, binding=None):
    """Read one requested card without requiring a complete Duo inventory."""
    rewind_accounts()
    previous = None
    for _ in range(40):
        boxes, window, records = read_view()
        matches = target_cards(records, service, account, binding)
        globals().get("phone_trace", lambda *a, **kw: None)("source_match", cards=len(records), account_matches=len(matches))
        if len(matches) > 1:
            raise ValueError("source_account_ambiguous")
        if matches:
            target = matches[0]
            break
        if binding:
            raise ValueError("source_selection_changed")
        signature = [(row["label"], row["account"], round(row["y"] / 5)) for row in records]
        if signature == previous:
            raise ValueError("source_account_not_found")
        previous = signature
        scroll("down", 0.3)
        settle()
    else:
        raise ValueError("source_account_not_found")
    selector = target["label"] + " :: " + target["account"]
    label_y = target["y"] + window["y"]
    value, _ = select_code(boxes, selector, label_y)
    if value is None:
        labels = service_labels(boxes, selector)
        labels = [label for label in labels if abs(label["y"] - label_y) < 8]
        if len(labels) != 1:
            raise ValueError("source_selection_changed")
        tap(window["x"] + window["w"] * 0.88, label_y + labels[0].get("h", 12) * 0.8)
        settle()
        boxes, window, records = read_view()
        matches = target_cards(records, service, account, binding)
        if len(matches) != 1:
            raise ValueError("source_selection_changed")
        label_y = matches[0]["y"] + window["y"]

    def bound_screen():
        boxes, window, records = read_view()
        matches = target_cards(records, service, account, binding)
        if len(matches) != 1 or abs(matches[0]["y"] + window["y"] - label_y) >= 8:
            return []
        return boxes

    value, info = read_fresh_code(selector, bound_screen, label_y=label_y)
    print("DUO_STATUS:" + json.dumps(info), flush=True)
    print("CODE:" + value if value else "FAIL", flush=True)


def split_occurrence(service):
    base, separator, suffix = service.rpartition(" #")
    if separator and " :: " in base and suffix.isdigit() and int(suffix) >= 2:
        return base, int(suffix)
    return service, 1


def service_labels(boxes, service):
    service, separator, account = service.partition(" :: ")
    labels = [b for b in boxes if service.casefold() in b["text"].casefold()]
    if separator:
        labels = [label for label in labels if any(
            8 < box["y"] - label["y"] < 35 and
            box["text"].strip().casefold() == account.strip().casefold()
            for box in boxes)]
    issuer_labels = [b for b in labels if "third" in b["text"].casefold()]
    if issuer_labels:
        return issuer_labels
    headers = [b for b in boxes if b["text"].casefold().startswith("accounts")]
    if headers:
        labels = [b for b in labels if b["y"] > headers[0]["y"]]
    return labels


def select_code(boxes, service, label_y=None):
    service, occurrence = split_occurrence(service)
    if occurrence > 1 and label_y is None:
        return None, {"reason": "occurrence_not_resolved"}
    labels = service_labels(boxes, service)
    if label_y is not None:
        labels = [label for label in labels if abs(label["y"] - label_y) < 8]
    codes = []
    for box in boxes:
        match = re.fullmatch(r"(?:passcode\s*:?\s*)?(\d{3})\s?(\d{3})", box["text"].strip(), re.I)
        if match and box.get("confidence", 1) >= 0.9:
            codes.append((box, "".join(match.groups())))
    info = {"service_labels": len(labels), "readable_codes": len(codes)}
    if not labels:
        return None, {**info, "reason": "service_not_visible"}
    if len(labels) != 1:
        return None, {**info, "reason": "ambiguous_service_accounts"}
    # A code above the issuer belongs to the preceding account card.
    candidates = []
    other_cards = [box for box in boxes if re.search(r"Third[\s-]?Party", box["text"], re.I)]
    for label in labels:
        end = min((box["y"] for box in other_cards if box["y"] > label["y"] + 8),
                  default=label["y"] + 180)
        for code, value in codes:
            if label["y"] < code["y"] < min(end, label["y"] + 180):
                candidates.append((code["y"] - label["y"], value, code, label))
    if not candidates:
        return None, {**info, "reason": "no_code_below_service"}
    candidates.sort(key=lambda item: item[0])
    distance, value, code, label = candidates[0]
    return value, {**info, "reason": "matched", "vertical_distance": round(distance, 1),
                   "confidence": code.get("confidence", 1)}


def read_fresh_code(service, read_screen, pause=time.sleep, clock=time.monotonic, label_y=None):
    initial, info = select_code(read_screen(), service, label_y)
    if initial is None:
        return None, info
    deadline = clock() + 36
    while clock() < deadline:
        pause(0.8)
        value, info = select_code(read_screen(), service, label_y)
        if value and value != initial:
            # Confirm the OCR read twice before returning the new cycle's code.
            pause(0.3)
            confirmed, _ = select_code(read_screen(), service, label_y)
            if confirmed == value:
                return value, {**info, "fresh_cycle": True}
    return None, {**info, "reason": "code_did_not_refresh"}


def occurrence_card(cards, service):
    """Resolve a suffix against the complete, position-verified source scan."""
    base, occurrence = split_occurrence(service)
    matches = [card for card in sorted(cards, key=lambda card: card["position"])
               if (card["label"] + " :: " + card["account"]).casefold() == base.casefold()]
    if len(matches) < occurrence:
        raise RuntimeError("Requested Duo card occurrence is absent from the verified scan")
    return matches[occurrence - 1]


def locate_card(target):
    """Find the scanned physical position again, measuring every page move."""
    rewind_accounts()
    offset, previous = 0.0, None
    for _ in range(40):
        boxes, window, records = read_view()
        anchors = content_boxes(boxes, window)
        if previous is not None:
            distance = scroll_distance(previous, anchors)
            if distance is None:
                raise RuntimeError("Could not align Duo pages while locating a duplicate card")
            offset += distance
        matches = [record for record in records
                   if record["label"].casefold() == target["label"].casefold()
                   and record["account"].casefold() == target["account"].casefold()
                   and abs(record["y"] + offset - target["position"]) < 10]
        if len(matches) == 1:
            return window, matches[0]["y"] + window["y"]
        previous = anchors
        scroll("down", 0.3)
        settle()
    raise RuntimeError("Could not locate the requested physical Duo card")


def run_occurrence(service):
    # A #N suffix is not an account-name decoration. Resolve it in a complete
    # scan, then bind OCR reads to that physical card's verified screen row.
    target = occurrence_card(scan_cards(), service)
    window, label_y = locate_card(target)
    value, info = select_code(screen(), service, label_y)
    if value is None:
        labels = service_labels(screen(), split_occurrence(service)[0])
        matches = [label for label in labels if abs(label["y"] - label_y) < 8]
        if len(matches) != 1:
            raise RuntimeError("Requested Duo card moved before it could be opened")
        tap(window["x"] + window["w"] * 0.88,
            label_y + matches[0].get("h", 12) * 0.8)
        settle()
        # Expanding a card can scroll it into view or collapse another card.
        # Rebuild its physical position from the new layout; the old screen
        # row and even the old content offset are no longer authoritative.
        target = occurrence_card(scan_cards(), service)
        window, label_y = locate_card(target)
    value, info = read_fresh_code(service, screen, label_y=label_y)
    print("DUO_STATUS:" + json.dumps(info), flush=True)
    print("CODE:" + value if value else "FAIL", flush=True)


def run(service):
    if split_occurrence(service)[1] > 1:
        run_occurrence(service)
        return
    ensure_device()
    open_accounts()
    rewind_accounts()
    for attempt in range(40):
        boxes = screen()
        value, info = select_code(boxes, service)
        if value:
            break
        labels = service_labels(boxes, service)
        if len(labels) == 1:
            # Duo expands the card from the right-side chevron. Its title and
            # the status-bar "back to Facebook" link are not that control.
            window = find_window()
            tap(window["x"] + window["w"] * 0.88,
                labels[0]["y"] + labels[0].get("h", 12) * 0.8)
            settle()
        elif len(labels) > 1:
            if " :: " in service:
                run_occurrence(service)
                return
            print('DUO_STATUS:{"reason":"ambiguous_service_accounts"}', flush=True)
            print("FAIL", flush=True)
            return
        else:
            scroll("down", 0.3)
            settle()
    value, info = read_fresh_code(service, screen)
    print("DUO_STATUS:" + json.dumps(info), flush=True)
    print("CODE:" + value if value else "FAIL", flush=True)
