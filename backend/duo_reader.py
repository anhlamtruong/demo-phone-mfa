"""Duo screen reader, executed by phone-harness with its helpers in scope."""

import json
import re
import time


def service_labels(boxes, service):
    service, separator, account = service.partition(" :: ")
    account = re.sub(r'\s+#\d+$', '', account)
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


def select_code(boxes, service):
    labels = service_labels(boxes, service)
    codes = []
    for box in boxes:
        match = re.fullmatch(r"(?:passcode\s*:?\s*)?(\d{3})\s?(\d{3})", box["text"].strip(), re.I)
        if match and box.get("confidence", 1) >= 0.9:
            codes.append((box, "".join(match.groups())))
    info = {"service_labels": len(labels), "readable_codes": len(codes)}
    if not labels:
        return None, {**info, "reason": "service_not_visible"}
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


def read_fresh_code(service, read_screen, pause=time.sleep, clock=time.monotonic):
    initial, info = select_code(read_screen(), service)
    if initial is None:
        return None, info
    deadline = clock() + 36
    while clock() < deadline:
        pause(0.8)
        value, info = select_code(read_screen(), service)
        if value and value != initial:
            # Confirm the OCR read twice before returning the new cycle's code.
            pause(0.3)
            confirmed, _ = select_code(read_screen(), service)
            if confirmed == value:
                return value, {**info, "fresh_cycle": True}
    return None, {**info, "reason": "code_did_not_refresh"}


def run(service):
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
            print('DUO_STATUS:{"reason":"ambiguous_service_accounts"}', flush=True)
            print("FAIL", flush=True)
            return
        else:
            scroll("down", 0.3)
            settle()
    value, info = read_fresh_code(service, screen)
    print("DUO_STATUS:" + json.dumps(info), flush=True)
    print("CODE:" + value if value else "FAIL", flush=True)
