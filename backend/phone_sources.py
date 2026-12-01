"""Visible iPhone authenticator discovery, injected into phone-harness.

No account names, passcodes, QR payloads or raw screen text leave this module.
A named launch must be confirmed on the branded app screen. App Library is
the fallback and the only source of explicit absence evidence; a launch/search
result alone cannot prove installation or absence.
"""

import re
import time


SOURCES = (
    {"id": "duo", "name": "Duo Mobile", "query": "Duo Mobile",
     "aliases": ("Duo Mobile",)},
    {"id": "microsoft", "name": "Microsoft Authenticator", "query": "Microsoft Authenticator",
     "aliases": ("Microsoft Authenticator", "Authenticator"), "absence_query": "Authenticator"},
    {"id": "google", "name": "Google Authenticator", "query": "Google Authenticator",
     "aliases": ("Google Authenticator", "Authenticator"), "absence_query": "Authenticator"},
)


def normalized(text):
    return " ".join(text.casefold().split())


def in_band(box, window, low, high):
    y = (box["y"] - window["y"]) / window["h"]
    return low < y < high and box.get("confidence", 0) >= 0.8


def library_header(boxes, window):
    header = next((b for b in boxes if in_band(b, window, 0.10, 0.35)
                   and normalized(b["text"]) in {"app library", "q app library", "thư viện ứng dụng", "q thư viện ứng dụng"}), None)
    if header:
        return header
    # On the tested iPhone layout Vision misses the translucent search title,
    # while both first-row category captions are clear. This paired geometry
    # identifies the library, and anchors its search bar. The subsequent query
    # + Cancel checks still have to prove that tapping opened library search.
    left = next((b for b in boxes if in_band(b, window, 0.32, 0.50)
                 and normalized(b["text"]) == "suggestions" and b["x"] < window["x"] + 0.45 * window["w"]), None)
    right = next((b for b in boxes if in_band(b, window, 0.32, 0.50)
                  and normalized(b["text"]) == "recently added" and b["x"] > window["x"] + 0.55 * window["w"]), None)
    if left and right and abs(left["y"] - right["y"]) < window["h"] * 0.03 and 1.6 < window["h"] / window["w"] < 2.8:
        return {"x": window["x"] + window["w"] / 2,
                "y": (left["y"] + right["y"]) / 2 - window["h"] * 0.22}
    return None


def search_evidence(boxes, window, spec):
    """Classify a search only after navigating to the verified App Library."""
    queries = [b for b in boxes if in_band(b, window, 0.10, 0.24) and
               normalized(b["text"]) in {normalized(spec["query"]), "q " + normalized(spec["query"])}]
    query = min(queries, key=lambda b: b["y"]) if queries else None
    cancel = query and any(in_band(b, window, 0.10, 0.30) and
                          abs(b["y"] - query["y"]) < window["h"] * 0.03 and
                          normalized(b["text"]) in {"cancel", "hủy"} for b in boxes)
    if not query or not cancel:
        return "uncertain", None
    results_top = max(0.22, (query["y"] + query.get("h", 20) / 2 + 16 - window["y"]) / window["h"])
    aliases = {normalized(a) for a in spec["aliases"]}
    results = [b for b in boxes if in_band(b, window, results_top, 0.90)
               and normalized(b["text"]) in aliases]
    # Explicit OS empty state only; a blank, truncated or low-confidence frame
    # does not prove absence. A result and an empty-state together conflict.
    empty = any(in_band(b, window, results_top, 0.90) and normalized(b["text"]) in {
        "no results", "no results found", "không có kết quả"} for b in boxes)
    if empty and results:
        return "uncertain", None
    if len(results) == 1:
        return "candidate", results[0]
    if empty and not results:
        return "not_installed", None
    return "uncertain", None


def spotlight_app_icon(boxes, window, spec):
    """Identify the app tile, excluding the identically named Settings result."""
    aliases = {normalized(alias) for alias in spec["aliases"]}
    actions = [b for b in boxes if in_band(b, window, 0.06, 0.22)
               and any(re.fullmatch(re.escape(alias) + r"\s*[-–—]\s*open", normalized(b["text"]))
                       for alias in aliases)]
    settings = [b for b in boxes if in_band(b, window, 0.25, 0.45)
                and normalized(b["text"]) == "settings"]
    if len(actions) != 1 or len(settings) != 1:
        return None
    captions = [b for b in boxes if in_band(b, window, 0.20, 0.34)
                and normalized(b["text"]) in aliases
                and b["x"] < window["x"] + window["w"] * 0.40
                and b["y"] < settings[0]["y"] - window["h"] * 0.015]
    if len(captions) != 1:
        return None
    # Spotlight's app tile has its caption below the icon. The later
    # Settings row has a caption beside its icon and must never be selected.
    caption = captions[0]
    return {"x": caption["x"], "y": caption["y"] - window["w"] * 0.105}


def native_spotlight():
    """Use Mirroring's observed native View > Spotlight command."""
    try:
        from AppKit import NSRunningApplication
        import ApplicationServices as ax

        def attr(node, key):
            error, value = ax.AXUIElementCopyAttributeValue(node, key, None)
            return value if not error else None

        apps = NSRunningApplication.runningApplicationsWithBundleIdentifier_("com.apple.ScreenContinuity")
        if len(apps) != 1:
            return False
        app = ax.AXUIElementCreateApplication(apps[0].processIdentifier())
        bar = attr(app, "AXMenuBar")
        menus = [node for node in attr(bar, "AXChildren") or [] if attr(node, "AXTitle") == "View"]
        if len(menus) != 1 or ax.AXUIElementPerformAction(menus[0], "AXPress"):
            return False
        queue, matches = list(attr(menus[0], "AXChildren") or []), []
        while queue:
            node = queue.pop(0)
            if attr(node, "AXRole") == "AXMenuItem" and attr(node, "AXTitle") == "Spotlight":
                matches.append(node)
            queue.extend(attr(node, "AXChildren") or [])
        return len(matches) == 1 and ax.AXUIElementPerformAction(matches[0], "AXPress") == 0
    except Exception:
        return False


def app_identity(boxes, window, source_id):
    top = {normalized(b["text"]) for b in boxes if in_band(b, window, 0.10, 0.40)}
    if source_id == "duo":
        headers = [b for b in boxes if in_band(b, window, 0.10, 0.55)
                   and re.fullmatch(r"accounts\s*\(\d+\)", normalized(b["text"]))]
        if "duo mobile" in top and len(headers) == 1:
            return True
        # The observed Duo layout renders its logo as an image, not OCR text,
        # and puts Accounts below the hero at ~42% of the window. Require the
        # complete layout signature, not an Accounts heading alone.
        if len(headers) != 1 or headers[0]["x"] >= window["x"] + window["w"] * 0.5:
            return False
        header = headers[0]
        add = any(in_band(b, window, 0.10, 0.55) and normalized(b["text"]) == "add"
                  and b["x"] > window["x"] + window["w"] * 0.65
                  and abs(b["y"] - header["y"]) < window["h"] * 0.03 for b in boxes)
        search = any(in_band(b, window, 0.85, 0.98) and normalized(b["text"]) == "search" for b in boxes)
        third_party = [b for b in boxes if in_band(b, window, 0.25, 0.91)
                       and b["y"] > header["y"] + 20
                       and re.search(r"\bthird-(?:party|darty)$", normalized(b["text"]))]
        # An expanded first account can occupy almost the whole list. The
        # Accounts/Add/Search signature still identifies Duo with one row.
        return add and search and len(third_party) >= 1
    if source_id == "google":
        return "google authenticator" in top or ("google" in top and "authenticator" in top)
    if source_id == "microsoft":
        return "microsoft authenticator" in top or ("microsoft" in top and "authenticator" in top)
    return False


def locked_view(boxes, window):
    labels = {normalized(b["text"]) for b in boxes if in_band(b, window, 0.10, 0.90)}
    return bool(labels & {"unlock", "unlock authenticator", "app lock", "face id", "touch id",
                          "mở khóa", "enter passcode"})


def duo_list_candidate(boxes, window):
    """Only a scroll candidate; the full header still must prove identity."""
    search = any(in_band(b, window, 0.85, 0.98) and normalized(b["text"]) == "search" for b in boxes)
    rows = sorted(b["y"] for b in boxes if 0.10 < (b["y"] - window["y"]) / window["h"] < 0.90
                  and b.get("confidence", 0) >= 0.45
                  and re.search(r"\bthird-(?:party|darty)$", normalized(b["text"])))
    distinct = []
    for y in rows:
        if not distinct or y - distinct[-1] > 30:
            distinct.append(y)
    return (search and len(distinct) >= 2) or len(distinct) >= 3


class PhoneSourceDiscovery:
    def __init__(self, api):
        self.api = api
        self.last_step = "start"

    def call(self, name, *args, **kwargs):
        if name not in {"connection_state", "connection_detail"}:
            self.last_step = name
        trace = self.api.get("phone_trace", lambda *a, **kw: None)
        started = time.monotonic()
        try:
            result = self.api[name](*args, **kwargs)
            trace(name, duration_ms=int((time.monotonic() - started) * 1000))
            return result
        except Exception:
            trace(name, failed=True, duration_ms=int((time.monotonic() - started) * 1000))
            raise

    def ready(self):
        return self.call("connection_state") == "ready" and bool(self.call("find_window"))

    def diagnostic(self):
        state = self.call("connection_state")
        kind = state if state in {"ready", "not-running", "no-window"} else "blocked-other"
        if state == "blocked":
            try:
                detail = self.api.get("connection_detail", lambda: "")()
                detail = detail.casefold() if isinstance(detail, str) else ""
                if "iphone in use" in detail or "lock your iphone" in detail: kind = "iphone-in-use"
                elif "connecting" in detail: kind = "connecting"
                elif "touch id" in detail or "enter your password" in detail: kind = "authentication-required"
                elif "home screen" in detail or "app switcher" in detail: kind = "toolbar-controls"
            except Exception:
                pass
        return {"last_step": self.last_step, "connection_kind": kind}

    def view(self):
        # Capture can raise or reposition Mirroring. Read its final geometry
        # after the capture so tap coordinates use the same window position.
        boxes = self.call("screen")
        window = self.call("find_window")
        if not window or window.get("h", 0) <= 0:
            raise RuntimeError("phone_unavailable")
        return boxes, window

    def settle(self):
        self.call("wait_stable", timeout=2, interval=0.25)

    def confirm_duo_view(self, boxes, window):
        # Duo keeps its list position across launches. A lower page is only
        # enough to justify scrolling, never enough to claim app identity.
        for step in range(9):
            if app_identity(boxes, window, "duo"):
                return boxes, window
            if step == 8 or not duo_list_candidate(boxes, window) or not self.ready():
                return None
            self.call("scroll", "up", 0.5)
            self.settle()
            boxes, window = self.view()
        return None

    def open_library_search(self):
        self.call("home")
        self.settle()
        for _ in range(9):
            boxes, window = self.view()
            header = library_header(boxes, window)
            if header:
                # Raising Mirroring can consume the first pointer event or
                # move the window. Re-read geometry before a bounded retry.
                for _ in range(3):
                    self.call("tap", header["x"], header["y"])
                    self.settle()
                    boxes, window = self.view()
                    if any(in_band(b, window, 0.10, 0.30) and normalized(b["text"]) in {"cancel", "hủy"} for b in boxes):
                        return True
                    header = library_header(boxes, window)
                    if header is None:
                        return True
                return False
            # Home-screen widgets can consume a centre-screen horizontal
            # gesture. Use the lower icon area to move between home pages.
            self.call("swipe", "left", 0.8,
                      at=(window["x"] + window["w"] * 0.5, window["y"] + window["h"] * 0.82))
            self.settle()
        return False

    def open_spotlight_app(self, spec):
        if not callable(self.api.get("press")) or not callable(self.api.get("activate")):
            return None
        self.call("activate")
        opened = self.api.get("native_spotlight", native_spotlight)()
        self.api.get("phone_trace", lambda *a, **kw: None)("native_spotlight", failed=not opened)
        if not opened:
            return None
        self.settle()
        self.call("press", "cmd+a")
        self.call("type_text", spec["query"], keystrokes=True)
        self.settle()
        boxes, window = self.view()
        icon = spotlight_app_icon(boxes, window, spec)
        if icon is None:
            return None
        self.call("tap", icon["x"], icon["y"])
        self.settle()
        boxes, window = self.view()
        if spec["id"] == "duo":
            # The launch animation can look stable before Duo renders its
            # Accounts header. Give that screen a bounded chance to finish;
            # leaving immediately would discard a successful launch.
            for attempt in range(3):
                verified = self.confirm_duo_view(boxes, window)
                if verified:
                    return verified
                if attempt == 2 or not self.ready():
                    return None
                self.settle()
                boxes, window = self.view()
        return (boxes, window) if app_identity(boxes, window, spec["id"]) else None

    def one(self, spec):
        # Keep an already open, verified Duo account list in place. Its full
        # layout signature also distinguishes it from a search result. This is
        # the recovery path after a tester opens Duo on the physical phone.
        if spec["id"] == "duo":
            try:
                boxes, window = self.view()
                verified = self.confirm_duo_view(boxes, window)
                if not verified and any(re.fullmatch(r"accounts\s*\(\d+\)", normalized(b["text"])) for b in boxes):
                    # A transition frame may contain the header before Vision
                    # reliably reads the expanded first account. Do not leave
                    # an already open Duo list because of that one OCR frame.
                    self.settle()
                    boxes, window = self.view()
                    verified = self.confirm_duo_view(boxes, window)
                if verified:
                    boxes, window = verified
                    return ("locked", "tester_unlock_required") if locked_view(boxes, window) else ("detected", "app_identity_verified")
            except Exception:
                pass
        # Try the named installed app first. A successful launch call is not
        # evidence: the visible branded account screen must still match. Keep
        # App Library's explicit empty-state test for proving an app is absent.
        # Spotlight can rank Settings above the application. Only select its
        # separately identified app icon, then require the actual Duo screen.
        if spec["id"] == "duo" and self.ready():
            try:
                verified = self.open_spotlight_app(spec)
                if verified:
                    boxes, window = verified
                    return ("locked", "tester_unlock_required") if locked_view(boxes, window) else ("detected", "app_identity_verified")
            except Exception:
                pass
        if spec["id"] != "duo" and callable(self.api.get("open_app")):
            try:
                self.call("open_app", spec["name"])
                self.settle()
                boxes, window = self.view()
                if spec["id"] == "duo":
                    verified = self.confirm_duo_view(boxes, window)
                    if verified:
                        boxes, window = verified
                if app_identity(boxes, window, spec["id"]):
                    return ("locked", "tester_unlock_required") if locked_view(boxes, window) else ("detected", "app_identity_verified")
            except Exception:
                pass
            if not self.ready():
                return "unavailable", "phone_not_ready"
        if not self.ready():
            return "unavailable", "phone_not_ready"
        if not self.open_library_search():
            return "needs_tester", "app_library_not_verified"
        # Focus came from the verified library search bar, not a guessed point.
        self.call("type_text", spec["query"], keystrokes=True)
        self.settle()
        boxes, window = self.view()
        state, candidate = search_evidence(boxes, window, spec)
        if state == "not_installed" and spec.get("absence_query"):
            # Both iOS apps can be labelled simply Authenticator. An exact
            # publisher-name search with no results does not prove absence.
            if not self.open_library_search():
                return "needs_tester", "app_library_not_verified"
            spec = {**spec, "query": spec["absence_query"]}
            self.call("type_text", spec["query"], keystrokes=True)
            self.settle()
            boxes, window = self.view()
            state, candidate = search_evidence(boxes, window, spec)
        if state == "not_installed":
            # Confirm the same explicit empty state in another stable frame.
            self.settle()
            boxes, window = self.view()
            repeated, _ = search_evidence(boxes, window, spec)
            return ("not_installed", "app_library_no_results") if repeated == state else ("needs_tester", "search_changed")
        if state != "candidate":
            return "needs_tester", "search_result_uncertain"
        self.call("tap", candidate["x"], candidate["y"])
        self.settle()
        boxes, window = self.view()
        if spec["id"] == "duo":
            verified = self.confirm_duo_view(boxes, window)
            if verified:
                boxes, window = verified
        if locked_view(boxes, window):
            return "locked", "tester_unlock_required"
        if app_identity(boxes, window, spec["id"]):
            return "detected", "app_identity_verified"
        return "needs_tester", "app_identity_not_verified"

    def discover(self, skipped=()):
        skipped = set(skipped)
        if not skipped.issubset({s["id"] for s in SOURCES}):
            raise ValueError("invalid_source_selection")
        if not self.ready():
            return {"phone_state": "unavailable", "sources": [
                {"id": s["id"], "status": "skipped" if s["id"] in skipped else "unavailable",
                 "reason": "tester_skipped" if s["id"] in skipped else "phone_not_ready"} for s in SOURCES]}
        # Preserve the existing connection/hold. Never launch, reconnect, or
        # silently switch to a cloud phone during discovery.
        self.call("activate")
        results = []
        for spec in SOURCES:
            if spec["id"] in skipped:
                results.append({"id": spec["id"], "status": "skipped", "reason": "tester_skipped"})
                continue
            if not self.ready():
                results.append({"id": spec["id"], "status": "unavailable", "reason": "phone_not_ready"})
                continue
            try:
                state, reason = self.one(spec)
            except Exception:
                # Exceptions can include raw screen text. Emit only our fixed
                # reason vocabulary, not the exception or subprocess stderr.
                if not self.ready():
                    state, reason = "unavailable", "phone_not_ready"
                else:
                    state, reason = "needs_tester", "phone_observation_failed"
            results.append({"id": spec["id"], "status": state, "reason": reason})
        return {"phone_state": "ready" if self.ready() else "unavailable",
                "sources": results, "diagnostic": self.diagnostic()}
