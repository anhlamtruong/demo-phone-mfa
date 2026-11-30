"""Apply phone-harness 0.3.3 compatibility workarounds on this Mac.

Passing a bridged Python dict to VNImageRequestHandler raises
NSInvalidArgumentException on the tested macOS/PyObjC combination. No options
are needed, so use the native nil value instead. Run with the tool's Python.
The live Mirroring toolbar is also excluded from interstitial detection;
actual connection, passcode and permission prompts remain visible.
"""

from importlib.util import find_spec
from pathlib import Path


def main():
    spec = find_spec("phone_harness.ocr")
    if spec is None or spec.origin is None:
        raise SystemExit("Cannot locate phone_harness.ocr in this environment")
    path = Path(spec.origin)
    source = path.read_text()
    before = "NSURL.fileURLWithPath_(path), {})"
    after = "NSURL.fileURLWithPath_(path), None)"
    if before in source:
        path.write_text(source.replace(before, after, 1))
        print("Applied phone-harness Vision OCR options workaround")
    elif after in source:
        print("phone-harness Vision OCR options workaround already applied")
    else:
        print("phone-harness OCR implementation differs; leaving it unchanged")

    mirror_spec = find_spec("phone_harness.mirror")
    if mirror_spec is None or mirror_spec.origin is None:
        raise SystemExit("Cannot locate phone_harness.mirror in this environment")
    mirror_path = Path(mirror_spec.origin)
    source = mirror_path.read_text()
    before = "    walk(target)\n    return out"
    legacy_after = (
        "    walk(target)\n"
        "    # MFADemo: native live-stream toolbar buttons are not interstitials.\n"
        "    return [(role, text, node) for role, text, node in out\n"
        "            if not (role == 'AXButton' and text in {'Home Screen', 'App Switcher'})]"
    )
    after = (
        "    walk(target)\n"
        "    # MFADemo: toolbar/window chrome is not a connection interstitial.\n"
        "    return [(role, text, node) for role, text, node in out\n"
        "            if not (role == 'AXButton' and (\n"
        "                text in {'Home Screen', 'App Switcher'} or\n"
        "                _AS.AXUIElementCopyAttributeValue(node, 'AXSubrole', None)[1]\n"
        "                in {'AXCloseButton', 'AXMinimizeButton', 'AXZoomButton'}))]"
    )
    source = source.replace(legacy_after, before, 1)
    if before in source:
        mirror_path.write_text(source.replace(before, after, 1))
        print("Applied phone-harness live toolbar detection workaround")
    elif after in source:
        print("phone-harness live toolbar detection workaround already applied")
    else:
        print("phone-harness mirror implementation differs; leaving it unchanged")

    source = mirror_path.read_text()
    # Title and description may both contain the same label. Test each native
    # attribute independently instead of comparing their concatenated text.
    robust_filter = (
        "    walk(target)\n"
        "    # MFADemo: ignore only identified native window/toolbar controls.\n"
        "    def window_control(role, node):\n"
        "        if role != 'AXButton':\n"
        "            return False\n"
        "        if _AS.AXUIElementCopyAttributeValue(node, 'AXSubrole', None)[1] in {'AXCloseButton', 'AXMinimizeButton', 'AXZoomButton'}:\n"
        "            return True\n"
        "        for attr in ('AXTitle', 'AXDescription'):\n"
        "            err, label = _AS.AXUIElementCopyAttributeValue(node, attr, None)\n"
        "            if not err and isinstance(label, str) and label.strip().casefold() in {'home screen', 'app switcher'}:\n"
        "                return True\n"
        "        return False\n"
        "    return [(role, text, node) for role, text, node in out if not window_control(role, node)]"
    )
    if after in source:
        source = source.replace(after, robust_filter, 1)
    elif robust_filter not in source:
        raise SystemExit("Unsupported phone-harness native control filter")
    capture_before = "r = subprocess.run(args, capture_output=True)"
    capture_after = "r = subprocess.run(args, capture_output=True, timeout=8)"
    if capture_before in source:
        source = source.replace(capture_before, capture_after, 1)
    elif capture_after not in source:
        raise SystemExit("Unsupported phone-harness capture implementation")
    source = source.replace('["screencapture",', '["/usr/sbin/screencapture",')
    activate_before = "        app.activateWithOptions_(1 << 1)  # NSApplicationActivateIgnoringOtherApps"
    activate_after = "        app.unhide()\n        app.activateWithOptions_(3)  # ActivateAllWindows | ActivateIgnoringOtherApps"
    if activate_before in source:
        source = source.replace(activate_before, activate_after, 1)
    elif activate_after not in source:
        raise SystemExit("Unsupported phone-harness foreground activation")
    mirror_path.write_text(source)
    print("Applied bounded system screen capture")


if __name__ == "__main__":
    main()
