"""Bundle-relative entry point; never searches user Python packages or PATH."""

import json
import os
from pathlib import Path
import runpy
import sys


def main():
    root = Path(__file__).resolve().parent
    packages = root / "site-packages"
    sys.path.insert(0, str(packages))
    os.environ.update(PHONE_HARNESS_PLATFORM="ios", PHONE_HARNESS_BACKGROUND="0",
                      DO_NOT_TRACK="1", PHONE_HARNESS_TELEMETRY="0")
    # A local-device run must not inherit a cloud session from the developer's
    # shell. The app never drives a cloud phone or uses a global harness config.
    os.environ.pop("PHONE_HARNESS_SESSION", None)
    if sys.argv[1:] == ["--self-test"]:
        # Imports only: no screenshots, phone/window access, network or input.
        import AppKit
        import ApplicationServices
        import Quartz
        import Vision
        from importlib.metadata import version
        from phone_harness import run, ios, ocr
        required = [AppKit, ApplicationServices, Quartz, Vision, run, ios, ocr]
        if any(not Path(module.__file__).resolve().is_relative_to(packages) for module in required):
            raise RuntimeError("External runtime dependency")
        bridge = root.parent / "PhoneBridge"
        bridge_checked = bridge.is_dir()
        if bridge_checked:
            sys.path.insert(0, str(bridge))
            import onboarding
            import phone_inventory
            import duo_lister
            if any(not Path(module.__file__).resolve().is_relative_to(bridge) for module in (onboarding, phone_inventory, duo_lister)):
                raise RuntimeError("External bridge dependency")
            probe = {"source": "duo", "phone_state": "ready", "status": "ready", "reason": "complete_inventory", "accounts": []}
            if onboarding.parse_inventory("PHONE_INVENTORY:" + json.dumps(probe))["accounts"] != []:
                raise RuntimeError("Invalid bridge response")
        print(json.dumps({"runtime": "ready", "python": sys.version.split()[0],
                          "phone_harness": version("phone-harness"), "bundled_dependencies": True,
                          "bridge_imports_checked": bridge_checked}))
        return 0
    if sys.argv[1:] == ["--harness"]:
        from phone_harness.run import main as harness_main
        sys.argv = ["phone-harness"]
        return harness_main()
    if sys.argv[1:] == ["--managed-authn8"]:
        script = root.parent / "PhoneBridge" / "managed_authn8.py"
        sys.path.insert(0, str(script.parent))
        runpy.run_path(str(script), run_name="__main__")
        return 0
    if len(sys.argv) >= 2 and sys.argv[1] in {"--check-phone", "--discover-sources", "--inventory-duo", "--read-source-code"}:
        script = root.parent / "PhoneBridge" / "onboarding.py"
        sys.path.insert(0, str(script.parent))
        sys.argv = [str(script), *sys.argv[1:]]
        runpy.run_path(str(script), run_name="__main__")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
