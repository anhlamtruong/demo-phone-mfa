"""Package a verified release as a portable drag-to-Applications disk image."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, required=True)
    parser.add_argument("--build-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.build_report.read_text())
    binary = args.app / "Contents/MacOS/MFADemo"
    if sha256(binary) != report["binary_sha256"]:
        raise SystemExit("App does not match the verified build report")
    if args.output.exists():
        raise SystemExit("Output already exists; refusing to replace it")
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(args.app)], check=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mfa-dmg-") as temporary:
        root = Path(temporary)
        content = root / "contents"
        content.mkdir()
        subprocess.run(["ditto", str(args.app), str(content / "MFA Onboarding.app")], check=True)
        (content / "Applications").symlink_to("/Applications", target_is_directory=True)
        subprocess.run(["hdiutil", "create", "-quiet", "-format", "UDZO", "-volname", "MFA Onboarding",
                        "-srcfolder", str(content), str(args.output.resolve())], check=True)
        subprocess.run(["hdiutil", "verify", "-quiet", str(args.output.resolve())], check=True)
        mounted = root / "mounted"
        mounted.mkdir()
        subprocess.run(["hdiutil", "attach", "-quiet", "-readonly", "-nobrowse", "-mountpoint", str(mounted),
                        str(args.output.resolve())], check=True)
        try:
            packaged = mounted / "MFA Onboarding.app"
            subprocess.run(["codesign", "--verify", "--deep", "--strict", str(packaged)], check=True)
            if sha256(packaged / "Contents/MacOS/MFADemo") != report["binary_sha256"]:
                raise SystemExit("Mounted app differs from the verified release")
            if not (mounted / "Applications").is_symlink():
                raise SystemExit("Applications shortcut is missing")
        finally:
            subprocess.run(["hdiutil", "detach", "-quiet", str(mounted)], check=True)
    result = {"revision": report["revision"], "dmg": str(args.output.resolve()),
              "dmg_sha256": sha256(args.output), "binary_sha256": report["binary_sha256"],
              "code_signing_mode": report["code_signing_mode"], "notarized": report["notarized"]}
    args.output.with_suffix(".json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
