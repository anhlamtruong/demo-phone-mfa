"""Build a separate onboarding app without replacing any installed/granted app.

This development build uses the current Mac's existing MFADemo Python runtime
and phone-harness installation. It is not the final self-contained installer.
"""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import sys


def command(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-directory", type=Path)
    parser.add_argument("--sign-identity", default="-")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if platform.system() != "Darwin":
        raise SystemExit("This build requires macOS")
    if command("git", "status", "--porcelain", cwd=root):
        raise SystemExit("Commit/review the working tree before creating a tester build")
    revision = command("git", "rev-parse", "HEAD", cwd=root)
    destination = args.output_directory or root / "build" / "onboarding" / revision[:12]
    if destination.exists():
        raise SystemExit("Output exists; choose a new directory. Existing builds are never replaced.")
    bundle = destination / "MFA Onboarding.app"
    executable = bundle / "Contents/MacOS/MFADemo"
    resources = bundle / "Contents/Resources"
    executable.parent.mkdir(parents=True)
    (resources / "PhoneBridge").mkdir(parents=True)
    sources = sorted((root / "app/Sources").glob("*.swift"))
    subprocess.run(["xcrun", "swiftc", "-parse-as-library", "-module-name", "MFAOnboarding",
        "-target", platform.machine() + "-apple-macosx13.0", "-framework", "SwiftUI",
        "-framework", "AppKit", "-framework", "ApplicationServices", "-framework", "CoreGraphics",
        "-framework", "Security", "-o", str(executable), *map(str, sources)], check=True)
    info = plistlib.loads((root / "app/Info.plist").read_bytes())
    info.update(CFBundleIdentifier="com.demo.mfa.onboarding", CFBundleName="MFA Onboarding",
        CFBundleDisplayName="MFA Onboarding", CFBundleVersion=command("git", "rev-list", "--count", "HEAD", cwd=root),
        MFARevision=revision, MFACodeSigningMode="ad-hoc" if args.sign_identity == "-" else "configured-identity")
    info["CFBundleURLTypes"][0]["CFBundleURLName"] = "com.demo.mfa.onboarding.enrollment"
    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    phone_files = [root / "backend" / name for name in ("onboarding.py", "phone_connection.py", "phone_sources.py")]
    for source in phone_files:
        shutil.copyfile(source, resources / "PhoneBridge" / source.name)
    source_hashes = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sources + phone_files + [root / "app/Info.plist"]}
    (resources / "SourceManifest.json").write_text(json.dumps({"revision": revision, "sha256": source_hashes}, indent=2) + "\n")
    subprocess.run(["codesign", "--force", "--sign", args.sign_identity, str(bundle)], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(bundle)], check=True)
    archive = destination / ("MFA-Onboarding-" + revision[:12] + ".zip")
    subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(bundle), str(archive)], check=True)
    report = {"revision": revision, "bundle": str(bundle), "archive": str(archive),
        "bundle_id": info["CFBundleIdentifier"], "url_scheme": "mfademo",
        "code_signing_mode": info["MFACodeSigningMode"], "notarized": False,
        "runtime_bundled": False, "binary_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
    (destination / "BuildReport.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
