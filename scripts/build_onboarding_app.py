"""Build a separate onboarding app without replacing any installed/granted app.

The default build includes the separately prepared and verified phone runtime.
An explicitly selected development build can retain the host-runtime adapter.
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
from prepare_phone_runtime import verify as verify_runtime, digest


def command(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-directory", type=Path)
    parser.add_argument("--sign-identity", default="-")
    parser.add_argument("--phone-runtime", type=Path)
    parser.add_argument("--development-runtime", action="store_true",
                        help="Explicitly allow the legacy host Python/harness dependency")
    parser.add_argument("--preview", action="store_true", help="Separate unassigned UI preview; no enrollment handler or broker")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if args.phone_runtime and args.development_runtime:
        parser.error("Choose bundled or development runtime")
    runtime = None if args.development_runtime else (args.phone_runtime or root / "build/packaged-runtime/PhoneRuntime").resolve()
    if runtime is not None:
        runtime_manifest = verify_runtime(runtime)
        if runtime_manifest["files"].get("entry.py") != {"sha256": digest(root / "backend/runtime_entry.py")}:
            raise SystemExit("Rebuild the runtime: its entry point differs from this source revision")
        if (runtime_manifest.get("patch_sha256") != digest(root / "scripts/patch_phone_harness_ocr.py")
                or runtime_manifest.get("requirements_sha256") != digest(root / "packaging/phone-requirements.txt")):
            raise SystemExit("Rebuild the runtime: its dependencies or compatibility patch changed")
    if platform.system() != "Darwin":
        raise SystemExit("This build requires macOS")
    if command("git", "status", "--porcelain", cwd=root):
        raise SystemExit("Commit/review the working tree before creating a tester build")
    revision = command("git", "rev-parse", "HEAD", cwd=root)
    destination = args.output_directory or root / "build" / "onboarding" / (revision[:12] + ("-preview" if args.preview else ""))
    if destination.exists():
        raise SystemExit("Output exists; choose a new directory. Existing builds are never replaced.")
    bundle = destination / ("MFA Onboarding Preview.app" if args.preview else "MFA Onboarding.app")
    executable = bundle / "Contents/MacOS/MFADemo"
    resources = bundle / "Contents/Resources"
    executable.parent.mkdir(parents=True)
    (resources / "PhoneBridge").mkdir(parents=True)
    if runtime is not None:
        shutil.copytree(runtime, resources / "PhoneRuntime", symlinks=True)
    sources = sorted((root / "app/Sources").glob("*.swift"))
    subprocess.run(["xcrun", "swiftc", "-parse-as-library", "-module-name", "MFAOnboarding",
        "-target", platform.machine() + "-apple-macosx13.0", "-framework", "SwiftUI",
        "-framework", "AppKit", "-framework", "ApplicationServices", "-framework", "CoreGraphics",
        "-framework", "Security", "-framework", "Vision", "-framework", "ScreenCaptureKit",
        "-o", str(executable), *map(str, sources)], check=True)
    info = plistlib.loads((root / "app/Info.plist").read_bytes())
    info.update(CFBundleIdentifier="com.demo.mfa.onboarding", CFBundleName="MFA Onboarding",
        CFBundleDisplayName="MFA Onboarding", CFBundleVersion=command("git", "rev-list", "--count", "HEAD", cwd=root),
        MFARevision=revision, MFACodeSigningMode="ad-hoc" if args.sign_identity == "-" else "configured-identity")
    info["CFBundleURLTypes"][0]["CFBundleURLName"] = "com.demo.mfa.onboarding.enrollment"
    if args.preview:
        info.update(CFBundleIdentifier="com.demo.mfa.onboarding-preview", CFBundleName="MFA Onboarding Preview",
                    CFBundleDisplayName="MFA Onboarding Preview", MFASetupPreview=True)
        info.pop("MFAProvisioningBaseURL", None)
        info.pop("CFBundleURLTypes", None)
    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    phone_files = [root / "backend" / name for name in ("onboarding.py", "phone_connection.py", "phone_sources.py",
                                                       "phone_inventory.py", "duo_lister.py", "duo_reader.py", "phone_log.py", "managed_authn8.py")]
    for source in phone_files:
        shutil.copyfile(source, resources / "PhoneBridge" / source.name)
    if runtime is not None:
        verify_runtime(resources / "PhoneRuntime")
    source_hashes = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sources + phone_files + [root / "app/Info.plist", root / "backend/runtime_entry.py",
                                            root / "packaging/phone-runtime.json", root / "packaging/phone-requirements.txt"]}
    (resources / "SourceManifest.json").write_text(json.dumps({"revision": revision, "sha256": source_hashes}, indent=2) + "\n")
    subprocess.run(["codesign", "--force", "--sign", args.sign_identity, str(bundle)], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(bundle)], check=True)
    if runtime is not None:
        verify_runtime(resources / "PhoneRuntime")
    archive = destination / ("MFA-Onboarding-" + revision[:12] + ".zip")
    subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(bundle), str(archive)], check=True)
    report = {"revision": revision, "bundle": str(bundle), "archive": str(archive),
        "bundle_id": info["CFBundleIdentifier"], "url_scheme": None if args.preview else "mfademo", "preview": args.preview,
        "code_signing_mode": info["MFACodeSigningMode"], "notarized": False,
        "runtime_bundled": runtime is not None,
        "runtime_manifest_sha256": digest(resources / "PhoneRuntime/RuntimeManifest.json") if runtime is not None else None,
        "binary_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
    (destination / "BuildReport.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
