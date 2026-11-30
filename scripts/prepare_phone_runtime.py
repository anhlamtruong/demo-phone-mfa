"""Prepare a pinned, relocatable runtime without changing host installations.

Build-machine use only. The tester's Mac does not need Python, uv, or Homebrew.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def file_manifest(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            target = os.readlink(path)
            if Path(target).is_absolute() or not path.resolve().is_relative_to(root.resolve()):
                raise ValueError("Runtime contains an external symlink")
            result[str(path.relative_to(root))] = {"symlink": target}
        elif path.is_file() and path != root / "RuntimeManifest.json":
            result[str(path.relative_to(root))] = {"sha256": digest(path)}
    return result


def self_test(root):
    result = subprocess.run([str(root / "python/bin/python3"), "-I", "-B", str(root / "entry.py"), "--self-test"],
                            env={"PATH": "/usr/bin:/bin", "DO_NOT_TRACK": "1", "PHONE_HARNESS_TELEMETRY": "0"},
                            check=True, capture_output=True, text=True, timeout=30)
    data = json.loads(result.stdout)
    if data.get("runtime") != "ready" or data.get("bundled_dependencies") is not True:
        raise ValueError("Runtime self-test failed")
    return data


def verify(root):
    manifest = json.loads((root / "RuntimeManifest.json").read_text())
    if manifest.get("files") != file_manifest(root):
        raise ValueError("Runtime manifest mismatch")
    result = self_test(root)
    if result.get("python") != manifest["python_version"] or result.get("phone_harness") != "0.3.3":
        raise ValueError("Runtime versions differ")
    return manifest


def prepare(destination, *, uv):
    repo = Path(__file__).resolve().parents[1]
    pin = json.loads((repo / "packaging/phone-runtime.json").read_text())
    if platform.system() != "Darwin" or platform.machine() != pin["architecture"]:
        raise ValueError("This runtime currently targets Apple silicon macOS")
    if destination.exists():
        raise ValueError("Destination exists; use --verify or choose a new output directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mfa-runtime-", dir=destination.parent) as temporary:
        staging = Path(temporary)
        archive = staging / "python.tar.gz"
        urllib.request.urlretrieve(pin["source"], archive)
        if digest(archive) != pin["sha256"]:
            raise ValueError("Pinned Python archive checksum mismatch")
        root = staging / "PhoneRuntime"
        root.mkdir()
        with tarfile.open(archive) as bundle:
            bundle.extractall(root, filter="data")
        python = root / "python/bin/python3"
        if not python.is_file():
            raise ValueError("Python archive layout changed")
        lock = repo / "packaging/phone-requirements.txt"
        subprocess.run([uv, "--no-config", "pip", "install", "--python", str(python),
                        "--target", str(root / "site-packages"), "--only-binary", ":all:",
                        "--require-hashes", "--no-compile-bytecode", "--link-mode", "copy",
                        "--default-index", "https://pypi.org/simple", "-r", str(lock)], check=True)
        # Wheel console scripts carry absolute build-time shebangs. The app
        # uses entry.py + this interpreter and does not ship those wrappers.
        shutil.rmtree(root / "site-packages/bin", ignore_errors=True)
        shutil.copyfile(repo / "backend/runtime_entry.py", root / "entry.py")
        # Workarounds are applied only to our private runtime, never the global
        # phone-harness install. Their reviewed source is recorded below.
        patch = repo / "scripts/patch_phone_harness_ocr.py"
        loader = "import sys,runpy;sys.path.insert(0,sys.argv[1]);runpy.run_path(sys.argv[2],run_name='__main__')"
        subprocess.run([str(python), "-I", "-B", "-c", loader, str(root / "site-packages"), str(patch)], check=True)
        manifest = {"python_version": pin["python_version"], "architecture": pin["architecture"],
                    "python_source": pin["source"], "python_archive_sha256": pin["sha256"],
                    "requirements_sha256": digest(lock), "patch_sha256": digest(patch),
                    "self_test": self_test(root), "files": file_manifest(root)}
        (root / "RuntimeManifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        verify(root)
        shutil.move(str(root), destination)
    # Relocation is part of preparation, not merely an intended property.
    verify(destination)
    return {"runtime": str(destination), "python": pin["python_version"], "self_test": "passed",
            "manifest_sha256": digest(destination / "RuntimeManifest.json")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--uv", default=shutil.which("uv"))
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.verify:
        verify(args.verify.resolve())
        print("Runtime checksums, dependencies and relocation self-test passed")
    elif args.output and args.uv:
        print(json.dumps(prepare(args.output.resolve(), uv=args.uv), indent=2))
    else:
        parser.error("Choose --verify PATH or --output PATH (uv required only on build machine)")


if __name__ == "__main__":
    main()
