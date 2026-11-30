"""Packaging safety and bundle-relative dispatch; no real phone operations."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from backend.onboarding import harness_command

spec = importlib.util.spec_from_file_location("prepare_runtime", Path(__file__).parents[1] / "scripts/prepare_phone_runtime.py")
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class PhoneRuntimeTests(unittest.TestCase):
    def test_packaged_harness_has_no_path_dependency(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            entry = root / "PhoneRuntime/entry.py"
            entry.parent.mkdir()
            entry.touch()
            python = root / "PhoneRuntime/python/bin/python3"
            python.parent.mkdir(parents=True)
            python.touch()
            bridge = root / "PhoneBridge/onboarding.py"
            with patch("backend.onboarding.shutil.which", side_effect=AssertionError("PATH consulted")):
                self.assertEqual(harness_command(bridge, python), [str(python), "-I", "-B", str(entry), "--harness"])
                with self.assertRaises(ValueError):
                    harness_command(bridge, "/usr/bin/python3")
                entry.unlink()
                with self.assertRaises(ValueError):
                    harness_command(bridge, python)

    def test_runtime_manifest_detects_changed_and_extra_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "entry.py").write_text("public fixture")
            manifest = {"python_version": "fixture", "files": runtime.file_manifest(root)}
            (root / "RuntimeManifest.json").write_text(json.dumps(manifest))
            with patch.object(runtime, "self_test", return_value={"python": "fixture", "phone_harness": "0.3.3"}):
                runtime.verify(root)
                (root / "unexpected.py").write_text("changed")
                with self.assertRaises(ValueError):
                    runtime.verify(root)
                (root / "unexpected.py").unlink()
                (root / "entry.py").write_text("tampered")
                with self.assertRaises(ValueError):
                    runtime.verify(root)

    def test_external_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "external").symlink_to("/usr/bin/python3")
            with self.assertRaises(ValueError):
                runtime.file_manifest(root)


if __name__ == "__main__":
    unittest.main()
