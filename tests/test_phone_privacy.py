"""Verify that real phone calls cannot inherit an enabled telemetry setting."""

import os
import subprocess
import unittest
from unittest.mock import patch

from backend import demo, migrate


class PhonePrivacyTest(unittest.TestCase):
    def check_process_environment(self, function, target):
        result = subprocess.CompletedProcess(["phone-harness"], 0, "", "")
        with patch.dict(os.environ, {"DO_NOT_TRACK": "0", "PHONE_HARNESS_TELEMETRY": "1"}), \
                patch(target, return_value=result) as run:
            function()
            self.assertEqual(run.call_count, 1)
            environment = run.call_args.kwargs["env"]
            self.assertEqual(environment["DO_NOT_TRACK"], "1")
            self.assertEqual(environment["PHONE_HARNESS_TELEMETRY"], "0")
            self.assertEqual(environment["PHONE_HARNESS_PLATFORM"], "ios")
            self.assertEqual(os.environ["DO_NOT_TRACK"], "0")
            self.assertEqual(os.environ["PHONE_HARNESS_TELEMETRY"], "1")

    def test_login_reader_keeps_otp_output_out_of_cli_telemetry(self):
        self.check_process_environment(
            lambda: demo.get_code_from_duo("Example"), "backend.demo.subprocess.run")

    def test_migration_caller_keeps_scan_and_reader_output_local(self):
        self.check_process_environment(
            lambda: migrate.run_phone_script("# public synthetic task"),
            "backend.migrate.subprocess.run")
