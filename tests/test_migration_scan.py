"""A failed phone scan must not be displayed as a successful migration scan."""

import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

from backend import migrate


class MigrationScanTest(unittest.TestCase):
    def test_failed_harness_result_is_not_accepted_as_an_account_list(self):
        result = CompletedProcess([], 1, stdout='ACCOUNTS:["Synthetic service"]\n', stderr='disconnected')
        with patch.object(migrate, "run_phone_script", return_value=result):
            self.assertEqual(migrate.list_duo_accounts(), [])

    def test_scan_failure_exits_nonzero_for_native_app(self):
        with patch("sys.argv", ["migrate.py", "--list-only"]), \
                patch.object(migrate, "list_duo_accounts", return_value=[]), \
                self.assertRaises(SystemExit) as result:
            migrate.main()
        self.assertEqual(result.exception.code, 1)

    def test_malformed_account_payload_is_rejected(self):
        for payload in ['{"unexpected":"object"}', '[123]']:
            result = CompletedProcess([], 0, stdout='ACCOUNTS:' + payload + '\n', stderr='')
            with self.subTest(payload=payload), patch.object(migrate, "run_phone_script", return_value=result):
                self.assertEqual(migrate.list_duo_accounts(), [])
