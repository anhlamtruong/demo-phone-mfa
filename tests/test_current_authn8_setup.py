import tempfile
import unittest
from pathlib import Path

from scripts.setup_current_authn8 import read_authn8_env


class CurrentAuthN8SetupTest(unittest.TestCase):
    def test_only_required_values_are_loaded_without_expansion(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.env"
            path.write_text('AUTHN8_USERNAME="one@example.invalid"\nAUTHN8_PASSWORD=literal$(not-executed)\n'
                            'AUTHN8_API_KEY=ak_fixture\nAUTHN8_MCP_KEY=pat_unused\nAWS_SECRET_ACCESS_KEY=unused\n')
            values = read_authn8_env(path)
            self.assertEqual(values["AUTHN8_PASSWORD"], "literal$(not-executed)")
            self.assertEqual(set(values), {"AUTHN8_USERNAME", "AUTHN8_PASSWORD", "AUTHN8_API_KEY"})

    def test_missing_credentials_rejected_without_echo(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.env"
            path.write_text("AUTHN8_USERNAME=one@example.invalid\n")
            with self.assertRaisesRegex(ValueError, "^incomplete_credentials_file$"):
                read_authn8_env(path)
