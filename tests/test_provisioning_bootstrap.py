import json
import unittest
from urllib.error import HTTPError

from cloud.provisioning.inspect_bootstrap import BootstrapInspectionError, account_id_from_response, inspect


class Response:
    status = 200
    def __init__(self, value): self.raw = json.dumps(value).encode()
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self, limit): return self.raw[:limit]


class Opener:
    def __init__(self, response): self.response = response; self.request = None
    def open(self, request, timeout):
        self.request = request
        if isinstance(self.response, Exception): raise self.response
        return self.response


class BootstrapInspectionTest(unittest.TestCase):
    def test_supported_envelopes_and_only_id_leaves_the_tool(self):
        row = {"id": "public-record-id", "name": "private-name", "seed": "private-seed", "code": "000123"}
        for value in ([row], {"accounts": [row]}, {"success": True, "data": [row]}, {"data": {"accounts": [row]}}):
            opener = Opener(Response(value))
            result = inspect("ak_public_fixture_only", opener)
            self.assertEqual(result["bootstrap_account_id"], "public-record-id")
            self.assertNotIn("private", json.dumps(result))
            self.assertNotIn("000123", json.dumps(result))
            self.assertFalse(result["token_scope_verified"])
            self.assertFalse(result["otp_read"])
            self.assertEqual(opener.request.full_url, "https://api.authn8.com/api/v1/accounts")
            self.assertEqual(opener.request.get_method(), "GET")

    def test_empty_broad_conflicting_and_negative_responses_are_rejected(self):
        for value in ([], [{"id": "one"}, {"id": "two"}], {"success": False, "data": [{"id": "one"}]},
                      [{"id": "one", "accountId": "two"}], [{"id": "../other"}], [{"id": 42}], {"unexpected": "private"}):
            with self.assertRaises(BootstrapInspectionError): account_id_from_response(value)

    def test_auth_errors_do_not_echo_token_url_or_body(self):
        opener = Opener(HTTPError("https://private.invalid", 403, "private token", {}, None))
        with self.assertRaisesRegex(BootstrapInspectionError, "^check_api_entitlement_token_and_group_scope$"):
            inspect("ak_public_fixture_only", opener)

    def test_bad_token_is_not_transmitted(self):
        opener = Opener(Response([]))
        for token in ("", "ak_contains space", "pat_contains\nnewline", "cmp_unsupported", "ak_nonascii_\u00e9"):
            with self.assertRaises(BootstrapInspectionError): inspect(token, opener)
        self.assertIsNone(opener.request)


if __name__ == "__main__":
    unittest.main()
