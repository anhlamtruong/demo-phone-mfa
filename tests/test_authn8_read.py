import io
import json
import unittest
from urllib.error import HTTPError

from backend.authn8_read import API_BASE, MAX_BODY, AuthN8ReadClient, AuthN8ReadError, NoRedirect


RECORD = "00000000-0000-4000-8000-000000000001"
OTHER = "00000000-0000-4000-8000-000000000002"
GROUP = "00000000-0000-4000-8000-000000000003"
NAME = "Facebook :: fixture@example.invalid"


class Reply(io.BytesIO):
    status = 200

    def __init__(self, value, url):
        super().__init__(value if isinstance(value, bytes) else json.dumps(value).encode())
        self.url = url

    def geturl(self):
        return self.url


class API:
    def __init__(self):
        self.info = {"businessName": "Fixture Team", "tokenName": "Private fixture token name",
                     "scopedGroups": [{"id": GROUP, "name": "Fixture group"}],
                     "expiresAt": None, "accountCount": 1}
        self.records = {"accounts": [{"id": RECORD, "name": NAME, "issuerDomain": "facebook.com"}]}
        self.calls = []
        self.reply_hook = lambda path, value: value

    def open(self, request, timeout):
        path = request.full_url.removeprefix(API_BASE + "/")
        assert path in {"me", "accounts"}
        assert timeout == 10 and request.get_method() == "GET"
        self.calls.append(request)
        value = self.info if path == "me" else self.records
        return Reply(self.reply_hook(path, value), request.full_url)


class AuthN8ReadTests(unittest.TestCase):
    def setUp(self):
        self.api = API()
        self.client = AuthN8ReadClient("ak_publicfixturetoken", "Fixture Team",
            expected_group_ids=[GROUP], opener=self.api, clock=lambda: 1000)

    def observe(self, record_id=RECORD, name=NAME, domain="facebook.com"):
        return self.client.observe_record(record_id, expected_name=name, expected_domain=domain)

    def rejects(self, code, operation):
        with self.assertRaises(AuthN8ReadError) as caught:
            operation()
        self.assertEqual(str(caught.exception), code)
        self.assertNotIn("fixturetoken", str(caught.exception))

    def test_exact_record_is_metadata_evidence_without_ownership_or_acceptance(self):
        value = self.observe()
        self.assertEqual(value.account.id, RECORD)
        self.assertEqual(value.observed_at, 1000)
        self.assertEqual([r.full_url.rsplit("/", 1)[1] for r in self.api.calls], ["me", "accounts", "me"])
        self.assertFalse(hasattr(value, "verified"))
        self.assertFalse(hasattr(value, "owner_matched"))
        self.assertFalse(hasattr(value, "code"))
        for item in [self.client, value, value.account, value.context]:
            self.assertNotIn("fixture", repr(item).lower())
            self.assertNotIn(NAME, repr(item))

    def test_no_name_search_or_partial_match_substitution(self):
        self.assertIsNone(self.observe(OTHER))
        self.rejects("record_mismatch", lambda: self.observe(name="Facebook"))
        self.rejects("record_mismatch", lambda: self.observe(domain="evil.example"))
        self.rejects("invalid_record_id", lambda: self.observe("../otp/another"))

    def test_duplicate_names_are_disambiguated_by_id_but_duplicate_ids_rejected(self):
        self.api.records["accounts"].append({"id": OTHER, "name": NAME, "issuerDomain": "facebook.com"})
        self.assertEqual(self.observe(OTHER).account.id, OTHER)
        self.api.records["accounts"][1]["id"] = RECORD
        self.rejects("duplicate_record_id", self.observe)

    def test_context_and_scope_are_checked_before_record_lookup(self):
        self.api.info["businessName"] = "Another Team"
        self.rejects("wrong_business", self.observe)
        self.assertEqual(len(self.api.calls), 1)
        self.api.info["businessName"] = "Fixture Team"
        self.api.info["scopedGroups"] = []
        self.rejects("wrong_scope", self.observe)
        self.api.info["scopedGroups"] = [{"id": GROUP}, {"id": GROUP}]
        self.rejects("invalid_response", self.observe)

    def test_context_change_during_observation_does_not_return_a_record(self):
        def mutate(path, value):
            if path == "me" and len(self.api.calls) == 3:
                return {**value, "tokenName": "Changed token"}
            return value
        self.api.reply_hook = mutate
        self.rejects("context_changed", self.observe)

    def test_expired_or_ambiguous_expiry_is_rejected(self):
        for expiry in ["1970-01-01T00:00:01Z", "2099-01-01T00:00:00", "not-a-date"]:
            self.api.info["expiresAt"] = expiry
            self.rejects("expired_token", self.observe)

    def test_requests_are_uncached_and_never_generate_an_otp(self):
        self.observe()
        self.api.records = {"accounts": []}
        self.assertIsNone(self.observe())
        self.assertEqual(len(self.api.calls), 6)
        for request in self.api.calls:
            self.assertEqual(request.get_header("Cache-control"), "no-store")
            self.assertNotIn("otp", request.full_url)
            self.assertNotIn("publicfixturetoken", request.full_url)
            self.assertIsNone(request.data)

    def test_redirect_responses_and_private_upstream_errors_cannot_escape(self):
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "https://evil.example"))
        original = self.api.open
        def redirect(request, timeout):
            reply = original(request, timeout)
            reply.url = "https://evil.example"
            return reply
        self.api.open = redirect
        self.rejects("invalid_response", self.observe)
        for status, expected in [(401, "unauthorized"), (403, "unauthorized"), (429, "rate_limited"), (500, "request_failed")]:
            def denied(request, timeout):
                raise HTTPError(request.full_url, status, "PRIVATE fixturetoken upstream", {}, None)
            self.api.open = denied
            self.rejects(expected, self.observe)

    def test_malformed_and_oversize_responses_are_rejected(self):
        self.api.reply_hook = lambda path, value: b"X" * (MAX_BODY + 1)
        self.rejects("response_too_large", self.observe)
        self.api.reply_hook = lambda path, value: []
        self.rejects("invalid_response", self.observe)
        self.api.reply_hook = lambda path, value: b"not-json"
        self.rejects("request_failed", self.observe)


if __name__ == "__main__":
    unittest.main()
