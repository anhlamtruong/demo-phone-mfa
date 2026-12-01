import copy
import hashlib
import io
import json
import unittest
from unittest.mock import Mock, patch

from cloud.provisioning import handler


RUN1 = "00000000-0000-4000-8000-000000000001"
RUN2 = "00000000-0000-4000-8000-000000000002"
TESTER1 = "00000000-0000-4000-8000-000000001001"
TOKEN1 = "A" * 43
TOKEN2 = "B" * 43


def record_object(run=RUN1, token=TOKEN1):
    second = run != RUN1
    return {"version": 1, "run_id": run, "tester_id": "00000000-0000-4000-8000-000000001002" if second else TESTER1,
            "enrollment_token_sha256": hashlib.sha256(token.encode()).hexdigest(),
            "issued_at": 1000, "expires_at": 2000, "expected_team": "Public Fixture Team",
            "authn8": {"email": "second-tester@example.invalid" if second else "tester@example.invalid",
                       "password": "other-public-fixture-password" if second else "public-fixture-password",
                       "api_token": "ak_second_public_fixture" if second else "ak_public_fixture",
                       "otp_account_id": "second-fixture-id" if second else "fixture-id"}}


def event(path="/v1/authn8/login-configuration", run=RUN1, token=TOKEN1):
    return {"version": "2.0", "type": "REQUEST", "requestContext": {"http": {"method": "POST"},
            "authorizer": {"lambda": {"run_id": run, "tester_id": TESTER1 if run == RUN1 else "00000000-0000-4000-8000-000000001002"}}}, "rawPath": path,
            "headers": {"Authorization": "Bearer " + token, "X-Onboarding-Run": run}, "body": json.dumps({"run_id": run})}


class RecordStore:
    def __init__(self):
        self.records = {RUN1: handler.TesterRecord.decode(json.dumps(record_object())),
                        RUN2: handler.TesterRecord.decode(json.dumps(record_object(RUN2, TOKEN2)))}
        self.calls = []

    def load(self, run):
        self.calls.append(run)
        if run not in self.records:
            raise handler.ProvisioningError(401, "invalid_session")
        return self.records[run]


class ProvisioningBrokerTests(unittest.TestCase):
    def setUp(self):
        self.store = RecordStore()
        self.api = Mock()
        self.api.code.return_value = "000123"
        self.broker = handler.Broker(self.store, self.api, clock=lambda: 1500)

    def test_configuration_requires_assigned_ticket_and_never_returns_api_token(self):
        value = self.broker.handle(event())
        self.assertEqual(value["authn8"]["email"], "tester@example.invalid")
        self.assertNotIn("ak_public_fixture", json.dumps(value))
        self.assertNotIn(TOKEN1, json.dumps(value))
        self.assertEqual(value["tester_id"], TESTER1)
        self.api.code.assert_not_called()

    def test_assigned_record_group_is_validated_and_returned_without_its_api_token(self):
        value = record_object()
        group = {"id": RUN2, "name": "Private tester group"}
        value["authn8"].update(read_api_token="ak_public_read_fixture", record_group=group)
        self.store.records[RUN1] = handler.TesterRecord.decode(json.dumps(value))
        result = self.broker.handle(event())
        self.assertEqual(result["record_group"], group)
        self.assertNotIn("ak_public_read_fixture", json.dumps(result))
        self.assertNotIn("record_group", self.broker.handle(event(path="/v1/authn8/otp")))
        for invalid in ({"id": "not-a-uuid", "name": "Test"}, {"id": RUN2, "name": " Test"},
                        {"id": RUN2, "name": "Test", "url": "https://untrusted.invalid"}, {"id": RUN2}):
            value["authn8"]["record_group"] = invalid
            with self.assertRaises(handler.ProvisioningError): handler.TesterRecord.decode(json.dumps(value))
        value["authn8"].update(record_group=group, read_api_token="")
        with self.assertRaises(handler.ProvisioningError): handler.TesterRecord.decode(json.dumps(value))

    def test_one_tester_ticket_cannot_retrieve_the_other_testers_login(self):
        with self.assertRaises(handler.ProvisioningError) as error:
            self.broker.handle(event(run=RUN2, token=TOKEN1))
        self.assertEqual(error.exception.status, 401)
        self.api.code.assert_not_called()

    def test_each_valid_tester_receives_only_its_assigned_identity_and_otp_target(self):
        value = self.broker.handle(event(run=RUN2, token=TOKEN2))
        self.assertEqual(value["authn8"]["email"], "second-tester@example.invalid")
        self.assertNotEqual(value["tester_id"], TESTER1)
        self.broker.handle(event("/v1/authn8/otp", run=RUN2, token=TOKEN2))
        self.assertEqual(self.api.code.call_args.args[0].otp_account_id, "second-fixture-id")

    def test_missing_or_malformed_auth_is_rejected_before_aws_secret_read(self):
        for headers in [{}, {"Authorization": "Bearer short"},
                        {"Authorization": "Bearer " + TOKEN1, "authorization": "Bearer " + TOKEN2}]:
            value = event()
            value["headers"] = headers
            with self.assertRaises(handler.ProvisioningError):
                self.broker.handle(value)
        self.assertEqual(self.store.calls, [])

    def test_secret_path_injection_is_rejected_before_read(self):
        for run in ["../other", "a/b", "", "Default", RUN1 + "?secret=other"]:
            with self.assertRaises(handler.ProvisioningError):
                self.broker.handle(event(run=run))
        self.assertEqual(self.store.calls, [])

    def test_expired_and_not_yet_valid_tickets_are_rejected(self):
        for now in [999, 2000, 3000]:
            with self.assertRaises(handler.ProvisioningError) as error:
                handler.Broker(self.store, self.api, clock=lambda: now).handle(event())
            self.assertEqual(error.exception.code, "invalid_session")

    def test_record_run_mismatch_is_not_accepted(self):
        self.store.records[RUN2] = self.store.records[RUN1]
        with self.assertRaises(handler.ProvisioningError):
            self.broker.handle(event(run=RUN2))

    def test_otp_target_is_fixed_in_the_assigned_server_secret(self):
        value = self.broker.handle(event("/v1/authn8/otp"))
        self.assertEqual(value["code"], "000123")
        self.assertEqual(self.api.code.call_args.args[0].otp_account_id, "fixture-id")
        supplied = event("/v1/authn8/otp")
        supplied["body"] = json.dumps({"run_id": RUN1, "otp_account_id": "someone-else"})
        with self.assertRaises(handler.ProvisioningError):
            self.broker.handle(supplied)
        self.assertEqual(self.api.code.call_count, 1)

    def test_binary_and_oversized_body_are_rejected(self):
        for key, value in [("isBase64Encoded", True), ("body", "x" * 2049)]:
            request = event()
            request[key] = value
            with self.assertRaises(handler.ProvisioningError):
                self.broker.handle(request)

    def test_no_secret_values_in_record_representation_or_service_errors(self):
        self.assertNotIn("public-fixture-password", repr(self.store.records[RUN1]))
        with patch.object(handler, "runtime_broker", side_effect=RuntimeError("ak_private_and_password")):
            value = handler.lambda_handler(event(), None)
        self.assertEqual(value["statusCode"], 503)
        self.assertNotIn("ak_private", value["body"])
        self.assertEqual(value["headers"]["Cache-Control"], "no-store")

    def test_provider_exception_does_not_expose_secret_arn_or_password(self):
        self.api.code.side_effect = handler.ProvisioningError(503, "authn8_unavailable")
        with patch.object(handler, "runtime_broker", return_value=self.broker):
            value = handler.lambda_handler(event("/v1/authn8/otp"), None)
        self.assertEqual(json.loads(value["body"]), {"error": "authn8_unavailable"})

    def test_broken_record_schema_and_long_lived_invitation_are_rejected(self):
        for change in [lambda r: r.update(expires_at=1000+86401),
                       lambda r: r.update(issued_at=True),
                       lambda r: r.update(enrollment_token_sha256="not-a-hash"),
                       lambda r: r["authn8"].update(otp_account_id="../other"),
                       lambda r: r["authn8"].update(api_token="ak_bad\nheader"),
                       lambda r: r.update(expected_team=" ")]:
            value = record_object()
            change(value)
            with self.assertRaises(handler.ProvisioningError):
                handler.TesterRecord.decode(json.dumps(value))

    def test_secrets_manager_read_is_current_exact_name_and_does_not_enumerate(self):
        client = Mock()
        client.get_secret_value.return_value = {"SecretString": json.dumps(record_object())}
        store = handler.SecretValueStore(client, "mfa-demo/testers")
        self.assertEqual(store.load(RUN1).run_id, RUN1)
        client.get_secret_value.assert_called_once_with(SecretId="mfa-demo/testers/" + RUN1, VersionStage="AWSCURRENT")
        client.list_secrets.assert_not_called()

    def test_authorizer_returns_only_identity_context_and_rejects_other_run(self):
        with patch.object(handler, "runtime_broker", return_value=self.broker):
            authorized = handler.authorizer_handler(event(), None)
            denied = handler.authorizer_handler(event(run=RUN2, token=TOKEN1), None)
        self.assertEqual(authorized, {"isAuthorized": True, "context": {"run_id": RUN1, "tester_id": TESTER1}})
        self.assertEqual(denied, {"isAuthorized": False})
        self.assertNotIn("password", json.dumps(authorized))

    def test_authorizer_rejects_missing_identity_source_and_unconfigured_routes(self):
        values = [event(), event(path="/v1/authn8/not-configured"), event()]
        del values[0]["headers"]["X-Onboarding-Run"]
        values[2]["requestContext"]["http"]["method"] = "GET"
        with patch.object(handler, "runtime_broker", return_value=self.broker):
            for value in values:
                self.assertEqual(handler.authorizer_handler(value, None), {"isAuthorized": False})

    def test_lambda_integration_requires_matching_gateway_context_and_body_header(self):
        for change in [lambda e: e["requestContext"].pop("authorizer"),
                       lambda e: e["requestContext"]["authorizer"]["lambda"].update(tester_id="different"),
                       lambda e: e.update(body=json.dumps({"run_id": RUN2}))]:
            value = event()
            change(value)
            with patch.object(handler, "runtime_broker", return_value=self.broker):
                result = handler.lambda_handler(value, None)
            self.assertIn(result["statusCode"], {401, 403})
            self.assertNotIn("public-fixture-password", result["body"])

    def test_successful_integration_rechecks_current_secret_without_double_lookup(self):
        with patch.object(handler, "runtime_broker", return_value=self.broker):
            result = handler.lambda_handler(event(), None)
        self.assertEqual(result["statusCode"], 200)
        self.assertEqual(self.store.calls, [RUN1])


class AuthN8APITransportTests(unittest.TestCase):
    def opener(self, body):
        response = Mock()
        response.status = 200
        response.read.return_value = body
        response.geturl.return_value = "https://api.authn8.com/api/v1/otp/fixture-id"
        opener = Mock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        return opener

    def test_otp_uses_documented_https_id_route_and_auth_header_without_cookies(self):
        opener = self.opener(b'{"code":"000123","accountId":"fixture-id"}')
        record = handler.TesterRecord.decode(json.dumps(record_object()))
        self.assertEqual(handler.AuthN8ReadAPI(opener).code(record), "000123")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.authn8.com/api/v1/otp/fixture-id")
        self.assertEqual(request.get_header("Authorization"), "Bearer ak_public_fixture")
        self.assertIsNone(request.get_header("Cookie"))
        self.assertIsNone(handler.NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere.invalid"))

    def test_negative_or_ambiguous_or_non_string_codes_are_not_accepted(self):
        record = handler.TesterRecord.decode(json.dumps(record_object()))
        for body in [b'{"success":false,"code":"123456"}', b'{"code":123456}',
                     b'{"code":"123456","accountId":"other"}', b'{"message":"code 123456"}',
                     b'{"code":"123456","data":{"code":"000123"}}', b'x'*16385]:
            with self.assertRaises(handler.ProvisioningError):
                handler.AuthN8ReadAPI(self.opener(body)).code(record)


if __name__ == "__main__":
    unittest.main()
