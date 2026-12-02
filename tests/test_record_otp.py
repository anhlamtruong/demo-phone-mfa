import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cloud.provisioning import handler
from tests.test_provisioning_broker import RUN1, RUN2, TOKEN1, RecordStore, event, record_object

NAME = "GitHub · MFA transfer 1234abcd"
RECORD = "00000000-0000-4000-8000-000000001234"


class RecordOTPTests(unittest.TestCase):
    def test_aws_uses_the_same_assigned_group_record_boundary(self):
        api = Mock(); api.imported_code.return_value = {"record_id": RECORD, "code": "123456"}
        broker = handler.Broker(RecordStore(), api, clock=lambda: 1500)
        request = self.request(); request["body"] = json.dumps({"run_id": RUN1, "name": "AWS · MFA transfer 1234abcd"})
        result = broker.handle(request, require_authorizer=True)
        self.assertEqual(result["name"], "AWS · MFA transfer 1234abcd")
        self.assertEqual(result["record_id"], RECORD)

    def request(self):
        request = event(handler.RECORD_OTP_PATH)
        request["body"] = json.dumps({"run_id": RUN1, "name": NAME})
        return request

    def test_route_is_bound_to_assignment_and_exact_generated_name(self):
        api = Mock(); api.imported_code.return_value = {"record_id": RECORD, "code": "123456"}
        broker = handler.Broker(RecordStore(), api, clock=lambda: 1500)
        result = broker.handle(self.request(), require_authorizer=True)
        self.assertEqual(result["name"], NAME)
        self.assertEqual(result["record_id"], RECORD)
        self.assertNotIn("token", json.dumps(result))
        wrong = self.request(); wrong["headers"]["X-Onboarding-Run"] = RUN2
        with self.assertRaises(handler.ProvisioningError): broker.handle(wrong)
        for name in ["GitHub", NAME + " extra", "../other", "Google · MFA transfer 1234ABCD"]:
            wrong = self.request(); wrong["body"] = json.dumps({"run_id": RUN1, "name": name})
            with self.assertRaises(handler.ProvisioningError): broker.handle(wrong)
        self.assertEqual(api.imported_code.call_count, 1)

    def test_missing_or_duplicate_record_never_reads_otp(self):
        raw = record_object(); raw["authn8"]["read_api_token"] = "ak_public_read_fixture"
        record = handler.TesterRecord.decode(json.dumps(raw))
        api = handler.AuthN8ReadAPI(); api._code = Mock(return_value="123456")
        target = SimpleNamespace(id=RECORD, name=NAME)
        for rows in [[], [target, target]]:
            client = Mock(); client.accounts.return_value = rows
            with patch.object(handler, "AuthN8ReadClient", return_value=client), self.assertRaises(handler.ProvisioningError):
                api.imported_code(record, NAME)
        api._code.assert_not_called()

    def test_exact_record_code_uses_read_token_and_context_cannot_change(self):
        raw = record_object(); raw["authn8"]["read_api_token"] = "ak_public_read_fixture"
        record = handler.TesterRecord.decode(json.dumps(raw))
        api = handler.AuthN8ReadAPI(); api._code = Mock(return_value="123456")
        client = Mock(); client.accounts.return_value = [SimpleNamespace(id=RECORD, name=NAME)]
        client.token_context.return_value = "same-context"
        with patch.object(handler, "AuthN8ReadClient", return_value=client):
            self.assertEqual(api.imported_code(record, NAME), {"record_id": RECORD, "code": "123456"})
        api._code.assert_called_once_with(record.read_api_token, RECORD, timeout=3)
        client.token_context.side_effect = ["first", "changed"]
        with patch.object(handler, "AuthN8ReadClient", return_value=client), self.assertRaises(handler.ProvisioningError):
            api.imported_code(record, NAME)


if __name__ == "__main__": unittest.main()
