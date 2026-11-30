import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import Mock, patch

from cloud.provisioning import handler
from cloud.provisioning.build_template import runtime_source
from tests.test_provisioning_broker import RUN1, RUN2, TOKEN1, TOKEN2, RecordStore, event, record_object


GOLDEN = json.loads((Path(__file__).parent / "fixtures/record_observation.json").read_text())
TARGET = {key: GOLDEN[key] for key in ("record_id", "name", "issuer_domain")}


def observation_event(run=RUN1, token=TOKEN1):
    request = event(handler.RECORD_OBSERVATION_PATH, run, token)
    request["body"] = json.dumps({"run_id": run, **TARGET})
    return request


class RecordObservationBrokerTests(unittest.TestCase):
    def setUp(self):
        self.store = RecordStore()
        self.api = Mock()
        self.api.observe_record.return_value = True
        self.broker = handler.Broker(self.store, self.api, clock=lambda: 1500)

    def test_same_golden_contract_is_used_by_native_client(self):
        observed = self.broker.handle(observation_event(), require_authorizer=True)
        self.assertEqual(observed, GOLDEN)
        self.api.code.assert_not_called()
        self.assertNotIn("token", json.dumps(observed))
        self.assertNotIn("password", json.dumps(observed))
        self.assertNotIn("verified", observed)
        self.assertNotIn("owner", observed)

    def test_absence_is_not_import_success(self):
        self.api.observe_record.return_value = False
        self.assertIs(self.broker.handle(observation_event())["present"], False)
        self.api.observe_record.return_value = "true"
        with self.assertRaises(handler.ProvisioningError):
            self.broker.handle(observation_event())

    def test_wrong_ticket_or_authorizer_never_calls_upstream(self):
        for request in [observation_event(RUN2, TOKEN1), observation_event()]:
            if request["rawPath"] == handler.RECORD_OBSERVATION_PATH and request["headers"]["X-Onboarding-Run"] == RUN1:
                request["requestContext"]["authorizer"]["lambda"]["tester_id"] = "wrong-tester"
            with self.assertRaises(handler.ProvisioningError):
                self.broker.handle(request, require_authorizer=True)
        self.api.observe_record.assert_not_called()

    def test_valid_second_tester_uses_only_its_own_assignment(self):
        self.broker.handle(observation_event(RUN2, TOKEN2), require_authorizer=True)
        self.assertEqual(self.api.observe_record.call_args.args[0].run_id, RUN2)
        self.assertNotEqual(self.api.observe_record.call_args.args[0].tester_id, GOLDEN["tester_id"])

    def test_target_schema_is_closed_and_validated_before_secret_read(self):
        for key, value in [("record_id", "../otp/other"), ("name", ""), ("issuer_domain", "https://evil.example")]:
            request = observation_event()
            body = json.loads(request["body"])
            body[key] = value
            request["body"] = json.dumps(body)
            with self.assertRaises(handler.ProvisioningError):
                self.broker.handle(request)
        request = observation_event()
        request["body"] = json.dumps({"run_id": RUN1, **TARGET, "api_token": "client-choice"})
        with self.assertRaises(handler.ProvisioningError):
            self.broker.handle(request)
        self.assertEqual(self.store.calls, [])
        self.api.observe_record.assert_not_called()

    def test_authorizer_allows_only_the_explicit_new_route(self):
        with patch.object(handler, "runtime_broker", return_value=self.broker):
            self.assertIs(handler.authorizer_handler(observation_event(), None)["isAuthorized"], True)
            request = observation_event(); request["rawPath"] += "/extra"
            self.assertIs(handler.authorizer_handler(request, None)["isAuthorized"], False)

    def test_read_token_is_separate_from_bootstrap_otp_and_not_returned(self):
        value = record_object()
        value["authn8"]["read_api_token"] = "ak_read_only_public_fixture"
        record = handler.TesterRecord.decode(json.dumps(value))
        self.assertEqual(record.read_api_token, "ak_read_only_public_fixture")
        fake = Mock()
        fake.observe_record.return_value = object()
        with patch.object(handler, "AuthN8ReadClient", return_value=fake) as constructor:
            self.assertIs(handler.AuthN8ReadAPI().observe_record(record, TARGET), True)
            self.assertEqual(constructor.call_args.args, (record.read_api_token, record.expected_team))
            self.assertEqual(constructor.call_args.kwargs["request_timeout"], 3)
        without_read = self.store.records[RUN1]
        with self.assertRaises(handler.ProvisioningError) as caught:
            handler.AuthN8ReadAPI().observe_record(without_read, TARGET)
        self.assertEqual(caught.exception.code, "record_read_not_configured")
        self.assertNotIn("ak_read", repr(record))

    def test_upstream_mismatch_remains_a_redacted_failure(self):
        value = record_object(); value["authn8"]["read_api_token"] = "ak_read_only_public_fixture"
        record = handler.TesterRecord.decode(json.dumps(value))
        fake = Mock()
        fake.observe_record.side_effect = handler.AuthN8ReadError("record_mismatch")
        with patch.object(handler, "AuthN8ReadClient", return_value=fake), self.assertRaises(handler.ProvisioningError) as caught:
            handler.AuthN8ReadAPI().observe_record(record, TARGET)
        self.assertEqual(caught.exception.code, "record_identity_mismatch")

    def test_packaged_runtime_imports_without_the_backend_package(self):
        module = types.ModuleType("record_broker_fixture")
        original = __import__
        def imported(name, *args, **kwargs):
            if name.startswith("backend"):
                raise AssertionError("Packaged Lambda depended on repository modules")
            return original(name, *args, **kwargs)
        sys.modules[module.__name__] = module
        try:
            with patch("builtins.__import__", side_effect=imported):
                exec(compile(runtime_source(), "packaged-index.py", "exec"), module.__dict__)
            broker = module.Broker(self.store, self.api, clock=lambda: 1500)
            self.assertEqual(broker.handle(observation_event()), GOLDEN)
        finally:
            sys.modules.pop(module.__name__, None)


if __name__ == "__main__":
    unittest.main()
