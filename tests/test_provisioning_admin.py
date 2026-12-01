import fnmatch
import json
import unittest
from unittest.mock import Mock

from cloud.provisioning.admin import AdministratorIssuer, IssuanceError
from cloud.provisioning.handler import ProvisioningError


class ProvisioningAdminTest(unittest.TestCase):
    def client(self):
        client = Mock()
        client.create_secret.side_effect = [{"ARN": "assignment-arn"}, {"ARN": "delivery-arn"}]
        return client

    def issuer(self, client):
        return AdministratorIssuer(client, "demo-stack/testers", "arn:aws:kms:us-east-1:123456789012:key/public-fixture",
            clock=lambda: 1000, token_factory=lambda: "A" * 43)

    def test_invitation_delivery_is_outside_runtime_scope_and_no_private_output(self):
        client = self.client()
        result = self.issuer(client).issue(email="one@example.invalid", password="public-fixture-password",
            expected_team="Fixture Team", api_token="ak_public_fixture", otp_account_id="fixture-id")
        record_call, delivery_call = client.create_secret.call_args_list
        record = json.loads(record_call.kwargs["SecretString"])
        delivery = json.loads(delivery_call.kwargs["SecretString"])
        self.assertIn("enrollment_token_sha256", record)
        self.assertNotIn("invitation_url", record)
        self.assertNotIn("A" * 43, record_call.kwargs["SecretString"])
        self.assertTrue(delivery["invitation_url"].startswith("mfademo://enroll/"))
        self.assertFalse(fnmatch.fnmatchcase(delivery_call.kwargs["Name"], "demo-stack/testers/*"))
        self.assertNotIn("public-fixture-password", delivery_call.kwargs["SecretString"])
        self.assertNotIn("A" * 43, json.dumps(result))
        self.assertNotIn("ak_public_fixture", json.dumps(result))
        client.delete_secret.assert_not_called()

    def test_both_writes_use_the_verified_key_and_distinct_idempotency_tokens(self):
        client = self.client()
        self.issuer(client).issue(email="one@example.invalid", password="fixture", expected_team="Fixture Team")
        calls = client.create_secret.call_args_list
        self.assertTrue(all(c.kwargs["KmsKeyId"].endswith("public-fixture") for c in calls))
        self.assertNotEqual(calls[0].kwargs["ClientRequestToken"], calls[1].kwargs["ClientRequestToken"])

    def test_read_token_does_not_enable_or_leave_as_signin_otp_configuration(self):
        client = self.client()
        result = self.issuer(client).issue(email="one@example.invalid", password="fixture", expected_team="Test",
            read_api_token="ak_public_read_fixture")
        record = json.loads(client.create_secret.call_args_list[0].kwargs["SecretString"])
        self.assertEqual(record["authn8"]["read_api_token"], "ak_public_read_fixture")
        self.assertEqual(record["authn8"]["api_token"], "")
        self.assertEqual(record["authn8"]["otp_account_id"], "")
        self.assertNotIn("ak_public_read_fixture", json.dumps(result))
        self.assertNotIn("ak_public_read_fixture", client.create_secret.call_args_list[1].kwargs["SecretString"])

    def test_record_group_is_bound_to_the_private_assignment_before_writing(self):
        client = self.client()
        group = {"id": "00000000-0000-4000-8000-000000000003", "name": "Private tester"}
        self.issuer(client).issue(email="one@example.invalid", password="fixture", expected_team="Test",
            read_api_token="ak_public_read_fixture", record_group=group)
        record = json.loads(client.create_secret.call_args_list[0].kwargs["SecretString"])
        self.assertEqual(record["authn8"]["record_group"], group)
        client = self.client()
        with self.assertRaises(ProvisioningError):
            self.issuer(client).issue(email="one@example.invalid", password="fixture", expected_team="Test", record_group=group)
        client.create_secret.assert_not_called()

    def test_delivery_failure_reports_only_owned_partial_metadata_and_does_not_delete(self):
        client = self.client()
        client.create_secret.side_effect = [{"ARN": "assignment-arn"}, RuntimeError("private sdk detail")]
        with self.assertRaises(IssuanceError) as error:
            self.issuer(client).issue(email="one@example.invalid", password="fixture", expected_team="Fixture Team")
        self.assertEqual(error.exception.phase, "delivery")
        self.assertEqual(error.exception.assignment_arn, "assignment-arn")
        self.assertNotIn("private sdk", str(error.exception))
        client.delete_secret.assert_not_called()

    def test_bad_configuration_or_lifetime_does_not_write(self):
        client = self.client()
        for minutes in [0, 1441, True]:
            with self.assertRaises(ValueError):
                self.issuer(client).issue(email="one@example.invalid", password="fixture", expected_team="Fixture Team", lifetime_minutes=minutes)
        client.create_secret.assert_not_called()

    def test_revocation_changes_only_invitation_hash(self):
        client = self.client()
        result = self.issuer(client).issue(email="one@example.invalid", password="fixture", expected_team="Fixture Team")
        original = json.loads(client.create_secret.call_args_list[0].kwargs["SecretString"])
        client.get_secret_value.return_value = {"SecretString": json.dumps(original)}
        self.assertTrue(self.issuer(client).revoke(result["run_id"])["revoked"])
        changed = json.loads(client.put_secret_value.call_args.kwargs["SecretString"])
        self.assertNotEqual(changed["enrollment_token_sha256"], original["enrollment_token_sha256"])
        changed["enrollment_token_sha256"] = original["enrollment_token_sha256"]
        self.assertEqual(changed, original)
        client.delete_secret.assert_not_called()

    def test_stack_binding_requires_ready_owned_backend_and_exact_namespace(self):
        cloudformation = Mock()
        stack = {"StackStatus": "CREATE_COMPLETE", "Tags": [{"Key": "Project", "Value": "demo-phone-mfa"},
            {"Key": "Repository", "Value": "anhlamtruong/demo-phone-mfa"}],
            "Parameters": [{"ParameterKey": "AssignmentNamespace", "ParameterValue": "testers"},
                {"ParameterKey": "SecretsKmsKeyArn", "ParameterValue": "arn:aws:kms:us-east-1:123456789012:key/public-fixture"}],
            "Outputs": [{"OutputKey": "SecretPrefix", "OutputValue": "demo-stack/testers"}]}
        cloudformation.describe_stacks.return_value = {"Stacks": [stack]}
        self.assertEqual(AdministratorIssuer.from_stack(self.client(), cloudformation, "demo-stack").prefix, "demo-stack/testers")
        stack["StackStatus"] = "REVIEW_IN_PROGRESS"
        with self.assertRaises(ValueError):
            AdministratorIssuer.from_stack(self.client(), cloudformation, "demo-stack")
        stack["StackStatus"] = "CREATE_COMPLETE"
        stack["Outputs"][0]["OutputValue"] = "unrelated/credentials"
        with self.assertRaises(ValueError):
            AdministratorIssuer.from_stack(self.client(), cloudformation, "demo-stack")
