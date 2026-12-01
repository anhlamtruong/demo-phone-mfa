import copy
import hashlib
import json
import unittest

from cloud.provisioning.build_template import build_template, scoped_runtime_policy, runtime_source


def baseline():
    # Public, non-secret fixture in the same output schema as IAM Policy Autopilot.
    return {"Policies": [{"PolicyType": "Identity", "Policy": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["kms:Decrypt"], "Resource": ["arn:*:kms:us-east-1:123456789012:key/*"],
         "Condition": {"StringLike": {"kms:ViaService": ["secretsmanager.*.amazonaws.com"]}}},
        {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"],
         "Resource": ["arn:*:secretsmanager:us-east-1:123456789012:secret:*"]}]} }]}


class ProvisioningTemplateTest(unittest.TestCase):
    def setUp(self):
        self.source = runtime_source()
        self.template = build_template(self.source, baseline())
        self.resources = self.template["Resources"]

    def test_all_routes_require_the_authorizer_and_no_anonymous_default_exists(self):
        routes = [r["Properties"] for r in self.resources.values() if r["Type"] == "AWS::ApiGatewayV2::Route"]
        self.assertEqual({r["RouteKey"] for r in routes}, {"POST /v1/authn8/login-configuration", "POST /v1/authn8/otp", "POST /v1/authn8/record-observation", "POST /v1/authn8/record-otp", "POST /v1/authn8/plan"})
        self.assertTrue(all(r["AuthorizationType"] == "CUSTOM" and r["AuthorizerId"] == {"Ref": "RunAuthorizer"} for r in routes))
        authorizer = self.resources["RunAuthorizer"]["Properties"]
        self.assertEqual(authorizer["IdentitySource"], ["$request.header.Authorization", "$request.header.X-Onboarding-Run"])
        self.assertEqual(authorizer["AuthorizerResultTtlInSeconds"], 0)
        self.assertEqual(authorizer["AuthorizerPayloadFormatVersion"], "2.0")

    def test_generated_identity_resources_are_scoped_without_hardcoded_accounts(self):
        for name in ["BrokerRole", "AuthorizerRole"]:
            policy = self.resources[name]["Properties"]["Policies"][0]["PolicyDocument"]
            rendered = json.dumps(policy)
            self.assertNotIn("123456789012", rendered)
            self.assertIn("${AWS::StackName}/${AssignmentNamespace}/*", rendered)
            self.assertIn('"Ref": "SecretsKmsKeyArn"', rendered)
            self.assertNotIn('"Resource": ["*"]', rendered)
        self.assertNotEqual(self.resources["BrokerFunction"]["Properties"]["Role"],
                            self.resources["AuthorizerFunction"]["Properties"]["Role"])

    def test_only_owned_gateway_can_invoke_lambdas(self):
        for name in ["BrokerInvokePermission", "AuthorizerInvokePermission"]:
            permission = self.resources[name]["Properties"]
            self.assertEqual(permission["Principal"], "apigateway.amazonaws.com")
            self.assertEqual(permission["SourceAccount"], {"Ref": "AWS::AccountId"})
            self.assertIn("${ProvisioningApi}", permission["SourceArn"]["Fn::Sub"])
        self.assertFalse(any(r["Type"] == "AWS::Lambda::Url" for r in self.resources.values()))

    def test_logs_do_not_capture_sensitive_request_fields_and_are_retained(self):
        stage = self.resources["DefaultStage"]["Properties"]
        fields = stage["AccessLogSettings"]["Format"].lower()
        for word in ["authorization", "token", "cookie", "body", "sourceip", "password", "authorizer"]:
            self.assertNotIn(word, fields)
        self.assertEqual(stage["DefaultRouteSettings"]["ThrottlingRateLimit"], 2)
        for name in ["BrokerLogGroup", "AuthorizerLogGroup", "AccessLogGroup"]:
            self.assertEqual(self.resources[name]["DeletionPolicy"], "Retain")
            self.assertEqual(self.resources[name]["UpdateReplacePolicy"], "Retain")

    def test_runtime_is_one_copy_of_actual_source_and_no_secrets_are_created(self):
        self.assertEqual(self.template["Mappings"]["RuntimeSource"]["Inline"]["Code"], self.source)
        context = self.template["Metadata"]["com.aws.cloudformation.Context"]
        self.assertEqual(context["runtime_source_sha256"], hashlib.sha256(self.source.encode()).hexdigest())
        self.assertFalse(any(r["Type"] == "AWS::SecretsManager::Secret" for r in self.resources.values()))
        self.assertLess(len(json.dumps(self.template, separators=(",", ":")).encode()), 51200)
        for name in ["BrokerFunction", "AuthorizerFunction"]:
            self.assertEqual(set(self.resources[name]["Properties"]["Environment"]["Variables"]), {"MFA_SECRET_PREFIX"})

    def test_planner_has_no_credential_store_access(self):
        statements = self.resources["PlannerRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertEqual(statements[0]["Action"], ["bedrock:InvokeModel"])
        self.assertEqual(self.resources["PlannerFunction"]["Properties"]["ReservedConcurrentExecutions"], 2)

    def test_rejects_overbroad_or_unrecognized_generator_input_instead_of_widening(self):
        for change in [lambda p: p["Policies"][0]["Policy"]["Statement"][0].update(Action=["kms:*"]),
                       lambda p: p["Policies"][0]["Policy"]["Statement"][0].update(Resource=["*"]),
                       lambda p: p["Policies"][0]["Policy"]["Statement"][1].update(Action=["secretsmanager:PutSecretValue"]),
                       lambda p: p["Policies"][0]["Policy"]["Statement"][0].update(Action=["iam:PassRole"])]:
            value = baseline()
            change(value)
            with self.assertRaises(ValueError):
                scoped_runtime_policy(value)

    def test_bad_runtime_source_is_rejected_before_build(self):
        with self.assertRaises(SyntaxError):
            build_template("invalid python !!!", baseline())


if __name__ == "__main__":
    unittest.main()
