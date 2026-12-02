import copy
import json
import unittest

from cloud.provisioning.ai_planner import propose, validate_request


class PlannerTests(unittest.TestCase):
    def event(self):
        return {"rawPath":"/v1/authn8/plan", "requestContext":{"http":{"method":"POST"}, "authorizer":{"lambda":{"run_id":"fixture","tester_id":"tester"}}},
                "body":json.dumps({"run_id":"fixture","screen_id":"00000000-0000-4000-8000-000000000001","service":"slack",
                                   "controls":[{"id":"c0","role":"button","label":"Use an app"}]})}

    def test_bound_observation_only(self):
        self.assertEqual(validate_request(self.event())["service"], "slack")
        for label in ["Disable two-factor", "Change password", "Save", "Delete account", "Verify Code", "Verify", "Add MFA", "Enable MFA", "user@example.invalid", "123456"]:
            event=self.event(); body=json.loads(event["body"]); body["controls"][0]["label"]=label; event["body"]=json.dumps(body)
            with self.assertRaises(ValueError): validate_request(event)
        event=self.event(); event["requestContext"]["authorizer"]["lambda"]["run_id"]="other"
        with self.assertRaises(ValueError): validate_request(event)

    def test_aws_can_propose_opening_the_enrollment_wizard(self):
        event = self.event(); body = json.loads(event["body"])
        body["service"] = "aws"; body["controls"][0]["label"] = "Assign MFA device"
        event["body"] = json.dumps(body)
        self.assertEqual(validate_request(event)["service"], "aws")

    def test_model_cannot_invent_a_control(self):
        class Client:
            choice="c0"
            def converse(self, **kwargs):
                self.request=kwargs
                return {"output":{"message":{"content":[{"toolUse":{"name":"choose_navigation","input":{"control_id":self.choice}}}]}}}
        client=Client(); value=validate_request(self.event())
        self.assertEqual(propose(value,client)["control_id"],"c0")
        self.assertEqual(client.request["inferenceConfig"]["maxTokens"],160)
        client.choice="invented"
        with self.assertRaises(ValueError): propose(value,client)


if __name__=="__main__": unittest.main()
