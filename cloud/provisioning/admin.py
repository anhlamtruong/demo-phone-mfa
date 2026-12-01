"""Administrator-only private issuance; never packaged into tester Lambda code.

Run from an owner-authenticated environment such as AWS CloudShell. Sensitive
input is read without echo. The private invitation is stored encrypted in a
separate Secrets Manager namespace, never printed or written to a local file.
"""

import argparse
import getpass
import hashlib
import json
import secrets
import sys
import time
from uuid import uuid4

try:
    from .handler import ProvisioningError, TesterRecord, canonical_id
except ImportError:
    from handler import ProvisioningError, TesterRecord, canonical_id


class IssuanceError(Exception):
    def __init__(self, phase, run_id, assignment_arn=None):
        super().__init__("issuance_incomplete")
        self.phase = phase
        self.run_id = run_id
        self.assignment_arn = assignment_arn


class AdministratorIssuer:
    def __init__(self, client, prefix, kms_key_arn, clock=time.time, token_factory=lambda: secrets.token_urlsafe(32)):
        if not prefix or prefix.endswith("/") or not kms_key_arn.startswith("arn:"):
            raise ValueError("invalid_administrator_configuration")
        self.client = client
        self.prefix = prefix
        self.delivery_prefix = prefix + "-delivery"
        self.kms_key_arn = kms_key_arn
        self.clock = clock
        self.token_factory = token_factory

    @classmethod
    def from_stack(cls, client, cloudformation, stack_name):
        value = cloudformation.describe_stacks(StackName=stack_name)
        stacks = value.get("Stacks", [])
        if len(stacks) != 1 or stacks[0].get("StackStatus") not in {
                "CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"}:
            raise ValueError("backend_stack_not_ready")
        stack = stacks[0]
        tags = {t["Key"]: t["Value"] for t in stack.get("Tags", [])}
        if tags.get("Project") != "demo-phone-mfa" or tags.get("Repository") != "anhlamtruong/demo-phone-mfa":
            raise ValueError("backend_stack_ownership_not_verified")
        outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
        parameters = {p["ParameterKey"]: p["ParameterValue"] for p in stack.get("Parameters", [])}
        prefix = outputs.get("SecretPrefix", "")
        namespace = parameters.get("AssignmentNamespace", "")
        if not namespace or prefix != stack_name + "/" + namespace:
            raise ValueError("backend_namespace_not_verified")
        return cls(client, prefix, parameters.get("SecretsKmsKeyArn", ""))

    def issue(self, *, email, password, expected_team, api_token="", otp_account_id="", read_api_token="", record_group=None, tester_id=None, lifetime_minutes=480):
        if type(lifetime_minutes) is not int or not 15 <= lifetime_minutes <= 1440:
            raise ValueError("invalid_assignment_lifetime")
        run_id = str(uuid4())
        tester_id = canonical_id(tester_id) if tester_id else str(uuid4())
        token = self.token_factory()
        # Use the same format accepted by the authorizer and native client.
        import re
        if not isinstance(token, str) or re.fullmatch(r"[A-Za-z0-9_-]{43,128}", token) is None:
            raise ValueError("invalid_enrollment_credential")
        now = int(self.clock())
        record = {"version": 1, "run_id": run_id, "tester_id": tester_id,
                  "enrollment_token_sha256": hashlib.sha256(token.encode("ascii")).hexdigest(),
                  "issued_at": now, "expires_at": now + lifetime_minutes * 60, "expected_team": expected_team,
                  "authn8": {"email": email, "password": password, "api_token": api_token, "otp_account_id": otp_account_id}}
        if read_api_token:
            if (not isinstance(read_api_token, str) or not read_api_token.startswith(("ak_", "pat_")) or
                    not read_api_token.isascii() or any(c.isspace() or ord(c) < 32 for c in read_api_token)):
                raise ValueError("invalid_read_api_token")
            # Future account-verification access is distinct from the token/ID
            # pair used for the user's own sign-in OTP. Never return it to apps.
            record["authn8"]["read_api_token"] = read_api_token
        if record_group is not None:
            record["authn8"]["record_group"] = record_group
        TesterRecord.decode(json.dumps(record))
        try:
            assignment = self.client.create_secret(Name=self.prefix + "/" + run_id,
                KmsKeyId=self.kms_key_arn, SecretString=json.dumps(record),
                ClientRequestToken=str(uuid4()), Tags=[{"Key": "Project", "Value": "demo-phone-mfa"},
                                                     {"Key": "Purpose", "Value": "tester-assignment"}])
        except Exception:
            raise IssuanceError("assignment", run_id) from None
        # This namespace is deliberately OUTSIDE prefix/*, which is the only
        # namespace readable by the broker and authorizer execution roles.
        delivery = {"version": 1, "run_id": run_id, "tester_id": tester_id,
                    "expires_at": record["expires_at"], "invitation_url": "mfademo://enroll/" + run_id + "#" + token}
        try:
            result = self.client.create_secret(Name=self.delivery_prefix + "/" + run_id,
                KmsKeyId=self.kms_key_arn, SecretString=json.dumps(delivery),
                ClientRequestToken=str(uuid4()), Tags=[{"Key": "Project", "Value": "demo-phone-mfa"},
                                                     {"Key": "Purpose", "Value": "private-invitation-delivery"}])
        except Exception:
            # No rollback deletion of credential records. Report the owned
            # partial result so the administrator can explicitly revoke it.
            raise IssuanceError("delivery", run_id, assignment.get("ARN")) from None
        return {"run_id": run_id, "tester_id": tester_id, "expires_at": record["expires_at"],
                "assignment_arn": assignment["ARN"], "invitation_secret_arn": result["ARN"]}

    def revoke(self, run_id):
        run_id = canonical_id(run_id)
        name = self.prefix + "/" + run_id
        response = self.client.get_secret_value(SecretId=name, VersionStage="AWSCURRENT")
        record = json.loads(response["SecretString"])
        parsed = TesterRecord.decode(json.dumps(record))
        if parsed.run_id != run_id:
            raise ValueError("assignment_identity_mismatch")
        # Invalidate every old invitation without deleting accounts, changing
        # AuthN8 authentication, or modifying the stored primary credentials.
        record["enrollment_token_sha256"] = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        self.client.put_secret_value(SecretId=name, SecretString=json.dumps(record), ClientRequestToken=str(uuid4()))
        return {"run_id": run_id, "revoked": True}


def main():
    parser = argparse.ArgumentParser(description="Owner-only AuthN8 assignment issuance (not tester onboarding)")
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--stack-name", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue")
    issue.add_argument("--tester-id")
    issue.add_argument("--lifetime-minutes", type=int, default=480)
    issue.add_argument("--record-group-id")
    issue.add_argument("--record-group-name")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("run_id")
    args = parser.parse_args()
    try:
        import boto3
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        issuer = AdministratorIssuer.from_stack(session.client("secretsmanager"),
            session.client("cloudformation"), args.stack_name)
        if args.command == "issue":
            if bool(args.record_group_id) != bool(args.record_group_name):
                raise ValueError("record_group_requires_id_and_name")
            team = input("Expected AuthN8 team label: ")
            email = getpass.getpass("Assigned AuthN8 member email (hidden): ")
            password = getpass.getpass("Assigned AuthN8 password (hidden): ")
            api_token = getpass.getpass("Optional AuthN8 API token (hidden): ")
            account_id = getpass.getpass("Bootstrap OTP account ID (hidden; blank without API): ") if api_token else ""
            read_token = getpass.getpass("Record-read API token (hidden): ") if args.record_group_id else ""
            group = {"id": args.record_group_id, "name": args.record_group_name} if args.record_group_id else None
            result = issuer.issue(email=email, password=password, expected_team=team, api_token=api_token,
                otp_account_id=account_id, read_api_token=read_token, record_group=group,
                tester_id=args.tester_id, lifetime_minutes=args.lifetime_minutes)
        else:
            result = issuer.revoke(args.run_id)
        # Public operational metadata only. An admin retrieves/delivers the
        # private invitation through an authenticated channel, never an issue.
        print(json.dumps(result))
        return 0
    except IssuanceError as error:
        print(json.dumps({"error": "issuance_incomplete", "phase": error.phase,
                          "run_id": error.run_id, "assignment_arn": error.assignment_arn}), file=sys.stderr)
        return 1
    except Exception:
        print(json.dumps({"error": "administrator_operation_failed"}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
