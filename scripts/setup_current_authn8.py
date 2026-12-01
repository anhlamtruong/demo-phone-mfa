"""One-Mac owner setup: hidden inputs -> encrypted AWS assignment -> native app."""

import ctypes
import argparse
import ast
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
from dataclasses import dataclass
from urllib.parse import urlsplit

ACCOUNT = "617394174723"
REGION = "us-east-1"
STACK = "demo-phone-mfa-onboarding"
APP_ID = "com.demo.mfa.onboarding"


@dataclass(frozen=True, repr=False)
class PrivateAssignmentLink:
    run_id: str
    url: str

    def __repr__(self):
        return "PrivateAssignmentLink(redacted)"

    __str__ = __repr__


def existing_assignment_link(issuer, run_id, expected_team):
    from cloud.provisioning.handler import TesterRecord, canonical_id
    import re
    run_id = canonical_id(run_id)
    record_response = issuer.client.get_secret_value(SecretId=issuer.prefix + "/" + run_id, VersionStage="AWSCURRENT")
    delivery_response = issuer.client.get_secret_value(SecretId=issuer.delivery_prefix + "/" + run_id, VersionStage="AWSCURRENT")
    raw_record, raw_delivery = record_response.get("SecretString"), delivery_response.get("SecretString")
    if not isinstance(raw_record, str) or not isinstance(raw_delivery, str) or max(len(raw_record), len(raw_delivery)) > 65536:
        raise ValueError("invalid_private_delivery")
    record = TesterRecord.decode(raw_record)
    delivery = json.loads(raw_delivery)
    if (record.run_id != run_id or record.expected_team != expected_team or issuer.clock() >= record.expires_at
            or not isinstance(delivery, dict) or type(delivery.get("version")) is not int or delivery["version"] != 1 or delivery.get("run_id") != run_id
            or delivery.get("tester_id") != record.tester_id or delivery.get("expires_at") != record.expires_at):
        raise ValueError("invalid_private_delivery")
    value = delivery.get("invitation_url")
    if not isinstance(value, str):
        raise ValueError("invalid_private_delivery")
    url = urlsplit(value)
    token = url.fragment
    if (url.scheme != "mfademo" or url.netloc != "enroll" or url.path != "/" + run_id or url.query
            or re.fullmatch(r"[A-Za-z0-9_-]{43,128}", token) is None
            or value != "mfademo://enroll/" + run_id + "#" + token
            or not hmac.compare_digest(hashlib.sha256(token.encode("ascii")).hexdigest(), record.token_hash)):
        raise ValueError("invalid_private_delivery")
    return PrivateAssignmentLink(run_id, value)


def read_authn8_env(path):
    wanted = {"AUTHN8_USERNAME", "AUTHN8_PASSWORD", "AUTHN8_API_KEY"}
    values = {}
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.removeprefix("export ").split("=", 1)
        name = name.strip()
        if name not in wanted:
            continue
        value = value.strip()
        if value.startswith(("'", '"')):
            value = ast.literal_eval(value)
        if not isinstance(value, str):
            raise ValueError("invalid_credentials_file")
        values[name] = value
    if not values.get("AUTHN8_USERNAME") or not values.get("AUTHN8_PASSWORD"):
        raise ValueError("incomplete_credentials_file")
    return values


def aws_sdk():
    try:
        from awscli.botocore.session import Session
        from awscli.botocore.config import Config
        return Session, Config
    except ImportError:
        executable = shutil.which("aws")
        if not executable:
            raise RuntimeError("aws_cli_missing") from None
        line = Path(executable).resolve().open("rb").readline().decode(errors="replace").strip()
        interpreter = line[2:] if line.startswith("#!") else ""
        if not interpreter or not Path(interpreter).is_file() or interpreter == sys.executable:
            raise RuntimeError("aws_sdk_unavailable") from None
        # Use the SDK already installed with this Mac's AWS CLI. No pip install,
        # exported AWS keys, shell command, or secret-bearing argv is needed.
        os.execv(interpreter, [interpreter, str(Path(__file__).resolve()), *sys.argv[1:]])


class PrivateAppDelivery:
    def __init__(self):
        self.cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        self.ls = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
        self.cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        self.cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        self.cf.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long, ctypes.c_uint32]
        self.cf.CFStringGetCString.restype = ctypes.c_bool
        self.cf.CFURLCreateWithString.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        self.cf.CFURLCreateWithString.restype = ctypes.c_void_p
        self.cf.CFRelease.argtypes = [ctypes.c_void_p]
        self.ls.LSCopyDefaultHandlerForURLScheme.argtypes = [ctypes.c_void_p]
        self.ls.LSCopyDefaultHandlerForURLScheme.restype = ctypes.c_void_p
        self.ls.LSOpenCFURLRef.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.ls.LSOpenCFURLRef.restype = ctypes.c_int32

    def string(self, value):
        return self.cf.CFStringCreateWithCString(None, value.encode(), 0x08000100)

    def ready(self):
        scheme = self.string("mfademo")
        handler = self.ls.LSCopyDefaultHandlerForURLScheme(scheme)
        try:
            buffer = ctypes.create_string_buffer(1024)
            return bool(handler and self.cf.CFStringGetCString(handler, buffer, len(buffer), 0x08000100)
                        and buffer.value.decode() == APP_ID)
        finally:
            if handler: self.cf.CFRelease(handler)
            self.cf.CFRelease(scheme)

    def deliver(self, private_url):
        if not self.ready():
            raise RuntimeError("expected_onboarding_app_not_ready")
        string = self.string(private_url)
        url = self.cf.CFURLCreateWithString(None, string, None)
        try:
            if not url or self.ls.LSOpenCFURLRef(url, None) != 0:
                raise RuntimeError("private_delivery_not_confirmed")
        finally:
            if url: self.cf.CFRelease(url)
            self.cf.CFRelease(string)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    intake = parser.add_mutually_exclusive_group()
    intake.add_argument("--env", type=Path)
    intake.add_argument("--redeliver", metavar="RUN_ID", help="Privately redeliver an existing unexpired assignment")
    parser.add_argument("--team")
    parser.add_argument("--record-group-id")
    parser.add_argument("--record-group-name")
    args = parser.parse_args()
    result = None
    try:
        if bool(args.record_group_id) != bool(args.record_group_name):
            raise ValueError("record_group_requires_id_and_name")
        group = {"id": args.record_group_id, "name": args.record_group_name} if args.record_group_id else None
        if group and args.redeliver:
            raise ValueError("record_group_is_issuance_only")
        Session, Config = aws_sdk()
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from cloud.provisioning.admin import AdministratorIssuer
        session = Session()
        config = Config(connect_timeout=5, read_timeout=15, retries={"mode": "standard", "max_attempts": 2})
        def client(service):
            return session.create_client(service, region_name=REGION,
                endpoint_url="https://" + service + "." + REGION + ".amazonaws.com", config=config)
        identity = client("sts").get_caller_identity()
        if identity["Account"] != ACCOUNT:
            raise RuntimeError("wrong_aws_account")
        issuer = AdministratorIssuer.from_stack(client("secretsmanager"), client("cloudformation"), STACK)
        delivery = PrivateAppDelivery()
        if not delivery.ready():
            raise RuntimeError("expected_onboarding_app_not_ready")
        if args.redeliver:
            if not args.team or args.check:
                raise ValueError("redelivery_requires_team")
            saved = existing_assignment_link(issuer, args.redeliver, args.team.strip())
            delivery.deliver(saved.url)
            print(json.dumps({"run_id": saved.run_id, "redelivered": True, "new_assignment_created": False}))
            return 0
        values = read_authn8_env(args.env) if args.env else None
        if group:
            from cloud.provisioning.handler import canonical_id
            canonical_id(group["id"])
            if (not group["name"] or group["name"] != group["name"].strip()
                    or len(group["name"]) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in group["name"])):
                raise ValueError("invalid_record_group")
            if args.check and not (values or {}).get("AUTHN8_API_KEY"):
                raise ValueError("record_group_requires_read_token")
        if values and not args.team:
            raise ValueError("team_required")
        if args.check:
            print(json.dumps({"ready": True, "account": ACCOUNT, "app_ready": True, "credentials_file_valid": bool(values)}))
            return 0
        if values:
            email = values["AUTHN8_USERNAME"].strip()
            password = values["AUTHN8_PASSWORD"]
            team = args.team.strip()
            read_token = values.get("AUTHN8_API_KEY", "")
        else:
            if not sys.stdin.isatty():
                raise RuntimeError("run_in_terminal")
            print("AWS va app da san sang. Nhap 3 muc; email/password se khong hien chu.")
            email = getpass.getpass("1/3 Email AuthN8 hien tai (an): ").strip()
            password = getpass.getpass("2/3 Password AuthN8 hien tai (an): ")
            team = input("3/3 Ten team hien tren AuthN8: ").strip()
            read_token = ""
        ticket = secrets.token_urlsafe(32)
        issuer.token_factory = lambda: ticket
        result = issuer.issue(email=email, password=password, expected_team=team,
            read_api_token=read_token, record_group=group, lifetime_minutes=1440)
        # Only the expiring invitation goes through the OS URL dispatcher, in
        # memory. No browser, clipboard, command arguments or plaintext file.
        private_url = "mfademo://enroll/" + result["run_id"] + "#" + ticket
        delivery.deliver(private_url)
        print("XONG: da luu kin tren AWS va gui assignment vao MFA Onboarding.")
        print(json.dumps({"run_id": result["run_id"], "authn8_member_created": False}))
        return 0
    except KeyboardInterrupt:
        print("Da huy.", file=sys.stderr)
        return 130
    except Exception:
        # Never print SDK errors, input, response bodies or private invitation.
        print("CHUA XONG: setup_failed. Bao em dong nay; khong gui credentials.", file=sys.stderr)
        if result:
            print(json.dumps({"run_id": result["run_id"], "saved_to_aws": True}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
