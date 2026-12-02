"""Read-only Secrets Manager broker for assigned, expiring tester sessions.

Deploy behind an authenticated/throttled API front door. Each private download
invitation authenticates exactly one tester run. Invitations are expiring bearer
credentials, not public installer configuration and not claimed to be single-use.
No AWS access keys or AuthN8 API tokens are delivered to the desktop client.
"""

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID

from backend.authn8_read import AuthN8ReadClient, AuthN8ReadError


RECORD_OBSERVATION_PATH = "/v1/authn8/record-observation"
RECORD_OTP_PATH = "/v1/authn8/record-otp"
ROUTES = {"/v1/authn8/login-configuration", "/v1/authn8/otp", RECORD_OBSERVATION_PATH, RECORD_OTP_PATH, "/v1/authn8/plan"}


class ProvisioningError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def header_value(headers, name):
    if not isinstance(headers, dict):
        raise ProvisioningError(401, "invalid_session")
    values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == name.lower()]
    if len(values) != 1 or not isinstance(values[0], str):
        raise ProvisioningError(401, "invalid_session")
    return values[0]


def canonical_id(value):
    if not isinstance(value, str):
        raise ProvisioningError(400, "invalid_request")
    try:
        parsed = str(UUID(value))
    except ValueError:
        raise ProvisioningError(400, "invalid_request") from None
    if parsed != value:
        raise ProvisioningError(400, "invalid_request")
    return parsed


@dataclass(frozen=True, repr=False)
class TesterRecord:
    run_id: str
    tester_id: str
    token_hash: str
    issued_at: int
    expires_at: int
    expected_team: str
    email: str
    password: str
    api_token: str
    otp_account_id: str
    read_api_token: str = ""
    record_group: dict | None = None

    @classmethod
    def decode(cls, secret):
        try:
            value = json.loads(secret)
            auth = value["authn8"]
            if type(value["version"]) is not int or value["version"] != 1 or not isinstance(auth, dict):
                raise ValueError()
            record = cls(canonical_id(value["run_id"]), canonical_id(value["tester_id"]),
                value["enrollment_token_sha256"], value["issued_at"], value["expires_at"],
                value["expected_team"], auth["email"], auth["password"],
                auth.get("api_token", ""), auth.get("otp_account_id", ""), auth.get("read_api_token", ""), auth.get("record_group"))
            if not isinstance(record.token_hash, str) or re.fullmatch(r"[a-f0-9]{64}", record.token_hash) is None:
                raise ValueError()
            if type(record.issued_at) is not int or type(record.expires_at) is not int:
                raise ValueError()
            if not 0 < record.expires_at - record.issued_at <= 86400:
                raise ValueError()
            if not isinstance(record.expected_team, str) or not 0 < len(record.expected_team) <= 256:
                raise ValueError()
            if not record.expected_team.strip() or any(ord(c) < 32 for c in record.expected_team):
                raise ValueError()
            if not isinstance(record.email, str) or "@" not in record.email or any(c.isspace() for c in record.email):
                raise ValueError()
            if not isinstance(record.password, str) or not 0 < len(record.password) <= 4096:
                raise ValueError()
            if not isinstance(record.api_token, str) or not isinstance(record.otp_account_id, str):
                raise ValueError()
            if bool(record.api_token) != bool(record.otp_account_id):
                raise ValueError()
            if record.api_token and (not isinstance(record.api_token, str) or
                    not record.api_token.startswith(("ak_", "pat_")) or
                    not record.api_token.isascii() or any(c.isspace() or ord(c) < 32 for c in record.api_token) or
                    not isinstance(record.otp_account_id, str) or
                    re.fullmatch(r"[A-Za-z0-9_-]{1,128}", record.otp_account_id) is None):
                raise ValueError()
            if (not isinstance(record.read_api_token, str) or record.read_api_token and
                    re.fullmatch(r"(?:ak|pat)_[A-Za-z0-9_-]{8,512}", record.read_api_token) is None):
                raise ValueError()
            if record.record_group is not None:
                group = record.record_group
                if not record.read_api_token or not isinstance(group, dict) or set(group) != {"id", "name"}:
                    raise ValueError()
                canonical_id(group["id"])
                if (not isinstance(group["name"], str) or not 0 < len(group["name"]) <= 128
                        or group["name"] != group["name"].strip()
                        or any(ord(c) < 32 or ord(c) == 127 for c in group["name"])):
                    raise ValueError()
            return record
        except (KeyError, TypeError, ValueError, ProvisioningError):
            raise ProvisioningError(503, "provisioning_unavailable") from None


class SecretValueStore:
    def __init__(self, client, prefix):
        if not isinstance(prefix, str) or re.fullmatch(r"[A-Za-z0-9/_+=.@-]{1,256}", prefix) is None:
            raise ValueError("invalid_secret_prefix")
        self.client = client
        self.prefix = prefix.rstrip("/")

    def load(self, run_id):
        run_id = canonical_id(run_id)
        try:
            response = self.client.get_secret_value(SecretId=self.prefix + "/" + run_id, VersionStage="AWSCURRENT")
        except self.client.exceptions.ResourceNotFoundException:
            raise ProvisioningError(401, "invalid_session") from None
        secret = response.get("SecretString")
        if not isinstance(secret, str) or len(secret) > 16384:
            raise ProvisioningError(503, "provisioning_unavailable")
        return TesterRecord.decode(secret)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


class AuthN8ReadAPI:
    def __init__(self, opener=None):
        self.opener = opener or build_opener(NoRedirect())

    def code(self, record):
        if not record.api_token or not record.otp_account_id:
            raise ProvisioningError(503, "otp_not_configured")
        return self._code(record.api_token, record.otp_account_id)

    def _code(self, token, account_id, timeout=10):
        request = Request("https://api.authn8.com/api/v1/otp/" + account_id,
            headers={"Authorization": "Bearer " + token, "Accept": "application/json", "Cache-Control": "no-store"})
        try:
            with self.opener.open(request, timeout=timeout) as response:
                if response.status != 200 or response.geturl() != request.full_url:
                    raise ValueError()
                data = response.read(16385)
                if len(data) > 16384:
                    raise ValueError()
            value = json.loads(data)
            if not isinstance(value, dict) or ("success" in value and value["success"] is not True):
                raise ValueError()
            payload = value.get("data", value)
            if not isinstance(payload, dict):
                raise ValueError()
            code = payload.get("code")
            if not isinstance(code, str) or re.fullmatch(r"[0-9]{6}", code) is None:
                raise ValueError()
            if "accountId" in payload and payload["accountId"] != account_id:
                raise ValueError()
            if "code" in value and value["code"] != code:
                raise ValueError()
            return code
        except (HTTPError, URLError, TimeoutError, ValueError, OSError):
            # Never return an upstream body, header, URL, password or API token.
            raise ProvisioningError(503, "authn8_unavailable") from None

    def imported_code(self, record, name):
        if not record.read_api_token:
            raise ProvisioningError(503, "record_read_not_configured")
        try:
            client = AuthN8ReadClient(record.read_api_token, record.expected_team, opener=self.opener, request_timeout=3)
            before = client.token_context()
            matches = [account for account in client.accounts() if account.name == name]
            if len(matches) != 1:
                raise ProvisioningError(409 if matches else 403, "record_not_accessible")
            target = matches[0]
            code = self._code(record.read_api_token, target.id, timeout=3)
            if client.token_context() != before:
                raise ProvisioningError(409, "record_context_changed")
            return {"record_id": target.id, "code": code}
        except AuthN8ReadError:
            raise ProvisioningError(503, "authn8_unavailable") from None

    def observe_record(self, record, target):
        if not record.read_api_token:
            raise ProvisioningError(503, "record_read_not_configured")
        try:
            # Three bounded GETs fit within the broker's existing deadline.
            client = AuthN8ReadClient(record.read_api_token, record.expected_team,
                                      opener=self.opener, request_timeout=3)
            observed = client.observe_record(target["record_id"],
                expected_name=target["name"], expected_domain=target["issuer_domain"])
            return observed is not None
        except AuthN8ReadError as error:
            if str(error) == "record_mismatch":
                raise ProvisioningError(409, "record_identity_mismatch") from None
            raise ProvisioningError(503, "authn8_unavailable") from None


class Broker:
    def __init__(self, store, authn8, clock=time.time):
        self.store = store
        self.authn8 = authn8
        self.clock = clock

    def authenticate(self, headers, run_id):
        run_id = canonical_id(run_id)
        if canonical_id(header_value(headers, "X-Onboarding-Run")) != run_id:
            raise ProvisioningError(401, "invalid_session")
        match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43,128})", header_value(headers, "Authorization"), flags=re.I)
        if not match:
            raise ProvisioningError(401, "invalid_session")
        record = self.store.load(run_id)
        actual_hash = hashlib.sha256(match.group(1).encode("ascii")).hexdigest()
        if (record.run_id != run_id or not record.issued_at <= self.clock() < record.expires_at or
                not hmac.compare_digest(record.token_hash, actual_hash)):
            raise ProvisioningError(401, "invalid_session")
        return record

    def handle(self, event, *, require_authorizer=False):
        method = event.get("requestContext", {}).get("http", {}).get("method") or event.get("httpMethod")
        path = event.get("rawPath") or event.get("path")
        if method != "POST" or path not in ROUTES:
            raise ProvisioningError(404, "not_found")
        headers = event.get("headers")
        # Reject missing/malformed identity sources before any secret lookup.
        if re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43,128})", header_value(headers, "Authorization"), flags=re.I) is None:
            raise ProvisioningError(401, "invalid_session")
        raw = event.get("body", "")
        if event.get("isBase64Encoded") or not isinstance(raw, str) or len(raw) > 2048:
            raise ProvisioningError(400, "invalid_request")
        try:
            body = json.loads(raw)
        except ValueError:
            raise ProvisioningError(400, "invalid_request") from None
        fields = ({"run_id", "record_id", "name", "issuer_domain"} if path == RECORD_OBSERVATION_PATH
                  else {"run_id", "name"} if path == RECORD_OTP_PATH else {"run_id"})
        if not isinstance(body, dict) or set(body) != fields:
            raise ProvisioningError(400, "invalid_request")
        run_id = canonical_id(body["run_id"])
        if path == RECORD_OTP_PATH and (not isinstance(body["name"], str) or
                re.fullmatch(r"(?:GitHub|Slack|Facebook|Google|AWS) · MFA transfer [0-9a-f]{8}", body["name"]) is None):
            raise ProvisioningError(400, "invalid_request")
        if path == RECORD_OBSERVATION_PATH:
            canonical_id(body["record_id"])
            name, domain = body["name"], body["issuer_domain"]
            if (not isinstance(name, str) or not 0 < len(name) <= 512 or name != name.strip()
                    or any(ord(c) < 32 or ord(c) == 127 for c in name)
                    or domain is not None and (not isinstance(domain, str)
                        or re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", domain) is None)):
                raise ProvisioningError(400, "invalid_request")
        record = self.authenticate(headers, run_id)
        if require_authorizer:
            authorizer = event.get("requestContext", {}).get("authorizer", {}).get("lambda", {})
            if authorizer.get("run_id") != record.run_id or authorizer.get("tester_id") != record.tester_id:
                raise ProvisioningError(403, "authorizer_context_required")
        common = {"version": 1, "run_id": record.run_id, "tester_id": record.tester_id,
                  "expires_at": record.expires_at}
        if path == "/v1/authn8/login-configuration":
            return {**common, "expected_team": record.expected_team, "otp_available": bool(record.api_token),
                    "record_group": record.record_group, "authn8": {"email": record.email, "password": record.password}}
        if path == RECORD_OBSERVATION_PATH:
            present = self.authn8.observe_record(record, body)
            if type(present) is not bool:
                raise ProvisioningError(503, "authn8_unavailable")
            # No owner/verified assertion: accessibility through a scoped token
            # alone proves neither individual ownership nor service acceptance.
            return {**common, "expected_team": record.expected_team, "record_id": body["record_id"],
                    "name": body["name"], "issuer_domain": body["issuer_domain"],
                    "present": present, "observed_at": int(self.clock())}
        if path == RECORD_OTP_PATH:
            value = self.authn8.imported_code(record, body["name"])
            canonical_id(value.get("record_id"))
            if re.fullmatch(r"[0-9]{6}", value.get("code", "")) is None:
                raise ProvisioningError(503, "authn8_unavailable")
            return {**common, **value, "expected_team": record.expected_team,
                    "name": body["name"], "observed_at": int(self.clock())}
        return {**common, "code": self.authn8.code(record)}


_runtime = None


def runtime_broker():
    global _runtime
    if _runtime is None:
        # Runtime IAM role/default credential chain; never desktop AWS keys.
        import boto3
        client = boto3.client("secretsmanager")
        _runtime = Broker(SecretValueStore(client, os.environ["MFA_SECRET_PREFIX"]), AuthN8ReadAPI())
    return _runtime


def response(status, body):
    return {"statusCode": status, "headers": {"Content-Type": "application/json", "Cache-Control": "no-store",
            "Pragma": "no-cache"}, "body": json.dumps(body)}


def lambda_handler(event, context):
    try:
        # The API front door must have authenticated the same run/member. The
        # broker still validates the bearer independently against AWSCURRENT.
        authorizer = event.get("requestContext", {}).get("authorizer", {}).get("lambda", {})
        run_id = canonical_id(header_value(event.get("headers"), "X-Onboarding-Run"))
        if authorizer.get("run_id") != run_id or not authorizer.get("tester_id"):
            raise ProvisioningError(403, "authorizer_context_required")
        broker = runtime_broker()
        return response(200, broker.handle(event, require_authorizer=True))
    except ProvisioningError as error:
        return response(error.status, {"error": error.code})
    except Exception:
        # Top-level service boundary: sanitized failure, never event/SDK logs.
        return response(503, {"error": "provisioning_unavailable"})


def authorizer_handler(event, context):
    try:
        if (event.get("version") != "2.0" or event.get("type") != "REQUEST" or
                event.get("requestContext", {}).get("http", {}).get("method") != "POST" or
                event.get("rawPath") not in ROUTES):
            return {"isAuthorized": False}
        headers = event.get("headers")
        run_id = canonical_id(header_value(headers, "X-Onboarding-Run"))
        record = runtime_broker().authenticate(headers, run_id)
        return {"isAuthorized": True, "context": {"run_id": record.run_id, "tester_id": record.tester_id}}
    except Exception:
        # A denial must not disclose credentials, existence, expiry or errors.
        return {"isAuthorized": False}
