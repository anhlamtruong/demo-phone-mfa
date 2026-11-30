"""Exercise a deployed broker using only a disposable, PUBLIC synthetic fixture.

This command accepts public fixture IDs only. It never accepts or prints an
actual password, private invitation, API token, code, or response body. Create
the matching short-lived fixture through the owner's AWS administration tools,
then revoke it and run --revoked. It does not sign in to AuthN8.
"""

import argparse
import hashlib
import json
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID


PUBLIC_TEAM = "Public fixture only - no AuthN8 account"
PUBLIC_EMAIL = "public-fixture@example.invalid"
PUBLIC_PASSWORD = "PUBLIC_FIXTURE_NOT_A_REAL_AUTHN8_PASSWORD"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def public_fixture_ticket(run_id):
    return hashlib.sha256(("demo-phone-mfa-public-fixture:" + run_id).encode()).hexdigest()


def canonical_uuid(raw):
    parsed = str(UUID(raw))
    if parsed != raw:
        raise ValueError("noncanonical fixture ID")
    return parsed


def endpoint(raw):
    value = urlsplit(raw)
    if (value.scheme != "https" or value.username or value.password or value.query or value.fragment
            or value.path not in {"", "/"} or value.port is not None
            or not value.hostname or not value.hostname.endswith(".execute-api.us-east-1.amazonaws.com")):
        raise ValueError("expected the deployed us-east-1 HTTPS API endpoint")
    return raw.rstrip("/")


def run_checks(base, run_id, tester_id, *, revoked=False):
    opener = build_opener(NoRedirect())
    ticket = public_fixture_ticket(run_id)
    authenticated = {"Authorization": "Bearer " + ticket, "X-Onboarding-Run": run_id}
    results = []

    def check(name, path, expected_status, headers=None, body=None, method="POST", validate=None):
        # Stay below the pilot's two-request/second throttle. Do not retry a
        # failure into a passing result or print the server response on failure.
        time.sleep(0.6)
        payload = json.dumps({"run_id": run_id} if body is None else body).encode()
        request = Request(base + "/v1/authn8/" + path, data=payload if method == "POST" else None,
            method=method, headers={"Content-Type": "application/json", "Accept": "application/json", **(headers or {})})
        try:
            response = opener.open(request, timeout=25)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read(16385)
            status = response.status
            response_headers = response.headers
        try:
            data = json.loads(raw) if len(raw) <= 16384 else None
        except ValueError:
            data = None
        passed = status == expected_status
        if validate is not None:
            passed = passed and validate(data, response_headers)
        if status != 200:
            passed = passed and isinstance(data, dict) and set(data).issubset({"message", "error"})
        results.append({"check": name, "status": status, "passed": passed})

    if revoked:
        check("revoked assignment denied immediately", "login-configuration", 403, authenticated)
    else:
        def valid_login(data, headers):
            return (isinstance(data, dict) and set(data) == {"version", "run_id", "tester_id", "expires_at", "expected_team", "otp_available", "authn8"}
                and data["version"] == 1 and data["run_id"] == run_id and data["tester_id"] == tester_id
                and isinstance(data["expires_at"], int) and time.time() < data["expires_at"] <= time.time() + 600
                and data["expected_team"] == PUBLIC_TEAM and data["otp_available"] is False
                and data["authn8"] == {"email": PUBLIC_EMAIL, "password": PUBLIC_PASSWORD}
                and headers.get("Cache-Control") == "no-store" and headers.get("Pragma") == "no-cache")

        check("anonymous login denied", "login-configuration", 401)
        check("anonymous OTP denied", "otp", 401)
        check("missing run header denied", "login-configuration", 401, {"Authorization": "Bearer " + ticket})
        check("wrong ticket denied", "login-configuration", 403,
            {**authenticated, "Authorization": "Bearer " + "x" * 64})
        check("assigned fixture login and no-store", "login-configuration", 200, authenticated, validate=valid_login)
        check("cross-run body denied", "login-configuration", 401, authenticated,
            {"run_id": "00000000-0000-4000-8000-000000000001"})
        check("extra request fields denied", "login-configuration", 400, authenticated,
            {"run_id": run_id, "secret_arn": "public-invalid-override"})
        check("unconfigured OTP fails safely", "otp", 503, authenticated,
            validate=lambda data, _: data == {"error": "otp_not_configured"})
        check("unconfigured GET route denied", "login-configuration", 404, authenticated, method="GET")
    return {"real_authn8_login_tested": False, "checks": results, "passed": all(x["passed"] for x in results)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, type=endpoint)
    parser.add_argument("--public-fixture-run", required=True, type=canonical_uuid)
    parser.add_argument("--public-fixture-tester", required=True, type=canonical_uuid)
    parser.add_argument("--revoked", action="store_true")
    args = parser.parse_args()
    try:
        result = run_checks(args.endpoint, args.public_fixture_run, args.public_fixture_tester, revoked=args.revoked)
    except (URLError, OSError, ValueError):
        print(json.dumps({"passed": False, "error": "Fixture HTTP check could not finish; response suppressed"}))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
