"""Owner-only read check for a token scoped to one bootstrap record.

The token is entered without echo. This command outputs only a record ID,
counts and fixed error codes; it never prints a token, OTP, seed or API body.
It does not certify the token's future scope or an AuthN8 member's ownership.
"""

import getpass
import json
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener

try:
    from .handler import NoRedirect
except ImportError:
    from handler import NoRedirect


class BootstrapInspectionError(Exception):
    pass


def account_id_from_response(value):
    if isinstance(value, dict):
        if "success" in value and value["success"] is not True:
            raise BootstrapInspectionError("api_rejected_request")
        if "data" in value:
            value = value["data"]
        elif "accounts" in value:
            value = value["accounts"]
    if isinstance(value, dict) and "accounts" in value:
        value = value["accounts"]
    if not isinstance(value, list):
        raise BootstrapInspectionError("unsupported_accounts_response")
    if len(value) != 1:
        raise BootstrapInspectionError("expected_exactly_one_bootstrap_record")
    record = value[0]
    if not isinstance(record, dict):
        raise BootstrapInspectionError("unsupported_accounts_response")
    identifiers = [v for k, v in record.items() if k.lower() in {"id", "accountid"}]
    if (not identifiers or any(not isinstance(v, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", v) is None for v in identifiers)
            or len(set(identifiers)) != 1):
        raise BootstrapInspectionError("unsupported_or_conflicting_account_id")
    return identifiers[0]


def inspect(token, opener=None):
    if (not isinstance(token, str) or not token.startswith(("ak_", "pat_")) or not token.isascii()
            or any(c.isspace() or ord(c) < 32 for c in token)):
        raise BootstrapInspectionError("invalid_api_token_format")
    request = Request("https://api.authn8.com/api/v1/accounts", method="GET",
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
    try:
        with (opener or build_opener(NoRedirect())).open(request, timeout=15) as response:
            if response.status != 200:
                raise BootstrapInspectionError("api_access_failed")
            raw = response.read(65537)
            if len(raw) > 65536:
                raise BootstrapInspectionError("oversized_api_response")
        result = json.loads(raw)
    except HTTPError as error:
        if error.code in {401, 403}:
            raise BootstrapInspectionError("check_api_entitlement_token_and_group_scope") from None
        raise BootstrapInspectionError("api_access_failed") from None
    except (URLError, TimeoutError, OSError, ValueError):
        raise BootstrapInspectionError("api_response_unavailable") from None
    return {"bootstrap_account_id": account_id_from_response(result), "visible_record_count": 1,
            "token_scope_verified": False, "otp_read": False}


def main():
    try:
        token = getpass.getpass("AuthN8 token scoped to one bootstrap record (hidden): ")
        result = inspect(token)
        print(json.dumps(result))
        return 0
    except BootstrapInspectionError as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1
    except Exception:
        print(json.dumps({"error": "bootstrap_inspection_failed"}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
