"""Uncached, metadata-only observations from the published AuthN8 REST API.

An accessible record is not evidence of ownership, creation by this run, or a
working factor. Those require the browser receipt and source-service acceptance.
No endpoint here generates an OTP or changes an account.
"""

from dataclasses import dataclass
from datetime import datetime
import json
import re
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID


API_BASE = "https://api.authn8.com/api/v1"
MAX_BODY = 1_048_576


class AuthN8ReadError(Exception):
    """Only fixed reason codes escape the transport or response parser."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def _label(value, *, nullable=False):
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or not value or len(value) > 512
            or value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise AuthN8ReadError("invalid_response")
    return value


def _uuid(value):
    if not isinstance(value, str):
        raise AuthN8ReadError("invalid_record_id")
    try:
        if str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise AuthN8ReadError("invalid_record_id") from None
    return value


@dataclass(frozen=True, repr=False)
class TokenContext:
    business: str
    token_name: str
    scoped_group_ids: frozenset[str]
    expires_at: str | None

    def __repr__(self):
        return "TokenContext(metadata_redacted)"


@dataclass(frozen=True, repr=False)
class AccountMetadata:
    id: str
    name: str
    issuer_domain: str | None

    def __repr__(self):
        return "AccountMetadata(redacted)"


@dataclass(frozen=True, repr=False)
class RecordObservation:
    context: TokenContext
    account: AccountMetadata
    observed_at: float

    def __repr__(self):
        return "RecordObservation(metadata_only)"


class AuthN8ReadClient:
    def __init__(self, token, expected_business, *, expected_group_ids=None, opener=None,
                 clock=time.time, request_timeout=10):
        if not isinstance(token, str) or re.fullmatch(r"(?:ak|pat)_[A-Za-z0-9_-]{8,512}", token) is None:
            raise AuthN8ReadError("invalid_token")
        self._token = token
        self._business = _label(expected_business)
        self._groups = None if expected_group_ids is None else frozenset(_uuid(x) for x in expected_group_ids)
        self._opener = opener or build_opener(NoRedirect())
        self._clock = clock
        if not isinstance(request_timeout, (int, float)) or not 0 < request_timeout <= 10:
            raise AuthN8ReadError("invalid_timeout")
        self._timeout = request_timeout

    def __repr__(self):
        return "AuthN8ReadClient(redacted)"

    def _get(self, route):
        # Routes are internal constants. No browser URL, caller-provided host,
        # redirects, cookies, proxy account names or OTP endpoints are used.
        if route not in {"me", "accounts"}:
            raise AuthN8ReadError("invalid_route")
        request = Request(API_BASE + "/" + route, headers={
            "Authorization": "Bearer " + self._token,
            "Accept": "application/json", "Cache-Control": "no-store"}, method="GET")
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200 or response.geturl() != request.full_url:
                    raise AuthN8ReadError("invalid_response")
                body = response.read(MAX_BODY + 1)
                if len(body) > MAX_BODY:
                    raise AuthN8ReadError("response_too_large")
                data = json.loads(body)
        except HTTPError as error:
            code = "unauthorized" if error.code in {401, 403} else "rate_limited" if error.code == 429 else "request_failed"
            raise AuthN8ReadError(code) from None
        except (URLError, OSError, TimeoutError, ValueError):
            raise AuthN8ReadError("request_failed") from None
        if not isinstance(data, dict):
            raise AuthN8ReadError("invalid_response")
        return data

    def token_context(self):
        data = self._get("me")
        business = _label(data.get("businessName"))
        if business != self._business:
            raise AuthN8ReadError("wrong_business")
        groups = data.get("scopedGroups")
        if not isinstance(groups, list) or len(groups) > 10000:
            raise AuthN8ReadError("invalid_response")
        group_ids = []
        for group in groups:
            if not isinstance(group, dict):
                raise AuthN8ReadError("invalid_response")
            group_ids.append(_uuid(group.get("id")))
        if len(group_ids) != len(set(group_ids)):
            raise AuthN8ReadError("invalid_response")
        if self._groups is not None and frozenset(group_ids) != self._groups:
            raise AuthN8ReadError("wrong_scope")
        expiry = data.get("expiresAt")
        if expiry is not None:
            try:
                parsed = datetime.fromisoformat(_label(expiry).replace("Z", "+00:00"))
                if parsed.tzinfo is None or parsed.timestamp() <= self._clock():
                    raise ValueError()
            except (ValueError, TypeError, OverflowError):
                raise AuthN8ReadError("expired_token") from None
        return TokenContext(business, _label(data.get("tokenName")), frozenset(group_ids), expiry)

    def accounts(self):
        raw = self._get("accounts").get("accounts")
        if not isinstance(raw, list) or len(raw) > 10000:
            raise AuthN8ReadError("invalid_response")
        records = []
        for item in raw:
            if not isinstance(item, dict):
                raise AuthN8ReadError("invalid_response")
            domain = _label(item.get("issuerDomain"), nullable=True)
            if domain is not None and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", domain) is None:
                raise AuthN8ReadError("invalid_response")
            records.append(AccountMetadata(_uuid(item.get("id")), _label(item.get("name")), domain))
        if len({record.id for record in records}) != len(records):
            raise AuthN8ReadError("duplicate_record_id")
        return tuple(records)

    def observe_record(self, record_id, *, expected_name, expected_domain):
        record_id = _uuid(record_id)
        expected_name = _label(expected_name)
        expected_domain = _label(expected_domain, nullable=True)
        before = self.token_context()
        records = self.accounts()
        after = self.token_context()
        if after != before:
            raise AuthN8ReadError("context_changed")
        record = next((record for record in records if record.id == record_id), None)
        if record is None:
            return None
        if record.name != expected_name or record.issuer_domain != expected_domain:
            raise AuthN8ReadError("record_mismatch")
        return RecordObservation(after, record, self._clock())
