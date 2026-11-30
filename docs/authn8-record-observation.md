# Exact AuthN8 record observation

`backend/authn8_read.py` provides the metadata-only read component for the staged
broker record-observation route. It is not bundled into the phone subprocess,
and the native app does not receive an AuthN8 API token through this change.

The implementation uses the documented fixed HTTPS API origin and only `GET
/me` and `GET /accounts`. The [official API guide](https://authn8.com/knowledge-base/how-to-create-an-api-token)
documents those routes. The [official client types](https://github.com/authn8/mcp-server/blob/main/src/client.ts)
describe the token and account metadata fields. Live reads on the current
owner-provided token confirmed the same response envelopes; no OTP was requested.

- A requested record ID must be a canonical UUID. Name or issuer substring
  matching is not allowed, including a match such as `Facebook` for a different
  account's full label.
- The matching ID must have exactly the expected label and issuer domain.
  Duplicate IDs and malformed records invalidate the observation. Duplicate
  labels are resolved only by the caller's exact, already-observed record ID.
- The token's business must match the assigned business. An expected group-ID
  set can be pinned by the trusted caller; it must match exactly when supplied.
  Token context is read before and after the account list to detect changes.
- Reads bypass caches. The client does not follow redirects, accept a supplied
  API host, generate OTPs, or mutate accounts. Errors and object representations
  exclude tokens and account labels.

The returned `RecordObservation` means only that the token can currently access
that exact record. The API fields do **not** establish the individual owner,
that this run created the record, or that its code works at the source service.
An import receipt, observed owner and fresh-code acceptance remain necessary
before the native journal can advance to Verified. The protected broker route
and typed Swift client are implemented and tested against a shared public
fixture; deployment and real import-controller orchestration remain pending.

The old QR helper's name-substring verifier was removed. The legacy extractor
can still display its manual QR, but now explicitly leaves `authn8_imported`
false; it cannot claim import confirmation from a name lookup. The installed
MFA Demo binary and its sessions were not changed.

Validation uses public fixture records for exact ID/name/domain matching,
duplicate rejection, wrong business/scope, context changes, expiry, no cache,
redacted errors and redirect rejection. A live metadata-only read confirmed
Alan's Team, one scoped group and zero visible accounts. These are read-client
checks, not a completed migration or visibility-isolation test.
