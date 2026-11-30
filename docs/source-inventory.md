# Source account inventory

The native Sources screen can now request a complete Duo account inventory and
let the tester select supported third-party accounts. This is metadata-only
preparation, not a completed AuthN8 migration.

- The phone bridge opens Duo only after App Library and app-identity checks.
- The list scanner verifies its account count and measured scrolling coverage.
  A partial or uncertain scan returns a fixed error with no partial account list.
- Duplicate cards retain separate selectors and occurrence numbers. Scan IDs
  are local to the current inventory; they are not persistent AuthN8 account IDs.
- The third-party label identifies an OTP account, not proof of an exportable
  TOTP seed. Unknown factors remain unselectable. GitHub, Facebook and Google
  issuer labels are recognized for the requested source-service test scope.
- Account names may be shown locally to the tester. OTPs, setup keys, raw OCR,
  QR payloads and raw exceptions are excluded from inventory output.
- Phone loss, cancellation, a new scan, or assignment cancellation clears the
  selection. Late subprocess callbacks cannot restore an obsolete selection.
- Selected records can be saved in a [per-account plan](migration-recovery.md).
  The native plaintext-extractor launch path has been removed. Per-service
  re-enrollment, AuthN8 write, ownership and fresh-code acceptance are still
  required before these selections can become verified results.

Microsoft and Google Authenticator account-list adapters are not implemented by
this increment. Their app discovery/missing-app checks remain separate.

Validation: metadata/duplicate/privacy/connection tests and native selection and
cancellation fixtures passed. Real phone list coverage and interaction still
need a live test after the current Mac permission/assignment blockers are cleared.
