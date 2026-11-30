# App-owned service sign-in flow

The owner clarified that the native app must drive the workflow: use supplied
Facebook/GitHub/Google credentials, invoke phone-harness only on a TOTP challenge,
then continue to authenticator setup and AuthN8. Manual fallback is a last resort,
not a substitute for implementing a supported step.

The first app-owned stage is now implemented in source:

- A service-login screen imports only the supported credential fields from an
  explicitly selected file, or accepts a secure per-service entry. File contents
  are never executed or logged. Passwords remain in this app session's memory.
- A native Chrome driver opens a marked window in the selected tester profile,
  reuses an existing source session where possible, and binds to that window/tab.
  It checks the actual HTTPS page and omnibox before any credential write.
- The controller handles username, password, combined login and TOTP stages.
  It does not request a phone code until the service presents a TOTP challenge.
- The phone request is carried over stdin to the bundled helper. It selects one
  exact service/account match from the observed Duo list, confirms a fresh cycle,
  and returns a short-lived code bound to the request ID and account digest.
  Ambiguous matches stop; no first-match guessing is used.
- The app verifies source identity, then opens that service's security settings.
  This stage does not claim that a new factor has been added or migrated.
- Pause/Cancel stop pending helper work and invalidate late browser/code replies.
  A changed browser context cannot receive the previously requested code.

The authenticator-enrollment controller, transient QR/secret capture, AuthN8
import, and fresh-code service acceptance still require implementation and live
verification. The current service stage ends at identity-verified security
navigation; it must not be reported as full migration success.

The destination investigation proved a separate path using a public fixture:
AuthN8 accepted an `otpauth://` URI, stored the fixture under the owner, and both
REST and MCP returned codes matching the reference TOTP. The existing tokens
were scoped to group Test; assigning only the public fixture to that owner-only
group made it visible. This is destination capability evidence, not real-account
migration. Normal-profile fallback was used for that investigation; Incognito
acceptance remains separate.
