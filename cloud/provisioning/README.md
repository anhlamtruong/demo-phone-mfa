# AuthN8 credential provisioning

Tester requirement: install/open the assigned app, grant required device/browser
access, and observe the migration. Testers do not type AuthN8 usernames,
passwords, or API tokens. AuthN8 runs in Incognito for every migration.

This directory contains the server-side credential/OTP broker. The native client
receives assigned links, restores enrollment from Keychain, and requests login
configuration/OTP. Automatic browser login, deployment and live end-to-end
verification are not complete yet. No real secret or cloud resource has been
created by this source increment.

## Assignment flow

1. An administrator prepares a separate AuthN8 Member identity and Secrets
   Manager record for each tester. Both Members may belong to one AuthN8 team.
2. The tester's private download/onboarding link supplies an expiring enrollment
   credential. It is not public installer configuration. The current broker
   permits reuse within its configured test window and does not claim single-use
   or device binding; those require additional enrollment-state controls.
3. The desktop calls the broker over HTTPS. The server validates the assignment,
   expiry and bearer credential before returning that tester's login configuration.
4. The app fills the assigned email/password in its bound AuthN8 Incognito window.
   When AuthN8 requests 2FA, the broker reads the current OTP from AuthN8's
   documented API using the account ID stored in the same assigned secret.
5. AuthN8 API tokens and AWS credentials stay server-side. The eventual desktop
   enrollment client retains only its own enrollment/session material in Keychain;
   primary credentials remain transient for sign-in. No AuthN8 password form is
   part of tester onboarding.

The AuthN8 read API requires Premium or above. This is independent from the AWS
provisioning service. Buying a plan or creating a real authentication credential
remains an owner/admin action. Keep independent recovery access to AuthN8.

## Server contract

Both routes accept POST with a private `Authorization: Bearer ...` header and
JSON containing only `run_id`. The native client also sends `X-Onboarding-Run`
for the API front-door authorizer. Run and tester IDs are canonical UUIDs.

| Route | Authorized response |
| --- | --- |
| `/v1/authn8/login-configuration` | Run/tester IDs, expiry, intended team, assigned email/password, whether OTP retrieval is configured |
| `/v1/authn8/otp` | Run/tester IDs, expiry and current six-digit code |

Clients cannot supply a different secret ARN, account ID, AuthN8 endpoint or team.
Responses are `no-store`. Errors expose fixed codes only. The broker does not log
events, SDK exceptions, credentials or upstream response bodies.

Secrets Manager names use `MFA_SECRET_PREFIX/<run UUID>`. The server retrieves
`AWSCURRENT` with `GetSecretValue`; it never enumerates unrelated secrets.
Each secret is a JSON record with:

- `version` = 1, `run_id`, `tester_id`, `expected_team`;
- `issued_at`, `expires_at`: UTC epoch seconds; maximum invitation lifetime 24 hours;
- `enrollment_token_sha256`: lowercase SHA-256 of the private enrollment credential;
- `authn8.email`, `authn8.password`;
- optional paired `authn8.api_token`, `authn8.otp_account_id`.

Actual values must be provisioned through the owner's authenticated AWS tools,
not committed files, chat, issue comments or app binaries. Use a group-scoped
AuthN8 API token for the bootstrap entry, with an appropriate expiry.

## Deployment requirements still outstanding

- The AWS connection has been restored and its identity verified. Initial
  metadata inspection in the planned `us-east-1` region found no matching
  AuthN8/project secret names or `demo-phone-mfa-onboarding` stack. Verify the
  exact secret resources/configuration before deployment; no secret values
  were read during that inspection.
- Configure an authenticated, throttled HTTPS front door. Do not deploy a public
  unauthenticated function URL or use the private enrollment code as a public app
  constant. Keep request/response-body logging disabled for secret-bearing routes.
- Create a scoped runtime execution role. Generate its baseline policy from the
  actual source using `bash scripts/generate_provisioning_policy.sh`; review and
  refine resource ARNs before applying. No policy is uploaded by this script.
- Add the administrator-only issuance/revocation and session-renewal flow. An
  expired link requests renewed assignment, not AuthN8 credentials.
- Verify actual AuthN8 API response schema with a public disposable fixture. The
  response decoder currently accepts only a strict `code` or `data.code` string,
  rejects negative/conflicting/mismatched responses, and has mock evidence only.
- Test both independent Macs/tester identities, correct team ownership, Incognito
  login, extension authentication/import and real service acceptance.

## Local validation

From the repository root:

```sh
python -m unittest tests.test_provisioning_broker
bash scripts/test_swift.sh
```

These tests use public fixtures and mocked AWS/HTTP clients. They are not evidence
of deployment, real secret access or completed migration.

## Native invitation contract

The installed app registers `mfademo://enroll/<canonical-run-UUID>#<private-token>`.
The invitation contains no broker URL: the trusted public HTTPS broker base is
packaged under `MFAProvisioningBaseURL` in the app's Info.plist after deployment.
The client rejects endpoint overrides, query-carried credentials, redirects,
cookie-based broker authentication, a different run/member, expired responses
and late responses from cancelled or superseded requests.

Only the enrollment credential and pinned member/team metadata are stored in
Keychain, scoped to that broker issuer. AuthN8 passwords are transient and API
tokens stay on the server. Replacing a tester assignment clears the prior active
cache before a new configuration can be accepted. Restoring an assignment pins
the original member/email/team; transient network errors offer retry without
asking for AuthN8 credentials. Receiving configuration does not prove browser
authentication or extension readiness.

References:
[AWS Secrets Manager SDK retrieval](https://docs.aws.amazon.com/secretsmanager/latest/userguide/retrieving-secrets-python-sdk.html),
[AuthN8 API tokens and OTP routes](https://authn8.com/knowledge-base/how-to-create-an-api-token).
