# AuthN8 credential provisioning

Tester requirement: install/open the assigned app, grant required device/browser
access, and observe the migration. Testers do not type AuthN8 usernames,
passwords, or API tokens. AuthN8 runs in Incognito for every migration.

This directory contains the server-side credential/OTP broker and its authenticated
CloudFormation stack. The native client
receives assigned links, restores enrollment from Keychain, and requests login
configuration/OTP. The owner-approved login/OTP stack is deployed. The current
one-Mac phase has restored a private real assignment and the native app completed
a signed-out Incognito login with exact identity and Alan's Team checks.
Extension-session, import and both-Mac acceptance remain incomplete. The third
record-observation route is now deployed and its HTTPS/native-client read path
has been checked against the real assigned configuration.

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

Public plan preflight checked on 2026-11-30: the current Premium tier is
USD 44.99/month for up to 25 team members and 500 accounts and includes REST API.
That published tier covers the proposed owner plus two individual Member testers.
Older plans may retain API access, so inspect the team's entitlement before any
purchase. The current browser session redirected the Subscription page to sign-in;
the team's actual plan and remaining seats have **not** been verified. No purchase
was made. Sources: [pricing](https://authn8.com/pricing) and
[API entitlement](https://authn8.com/knowledge-base/how-to-create-an-api-token).

## Server contract

The deployed login/OTP routes accept POST with a private `Authorization: Bearer ...` header and
JSON containing only `run_id`. The native client also sends `X-Onboarding-Run`
for the API front-door authorizer. Run and tester IDs are canonical UUIDs.
The integration independently requires matching authorizer context and rejects a
run-ID mismatch between gateway header and body. Both functions re-read the current
assignment; only identity metadata leaves the authorizer.

| Route | Authorized response |
| --- | --- |
| `/v1/authn8/login-configuration` | Run/tester IDs, expiry, intended team, assigned email/password, OTP availability, optional assigned record group |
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
- optional paired `authn8.api_token`, `authn8.otp_account_id`;
- optional `authn8.read_api_token`, used only by the staged record-observation
  route and never returned to a tester. It is separate from sign-in OTP access.
- optional `authn8.record_group` with canonical `id` and exact `name`, paired with
  the read token. Assign a group the tester can manage; the app adds imported
  records through its visible AuthN8 session and preserves the other accounts.
  Group identity is pinned with the tester assignment. Retry resumes the saved
  import rather than creating another record.

Actual values must be provisioned through the owner's authenticated AWS tools,
not committed files, chat, issue comments or app binaries. Use a group-scoped
AuthN8 API token for the bootstrap entry, with an appropriate expiry.

### Exact-record observation

`POST /v1/authn8/record-observation` uses the same current-assignment authorizer
and requires exactly `run_id`, `record_id`, `name`, and nullable `issuer_domain`.
The server selects the read token and expected business from the assigned
Secrets Manager record. The client cannot select credentials or an API origin.
It performs only bounded metadata reads: no OTP or account mutation.

The response echoes the bound run/tester, assignment expiry, expected business,
requested exact record identity, `present`, and the observation timestamp. An
identity mismatch returns 409; unavailable configuration or upstream failures
return sanitized errors. API accessibility is not proof of individual ownership,
import creation, or a working factor. This route cannot mark an account Verified.

The Swift client uses the same cookie-free, no-redirect transport and rejects a
response for another run/tester/team/record, changed metadata, an expired
assignment, or a stale observation. The Python broker and Swift decoder share
one public JSON fixture. The import controller still needs to supply a real
receipt and connect these observations to its subsequent verification steps.

The updated template adds one authenticated route (16 resources total) and embeds
the reviewed read client into the existing Lambda source. Runtime IAM actions,
the secret namespace, KMS reference and invoke restrictions are unchanged.
The reviewed change set reached UPDATE_COMPLETE after the owner requested
continuation. All three routes use the custom authorizer and both functions are
Active. A real HTTPS/native-client test verified a bound absent-record response,
401 without authentication, and 400 for invalid/extra request fields. It did not
generate an OTP or mutate an account. This is not a completed migration.

## Stack and deployment

`template.json` is generated by `build_template.py` from the actual runtime source
and IAM Policy Autopilot output. It defines 15 new resources: two on-demand Python
Lambda handlers with separate roles, an HTTP API/custom authorizer/integration,
two authenticated POST routes, a throttled stage, two scoped invoke permissions
and three metadata-only log groups. No credential record or KMS key is created.

Python Lambda reuses this project's backend language; a Node.js web server is not
required. HTTP API provides the needed authorization/throttling without REST
usage plans. The API accepts only private assigned-client traffic; this focused
pilot stack does not include a WAF or claim a production compliance certification.

Runtime identity actions come only from IAM Policy Autopilot analysis of
`handler.py`. The builder narrows generated secret resources to
`<stack-name>/<AssignmentNamespace>/*` and KMS access to the supplied existing key.
It rejects write/enumeration/unexpected actions, so an administrator policy cannot
be substituted for either runtime role. Invoke permissions require the same
account and this API's ARN. Authorization cache TTL is zero and both the gateway
and integration bind the run/member. There is no anonymous route or function URL.

Validation completed for the current template:

- `cfn-lint` 1.61.0: zero errors, warnings or informational findings.
- `cfn-guard` 3.4.0: six project-specific controls pass. These are explicit stack
  invariants in `security.guard`, not a comprehensive managed compliance framework.
- AWS `ValidateTemplate`: accepted and reports `CAPABILITY_IAM`.
- Account-aware CREATE change set: `CREATE_COMPLETE` / `AVAILABLE`, 15 Add actions;
  `DescribeEvents` returns no `VALIDATION_ERROR` events.

Validators were installed with the owner's explicit approval into `build/validators`,
separate from the app venv. The Guard release checksum was verified. An existing
logging multi-region CloudTrail with management-event coverage was confirmed;
audit logging was not changed.

The owner explicitly approved change set `onboarding-preflight-c5a4bc601b47`.
After rechecking its canonical template hash, account, parameters and 15 Add
actions, it was executed on 2026-11-30. Stack `demo-phone-mfa-onboarding` in
`us-east-1` reached `CREATE_COMPLETE`; `DescribeEvents` reports `SUCCEEDED` with
no failed resources. All 15 resources stabilized. The packaged public endpoint is
`https://dxejzr11t5.execute-api.us-east-1.amazonaws.com`.

Deployed configuration was read back: both routes use the expected custom
authorizer, both identity headers are required, authorizer TTL is zero, runtime
roles can read only assigned secrets and decrypt through Secrets Manager with
the specified key, and Lambda invocation is scoped to this API/account.

Nine live HTTP checks passed using a short-lived public synthetic assignment:
anonymous/missing-header/wrong-ticket denial, exact assigned login response with
`no-store`, cross-run rejection, extra-field rejection, safe unconfigured-OTP
failure and GET-route rejection. The native Swift client also retrieved and
validated that same fixture through the actual gateway. After revocation, a tenth
HTTP check confirmed immediate denial. The fixture contains no real AuthN8
identity or API token and has been scheduled for recoverable deletion.

The sampled access logs contained only request ID, route and status; access and
Lambda logs contained no fixture password, email or ticket. This is evidence for
the fixture run, not a claim about untested real migration paths. See
[`aws-provisioning-2026-11-30.json`](../../docs/evidence/aws-provisioning-2026-11-30.json).

### Remaining deployment/acceptance work

- Use the scoped runtime policy generation command
  `bash scripts/generate_provisioning_policy.sh`; no policy is uploaded by it.
- Provision the real member assignments privately using the administrator helper
  described below, and complete the renewal/distribution workflow. An expired
  link requests renewed assignment, not AuthN8 credentials.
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
of deployment or completed migration. The separately recorded live checks above
exercise deployed Secrets Manager access and the HTTP authorizer with synthetic
data only.

For a future owner-provisioned **public fixture only**, the live checker is:

```sh
python -m cloud.provisioning.smoke_http --endpoint <deployed-public-endpoint> \
  --public-fixture-run <run-uuid> --public-fixture-tester <tester-uuid>
# Revoke that disposable fixture through the owner's AWS tools, then add --revoked.
```

The checker derives a deliberately public fixture ticket; it cannot test a real
private assignment. Never use its ticket convention for real credentials. It
suppresses response bodies and never signs in to AuthN8.

## Native invitation contract

The installed app registers `mfademo://enroll/<canonical-run-UUID>#<private-token>`.
The separate onboarding development build also offers File > Open Assigned Link
for private owner setup, using a secure text field rather than a browser address
bar or shell command. The field is cleared on submit/cancel; the current clipboard
is cleared only if it exactly matches the entered link. This does not erase
clipboard-manager history. No AuthN8 username/password entry form is added.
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

## Native sign-in controller

The assigned configuration feeds one transient controller per Chrome run. The
driver binds the real native Incognito toolbar, run-marked AuthN8 URL and native
window/selected-tab elements. The omnibox and web-area URL must agree. Credential
entry and submission require that exact Chrome context to be in front; every
individual accessibility mutation rechecks its context and cancellation gate.
It does not use the clipboard, page scripts, a debugging port, browser storage or
extension-package pages. Only a bound dashboard can be monitored read-only while
MFA Demo is in front.

The public password form requires the Welcome Back heading, exactly one email
field, one secure password field and one Sign In button. OTP submission requires
an observed 2FA Verification form after this controller's primary attempt. Only
the `/signin` path and unencoded descendants are supported for authentication;
an actual challenge on a different route must be observed and supported before
it can run. Settings, profile and enrollment pages cannot receive these actions.

Pause/Resume/Cancel, assignment expiry and profile changes invalidate pending
actions. Late configuration/OTP responses cannot reopen Chrome or submit a code.
Each run permits at most one password attempt and one OTP submission, including
uncertain partial failures; polling and Resume cannot silently retry them. Blank
pages, rejected credentials/codes, CAPTCHA and unexpected forms stop or pause
with a specific message. Cancelling does not sign out unrelated sessions or claim
to erase extension storage. Password cleanup is limited to the secure field
written by this driver when that exact form is still visible.

The new sign-in tests exercise the controller and public URL policy with synthetic
drivers. They do **not** prove live AX field compatibility, actual login, profile
provenance, authenticated email, extension sign-in/import or service acceptance.
Those remain in the acceptance matrix.

The setup checklist includes Chrome Profile Settings Access. Before reading
Chrome metadata the app asks the tester to select the expected Chrome folder
through `NSOpenPanel`; wrong roots are rejected. A picker callback alone cannot
make readiness pass: the app reads the actual catalog again and invalidates
readiness if that read fails. This unsandboxed pilot retains the selected URL
only for its current process and does not claim a persistent bookmark grant.
This follows Apple's [other-app data permission and file-picker guidance](https://developer.apple.com/videos/play/wwdc2023/10053/?time=1088).
Grant/read success still requires a live native test; only picker presentation,
Chrome selection and cancellation have been observed so far.

References:
[AWS Secrets Manager SDK retrieval](https://docs.aws.amazon.com/secretsmanager/latest/userguide/retrieving-secrets-python-sdk.html),
[AuthN8 API tokens and OTP routes](https://authn8.com/knowledge-base/how-to-create-an-api-token).

## Administrator-only issuance

For the current one-Mac/existing-account phase, `scripts/setup_current_authn8.py`
uses the SDK already shipped with the local AWS CLI. It verifies the AWS account,
stack and native URL handler before reading hidden prompts or a supplied env
file. It writes encrypted assignment/delivery records and passes only the
expiring invitation to the app in memory through Launch Services. The optional
read API token is stored server-side separately from sign-in OTP configuration;
it does not turn on 2FA or claim a bootstrap account exists. No new AuthN8 Member
is created by this helper. Credentials and private links are not printed.

For a token already scoped in the AuthN8 UI to a group containing only one
bootstrap record, an owner can find that record's ID without reading an OTP:

```sh
python3 -m cloud.provisioning.inspect_bootstrap
```

The token is entered using non-echo input. The helper uses GET on the fixed
AuthN8 accounts endpoint and prints only one record ID and fixed metadata. It
rejects zero/multiple records, conflicting identifiers and unsupported responses.
An account count of one does not prove future token scope: verify Scoped Groups
in AuthN8 before issuance. This helper has fixture tests, not a live API contract
test yet. If it returns an unsupported-response error, stop and report that fixed
error; do not paste the API response or token into chat.

`admin.py` is not included in either Lambda's packaged source and has separate
write privileges. In an owner-authenticated environment such as AWS CloudShell:

```sh
python -m cloud.provisioning.admin --region us-east-1 \
  --stack-name demo-phone-mfa-onboarding issue
```

It first verifies the ready stack's Project/Repository tags and exact namespace,
then reads the assigned AuthN8 member's credentials using non-echo input. This is
one-time administrator provisioning, never a tester setup form. It creates the
encrypted assignment record and a separate encrypted delivery secret. It prints
only run/tester IDs, expiry and ARNs, not passwords, API tokens or the private link.
The administrator retrieves/distributes the link through an authenticated private
channel, not issue comments. The delivery namespace is outside both runtime roles'
read scope. No local plaintext invitation/credential file is created.

`revoke <run-id>` changes only the invitation hash in the exact assigned record.
It does not delete AuthN8 records, rotate the user's password or change 2FA. Partial
issuance reports the owned partial ARN and requires explicit admin recovery; it
never deletes data as rollback. Administrative IAM must be generated separately
from `admin.py` with IAM Policy Autopilot and must not be attached to runtime roles.
