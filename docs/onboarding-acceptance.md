# Onboarding acceptance evidence

This matrix tracks the full owner goal. Source increments, fixtures and a green
checklist are not completed real migration. AuthN8 defaults to Chrome Incognito;
the owner has also authorized an explicitly labelled normal-profile fallback
when Incognito cannot work. That fallback still requires exact assigned identity
verification. The explicit mode switch is implemented; its live fallback flow
is not yet verified. Existing sessions may be reused for
source services.
Testers do not enter AuthN8 credentials: an administrator provisions them through
Secrets Manager and a private assignment link.

| Requirement | Current evidence | Missing acceptance |
| --- | --- | --- |
| Native checklist and grant actions | Scoped stale-build permission repair verified; current app's Accessibility and Screen Recording probes turned green; Profile 17 extension/Incognito metadata checks passed | Verify final integrated grants on both Macs |
| Live phone readiness | Five-second checks and twenty-second freshness bound; automatic Mirroring launch and inline lock/wait instructions; new on-screen-window check returned `not-visible` on the affected Mac; source scans require fresh readiness | Render latest desktop guidance; test off-desktop/recovery and interruption through the compiled app, then on both Macs |
| Assigned credentials without tester entry | Native link/client, encrypted enrollment cache, expiry/retry/cancel tests; real owner-provided config stored privately in AWS, delivered to current Mac and restored from Keychain | Repeat private assignment/restore verification on second Mac |
| AWS backend | Owner-approved stack reached CREATE_COMPLETE, all 15 resources stable; 10 live fixture HTTP checks and native Swift retrieval pass; lint/Guard/pre-deploy pass | Real private assignment delivery and production lifecycle controls |
| Cloud data ownership | Deployed IAM/invoke/route policies read back; run/member binding and no-cache revocation verified with a public fixture; private delivery outside runtime scope | Real separately assigned Member identities and end-to-end ownership/isolation |
| Automatic Member provisioning | Owner requested automatic Member creation for later onboarding; live AuthN8 MCP exposes only whoami/list_accounts/get_otp | Supported Admin provisioning path and required invitation/activation handoff; first phase uses existing account |
| Cold AuthN8 sign-in | `2c7d680` native app submitted assigned credentials from a signed-out Incognito page and verified exact email and owner-approved Alan's Team | Repeat on final build and second tester/Mac; validate required challenge routes |
| API OTP bootstrap | Strict mock transport/response tests; API tokens stay server-side | Premium access, actual token/group scope, exact account ID and live API schema/acceptance |
| Official extension | Chrome 158 parser fixed and read-only Profile 17 probe confirms configured enabled + Incognito allowed; installed-source evidence for in-page Save prompt; earlier manual public QR import; browser policy still blocks settings/package surfaces | Observe latest app readiness, authenticated extension session, allowed automatic import and ownership; configuration is not session proof |
| Fresh-Mac route | Runtime preparer pins Python archive/wheel hashes; bundled imports pass after relocation with spaces and unavailable host PATH; native bundled dispatch and explicit browser-mode switch have regression coverage | Build and inspect runtime-inclusive app; implement web-import route; verify on a fresh macOS user with no old runtime/tools/cookies |
| Three source apps | Discovery bridge and reversible pre-scan skips; live scan preserved owner-selected Microsoft/Google skips; observed Duo's image-logo layout with Accounts (25), now recognized before navigation | Reliable live installed/missing/locked classification; resume full Duo scan once Mirroring is on the active desktop; skipped apps remain broader acceptance work |
| Selected source accounts | Hardcoded account plan removed; Duo metadata inventory and selection UI implemented, duplicate cards retained, unknown factors unselectable; cancellation/lost-connection tests pass | Observe complete real Duo inventory; implement Microsoft/Google account adapters; carry selected accounts into verified migration workflow |
| Supported migration methods | Google export and Duo re-enrollment requirements documented | Implement and observe each supported path; distinguish Microsoft TOTP from nonportable factors |
| Credential-change handoff | Required by goal; new incomplete readiness cannot start extraction | Working pause/continue controls and tester-performed entry/confirmation/submission |
| Real per-account success | UI does not promote local extraction, record presence or exit 0 to verified; old name-substring verifier removed; exact-record reader connected to a staged protected broker route and typed Swift client with shared-fixture tests | Deploy and test the route; connect real import-controller receipt; observe owner and fresh AuthN8 code accepted by the exact source service |
| Recovery/idempotence | Assignment/sign-in retry guards plus persisted per-account plan, revision locks, one-use import permit, cancellation and uncertain-operation reconciliation tests | Connect real service/import adapters to the journal; prove no duplicate import or repeated credential rotation under actual interruption |
| Privacy | Native onboarding does not launch the legacy plaintext extractor or parse `.env`/raw extractor logs; checkpoint schema excludes secrets; telemetry opt-out; isolated temporary phone capture/helper directory cleaned on exit | Verify real secret transfer, extension cleanup and session isolation end-to-end |
| Two independent testers/Macs | Test fixtures exercise run/member isolation; no second-Mac runtime evidence | Execute both real observed test runs, prove visibility isolation and proper cleanup |

The original installed app remains separate from the staged source while the
integrated flow is incomplete. Do not use the old one-click Facebook login result
as evidence of AuthN8 migration or of this expanded onboarding goal.

`scripts/build_onboarding_app.py` builds a separate `com.demo.mfa.onboarding`
development bundle with the `mfademo` URL scheme, scoped Keychain service and its
own phone bridge scripts. The old granted app, Preview, .env and phone/poller
controls are not overwritten. The builder requires a reviewed clean revision
and refuses to replace an existing output. It records source/binary hashes and
verifies code signatures. With ad-hoc signing, changed binaries may still require
new OS grants. The default builder now includes a verified private phone runtime;
`--development-runtime` retains the old host-dependent path explicitly. The new
artifact is not notarized, and a fresh second-Mac run has not been performed.

For private owner intake, File > Open Assigned Link accepts the supplied link in
a secure text field. It uses the same invitation validation and fixed issuer as
the OS URL handler. This optional setup route avoids putting the private link in
a browser address bar or command history; tester username/password input is not
part of onboarding.

## Owner preparation before real operations

Current owner-directed first phase: use this Mac and the existing AuthN8 account
with team label `Alan's Team` (owner approved the observed existing team after
the initial `Test` mismatch); do not require new Members or new sign-in 2FA/bootstrap
setup for this phase. The owner supplied credentials privately and approved the
onboarding app's OS/profile grants. Existing factors must remain in place, and
Duo may supply ordinary sign-in codes when the phone is available. New-factor
entry/confirmation still requires a tester handoff. Automatic AuthN8 Member
creation is a requested follow-up; an internal tester UUID is not a created
AuthN8 Member. Multi-Mac isolation remains unproven and is not covered by this
one-Mac phase.

The latest research targets **no developer preparation** on a fresh tester Mac,
not zero OS or account confirmations. The public AuthN8 MCP has read/OTP tools
only and cannot import Duo. The supported reduced-setup route is source-service
re-enrollment followed by AuthN8 web import and a fresh-code acceptance check.
Its implementation and acceptance gaps are recorded in
[the fresh-Mac plan](fresh-mac-onboarding.md).

Explain the needed preparation before asking the owner/tester to perform a real
step. Wait for readiness on the dependent live operations; independent code and
public-fixture tests can continue. Required preparation has been communicated:

- AuthN8 REST API entitlement (Premium or an eligible existing plan), capacity
  for the owner and two separate Member identities, and separate Member logins.
- Each Member's own sign-in TOTP bootstrap record, exact account ID and narrowly
  scoped API token, entered privately through administrator tooling into Secrets
  Manager. No credential, token, seed or OTP is sent through chat or this issue.
- Two Macs/testers with Chrome and working phone/Mirroring connections. Required
  app/browser permissions are granted through the visible setup checklist.
- Selected source test accounts for each tester, available service credentials
  and recovery methods, and tester availability for credential-change entry,
  confirmation and submission. Missing authenticator apps are skipped.

The unsandboxed pilot's Chrome metadata access uses a standard macOS folder
picker for the expected Chrome folder. It is checked by reading the actual
catalog on each refresh and is not claimed to persist after the process exits.
Cancelling the picker was observed to return to the checklist without granting
access. The successful native-grant path still needs owner/tester confirmation
and live verification; unit fixtures are not OS permission evidence.

![Native Setup Checklist Preview](screenshots/setup-checklist-onboarding-preview.png)

This is the separate `com.demo.mfa.onboarding-preview` bundle with no real tester
assignment or OS grants. Red checks show that actual state; they do not mean the
existing granted MFA Demo app lost its permissions. The screenshot contains no
private account, credential, code or QR payload. Preview was closed after capture.

Latest layout, build `3c7b0d6`, rendered on this Mac with no assignment loaded:

![Updated native Setup Checklist Preview](screenshots/setup-checklist-preview-3c7b0d6.jpg)

The normal-profile switch was exercised and switched back to Incognito. Its
visible mode and required checklist row changed correctly. This only verifies
the UI transition, not a live authenticated fallback. The latest tester build
has not replaced the session awaiting the owner's macOS authentication.
