# Onboarding acceptance evidence

This matrix tracks the full owner goal. Source increments, fixtures and a green
checklist are not completed real migration. AuthN8 must use Chrome Incognito for
every migration; existing sessions may be reused only for source services.
Testers do not enter AuthN8 credentials: an administrator provisions them through
Secrets Manager and a private assignment link.

| Requirement | Current evidence | Missing acceptance |
| --- | --- | --- |
| Native checklist and grant actions | Earlier installed UI/permission repair observed; new source compiles and has state tests | Inspect final integrated UI and grant handling on both tester Macs |
| Assigned credentials without tester entry | Native link/client, encrypted enrollment cache, expiry/retry/cancel tests; tester credential form removed | Live private assignment delivery, Keychain restore and broker integration |
| AWS backend | Authenticated API/roles/template; lint 0 findings; six Guard controls pass; service parse and pre-deploy validation pass | Owner approval to execute the 15-Add change set; actual stabilization and API smoke tests |
| Cloud data ownership | Runtime read namespace/key scopes; private delivery outside runtime scope; cross-run/member rejection tests | Real separately assigned Member identities and verified resource policies |
| Cold AuthN8 sign-in | Bound real-Incognito launch, documented fields, broker login/OTP contract | Automatic native primary/OTP interaction and observed correct browser email/team |
| API OTP bootstrap | Strict mock transport/response tests; API tokens stay server-side | Premium access, actual token/group scope, exact account ID and live API schema/acceptance |
| Official extension | Installed-source evidence for supported in-page Save prompt; earlier manual public QR import | Actual Incognito permission/session, allowed automatic trigger/import and ownership verification |
| Three source apps | Discovery bridge, evidence classification, cancellation and privacy tests | Reliable live installed/missing/locked classification; current Duo search remains uncertain |
| Selected source accounts | Hardcoded Facebook/Google plan removed | Live inventory/selectors for all supported installed adapters and tester selection |
| Supported migration methods | Google export and Duo re-enrollment requirements documented | Implement and observe each supported path; distinguish Microsoft TOTP from nonportable factors |
| Credential-change handoff | Required by goal; new incomplete readiness cannot start extraction | Working pause/continue controls and tester-performed entry/confirmation/submission |
| Real per-account success | UI no longer promotes local extraction, record presence or exit 0 to verified | Real AuthN8 storage under intended owner and fresh AuthN8 code accepted by the exact source service |
| Recovery/idempotence | Assignment retry/cancel and stale-response guards | Account-level checkpoint/recovery without duplicate imports or repeated credential rotation |
| Privacy | No real secrets in source/env/issue artifacts; phone subprocess telemetry opt-out; broker no-store/redacted failures | Review and replace legacy unencrypted seed persistence before live use; verify extension cleanup/session isolation |
| Two independent testers/Macs | Test fixtures exercise run/member isolation; no second-Mac runtime evidence | Execute both real observed test runs, prove visibility isolation and proper cleanup |

The original installed app remains separate from the staged source while the
integrated flow is incomplete. Do not use the old one-click Facebook login result
as evidence of AuthN8 migration or of this expanded onboarding goal.
