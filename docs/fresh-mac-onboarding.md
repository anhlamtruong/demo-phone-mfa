# One-Mac onboarding without developer setup

Decision record, 2026-11-30. This records the owner's requested direction and
research findings, not a completed fresh-machine test.

## Target experience

A tester downloads the app, opens their assigned onboarding link, grants the
permissions shown in the app, connects and locks their iPhone, selects supported
accounts, and observes the migration. They do not install Python, Node, an MCP
client, AWS CLI, or developer tools; they do not enter AuthN8 credentials.

The current phase uses one Mac and the existing AuthN8 account in `Alan's Team`,
as approved by the owner. Its selected source is Duo Mobile; Microsoft and
Google Authenticator are skipped for this run. The service accounts in scope
remain GitHub, Google and Facebook. These run choices do not remove the broader
two-tester and supported-authenticator acceptance requirements.
Incognito remains the default. The owner has authorized an explicitly labelled
normal-profile fallback when Incognito cannot work. A fallback must retain exact
account/team checks, create a new run binding, and never silently sign out or
reuse another person's session. The original two-tester acceptance remains a
later milestone.

## Findings from three parallel research tracks

| Question | Supported result | Product consequence |
| --- | --- | --- |
| Can AuthN8 MCP import Duo? | The public tools are `whoami`, `list_accounts`, and `get_otp`. The live capability probe returned these same three tools. | Use MCP/read API for account lookup and fresh-code verification, not as an importer. |
| Is there a published REST writer? | Published REST documentation covers token information, accounts, and OTP reads. No supported create/import/Member endpoint was found. | Do not invent a private API or treat a different token as write access. |
| Is the official extension required to import? | AuthN8 supports web import of a manual secret/OTP URI, QR image, Google migration QR, and supported export files. | Implement web import as a supported route that does not depend on extension installation or Allow in Incognito. Extension automation remains a separate route. |
| Can Duo Mobile export third-party accounts? | Duo explicitly says these accounts cannot be exported. A displayed OTP is not the shared secret. | Use the existing code to authenticate at the source service, then its supported authenticator enrollment flow. |
| Can an organization Duo factor be copied? | Duo Push/proprietary activation QR is not an ordinary third-party TOTP seed. AuthN8 documents a separate Duo-admin hardware-TOTP enrollment route, where policy permits. | Classify these accounts separately. Do not promise a Duo Push migration or reactivate the old phone as an export experiment. |
| Can setup be literally zero interaction? | macOS privacy grants, first Mirroring setup and service credential changes retain user-controlled steps. | Automate preparation/navigation, explain each prompt in the checklist, and wait for observed completion. |

Primary sources:

- [AuthN8 MCP tools](https://authn8.com/knowledge-base/how-to-create-an-mcp-token)
  and [official server source](https://github.com/authn8/mcp-server).
- [AuthN8 REST API](https://authn8.com/knowledge-base/how-to-create-an-api-token).
- [AuthN8 web import](https://authn8.com/knowledge-base/adding-a-new-account)
  and [migration formats and duplicate behavior](https://authn8.com/knowledge-base/migrating-from-another-authenticator-app).
- [Duo third-party accounts](https://guide.duo.com/third-party-accounts),
  [Duo Restore](https://guide.duo.com/duo-restore), and
  [AuthN8's Duo integration scope](https://authn8.com/knowledge-base/using-authn8-with-duo).
- [Apple iPhone Mirroring requirements and first setup](https://support.apple.com/en-us/120421).
- [Chrome Incognito permission is user-controlled](https://developer.chrome.com/docs/extensions/reference/api/extension#method-isAllowedIncognitoAccess).

## Implementation order

1. **Self-contained download.** Package a verified, relocatable runtime and the
   phone bridge with all required dependencies. Do not copy an existing venv
   containing absolute interpreter paths. Prefer bundled components at runtime;
   expose missing/unsupported components as actionable checklist states. The
   earlier development builder set `runtime_bundled: false`. The new default
   builder packages pinned CPython and phone-harness with verified wheel hashes;
   isolated imports and relocation checks pass. A clean-Mac live run is still
   required. See [packaging](packaging.md) and
   [build evidence](evidence/bundled-runtime-2026-11-30.json).
2. **Private first-launch assignment.** Keep credentials in the existing server
   broker, with an expiring per-tester assignment and ownership checks. Deliver
   it with the install/open flow. A generic binary with no identity input cannot
   safely infer which tester it belongs to. No AWS CLI or MCP installation is
   needed on the tester's machine. Automatic AuthN8 Member creation still needs
   a supported vendor interface; a local run UUID is not a Member.
3. **Visible setup and browser route.** Detect OS support and Chrome availability;
   open the relevant setup UI. Automatically open Mirroring and display
   lock-nearby/wait/authentication states. Prepare supported web import in
   Incognito as an additional destination route. The requested automatic
   official-extension flow remains a separate required acceptance item; web
   import alone does not satisfy it.
   Offer the owner-authorized normal-profile fallback visibly, keeping identity
   checks. Never mutate Chrome's protected preferences or bypass OS consent.
4. **Duo inventory and supported enrollment.** Show exact account labels and a
   factor classification with an `unknown` fallback. Reuse source-service
   sessions where available; otherwise use a current code from the selected
   Duo account to sign in. Hand off new-factor entry, confirmation and submission
   to the tester. Capture any new QR/setup material only through an approved
   transient local path, without model context or plaintext persistent storage.
5. **Import, verify, resume.** Import into the intended AuthN8 owner, record a
   stable destination account ID, retrieve a fresh destination code, and require
   its acceptance by the exact service. Persist nonsecret checkpoints so a retry
   does not rotate twice or create duplicates. Record `imported/unverified`
   separately from `verified`.

If the owner controls AuthN8 backend development, an optional future scoped
import API could replace browser import. It would need explicit write permission,
fixed owner, supported TOTP parameters, idempotency, account ID, audit, expiry,
and no implicit sharing. Adding an MCP wrapper around read tools does not create
this capability. The one-Mac web route should not wait for that vendor change.

## Tester actions that remain

- Grant the requested macOS Accessibility and Screen Recording permissions.
- Complete Apple's first Mirroring setup when needed, including Apple Account
  and device authentication prerequisites; then keep the iPhone locked nearby.
- Approve official browser/extension installation only when that chosen route
  needs it. Web import avoids the extension's separate Incognito permission.
- Confirm supported source-service authenticator changes in the visible UI.

These are guided in-app actions, not preinstallation developer setup. A Mac with
no compatible iPhone pairing/Apple Account cannot be made Mirroring-ready solely
by an app download.

## Acceptance on a fresh Mac

- App opens with no Homebrew, Python, Node, phone-harness, AWS CLI, preexisting
  AuthN8 cookies, extension, or MFADemo Application Support directory.
- Runtime loads from the shipped app; no hidden dependency on the build Mac.
- Setup shows missing prerequisites truthfully and resumes after each user step.
- Assigned login verifies exact team and tester from a cold session. Wrong-team
  and wrong-user sessions stop rather than becoming a fallback success.
- Web-import flow has its own evidence. The required automatic official-extension
  flow must also have observed setup, authenticated session, import and ownership
  evidence; manual import or a web-only path cannot substitute for it.
- Missing source app is skipped; locked/disconnected/unknown states are distinct.
- One supported real third-party TOTP account is imported and verified with a
  fresh AuthN8 code accepted by its service. No duplicate on cancel/restart.
- No secret/OTP/QR/cookie appears in logs, issue evidence, or retained screenshots.

Current evidence does not satisfy this matrix. The one-Mac native sign-in later
passed from a signed-out Incognito page after the owner approved Alan's Team;
the app verified the exact identity and team. Chrome 158 extension enablement
and Allow in Incognito metadata checks also passed. Authenticated extension
import, full service verification and two-Mac isolation remain unproven. The
latest live phone blocker is a Mirroring window on another desktop, now exposed
as a distinct readiness state rather than a green connection. These are still
implementation/verification tasks, not a requirement for testers to install
developer tooling.
