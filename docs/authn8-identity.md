# AuthN8 signed-in identity verification

The native sign-in controller now verifies the assigned email as well as the
team. A dashboard alone does not turn the web sign-in or tester identity checks
green.

1. Observe the run-marked dashboard in the exact bound Chrome window/tab and
   selected browser mode. Reject a different team before any navigation.
2. Open the visible **Profile** link only when its accessible URL is exactly the
   trusted AuthN8 profile path. This is a read-only navigation; no update,
   credential, sharing or sign-out control is operated.
3. On `/profile`, require the profile heading and Admin/Member role, a single
   unambiguous email from non-editable static text, and the assigned team.
   The live page combines its label and address as `Email user@example.invalid`;
   that exact labelled form and a bare address are supported.
   Editable email fields and pending-email-change sentences are not identity
   evidence. The observed email is compared locally and never included in the
   controller's public state or logs.
4. Mark tester identity only after both comparisons match. Any wrong email,
   wrong team, changed context, ambiguous content or unsupported page keeps the
   checks unverified or stops the attempt. Existing sessions are not signed out.

The official [profile guide](https://authn8.com/knowledge-base/managing-your-profile)
documents the email/role display and the sidebar Profile navigation. It also
describes the separate update and sign-out controls that this verifier avoids.

Unit coverage includes wrong cached identity, ambiguous static emails, pending
email-change text, non-profile URLs, missing heading/role, and unexpected profile
observations. Native browser origin/window checks remain in force around every
navigation. The live profile shape was observed after the owner approved
Alan's Team and the permission reset succeeded. The updated extractor still
needs a complete native rerun; no end-to-end identity PASS is claimed from
the shape inspection.

The native UI distinguishes an assigned-password submission from reusing an
already-authenticated browser session. That message is shown only after identity
verification, and is not by itself proof of a completely cookie-free test.

Existing onboarding windows now declare that they handle incoming enrollment
URLs, so delivery reuses the current scene instead of opening an independent
second view model. This follows SwiftUI's
[external-event routing](https://developer.apple.com/documentation/swiftui/view/handlesexternalevents(preferring:allowing:)).

## Redelivering a private assignment

The owner setup helper accepts `--redeliver RUN_ID --team TEAM`. It verifies the
current encrypted assignment and delivery record, expiration, exact team, tester,
and invitation hash before sending the existing link to the app. This creates no
new assignment, does not print the link, and keeps the invitation out of command
arguments and the clipboard. Revoked, mismatched and expired links are rejected.
