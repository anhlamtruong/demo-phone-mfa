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
navigation. The live accessibility shape still needs verification on the current
Mac after the owner resolves the destination-team mismatch and macOS prompt.
No real end-to-end identity PASS is claimed by these tests.
