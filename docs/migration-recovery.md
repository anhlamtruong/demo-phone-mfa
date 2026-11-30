# Per-account migration recovery

The onboarding app now saves a reviewable plan independently of the legacy
extractor. **Review and Save Plan** uses the currently observed source accounts
and assigned tester context. It does not start a service change or an import.

## What is persisted

Each checkpoint contains a version, revision, assigned run/tester IDs, a digest
of the expected identity, source-account digests, service IDs, stages, import
operation IDs, destination record IDs and verification timestamps. It contains
no source usernames, passwords, seeds, OTPs, QR payloads, cookies or enrollment
bearer. The UI resolves account labels from a fresh phone inventory.

The app stores checkpoints in `Application Support/MFAOnboarding/Checkpoints`.
Directories use owner-only access and files use mode 0600. Writes are atomic,
synced and guarded by a file lock and expected revision. Concurrent windows
cannot both overwrite the same version. Unknown/corrupt formats, symlinks and
wrong tester contexts are rejected without replacing the old file.

## Recovery behavior

| Previous state | State after reopening | Allowed next work |
| --- | --- | --- |
| Planned | Planned | Observe source sign-in |
| Waiting for service setup or import | Needs reconciliation | Observe what already happened before another mutation |
| Import outcome pending | Needs reconciliation, same operation ID | Find/verify the previous import; do not blindly import again |
| Imported, not verified | Imported, not verified, same destination ID | Obtain fresh verification evidence |
| Verifying | Imported, not verified | Start a fresh verification attempt |
| Verified | Needs a fresh check | Revalidate before claiming current success |
| Paused/cancelled | Recovery based on the retained prior state | Review and reconcile; preserve the original operation |

The journal issues a one-use import permit only after the pending operation is
committed. The permit checks that the saved operation is still pending when
claimed. A pending/completed import cannot produce a second new permit, and a
cancelled unclaimed permit cannot be submitted. An eventual browser adapter
must also check its cancellation gate immediately before each UI mutation; an
already submitted request cannot be undone by cancel.

Verified status requires a matching run/tester context, source-account key,
destination account ID, ownership match, source-identity match and recent
evidence of a fresh AuthN8 code accepted at the source service. A stored state or
the tester clicking Reopen Saved Progress cannot produce that evidence.

## Current integration boundary

The Sources UI saves/opens the plan. Review Plan displays each account's stage
and supports pause, cancel and reopening saved progress. The old process launch,
`.env` parsing, raw-log parser and plaintext-extractor invocation were removed
from the native onboarding source. The already-installed MFA Demo binary was
left unchanged.

Live service adapters, AuthN8 import, reconciliation queries and fresh-code
acceptance still need to be connected and verified. No real account migration
has been completed by this increment. Unit coverage uses public fixtures for
transitions, stale revisions, competing permits, cancellation, file permissions,
corruption, identity binding and the UI's save/reopen path.
