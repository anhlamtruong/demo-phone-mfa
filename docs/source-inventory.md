# Source account inventory

The native Sources screen can now request a complete Duo account inventory and
let the tester select supported third-party accounts. This is metadata-only
preparation, not a completed AuthN8 migration.

- The phone bridge tries a named app launch, then requires a branded account
  screen. If it cannot verify that screen, App Library provides a fallback;
  only an explicit repeated empty result can prove the app is missing.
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

The current owner-selected run uses **Duo Mobile only**. Microsoft Authenticator
and Google Authenticator are explicitly skipped by the tester. This does not
exclude Google service accounts stored in Duo: the only migration destinations
in scope are **GitHub, Google and Facebook**. Other services cannot be selected.

The Sources screen opens before any scan, and each authenticator has a reversible
Skip/Include Again choice. The bridge receives the exact skipped-source set and
does not navigate to those apps. A tester skip is distinct from evidence that an
app is not installed, and remains visible when the phone disconnects. Choices
apply to the current app session. Microsoft and Google Authenticator account-list
adapters are not implemented by this increment.

Validation: metadata/duplicate/privacy/connection tests and native selection and
cancellation fixtures passed. Real phone list coverage and interaction still
need a live test after the current Mac permission/assignment blockers are cleared.

The first live source scan completed with all three sources needing review.
The app now explains whether App Library, search identity or screen reading
caused that result. A named launch is tried before the more fragile App Library
navigation, but never accepted as installation evidence by itself. The bundled
capture command is pinned to the macOS system binary and has an eight-second
timeout. The subsequent live scan reached a ready phone but could not identify
the Duo search result. No account inventory or migration was verified.

Further diagnostics retain only filtered source statuses, the last operation
name, and a fixed connection-state category in the app's OnboardingDiagnostics
folder. No raw accessibility labels, screenshot data, OTP or account metadata is
written there. The native toolbar filter compares individual AX title and
description values, so duplicated joined labels do not turn Home Screen or
App Switcher controls into a false connection interstitial; real prompts remain.

Live follow-up on 2026-11-30: the tester opened Duo and a private, label-only
observation found `Accounts (25)`. The current Duo layout has an image logo and
an Accounts heading around 42% of the window height. The detector now accepts
that layout only with the paired Add control, bottom Search control, and at
least two third-party card labels. A verified open Duo list is inspected before
attempting any app launch or App Library navigation.

The next native scan still failed to observe the phone reliably. A separate
bounded harness check classified its failure as focus-related; a read-only
probe then found Chrome in front and no Mirroring window on the active desktop.
The owner was asked to place Mirroring on that desktop with Duo open before the
next live attempt. The existing call/browser session was not changed. Reading
the entire 25-account list and migrating the three supported services remain
unverified. See [run evidence](evidence/duo-only-run-2026-11-30.json).

The read-only phone probe now also requires an on-screen Mirroring window on
the current desktop. A structurally connected window elsewhere returns
`not-visible`, with a checklist instruction to bring it to this desktop.
Scanning requires a fresh ready probe, while Check Phone remains available for
recovery. The scanner refuses to activate or open source apps when that window
is absent. A live read-only probe on the affected Mac returned `not-visible`.

Each native bridge operation now uses an owner-only temporary directory for
captures and an empty isolated helper workspace. It does not load per-user
phone-harness helper code. The directory is removed when the operation exits,
including failure or cancellation; no host helper configuration is changed.

The live Mac returned `OC_PythonFloat` values for window dimensions. The probe
now accepts numeric subclasses while still rejecting booleans and nonfinite
geometry. Bringing all Mirroring windows forward, rather than only activating
the process, restored the on-screen window. The native app and bundled harness
use that activation path; the app also offers Show Mirroring for recovery.
The subsequent native discovery identified Duo successfully.

A bounded diagnostic inventory then read all 25 rows with zero alignment misses.
Nine rows had a safe account label but only `Third-Party` as the observed title.
Those cannot establish a service identity. The normalizer now retains them as
Unknown issuer / unsupported, preserving their selectors while preventing
selection. It no longer discards every identified account for this case.
The default selection list contains only the requested GitHub, Google and
Facebook services; other/unidentified entries are available for inspection in
a separate disclosure. This does not claim that unidentified rows have been
migrated or that their services have been inferred.

Duo also retains its scrolled list position across launches. Discovery may now
scroll an observed multi-row third-party list upward, with a bounded retry
count, but it still requires the full Duo Accounts header/layout before marking
the app Detected. The partial list is navigation evidence only, not identity
proof. This recovery applies both to an already-open app and a verified search
result that opens at the previous scroll position.
