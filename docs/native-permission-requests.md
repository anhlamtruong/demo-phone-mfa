# Requesting native app permissions

The checklist now invokes the operating system's request APIs when the tester
clicks Grant Access:

- App control: `AXIsProcessTrustedWithOptions` with the prompt option.
- Screen capture: `CGRequestScreenCaptureAccess`, off the main thread, with a
  guard against overlapping requests.

Opening System Settings alone did not identify the latest executable reliably
on the tested Mac. Its existing MFA Onboarding permission entry revealed the
older `7fa55c0` app in Finder even after the newer app had been selected in Add.
The switch was on, but the current app's actual Accessibility probe stayed
false. A switch value is not treated as effective permission.

The request APIs let macOS identify the requesting executable. If permission
remains unavailable, the checklist provides the settings path and keeps the
check red. The app never edits the TCC database or substitutes a manual flag
for the native probe. An ad-hoc build may still need user authentication or a
restart after a grant; the current Mac has no available code-signing identity.

Apple references:
[AXIsProcessTrustedWithOptions](https://developer.apple.com/documentation/applicationservices/1459186-axisprocesstrustedwithoptions),
[CGRequestScreenCaptureAccess](https://developer.apple.com/documentation/coregraphics/cgrequestscreencaptureaccess()),
[permission UI changes](https://developer.apple.com/news/?id=oqng0zjk).

The tested Mac is on macOS 27.2.1. The Apple announcement describes additional
changes starting in 27.3 beta; those are not assumed to apply to this Mac.

The implementation compiles and its existing permission/readiness tests pass.
Actual grants through these new request buttons still need live verification;
this code change is not evidence that either permission has been granted.

Automatic saved-assignment restore is deferred until the visible checklist has
effective app-control and screen permissions plus Chrome-folder access. Merely
constructing a view model cannot open a Keychain prompt. Explicit assigned-link
intake remains available independently. This ordering avoids making a first-run
tester handle a cached Keychain prompt before reaching the permission steps.
