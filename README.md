# MFA Demo — AI + iPhone

Mac app that demos AI-driven browser login with real 2FA from an iPhone.

The expanded onboarding/migration flow is in development. AuthN8 defaults to
Incognito; an explicitly labelled normal-profile fallback is available in the
setup UI. Tester AuthN8 credentials are assigned through
server-side provisioning; the tester checklist has no AuthN8 password/token form.
See [credential provisioning](cloud/provisioning/README.md) for the Secrets Manager
broker contract and the work still required before live use.

The [fresh-Mac implementation plan](docs/fresh-mac-onboarding.md) describes the
runtime-inclusive download and AuthN8 web-import route. The [new app builder](docs/packaging.md)
packages the phone runtime; a fresh-Mac migration is not yet verified. The legacy quick start below is a developer/demo
workflow, not the new tester installation path.

Developer checks:

```bash
python -m unittest discover -s tests
bash scripts/test_swift.sh
```

Source discovery is available as a staged native flow and phone-harness bridge.
Its live App Library navigation and app-identity adapters are still being verified.
Do not treat a successful compile, local extraction, or green setup rows as proof
that a real account has been migrated and accepted by its source service.

## Quick start

```bash
# One command installs everything
chmod +x install.sh && ./install.sh
```

## How it works

1. Click **Demo Facebook** or **Demo Google** in the app
2. A headed browser opens with Playwright
3. An AI agent (your own OpenAI-compatible server) drives the login flow
4. When 2FA is needed, `phone-harness` reads the TOTP code from Duo Mobile on your real iPhone via iPhone Mirroring
5. The agent fills the code and completes login

## Files

```
app/Sources/MFADemo.swift   SwiftUI app (compiled with swiftc, no Xcode)
app/Info.plist               App bundle metadata
backend/demo.py              All logic: browser + AI agent + phone-harness
install.sh                   One-shot installer
.env.example                 Credentials template
```

## Requirements

- macOS 13+ with Command Line Tools
- iPhone with iOS 18+ paired via iPhone Mirroring
- Duo Mobile with Facebook and/or Google TOTP entries
- Chrome installed (for Google login — blocks automated Chromium)
