# MFA Demo — AI + iPhone

Mac app that demos AI-driven browser login with real 2FA from an iPhone.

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
