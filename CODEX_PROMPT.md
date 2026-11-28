# Codex Prompt: Install & Test MFA Demo on this MacBook

You are working on a MacBook. Your job is to install and test the `demo-phone-mfa`
app, reporting progress via GitHub Issues on the repo.

## Setup

```bash
gh repo clone anhlamtruong/demo-phone-mfa ~/demo-phone-mfa
cd ~/demo-phone-mfa
```

## Communication protocol

You communicate with a remote monitor via GitHub Issues on `anhlamtruong/demo-phone-mfa`.
After each step below, post a comment on the matching issue with your result:
- ✅ if the step passed, with key output
- ❌ if it failed, with the error and what you tried to fix it
- ⏳ if you're blocked and need human help

Use: `gh issue comment <NUMBER> --body "your update"`

## Tasks — work through these in order

### Issue #1: Install dependencies
1. Run `./install.sh` and capture all output
2. If any step fails, try to fix it (install missing tools, retry)
3. Verify the venv exists at `~/Library/Application Support/MFADemo/venv`
4. Verify `phone-harness` is on PATH
5. Comment result on issue #1

### Issue #2: Verify backend
1. Activate the venv: `source "$HOME/Library/Application Support/MFADemo/venv/bin/activate"`
2. Run `python demo.py --help` from `~/Library/Application Support/MFADemo/`
3. Run `python -c "from playwright.sync_api import sync_playwright; from openai import OpenAI; print('OK')"`
4. Run `playwright install --with-deps chromium` if Playwright browsers are missing
5. Check Chrome is installed: `ls "/Applications/Google Chrome.app"` or `which google-chrome`
6. Comment result on issue #2

### Issue #3: Compile and launch the app
1. Run `swiftc --version` to confirm compiler
2. Compile: `swiftc -o /tmp/MFADemo -framework SwiftUI -framework AppKit -target "$(uname -m)-apple-macosx13.0" app/Sources/MFADemo.swift`
3. If compile fails, read the error, fix the Swift code, and retry
4. Build the .app bundle manually or re-run the relevant section of install.sh
5. Try launching: `open "build/MFA Demo.app"` — take a screenshot if possible
6. Comment result on issue #3

### Issue #4: Dry-run test (no credentials)
1. Copy `.env.example` to `~/Library/Application Support/MFADemo/.env`
2. Set dummy values: `AI_BASE_URL=http://localhost:1/v1`, `AI_API_KEY=test`, `AI_MODEL=test`
3. Run `python demo.py --scenario facebook` from the backend dir
4. It should fail gracefully (can't reach AI server) — confirm it prints Vietnamese log lines before failing
5. Comment result on issue #4

### Issue #5: Full integration test (if .env has real credentials)
1. Check if `.env` has real `AI_BASE_URL` / `AI_API_KEY` values (not placeholder)
2. If yes: run `python demo.py --scenario facebook` and report what happens
3. If no: comment that real credentials are needed and close as blocked
4. Comment result on issue #5

## Rules
- Never commit credentials or `.env` to git
- If you edit any source file, commit the fix with a clear message and push
- If blocked for >2 cycles, comment on the issue and move to the next task
- When all issues are done, comment "ALL DONE" on issue #1
