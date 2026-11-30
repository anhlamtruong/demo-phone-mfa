# Runtime-inclusive macOS development build

These commands run on the build machine only. The resulting tester app contains
its own Python, phone-harness, PyObjC dependencies and bridge scripts. It does
not require the tester to install those components or edit PATH.

```sh
python3 scripts/prepare_phone_runtime.py --output build/packaged-runtime/PhoneRuntime
python3 scripts/prepare_phone_runtime.py --verify build/packaged-runtime/PhoneRuntime
python3 scripts/build_onboarding_app.py
```

The preparer refuses an existing output; use `--verify` for a prepared runtime or
choose a new directory. `--phone-runtime PATH` selects a prepared runtime for the
builder. `--development-runtime` explicitly produces a legacy host-dependent
build; it is not a fresh-Mac tester artifact. The app builder requires a clean
committed revision and never overwrites a prior app.

`--preview` builds a separately identified app without the private enrollment
handler or broker endpoint. It displays an explicit preview label and is useful
for public screenshots of the real checklist layout without loading a tester
assignment. It is not evidence of a configured tester session.

`packaging/phone-runtime.json` pins the Python release archive and its SHA-256,
verified against the official release metadata. `phone-requirements.txt` pins
all PyPI wheel hashes. Only binary wheels are installed, into a private build
directory. The compatibility patch is applied there; global tool installations
are untouched. License files shipped in those distributions remain in the app.

The builder verifies every runtime file/symlink against its manifest and runs an
import-only self-test before and after copying. The self-test uses isolated
Python, no user site packages, no external PATH, no phone interaction and no
network request. The native app launches the bundled entry point; the entry
point dispatches the child harness through the same interpreter and explicit
package directory. A broken bundled runtime fails instead of silently falling
back to the developer's environment. Process telemetry remains disabled.

Current target is Apple silicon macOS. This build is still ad-hoc signed unless
`--sign-identity` is provided; it is not notarized. Runtime relocation/import
tests do not prove OS permissions, iPhone pairing, native source discovery or
real migration on a clean Mac. Those remain live acceptance checks.

The browser mode defaults to Incognito. The visible **Use Regular Profile
Fallback** action cancels the current sign-in controller and clears prior
identity/extension evidence. A subsequent open uses a new marked window in the
selected profile; it must still satisfy the assigned team and tester identity.
It does not sign out other AuthN8 windows or silently copy cookies.
