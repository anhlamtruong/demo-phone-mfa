# Chrome extension readiness metadata

The previous parser required the legacy `extensions.settings.<id>.state` integer.
The tested Chrome 158 profile has no such field, even though the official
extension is enabled and `incognito` is true. This caused a false negative.

For Chrome 158, the parser now follows its published extension preferences:

- Disablement is represented by a nonempty `disable_reasons` list.
- Clearing that list removes the preference, so an absent list is valid for a
  registered installed extension.
- The registered relative path must point inside the official extension's
  directory and its manifest version must match the installed file.
- Blocklist metadata overrides enablement; malformed metadata stays unknown.
- An unverified modern Chrome version is not assumed to have the same schema.
- Incognito permission is displayed separately from enablement. An extension
  that is disabled does not erase an existing Incognito grant in the UI.

Legacy integer state remains supported. JSON booleans do not count as integers.
The current pilot's modern-schema support is deliberately limited to the tested
Chrome 158 format until another version is checked.

Primary source for the tested version:
[Chromium 158 extension_prefs.cc](https://chromium.googlesource.com/chromium/src/+/refs/tags/158.0.8127.88/extensions/browser/extension_prefs.cc),
especially `ReadDisableReasonsFromPrefs`, `WriteDisableReasonsToPrefs`,
`IsExtensionDisabled` and `FinishExtensionInfoPrefs`; and
[blocklist_extension_prefs.cc](https://chromium.googlesource.com/chromium/src/+/refs/tags/158.0.8127.88/extensions/browser/blocklist_extension_prefs.cc).

The source was retrieved read-only from Chromium. A read-only run of the updated
Swift parser against this Mac's selected Profile 17 reported installed=true,
configured_enabled=true, incognito_allowed=true and settings_ready=true. It did
not read extension storage, tokens, passwords or cookies and did not change
preferences. Configuration readiness is not proof of an authenticated extension
session, a successful import, or a migrated account.

The installed official extension 2.4.0 declares no webpage external-connectable
bridge and its inspected service-worker authentication/import messages use the
internal extension message listener. This is not a published MCP import API;
no private internal endpoint or extension-storage injection was used.
