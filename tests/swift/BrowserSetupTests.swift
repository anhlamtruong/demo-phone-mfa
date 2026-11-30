import Foundation

@main
struct BrowserSetupTests {
    static var failures: [String] = []
    static var assertions = 0
    static func check(_ result: Bool, _ message: String) {
        assertions += 1
        if !result { failures.append(message) }
    }
    static func write(_ object: Any, _ url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONSerialization.data(withJSONObject: object).write(to: url)
    }
    static func rejects(_ directory: String) {
        do { _ = try AuthN8BrowserRun(profileDirectory: directory); check(false, "Unsafe profile accepted") }
        catch { check(true, "Unsafe profile rejected") }
    }
    static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let info: [String: Any] = ["profile": ["info_cache": [
            "Default": ["name": "Tester One"], "Profile 22": ["name": "Tester Two"]]]]
        try write(info, root.appendingPathComponent("Local State"))
        let base = root.appendingPathComponent("Profile 22")
        let settings: [String: Any] = ["extensions": ["settings": [ChromeProfileCatalog.extensionID:
            ["state": 1, "incognito": true]]]]
        try write(settings, base.appendingPathComponent("Secure Preferences"))
        let manifestURL = base.appendingPathComponent("Extensions/\(ChromeProfileCatalog.extensionID)/1.0/manifest.json")
        try write(["version": "1.0"], manifestURL)
        let profiles = try ChromeProfileCatalog.load(root: root)
        check(profiles.count == 2, "Both testers' profiles retained")
        check(profiles[0].extensionReady == false, "No extension in another profile must not pass")
        check(profiles[1].extensionReady, "Installed + enabled + Incognito allowed")
        check(profiles[1].name == "Tester Two", "Use selected profile metadata")

        let preferenceDomain = "mfa-profile-checks-test-" + UUID().uuidString
        let preferences = UserDefaults(suiteName: preferenceDomain)!
        defer { preferences.removePersistentDomain(forName: preferenceDomain) }
        let access = ChromeProfileAccess(expectedRoot: root, approvalStore: preferences)
        do { _ = try access.load(); check(false, "Unselected Chrome folder was read automatically") }
        catch ChromeProfileAccessError.selectionRequired { check(true, "Explicit selection required before read") }
        let grantedProfiles = try access.acceptSelection(root)
        check(grantedProfiles == profiles, "Selection must read and parse the actual catalog")
        check(try access.load() == profiles, "Current process can reuse the selected root")
        let restoredAccess = ChromeProfileAccess(expectedRoot: root, approvalStore: preferences)
        check(try restoredAccess.load() == profiles, "Explicit metadata consent survives reopening")
        check(!ChromeProfileAccess.matchesExpectedRoot(root.deletingLastPathComponent(), expected: root), "Parent-folder access must not replace the intended Chrome root")
        check(!ChromeProfileAccess.matchesExpectedRoot(URL(string: "https://example.invalid/Chrome")!, expected: root), "Reject a remote root")
        do { _ = try access.acceptSelection(root.appendingPathComponent("Default")); check(false, "A profile subdirectory was accepted as the root") }
        catch ChromeProfileAccessError.unexpectedFolder { check(true, "Only the intended root can be selected") }

        let modern: [String: Any] = ["incognito": true, "location": 1,
            "manifest": ["version": "1.0"], "path": ChromeProfileCatalog.extensionID + "/1.0"]
        try write(["extensions": ["settings": [ChromeProfileCatalog.extensionID: modern]]], base.appendingPathComponent("Secure Preferences"))
        check(try ChromeProfileCatalog.load(root: root, chromeMajorVersion: 158)[1].extensionReady,
              "Chromium 158 removes empty disable reasons instead of writing a legacy state")
        for major in [157, 159] {
            check(try ChromeProfileCatalog.load(root: root, chromeMajorVersion: major)[1].extensionEnabled == nil,
                  "Do not assume an unverified Chrome version has the modern schema")
        }
        var escaped = modern; escaped["path"] = "../1.0"
        try write(["extensions": ["settings": [ChromeProfileCatalog.extensionID: escaped]]], base.appendingPathComponent("Secure Preferences"))
        check(try ChromeProfileCatalog.load(root: root, chromeMajorVersion: 158)[1].extensionEnabled == nil,
              "Modern enabled inference requires registered code under the exact extension directory")
        try write(settings, base.appendingPathComponent("Secure Preferences"))
        check(ChromeProfileCatalog.configuredEnabled(["disable_reasons": []], chromeMajorVersion: 158, registeredCodePresent: true) == true,
              "Empty reasons means configured enabled")
        check(ChromeProfileCatalog.configuredEnabled(["disable_reasons": [1]], chromeMajorVersion: 158, registeredCodePresent: true) == false,
              "A disable reason prevents readiness")
        for malformed: Any in [true, "1", [true], ["1"]] {
            check(ChromeProfileCatalog.configuredEnabled(["disable_reasons": malformed], chromeMajorVersion: 158, registeredCodePresent: true) == nil,
                  "Malformed reasons remain unknown")
        }
        for field in ["blacklist_state", "omaha_blocklist_state", "extension_telemetry_service_blocklist_state"] {
            check(ChromeProfileCatalog.configuredEnabled([field: 1, "state": 1], chromeMajorVersion: 158, registeredCodePresent: true) == false,
                  "Blocklist metadata overrides enabled state")
        }
        check(ChromeProfileCatalog.configuredEnabled(["state": true], chromeMajorVersion: 158, registeredCodePresent: true) == nil,
              "A JSON boolean is not a legacy integer state")
        let permissionOnly = ChromeProfile(directory: "Default", name: "Fixture", extensionInstalled: true,
            extensionEnabled: false, incognitoAllowed: true, supportsIncognito: true)
        check(permissionOnly.incognitoPermissionGranted && !permissionOnly.extensionReady,
              "An existing Incognito permission stays separate from extension enablement")

        try write(["incognito": "not_allowed"], manifestURL)
        check(try ChromeProfileCatalog.load(root: root)[1].extensionReady == false, "Manifest forbids Incognito")
        try write(["version": "1.0"], manifestURL)
        try write(["extensions": ["settings": [ChromeProfileCatalog.extensionID: ["state": 0, "incognito": true]]]],
            base.appendingPathComponent("Secure Preferences"))
        check(try ChromeProfileCatalog.load(root: root)[1].extensionReady == false, "Disabled extension cannot pass")
        try write(["extensions": ["settings": [ChromeProfileCatalog.extensionID: ["state": 1]]]],
            base.appendingPathComponent("Secure Preferences"))
        check(try ChromeProfileCatalog.load(root: root)[1].incognitoAllowed == nil, "Unset permission is unknown")

        try write(settings, base.appendingPathComponent("Preferences"))
        try Data("corrupt".utf8).write(to: base.appendingPathComponent("Secure Preferences"))
        check(try ChromeProfileCatalog.load(root: root)[1].extensionReady == false,
            "Corrupt protected settings must not fall back to stale enabled preferences")
        try FileManager.default.removeItem(at: base.appendingPathComponent("Secure Preferences"))
        check(try ChromeProfileCatalog.load(root: root)[1].extensionReady, "Support preferences-only Chrome layout")
        try FileManager.default.removeItem(at: manifestURL)
        check(try ChromeProfileCatalog.load(root: root)[1].extensionReady == false, "Stale settings without installed code cannot pass")

        for directory in ["../Profile 22", "Profile 22/../../Default", "/tmp/profile", "Profile x", "", "Default --incognito"] {
            rejects(directory)
        }
        try write(["profile": ["info_cache": ["../escape": ["name": "Unsafe"]]]], root.appendingPathComponent("Local State"))
        do { _ = try ChromeProfileCatalog.load(root: root); check(false, "Unsafe catalog path accepted") }
        catch { check(true, "Unsafe catalog rejected") }
        do { _ = try access.load(); check(false, "A stale grant hid a newly invalid catalog") }
        catch ChromeProfileAccessError.unreadable { check(true, "Recheck selected catalog on every read") }
        do { _ = try access.load(); check(false, "Invalid root continued polling after rejection") }
        catch ChromeProfileAccessError.selectionRequired { check(true, "Invalidated access requires user selection again") }

        let run = try AuthN8BrowserRun(profileDirectory: "Profile 22")
        let other = try AuthN8BrowserRun(profileDirectory: "Default")
        let dashboard = URL(string: "https://authn8.com/dashboard#" + run.marker)!
        check(run.launchArguments[0] == "--profile-directory=Profile 22", "Bind requested profile")
        check(run.launchArguments.contains("--incognito"), "Request actual Chrome Incognito")
        check(run.launchArguments.count == 4 && run.launchArguments.last == run.bootstrapURL.absoluteString,
              "Bind a fresh window before authentication redirects; no debug port or disabled protections")
        check(run.matchesBootstrap(run.bootstrapURL.absoluteString), "Recognize this run's local setup page")
        check(!run.matchesBootstrap(other.bootstrapURL.absoluteString), "Reject another run's setup page")
        check(!run.matchesBootstrap("https://example.invalid/AuthN8%20Setup.html"), "Reject a remote bootstrap lookalike")
        let regular = try AuthN8BrowserRun(profileDirectory: "Profile 22", mode: .regularProfile)
        let regularDashboard = URL(string: "https://authn8.com/dashboard#" + regular.marker)!
        check(regular.launchArguments.contains("--new-window") && !regular.launchArguments.contains("--incognito"),
              "Fallback requests a separate visible normal window")
        check(regular.id != run.id, "Changing modes requires a fresh run binding")
        check(AuthN8WindowEvidence(isIncognito: false, pageURL: regularDashboard, team: "Test Team").observation(for: regular)
            == .signedIn(team: "Test Team"), "Explicit regular mode accepts only its bound dashboard")
        check(AuthN8WindowEvidence(isIncognito: true, pageURL: regularDashboard, team: "Test Team").observation(for: regular)
            == .unknown, "Incognito cannot accidentally satisfy a regular run")
        check(profiles[1].extensionReady(in: .regularProfile), "Regular extension readiness uses enablement")
        let noIncognito = ChromeProfile(directory: "Default", name: "Fixture", extensionInstalled: true,
            extensionEnabled: true, incognitoAllowed: false, supportsIncognito: true)
        check(noIncognito.extensionReady(in: .regularProfile) && !noIncognito.extensionReady(in: .incognito),
              "Regular fallback does not require an Incognito grant")
        check(AuthN8WindowEvidence(isIncognito: true, pageURL: dashboard, team: "Test Team").observation(for: run)
            == .signedIn(team: "Test Team"), "Require marked Incognito dashboard with team")
        check(AuthN8WindowEvidence(isIncognito: false, pageURL: dashboard, team: "Test Team").observation(for: run)
            == .unknown, "Regular signed-in window cannot satisfy destination")
        check(AuthN8WindowEvidence(isIncognito: true, pageURL: dashboard, team: "Test Team").observation(for: other)
            == .unknown, "Other tester/run must not satisfy destination")
        check(AuthN8WindowEvidence(isIncognito: true, pageURL: dashboard, team: nil).observation(for: run)
            == .unknown, "A URL alone is not signed-in evidence")
        for url in ["https://authn8.com/dashboard", "http://authn8.com/dashboard#" + run.marker,
            "https://authn8.com.evil.test/dashboard#" + run.marker,
            "https://authn8.com:8443/dashboard#" + run.marker,
            "https://name:password@authn8.com/dashboard#" + run.marker] {
            check(!run.matchesDashboard(URL(string: url)!), "Reject unbound/insecure/spoofed URL")
        }
        check(AuthN8WindowEvidence(isIncognito: true, pageURL: run.signInURL, team: nil).observation(for: run)
            == .signInRequired, "Expected authentication handoff is distinct from unknown")
        check(AuthN8WindowEvidence(isIncognito: true, pageURL: other.signInURL, team: nil).observation(for: run)
            == .unknown, "Other run's sign-in form cannot satisfy binding")
        let url = URLComponents(url: run.signInURL, resolvingAgainstBaseURL: false)!
        check(url.queryItems?.first?.value == "/dashboard#" + run.marker, "Return to bound dashboard after sign-in")
        if failures.isEmpty {
            print("PASS: \(assertions) browser setup assertions")
        } else {
            failures.forEach { print("FAIL: " + $0) }
            exit(1)
        }
    }
}
