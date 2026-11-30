import Foundation
import AppKit
import ApplicationServices

// Browser configuration contains metadata only. Never read Chrome cookies,
// password databases, extension local storage, or authentication tokens.
struct ChromeProfile: Identifiable, Equatable {
    let directory: String
    let name: String
    let extensionInstalled: Bool
    let extensionEnabled: Bool?
    let incognitoAllowed: Bool?
    let supportsIncognito: Bool
    var id: String { directory }
    var extensionReady: Bool {
        extensionInstalled && extensionEnabled == true && incognitoAllowed == true && supportsIncognito
    }
    func extensionReady(in mode: AuthN8BrowserMode) -> Bool {
        mode == .incognito ? extensionReady : extensionInstalled && extensionEnabled == true
    }
}

enum AuthN8BrowserMode: String, Equatable {
    case incognito, regularProfile
    var label: String { self == .incognito ? "Incognito" : "Regular Profile (Fallback)" }
}

enum ChromeSetupError: Error { case invalidProfile, invalidConfiguration, chromeMissing, profileAccessRequired }

struct ChromeProfileCatalog {
    static let extensionID = "ipnfemllapobjfgllefbepfiemhoaial"
    static var defaultRoot: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Google/Chrome")
    }

    static func validDirectory(_ name: String) -> Bool {
        name == "Default" || name.range(of: #"^Profile [0-9]+$"#, options: .regularExpression) != nil
    }

    private static func object(at url: URL) throws -> [String: Any] {
        let data: Data
        do { data = try Data(contentsOf: url) }
        catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoPermissionError {
            throw ChromeSetupError.profileAccessRequired
        }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ChromeSetupError.invalidConfiguration
        }
        return object
    }

    private static func settings(at url: URL) -> [String: Any]? {
        guard let object = try? object(at: url),
              let extensions = object["extensions"] as? [String: Any],
              let settings = extensions["settings"] as? [String: Any] else { return nil }
        return settings[extensionID] as? [String: Any]
    }

    static func load(root: URL = defaultRoot) throws -> [ChromeProfile] {
        let state = try object(at: root.appendingPathComponent("Local State"))
        guard let profile = state["profile"] as? [String: Any],
              let entries = profile["info_cache"] as? [String: Any] else {
            throw ChromeSetupError.invalidConfiguration
        }
        return try entries.keys.sorted().map { directory in
            guard validDirectory(directory) else { throw ChromeSetupError.invalidProfile }
            let base = root.appendingPathComponent(directory, isDirectory: true)
            // Secure Preferences is Chrome's authoritative extension-settings
            // store when that extension has an entry there. Missing/corrupt
            // settings are UNKNOWN, never assumed enabled.
            let secureURL = base.appendingPathComponent("Secure Preferences")
            let preferences: [String: Any]?
            if FileManager.default.fileExists(atPath: secureURL.path) {
                preferences = settings(at: secureURL)
            } else {
                preferences = settings(at: base.appendingPathComponent("Preferences"))
            }
            let extensionBase = base.appendingPathComponent("Extensions/" + extensionID)
            let versions = (try? FileManager.default.contentsOfDirectory(at: extensionBase,
                includingPropertiesForKeys: nil)) ?? []
            let manifests = versions.compactMap { try? object(at: $0.appendingPathComponent("manifest.json")) }
            let installed = !manifests.isEmpty
            let supported = installed && manifests.allSatisfy { ($0["incognito"] as? String) != "not_allowed" }
            let stateValue = preferences?["state"] as? Int
            let enabled: Bool? = stateValue.map { $0 == 1 }
            let allowed = preferences?["incognito"] as? Bool
            let metadata = entries[directory] as? [String: Any]
            return ChromeProfile(directory: directory, name: metadata?["name"] as? String ?? directory,
                extensionInstalled: installed, extensionEnabled: enabled,
                incognitoAllowed: allowed, supportsIncognito: supported)
        }
    }
}

// A per-run URL marker binds the observed destination window to the profile
// chosen for this launch. A profile change must discard the previous binding.
struct AuthN8BrowserRun: Equatable {
    let id: UUID
    let profileDirectory: String
    let mode: AuthN8BrowserMode
    init(profileDirectory: String, id: UUID = UUID(), mode: AuthN8BrowserMode = .incognito) throws {
        guard ChromeProfileCatalog.validDirectory(profileDirectory) else { throw ChromeSetupError.invalidProfile }
        self.profileDirectory = profileDirectory
        self.id = id
        self.mode = mode
    }
    var marker: String { "mfa-run=" + id.uuidString.lowercased() }
    var signInURL: URL {
        var components = URLComponents(string: "https://authn8.com/signin")!
        components.queryItems = [URLQueryItem(name: "returnUrl", value: "/dashboard#" + marker)]
        return components.url!
    }
    var launchArguments: [String] {
        ["--profile-directory=" + profileDirectory, mode == .incognito ? "--incognito" : "--new-window", signInURL.absoluteString]
    }
    func matchesDashboard(_ url: URL) -> Bool {
        url.scheme == "https" && url.host == "authn8.com" && url.user == nil && url.password == nil
            && (url.port == nil || url.port == 443)
            && (url.path == "/dashboard" || url.path == "/dashboard/") && url.fragment == marker
    }

    // This launches Chrome normally, allowing its existing process to route
    // the request. No debugging port, copied profile, or disabled protections.
    func open(chromeURL: URL) throws {
        let executable = chromeURL.appendingPathComponent("Contents/MacOS/Google Chrome")
        guard FileManager.default.isExecutableFile(atPath: executable.path) else { throw ChromeSetupError.chromeMissing }
        let process = Process()
        process.executableURL = executable
        process.arguments = launchArguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }
}

enum AuthN8WebObservation: Equatable {
    case unknown
    case signInRequired
    case signedIn(team: String)
}

struct AuthN8WindowEvidence {
    let isIncognito: Bool
    let pageURL: URL
    let team: String?

    func observation(for run: AuthN8BrowserRun) -> AuthN8WebObservation {
        guard isIncognito == (run.mode == .incognito), pageURL.scheme == "https", pageURL.host == "authn8.com",
              pageURL.user == nil, pageURL.password == nil,
              pageURL.port == nil || pageURL.port == 443 else { return .unknown }
        if run.matchesDashboard(pageURL), let team = team, !team.isEmpty { return .signedIn(team: team) }
        if pageURL.path == "/signin", let components = URLComponents(url: pageURL, resolvingAgainstBaseURL: false),
           components.queryItems?.first(where: { $0.name == "returnUrl" })?.value == "/dashboard#" + run.marker {
            return .signInRequired
        }
        return .unknown
    }
}

// Read only native accessibility metadata for Chrome windows. Do not inspect
// extension-package pages, secure fields, or the values of website inputs.
enum ChromeWindowObserver {
    private static func value(_ element: AXUIElement, _ attribute: String) -> CFTypeRef? {
        var result: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute as CFString, &result) == .success else { return nil }
        return result
    }
    private static func text(_ element: AXUIElement, _ attribute: String) -> String {
        value(element, attribute) as? String ?? ""
    }
    private static func children(_ element: AXUIElement) -> [AXUIElement] {
        value(element, kAXChildrenAttribute) as? [AXUIElement] ?? []
    }
    private static func descendants(_ root: AXUIElement, limit: Int = 2500, includeWebContent: Bool = true) -> [AXUIElement] {
        var queue = [root], index = 0
        while index < queue.count && queue.count < limit {
            let node = queue[index]
            index += 1
            // Inputs may contain credentials; there is no reason to traverse them.
            let role = text(node, kAXRoleAttribute)
            if role == kAXTextFieldRole || role == "AXSecureTextField" { continue }
            if role == "AXWebArea" && !includeWebContent { continue }
            queue.append(contentsOf: children(node).prefix(limit - queue.count))
        }
        return queue
    }
    static func observe(pid: pid_t, run: AuthN8BrowserRun) -> AuthN8WebObservation {
        guard AXIsProcessTrusted() else { return .unknown }
        let app = AXUIElementCreateApplication(pid)
        let windows = value(app, kAXWindowsAttribute) as? [AXUIElement] ?? []
        for window in windows {
            let nodes = descendants(window)
            let nativeNodes = descendants(window, includeWebContent: false)
            // A website controls its window title. Only the native Chrome
            // toolbar indicator, outside all web areas, proves Incognito.
            let nativeIncognito = nativeNodes.filter { text($0, kAXRoleAttribute) == kAXToolbarRole }.contains { toolbar in
                    descendants(toolbar, limit: 150).contains { node in
                        [kAXButtonRole, kAXPopUpButtonRole, "AXMenuButton"].contains(text(node, kAXRoleAttribute)) &&
                        [text(node, kAXTitleAttribute), text(node, kAXDescriptionAttribute)].contains {
                            $0 == "Incognito" || $0.hasPrefix("Incognito (")
                        }
                    }
                }
            guard nativeIncognito == (run.mode == .incognito) else { continue }
            for page in nodes where text(page, kAXRoleAttribute) == "AXWebArea" {
                let raw = value(page, kAXURLAttribute)
                guard let url = (raw as? URL) ?? (raw as? String).flatMap(URL.init(string:)),
                      url.scheme == "https", url.host == "authn8.com" else { continue }
                let pageNodes = descendants(page)
                let team = pageNodes.filter { text($0, kAXRoleAttribute) == "AXLink" }.compactMap { link -> String? in
                    let title = text(link, kAXTitleAttribute)
                    let description = text(link, kAXDescriptionAttribute)
                    let label = title.hasPrefix("Authn8 ") ? title : description
                    return label.hasPrefix("Authn8 ") ? String(label.dropFirst(7)).trimmingCharacters(in: .whitespaces) : nil
                }.first
                let observed = AuthN8WindowEvidence(isIncognito: nativeIncognito, pageURL: url, team: team).observation(for: run)
                if observed != .unknown { return observed }
            }
        }
        return .unknown
    }
}
