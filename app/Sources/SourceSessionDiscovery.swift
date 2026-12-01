import AppKit
import ApplicationServices
import Foundation

enum SourceSessionDiscovery {
    struct Session: Hashable { let host: String; let browserBundleID: String }
    static let browserBundles = ["com.google.Chrome", "com.microsoft.edgemac", "com.apple.Safari", "org.mozilla.firefox"]
    static func slackSessions() -> [Session] {
        guard AXIsProcessTrusted() else { return [] }
        var hosts = Set<Session>()
        for app in NSWorkspace.shared.runningApplications where browserBundles.contains(app.bundleIdentifier ?? "") {
            let root = ChromeProcessLocator.accessibilityRoot(pid: app.processIdentifier)
            AXUIElementSetMessagingTimeout(root, 0.5)
            var queue: [AXUIElement] = [], seen = 0
            var windows: CFTypeRef?
            if AXUIElementCopyAttributeValue(root, kAXWindowsAttribute as CFString, &windows) == .success {
                queue.append(contentsOf: windows as? [AXUIElement] ?? [])
            }
            while !queue.isEmpty && seen < 3500 {
                let node = queue.removeFirst(); seen += 1
                var raw: CFTypeRef?
                if AXUIElementCopyAttributeValue(node, kAXURLAttribute as CFString, &raw) == .success,
                   let url = (raw as? URL) ?? (raw as? String).flatMap(URL.init(string:)), let host = url.host,
                   url.scheme == "https", host.range(of: #"^[a-z0-9][a-z0-9-]*\.slack\.com$"#, options: .regularExpression) != nil,
                   !["app.slack.com", "api.slack.com", "www.slack.com", "status.slack.com"].contains(host) {
                    hosts.insert(Session(host: host, browserBundleID: app.bundleIdentifier!))
                }
                // Only browser chrome is needed to discover document URLs.
                // Entering large page trees (e.g. Sheets grids) can exhaust the
                // scan before another Slack window is reached.
                var role: CFTypeRef?
                if AXUIElementCopyAttributeValue(node, kAXRoleAttribute as CFString, &role) == .success,
                   ["AXWebArea", "AXTextField", "AXSecureTextField"].contains(role as? String ?? "") { continue }
                if AXUIElementCopyAttributeValue(node, kAXChildrenAttribute as CFString, &raw) == .success {
                    queue.append(contentsOf: (raw as? [AXUIElement] ?? []).prefix(3500 - seen))
                }
            }
        }
        FlowLog.shared.record(.browserDriver, service: .slack, reason: "workspaceDiscovery", counts: ["matches":hosts.count])
        return hosts.sorted { ($0.host, $0.browserBundleID) < ($1.host, $1.browserBundleID) }
    }
}
