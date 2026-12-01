import AppKit
import ApplicationServices

struct AppManagementToggle {
    let identifier: String
    let enabled: Bool
}

enum AppManagementPermission {
    private static var observationKey: String {
        let revision = Bundle.main.object(forInfoDictionaryKey: "MFARevision") as? String ?? "unversioned"
        return "AppManagementObserved:" + revision + ":" + Bundle.main.bundleURL.standardizedFileURL.path
    }
    static func rememberedObservation() -> Bool? {
        (UserDefaults.standard.object(forKey: observationKey) as? NSNumber)?.boolValue
    }
    static func remember(_ granted: Bool) { UserDefaults.standard.set(granted, forKey: observationKey) }

    static func resolve(pageTitle: String, appName: String, toggles: [AppManagementToggle]) -> Bool? {
        guard pageTitle == "App Management", !appName.isEmpty else { return nil }
        let matching = toggles.filter { $0.identifier == appName + "_Toggle" }
        return matching.count == 1 ? matching[0].enabled : nil
    }

    static func observe() -> Bool? {
        guard AXIsProcessTrusted(),
              let settings = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.systempreferences").first else { return nil }
        let application = AXUIElementCreateApplication(settings.processIdentifier)
        func value(_ node: AXUIElement, _ key: String) -> CFTypeRef? {
            var result: CFTypeRef?
            return AXUIElementCopyAttributeValue(node, key as CFString, &result) == .success ? result : nil
        }
        guard let windows = value(application, kAXWindowsAttribute) as? [AXUIElement] else { return nil }
        let appName = Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String ??
            Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? ""
        for window in windows {
            guard let title = value(window, kAXTitleAttribute) as? String, title == "App Management" else { continue }
            var queue = [window], toggles: [AppManagementToggle] = []
            var examined = 0
            while !queue.isEmpty && examined < 1500 {
                let node = queue.removeFirst(); examined += 1
                if let identifier = value(node, "AXIdentifier") as? String,
                   let enabled = value(node, kAXValueAttribute) as? NSNumber {
                    toggles.append(AppManagementToggle(identifier: identifier, enabled: enabled.boolValue))
                }
                queue.append(contentsOf: value(node, kAXChildrenAttribute) as? [AXUIElement] ?? [])
            }
            return resolve(pageTitle: title, appName: appName, toggles: toggles)
        }
        return nil
    }

    static func openSettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles")!)
    }
}
