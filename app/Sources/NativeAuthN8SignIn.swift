import Foundation
import AppKit
import ApplicationServices
import CoreGraphics

enum ChromeProcessLocator {
    private static let lock = NSLock()
    private static var activated = Set<pid_t>()
    private static var requested = Set<pid_t>()
    private static var terminationObserver: NSObjectProtocol?
    static func accessibilityRoot(pid: pid_t) -> AXUIElement {
        let root = AXUIElementCreateApplication(pid)
        AXUIElementSetMessagingTimeout(root, 1)
        var role: CFTypeRef?
        _ = AXUIElementCopyAttributeValue(root, kAXRoleAttribute as CFString, &role)
        lock.lock(); defer { lock.unlock() }
        if !requested.contains(pid), AXIsProcessTrusted() {
            requested.insert(pid)
            let status = AXUIElementSetAttributeValue(root, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
            FlowLog.shared.record(.browserDriver, counts: ["process_id": Int(pid), "a11y_activated": status == .success ? 1 : 0])
            if status == .success {
                activated.insert(pid)
                if terminationObserver == nil {
                    terminationObserver = NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: nil) { _ in
                        lock.lock(); defer { lock.unlock() }
                        for process in activated {
                            _ = AXUIElementSetAttributeValue(AXUIElementCreateApplication(process), "AXEnhancedUserInterface" as CFString, kCFBooleanFalse)
                        }
                        activated.removeAll()
                    }
                }
            }
        }
        return root
    }
    static func application() -> NSRunningApplication? {
        let candidates = NSWorkspace.shared.runningApplications.filter {
            $0.bundleIdentifier == "com.google.Chrome" && !$0.isTerminated && $0.isFinishedLaunching && $0.activationPolicy == .regular
        }
        func windows(_ app: NSRunningApplication) -> Int {
            let element = accessibilityRoot(pid: app.processIdentifier)
            var value: CFTypeRef?
            guard AXUIElementCopyAttributeValue(element, kAXWindowsAttribute as CFString, &value) == .success else { return 0 }
            return (value as? [AXUIElement])?.count ?? 0
        }
        return candidates.max { windows($0) < windows($1) }
    }
}

struct AuthN8BrowserEnvironment {
    let open: (AuthN8BrowserRun) throws -> Void
    let signInDriver: () -> AuthN8SignInDriving?
    static var live: AuthN8BrowserEnvironment {
        AuthN8BrowserEnvironment(open: { run in
            guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") else {
                throw ChromeSetupError.chromeMissing
            }
            try run.open(chromeURL: url)
        }, signInDriver: {
            guard let chrome = ChromeProcessLocator.application() else { return nil }
            return NativeAuthN8SignInDriver(pid: chrome.processIdentifier)
        })
    }
}

// Public HTTPS sign-in forms only. Never opens extension-package surfaces,
// reads browser storage, executes page scripts, or uses the clipboard.
final class NativeAuthN8SignInDriver: AuthN8ImportDriving {
    private var pid: pid_t
    private var application: AXUIElement
    private var window: AXUIElement?
    private var tab: AXUIElement?
    private var writtenPasswordField: AXUIElement?
    private var expectedIdentityEmail: String?
    private var context = UUID()
    private let bootstrapStarted = Date()
    private var menuFocusAttempts = 0
    private var launchNavigationPending = false
    private func dashboard(_ url: URL, run: AuthN8BrowserRun) -> Bool {
        AuthN8SignInURLPolicy.trustedOrigin(url) && ["/dashboard", "/dashboard/"].contains(url.path) && window != nil
    }

    private struct LocatedPage {
        var observation: AuthN8SignInPage
        var fields: [AXUIElement] = []
        var submit: AXUIElement?
    }

    init(pid: pid_t) {
        self.pid = pid
        application = ChromeProcessLocator.accessibilityRoot(pid: pid)
        FlowLog.shared.record(.browserDriver, counts: ["process_id": Int(pid)])
    }
    private func value(_ element: AXUIElement, _ attribute: String) -> CFTypeRef? {
        var result: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute as CFString, &result) == .success else { return nil }
        return result
    }
    private func text(_ element: AXUIElement, _ attribute: String) -> String {
        value(element, attribute) as? String ?? ""
    }
    private func element(_ node: AXUIElement, _ attribute: String) -> AXUIElement? {
        guard let object = value(node, attribute), CFGetTypeID(object) == AXUIElementGetTypeID() else { return nil }
        return (object as! AXUIElement)
    }
    private func role(_ element: AXUIElement) -> String { text(element, kAXRoleAttribute) }
    private func labels(_ element: AXUIElement) -> [String] {
        [text(element, kAXTitleAttribute), text(element, kAXDescriptionAttribute)]
    }
    private func normalized(_ label: String) -> String {
        label.lowercased().filter { !$0.isWhitespace && $0 != ":" }
    }
    private func labelled(_ node: AXUIElement, _ expected: String) -> Bool {
        labels(node).contains { normalized($0) == normalized(expected) }
    }
    private func nodes(_ root: AXUIElement, webContent: Bool, limit: Int = 1600) -> [AXUIElement] {
        var queue = [root], index = 0
        while index < queue.count && queue.count < limit {
            let node = queue[index]; index += 1
            if role(node) == kAXTextFieldRole || role(node) == "AXSecureTextField" { continue }
            if role(node) == "AXWebArea" && !webContent { continue }
            if webContent && (value(node, "AXHidden") as? Bool) == true { continue }
            let children = value(node, kAXChildrenAttribute) as? [AXUIElement] ?? []
            queue.append(contentsOf: children.prefix(limit - queue.count))
        }
        return queue
    }
    private func pageURL(_ page: AXUIElement) -> URL? {
        let raw = value(page, kAXURLAttribute)
        return (raw as? URL) ?? (raw as? String).flatMap(URL.init(string:))
    }
    private func enabled(_ node: AXUIElement) -> Bool { (value(node, kAXEnabledAttribute) as? Bool) == true }
    private func secure(_ node: AXUIElement) -> Bool {
        role(node) == "AXSecureTextField" || text(node, kAXSubroleAttribute) == kAXSecureTextFieldSubrole
    }
    private func same(_ lhs: AXUIElement?, _ rhs: AXUIElement?) -> Bool {
        guard let lhs = lhs, let rhs = rhs else { return false }
        return CFEqual(lhs, rhs)
    }
    private func locationMatches(_ address: URL, _ page: URL) -> Bool {
        guard AuthN8SignInURLPolicy.trustedOrigin(address), AuthN8SignInURLPolicy.trustedOrigin(page),
              let a = URLComponents(url: address, resolvingAgainstBaseURL: false),
              let b = URLComponents(url: page, resolvingAgainstBaseURL: false) else { return false }
        return a.path == b.path && a.queryItems == b.queryItems && a.fragment == b.fragment
    }
    private func teamName(_ content: [AXUIElement]) -> String? {
        let teams = content.filter { role($0) == "AXLink" }.compactMap { link -> String? in
            let candidates = labels(link).filter { $0.hasPrefix("Authn8 ") }
            return candidates.first.map { String($0.dropFirst(7)).trimmingCharacters(in: .whitespaces) }
        }
        guard teams.count == 1, let team = teams.first, !team.isEmpty else { return nil }
        return team
    }

    private func locate(run: AuthN8BrowserRun, requireFront: Bool = false) -> LocatedPage {
        guard AXIsProcessTrusted() else { return LocatedPage(observation: .unavailable) }
        let focusedWindow = element(application, kAXFocusedWindowAttribute)
        let isFront = NSWorkspace.shared.frontmostApplication?.processIdentifier == pid && (window == nil || same(focusedWindow, window))
        guard isFront || (!requireFront && window != nil) else {
            // Clicking Resume brings MFA Demo forward. Wait without stealing
            // focus. A bound dashboard may still be monitored read-only below.
            return LocatedPage(observation: .waiting)
        }
        let candidate = isFront ? focusedWindow : window
        guard let activeWindow = candidate,
              (value(activeWindow, kAXMinimizedAttribute) as? Bool) != true else { return LocatedPage(observation: .unavailable) }
        let native = nodes(activeWindow, webContent: false)
        let incognito = native.filter { role($0) == kAXToolbarRole }.contains { toolbar in
            nodes(toolbar, webContent: false, limit: 180).contains { node in
                [kAXButtonRole, kAXPopUpButtonRole, "AXMenuButton"].contains(role(node)) && labels(node).contains {
                    $0 == "Incognito" || $0.hasPrefix("Incognito (")
                }
            }
        }
        guard incognito == (run.mode == .incognito) else { return LocatedPage(observation: window == nil ? .waiting : .paused(.contextChanged)) }
        let selected = native.filter { role($0) == kAXTabGroupRole }.flatMap { group in
            nodes(group, webContent: false, limit: 200).filter { node in
                [kAXRadioButtonRole, "AXTab"].contains(role(node)) &&
                    ((value(node, kAXValueAttribute) as? Bool) == true || (value(node, kAXSelectedAttribute) as? Bool) == true)
            }
        }
        guard selected.count == 1 else { return LocatedPage(observation: .unavailable) }
        if window != nil, !same(window, activeWindow) || !same(tab, selected[0]) {
            return LocatedPage(observation: .paused(.contextChanged))
        }
        // The native omnibox and the AX web area's actual URL must agree. A
        // title, a website-created toolbar or an edited omnibox cannot bind it.
        let addressFields = native.filter { role($0) == kAXTextFieldRole && labelled($0, "Address and search bar") }
        let pages = native.filter { role($0) == "AXWebArea" }
        guard addressFields.count == 1, pages.count == 1, let url = pageURL(pages[0]),
              AuthN8SignInURLPolicy.trustedOrigin(url) else { return LocatedPage(observation: .unavailable) }
        let rawAddress = text(addressFields[0], kAXValueAttribute)
        let absoluteAddress = rawAddress.contains("://") ? rawAddress : "https://" + rawAddress
        guard let address = URL(string: absoluteAddress), locationMatches(address, url) else {
            return LocatedPage(observation: .waiting)
        }
        if window == nil {
            guard AuthN8SignInURLPolicy.initialForm(url, run: run) || run.matchesDashboard(url) else {
                return LocatedPage(observation: .waiting)
            }
            window = activeWindow; tab = selected[0]; context = UUID()
        }
        let isIdentityProfile = expectedIdentityEmail != nil && url.path == "/profile" && url.query == nil && url.fragment == nil
        if !isFront && !dashboard(url, run: run) && !isIdentityProfile { return LocatedPage(observation: .waiting) }
        let content = nodes(pages[0], webContent: true)
        guard content.filter({ role($0) == "AXWebArea" }).count == 1 else {
            return LocatedPage(observation: .unsupported)
        }
        if dashboard(url, run: run) {
            writtenPasswordField = nil
            guard let team = teamName(content) else { return LocatedPage(observation: .unavailable) }
            return LocatedPage(observation: .dashboard(team: team))
        }
        if let expected = expectedIdentityEmail, url.path == "/profile" {
            let staticNodes = content.filter { role($0) == kAXStaticTextRole }
            let staticLabels = staticNodes.flatMap { labels($0) + [text($0, kAXValueAttribute)] }
            let profileHeading = content.contains { role($0) == "AXHeading" && (labelled($0, "My Profile") || labelled($0, "Profile")) }
            let hasRole = staticLabels.contains { ["admin", "member"].contains($0.lowercased().trimmingCharacters(in: .whitespaces)) }
            guard let team = teamName(content),
                  let matches = AuthN8ProfileIdentity.matches(url: url, hasProfileHeading: profileHeading,
                      hasRole: hasRole, staticLabels: staticLabels, expectedEmail: expected) else {
                return LocatedPage(observation: .unavailable)
            }
            return LocatedPage(observation: .identity(team: team, matchesAssignedEmail: matches))
        }
        guard AuthN8SignInURLPolicy.challenge(url) else { return LocatedPage(observation: .unsupported) }
        let fields = content.filter { (role($0) == kAXTextFieldRole || role($0) == "AXSecureTextField") && enabled($0) }
        let staticNodes = content.filter { [kAXStaticTextRole, "AXHeading"].contains(role($0)) }
        let staticLabels = staticNodes.flatMap { node in labels(node) + [text(node, kAXValueAttribute)] }.map { $0.lowercased() }
        if staticLabels.contains(where: { $0.contains("captcha") || $0.contains("verify you are human") }) {
            return LocatedPage(observation: .paused(.captcha))
        }
        if staticLabels.contains(where: { $0.contains("incorrect code") }) { return LocatedPage(observation: .rejected(isOTP: true), fields: fields) }
        if staticLabels.contains(where: {
            $0.contains("invalid email or password") || $0.contains("incorrect email or password") || $0.contains("invalid credentials") ||
            $0.contains("too many failed sign-in") || $0.contains("sign-in session expired")
        }) { return LocatedPage(observation: .rejected(isOTP: false), fields: fields) }
        let buttons = content.filter { role($0) == kAXButtonRole && enabled($0) }
        let headings = content.filter { role($0) == "AXHeading" }
        if headings.contains(where: { labelled($0, "2FA Verification") }) {
            writtenPasswordField = nil
            let codes = fields.filter { labelled($0, "Authenticator Code") && !secure($0) }
            let verify = buttons.filter { labelled($0, "Verify") }
            guard fields.count == 1, codes.count == 1, verify.count == 1 else { return LocatedPage(observation: .unsupported) }
            return LocatedPage(observation: .otp(context: context), fields: codes, submit: verify[0])
        }
        guard AuthN8SignInURLPolicy.initialForm(url, run: run) else { return LocatedPage(observation: .unsupported) }
        let emails = fields.filter { labelled($0, "Email Address") && !secure($0) }
        let passwords = fields.filter { labelled($0, "Password") && secure($0) }
        let signIn = buttons.filter { labelled($0, "Sign In") }
        guard headings.contains(where: { labelled($0, "Welcome Back") }), fields.count == 2,
              emails.count == 1, passwords.count == 1, signIn.count == 1 else { return LocatedPage(observation: .unavailable) }
        return LocatedPage(observation: .primary(context: context), fields: [emails[0], passwords[0]], submit: signIn[0])
    }
    func focus(run: AuthN8BrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), let window = window, let tab = tab, let running = NSRunningApplication(processIdentifier: pid) else { return false }
        running.unhide(); running.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
        AXUIElementSetAttributeValue(window, kAXMainAttribute as CFString, kCFBooleanTrue)
        AXUIElementSetAttributeValue(window, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        AXUIElementPerformAction(window, kAXRaiseAction as CFString)
        AXUIElementPerformAction(tab, kAXPressAction as CFString)
        let end = Date().addingTimeInterval(2)
        while allowed() && Date() < end {
            if NSWorkspace.shared.frontmostApplication?.processIdentifier == pid,
               same(element(application, kAXFocusedWindowAttribute), window), transferBound() { return true }
            Thread.sleep(forTimeInterval: 0.05)
        }
        return false
    }
    private func bindLaunchWindow(run: AuthN8BrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), window == nil, AXIsProcessTrusted() else { return false }
        if let current = ChromeProcessLocator.application(), current.processIdentifier != pid {
            pid = current.processIdentifier; application = ChromeProcessLocator.accessibilityRoot(pid: pid)
            FlowLog.shared.record(.browserDriver, run: run.id, counts: ["process_id": Int(pid)])
        }
        var windows = value(application, kAXWindowsAttribute) as? [AXUIElement] ?? []
        for key in [kAXFocusedWindowAttribute, kAXMainWindowAttribute] {
            if let candidate = element(application, key), !windows.contains(where: { same($0, candidate) }) { windows.append(candidate) }
        }
        FlowLog.shared.record(.browserObservation, run: run.id, reason: "bootstrap", counts: ["windows": windows.count])
        var fieldCount = 0, pageCount = 0, markerCount = 0
        for candidate in windows {
            // A title can locate our public, nonce-tagged bootstrap window.
            // It does not authorize a credential write: the real page URL is
            // still checked after activation and before any sign-in action.
            if allowed(), text(candidate, kAXTitleAttribute).contains(run.marker),
               let running = NSRunningApplication(processIdentifier: pid) {
                running.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
                if allowed() { AXUIElementPerformAction(candidate, kAXRaiseAction as CFString) }
                if allowed() { AXUIElementSetAttributeValue(candidate, kAXMainAttribute as CFString, kCFBooleanTrue) }
            }
            let native = nodes(candidate, webContent: false)
            let fields = native.filter { role($0) == kAXTextFieldRole && labelled($0, "Address and search bar") }
            let pages = native.filter { role($0) == "AXWebArea" }
            fieldCount += fields.count; pageCount += pages.count
            guard fields.count == 1, pages.count == 1 else { continue }
            let rawAddress = text(fields[0], kAXValueAttribute)
            if rawAddress.contains(run.marker) { markerCount += 1 }
            guard let address = URL(string: rawAddress.contains("://") ? rawAddress : "https://" + rawAddress),
                  AuthN8SignInURLPolicy.trustedOrigin(address), address.path == "/robots.txt",
                  address.fragment == run.marker else { continue }
            // Plain-text documents can omit AXURL. This nonce binds only the
            // public bootstrap navigation. Credential entry still requires
            // matching actual web-area and omnibox HTTPS URLs in locate().
            if let page = pageURL(pages[0]) ?? pageURL(candidate) {
                guard AuthN8SignInURLPolicy.trustedOrigin(page), page.path == "/robots.txt",
                      page.fragment == nil || page.fragment == run.marker else { continue }
            }
            let selected = native.filter { [kAXRadioButtonRole, "AXTab"].contains(role($0)) &&
                ((value($0, kAXValueAttribute) as? Bool) == true || (value($0, kAXSelectedAttribute) as? Bool) == true) }
            guard selected.count == 1 else { continue }
            FlowLog.shared.record(.browserObservation, run: run.id, reason: "bootstrap", counts: ["matches": 1])
            window = candidate; tab = selected[0]; context = UUID()
            guard allowed(), focus(run: run, allowed: allowed) else { window = nil; tab = nil; return false }
            func sameWindow() -> Bool { allowed() && same(element(application, kAXFocusedWindowAttribute), candidate) }
            guard setAddress(fields[0], url: run.signInURL, allowed: sameWindow), sameWindow(), press(36) else { return false }
            launchNavigationPending = true
            return true
        }
        FlowLog.shared.record(.browserObservation, run: run.id, reason: "bootstrap", counts: ["fields": fieldCount, "pages": pageCount, "markers": markerCount])
        if allowed(), menuFocusAttempts < 3, Date().timeIntervalSince(bootstrapStarted) > 2 {
            menuFocusAttempts += 1
            bringLaunchWindowFromMenu(run: run, allowed: allowed)
        }
        return false
    }
    private func bringLaunchWindowFromMenu(run: AuthN8BrowserRun, allowed: () -> Bool) {
        guard allowed(), let running = NSRunningApplication(processIdentifier: pid), let bar = element(application, kAXMenuBarAttribute) else { return }
        running.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
        let menuItems = nodes(bar, webContent: false).filter { role($0) == "AXMenuBarItem" && labelled($0, "Window") }
        guard menuItems.count == 1, allowed(), AXUIElementPerformAction(menuItems[0], kAXPressAction as CFString) == .success else { return }
        Thread.sleep(forTimeInterval: 0.1)
        let suffix = String(run.id.uuidString.lowercased().suffix(12))
        let targets = nodes(menuItems[0], webContent: false).filter { item in
            role(item) == "AXMenuItem" && labels(item).contains { title in
                title.contains("authn8.com/robots.txt") && (title.contains(run.marker) || title.lowercased().contains(suffix))
            }
        }
        FlowLog.shared.record(.browserObservation, run: run.id, reason: "selection", counts: ["matches": targets.count])
        if targets.count == 1, allowed() { _ = AXUIElementPerformAction(targets[0], kAXPressAction as CFString) }
        else if allowed(), NSWorkspace.shared.frontmostApplication?.processIdentifier == pid { _ = press(53) }
    }
    func prepareLaunch(run: AuthN8BrowserRun, allowed: () -> Bool) { _ = bindLaunchWindow(run: run, allowed: allowed) }
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage {
        let result = locate(run: run).observation
        if launchNavigationPending {
            if result == .unsupported { return .waiting }
            if result != .waiting && result != .unavailable { launchNavigationPending = false }
        }
        return result
    }

    func openIdentityProfile(run: AuthN8BrowserRun, expectedTeam: String, expectedEmail: String, allowed: () -> Bool) -> Bool {
        guard allowed(), locate(run: run, requireFront: true).observation == .dashboard(team: expectedTeam),
              let boundWindow = window else { return false }
        let candidates = nodes(boundWindow, webContent: true).filter { node in
            guard role(node) == "AXLink", labelled(node, "Profile") || labelled(node, "My Profile") else { return false }
            let raw = pageURL(node) ?? URL(string: text(node, kAXValueAttribute))
            guard let url = raw, AuthN8SignInURLPolicy.trustedOrigin(url) else { return false }
            return URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath == "/profile" && url.query == nil && url.fragment == nil
        }
        guard candidates.count == 1, allowed(),
              locate(run: run, requireFront: true).observation == .dashboard(team: expectedTeam) else { return false }
        expectedIdentityEmail = expectedEmail
        guard clickCenter(candidates[0], allowed: allowed) else { expectedIdentityEmail = nil; return false }
        return true
    }

    private func press(_ key: CGKeyCode, flags: CGEventFlags = []) -> Bool {
        guard let down = CGEvent(keyboardEventSource: nil, virtualKey: key, keyDown: true),
              let up = CGEvent(keyboardEventSource: nil, virtualKey: key, keyDown: false) else { return false }
        down.flags = flags; up.flags = flags
        down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap)
        return true
    }
    private func clickCenter(_ node: AXUIElement, allowed: () -> Bool = { true }) -> Bool {
        guard let window = window else { return false }
        return NativeWebInput.click(node, window: window, allowed: { allowed() && self.transferBound() })
    }
    private func typeInto(_ field: AXUIElement, string: String, unchanged: () -> Bool) -> Bool {
        guard unchanged() else { return false }
        _ = AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        if !same(element(application, kAXFocusedUIElementAttribute), field) {
            guard unchanged(), clickCenter(field, allowed: unchanged) else { return false }
            Thread.sleep(forTimeInterval: 0.03)
        }
        func focused() -> Bool { unchanged() && same(element(application, kAXFocusedUIElementAttribute), field) }
        guard focused(), press(0, flags: .maskCommand), focused(), press(51) else { return false }
        Thread.sleep(forTimeInterval: 0.03)
        if secure(field) { writtenPasswordField = field }
        // Keyboard input produces normal browser input/change events. Setting
        // AXValue alone was observed to leave the real sign-in unsubmitted.
        // Secret text stays in memory; no pasteboard or logging is involved.
        for scalar in string.unicodeScalars {
            guard focused() else { return false }
            let chunk = Array(String(scalar).utf16)
            guard let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
                  let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) else { return false }
            chunk.withUnsafeBufferPointer { bytes in
                down.keyboardSetUnicodeString(stringLength: bytes.count, unicodeString: bytes.baseAddress)
                up.keyboardSetUnicodeString(stringLength: bytes.count, unicodeString: bytes.baseAddress)
            }
            down.flags = []; up.flags = []
            down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap)
            Thread.sleep(forTimeInterval: 0.02)
        }
        return focused()
    }
    private func setAddress(_ field: AXUIElement, url: URL, allowed: () -> Bool) -> Bool {
        guard allowed(), transferBound() else { return false }
        AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        guard allowed(), same(element(application, kAXFocusedUIElementAttribute), field),
              AXUIElementSetAttributeValue(field, kAXValueAttribute as CFString, url.absoluteString as CFString) == .success else { return false }
        return allowed() && transferBound() && text(field, kAXValueAttribute) == url.absoluteString
    }

    private func submit(_ values: [String], expected: AuthN8SignInPage, run: AuthN8BrowserRun, allowed: () -> Bool) -> Bool {
        let original = locate(run: run, requireFront: true)
        guard original.observation == expected, original.fields.count == values.count, let button = original.submit else { return false }
        func unchanged() -> Bool {
            guard allowed() else { return false }
            let fresh = locate(run: run, requireFront: true)
            return fresh.observation == expected && fresh.fields.count == original.fields.count &&
                zip(fresh.fields, original.fields).allSatisfy { same($0.0, $0.1) } && same(fresh.submit, button)
        }
        for (field, string) in zip(original.fields, values) {
            guard typeInto(field, string: string, unchanged: unchanged) else { return false }
        }
        guard unchanged() else { return false }
        return clickCenter(button, allowed: unchanged)
    }
    func submitPrimary(_ credentials: AuthN8AssignedCredentials, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        submit([credentials.email, credentials.password], expected: .primary(context: context), run: run, allowed: allowed)
    }
    func submitOTP(_ code: AuthN8OneTimeCode, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        submit([code.value], expected: .otp(context: context), run: run, allowed: allowed)
    }
    func clearTransientPassword(run: AuthN8BrowserRun) {
        guard let written = writtenPasswordField else { return }
        let page = locate(run: run, requireFront: true)
        guard page.fields.contains(where: { same($0, written) && secure($0) }) else { return }
        // Clear only the secure password field of the still-visible bound form.
        // Never reach into background tabs or other sessions to clean up.
        if AXUIElementSetAttributeValue(written, kAXValueAttribute as CFString, "" as CFString) == .success {
            writtenPasswordField = nil
        }
    }

    private func transferBound() -> Bool {
        guard NSWorkspace.shared.frontmostApplication?.processIdentifier == pid, let window = window, let tab = tab,
              same(element(application, kAXFocusedWindowAttribute), window) else { return false }
        let selected = nodes(window, webContent: false).filter { [kAXRadioButtonRole, "AXTab"].contains(role($0)) &&
            ((value($0, kAXSelectedAttribute) as? Bool) == true || (value($0, kAXValueAttribute) as? Bool) == true) }
        return selected.count == 1 && same(selected[0], tab)
    }
    private func transferContent(expectedTeam: String) -> (URL, [AXUIElement])? {
        guard transferBound(), let window = window else { return nil }
        let native = nodes(window, webContent: false), pages = native.filter { role($0) == "AXWebArea" }
        let addresses = native.filter { role($0) == kAXTextFieldRole && labelled($0, "Address and search bar") }
        guard pages.count == 1, addresses.count == 1, let url = pageURL(pages[0]), AuthN8SignInURLPolicy.trustedOrigin(url) else { return nil }
        let raw = text(addresses[0], kAXValueAttribute)
        guard let address = URL(string: raw.contains("://") ? raw : "https://" + raw), locationMatches(address, url) else { return nil }
        let content = nodes(pages[0], webContent: true, limit: 5000)
        guard teamName(content) == expectedTeam else { return nil }
        return (url, content)
    }
    private func transferNavigate(_ url: URL, run: AuthN8BrowserRun, allowed: () -> Bool) -> Bool {
        guard AuthN8SignInURLPolicy.trustedOrigin(url), allowed(), focus(run: run, allowed: allowed), let window = window else { return false }
        let addresses = nodes(window, webContent: false).filter { role($0) == kAXTextFieldRole && labelled($0, "Address and search bar") }
        guard addresses.count == 1, setAddress(addresses[0], url: url, allowed: allowed) else { return false }
        return allowed() && transferBound() && press(36)
    }
    func openImport(run: AuthN8BrowserRun, expectedTeam: String, allowed: () -> Bool) -> Bool {
        guard expectedIdentityEmail != nil, allowed(), focus(run: run, allowed: allowed) else { return false }
        if locate(run: run).observation != .identity(team: expectedTeam, matchesAssignedEmail: true) {
            guard transferNavigate(URL(string: "https://authn8.com/profile")!, run: run, allowed: allowed) else { return false }
            let deadline = Date().addingTimeInterval(15)
            while allowed() && Date() < deadline {
                if locate(run: run).observation == .identity(team: expectedTeam, matchesAssignedEmail: true) { break }
                Thread.sleep(forTimeInterval: 0.5)
            }
        }
        guard locate(run: run).observation == .identity(team: expectedTeam, matchesAssignedEmail: true) else { return false }
        return transferNavigate(URL(string: "https://authn8.com/account/manual-add")!, run: run, allowed: allowed)
    }
    func observeImport(run: AuthN8BrowserRun, name: String, expectedTeam: String) -> DestinationTransferObservation {
        guard let (url, content) = transferContent(expectedTeam: expectedTeam) else { return .waiting }
        let headings = content.filter { role($0) == "AXHeading" }
        if url.path == "/account/manual-add", headings.contains(where: { labelled($0, "Add Account Manually") }) { return .form }
        let matches = content.contains { labelled($0, name) || text($0, kAXValueAttribute) == name }
        let accountPath = url.path.split(separator: "/").contains { UUID(uuidString: String($0)) != nil }
        if matches && (accountPath || headings.contains(where: { labelled($0, "Account Setup") }) || url.path == "/account/list") { return .created }
        return .waiting
    }
    func submitImport(run: AuthN8BrowserRun, name: String, material: AuthenticatorMaterial, expectedTeam: String, allowed: () -> Bool) -> Bool {
        guard allowed(), case .form = observeImport(run: run, name: name, expectedTeam: expectedTeam),
              let (_, content) = transferContent(expectedTeam: expectedTeam) else { return false }
        let names = content.filter { role($0) == kAXTextFieldRole && labelled($0, "Account Name") }
        let secrets = content.filter { [kAXTextFieldRole, "AXTextArea"].contains(role($0)) && labelled($0, "Secret Key or OTP URI") }
        let submit = content.filter { role($0) == kAXButtonRole && labelled($0, "Add Account") && enabled($0) }
        guard names.count == 1, secrets.count == 1, submit.count == 1 else { return false }
        func unchanged() -> Bool {
            guard allowed(), case .form = observeImport(run: run, name: name, expectedTeam: expectedTeam) else { return false }; return true
        }
        guard typeInto(names[0], string: name, unchanged: unchanged), typeInto(secrets[0], string: material.uri, unchanged: unchanged), unchanged() else { return false }
        return clickCenter(submit[0], allowed: unchanged)
    }
    func openImportedRecord(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> Bool {
        guard allowed(), focus(run: run, allowed: allowed) else { return false }
        // Sharing is optional. Keep this record private; do not grant team access.
        for _ in 0..<3 {
            guard let (_, content) = transferContent(expectedTeam: expectedTeam) else { break }
            guard content.contains(where: { role($0) == "AXHeading" && labelled($0, "Account Setup") }) else { break }
            let skip = content.filter { role($0) == kAXButtonRole && (labelled($0, "Skip") || labelled($0, "Skip for now")) && enabled($0) }
            guard skip.count == 1, allowed(), clickCenter(skip[0], allowed: allowed) else { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard transferNavigate(URL(string: "https://authn8.com/account/list")!, run: run, allowed: allowed) else { return false }
        let deadline = Date().addingTimeInterval(20)
        while allowed() && Date() < deadline {
            if let (_, content) = transferContent(expectedTeam: expectedTeam), content.contains(where: { role($0) == "AXHeading" && labelled($0, name) }) { return true }
            Thread.sleep(forTimeInterval: 0.5)
        }
        return false
    }
    func readImportedCode(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> String? {
        guard allowed(), let (_, content) = transferContent(expectedTeam: expectedTeam) else { return nil }
        let headings = content.filter { role($0) == "AXHeading" && labelled($0, name) }
        guard headings.count == 1 else { return nil }
        var parent: AXUIElement? = headings[0]
        for _ in 0..<8 {
            guard let candidate = parent else { return nil }
            let card = nodes(candidate, webContent: true, limit: 250)
            let reveal = card.filter { role($0) == kAXButtonRole && labelled($0, "Reveal code for " + name) }
            let hide = card.filter { role($0) == kAXButtonRole && labelled($0, "Hide code for " + name) }
            if reveal.count + hide.count == 1 {
                if reveal.count == 1, allowed() { _ = clickCenter(reveal[0], allowed: allowed); Thread.sleep(forTimeInterval: 0.1) }
                guard allowed(), transferContent(expectedTeam: expectedTeam) != nil else { return nil }
                let values = Set(nodes(candidate, webContent: true, limit: 250).filter { role($0) == kAXStaticTextRole }.flatMap { labels($0) + [text($0, kAXValueAttribute)] }
                    .map { String($0.filter { !$0.isWhitespace }) }
                    .filter { $0.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil })
                return values.count == 1 ? values.first : nil
            }
            parent = element(candidate, kAXParentAttribute)
        }
        return nil
    }
}
