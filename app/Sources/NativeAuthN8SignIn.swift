import Foundation
import AppKit
import ApplicationServices
import CoreGraphics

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
            guard let chrome = NSWorkspace.shared.runningApplications.first(where: { $0.bundleIdentifier == "com.google.Chrome" }) else { return nil }
            return NativeAuthN8SignInDriver(pid: chrome.processIdentifier)
        })
    }
}

// Public HTTPS sign-in forms only. Never opens extension-package surfaces,
// reads browser storage, executes page scripts, or uses the clipboard.
final class NativeAuthN8SignInDriver: AuthN8SignInDriving {
    private let pid: pid_t
    private let application: AXUIElement
    private var window: AXUIElement?
    private var tab: AXUIElement?
    private var writtenPasswordField: AXUIElement?
    private var expectedIdentityEmail: String?
    private var context = UUID()

    private struct LocatedPage {
        var observation: AuthN8SignInPage
        var fields: [AXUIElement] = []
        var submit: AXUIElement?
    }

    init(pid: pid_t) {
        self.pid = pid
        application = AXUIElementCreateApplication(pid)
        AXUIElementSetMessagingTimeout(application, 0.3)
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
            if (value(node, "AXHidden") as? Bool) == true { continue }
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
        let isFront = NSWorkspace.shared.frontmostApplication?.processIdentifier == pid
        guard isFront || (!requireFront && window != nil) else {
            // Clicking Resume brings MFA Demo forward. Wait without stealing
            // focus. A bound dashboard may still be monitored read-only below.
            return LocatedPage(observation: .waiting)
        }
        let candidate = isFront ? element(application, kAXFocusedWindowAttribute) : window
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
        guard incognito == (run.mode == .incognito) else { return LocatedPage(observation: .paused(.contextChanged)) }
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
            return LocatedPage(observation: .paused(.contextChanged))
        }
        if window == nil {
            guard AuthN8SignInURLPolicy.initialForm(url, run: run) || run.matchesDashboard(url) else {
                return LocatedPage(observation: .waiting)
            }
            window = activeWindow; tab = selected[0]; context = UUID()
        }
        let isIdentityProfile = expectedIdentityEmail != nil && url.path == "/profile" && url.query == nil && url.fragment == nil
        if !isFront && !run.matchesDashboard(url) && !isIdentityProfile { return LocatedPage(observation: .waiting) }
        let content = nodes(pages[0], webContent: true)
        guard content.filter({ role($0) == "AXWebArea" }).count == 1 else {
            return LocatedPage(observation: .unsupported)
        }
        if run.matchesDashboard(url) {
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
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage { locate(run: run).observation }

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
        guard clickCenter(candidates[0]) else { expectedIdentityEmail = nil; return false }
        return true
    }

    private func press(_ key: CGKeyCode, flags: CGEventFlags = []) -> Bool {
        guard let down = CGEvent(keyboardEventSource: nil, virtualKey: key, keyDown: true),
              let up = CGEvent(keyboardEventSource: nil, virtualKey: key, keyDown: false) else { return false }
        down.flags = flags; up.flags = flags
        down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap)
        return true
    }
    private func clickCenter(_ node: AXUIElement) -> Bool {
        guard let rawPoint = value(node, kAXPositionAttribute), CFGetTypeID(rawPoint) == AXValueGetTypeID(),
              let rawSize = value(node, kAXSizeAttribute), CFGetTypeID(rawSize) == AXValueGetTypeID() else { return false }
        var point = CGPoint.zero, size = CGSize.zero
        guard AXValueGetValue(rawPoint as! AXValue, .cgPoint, &point),
              AXValueGetValue(rawSize as! AXValue, .cgSize, &size), size.width > 0, size.height > 0 else { return false }
        let center = CGPoint(x: point.x + size.width / 2, y: point.y + size.height / 2)
        guard let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: center, mouseButton: .left),
              let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: center, mouseButton: .left) else { return false }
        down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap)
        return true
    }
    private func typeInto(_ field: AXUIElement, string: String, unchanged: () -> Bool) -> Bool {
        guard unchanged() else { return false }
        _ = AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        if !same(element(application, kAXFocusedUIElementAttribute), field) {
            guard unchanged(), clickCenter(field) else { return false }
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
        return clickCenter(button)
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
}
