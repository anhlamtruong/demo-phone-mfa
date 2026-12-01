import AppKit
import ApplicationServices
import CoreGraphics
import Foundation

enum SlackPasswordRecoveryState: Equatable {
    case idle, requestingEmail, waitingForEmail, ready, submitting, accepted, mailSignInNeeded, failed
    var message: String {
        switch self {
        case .idle: return "Google or Apple can sign you into Slack without a Slack password. Slack still requires a local password to configure this authenticator."
        case .requestingEmail: return "Requesting Slack's password setup email…"
        case .waitingForEmail: return "Opening your Gmail session and finding the matching Slack password email…"
        case .ready: return "The matching Slack email is verified and its password setup page is open. Choose a new Slack password below."
        case .submitting: return "Submitting your chosen password to Slack and checking the result…"
        case .accepted: return "Slack accepted the new password. Continuing the MFA transfer…"
        case .mailSignInNeeded: return "Sign into the Gmail account shown in the browser. The app will continue checking this mailbox automatically."
        case .failed: return "Password setup could not be confirmed. Review the visible browser page, then retry."
        }
    }
}

enum SlackPasswordRecoveryPolicy {
    static func validEmail(_ email: String) -> Bool {
        email.count <= 320 && email.range(of: #"^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+$"#, options:[.regularExpression,.caseInsensitive]) != nil
    }
    static func permits(_ url: URL, workspace: String) -> Bool {
        guard url.scheme == "https", url.host == workspace, url.user == nil, url.password == nil,
              url.port == nil || url.port == 443 else { return false }
        return url.path.range(of: #"^/(?:x-[A-Za-z0-9-]+/)?reset/[A-Za-z0-9_-]+/?$"#, options: .regularExpression) != nil
    }
    static func query(email: String, since: Date) -> String {
        "in:anywhere to:\"" + email + "\" {from:slack.com from:slack-mail.com} subject:\"Reset your password\" after:" + String(Int(since.timeIntervalSince1970) - 30)
    }
    static func matchesHeaders(sender: String, recipient: String, signature: String, email: String) -> Bool {
        let pattern = try! NSRegularExpression(pattern: #"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+"#, options:.caseInsensitive)
        func addresses(_ text: String) -> Set<String> {
            Set(pattern.matches(in:text,range:NSRange(text.startIndex...,in:text)).compactMap { Range($0.range,in:text).map { String(text[$0]).lowercased() } })
        }
        let senders=addresses(sender), recipients=addresses(recipient)
        guard senders.count == 1, recipients == [email.lowercased()],
              let domain=senders.first?.split(separator:"@").last.map(String.init), ["slack.com","slack-mail.com"].contains(domain) else { return false }
        return signature.lowercased().split(whereSeparator: { $0.isWhitespace || $0 == ":" }).contains(Substring(domain))
    }
}

// All browser interaction remains visible. Only the bound reset URL and the
// tester's chosen password live in memory; neither is logged or persisted.
final class SlackPasswordRecovery {
    var onUpdate: ((SlackPasswordRecoveryState) -> Void)?
    var onAccepted: ((String) -> Void)?
    private(set) var state: SlackPasswordRecoveryState = .idle
    private let run: SourceBrowserRun
    private let email: String
    private let source: SourceSignInDriving
    private let worker = DispatchQueue(label: "com.demo.mfa.slack-password")
    private let gate = AuthN8SignInGate()
    private var timer: Timer?
    private var busy = false
    private var started = Date()
    private var submitted = Date()
    private var searchQuery = ""
    private var resetURL: URL?
    private var resetWindow: AXUIElement?
    private var candidatePassword = ""
    init(run: SourceBrowserRun, email: String, source: SourceSignInDriving) {
        self.run = run; self.email = email; self.source = source
    }
    private func update(_ value: SlackPasswordRecoveryState) {
        state = value
        if value == .failed { candidatePassword = "" }
        FlowLog.shared.record(.sourceState, service: .slack, run: run.id, reason: "passwordRecovery", counts: ["stage": [SlackPasswordRecoveryState.idle,.requestingEmail,.waitingForEmail,.ready,.submitting,.accepted,.mailSignInNeeded,.failed].firstIndex(of: value) ?? -1])
        onUpdate?(value)
    }
    func start() {
        guard state == .idle, SlackPasswordRecoveryPolicy.validEmail(email), let workspace = run.workspaceHost,
              (try? ServiceCredentialScope(service: .slack, identity: email, workspace: workspace)) != nil else { return }
        started = Date(); searchQuery = SlackPasswordRecoveryPolicy.query(email: email, since: started)
        gate.set(true); busy = true; update(.requestingEmail)
        worker.async { [weak self] in
            guard let self = self else { return }
            let requested = self.source.requestPasswordSetup(run: self.run, allowed: { self.gate.allowed })
            var mail = URLComponents(string: "https://mail.google.com/mail/")!
            mail.queryItems = [URLQueryItem(name: "authuser", value: self.email)]
            mail.fragment = "search/" + self.searchQuery
            let opened = requested && self.open(mail.url!)
            DispatchQueue.main.async { [self] in
                guard self.gate.allowed else { return }
                self.busy = false; self.update(opened ? .waitingForEmail : .failed)
                if opened { self.timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.tick() } }
            }
        }
    }
    func cancel() { gate.set(false); timer?.invalidate(); timer = nil; candidatePassword = "" }
    private func open(_ url: URL) -> Bool {
        guard gate.allowed, let chrome = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") else { return false }
        let process = Process(); process.executableURL = chrome.appendingPathComponent("Contents/MacOS/Google Chrome")
        process.arguments = ["--profile-directory=" + run.profileDirectory, "--new-window", url.absoluteString]
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        do { try process.run(); return true } catch { return false }
    }
    private func value(_ node: AXUIElement, _ key: String) -> CFTypeRef? {
        var result: CFTypeRef?
        return AXUIElementCopyAttributeValue(node, key as CFString, &result) == .success ? result : nil
    }
    private func text(_ node: AXUIElement, _ key: String) -> String { value(node, key) as? String ?? "" }
    private func role(_ node: AXUIElement) -> String { text(node, kAXRoleAttribute) }
    private func label(_ node: AXUIElement) -> String { [kAXTitleAttribute,kAXDescriptionAttribute,kAXValueAttribute].map { text(node,$0) }.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines) }
    private func named(_ node: AXUIElement, _ name: String) -> Bool { [kAXTitleAttribute,kAXDescriptionAttribute,kAXValueAttribute].contains { text(node,$0) == name } }
    private func url(_ node: AXUIElement) -> URL? { (value(node,kAXURLAttribute) as? URL) ?? (value(node,kAXURLAttribute) as? String).flatMap(URL.init(string:)) }
    private func nodes(_ root: AXUIElement, web: Bool = true) -> [AXUIElement] {
        var all = [root], index = 0
        while index < all.count && all.count < 6500 {
            let item = all[index]; index += 1
            if ["AXTextField","AXSecureTextField"].contains(role(item)) || (!web && role(item) == "AXWebArea") { continue }
            if value(item, "AXHidden") as? Bool == true { continue }
            all.append(contentsOf: (value(item,kAXChildrenAttribute) as? [AXUIElement] ?? []).prefix(6500-all.count))
        }
        return all
    }
    private func focus(_ pid: pid_t, _ app: AXUIElement, _ window: AXUIElement) -> Bool {
        guard gate.allowed, let process = NSRunningApplication(processIdentifier: pid) else { return false }
        process.activate(options: [.activateAllWindows])
        AXUIElementPerformAction(window,kAXRaiseAction as CFString)
        AXUIElementSetAttributeValue(window,kAXMainAttribute as CFString,kCFBooleanTrue)
        let end = Date().addingTimeInterval(1)
        while Date() < end && gate.allowed {
            if BrowserFocus.isFrontmost(processID: pid, application: app) { return true }
            Thread.sleep(forTimeInterval: 0.03)
        }
        return false
    }
    private struct Surface { let pid: pid_t; let app: AXUIElement; let window: AXUIElement; let page: AXUIElement; let address: URL }
    private func surfaces() -> [Surface] {
        var result: [Surface] = []
        for process in NSWorkspace.shared.runningApplications where process.bundleIdentifier == "com.google.Chrome" && process.activationPolicy == .regular {
            let app = ChromeProcessLocator.accessibilityRoot(pid: process.processIdentifier)
            for window in value(app,kAXWindowsAttribute) as? [AXUIElement] ?? [] {
                let native = nodes(window,web:false)
                let pages = native.filter { role($0) == "AXWebArea" }
                let addresses = native.filter { role($0) == "AXTextField" && text($0,kAXDescriptionAttribute).lowercased() == "address and search bar" }
                guard pages.count == 1, addresses.count == 1 else { continue }
                let raw = text(addresses[0],kAXValueAttribute)
                guard let address = URL(string: raw.contains("://") ? raw : "https://"+raw), let document = url(pages[0]),
                      address.scheme == "https", address.host == document.host, address.path == document.path else { continue }
                result.append(Surface(pid:process.processIdentifier,app:app,window:window,page:pages[0],address:address))
            }
        }
        return result
    }
    private func mailStep() -> SlackPasswordRecoveryState {
        let matches = surfaces().filter { $0.address.host == "mail.google.com" && ($0.address.fragment?.removingPercentEncoding ?? "").contains(searchQuery) }
        FlowLog.shared.record(.browserObservation,service:.slack,run:run.id,reason:"mailWindow",counts:["matches":matches.count])
        guard matches.count == 1 else { return .waitingForEmail }
        let surface = matches[0], content = nodes(surface.page)
        guard content.contains(where: { ["AXButton","AXMenuButton","AXPopUpButton"].contains(role($0)) && label($0).contains("Google Account:") && label($0).contains("("+email+")") }) else { return .mailSignInNeeded }
        guard focus(surface.pid,surface.app,surface.window) else { return .waitingForEmail }
        let resetLinks = content.filter { role($0) == "AXLink" && named($0,"Choose a New Password") }
        if resetLinks.isEmpty {
            let messages = content.filter { role($0) == "AXLink" && label($0).contains("Reset your password -") }
            FlowLog.shared.record(.browserObservation,service:.slack,run:run.id,reason:"mailMessage",counts:["matches":messages.count])
            guard messages.count == 1 else { return .waitingForEmail }
            _ = NativeWebInput.click(messages[0],window:surface.window,allowed:{self.gate.allowed})
            return .waitingForEmail
        }
        let rows = content.filter { role($0) == "AXRow" }.map { row in
            let direct=label(row)
            if !direct.isEmpty { return direct }
            return nodes(row).filter { ["AXStaticText","AXLink"].contains(role($0)) }.map(label).joined(separator:" ").trimmingCharacters(in:.whitespacesAndNewlines)
        }
        let headersMatch = SlackPasswordRecoveryPolicy.matchesHeaders(sender:rows.first(where:{$0.hasPrefix("from:")}) ?? "",
            recipient:rows.first(where:{$0.hasPrefix("to:")}) ?? "", signature:rows.first(where:{$0.hasPrefix("signed-by:")}) ?? "",email:email)
        FlowLog.shared.record(.browserObservation,service:.slack,run:run.id,reason:"mailHeaders",counts:["matches":headersMatch ? 1:0,"fields":rows.count])
        guard headersMatch else {
            let details = content.filter { role($0) == "AXButton" && named($0,"Show details") }
            if details.count == 1 { _ = NativeWebInput.click(details[0],window:surface.window,allowed:{self.gate.allowed}) }
            return .waitingForEmail
        }
        guard resetLinks.count == 1, let target = url(resetLinks[0]), let host = run.workspaceHost,
              SlackPasswordRecoveryPolicy.permits(target,workspace:host) else { return .failed }
        resetURL = target
        return open(target) ? .ready : .failed
    }
    private func tick() {
        guard gate.allowed, !busy, [.waitingForEmail,.mailSignInNeeded,.submitting].contains(state) else { return }
        guard Date().timeIntervalSince(started) < 600 else { update(.failed); cancel(); return }
        busy = true; let submitting = state == .submitting
        worker.async { [weak self] in
            guard let self = self else { return }
            let next = submitting ? self.checkSubmitted() : self.mailStep()
            DispatchQueue.main.async {
                guard self.gate.allowed else { return }
                self.busy = false
                if self.state != next { self.update(next) }
                if next == .accepted { let password = self.candidatePassword; self.cancel(); self.onAccepted?(password) }
            }
        }
    }
    private func resetSurface() -> Surface? {
        guard let expected = resetURL else { return nil }
        let matches = surfaces().filter { $0.address == expected }
        return matches.count == 1 ? matches[0] : nil
    }
    func submit(_ password: String) {
        guard state == .ready, !busy, !password.isEmpty, password.count <= 4096 else { return }
        busy = true; candidatePassword = password; submitted = Date(); update(.submitting)
        worker.async { [weak self] in
            guard let self = self else { return }
            let sent = self.fillAndSubmit(password)
            DispatchQueue.main.async {
                guard self.gate.allowed else { return }
                self.busy = false
                if !sent { self.candidatePassword = ""; self.update(.failed) }
            }
        }
    }
    private func fillAndSubmit(_ password: String) -> Bool {
        guard let surface = resetSurface(), focus(surface.pid,surface.app,surface.window) else { return false }
        let content = nodes(surface.page)
        guard content.contains(where:{role($0) == "AXHeading" && label($0).contains("Password Reset")}) else { return false }
        let fields = content.filter { role($0) == "AXSecureTextField" || text($0,kAXSubroleAttribute) == kAXSecureTextFieldSubrole }
        let buttons = content.filter { role($0) == "AXButton" && named($0,"Change my password") }
        guard fields.count == 2, buttons.count == 1 else { return false }
        func allowed() -> Bool {
            guard self.gate.allowed, BrowserFocus.isFrontmost(processID:surface.pid,application:surface.app),
                  let focused=value(surface.app,kAXFocusedWindowAttribute), CFGetTypeID(focused)==AXUIElementGetTypeID(),
                  CFEqual(focused,surface.window), let expected=self.resetURL else { return false }
            let addresses=nodes(surface.window,web:false).filter { role($0)=="AXTextField" && text($0,kAXDescriptionAttribute).lowercased()=="address and search bar" }
            guard addresses.count==1 else { return false }
            let raw=text(addresses[0],kAXValueAttribute)
            return URL(string:raw.contains("://") ? raw : "https://"+raw)==expected
        }
        for field in fields {
            guard allowed(), NativeWebInput.click(field,window:surface.window,allowed:allowed) else { return false }
            Thread.sleep(forTimeInterval:0.05)
            func fieldFocused() -> Bool {
                guard allowed(),let focused=value(surface.app,kAXFocusedUIElementAttribute) else { return false }
                return CFEqual(focused,field)
            }
            for (key,flags) in [(CGKeyCode(0),CGEventFlags.maskCommand),(CGKeyCode(51),CGEventFlags())] {
                guard fieldFocused(), let down = CGEvent(keyboardEventSource:nil,virtualKey:key,keyDown:true), let up = CGEvent(keyboardEventSource:nil,virtualKey:key,keyDown:false) else { return false }
                down.flags=flags; up.flags=flags; down.post(tap:.cghidEventTap); up.post(tap:.cghidEventTap)
            }
            for scalar in password.unicodeScalars {
                guard fieldFocused(), let down = CGEvent(keyboardEventSource:nil,virtualKey:0,keyDown:true), let up = CGEvent(keyboardEventSource:nil,virtualKey:0,keyDown:false) else { return false }
                let units = Array(String(scalar).utf16)
                units.withUnsafeBufferPointer { p in down.keyboardSetUnicodeString(stringLength:p.count,unicodeString:p.baseAddress); up.keyboardSetUnicodeString(stringLength:p.count,unicodeString:p.baseAddress) }
                down.post(tap:.cghidEventTap); up.post(tap:.cghidEventTap); Thread.sleep(forTimeInterval:0.02)
            }
        }
        resetWindow=surface.window
        return NativeWebInput.click(buttons[0],window:surface.window,allowed:allowed)
    }
    private func checkSubmitted() -> SlackPasswordRecoveryState {
        guard let window = resetWindow, let host = run.workspaceHost else { return .failed }
        let matching = surfaces().filter { CFEqual($0.window,window) && $0.address.host == host }
        guard matching.count == 1 else { return .submitting }
        let surface = matching[0], content = nodes(surface.page)
        let visible = content.filter { ["AXStaticText","AXHeading"].contains(role($0)) }.map(label).joined(separator:" ").lowercased()
        if visible.contains("password has been reset") || visible.contains("password has been changed") || visible.contains("password was changed") ||
            (surface.address.path == "/account/settings" && visible.contains("email address")) { return .accepted }
        if Date().timeIntervalSince(submitted)>20 { return .failed }
        return .submitting
    }
    deinit { timer?.invalidate() }
}
