import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import Vision
import ScreenCaptureKit

struct SourceBrowserEnvironment {
    let open: (SourceBrowserRun) throws -> Void
    let driver: () -> SourceSignInDriving?
    static var live: SourceBrowserEnvironment {
        SourceBrowserEnvironment(open: { run in
            guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: run.browserBundleID) else { throw ChromeSetupError.chromeMissing }
            try run.open(chromeURL: url)
        }, driver: {
            guard let process = ChromeProcessLocator.application() else { return nil }
            return NativeSourceSignInDriver(pid: process.processIdentifier)
        })
    }
}

final class NativeSourceSignInDriver: SourceEnrollmentDriving {
    private var pid: pid_t
    private var application: AXUIElement
    private var boundWindow: AXUIElement?
    private var boundTab: AXUIElement?
    private var formContext = UUID()
    private var priorFields: [AXUIElement] = []
    private var priorKind: SourceFormKind?
    private var passwordField: AXUIElement?
    private var diagnostic = "page"
    private var diagnosticCounts: [String: Int] = [:]
    private var capturedSetup = false
    private var confirmationTransition: (run: UUID, digest: String, url: URL, page: AXUIElement)?
    private var didSave = false
    private var advancedSetup = Set<String>()
    private var choiceTarget: AXUIElement?
    private var choiceContext = UUID()
    private var sharedMetaAccountApproved = false
    private var planner: ScenePlanning?
    private var googleSignInStarted = false
    private var googleLaunchChoice = false
    private var googleIdentity = ""
    private var verifiedAWSRun: UUID?
    private var verifiedAWSPage: AXUIElement?
    private let createdAt = Date()
    private var retryingCredentials = false
    private var resultSettlesAt = Date.distantPast

    private struct Page {
        let state: SourceSignInPage
        var fields: [AXUIElement] = []
        var submit: AXUIElement?
        var choice: AXUIElement?
    }
    init(pid: pid_t) {
        self.pid = pid
        application = ChromeProcessLocator.accessibilityRoot(pid: pid)
    }
    private func value(_ node: AXUIElement, _ key: String) -> CFTypeRef? {
        var result: CFTypeRef?
        return AXUIElementCopyAttributeValue(node, key as CFString, &result) == .success ? result : nil
    }
    private func text(_ node: AXUIElement, _ key: String) -> String { value(node, key) as? String ?? "" }
    private func element(_ node: AXUIElement, _ key: String) -> AXUIElement? {
        guard let item = value(node, key), CFGetTypeID(item) == AXUIElementGetTypeID() else { return nil }
        return (item as! AXUIElement)
    }
    private func role(_ node: AXUIElement) -> String { text(node, kAXRoleAttribute) }
    private func labels(_ node: AXUIElement) -> [String] { [text(node, kAXTitleAttribute), text(node, kAXDescriptionAttribute)] }
    private func normalized(_ text: String) -> String { text.lowercased().trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ":")) }
    private func labelled(_ node: AXUIElement, _ names: Set<String>) -> Bool { labels(node).contains { names.contains(normalized($0)) } }
    private func same(_ a: AXUIElement?, _ b: AXUIElement?) -> Bool { a != nil && b != nil && CFEqual(a!, b!) }
    private func enabled(_ node: AXUIElement) -> Bool { value(node, kAXEnabledAttribute) as? Bool == true }
    private func isSelected(_ node: AXUIElement) -> Bool {
        if let number = value(node, kAXValueAttribute) as? NSNumber { return number.boolValue }
        return ["1", "true"].contains(text(node, kAXValueAttribute).lowercased())
    }
    private func secure(_ node: AXUIElement) -> Bool { role(node) == "AXSecureTextField" || text(node, kAXSubroleAttribute) == kAXSecureTextFieldSubrole }
    private func url(_ node: AXUIElement) -> URL? { (value(node, kAXURLAttribute) as? URL) ?? (value(node, kAXURLAttribute) as? String).flatMap(URL.init(string:)) }
    private func sameLocation(_ a: URL, _ b: URL, service: SourceService) -> Bool {
        guard service.permits(a), service.permits(b), let left = URLComponents(url: a, resolvingAgainstBaseURL: false),
              let right = URLComponents(url: b, resolvingAgainstBaseURL: false) else { return false }
        func host(_ value: String?) -> String? {
            service == .facebook && value == "www.facebook.com" ? "facebook.com" : value
        }
        return host(left.host) == host(right.host) && (left.path.isEmpty ? "/" : left.path) == (right.path.isEmpty ? "/" : right.path)
            && left.queryItems == right.queryItems
    }
    private func descendants(_ root: AXUIElement, web: Bool) -> [AXUIElement] {
        var nodes = [root], index = 0
        while index < nodes.count && nodes.count < 2400 {
            let node = nodes[index]; index += 1
            if role(node) == kAXTextFieldRole || role(node) == "AXSecureTextField" { continue }
            if role(node) == "AXWebArea" && !web { continue }
            if web && value(node, "AXHidden") as? Bool == true { continue }
            nodes.append(contentsOf: (value(node, kAXChildrenAttribute) as? [AXUIElement] ?? []).prefix(2400 - nodes.count))
        }
        return nodes
    }
    private func nativeSelection(_ window: AXUIElement) -> AXUIElement? {
        let items = descendants(window, web: false).filter { [kAXRadioButtonRole, "AXTab"].contains(role($0)) &&
            (value($0, kAXSelectedAttribute) as? Bool == true || value($0, kAXValueAttribute) as? Bool == true) }
        return items.count == 1 ? items[0] : nil
    }
    private func boundFront() -> Bool {
        guard BrowserFocus.isFrontmost(processID: pid, application: application),
              let window = element(application, kAXFocusedWindowAttribute), same(window, boundWindow),
              let tab = nativeSelection(window), same(tab, boundTab) else { return false }
        return value(window, kAXMinimizedAttribute) as? Bool != true
    }
    private func initialWindow(run: SourceBrowserRun) -> AXUIElement? {
        // A new Chrome window can open behind the app. Bind only the unique
        // selected tab carrying this run's marker, never another signed-in tab.
        // AuthN8's owned Chrome and the tester's normal Chrome can be separate
        // processes. Window count/frontmost guesses can select the wrong one.
        var matches: [(pid_t, AXUIElement, AXUIElement)] = []
        for candidate in NSWorkspace.shared.runningApplications where candidate.bundleIdentifier == run.browserBundleID && !candidate.isTerminated && candidate.activationPolicy == .regular {
            let root = ChromeProcessLocator.accessibilityRoot(pid: candidate.processIdentifier)
            let windows = value(root, kAXWindowsAttribute) as? [AXUIElement] ?? []
            for window in windows {
                guard nativeSelection(window) != nil else { continue }
                let nodes = descendants(window, web: false)
                let addresses = nodes.filter { role($0) == kAXTextFieldRole && labelled($0, ["address and search bar"]) }
                guard addresses.count == 1 else { continue }
                let address = text(addresses[0], kAXValueAttribute)
                guard let destination = URL(string: address.contains("://") ? address : "https://" + address),
                      run.permits(destination), run.hasMarker(destination) else { continue }
                matches.append((candidate.processIdentifier, root, window))
            }
        }
        diagnosticCounts = ["windows": matches.count]
        guard matches.count == 1 else { return nil }
        pid = matches[0].0; application = matches[0].1
        return matches[0].2
    }
    private func locate(run: SourceBrowserRun, expectedIdentity: String) -> Page {
        diagnostic = "page"; diagnosticCounts = [:]
        guard AXIsProcessTrusted() else { return Page(state: .needsAttention(.notVisible)) }
        guard let window = boundWindow ?? initialWindow(run: run) else {
            diagnostic = "window"
            return Page(state: run.service == .aws && Date().timeIntervalSince(createdAt) > 5 ? .needsAttention(.notVisible) : .waiting)
        }
        let front = BrowserFocus.isFrontmost(processID: pid, application: application)
        guard value(window, kAXMinimizedAttribute) as? Bool != true else { return Page(state: .needsAttention(.notVisible)) }
        let native = descendants(window, web: false)
        guard let selected = nativeSelection(window) else { diagnostic = "selection"; return Page(state: .waiting) }
        if boundWindow != nil && (!same(window, boundWindow) || !same(selected, boundTab)) { return Page(state: .needsAttention(.contextChanged)) }
        let incognito = native.filter { role($0) == kAXToolbarRole }.contains { toolbar in
            descendants(toolbar, web: false).contains { node in
                [kAXButtonRole, kAXPopUpButtonRole, "AXMenuButton"].contains(role(node)) && labels(node).contains { $0 == "Incognito" || $0.hasPrefix("Incognito (") }
            }
        }
        guard incognito == (run.mode == .incognito) else { diagnostic = "mode"; return Page(state: boundWindow == nil ? .waiting : .needsAttention(.contextChanged)) }
        let webAreas = native.filter { role($0) == "AXWebArea" }
        let omniboxes = native.filter { role($0) == kAXTextFieldRole && labelled($0, ["address and search bar"]) }
        guard webAreas.count == 1, omniboxes.count == 1, let pageURL = url(webAreas[0]) else { return Page(state: .waiting) }
        let googlePage = run.service == .slack && googleSignInStarted && pageURL.scheme == "https" && pageURL.host == "accounts.google.com" && pageURL.user == nil && pageURL.password == nil && (pageURL.port == nil || pageURL.port == 443)
        guard run.permits(pageURL) || googlePage else { return Page(state: .waiting) }
        let address = text(omniboxes[0], kAXValueAttribute)
        guard let addressURL = URL(string: address.contains("://") ? address : "https://" + address),
              googlePage ? (addressURL.scheme == pageURL.scheme && addressURL.host == pageURL.host && addressURL.path == pageURL.path && addressURL.query == pageURL.query) : sameLocation(addressURL, pageURL, service: run.service) else {
            diagnostic = "address"
            // Chrome updates its address bar before replacing the old web area.
            // Wait for both surfaces to agree; never submit into this interim state.
            return Page(state: .waiting)
        }
        if boundWindow == nil {
            // Facebook's accessibility URL omits the fragment. Bind using the
            // actual address bar marker and matching document origin/path.
            guard run.hasMarker(addressURL),
                  run.service == .aws || pageURL.fragment == nil || pageURL.fragment == run.marker else { diagnostic = "marker"; return Page(state: .waiting) }
            boundWindow = window; boundTab = selected
        }
        guard front, boundFront() else { diagnostic = "focus"; return Page(state: .focusRequired) }
        let content = descendants(webAreas[0], web: true)
        guard content.filter({ role($0) == "AXWebArea" }).count == 1 else { return Page(state: .needsAttention(.unsupportedStep)) }
        let staticLabels = content.filter { [kAXStaticTextRole, "AXHeading"].contains(role($0)) }.flatMap { labels($0) + [text($0, kAXValueAttribute)] }
        let lowercase = staticLabels.map(normalized)
        if !expectedIdentity.isEmpty { googleIdentity = expectedIdentity }
        if googlePage { return googleSignInPage(content: content, words: lowercase) }
        if run.service == .slack {
            let google = content.filter { role($0) == kAXButtonRole && enabled($0) && labelled($0,["google","continue with google"]) }
            if google.count == 1 && lowercase.contains(where: { $0.contains("sign in") }) {
                googleLaunchChoice = true
                return choicePage(google[0])
            }
            if lowercase.contains(where: { $0.contains("single sign-on") && ($0.contains("required") || $0.contains("sign in with")) }) {
                return Page(state: .needsAttention(.managedBySSO))
            }
            if pageURL.host == run.workspaceHost && pageURL.path == "/account/settings" {
                let emailSections = content.filter { role($0) == "AXHeading" && labelled($0, ["email address"]) }
                if emailSections.count == 1 {
                    // Read the email only from the account-settings section;
                    // unrelated administrator/contact emails are not identities.
                    var parent = element(emailSections[0], kAXParentAttribute)
                    for _ in 0..<3 {
                        guard let scope = parent else { break }
                        let words = descendants(scope, web: true).filter { role($0) == kAXStaticTextRole }.map { text($0, kAXValueAttribute) }
                        let joined = words.joined(separator: " ")
                        let regex = try! NSRegularExpression(pattern: #"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+"#, options: .caseInsensitive)
                        let matches = Set(regex.matches(in: joined, range: NSRange(joined.startIndex..., in: joined)).compactMap { Range($0.range, in: joined).map { String(joined[$0]) } })
                        if matches.count == 1 { return Page(state: .observedIdentity(matches.first!)) }
                        parent = element(scope, kAXParentAttribute)
                    }
                }
            }
        }
        if run.service == .facebook, pageURL.host == "accountscenter.facebook.com",
           lowercase.contains(where: { $0.contains("we've sent a confirmation code") && $0.contains("@") }) {
            return Page(state: .emailVerification)
        }
        if Date() < resultSettlesAt { return Page(state: .waiting) }
        if lowercase.contains(where: { $0.contains("captcha") || $0.contains("verify you are human") }) { return Page(state: .needsAttention(.humanCheck)) }
        if !retryingCredentials && lowercase.contains(where: SourceCredentialResponse.isRejected) { return Page(state: .needsAttention(.credentialsRejected)) }
        if lowercase.contains(where: { $0.contains("incorrect code") || $0.contains("invalid authentication code") }) { return Page(state: .needsAttention(.codeRejected)) }
        let fields = content.filter { [kAXTextFieldRole, "AXSecureTextField"].contains(role($0)) && enabled($0) }
        let buttons = content.filter { role($0) == kAXButtonRole && enabled($0) }
        diagnosticCounts = ["fields": fields.count, "buttons": buttons.count]
        let path = pageURL.path.lowercased()
        let loginPath: Bool
        switch run.service {
        case .facebook: loginPath = path == "/" || ["/login", "/checkpoint", "/two_step_verification", "/auth_platform"].contains { path.hasPrefix($0) }
        case .github: loginPath = path == "/login" || path == "/session" || path.hasPrefix("/sessions/two-factor") ||
            (path == "/settings/security" && content.contains { role($0) == "AXHeading" && labelled($0, ["confirm access"]) })
        case .slack: loginPath = path.contains("signin") || path.contains("checkcookie") || path == "/sudo" ||
            (path.hasPrefix("/account/settings/2fa") && fields.contains(where: secure))
        case .google: loginPath = pageURL.host == "accounts.google.com" && (["/v3/signin", "/signin", "/servicelogin"].contains { path.hasPrefix($0) })
        case .aws: loginPath = pageURL.host?.hasSuffix("signin.aws.amazon.com") == true
        }
        if loginPath {
            if run.service == .aws, let target = run.awsAccount {
                let kind = target.kind == .root ? "root user" : "iam user"
                let choices = content.filter { role($0) == "AXRadioButton" && enabled($0) && labelled($0, [kind]) && !isSelected($0) }
                if choices.count == 1 { return choicePage(choices[0]) }
            }
            if lowercase.contains(where: { $0.contains("scan the qr") || $0.contains("set up your authenticator") || $0.contains("set up an authenticator") }) {
                return Page(state: .needsAttention(.unsupportedStep))
            }
            if run.service == .github, path.hasPrefix("/sessions/two-factor"), !path.hasPrefix("/sessions/two-factor/app") {
                // GitHub's mobile prompt links through mobile_metrics, so bind
                // by exact visible label and the allowed destination together.
                let choices = content.filter { node in
                    guard role(node) == "AXLink", labelled(node, ["authenticator app"]), let target = url(node), run.service.permits(target) else { return false }
                    return target.path == "/sessions/two-factor/app" ||
                        (target.path == "/sessions/two-factor/mobile_metrics" && URLComponents(url: target, resolvingAgainstBaseURL: false)?.queryItems?.contains(URLQueryItem(name: "reason", value: "two_factor_app_prompt")) == true)
                }
                let menus = content.filter { [kAXButtonRole, "AXDisclosureTriangle"].contains(role($0)) && enabled($0) && labelled($0, ["more options"]) }
                let choice = choices.count == 1 ? choices.first : (choices.isEmpty && menus.count == 1 ? menus.first : nil)
                if let choice = choice {
                    if !same(choice, choiceTarget) { choiceContext = UUID(); choiceTarget = choice }
                    diagnostic = "authenticatorChoice"
                    return Page(state: .authenticatorChoice(context: choiceContext), choice: choice)
                }
            }
            var usernames = fields.filter { !secure($0) && labelled($0, ["email address or phone number", "email or phone", "email address", "username or email address", "email", "iam user name", "iam username", "user name", "root user email address"]) }
            if let target = run.awsAccount {
                let names: Set<String> = target.kind == .root ? ["email address", "email", "root user email address"] : ["iam user name", "iam username", "user name", "username"]
                usernames = fields.filter { !secure($0) && labelled($0, names) }
            }
            let slackPasswordPage = run.service == .slack && lowercase.contains { $0.contains("confirm your password") }
            let passwords = fields.filter { secure($0) && (slackPasswordPage || labelled($0, ["password", "enter your password"])) }
            let codes = fields.filter { !secure($0) && labelled($0, ["authentication code", "verification code", "enter the verification code", "enter code", "enter the code", "code", "login code", "mfa code", "mfa token", "mfa authentication code"]) }
            let submits = buttons.filter { labelled($0, ["sign in", "log in", "login", "next", "continue", "verify", "confirm", "confirm password", "sign in with email"]) }
            diagnosticCounts.merge(["usernames": usernames.count, "passwords": passwords.count, "codes": codes.count]) { _, value in value }
            if submits.count == 1 {
                let kind: SourceFormKind?, chosen: [AXUIElement]
                if usernames.count == 1 && passwords.count == 1 && codes.isEmpty { kind = .primary; chosen = [usernames[0], passwords[0]] }
                else if usernames.count == 1 && passwords.isEmpty && codes.isEmpty { kind = .username; chosen = usernames }
                else if passwords.count == 1 && usernames.isEmpty && codes.isEmpty { kind = .password; chosen = passwords }
                else if codes.count == 1 && passwords.isEmpty && usernames.isEmpty && lowercase.contains(where: { $0.contains("two-factor") || $0.contains("2-step") || $0.contains("authenticator") || $0.contains("verification") || $0.contains("multi-factor") || $0.contains("mfa") }) { kind = .totp; chosen = codes }
                else { kind = nil; chosen = [] }
                if let kind = kind, front {
                    diagnostic = "form"
                    if priorKind != kind || priorFields.count != chosen.count || !zip(priorFields, chosen).allSatisfy({ same($0.0, $0.1) }) {
                        formContext = UUID(); priorKind = kind; priorFields = chosen
                    }
                    return Page(state: .form(kind, context: formContext), fields: chosen, submit: submits[0])
                }
            }
            diagnostic = "form"
            return Page(state: .waiting)
        }
        if run.service == .aws {
            guard let target = run.awsAccount else { return Page(state: .needsAttention(.identityMismatch)) }
            if AWSAccountSelection.isSecurityPage(pageURL) {
                switch target.observedIdentityMatch(in: staticLabels.joined(separator: " ")) {
                case true?: verifiedAWSRun = run.id; verifiedAWSPage = webAreas[0]; return Page(state: .observedIdentity(target.identity))
                case false?: verifiedAWSRun = nil; verifiedAWSPage = nil; return Page(state: .needsAttention(.identityMismatch))
                case nil: return Page(state: verifiedAWSRun == run.id && same(verifiedAWSPage, webAreas[0]) ? .mfaSettings : .waiting)
                }
            }
            return Page(state: .sessionPresent)
        }
        if run.service == .slack && pageURL.host == run.workspaceHost && path.hasPrefix("/account/settings/2fa") {
            return Page(state: .mfaSettings)
        }
        if pageURL.host == run.mfaURL.host && path == run.mfaURL.path.lowercased() {
            guard content.contains(where: { role($0) == "AXHeading" }) else { return Page(state: .waiting) }
            if run.service == .facebook, !sharedMetaAccountApproved,
               lowercase.contains(where: { $0.contains("meta account") }) {
                return Page(state: .needsAttention(.sharedMetaAccount))
            }
            return Page(state: fields.contains(where: secure) ? .needsAttention(.unsupportedStep) : .mfaSettings)
        }
        let identityURL = run.service.identityURL(for: expectedIdentity)
        if pageURL.host == identityURL.host && path == identityURL.path.lowercased() {
            diagnostic = "identity"
            let links = content.filter { role($0) == "AXLink" }
            if run.service == .github && !expectedIdentity.contains("@") {
                let profiles = links.filter { labelled($0, ["go to your personal profile", "your profile"]) }.compactMap(url)
                if profiles.count == 1, let profile = profiles.first, profile.host == "github.com" {
                    if expectedIdentity.isEmpty, profile.path.split(separator: "/").count == 1 {
                        return Page(state: .observedIdentity(String(profile.path.dropFirst())))
                    }
                    return Page(state: .identity(matches: profile.path.lowercased() == "/" + expectedIdentity.lowercased()))
                }
                let headings = content.filter { role($0) == "AXHeading" }.flatMap { descendants($0, web: true) }
                let headingProfiles = headings.filter { role($0) == "AXLink" }.compactMap(url)
                if let profile = headingProfiles.first(where: { $0.host == "github.com" && $0.path.split(separator: "/").count == 1 }) {
                    if !expectedIdentity.isEmpty { return Page(state: .identity(matches: profile.path.lowercased() == "/" + expectedIdentity.lowercased())) }
                }
            }
            let possibleLabels = staticLabels + content.filter { [kAXButtonRole, kAXPopUpButtonRole].contains(role($0)) }.flatMap(labels)
            let expression = try! NSRegularExpression(pattern: #"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+"#, options: .caseInsensitive)
            let emails = Set(possibleLabels.flatMap { label in expression.matches(in: label, range: NSRange(label.startIndex..., in: label)).compactMap { match in Range(match.range, in: label).map { String(label[$0]).lowercased() } } })
            if expectedIdentity.isEmpty, [.github, .google].contains(run.service) {
                let accountLabels = content.filter { [kAXButtonRole, "AXLink"].contains(role($0)) }.flatMap(labels).filter { $0.lowercased().contains("google account") }
                let accountEmails = Set(accountLabels.flatMap { label in expression.matches(in: label, range: NSRange(label.startIndex..., in: label)).compactMap { match in Range(match.range, in: label).map { String(label[$0]).lowercased() } } })
                if run.service == .google, accountEmails.count == 1, let email = accountEmails.first { return Page(state: .observedIdentity(email)) }
                return Page(state: .needsAttention(.identityNeeded))
            }
            if run.service == .github && expectedIdentity.contains("@"), !emails.isEmpty {
                return Page(state: .identity(matches: emails.contains(expectedIdentity.lowercased())))
            }
            if run.service == .facebook, expectedIdentity.contains("@"), !emails.isEmpty,
               content.contains(where: { role($0) == "AXHeading" && labelled($0, ["contact info"]) }) {
                return Page(state: .identity(matches: emails.contains(expectedIdentity.lowercased())))
            }
            if expectedIdentity.contains("@"), emails.count == 1 { return Page(state: .identity(matches: emails.contains(expectedIdentity.lowercased()))) }
            return Page(state: .waiting)
        }
        return Page(state: .sessionPresent)
    }
    func observe(run: SourceBrowserRun, expectedIdentity: String) -> SourceSignInPage {
        let page = locate(run: run, expectedIdentity: expectedIdentity)
        FlowLog.shared.record(.browserObservation, service: run.service, run: run.id, reason: diagnostic, counts: diagnosticCounts)
        return page.state
    }
    func prepareCredentialRetry(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), boundFront(), let page = setupURL(run: run), run.permits(page) else { return false }
        retryingCredentials = true; resultSettlesAt = .distantPast
        priorFields = []; priorKind = nil; formContext = UUID()
        return true
    }
    func chooseAuthenticator(run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        guard allowed(), boundFront() else { return false }
        let page = locate(run: run, expectedIdentity: "")
        guard page.state == .authenticatorChoice(context: context), let target = page.choice else { return false }
        if run.service == .slack && googleLaunchChoice { googleSignInStarted = true; googleLaunchChoice = false }
        return clickCenter(target, allowed: {
            allowed() && self.locate(run: run, expectedIdentity: "").state == page.state
        })
    }
    private func choicePage(_ target: AXUIElement) -> Page {
        if !same(target,choiceTarget) { choiceContext=UUID(); choiceTarget=target }
        return Page(state:.authenticatorChoice(context:choiceContext),choice:target)
    }
    private func googleSignInPage(content: [AXUIElement], words: [String]) -> Page {
        guard content.contains(where: { labels($0).contains(where: { $0.lowercased().contains("slack") }) }) else { return Page(state:.needsAttention(.googleSignInNeeded)) }
        if words.contains(where:{$0.contains("choose an account")}) {
            guard SlackPasswordRecoveryPolicy.validEmail(googleIdentity) else { return Page(state:.needsAttention(.googleIdentityNeeded)) }
            let matches=content.filter { role($0)=="AXLink" && labels($0).contains(where: { $0.split(whereSeparator:{$0.isWhitespace}).contains(where:{$0.caseInsensitiveCompare(googleIdentity) == .orderedSame}) }) }
            guard matches.count==1 else { return Page(state:.needsAttention(.googleSignInNeeded)) }
            return choicePage(matches[0])
        }
        if words.contains(where:{$0.contains("you're signing back in to slack")}),
           content.contains(where:{ labels($0).contains(where:{$0.lowercased().contains(googleIdentity.lowercased())}) }), !googleIdentity.isEmpty {
            let buttons=content.filter { role($0)==kAXButtonRole && enabled($0) && labelled($0,["continue"]) }
            if buttons.count==1 { return choicePage(buttons[0]) }
        }
        return Page(state:.needsAttention(.googleSignInNeeded))
    }
    func approveSharedMetaAccount(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), run.service == .facebook,
              locate(run: run, expectedIdentity: "").state == .needsAttention(.sharedMetaAccount) else { return false }
        sharedMetaAccountApproved = true
        return true
    }
    func requestPasswordSetup(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard run.service == .slack, focus(run: run, allowed: allowed),
              let content = setupContent(run: run) else { return false }
        let links = content.filter { role($0) == "AXLink" &&
            labelled($0, ["need to create or reset your slack password?"]) }
        guard links.count == 1 else { return false }
        return clickCenter(links[0], allowed: allowed)
    }
    func setPlanner(_ planner: ScenePlanning) { self.planner = planner }
    func recoverUnknown(run: SourceBrowserRun, allowed: @escaping () -> Bool) -> Bool {
        guard let planner = planner, allowed(), let content = setupContent(run: run) else { return false }
        // Unknown credential forms must be classified, not worked around by
        // clicking unrelated navigation. Never send field values to the model.
        guard !content.contains(where: { secure($0) && enabled($0) }) else { return false }
        var targets: [AXUIElement] = [], originals: [String] = [], controls: [SceneControl] = []
        for node in content where [kAXButtonRole, "AXLink"].contains(role(node)) && enabled(node) {
            guard let original = labels(node).first(where: { !$0.isEmpty }) else { continue }
            var label = original
            if normalized(label) == "expand" {
                var parent = element(node, kAXParentAttribute)
                for _ in 0..<3 {
                    guard let scope = parent else { break }
                    let headings = descendants(scope, web: true).filter { role($0) == "AXHeading" }.flatMap(labels).filter { !$0.isEmpty }
                    if let heading = headings.first { label += " " + heading; break }
                    parent = element(scope, kAXParentAttribute)
                }
            }
            guard SceneControlPolicy.permits(label: label), role(node) != "AXLink" || url(node).map(run.permits) == true else { continue }
            if run.service == .slack && label.range(of: #"authenticator|authentication|two.factor|use an app|another method|continue|next|set up"#, options: [.regularExpression,.caseInsensitive]) == nil { continue }
            targets.append(node); originals.append(original)
            controls.append(SceneControl(id: "c\(controls.count)", role: role(node) == "AXLink" ? "link" : "button", label: label))
            if targets.count == 30 { break }
        }
        let screen = UUID()
        FlowLog.shared.record(.aiPlan, service: run.service, run: run.id, reason: "start", counts: ["buttons": controls.count])
        guard let id = planner.choose(screen: screen, controls: controls, allowed: allowed),
              let index = controls.firstIndex(where: { $0.id == id }), allowed(),
              let current = setupContent(run: run), current.contains(where: { same($0, targets[index]) }),
              labels(targets[index]).contains(originals[index]) else { return false }
        let clicked = clickCenter(targets[index], allowed: allowed)
        FlowLog.shared.record(.aiPlan, service: run.service, run: run.id, reason: clicked ? "success" : "failed")
        return clicked
    }
    func focus(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), let window = boundWindow, let tab = boundTab,
              let app = NSRunningApplication(processIdentifier: pid) else { return false }
        app.unhide(); app.activate(options: [.activateAllWindows])
        AXUIElementSetAttributeValue(window, kAXMainAttribute as CFString, kCFBooleanTrue)
        AXUIElementSetAttributeValue(window, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        guard allowed() else { return false }
        AXUIElementPerformAction(window, kAXRaiseAction as CFString)
        AXUIElementPerformAction(tab, kAXPressAction as CFString)
        let end = Date().addingTimeInterval(2)
        while Date() < end && allowed() {
            if boundFront() { return true }
            app.activate(options: [.activateAllWindows])
            AXUIElementPerformAction(window, kAXRaiseAction as CFString)
            Thread.sleep(forTimeInterval: 0.05)
        }
        return false
    }
    private func press(_ key: CGKeyCode, flags: CGEventFlags = []) -> Bool {
        guard let down = CGEvent(keyboardEventSource: nil, virtualKey: key, keyDown: true), let up = CGEvent(keyboardEventSource: nil, virtualKey: key, keyDown: false) else { return false }
        down.flags = flags; up.flags = flags; down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap); return true
    }
    private func type(_ string: String, into field: AXUIElement, allowed: () -> Bool) -> Bool {
        guard allowed() else { return false }
        AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        if !same(element(application, kAXFocusedUIElementAttribute), field) {
            guard clickCenter(field, allowed: allowed) else { return false }
            Thread.sleep(forTimeInterval: 0.05)
        }
        guard same(element(application, kAXFocusedUIElementAttribute), field), press(0, flags: .maskCommand), press(51) else { return false }
        if secure(field) { passwordField = field }
        for scalar in string.unicodeScalars {
            guard allowed(), same(element(application, kAXFocusedUIElementAttribute), field),
                  let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true), let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) else { return false }
            let characters = Array(String(scalar).utf16)
            characters.withUnsafeBufferPointer { p in
                down.keyboardSetUnicodeString(stringLength: p.count, unicodeString: p.baseAddress)
                up.keyboardSetUnicodeString(stringLength: p.count, unicodeString: p.baseAddress)
            }
            down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap)
            Thread.sleep(forTimeInterval: 0.015)
        }
        return allowed()
    }
    func submit(_ kind: SourceFormKind, values: [String], run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        FlowLog.shared.record(.browserSubmit, service: run.service, run: run.id, reason: kind.rawValue)
        guard boundFront() else { return false }
        let page = locate(run: run, expectedIdentity: "")
        guard page.state == .form(kind, context: context), page.fields.count == values.count, let submit = page.submit else { return false }
        func unchanged() -> Bool {
            guard allowed(), boundFront() else { return false }
            let current = locate(run: run, expectedIdentity: "")
            return current.state == page.state && current.fields.count == page.fields.count && zip(current.fields, page.fields).allSatisfy { same($0.0, $0.1) } && same(current.submit, submit)
        }
        for (field, string) in zip(page.fields, values) {
            guard type(string, into: field, allowed: unchanged) else {
                FlowLog.shared.record(.browserSubmit, service: run.service, run: run.id, reason: "inputInterrupted")
                return false
            }
        }
        FlowLog.shared.record(.browserSubmit, service: run.service, run: run.id, reason: "inputEntered")
        guard unchanged() else { return false }
        let result = clickCenter(submit, allowed: unchanged)
        if result { retryingCredentials = false; resultSettlesAt = Date().addingTimeInterval(2) }
        FlowLog.shared.record(.browserSubmit, service: run.service, run: run.id, reason: result ? "submitClicked" : "inputInterrupted")
        return result
    }
    private func clickCenter(_ node: AXUIElement, allowed: () -> Bool = { true }) -> Bool {
        guard let window = boundWindow else { return false }
        return NativeWebInput.click(node, window: window, allowed: { allowed() && self.boundFront() })
    }
    func navigate(to destination: URL, run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        FlowLog.shared.record(.browserNavigate, service: run.service, run: run.id)
        guard run.permits(destination), allowed(), boundFront(), let window = boundWindow else {
            FlowLog.shared.record(.browserNavigate, service: run.service, run: run.id, reason: "notVisible")
            return false
        }
        let fields = descendants(window, web: false).filter { role($0) == kAXTextFieldRole && labelled($0, ["address and search bar"]) }
        guard fields.count == 1, allowed(), boundFront() else {
            FlowLog.shared.record(.browserNavigate, service: run.service, run: run.id, reason: "address", counts: ["fields": fields.count])
            return false
        }
        let field = fields[0]
        let assigned = AXUIElementSetAttributeValue(field,kAXFocusedAttribute as CFString,kCFBooleanTrue) == .success &&
            AXUIElementSetAttributeValue(field,kAXValueAttribute as CFString,destination.absoluteString as CFString) == .success && text(field,kAXValueAttribute) == destination.absoluteString
        if !assigned {
            // Chrome can refuse AXValue while its address bar is settling.
            // Use normal input in the same bound window, with focus checked
            // for every character, instead of abandoning a valid session.
            guard type(destination.absoluteString,into:field,allowed:{allowed() && self.boundFront()}),
                  text(field,kAXValueAttribute) == destination.absoluteString else {
                FlowLog.shared.record(.browserNavigate,service:run.service,run:run.id,reason:"address")
                return false
            }
        }
        let result = allowed() && boundFront() && press(36)
        FlowLog.shared.record(.browserNavigate, service: run.service, run: run.id, reason: result ? "success" : "failed")
        return result
    }
    func clearTransientPassword(run: SourceBrowserRun) {
        guard boundFront(), let window = boundWindow, let field = passwordField,
              descendants(window, web: true).contains(where: { same($0, field) && secure($0) }) else { return }
        if AXUIElementSetAttributeValue(field, kAXValueAttribute as CFString, "" as CFString) == .success { passwordField = nil }
    }

    private func setupContent(run: SourceBrowserRun) -> [AXUIElement]? {
        guard boundFront(), let window = boundWindow else { return nil }
        let native = descendants(window, web: false)
        let pages = native.filter { role($0) == "AXWebArea" }
        let addresses = native.filter { role($0) == kAXTextFieldRole && labelled($0, ["address and search bar"]) }
        guard pages.count == 1, addresses.count == 1, let page = url(pages[0]), run.permits(page) else { return nil }
        let address = text(addresses[0], kAXValueAttribute)
        guard let visible = URL(string: address.contains("://") ? address : "https://" + address),
              sameLocation(visible, page, service: run.service) else { return nil }
        return descendants(pages[0], web: true)
    }
    private func setupPage(run: SourceBrowserRun) -> AXUIElement? {
        guard let window = boundWindow else { return nil }
        let pages = descendants(window, web: false).filter { role($0) == "AXWebArea" }
        guard pages.count == 1, let page = url(pages[0]), run.permits(page) else { return nil }
        return pages[0]
    }
    private func setupURL(run: SourceBrowserRun) -> URL? { setupPage(run: run).flatMap { url($0) } }
    private var confirmationLabels: Set<String> {
        ["verify the code from the app", "verification code", "authentication code", "code", "6-digit authentication code", "enter code", "enter the 6-digit code"]
    }
    private func saveLabel(_ service: SourceService) -> Set<String> {
        service == .slack ? ["verify code"] : service == .google ? ["verify"] : service == .aws ? ["add mfa"] : ["save"]
    }
    func confirmationCodeCount(run: SourceBrowserRun) -> Int { run.service == .aws ? 2 : 1 }
    private func awsConfirmationFields(run: SourceBrowserRun, content: [AXUIElement]) -> [AXUIElement]? {
        guard run.service == .aws, verifiedAWSRun == run.id, same(verifiedAWSPage, setupPage(run: run)),
              let page = setupURL(run: run), AWSAccountSelection.isSecurityPage(page) else { return nil }
        let fields = content.filter { [kAXTextFieldRole, "AXSecureTextField"].contains(role($0)) }
        let first = fields.filter { labelled($0, ["mfa code 1"]) }, second = fields.filter { labelled($0, ["mfa code 2"]) }
        guard first.count == 1, second.count == 1, !same(first[0], second[0]) else { return nil }
        return [first[0], second[0]]
    }
    func confirmationContains(codes: [String], run: SourceBrowserRun) -> Bool {
        guard run.service == .aws else { return codes.count == 1 && confirmationContains(code: codes[0], run: run) }
        guard capturedSetup, codes.count == 2, codes[0] != codes[1],
              let content = setupContent(run: run), let fields = awsConfirmationFields(run: run, content: content) else { return false }
        return zip(fields, codes).allSatisfy { text($0.0, kAXValueAttribute).filter { !$0.isWhitespace } == $0.1 }
    }
    func fillConfirmationCodes(_ codes: [String], run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard run.service == .aws else { return codes.count == 1 && fillConfirmationCode(codes[0], run: run, allowed: allowed) }
        guard capturedSetup, allowed(), codes.count == 2, codes[0] != codes[1],
              codes.allSatisfy({ $0.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil }),
              let content = setupContent(run: run), let fields = awsConfirmationFields(run: run, content: content),
              fields.allSatisfy(enabled) else { return false }
        for (field, value) in zip(fields, codes) {
            guard type(value, into: field, allowed: allowed) else { return false }
        }
        return confirmationContains(codes: codes, run: run)
    }
    private func googleConfirmationReady(run: SourceBrowserRun, content: [AXUIElement]) -> Bool {
        guard run.service == .google, let binding = confirmationTransition, binding.run == run.id,
              setupURL(run: run) == binding.url, same(setupPage(run: run), binding.page) else { return false }
        let fields = content.filter { [kAXTextFieldRole, "AXSecureTextField"].contains(role($0)) && labelled($0, confirmationLabels) }
        let buttons = content.filter { role($0) == kAXButtonRole && labelled($0, ["verify"]) }
        return fields.count == 1 && buttons.count == 1
    }
    func prepareConfirmation(run: SourceBrowserRun, materialDigest: String, allowed: () -> Bool) -> Bool {
        guard allowed() else { return false }
        guard run.service == .google else { return true }
        var prepared = false
        defer { FlowLog.shared.record(.browserDriver, service: run.service, run: run.id,
                                      reason: "source_prepare_confirmation", counts: ["status": prepared ? 1 : 0]) }
        guard let content = setupContent(run: run), let page = setupURL(run: run), let element = setupPage(run: run),
              page.host == "myaccount.google.com", page.path.hasPrefix("/signinoptions/two-step-verification") else { return false }
        if let binding = confirmationTransition, binding.run == run.id, binding.digest == materialDigest,
           binding.url == page, same(element, binding.page) { prepared = true; return true }
        guard case .material(let material) = observeSetup(run: run),
              TransferConfirmationBinding.digest(material) == materialDigest else { return false }
        confirmationTransition = (run.id, materialDigest, page, element)
        if googleConfirmationReady(run: run, content: content) { prepared = true; return true }
        let buttons = content.filter { role($0) == kAXButtonRole && enabled($0) && labelled($0, ["next"]) }
        guard buttons.count == 1, clickCenter(buttons[0], allowed: allowed) else {
            confirmationTransition = nil; return false
        }
        prepared = true; return true
    }
    func openAuthenticator(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        if run.service == .aws {
            switch locate(run: run, expectedIdentity: "").state {
            case .observedIdentity, .mfaSettings: break
            default: return false
            }
        }
        guard allowed(), let content = setupContent(run: run) else { return false }
        let labels: Set<String>
        switch run.service {
        case .github: labels = ["edit authenticator app"]
        case .slack: labels = ["use an app", "set up two-factor authentication"]
        case .google: labels = ["authenticator", "authenticator app", "set up authenticator"]
        case .facebook: labels = ["authentication app", "authenticator app", "manage authentication"]
        case .aws: labels = ["assign mfa device"]
        }
        let actions = content.filter { [kAXButtonRole, "AXLink"].contains(role($0)) && labelled($0, labels) && enabled($0) }
        guard actions.count == 1, allowed() else { return false }
        return clickCenter(actions[0], allowed: allowed)
    }
    func nextSetupStep(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), let content = setupContent(run: run) else { return false }
        if run.service == .aws {
            let names = content.filter { role($0) == kAXTextFieldRole && enabled($0) && labelled($0, ["device name"]) }
            if names.count == 1 && text(names[0], kAXValueAttribute).isEmpty {
                return type("AuthN8-" + String(run.id.uuidString.lowercased().prefix(8)), into: names[0], allowed: allowed)
            }
            let apps = content.filter { role($0) == "AXRadioButton" && enabled($0) && labelled($0, ["authenticator app"]) && !isSelected($0) }
            if apps.count == 1 { return clickCenter(apps[0], allowed: allowed) }
            let actions = content.filter { [kAXButtonRole, "AXLink"].contains(role($0)) && enabled($0) && labelled($0, ["show qr code", "next"]) }
            if actions.count == 1 { return clickCenter(actions[0], allowed: allowed) }
            return false
        }
        var safeLabels: Set<String> = ["set up authenticator", "set up authenticator app", "add authenticator app", "change authenticator app"]
        if run.service == .slack { safeLabels.formUnion(["use an app", "set up two-factor authentication"]) }
        if run.service == .github && content.contains(where: { role($0) == "AXHeading" && labelled($0, ["confirm access"]) }) {
            safeLabels.insert("use your authenticator app")
        }
        let actions = content.filter { [kAXButtonRole, "AXLink"].contains(role($0)) && labelled($0, safeLabels) && enabled($0) }
        guard actions.count == 1, let label = labels(actions[0]).first(where: { safeLabels.contains(normalized($0)) }),
              !advancedSetup.contains(label), allowed() else { return false }
        advancedSetup.insert(label)
        return clickCenter(actions[0], allowed: allowed)
    }
    func observeSetup(run: SourceBrowserRun) -> SourceSetupObservation {
        let page = locate(run: run, expectedIdentity: "")
        if run.service == .aws, case .needsAttention = page.state { return .needsTester }
        if case .form = page.state { return .signIn(page.state) }
        if page.state == .emailVerification { return .signIn(.emailVerification) }
        guard let content = setupContent(run: run) else { return .waiting }
        let labels = content.filter { [kAXStaticTextRole, "AXHeading"].contains(role($0)) }.flatMap { self.labels($0) + [text($0, kAXValueAttribute)] }
        let lower = labels.joined(separator: " ").lowercased()
        if capturedSetup && (lower.contains("two-factor authentication updated") ||
            (lower.contains("successfully") && (lower.contains("authenticator") || lower.contains("two-factor")))) { return .accepted }
        if capturedSetup && didSave && run.service == .slack && lower.contains("backup codes") { return .accepted }
        if let binding = confirmationTransition {
            guard binding.run == run.id, setupURL(run: run) == binding.url, same(setupPage(run: run), binding.page) else {
                confirmationTransition = nil; return .waiting
            }
            return googleConfirmationReady(run: run, content: content) ? .confirmation(materialDigest: binding.digest) : .waiting
        }
        guard lower.contains("qr") || lower.contains("scan") else { return .waiting }
        guard let image = captureBoundWindow(), setupContent(run: run) != nil else { return .waiting }
        let request = VNDetectBarcodesRequest(); request.symbologies = [.qr]
        guard (try? VNImageRequestHandler(cgImage: image).perform([request])) != nil else { return .waiting }
        let materials = (request.results ?? []).compactMap { $0.payloadStringValue }.compactMap { try? AuthenticatorMaterial(uri: $0, service: run.service) }
        guard materials.count == 1 else { return .waiting }
        capturedSetup = true
        return .material(materials[0])
    }
    func confirmationContains(code: String, run: SourceBrowserRun) -> Bool {
        guard capturedSetup, let content = setupContent(run: run), code.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil,
              run.service != .google || googleConfirmationReady(run: run, content: content) else { return false }
        let fields = content.filter { [kAXTextFieldRole, "AXSecureTextField"].contains(role($0)) }
        let matches = fields.filter { text($0, kAXValueAttribute).filter { !$0.isWhitespace } == code }
        return matches.count == 1
    }
    func confirmationLockedForSave(run: SourceBrowserRun) -> Bool {
        if run.service == .aws {
            guard capturedSetup, let content = setupContent(run: run), let fields = awsConfirmationFields(run: run, content: content),
                  fields.allSatisfy({ text($0, kAXValueAttribute).range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil }) else { return false }
            return content.filter { role($0) == kAXButtonRole && enabled($0) && labelled($0, ["add mfa"]) }.count == 1
        }
        guard capturedSetup, [.github,.slack,.google].contains(run.service), let content = setupContent(run: run),
              run.service != .google || googleConfirmationReady(run: run, content: content) else { return false }
        let fields = content.filter { [kAXTextFieldRole, "AXSecureTextField"].contains(role($0)) && (run.service != .github || !enabled($0)) &&
            labelled($0, confirmationLabels) &&
            text($0, kAXValueAttribute).filter { !$0.isWhitespace }.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil }
        let buttons = content.filter { role($0) == kAXButtonRole && enabled($0) && labelled($0, saveLabel(run.service)) }
        return fields.count == 1 && buttons.count == 1
    }
    func saveConfirmation(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), !didSave, confirmationLockedForSave(run: run), let content = setupContent(run: run) else { return false }
        let buttons = content.filter { role($0) == kAXButtonRole && enabled($0) && labelled($0, saveLabel(run.service)) }
        guard buttons.count == 1 else { return false }
        didSave = true
        return clickCenter(buttons[0], allowed: { allowed() && self.setupContent(run: run) != nil })
    }
    func fillConfirmationCode(_ code: String, run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard capturedSetup, allowed(), code.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil,
              let content = setupContent(run: run), run.service != .google || googleConfirmationReady(run: run, content: content) else { return false }
        let fields = content.filter { [kAXTextFieldRole, "AXSecureTextField"].contains(role($0)) && enabled($0) &&
            labelled($0, confirmationLabels) }
        guard fields.count == 1 else { return false }
        return type(code, into: fields[0], allowed: { allowed() && self.setupContent(run: run) != nil })
    }
    private func captureBoundWindow() -> CGImage? {
        guard #available(macOS 14.0, *), let window = boundWindow, boundFront(),
              let rp = value(window, kAXPositionAttribute), let rs = value(window, kAXSizeAttribute),
              CFGetTypeID(rp) == AXValueGetTypeID(), CFGetTypeID(rs) == AXValueGetTypeID() else { return nil }
        var point = CGPoint.zero, size = CGSize.zero
        guard AXValueGetValue(rp as! AXValue, .cgPoint, &point), AXValueGetValue(rs as! AXValue, .cgSize, &size) else { return nil }
        let done = DispatchSemaphore(value: 0)
        var image: CGImage?
        SCShareableContent.getExcludingDesktopWindows(true, onScreenWindowsOnly: true) { content, _ in
            let candidates = content?.windows.filter { candidate in
                candidate.owningApplication?.processID == self.pid && abs(candidate.frame.minX - point.x) < 4 &&
                    abs(candidate.frame.minY - point.y) < 4 && abs(candidate.frame.width - size.width) < 4 && abs(candidate.frame.height - size.height) < 4
            } ?? []
            guard candidates.count == 1 else { done.signal(); return }
            let configuration = SCStreamConfiguration()
            configuration.width = Int(size.width * 2); configuration.height = Int(size.height * 2); configuration.showsCursor = false
            SCScreenshotManager.captureImage(contentFilter: SCContentFilter(desktopIndependentWindow: candidates[0]), configuration: configuration) { result, _ in
                image = result; done.signal()
            }
        }
        guard done.wait(timeout: .now() + 8) == .success else { return nil }
        return boundFront() ? image : nil
    }
}
