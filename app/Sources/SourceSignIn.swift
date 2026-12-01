import Foundation
import AppKit

enum SourceService: String, Codable, CaseIterable, Identifiable {
    case facebook, github, google
    var id: String { rawValue }
    var name: String { rawValue == "github" ? "GitHub" : rawValue.capitalized }
    var loginURL: URL {
        switch self {
        case .facebook: return URL(string: "https://www.facebook.com/login/")!
        case .github: return URL(string: "https://github.com/login")!
        case .google: return URL(string: "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fmyaccount.google.com%2F")!
        }
    }
    var identityURL: URL {
        switch self {
        case .facebook: return URL(string: "https://accountscenter.facebook.com/personal_info/contact_points")!
        case .github: return URL(string: "https://github.com/settings/profile")!
        case .google: return URL(string: "https://myaccount.google.com/")!
        }
    }
    func identityURL(for identity: String) -> URL {
        self == .github && identity.contains("@") ? URL(string: "https://github.com/settings/emails")! : identityURL
    }
    var mfaURL: URL {
        switch self {
        case .facebook: return URL(string: "https://accountscenter.facebook.com/password_and_security/two_factor")!
        case .github: return URL(string: "https://github.com/settings/security")!
        case .google: return URL(string: "https://myaccount.google.com/signinoptions/two-step-verification")!
        }
    }
    func permits(_ url: URL) -> Bool {
        let hosts: Set<String>
        switch self {
        case .facebook: hosts = ["facebook.com", "www.facebook.com", "m.facebook.com", "accountscenter.facebook.com"]
        case .github: hosts = ["github.com"]
        case .google: hosts = ["accounts.google.com", "myaccount.google.com"]
        }
        return url.scheme == "https" && url.host.map(hosts.contains) == true && url.user == nil && url.password == nil && (url.port == nil || url.port == 443)
    }
}

struct SourceCredentials: Codable, CustomStringConvertible, CustomDebugStringConvertible {
    let username: String
    let password: String
    let identity: String
    let totpAccount: String?
    init(username: String, password: String, identity: String, totpAccount: String? = nil) {
        self.username = username; self.password = password; self.identity = identity; self.totpAccount = totpAccount
    }
    var description: String { "SourceCredentials(redacted)" }
    var debugDescription: String { description }
    func validate() throws {
        guard !username.isEmpty, username.count <= 320, username == username.trimmingCharacters(in: .whitespacesAndNewlines),
              !username.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !password.isEmpty, password.count <= 4096, !identity.isEmpty, identity.count <= 320,
              !identity.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw ProvisioningClientError.invalidResponse
        }
        if let account = totpAccount, account.isEmpty || account.count > 320 || account.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) {
            throw ProvisioningClientError.invalidResponse
        }
    }
}

struct SourceBrowserRun: Equatable {
    let id: UUID
    let service: SourceService
    let profileDirectory: String
    let mode: AuthN8BrowserMode
    var marker: String { "mfademo-source-" + id.uuidString.lowercased() }
    var startURL: URL {
        var components = URLComponents(url: service.loginURL, resolvingAgainstBaseURL: false)!
        components.fragment = marker
        return components.url!
    }
    init(service: SourceService, profileDirectory: String, mode: AuthN8BrowserMode = .regularProfile, id: UUID = UUID()) throws {
        guard profileDirectory == "Default" || profileDirectory.range(of: #"^Profile [0-9]+$"#, options: .regularExpression) != nil else {
            throw ChromeSetupError.invalidProfile
        }
        self.id = id; self.service = service; self.profileDirectory = profileDirectory; self.mode = mode
    }
    func open(chromeURL: URL) throws {
        let executable = chromeURL.appendingPathComponent("Contents/MacOS/Google Chrome")
        guard FileManager.default.isExecutableFile(atPath: executable.path) else { throw ChromeSetupError.chromeMissing }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["--profile-directory=" + profileDirectory, mode == .incognito ? "--incognito" : "--new-window", startURL.absoluteString]
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        try process.run()
    }
}

enum SourceFormKind: String, Hashable { case username, password, primary, totp }
enum SourceSignInIssue: String, Equatable {
    case notVisible, contextChanged, humanCheck, unsupportedStep, credentialsRejected, codeRejected, phoneNeeded, identityMismatch, expired, actionUncertain, userPaused, sharedMetaAccount, emailNeeded
    var message: String {
        switch self {
        case .notVisible: return "Keep this service window visible, then resume."
        case .contextChanged: return "Return to the service window opened by this run, then resume."
        case .humanCheck: return "Complete the service's human verification in the browser. The app will continue afterward."
        case .unsupportedStep: return "This service step needs attention in the browser. Complete it, then resume."
        case .credentialsRejected: return "The service did not accept the assigned credentials. Automatic retry stopped."
        case .codeRejected: return "The service did not accept the phone code. Automatic retry stopped."
        case .phoneNeeded: return "The app needs the matching phone code. Check phone harness, then resume."
        case .identityMismatch: return "The signed-in account is different from the assigned account."
        case .expired: return "The tester assignment expired. Load a renewed assignment."
        case .actionUncertain: return "The last browser action could not be confirmed. Review the browser before continuing."
        case .userPaused: return "Service sign-in paused."
        case .sharedMetaAccount: return "This Meta Account shares two-factor authentication across its linked profiles and devices. Confirm this scope before continuing."
        case .emailNeeded: return "Meta needs the verification code sent to your email. Complete that check in the browser; the app will continue automatically."
        }
    }
}

enum SourceSignInPage: Equatable {
    case waiting
    case focusRequired
    case authenticatorChoice(context: UUID)
    case emailVerification
    case form(SourceFormKind, context: UUID)
    case sessionPresent
    case identity(matches: Bool)
    case mfaSettings
    case needsAttention(SourceSignInIssue)
}

enum SourceSignInState: Equatable {
    case opening, waiting, entering(SourceFormKind), waitingForResult, readingPhone, readingAuthN8, checkingIdentity, readyForMFA, waitingForEmail
    case paused(SourceSignInIssue), stopped(SourceSignInIssue), cancelled
    var message: String {
        switch self {
        case .opening: return "Opening the service in the assigned browser profile…"
        case .waiting: return "Waiting for the service's sign-in page…"
        case .entering: return "Entering the assigned sign-in details…"
        case .waitingForResult: return "Waiting for the service's response…"
        case .readingPhone: return "Reading a fresh code from the matching phone account…"
        case .readingAuthN8: return "Reading a fresh code from the imported AuthN8 authenticator…"
        case .checkingIdentity: return "Verifying the signed-in account…"
        case .readyForMFA: return "Signed-in identity verified. Security page opened; authenticator setup is next."
        case .waitingForEmail: return SourceSignInIssue.emailNeeded.message
        case .paused(let issue), .stopped(let issue): return issue.message
        case .cancelled: return "Service sign-in cancelled."
        }
    }
}

struct SourcePhoneCode: CustomStringConvertible, CustomDebugStringConvertible {
    let value: String
    let expiresAt: Date
    var description: String { "SourcePhoneCode(redacted)" }
    var debugDescription: String { description }
}

protocol SourceSignInDriving: AnyObject {
    func suspendActions()
    func resumeActions()
    func observe(run: SourceBrowserRun, expectedIdentity: String) -> SourceSignInPage
    func submit(_ kind: SourceFormKind, values: [String], run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool
    func navigate(to url: URL, run: SourceBrowserRun, allowed: () -> Bool) -> Bool
    func clearTransientPassword(run: SourceBrowserRun)
    func focus(run: SourceBrowserRun, allowed: () -> Bool) -> Bool
    func chooseAuthenticator(run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool
    func approveSharedMetaAccount(run: SourceBrowserRun, allowed: () -> Bool) -> Bool
}
extension SourceSignInDriving {
    func focus(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { allowed() }
    func suspendActions() {}
    func resumeActions() {}
    func chooseAuthenticator(run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool { false }
    func approveSharedMetaAccount(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { false }
}

final class SourceSignInController {
    typealias ReadPhone = (SourceService, String, @escaping (Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest?
    let run: SourceBrowserRun
    private var credentials: SourceCredentials?
    private let expectedIdentity: String
    private let totpAccount: String
    private let expiresAt: Date
    private let driver: SourceSignInDriving
    private let readPhone: ReadPhone
    private let usesImportedAuthenticator: Bool
    private let clock: () -> Date
    private let worker: DispatchQueue
    private let gate = AuthN8SignInGate()
    private var generation = UUID()
    private var attempted: Set<SourceFormKind> = []
    private var inFlight = false
    private var phoneRequest: PhoneOperationRequest?
    private var identityRequested = false
    private var identityVerified = false
    private var settingsRequested = false
    private var submittedAt: [SourceFormKind: Date] = [:]
    private var waitingSince: Date?
    private var navigationAt: Date?
    private var methodChoices: Set<UUID> = []
    private(set) var state: SourceSignInState = .opening
    private(set) var submittedTOTP = false
    var onUpdate: ((SourceSignInState) -> Void)?

    init(run: SourceBrowserRun, credentials: SourceCredentials, expiresAt: Date, driver: SourceSignInDriving,
         clock: @escaping () -> Date = Date.init, worker: DispatchQueue = DispatchQueue(label: "com.demo.mfa.source-signin"),
         usesImportedAuthenticator: Bool = false, readPhone: @escaping ReadPhone) throws {
        try credentials.validate()
        self.run = run; self.credentials = credentials; self.expectedIdentity = credentials.identity
        self.totpAccount = credentials.totpAccount ?? credentials.username
        self.expiresAt = expiresAt; self.driver = driver; self.readPhone = readPhone; self.clock = clock; self.worker = worker
        self.usesImportedAuthenticator = usesImportedAuthenticator
    }
    deinit { gate.set(false); phoneRequest?.cancel() }
    private func update(_ value: SourceSignInState) {
        if state != value {
            let reason: String
            switch value {
            case .opening: reason = "opening"
            case .waiting: reason = "waiting"
            case .entering(let kind): reason = kind.rawValue
            case .waitingForResult: reason = "waitingForResult"
            case .readingPhone: reason = "readingPhone"
            case .readingAuthN8: reason = "readingAuthN8"
            case .checkingIdentity: reason = "checkingIdentity"
            case .readyForMFA: reason = "readyForMFA"
            case .waitingForEmail: reason = "emailNeeded"
            case .paused(let issue), .stopped(let issue): reason = issue.rawValue
            case .cancelled: reason = "cancelled"
            }
            FlowLog.shared.record(.sourceState, service: run.service, run: run.id, reason: reason)
        }
        state = value; onUpdate?(value)
    }
    private func stop(_ issue: SourceSignInIssue) {
        driver.suspendActions()
        gate.set(false); generation = UUID(); phoneRequest?.cancel(); phoneRequest = nil; credentials = nil
        update(.stopped(issue)); worker.async { [driver, run] in driver.clearTransientPassword(run: run) }
    }
    func pause(_ issue: SourceSignInIssue = .userPaused) {
        switch state { case .cancelled, .stopped, .readyForMFA: return; default: break }
        gate.set(false); driver.suspendActions(); generation = UUID(); phoneRequest?.cancel(); phoneRequest = nil; inFlight = false
        update(.paused(issue))
    }
    func resume() {
        guard case .paused = state else { return }
        if !identityVerified { identityRequested = false }
        settingsRequested = false
        methodChoices = []
        gate.set(true); driver.resumeActions(); waitingSince = nil; update(.waiting); tick()
    }
    func approveSharedMetaAccount() {
        guard state == .paused(.sharedMetaAccount) else { return }
        gate.set(true); driver.resumeActions()
        action(expected: .needsAttention(.sharedMetaAccount)) { driver, run, allowed in
            driver.approveSharedMetaAccount(run: run, allowed: allowed)
        }
    }
    func cancel() {
        driver.suspendActions()
        gate.set(false); generation = UUID(); phoneRequest?.cancel(); phoneRequest = nil; credentials = nil
        if state == .readyForMFA { return }
        update(.cancelled); worker.async { [driver, run] in driver.clearTransientPassword(run: run) }
    }
    func tick() {
        guard gate.allowed, !inFlight, phoneRequest == nil, state != .readyForMFA else { return }
        guard clock() < expiresAt else { stop(.expired); return }
        let stamp = generation
        inFlight = true
        worker.async { [weak self, driver, run, expectedIdentity] in
            let page = driver.observe(run: run, expectedIdentity: expectedIdentity)
            DispatchQueue.main.async {
                guard let self = self, self.generation == stamp, self.gate.allowed else { return }
                self.inFlight = false; self.handle(page)
            }
        }
    }
    private func action(expected: SourceSignInPage? = nil, restoreFocus: Bool = true, _ work: @escaping (SourceSignInDriving, SourceBrowserRun, @escaping () -> Bool) -> Bool) {
        let stamp = generation
        inFlight = true
        worker.async { [weak self, driver, run, gate, expectedIdentity] in
            let focused = !restoreFocus || driver.focus(run: run, allowed: { gate.allowed })
            let unchanged = focused && (expected.map { driver.observe(run: run, expectedIdentity: expectedIdentity) == $0 } ?? true)
            let success = gate.allowed && unchanged && work(driver, run, { gate.allowed })
            DispatchQueue.main.async {
                guard let self = self, self.generation == stamp, self.gate.allowed else { return }
                self.inFlight = false
                // Focus failure means no page action was attempted. Keep it
                // distinct from an uncertain submission so the app can safely
                // recover in its own visible browser instead of replaying it.
                if !success { self.pause(focused ? .actionUncertain : .notVisible) }
                else {
                    if case .form(.totp, _) = expected { self.submittedTOTP = true }
                    self.update(.waitingForResult)
                }
            }
        }
    }
    private func handle(_ page: SourceSignInPage) {
        switch page {
        case .emailVerification:
            if state != .waitingForEmail { waitingSince = clock() }
            if clock().timeIntervalSince(waitingSince ?? clock()) > 600 { pause(.emailNeeded) }
            else { update(.waitingForEmail) }
        case .focusRequired:
            action { _, _, allowed in allowed() }
        case .authenticatorChoice(let context):
            guard methodChoices.insert(context).inserted else {
                if waitingSince == nil { waitingSince = clock() }
                if clock().timeIntervalSince(waitingSince!) > 20 { pause(.unsupportedStep) }
                return
            }
            waitingSince = clock()
            action(expected: page) { driver, run, allowed in
                driver.chooseAuthenticator(run: run, context: context, allowed: allowed)
            }
        case .waiting:
            if waitingSince == nil { waitingSince = clock() }
            if clock().timeIntervalSince(waitingSince!) > 30 { pause(.unsupportedStep) }
            else { update(.waiting) }
        case .needsAttention(let issue):
            if [.credentialsRejected, .codeRejected, .identityMismatch].contains(issue) { stop(issue) }
            else { pause(issue) }
        case .form(let kind, let context):
            waitingSince = nil
            guard !attempted.contains(kind) else {
                if let submitted = submittedAt[kind], clock().timeIntervalSince(submitted) > 20 {
                    stop(kind == .totp ? .codeRejected : .credentialsRejected)
                } else { update(.waitingForResult) }
                return
            }
            if kind == .totp {
                update(usesImportedAuthenticator ? .readingAuthN8 : .readingPhone)
                let stamp = generation
                phoneRequest = readPhone(run.service, totpAccount) { [weak self] result in
                    DispatchQueue.main.async {
                        guard let self = self, self.generation == stamp, self.gate.allowed else { return }
                        self.phoneRequest = nil
                        guard case .success(let code) = result, code.expiresAt > self.clock(), code.value.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil else {
                            self.pause(.phoneNeeded); return
                        }
                        self.attempted.insert(.totp); self.submittedAt[.totp] = self.clock()
                        self.action(expected: page, restoreFocus: true) { driver, run, allowed in driver.submit(.totp, values: [code.value], run: run, context: context, allowed: { allowed() && code.expiresAt > self.clock() }) }
                    }
                }
                if phoneRequest == nil { pause(.phoneNeeded) }
            } else {
                guard let credentials = credentials else { stop(.expired); return }
                attempted.insert(kind); submittedAt[kind] = clock(); update(.entering(kind))
                let values = kind == .primary ? [credentials.username, credentials.password] : [kind == .username ? credentials.username : credentials.password]
                action(expected: page) { driver, run, allowed in driver.submit(kind, values: values, run: run, context: context, allowed: allowed) }
            }
        case .sessionPresent:
            guard !identityRequested else {
                if let started = navigationAt, clock().timeIntervalSince(started) > 30 { pause(.actionUncertain) }
                else { update(.checkingIdentity) }
                return
            }
            identityRequested = true; update(.checkingIdentity)
            waitingSince = nil; navigationAt = clock()
            let destination = run.service.identityURL(for: expectedIdentity)
            action { driver, run, allowed in driver.navigate(to: destination, run: run, allowed: allowed) }
        case .identity(let matches):
            guard matches else { stop(.identityMismatch); return }
            identityVerified = true
            guard !settingsRequested else { return }
            settingsRequested = true
            waitingSince = nil; navigationAt = clock()
            action { driver, run, allowed in driver.navigate(to: run.service.mfaURL, run: run, allowed: allowed) }
        case .mfaSettings:
            guard identityVerified else { stop(.identityMismatch); return }
            credentials = nil; gate.set(false); update(.readyForMFA)
        }
    }
}
