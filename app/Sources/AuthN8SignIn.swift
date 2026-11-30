import Foundation

enum AuthN8SignInStop: Equatable {
    case userPaused, notVisible, pageUnavailable, contextChanged, unexpectedPage
    case captcha, credentialsRejected, otpRejected, otpUnavailable, actionUncertain, expired, wrongTeam, wrongIdentity, identityUnavailable, profileUnavailable

    var message: String {
        switch self {
        case .userPaused: return "AuthN8 sign-in paused."
        case .notVisible: return "Keep this run's AuthN8 tab in front, then resume."
        case .pageUnavailable: return "AuthN8 did not expose a usable sign-in page. Check the visible page before retrying."
        case .contextChanged: return "The active window, tab or browser mode changed. Return to this run's original tab, then resume."
        case .unexpectedPage: return "The visible page is not a supported AuthN8 sign-in step."
        case .captcha: return "AuthN8 requests a human verification step. Complete it in the visible tab, then resume."
        case .credentialsRejected: return "AuthN8 did not accept the assigned sign-in. Ask the administrator to check it; no password was retried."
        case .otpRejected: return "AuthN8 did not accept the verification code. Automatic code submission has stopped."
        case .otpUnavailable: return "The assigned AuthN8 verification code is unavailable. Ask the administrator to check API access."
        case .actionUncertain: return "The sign-in action could not be confirmed. Automatic submission has stopped."
        case .expired: return "This test assignment has expired. Open a renewed onboarding link."
        case .wrongTeam: return "This AuthN8 session belongs to a different team. Use a separate tester profile; other sessions were not signed out."
        case .wrongIdentity: return "The signed-in AuthN8 user does not match this tester's assignment. Automatic sign-in has stopped."
        case .identityUnavailable: return "The signed-in AuthN8 identity could not be verified from My Profile. Check the visible page before retrying."
        case .profileUnavailable: return "Restore Chrome profile-settings access and select the tester profile before resuming sign-in."
        }
    }
}

enum AuthN8SignInState: Equatable {
    case idle, waitingForWindow, waitingForForm, submittingPassword, waitingForPasswordResult
    case requestingOTP, submittingOTP, waitingForOTPResult
    case openingIdentityProfile, waitingForIdentity, identityVerified(team: String)
    case paused(AuthN8SignInStop), stopped(AuthN8SignInStop), cancelled

    var message: String {
        switch self {
        case .idle: return "Open AuthN8 to start the assigned sign-in in the selected browser mode."
        case .waitingForWindow: return "Waiting for this run's visible AuthN8 window."
        case .waitingForForm: return "Waiting for AuthN8 to display the sign-in form."
        case .submittingPassword: return "Signing in with this tester's assigned AuthN8 login…"
        case .waitingForPasswordResult: return "Waiting for AuthN8 to confirm the sign-in."
        case .requestingOTP: return "Requesting the current assigned AuthN8 verification code…"
        case .submittingOTP: return "Verifying this AuthN8 sign-in…"
        case .waitingForOTPResult: return "Waiting for AuthN8 to confirm verification."
        case .openingIdentityProfile: return "Opening My Profile to verify this tester's signed-in identity…"
        case .waitingForIdentity: return "Waiting for the assigned email and team to appear in My Profile."
        case .identityVerified: return "Assigned email and team verified in My Profile. Extension session still needs verification."
        case .paused(let reason), .stopped(let reason): return reason.message
        case .cancelled: return "AuthN8 sign-in cancelled. Existing browser sessions were left open."
        }
    }
    var canPause: Bool {
        switch self { case .idle, .paused, .stopped, .cancelled: return false; default: return true }
    }
    var canResume: Bool { if case .paused = self { return true }; return false }
    var isStopped: Bool { if case .stopped = self { return true }; return self == .cancelled }
}

enum AuthN8SignInPage: Equatable {
    // Context IDs are opaque native window/tab bindings, never URLs or tokens.
    case waiting, unavailable, primary(context: UUID), otp(context: UUID), dashboard(team: String)
    case identity(team: String, matchesAssignedEmail: Bool)
    case paused(AuthN8SignInStop), rejected(isOTP: Bool), unsupported
}

enum AuthN8SignInURLPolicy {
    static func trustedOrigin(_ url: URL) -> Bool {
        url.scheme == "https" && url.host == "authn8.com" && url.user == nil && url.password == nil
            && (url.port == nil || url.port == 443)
    }
    static func initialForm(_ url: URL, run: AuthN8BrowserRun) -> Bool {
        guard trustedOrigin(url), let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.percentEncodedPath == "/signin", url.fragment == nil || url.fragment == run.marker,
              let items = components.queryItems,
              items.count == 1, items[0].name == "returnUrl" else { return false }
        return items[0].value == "/dashboard#" + run.marker
    }
    static func challenge(_ url: URL) -> Bool {
        // No settings/enrollment/profile submissions. Other authentication
        // routes need observed evidence before adding support here.
        guard trustedOrigin(url), let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath else { return false }
        return path.range(of: #"^/signin(/[A-Za-z0-9_-]+)*$"#, options: .regularExpression) != nil
    }
}

protocol AuthN8SignInDriving: AnyObject {
    func suspendActions()
    func resumeActions()
    func prepareLaunch(run: AuthN8BrowserRun, allowed: () -> Bool)
    func focus(run: AuthN8BrowserRun, allowed: () -> Bool) -> Bool
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage
    func submitPrimary(_ credentials: AuthN8AssignedCredentials, run: AuthN8BrowserRun,
        context: UUID, allowed: () -> Bool) -> Bool
    func submitOTP(_ code: AuthN8OneTimeCode, run: AuthN8BrowserRun,
        context: UUID, allowed: () -> Bool) -> Bool
    func clearTransientPassword(run: AuthN8BrowserRun)
    func openIdentityProfile(run: AuthN8BrowserRun, expectedTeam: String, expectedEmail: String, allowed: () -> Bool) -> Bool
}
extension AuthN8SignInDriving {
    func suspendActions() {}
    func resumeActions() {}
    func prepareLaunch(run: AuthN8BrowserRun, allowed: () -> Bool) {}
    func focus(run: AuthN8BrowserRun, allowed: () -> Bool) -> Bool { allowed() }
    func openIdentityProfile(run: AuthN8BrowserRun, expectedTeam: String, expectedEmail: String, allowed: () -> Bool) -> Bool { false }
}

// Identity comes from non-editable text on the authenticated profile page.
// Editable fields, pending-email-change sentences and ambiguous email lists
// cannot establish who is currently signed in. Actual email text stays local.
enum AuthN8ProfileIdentity {
    static func matches(url: URL, hasProfileHeading: Bool, hasRole: Bool,
                        staticLabels: [String], expectedEmail: String) -> Bool? {
        guard AuthN8SignInURLPolicy.trustedOrigin(url), URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath == "/profile", url.query == nil,
              url.fragment == nil, hasProfileHeading, hasRole else { return nil }
        // The observed AuthN8 profile combines its label and address in one
        // AXStaticText node ("Email user@example.invalid"). Accept only that
        // exact label shape or a bare email, never arbitrary surrounding text.
        let pattern = #"^(?:Email(?: Address)?(?:\s*:\s*|\s+))?([A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+)$"#
        let expression = try! NSRegularExpression(pattern: pattern, options: .caseInsensitive)
        let emails = Set(staticLabels.compactMap { label -> String? in
            let text = label.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let match = expression.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
                  let range = Range(match.range(at: 1), in: text) else { return nil }
            return String(text[range]).lowercased()
        })
        guard emails.count == 1, let actual = emails.first else { return nil }
        return actual == expectedEmail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }
}

// Cancellation is visible to the worker between every individual AX mutation.
// An already submitted network sign-in cannot be undone by Pause or Cancel.
final class AuthN8SignInGate {
    private let lock = NSLock()
    private var open = true
    var allowed: Bool { lock.lock(); defer { lock.unlock() }; return open }
    func set(_ value: Bool) { lock.lock(); open = value; lock.unlock() }
}

// Own one controller per browser run. State transitions run on the main queue;
// native accessibility work is serialized off the UI thread. No secret-bearing
// payload is included in state, errors, callbacks, descriptions or persistence.
final class AuthN8SignInController {
    typealias FetchOTP = (@escaping (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest?
    let run: AuthN8BrowserRun
    private let expectedTeam: String
    private let expectedEmail: String
    private let expiresAt: Double
    private let otpAvailable: Bool
    private var credentials: AuthN8AssignedCredentials?
    private let driver: AuthN8SignInDriving
    private let fetchOTP: FetchOTP
    private let clock: () -> Date
    private let worker: DispatchQueue
    private let gate = AuthN8SignInGate()
    private var generation = UUID()
    private var inFlight = false
    private var primaryAttempted = false
    private var otpAttempted = false
    private var otpRequest: ProvisioningRequest?
    private var requestingOTP = false
    private var waitingSince: Date?
    private var submittedAt: Date?
    private(set) var didSubmitPassword = false
    private var identityRequested = false
    private var identityNavigationAllowed = false
    private var identityRequestedAt: Date?
    private var windowWaitingSince: Date?
    private(set) var state: AuthN8SignInState = .waitingForWindow
    var onUpdate: ((AuthN8SignInState) -> Void)?

    init(run: AuthN8BrowserRun, login: ProvisionedAuthN8Login, driver: AuthN8SignInDriving,
         clock: @escaping () -> Date = Date.init,
         worker: DispatchQueue = DispatchQueue(label: "com.demo.mfa.authn8-signin"), fetchOTP: @escaping FetchOTP) {
        self.run = run
        self.expectedTeam = login.expected_team
        self.expectedEmail = login.authn8.email
        self.expiresAt = login.expires_at
        self.otpAvailable = login.otp_available
        self.credentials = login.authn8
        self.driver = driver
        self.clock = clock
        self.worker = worker
        self.fetchOTP = fetchOTP
    }
    deinit { gate.set(false); otpRequest?.cancel(); run.removeBootstrap() }

    private func update(_ state: AuthN8SignInState) {
        if self.state != state {
            let reason: String
            switch state {
            case .idle: reason = "idle"
            case .waitingForWindow, .waitingForForm, .waitingForPasswordResult, .waitingForOTPResult: reason = "waiting"
            case .submittingPassword: reason = "primary"
            case .requestingOTP, .submittingOTP: reason = "totp"
            case .openingIdentityProfile, .waitingForIdentity: reason = "checkingIdentity"
            case .identityVerified: reason = "identityVerified"
            case .paused, .stopped: reason = "failed"
            case .cancelled: reason = "cancelled"
            }
            FlowLog.shared.record(.authSignInState, run: run.id, reason: reason)
        }
        self.state = state
        onUpdate?(state)
    }
    private func stop(_ reason: AuthN8SignInStop) {
        gate.set(false)
        driver.suspendActions()
        generation = UUID()
        otpRequest?.cancel(); otpRequest = nil; requestingOTP = false
        credentials = nil
        update(.stopped(reason))
        worker.async { [driver, run] in driver.clearTransientPassword(run: run) }
    }
    func pause(_ reason: AuthN8SignInStop = .userPaused) {
        guard state.canPause else { return }
        gate.set(false)
        driver.suspendActions()
        generation = UUID()
        otpRequest?.cancel(); otpRequest = nil; requestingOTP = false
        update(.paused(reason))
    }
    func resume() {
        guard state.canResume else { return }
        guard clock().timeIntervalSince1970 < expiresAt else { stop(.expired); return }
        gate.set(true)
        driver.resumeActions()
        waitingSince = nil
        windowWaitingSince = nil
        update(.waitingForWindow)
        tick()
    }
    func cancel() {
        gate.set(false)
        driver.suspendActions()
        generation = UUID()
        otpRequest?.cancel(); otpRequest = nil; requestingOTP = false
        credentials = nil
        update(.cancelled)
        worker.async { [driver, run] in driver.clearTransientPassword(run: run) }
    }
    func finishForImport() { gate.set(false); otpRequest?.cancel(); otpRequest = nil; credentials = nil }
    func tick() {
        guard gate.allowed, !state.isStopped, !inFlight, !requestingOTP else { return }
        guard clock().timeIntervalSince1970 < expiresAt else { stop(.expired); return }
        let stamp = generation
        inFlight = true
        worker.async { [weak self, driver, run, gate] in
            guard gate.allowed else { return }
            driver.prepareLaunch(run: run, allowed: { gate.allowed })
            guard gate.allowed else { return }
            let page = driver.observe(run: run)
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.inFlight = false
                guard self.generation == stamp, self.gate.allowed else { return }
                self.handle(page)
            }
        }
    }
    private func handle(_ page: AuthN8SignInPage) {
        if page == .waiting {
            if windowWaitingSince == nil { windowWaitingSince = clock() }
            if clock().timeIntervalSince(windowWaitingSince!) > 30 { pause(.notVisible); return }
        } else { windowWaitingSince = nil }
        switch page {
        case .waiting:
            waitingSince = nil
            update(.waitingForWindow)
        case .unavailable:
            if waitingSince == nil { waitingSince = clock() }
            if clock().timeIntervalSince(waitingSince!) >= 30 { stop(.pageUnavailable) }
            else { update(.waitingForForm) }
        case .paused(let reason): pause(reason)
        case .unsupported: stop(.unexpectedPage)
        case .rejected(let isOTP): stop(isOTP ? .otpRejected : .credentialsRejected)
        case .dashboard(let team):
            waitingSince = nil
            credentials = nil
            guard team == expectedTeam else { stop(.wrongTeam); return }
            if identityRequested {
                if let requested = identityRequestedAt, clock().timeIntervalSince(requested) >= 20 { stop(.identityUnavailable) }
                else { update(.waitingForIdentity) }
                return
            }
            identityRequested = true
            identityNavigationAllowed = true
            identityRequestedAt = clock()
            update(.openingIdentityProfile)
            perform(expected: .dashboard(team: team), next: .waitingForIdentity) { [driver, run, expectedTeam, expectedEmail, gate] in
                driver.openIdentityProfile(run: run, expectedTeam: expectedTeam, expectedEmail: expectedEmail, allowed: { gate.allowed })
            }
        case .identity(let team, let matchesAssignedEmail):
            guard identityNavigationAllowed else { stop(.unexpectedPage); return }
            guard team == expectedTeam else { stop(.wrongTeam); return }
            guard matchesAssignedEmail else { stop(.wrongIdentity); return }
            identityRequested = false
            identityRequestedAt = nil
            waitingSince = nil
            update(.identityVerified(team: team))
        case .primary(let context):
            waitingSince = nil
            if primaryAttempted {
                if let time = submittedAt, clock().timeIntervalSince(time) >= 20 { stop(.credentialsRejected) }
                else { update(.waitingForPasswordResult) }
                return
            }
            guard let credentials = credentials else { stop(.actionUncertain); return }
            primaryAttempted = true // Sticky before any field write, including partial/uncertain failures.
            self.credentials = nil
            submittedAt = clock()
            update(.submittingPassword)
            perform(expected: .primary(context: context), next: .waitingForPasswordResult) { [driver, run, gate] in
                driver.submitPrimary(credentials, run: run, context: context, allowed: { gate.allowed })
            }
        case .otp(let context):
            waitingSince = nil
            guard primaryAttempted else { stop(.unexpectedPage); return }
            if otpAttempted {
                if let time = submittedAt, clock().timeIntervalSince(time) >= 20 { stop(.otpRejected) }
                else { update(.waitingForOTPResult) }
                return
            }
            guard otpAvailable else { stop(.otpUnavailable); return }
            requestingOTP = true
            update(.requestingOTP)
            let stamp = generation
            otpRequest = fetchOTP { [weak self] result in
                DispatchQueue.main.async {
                    guard let self = self, self.generation == stamp, self.gate.allowed, self.requestingOTP else { return }
                    self.otpRequest = nil
                    self.requestingOTP = false
                    guard self.clock().timeIntervalSince1970 < self.expiresAt else { self.stop(.expired); return }
                    guard case .success(let code) = result else { self.stop(.otpUnavailable); return }
                    self.otpAttempted = true
                    self.submittedAt = self.clock()
                    self.update(.submittingOTP)
                    self.perform(expected: .otp(context: context), next: .waitingForOTPResult) { [driver = self.driver, run = self.run, gate = self.gate] in
                        driver.submitOTP(code, run: run, context: context, allowed: { gate.allowed })
                    }
                }
            }
        }
    }
    private func perform(expected: AuthN8SignInPage, next: AuthN8SignInState, action: @escaping () -> Bool) {
        let stamp = generation
        inFlight = true
        worker.async { [weak self, driver, run, gate] in
            // The native driver also revalidates between field writes and Press.
            let valid = gate.allowed && driver.focus(run: run, allowed: { gate.allowed }) && driver.observe(run: run) == expected
            let performed = valid && action()
            if !performed { driver.clearTransientPassword(run: run) }
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.inFlight = false
                guard self.generation == stamp, self.gate.allowed else { return }
                if performed {
                    if case .primary = expected { self.didSubmitPassword = true }
                    self.update(next)
                } else { self.stop(.actionUncertain) }
            }
        }
    }
}
