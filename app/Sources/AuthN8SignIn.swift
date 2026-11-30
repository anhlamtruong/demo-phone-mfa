import Foundation

enum AuthN8SignInStop: Equatable {
    case userPaused, notVisible, pageUnavailable, contextChanged, unexpectedPage
    case captcha, credentialsRejected, otpRejected, otpUnavailable, actionUncertain, expired, wrongTeam, profileUnavailable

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
        case .profileUnavailable: return "Restore Chrome profile-settings access and select the tester profile before resuming sign-in."
        }
    }
}

enum AuthN8SignInState: Equatable {
    case idle, waitingForWindow, waitingForForm, submittingPassword, waitingForPasswordResult
    case requestingOTP, submittingOTP, waitingForOTPResult
    case webSignedIn(team: String)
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
        case .webSignedIn: return "Assigned team dashboard observed. Tester identity and extension session still need verification."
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
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage
    func submitPrimary(_ credentials: AuthN8AssignedCredentials, run: AuthN8BrowserRun,
        context: UUID, allowed: () -> Bool) -> Bool
    func submitOTP(_ code: AuthN8OneTimeCode, run: AuthN8BrowserRun,
        context: UUID, allowed: () -> Bool) -> Bool
    func clearTransientPassword(run: AuthN8BrowserRun)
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
    private(set) var state: AuthN8SignInState = .waitingForWindow
    var onUpdate: ((AuthN8SignInState) -> Void)?

    init(run: AuthN8BrowserRun, login: ProvisionedAuthN8Login, driver: AuthN8SignInDriving,
         clock: @escaping () -> Date = Date.init,
         worker: DispatchQueue = DispatchQueue(label: "com.demo.mfa.authn8-signin"), fetchOTP: @escaping FetchOTP) {
        self.run = run
        self.expectedTeam = login.expected_team
        self.expiresAt = login.expires_at
        self.otpAvailable = login.otp_available
        self.credentials = login.authn8
        self.driver = driver
        self.clock = clock
        self.worker = worker
        self.fetchOTP = fetchOTP
    }
    deinit { gate.set(false); otpRequest?.cancel() }

    private func update(_ state: AuthN8SignInState) {
        self.state = state
        onUpdate?(state)
    }
    private func stop(_ reason: AuthN8SignInStop) {
        gate.set(false)
        generation = UUID()
        otpRequest?.cancel(); otpRequest = nil; requestingOTP = false
        credentials = nil
        update(.stopped(reason))
        worker.async { [driver, run] in driver.clearTransientPassword(run: run) }
    }
    func pause(_ reason: AuthN8SignInStop = .userPaused) {
        guard state.canPause else { return }
        gate.set(false)
        generation = UUID()
        otpRequest?.cancel(); otpRequest = nil; requestingOTP = false
        update(.paused(reason))
    }
    func resume() {
        guard state.canResume else { return }
        guard clock().timeIntervalSince1970 < expiresAt else { stop(.expired); return }
        gate.set(true)
        waitingSince = nil
        update(.waitingForWindow)
        tick()
    }
    func cancel() {
        gate.set(false)
        generation = UUID()
        otpRequest?.cancel(); otpRequest = nil; requestingOTP = false
        credentials = nil
        update(.cancelled)
        worker.async { [driver, run] in driver.clearTransientPassword(run: run) }
    }
    func tick() {
        guard gate.allowed, !state.isStopped, !inFlight, !requestingOTP else { return }
        guard clock().timeIntervalSince1970 < expiresAt else { stop(.expired); return }
        let stamp = generation
        inFlight = true
        worker.async { [weak self, driver, run] in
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
            update(.webSignedIn(team: team))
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
            let valid = gate.allowed && driver.observe(run: run) == expected
            let performed = valid && action()
            if !performed { driver.clearTransientPassword(run: run) }
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.inFlight = false
                guard self.generation == stamp, self.gate.allowed else { return }
                if performed { self.update(next) } else { self.stop(.actionUncertain) }
            }
        }
    }
}
