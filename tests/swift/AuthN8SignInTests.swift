import Foundation

private let publicContext = UUID()
private let publicRun = try! AuthN8BrowserRun(profileDirectory: "Profile 7")
private let fixtureTime = Date(timeIntervalSince1970: 1500)

private func fixtureLogin(otp: Bool = true) -> ProvisionedAuthN8Login {
    let value: [String: Any] = ["version": 1, "run_id": UUID().uuidString, "tester_id": UUID().uuidString,
        "expires_at": 2500, "expected_team": "Public fixture team", "otp_available": otp,
        "authn8": ["email": "public@example.invalid", "password": "PUBLIC-FAKE-PASSWORD"]]
    return try! JSONDecoder().decode(ProvisionedAuthN8Login.self, from: JSONSerialization.data(withJSONObject: value))
}
private func eventually(_ predicate: () -> Bool) {
    let deadline = Date().addingTimeInterval(3)
    while !predicate() && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.005)) }
    precondition(predicate(), "Expected sign-in state did not arrive")
}
private func pump() { RunLoop.main.run(until: Date().addingTimeInterval(0.04)) }

private final class PublicSignInDriver: AuthN8SignInDriving {
    private let lock = NSLock()
    private var current: AuthN8SignInPage = .primary(context: publicContext)
    private var passwords = 0, codes = 0, cleanups = 0, identityOpens = 0
    var profileMatchesEmail = true
    var primaryResult = true
    var primaryStarted: DispatchSemaphore?
    var primaryContinue: DispatchSemaphore?
    var page: AuthN8SignInPage {
        get { lock.lock(); defer { lock.unlock() }; return current }
        set { lock.lock(); current = newValue; lock.unlock() }
    }
    var passwordSubmissions: Int { lock.lock(); defer { lock.unlock() }; return passwords }
    var otpSubmissions: Int { lock.lock(); defer { lock.unlock() }; return codes }
    var identityNavigations: Int { lock.lock(); defer { lock.unlock() }; return identityOpens }
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage { page }
    func submitPrimary(_ credentials: AuthN8AssignedCredentials, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        primaryStarted?.signal()
        if let wait = primaryContinue { _ = wait.wait(timeout: .now() + 3) }
        guard allowed(), page == .primary(context: context) else { return false }
        lock.lock(); passwords += 1; lock.unlock()
        return primaryResult
    }
    func submitOTP(_ code: AuthN8OneTimeCode, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        guard allowed(), page == .otp(context: context) else { return false }
        lock.lock(); codes += 1; lock.unlock()
        return true
    }
    func clearTransientPassword(run: AuthN8BrowserRun) { lock.lock(); cleanups += 1; lock.unlock() }
    func openIdentityProfile(run: AuthN8BrowserRun, expectedTeam: String, expectedEmail: String, allowed: () -> Bool) -> Bool {
        guard allowed(), page == .dashboard(team: expectedTeam), expectedEmail == "public@example.invalid" else { return false }
        lock.lock(); identityOpens += 1
        current = .identity(team: expectedTeam, matchesAssignedEmail: profileMatchesEmail)
        lock.unlock()
        return true
    }
}
private final class PublicOTPRequest: ProvisioningRequest {
    var cancelled = false
    func cancel() { cancelled = true }
}
private final class PublicOTPSource {
    var requests: [(PublicOTPRequest, (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void)] = []
    func fetch(_ completion: @escaping (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        let request = PublicOTPRequest()
        requests.append((request, completion))
        return request
    }
    func succeed(_ index: Int) { requests[index].1(.success(try! AuthN8OneTimeCode(value: "000123"))) }
}

@main
struct AuthN8SignInTests {
    static func main() throws {
        urlPolicy()
        singleSubmissionAndPause()
        changedContextBeforeOTP()
        failuresAndExpiry()
        cancelDuringAction()
        profileIdentityTests()
        print("PASS: sign-in origin/run binding, one-attempt limits, OTP scope, late-response/cancel/pause guards and honest dashboard state")
    }
    private static func controller(_ driver: PublicSignInDriver, _ source: PublicOTPSource,
                           otp: Bool = true, clock: @escaping () -> Date = { fixtureTime }) -> AuthN8SignInController {
        AuthN8SignInController(run: publicRun, login: fixtureLogin(otp: otp), driver: driver, clock: clock, fetchOTP: source.fetch)
    }
    static func urlPolicy() {
        precondition(AuthN8SignInURLPolicy.initialForm(publicRun.signInURL, run: publicRun))
        let marker = publicRun.marker
        for raw in ["http://authn8.com/signin", "https://authn8.com.evil.invalid/signin",
                    "https://user:password@authn8.com/signin", "https://authn8.com:8443/signin",
                    "chrome-extension://anything/signin", "https://authn8.com/settings/signin",
                    "https://authn8.com/profile", "https://authn8.com/signin-elsewhere",
                    "https://authn8.com/signin/../settings", "https://authn8.com/signin/%2e%2e/profile",
                    "https://authn8.com/signin/%2fsettings"] {
            precondition(!AuthN8SignInURLPolicy.challenge(URL(string: raw)!))
            precondition(!AuthN8SignInURLPolicy.initialForm(URL(string: raw)!, run: publicRun))
        }
        precondition(!AuthN8SignInURLPolicy.initialForm(URL(string: "https://authn8.com/signin?returnUrl=/dashboard")!, run: publicRun))
        precondition(!AuthN8SignInURLPolicy.initialForm(URL(string: publicRun.signInURL.absoluteString + "&returnUrl=/settings")!, run: publicRun))
        let anotherRun = try! AuthN8BrowserRun(profileDirectory: "Profile 8")
        precondition(!AuthN8SignInURLPolicy.initialForm(anotherRun.signInURL, run: publicRun))
        precondition(AuthN8SignInURLPolicy.challenge(URL(string: "https://authn8.com/signin/verify")!))
        precondition(publicRun.signInURL.absoluteString.contains(marker.components(separatedBy: "=")[1]))
    }
    static func singleSubmissionAndPause() {
        let driver = PublicSignInDriver(), otp = PublicOTPSource()
        let flow = controller(driver, otp)
        flow.tick()
        eventually { flow.state == .waitingForPasswordResult }
        precondition(driver.passwordSubmissions == 1)
        precondition(flow.didSubmitPassword)
        for _ in 0..<3 { flow.tick(); pump() }
        precondition(driver.passwordSubmissions == 1, "Repeated polling must not retry the password")
        flow.pause(); flow.resume(); pump(); flow.tick(); pump()
        precondition(driver.passwordSubmissions == 1, "Resume must retain password-attempt history")
        driver.page = .otp(context: publicContext)
        flow.tick()
        eventually { otp.requests.count == 1 }
        flow.pause()
        precondition(otp.requests[0].0.cancelled)
        otp.succeed(0); pump()
        precondition(driver.otpSubmissions == 0, "A code arriving during Pause must be discarded")
        flow.resume()
        eventually { otp.requests.count == 2 }
        otp.succeed(0); pump()
        precondition(driver.otpSubmissions == 0, "The prior request cannot be reused after Resume")
        otp.succeed(1)
        eventually { flow.state == .waitingForOTPResult }
        otp.succeed(1); pump()
        precondition(driver.otpSubmissions == 1, "Duplicate callback must not submit the OTP twice")
        for _ in 0..<3 { flow.tick(); pump() }
        precondition(driver.otpSubmissions == 1 && otp.requests.count == 2)
        driver.page = .dashboard(team: "Public fixture team")
        flow.tick()
        eventually { flow.state == .waitingForIdentity }
        flow.tick()
        eventually { flow.state == .identityVerified(team: "Public fixture team") }
        precondition(driver.identityNavigations == 1 && flow.state.message.contains("Extension session still needs verification"), "Profile identity is distinct from extension authentication")
        precondition(!String(reflecting: flow.state).contains("PUBLIC-FAKE-PASSWORD"))
        driver.page = .paused(.contextChanged)
        flow.tick()
        eventually { flow.state == .paused(.contextChanged) }
        flow.cancel()
    }
    static func changedContextBeforeOTP() {
        let driver = PublicSignInDriver(), otp = PublicOTPSource()
        let flow = controller(driver, otp)
        flow.tick(); eventually { flow.state == .waitingForPasswordResult }
        driver.page = .otp(context: publicContext)
        flow.tick(); eventually { otp.requests.count == 1 }
        driver.page = .otp(context: UUID())
        otp.succeed(0)
        eventually { flow.state == .stopped(.actionUncertain) }
        precondition(driver.otpSubmissions == 0, "A code must not reach a changed native context")
        flow.resume(); flow.tick(); pump()
        precondition(driver.passwordSubmissions == 1 && driver.otpSubmissions == 0)
        flow.cancel()

        let cancelledDriver = PublicSignInDriver(), cancelledSource = PublicOTPSource()
        let cancelled = controller(cancelledDriver, cancelledSource)
        cancelled.tick(); eventually { cancelled.state == .waitingForPasswordResult }
        cancelledDriver.page = .otp(context: publicContext)
        cancelled.tick(); eventually { cancelledSource.requests.count == 1 }
        cancelled.cancel(); cancelledSource.succeed(0); pump()
        precondition(cancelled.state == .cancelled && cancelledDriver.otpSubmissions == 0)
    }
    static func failuresAndExpiry() {
        for page in [AuthN8SignInPage.unsupported, .rejected(isOTP: false), .dashboard(team: "Another team"), .otp(context: publicContext),
                     .identity(team: "Public fixture team", matchesAssignedEmail: true)] {
            let driver = PublicSignInDriver(), otp = PublicOTPSource()
            driver.page = page
            let flow = controller(driver, otp)
            flow.tick(); eventually { flow.state.isStopped }
            precondition(driver.passwordSubmissions == 0 && otp.requests.isEmpty)
            flow.cancel()
        }
        let driver = PublicSignInDriver(), otp = PublicOTPSource()
        driver.primaryResult = false
        let failed = controller(driver, otp)
        failed.tick(); eventually { failed.state == .stopped(.actionUncertain) }
        failed.tick(); pump()
        precondition(driver.passwordSubmissions == 1, "An uncertain submission must never be retried")
        failed.cancel()

        let blankDriver = PublicSignInDriver(), blankSource = PublicOTPSource()
        blankDriver.page = .unavailable
        var now = fixtureTime
        let blank = controller(blankDriver, blankSource, clock: { now })
        blank.tick(); eventually { blank.state == .waitingForForm }
        now = now.addingTimeInterval(31)
        blank.tick(); eventually { blank.state == .stopped(.pageUnavailable) }
        precondition(blankDriver.passwordSubmissions == 0)
        blank.cancel()

        let expiredDriver = PublicSignInDriver(), expiredSource = PublicOTPSource()
        let expired = controller(expiredDriver, expiredSource, clock: { Date(timeIntervalSince1970: 3000) })
        expired.tick()
        precondition(expired.state == .stopped(.expired) && expiredDriver.passwordSubmissions == 0)
        expired.cancel()

        let noOTPDriver = PublicSignInDriver(), noOTPSource = PublicOTPSource()
        let noOTP = controller(noOTPDriver, noOTPSource, otp: false)
        noOTP.tick(); eventually { noOTP.state == .waitingForPasswordResult }
        noOTPDriver.page = .otp(context: publicContext)
        noOTP.tick(); eventually { noOTP.state == .stopped(.otpUnavailable) }
        precondition(noOTPSource.requests.isEmpty)
        noOTP.cancel()

        let timedDriver = PublicSignInDriver(), timedSource = PublicOTPSource()
        now = fixtureTime
        let timed = controller(timedDriver, timedSource, clock: { now })
        timed.tick(); eventually { timed.state == .waitingForPasswordResult }
        now = now.addingTimeInterval(21)
        timed.tick(); eventually { timed.state == .stopped(.credentialsRejected) }
        timed.resume(); timed.tick(); pump()
        precondition(timedDriver.passwordSubmissions == 1)
        timed.cancel()

        let lateDriver = PublicSignInDriver(), lateSource = PublicOTPSource()
        now = fixtureTime
        let late = controller(lateDriver, lateSource, clock: { now })
        late.tick(); eventually { late.state == .waitingForPasswordResult }
        lateDriver.page = .otp(context: publicContext)
        late.tick(); eventually { lateSource.requests.count == 1 }
        now = Date(timeIntervalSince1970: 3000)
        lateSource.succeed(0)
        eventually { late.state == .stopped(.expired) }
        precondition(lateDriver.otpSubmissions == 0, "An assignment expiring during OTP fetch cannot submit a code")
        late.cancel()
    }
    static func cancelDuringAction() {
        let driver = PublicSignInDriver(), otp = PublicOTPSource()
        let started = DispatchSemaphore(value: 0), proceed = DispatchSemaphore(value: 0)
        driver.primaryStarted = started; driver.primaryContinue = proceed
        let flow = controller(driver, otp)
        flow.tick()
        eventually { flow.state == .submittingPassword }
        precondition(started.wait(timeout: .now() + 2) == .success)
        flow.cancel()
        proceed.signal()
        pump()
        precondition(flow.state == .cancelled && driver.passwordSubmissions == 0)
    }
    static func profileIdentityTests() {
        let url = URL(string: "https://authn8.com/profile")!
        func match(_ labels: [String], at page: URL = url, heading: Bool = true, role: Bool = true) -> Bool? {
            AuthN8ProfileIdentity.matches(url: page, hasProfileHeading: heading, hasRole: role,
                staticLabels: labels, expectedEmail: "public@example.invalid")
        }
        precondition(match(["public@example.invalid", "public@example.invalid"]) == true)
        precondition(match(["Email public@example.invalid"]) == true)
        precondition(match(["Email: public@example.invalid", "public@example.invalid"]) == true)
        precondition(match(["Email Address\npublic@example.invalid"]) == true)
        precondition(match(["Email other@example.invalid"]) == false)
        precondition(match(["New Email public@example.invalid"]) == nil)
        precondition(match(["Email public@example.invalid pending confirmation"]) == nil)
        precondition(match(["other@example.invalid"]) == false)
        precondition(match(["public@example.invalid", "other@example.invalid"]) == nil)
        precondition(match(["Changing to public@example.invalid: waiting for verification"]) == nil)
        precondition(match(["public@example.invalid"], heading: false) == nil)
        precondition(match(["public@example.invalid"], role: false) == nil)
        for page in ["https://authn8.com/profile/update-email", "https://authn8.com/%70rofile",
                     "https://authn8.com/profile?next=other", "https://authn8.com.evil.invalid/profile"] {
            precondition(match(["public@example.invalid"], at: URL(string: page)!) == nil)
        }
        let driver = PublicSignInDriver(), source = PublicOTPSource()
        driver.page = .dashboard(team: "Public fixture team")
        driver.profileMatchesEmail = false
        let flow = controller(driver, source)
        flow.tick(); eventually { flow.state == .waitingForIdentity }
        flow.tick(); eventually { flow.state == .stopped(.wrongIdentity) }
        precondition(driver.passwordSubmissions == 0 && driver.identityNavigations == 1,
                     "Wrong cached identity must not trigger a login or account change")
        precondition(!flow.didSubmitPassword)
        flow.cancel()
    }
}
