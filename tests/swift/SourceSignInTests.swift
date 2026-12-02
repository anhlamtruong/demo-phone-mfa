import Foundation

private func pump() { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
private func eventually(_ condition: () -> Bool) {
    let deadline = Date().addingTimeInterval(3)
    while !condition() && Date() < deadline { pump() }
    precondition(condition())
}
private final class Request: PhoneOperationRequest {
    var cancelled = false
    func cancel() { cancelled = true }
}
private final class Driver: SourceSignInDriving {
    var page: SourceSignInPage = .waiting
    var submissions: [SourceFormKind] = []
    var destinations: [URL] = []
    var cleared = 0
    var focusCount = 0
    var choices: [UUID] = []
    var choiceResult: SourceSignInPage?
    var focusAllowed = true
    var metaApprovals = 0
    var credentialRetries = 0
    var retryPage: SourceSignInPage?
    func observe(run: SourceBrowserRun, expectedIdentity: String) -> SourceSignInPage { page }
    func submit(_ kind: SourceFormKind, values: [String], run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        guard allowed() && page == .form(kind, context: context) else { return false }
        submissions.append(kind); return true
    }
    func navigate(to url: URL, run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed() && run.service.permits(url) else { return false }
        destinations.append(url); return true
    }
    func clearTransientPassword(run: SourceBrowserRun) { cleared += 1 }
    func prepareCredentialRetry(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed() else { return false }
        credentialRetries += 1
        if let retryPage = retryPage { page = retryPage }
        return true
    }
    func focus(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), focusAllowed else { return false }
        focusCount += 1
        if page == .focusRequired { page = .sessionPresent }
        return true
    }
    func chooseAuthenticator(run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        guard allowed(), page == .authenticatorChoice(context: context) else { return false }
        choices.append(context)
        if let next = choiceResult { page = next }
        return true
    }
    func approveSharedMetaAccount(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), page == .needsAttention(.sharedMetaAccount) else { return false }
        metaApprovals += 1; page = .mfaSettings; return true
    }
}
private final class Profiles: ChromeProfileReading {
    func load() throws -> [ChromeProfile] {
        [ChromeProfile(directory: "Default", name: "Fixture", extensionInstalled: false, extensionEnabled: nil, incognitoAllowed: nil, supportsIncognito: false)]
    }
    func requestSelection(completion: @escaping (Result<[ChromeProfile], ChromeProfileAccessError>) -> Void) { completion(.failure(.cancelled)) }
}

@main
struct SourceSignInTests {
    static func main() throws {
        precondition(SourceCredentialResponse.isRejected("That password is incorrect. Please try again."))
        precondition(!SourceCredentialResponse.isRejected("Confirm your password to continue."))
        try policies()
        try credentialIntake()
        viewModelEntry()
        try completeSignIn()
        try completeSignIn(imported: true)
        try sessionWithoutCodeDoesNotProveImport()
        try cancellationAndContext()
        try expiryAndWrongIdentity()
        try mobileChoiceAndBackgroundFocus()
        try focusFailureDoesNotSubmit()
        try metaEmailAndSharedScope()
        try slackSessionRequestsOnlyMissingPassword()
        try googleIdentityDoesNotRequestSlackPassword()
        try existingSessionWithoutCredentials()
        try rejectedCredentialsWaitForAnExplicitReplacement()
        print("PASS: source sign-in sequencing, exact origins, TOTP on demand, context and cancellation guards")
    }
    static func rejectedCredentialsWaitForAnExplicitReplacement() throws {
        for service in [SourceService.github, .google, .slack, .aws] {
            let target = service == .aws ? AWSAccountSelection(kind: .iamUser, accountID: "123456789012", username: "fixture") : nil
            let workspace = service == .slack ? "fixture.slack.com" : nil
            let run = try SourceBrowserRun(service: service, profileDirectory: "Default", workspaceHost: workspace, awsAccount: target)
            let identity = target?.identity ?? "fixture@example.invalid"
            let driver = Driver(), context = UUID()
            driver.page = .form(.primary, context: context)
            let controller = try SourceSignInController(run: run,
                credentials: SourceCredentials(username: target?.username ?? identity, password: "public-bad", identity: identity, workspaceHost: workspace, awsAccount: target),
                expiresAt: Date().addingTimeInterval(600), driver: driver) { _,_,_ in preconditionFailure("No phone challenge") }
            controller.tick(); eventually { driver.submissions.count == 1 }; pump()
            driver.page = .needsAttention(.credentialsRejected); controller.tick()
            eventually { controller.state == .paused(.credentialsRejected) }
            for _ in 0..<3 { controller.tick(); pump() }
            precondition(driver.submissions.count == 1 && controller.requestedForm == .password)
            driver.retryPage = .form(.primary, context: context)
            try controller.supplyCredentials(SourceCredentials(username: target?.username ?? identity, password: "public-replacement", identity: identity, workspaceHost: workspace, awsAccount: target))
            eventually { driver.credentialRetries == 1 }; pump()
            precondition(!controller.submittedPassword, "The replacement is not accepted before it is submitted")
            controller.tick(); eventually { driver.submissions.count == 2 }
            precondition(driver.destinations.isEmpty && controller.run.id == run.id, "Credential retry must keep the current browser run")
            controller.cancel()
        }
    }
    static func existingSessionWithoutCredentials() throws {
        for service in [SourceService.github, .google] {
            let driver = Driver()
            let controller = try SourceSignInController(run: SourceBrowserRun(service: service, profileDirectory: "Default"),
                credentials: nil, expiresAt: Date().addingTimeInterval(600), driver: driver) { _,_,_ in preconditionFailure("No phone challenge") }
            var identity = ""
            controller.onIdentity = { identity = $0 }
            driver.page = .sessionPresent; controller.tick()
            eventually { driver.destinations.count == 1 }; pump()
            driver.page = .observedIdentity(service == .github ? "fixture-user" : "fixture@example.invalid"); controller.tick()
            eventually { driver.destinations.count == 2 }; pump()
            driver.page = .mfaSettings; controller.tick()
            eventually { controller.state == .readyForMFA }
            precondition(!identity.isEmpty && driver.submissions.isEmpty && !controller.submittedPassword)
        }
    }
    static func googleIdentityDoesNotRequestSlackPassword() throws {
        let driver = Driver()
        let controller = try SourceSignInController(run: SourceBrowserRun(service: .slack,profileDirectory:"Default",workspaceHost:"fixture.slack.com"),credentials:nil,expiresAt:Date().addingTimeInterval(600),driver:driver) { _,_,_ in preconditionFailure("No phone challenge") }
        driver.page = .needsAttention(.googleIdentityNeeded); controller.tick()
        eventually { controller.state == .paused(.credentialsNeeded) }
        precondition(controller.requestedForm == .username)
        try controller.supplyCredentials(SourceCredentials(username:"fixture@example.invalid",password:"",identity:"fixture@example.invalid",workspaceHost:"fixture.slack.com"))
        driver.page = .needsAttention(.googleSignInNeeded); controller.tick(); pump()
        precondition(driver.submissions.isEmpty && !controller.submittedPassword)
        controller.cancel()
    }
    static func slackSessionRequestsOnlyMissingPassword() throws {
        let driver = Driver()
        let run = try SourceBrowserRun(service: .slack, profileDirectory: "Default", workspaceHost: "fixture.slack.com")
        let controller = try SourceSignInController(run: run, credentials: nil,
            expiresAt: Date().addingTimeInterval(600), driver: driver) { _, _, _ in preconditionFailure("No phone challenge") }
        var observed = ""
        controller.onIdentity = { observed = $0 }
        driver.page = .observedIdentity("fixture@example.invalid"); controller.tick()
        eventually { driver.destinations == [run.enrollmentURL] }; pump()
        precondition(observed == "fixture@example.invalid" && driver.submissions.isEmpty)
        precondition(!controller.submittedPassword)
        driver.page = .form(.password, context: UUID()); controller.tick()
        eventually { controller.state == .paused(.credentialsNeeded) }
        precondition(driver.submissions.isEmpty)
        try controller.supplyCredentials(SourceCredentials(username: observed, password: "public-fixture", identity: observed, workspaceHost: "fixture.slack.com"))
        eventually { driver.submissions == [.password] }; pump()
        precondition(controller.submittedPassword)
        driver.page = .mfaSettings; controller.tick()
        eventually { controller.state == .readyForMFA }
        precondition(!run.permits(URL(string: "https://other.slack.com/account/settings")!))
        let one = SourceCredentials(username: observed, password: "x", identity: observed, workspaceHost: "one.slack.com")
        let two = SourceCredentials(username: observed, password: "x", identity: observed, workspaceHost: "two.slack.com")
        precondition(one.receiptIdentity != two.receiptIdentity)
        precondition(!SceneControlPolicy.permits(label: "Disable two-factor authentication"))
        precondition(!SceneControlPolicy.permits(label: "Verify Code"))
        precondition(SceneControlPolicy.permits(label: "Use an app"))
    }
    static func metaEmailAndSharedScope() throws {
        let driver = Driver()
        let controller = try SourceSignInController(run: SourceBrowserRun(service: .facebook, profileDirectory: "Default"),
            credentials: SourceCredentials(username: "fixture@example.invalid", password: "public-password", identity: "fixture@example.invalid"),
            expiresAt: Date().addingTimeInterval(600), driver: driver) { _, _, _ in
                preconditionFailure("Email confirmation must not read a Duo code")
            }
        driver.page = .emailVerification; controller.tick()
        eventually { controller.state == .waitingForEmail }
        controller.tick(); pump()
        precondition(driver.submissions.isEmpty && driver.metaApprovals == 0)
        driver.page = .sessionPresent; controller.tick()
        eventually { driver.destinations.count == 1 }; pump()
        driver.page = .identity(matches: true); controller.tick()
        eventually { driver.destinations.count == 2 }; pump()
        driver.page = .needsAttention(.sharedMetaAccount); controller.tick()
        eventually { controller.state == .paused(.sharedMetaAccount) }
        precondition(driver.metaApprovals == 0)
        controller.approveSharedMetaAccount()
        eventually { driver.metaApprovals == 1 }; pump()
        controller.tick(); eventually { controller.state == .readyForMFA }
    }
    static func focusFailureDoesNotSubmit() throws {
        let driver = Driver()
        driver.page = .form(.totp, context: UUID())
        var reply: ((Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void)?
        let controller = try SourceSignInController(run: SourceBrowserRun(service: .github, profileDirectory: "Default"),
            credentials: SourceCredentials(username: "fixture", password: "public-password", identity: "fixture"),
            expiresAt: Date().addingTimeInterval(600), driver: driver) { _, _, completion in
                reply = completion; return Request()
            }
        controller.tick(); eventually { reply != nil }
        driver.focusAllowed = false
        reply?(.success(SourcePhoneCode(value: "123456", expiresAt: Date().addingTimeInterval(20))))
        eventually { controller.state == .paused(.notVisible) }
        precondition(driver.submissions.isEmpty && !controller.submittedTOTP)
    }
    static func mobileChoiceAndBackgroundFocus() throws {
        let driver = Driver(), menu = UUID(), choice = UUID(), form = UUID()
        var phoneCalls = 0
        let controller = try SourceSignInController(run: SourceBrowserRun(service: .github, profileDirectory: "Default"),
            credentials: SourceCredentials(username: "fixture", password: "public-password", identity: "fixture"),
            expiresAt: Date().addingTimeInterval(600), driver: driver) { _, _, _ in phoneCalls += 1; return Request() }
        driver.page = .focusRequired; controller.tick()
        eventually { driver.focusCount == 1 }; pump()
        precondition(driver.destinations.isEmpty && phoneCalls == 0)
        driver.page = .authenticatorChoice(context: menu)
        driver.choiceResult = .authenticatorChoice(context: choice)
        controller.tick(); eventually { driver.choices == [menu] }; pump()
        driver.choiceResult = .form(.totp, context: form)
        controller.tick(); eventually { driver.choices == [menu, choice] }; pump()
        precondition(phoneCalls == 0 && driver.submissions.isEmpty)
        controller.tick(); eventually { phoneCalls == 1 }
        controller.pause(); controller.tick(); pump()
        precondition(driver.choices.count == 2 && phoneCalls == 1)
    }
    static func viewModelEntry() {
        let driver = Driver()
        var opened: [SourceBrowserRun] = []
        let vm = DemoViewModel(sourceBrowserEnvironment: SourceBrowserEnvironment(open: { opened.append($0) }, driver: { driver }),
                               chromeProfileAccess: Profiles())
        vm.accessibilityOK = true; vm.selectedProfileID = "Default"
        vm.setSourceLogin(.github, username: "fixture", password: "public-password")
        vm.beginSourceSignIn(.github)
        precondition(vm.screen == .serviceSignIn && opened.count == 1 && opened[0].service == .github)
        vm.selectedProfileID = "Profile 2"
        precondition(vm.sourceLoginState == .paused(.contextChanged))
        vm.showSourceCredentials = true; vm.showSlackWorkspace = true
        vm.cancelSourceSignIn()
        precondition(vm.sourceLoginState == .cancelled)
        precondition(!vm.showSourceCredentials && !vm.showSlackWorkspace && !vm.showAWSAccount)
    }
    static func credentialIntake() throws {
        let bytes = Data("AUTHN8_PASSWORD=ignored\nGITHUB_USERNAME=fixture\nGITHUB_PASSWORD='literal$(not-executed)'\n".utf8)
        let logins = try SourceCredentialFile.parse(bytes)
        precondition(logins.count == 1 && logins[.github]?.password == "literal$(not-executed)")
        precondition(logins[.github]?.identity == "fixture")
        precondition(!String(describing: logins[.github]!).contains("literal"))
        let partial = try SourceCredentialFile.parse(Data("GITHUB_USERNAME=fixture\n".utf8))
        precondition(partial[.github]?.password == "", "A known username can reuse a session before asking for a password")
        for invalid in ["GITHUB_PASSWORD=without-username", "GITHUB_USERNAME=a\nGITHUB_USERNAME=b\nGITHUB_PASSWORD=x"] {
            do { _ = try SourceCredentialFile.parse(Data(invalid.utf8)); preconditionFailure() } catch {}
        }
    }
    static func policies() throws {
        for service in SourceService.allCases {
            precondition(service.permits(service.loginURL) && service.permits(service.identityURL) && service.permits(service.mfaURL))
            precondition(!service.permits(URL(string: "https://" + service.loginURL.host! + ".evil.invalid/login")!))
            precondition(!service.permits(URL(string: "http://" + service.loginURL.host! + "/")!))
            precondition(!service.permits(URL(string: "https://user@" + service.loginURL.host! + "/")!))
        }
        let run = try SourceBrowserRun(service: .github, profileDirectory: "Profile 2")
        precondition(run.startURL.fragment == run.marker && run.mode == .regularProfile)
        do { _ = try SourceBrowserRun(service: .github, profileDirectory: "../private"); preconditionFailure() } catch {}
    }
    static func completeSignIn(imported: Bool = false) throws {
        let driver = Driver(), context = UUID(), request = Request()
        var phoneCalls = 0
        var reply: ((Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void)?
        let run = try SourceBrowserRun(service: .google, profileDirectory: "Default")
        let now = Date()
        let controller = try SourceSignInController(run: run,
            credentials: SourceCredentials(username: "fixture@example.invalid", password: "public-fixture-password", identity: "fixture@example.invalid"),
            expiresAt: now.addingTimeInterval(600), driver: driver, usesImportedAuthenticator: imported) { service, account, completion in
                precondition(service == .google && account == "fixture@example.invalid")
                phoneCalls += 1; reply = completion; return request
            }
        driver.page = .form(.username, context: context); controller.tick()
        eventually { driver.submissions.count == 1 }; pump()
        precondition(phoneCalls == 0)
        controller.tick(); pump(); precondition(driver.submissions.count == 1)
        driver.page = .form(.password, context: context); controller.tick()
        eventually { driver.submissions.count == 2 }; pump()
        driver.page = .form(.totp, context: context); controller.tick()
        eventually { phoneCalls == 1 }
        precondition(controller.state == (imported ? .readingAuthN8 : .readingPhone))
        precondition(!controller.submittedTOTP)
        reply?(.success(SourcePhoneCode(value: "123456", expiresAt: Date().addingTimeInterval(20))))
        eventually { driver.submissions.count == 3 }; pump()
        driver.page = .sessionPresent; controller.tick()
        eventually { driver.destinations == [run.service.identityURL] }; pump()
        driver.page = .identity(matches: true); controller.tick()
        eventually { driver.destinations.count == 2 }; pump()
        precondition(driver.destinations[1] == run.service.mfaURL)
        driver.page = .mfaSettings; controller.tick()
        eventually { controller.state == .readyForMFA }
        precondition(phoneCalls == 1 && controller.submittedTOTP)
    }
    static func cancellationAndContext() throws {
        for cancelled in [true, false] {
            let driver = Driver(), request = Request(), context = UUID()
            driver.page = .form(.totp, context: context)
            var reply: ((Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void)?
            let controller = try SourceSignInController(run: SourceBrowserRun(service: .facebook, profileDirectory: "Default"),
                credentials: SourceCredentials(username: "fixture", password: "public-password", identity: "fixture"),
                expiresAt: Date().addingTimeInterval(600), driver: driver) { _, _, completion in reply = completion; return request }
            controller.tick(); eventually { reply != nil }
            if cancelled { controller.cancel(); precondition(request.cancelled) }
            else { driver.page = .form(.totp, context: UUID()) }
            reply?(.success(SourcePhoneCode(value: "123456", expiresAt: Date().addingTimeInterval(20))))
            pump(); pump()
            precondition(driver.submissions.isEmpty)
            precondition(!controller.submittedTOTP)
            if cancelled { precondition(controller.state == .cancelled) }
            else { eventually { controller.state == .paused(.actionUncertain) } }
        }
    }
    static func sessionWithoutCodeDoesNotProveImport() throws {
        let driver = Driver()
        let controller = try SourceSignInController(run: SourceBrowserRun(service: .github, profileDirectory: "Default", mode: .incognito),
            credentials: SourceCredentials(username: "fixture", password: "public-password", identity: "fixture"),
            expiresAt: Date().addingTimeInterval(600), driver: driver, usesImportedAuthenticator: true) { _, _, _ in
                preconditionFailure("A session without a challenge should not read an OTP")
            }
        driver.page = .sessionPresent; controller.tick()
        eventually { driver.destinations.count == 1 }; pump()
        driver.page = .identity(matches: true); controller.tick()
        eventually { driver.destinations.count == 2 }; pump()
        driver.page = .mfaSettings; controller.tick()
        eventually { controller.state == .readyForMFA }
        precondition(!controller.submittedTOTP)
    }
    static func expiryAndWrongIdentity() throws {
        let driver = Driver()
        let run = try SourceBrowserRun(service: .github, profileDirectory: "Default")
        let credentials = SourceCredentials(username: "fixture", password: "public-password", identity: "fixture")
        let expired = try SourceSignInController(run: run, credentials: credentials, expiresAt: Date().addingTimeInterval(-1), driver: driver) { _, _, _ in nil }
        expired.tick(); precondition(expired.state == .stopped(.expired))
        let wrong = try SourceSignInController(run: run, credentials: credentials, expiresAt: Date().addingTimeInterval(600), driver: driver) { _, _, _ in nil }
        driver.page = .identity(matches: false); wrong.tick()
        eventually { wrong.state == .stopped(.identityMismatch) }
        precondition(driver.destinations.isEmpty)
    }
}
