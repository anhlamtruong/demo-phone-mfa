import Foundation

private let runOne = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!
private let runTwo = UUID(uuidString: "00000000-0000-4000-8000-000000000002")!
private let testerOne = UUID(uuidString: "00000000-0000-4000-8000-000000001001")!
private let testerTwo = UUID(uuidString: "00000000-0000-4000-8000-000000001002")!
private let publicToken = String(repeating: "A", count: 43)
private let now = Date(timeIntervalSince1970: 1500)

private func loginObject(run: UUID = runOne, tester: UUID = testerOne) -> [String: Any] {
    ["version": 1, "run_id": run.uuidString.lowercased(), "tester_id": tester.uuidString.lowercased(),
     "expires_at": 2500, "expected_team": "Public Fixture Team", "otp_available": true,
     "authn8": ["email": tester == testerOne ? "one@example.invalid" : "two@example.invalid", "password": "public-fixture-password"]]
}
private func data(_ value: [String: Any]) -> Data { try! JSONSerialization.data(withJSONObject: value) }
private func login(run: UUID = runOne, tester: UUID = testerOne) -> ProvisionedAuthN8Login {
    try! JSONDecoder().decode(ProvisionedAuthN8Login.self, from: data(loginObject(run: run, tester: tester)))
}
private func invite(_ run: UUID = runOne) -> OnboardingInvitation { OnboardingInvitation(runID: run, token: publicToken) }
private func link(_ run: UUID = runOne) -> URL { URL(string: "mfademo://enroll/" + run.uuidString.lowercased() + "#" + publicToken)! }
private func pump() { RunLoop.main.run(until: Date().addingTimeInterval(0.03)) }
private func eventually(_ condition: () -> Bool) {
    let limit = Date().addingTimeInterval(4)
    while !condition() && Date() < limit { pump() }
    precondition(condition(), "Asynchronous assignment operation did not complete")
}
private func rejects(_ operation: () throws -> Void) {
    do { try operation(); preconditionFailure("Invalid provisioning input accepted") } catch {}
}

final class ProvisioningAPIFixture: URLProtocol {
    static var observed: [URLRequest] = []
    static var status = 200
    static var body = Data()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.observed.append(request)
        let response = HTTPURLResponse(url: request.url!, statusCode: Self.status, httpVersion: nil,
                                       headerFields: ["Content-Type": "application/json", "Cache-Control": "no-store"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Self.body)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class FixtureEnrollmentStore: EnrollmentPersistence {
    var items: [String: StoredEnrollment] = [:]
    var saves = 0
    var failRemove = false
    func load(issuer: String) throws -> StoredEnrollment? { items[issuer] }
    func save(_ enrollment: StoredEnrollment, issuer: String) throws { saves += 1; items[issuer] = enrollment }
    func remove(issuer: String) throws {
        if failRemove { throw ProvisioningClientError.keychainUnavailable }
        items[issuer] = nil
    }
}
final class DelayedEnrollmentStore: EnrollmentPersistence {
    let started = DispatchSemaphore(value: 0)
    let release = DispatchSemaphore(value: 0)
    let finished = DispatchSemaphore(value: 0)
    func load(issuer: String) throws -> StoredEnrollment? {
        precondition(!Thread.isMainThread, "Keychain wait must not block the UI")
        started.signal()
        _ = release.wait(timeout: .now() + 4)
        defer { finished.signal() }
        return StoredEnrollment(invitation: invite(), login: login())
    }
    func save(_ enrollment: StoredEnrollment, issuer: String) throws {}
    func remove(issuer: String) throws {}
}
final class FixtureProvisioningRequest: ProvisioningRequest {
    var cancelled = false
    func cancel() { cancelled = true }
}
final class FixtureProvisioning: AuthN8Provisioning {
    let issuer = "https://broker.example.invalid/test"
    var logins: [(OnboardingInvitation, StoredEnrollment?, (Result<ProvisionedAuthN8Login, ProvisioningClientError>) -> Void, FixtureProvisioningRequest)] = []
    var otps: [(StoredEnrollment, (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void, FixtureProvisioningRequest)] = []
    func login(invitation: OnboardingInvitation, pinned: StoredEnrollment?,
               completion: @escaping (Result<ProvisionedAuthN8Login, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        let request = FixtureProvisioningRequest()
        logins.append((invitation, pinned, completion, request))
        return request
    }
    func otp(enrollment: StoredEnrollment,
             completion: @escaping (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        let request = FixtureProvisioningRequest()
        otps.append((enrollment, completion, request))
        return request
    }
}

final class FixtureChromeProfileReader: ChromeProfileReading {
    var readable = false
    var reads = 0
    var selection: ((Result<[ChromeProfile], ChromeProfileAccessError>) -> Void)?
    func load() throws -> [ChromeProfile] {
        reads += 1
        guard readable else { throw ChromeProfileAccessError.selectionRequired }
        return [ChromeProfile(directory: "Profile 7", name: "Public Fixture", extensionInstalled: false,
            extensionEnabled: nil, incognitoAllowed: nil, supportsIncognito: false)]
    }
    func requestSelection(completion: @escaping (Result<[ChromeProfile], ChromeProfileAccessError>) -> Void) { selection = completion }
}

final class WaitingSignInDriver: AuthN8SignInDriving {
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage { .waiting }
    func submitPrimary(_ credentials: AuthN8AssignedCredentials, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool { false }
    func submitOTP(_ code: AuthN8OneTimeCode, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool { false }
    func clearTransientPassword(run: AuthN8BrowserRun) {}
}

@main
struct AuthN8ProvisioningTests {
    static func main() throws {
        try invitationAndResponseTests()
        try recordGroupPinTests()
        try transportTests()
        try recordObservationTests()
        try lifecycleTests()
        browserCredentialCancellationTests()
        profileAccessEvidenceTests()
        nonBlockingRestoreTests()
        restoreAfterSetupTests()
        print("PASS: enrollment links, issuer/run/member pins, cookie-free broker transport, persistence and stale/cancelled response guards")
    }
    static func recordGroupPinTests() throws {
        let group: [String: Any] = ["id": runTwo.uuidString.lowercased(), "name": "Private tester group"]
        var object = loginObject()
        object["record_group"] = group
        let assigned = try JSONDecoder().decode(ProvisionedAuthN8Login.self, from: data(object))
        try assigned.validate(invitation: invite(), pinned: nil, now: now)
        let pinned = StoredEnrollment(invitation: invite(), login: assigned)
        precondition(pinned.recordGroup?.id == runTwo)
        let restored = try JSONDecoder().decode(StoredEnrollment.self, from: JSONEncoder().encode(pinned))
        precondition(restored == pinned)
        try assigned.validate(invitation: invite(), pinned: pinned, now: now)
        for replacement in [["id": runOne.uuidString.lowercased(), "name": "Private tester group"],
                            ["id": runTwo.uuidString.lowercased(), "name": "Another group"],
                            ["id": runTwo.uuidString.lowercased(), "name": " Invalid "]] {
            object["record_group"] = replacement
            let changed = try JSONDecoder().decode(ProvisionedAuthN8Login.self, from: data(object))
            rejects { try changed.validate(invitation: invite(), pinned: pinned, now: now) }
        }
        rejects { try login().validate(invitation: invite(), pinned: pinned, now: now) }
        let legacy = StoredEnrollment(invitation: invite(), login: login())
        // A legacy assignment had no group to pin. The first authenticated
        // group becomes its pin; an existing group cannot change or disappear.
        try assigned.validate(invitation: invite(), pinned: legacy, now: now)
    }
    static func recordObservationTests() throws {
        let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("fixtures/record_observation.json")
        let golden = try Data(contentsOf: fixture)
        let target = try AuthN8RecordTarget(id: UUID(uuidString: "00000000-0000-4000-8000-000000000004")!,
            name: "GitHub :: fixture@example.invalid", issuerDomain: "github.com")
        let enrollment = StoredEnrollment(invitation: invite(), login: login())
        let good = try AuthN8ProvisioningClient.decodeRecordObservation(golden, target: target, enrollment: enrollment, now: now)
        precondition(good.present && good.target == target && good.observedAt == now)
        precondition(!String(describing: good).contains("fixture@example") && !String(describing: target).contains("GitHub"))
        var object = try JSONSerialization.jsonObject(with: golden) as! [String: Any]
        object["present"] = false
        let absent = try AuthN8ProvisioningClient.decodeRecordObservation(data(object), target: target, enrollment: enrollment, now: now)
        precondition(!absent.present)
        for (field, value) in [("tester_id", testerTwo.uuidString as Any), ("run_id", runTwo.uuidString as Any),
                               ("record_id", runTwo.uuidString as Any), ("name", "GitHub" as Any),
                               ("issuer_domain", "other.example" as Any), ("expected_team", "Another Team" as Any),
                               ("observed_at", 1469 as Any), ("observed_at", 1506 as Any)] {
            var wrong = object; wrong[field] = value
            rejects { _ = try AuthN8ProvisioningClient.decodeRecordObservation(data(wrong), target: target, enrollment: enrollment, now: now) }
        }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ProvisioningAPIFixture.self]
        let client = AuthN8ProvisioningClient(endpoint: try ProvisioningEndpoint(URL(string: "https://broker.example.invalid/test")!),
                                               configuration: configuration, clock: { now })
        ProvisioningAPIFixture.status = 200; ProvisioningAPIFixture.body = golden
        let done = DispatchSemaphore(value: 0)
        var observed: AuthN8RecordObservation?
        client.observeRecord(target, enrollment: enrollment) {
            if case .success(let value) = $0 { observed = value }
            done.signal()
        }
        precondition(done.wait(timeout: .now() + 5) == .success && observed?.target == target)
        let request = ProvisioningAPIFixture.observed.last!
        precondition(request.url?.absoluteString == "https://broker.example.invalid/test/v1/authn8/record-observation")
        precondition(request.value(forHTTPHeaderField: "Cookie") == nil && request.url?.query == nil)
        precondition(request.value(forHTTPHeaderField: "Authorization") == "Bearer " + publicToken)
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 512)
            while true {
                let count = stream.read(&buffer, maxLength: buffer.count)
                precondition(count >= 0)
                if count == 0 { break }
                body.append(contentsOf: buffer.prefix(count))
            }
        }
        let fields = try JSONSerialization.jsonObject(with: body) as! [String: String]
        precondition(Set(fields.keys) == ["run_id", "record_id", "name", "issuer_domain"])
        precondition(fields["record_id"] == target.id.uuidString.lowercased() && fields["name"] == target.name)
        ProvisioningAPIFixture.status = 409
        var mismatch = false
        client.observeRecord(target, enrollment: enrollment) {
            if case .failure(.recordMismatch) = $0 { mismatch = true }
            done.signal()
        }
        precondition(done.wait(timeout: .now() + 5) == .success && mismatch)
        ProvisioningAPIFixture.status = 200
        let noDomain = try AuthN8RecordTarget(id: target.id, name: target.name, issuerDomain: nil)
        object["issuer_domain"] = NSNull()
        ProvisioningAPIFixture.body = data(object)
        var nullableRoundTrip = false
        client.observeRecord(noDomain, enrollment: enrollment) {
            if case .success(let value) = $0 { nullableRoundTrip = value.target.issuerDomain == nil && !value.present }
            done.signal()
        }
        precondition(done.wait(timeout: .now() + 5) == .success && nullableRoundTrip)
        rejects { _ = try AuthN8RecordTarget(id: target.id, name: " invalid ", issuerDomain: nil) }
        rejects { _ = try AuthN8RecordTarget(id: target.id, name: target.name, issuerDomain: "https://github.com") }
    }
    static func profileAccessEvidenceTests() {
        let reader = FixtureChromeProfileReader()
        let vm = DemoViewModel(provisioningClient: FixtureProvisioning(), enrollmentStore: FixtureEnrollmentStore(),
            clock: { now }, chromeProfileAccess: reader)
        precondition(!vm.chromeProfileAccessOK && vm.chromeProfiles.isEmpty)
        vm.chooseChromeFolder()
        precondition(vm.choosingChromeFolder)
        reader.selection?(.success([])); pump()
        precondition(!vm.chromeProfileAccessOK, "A successful picker callback must not replace an actual metadata read")
        precondition(!vm.choosingChromeFolder)
        reader.readable = true
        vm.chooseChromeFolder()
        reader.selection?(.success([])); pump()
        precondition(vm.chromeProfileAccessOK && vm.chromeProfiles.first?.directory == "Profile 7")
        reader.readable = false
        vm.refreshChecks()
        precondition(!vm.chromeProfileAccessOK && vm.chromeProfiles.isEmpty, "Read failure revokes cached readiness")
        vm.chooseChromeFolder()
        reader.selection?(.failure(.cancelled)); pump()
        precondition(!vm.chromeProfileAccessOK && !vm.choosingChromeFolder && !vm.browserSetupMessage.isEmpty,
                     "Cancelling the picker must leave access unverified and explain the next step")

        let activeReader = FixtureChromeProfileReader()
        activeReader.readable = true
        let client = FixtureProvisioning()
        let environment = AuthN8BrowserEnvironment(open: { _ in }, signInDriver: { WaitingSignInDriver() })
        let active = DemoViewModel(provisioningClient: client, enrollmentStore: FixtureEnrollmentStore(), clock: { now },
            browserEnvironment: environment, chromeProfileAccess: activeReader)
        active.acceptOnboardingURL(link())
        client.logins[0].2(.success(login())); pump()
        active.selectedProfileID = "Profile 7"
        active.accessibilityOK = true
        active.openDashboard()
        client.logins[1].2(.success(login())); pump()
        activeReader.readable = false
        active.refreshChecks()
        precondition(active.signInState == .paused(.profileUnavailable))
        active.resumeAuthN8SignIn()
        precondition(active.signInState == .paused(.profileUnavailable), "Resume must enforce current profile-access evidence")
        active.cancelAuthN8SignIn()
    }
    static func browserCredentialCancellationTests() {
        let client = FixtureProvisioning(), store = FixtureEnrollmentStore()
        var opened: [AuthN8BrowserRun] = []
        let environment = AuthN8BrowserEnvironment(open: { opened.append($0) }, signInDriver: { nil })
        let vm = DemoViewModel(provisioningClient: client, enrollmentStore: store, clock: { now }, browserEnvironment: environment)
        vm.acceptOnboardingURL(link())
        client.logins[0].2(.success(login())); pump()
        let one = ChromeProfile(directory: "Profile 7", name: "One", extensionInstalled: true,
            extensionEnabled: true, incognitoAllowed: true, supportsIncognito: true)
        let two = ChromeProfile(directory: "Profile 8", name: "Two", extensionInstalled: true,
            extensionEnabled: true, incognitoAllowed: true, supportsIncognito: true)
        vm.chromeProfiles = [one, two]
        vm.selectedProfileID = one.id
        vm.openDashboard()
        precondition(client.logins.count == 2 && vm.preparingBrowserSignIn)
        vm.openDashboard()
        precondition(client.logins.count == 2, "Repeated Open while preparing must not duplicate the broker request")
        vm.cancelAuthN8SignIn()
        precondition(client.logins[1].3.cancelled && !vm.preparingBrowserSignIn)
        client.logins[1].2(.success(login())); pump()
        precondition(opened.isEmpty, "Cancelled preparation must not reopen Chrome from a late response")
        vm.openDashboard()
        precondition(client.logins.count == 3)
        vm.selectedProfileID = two.id
        precondition(client.logins[2].3.cancelled)
        client.logins[2].2(.success(login())); pump()
        precondition(opened.isEmpty, "Changing profile invalidates the prior browser intent")
        vm.openDashboard()
        client.logins[3].2(.success(login())); pump()
        precondition(opened.count == 1 && opened[0].profileDirectory == two.id)
        vm.openDashboard()
        precondition(opened.count == 1, "Open must not create duplicate Incognito tabs in one run")
        vm.cancelAuthN8SignIn()
    }
    static func invitationAndResponseTests() throws {
        let invitation = try OnboardingInvitation.parse(link())
        precondition(invitation == invite())
        precondition(!String(reflecting: invitation).contains(publicToken))
        for raw in [
            "https://enroll/" + runOne.uuidString.lowercased() + "#" + publicToken,
            "mfademo://elsewhere/" + runOne.uuidString.lowercased() + "#" + publicToken,
            "mfademo://enroll/../other#" + publicToken,
            "mfademo://enroll/" + runOne.uuidString.lowercased() + "?broker=https://other.invalid#" + publicToken,
            "mfademo://enroll/" + runOne.uuidString.lowercased() + "#short"
        ] { rejects { _ = try OnboardingInvitation.parse(URL(string: raw)!) } }
        for raw in ["http://broker.example.invalid", "https://user:password@broker.example.invalid",
                    "https://broker.example.invalid?token=x", "https://broker.example.invalid/#x",
                    "https://broker.example.invalid:8443", "https://broker.example.invalid/path/../other"] {
            rejects { _ = try ProvisioningEndpoint(URL(string: raw)!) }
        }
        let endpoint = try ProvisioningEndpoint(URL(string: "https://BROKER.example.invalid/test/")!)
        precondition(endpoint.issuer == "https://broker.example.invalid/test")
        let assigned = try AuthN8ProvisioningClient.decodeLogin(data(loginObject()), invitation: invitation, pinned: nil, now: now)
        precondition(!String(reflecting: assigned).contains("public-fixture-password"))
        let stored = StoredEnrollment(invitation: invitation, login: assigned)
        let encoded = String(data: try JSONEncoder().encode(stored), encoding: .utf8)!
        precondition(!encoded.contains("public-fixture-password") && !encoded.contains("api_token"))
        rejects { _ = try AuthN8ProvisioningClient.decodeLogin(data(loginObject(run: runTwo)), invitation: invitation, pinned: nil, now: now) }
        rejects { _ = try AuthN8ProvisioningClient.decodeLogin(data(loginObject(tester: testerTwo)), invitation: invitation, pinned: stored, now: now) }
        for field in ["expected_team", "authn8"] {
            var object = loginObject()
            object[field] = field == "authn8" ? ["email": "invalid", "password": ""] as Any : "" as Any
            rejects { _ = try AuthN8ProvisioningClient.decodeLogin(data(object), invitation: invitation, pinned: nil, now: now) }
        }
        var expired = loginObject(); expired["expires_at"] = 1499
        rejects { _ = try AuthN8ProvisioningClient.decodeLogin(data(expired), invitation: invitation, pinned: nil, now: now) }
        let otp: [String: Any] = ["version": 1, "run_id": runOne.uuidString, "tester_id": testerOne.uuidString,
                                  "expires_at": 2500, "code": "000123"]
        let code = try AuthN8ProvisioningClient.decodeOTP(data(otp), enrollment: stored, now: now)
        precondition(code.value == "000123" && !String(reflecting: code).contains("000123"))
        for (field, value) in [("tester_id", testerTwo.uuidString as Any), ("code", 123456 as Any), ("expires_at", 1499 as Any)] {
            var invalid = otp; invalid[field] = value
            rejects { _ = try AuthN8ProvisioningClient.decodeOTP(data(invalid), enrollment: stored, now: now) }
        }
    }
    static func transportTests() throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ProvisioningAPIFixture.self]
        let endpoint = try ProvisioningEndpoint(URL(string: "https://broker.example.invalid/test")!)
        let client = AuthN8ProvisioningClient(endpoint: endpoint, configuration: configuration, clock: { now })
        ProvisioningAPIFixture.body = data(loginObject())
        let done = DispatchSemaphore(value: 0)
        var result: Result<ProvisionedAuthN8Login, ProvisioningClientError>?
        client.login(invitation: invite(), pinned: nil) { result = $0; done.signal() }
        precondition(done.wait(timeout: .now() + 5) == .success)
        guard case .success = result else { preconditionFailure("Fixture provisioning failed") }
        let request = ProvisioningAPIFixture.observed.last!
        precondition(request.url?.absoluteString == "https://broker.example.invalid/test/v1/authn8/login-configuration")
        precondition(request.httpMethod == "POST" && request.url?.query == nil)
        precondition(request.value(forHTTPHeaderField: "Authorization") == "Bearer " + publicToken)
        precondition(request.value(forHTTPHeaderField: "Cookie") == nil && !request.httpShouldHandleCookies)
        precondition(request.value(forHTTPHeaderField: "X-Onboarding-Run") == runOne.uuidString.lowercased())
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 512)
            while true {
                let count = stream.read(&buffer, maxLength: buffer.count)
                precondition(count >= 0)
                if count == 0 { break }
                body.append(contentsOf: buffer.prefix(count))
                precondition(body.count <= 2048)
            }
        }
        let fields = try JSONSerialization.jsonObject(with: body) as! [String: String]
        precondition(fields == ["run_id": runOne.uuidString.lowercased()])
        ProvisioningAPIFixture.status = 401
        ProvisioningAPIFixture.body = Data("private server error body".utf8)
        var denied = false
        client.login(invitation: invite(), pinned: nil) { value in
            if case .failure(.unauthorized) = value { denied = true }
            done.signal()
        }
        precondition(done.wait(timeout: .now() + 5) == .success && denied)
        ProvisioningAPIFixture.status = 200
    }
    static func lifecycleTests() throws {
        let client = FixtureProvisioning()
        let store = FixtureEnrollmentStore()
        let cached = StoredEnrollment(invitation: invite(), login: login())
        store.items[client.issuer] = cached
        let vm = DemoViewModel(provisioningClient: client, enrollmentStore: store, clock: { now })
        vm.restoreAssignedProvisioning()
        eventually { !vm.restoringSavedAssignment }
        precondition(client.logins.count == 1 && client.logins[0].1?.testerID == testerOne)
        vm.restoreAssignedProvisioning()
        precondition(client.logins.count == 1, "View appearances must not repeatedly fetch the assignment")
        client.logins[0].2(.success(login())); pump()
        precondition(vm.credentialsProvisioned && store.saves == 0, "Unchanged assignment must not rewrite Keychain")
        precondition(!vm.testerIdentityVerified, "Provisioning is not authenticated browser identity proof")
        vm.acceptOnboardingURL(link(runTwo))
        precondition(!vm.credentialsProvisioned && store.items[client.issuer] == nil)
        client.logins[0].2(.success(login())); pump()
        precondition(!vm.credentialsProvisioned && store.saves == 0, "Discard prior tester's late response")
        client.logins[1].2(.success(login(run: runTwo, tester: testerTwo))); pump()
        precondition(vm.credentialsProvisioned && store.items[client.issuer]?.testerID == testerTwo && store.saves == 1)
        var otpRejected = false
        vm.fetchAssignedLoginOTP { if case .failure(.unauthorized) = $0 { otpRejected = true } }
        precondition(client.otps.count == 1)
        vm.cancelProvisioning()
        precondition(client.otps[0].2.cancelled)
        client.otps[0].1(.success(try AuthN8OneTimeCode(value: "000123"))); pump()
        precondition(otpRejected && !vm.credentialsProvisioned)
        let newClient = FixtureProvisioning()
        let resumed = DemoViewModel(provisioningClient: newClient, enrollmentStore: store, clock: { now })
        resumed.acceptOnboardingURL(link(runTwo))
        resumed.restoreAssignedProvisioning()
        precondition(newClient.logins.count == 1 && newClient.logins[0].1?.testerID == testerTwo,
                     "A valid repeated assignment retains member pins and cannot be replaced by startup restore")
        resumed.cancelProvisioning()
        newClient.logins[0].2(.success(login(run: runTwo, tester: testerTwo))); pump()
        precondition(!resumed.credentialsProvisioned, "Cancelled configuration cannot become ready")

        let retryClient = FixtureProvisioning()
        let retryStore = FixtureEnrollmentStore()
        var testClock = now
        let retry = DemoViewModel(provisioningClient: retryClient, enrollmentStore: retryStore, clock: { testClock })
        retry.acceptOnboardingURL(link())
        retryClient.logins[0].2(.failure(.unavailable)); pump()
        precondition(retry.canRetryProvisioning && !retry.credentialsProvisioned)
        retry.retryAssignedProvisioning()
        precondition(retryClient.logins.count == 2 && retry.provisioningInProgress)
        retryClient.logins[0].2(.success(login())); pump()
        precondition(!retry.credentialsProvisioned, "Late response from a failed attempt must not win the retry")
        retryClient.logins[1].2(.success(login())); pump()
        precondition(retry.credentialsProvisioned && !retry.canRetryProvisioning)
        testClock = Date(timeIntervalSince1970: 3000)
        retry.refreshChecks()
        precondition(!retry.credentialsProvisioned && retry.assignedMemberLabel.isEmpty)
        let expiredClient = FixtureProvisioning()
        let expired = DemoViewModel(provisioningClient: expiredClient, enrollmentStore: retryStore, clock: { testClock })
        expired.restoreAssignedProvisioning()
        eventually { !expired.restoringSavedAssignment }
        precondition(expiredClient.logins.isEmpty && expired.provisioningMessage.contains("expired"))

        let lockedStore = FixtureEnrollmentStore()
        lockedStore.items[client.issuer] = cached
        lockedStore.failRemove = true
        let lockedClient = FixtureProvisioning()
        let locked = DemoViewModel(provisioningClient: lockedClient, enrollmentStore: lockedStore, clock: { now })
        locked.acceptOnboardingURL(link(runTwo))
        locked.restoreAssignedProvisioning()
        precondition(lockedClient.logins.isEmpty && !locked.credentialsProvisioned,
                     "An inaccessible prior assignment must not silently restore during a tester switch")
    }
    static func nonBlockingRestoreTests() {
        let client = FixtureProvisioning(), store = DelayedEnrollmentStore()
        let vm = DemoViewModel(provisioningClient: client, enrollmentStore: store, clock: { now })
        vm.restoreAssignedProvisioning()
        precondition(vm.restoringSavedAssignment)
        precondition(store.started.wait(timeout: .now() + 1) == .success)
        // The main thread is still available to cancel and render the checklist.
        vm.cancelProvisioning()
        store.release.signal()
        precondition(store.finished.wait(timeout: .now() + 1) == .success)
        pump()
        precondition(client.logins.isEmpty && !vm.restoringSavedAssignment && !vm.credentialsProvisioned,
                     "A late Keychain response must not revive a cancelled assignment")
    }
    static func restoreAfterSetupTests() {
        let client = FixtureProvisioning(), store = FixtureEnrollmentStore(), profiles = FixtureChromeProfileReader()
        profiles.readable = true
        store.items[client.issuer] = StoredEnrollment(invitation: invite(), login: login())
        let vm = DemoViewModel(provisioningClient: client, enrollmentStore: store, clock: { now }, chromeProfileAccess: profiles)
        vm.accessibilityOK = false; vm.screenRecordingOK = false
        vm.restoreAssignmentAfterSetupIfReady()
        pump()
        precondition(client.logins.isEmpty && !vm.restoringSavedAssignment, "Do not open Keychain before setup grants")
        vm.accessibilityOK = true
        vm.restoreAssignmentAfterSetupIfReady(); pump()
        precondition(client.logins.isEmpty, "Both device permissions are needed before automatic restore")
        vm.screenRecordingOK = true
        vm.restoreAssignmentAfterSetupIfReady()
        eventually { client.logins.count == 1 }
        vm.restoreAssignmentAfterSetupIfReady(); pump()
        precondition(client.logins.count == 1, "Polling must not repeat an automatic restore")
        vm.cancelProvisioning()
    }
}
