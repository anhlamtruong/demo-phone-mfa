import Foundation

private let fixtureDate = Date(timeIntervalSince1970: 1500)
private func assigned(_ email: String = "fixture@example.invalid") throws -> StoredEnrollment {
    let runID = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!
    let data = try JSONSerialization.data(withJSONObject: ["version": 1, "run_id": runID.uuidString,
        "tester_id": "00000000-0000-4000-8000-000000001001", "expires_at": 2500,
        "expected_team": "Fixture Team", "otp_available": false,
        "authn8": ["email": email, "password": "PRIVATE-FIXTURE-PASSWORD"]])
    let login = try JSONDecoder().decode(ProvisionedAuthN8Login.self, from: data)
    return StoredEnrollment(invitation: OnboardingInvitation(runID: runID, token: String(repeating: "A", count: 43)), login: login)
}
private func account(_ occurrence: Int = 1) -> SourceAccount {
    SourceAccount(id: "duo-\(occurrence)", source: .duo, issuer: "GitHub", account: "source@example.invalid",
        selector: "GitHub - Third-Party :: source@example.invalid" + (occurrence > 1 ? " #\(occurrence)" : ""),
        occurrence: occurrence, kind: .thirdPartyOTP, service: .github)
}
private func rejects(_ work: () throws -> Void) {
    do { try work(); preconditionFailure("Unsafe checkpoint transition accepted") } catch {}
}
private final class FixtureRequest: ProvisioningRequest, PhoneOperationRequest { func cancel() {} }
private final class FixtureStore: EnrollmentPersistence {
    var value: StoredEnrollment?
    func load(issuer: String) throws -> StoredEnrollment? { value }
    func save(_ value: StoredEnrollment, issuer: String) throws { self.value = value }
    func remove(issuer: String) throws { value = nil }
}
private final class FixtureClient: AuthN8Provisioning {
    let issuer = "https://checkpoint.example.invalid"
    func login(invitation: OnboardingInvitation, pinned: StoredEnrollment?, completion: @escaping (Result<ProvisionedAuthN8Login, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        completion(.success(ProvisionedAuthN8Login(version: 1, run_id: invitation.runID,
            tester_id: UUID(uuidString: "00000000-0000-4000-8000-000000001001")!, expires_at: 2500,
            expected_team: "Fixture Team", otp_available: false,
            authn8: AuthN8AssignedCredentials(email: "fixture@example.invalid", password: "PRIVATE-FIXTURE-PASSWORD"))))
        return FixtureRequest()
    }
    func otp(enrollment: StoredEnrollment, completion: @escaping (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        completion(.failure(.unavailable)); return nil
    }
}
private final class FixturePhone: PhoneOnboarding {
    func connection(completion: @escaping (Result<PhoneConnectionReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        completion(.success(PhoneConnectionReport(state: .ready))); return FixtureRequest()
    }
    func discover(skipping: Set<AuthenticatorSource>, completion: @escaping (Result<SourceDiscoveryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest { FixtureRequest() }
    func inventory(source: AuthenticatorSource, completion: @escaping (Result<SourceInventoryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        completion(.success(SourceInventoryReport(source: .duo, phoneReady: true, status: .ready, accounts: [account()])))
        return FixtureRequest()
    }
}

@main
struct MigrationCheckpointTests {
    static func main() throws {
        try transitions()
        try storage()
        try viewModelIntegration()
        try importPermitTests()
        print("PASS: durable checkpoint revisions, duplicate prevention, interrupted-operation reconciliation and evidence-bound success")
    }
    static func transitions() throws {
        let context = MigrationContext(enrollment: try assigned())
        var plan = try MigrationCheckpoint(context: context, accounts: [account(), account(2)])
        precondition(plan.records[0].id != plan.records[1].id, "Distinct cards must retain distinct operation keys")
        let key = plan.records[0].id
        rejects { _ = try plan.beginImport(key) }
        try plan.sourceSessionObserved(key)
        try plan.setupMaterialObserved(key)
        let operation = try plan.beginImport(key)
        rejects { _ = try plan.beginImport(key) }
        plan.suspend(cancelled: true)
        precondition(plan.records[0].stage == .cancelled)
        plan.prepareResume()
        precondition(plan.records[0].stage == .needsReconciliation && plan.records[0].importOperationID == operation)
        rejects { _ = try plan.beginImport(key) }
        rejects { try plan.importObserved(key, operationID: UUID(), destinationAccountID: "record-one", ownerMatched: true) }
        rejects { try plan.importObserved(key, operationID: operation, destinationAccountID: "record-one", ownerMatched: false) }
        try plan.importObserved(key, operationID: operation, destinationAccountID: "record-one", ownerMatched: true)
        precondition(plan.records[0].stage == .importedUnverified)
        try plan.beginVerification(key)
        func receipt(_ context: MigrationContext, key: String, destination: String, accepted: Bool, at: Date = fixtureDate) -> MigrationAcceptance {
            MigrationAcceptance(context: context, accountKey: key, destinationAccountID: destination, observedAt: at,
                sourceIdentityMatched: true, destinationOwnerMatched: true, freshAuthN8CodeAccepted: accepted)
        }
        rejects { try plan.accept(receipt(context, key: key, destination: "record-two", accepted: true), now: fixtureDate) }
        rejects { try plan.accept(receipt(context, key: key, destination: "record-one", accepted: false), now: fixtureDate) }
        rejects { try plan.accept(receipt(context, key: key, destination: "record-one", accepted: true, at: fixtureDate.addingTimeInterval(-121)), now: fixtureDate) }
        try plan.accept(receipt(context, key: key, destination: "record-one", accepted: true), now: fixtureDate)
        precondition(plan.records[0].stage == .verified)
        plan.prepareResume()
        precondition(plan.records[0].stage == .needsRecheck, "A stored success is not fresh proof after reopening")
        rejects { _ = try plan.beginImport(key) }
        let text = String(data: try JSONEncoder().encode(plan), encoding: .utf8)!
        precondition(!text.contains("PRIVATE-FIXTURE-PASSWORD") && !text.contains("source@example.invalid") && !text.contains("fixture@example.invalid"))
    }
    static func storage() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("mfa-checkpoint-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = MigrationCheckpointStore(root: root)
        let context = MigrationContext(enrollment: try assigned())
        var plan = try MigrationCheckpoint(context: context, accounts: [account()])
        try store.save(plan, expectedRevision: nil)
        rejects { try store.save(plan, expectedRevision: nil) }
        let stale = plan
        try plan.sourceSessionObserved(plan.records[0].id)
        try store.save(plan, expectedRevision: 0)
        var other = stale
        other.suspend()
        rejects { try MigrationCheckpointStore(root: root).save(other, expectedRevision: 0) }
        let loaded = try store.load(context: context)
        precondition(loaded == plan)
        let wrong = MigrationContext(enrollment: try assigned("another@example.invalid"))
        rejects { _ = try store.load(context: wrong) }
        let path = root.appendingPathComponent(context.runID.uuidString.lowercased() + ".json")
        let attributes = try FileManager.default.attributesOfItem(atPath: path.path)
        precondition((attributes[.posixPermissions] as! NSNumber).intValue & 0o777 == 0o600)
        var unknown = try JSONSerialization.jsonObject(with: Data(contentsOf: path)) as! [String: Any]
        unknown["unrecognized_field"] = "public-fixture"
        try JSONSerialization.data(withJSONObject: unknown).write(to: path)
        rejects { _ = try store.load(context: context) }
        try Data("corrupt".utf8).write(to: path)
        rejects { _ = try store.load(context: context) }
        rejects { try store.save(plan, expectedRevision: nil) }
        let corrupted = try Data(contentsOf: path)
        precondition(corrupted == Data("corrupt".utf8), "A damaged journal must not be silently overwritten")
    }
    static func viewModelIntegration() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("mfa-plan-ui-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let vm = DemoViewModel(provisioningClient: FixtureClient(), enrollmentStore: FixtureStore(),
            clock: { fixtureDate }, phoneBridge: FixturePhone(), checkpointStore: MigrationCheckpointStore(root: root))
        let enrollment = try assigned()
        vm.acceptOnboardingURL(URL(string: "mfademo://enroll/" + enrollment.invitation.runID.uuidString.lowercased() + "#" + enrollment.invitation.token)!)
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        precondition(vm.credentialsProvisioned)
        vm.accessibilityOK = true; vm.screenRecordingOK = true; vm.mirroringOpen = true
        vm.checkPhoneConnection()
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        vm.sourceResults = [SourceAvailability(id: .duo, status: .detected, reason: "app_identity_verified")]
        vm.readSourceAccounts(.duo)
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        vm.toggleSourceAccount("duo-1")
        vm.reviewSelectedAccounts()
        precondition(vm.screen == .reviewPlan && vm.migrationCheckpoint?.records.count == 1 && !vm.allAccountsVerified)
        vm.suspendMigrationPlan(cancelled: true)
        precondition(vm.migrationCheckpoint?.records[0].stage == .cancelled)
        vm.reopenMigrationPlan()
        precondition(vm.migrationCheckpoint?.records[0].stage == .planned)
        let saved = try MigrationCheckpointStore(root: root).load(context: MigrationContext(enrollment: enrollment))
        precondition(saved == vm.migrationCheckpoint, "UI review/cancel/resume must commit the same durable state")
    }
    static func importPermitTests() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("mfa-import-permit-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = MigrationCheckpointStore(root: root)
        let context = MigrationContext(enrollment: try assigned())
        let plan = try MigrationCheckpoint(context: context, accounts: [account(), account(2)])
        try store.save(plan, expectedRevision: nil)
        let key = plan.records[0].id
        let journal = MigrationJournal(context: context, store: store)
        try journal.sourceSessionObserved(key)
        try journal.setupMaterialObserved(key)
        let lock = NSLock()
        var permits: [MigrationImportPermit] = []
        DispatchQueue.concurrentPerform(iterations: 2) { _ in
            if let permit = try? MigrationJournal(context: context, store: store).authorizeImport(key) {
                lock.lock(); permits.append(permit); lock.unlock()
            }
        }
        precondition(permits.count == 1, "Competing windows cannot both authorize an import")
        let written = try store.load(context: context)!
        precondition(written.records[0].stage == .importPending && written.records[0].importOperationID == permits[0].operationID,
                     "An import permit must not precede its durable journal entry")
        try permits[0].claimForSubmission()
        rejects { try permits[0].claimForSubmission() }
        rejects { _ = try MigrationJournal(context: context, store: store).authorizeImport(key) }
        let second = plan.records[1].id
        try journal.sourceSessionObserved(second)
        try journal.setupMaterialObserved(second)
        let unclaimed = try journal.authorizeImport(second)
        var cancelled = try store.load(context: context)!
        let revision = cancelled.revision
        cancelled.suspend(cancelled: true)
        try store.save(cancelled, expectedRevision: revision)
        rejects { try unclaimed.claimForSubmission() }
    }
}
