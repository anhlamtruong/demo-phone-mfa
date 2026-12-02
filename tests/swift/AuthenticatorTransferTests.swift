import Foundation

private final class ImportedCodeDriver: AuthN8ImportDriving {
    var identityMatches = true
    var identityReads = 0, recordOpens = 0, imports = 0
    var allowsImport = false, created = false
    var groupAvailable = true, groupAssignments = 0
    var values = ["123456", "654321", "654321"]
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage { .waiting }
    func submitPrimary(_ credentials: AuthN8AssignedCredentials, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool { false }
    func submitOTP(_ code: AuthN8OneTimeCode, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool { false }
    func clearTransientPassword(run: AuthN8BrowserRun) {}
    func openIdentityProfile(run: AuthN8BrowserRun, expectedTeam: String, expectedEmail: String, allowed: () -> Bool) -> Bool {
        identityReads += 1; return allowed() && identityMatches
    }
    func openImport(run: AuthN8BrowserRun, expectedTeam: String, allowed: () -> Bool) -> Bool { imports += 1; return allowsImport && allowed() }
    func observeImport(run: AuthN8BrowserRun, name: String, expectedTeam: String) -> DestinationTransferObservation { allowsImport ? (created ? .created : .form) : .unavailable }
    func submitImport(run: AuthN8BrowserRun, name: String, material: AuthenticatorMaterial, expectedTeam: String, allowed: () -> Bool) -> Bool { imports += 1; created = allowsImport && allowed(); return created }
    func openImportedRecord(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> Bool { recordOpens += 1; return allowed() }
    func readImportedCode(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> String? {
        allowed() && !values.isEmpty ? values.removeFirst() : nil
    }
    func assignRecordGroup(run: AuthN8BrowserRun, name: String, group: AuthN8RecordGroup, expectedTeam: String, allowed: () -> Bool) -> Bool {
        groupAssignments += 1; return allowed() && groupAvailable
    }
}
private final class AutoFillSource: SourceEnrollmentDriving {
    let material: AuthenticatorMaterial
    var fills = 0, accepted = false, locked = false
    var saves = 0, lockOnFill = false, saveSucceeds = true
    var requiresNext = false, nexts = 0
    var requiresPair = false
    var filledCodes: [String] = []
    var beforeSave: (() -> Void)?
    var filledCode: String?
    init(material: AuthenticatorMaterial) { self.material = material }
    func observe(run: SourceBrowserRun, expectedIdentity: String) -> SourceSignInPage { .mfaSettings }
    func submit(_ kind: SourceFormKind, values: [String], run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool { preconditionFailure("Unexpected sign-in submission") }
    func navigate(to url: URL, run: SourceBrowserRun, allowed: () -> Bool) -> Bool { false }
    func clearTransientPassword(run: SourceBrowserRun) {}
    func openAuthenticator(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { allowed() }
    func observeSetup(run: SourceBrowserRun) -> SourceSetupObservation {
        if accepted { return .accepted }
        if requiresNext && nexts > 0 { return .confirmation(materialDigest: TransferConfirmationBinding.digest(material)) }
        return .material(material)
    }
    func prepareConfirmation(run: SourceBrowserRun, materialDigest: String, allowed: () -> Bool) -> Bool {
        guard allowed(), materialDigest == TransferConfirmationBinding.digest(material) else { return false }
        if requiresNext && nexts == 0 { nexts += 1 }
        return true
    }
    func nextSetupStep(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { false }
    func confirmationCodeCount(run: SourceBrowserRun) -> Int { requiresPair ? 2 : 1 }
    func confirmationContains(codes: [String], run: SourceBrowserRun) -> Bool { filledCodes == codes }
    func fillConfirmationCodes(_ codes: [String], run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), codes.count == 2, codes[0] != codes[1] else { return false }
        filledCodes = codes; fills += 1; locked = lockOnFill; return true
    }
    func confirmationContains(code: String, run: SourceBrowserRun) -> Bool { filledCode == code }
    func confirmationLockedForSave(run: SourceBrowserRun) -> Bool { locked && !accepted }
    func fillConfirmationCode(_ code: String, run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed() else { return false }; fills += 1; filledCode = code
        if lockOnFill { locked = true }
        return true
    }
    func saveConfirmation(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard allowed(), locked else { return false }
        beforeSave?(); saves += 1
        if saveSucceeds { accepted = true }
        return saveSucceeds
    }
}
private final class RecordAPI: AuthN8RecordCodeReading {
    var values = ["123456", "654321", "654321"]
    let id = UUID()
    var calls = 0
    var denied = false
    var changesRecord = false
    func recordCode(name: String, enrollment: StoredEnrollment, completion: @escaping (Result<AuthN8RecordCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        calls += 1
        if denied { completion(.failure(.unauthorized)); return nil }
        completion(.success(AuthN8RecordCode(recordID: changesRecord && calls > 1 ? UUID() : id, name: name, value: values.removeFirst())))
        return nil
    }
}

@main struct AuthenticatorTransferTests {
    static func main() throws {
        let publicURI = "otpauth://totp/GitHub:fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&digits=6&period=30"
        let material = try AuthenticatorMaterial(uri: publicURI, service: .github)
        precondition(material.account == "fixture" && !material.description.contains("GEZDG"))
        let createdDigest = TransferConfirmationBinding.digest(material)
        precondition(TransferConfirmationBinding.matches(createdDigest: createdDigest, observed: .material(material)))
        precondition(!TransferConfirmationBinding.matches(createdDigest: nil, observed: .material(material)))
        precondition(!TransferConfirmationBinding.matches(createdDigest: createdDigest, observed: .waiting))
        let changed = try AuthenticatorMaterial(uri: publicURI.replacingOccurrences(of: "GEZDGNBV", with: "JBSWY3DP"), service: .github)
        precondition(!TransferConfirmationBinding.matches(createdDigest: createdDigest, observed: .material(changed)))
        precondition(TransferConfirmationBinding.matches(createdDigest: createdDigest, observed: .confirmation(materialDigest: createdDigest)))
        precondition(!TransferConfirmationBinding.matches(createdDigest: createdDigest, observed: .confirmation(materialDigest: TransferConfirmationBinding.digest(changed))))
        precondition(!TransferConfirmationBinding.matches(createdDigest: createdDigest, observed: .confirmation(materialDigest: "invalid")))
        for uri in [publicURI + "&secret=OTHER", publicURI + "#unexpected", publicURI.replacingOccurrences(of: "digits=6", with: "digits=8"), publicURI.replacingOccurrences(of: "issuer=GitHub", with: "issuer=Unrelated")] {
            precondition((try? AuthenticatorMaterial(uri: uri, service: .github)) == nil)
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = TransferReceiptStore(root: root), assignment = UUID(), operation = UUID(), identity = "fixture@example.invalid"
        var receipt = TransferReceipt(assignment: assignment, service: .github, identityDigest: TransferReceiptStore.digest(identity),
            operation: operation, name: TransferReceiptStore.name(service: .github, operation: operation), stage: "importPending")
        try store.save(receipt, identity: identity, new: true)
        do { try store.save(receipt, identity: identity, new: true); preconditionFailure("Duplicate import permit") } catch CheckpointFailure.conflict {}
        let data = try String(contentsOf: store.file(assignment: assignment, service: .github, identity: identity), encoding: .utf8)
        precondition(!data.contains(identity) && !data.contains("GEZDG") && !data.contains("otpauth"))
        receipt.stage = "imported"; try store.save(receipt, identity: identity)
        let restored = try store.load(assignment: assignment, service: .github, identity: identity)
        let unrelated = try store.load(assignment: UUID(), service: .github, identity: identity)
        precondition(restored?.stage == "imported")
        precondition(unrelated == nil)
        try store.archiveUnconfirmed(assignment: assignment, service: .github, identity: identity)
        let afterArchive = try store.load(assignment: assignment, service: .github, identity: identity)
        precondition(afterArchive == nil)
        let archived = root.appendingPathComponent("Superseded").appendingPathComponent(operation.uuidString.lowercased() + ".json")
        let retained = try JSONDecoder().decode(TransferReceipt.self, from: Data(contentsOf: archived))
        precondition(retained.stage == "imported" && retained.operation == operation)
        do { try store.archiveUnconfirmed(assignment: assignment, service: .github, identity: identity); preconditionFailure("Repeated archive") }
        catch CheckpointFailure.invalid {}
        let verifiedOperation = UUID()
        let verifiedReceipt = TransferReceipt(assignment: assignment, service: .github,
            identityDigest: TransferReceiptStore.digest(identity), operation: verifiedOperation,
            name: TransferReceiptStore.name(service: .github, operation: verifiedOperation), stage: "verified")
        try store.save(verifiedReceipt, identity: identity, new: true)
        do { try store.archiveUnconfirmed(assignment: assignment, service: .github, identity: identity); preconditionFailure("Verified receipt treated as unconfirmed") }
        catch CheckpointFailure.invalid {}
        let repeatSource = try store.archiveVerifiedForRepeat(assignment: assignment, service: .github, identity: identity)
        precondition(repeatSource.operation == verifiedReceipt.operation && repeatSource.stage == "verified")
        let now = Date()
        precondition(!TransferAcceptanceGate.canVerify(observedAt: nil, expiresAt: now.addingTimeInterval(15), acceptedAt: now))
        precondition(!TransferAcceptanceGate.canVerify(observedAt: now, expiresAt: now.addingTimeInterval(-1), acceptedAt: now))
        precondition(TransferAcceptanceGate.canVerify(observedAt: now, expiresAt: now.addingTimeInterval(15), acceptedAt: now.addingTimeInterval(2)))
        try verifyExistingImport()
        try automaticFill(material)
        try automaticFill(material, locksAfterEntry: true)
        try automaticFill(material, usesGroup: true, groupInitiallyAvailable: false)
        try automaticSave(material, confirms: true)
        try automaticSave(material, confirms: false)
        let google = try AuthenticatorMaterial(uri: publicURI.replacingOccurrences(of: "GitHub", with: "Google"), service: .google)
        try automaticSave(google, confirms: true, service: .google, requiresNext: true)
        let aws = try AuthenticatorMaterial(uri: publicURI.replacingOccurrences(of: "GitHub", with: "AWS"), service: .aws)
        try automaticSave(aws, confirms: true, service: .aws, requiresPair: true)
        print("PASS: setup URI binding, redaction, durable single import permit and secret-free receipt")
    }

    static func automaticSave(_ material: AuthenticatorMaterial, confirms: Bool, service: SourceService = .github, requiresNext: Bool = false, requiresPair: Bool = false) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let assignment = UUID()
        let login = ProvisionedAuthN8Login(version: 1, run_id: assignment, tester_id: UUID(),
            expires_at: Date().addingTimeInterval(600).timeIntervalSince1970, expected_team: "Fixture team", otp_available: false,
            authn8: AuthN8AssignedCredentials(email: "fixture@example.invalid", password: "public-password"))
        let enrollment = StoredEnrollment(invitation: OnboardingInvitation(runID: assignment, token: String(repeating: "a", count: 43)), login: login)
        let source = AutoFillSource(material: material), destination = ImportedCodeDriver()
        source.lockOnFill = true; source.saveSucceeds = confirms; destination.allowsImport = true
        source.requiresNext = requiresNext
        source.requiresPair = requiresPair
        let store = TransferReceiptStore(root: root)
        source.beforeSave = {
            let pending = try! store.load(assignment: assignment, service: service, identity: "fixture")
            precondition(pending?.stage == "savePending", "Save was sent before journaling the attempt")
        }
        let target = service == .aws ? AWSAccountSelection(kind: .iamUser, accountID: "123456789012", username: "fixture") : nil
        let run = try SourceBrowserRun(service: service, profileDirectory: "Default", awsAccount: target)
        let destinationRun = try AuthN8BrowserRun(profileDirectory: "Default")
        let credentials = SourceCredentials(username: "fixture", password: "public-password", identity: "fixture")
        let pairReader: AuthenticatorTransferController.ReadPair? = requiresPair ? { _, waiting, reply in
            waiting(); reply(.success(ConsecutiveAuthenticatorCodes(first: "123456", second: "654321", expiresAt: Date().addingTimeInterval(20))))
            return nil
        } : nil
        let controller = AuthenticatorTransferController(sourceRun: run, destinationRun: destinationRun,
            source: source, destination: destination, credentials: credentials, enrollment: enrollment,
            recordAPI: RecordAPI(), automaticallySave: true, store: store, readPair: pairReader) { _, _, _ in
                preconditionFailure("Unexpected phone challenge")
            }
        defer { controller.cancel() }
        controller.start()
        let deadline = Date().addingTimeInterval(5)
        while controller.state != .verifyingSavedMFA && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
        precondition(controller.state == .verifyingSavedMFA && source.saves == 1)
        precondition(!requiresNext || source.nexts == 1, "The app must advance from its captured QR before entering a code")
        precondition(!requiresPair || source.filledCodes == ["123456", "654321"], "AWS must receive two separately observed codes before Save")
        let pending = try store.load(assignment: assignment, service: service, identity: "fixture")
        precondition(pending?.stage == (confirms ? "saved" : "savePending"))
        precondition(pending?.stage != "verified", "Clicking Save alone cannot verify the transferred factor")
        controller.cancel()
        let resumed = AuthenticatorTransferController(sourceRun: run, destinationRun: destinationRun,
            source: source, destination: destination, credentials: credentials, enrollment: enrollment,
            recordAPI: RecordAPI(), automaticallySave: true, store: store) { _, _, _ in
                preconditionFailure("Unexpected phone challenge")
            }
        defer { resumed.cancel() }
        resumed.start()
        let restored = Date().addingTimeInterval(2)
        while resumed.state != .verifyingSavedMFA && Date() < restored { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
        precondition(resumed.state == .verifyingSavedMFA && source.saves == 1,
                     "A saved or uncertain attempt must be verified without repeating Save")
    }
    static func automaticFill(_ material: AuthenticatorMaterial, locksAfterEntry: Bool = false,
                              usesGroup: Bool = false, groupInitiallyAvailable: Bool = true) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let assignment = UUID()
        var login = ProvisionedAuthN8Login(version: 1, run_id: assignment, tester_id: UUID(),
            expires_at: Date().addingTimeInterval(600).timeIntervalSince1970, expected_team: "Fixture team", otp_available: false,
            authn8: AuthN8AssignedCredentials(email: "fixture@example.invalid", password: "public-password"))
        if usesGroup { login.record_group = AuthN8RecordGroup(id: UUID(), name: "Private tester group") }
        let enrollment = StoredEnrollment(invitation: OnboardingInvitation(runID: assignment, token: String(repeating: "a", count: 43)), login: login)
        let source = AutoFillSource(material: material), destination = ImportedCodeDriver()
        destination.allowsImport = true
        destination.groupAvailable = groupInitiallyAvailable
        let store = TransferReceiptStore(root: root)
        let api = RecordAPI()
        let controller = AuthenticatorTransferController(sourceRun: try SourceBrowserRun(service: .github, profileDirectory: "Default"),
            destinationRun: try AuthN8BrowserRun(profileDirectory: "Default"), source: source, destination: destination,
            credentials: SourceCredentials(username: "fixture", password: "public-password", identity: "fixture"),
            enrollment: enrollment, recordAPI: api, store: store) { _, _, _ in
                preconditionFailure("No phone challenge was requested")
            }
        defer { controller.cancel() }
        controller.start()
        if usesGroup && !groupInitiallyAvailable {
            let unavailable = Date().addingTimeInterval(4)
            while controller.state != .recordGroupUnavailable && Date() < unavailable { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
            precondition(controller.state == .recordGroupUnavailable && api.calls == 0 && source.fills == 0)
            precondition(destination.imports == 2 && destination.groupAssignments == 1)
            destination.groupAvailable = true
            controller.refreshCode()
        }
        let deadline = Date().addingTimeInterval(4)
        while controller.state != .readyToConfirm && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
        precondition(controller.state == .readyToConfirm && source.fills == 1 && source.filledCode == "654321")
        let pending = try store.load(assignment: assignment, service: .github, identity: "fixture")
        precondition(pending?.stage == "imported")
        precondition(pending?.materialDigest == TransferConfirmationBinding.digest(material))
        if usesGroup {
            precondition(pending?.recordGroupID == enrollment.recordGroup?.id)
            precondition(destination.imports == 2 && destination.groupAssignments == (groupInitiallyAvailable ? 1 : 2))
        }
        if locksAfterEntry {
            source.locked = true
            controller.refreshCode()
            let waiting = Date().addingTimeInterval(2)
            while controller.state != .awaitingFinalSave && Date() < waiting { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
            precondition(controller.state == .awaitingFinalSave && controller.code == nil)
            precondition(source.fills == 1 && api.calls == 3, "Refresh overwrote the verified field or fetched another code")
            let unconfirmed = try store.load(assignment: assignment, service: .github, identity: "fixture")
            precondition(unconfirmed?.stage == "imported", "A locked field was treated as migration success")
        }
        source.accepted = true
        controller.checkServiceResult()
        let confirmed = Date().addingTimeInterval(2)
        while controller.state != .verified && Date() < confirmed { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
        precondition(controller.state == .verified)
    }

    static func verifyExistingImport() throws {
        let assignment = UUID(), operation = UUID()
        let login = ProvisionedAuthN8Login(version: 1, run_id: assignment, tester_id: UUID(),
            expires_at: Date().addingTimeInterval(600).timeIntervalSince1970, expected_team: "Fixture team", otp_available: false,
            authn8: AuthN8AssignedCredentials(email: "fixture@example.invalid", password: "public-password"))
        let enrollment = StoredEnrollment(invitation: OnboardingInvitation(runID: assignment, token: String(repeating: "a", count: 43)), login: login)
        let receipt = TransferReceipt(assignment: assignment, service: .github, identityDigest: TransferReceiptStore.digest("fixture"),
            operation: operation, name: TransferReceiptStore.name(service: .github, operation: operation), stage: "imported")
        let run = try AuthN8BrowserRun(profileDirectory: "Default")
        var response: [String: Any] = ["version": 1, "run_id": assignment.uuidString, "tester_id": login.tester_id.uuidString,
            "expires_at": enrollment.expiresAt, "expected_team": enrollment.expectedTeam, "record_id": UUID().uuidString,
            "name": receipt.name, "code": "123456", "observed_at": Date().timeIntervalSince1970]
        let apiCode = try AuthN8ProvisioningClient.decodeRecordCode(JSONSerialization.data(withJSONObject: response),
            name: receipt.name, enrollment: enrollment, now: Date())
        precondition(apiCode.value == "123456" && !apiCode.description.contains("123456"))
        response["expected_team"] = "Other team"
        precondition((try? AuthN8ProvisioningClient.decodeRecordCode(JSONSerialization.data(withJSONObject: response),
            name: receipt.name, enrollment: enrollment, now: Date())) == nil)
        for matches in [true, false] {
            let driver = ImportedCodeDriver(); driver.identityMatches = matches
            let request = ImportedAuthenticatorCodeRequest(driver: driver)
            var result: Result<SourcePhoneCode, PhoneBridgeFailure>?
            request.start(run: run, receipt: receipt, enrollment: enrollment) { result = $0 }
            let deadline = Date().addingTimeInterval(3)
            while result == nil && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
            precondition(result != nil && driver.imports == 0)
            if matches {
                guard case .success(let code) = result else { preconditionFailure("No fresh AuthN8 code") }
                precondition(code.value == "654321" && driver.identityReads == 2 && driver.recordOpens == 1)
            } else {
                guard case .failure = result else { preconditionFailure("Used another member's record") }
                precondition(driver.recordOpens == 0)
            }
        }
        let driver = ImportedCodeDriver(), api = RecordAPI()
        let request = ImportedAuthenticatorCodeRequest(driver: driver)
        var result: Result<SourcePhoneCode, PhoneBridgeFailure>?
        request.start(run: run, receipt: receipt, enrollment: enrollment, api: api) { result = $0 }
        let deadline = Date().addingTimeInterval(3)
        while result == nil && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
        guard case .success(let code) = result else { preconditionFailure("API code did not arrive") }
        precondition(code.value == "654321" && api.calls == 3 && driver.recordOpens == 0 && driver.identityReads == 2)
        for changedRecord in [false, true] {
            let fallbackDriver = ImportedCodeDriver(), unavailableAPI = RecordAPI()
            unavailableAPI.denied = !changedRecord; unavailableAPI.changesRecord = changedRecord
            let fallback = ImportedAuthenticatorCodeRequest(driver: fallbackDriver)
            var fallbackResult: Result<SourcePhoneCode, PhoneBridgeFailure>?
            fallback.start(run: run, receipt: receipt, enrollment: enrollment, api: unavailableAPI) { fallbackResult = $0 }
            let deadline = Date().addingTimeInterval(4)
            while fallbackResult == nil && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
            guard case .success(let code) = fallbackResult else { preconditionFailure("Verified web fallback failed") }
            precondition(code.value == "654321" && fallbackDriver.recordOpens == 1 && fallbackDriver.imports == 0)
            precondition(unavailableAPI.calls == (changedRecord ? 2 : 1))
        }
    }
}
