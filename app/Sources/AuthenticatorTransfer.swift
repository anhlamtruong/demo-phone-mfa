import Foundation
import AppKit
import CryptoKit
import Darwin

// Enrollment material exists only in memory between the two verified windows.
struct AuthenticatorMaterial: CustomStringConvertible, CustomDebugStringConvertible {
    let uri: String
    let account: String
    var description: String { "AuthenticatorMaterial(redacted)" }
    var debugDescription: String { description }
    init(uri: String, service: SourceService) throws {
        guard uri.utf8.count <= 4096, let url = URLComponents(string: uri),
              url.scheme?.lowercased() == "otpauth", url.host?.lowercased() == "totp",
              url.user == nil, url.password == nil, url.port == nil, url.fragment == nil else { throw CheckpointFailure.invalid }
        let items = url.queryItems ?? []
        guard Set(items.map(\.name)).count == items.count,
              Set(items.map(\.name)).isSubset(of: ["secret", "issuer", "digits", "period", "algorithm"]),
              let secret = items.first(where: { $0.name == "secret" })?.value,
              secret.range(of: #"^[A-Za-z2-7]{16,128}={0,6}$"#, options: .regularExpression) != nil,
              (items.first(where: { $0.name == "digits" })?.value ?? "6") == "6",
              (items.first(where: { $0.name == "period" })?.value ?? "30") == "30",
              (items.first(where: { $0.name == "algorithm" })?.value ?? "SHA1").uppercased() == "SHA1" else { throw CheckpointFailure.invalid }
        let label = url.path.removingPercentEncoding?.trimmingCharacters(in: CharacterSet(charactersIn: "/")) ?? ""
        let issuer = items.first(where: { $0.name == "issuer" })?.value ?? label.split(separator: ":").first.map(String.init) ?? ""
        let accepted: Set<String> = service == .github ? ["github"] : service == .facebook ? ["facebook", "meta"] : service == .slack ? ["slack"] : service == .aws ? ["aws", "amazon web services", "amazonwebservices"] : ["google"]
        guard accepted.contains(issuer.lowercased()), !label.isEmpty else { throw CheckpointFailure.invalid }
        self.uri = uri; self.account = label.split(separator: ":", maxSplits: 1).last.map(String.init) ?? label
    }
}

enum SourceSetupObservation {
    case waiting, material(AuthenticatorMaterial), confirmation(materialDigest: String), signIn(SourceSignInPage), accepted, needsTester
}
protocol SourceEnrollmentDriving: SourceSignInDriving {
    func openAuthenticator(run: SourceBrowserRun, allowed: () -> Bool) -> Bool
    func observeSetup(run: SourceBrowserRun) -> SourceSetupObservation
    func nextSetupStep(run: SourceBrowserRun, allowed: () -> Bool) -> Bool
    func prepareConfirmation(run: SourceBrowserRun, materialDigest: String, allowed: () -> Bool) -> Bool
    func confirmationCodeCount(run: SourceBrowserRun) -> Int
    func fillConfirmationCodes(_ codes: [String], run: SourceBrowserRun, allowed: () -> Bool) -> Bool
    func confirmationContains(codes: [String], run: SourceBrowserRun) -> Bool
    func confirmationContains(code: String, run: SourceBrowserRun) -> Bool
    func confirmationLockedForSave(run: SourceBrowserRun) -> Bool
    func saveConfirmation(run: SourceBrowserRun, allowed: () -> Bool) -> Bool
    func fillConfirmationCode(_ code: String, run: SourceBrowserRun, allowed: () -> Bool) -> Bool
}
extension SourceEnrollmentDriving {
    func prepareConfirmation(run: SourceBrowserRun, materialDigest: String, allowed: () -> Bool) -> Bool { allowed() }
    func confirmationCodeCount(run: SourceBrowserRun) -> Int { 1 }
    func fillConfirmationCodes(_ codes: [String], run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        codes.count == 1 && fillConfirmationCode(codes[0], run: run, allowed: allowed)
    }
    func confirmationContains(codes: [String], run: SourceBrowserRun) -> Bool {
        codes.count == 1 && confirmationContains(code: codes[0], run: run)
    }
    func fillConfirmationCode(_ code: String, run: SourceBrowserRun, allowed: () -> Bool) -> Bool { false }
    func confirmationLockedForSave(run: SourceBrowserRun) -> Bool { false }
    func saveConfirmation(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { false }
}
enum DestinationTransferObservation { case waiting, form, created, unavailable }
protocol AuthN8ImportDriving: AuthN8SignInDriving {
    func openImport(run: AuthN8BrowserRun, expectedTeam: String, allowed: () -> Bool) -> Bool
    func observeImport(run: AuthN8BrowserRun, name: String, expectedTeam: String) -> DestinationTransferObservation
    func submitImport(run: AuthN8BrowserRun, name: String, material: AuthenticatorMaterial, expectedTeam: String, allowed: () -> Bool) -> Bool
    func openImportedRecord(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> Bool
    func readImportedCode(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> String?
    func assignRecordGroup(run: AuthN8BrowserRun, name: String, group: AuthN8RecordGroup, expectedTeam: String, allowed: () -> Bool) -> Bool
}
extension AuthN8ImportDriving {
    func assignRecordGroup(run: AuthN8BrowserRun, name: String, group: AuthN8RecordGroup, expectedTeam: String, allowed: () -> Bool) -> Bool { false }
}

enum TransferState: Equatable {
    case idle, preparing, readingPhone, capturing, importing, waitingForCode, fillingConfirmation, awaitingConfirmation, awaitingOriginalWindow, awaitingFinalSave, readyToConfirm, verified, cancelled
    case paused, codeExpired, assigningRecordGroup, recordGroupUnavailable, savingConfirmation, verifyingSavedMFA, needsTester, needsReconciliation, sourceNotVisible, failed, waitingForEmail, waitingForSecondCode
    var message: String {
        switch self {
        case .idle: return "Ready to prepare the AuthN8 transfer."
        case .preparing: return "Opening authenticator setup at the service…"
        case .readingPhone: return "Reading the service's requested code with phone harness…"
        case .capturing: return "Waiting for the service's authenticator QR code. If needed, open its authenticator setup; the app will continue automatically."
        case .importing: return "Saving this authenticator in the verified AuthN8 account…"
        case .assigningRecordGroup: return "Adding the saved authenticator to this tester's assigned API group…"
        case .recordGroupUnavailable: return "The authenticator is saved, but its assigned API group could not be verified. Retry this step without creating another record."
        case .waitingForCode: return "Waiting for a fresh code generated by AuthN8…"
        case .waitingForSecondCode: return "Waiting for the next AuthN8 code required by AWS…"
        case .fillingConfirmation: return "Entering the AuthN8 code in the service's verification field…"
        case .awaitingConfirmation: return "The app could not fill the verification field. Retry Fill, or copy the code into the service."
        case .awaitingOriginalWindow: return "Paste the copied AuthN8 code in the original service setup window and confirm there. Then choose Verify imported MFA above to check it with a fresh sign-in."
        case .awaitingFinalSave: return "The service has locked the verification field and enabled Save. Confirm the pending change there, then choose Verify imported MFA. No code needs to be entered again."
        case .savingConfirmation: return "Saving the verified authenticator at the service…"
        case .verifyingSavedMFA: return "Checking the saved authenticator with a fresh private sign-in…"
        case .readyToConfirm: return "Code detected: the service field contains the fresh AuthN8 code. Confirm in the service now; the app will check the result."
        case .verified: return "The service accepted the AuthN8 authenticator."
        case .paused: return "Transfer paused. Resume continues from the saved import, if one was created."
        case .codeExpired: return "The AuthN8 code expired before it was entered. Choose Refresh code to get a new one."
        case .cancelled: return "Transfer cancelled. Any completed AuthN8 import is retained."
        case .needsTester: return "Open authenticator setup in the service window. The app will watch for its QR code."
        case .waitingForEmail: return "Meta sent an email verification code. Complete that check in the browser; the app will continue automatically."
        case .needsReconciliation: return "An earlier import may already exist. Check it in AuthN8 before creating another."
        case .failed: return "The last step could not be verified. Review the current browser window before continuing."
        case .sourceNotVisible: return "The existing service window could not be controlled. Preparing an app-managed sign-in."
        }
    }
}

enum TransferAcceptanceGate {
    static func canVerify(observedAt: Date?, expiresAt: Date?, acceptedAt: Date) -> Bool {
        guard let observedAt = observedAt, let expiresAt = expiresAt else { return false }
        return observedAt < expiresAt && (0...120).contains(acceptedAt.timeIntervalSince(observedAt))
    }
}

enum TransferConfirmationBinding {
    static func digest(_ material: AuthenticatorMaterial) -> String {
        SHA256.hash(data: Data(material.uri.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    static func matches(createdDigest: String?, observed: SourceSetupObservation) -> Bool {
        guard let createdDigest = createdDigest else { return false }
        switch observed {
        case .material(let current): return digest(current) == createdDigest
        case .confirmation(let current):
            return current.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil && current == createdDigest
        default: return false
        }
    }
}

// Read an existing import for a fresh sign-in check. No enrollment or source
// security settings are changed by this request.
final class ImportedAuthenticatorCodeRequest: PhoneOperationRequest {
    private let lock = NSLock()
    private var cancelled = false
    private var finished = false
    private var networkRequest: ProvisioningRequest?
    private let driver: AuthN8ImportDriving
    private let worker = DispatchQueue(label: "com.demo.mfa.imported-code")
    private var allowed: Bool { lock.lock(); defer { lock.unlock() }; return !cancelled }
    init(driver: AuthN8ImportDriving) { self.driver = driver }
    func cancel() {
        lock.lock(); cancelled = true; let suspend = !finished; let network = networkRequest; networkRequest = nil; lock.unlock()
        network?.cancel()
        if suspend { driver.suspendActions() }
    }
    func start(run: AuthN8BrowserRun, receipt: TransferReceipt, enrollment: StoredEnrollment,
               api: AuthN8RecordCodeReading? = nil,
               completion: @escaping (Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void) {
        worker.async { [self] in
            func finish(_ result: Result<SourcePhoneCode, PhoneBridgeFailure>) {
                lock.lock(); let deliver = !cancelled && !finished; finished = true; lock.unlock()
                if deliver { DispatchQueue.main.async { if self.allowed { completion(result) } } }
            }
            func active() -> Bool { allowed && Date().timeIntervalSince1970 < enrollment.expiresAt }
            guard active(), receipt.assignment == enrollment.invitation.runID, ["imported", "savePending", "saved", "verified"].contains(receipt.stage) else {
                finish(.failure(.invalidResponse)); return
            }
            driver.resumeActions()
            guard driver.openIdentityProfile(run: run, expectedTeam: enrollment.expectedTeam,
                      expectedEmail: enrollment.email, allowed: active), active() else {
                finish(.failure(.operationFailed)); return
            }
            if let api = api {
                let deadline = Date().addingTimeInterval(45)
                var original: String?, candidate: String?, recordID: UUID?
                while active() && Date() < deadline {
                    let signal = DispatchSemaphore(value: 0)
                    var answer: Result<AuthN8RecordCode, ProvisioningClientError>?
                    let request = api.recordCode(name: receipt.name, enrollment: enrollment) { result in
                        answer = result; signal.signal()
                    }
                    lock.lock(); networkRequest = request; lock.unlock()
                    let wait = Date().addingTimeInterval(12)
                    var received = false
                    while active() && Date() < wait {
                        if signal.wait(timeout: .now() + 0.1) == .success { received = true; break }
                    }
                    lock.lock(); networkRequest = nil; lock.unlock()
                    guard received, active(), case .success(let code) = answer, code.name == receipt.name else {
                        request?.cancel(); break
                    }
                    if let recordID = recordID, code.recordID != recordID { break }
                    recordID = code.recordID
                    if original == nil { original = code.value }
                    else if code.value != original {
                        if candidate == code.value {
                            guard driver.openIdentityProfile(run: run, expectedTeam: enrollment.expectedTeam,
                                expectedEmail: enrollment.email, allowed: active), active() else { finish(.failure(.operationFailed)); return }
                            finish(.success(SourcePhoneCode(value: code.value, expiresAt: Date().addingTimeInterval(15)))); return
                        }
                        candidate = code.value
                    } else { candidate = nil }
                    Thread.sleep(forTimeInterval: 0.5)
                }
            }
            guard active(), driver.openImportedRecord(run: run, name: receipt.name,
                expectedTeam: enrollment.expectedTeam, allowed: active) else { finish(.failure(.operationFailed)); return }
            let deadline = Date().addingTimeInterval(70)
            var original: String?, candidate: String?
            while active() && Date() < deadline {
                if let value = driver.readImportedCode(run: run, name: receipt.name, expectedTeam: enrollment.expectedTeam, allowed: active),
                   value.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil {
                    if original == nil { original = value }
                    else if value != original {
                        if candidate == value {
                            guard driver.openIdentityProfile(run: run, expectedTeam: enrollment.expectedTeam,
                                expectedEmail: enrollment.email, allowed: active), active() else {
                                finish(.failure(.operationFailed)); return
                            }
                            finish(.success(SourcePhoneCode(value: value, expiresAt: Date().addingTimeInterval(15)))); return
                        }
                        candidate = value
                    } else { candidate = nil }
                }
                Thread.sleep(forTimeInterval: 0.5)
            }
            finish(.failure(.timedOut))
        }
    }
}

struct TransferReceipt: Codable {
    let assignment: UUID
    let service: SourceService
    let identityDigest: String
    let operation: UUID
    let name: String
    var stage: String
    var materialDigest: String? = nil
    var recordGroupID: UUID? = nil
    var workspaceHost: String? = nil
}
final class TransferReceiptStore {
    private let root: URL
    init(root: URL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        .appendingPathComponent("MFAOnboarding/Transfers")) { self.root = root }
    func file(assignment: UUID, service: SourceService, identity: String) -> URL {
        root.appendingPathComponent(assignment.uuidString.lowercased() + "-" + service.rawValue + "-" + Self.digest(identity).prefix(16) + ".json")
    }
    static func digest(_ value: String) -> String { SHA256.hash(data: Data(value.lowercased().utf8)).map { String(format: "%02x", $0) }.joined() }
    func load(assignment: UUID, service: SourceService, identity: String) throws -> TransferReceipt? {
        let path = file(assignment: assignment, service: service, identity: identity)
        guard FileManager.default.fileExists(atPath: path.path) else { return nil }
        let metadata = try path.resourceValues(forKeys: [.isSymbolicLinkKey, .fileSizeKey])
        guard metadata.isSymbolicLink != true, (metadata.fileSize ?? .max) <= 8192 else { throw CheckpointFailure.invalid }
        let receipt = try JSONDecoder().decode(TransferReceipt.self, from: Data(contentsOf: path))
        guard receipt.assignment == assignment, receipt.service == service, receipt.identityDigest == Self.digest(identity),
              ["importPending", "imported", "savePending", "saved", "verified"].contains(receipt.stage),
              receipt.materialDigest == nil || receipt.materialDigest?.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil,
              receipt.name == Self.name(service: service, operation: receipt.operation) else { throw CheckpointFailure.invalid }
        return receipt
    }
    static func name(service: SourceService, operation: UUID) -> String {
        service.name + " · MFA transfer " + operation.uuidString.lowercased().prefix(8)
    }
    func save(_ receipt: TransferReceipt, identity: String, new: Bool = false) throws {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard try root.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true else { throw CheckpointFailure.invalid }
        let path = file(assignment: receipt.assignment, service: receipt.service, identity: identity)
        let data = try JSONEncoder().encode(receipt)
        if new {
            let descriptor = open(path.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
            guard descriptor >= 0 else { throw CheckpointFailure.conflict }
            defer { close(descriptor) }
            let written = data.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
            guard written == data.count, fsync(descriptor) == 0 else { throw CheckpointFailure.conflict }
        } else {
            guard let existing = try load(assignment: receipt.assignment, service: receipt.service, identity: identity),
                  existing.operation == receipt.operation else { throw CheckpointFailure.conflict }
            try data.write(to: path, options: .atomic)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        let handle = try FileHandle(forWritingTo: path); try handle.synchronize(); try handle.close()
    }
    func archiveUnconfirmed(assignment: UUID, service: SourceService, identity: String) throws {
        _ = try archive(assignment: assignment, service: service, identity: identity, requiredStage: "imported")
    }
    func archiveVerifiedForRepeat(assignment: UUID, service: SourceService, identity: String, expectedOperation: UUID? = nil) throws -> TransferReceipt {
        try archive(assignment: assignment, service: service, identity: identity, requiredStage: "verified", expectedOperation: expectedOperation)
    }
    private func archive(assignment: UUID, service: SourceService, identity: String, requiredStage: String, expectedOperation: UUID? = nil) throws -> TransferReceipt {
        guard try root.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true else { throw CheckpointFailure.invalid }
        guard let receipt = try load(assignment: assignment, service: service, identity: identity),
              receipt.stage == requiredStage, expectedOperation == nil || receipt.operation == expectedOperation else { throw CheckpointFailure.invalid }
        let archive = root.appendingPathComponent("Superseded")
        try FileManager.default.createDirectory(at: archive, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard try archive.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true else { throw CheckpointFailure.invalid }
        let destination = archive.appendingPathComponent(receipt.operation.uuidString.lowercased() + ".json")
        try FileManager.default.moveItem(at: file(assignment: assignment, service: service, identity: identity), to: destination)
        return receipt
    }
}

final class AuthenticatorTransferController {
    typealias ReadPair = (TransferReceipt, @escaping () -> Void,
                          @escaping (Result<ConsecutiveAuthenticatorCodes, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest?
    let sourceRun: SourceBrowserRun
    let destinationRun: AuthN8BrowserRun
    private let source: SourceEnrollmentDriving
    private let destination: AuthN8ImportDriving
    private let credentials: SourceCredentials
    private let enrollment: StoredEnrollment
    private let store: TransferReceiptStore
    private let gate = AuthN8SignInGate()
    private let lifecycleLock = NSLock()
    private var paused = false
    private var resumeTicket: UUID?
    private let worker = DispatchQueue(label: "com.demo.mfa.transfer")
    private let readPhone: SourceSignInController.ReadPhone
    private let recordAPI: AuthN8RecordCodeReading?
    private let automaticallySave: Bool
    private var codeRequest: ImportedAuthenticatorCodeRequest?
    private var pairRequest: PhoneOperationRequest?
    private let readPair: ReadPair?
    private var codePair: ConsecutiveAuthenticatorCodes?
    private var receipt: TransferReceipt?
    private var createdMaterialDigest: String?
    private var confirmationIsBound = false
    private var codeGeneration = UUID()
    private var saveGeneration = UUID()
    private var saveAttempted = false
    private var codeObservedAt: Date?
    private var codeExpiresAt: Date?
    private(set) var code: SourcePhoneCode?
    private(set) var state: TransferState = .idle
    var onUpdate: ((TransferState) -> Void)?
    init(sourceRun: SourceBrowserRun, destinationRun: AuthN8BrowserRun, source: SourceEnrollmentDriving,
         destination: AuthN8ImportDriving, credentials: SourceCredentials, enrollment: StoredEnrollment,
         recordAPI: AuthN8RecordCodeReading? = nil,
         automaticallySave: Bool = false,
         store: TransferReceiptStore = TransferReceiptStore(),
         readPair: ReadPair? = nil,
         readPhone: @escaping SourceSignInController.ReadPhone) {
        self.sourceRun = sourceRun; self.destinationRun = destinationRun; self.source = source; self.destination = destination
        self.credentials = credentials; self.enrollment = enrollment; self.readPhone = readPhone
        self.recordAPI = recordAPI
        self.automaticallySave = automaticallySave
        self.store = store
        self.readPair = readPair
    }
    private var allowed: Bool { gate.allowed && Date().timeIntervalSince1970 < enrollment.expiresAt }
    private func update(_ state: TransferState) {
        guard gate.allowed || state == .paused || state == .cancelled else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self = self, self.gate.allowed || state == .paused || state == .cancelled else { return }
            self.state = state
            FlowLog.shared.record(.transferState, service: self.sourceRun.service, run: self.sourceRun.id,
                                  reason: String(describing: state))
            self.onUpdate?(state)
        }
    }
    func pause() {
        guard state != .verified && state != .cancelled else { return }
        lifecycleLock.lock(); paused = true; resumeTicket = nil; gate.set(false); lifecycleLock.unlock()
        codeRequest?.cancel(); codeRequest = nil
        pairRequest?.cancel(); pairRequest = nil; codePair = nil
        codeGeneration = UUID()
        saveGeneration = UUID()
        source.suspendActions(); destination.suspendActions(); code = nil; update(.paused)
    }
    func resume() {
        lifecycleLock.lock()
        guard paused else { lifecycleLock.unlock(); return }
        paused = false
        let ticket = UUID(); resumeTicket = ticket
        lifecycleLock.unlock()
        // Let the stopped worker return before reopening its gate. Otherwise
        // a fast Pause/Resume could reactivate the old run and start a second.
        worker.async { [weak self] in
            guard let self = self else { return }
            self.lifecycleLock.lock()
            let current = self.resumeTicket == ticket
            if current { self.resumeTicket = nil; self.gate.set(true) }
            self.lifecycleLock.unlock()
            guard current, self.allowed else { return }
            self.source.resumeActions(); self.run()
        }
    }
    func cancel() {
        lifecycleLock.lock(); paused = false; resumeTicket = nil; gate.set(false); lifecycleLock.unlock()
        codeRequest?.cancel(); codeRequest = nil
        pairRequest?.cancel(); pairRequest = nil; codePair = nil
        codeGeneration = UUID()
        saveGeneration = UUID()
        source.suspendActions(); destination.suspendActions(); code = nil; update(.cancelled)
    }
    func start() { worker.async { [weak self] in self?.run() } }
    private func run() {
        do {
            guard allowed else { return }
            destination.resumeActions()
            if var saved = try store.load(assignment: enrollment.invitation.runID, service: sourceRun.service, identity: credentials.receiptIdentity) {
                receipt = saved
                createdMaterialDigest = saved.materialDigest
                if saved.stage == "verified" { update(.verified); return }
                if saved.stage == "savePending" || saved.stage == "saved" {
                    update(.verifyingSavedMFA); return
                }
                if saved.stage == "importPending" {
                    guard allowed, destination.openImportedRecord(run: destinationRun, name: saved.name,
                        expectedTeam: enrollment.expectedTeam, allowed: { self.allowed }),
                        destination.readImportedCode(run: destinationRun, name: saved.name,
                        expectedTeam: enrollment.expectedTeam, allowed: { self.allowed }) != nil else {
                        update(.needsReconciliation); return
                    }
                    saved.stage = "imported"; try store.save(saved, identity: credentials.receiptIdentity); receipt = saved
                }
                freshCode(); return
            }
            update(.preparing)
            guard source.focus(run: sourceRun, allowed: { self.allowed }) else { update(.sourceNotVisible); return }
            if !source.openAuthenticator(run: sourceRun, allowed: { self.allowed }) { update(.needsTester) }
            var material: AuthenticatorMaterial?
            var attempted = Set<String>()
            var deadline = Date().addingTimeInterval(180)
            var emailDeadline: Date?
            var aiAttempts = 0
            while allowed && Date() < deadline && material == nil {
                switch source.observeSetup(run: sourceRun) {
                case .material(let value): material = value
                case .signIn(.emailVerification):
                    if emailDeadline == nil { emailDeadline = Date().addingTimeInterval(600); deadline = emailDeadline! }
                    update(.waitingForEmail)
                case .signIn(.form(let kind, let context)):
                    let key = kind.rawValue + context.uuidString
                    guard !attempted.contains(key) else { Thread.sleep(forTimeInterval: 1); continue }
                    attempted.insert(key)
                    var values: [String]
                    if kind == .totp {
                        update(.readingPhone)
                        let signal = DispatchSemaphore(value: 0)
                        var result: Result<SourcePhoneCode, PhoneBridgeFailure>?
                        var request: PhoneOperationRequest?
                        DispatchQueue.main.async {
                            guard self.allowed else { signal.signal(); return }
                            request = self.readPhone(self.sourceRun.service, self.credentials.totpAccount ?? self.credentials.username) { value in result = value; signal.signal() }
                        }
                        let timeout = Date().addingTimeInterval(310)
                        while allowed && Date() < timeout && signal.wait(timeout: .now() + 0.25) == .timedOut {}
                        guard allowed, case .success(let code) = result, code.expiresAt > Date() else { request?.cancel(); update(.failed); return }
                        values = [code.value]
                    } else { values = kind == .primary ? [credentials.username, credentials.password] : [kind == .username ? credentials.username : credentials.password] }
                    guard allowed else { return }
                    // Phone Mirroring became frontmost while reading the code.
                    // Route a lost source window through the same managed-browser
                    // fallback as an initial focus failure.
                    guard source.focus(run: sourceRun, allowed: { self.allowed }) else { update(.sourceNotVisible); return }
                    guard source.submit(kind, values: values, run: sourceRun, context: context, allowed: { self.allowed }) else { update(.failed); return }
                    update(.capturing)
                case .signIn(.needsAttention), .needsTester: update(.needsTester)
                default:
                    if !source.nextSetupStep(run: sourceRun, allowed: { self.allowed }), aiAttempts < 3 {
                        aiAttempts += 1
                        _ = source.recoverUnknown(run: sourceRun, allowed: { self.allowed })
                    }
                    update(.capturing)
                }
                Thread.sleep(forTimeInterval: 1)
            }
            guard allowed, let material = material else { update(.needsTester); return }
            createdMaterialDigest = TransferConfirmationBinding.digest(material)
            update(.importing)
            guard destination.openImport(run: destinationRun, expectedTeam: enrollment.expectedTeam, allowed: { self.allowed }) else { update(.failed); return }
            let operation = UUID()
            var pending = TransferReceipt(assignment: enrollment.invitation.runID, service: sourceRun.service,
                identityDigest: TransferReceiptStore.digest(credentials.receiptIdentity), operation: operation,
                name: TransferReceiptStore.name(service: sourceRun.service, operation: operation), stage: "importPending")
            pending.materialDigest = createdMaterialDigest
            pending.workspaceHost = credentials.workspaceHost
            let formDeadline = Date().addingTimeInterval(30)
            var ready = false
            while allowed && Date() < formDeadline {
                if case .form = destination.observeImport(run: destinationRun, name: pending.name, expectedTeam: enrollment.expectedTeam) { ready = true; break }
                Thread.sleep(forTimeInterval: 0.5)
            }
            guard ready, allowed else { update(.failed); return }
            try store.save(pending, identity: credentials.receiptIdentity, new: true)
            receipt = pending
            guard destination.submitImport(run: destinationRun, name: pending.name, material: material,
                                           expectedTeam: enrollment.expectedTeam, allowed: { self.allowed }) else { update(.needsReconciliation); return }
            let createDeadline = Date().addingTimeInterval(40)
            var created = false
            while allowed && Date() < createDeadline {
                if case .created = destination.observeImport(run: destinationRun, name: pending.name, expectedTeam: enrollment.expectedTeam) { created = true; break }
                Thread.sleep(forTimeInterval: 0.75)
            }
            guard created, allowed else { update(.needsReconciliation); return }
            pending.stage = "imported"; try store.save(pending, identity: credentials.receiptIdentity); receipt = pending
            freshCode()
        } catch { update(.failed) }
    }
    private func freshCode() {
        guard let receipt = receipt, allowed else { return }
        codeRequest?.cancel(); codeRequest = nil
        pairRequest?.cancel(); pairRequest = nil; codePair = nil
        source.resumeActions(); destination.resumeActions()
        if let group = enrollment.recordGroup, receipt.recordGroupID != group.id {
            update(.assigningRecordGroup)
            guard destination.assignRecordGroup(run: destinationRun, name: receipt.name, group: group,
                expectedTeam: enrollment.expectedTeam, allowed: { self.allowed }), allowed else {
                update(.recordGroupUnavailable); return
            }
            var updated = receipt
            updated.recordGroupID = group.id
            do { try store.save(updated, identity: credentials.receiptIdentity); self.receipt = updated }
            catch { update(.failed); return }
        }
        guard source.focus(run: sourceRun, allowed: { self.allowed }), let digest = createdMaterialDigest,
              source.prepareConfirmation(run: sourceRun, materialDigest: digest, allowed: { self.allowed }) else {
            update(.awaitingOriginalWindow); return
        }
        let confirmationDeadline = Date().addingTimeInterval(10)
        repeat {
            confirmationIsBound = TransferConfirmationBinding.matches(
                createdDigest: digest, observed: source.observeSetup(run: sourceRun))
            if confirmationIsBound || !allowed { break }
            Thread.sleep(forTimeInterval: 0.25)
        } while Date() < confirmationDeadline
        guard allowed, confirmationIsBound else { update(.awaitingOriginalWindow); return }
        if observeLockedConfirmation() { return }
        if source.confirmationCodeCount(run: sourceRun) == 2 {
            fetchCodePair(receipt: receipt); return
        }
        codeGeneration = UUID(); codeObservedAt = nil; codeExpiresAt = nil
        let generation = codeGeneration
        DispatchQueue.main.async { self.code = nil }
        update(.waitingForCode)
        let request = ImportedAuthenticatorCodeRequest(driver: destination)
        codeRequest = request
        request.start(run: destinationRun, receipt: receipt, enrollment: enrollment, api: recordAPI) { [weak self] result in
            guard let self = self, self.allowed, self.codeGeneration == generation else { return }
            self.codeRequest = nil
            guard case .success(let code) = result else { self.update(.failed); return }
            self.codeExpiresAt = code.expiresAt; self.code = code
            self.worker.async { [self] in
                guard self.allowed, self.codeGeneration == generation else { return }
                let focused = self.source.focus(run: self.sourceRun, allowed: { self.allowed })
                self.confirmationIsBound = focused && TransferConfirmationBinding.matches(
                    createdDigest: self.createdMaterialDigest, observed: self.source.observeSetup(run: self.sourceRun))
                if self.confirmationIsBound {
                    self.update(.fillingConfirmation)
                    if !self.fillAvailableCode(code) && !self.observeLockedConfirmation() { self.update(.awaitingConfirmation) }
                    self.watchConfirmation(code: code, generation: generation)
                } else { self.update(.awaitingOriginalWindow) }
                if self.codeObservedAt == nil { self.showConfirmationControls(generation: generation) }
                self.worker.asyncAfter(deadline: .now() + max(0, code.expiresAt.timeIntervalSinceNow)) { [weak self] in
                    guard let self = self, self.allowed, self.codeGeneration == generation,
                          self.receipt?.stage == "imported", self.codeObservedAt == nil else { return }
                    if self.observeLockedConfirmation() { return }
                    DispatchQueue.main.async { self.code = nil }
                    self.update(.codeExpired)
                }
            }
        }
    }
    func refreshCode() { worker.async { [weak self] in self?.freshCode() } }
    private func fetchCodePair(receipt: TransferReceipt) {
        guard allowed, readPair != nil || recordAPI != nil else { update(.failed); return }
        codeGeneration = UUID()
        let generation = codeGeneration
        update(.waitingForCode)
        let waiting: () -> Void = { [weak self] in
            guard let self = self, self.allowed, self.codeGeneration == generation else { return }
            self.update(.waitingForSecondCode)
        }
        let completion: (Result<ConsecutiveAuthenticatorCodes, PhoneBridgeFailure>) -> Void = { [weak self] result in
            guard let self = self, self.allowed, self.codeGeneration == generation else { return }
            self.pairRequest = nil
            guard case .success(let pair) = result, pair.first != pair.second,
                  [pair.first, pair.second].allSatisfy({ $0.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil }) else { self.update(.failed); return }
            self.worker.async { [self] in
                guard self.allowed, self.codeGeneration == generation, pair.expiresAt > Date(),
                      self.source.focus(run: self.sourceRun, allowed: { self.allowed }),
                      TransferConfirmationBinding.matches(createdDigest: self.createdMaterialDigest, observed: self.source.observeSetup(run: self.sourceRun)) else {
                    self.update(.awaitingOriginalWindow); return
                }
                self.codePair = pair; self.codeExpiresAt = pair.expiresAt
                self.update(.fillingConfirmation)
                let values = [pair.first, pair.second]
                guard self.source.fillConfirmationCodes(values, run: self.sourceRun, allowed: { self.allowed && pair.expiresAt > Date() }),
                      self.source.confirmationContains(codes: values, run: self.sourceRun) else { self.update(.awaitingConfirmation); return }
                self.codeObservedAt = Date(); self.update(.readyToConfirm)
                _ = self.observeLockedConfirmation()
                self.worker.asyncAfter(deadline: .now() + max(0, pair.expiresAt.timeIntervalSinceNow)) { [weak self] in
                    guard let self = self, self.allowed, self.codeGeneration == generation, self.receipt?.stage == "imported" else { return }
                    self.codePair = nil; self.update(.codeExpired)
                }
            }
        }
        if let readPair = readPair { pairRequest = readPair(receipt, waiting, completion) }
        else if let api = recordAPI {
            let request = ConsecutiveAuthenticatorCodeRequest(); pairRequest = request
            request.start(name: receipt.name, enrollment: enrollment, api: api, waitingForSecond: waiting, completion: completion)
        }
    }
    @discardableResult private func observeLockedConfirmation() -> Bool {
        if source.confirmationCodeCount(run: sourceRun) == 2 {
            guard let pair = codePair, pair.expiresAt > Date(),
                  source.confirmationContains(codes: [pair.first, pair.second], run: sourceRun) else { return false }
        }
        guard allowed, confirmationIsBound, source.confirmationLockedForSave(run: sourceRun),
              TransferConfirmationBinding.matches(createdDigest: createdMaterialDigest, observed: source.observeSetup(run: sourceRun)) else { return false }
        DispatchQueue.main.async { self.code = nil }
        if automaticallySave {
            beginAutomaticSave()
            return true
        }
        update(.awaitingFinalSave)
        return true
    }
    private func beginAutomaticSave() {
        guard allowed, !saveAttempted, var pending = receipt, pending.stage == "imported" else { return }
        if source.confirmationCodeCount(run: sourceRun) == 2 {
            guard let pair = codePair, pair.expiresAt > Date(),
                  source.confirmationContains(codes: [pair.first, pair.second], run: sourceRun) else { update(.codeExpired); return }
        }
        saveAttempted = true
        pending.stage = "savePending"
        do { try store.save(pending, identity: credentials.receiptIdentity); receipt = pending }
        catch { update(.failed); return }
        saveGeneration = UUID()
        let generation = saveGeneration
        update(.savingConfirmation)
        guard source.saveConfirmation(run: sourceRun, allowed: {
            self.allowed && (self.source.confirmationCodeCount(run: self.sourceRun) != 2 || (self.codePair?.expiresAt ?? .distantPast) > Date())
        }) else {
            // The click can have reached the service even if observation timed
            // out. Check the imported factor instead of submitting Save twice.
            update(.verifyingSavedMFA); return
        }
        pollAutomaticSave(generation: generation, deadline: Date().addingTimeInterval(15))
    }
    private func pollAutomaticSave(generation: UUID, deadline: Date) {
        worker.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self = self, self.allowed, self.saveGeneration == generation,
                  var saved = self.receipt, saved.stage == "savePending" else { return }
            if case .accepted = self.source.observeSetup(run: self.sourceRun) {
                saved.stage = "saved"
                do { try self.store.save(saved, identity: self.credentials.receiptIdentity); self.receipt = saved }
                catch { self.update(.failed); return }
                self.update(.verifyingSavedMFA)
            } else if Date() >= deadline {
                self.update(.verifyingSavedMFA)
            } else {
                self.pollAutomaticSave(generation: generation, deadline: deadline)
            }
        }
    }
    private func fillAvailableCode(_ code: SourcePhoneCode) -> Bool {
        guard allowed, confirmationIsBound, code.expiresAt > Date(),
              source.focus(run: sourceRun, allowed: { self.allowed }),
              TransferConfirmationBinding.matches(createdDigest: createdMaterialDigest, observed: source.observeSetup(run: sourceRun)),
              source.fillConfirmationCode(code.value, run: sourceRun, allowed: { self.allowed && code.expiresAt > Date() }),
              source.confirmationContains(code: code.value, run: sourceRun) else { return false }
        codeObservedAt = Date(); update(.readyToConfirm)
        return true
    }
    private func showConfirmationControls(generation: UUID) {
        DispatchQueue.main.async {
            guard self.allowed, self.codeGeneration == generation else { return }
            NSApp?.activate(ignoringOtherApps: true)
            NSApp?.windows.first(where: { $0.isVisible && !($0 is NSPanel) })?.makeKeyAndOrderFront(nil)
        }
    }
    func fillCode() {
        worker.async { [weak self] in
            guard let self = self, self.allowed, self.confirmationIsBound else { return }
            if self.source.confirmationCodeCount(run: self.sourceRun) == 2 {
                guard let pair = self.codePair, pair.expiresAt > Date(),
                      self.source.focus(run: self.sourceRun, allowed: { self.allowed }),
                      TransferConfirmationBinding.matches(createdDigest: self.createdMaterialDigest, observed: self.source.observeSetup(run: self.sourceRun)) else {
                    self.update(.codeExpired); return
                }
                if self.source.fillConfirmationCodes([pair.first, pair.second], run: self.sourceRun, allowed: { self.allowed && pair.expiresAt > Date() }),
                   self.source.confirmationContains(codes: [pair.first, pair.second], run: self.sourceRun) {
                    self.codeObservedAt = Date(); self.update(.readyToConfirm)
                }
                if !self.observeLockedConfirmation() { self.update(.awaitingConfirmation) }
                return
            }
            guard let code = self.code else { return }
            guard code.expiresAt > Date() else { self.update(.codeExpired); return }
            guard self.state == .awaitingConfirmation || self.state == .readyToConfirm else { return }
            if !self.fillAvailableCode(code) && !self.observeLockedConfirmation() { self.update(.awaitingConfirmation) }
        }
    }
    private func watchConfirmation(code: SourcePhoneCode, generation: UUID) {
        worker.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self = self, self.allowed, self.codeGeneration == generation, self.receipt?.stage == "imported" else { return }
            if !self.observeLockedConfirmation(), Date() < code.expiresAt, self.source.confirmationContains(code: code.value, run: self.sourceRun) {
                if self.codeObservedAt == nil { self.codeObservedAt = Date(); self.update(.readyToConfirm) }
            }
            if self.verifyAcceptance() { return }
            if Date() < code.expiresAt.addingTimeInterval(120) { self.watchConfirmation(code: code, generation: generation) }
        }
    }
    @discardableResult private func verifyAcceptance() -> Bool {
        guard allowed, confirmationIsBound, var receipt = receipt, receipt.stage == "imported",
              TransferAcceptanceGate.canVerify(observedAt: codeObservedAt, expiresAt: codeExpiresAt, acceptedAt: Date()),
              case .accepted = source.observeSetup(run: sourceRun) else { return false }
        receipt.stage = automaticallySave ? "saved" : "verified"
        do {
            try store.save(receipt, identity: credentials.receiptIdentity); self.receipt = receipt
            DispatchQueue.main.async { self.code = nil }
            update(automaticallySave ? .verifyingSavedMFA : .verified); return true
        } catch { update(.failed); return false }
    }
    func checkServiceResult() {
        worker.async { [weak self] in
            guard let self = self, self.allowed,
                  self.source.focus(run: self.sourceRun, allowed: { self.allowed }) else { return }
            guard self.confirmationIsBound else { self.update(.awaitingOriginalWindow); return }
            if !self.verifyAcceptance() && !self.observeLockedConfirmation() { self.update(self.codeObservedAt == nil ? .awaitingConfirmation : .readyToConfirm) }
        }
    }
}
