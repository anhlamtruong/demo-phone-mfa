import Foundation
import CryptoKit
import Darwin

enum CheckpointFailure: Error { case invalid, wrongAssignment, conflict, invalidTransition, incompleteEvidence }

struct MigrationContext: Codable, Equatable {
    let runID: UUID
    let testerID: UUID
    let identityDigest: String
    init(enrollment: StoredEnrollment) {
        runID = enrollment.invitation.runID
        testerID = enrollment.testerID
        identityDigest = Self.digest([enrollment.email.lowercased(), enrollment.expectedTeam])
    }
    static func digest(_ values: [String]) -> String {
        let data = try! JSONEncoder().encode(values)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
    static func accountKey(_ account: SourceAccount) -> String {
        digest([account.source.rawValue, account.issuer, account.account, String(account.occurrence), account.kind.rawValue])
    }
}

enum MigrationStage: String, Codable {
    case planned, awaitingTester, awaitingImport, importPending, importedUnverified, verifying, verified
    case paused, cancelled, needsReconciliation, needsRecheck, failed, skipped, unsupported
    var label: String {
        switch self {
        case .planned: return "Ready for service sign-in"
        case .awaitingTester: return "Waiting for tester at the service"
        case .awaitingImport: return "Ready to import"
        case .importPending: return "Import outcome pending"
        case .importedUnverified: return "Imported — not verified"
        case .verifying: return "Checking a fresh AuthN8 code"
        case .verified: return "Verified at the service"
        case .paused: return "Paused"
        case .cancelled: return "Cancelled — progress retained"
        case .needsReconciliation: return "Check previous operation before continuing"
        case .needsRecheck: return "Previously verified — needs a fresh check"
        case .failed: return "Needs review"
        case .skipped: return "Skipped"
        case .unsupported: return "Unsupported factor"
        }
    }
}

struct MigrationRecord: Codable, Equatable, Identifiable {
    let id: String
    let source: AuthenticatorSource
    let service: MigrationService
    var stage: MigrationStage = .planned
    var resumeStage: MigrationStage?
    var importOperationID: UUID?
    var destinationAccountID: String?
    var verifiedAt: Double?
}

// Created by a future service adapter only after it observes both the exact
// destination owner/record and source acceptance. This contains no OTP/seed.
struct MigrationAcceptance {
    let context: MigrationContext
    let accountKey: String
    let destinationAccountID: String
    let observedAt: Date
    let sourceIdentityMatched: Bool
    let destinationOwnerMatched: Bool
    let freshAuthN8CodeAccepted: Bool
}

struct MigrationCheckpoint: Codable, Equatable {
    let version: Int
    let context: MigrationContext
    var revision: Int
    var records: [MigrationRecord]

    init(context: MigrationContext, accounts: [SourceAccount]) throws {
        guard !accounts.isEmpty, accounts.allSatisfy(\.canSelect) else { throw CheckpointFailure.invalid }
        version = 1; self.context = context; revision = 0
        records = accounts.map { MigrationRecord(id: MigrationContext.accountKey($0), source: $0.source, service: $0.service) }
        try validate(context: context)
    }
    func validate(context expected: MigrationContext) throws {
        guard context == expected else { throw CheckpointFailure.wrongAssignment }
        guard version == 1, revision >= 0, revision < Int.max, records.count <= 500, !records.isEmpty,
              Self.isDigest(context.identityDigest), Set(records.map(\.id)).count == records.count else { throw CheckpointFailure.invalid }
        for record in records {
            guard Self.isDigest(record.id), record.service != .unsupported,
                  record.destinationAccountID.map(Self.validDestinationID) ?? true,
                  record.verifiedAt.map({ $0.isFinite && $0 > 0 }) ?? true else { throw CheckpointFailure.invalid }
            if [.importedUnverified, .verifying, .verified, .needsRecheck].contains(record.stage) {
                guard record.destinationAccountID != nil, record.importOperationID != nil else { throw CheckpointFailure.invalid }
            }
            if record.stage == .importPending && record.importOperationID == nil { throw CheckpointFailure.invalid }
            if record.stage == .verified && record.verifiedAt == nil { throw CheckpointFailure.invalid }
            if [.paused, .cancelled].contains(record.stage) != (record.resumeStage != nil) { throw CheckpointFailure.invalid }
        }
    }
    private static func isDigest(_ value: String) -> Bool { value.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil }
    private static func validDestinationID(_ value: String) -> Bool { value.range(of: #"^[A-Za-z0-9_-]{1,128}$"#, options: .regularExpression) != nil }
    private func index(_ key: String) throws -> Int {
        guard let index = records.firstIndex(where: { $0.id == key }) else { throw CheckpointFailure.invalid }
        return index
    }
    mutating func sourceSessionObserved(_ key: String) throws {
        let i = try index(key)
        guard records[i].stage == .planned else { throw CheckpointFailure.invalidTransition }
        records[i].stage = .awaitingTester; revision += 1
    }
    mutating func setupMaterialObserved(_ key: String) throws {
        let i = try index(key)
        guard records[i].stage == .awaitingTester else { throw CheckpointFailure.invalidTransition }
        records[i].stage = .awaitingImport; revision += 1
    }
    mutating func beginImport(_ key: String) throws -> UUID {
        let i = try index(key)
        guard records[i].stage == .awaitingImport, records[i].importOperationID == nil,
              records[i].destinationAccountID == nil else { throw CheckpointFailure.invalidTransition }
        let operation = UUID()
        records[i].importOperationID = operation; records[i].stage = .importPending; revision += 1
        return operation
    }
    mutating func importObserved(_ key: String, operationID: UUID, destinationAccountID: String, ownerMatched: Bool) throws {
        let i = try index(key)
        guard [.importPending, .needsReconciliation].contains(records[i].stage),
              records[i].importOperationID == operationID, ownerMatched, Self.validDestinationID(destinationAccountID) else {
            throw CheckpointFailure.incompleteEvidence
        }
        if let previous = records[i].destinationAccountID, previous != destinationAccountID { throw CheckpointFailure.conflict }
        records[i].destinationAccountID = destinationAccountID
        records[i].stage = .importedUnverified; revision += 1
    }
    mutating func beginVerification(_ key: String) throws {
        let i = try index(key)
        guard [.importedUnverified, .needsRecheck].contains(records[i].stage) else { throw CheckpointFailure.invalidTransition }
        records[i].stage = .verifying; revision += 1
    }
    mutating func accept(_ evidence: MigrationAcceptance, now: Date) throws {
        let i = try index(evidence.accountKey)
        guard evidence.context == context, records[i].stage == .verifying,
              records[i].destinationAccountID == evidence.destinationAccountID,
              evidence.sourceIdentityMatched, evidence.destinationOwnerMatched, evidence.freshAuthN8CodeAccepted,
              (0...120).contains(now.timeIntervalSince(evidence.observedAt)) else { throw CheckpointFailure.incompleteEvidence }
        records[i].verifiedAt = evidence.observedAt.timeIntervalSince1970
        records[i].stage = .verified; revision += 1
    }
    mutating func suspend(cancelled: Bool = false) {
        for i in records.indices where ![.verified, .skipped, .unsupported, .paused, .cancelled].contains(records[i].stage) {
            records[i].resumeStage = records[i].stage
            records[i].stage = cancelled ? .cancelled : .paused
        }
        revision += 1
    }
    mutating func prepareResume() {
        for i in records.indices {
            let previous = records[i].resumeStage ?? records[i].stage
            records[i].resumeStage = nil
            switch previous {
            case .planned: records[i].stage = .planned
            case .verified, .needsRecheck: records[i].stage = .needsRecheck
            case .importedUnverified, .verifying: records[i].stage = .importedUnverified
            case .skipped, .unsupported: records[i].stage = previous
            default: records[i].stage = .needsReconciliation
            }
        }
        revision += 1
    }
}

// This journal contains only digests, states, operation/record IDs and timestamps.
// It is recovery guidance, not remote identity or service-acceptance evidence.
final class MigrationCheckpointStore {
    private static let lock = NSLock()
    private let root: URL
    init(root: URL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        .appendingPathComponent("MFAOnboarding/Checkpoints")) { self.root = root }
    private func file(_ context: MigrationContext) -> URL { root.appendingPathComponent(context.runID.uuidString.lowercased() + ".json") }
    private func read(_ context: MigrationContext) throws -> MigrationCheckpoint? {
        let url = file(context)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let attributes = try url.resourceValues(forKeys: [.isSymbolicLinkKey, .fileSizeKey])
        guard attributes.isSymbolicLink != true, (attributes.fileSize ?? Int.max) <= 524288 else { throw CheckpointFailure.invalid }
        let data = try Data(contentsOf: url)
        guard data.count <= 524288 else { throw CheckpointFailure.invalid }
        let value = try JSONDecoder().decode(MigrationCheckpoint.self, from: data)
        try value.validate(context: context)
        guard let original = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let canonical = try JSONSerialization.jsonObject(with: JSONEncoder().encode(value)) as? [String: Any],
              NSDictionary(dictionary: original).isEqual(to: canonical) else { throw CheckpointFailure.invalid }
        return value
    }
    func load(context: MigrationContext) throws -> MigrationCheckpoint? {
        Self.lock.lock(); defer { Self.lock.unlock() }
        return try read(context)
    }
    func save(_ value: MigrationCheckpoint, expectedRevision: Int?) throws {
        Self.lock.lock(); defer { Self.lock.unlock() }
        try value.validate(context: value.context)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard try root.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true else { throw CheckpointFailure.invalid }
        let lockFD = open(root.appendingPathComponent(".lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, mode_t(0o600))
        guard lockFD >= 0 else { throw CheckpointFailure.conflict }
        defer { close(lockFD) }
        guard flock(lockFD, LOCK_EX) == 0 else { throw CheckpointFailure.conflict }
        defer { flock(lockFD, LOCK_UN) }
        let current = try read(value.context)
        guard current?.revision == expectedRevision,
              value.revision == (expectedRevision.map({ $0 + 1 }) ?? 0) else { throw CheckpointFailure.conflict }
        let data = try JSONEncoder().encode(value)
        try data.write(to: file(value.context), options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file(value.context).path)
        let handle = try FileHandle(forWritingTo: file(value.context))
        try handle.synchronize(); try handle.close()
        let directoryFD = open(root.path, O_RDONLY)
        guard directoryFD >= 0 else { throw CheckpointFailure.conflict }
        defer { close(directoryFD) }
        guard fsync(directoryFD) == 0 else { throw CheckpointFailure.conflict }
    }
}

// Future import adapters accept this one-use permit, not a bare account key.
// It can only be issued after the import-pending journal entry reaches disk.
final class MigrationImportPermit {
    let context: MigrationContext
    let accountKey: String
    let operationID: UUID
    private let lock = NSLock()
    private var claimed = false
    private let isPending: () throws -> Bool
    fileprivate init(context: MigrationContext, accountKey: String, operationID: UUID, isPending: @escaping () throws -> Bool) {
        self.context = context; self.accountKey = accountKey; self.operationID = operationID
        self.isPending = isPending
    }
    func claimForSubmission() throws {
        lock.lock(); defer { lock.unlock() }
        guard !claimed, try isPending() else { throw CheckpointFailure.invalidTransition }
        claimed = true
    }
}

final class MigrationJournal {
    private let context: MigrationContext
    private let store: MigrationCheckpointStore
    init(context: MigrationContext, store: MigrationCheckpointStore) { self.context = context; self.store = store }
    private func update<T>(_ change: (inout MigrationCheckpoint) throws -> T) throws -> T {
        guard var plan = try store.load(context: context) else { throw CheckpointFailure.invalid }
        let revision = plan.revision
        let result = try change(&plan)
        try store.save(plan, expectedRevision: revision)
        return result
    }
    func sourceSessionObserved(_ key: String) throws { try update { try $0.sourceSessionObserved(key) } }
    func setupMaterialObserved(_ key: String) throws { try update { try $0.setupMaterialObserved(key) } }
    func authorizeImport(_ key: String) throws -> MigrationImportPermit {
        let operation = try update { try $0.beginImport(key) }
        return MigrationImportPermit(context: context, accountKey: key, operationID: operation) { [store, context] in
            let record = try store.load(context: context)?.records.first { $0.id == key }
            return record?.stage == .importPending && record?.importOperationID == operation
        }
    }
    func importObserved(_ key: String, operationID: UUID, destinationAccountID: String, ownerMatched: Bool) throws {
        try update { try $0.importObserved(key, operationID: operationID, destinationAccountID: destinationAccountID, ownerMatched: ownerMatched) }
    }
    func beginVerification(_ key: String) throws { try update { try $0.beginVerification(key) } }
    func accept(_ evidence: MigrationAcceptance, now: Date) throws { try update { try $0.accept(evidence, now: now) } }
}
