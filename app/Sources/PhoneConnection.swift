import Foundation
import AppKit
import CryptoKit

struct PhoneMirroringActions {
    let isRunning: () -> Bool
    let open: (@escaping (Bool) -> Void) -> Void
    static var live: PhoneMirroringActions {
        PhoneMirroringActions(isRunning: {
            NSWorkspace.shared.runningApplications.contains { $0.bundleIdentifier == "com.apple.ScreenContinuity" }
        }, open: { completion in
            guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.ScreenContinuity") else {
                completion(false); return
            }
            let configuration = NSWorkspace.OpenConfiguration()
            configuration.activates = true
            NSWorkspace.shared.openApplication(at: url, configuration: configuration) { app, error in
                app?.unhide()
                app?.activate(options: [.activateAllWindows])
                completion(error == nil)
            }
        })
    }
}

enum PhoneConnectionState: String, Decodable {
    case ready, blocked, noWindow = "no-window", notRunning = "not-running", unavailable
    case iPhoneInUse = "iphone-in-use", connecting, authenticationRequired = "authentication-required"
    case notVisible = "not-visible"
    var message: String {
        switch self {
        case .ready: return "Phone connection verified."
        case .blocked: return "Complete the prompt shown in iPhone Mirroring before continuing."
        case .noWindow: return "Open the phone window in iPhone Mirroring and connect your phone."
        case .notRunning: return "Open iPhone Mirroring to connect your phone."
        case .unavailable: return "Phone status could not be checked. Check Mirroring and try again."
        case .iPhoneInUse: return "Lock your iPhone and leave it near this Mac. Waiting for Mirroring to connect…"
        case .connecting: return "Connecting to your iPhone… Keep it locked and nearby."
        case .authenticationRequired: return "Complete the authentication prompt in iPhone Mirroring on this Mac."
        case .notVisible: return "Bring iPhone Mirroring onto this desktop and keep it visible. A window on another desktop cannot receive phone input."
        }
    }
}

struct PhoneConnectionReport {
    let state: PhoneConnectionState
    static func parse(_ data: Data) throws -> PhoneConnectionReport {
        struct Event: Decodable { let type: String; let state: PhoneConnectionState }
        guard data.count <= 65536, let text = String(data: data, encoding: .utf8) else { throw PhoneBridgeFailure.invalidResponse }
        let lines = text.split(separator: "\n").filter { $0.hasPrefix("ONBOARDING_EVENT:") }
        guard lines.count == 1 else { throw PhoneBridgeFailure.invalidResponse }
        let event = try JSONDecoder().decode(Event.self, from: Data(lines[0].dropFirst("ONBOARDING_EVENT:".count).utf8))
        guard event.type == "phone_state" else { throw PhoneBridgeFailure.invalidResponse }
        return PhoneConnectionReport(state: event.state)
    }
}

enum PhoneBridgeFailure: Error, Equatable { case componentUnavailable, operationFailed, invalidResponse, cancelled, timedOut }
protocol PhoneOperationRequest: AnyObject { func cancel() }
protocol PhoneOnboarding {
    @discardableResult func connection(completion: @escaping (Result<PhoneConnectionReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest
    @discardableResult func discover(skipping: Set<AuthenticatorSource>, completion: @escaping (Result<SourceDiscoveryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest
    @discardableResult func inventory(source: AuthenticatorSource, completion: @escaping (Result<SourceInventoryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest
    @discardableResult func sourceCode(service: SourceService, account: String, completion: @escaping (Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest
}
private final class UnavailablePhoneRequest: PhoneOperationRequest { func cancel() {} }
extension PhoneOnboarding {
    @discardableResult func sourceCode(service: SourceService, account: String, completion: @escaping (Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        completion(.failure(.componentUnavailable)); return UnavailablePhoneRequest()
    }
    @discardableResult func inventory(source: AuthenticatorSource, completion: @escaping (Result<SourceInventoryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        completion(.failure(.componentUnavailable))
        return UnavailablePhoneRequest()
    }
}

private final class NativePhoneRequest: PhoneOperationRequest {
    private let lock = NSLock()
    private var cancelled = false
    private var process: Process?
    func launch(_ process: Process) throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !cancelled else { return false }
        self.process = process
        do { try process.run() } catch { self.process = nil; throw PhoneBridgeFailure.operationFailed }
        return true
    }
    func finish() -> Bool {
        lock.lock(); defer { lock.unlock() }
        process = nil
        return cancelled
    }
    func cancel() {
        lock.lock()
        cancelled = true
        let owned = process
        lock.unlock()
        // The bridge forwards termination only to its owned harness child and
        // reaps it. Never signal Mirroring, a process group or a capture hold.
        if owned?.isRunning == true { owned?.terminate() }
    }
}

final class NativePhoneOnboardingClient: PhoneOnboarding {
    // One bridge at a time throughout this app process, including across windows.
    // A cancelled operation must exit/reap before the next queued job can launch.
    private static let worker = DispatchQueue(label: "com.demo.mfa.phone-bridge")
    private let base: URL
    private let scriptRoot: URL
    private let runtimeRoot: URL?
    init(base: URL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!.appendingPathComponent("MFADemo"),
         scriptRoot: URL? = nil, runtimeRoot: URL? = Bundle.main.resourceURL?.appendingPathComponent("PhoneRuntime")) {
        self.base = base
        // A present but incomplete package must fail, never silently use tools
        // installed in a developer's home directory.
        self.runtimeRoot = runtimeRoot.flatMap { FileManager.default.fileExists(atPath: $0.path) ? $0 : nil }
        let packaged = Bundle.main.resourceURL?.appendingPathComponent("PhoneBridge")
        if let explicit = scriptRoot { self.scriptRoot = explicit }
        else if let packaged = packaged, FileManager.default.fileExists(atPath: packaged.appendingPathComponent("onboarding.py").path) {
            self.scriptRoot = packaged
        } else { self.scriptRoot = base }
    }
    private func run<T>(argument: String, extraArguments: [String] = [], input: Data? = nil, parse: @escaping (Data) throws -> T,
                        completion: @escaping (Result<T, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        let request = NativePhoneRequest()
        let base = base, scriptRoot = scriptRoot, runtimeRoot = runtimeRoot
        Self.worker.async {
            let result: Result<T, PhoneBridgeFailure>
            let python = runtimeRoot?.appendingPathComponent("python/bin/python3") ?? base.appendingPathComponent("venv/bin/python")
            let script = runtimeRoot?.appendingPathComponent("entry.py") ?? scriptRoot.appendingPathComponent("onboarding.py")
            if !FileManager.default.isExecutableFile(atPath: python.path) || !FileManager.default.fileExists(atPath: script.path) {
                result = .failure(request.finish() ? .cancelled : .componentUnavailable)
            } else {
                let process = Process(), pipe = Pipe(), inputPipe = Pipe()
                process.executableURL = python
                process.arguments = runtimeRoot == nil ? ["-u", script.path, argument] : ["-I", "-B", "-u", script.path, argument]
                process.arguments?.append(contentsOf: extraArguments)
                process.environment = ProcessInfo.processInfo.environment.merging([
                    "PHONE_HARNESS_PLATFORM": "ios", "PHONE_HARNESS_BACKGROUND": "0",
                    "DO_NOT_TRACK": "1", "PHONE_HARNESS_TELEMETRY": "0", "MFA_FLOW_LOG_FILE": FlowLog.shared.url.path
                ]) { _, new in new }
                if argument == "--discover-sources" {
                    process.environment?["MFA_ONBOARDING_DIAGNOSTIC_FILE"] = base
                        .appendingPathComponent("OnboardingDiagnostics/last-source.json").path
                }
                process.standardOutput = pipe
                process.standardError = FileHandle.nullDevice
                if input != nil { process.standardInput = inputPipe }
                do {
                    FlowLog.shared.record(.bridgeStart, reason: String(argument.dropFirst(2)))
                    guard try request.launch(process) else {
                        DispatchQueue.main.async { completion(.failure(.cancelled)) }
                        return
                    }
                    if let input = input {
                        try inputPipe.fileHandleForWriting.write(contentsOf: input)
                        try inputPipe.fileHandleForWriting.close()
                    }
                    var data = Data(), overflow = false
                    while let chunk = try pipe.fileHandleForReading.read(upToCount: 4096), !chunk.isEmpty {
                        if !overflow && data.count + chunk.count <= 65536 { data.append(chunk) }
                        else if !overflow { overflow = true; data = Data(); request.cancel() }
                    }
                    process.waitUntilExit()
                    FlowLog.shared.record(.bridgeExit, reason: String(argument.dropFirst(2)), counts: ["exit_status": Int(process.terminationStatus), "bytes": data.count])
                    let cancelled = request.finish()
                    if overflow { result = .failure(.invalidResponse) }
                    else if cancelled { result = .failure(.cancelled) }
                    else if process.terminationStatus == 2 { result = .failure(.componentUnavailable) }
                    else if process.terminationStatus != 0 { result = .failure(Self.failure(data)) }
                    else {
                        do { result = .success(try parse(data)) }
                        catch { result = .failure(.invalidResponse) }
                    }
                } catch {
                    request.cancel()
                    if process.isRunning { process.waitUntilExit() }
                    _ = request.finish()
                    result = .failure(.operationFailed)
                }
            }
            DispatchQueue.main.async { completion(result) }
        }
        return request
    }
    private static func failure(_ data: Data) -> PhoneBridgeFailure {
        struct Event: Decodable { let type: String; let code: String }
        guard let text = String(data: data, encoding: .utf8) else { return .operationFailed }
        let lines = text.split(separator: "\n").filter { $0.hasPrefix("ONBOARDING_EVENT:") }
        guard lines.count == 1, let event = try? JSONDecoder().decode(Event.self,
            from: Data(lines[0].dropFirst("ONBOARDING_EVENT:".count).utf8)), event.type == "error" else { return .operationFailed }
        if ["readiness_timeout", "discovery_timeout", "inventory_timeout", "source_code_timeout"].contains(event.code) { return .timedOut }
        if ["readiness_unavailable", "discovery_unavailable", "inventory_unavailable"].contains(event.code) { return .componentUnavailable }
        return .operationFailed
    }
    @discardableResult func connection(completion: @escaping (Result<PhoneConnectionReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        run(argument: "--check-phone", parse: PhoneConnectionReport.parse, completion: completion)
    }
    @discardableResult func discover(skipping: Set<AuthenticatorSource>, completion: @escaping (Result<SourceDiscoveryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        let arguments = AuthenticatorSource.allCases.filter { skipping.contains($0) }.flatMap { ["--skip-source", $0.rawValue] }
        return run(argument: "--discover-sources", extraArguments: arguments,
                   parse: { try SourceDiscoveryReport.parse($0, skipped: skipping) }, completion: completion)
    }
    @discardableResult func inventory(source: AuthenticatorSource, completion: @escaping (Result<SourceInventoryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        guard source == .duo else {
            completion(.failure(.componentUnavailable))
            return UnavailablePhoneRequest()
        }
        return run(argument: "--inventory-duo", parse: SourceInventoryReport.parse, completion: completion)
    }
    @discardableResult func sourceCode(service: SourceService, account: String, completion: @escaping (Result<SourcePhoneCode, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        let requestID = UUID()
        let account = account.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !account.isEmpty, account.count <= 320,
              let data = try? JSONSerialization.data(withJSONObject: ["request_id": requestID.uuidString.lowercased(), "service": service.rawValue, "account": account]) else {
            completion(.failure(.invalidResponse)); return UnavailablePhoneRequest()
        }
        let digest = SHA256.hash(data: Data(account.utf8)).map { String(format: "%02x", $0) }.joined()
        return run(argument: "--read-source-code", input: data, parse: { bytes in
            struct Event: Decodable { let type: String; let request_id: UUID; let service: SourceService; let account_digest: String; let code: String; let expires_at: Double }
            guard let text = String(data: bytes, encoding: .utf8) else { throw PhoneBridgeFailure.invalidResponse }
            let lines = text.split(separator: "\n").filter { $0.hasPrefix("ONBOARDING_EVENT:") }
            guard lines.count == 1 else { throw PhoneBridgeFailure.invalidResponse }
            let value = try JSONDecoder().decode(Event.self, from: Data(lines[0].dropFirst("ONBOARDING_EVENT:".count).utf8))
            let now = Date().timeIntervalSince1970
            guard value.type == "source_code", value.request_id == requestID, value.service == service, value.account_digest == digest,
                  value.code.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil,
                  value.expires_at.isFinite, value.expires_at > now, value.expires_at <= now + 20 else { throw PhoneBridgeFailure.invalidResponse }
            return SourcePhoneCode(value: value.code, expiresAt: Date(timeIntervalSince1970: value.expires_at))
        }, completion: completion)
    }
}

enum PhoneMonitorState: Equatable {
    case unknown, prerequisites, discovering, stale, componentUnavailable, checking
    case observed(PhoneConnectionState)
    var message: String {
        switch self {
        case .unknown: return "Phone connection has not been verified."
        case .prerequisites: return "Grant device permissions and open iPhone Mirroring to check the connection."
        case .discovering: return "Checking authenticators in the visible phone window…"
        case .stale: return "Phone status needs a fresh check."
        case .componentUnavailable: return "The phone-check component is unavailable. Update the app installation."
        case .checking: return "Checking the existing phone connection…"
        case .observed(let state): return state.message
        }
    }
}

// Main-queue state. Observations expire even while a new probe is in flight.
// Reconnection updates readiness only; it never restarts a cancelled phone action.
final class PhoneConnectionMonitor {
    private let client: PhoneOnboarding
    private let clock: () -> Date
    private var enabled = false
    private var generation: UUID?
    private var request: PhoneOperationRequest?
    private var observedAt: Date?
    private var nextCheckAt = Date.distantPast
    private(set) var state: PhoneMonitorState = .unknown
    private(set) var isChecking = false
    var onUpdate: (() -> Void)?
    var isReady: Bool {
        guard state == .observed(.ready), let time = observedAt else { return false }
        return (0...20).contains(clock().timeIntervalSince(time))
    }
    init(client: PhoneOnboarding, clock: @escaping () -> Date = Date.init) { self.client = client; self.clock = clock }
    deinit { request?.cancel() }
    private func publish(_ state: PhoneMonitorState) { self.state = state; onUpdate?() }
    private func cancelRequest() {
        generation = nil
        request?.cancel(); request = nil; isChecking = false
    }
    func start() { enabled = true; nextCheckAt = .distantPast }
    func stop() { enabled = false; invalidate(.unknown) }
    func invalidate(_ state: PhoneMonitorState = .unknown) {
        cancelRequest(); observedAt = nil; nextCheckAt = .distantPast; publish(state)
    }
    func suspendForDiscovery() { invalidate(.discovering) }
    func recordDiscovery(_ report: SourceDiscoveryReport) {
        recordPhoneObservation(ready: report.phoneReady)
    }
    func recordPhoneObservation(ready: Bool) {
        guard enabled else { return }
        cancelRequest()
        observedAt = clock(); nextCheckAt = clock().addingTimeInterval(5)
        publish(.observed(ready ? .ready : .unavailable))
    }
    func tick(canObserve: Bool, busy: Bool) {
        guard enabled else { return }
        guard canObserve else { invalidate(.prerequisites); return }
        guard !busy else {
            if state != .discovering || isChecking { suspendForDiscovery() }
            return
        }
        if state == .observed(.ready), !isReady { observedAt = nil; publish(.stale) }
        guard !isChecking, clock() >= nextCheckAt else { return }
        let stamp = UUID()
        generation = stamp
        isChecking = true
        if !isReady { publish(.checking) } else { onUpdate?() }
        request = client.connection { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.enabled, self.generation == stamp, self.isChecking else { return }
                self.request = nil; self.generation = nil; self.isChecking = false
                self.observedAt = self.clock(); self.nextCheckAt = self.clock().addingTimeInterval(5)
                switch result {
                case .success(let report): self.publish(.observed(report.state))
                case .failure(.componentUnavailable): self.publish(.componentUnavailable)
                case .failure: self.publish(.observed(.unavailable))
                }
            }
        }
    }
}
