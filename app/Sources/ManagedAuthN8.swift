import Darwin
import Foundation

private final class ManagedAuthN8Session {
    private let process = Process()
    private let input = Pipe(), output = Pipe()
    private let requestLock = NSLock(), writeLock = NSLock()
    private var nextID = 1
    private var buffer = Data()
    init(resources: URL) throws {
        let runtime = resources.appendingPathComponent("PhoneRuntime")
        process.executableURL = runtime.appendingPathComponent("python/bin/python3")
        process.arguments = ["-I", "-B", "-u", runtime.appendingPathComponent("entry.py").path, "--managed-authn8"]
        var environment = ProcessInfo.processInfo.environment
        environment.removeValue(forKey: "DEBUG"); environment.removeValue(forKey: "PWDEBUG")
        environment["DO_NOT_TRACK"] = "1"; environment["PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD"] = "1"
        process.environment = environment
        process.standardInput = input; process.standardOutput = output; process.standardError = FileHandle.nullDevice
        try process.run()
        try input.fileHandleForReading.close(); try output.fileHandleForWriting.close()
    }
    private func write(_ object: [String: Any]) throws {
        var data = try JSONSerialization.data(withJSONObject: object)
        guard data.count < 65536 else { throw ProvisioningClientError.invalidResponse }
        data.append(10)
        writeLock.lock(); defer { writeLock.unlock() }
        try input.fileHandleForWriting.write(contentsOf: data)
    }
    func control(_ operation: String) { try? write(["id": 0, "op": operation]) }
    func request(_ operation: String, _ values: [String: Any] = [:], timeout: TimeInterval = 20) throws -> [String: Any] {
        requestLock.lock(); defer { requestLock.unlock() }
        guard process.isRunning else { throw ProvisioningClientError.unavailable }
        let id = nextID; nextID += 1
        var request = values; request["id"] = id; request["op"] = operation
        try write(request)
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if let newline = buffer.firstIndex(of: 10) {
                let line = buffer[..<newline]; buffer.removeSubrange(...newline)
                guard let response = try JSONSerialization.jsonObject(with: line) as? [String: Any], response["id"] as? Int == id else { throw ProvisioningClientError.unavailable }
                if response["error"] != nil {
                    let stages = ["idle": 0, "library": 1, "browser_launch": 2, "context": 3, "navigation": 4, "ready": 5]
                    FlowLog.shared.record(.managedBrowser, reason: operation, counts: ["status": 0, "stage": stages[response["stage"] as? String ?? ""] ?? -1])
                    throw ProvisioningClientError.unavailable
                }
                FlowLog.shared.record(.managedBrowser, reason: operation, counts: ["status": 1])
                return response
            }
            var descriptor = pollfd(fd: output.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
            if poll(&descriptor, 1, 250) <= 0 { continue }
            var bytes = [UInt8](repeating: 0, count: 4096)
            let count = Darwin.read(descriptor.fd, &bytes, bytes.count)
            guard count > 0 else { throw ProvisioningClientError.unavailable }
            buffer.append(contentsOf: bytes.prefix(count))
            guard buffer.count < 65536 else { throw ProvisioningClientError.invalidResponse }
        }
        throw ProvisioningClientError.unavailable
    }
    func close() {
        control("stop")
        try? input.fileHandleForWriting.close()
    }
    deinit { close() }
}

final class ManagedAuthN8Driver: AuthN8ImportDriving {
    private let session: ManagedAuthN8Session
    private let binding: AuthN8BrowserRun
    private let context = UUID()
    private var started = false
    private var startAttempted = false
    init(run: AuthN8BrowserRun, resources: URL) throws {
        binding = run; session = try ManagedAuthN8Session(resources: resources)
    }
    private func call(_ op: String, _ fields: [String: Any] = [:]) -> [String: Any]? {
        try? session.request(op, fields, timeout: op == "start" ? 45 : 20)
    }
    func prepareLaunch(run: AuthN8BrowserRun, allowed: () -> Bool) {
        guard run == binding, allowed(), !startAttempted else { return }
        startAttempted = true
        started = call("start", ["url": run.signInURL.absoluteString])?["ok"] as? Bool == true
    }
    func focus(run: AuthN8BrowserRun, allowed: () -> Bool) -> Bool {
        run == binding && allowed() && call("focus")?["ok"] as? Bool == true
    }
    func observe(run: AuthN8BrowserRun) -> AuthN8SignInPage {
        guard run == binding, started, let data = call("observe"), let state = data["state"] as? String else { return .unavailable }
        switch state {
        case "primary": return .primary(context: context)
        case "otp": return .otp(context: context)
        case "dashboard": return (data["team"] as? String).map { .dashboard(team: $0) } ?? .unavailable
        case "identity":
            guard let team = data["team"] as? String, let matches = data["matches"] as? Bool else { return .unavailable }
            return .identity(team: team, matchesAssignedEmail: matches)
        case "human": return .paused(.captcha)
        case "rejected": return .rejected(isOTP: false)
        default: return .waiting
        }
    }
    func submitPrimary(_ credentials: AuthN8AssignedCredentials, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        guard run == binding, context == self.context, allowed() else { return false }
        return call("primary", ["email": credentials.email, "password": credentials.password])?["ok"] as? Bool == true
    }
    func submitOTP(_ code: AuthN8OneTimeCode, run: AuthN8BrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        guard run == binding, context == self.context, allowed() else { return false }
        return call("otp", ["code": code.value])?["ok"] as? Bool == true
    }
    func clearTransientPassword(run: AuthN8BrowserRun) { if run == binding { _ = call("clear") } }
    func openIdentityProfile(run: AuthN8BrowserRun, expectedTeam: String, expectedEmail: String, allowed: () -> Bool) -> Bool {
        run == binding && allowed() && call("identity", ["team": expectedTeam, "email": expectedEmail])?["ok"] as? Bool == true
    }
    func openImport(run: AuthN8BrowserRun, expectedTeam: String, allowed: () -> Bool) -> Bool {
        run == binding && allowed() && call("open_import", ["team": expectedTeam])?["ok"] as? Bool == true
    }
    func observeImport(run: AuthN8BrowserRun, name: String, expectedTeam: String) -> DestinationTransferObservation {
        guard run == binding, let state = call("observe_import", ["team": expectedTeam, "name": name])?["state"] as? String else { return .unavailable }
        return state == "form" ? .form : state == "created" ? .created : .waiting
    }
    func submitImport(run: AuthN8BrowserRun, name: String, material: AuthenticatorMaterial, expectedTeam: String, allowed: () -> Bool) -> Bool {
        run == binding && allowed() && call("import", ["team": expectedTeam, "name": name, "uri": material.uri])?["ok"] as? Bool == true
    }
    func openImportedRecord(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> Bool {
        run == binding && allowed() && call("open_record", ["team": expectedTeam, "name": name])?["ok"] as? Bool == true
    }
    func readImportedCode(run: AuthN8BrowserRun, name: String, expectedTeam: String, allowed: () -> Bool) -> String? {
        guard run == binding, allowed(), let value = call("read_code", ["team": expectedTeam, "name": name])?["code"] as? String,
              value.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil else { return nil }
        return value
    }
    func suspendActions() { session.control("pause") }
    func resumeActions() { session.control("resume") }
    func close() { session.close() }
}
