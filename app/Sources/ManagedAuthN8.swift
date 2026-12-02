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
                    if let reason = response["reason"] as? String {
                        FlowLog.shared.record(.managedBrowser, reason: reason, counts: ["status": 0])
                    }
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
    func assignRecordGroup(run: AuthN8BrowserRun, name: String, group: AuthN8RecordGroup, expectedTeam: String, allowed: () -> Bool) -> Bool {
        run == binding && allowed() && call("assign_group", ["team": expectedTeam, "name": name,
            "group": ["id": group.id.uuidString.lowercased(), "name": group.name]])?["ok"] as? Bool == true
    }
    func suspendActions() { session.control("pause") }
    func resumeActions() { session.control("resume") }
    func close() { session.close() }
    func sourceDriver(run: SourceBrowserRun) -> SourceEnrollmentDriving? {
        started ? ManagedSourceDriver(session: session, run: run) : nil
    }
}

private final class ManagedSourceDriver: SourceEnrollmentDriving {
    private let session: ManagedAuthN8Session
    private let run: SourceBrowserRun
    private let context = UUID()
    private var opened = false
    private var openAttempted = false
    private var planner: ScenePlanning?
    init(session: ManagedAuthN8Session, run: SourceBrowserRun) { self.session = session; self.run = run }
    private func call(_ op: String, _ fields: [String: Any] = [:]) -> [String: Any]? {
        var fields = fields; fields["run"] = run.id.uuidString.lowercased()
        return try? session.request("source_" + op, fields)
    }
    private func page(_ result: [String: Any]?) -> SourceSignInPage {
        guard let result = result, let state = result["state"] as? String else { return .waiting }
        switch state {
        case "form": return (result["kind"] as? String).flatMap(SourceFormKind.init(rawValue:)).map { .form($0, context: context) } ?? .waiting
        case "email_verification": return .emailVerification
        case "session": return .sessionPresent
        case "mfa": return .mfaSettings
        case "identity": return .identity(matches: result["matches"] as? Bool == true)
        case "observed_identity": return (result["identity"] as? String).map { .observedIdentity($0) } ?? .waiting
        case "attention": return .needsAttention((result["issue"] as? String).flatMap(SourceSignInIssue.init(rawValue:)) ?? .unsupportedStep)
        default: return .waiting
        }
    }
    func observe(run: SourceBrowserRun, expectedIdentity: String) -> SourceSignInPage {
        guard run == self.run else { return .needsAttention(.contextChanged) }
        if !openAttempted {
            openAttempted = true
            var fields: [String: Any] = ["service": run.service.rawValue, "url": run.startURL.absoluteString]
            if let workspace = run.workspaceHost { fields["workspace_host"] = workspace }
            if let aws = run.awsAccount { fields["aws_account"] = ["kind": aws.kind.rawValue, "accountID": aws.accountID, "username": aws.username] }
            opened = call("open", fields)?["ok"] as? Bool == true
        }
        guard opened else { return .waiting }
        return page(call("observe", ["identity": expectedIdentity]))
    }
    func focus(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { run == self.run && allowed() && call("focus")?["ok"] as? Bool == true }
    func approveSharedMetaAccount(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        run == self.run && allowed() && call("approve_meta_scope")?["ok"] as? Bool == true
    }
    func requestPasswordSetup(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        guard run == self.run, run.service == .slack, allowed() else { return false }
        session.control("resume")
        defer { session.control("pause") }
        return call("password_setup")?["ok"] as? Bool == true
    }
    func setPlanner(_ planner: ScenePlanning) { self.planner = planner }
    func recoverUnknown(run: SourceBrowserRun, allowed: @escaping () -> Bool) -> Bool {
        guard run == self.run, allowed(), let planner = planner, let response = call("plan_controls"),
              let raw = response["screen_id"] as? String, let screen = UUID(uuidString: raw),
              let data = try? JSONSerialization.data(withJSONObject: response["controls"] ?? []),
              let controls = try? JSONDecoder().decode([SceneControl].self, from: data),
              let id = planner.choose(screen: screen, controls: controls, allowed: allowed), allowed() else { return false }
        let result = call("apply_plan", ["screen_id":raw,"control_id":id])?["ok"] as? Bool == true
        FlowLog.shared.record(.aiPlan, service: run.service, run: run.id, reason: result ? "success" : "failed")
        return result
    }
    func submit(_ kind: SourceFormKind, values: [String], run: SourceBrowserRun, context: UUID, allowed: () -> Bool) -> Bool {
        run == self.run && context == self.context && allowed() && call("submit", ["kind": kind.rawValue, "values": values])?["ok"] as? Bool == true
    }
    func navigate(to url: URL, run: SourceBrowserRun, allowed: () -> Bool) -> Bool { run == self.run && allowed() && run.permits(url) && call("navigate", ["url": url.absoluteString])?["ok"] as? Bool == true }
    func clearTransientPassword(run: SourceBrowserRun) { if run == self.run { _ = call("clear") } }
    func prepareCredentialRetry(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        run == self.run && allowed() && call("prepare_credential_retry")?["ok"] as? Bool == true
    }
    func openAuthenticator(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { run == self.run && allowed() && call("authenticator")?["ok"] as? Bool == true }
    func nextSetupStep(run: SourceBrowserRun, allowed: () -> Bool) -> Bool { run == self.run && allowed() && call("next")?["ok"] as? Bool == true }
    func prepareConfirmation(run: SourceBrowserRun, materialDigest: String, allowed: () -> Bool) -> Bool {
        run == self.run && allowed() && call("prepare_confirmation", ["material_digest": materialDigest])?["ok"] as? Bool == true
    }
    func observeSetup(run: SourceBrowserRun) -> SourceSetupObservation {
        guard run == self.run, let result = call("setup") else { return .needsTester }
        if result["state"] as? String == "accepted" { return .accepted }
        if result["state"] as? String == "material", let uri = result["uri"] as? String,
           let material = try? AuthenticatorMaterial(uri: uri, service: run.service) { return .material(material) }
        if result["state"] as? String == "confirmation", let digest = result["material_digest"] as? String,
           digest.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil { return .confirmation(materialDigest: digest) }
        if case .form = page(result) { return .signIn(page(result)) }
        if page(result) == .emailVerification { return .signIn(.emailVerification) }
        return .waiting
    }
    func confirmationContains(code: String, run: SourceBrowserRun) -> Bool { run == self.run && call("contains", ["code": code])?["matches"] as? Bool == true }
    func confirmationCodeCount(run: SourceBrowserRun) -> Int { run.service == .aws ? 2 : 1 }
    func confirmationContains(codes: [String], run: SourceBrowserRun) -> Bool {
        run == self.run && call("contains_codes", ["codes": codes])?["matches"] as? Bool == true
    }
    func fillConfirmationCodes(_ codes: [String], run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        run == self.run && allowed() && call("fill_confirmation_codes", ["codes": codes])?["ok"] as? Bool == true
    }
    func confirmationLockedForSave(run: SourceBrowserRun) -> Bool { run == self.run && call("confirmation_locked")?["locked"] as? Bool == true }
    func saveConfirmation(run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        run == self.run && allowed() && call("save_confirmation")?["ok"] as? Bool == true
    }
    func fillConfirmationCode(_ code: String, run: SourceBrowserRun, allowed: () -> Bool) -> Bool {
        run == self.run && allowed() && call("fill_confirmation", ["code": code])?["ok"] as? Bool == true
    }
    func suspendActions() { session.control("pause") }
    func resumeActions() { session.control("resume") }
}
