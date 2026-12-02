import Foundation

private func pump() { RunLoop.main.run(until: Date().addingTimeInterval(0.025)) }
private func eventually(_ predicate: () -> Bool) {
    let until = Date().addingTimeInterval(6)
    while !predicate() && Date() < until { pump() }
    precondition(predicate(), "Phone fixture did not complete")
}
private func sourceReport() -> SourceDiscoveryReport {
    let data = Data(#"ONBOARDING_EVENT:{"type":"sources","phone_state":"ready","sources":[{"id":"duo","status":"detected","reason":"app_identity_verified"},{"id":"microsoft","status":"locked","reason":"tester_unlock_required"},{"id":"google","status":"not_installed","reason":"app_library_no_results"}]}"#.utf8)
    return try! SourceDiscoveryReport.parse(data)
}
private final class FakePhoneRequest: PhoneOperationRequest {
    var cancelled = false
    func cancel() { cancelled = true }
}
private final class FakePhoneBridge: PhoneOnboarding {
    var probes: [(FakePhoneRequest, (Result<PhoneConnectionReport, PhoneBridgeFailure>) -> Void)] = []
    var scans: [(FakePhoneRequest, (Result<SourceDiscoveryReport, PhoneBridgeFailure>) -> Void)] = []
    func connection(completion: @escaping (Result<PhoneConnectionReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        let request = FakePhoneRequest(); probes.append((request, completion)); return request
    }
    func discover(skipping: Set<AuthenticatorSource>, completion: @escaping (Result<SourceDiscoveryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        let request = FakePhoneRequest(); scans.append((request, completion)); return request
    }
    func respond(_ index: Int, _ state: PhoneConnectionState) { probes[index].1(.success(PhoneConnectionReport(state: state))) }
}

@main
struct PhoneConnectionTests {
    static func main() throws {
        try parserTests()
        monitorTests()
        viewModelTests()
        autoOpenTests()
        try nativeQueueTests()
        try bundledRuntimeTests()
        print("PASS: phone freshness, disconnect, cancellation, late replies, read-only probe and serialized owned subprocesses")
    }
    static func parserTests() throws {
        for state in ["ready", "blocked", "no-window", "not-running", "unavailable", "iphone-in-use", "connecting", "authentication-required", "not-visible"] {
            let value = try PhoneConnectionReport.parse(Data(("ONBOARDING_EVENT:{\"type\":\"phone_state\",\"state\":\"" + state + "\"}\n").utf8))
            precondition(value.state.rawValue == state)
        }
        let good = "ONBOARDING_EVENT:{\"type\":\"phone_state\",\"state\":\"ready\"}\n"
        for invalid in [good + good, "ONBOARDING_EVENT:{\"type\":\"phone_state\",\"state\":\"unexpected\"}",
                        "ONBOARDING_EVENT:{\"type\":\"sources\",\"state\":\"ready\"}", String(repeating: "x", count: 65537)] {
            do { _ = try PhoneConnectionReport.parse(Data(invalid.utf8)); preconditionFailure("Invalid phone state accepted") } catch {}
        }
    }
    static func autoOpenTests() {
        var running = false
        var launches: [(Bool) -> Void] = []
        let phone = FakePhoneBridge()
        let actions = PhoneMirroringActions(isRunning: { running }, open: { launches.append($0) })
        let vm = DemoViewModel(phoneBridge: phone, phoneMirroring: actions)
        vm.startPollingChecks()
        precondition(launches.isEmpty && !vm.openingMirroring,
                     "Permission polling must not open the later phone step")
        vm.openPhoneMirroring()
        precondition(launches.count == 1 && vm.openingMirroring)
        vm.stopPollingChecks()
        vm.startPollingChecks()
        precondition(launches.count == 1, "Do not repeatedly launch Mirroring during polling or resume")
        launches[0](false); pump()
        precondition(vm.phoneSetupStatus.contains("could not be opened") && !vm.iphoneConnected)
        running = true
        vm.refreshChecks()
        precondition(!vm.phoneSetupStatus.contains("could not be opened"), "An external successful launch clears the stale failure")
        vm.stopPollingChecks()
        precondition(phone.scans.isEmpty)
        precondition(PhoneConnectionState.iPhoneInUse.message.contains("Lock your iPhone"))
        precondition(PhoneConnectionState.iPhoneInUse.message.contains("Waiting"))
        precondition(PhoneConnectionState.notVisible.message.contains("this desktop"))
        var existingLaunches = 0
        let existing = DemoViewModel(phoneBridge: FakePhoneBridge(),
            phoneMirroring: PhoneMirroringActions(isRunning: { true }, open: { _ in existingLaunches += 1 }))
        existing.startPollingChecks()
        existing.stopPollingChecks()
        existing.startPollingChecks()
        existing.stopPollingChecks()
        precondition(existingLaunches == 0, "Polling must not pull an existing Mirroring window over permission setup")
        existing.openPhoneMirroring()
        precondition(existingLaunches == 1, "The phone step can bring an existing Mirroring window forward")
    }
    static func monitorTests() {
        let client = FakePhoneBridge()
        var now = Date(timeIntervalSince1970: 1000)
        let monitor = PhoneConnectionMonitor(client: client, clock: { now })
        monitor.tick(canObserve: true, busy: false)
        precondition(client.probes.isEmpty, "Construction must not start a phone operation")
        monitor.start()
        monitor.tick(canObserve: false, busy: false)
        precondition(client.probes.isEmpty && !monitor.isReady && monitor.state == .prerequisites)
        monitor.tick(canObserve: true, busy: false)
        monitor.tick(canObserve: true, busy: false)
        precondition(client.probes.count == 1, "Do not queue overlapping heartbeat requests")
        client.respond(0, .ready); pump()
        precondition(monitor.isReady)
        now = now.addingTimeInterval(6)
        monitor.tick(canObserve: true, busy: false)
        precondition(client.probes.count == 2 && monitor.isReady)
        now = now.addingTimeInterval(15)
        monitor.tick(canObserve: true, busy: false)
        precondition(!monitor.isReady && monitor.state == .stale, "A hung new probe cannot preserve old green readiness")
        client.respond(1, .blocked); pump()
        precondition(!monitor.isReady && monitor.state == .observed(.blocked))
        now = now.addingTimeInterval(6)
        monitor.tick(canObserve: true, busy: false)
        monitor.suspendForDiscovery()
        precondition(client.probes[2].0.cancelled && monitor.state == .discovering)
        client.respond(2, .ready); pump()
        precondition(!monitor.isReady && monitor.state == .discovering, "Ignore a cancelled probe during discovery")
        monitor.recordDiscovery(sourceReport())
        precondition(monitor.isReady)
        monitor.tick(canObserve: true, busy: false)
        precondition(client.probes.count == 3, "A final discovery observation is fresh evidence")
        now = now.addingTimeInterval(6)
        monitor.tick(canObserve: true, busy: false)
        monitor.stop()
        precondition(client.probes[3].0.cancelled)
        client.respond(3, .ready); monitor.recordDiscovery(sourceReport()); pump()
        precondition(!monitor.isReady && monitor.state == .unknown, "Closed UI must not revive from a late observation")
        precondition(client.scans.isEmpty, "Connection recovery must not launch authenticator discovery")
    }
    static func viewModelTests() {
        let client = FakePhoneBridge()
        let vm = DemoViewModel(phoneBridge: client)
        precondition(client.probes.isEmpty && client.scans.isEmpty)
        vm.accessibilityOK = true; vm.screenRecordingOK = true; vm.mirroringOpen = true
        vm.discoverSources()
        precondition(client.scans.isEmpty && vm.canCheckPhone && !vm.canDiscoverSources)
        vm.checkPhoneConnection()
        client.respond(0, .notVisible); pump()
        precondition(!vm.canDiscoverSources && vm.phoneNeedsDisplay && vm.phoneSetupStatus.contains("this desktop"))
        vm.checkPhoneConnection()
        client.respond(1, .ready); pump()
        vm.discoverSources()
        precondition(vm.sourceScanRunning && client.scans.count == 1)
        client.scans[0].1(.success(sourceReport())); pump()
        precondition(vm.iphoneConnected && !vm.sourceScanRunning && vm.sourceResults[2].status == .notInstalled)
        vm.suspendVisibleWork()
        precondition(!vm.iphoneConnected && vm.sourceResults.allSatisfy { $0.status == .unavailable },
                     "Losing freshness also invalidates old missing-app skips")
        vm.discoverSources()
        precondition(client.scans.count == 1, "A stale phone cannot start another scan")
        vm.checkPhoneConnection()
        client.respond(2, .ready); pump()
        vm.discoverSources()
        precondition(client.scans.count == 2 && vm.sourceScanRunning)
        vm.suspendVisibleWork()
        precondition(client.scans[1].0.cancelled && !vm.sourceScanRunning)
        client.scans[1].1(.success(sourceReport())); pump()
        precondition(!vm.iphoneConnected && vm.sourceResults.isEmpty, "A hidden/cancelled view cannot accept a late scan")
    }
    private static func nativeFixture(mode: String) throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("mfa-phone-" + UUID().uuidString)
        let bin = root.appendingPathComponent("venv/bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let appPython = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("MFADemo/venv/bin/python").path
        let python = [appPython, "/usr/bin/python3"].first { FileManager.default.isExecutableFile(atPath: $0) }!
        try FileManager.default.createSymbolicLink(atPath: bin.appendingPathComponent("python").path, withDestinationPath: python)
        let script = #"""
import json, os, sys, time
from pathlib import Path
root = Path(__file__).parent
assert all(os.environ.get(k) == v for k,v in {"DO_NOT_TRACK":"1", "PHONE_HARNESS_TELEMETRY":"0", "PHONE_HARNESS_PLATFORM":"ios", "PHONE_HARNESS_BACKGROUND":"0"}.items())
mode = (root / "mode").read_text()
if sys.argv[-1] == "--check-phone":
    (root / "probe_started").touch()
    if mode == "overflow":
        print("PUBLIC_FIXTURE_ONLY" * 10000, flush=True)
    elif mode == "timeout":
        print('ONBOARDING_EVENT:{"type":"error","code":"readiness_timeout"}', flush=True)
        sys.exit(1)
    else:
        until = time.monotonic() + 3
        while not (root / "release").exists() and time.monotonic() < until:
            time.sleep(0.01)
        print('ONBOARDING_EVENT:{"type":"phone_state","state":"ready"}', flush=True)
else:
    (root / "scan_started").touch()
    sources = [{"id":"duo","status":"detected","reason":"app_identity_verified"},{"id":"microsoft","status":"locked","reason":"tester_unlock_required"},{"id":"google","status":"not_installed","reason":"app_library_no_results"}]
    if mode == "skip":
        assert sys.argv[1:] == ["--discover-sources", "--skip-source", "microsoft"]
        sources[1].update(status="skipped", reason="tester_skipped")
    print("ONBOARDING_EVENT:" + json.dumps({"type":"sources", "phone_state":"ready", "sources":sources}), flush=True)
"""#
        try script.write(to: root.appendingPathComponent("onboarding.py"), atomically: true, encoding: .utf8)
        try mode.write(to: root.appendingPathComponent("mode"), atomically: true, encoding: .utf8)
        return root
    }
    static func nativeQueueTests() throws {
        let root = try nativeFixture(mode: "hold")
        defer { try? FileManager.default.removeItem(at: root) }
        let client = NativePhoneOnboardingClient(base: root)
        var probeCancelled = false, scanReady = false
        let probe = client.connection { if case .failure(.cancelled) = $0 { probeCancelled = true } }
        eventually { FileManager.default.fileExists(atPath: root.appendingPathComponent("probe_started").path) }
        client.discover(skipping: []) { if case .success(let report) = $0 { scanReady = report.phoneReady } }
        pump()
        precondition(!FileManager.default.fileExists(atPath: root.appendingPathComponent("scan_started").path))
        probe.cancel()
        eventually { probeCancelled && scanReady }

        let queuedRoot = try nativeFixture(mode: "hold")
        defer { try? FileManager.default.removeItem(at: queuedRoot) }
        let queuedClient = NativePhoneOnboardingClient(base: queuedRoot)
        var ready = false, cancelled = false
        queuedClient.connection { if case .success(let value) = $0 { ready = value.state == .ready } }
        eventually { FileManager.default.fileExists(atPath: queuedRoot.appendingPathComponent("probe_started").path) }
        let queued = queuedClient.discover(skipping: []) { if case .failure(.cancelled) = $0 { cancelled = true } }
        queued.cancel()
        try Data().write(to: queuedRoot.appendingPathComponent("release"))
        eventually { ready && cancelled }
        precondition(!FileManager.default.fileExists(atPath: queuedRoot.appendingPathComponent("scan_started").path),
                     "A cancelled queued operation must never launch")

        for (mode, expected) in [("overflow", PhoneBridgeFailure.invalidResponse), ("timeout", .timedOut)] {
            let fixture = try nativeFixture(mode: mode)
            defer { try? FileManager.default.removeItem(at: fixture) }
            var failure: PhoneBridgeFailure?
            NativePhoneOnboardingClient(base: fixture).connection { if case .failure(let error) = $0 { failure = error } }
            eventually { failure != nil }
            precondition(failure == expected)
        }
        var missing = false
        NativePhoneOnboardingClient(base: root.appendingPathComponent("missing")).connection {
            if case .failure(.componentUnavailable) = $0 { missing = true }
        }
        eventually { missing }
    }
    static func bundledRuntimeTests() throws {
        let root = try nativeFixture(mode: "hold")
        defer { try? FileManager.default.removeItem(at: root) }
        let bin = root.appendingPathComponent("python/bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let original = root.appendingPathComponent("venv/bin/python").resolvingSymlinksInPath()
        try FileManager.default.createSymbolicLink(at: bin.appendingPathComponent("python3"), withDestinationURL: original)
        try FileManager.default.copyItem(at: root.appendingPathComponent("onboarding.py"), to: root.appendingPathComponent("entry.py"))
        try Data().write(to: root.appendingPathComponent("release"))
        var ready = false
        NativePhoneOnboardingClient(base: root.appendingPathComponent("no-host-runtime"), runtimeRoot: root).connection {
            if case .success(let report) = $0 { ready = report.state == .ready }
        }
        eventually { ready }
        try "skip".write(to: root.appendingPathComponent("mode"), atomically: true, encoding: .utf8)
        var skipped = false
        NativePhoneOnboardingClient(base: root.appendingPathComponent("no-host-runtime"), runtimeRoot: root)
            .discover(skipping: [.microsoft]) {
                if case .success(let report) = $0 { skipped = report.sources[1].status == .skipped }
            }
        eventually { skipped }
        try FileManager.default.removeItem(at: root.appendingPathComponent("entry.py"))
        var missing = false
        NativePhoneOnboardingClient(base: root, runtimeRoot: root).connection {
            if case .failure(.componentUnavailable) = $0 { missing = true }
        }
        eventually { missing }
    }
}
