import Foundation

@main
struct SourceDiscoveryTests {
    static func bytes(_ object: [String: Any]) throws -> Data {
        let json = try JSONSerialization.data(withJSONObject: object)
        return Data("ONBOARDING_EVENT:".utf8) + json + Data("\n".utf8)
    }
    static func fixture() -> [String: Any] {
        ["type": "sources", "phone_state": "ready", "sources": [
            ["id": "duo", "status": "detected", "reason": "app_identity_verified"],
            ["id": "microsoft", "status": "locked", "reason": "tester_unlock_required"],
            ["id": "google", "status": "not_installed", "reason": "app_library_no_results"]]]
    }
    static func rejects(_ data: Data) {
        do { _ = try SourceDiscoveryReport.parse(data); preconditionFailure("Invalid discovery was accepted") }
        catch {}
    }
    static func main() throws {
        let valid = try bytes(fixture())
        let report = try SourceDiscoveryReport.parse(valid)
        precondition(report.phoneReady && report.sources.count == 3)
        precondition(report.sources[1].status == .locked)
        precondition(report.sources[2].status == .notInstalled)
        var lost = fixture()
        lost["phone_state"] = "unavailable"
        let disconnected = try SourceDiscoveryReport.parse(bytes(lost))
        precondition(!disconnected.phoneReady && disconnected.sources[0].status == .unavailable)
        precondition(disconnected.sources.allSatisfy { $0.status == .unavailable })
        var skipped = lost
        var chosenSources = skipped["sources"] as! [[String: String]]
        chosenSources[1] = ["id": "microsoft", "status": "skipped", "reason": "tester_skipped"]
        skipped["sources"] = chosenSources
        rejects(try bytes(skipped))
        let chosen = try SourceDiscoveryReport.parse(bytes(skipped), skipped: [.microsoft])
        precondition(chosen.sources[1].status == .skipped && chosen.sources[0].status == .unavailable)
        rejects(valid + valid)
        rejects(Data("ONBOARDING_EVENT:{\"type\":\"error\",\"code\":\"discovery_timeout\"}\n".utf8))
        rejects(Data("ACCOUNTS:[\"untrusted\"]".utf8))
        for replacement in [
            ["id": "duo", "status": "not_installed", "reason": "phone_observation_failed"],
            ["id": "duo", "status": "detected", "reason": "app_library_no_results"],
            ["id": "unknown", "status": "detected", "reason": "app_identity_verified"]
        ] {
            var invalid = fixture()
            var sources = invalid["sources"] as! [[String: String]]
            sources[0] = replacement
            invalid["sources"] = sources
            rejects(try bytes(invalid))
        }
        let vm = DemoViewModel()
        vm.toggleSourceSkipped(.microsoft)
        precondition(vm.skippedSources == [.microsoft] && vm.sourceResults[0].status == .skipped)
        vm.sourceScanRunning = true
        vm.toggleSourceSkipped(.microsoft)
        precondition(vm.skippedSources == [.microsoft], "Cannot change selection during a scan")
        vm.cancelSourceScan()
        precondition(!vm.sourceScanRunning && !vm.iphoneConnected)
        precondition(vm.sourceScanMessage.contains("cancelled"))
        precondition(vm.sourceResults[0].status == .skipped, "Connection invalidation must preserve tester choices")
        vm.toggleSourceSkipped(.microsoft)
        precondition(vm.skippedSources.isEmpty && vm.sourceResults.isEmpty)
        print("PASS: native discovery protocol, disconnect, missing/error distinction and cancellation state")
    }
}
