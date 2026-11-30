import Foundation

private func account(_ index: Int = 1, occurrence: Int = 1, thirdParty: Bool = true) -> [String: Any] {
    ["id": "duo-\(index)", "source": "duo", "issuer": thirdParty ? "GitHub" : "University",
     "account": "fixture@example.invalid", "selector": (thirdParty ? "GitHub - Third-Party" : "University") + " :: fixture@example.invalid" + (occurrence > 1 ? " #\(occurrence)" : ""),
     "occurrence": occurrence, "kind": thirdParty ? "third_party_otp" : "unknown", "service": thirdParty ? "github" : "unsupported"]
}
private func event(_ accounts: [[String: Any]], phone: String = "ready") throws -> Data {
    let data = try JSONSerialization.data(withJSONObject: ["type": "inventory", "source": "duo", "status": "ready",
        "reason": "complete_inventory", "phone_state": phone, "accounts": accounts])
    return Data("ONBOARDING_EVENT:".utf8) + data
}
private func pump() { RunLoop.main.run(until: Date().addingTimeInterval(0.04)) }
private final class InventoryRequest: PhoneOperationRequest {
    var cancelled = false
    func cancel() { cancelled = true }
}
private final class InventoryBridge: PhoneOnboarding {
    var requests: [(InventoryRequest, (Result<SourceInventoryReport, PhoneBridgeFailure>) -> Void)] = []
    func connection(completion: @escaping (Result<PhoneConnectionReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        completion(.success(PhoneConnectionReport(state: .ready))); return InventoryRequest()
    }
    func discover(skipping: Set<AuthenticatorSource>, completion: @escaping (Result<SourceDiscoveryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest { InventoryRequest() }
    func inventory(source: AuthenticatorSource, completion: @escaping (Result<SourceInventoryReport, PhoneBridgeFailure>) -> Void) -> PhoneOperationRequest {
        let request = InventoryRequest()
        requests.append((request, completion))
        return request
    }
}

@main
struct SourceInventoryTests {
    static func main() throws {
        let valid = try event([account(), account(2, occurrence: 2), account(3, thirdParty: false)])
        let report = try SourceInventoryReport.parse(valid)
        precondition(report.accounts.count == 3 && report.accounts[0].canSelect)
        precondition(report.accounts[1].selector.hasSuffix("#2") && !report.accounts[2].canSelect)
        var unknown = account()
        unknown["issuer"] = "Unknown issuer"; unknown["kind"] = "unknown"; unknown["service"] = "unsupported"
        unknown["selector"] = "Third-Party :: fixture@example.invalid"
        let unidentified = try SourceInventoryReport.parse(event([unknown]))
        precondition(!unidentified.accounts[0].canSelect && unidentified.accounts[0].guidance.contains("could not be identified"))
        let lost = try SourceInventoryReport.parse(event([account()], phone: "unavailable"))
        precondition(lost.accounts.isEmpty)
        for (key, value) in [("account", "123456"), ("service", "google"), ("selector", "GitHub :: wrong"), ("id", "duo-2")] {
            var invalid = account(); invalid[key] = value
            do { _ = try SourceInventoryReport.parse(event([invalid])); preconditionFailure("Invalid inventory accepted") }
            catch {}
        }
        do { _ = try SourceInventoryReport.parse(valid + valid); preconditionFailure("Duplicate events accepted") } catch {}
        viewModelTests(report)
        print("PASS: account identity, duplicate occurrences, factor classification, privacy and connection-loss inventory guards")
    }
    static func viewModelTests(_ report: SourceInventoryReport) {
        let bridge = InventoryBridge()
        let vm = DemoViewModel(phoneBridge: bridge)
        vm.accessibilityOK = true; vm.screenRecordingOK = true; vm.mirroringOpen = true
        vm.checkPhoneConnection(); pump()
        vm.sourceResults = [SourceAvailability(id: .duo, status: .detected, reason: "app_identity_verified")]
        precondition(vm.canReadAccounts(from: .duo) && !vm.canReadAccounts(from: .microsoft))
        vm.readSourceAccounts(.duo)
        precondition(vm.inventoryRunning && bridge.requests.count == 1 && !vm.canDiscoverSources)
        vm.readSourceAccounts(.duo)
        precondition(bridge.requests.count == 1, "Do not overlap inventory requests")
        bridge.requests[0].1(.success(report)); pump()
        precondition(vm.inventoryAccounts.count == 3 && vm.iphoneConnected)
        vm.toggleSourceAccount("duo-1"); vm.toggleSourceAccount("duo-3")
        precondition(vm.selectedSourceAccountIDs == ["duo-1"], "Unknown factors cannot be silently selected")
        precondition(vm.migrationCheckpoint == nil, "Inventory must not start a migration without plan review")
        vm.readSourceAccounts(.duo)
        precondition(vm.selectedSourceAccountIDs.isEmpty && bridge.requests.count == 2)
        vm.cancelAccountInventory()
        precondition(bridge.requests[1].0.cancelled && !vm.inventoryRunning)
        bridge.requests[1].1(.success(report)); pump()
        precondition(vm.inventoryAccounts.isEmpty && !vm.iphoneConnected, "Ignore late/cancelled scan results")
    }
}
