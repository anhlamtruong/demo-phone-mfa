import Foundation

enum SourceAccountKind: String, Decodable { case thirdPartyOTP = "third_party_otp", unknown }
enum MigrationService: String, Codable { case github, facebook, google, unsupported }

struct SourceAccount: Decodable, Identifiable, Equatable {
    let id: String
    let source: AuthenticatorSource
    let issuer: String
    let account: String
    let selector: String
    let occurrence: Int
    let kind: SourceAccountKind
    let service: MigrationService
    var canSelect: Bool { kind == .thirdPartyOTP && service != .unsupported }
    var guidance: String {
        if kind == .unknown && issuer == "Unknown issuer" { return "Service name could not be identified. Review this entry on the phone before selecting it." }
        if kind == .unknown { return "Factor type not verified. Duo-managed factors need a separate setup path." }
        if service == .unsupported { return "This service does not have a verified migration adapter yet." }
        return "Requires setup at the service. Reading a Duo code does not export its secret."
    }
}

enum SourceInventoryStatus: String, Decodable { case ready, locked, needsTester = "needs_tester", unavailable }
struct SourceInventoryReport {
    let source: AuthenticatorSource
    let phoneReady: Bool
    let status: SourceInventoryStatus
    let accounts: [SourceAccount]
    var message: String {
        switch status {
        case .ready:
            if accounts.isEmpty { return "Duo has no accounts to select." }
            let supported = accounts.filter { $0.service != .unsupported }.count
            return "Read \(accounts.count) Duo entries. \(supported) match GitHub, Google or Facebook. Other or unidentified entries are not selected. No settings have changed."
        case .locked: return "Unlock Duo on your phone, then lock the phone for Mirroring and scan again."
        case .needsTester: return "The complete Duo account list could not be verified. Check the phone and scan again."
        case .unavailable: return "Phone connection was lost. Reconnect before scanning accounts again."
        }
    }
    private struct Event: Decodable {
        let type: String
        let source: AuthenticatorSource
        let phone_state: String
        let status: SourceInventoryStatus
        let reason: String
        let accounts: [SourceAccount]
    }
    static func parse(_ data: Data) throws -> SourceInventoryReport {
        guard data.count <= 65536, let text = String(data: data, encoding: .utf8) else { throw PhoneBridgeFailure.invalidResponse }
        let lines = text.split(separator: "\n").filter { $0.hasPrefix("ONBOARDING_EVENT:") }
        guard lines.count == 1 else { throw PhoneBridgeFailure.invalidResponse }
        let event = try JSONDecoder().decode(Event.self, from: Data(lines[0].dropFirst("ONBOARDING_EVENT:".count).utf8))
        let reasons: [SourceInventoryStatus: Set<String>] = [
            .ready: ["complete_inventory"], .locked: ["tester_unlock_required"],
            .needsTester: ["source_not_verified", "inventory_incomplete"], .unavailable: ["phone_not_ready"]]
        guard event.type == "inventory", event.source == .duo, ["ready", "unavailable"].contains(event.phone_state),
              reasons[event.status]?.contains(event.reason) == true, event.accounts.count <= 500,
              event.status == .ready || event.accounts.isEmpty else { throw PhoneBridgeFailure.invalidResponse }
        guard event.phone_state == "ready" else {
            return SourceInventoryReport(source: .duo, phoneReady: false, status: .unavailable, accounts: [])
        }
        var occurrences: [String: Int] = [:]
        for (index, account) in event.accounts.enumerated() {
            guard account.id == "duo-\(index + 1)", account.source == .duo,
                  safeLabel(account.issuer), safeLabel(account.account), account.occurrence > 0 else { throw PhoneBridgeFailure.invalidResponse }
            let key = account.issuer + "\u{0}" + account.account
            occurrences[key, default: 0] += 1
            guard occurrences[key] == account.occurrence else { throw PhoneBridgeFailure.invalidResponse }
            let suffix = " :: " + account.account + (account.occurrence == 1 ? "" : " #\(account.occurrence)")
            guard account.selector.hasSuffix(suffix), account.selector.count <= 450,
                  !account.selector.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { throw PhoneBridgeFailure.invalidResponse }
            let title = String(account.selector.dropLast(suffix.count))
            let isThirdParty = title.range(of: #"Third-Party$"#, options: [.regularExpression, .caseInsensitive]) != nil
            let issuer = title.replacingOccurrences(of: #"(?:\s*[-–—]\s*)?Third-Party$"#, with: "", options: [.regularExpression, .caseInsensitive]).trimmingCharacters(in: .whitespaces)
            let unidentified = issuer.isEmpty && isThirdParty && account.issuer == "Unknown issuer" && account.kind == .unknown
            guard (unidentified || (issuer == account.issuer && isThirdParty == (account.kind == .thirdPartyOTP))),
                  account.service == (MigrationService(rawValue: issuer.lowercased()) ?? .unsupported) else { throw PhoneBridgeFailure.invalidResponse }
        }
        return SourceInventoryReport(source: .duo, phoneReady: true, status: event.status, accounts: event.accounts)
    }
    private static func safeLabel(_ label: String) -> Bool {
        !label.isEmpty && label.count <= 200 && label.trimmingCharacters(in: .whitespacesAndNewlines) == label &&
        !label.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) } &&
        label.range(of: #"\b[0-9]{6,8}\b|otpauth(?:-migration)?://|\b(?:secret|passcode)\b"#, options: [.regularExpression, .caseInsensitive]) == nil
    }
}
