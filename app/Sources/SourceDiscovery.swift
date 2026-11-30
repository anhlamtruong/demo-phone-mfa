import Foundation
import SwiftUI

enum AuthenticatorSource: String, Codable, CaseIterable, Identifiable {
    case duo, microsoft, google
    var id: String { rawValue }
    var name: String {
        switch self {
        case .duo: return "Duo Mobile"
        case .microsoft: return "Microsoft Authenticator"
        case .google: return "Google Authenticator"
        }
    }
}

enum SourceAvailabilityStatus: String, Decodable {
    case detected, notInstalled = "not_installed", needsTester = "needs_tester", locked, unavailable
    var label: String {
        switch self {
        case .detected: return "Detected"
        case .notInstalled: return "Skipped — not installed"
        case .needsTester: return "Needs tester check"
        case .locked: return "Unlock on your phone"
        case .unavailable: return "Phone connection required"
        }
    }
}

struct SourceAvailability: Decodable, Identifiable {
    let id: AuthenticatorSource
    let status: SourceAvailabilityStatus
    let reason: String
}

struct SourceDiscoveryReport {
    let phoneReady: Bool
    let sources: [SourceAvailability]

    enum InvalidReport: Error { case invalid, unavailable }
    private struct Event: Decodable {
        let type: String
        let phone_state: String?
        let sources: [SourceAvailability]?
    }
    static func parse(_ data: Data) throws -> SourceDiscoveryReport {
        guard let text = String(data: data, encoding: .utf8) else { throw InvalidReport.invalid }
        let events = text.split(separator: "\n").filter { $0.hasPrefix("ONBOARDING_EVENT:") }
        guard events.count == 1 else { throw InvalidReport.invalid }
        let json = Data(events[0].dropFirst("ONBOARDING_EVENT:".count).utf8)
        let event = try JSONDecoder().decode(Event.self, from: json)
        guard event.type == "sources", let sources = event.sources,
              sources.map(\.id) == AuthenticatorSource.allCases,
              event.phone_state == "ready" || event.phone_state == "unavailable" else { throw InvalidReport.unavailable }
        let reasons: [SourceAvailabilityStatus: Set<String>] = [
            .detected: ["app_identity_verified"], .notInstalled: ["app_library_no_results"],
            .locked: ["tester_unlock_required"], .unavailable: ["phone_not_ready"],
            .needsTester: ["app_library_not_verified", "search_changed", "search_result_uncertain",
                "app_identity_not_verified", "phone_observation_failed"]
        ]
        guard sources.allSatisfy({ reasons[$0.status]?.contains($0.reason) == true }) else { throw InvalidReport.invalid }
        let ready = event.phone_state == "ready"
        return SourceDiscoveryReport(phoneReady: ready, sources: sources.map { source in
            if !ready && source.status == .detected {
                return SourceAvailability(id: source.id, status: .unavailable, reason: "phone_not_ready")
            }
            return source
        })
    }
}

struct SourcesView: View {
    @ObservedObject var vm: DemoViewModel
    var body: some View {
        VStack(spacing: 18) {
            Text("Choose authenticators")
                .font(.system(size: 25, weight: .bold))
            Text("Watch your phone while the app checks installed authenticators.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if vm.sourceScanRunning { ProgressView() }
            ForEach(AuthenticatorSource.allCases) { source in
                HStack {
                    Text(source.name).fontWeight(.medium)
                    Spacer()
                    if let result = vm.sourceResults.first(where: { $0.id == source }) {
                        Text(result.status.label)
                            .foregroundStyle(result.status == .detected ? Color.green : Color.secondary)
                    } else {
                        Text(vm.sourceScanRunning ? "Checking…" : "Not checked")
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(12)
                .background(Color(nsColor: .controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            Text(vm.sourceScanMessage)
                .font(.system(size: 13))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Spacer()
            if vm.sourceScanRunning {
                Button("Cancel Scan") { vm.cancelSourceScan() }
            } else {
                Button("Check Again") { vm.discoverSources() }
                Button("Back to Setup") { vm.screen = .setup }
            }
        }
        .padding(28)
    }
}
