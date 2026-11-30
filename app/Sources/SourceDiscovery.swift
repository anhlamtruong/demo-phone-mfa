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
    case detected, notInstalled = "not_installed", needsTester = "needs_tester", locked, unavailable, skipped
    var label: String {
        switch self {
        case .detected: return "Detected"
        case .notInstalled: return "Skipped — not installed"
        case .needsTester: return "Needs tester check"
        case .locked: return "Unlock on your phone"
        case .unavailable: return "Phone connection required"
        case .skipped: return "Skipped by tester"
        }
    }
}

struct SourceAvailability: Decodable, Identifiable {
    let id: AuthenticatorSource
    let status: SourceAvailabilityStatus
    let reason: String
    var guidance: String {
        switch reason {
        case "app_identity_verified": return "App identity verified on the phone."
        case "app_library_no_results": return "Confirmed missing in App Library; this source is skipped."
        case "tester_unlock_required": return "Unlock this authenticator on your phone, then return to Mirroring."
        case "tester_skipped": return "Skipped for this session. The app will not open this authenticator. You can include it again below."
        case "phone_not_ready": return "Restore the phone connection before checking this app."
        case "app_library_not_verified": return "The app could not identify App Library. Open App Library on the phone and try again."
        case "search_changed": return "The phone's search changed during the check. Try again while the phone is idle."
        case "search_result_uncertain": return "The search result could not be identified safely. Open this authenticator and try again."
        case "app_identity_not_verified": return "The opened screen did not confirm this authenticator's identity."
        case "inventory_incomplete": return "The complete account list could not be verified. Check this app again before reading accounts."
        default: return "The phone screen could not be read. Check Mirroring and try again."
        }
    }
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
    static func parse(_ data: Data, skipped: Set<AuthenticatorSource> = []) throws -> SourceDiscoveryReport {
        guard data.count <= 65536, let text = String(data: data, encoding: .utf8) else { throw InvalidReport.invalid }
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
            .skipped: ["tester_skipped"],
            .needsTester: ["app_library_not_verified", "search_changed", "search_result_uncertain",
                "app_identity_not_verified", "phone_observation_failed"]
        ]
        guard sources.allSatisfy({ reasons[$0.status]?.contains($0.reason) == true }) else { throw InvalidReport.invalid }
        guard sources.allSatisfy({ ($0.status == .skipped) == skipped.contains($0.id) }) else { throw InvalidReport.invalid }
        let ready = event.phone_state == "ready"
        return SourceDiscoveryReport(phoneReady: ready, sources: sources.map { source in
            if !ready && source.status != .skipped {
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
            Text("Choose which apps to check. Skipped apps will not be opened. Watch your phone during the scan.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if vm.sourceScanRunning { ProgressView() }
            ForEach(AuthenticatorSource.allCases) { source in
                VStack(alignment: .leading, spacing: 5) {
                  HStack {
                    VStack(alignment: .leading, spacing: 3) {
                      Text(source.name).fontWeight(.medium)
                      if vm.inventoryRunning && source == .duo {
                          Text("Reading accounts…").font(.system(size: 12)).foregroundStyle(.secondary)
                      } else if let result = vm.sourceResults.first(where: { $0.id == source }) {
                          Text(result.status.label)
                              .font(.system(size: 12))
                              .foregroundStyle(result.status == .detected ? Color.green : Color.secondary)
                      } else {
                          Text(vm.sourceScanRunning ? "Checking…" : "Not checked")
                              .font(.system(size: 12)).foregroundStyle(.secondary)
                      }
                    }
                    Spacer()
                    if vm.canReadAccounts(from: source) {
                        Button("Read Accounts") { vm.readSourceAccounts(source) }
                    }
                    Button(vm.skippedSources.contains(source) ? "Include Again" : "Skip") {
                        vm.toggleSourceSkipped(source)
                    }
                    .disabled(vm.sourceScanRunning || vm.inventoryRunning)
                    .accessibilityLabel((vm.skippedSources.contains(source) ? "Include " : "Skip ") + source.name)
                  }
                  if let result = vm.sourceResults.first(where: { $0.id == source }), !(vm.inventoryRunning && source == .duo) {
                      Text(result.guidance).font(.system(size: 11)).foregroundStyle(.secondary)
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
            if vm.inventoryRunning { ProgressView("Reading Duo accounts…") }
            if !vm.inventoryMessage.isEmpty {
                Text(vm.inventoryMessage).font(.system(size: 12)).foregroundStyle(.secondary)
            }
            ScrollView {
                ForEach(vm.inventoryAccounts.filter { $0.service != .unsupported }) { account in
                    HStack(alignment: .top) {
                        Toggle("", isOn: Binding(
                            get: { vm.selectedSourceAccountIDs.contains(account.id) },
                            set: { _ in vm.toggleSourceAccount(account.id) }))
                            .labelsHidden()
                            .disabled(!account.canSelect || !vm.iphoneConnected || vm.inventoryRunning)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(account.issuer).fontWeight(.medium)
                            Text(account.account + (account.occurrence > 1 ? " · Copy \(account.occurrence)" : ""))
                            Text(account.guidance).font(.system(size: 11)).foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    .padding(10)
                }
                let otherEntries = vm.inventoryAccounts.filter { $0.service == .unsupported }
                if !otherEntries.isEmpty {
                    DisclosureGroup("\(otherEntries.count) other or unidentified entries — not selected") {
                        ForEach(otherEntries) { account in
                            VStack(alignment: .leading, spacing: 3) {
                                Text(account.issuer).fontWeight(.medium)
                                Text(account.account)
                                Text(account.guidance).font(.system(size: 11)).foregroundStyle(.secondary)
                            }.frame(maxWidth: .infinity, alignment: .leading).padding(8)
                        }
                    }
                }
            }
            if !vm.inventoryAccounts.isEmpty {
                Text("\(vm.selectedSourceAccountIDs.count) selected. No accounts have been imported yet.")
                    .font(.system(size: 12)).foregroundStyle(.secondary)
                Button("Review and Save Plan") { vm.reviewSelectedAccounts() }
                    .disabled(vm.inventoryRunning || !vm.iphoneConnected)
                if !vm.checkpointMessage.isEmpty { Text(vm.checkpointMessage).font(.system(size: 12)).foregroundStyle(.secondary) }
            }
            Spacer()
            if vm.inventoryRunning {
                Button("Cancel Account Scan") { vm.cancelAccountInventory() }
            } else if vm.sourceScanRunning {
                Button("Cancel Scan") { vm.cancelSourceScan() }
            } else {
                Button("Scan Selected Apps") { vm.discoverSources() }
                    .disabled(!vm.canDiscoverSources || vm.skippedSources.count == AuthenticatorSource.allCases.count)
                if !vm.canDiscoverSources {
                    Text("Complete device permissions and verify the phone on this desktop before scanning.")
                        .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }
                Button("Back to Setup") { vm.screen = .setup }
            }
        }
        .padding(28)
    }
}
