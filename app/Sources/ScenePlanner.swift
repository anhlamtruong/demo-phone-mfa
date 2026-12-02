import Foundation

struct SceneControl: Codable {
    let id: String
    let role: String
    let label: String
}
protocol ScenePlanning: AnyObject {
    func choose(screen: UUID, controls: [SceneControl], allowed: @escaping () -> Bool) -> String?
}
final class AssignedScenePlanner: ScenePlanning {
    private let client: AuthN8ProvisioningClient
    private let enrollment: StoredEnrollment
    private let service: SourceService
    init(client: AuthN8ProvisioningClient, enrollment: StoredEnrollment, service: SourceService) {
        self.client = client; self.enrollment = enrollment; self.service = service
    }
    func choose(screen: UUID, controls: [SceneControl], allowed: @escaping () -> Bool) -> String? {
        guard allowed(), !controls.isEmpty, Date().timeIntervalSince1970 < enrollment.expiresAt else { return nil }
        let signal = DispatchSemaphore(value: 0)
        var selected: String?
        let fields: [String: Any] = ["screen_id": screen.uuidString.lowercased(), "service": service.rawValue,
            "controls": controls.map { ["id": $0.id, "role": $0.role, "label": $0.label] }]
        let request = client.request(path: "plan", invitation: enrollment.invitation, fields: fields) { result in
            if case .success(let data) = result, let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               body["run_id"] as? String == self.enrollment.invitation.runID.uuidString.lowercased(),
               body["screen_id"] as? String == screen.uuidString.lowercased(),
               let id = body["control_id"] as? String, controls.contains(where: { $0.id == id }) { selected = id }
            signal.signal()
        }
        let deadline = Date().addingTimeInterval(18)
        while allowed() && Date() < deadline {
            if signal.wait(timeout: .now() + 0.15) == .success { return allowed() ? selected : nil }
        }
        request?.cancel(); return nil
    }
}

enum SceneControlPolicy {
    static func permits(label: String) -> Bool {
        guard !label.isEmpty, label.count <= 100, !label.contains("@"),
              label.range(of: #"\d{4,}"#, options: .regularExpression) == nil else { return false }
        return label.range(of: #"delete|deactivate|disable|remove|reset|sign out|log out|purchase|buy|pay|upgrade|save|\bverify\b|add mfa|enable mfa|password|passkey"#,
                           options: [.regularExpression, .caseInsensitive]) == nil
    }
}
