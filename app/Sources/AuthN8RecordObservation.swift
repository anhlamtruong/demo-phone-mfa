import Foundation

struct AuthN8RecordTarget: Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let id: UUID
    let name: String
    let issuerDomain: String?

    init(id: UUID, name: String, issuerDomain: String?) throws {
        guard !name.isEmpty, name.count <= 512,
              name.trimmingCharacters(in: .whitespacesAndNewlines) == name,
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw ProvisioningClientError.invalidResponse
        }
        if let domain = issuerDomain {
            guard domain.range(of: #"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$"#,
                               options: .regularExpression) != nil else { throw ProvisioningClientError.invalidResponse }
        }
        self.id = id; self.name = name; self.issuerDomain = issuerDomain
    }
    var description: String { "AuthN8RecordTarget(redacted)" }
    var debugDescription: String { description }
}

// A read receipt only. It cannot claim creation, ownership or service acceptance
// and cannot itself advance the migration journal to Imported or Verified.
struct AuthN8RecordObservation: CustomStringConvertible, CustomDebugStringConvertible {
    let target: AuthN8RecordTarget
    let present: Bool
    let observedAt: Date
    var description: String { "AuthN8RecordObservation(metadata_only)" }
    var debugDescription: String { description }
}

protocol AuthN8DestinationObserving {
    @discardableResult func observeRecord(_ target: AuthN8RecordTarget, enrollment: StoredEnrollment,
        completion: @escaping (Result<AuthN8RecordObservation, ProvisioningClientError>) -> Void) -> ProvisioningRequest?
}

extension AuthN8ProvisioningClient {
    static func decodeRecordObservation(_ data: Data, target: AuthN8RecordTarget,
                                        enrollment: StoredEnrollment, now: Date) throws -> AuthN8RecordObservation {
        struct Response: Decodable {
            let version: Int
            let run_id: UUID
            let tester_id: UUID
            let expires_at: Double
            let expected_team: String
            let record_id: UUID
            let name: String
            let issuer_domain: String?
            let present: Bool
            let observed_at: Double
        }
        try enrollment.validate(now: now)
        guard data.count <= 16384 else { throw ProvisioningClientError.invalidResponse }
        let value = try JSONDecoder().decode(Response.self, from: data)
        guard value.version == 1, value.run_id == enrollment.invitation.runID,
              value.tester_id == enrollment.testerID, value.expected_team == enrollment.expectedTeam,
              value.expires_at.isFinite, value.expires_at > now.timeIntervalSince1970,
              value.expires_at <= enrollment.expiresAt, value.record_id == target.id,
              value.name == target.name, value.issuer_domain == target.issuerDomain,
              value.observed_at.isFinite,
              (-5...30).contains(now.timeIntervalSince1970 - value.observed_at),
              value.observed_at < value.expires_at else { throw ProvisioningClientError.invalidResponse }
        return AuthN8RecordObservation(target: target, present: value.present,
                                        observedAt: Date(timeIntervalSince1970: value.observed_at))
    }
}
