import Foundation

struct AuthN8RecordCode: CustomStringConvertible, CustomDebugStringConvertible {
    let recordID: UUID
    let name: String
    let value: String
    let observedAt: Date
    init(recordID: UUID, name: String, value: String, observedAt: Date = Date()) {
        self.recordID = recordID; self.name = name; self.value = value; self.observedAt = observedAt
    }
    var description: String { "AuthN8RecordCode(redacted)" }
    var debugDescription: String { description }
}

protocol AuthN8RecordCodeReading {
    @discardableResult func recordCode(name: String, enrollment: StoredEnrollment,
        completion: @escaping (Result<AuthN8RecordCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest?
}

extension AuthN8ProvisioningClient {
    static func decodeRecordCode(_ data: Data, name: String, enrollment: StoredEnrollment, now: Date) throws -> AuthN8RecordCode {
        struct Response: Decodable {
            let version: Int; let run_id: UUID; let tester_id: UUID; let expires_at: Double
            let expected_team: String; let record_id: UUID; let name: String; let code: String; let observed_at: Double
        }
        try enrollment.validate(now: now)
        guard data.count <= 16384 else { throw ProvisioningClientError.invalidResponse }
        let value = try JSONDecoder().decode(Response.self, from: data)
        guard value.version == 1, value.run_id == enrollment.invitation.runID, value.tester_id == enrollment.testerID,
              value.expected_team == enrollment.expectedTeam, value.name == name,
              value.expires_at.isFinite, value.expires_at <= enrollment.expiresAt, value.expires_at > now.timeIntervalSince1970,
              value.observed_at.isFinite, (-5...20).contains(now.timeIntervalSince1970 - value.observed_at),
              value.observed_at < value.expires_at, value.code.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil else {
            throw ProvisioningClientError.invalidResponse
        }
        return AuthN8RecordCode(recordID: value.record_id, name: name, value: value.code,
                                observedAt: Date(timeIntervalSince1970: value.observed_at))
    }
}
