import Foundation
import Security

enum ProvisioningClientError: Error {
    case invalidInvitation, invalidEndpoint, invalidResponse, assignmentExpired, unauthorized, rateLimited, unavailable, keychainUnavailable, recordMismatch
}

// The private invitation identifies one assigned tester run. It cannot choose
// the broker, AuthN8 endpoint, secret name, account ID, or destination identity.
struct OnboardingInvitation: Codable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let runID: UUID
    let token: String
    var description: String { "OnboardingInvitation(redacted)" }
    var debugDescription: String { description }

    func validate() throws {
        guard token.range(of: #"^[A-Za-z0-9_-]{43,128}$"#, options: .regularExpression) != nil else {
            throw ProvisioningClientError.invalidInvitation
        }
    }
    static func parse(_ url: URL) throws -> OnboardingInvitation {
        guard url.scheme?.lowercased() == "mfademo", url.host?.lowercased() == "enroll",
              url.user == nil, url.password == nil, url.port == nil, url.query == nil,
              let token = url.fragment, url.path.hasPrefix("/") else { throw ProvisioningClientError.invalidInvitation }
        let rawID = String(url.path.dropFirst())
        guard let runID = UUID(uuidString: rawID), runID.uuidString.lowercased() == rawID else {
            throw ProvisioningClientError.invalidInvitation
        }
        let invitation = OnboardingInvitation(runID: runID, token: token)
        try invitation.validate()
        return invitation
    }
}

struct ProvisioningEndpoint: Equatable {
    let baseURL: URL
    init(_ url: URL) throws {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https", let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.port == nil || components.port == 443 else { throw ProvisioningClientError.invalidEndpoint }
        var path = components.path
        while path.hasSuffix("/") { path.removeLast() }
        guard path.range(of: #"^(/[A-Za-z0-9_-]+)*$"#, options: .regularExpression) != nil else {
            throw ProvisioningClientError.invalidEndpoint
        }
        components.scheme = "https"
        components.host = host.lowercased()
        components.port = nil
        components.path = path
        guard let result = components.url else { throw ProvisioningClientError.invalidEndpoint }
        baseURL = result
    }
    var issuer: String { baseURL.absoluteString }
    func route(_ path: String) -> URL {
        baseURL.appendingPathComponent("v1/authn8").appendingPathComponent(path)
    }
    static func bundled(_ bundle: Bundle = .main) -> ProvisioningEndpoint? {
        guard let raw = bundle.object(forInfoDictionaryKey: "MFAProvisioningBaseURL") as? String,
              let url = URL(string: raw) else { return nil }
        return try? ProvisioningEndpoint(url)
    }
}

struct AuthN8AssignedCredentials: Decodable, CustomStringConvertible, CustomDebugStringConvertible {
    let email: String
    let password: String
    var description: String { "AuthN8AssignedCredentials(redacted)" }
    var debugDescription: String { description }
}

struct AuthN8RecordGroup: Codable, Equatable {
    let id: UUID
    let name: String
    func validate() throws {
        guard !name.isEmpty, name.count <= 128,
              name == name.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw ProvisioningClientError.invalidResponse
        }
    }
}

struct ProvisionedAuthN8Login: Decodable, CustomStringConvertible, CustomDebugStringConvertible {
    let version: Int
    let run_id: UUID
    let tester_id: UUID
    let expires_at: Double
    let expected_team: String
    let otp_available: Bool
    let authn8: AuthN8AssignedCredentials
    var record_group: AuthN8RecordGroup? = nil
    var description: String { "ProvisionedAuthN8Login(redacted)" }
    var debugDescription: String { description }

    func validate(invitation: OnboardingInvitation, pinned: StoredEnrollment?, now: Date) throws {
        guard version == 1, run_id == invitation.runID,
              expires_at.isFinite, expires_at > now.timeIntervalSince1970,
              expires_at - now.timeIntervalSince1970 <= 86400,
              !expected_team.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, expected_team.count <= 256,
              !expected_team.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              authn8.email.contains("@"), authn8.email.count <= 320, !authn8.email.contains(where: \.isWhitespace),
              !authn8.password.isEmpty, authn8.password.count <= 4096 else { throw ProvisioningClientError.invalidResponse }
        try record_group?.validate()
        if let pinned = pinned {
            guard pinned.invitation == invitation, pinned.testerID == tester_id,
                  (pinned.recordGroup == nil || pinned.recordGroup == record_group),
                  pinned.expectedTeam == expected_team, pinned.email.caseInsensitiveCompare(authn8.email) == .orderedSame else {
                throw ProvisioningClientError.invalidResponse
            }
        }
    }
}

// Persistence contains the assigned enrollment credential and identity pins,
// never the AuthN8 password, OTP, API token, AWS key or browser cookies.
struct StoredEnrollment: Codable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let invitation: OnboardingInvitation
    let testerID: UUID
    let expectedTeam: String
    let email: String
    let expiresAt: Double
    var recordGroup: AuthN8RecordGroup? = nil
    var description: String { "StoredEnrollment(redacted)" }
    var debugDescription: String { description }
    func validate(now: Date) throws {
        try invitation.validate()
        guard expiresAt.isFinite, expiresAt > now.timeIntervalSince1970 else { throw ProvisioningClientError.assignmentExpired }
    }
    init(invitation: OnboardingInvitation, login: ProvisionedAuthN8Login) {
        self.invitation = invitation
        testerID = login.tester_id
        expectedTeam = login.expected_team
        email = login.authn8.email
        expiresAt = login.expires_at
        recordGroup = login.record_group
    }
}

protocol EnrollmentPersistence {
    func load(issuer: String) throws -> StoredEnrollment?
    func save(_ enrollment: StoredEnrollment, issuer: String) throws
    func remove(issuer: String) throws
}

struct KeychainEnrollmentStore: EnrollmentPersistence {
    static let service = "com.demo.mfa.enrollment"
    let serviceName: String
    init(serviceName: String = (Bundle.main.bundleIdentifier ?? "com.demo.mfa") + ".enrollment") {
        self.serviceName = serviceName
    }
    private func query(issuer: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: serviceName,
         kSecAttrAccount as String: issuer, kSecAttrSynchronizable as String: false]
    }
    func save(_ enrollment: StoredEnrollment, issuer: String) throws {
        let key = query(issuer: issuer)
        let data = try JSONEncoder().encode(enrollment)
        let status = SecItemUpdate(key as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = key
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw ProvisioningClientError.keychainUnavailable }
        } else if status != errSecSuccess { throw ProvisioningClientError.keychainUnavailable }
    }
    func load(issuer: String) throws -> StoredEnrollment? {
        var key = query(issuer: issuer)
        key[kSecReturnData as String] = true
        key[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(key as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw ProvisioningClientError.keychainUnavailable }
        return try JSONDecoder().decode(StoredEnrollment.self, from: data)
    }
    func remove(issuer: String) throws {
        let status = SecItemDelete(query(issuer: issuer) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw ProvisioningClientError.keychainUnavailable }
    }
}

struct AuthN8OneTimeCode: CustomStringConvertible, CustomDebugStringConvertible {
    let value: String
    init(value: String) throws {
        guard value.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil else { throw ProvisioningClientError.invalidResponse }
        self.value = value
    }
    var description: String { "AuthN8OneTimeCode(redacted)" }
    var debugDescription: String { description }
}

protocol ProvisioningRequest: AnyObject { func cancel() }
extension URLSessionDataTask: ProvisioningRequest {}

protocol AuthN8Provisioning {
    var issuer: String { get }
    @discardableResult func login(invitation: OnboardingInvitation, pinned: StoredEnrollment?,
        completion: @escaping (Result<ProvisionedAuthN8Login, ProvisioningClientError>) -> Void) -> ProvisioningRequest?
    @discardableResult func otp(enrollment: StoredEnrollment,
        completion: @escaping (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest?
}

final class ProvisioningRedirectBlocker: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

final class AuthN8ProvisioningClient: AuthN8Provisioning, AuthN8DestinationObserving, AuthN8RecordCodeReading {
    let endpoint: ProvisioningEndpoint
    private let session: URLSession
    private let clock: () -> Date
    var issuer: String { endpoint.issuer }
    init(endpoint: ProvisioningEndpoint, configuration: URLSessionConfiguration = .ephemeral, clock: @escaping () -> Date = Date.init) {
        self.endpoint = endpoint
        self.clock = clock
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 10
        configuration.httpAdditionalHeaders = nil
        session = URLSession(configuration: configuration, delegate: ProvisioningRedirectBlocker(), delegateQueue: nil)
    }
    deinit { session.invalidateAndCancel() }

    static func decodeLogin(_ data: Data, invitation: OnboardingInvitation, pinned: StoredEnrollment?, now: Date) throws -> ProvisionedAuthN8Login {
        guard data.count <= 16384 else { throw ProvisioningClientError.invalidResponse }
        let login = try JSONDecoder().decode(ProvisionedAuthN8Login.self, from: data)
        try login.validate(invitation: invitation, pinned: pinned, now: now)
        return login
    }
    static func decodeOTP(_ data: Data, enrollment: StoredEnrollment, now: Date) throws -> AuthN8OneTimeCode {
        struct Response: Decodable { let version: Int; let run_id: UUID; let tester_id: UUID; let expires_at: Double; let code: String }
        try enrollment.validate(now: now)
        guard data.count <= 16384 else { throw ProvisioningClientError.invalidResponse }
        let response = try JSONDecoder().decode(Response.self, from: data)
        guard response.version == 1, response.run_id == enrollment.invitation.runID, response.tester_id == enrollment.testerID,
              response.expires_at.isFinite, response.expires_at > now.timeIntervalSince1970,
              response.expires_at <= enrollment.expiresAt,
              response.code.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil else { throw ProvisioningClientError.invalidResponse }
        return try AuthN8OneTimeCode(value: response.code)
    }
    @discardableResult func request(path: String, invitation: OnboardingInvitation, fields: [String: Any] = [:],
        completion: @escaping (Result<Data, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        do { try invitation.validate() }
        catch { completion(.failure(.invalidInvitation)); return nil }
        var request = URLRequest(url: endpoint.route(path))
        request.httpMethod = "POST"
        request.httpShouldHandleCookies = false
        var body = fields
        body["run_id"] = invitation.runID.uuidString.lowercased()
        guard let encoded = try? JSONSerialization.data(withJSONObject: body), encoded.count <= (path == "plan" ? 8192 : 2048) else {
            completion(.failure(.invalidResponse)); return nil
        }
        request.httpBody = encoded
        request.setValue("Bearer " + invitation.token, forHTTPHeaderField: "Authorization")
        request.setValue(invitation.runID.uuidString.lowercased(), forHTTPHeaderField: "X-Onboarding-Run")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let requestStarted = Date()
        FlowLog.shared.record(.brokerRequest, run: invitation.runID, reason: path)
        let task = session.dataTask(with: request) { data, response, error in
            FlowLog.shared.record(.brokerResponse, run: invitation.runID, reason: path, counts: [
                "status": (response as? HTTPURLResponse)?.statusCode ?? 0,
                "duration_ms": Int(Date().timeIntervalSince(requestStarted) * 1000),
                "network_error": error == nil ? 0 : 1])
            guard error == nil, let response = response as? HTTPURLResponse else { completion(.failure(.unavailable)); return }
            if response.statusCode == 401 || response.statusCode == 403 { completion(.failure(.unauthorized)); return }
            if response.statusCode == 429 { completion(.failure(.rateLimited)); return }
            if response.statusCode == 409 { completion(.failure(.recordMismatch)); return }
            guard response.statusCode == 200, let data = data, data.count <= 16384 else { completion(.failure(.invalidResponse)); return }
            completion(.success(data))
        }
        task.resume()
        return task
    }
    @discardableResult func login(invitation: OnboardingInvitation, pinned: StoredEnrollment?,
        completion: @escaping (Result<ProvisionedAuthN8Login, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        request(path: "login-configuration", invitation: invitation) { [clock] result in
            switch result {
            case .failure(let error): completion(.failure(error))
            case .success(let data):
                do { completion(.success(try Self.decodeLogin(data, invitation: invitation, pinned: pinned, now: clock()))) }
                catch { completion(.failure(.invalidResponse)) }
            }
        }
    }
    @discardableResult func otp(enrollment: StoredEnrollment,
        completion: @escaping (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        do { try enrollment.validate(now: clock()) }
        catch { completion(.failure(.assignmentExpired)); return nil }
        return request(path: "otp", invitation: enrollment.invitation) { [clock] result in
            switch result {
            case .failure(let error): completion(.failure(error))
            case .success(let data):
                do { completion(.success(try Self.decodeOTP(data, enrollment: enrollment, now: clock()))) }
                catch { completion(.failure(.invalidResponse)) }
            }
        }
    }

    @discardableResult func observeRecord(_ target: AuthN8RecordTarget, enrollment: StoredEnrollment,
        completion: @escaping (Result<AuthN8RecordObservation, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        do { try enrollment.validate(now: clock()) }
        catch { completion(.failure(.assignmentExpired)); return nil }
        return request(path: "record-observation", invitation: enrollment.invitation, fields: [
            "record_id": target.id.uuidString.lowercased(), "name": target.name,
            "issuer_domain": target.issuerDomain as Any? ?? NSNull()
        ]) { [clock] result in
            switch result {
            case .failure(let error): completion(.failure(error))
            case .success(let data):
                do { completion(.success(try Self.decodeRecordObservation(data, target: target, enrollment: enrollment, now: clock()))) }
                catch { completion(.failure(.invalidResponse)) }
            }
        }
    }

    @discardableResult func recordCode(name: String, enrollment: StoredEnrollment,
        completion: @escaping (Result<AuthN8RecordCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        do { try enrollment.validate(now: clock()) }
        catch { completion(.failure(.assignmentExpired)); return nil }
        guard name.range(of: #"^(GitHub|Facebook|Google) · MFA transfer [0-9a-f]{8}$"#, options: .regularExpression) != nil else {
            completion(.failure(.invalidResponse)); return nil
        }
        return request(path: "record-otp", invitation: enrollment.invitation, fields: ["name": name]) { [clock] result in
            switch result {
            case .failure(let error): completion(.failure(error))
            case .success(let data):
                do { completion(.success(try Self.decodeRecordCode(data, name: name, enrollment: enrollment, now: clock()))) }
                catch { completion(.failure(.invalidResponse)) }
            }
        }
    }
}
