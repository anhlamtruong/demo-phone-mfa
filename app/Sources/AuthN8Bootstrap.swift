import Foundation
import Security

enum AuthN8BootstrapError: Error {
    case invalidConfiguration, keychainUnavailable, unauthorized, rateLimited, invalidResponse, unavailable
}

// Only serialized directly into Keychain, never into .env or a file.
struct AuthN8LoginConfiguration: Codable, CustomStringConvertible, CustomDebugStringConvertible {
    let email: String
    let password: String
    let apiToken: String
    let otpAccountID: String
    var description: String { "AuthN8LoginConfiguration(redacted)" }
    var debugDescription: String { description }

    func validate() throws {
        let noAPI = apiToken.isEmpty && otpAccountID.isEmpty
        let validAPI = (apiToken.hasPrefix("ak_") || apiToken.hasPrefix("pat_")) &&
            !apiToken.contains(where: \.isWhitespace) &&
            !apiToken.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) &&
            Self.validAccountID(otpAccountID)
        guard email.contains("@"), !email.contains(where: \.isWhitespace), !password.isEmpty,
              noAPI || validAPI else { throw AuthN8BootstrapError.invalidConfiguration }
    }
    static func validAccountID(_ value: String) -> Bool {
        !value.isEmpty && value.range(of: #"^[A-Za-z0-9_-]+$"#, options: .regularExpression) != nil
    }
}

struct AuthN8CredentialStore {
    static let service = "com.demo.mfa.authn8.bootstrap"
    private func query(profile: String, email: String) throws -> [String: Any] {
        guard ChromeProfileCatalog.validDirectory(profile), !email.isEmpty else {
            throw AuthN8BootstrapError.invalidConfiguration
        }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: Self.service,
                kSecAttrAccount as String: profile + ":" + email.lowercased(),
                kSecAttrSynchronizable as String: false]
    }
    func save(_ configuration: AuthN8LoginConfiguration, profile: String) throws {
        try configuration.validate()
        let key = try query(profile: profile, email: configuration.email)
        let data = try JSONEncoder().encode(configuration)
        let update = [kSecValueData as String: data]
        let status = SecItemUpdate(key as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var item = key
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw AuthN8BootstrapError.keychainUnavailable }
        } else if status != errSecSuccess {
            throw AuthN8BootstrapError.keychainUnavailable
        }
    }
    func load(profile: String, email: String) throws -> AuthN8LoginConfiguration {
        var key = try query(profile: profile, email: email)
        key[kSecReturnData as String] = true
        key[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(key as CFDictionary, &result) == errSecSuccess, let data = result as? Data else {
            throw AuthN8BootstrapError.keychainUnavailable
        }
        let configuration = try JSONDecoder().decode(AuthN8LoginConfiguration.self, from: data)
        try configuration.validate()
        return configuration
    }
}

struct AuthN8OneTimeCode: CustomStringConvertible, CustomDebugStringConvertible {
    let value: String
    var description: String { "AuthN8OneTimeCode(redacted)" }
    var debugDescription: String { description }
}

// The documented PAT API is independent from the browser cookie session.
// The response decoder is deliberately narrow and still requires a live API
// contract test once the owner provisions a Premium token/sample entry.
final class AuthN8OTPClient {
    private let session: URLSession
    private final class NoRedirect: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }
    init(configuration: URLSessionConfiguration = .ephemeral) {
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 10
        configuration.httpAdditionalHeaders = nil
        session = URLSession(configuration: configuration, delegate: NoRedirect(), delegateQueue: nil)
    }
    deinit { session.invalidateAndCancel() }
    static func decode(_ data: Data, accountID: String) throws -> AuthN8OneTimeCode {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              object["success"] as? Bool != false else { throw AuthN8BootstrapError.invalidResponse }
        if let success = object["success"], !(success is Bool) { throw AuthN8BootstrapError.invalidResponse }
        if let nested = object["data"], !(nested is [String: Any]) { throw AuthN8BootstrapError.invalidResponse }
        let payload = object["data"] as? [String: Any] ?? object
        guard let code = payload["code"] as? String,
              code.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil else {
            throw AuthN8BootstrapError.invalidResponse
        }
        if let returnedID = payload["accountId"] {
            guard let returnedID = returnedID as? String, returnedID == accountID else { throw AuthN8BootstrapError.invalidResponse }
        }
        if let topCode = object["code"] as? String, topCode != code { throw AuthN8BootstrapError.invalidResponse }
        return AuthN8OneTimeCode(value: code)
    }
    func fetch(accountID: String, token: String, completion: @escaping (Result<AuthN8OneTimeCode, AuthN8BootstrapError>) -> Void) {
        guard AuthN8LoginConfiguration.validAccountID(accountID),
              token.hasPrefix("ak_") || token.hasPrefix("pat_"),
              !token.contains(where: \.isWhitespace),
              !token.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            completion(.failure(.invalidConfiguration)); return
        }
        var request = URLRequest(url: URL(string: "https://api.authn8.com/api/v1/otp/" + accountID)!)
        request.httpShouldHandleCookies = false
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        session.dataTask(with: request) { data, response, error in
            guard error == nil, let http = response as? HTTPURLResponse else { completion(.failure(.unavailable)); return }
            if http.statusCode == 401 || http.statusCode == 403 { completion(.failure(.unauthorized)); return }
            if http.statusCode == 429 { completion(.failure(.rateLimited)); return }
            guard http.statusCode == 200, let data = data, data.count <= 16384 else { completion(.failure(.invalidResponse)); return }
            do { completion(.success(try Self.decode(data, accountID: accountID))) }
            catch { completion(.failure(.invalidResponse)) }
        }.resume()
    }
}

