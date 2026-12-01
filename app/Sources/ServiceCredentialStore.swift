import CryptoKit
import Foundation
import Security

extension Result {
    var isFailure: Bool { if case .failure = self { return true }; return false }
}

struct ServiceCredentialScope: Codable, Equatable {
    let service: SourceService
    let identity: String
    let workspace: String?
    init(service: SourceService, identity: String, workspace: String?) throws {
        let normalized = identity.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty, normalized.count <= 320,
              !normalized.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { throw ProvisioningClientError.invalidResponse }
        if service == .slack {
            guard let workspace = workspace,
                  workspace.range(of: #"^[a-z0-9][a-z0-9-]*\.slack\.com$"#, options: .regularExpression) != nil else { throw ProvisioningClientError.invalidResponse }
        } else if workspace != nil { throw ProvisioningClientError.invalidResponse }
        self.service = service; self.identity = normalized; self.workspace = workspace
    }
    var key: String {
        let data = Data((service.rawValue + "\u{0}" + (workspace ?? "") + "\u{0}" + identity).utf8)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

protocol ServiceCredentialDataStore {
    func read(key: String) throws -> Data?
    func write(_ data: Data, key: String) throws
    func remove(key: String) throws
}

struct KeychainServiceCredentialData: ServiceCredentialDataStore {
    let namespace: String
    init(namespace: String = (Bundle.main.bundleIdentifier ?? "com.demo.mfa.onboarding") + ".service-logins.v1") { self.namespace = namespace }
    private func query(_ key: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: namespace,
         kSecAttrAccount as String: key, kSecAttrSynchronizable as String: false]
    }
    func read(key: String) throws -> Data? {
        var request = query(key)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data, data.count <= 16384 else { throw ProvisioningClientError.keychainUnavailable }
        return data
    }
    func write(_ data: Data, key: String) throws {
        let request = query(key)
        let status = SecItemUpdate(request as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = request
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw ProvisioningClientError.keychainUnavailable }
        } else if status != errSecSuccess { throw ProvisioningClientError.keychainUnavailable }
    }
    func remove(key: String) throws {
        let status = SecItemDelete(query(key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw ProvisioningClientError.keychainUnavailable }
    }
}

protocol ServiceCredentialPersisting {
    func load(_ scope: ServiceCredentialScope) throws -> SourceCredentials?
    func save(_ credentials: SourceCredentials, service: SourceService) throws
    func remove(_ scope: ServiceCredentialScope) throws
}

struct ServiceCredentialStore: ServiceCredentialPersisting {
    private struct Record: Codable { let version: Int; let scope: ServiceCredentialScope; let credentials: SourceCredentials }
    private let dataStore: ServiceCredentialDataStore
    init(dataStore: ServiceCredentialDataStore = KeychainServiceCredentialData()) { self.dataStore = dataStore }
    func load(_ scope: ServiceCredentialScope) throws -> SourceCredentials? {
        guard let data = try dataStore.read(key: scope.key) else { return nil }
        guard data.count <= 16384 else { throw ProvisioningClientError.invalidResponse }
        let record = try JSONDecoder().decode(Record.self, from: data)
        try record.credentials.validate()
        let actual = try ServiceCredentialScope(service: scope.service, identity: record.credentials.identity, workspace: record.credentials.workspaceHost)
        guard record.version == 1, record.scope == scope, actual == scope else { throw ProvisioningClientError.invalidResponse }
        return record.credentials
    }
    func save(_ credentials: SourceCredentials, service: SourceService) throws {
        try credentials.validate()
        let scope = try ServiceCredentialScope(service: service, identity: credentials.identity, workspace: credentials.workspaceHost)
        let data = try JSONEncoder().encode(Record(version: 1, scope: scope, credentials: credentials))
        try dataStore.write(data, key: scope.key)
        guard try dataStore.read(key: scope.key) == data else { throw ProvisioningClientError.keychainUnavailable }
    }
    func remove(_ scope: ServiceCredentialScope) throws { try dataStore.remove(key: scope.key) }
}
