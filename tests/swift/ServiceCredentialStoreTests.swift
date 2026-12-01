import Foundation

private final class MemoryCredentialData: ServiceCredentialDataStore {
    var values: [String: Data] = [:]
    var writes = 0
    var failWrites = false
    var failReadback = false
    func read(key: String) throws -> Data? { failReadback ? nil : values[key] }
    func write(_ data: Data, key: String) throws {
        if failWrites { throw ProvisioningClientError.keychainUnavailable }
        writes += 1; values[key] = data
    }
    func remove(key: String) throws { values.removeValue(forKey: key) }
}

@main struct ServiceCredentialStoreTests {
    static func main() throws {
        let data = MemoryCredentialData(), store = ServiceCredentialStore(dataStore: MemoryCredentialData())
        let scoped = try ServiceCredentialScope(service: .slack, identity: "User@Example.invalid", workspace: "one.slack.com")
        let initiallyMissing = try store.load(scoped)
        precondition(initiallyMissing == nil)
        let first = ServiceCredentialStore(dataStore: data)
        let login = SourceCredentials(username: "User@Example.invalid", password: "public-fixture", identity: "User@Example.invalid", workspaceHost: "one.slack.com")
        try first.save(login, service: .slack)
        let second = ServiceCredentialStore(dataStore: data)
        let restored = try second.load(scoped)
        precondition(restored?.password == "public-fixture" && data.writes == 1)
        let otherWorkspace = try ServiceCredentialScope(service: .slack, identity: login.identity, workspace: "two.slack.com")
        let otherUser = try ServiceCredentialScope(service: .slack, identity: "different@example.invalid", workspace: "one.slack.com")
        precondition(scoped.key != otherWorkspace.key && scoped.key != otherUser.key)
        let differentWorkspace = try second.load(otherWorkspace)
        let differentUser = try second.load(otherUser)
        precondition(differentWorkspace == nil && differentUser == nil)
        data.values[otherWorkspace.key] = data.values[scoped.key]
        do { _ = try second.load(otherWorkspace); preconditionFailure("Scope mismatch accepted") } catch {}
        data.failWrites = true
        do { try second.save(login, service: .slack); preconditionFailure("Write failure swallowed") } catch {}
        data.failWrites = false
        data.failReadback = true
        do { try second.save(login, service: .slack); preconditionFailure("Missing readback accepted") } catch {}
        data.failReadback = false
        try second.remove(scoped)
        let removed = try second.load(scoped)
        precondition(removed == nil)
        let missing = SourceCredentials(username: login.username, password: "", identity: login.identity, workspaceHost: "one.slack.com")
        do { try second.save(missing, service: .slack); preconditionFailure("Empty password saved") } catch {}
        precondition(!login.description.contains("public-fixture"))
        print("PASS: persistent service credentials remain bound to service, workspace and identity; errors are explicit")
    }
}
