import Foundation

@main
struct StartupAutomationTests {
    static func main() throws {
        var startup = StartupAutomation(enabled: true, service: .github)
        func next(_ permissions: Bool = true, _ phone: Bool = true, _ open: Bool = false,
                  _ verified: Bool = false, _ login: Bool = true, _ active: Bool = false) -> StartupAutomation.Action? {
            startup.next(permissionsReady: permissions, phoneReady: phone, authN8Open: open,
                         authN8Verified: verified, loginReady: login, sourceActive: active)
        }
        precondition(next(false) == nil)
        precondition(next(true, false) == .openAuthN8)
        precondition(next() == nil) // no repeated launch while browser starts
        precondition(next(true, true, true, false) == nil)
        precondition(next(true, true, true, true, false) == nil)
        precondition(next(true, true, true, true) == .startService(.github))
        precondition(next(true, true, true, true) == nil)
        startup = StartupAutomation(enabled: true, service: .github)
        startup.stop()
        precondition(next() == nil && next(true, true, true, true) == nil)
        startup = StartupAutomation(enabled: false, service: .github)
        precondition(next() == nil)
        startup = StartupAutomation(enabled: true, service: .github)
        startup.didStartService()
        precondition(next(true, true, true, true) == nil)
        startup = StartupAutomation(enabled: true)
        for service in SourceService.migrationOrder {
            startup.selectService(service)
            precondition(next(true, true, true, true, true, true) == nil, "An active service must not overlap the next one")
            precondition(next(true, true, true, true) == .startService(service))
            precondition(next(true, true, true, true) == nil)
        }
        startup.stop(); startup.selectService(.github)
        precondition(next(true, true, true, true) == nil)
        startup.resume()
        precondition(next(true, true, true, true) == .startService(.github))

        let name = "MFAOnboarding-fixture-" + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        defer { defaults.removePersistentDomain(forName: name) }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("logins.env")
        try Data("GITHUB_USERNAME=fixture\nGITHUB_PASSWORD=public-fixture\n".utf8).write(to: file)
        SourceCredentialFile.remember(file, defaults: defaults)
        precondition(defaults.persistentDomain(forName: name)?.count == 1)
        let initial = try SourceCredentialFile.restore(defaults: defaults)
        precondition(initial?[.github]?.password == "public-fixture")
        try Data("GITHUB_USERNAME=fixture\nGITHUB_PASSWORD=changed-fixture\n".utf8).write(to: file)
        let changed = try SourceCredentialFile.restore(defaults: defaults)
        precondition(changed?[.github]?.password == "changed-fixture")
        try FileManager.default.removeItem(at: file)
        do { _ = try SourceCredentialFile.restore(defaults: defaults); preconditionFailure("Missing file must be reported") } catch {}
        print("PASS: startup prerequisites, single service, pause/cancel, and credentials re-read without stored passwords")
    }
}
