import Foundation

/// One launch may open AuthN8 and start one previously selected service.
/// Pausing/cancelling consumes the launch, so polling cannot restart it.
struct StartupAutomation {
    enum Action: Equatable { case openAuthN8, startService(SourceService) }
    var enabled: Bool
    var service: SourceService?
    private var openedAuthN8 = false
    private var startedService = false
    private var stopped = false

    init(enabled: Bool, service: SourceService? = nil) {
        self.enabled = enabled
        self.service = service
    }

    mutating func next(permissionsReady: Bool, phoneReady: Bool, authN8Open: Bool,
                       authN8Verified: Bool, loginReady: Bool, sourceActive: Bool) -> Action? {
        guard enabled, !stopped, permissionsReady else { return nil }
        if !authN8Open, !openedAuthN8 {
            openedAuthN8 = true
            return .openAuthN8
        }
        guard authN8Verified, phoneReady, loginReady, !sourceActive, !startedService, let service = service else { return nil }
        startedService = true
        return .startService(service)
    }
    mutating func stop() { stopped = true }
    mutating func resume() { stopped = false }
    mutating func selectService(_ next: SourceService?) {
        guard next != service else { return }
        service = next; startedService = false
    }
    mutating func didStartService() { startedService = true }
}

enum StartupPreferences {
    static var service: SourceService? {
        #if ONBOARDING_TESTS
        return nil
        #else
        return UserDefaults.standard.string(forKey: "AutomaticTransferService").flatMap(SourceService.init(rawValue:))
        #endif
    }
    static func remember(_ service: SourceService) {
        #if !ONBOARDING_TESTS
        UserDefaults.standard.set(service.rawValue, forKey: "AutomaticTransferService")
        #endif
    }
}
