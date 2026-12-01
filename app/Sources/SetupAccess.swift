import Foundation

enum SetupAccessPreferences {
    static var profile: String {
        #if ONBOARDING_TESTS
        return ""
        #else
        return UserDefaults.standard.string(forKey: "SelectedTesterChromeProfile") ?? ""
        #endif
    }
    static var shouldResume: Bool {
        #if ONBOARDING_TESTS
        return false
        #else
        return UserDefaults.standard.bool(forKey: "ResumeAccessSetup")
        #endif
    }
    static func rememberProfile(_ value: String) {
        #if !ONBOARDING_TESTS
        UserDefaults.standard.set(value, forKey: "SelectedTesterChromeProfile")
        #endif
    }
    static func rememberActive(_ value: Bool) {
        #if !ONBOARDING_TESTS
        UserDefaults.standard.set(value, forKey: "ResumeAccessSetup")
        #endif
    }
}

enum SetupAccessStep: String, CaseIterable {
    case accessibility, screenRecording, appManagement, chromeProfile, keychain, phone, complete

    var message: String {
        switch self {
        case .accessibility: return "Enable Accessibility for MFA Onboarding in System Settings."
        case .screenRecording: return "Enable Screen Recording. If macOS asks to reopen the app, setup will continue afterward."
        case .appManagement: return "Enable MFA Onboarding under App Management, then return to the app."
        case .chromeProfile: return "Allow Chrome profile checks and select the tester's Chrome profile."
        case .keychain: return "Approve the macOS Keychain dialog. Choose Always Allow for this installed app; macOS may ask again after an app update."
        case .phone: return "Connect iPhone Mirroring, lock the iPhone and keep it near this Mac."
        case .complete: return "Access setup is complete. The app is ready for service sign-in."
        }
    }
}

struct SetupAccessSnapshot {
    let accessibility: Bool
    let screenRecording: Bool
    let appManagement: Bool
    let chromeProfile: Bool
    let keychain: Bool
    let phone: Bool

    var permissionsReady: Bool { accessibility && screenRecording && appManagement && chromeProfile && keychain }

    var next: SetupAccessStep {
        if !accessibility { return .accessibility }
        if !screenRecording { return .screenRecording }
        if !appManagement { return .appManagement }
        if !chromeProfile { return .chromeProfile }
        if !keychain { return .keychain }
        if !phone { return .phone }
        return .complete
    }
}

final class SetupAccessCoordinator {
    private(set) var active = false
    private(set) var step: SetupAccessStep = .accessibility
    private var requested: Set<SetupAccessStep> = []
    var onRequest: ((SetupAccessStep) -> Void)?
    var onUpdate: ((SetupAccessStep, Bool) -> Void)?

    func start(_ snapshot: SetupAccessSnapshot) {
        active = true; requested = []; refresh(snapshot)
    }
    func refresh(_ snapshot: SetupAccessSnapshot) {
        guard active else { return }
        step = snapshot.next
        if step == .complete { active = false }
        onUpdate?(step, active)
        guard active, requested.insert(step).inserted else { return }
        onRequest?(step)
    }
    func retry(_ snapshot: SetupAccessSnapshot) {
        requested.remove(step)
        if !active { active = true }
        refresh(snapshot)
    }
    func stop() { active = false; onUpdate?(step, false) }
}
