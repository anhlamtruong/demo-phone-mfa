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
    static var isPaused: Bool {
        #if ONBOARDING_TESTS
        return false
        #else
        return UserDefaults.standard.bool(forKey: "PauseAccessSetup")
        #endif
    }
    static func rememberPaused(_ value: Bool) {
        #if !ONBOARDING_TESTS
        UserDefaults.standard.set(value, forKey: "PauseAccessSetup")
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

    var observations: [(SetupAccessStep, Bool)] {
        [(.accessibility, accessibility), (.screenRecording, screenRecording),
         (.appManagement, appManagement), (.chromeProfile, chromeProfile),
         (.keychain, keychain), (.phone, phone)]
    }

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

enum SetupAccessAuditOutcome: String {
    case requested, observedReady, observedMissing, paused, resumed, completed
}

enum SetupAccessAuditActor: String { case app, system }

struct SetupAccessAuditEvent {
    let runID: UUID
    let step: SetupAccessStep
    let outcome: SetupAccessAuditOutcome
    let actor: SetupAccessAuditActor

    var logFields: [String: String] {
        ["run_id": runID.uuidString.lowercased(), "step_id": step.rawValue,
         "outcome": outcome.rawValue, "actor": actor.rawValue]
    }
}

final class SetupAccessCoordinator {
    private(set) var active = false
    private(set) var step: SetupAccessStep = .accessibility
    private var requested: Set<SetupAccessStep> = []
    private var observations: [SetupAccessStep: Bool] = [:]
    private var auditRunID = UUID()
    var onRequest: ((SetupAccessStep) -> Void)?
    var onUpdate: ((SetupAccessStep, Bool) -> Void)?
    var onAudit: ((SetupAccessAuditEvent) -> Void)?

    private func audit(_ outcome: SetupAccessAuditOutcome, step: SetupAccessStep, actor: SetupAccessAuditActor) {
        onAudit?(SetupAccessAuditEvent(runID: auditRunID, step: step, outcome: outcome, actor: actor))
    }

    func start(_ snapshot: SetupAccessSnapshot) {
        auditRunID = UUID(); observations = [:]
        active = true; requested = []; refresh(snapshot)
    }
    func refresh(_ snapshot: SetupAccessSnapshot) {
        guard active else { return }
        for (item, ready) in snapshot.observations where observations[item] != ready {
            observations[item] = ready
            audit(ready ? .observedReady : .observedMissing, step: item, actor: .system)
        }
        step = snapshot.next
        if step == .complete {
            active = false
            audit(.completed, step: .complete, actor: .app)
        }
        onUpdate?(step, active)
        guard active, requested.insert(step).inserted else { return }
        audit(.requested, step: step, actor: .app)
        onRequest?(step)
    }
    func retry(_ snapshot: SetupAccessSnapshot) {
        requested.remove(step)
        if !active {
            active = true
            audit(.resumed, step: snapshot.next, actor: .app)
        }
        refresh(snapshot)
    }
    func stop() {
        guard active else { return }
        active = false
        audit(.paused, step: step, actor: .app)
        onUpdate?(step, false)
    }
}
