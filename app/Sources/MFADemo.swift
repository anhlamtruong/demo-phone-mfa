import SwiftUI
import Foundation
import ApplicationServices
import CoreGraphics
import AppKit

#if !ONBOARDING_TESTS
@main
struct MFADemoApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .handlesExternalEvents(preferring: ["*"], allowing: ["*"])
        }
        .windowResizability(.contentSize)
        .commands { AssignmentCommands() }
    }
}
#endif

private struct AssignedLinkActionKey: FocusedValueKey { typealias Value = () -> Void }
extension FocusedValues {
    var openAssignedLink: (() -> Void)? {
        get { self[AssignedLinkActionKey.self] }
        set { self[AssignedLinkActionKey.self] = newValue }
    }
}
struct AssignmentCommands: Commands {
    @FocusedValue(\.openAssignedLink) private var openAssignedLink
    var body: some Commands {
        CommandGroup(after: .newItem) {
            Button("Open Assigned Link…") { openAssignedLink?() }
                .keyboardShortcut("o", modifiers: [.command, .shift])
                .disabled(openAssignedLink == nil)
        }
    }
}

// MARK: - Data Models

enum AppScreen {
    case setup
    case sources
    case reviewPlan
    case migrating
    case complete
    case serviceSignIn
}

// MARK: - Permission Checks

struct PermissionChecker {
    private static let screenRequestLock = NSLock()
    private static var screenRequestInFlight = false
    static func isAccessibilityGranted() -> Bool {
        AXIsProcessTrusted()
    }

    static func isScreenRecordingGranted() -> Bool {
        CGPreflightScreenCaptureAccess()
    }

    static func isIPhoneMirroringRunning() -> Bool {
        NSWorkspace.shared.runningApplications.contains {
            $0.bundleIdentifier == "com.apple.ScreenContinuity" ||
            $0.localizedName == "iPhone Mirroring"
        }
    }

    static func isChromeRunning() -> Bool {
        NSWorkspace.shared.runningApplications.contains {
            $0.bundleIdentifier == "com.google.Chrome"
        }
    }

    static func openAccessibilitySettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")!)
    }

    static func requestAccessibilityPermission() {
        // Let macOS identify the requesting executable. Opening Settings alone
        // can leave a stale registration for an earlier ad-hoc build selected.
        let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
        if !AXIsProcessTrustedWithOptions(options) { openAccessibilitySettings() }
    }

    static func openScreenRecordingSettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture")!)
    }

    static func requestScreenRecordingPermission() {
        screenRequestLock.lock()
        guard !screenRequestInFlight else { screenRequestLock.unlock(); return }
        screenRequestInFlight = true
        screenRequestLock.unlock()
        // This call can wait for a system response. Keep the checklist live.
        DispatchQueue.global(qos: .userInitiated).async {
            let granted = CGRequestScreenCaptureAccess()
            screenRequestLock.lock(); screenRequestInFlight = false; screenRequestLock.unlock()
            if !granted { DispatchQueue.main.async { openScreenRecordingSettings() } }
        }
    }

    static func openChrome() {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") else {
            NSWorkspace.shared.open(URL(string: "https://www.google.com/chrome/")!)
            return
        }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
    }

    static func openIPhoneMirroring() {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.ScreenContinuity") else { return }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
    }
}

// MARK: - ViewModel

class DemoViewModel: ObservableObject {
    @Published var screen: AppScreen = .setup
    @Published private(set) var migrationCheckpoint: MigrationCheckpoint?
    @Published private(set) var checkpointMessage = ""
    private let checkpointStore: MigrationCheckpointStore
    @Published var currentStep: String = "Preparing..."
    @Published private(set) var sourceLogins: [SourceService: SourceCredentials] = [:]
    @Published private(set) var sourceLoginMessage = "Load the supplied service logins, or enter a service login below."
    @Published private(set) var activeSourceService: SourceService?
    @Published private(set) var sourceLoginState: SourceSignInState = .waiting
    @Published private(set) var sourceLoginStates: [SourceService: SourceSignInState] = [:]
    @Published var showSourceCredentials = false
    @Published var showSlackWorkspace = false
    @Published var showSlackPasswordSetup = false
    @Published var showAWSAccount = false
    @Published private(set) var awsAccount = AWSAccountSelection.restore()
    @Published private(set) var slackPasswordSetupState: SlackPasswordRecoveryState = .idle
    private var slackPasswordRecovery: SlackPasswordRecovery?
    @Published private(set) var missingCredentialKind: SourceFormKind = .password
    @Published private(set) var credentialStorageMessage = ""
    private let serviceCredentialStore: ServiceCredentialPersisting
    private static let credentialWorker = DispatchQueue(label: "com.demo.mfa.service-credentials")
    private var checkedCredentialScopes = Set<String>()
    private var restoredCredentialScopes = Set<String>()
    private var pendingCredentialSave: [SourceService: SourceCredentials] = [:]
    @Published private(set) var slackWorkspaceHost = UserDefaults.standard.string(forKey: "SlackWorkspaceHost") ?? ""
    private var slackDiscoveryRunning = false
    private var slackBrowserBundleID = "com.google.Chrome"
    private var sourceSignInController: SourceSignInController?
    private var sourceDriverForTransfer: SourceEnrollmentDriving?
    private var destinationDriverForTransfer: AuthN8ImportDriving?
    private var transferController: AuthenticatorTransferController?
    private var managedSourceActive = false
    private var pendingTransfer = false
    private var automaticallySaveCurrentTransfer = false
    private var startup = StartupAutomation(enabled: false)
    private var didRestoreSourceLogins = false
    private var sourceLoginGeneration = UUID()
    @Published private(set) var restoringSourceLogins = false
    private var sourceSignInAuthenticator: TransferReceipt?
    @Published var transferState: TransferState = .idle
    @Published var transferMessage = ""
    var transferBusy: Bool { [.preparing, .readingPhone, .capturing, .importing, .assigningRecordGroup, .waitingForCode, .waitingForSecondCode, .fillingConfirmation, .savingConfirmation, .verifyingSavedMFA, .needsTester, .waitingForEmail].contains(transferState) }
    private let sourceBrowserEnvironment: SourceBrowserEnvironment
    @Published var accessibilityOK = false
    @Published var screenRecordingOK = false
    @Published private(set) var appManagementGranted: Bool?
    private var appManagementCheckRunning = false
    @Published private(set) var keychainAccessChecked = false
    @Published private(set) var setupAccessActive = false
    @Published private(set) var setupAccessPaused = SetupAccessPreferences.isPaused
    @Published private(set) var setupAccessMessage = "Prepare all access before starting a transfer."
    private let setupAccess = SetupAccessCoordinator()
    @Published private(set) var iphoneConnected = false
    @Published private(set) var phoneConnectionMessage = "Phone connection has not been verified."
    @Published private(set) var phoneCheckRunning = false
    @Published private(set) var openingMirroring = false
    @Published private(set) var phoneLaunchMessage = ""
    @Published var mirroringOpen = false
    @Published var sourceResults: [SourceAvailability] = []
    @Published private(set) var skippedSources: Set<AuthenticatorSource> = []
    @Published var sourceScanRunning = false
    @Published var sourceScanMessage = ""
    @Published private(set) var inventoryRunning = false
    @Published private(set) var inventoryAccounts: [SourceAccount] = []
    @Published private(set) var selectedSourceAccountIDs: Set<String> = []
    @Published private(set) var inventoryMessage = ""
    private var inventoryRequest: PhoneOperationRequest?
    private var inventoryGeneration: UUID?
    @Published private(set) var credentialsProvisioned = false
    @Published private(set) var assignedMemberLabel = ""
    @Published private(set) var provisioningInProgress = false
    @Published private(set) var restoringSavedAssignment = false
    @Published private(set) var canRetryProvisioning = false
    @Published private(set) var provisioningMessage = "AuthN8 sign-in will be provisioned by your assigned onboarding link."
    private let provisioningClient: AuthN8Provisioning?
    private let enrollmentStore: EnrollmentPersistence
    private let browserEnvironment: AuthN8BrowserEnvironment
    private let chromeProfileAccess: ChromeProfileReading
    private let phoneBridge: PhoneOnboarding
    private let phoneMonitor: PhoneConnectionMonitor
    private let phoneMirroring: PhoneMirroringActions
    private var didRequestMirroring = false
    private let clock: () -> Date
    private var enrollment: StoredEnrollment?
    private var assignedLogin: ProvisionedAuthN8Login?
    private var provisioningGeneration: UUID?
    private var provisioningRequest: ProvisioningRequest?
    private var otpRequest: ProvisioningRequest?
    private var otpGeneration: UUID?
    private var browserCredentialGeneration: UUID?
    private var browserCredentialRequest: ProvisioningRequest?
    @Published private(set) var preparingBrowserSignIn = false
    private var triedRestoringEnrollment = false
    private var restoreGeneration: UUID?
    private static let restoreWorker = DispatchQueue(label: "com.demo.mfa.restore-assignment")
    private var pendingAssignment: (OnboardingInvitation, StoredEnrollment?)?
    private var assignedLinkPromptOpen = false
    private var sourceRequest: PhoneOperationRequest?
    private var sourceGeneration: UUID?
    @Published var chromeRunning = false
    @Published private(set) var chromeInstalled = false
    @Published var chromeProfiles: [ChromeProfile] = []
    @Published private(set) var chromeProfileAccessOK = false
    @Published private(set) var choosingChromeFolder = false
    @Published var selectedProfileID = "" {
        didSet {
            if oldValue != selectedProfileID {
                SetupAccessPreferences.rememberProfile(selectedProfileID)
                cancelAuthenticatorTransfer()
                sourceSignInController?.pause(.contextChanged)
                cancelAuthN8SignIn()
                authn8Observation = .unknown
                extensionSessionVerified = false
                testerIdentityVerified = false
                advanceAccessSetup()
            }
        }
    }
    @Published var browserSetupMessage = "Choose the Chrome profile for this tester."
    @Published var authn8Observation: AuthN8WebObservation = .unknown
    @Published private(set) var browserMode: AuthN8BrowserMode = .incognito
    @Published private(set) var signInState: AuthN8SignInState = .idle
    @Published private(set) var signInMethod = ""
    // Will be set only by an observed extension interaction in this run's
    // Incognito context; installation and website sign-in are not substitutes.
    @Published private(set) var extensionSessionVerified = false
    @Published private(set) var testerIdentityVerified = false
    private var browserRun: AuthN8BrowserRun?
    private var signInController: AuthN8SignInController?
    private var managedDriver: ManagedAuthN8Driver?
    @Published private(set) var useManagedAuthN8 = false
    var authn8ModeLabel: String { useManagedAuthN8 ? "App-managed Incognito" : browserMode.label }

    var selectedProfile: ChromeProfile? { chromeProfiles.first { $0.id == selectedProfileID } }
    var extensionInstalled: Bool { selectedProfile?.extensionInstalled == true }
    var authn8LoggedIn: Bool {
        if credentialsProvisioned, let assigned = enrollment,
           assigned.expiresAt > clock().timeIntervalSince1970,
           case .signedIn(let team) = authn8Observation {
            return team == assigned.expectedTeam
        }
        return false
    }
    var authn8Status: String {
        if signInController != nil { return signInState.message }
        switch authn8Observation {
        case .unknown: return "Open AuthN8 in this run's " + browserMode.label + " window."
        case .signInRequired: return credentialsProvisioned ? "Assigned sign-in is ready for the visible AuthN8 window." : "Waiting for the assigned AuthN8 configuration."
        case .signedIn:
            return authn8LoggedIn ? "Signed in to the assigned team in " + browserMode.label + "." : "The AuthN8 session has not been matched to the assigned tester."
        }
    }

    private var checkTimer: Timer?

    var allChecksPass: Bool {
        setupAccessReady && accessibilityOK && screenRecordingOK && iphoneConnected && phoneMonitor.isReady &&
        chromeRunning && chromeProfileAccessOK && credentialsProvisioned && authn8LoggedIn && testerIdentityVerified &&
        (useManagedAuthN8 || (selectedProfile?.extensionReady(in: browserMode) == true && extensionSessionVerified))
    }

    private var setupAccessSnapshot: SetupAccessSnapshot {
        SetupAccessSnapshot(accessibility: accessibilityOK, screenRecording: screenRecordingOK,
            appManagement: appManagementGranted == true,
            chromeProfile: chromeProfileAccessOK && selectedProfile != nil,
            keychain: keychainAccessChecked, phone: iphoneConnected && phoneMonitor.isReady)
    }
    var setupAccessReady: Bool { setupAccessSnapshot.next == .complete }

    var canCheckPhone: Bool {
        accessibilityOK && screenRecordingOK && mirroringOpen && !sourceScanRunning && !inventoryRunning
    }

    var canDiscoverSources: Bool { canCheckPhone && phoneMonitor.isReady }
    var phoneNeedsDisplay: Bool { phoneMonitor.state == .observed(.notVisible) }

    func canReadAccounts(from source: AuthenticatorSource) -> Bool {
        source == .duo && !skippedSources.contains(source) && canDiscoverSources && sourceResults.contains { $0.id == source && $0.status == .detected }
    }

    var phoneSetupStatus: String {
        if !phoneLaunchMessage.isEmpty { return phoneLaunchMessage }
        if openingMirroring { return "Opening iPhone Mirroring…" }
        if !mirroringOpen { return "Open iPhone Mirroring, lock your iPhone and keep it near this Mac." }
        if !accessibilityOK || !screenRecordingOK {
            return "Lock your iPhone and keep it nearby. Grant the device permissions above so the app can verify the connection."
        }
        return phoneConnectionMessage
    }

    var successCount: Int {
        migrationCheckpoint?.records.filter { $0.stage == .verified }.count ?? 0
    }

    var failCount: Int {
        migrationCheckpoint?.records.filter { $0.stage == .failed }.count ?? 0
    }

    var allAccountsVerified: Bool {
        guard let records = migrationCheckpoint?.records else { return false }
        return !records.isEmpty && successCount == records.count
    }

    var isRunning: Bool {
        screen == .migrating
    }

    init(provisioningClient: AuthN8Provisioning? = nil,
         enrollmentStore: EnrollmentPersistence = KeychainEnrollmentStore(), clock: @escaping () -> Date = Date.init,
         browserEnvironment: AuthN8BrowserEnvironment = .live, sourceBrowserEnvironment: SourceBrowserEnvironment = .live,
         chromeProfileAccess: ChromeProfileReading = ChromeProfileAccess(),
         phoneBridge: PhoneOnboarding = NativePhoneOnboardingClient(), phoneMirroring: PhoneMirroringActions = .live,
         checkpointStore: MigrationCheckpointStore = MigrationCheckpointStore(), managedDestination: Bool = false,
         serviceCredentialStore: ServiceCredentialPersisting = ServiceCredentialStore()) {
        if let supplied = provisioningClient {
            self.provisioningClient = supplied
        } else if let endpoint = ProvisioningEndpoint.bundled() {
            self.provisioningClient = AuthN8ProvisioningClient(endpoint: endpoint, clock: clock)
        } else {
            self.provisioningClient = nil
        }
        self.enrollmentStore = enrollmentStore
        self.serviceCredentialStore = serviceCredentialStore
        self.useManagedAuthN8 = managedDestination
        self.startup = StartupAutomation(enabled: managedDestination && !ProcessInfo.processInfo.arguments.contains("--setup-only"), service: StartupPreferences.service)
        self.checkpointStore = checkpointStore
        self.browserEnvironment = browserEnvironment
        self.sourceBrowserEnvironment = sourceBrowserEnvironment
        self.chromeProfileAccess = chromeProfileAccess
        self.phoneBridge = phoneBridge
        self.phoneMonitor = PhoneConnectionMonitor(client: phoneBridge, clock: clock)
        self.phoneMirroring = phoneMirroring
        self.clock = clock
        self.appManagementGranted = AppManagementPermission.rememberedObservation()
        self.selectedProfileID = SetupAccessPreferences.profile
        setupAccess.onUpdate = { [weak self] step, active in
            guard let self = self else { return }
            self.setupAccessActive = active
            self.setupAccessMessage = active || step == .complete ? step.message : "Access setup paused. Granted access is kept."
            SetupAccessPreferences.rememberActive(active)
        }
        setupAccess.onRequest = { [weak self] step in self?.requestSetupAccess(step) }
        setupAccess.onAudit = { event in
            FlowLog.shared.record(.setupAccess, setupAudit: event)
        }
        phoneMonitor.onUpdate = { [weak self] in
            guard let self = self else { return }
            self.iphoneConnected = self.phoneMonitor.isReady
            self.phoneConnectionMessage = self.phoneMonitor.state.message
            self.phoneCheckRunning = self.phoneMonitor.isChecking
            if !self.iphoneConnected && self.phoneMonitor.state != .discovering {
                self.inventoryAccounts = []
                self.selectedSourceAccountIDs = []
                self.sourceResults = self.sourceResults.map { source in
                    self.skippedSources.contains(source.id) ? source : SourceAvailability(id: source.id, status: .unavailable, reason: "phone_not_ready")
                }
            }
            self.advanceAccessSetup()
        }
        refreshChecks()
    }

    deinit {
        checkTimer?.invalidate()
        sourceRequest?.cancel()
        inventoryRequest?.cancel()
    }

    func restoreAssignedProvisioning(force: Bool = false) {
        guard (force || !triedRestoringEnrollment), !restoringSavedAssignment, !provisioningInProgress else { return }
        triedRestoringEnrollment = true
        guard let client = provisioningClient else {
            provisioningMessage = "The onboarding service is not configured in this build."
            return
        }
        let generation = UUID()
        restoreGeneration = generation
        restoringSavedAssignment = true
        provisioningMessage = "Reading the saved assignment. Complete any macOS Keychain prompt on this Mac."
        // Keychain can wait for OS authentication. Keep the checklist and its
        // monitoring controls responsive while the system owns that prompt.
        Self.restoreWorker.async { [weak self, enrollmentStore] in
            let result = Result { try enrollmentStore.load(issuer: client.issuer) }
            DispatchQueue.main.async {
                guard let self = self, self.restoreGeneration == generation else { return }
                self.restoreGeneration = nil
                self.restoringSavedAssignment = false
                do {
                    let stored = try result.get()
                    self.keychainAccessChecked = true
                    if let stored = stored {
                        // The server may renew this same assigned invitation.
                        // Recheck it once remotely; expiry never grants access
                        // locally, and a revoked/expired server token still fails.
                        try stored.invitation.validate()
                        guard stored.expiresAt.isFinite else { throw ProvisioningClientError.invalidResponse }
                        self.beginProvisioning(invitation: stored.invitation, pinned: stored)
                    } else {
                        self.provisioningMessage = "Open your assigned onboarding link to receive this tester's AuthN8 sign-in."
                    }
                } catch ProvisioningClientError.assignmentExpired {
                    self.provisioningMessage = "This test assignment has expired. Open a renewed onboarding link."
                } catch {
                    self.keychainAccessChecked = false
                    self.provisioningMessage = "The saved assignment could not be read. Open your assigned onboarding link."
                }
                self.advanceAccessSetup()
                self.advanceStartup()
            }
        }
    }

    func restoreAssignmentAfterSetupIfReady() {
        guard !setupAccessActive, !setupAccessPaused, !triedRestoringEnrollment, accessibilityOK, screenRecordingOK,
              appManagementGranted == true, chromeProfileAccessOK else { return }
        restoreAssignedProvisioning()
    }

    func acceptOnboardingURL(_ url: URL) {
        do {
            let invitation = try OnboardingInvitation.parse(url)
            guard !isRunning else {
                provisioningMessage = "Finish or cancel the current migration before changing the tester assignment."
                return
            }
            triedRestoringEnrollment = true
            restoreGeneration = nil
            restoringSavedAssignment = false
            guard let client = provisioningClient else {
                provisioningMessage = "The onboarding service is not configured in this build."
                return
            }
            do {
                let previous = try enrollmentStore.load(issuer: client.issuer)
                let pinned = previous?.invitation == invitation ? previous : nil
                if pinned == nil { try enrollmentStore.remove(issuer: client.issuer) }
                beginProvisioning(invitation: invitation, pinned: pinned)
            } catch {
                cancelProvisioning()
                browserRun = nil
                authn8Observation = .unknown
                extensionSessionVerified = false
                migrationCheckpoint = nil
                sourceResults = []
                if sourceScanRunning { cancelSourceScan() }
                screen = .setup
                provisioningMessage = "This Mac could not switch the saved tester assignment. Check Keychain access, then reopen the assigned link."
            }
        } catch {
            provisioningMessage = "Use a valid assigned MFA Demo onboarding link."
        }
    }

    func showAssignedLinkPrompt() {
        guard !assignedLinkPromptOpen else { return }
        guard !isRunning else {
            provisioningMessage = "Finish or cancel the migration before opening another assignment."
            return
        }
        assignedLinkPromptOpen = true
        let owner = ([NSApp.keyWindow, NSApp.mainWindow].compactMap { $0 } + NSApp.windows)
            .first { $0.isVisible && !($0 is NSPanel) && $0.level == .normal }
        let dialog = NSAlert()
        dialog.messageText = "Open your assigned onboarding link"
        dialog.informativeText = "Paste the private link supplied for this tester."
        dialog.addButton(withTitle: "Use Link")
        dialog.addButton(withTitle: "Cancel")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 440, height: 26))
        field.placeholderString = "Assigned onboarding link"
        dialog.accessoryView = field
        dialog.window.initialFirstResponder = field
        let consume: (NSApplication.ModalResponse) -> Void = { [weak self] response in
            defer { self?.assignedLinkPromptOpen = false }
            let privateInput = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            field.stringValue = ""
            // Clear only a matching current pasteboard item. Never erase an
            // unrelated clipboard or claim to clear external clipboard history.
            if !privateInput.isEmpty, NSPasteboard.general.string(forType: .string) == privateInput {
                NSPasteboard.general.clearContents()
            }
            guard response == .alertFirstButtonReturn else { return }
            guard let url = URL(string: privateInput) else {
                self?.provisioningMessage = "Use a valid assigned MFA Demo onboarding link."
                return
            }
            self?.acceptOnboardingURL(url)
        }
        if let owner = owner { dialog.beginSheetModal(for: owner, completionHandler: consume) }
        else { consume(dialog.runModal()) }
    }

    private func beginProvisioning(invitation: OnboardingInvitation, pinned: StoredEnrollment?) {
        guard let client = provisioningClient else {
            provisioningMessage = "The onboarding service is not configured in this build."
            return
        }
        cancelProvisioning()
        if checkTimer != nil { restoreSourceLogins() }
        let generation = UUID()
        provisioningGeneration = generation
        pendingAssignment = (invitation, pinned)
        provisioningInProgress = true
        credentialsProvisioned = false
        assignedLogin = nil
        enrollment = nil
        browserRun = nil
        authn8Observation = .unknown
        extensionSessionVerified = false
        testerIdentityVerified = false
        migrationCheckpoint = nil
        sourceResults = []
        if sourceScanRunning { cancelSourceScan() }
        screen = .setup
        provisioningMessage = "Receiving this tester's assigned AuthN8 configuration…"
        provisioningRequest = client.login(invitation: invitation, pinned: pinned) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.provisioningGeneration == generation else { return }
                self.provisioningRequest = nil
                self.provisioningInProgress = false
                switch result {
                case .failure(let error):
                    self.canRetryProvisioning = error == .unavailable || error == .rateLimited
                    self.provisioningMessage = Self.provisioningErrorMessage(error)
                case .success(let login):
                    do {
                        try login.validate(invitation: invitation, pinned: pinned, now: self.clock())
                        let stored = StoredEnrollment(invitation: invitation, login: login)
                        self.assignedLogin = login
                        self.enrollment = stored
                        self.assignedMemberLabel = login.authn8.email + " • " + login.expected_team
                        self.credentialsProvisioned = true
                        do {
                            if stored != pinned { try self.enrollmentStore.save(stored, issuer: client.issuer) }
                            self.keychainAccessChecked = true
                            self.provisioningMessage = "AuthN8 login assigned. No AuthN8 credentials need to be entered."
                        } catch {
                            self.provisioningMessage = "Assignment received. This Mac could not remember it for reopening."
                        }
                    } catch {
                        self.provisioningMessage = Self.provisioningErrorMessage(.invalidResponse)
                    }
                }
                self.advanceAccessSetup()
                self.advanceStartup()
            }
        }
    }

    static func provisioningErrorMessage(_ error: ProvisioningClientError) -> String {
        switch error {
        case .unauthorized, .assignmentExpired: return "The test assignment is expired or unavailable. Open a renewed onboarding link."
        case .rateLimited: return "The onboarding service is busy. Try again shortly."
        case .invalidInvitation: return "Use a valid assigned MFA Demo onboarding link."
        case .invalidEndpoint: return "The onboarding service configuration needs an administrator's update."
        case .invalidResponse: return "The assigned identity could not be verified. Ask the test administrator to check the assignment."
        case .keychainUnavailable: return "The saved assignment could not be read on this Mac."
        case .unavailable: return "The onboarding service is unavailable. Check the connection and try again."
        case .recordMismatch: return "The AuthN8 record does not match the selected account. Check the import before continuing."
        }
    }

    func cancelProvisioning() {
        cancelAuthenticatorTransfer()
        sourceSignInController?.cancel(); sourceSignInController = nil; sourceLogins = [:]
        sourceLoginGeneration = UUID(); didRestoreSourceLogins = false; restoringSourceLogins = false
        migrationCheckpoint = nil
        checkpointMessage = ""
        cancelAccountInventory()
        restoreGeneration = nil
        restoringSavedAssignment = false
        cancelAuthN8SignIn()
        provisioningGeneration = nil
        provisioningRequest?.cancel()
        otpGeneration = nil
        otpRequest?.cancel()
        otpRequest = nil
        provisioningRequest = nil
        assignedLogin = nil
        enrollment = nil
        assignedMemberLabel = ""
        credentialsProvisioned = false
        testerIdentityVerified = false
        provisioningInProgress = false
        canRetryProvisioning = false
        pendingAssignment = nil
    }

    func retryAssignedProvisioning() {
        guard canRetryProvisioning, !provisioningInProgress, !isRunning, let pending = pendingAssignment else { return }
        beginProvisioning(invitation: pending.0, pinned: pending.1)
    }

    @discardableResult func fetchAssignedLoginOTP(completion: @escaping (Result<AuthN8OneTimeCode, ProvisioningClientError>) -> Void) -> ProvisioningRequest? {
        guard let client = provisioningClient, let enrollment = enrollment, credentialsProvisioned,
              let generation = provisioningGeneration else { completion(.failure(.unauthorized)); return nil }
        otpRequest?.cancel()
        let attempt = UUID()
        otpGeneration = attempt
        otpRequest = client.otp(enrollment: enrollment) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.provisioningGeneration == generation, self.otpGeneration == attempt else {
                    completion(.failure(.unauthorized)); return
                }
                self.otpRequest = nil
                if case .failure(let error) = result { self.provisioningMessage = Self.provisioningErrorMessage(error) }
                completion(result)
            }
        }
        return otpRequest
    }

    func refreshChecks() {
        if let assigned = enrollment, assigned.expiresAt <= clock().timeIntervalSince1970 {
            cancelProvisioning()
            browserRun = nil
            authn8Observation = .unknown
            extensionSessionVerified = false
            provisioningMessage = "This test assignment has expired. Open a renewed onboarding link."
        }
        accessibilityOK = PermissionChecker.isAccessibilityGranted()
        screenRecordingOK = PermissionChecker.isScreenRecordingGranted()
        refreshAppManagementPermission()
        mirroringOpen = phoneMirroring.isRunning()
        if mirroringOpen { phoneLaunchMessage = "" }
        phoneMonitor.tick(canObserve: accessibilityOK && screenRecordingOK && mirroringOpen,
            busy: sourceScanRunning || inventoryRunning || isRunning || sourceLoginState == .readingPhone || transferState == .readingPhone)
        chromeRunning = PermissionChecker.isChromeRunning()
        chromeInstalled = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") != nil
        do {
            chromeProfiles = try chromeProfileAccess.load()
            chromeProfileAccessOK = true
            browserSetupMessage = selectedProfile?.extensionInstalled == true && selectedProfile?.extensionEnabled == nil
                ? "Chrome's extension status could not be verified. Check the selected profile in Chrome."
                : "Select the profile containing your AuthN8 extension."
        } catch ChromeProfileAccessError.selectionRequired {
            chromeProfileAccessOK = false
            chromeProfiles = []
            browserSetupMessage = "Allow Chrome profile checks below to choose your tester profile."
        } catch {
            chromeProfileAccessOK = false
            chromeProfiles = []
            browserSetupMessage = "Chrome settings could not be read. Open Chrome, then retry profile checks."
        }
        if let controller = sourceSignInController {
            if accessibilityOK && chromeProfileAccessOK && selectedProfile?.directory == controller.run.profileDirectory {
                controller.tick()
            } else { controller.pause(.contextChanged) }
        }
        if browserRun != nil {
            if !chromeProfileAccessOK || selectedProfile == nil { signInController?.pause(.profileUnavailable) }
            startAssignedSignInIfReady()
            signInController?.tick()
        } else {
            authn8Observation = .unknown
        }
        // Construction and background probes must not trigger Keychain UI.
        // Automatic restore starts only while the visible checklist is polling.
        if checkTimer != nil { restoreAssignmentAfterSetupIfReady() }
        advanceAccessSetup()
        advanceStartup()
    }

    func chooseChromeFolder() {
        guard !choosingChromeFolder, !isRunning else { return }
        choosingChromeFolder = true
        chromeProfileAccess.requestSelection { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.choosingChromeFolder = false
                switch result {
                case .success:
                    // Read again rather than trusting the picker callback or a
                    // selected-folder flag as current readiness evidence.
                    self.refreshChecks()
                case .failure(.cancelled):
                    self.browserSetupMessage = "Profile checks were not allowed. You can allow them when ready."
                case .failure(.unexpectedFolder):
                    self.browserSetupMessage = "Only the standard Chrome settings folder is supported on this Mac."
                case .failure:
                    self.browserSetupMessage = "The selected Chrome settings could not be read. Check macOS access, then try again."
                }
                self.advanceAccessSetup()
            }
        }
    }

    private func refreshAppManagementPermission() {
        guard !appManagementCheckRunning else { return }
        appManagementCheckRunning = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let observed = AppManagementPermission.observe()
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.appManagementCheckRunning = false
                if let observed = observed {
                    self.appManagementGranted = observed
                    AppManagementPermission.remember(observed)
                }
                self.advanceAccessSetup()
            }
        }
    }

    func startAccessSetup() {
        guard !isRunning, !transferBusy else { return }
        setupAccessPaused = false
        SetupAccessPreferences.rememberPaused(false)
        screen = .setup
        setupAccess.start(setupAccessSnapshot)
    }
    func continueAccessSetup() {
        setupAccessPaused = false
        SetupAccessPreferences.rememberPaused(false)
        setupAccess.retry(setupAccessSnapshot)
    }
    func pauseAccessSetup() {
        setupAccessPaused = true
        SetupAccessPreferences.rememberPaused(true)
        setupAccess.stop()
    }
    private func advanceAccessSetup() { setupAccess.refresh(setupAccessSnapshot) }
    private func requestSetupAccess(_ step: SetupAccessStep) {
        switch step {
        case .accessibility: PermissionChecker.requestAccessibilityPermission()
        case .screenRecording: PermissionChecker.requestScreenRecordingPermission()
        case .appManagement: AppManagementPermission.openSettings()
        case .chromeProfile:
            if !chromeProfileAccessOK { chooseChromeFolder() }
            else if chromeProfiles.count == 1 { selectedProfileID = chromeProfiles[0].id }
        case .keychain: restoreAssignedProvisioning(force: true)
        case .phone:
            if !mirroringOpen || phoneNeedsDisplay { openPhoneMirroring() }
            else { checkPhoneConnection() }
        case .complete: break
        }
    }

    func startPollingChecks() {
        checkTimer?.invalidate()
        // SetupAccessCoordinator opens Mirroring when the phone step is reached.
        // Polling must not open another setup surface ahead of the current permission.
        phoneMonitor.start()
        restoreSourceLogins()
        if SetupAccessPreferences.shouldResume && !setupAccessPaused { startAccessSetup() }
        refreshChecks()
        let timer = Timer(timeInterval: 2.0, repeats: true) { [weak self] _ in
            DispatchQueue.main.async { self?.refreshChecks() }
        }
        RunLoop.main.add(timer, forMode: .common)
        checkTimer = timer
    }

    func openPhoneMirroring() {
        guard !openingMirroring else { return }
        didRequestMirroring = true
        openingMirroring = true
        phoneLaunchMessage = ""
        phoneMirroring.open { [weak self] requested in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.openingMirroring = false
                self.mirroringOpen = self.phoneMirroring.isRunning()
                if !requested && !self.mirroringOpen {
                    self.phoneLaunchMessage = "iPhone Mirroring could not be opened on this Mac. Check that it is installed and supported."
                }
                self.checkPhoneConnection()
            }
        }
    }

    func checkPhoneConnection() {
        phoneMonitor.start()
        phoneMonitor.tick(canObserve: accessibilityOK && screenRecordingOK && mirroringOpen,
            busy: sourceScanRunning || inventoryRunning || isRunning || sourceLoginState == .readingPhone || transferState == .readingPhone)
    }

    func stopPollingChecks() {
        checkTimer?.invalidate()
        checkTimer = nil
        phoneMonitor.stop()
    }

    func suspendVisibleWork() {
        cancelSlackPasswordSetup()
        stopPollingChecks()
        if sourceScanRunning { cancelSourceScan() }
        cancelAccountInventory()
        pauseAuthN8SignIn()
        sourceSignInController?.pause()
    }

    func loadSourceLogins() {
        let generation = UUID()
        sourceLoginGeneration = generation
        restoringSourceLogins = false
        SourceCredentialFile.choose { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.sourceLoginGeneration == generation else { return }
                self.applySourceLogins(result)
            }
        }
    }

    private func restoreSourceLogins() {
        guard !didRestoreSourceLogins else { return }
        didRestoreSourceLogins = true
        let generation = UUID()
        sourceLoginGeneration = generation
        restoringSourceLogins = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try SourceCredentialFile.restore() }
            DispatchQueue.main.async {
                guard let self = self, self.sourceLoginGeneration == generation else { return }
                self.restoringSourceLogins = false
                switch result {
                case .success(let logins):
                    if let logins = logins { self.applySourceLogins(.success(logins)) }
                case .failure(let error): self.applySourceLogins(.failure(error))
                }
            }
        }
    }

    private func applySourceLogins(_ result: Result<[SourceService: SourceCredentials], Error>) {
        switch result {
        case .success(let logins):
            sourceSignInController?.cancel()
            sourceLogins = logins
            if let target = logins[.aws]?.awsAccount { awsAccount = target; target.remember() }
            FlowLog.shared.record(.sourceLoginsLoaded, counts: ["services": logins.count])
            sourceLoginMessage = "Supplied logins loaded for " + SourceService.allCases.filter { logins[$0] != nil }.map(\.name).joined(separator: ", ") + ". Passwords are kept only for this app session."
        case .failure:
            FlowLog.shared.record(.sourceLoginsRejected)
            sourceSignInController?.cancel()
            sourceLogins = [:]
            sourceLoginMessage = "The supplied login file could not be read. Check its service fields; no credentials were used."
        }
        advanceStartup()
    }

    private func advanceStartup() {
        guard checkTimer != nil, !setupAccessPaused, !provisioningInProgress, !restoringSavedAssignment, credentialsProvisioned else { return }
        startup.selectService(nextSourceService)
        let previouslyVerified = startup.service.map { hasVerifiedAuthenticator($0) } ?? false
        let action = startup.next(permissionsReady: setupAccessReady,
            phoneReady: setupAccessReady, authN8Open: browserRun != nil, authN8Verified: testerIdentityVerified,
            loginReady: true, sourceActive: transferBusy || showAWSAccount || showSourceCredentials || showSlackWorkspace ||
                (sourceSignInController != nil && transferState != .verified))
        switch action {
        case .openAuthN8: openDashboard()
        case .startService(let service):
            if previouslyVerified {
                // Restore the durable completed result. A new sign-in is an
                // explicit Test sign-in action, not a prerequisite to showing
                // the next service whenever the app is reopened.
                activeSourceService = service
                sourceLoginState = .readyForMFA
                sourceLoginStates[service] = .readyForMFA
                transferState = .verified
                transferMessage = service.name + " was saved and verified in AuthN8."
                sourceLoginMessage = transferMessage
                screen = .serviceSignIn
            } else {
                beginSourceSignIn(service, transferAfterSignIn: true, saveAutomatically: true)
            }
        case nil: break
        }
    }
    func startServiceFlow(_ service: SourceService) {
        guard service == nextSourceService else {
            sourceLoginMessage = "Finish the current service before starting " + service.name + "."
            return
        }
        startup.resume()
        beginSourceSignIn(service, transferAfterSignIn: true, saveAutomatically: true)
    }

    func setSourceLogin(_ service: SourceService, username: String, password: String) {
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let target = service == .aws ? awsAccount : nil
        let credentials = SourceCredentials(username: user, password: password,
                                            identity: target?.identity ?? user,
                                            workspaceHost: service == .slack && !slackWorkspaceHost.isEmpty ? slackWorkspaceHost : nil,
                                            awsAccount: target)
        do {
            try credentials.validate()
            sourceLoginGeneration = UUID(); restoringSourceLogins = false
            if activeSourceService == service { sourceSignInController?.cancel() }
            sourceLogins[service] = credentials
            pendingCredentialSave[service] = credentials
            sourceLoginMessage = service.name + " login is ready for this app session."
            advanceStartup()
        } catch { sourceLoginMessage = "Enter the service username and password first." }
    }

    func hasImportedAuthenticator(_ service: SourceService) -> Bool {
        guard let enrollment = enrollment, let credentials = sourceLogins[service],
              let saved = try? TransferReceiptStore().load(assignment: enrollment.invitation.runID,
                  service: service, identity: credentials.receiptIdentity) else { return false }
        return ["imported", "savePending", "saved", "verified"].contains(saved.stage)
    }
    func hasUnconfirmedAuthenticator(_ service: SourceService) -> Bool {
        guard let enrollment = enrollment, let credentials = sourceLogins[service],
              let saved = try? TransferReceiptStore().load(assignment: enrollment.invitation.runID,
                  service: service, identity: credentials.receiptIdentity) else { return false }
        return saved.stage == "imported"
    }
    func hasVerifiedAuthenticator(_ service: SourceService) -> Bool {
        guard let enrollment = enrollment, let credentials = sourceLogins[service],
              let saved = try? TransferReceiptStore().load(assignment: enrollment.invitation.runID,
                  service: service, identity: credentials.receiptIdentity) else { return false }
        return saved.stage == "verified"
    }
    var completedSourceService: SourceService? {
        guard transferState == .verified, let service = activeSourceService,
              hasVerifiedAuthenticator(service) else { return nil }
        return service
    }
    var nextSourceService: SourceService? {
        SourceService.migrationOrder.first { !hasVerifiedAuthenticator($0) }
    }
    func selectAWSAccount(_ raw: String) {
        guard !transferBusy, let data = raw.data(using: .utf8), data.count <= 2048 else { return }
        do {
            guard let fields = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  Set(fields.keys) == ["kind", "accountID", "username"] else { throw ProvisioningClientError.invalidResponse }
            let target = try JSONDecoder().decode(AWSAccountSelection.self, from: data)
            try target.validate()
            if awsAccount != target { sourceLogins.removeValue(forKey: .aws) }
            awsAccount = target; target.remember(); showAWSAccount = false
            beginSourceSignIn(.aws, transferAfterSignIn: true, saveAutomatically: true)
        } catch {
            sourceLoginMessage = "Enter the 12-digit AWS account ID and the IAM username or root email for this transfer."
        }
    }
    func selectSlackWorkspace(_ text: String) {
        let stripped = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let host = URL(string: stripped.contains("://") ? stripped : "https://" + stripped)?.host ?? ""
        guard (try? SourceBrowserRun(service: .slack, profileDirectory: selectedProfileID, workspaceHost: host)) != nil else {
            sourceLoginMessage = "Enter a Slack workspace URL such as your-team.slack.com."; return
        }
        slackWorkspaceHost = host
        UserDefaults.standard.set(host, forKey: "SlackWorkspaceHost")
        showSlackWorkspace = false
        beginSourceSignIn(.slack, transferAfterSignIn: true, saveAutomatically: true)
    }
    func supplyRequestedCredentials(username: String, password: String) {
        guard let service = activeSourceService, let controller = sourceSignInController else { return }
        let identity = sourceLogins[service]?.identity ?? username.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = service == .aws ? (sourceLogins[service]?.username ?? awsAccount?.username ?? username) : identity
        let value = SourceCredentials(username: user, password: password, identity: identity, workspaceHost: service == .slack ? slackWorkspaceHost : nil,
                                      awsAccount: service == .aws ? awsAccount : nil)
        do {
            if !password.isEmpty { pendingCredentialSave[service] = value }
            else { pendingCredentialSave.removeValue(forKey: service) }
            try controller.supplyCredentials(value)
            sourceLogins[service] = value; showSourceCredentials = false
            FlowLog.shared.record(.sourceState, service: service, run: controller.run.id, reason: "credentialsProvided")
        } catch {
            pendingCredentialSave.removeValue(forKey: service)
            sourceLoginMessage = "Check the requested sign-in details and try again."
        }
    }
    func startSlackPasswordSetup() {
        guard activeSourceService == .slack, let controller = sourceSignInController,
              controller.state == .paused(.credentialsNeeded), let driver = sourceDriverForTransfer,
              let email = sourceLogins[.slack]?.identity else { return }
        showSourceCredentials = false
        slackPasswordRecovery?.cancel()
        let recovery = SlackPasswordRecovery(run: controller.run, email: email, source: driver)
        slackPasswordRecovery = recovery
        slackPasswordSetupState = .idle
        recovery.onUpdate = { [weak self, weak recovery] state in
            guard let self = self, self.slackPasswordRecovery === recovery else { return }
            self.slackPasswordSetupState = state
        }
        recovery.onAccepted = { [weak self, weak recovery] password in
            guard let self = self, self.slackPasswordRecovery === recovery else { return }
            self.showSlackPasswordSetup = false
            self.supplyRequestedCredentials(username: email, password: password)
        }
        DispatchQueue.main.async { [weak self] in self?.showSlackPasswordSetup = true; recovery.start() }
    }
    func submitSlackPasswordSetup(password: String, confirmation: String) {
        guard password == confirmation else { return }
        slackPasswordRecovery?.submit(password)
    }
    func cancelSlackPasswordSetup() {
        slackPasswordRecovery?.cancel(); slackPasswordRecovery = nil
        showSlackPasswordSetup = false
    }
    private func requestMissingServiceCredential(_ service: SourceService, controller: SourceSignInController) {
        missingCredentialKind = controller.requestedForm ?? .password
        guard let known = sourceLogins[service], let scope = try? ServiceCredentialScope(service: service, identity: known.identity, workspace: known.workspaceHost),
              checkedCredentialScopes.insert(scope.key).inserted else { showSourceCredentials = true; return }
        credentialStorageMessage = "Checking the saved " + service.name + " login on this Mac…"
        let store = serviceCredentialStore
        Self.credentialWorker.async { [weak self, weak controller] in
            let result = Result { try store.load(scope) }
            DispatchQueue.main.async {
                guard let self = self, let controller = controller, self.sourceSignInController === controller,
                      controller.state == .paused(.credentialsNeeded) else { return }
                if case .success(let saved?) = result {
                    do {
                        self.sourceLogins[service] = saved
                        self.restoredCredentialScopes.insert(scope.key)
                        try controller.supplyCredentials(saved)
                        self.credentialStorageMessage = "Using the saved " + service.name + " login."
                        FlowLog.shared.record(.sourceState, service: service, run: controller.run.id, reason: "credentialsRestored")
                        return
                    } catch { }
                }
                self.credentialStorageMessage = result.isFailure ? "Saved login could not be unlocked. Enter it to continue." : ""
                self.showSourceCredentials = true
            }
        }
    }
    private func rememberAcceptedServiceCredential(_ service: SourceService, controller: SourceSignInController) {
        guard let accepted = pendingCredentialSave.removeValue(forKey: service), controller.submittedPassword else { return }
        credentialStorageMessage = "Saving the accepted " + service.name + " login securely…"
        let store = serviceCredentialStore
        Self.credentialWorker.async { [weak self] in
            let result = Result { try store.save(accepted, service: service) }
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.credentialStorageMessage = result.isFailure ? "Sign-in succeeded, but the login could not be saved on this Mac." : service.name + " login saved securely on this Mac."
                FlowLog.shared.record(.sourceState, service: service, run: controller.run.id, reason: result.isFailure ? "credentialSaveFailed" : "credentialsSaved")
            }
        }
    }
    func sourceProgressMessage(_ service: SourceService) -> String {
        if service == completedSourceService || (activeSourceService != service && hasVerifiedAuthenticator(service)) {
            return "Moved to AuthN8 · fresh sign-in verified"
        }
        return sourceLoginStates[service]?.message ?? (sourceLogins[service] == nil ? "Login needed" : "Ready to transfer")
    }
    func repeatVerifiedTransfer(_ service: SourceService) {
        guard !transferBusy, managedDriver != nil, let enrollment = enrollment,
              let credentials = sourceLogins[service] else { return }
        guard setupAccessReady else { startAccessSetup(); return }
        transferController?.cancel()
        do {
            guard let previous = try TransferReceiptStore().load(assignment: enrollment.invitation.runID,
                service: service, identity: credentials.receiptIdentity), previous.stage == "verified" else { return }
            beginSourceSignIn(service, managed: true, transferAfterSignIn: true, saveAutomatically: true,
                authenticatorForSignIn: previous)
        } catch {
            sourceLoginMessage = "The verified transfer could not be restarted. Its AuthN8 record was retained."
        }
    }
    func restartUnconfirmedTransfer(_ service: SourceService) {
        guard !transferBusy, let enrollment = enrollment, let credentials = sourceLogins[service] else { return }
        guard setupAccessReady else { startAccessSetup(); return }
        transferController?.cancel()
        do {
            try TransferReceiptStore().archiveUnconfirmed(assignment: enrollment.invitation.runID,
                service: service, identity: credentials.receiptIdentity)
            beginSourceSignIn(service, managed: true, transferAfterSignIn: true, saveAutomatically: true)
        } catch {
            sourceLoginMessage = "The existing transfer could not be safely restarted. Its record was retained."
        }
    }

    func verifyImportedAuthenticator(_ service: SourceService) {
        guard testerIdentityVerified, managedDriver != nil, let enrollment = enrollment,
              let credentials = sourceLogins[service],
              let saved = try? TransferReceiptStore().load(assignment: enrollment.invitation.runID,
                  service: service, identity: credentials.receiptIdentity),
              ["imported", "savePending", "saved", "verified"].contains(saved.stage) else {
            sourceLoginMessage = "Sign in to the assigned AuthN8 account and load this service's login before verifying its existing import."
            return
        }
        beginSourceSignIn(service, managed: true, verification: saved)
    }

    func beginSourceSignIn(_ service: SourceService, managed: Bool = false, transferAfterSignIn: Bool = false,
                           saveAutomatically: Bool = false,
                           verification: TransferReceipt? = nil,
                           authenticatorForSignIn: TransferReceipt? = nil,
                           recoveringFromFocusLoss: Bool = false) {
        if transferAfterSignIn && !recoveringFromFocusLoss && !setupAccessReady { startAccessSetup(); return }
        cancelSlackPasswordSetup()
        if service == .aws {
            guard let target = awsAccount else {
                sourceSignInController?.cancel(); showSourceCredentials = false
                sourceLoginMessage = "Choose the AWS account for this transfer. Organization SSO uses its identity provider's MFA."
                activeSourceService = .aws; showAWSAccount = true; screen = .serviceSignIn; return
            }
            if sourceLogins[.aws] == nil {
                sourceLogins[.aws] = SourceCredentials(username: target.username, password: "", identity: target.identity, awsAccount: target)
            }
        }
        if service == .slack && slackWorkspaceHost.isEmpty {
            guard !slackDiscoveryRunning else { return }
            screen = .serviceSignIn
            slackDiscoveryRunning = true
            sourceLoginMessage = "Looking for an existing Slack workspace session…"
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let sessions = SourceSessionDiscovery.slackSessions()
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.slackDiscoveryRunning = false
                    if sessions.count == 1 { self.slackBrowserBundleID = sessions[0].browserBundleID; self.selectSlackWorkspace(sessions[0].host) }
                    else { self.showSlackWorkspace = true }
                }
            }
            return
        }
        startup.didStartService()
        if transferAfterSignIn { StartupPreferences.remember(service) }
        if recoveringFromFocusLoss {
            guard managed, activeSourceService == service,
                  transferState == .sourceNotVisible || sourceLoginState == .paused(.notVisible) else { return }
        }
        // Reading the phone moves focus to Mirroring. A missing desktop/window
        // observation at that point is not a revoked permission and must not
        // prevent the already-started transfer's managed-browser recovery.
        let accessReady = recoveringFromFocusLoss || service == .slack ? setupAccessSnapshot.permissionsReady : setupAccessReady
        if transferAfterSignIn && !accessReady { startAccessSetup(); return }
        if verification == nil, authenticatorForSignIn == nil, let enrollment = enrollment, let credentials = sourceLogins[service],
           let saved = try? TransferReceiptStore().load(assignment: enrollment.invitation.runID,
               service: service, identity: credentials.receiptIdentity), ["savePending", "saved", "verified"].contains(saved.stage) {
            verifyImportedAuthenticator(service)
            return
        }
        let useManaged = managed || (managedSourceActive && activeSourceService == service)
        let signInAuthenticator = verification ?? authenticatorForSignIn
        sourceSignInAuthenticator = signInAuthenticator
        automaticallySaveCurrentTransfer = transferAfterSignIn && saveAutomatically && verification == nil
        transferController?.cancel(); transferController = nil; transferState = .idle; pendingTransfer = false
        guard accessibilityOK, chromeProfileAccessOK, let profile = selectedProfile else {
            sourceLoginMessage = "Complete Accessibility and Chrome profile setup, then load this service's login."
            return
        }
        do {
            if service == .slack, sourceLogins[service] == nil,
               let email = UserDefaults.standard.string(forKey:"SlackIdentity."+slackWorkspaceHost), SlackPasswordRecoveryPolicy.validEmail(email) {
                sourceLogins[service] = SourceCredentials(username:email,password:"",identity:email,workspaceHost:slackWorkspaceHost)
            }
            let credentials = sourceLogins[service]
            sourceSignInController?.cancel()
            let run = try SourceBrowserRun(service: service, profileDirectory: profile.directory, mode: useManaged ? .incognito : .regularProfile,
                                          workspaceHost: service == .slack ? slackWorkspaceHost : nil,
                                          browserBundleID: service == .slack && !useManaged ? slackBrowserBundleID : "com.google.Chrome",
                                          awsAccount: service == .aws ? awsAccount : nil)
            let candidate: SourceSignInDriving? = useManaged ? managedDriver?.sourceDriver(run: run) : sourceBrowserEnvironment.driver()
            guard let driver = candidate else { throw ProvisioningClientError.unavailable }
            if let client = provisioningClient as? AuthN8ProvisioningClient, let assignment = enrollment {
                driver.setPlanner(AssignedScenePlanner(client: client, enrollment: assignment, service: service))
            }
            if useManaged {
                managedDriver?.resumeActions(); signInController?.finishForImport()
                sourceLoginMessage = "Using an app-managed " + service.name + " session because the existing window could not be controlled."
            }
            if verification != nil {
                sourceLoginMessage = "Verifying the existing AuthN8 authenticator with a fresh private sign-in. No MFA settings will be changed."
            }
            FlowLog.shared.record(.sourceStart, service: service, run: run.id)
            let controller = try SourceSignInController(run: run, credentials: credentials,
                expiresAt: Date(timeIntervalSince1970: min(enrollment?.expiresAt ?? .greatestFiniteMagnitude, clock().addingTimeInterval(3600).timeIntervalSince1970)), driver: driver, clock: clock,
                usesImportedAuthenticator: signInAuthenticator != nil) { [weak self] requestedService, account, completion in
                    guard let self = self, self.accessibilityOK, self.screenRecordingOK else {
                        completion(.failure(.componentUnavailable)); return nil
                    }
                    if let signInAuthenticator = signInAuthenticator {
                        guard signInAuthenticator.service == requestedService, self.testerIdentityVerified,
                              let destination = self.destinationDriverForTransfer, let destinationRun = self.browserRun,
                              let enrollment = self.enrollment else { completion(.failure(.invalidResponse)); return nil }
                        let request = ImportedAuthenticatorCodeRequest(driver: destination)
                        request.start(run: destinationRun, receipt: signInAuthenticator, enrollment: enrollment,
                                      api: self.provisioningClient as? AuthN8RecordCodeReading, completion: completion)
                        return request
                    }
                    return self.phoneBridge.sourceCode(service: requestedService, account: account, completion: completion)
                }
            controller.onUpdate = { [weak self, weak controller] state in
                guard let self = self, let controller = controller, self.sourceSignInController === controller else { return }
                self.sourceLoginState = state
                self.sourceLoginStates[service] = state
                if state == .paused(.credentialsNeeded) {
                    self.requestMissingServiceCredential(service, controller: controller)
                    FlowLog.shared.record(.sourceState, service: service, run: controller.run.id, reason: "credentialsNeeded")
                }
                if state == .stopped(.credentialsRejected) {
                    self.pendingCredentialSave.removeValue(forKey: service)
                    if let previous = self.sourceLogins[service], let scope = try? ServiceCredentialScope(service: service, identity: previous.identity, workspace: previous.workspaceHost) {
                        self.checkedCredentialScopes.insert(scope.key)
                        if self.restoredCredentialScopes.remove(scope.key) != nil {
                            let store = self.serviceCredentialStore
                            Self.credentialWorker.async { try? store.remove(scope) }
                        }
                        self.sourceLogins[service] = SourceCredentials(username: previous.username, password: "", identity: previous.identity,
                            totpAccount: previous.totpAccount, workspaceHost: previous.workspaceHost)
                        self.credentialStorageMessage = service.name + " rejected the password. Enter an updated password."
                        if service == .slack {
                            DispatchQueue.main.async {
                                guard self.sourceSignInController === controller else { return }
                                self.beginSourceSignIn(service, managed: useManaged, transferAfterSignIn: transferAfterSignIn,
                                    saveAutomatically: saveAutomatically, verification: verification, authenticatorForSignIn: authenticatorForSignIn)
                            }
                        }
                    }
                    return
                }
                if state == .readyForMFA { self.rememberAcceptedServiceCredential(service, controller: controller) }
                if state == .paused(.notVisible), !useManaged, transferAfterSignIn || verification != nil {
                    // No submit happened: native focus restoration failed
                    // after Mirroring took focus. Retry once in a fresh owned
                    // browser, retaining assignment/identity/receipt pins.
                    DispatchQueue.main.async {
                        guard self.sourceSignInController === controller else { return }
                        self.beginSourceSignIn(service, managed: true, transferAfterSignIn: transferAfterSignIn,
                            saveAutomatically: saveAutomatically, verification: verification,
                            authenticatorForSignIn: authenticatorForSignIn, recoveringFromFocusLoss: true)
                    }
                    return
                }
                if state == .readyForMFA, var saved = verification {
                    guard let identity = self.sourceLogins[service]?.receiptIdentity ?? credentials?.receiptIdentity else { return }
                    guard controller.submittedTOTP else {
                        self.sourceLoginMessage = "The account signed in without requesting the imported AuthN8 code. Its new authenticator has not been verified."
                        return
                    }
                    do {
                        saved.stage = "verified"
                        try TransferReceiptStore().save(saved, identity: identity)
                        self.transferState = .verified
                        self.transferMessage = "A fresh private sign-in accepted the imported AuthN8 code and verified the assigned service account."
                        self.sourceLoginMessage = self.transferMessage
                        FlowLog.shared.record(.transferState, service: service, run: controller.run.id, reason: "verified")
                        self.advanceStartup()
                    } catch {
                        self.sourceLoginMessage = "The service accepted the AuthN8 code, but the saved receipt could not be updated."
                    }
                    return
                }
                if state == .readyForMFA && transferAfterSignIn {
                    if self.hasVerifiedAuthenticator(service) {
                        self.transferState = .verified
                        self.transferMessage = service.name + " was already verified in AuthN8."
                        self.advanceStartup(); return
                    }
                    guard let identity = self.sourceLogins[service]?.receiptIdentity ?? credentials?.receiptIdentity else { return }
                    if let previous = authenticatorForSignIn, let enrollment = self.enrollment {
                        do {
                            let retained = try TransferReceiptStore().archiveVerifiedForRepeat(
                                assignment: enrollment.invitation.runID, service: service, identity: identity,
                                expectedOperation: previous.operation)
                            guard retained.operation == previous.operation else { throw CheckpointFailure.conflict }
                        } catch {
                            self.sourceLoginMessage = "The previous transfer changed while signing in. Review it before repeating the transfer."
                            return
                        }
                    }
                    DispatchQueue.main.async { self.prepareAuthenticatorTransfer() }
                }
            }
            controller.onIdentity = { [weak self] identity in
                guard let self = self else { return }
                let prior = self.sourceLogins[service]
                self.sourceLogins[service] = SourceCredentials(username: service == .aws ? (self.awsAccount?.username ?? identity) : identity,
                    password: prior?.password ?? "", identity: identity, totpAccount: prior?.totpAccount,
                    workspaceHost: service == .slack ? self.slackWorkspaceHost : nil, awsAccount: service == .aws ? self.awsAccount : nil)
                if service == .slack { UserDefaults.standard.set(identity,forKey:"SlackIdentity."+self.slackWorkspaceHost) }
            }
            sourceSignInController = controller; activeSourceService = service; sourceLoginState = .opening
            sourceDriverForTransfer = driver as? SourceEnrollmentDriving
            managedSourceActive = useManaged
            screen = .serviceSignIn
            if !useManaged { try sourceBrowserEnvironment.open(run) }
            controller.tick()
        } catch {
            sourceLoginMessage = "The service browser could not be opened. Check Chrome and try again."
        }
    }

    func pauseSourceSignIn() { cancelSlackPasswordSetup(); startup.stop(); sourceSignInController?.pause() }
    func resumeSourceSignIn() { startup.resume(); sourceSignInController?.resume() }
    func approveSharedMetaAccount() { sourceSignInController?.approveSharedMetaAccount() }
    func cancelSourceSignIn() {
        cancelSlackPasswordSetup()
        showAWSAccount = false
        showSourceCredentials = false
        showSlackWorkspace = false
        startup.stop()
        if let service = activeSourceService { pendingCredentialSave.removeValue(forKey: service) }
        sourceSignInController?.cancel()
        if sourceSignInController == nil { sourceLoginState = .cancelled }
    }

    func prepareAuthenticatorTransfer() {
        guard let service = activeSourceService, sourceLoginState == .readyForMFA,
              let sourceRun = sourceSignInController?.run, let credentials = sourceLogins[service],
              let source = sourceDriverForTransfer, let enrollment = enrollment else {
            transferMessage = "Complete the service sign-in first."; return
        }
        guard testerIdentityVerified, let run = browserRun, let destination = destinationDriverForTransfer else {
            pendingTransfer = true; screen = .setup
            transferMessage = "Verifying the assigned AuthN8 account before importing…"
            openDashboard(); return
        }
        pendingTransfer = false
        signInController?.finishForImport()
        let existingAuthenticator = sourceSignInAuthenticator
        let controller = AuthenticatorTransferController(sourceRun: sourceRun, destinationRun: run,
            source: source, destination: destination, credentials: credentials, enrollment: enrollment,
            recordAPI: provisioningClient as? AuthN8RecordCodeReading,
            automaticallySave: automaticallySaveCurrentTransfer) { [weak self] service, account, completion in
                guard let self = self, self.accessibilityOK, self.screenRecordingOK else { completion(.failure(.componentUnavailable)); return nil }
                if let existing = existingAuthenticator {
                    guard existing.service == service else { completion(.failure(.invalidResponse)); return nil }
                    let request = ImportedAuthenticatorCodeRequest(driver: destination)
                    request.start(run: run, receipt: existing, enrollment: enrollment,
                        api: self.provisioningClient as? AuthN8RecordCodeReading, completion: completion)
                    return request
                }
                return self.phoneBridge.sourceCode(service: service, account: account, completion: completion)
            }
        transferController = controller
        controller.onUpdate = { [weak self, weak controller] state in
            guard let self = self, let controller = controller, self.transferController === controller else { return }
            self.transferState = state; self.transferMessage = state.message
            if state == .sourceNotVisible, !self.managedSourceActive, self.managedDriver != nil {
                let saveAutomatically = self.automaticallySaveCurrentTransfer
                let existingAuthenticator = self.sourceSignInAuthenticator
                DispatchQueue.main.async {
                    self.beginSourceSignIn(service, managed: true, transferAfterSignIn: true,
                        saveAutomatically: saveAutomatically, authenticatorForSignIn: existingAuthenticator,
                        recoveringFromFocusLoss: true)
                }
            }
            if state == .verifyingSavedMFA, self.automaticallySaveCurrentTransfer {
                DispatchQueue.main.async { [weak self, weak controller] in
                    guard let self = self, let controller = controller,
                          self.transferController === controller, self.transferState == .verifyingSavedMFA else { return }
                    self.verifyImportedAuthenticator(service)
                }
            }
        }
        screen = .serviceSignIn; transferState = .preparing; transferMessage = TransferState.preparing.message
        controller.start()
    }
    func cancelAuthenticatorTransfer() { pendingTransfer = false; transferController?.cancel() }
    func pauseAuthenticatorTransfer() { transferController?.pause() }
    func resumeAuthenticatorTransfer() { transferController?.resume() }
    func refreshTransferCode() { transferController?.refreshCode() }
    func fillTransferCode() { transferController?.fillCode() }
    func checkTransferResult() { transferController?.checkServiceResult() }
    func copyTransferCode() {
        guard let code = transferController?.code, code.expiresAt > clock() else {
            transferMessage = "That code expired. Request a fresh AuthN8 code."; return
        }
        NSPasteboard.general.clearContents(); NSPasteboard.general.setString(code.value, forType: .string)
        transferMessage = "Fresh AuthN8 code copied. Paste it into the service's confirmation field and confirm there."
        DispatchQueue.main.asyncAfter(deadline: .now() + max(0, code.expiresAt.timeIntervalSinceNow)) {
            if NSPasteboard.general.string(forType: .string) == code.value { NSPasteboard.general.clearContents() }
        }
    }

    func startMigration() {
        guard allChecksPass, migrationCheckpoint != nil else {
            currentStep = "Complete browser setup and select discovered accounts first."
            return
        }
        checkpointMessage = "Service setup must be verified before this saved plan can run."
        screen = .reviewPlan
    }

    func toggleSourceSkipped(_ source: AuthenticatorSource) {
        guard !sourceScanRunning, !inventoryRunning else { return }
        if skippedSources.remove(source) != nil {
            sourceResults.removeAll { $0.id == source }
        } else {
            skippedSources.insert(source)
            sourceResults.removeAll { $0.id == source }
            sourceResults.append(SourceAvailability(id: source, status: .skipped, reason: "tester_skipped"))
            let removed = Set(inventoryAccounts.filter { $0.source == source }.map(\.id))
            inventoryAccounts.removeAll { $0.source == source }
            selectedSourceAccountIDs.subtract(removed)
        }
    }

    func discoverSources() {
        guard canDiscoverSources else { return }
        cancelAccountInventory()
        let generation = UUID()
        phoneMonitor.start()
        phoneMonitor.suspendForDiscovery()
        sourceGeneration = generation
        sourceScanRunning = true
        sourceResults = AuthenticatorSource.allCases.filter { skippedSources.contains($0) }.map {
            SourceAvailability(id: $0, status: .skipped, reason: "tester_skipped")
        }
        sourceScanMessage = "Checking the existing phone connection and App Library."
        screen = .sources
        sourceRequest = phoneBridge.discover(skipping: skippedSources) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.sourceGeneration == generation else { return }
                self.sourceRequest = nil
                self.sourceGeneration = nil
                self.sourceScanRunning = false
                switch result {
                case .success(let report):
                    self.phoneMonitor.recordDiscovery(report)
                    self.sourceResults = report.sources
                    self.sourceScanMessage = report.phoneReady
                        ? "App discovery finished. Read accounts from a detected app below. No accounts have been migrated."
                        : "Phone is not ready. Complete the prompt in Mirroring before checking again."
                case .failure(let error):
                    self.phoneMonitor.invalidate(.observed(.unavailable))
                    self.sourceScanMessage = error == .componentUnavailable
                        ? "The source-discovery component is not installed. Update the app first."
                        : "Could not verify the phone scan. No app was assumed missing."
                }
            }
        }
    }

    func cancelSourceScan() {
        sourceGeneration = nil
        sourceRequest?.cancel()
        sourceRequest = nil
        sourceScanRunning = false
        phoneMonitor.invalidate()
        sourceScanMessage = "Scan cancelled. Your phone and authenticator accounts were not changed."
    }

    func readSourceAccounts(_ source: AuthenticatorSource) {
        guard canReadAccounts(from: source) else { return }
        cancelAccountInventory()
        let generation = UUID()
        inventoryGeneration = generation
        inventoryRunning = true
        inventoryMessage = "Reading the complete Duo account list. Watch the phone while it scrolls."
        phoneMonitor.start()
        phoneMonitor.suspendForDiscovery()
        inventoryRequest = phoneBridge.inventory(source: source) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.inventoryGeneration == generation else { return }
                self.inventoryRequest = nil
                self.inventoryGeneration = nil
                self.inventoryRunning = false
                switch result {
                case .success(let report):
                    self.phoneMonitor.recordPhoneObservation(ready: report.phoneReady)
                    self.inventoryAccounts = report.phoneReady ? report.accounts : []
                    self.inventoryMessage = report.message
                    if report.phoneReady && report.status == .ready {
                        self.sourceResults = self.sourceResults.map {
                            $0.id == source ? SourceAvailability(id: source, status: .detected, reason: "app_identity_verified") : $0
                        }
                    } else if report.phoneReady {
                        self.sourceResults = self.sourceResults.map {
                            guard $0.id == source else { return $0 }
                            return SourceAvailability(id: source,
                                status: report.status == .locked ? .locked : .needsTester,
                                reason: report.status == .locked ? "tester_unlock_required" : "inventory_incomplete")
                        }
                    }
                case .failure:
                    self.phoneMonitor.invalidate(.observed(.unavailable))
                    self.inventoryMessage = "Could not verify the complete account list. Check the phone and scan again."
                }
            }
        }
    }

    func toggleSourceAccount(_ id: String) {
        guard !inventoryRunning, phoneMonitor.isReady,
              inventoryAccounts.contains(where: { $0.id == id && $0.canSelect }) else { return }
        if !selectedSourceAccountIDs.insert(id).inserted { selectedSourceAccountIDs.remove(id) }
    }

    func cancelAccountInventory() {
        let wasRunning = inventoryRunning
        inventoryGeneration = nil
        inventoryRequest?.cancel()
        inventoryRequest = nil
        inventoryRunning = false
        inventoryAccounts = []
        selectedSourceAccountIDs = []
        if wasRunning {
            phoneMonitor.invalidate()
            inventoryMessage = "Account scan cancelled. No authentication settings were changed."
        }
    }

    func cancelMigration() {
        suspendMigrationPlan(cancelled: true)
        screen = .setup
        currentStep = ""
        startPollingChecks()
    }

    func reset() {
        migrationCheckpoint = nil
        currentStep = ""
        screen = .setup
        startPollingChecks()
    }

    func reviewSelectedAccounts() {
        guard !sourceScanRunning, !inventoryRunning, phoneMonitor.isReady,
              let enrollment = enrollment, credentialsProvisioned,
              enrollment.expiresAt > clock().timeIntervalSince1970 else {
            checkpointMessage = "Connect the phone and load your assigned AuthN8 sign-in before saving a plan."
            return
        }
        let selected = inventoryAccounts.filter { selectedSourceAccountIDs.contains($0.id) && $0.canSelect }
        let context = MigrationContext(enrollment: enrollment)
        do {
            let saved = try checkpointStore.load(context: context)
            var plan: MigrationCheckpoint
            if let saved = saved {
                plan = saved
                let existing = Set(saved.records.map(\.id))
                for account in selected where !existing.contains(MigrationContext.accountKey(account)) {
                    plan.records.append(MigrationRecord(id: MigrationContext.accountKey(account), source: account.source, service: account.service))
                }
                plan.prepareResume()
                try checkpointStore.save(plan, expectedRevision: saved.revision)
            } else {
                plan = try MigrationCheckpoint(context: context, accounts: selected)
                try checkpointStore.save(plan, expectedRevision: nil)
            }
            migrationCheckpoint = plan
            checkpointMessage = "Plan saved. Review the next step for each account before continuing."
            screen = .reviewPlan
        } catch {
            checkpointMessage = "The saved plan could not be opened safely. Recheck the assignment and review again; no service step was started."
        }
    }

    func labelForRecord(_ record: MigrationRecord) -> String {
        if let account = inventoryAccounts.first(where: { MigrationContext.accountKey($0) == record.id }) {
            return account.issuer + " · " + account.account + (account.occurrence > 1 ? " · Copy \(account.occurrence)" : "")
        }
        return record.service.rawValue.capitalized + " · Re-scan to identify the source account"
    }

    func suspendMigrationPlan(cancelled: Bool = false) {
        guard var plan = migrationCheckpoint else { return }
        let revision = plan.revision
        plan.suspend(cancelled: cancelled)
        do {
            try checkpointStore.save(plan, expectedRevision: revision)
            migrationCheckpoint = plan
            checkpointMessage = cancelled ? "Plan cancelled. Saved progress is available for review." : "Plan paused. Saved progress is available for review."
        } catch {
            checkpointMessage = "Progress could not be saved. Review the existing plan before any further service step."
        }
    }

    func reopenMigrationPlan() {
        guard var plan = migrationCheckpoint else { return }
        let revision = plan.revision
        plan.prepareResume()
        do {
            try checkpointStore.save(plan, expectedRevision: revision)
            migrationCheckpoint = plan
            checkpointMessage = "Saved progress reopened. Pending operations need to be checked before another attempt."
        } catch {
            checkpointMessage = "Saved progress changed in another window. Open the plan again before continuing."
        }
    }

    func openDashboard() {
        guard credentialsProvisioned else {
            browserSetupMessage = "Waiting for the assigned AuthN8 configuration. No AuthN8 credentials need to be typed."
            return
        }
        guard let profile = selectedProfile else {
            browserSetupMessage = "Choose a Chrome profile first."
            return
        }
        if browserRun != nil {
            browserSetupMessage = "Return to this run's existing AuthN8 tab. Use Resume if sign-in is paused."
            return
        }
        guard assignedLogin != nil else {
            reloadBrowserCredentials()
            return
        }
        do {
            let run = try AuthN8BrowserRun(profileDirectory: profile.directory, mode: browserMode)
            if useManagedAuthN8 {
                guard let resources = Bundle.main.resourceURL else { throw ProvisioningClientError.unavailable }
                managedDriver = try ManagedAuthN8Driver(run: run, resources: resources)
            } else { try browserEnvironment.open(run) }
            browserRun = run
            browserSetupMessage = useManagedAuthN8 ? "AuthN8 uses a fresh private browser session managed by the app." : "AuthN8 opened in " + browserMode.label + " for the selected profile."
            signInState = .waitingForWindow
            startAssignedSignInIfReady()
        } catch {
            browserSetupMessage = "Could not open Chrome. Check the installation and try again."
        }
    }

    private func reloadBrowserCredentials() {
        guard !provisioningInProgress, !preparingBrowserSignIn, let client = provisioningClient, let saved = enrollment,
              let generation = provisioningGeneration else { return }
        let attempt = UUID()
        browserCredentialGeneration = attempt
        preparingBrowserSignIn = true
        provisioningMessage = "Preparing the assigned AuthN8 sign-in again…"
        browserCredentialRequest = client.login(invitation: saved.invitation, pinned: saved) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.provisioningGeneration == generation,
                      self.browserCredentialGeneration == attempt, self.preparingBrowserSignIn else { return }
                self.preparingBrowserSignIn = false
                self.browserCredentialRequest = nil
                self.browserCredentialGeneration = nil
                guard case .success(let login) = result,
                      (try? login.validate(invitation: saved.invitation, pinned: saved, now: self.clock())) != nil else {
                    self.provisioningMessage = "The assigned sign-in could not be renewed. Open your assigned link or try again."
                    return
                }
                self.assignedLogin = login
                let updated = StoredEnrollment(invitation: saved.invitation, login: login)
                self.enrollment = updated
                if updated != saved { try? self.enrollmentStore.save(updated, issuer: client.issuer) }
                self.provisioningMessage = "Assigned sign-in prepared."
                self.openDashboard()
            }
        }
    }

    private func startAssignedSignInIfReady() {
        guard signInController == nil, accessibilityOK, chromeProfileAccessOK, selectedProfile != nil, credentialsProvisioned,
              let run = browserRun, run.profileDirectory == selectedProfileID, let login = assignedLogin else { return }
        let selectedDriver: AuthN8SignInDriving? = useManagedAuthN8 ? managedDriver : browserEnvironment.signInDriver()
        guard let driver = selectedDriver else { return }
        let controller = AuthN8SignInController(run: run, login: login,
            driver: driver, clock: clock) { [weak self] completion in
                guard let self = self else { completion(.failure(.unauthorized)); return nil }
                return self.fetchAssignedLoginOTP(completion: completion)
            }
        signInController = controller
        destinationDriverForTransfer = driver as? AuthN8ImportDriving
        // Ownership transfers to the transient controller. Identity/expiry pins
        // remain in enrollment; no password is needed for readiness monitoring.
        assignedLogin = nil
        controller.onUpdate = { [weak self, weak controller] state in
            guard let self = self, let controller = controller,
                  self.signInController === controller, self.browserRun == run else { return }
            self.signInState = state
            self.testerIdentityVerified = false
            self.signInMethod = ""
            if case .identityVerified(let team) = state {
                self.authn8Observation = .signedIn(team: team)
                self.testerIdentityVerified = true
                self.signInMethod = controller.didSubmitPassword
                    ? "Assigned credentials used in this session."
                    : "Existing browser session matched this assignment."
                if self.pendingTransfer { DispatchQueue.main.async { self.prepareAuthenticatorTransfer() } }
                DispatchQueue.main.async { self.advanceStartup() }
            }
            else { self.authn8Observation = .unknown; self.extensionSessionVerified = false }
        }
        signInState = controller.state
        controller.tick()
    }

    func pauseAuthN8SignIn() { startup.stop(); signInController?.pause() }
    func selectBrowserMode(_ mode: AuthN8BrowserMode) {
        guard !isRunning, mode != browserMode || useManagedAuthN8 else { return }
        cancelAuthN8SignIn()
        useManagedAuthN8 = false
        browserMode = mode
        browserSetupMessage = mode == .incognito
            ? "Incognito selected. Open AuthN8 to start a new verified session."
            : "Regular-profile fallback selected. Existing cookies may be used; the assigned identity must still be verified. Previous windows remain open."
    }
    func selectManagedAuthN8() {
        guard !isRunning else { return }
        cancelAuthN8SignIn(); useManagedAuthN8 = true; browserMode = .incognito
        browserSetupMessage = "AuthN8 will open in a fresh private session managed by the app."
    }
    func resumeAuthN8SignIn() {
        guard chromeProfileAccessOK, selectedProfile != nil, accessibilityOK, credentialsProvisioned else {
            browserSetupMessage = "Restore the required access and tester assignment before resuming sign-in."
            return
        }
        signInController?.resume()
    }
    func cancelAuthN8SignIn() {
        cancelAuthenticatorTransfer()
        managedDriver?.close(); managedDriver = nil
        destinationDriverForTransfer = nil
        browserCredentialGeneration = nil
        browserCredentialRequest?.cancel()
        browserCredentialRequest = nil
        preparingBrowserSignIn = false
        signInController?.cancel()
        signInController = nil
        assignedLogin = nil
        browserRun = nil
        authn8Observation = .unknown
        testerIdentityVerified = false
        extensionSessionVerified = false
        signInState = .idle
        signInMethod = ""
    }

    func openExtensionSetup() {
        guard let profile = selectedProfile else {
            browserSetupMessage = "Choose the Chrome folder and tester profile before setting up the extension."
            return
        }
        guard let chromeURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") else {
            browserSetupMessage = "Install Chrome before setting up its AuthN8 extension."
            return
        }
        let destination = profile.extensionInstalled
            ? "chrome://extensions/?id=" + ChromeProfileCatalog.extensionID
            : "https://chromewebstore.google.com/detail/authn8-team-authenticator/" + ChromeProfileCatalog.extensionID
        let process = Process()
        process.executableURL = chromeURL.appendingPathComponent("Contents/MacOS/Google Chrome")
        process.arguments = ["--profile-directory=" + profile.directory, destination]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do { try process.run() }
        catch { browserSetupMessage = "Could not open extension settings." }
    }


}

// MARK: - Views

struct ContentView: View {
    @StateObject private var vm = DemoViewModel(managedDestination: true)

    var body: some View {
        Group {
            switch vm.screen {
            case .setup:
                SetupView(vm: vm)
            case .sources:
                SourcesView(vm: vm)
            case .serviceSignIn:
                SourceSignInView(vm: vm)
            case .reviewPlan, .migrating, .complete:
                MigrationPlanView(vm: vm)
            }
        }
        .frame(width: 560, height: min(840, max(600, (NSScreen.main?.visibleFrame.height ?? 920) - 80)))
        .focusedSceneValue(\.openAssignedLink, { vm.showAssignedLinkPrompt() })
        .onAppear {
            let attached = DesktopControlHost.shared.attach(vm)
            if DesktopControlHost.requested && !attached {
                NSApp.terminate(nil)
                return
            }
            vm.startPollingChecks()
            if attached {
                DispatchQueue.main.async {
                    NSApp.setActivationPolicy(.accessory)
                    NSApp.windows.first(where:{$0.title == "MFA Onboarding"})?.orderOut(nil)
                }
            }
        }
        .onDisappear { if !DesktopControlHost.shared.isAttached { vm.suspendVisibleWork() } }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            vm.refreshChecks()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
            vm.stopPollingChecks()
            vm.cancelSourceScan()
            vm.cancelProvisioning()
        }
        .onOpenURL { vm.acceptOnboardingURL($0) }
    }
}

struct SetupView: View {
    @ObservedObject var vm: DemoViewModel

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 32))
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 4) {
                    Text("MFA Demo")
                        .font(.system(size: 24, weight: .bold))
                    Text("Move your authenticators to AuthN8")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.horizontal, 24)
            .padding(.top, 16)
            .padding(.bottom, 16)

            VStack(spacing: 6) {
                Button(setupAccessButtonTitle) { vm.setupAccessActive ? vm.continueAccessSetup() : vm.startAccessSetup() }
                    .buttonStyle(.borderedProminent)
                    .disabled(vm.isRunning || vm.transferBusy)
                Text(vm.setupAccessMessage).font(.system(size: 11)).foregroundStyle(.secondary)
                if vm.setupAccessActive {
                    Button("Pause access setup") { vm.pauseAccessSetup() }.controlSize(.small)
                }
            }.padding(.horizontal, 24).padding(.bottom, 10)

            if Bundle.main.object(forInfoDictionaryKey: "MFASetupPreview") as? Bool == true {
                Text("Setup Preview — no tester assignment loaded")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.orange)
                    .padding(.bottom, 8)
            }

            Picker("Tester Chrome profile", selection: $vm.selectedProfileID) {
                Text("Choose a profile…").tag("")
                ForEach(vm.chromeProfiles) { profile in
                    Text(profile.name + " · " + profile.directory).tag(profile.id)
                }
            }
            .padding(.horizontal, 24)
            HStack {
                Text("AuthN8 mode: " + vm.authn8ModeLabel)
                Spacer()
                Button(vm.browserMode == .incognito ? "Use Regular Profile Fallback" : "Use Incognito") {
                    vm.selectBrowserMode(vm.browserMode == .incognito ? .regularProfile : .incognito)
                }
                .disabled(vm.isRunning)
                if !vm.useManagedAuthN8 {
                    Button("Use App-managed AuthN8") { vm.selectManagedAuthN8() }.disabled(vm.isRunning)
                }
            }
            .font(.system(size: 11))
            .padding(.horizontal, 24)
            Text(vm.browserSetupMessage)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 24)
                .padding(.vertical, 8)

            ScrollView {
            VStack(spacing: 2) {
                Text("Setup Checklist")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 24)
                    .padding(.bottom, 8)

                ChecklistRow(
                    title: "Accessibility Permission",
                    isChecked: vm.accessibilityOK,
                    autoDetected: true,
                    actionLabel: "Grant Access",
                    action: PermissionChecker.requestAccessibilityPermission
                )
                ChecklistRow(
                    title: "Screen Recording Permission",
                    isChecked: vm.screenRecordingOK,
                    autoDetected: true,
                    actionLabel: "Grant Access",
                    action: PermissionChecker.requestScreenRecordingPermission
                )
                ChecklistRow(
                    title: "App Management",
                    isChecked: vm.appManagementGranted == true,
                    actionLabel: "Open Settings",
                    action: AppManagementPermission.openSettings
                )
                Text(vm.appManagementGranted == true ? "Verified in System Settings." :
                    "During initial setup, enable MFA Onboarding in Privacy & Security → App Management for app and browser setup.")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 48).padding(.bottom, 6)
                ChecklistRow(
                    title: "iPhone Mirroring Open",
                    isChecked: vm.mirroringOpen,
                    autoDetected: true,
                    actionLabel: "Open Mirroring",
                    action: { vm.openPhoneMirroring() },
                    actionEnabled: !vm.openingMirroring
                )
                ChecklistRow(
                    title: "Phone Connection Verified",
                    isChecked: vm.iphoneConnected,
                    actionLabel: vm.phoneNeedsDisplay ? "Show Mirroring" : "Check Phone",
                    action: { vm.phoneNeedsDisplay ? vm.openPhoneMirroring() : vm.checkPhoneConnection() },
                    actionEnabled: vm.canCheckPhone
                )
                VStack(alignment: .leading, spacing: 5) {
                    Text(vm.iphoneConnected ? "Phone ready" : "Waiting for iPhone")
                        .font(.system(size: 12, weight: .semibold))
                    Text(vm.phoneSetupStatus)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 24)
                .padding(.bottom, 10)
                ChecklistRow(
                    title: "Chrome Open",
                    isChecked: vm.chromeRunning,
                    autoDetected: true,
                    actionLabel: vm.chromeInstalled ? "Open Chrome" : "Get Chrome",
                    action: PermissionChecker.openChrome
                )
                ChecklistRow(
                    title: "Chrome Profile Settings Access",
                    isChecked: vm.chromeProfileAccessOK,
                    actionLabel: vm.choosingChromeFolder ? "Checking…" : "Allow Profile Checks",
                    action: { vm.chooseChromeFolder() },
                    actionEnabled: !vm.choosingChromeFolder
                )
                ChecklistRow(
                    title: "AuthN8 Extension Enabled",
                    isChecked: vm.extensionInstalled && vm.selectedProfile?.extensionEnabled == true,
                    actionLabel: vm.selectedProfile == nil ? "Select Profile" : (vm.extensionInstalled ? "Extension Settings" : "Install Extension"),
                    action: { vm.openExtensionSetup() },
                    actionEnabled: vm.selectedProfile != nil
                )
                if vm.browserMode == .incognito { ChecklistRow(
                    title: "Extension Allowed in Incognito",
                    isChecked: vm.selectedProfile?.incognitoPermissionGranted == true,
                    actionLabel: "Grant Access",
                    action: { vm.openExtensionSetup() },
                    actionEnabled: vm.selectedProfile != nil
                ) }
                ChecklistRow(
                    title: "AuthN8 Signed In (" + vm.browserMode.label + ")",
                    isChecked: vm.authn8LoggedIn,
                    actionLabel: "Sign In",
                    action: { vm.openDashboard() },
                    actionEnabled: vm.selectedProfile != nil && vm.credentialsProvisioned && !vm.preparingBrowserSignIn
                )
                ChecklistRow(title: "AuthN8 Login Provisioned", isChecked: vm.credentialsProvisioned)
                ChecklistRow(title: "Saved assignment (Keychain)", isChecked: vm.keychainAccessChecked,
                    actionLabel: "Check Keychain", action: { vm.startAccessSetup() })
                ChecklistRow(title: "Tester Identity Verified", isChecked: vm.testerIdentityVerified)
                ChecklistRow(
                    title: vm.useManagedAuthN8 ? "AuthN8 Web Import Ready" : "Extension Session Verified",
                    isChecked: vm.useManagedAuthN8 ? vm.testerIdentityVerified : vm.extensionSessionVerified
                )
            }
            }
            .scrollIndicators(.visible)

            VStack(spacing: 6) {
                Text(vm.authn8Status)
                if !vm.signInMethod.isEmpty { Text(vm.signInMethod) }
                if vm.preparingBrowserSignIn {
                    ProgressView().controlSize(.small)
                    Button("Cancel Sign-in") { vm.cancelAuthN8SignIn() }
                }
                if vm.signInState.canPause || vm.signInState.canResume || vm.signInState.isStopped {
                    HStack {
                        if vm.signInState.canPause { Button("Pause Sign-in") { vm.pauseAuthN8SignIn() } }
                        if vm.signInState.canResume { Button("Resume Sign-in") { vm.resumeAuthN8SignIn() } }
                        Button("Cancel Sign-in") { vm.cancelAuthN8SignIn() }
                    }
                }
                Text(vm.provisioningMessage)
                if vm.restoringSavedAssignment { ProgressView().controlSize(.small) }
                if !vm.assignedMemberLabel.isEmpty { Text(vm.assignedMemberLabel) }
                if vm.provisioningInProgress {
                    ProgressView().controlSize(.small)
                    Button("Cancel Assignment Connection") { vm.cancelProvisioning() }
                }
                if vm.canRetryProvisioning { Button("Retry Assignment") { vm.retryAssignedProvisioning() } }
                if !vm.accessibilityOK || !vm.screenRecordingOK {
                    Text("Already granted access? Quit and reopen MFA Demo if a permission stays red.")
                }
                HStack {
                    Button("Refresh Checks") { vm.refreshChecks() }
                    Button("Open AuthN8 " + vm.browserMode.label) { vm.openDashboard() }
                        .disabled(vm.selectedProfile == nil || !vm.credentialsProvisioned)
                }
                .controlSize(.small)
            }
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 24)
            .padding(.top, 12)

            Spacer()

            Button(action: { vm.screen = .sources }) {
                HStack {
                    Text("Choose Authenticators")
                        .fontWeight(.semibold)
                    Image(systemName: "arrow.right")
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
            Button("Sign in to Facebook, GitHub and Google") { vm.screen = .serviceSignIn }
                .padding(.bottom, 18)
        }
    }

    private var setupAccessButtonTitle: String {
        vm.setupAccessActive ? "Continue access setup" : (vm.setupAccessReady ? "Review access setup" : "Set up all access")
    }
}

struct ChecklistRow: View {
    let title: String
    let isChecked: Bool
    var autoDetected: Bool = true
    var actionLabel: String = ""
    var action: (() -> Void)? = nil
    var actionEnabled = true

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: isChecked ? "checkmark.circle.fill" : "xmark.circle")
                .foregroundStyle(isChecked ? .green : .red)
                .font(.system(size: 18))

            Text(title)
                .font(.system(size: 14))
                .frame(maxWidth: .infinity, alignment: .leading)

            if autoDetected {
                if !isChecked, let action = action {
                    Button(actionLabel, action: action)
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!actionEnabled)
                }
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 8)
    }
}
