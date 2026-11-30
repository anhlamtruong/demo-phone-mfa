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
        }
        .windowResizability(.contentSize)
    }
}
#endif

// MARK: - Data Models

enum AppScreen {
    case setup
    case migrating
    case complete
}

enum AccountStatus {
    case pending
    case running
    case imported
    case waiting
    case done
    case failed(String)

    var isRunning: Bool {
        if case .running = self { return true }
        return false
    }

    var isDone: Bool {
        if case .done = self { return true }
        return false
    }

    var isFailed: Bool {
        if case .failed = self { return true }
        return false
    }

    var iconName: String {
        switch self {
        case .pending: return "circle"
        case .running: return "circle.dotted"
        case .imported, .waiting: return "clock"
        case .done: return "checkmark.circle.fill"
        case .failed: return "xmark.circle.fill"
        }
    }

    var iconColor: Color {
        switch self {
        case .pending: return .secondary
        case .running: return .orange
        case .imported, .waiting: return .orange
        case .done: return .green
        case .failed: return .red
        }
    }
}

struct MigrationAccount: Identifiable {
    let id = UUID()
    let name: String
    var displayName: String {
        if let range = name.range(of: " :: ") {
            return String(name[name.startIndex..<range.lowerBound])
        }
        return name
    }
    var status: AccountStatus = .pending
}

// MARK: - Permission Checks

struct PermissionChecker {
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

    static func openScreenRecordingSettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture")!)
    }

    static func openChrome() {
        NSWorkspace.shared.open(URL(string: "https://authn8.com")!)
    }

    static func openIPhoneMirroring() {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.ScreenContinuity") else { return }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
    }
}

// MARK: - ViewModel

class DemoViewModel: ObservableObject {
    @Published var screen: AppScreen = .setup
    @Published var accounts: [MigrationAccount] = []
    @Published var currentStep: String = "Preparing..."
    @Published var accessibilityOK = false
    @Published var screenRecordingOK = false
    @Published var iphoneConnected = false
    @Published var chromeRunning = false
    @Published var chromeProfiles: [ChromeProfile] = []
    @Published var selectedProfileID = "" {
        didSet {
            if oldValue != selectedProfileID {
                browserRun = nil
                authn8Observation = .unknown
                extensionSessionVerified = false
            }
        }
    }
    @Published var browserSetupMessage = "Choose the Chrome profile for this tester."
    @Published var authn8Observation: AuthN8WebObservation = .unknown
    // Will be set only by an observed extension interaction in this run's
    // Incognito context; installation and website sign-in are not substitutes.
    @Published private(set) var extensionSessionVerified = false
    private var browserRun: AuthN8BrowserRun?
    private var isCheckingBrowser = false

    var selectedProfile: ChromeProfile? { chromeProfiles.first { $0.id == selectedProfileID } }
    var extensionInstalled: Bool { selectedProfile?.extensionInstalled == true }
    var authn8LoggedIn: Bool {
        if case .signedIn = authn8Observation { return true }
        return false
    }
    var authn8Status: String {
        switch authn8Observation {
        case .unknown: return "Open AuthN8 in this run's Incognito window."
        case .signInRequired: return "Complete AuthN8 sign-in in the visible Incognito window."
        case .signedIn(let team): return "Signed in to \(team) in Incognito."
        }
    }

    private var process: Process?
    private var checkTimer: Timer?

    var allChecksPass: Bool {
        accessibilityOK && screenRecordingOK && iphoneConnected &&
        chromeRunning && selectedProfile?.extensionReady == true && authn8LoggedIn && extensionSessionVerified
    }

    var successCount: Int {
        accounts.filter { $0.status.isDone }.count
    }

    var failCount: Int {
        accounts.filter { $0.status.isFailed }.count
    }

    var allAccountsVerified: Bool {
        !accounts.isEmpty && successCount == accounts.count
    }

    var isRunning: Bool {
        screen == .migrating
    }

    init() {
        refreshChecks()
    }

    func refreshChecks() {
        accessibilityOK = PermissionChecker.isAccessibilityGranted()
        screenRecordingOK = PermissionChecker.isScreenRecordingGranted()
        iphoneConnected = PermissionChecker.isIPhoneMirroringRunning()
        chromeRunning = PermissionChecker.isChromeRunning()
        do {
            chromeProfiles = try ChromeProfileCatalog.load()
            browserSetupMessage = "Select the profile containing your AuthN8 extension."
        } catch {
            chromeProfiles = []
            browserSetupMessage = "Chrome profile settings could not be read. Open Chrome, then refresh."
        }
        if let run = browserRun,
           let chrome = NSWorkspace.shared.runningApplications.first(where: { $0.bundleIdentifier == "com.google.Chrome" }) {
            if !isCheckingBrowser {
                isCheckingBrowser = true
                let pid = chrome.processIdentifier
                DispatchQueue.global(qos: .utility).async { [weak self] in
                    let observation = ChromeWindowObserver.observe(pid: pid, run: run)
                    DispatchQueue.main.async {
                        guard let self = self else { return }
                        self.isCheckingBrowser = false
                        if self.browserRun == run {
                            self.authn8Observation = observation
                            if observation == .unknown || observation == .signInRequired {
                                self.extensionSessionVerified = false
                            }
                        }
                    }
                }
            }
        } else {
            authn8Observation = .unknown
        }
    }

    func startPollingChecks() {
        checkTimer?.invalidate()
        refreshChecks()
        let timer = Timer(timeInterval: 2.0, repeats: true) { [weak self] _ in
            DispatchQueue.main.async { self?.refreshChecks() }
        }
        RunLoop.main.add(timer, forMode: .common)
        checkTimer = timer
    }

    func stopPollingChecks() {
        checkTimer?.invalidate()
        checkTimer = nil
    }

    func startMigration() {
        guard allChecksPass, !accounts.isEmpty else {
            currentStep = "Complete browser setup and select discovered accounts first."
            return
        }
        screen = .migrating
        currentStep = "Starting extraction..."
        stopPollingChecks()
        runExtraction()
    }

    func cancelMigration() {
        process?.terminate()
        process = nil
        screen = .setup
        currentStep = ""
        startPollingChecks()
    }

    func reset() {
        accounts = []
        currentStep = ""
        screen = .setup
        startPollingChecks()
    }

    func openDashboard() {
        guard let profile = selectedProfile,
              let chromeURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") else {
            browserSetupMessage = "Choose a Chrome profile first."
            return
        }
        do {
            let run = try browserRun ?? AuthN8BrowserRun(profileDirectory: profile.directory)
            try run.open(chromeURL: chromeURL)
            browserRun = run
            browserSetupMessage = "AuthN8 opened in Incognito for the selected profile."
        } catch {
            browserSetupMessage = "Could not open Chrome. Check the installation and try again."
        }
    }

    func openExtensionSetup() {
        guard let profile = selectedProfile,
              let chromeURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") else { return }
        let process = Process()
        process.executableURL = chromeURL.appendingPathComponent("Contents/MacOS/Google Chrome")
        process.arguments = ["--profile-directory=" + profile.directory,
            "chrome://extensions/?id=" + ChromeProfileCatalog.extensionID]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do { try process.run() }
        catch { browserSetupMessage = "Could not open extension settings." }
    }

    private func runExtraction() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let base = appSupport.appendingPathComponent("MFADemo")
        let venvPython = base.appendingPathComponent("venv/bin/python").path
        let script = base.appendingPathComponent("extract_secrets.py").path
        let envFile = base.appendingPathComponent(".env").path

        guard FileManager.default.fileExists(atPath: venvPython) else {
            DispatchQueue.main.async {
                self.currentStep = "Error: Python venv not found. Run install.sh first."
                self.screen = .complete
            }
            return
        }
        guard FileManager.default.fileExists(atPath: script) else {
            DispatchQueue.main.async {
                self.currentStep = "Error: extract_secrets.py not found."
                self.screen = .complete
            }
            return
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.executeProcess(python: venvPython, script: script, envFile: envFile)
        }
    }

    private func executeProcess(python: String, script: String, envFile: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: python)
        proc.arguments = [script, "--accounts", accounts.map(\.name).joined(separator: ",")]

        var env = ProcessInfo.processInfo.environment
        if FileManager.default.fileExists(atPath: envFile),
           let contents = try? String(contentsOfFile: envFile, encoding: .utf8) {
            for line in contents.split(separator: "\n") {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                if let eq = trimmed.firstIndex(of: "=") {
                    let key = String(trimmed[trimmed.startIndex..<eq])
                    var val = String(trimmed[trimmed.index(after: eq)...])
                    if val.hasPrefix("\"") && val.hasSuffix("\"") && val.count >= 2 {
                        val = String(val.dropFirst().dropLast())
                    }
                    env[key] = val
                }
            }
        }
        env["DO_NOT_TRACK"] = "1"
        env["PHONE_HARNESS_TELEMETRY"] = "0"
        env["HOMEBREW_NO_ANALYTICS"] = "1"
        proc.environment = env

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe

        let handle = pipe.fileHandleForReading
        handle.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            if data.isEmpty { return }
            if let text = String(data: data, encoding: .utf8) {
                for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
                    let s = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !s.isEmpty {
                        DispatchQueue.main.async { self?.parseLine(s) }
                    }
                }
            }
        }

        do {
            try proc.run()
            self.process = proc
            proc.waitUntilExit()
        } catch {
            DispatchQueue.main.async { [weak self] in
                self?.currentStep = "Failed to start backend"
                self?.screen = .complete
            }
            return
        }

        handle.readabilityHandler = nil

        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            for i in self.accounts.indices {
                if self.accounts[i].status.isRunning {
                    self.accounts[i].status = proc.terminationStatus == 0 ? .waiting : .failed("Process ended")
                }
            }
            if !self.allAccountsVerified {
                self.currentStep = "Migration is not verified. Review each account before continuing."
            }
            self.screen = .complete
        }
    }

    func parseLine(_ line: String) {
        // Match lines like "[1/2] 🔑 Facebook"
        if let range = line.range(of: #"\[(\d+)/(\d+)\]\s+.+\s+(.+)"#, options: .regularExpression) {
            let matched = String(line[range])
            let components = matched.components(separatedBy: "] ")
            let name: String
            if components.count >= 2 {
                // Strip leading emoji/whitespace from the account name part
                var raw = components.dropFirst().joined(separator: "] ")
                // Remove leading emoji characters and spaces
                while let first = raw.unicodeScalars.first,
                      !first.properties.isAlphabetic && first != "_" {
                    raw = String(raw.dropFirst())
                }
                name = raw.trimmingCharacters(in: .whitespaces)
            } else {
                return
            }
            for i in accounts.indices {
                if accounts[i].status.isRunning && accounts[i].name != name {
                    accounts[i].status = .waiting
                }
            }
            if let idx = accounts.firstIndex(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) {
                accounts[idx].status = .running
                currentStep = "Processing \(accounts[idx].displayName)..."
            }
            return
        }

        if line.contains("Secret extracted") || line.contains("secret extracted") {
            if let idx = accounts.firstIndex(where: { $0.status.isRunning }) {
                accounts[idx].status = .imported
                currentStep = "\(accounts[idx].displayName): local extraction only, not migrated"
            }
            return
        }

        if line.contains("QR code displayed") {
            currentStep = "QR code ready for AuthN8 scan..."
            return
        }

        if line.contains("Confirmed in AuthN8") {
            currentStep = "Found in AuthN8; service verification still required"
            return
        }

        if line.contains("Could not extract") || line.contains("Error:") {
            if let idx = accounts.firstIndex(where: { $0.status.isRunning }) {
                accounts[idx].status = .failed("Extraction failed")
                currentStep = "\(accounts[idx].displayName) failed"
            }
            return
        }

        if line.contains("Navigating") || line.contains("navigate") {
            currentStep = "Navigating to 2FA settings..."
        } else if line.contains("Verifying") || line.contains("verification") {
            currentStep = "Verifying secret..."
        } else if line.contains("login") || line.contains("Login") || line.contains("Log in") {
            currentStep = "Logging in..."
        } else if line.contains("Duo") || line.contains("duo") {
            currentStep = "Reading code from Duo..."
        }
    }
}

// MARK: - Views

struct ContentView: View {
    @StateObject private var vm = DemoViewModel()

    var body: some View {
        Group {
            switch vm.screen {
            case .setup:
                SetupView(vm: vm)
            case .migrating:
                MigrationView(vm: vm)
            case .complete:
                CompleteView(vm: vm)
            }
        }
        .frame(width: 560, height: 760)
        .onAppear { vm.startPollingChecks() }
        .onDisappear { vm.stopPollingChecks() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            vm.refreshChecks()
        }
    }
}

struct SetupView: View {
    @ObservedObject var vm: DemoViewModel

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 4) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 40))
                    .foregroundStyle(.blue)
                    .padding(.top, 24)
                Text("MFA Demo")
                    .font(.system(size: 28, weight: .bold))
                Text("Move your authenticators to AuthN8")
                    .font(.system(size: 15))
                    .foregroundStyle(.secondary)
            }
            .padding(.bottom, 20)

            Picker("Tester Chrome profile", selection: $vm.selectedProfileID) {
                Text("Choose a profile…").tag("")
                ForEach(vm.chromeProfiles) { profile in
                    Text(profile.name).tag(profile.id)
                }
            }
            .padding(.horizontal, 24)
            Text(vm.browserSetupMessage)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 24)
                .padding(.vertical, 8)

            ScrollView {
            VStack(spacing: 2) {
                Text("Before we begin, verify:")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 24)
                    .padding(.bottom, 8)

                ChecklistRow(
                    title: "Accessibility Permission",
                    isChecked: vm.accessibilityOK,
                    autoDetected: true,
                    actionLabel: "Grant Access",
                    action: PermissionChecker.openAccessibilitySettings
                )
                ChecklistRow(
                    title: "Screen Recording Permission",
                    isChecked: vm.screenRecordingOK,
                    autoDetected: true,
                    actionLabel: "Grant Access",
                    action: PermissionChecker.openScreenRecordingSettings
                )
                ChecklistRow(
                    title: "iPhone Mirroring Open",
                    isChecked: vm.iphoneConnected,
                    autoDetected: true,
                    actionLabel: "Open Mirroring",
                    action: PermissionChecker.openIPhoneMirroring
                )
                ChecklistRow(
                    title: "Chrome Open",
                    isChecked: vm.chromeRunning,
                    autoDetected: true,
                    actionLabel: "Open Chrome",
                    action: { vm.openDashboard() }
                )
                ChecklistRow(
                    title: "AuthN8 Extension Enabled",
                    isChecked: vm.extensionInstalled && vm.selectedProfile?.extensionEnabled == true,
                    actionLabel: "Extension Settings",
                    action: { vm.openExtensionSetup() }
                )
                ChecklistRow(
                    title: "Extension Allowed in Incognito",
                    isChecked: vm.selectedProfile?.extensionReady == true,
                    actionLabel: "Grant Access",
                    action: { vm.openExtensionSetup() }
                )
                ChecklistRow(
                    title: "AuthN8 Signed In (Incognito)",
                    isChecked: vm.authn8LoggedIn,
                    actionLabel: "Sign In",
                    action: { vm.openDashboard() }
                )
                ChecklistRow(
                    title: "Extension Session Verified",
                    isChecked: vm.extensionSessionVerified
                )
            }
            }

            VStack(spacing: 6) {
                Text(vm.authn8Status)
                Text("Extension sign-in must be checked separately from website sign-in.")
                if !vm.accessibilityOK || !vm.screenRecordingOK {
                    Text("Already granted access? Quit and reopen MFA Demo if a permission stays red.")
                }
                Button("Refresh Checks") { vm.refreshChecks() }
                Button("Open AuthN8 Incognito") { vm.openDashboard() }
                    .disabled(vm.selectedProfile == nil)
            }
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 24)
            .padding(.top, 12)

            Spacer()

            Button(action: { vm.startMigration() }) {
                HStack {
                    Text("Start Migration")
                        .fontWeight(.semibold)
                    Image(systemName: "arrow.right")
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!vm.allChecksPass)
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
    }
}

struct ChecklistRow: View {
    let title: String
    let isChecked: Bool
    var autoDetected: Bool = true
    var actionLabel: String = ""
    var action: (() -> Void)? = nil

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
                }
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 8)
    }
}

struct MigrationView: View {
    @ObservedObject var vm: DemoViewModel

    var body: some View {
        VStack(spacing: 20) {
            Spacer()

            Text("Migrating...")
                .font(.system(size: 24, weight: .bold))

            VStack(spacing: 12) {
                ForEach(vm.accounts) { account in
                    HStack(spacing: 12) {
                        if account.status.isRunning {
                            ProgressView()
                                .controlSize(.small)
                                .frame(width: 20, height: 20)
                        } else {
                            Image(systemName: account.status.iconName)
                                .foregroundStyle(account.status.iconColor)
                                .font(.system(size: 18))
                                .frame(width: 20, height: 20)
                        }

                        Text(account.displayName)
                            .font(.system(size: 16))
                            .frame(maxWidth: .infinity, alignment: .leading)

                        statusLabel(for: account.status)
                    }
                    .padding(.horizontal, 40)
                }
            }

            Spacer()

            ProgressView()
                .progressViewStyle(.linear)
                .padding(.horizontal, 60)

            Text(vm.currentStep)
                .font(.system(size: 13))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 40)

            Spacer()

            Button("Cancel") {
                vm.cancelMigration()
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
            .padding(.bottom, 24)
        }
    }

    @ViewBuilder
    private func statusLabel(for status: AccountStatus) -> some View {
        switch status {
        case .pending:
            Text("Waiting")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
        case .running:
            Text("In Progress")
                .font(.system(size: 12))
                .foregroundStyle(.orange)
        case .imported:
            Text("Not verified")
                .font(.system(size: 12))
                .foregroundStyle(.orange)
        case .waiting:
            Text("Needs review")
                .font(.system(size: 12))
                .foregroundStyle(.orange)
        case .done:
            Text("Done")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.green)
        case .failed(let reason):
            Text(reason)
                .font(.system(size: 12))
                .foregroundStyle(.red)
                .lineLimit(1)
        }
    }
}

struct CompleteView: View {
    @ObservedObject var vm: DemoViewModel

    var body: some View {
        VStack(spacing: 20) {
            Spacer()

            Image(systemName: vm.allAccountsVerified ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 48))
                .foregroundStyle(vm.allAccountsVerified ? .green : .orange)

            Text(vm.allAccountsVerified ? "Migration Complete" : "Migration Needs Review")
                .font(.system(size: 24, weight: .bold))

            Text("\(vm.successCount)/\(vm.accounts.count) accounts verified")
                .font(.system(size: 15))
                .foregroundStyle(.secondary)

            VStack(spacing: 8) {
                ForEach(vm.accounts) { account in
                    HStack(spacing: 10) {
                        Image(systemName: account.status.iconName)
                            .foregroundStyle(account.status.iconColor)
                            .font(.system(size: 16))
                        Text(account.displayName)
                            .font(.system(size: 15))
                        Spacer()
                    }
                    .padding(.horizontal, 60)
                }
            }

            Spacer()

            VStack(spacing: 10) {
                Button(action: { vm.openDashboard() }) {
                    HStack {
                        Text("Open AuthN8 Dashboard")
                            .fontWeight(.semibold)
                        Image(systemName: "arrow.up.right")
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                Button("Start Over") {
                    vm.reset()
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
    }
}
