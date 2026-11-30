import Foundation

@main
struct OnboardingViewModelTests {
    static func main() {
        let vm = DemoViewModel()
        precondition(!vm.allAccountsVerified, "An empty run cannot be successful")
        let profile = ChromeProfile(directory: "Profile 9", name: "Tester", extensionInstalled: true,
            extensionEnabled: true, incognitoAllowed: true, supportsIncognito: true)
        vm.chromeProfiles = [profile]
        vm.selectedProfileID = profile.id
        vm.accessibilityOK = true
        vm.screenRecordingOK = true
        vm.chromeRunning = true
        vm.authn8Observation = .signedIn(team: "Fixture Team")
        precondition(!vm.allChecksPass, "Web sign-in cannot substitute for extension-session evidence")
        vm.startMigration()
        precondition(vm.screen == .setup, "The native action must enforce readiness too")
        vm.selectedProfileID = "Default"
        precondition(!vm.authn8LoggedIn, "Changing tester/profile must discard the prior auth observation")
        precondition(!vm.extensionInstalled, "Another profile cannot inherit installation evidence")
        precondition(!vm.allChecksPass)
        precondition(!vm.credentialsProvisioned, "Credentials require a verified assigned provisioning session")
        precondition(vm.browserMode == .incognito, "Default remains Incognito")
        vm.selectBrowserMode(.regularProfile)
        precondition(vm.browserMode == .regularProfile && !vm.authn8LoggedIn && !vm.allChecksPass,
                     "Fallback cannot inherit sign-in/readiness evidence")
        precondition(vm.signInState == .idle && vm.browserSetupMessage.contains("identity"))
        vm.screen = .migrating
        vm.selectBrowserMode(.incognito)
        precondition(vm.browserMode == .regularProfile, "A migration cannot switch modes underneath an import")
        print("PASS: unverified action, empty plan, web-only sign-in and cross-profile guards")
    }
}
