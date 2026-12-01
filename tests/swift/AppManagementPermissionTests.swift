import Foundation

@main struct AppManagementPermissionTests {
    static func main() {
        let granted = AppManagementToggle(identifier: "MFA Onboarding_Toggle", enabled: true)
        let denied = AppManagementToggle(identifier: "MFA Onboarding_Toggle", enabled: false)
        precondition(AppManagementPermission.resolve(pageTitle: "App Management", appName: "MFA Onboarding", toggles: [granted]) == true)
        precondition(AppManagementPermission.resolve(pageTitle: "App Management", appName: "MFA Onboarding", toggles: [denied]) == false)
        precondition(AppManagementPermission.resolve(pageTitle: "App Management", appName: "Other app", toggles: [granted]) == nil)
        precondition(AppManagementPermission.resolve(pageTitle: "Screen Recording", appName: "MFA Onboarding", toggles: [granted]) == nil)
        precondition(AppManagementPermission.resolve(pageTitle: "App Management", appName: "MFA Onboarding", toggles: [granted, granted]) == nil)
        precondition(AppManagementPermission.resolve(pageTitle: "App Management", appName: "MFA Onboarding", toggles: []) == nil)
        print("PASS: App Management observation is scoped to one exact app and pane")
    }
}
