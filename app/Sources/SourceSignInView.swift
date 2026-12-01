import SwiftUI

private final class SourceLoginEntry: ObservableObject {
    @Published var service: SourceService = .facebook
    @Published var username = ""
    @Published var password = ""
}

struct SourceSignInView: View {
    @ObservedObject var vm: DemoViewModel
    @StateObject private var entry = SourceLoginEntry()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Sign in to your services").font(.system(size: 25, weight: .bold))
            Text("The app restores your supplied logins, signs in to AuthN8, and continues the selected service automatically. GitHub transfers save the change and check a fresh private sign-in.")
                .foregroundStyle(.secondary)
            if !vm.setupAccessReady {
                Button("Set up all access first") { vm.startAccessSetup() }
            }
            Button(vm.sourceLogins.isEmpty ? "Choose supplied service logins" : "Change supplied service logins") { vm.loadSourceLogins() }
                .disabled(vm.restoringSavedAssignment || vm.provisioningInProgress || vm.restoringSourceLogins || vm.transferBusy)
            if vm.restoringSavedAssignment || vm.provisioningInProgress {
                Text("Restoring your saved AuthN8 assignment…").font(.system(size: 12)).foregroundStyle(.secondary)
            }
            Text(vm.sourceLoginMessage).font(.system(size: 12)).foregroundStyle(.secondary)
            ForEach(SourceService.allCases) { item in
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(item.name).fontWeight(.semibold)
                        Text(vm.sourceLoginStates[item]?.message ?? (vm.sourceLogins[item] == nil ? "Login needed" : "Login ready"))
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if !vm.hasVerifiedAuthenticator(item) {
                        Button("Start \(item.name) transfer") { vm.beginSourceSignIn(item, transferAfterSignIn: true, saveAutomatically: true) }
                            .disabled(vm.transferBusy || vm.sourceLogins[item] == nil || vm.restoringSavedAssignment || vm.provisioningInProgress)
                    }
                    if vm.hasImportedAuthenticator(item) {
                        Button(vm.hasVerifiedAuthenticator(item) ? "Test sign-in" : "Verify imported MFA") { vm.verifyImportedAuthenticator(item) }
                            .disabled(vm.transferBusy || vm.restoringSavedAssignment || vm.provisioningInProgress)
                    }
                    if vm.hasVerifiedAuthenticator(item) {
                        Button("Repeat transfer") { vm.repeatVerifiedTransfer(item) }
                            .help("Reconfigure MFA using the current AuthN8 authenticator for sign-in. Keep the previous record until the new transfer is verified.")
                            .disabled(vm.transferBusy || vm.restoringSavedAssignment || vm.provisioningInProgress)
                    }
                    if vm.hasUnconfirmedAuthenticator(item) {
                        Button("Restart unconfirmed transfer") { vm.restartUnconfirmedTransfer(item) }
                            .help("Keep the previous AuthN8 record for recovery and start a new transfer. GitHub will save automatically after code verification.")
                            .disabled(vm.transferBusy || vm.restoringSavedAssignment || vm.provisioningInProgress)
                    }
                }.padding(10).background(Color(nsColor: .controlBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 8))
            }
            if SourceService.allCases.contains(where: vm.hasImportedAuthenticator) {
                Text("After confirming the change at the service, choose Verify imported MFA. The app checks a fresh AuthN8 code in a new private sign-in.")
                    .font(.system(size: 12)).foregroundStyle(.secondary)
            }
            DisclosureGroup("Enter a service login") {
                Picker("Service", selection: $entry.service) {
                    ForEach(SourceService.allCases) { Text($0.name).tag($0) }
                }
                TextField("Username or email", text: $entry.username)
                SecureField("Password", text: $entry.password)
                Button("Use this login") {
                    vm.setSourceLogin(entry.service, username: entry.username, password: entry.password)
                    entry.username = ""; entry.password = ""
                }.disabled(entry.username.isEmpty || entry.password.isEmpty)
            }.disabled(vm.restoringSavedAssignment || vm.provisioningInProgress)
            if let active = vm.activeSourceService {
                Divider()
                Text(active.name + ": " + vm.sourceLoginState.message).fontWeight(.medium)
                HStack {
                    Button("Pause") { vm.pauseSourceSignIn() }
                    Button("Resume") { vm.resumeSourceSignIn() }
                    Button("Cancel") { vm.cancelSourceSignIn() }
                }
                if vm.sourceLoginState == .readyForMFA {
                    Text("Sign-in is complete. Prepare the authenticator in AuthN8, then confirm the change at the service.")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                    Button("Prepare transfer to AuthN8") { vm.prepareAuthenticatorTransfer() }
                        .disabled(vm.transferBusy || vm.transferState == .paused || vm.transferState == .codeExpired || vm.transferState == .awaitingConfirmation || vm.transferState == .awaitingOriginalWindow || vm.transferState == .awaitingFinalSave || vm.transferState == .readyToConfirm || vm.transferState == .verified)
                }
            }
            if vm.transferState != .idle {
                Divider()
                Text(vm.transferMessage).font(.system(size: 12))
                if vm.transferState == .codeExpired {
                    Button("Refresh code") { vm.refreshTransferCode() }
                }
                if vm.transferState == .recordGroupUnavailable {
                    Button("Retry assigned group") { vm.refreshTransferCode() }
                }
                if vm.transferState == .awaitingFinalSave {
                    Button("Check service result") { vm.checkTransferResult() }
                }
                if vm.transferState == .awaitingConfirmation || vm.transferState == .awaitingOriginalWindow || vm.transferState == .readyToConfirm {
                    HStack {
                        if vm.transferState == .awaitingConfirmation { Button("Retry automatic fill") { vm.fillTransferCode() } }
                        Button("Copy fresh AuthN8 code") { vm.copyTransferCode() }
                        Button("Refresh code") { vm.refreshTransferCode() }
                        if vm.transferState != .awaitingOriginalWindow { Button("Check service result") { vm.checkTransferResult() } }
                    }
                }
                if vm.transferState == .paused {
                    HStack {
                        Button("Resume transfer") { vm.resumeAuthenticatorTransfer() }
                        Button("Cancel transfer") { vm.cancelAuthenticatorTransfer() }
                    }
                } else if vm.transferState != .cancelled && vm.transferState != .verified {
                    HStack {
                        Button("Pause transfer") { vm.pauseAuthenticatorTransfer() }
                        Button("Cancel transfer") { vm.cancelAuthenticatorTransfer() }
                    }
                }
            }
            Spacer()
            Button("Setup Checklist") { vm.pauseSourceSignIn(); vm.screen = .setup }
        }.padding(28).onDisappear { entry.password = "" }
    }
}
