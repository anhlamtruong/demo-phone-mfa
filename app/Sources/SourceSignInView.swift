import SwiftUI

private final class SourceLoginEntry: ObservableObject {
    @Published var service: SourceService = .facebook
    @Published var username = ""
    @Published var password = ""
    @Published var confirmation = ""
}

private struct RequestedSourceCredentials: View {
    @ObservedObject var vm: DemoViewModel
    @StateObject private var entry = SourceLoginEntry()
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Continue " + (vm.activeSourceService?.name ?? "sign-in")).font(.title2.bold())
            if vm.activeSourceService == .slack { Text(vm.slackWorkspaceHost).foregroundStyle(.secondary) }
            if vm.missingCredentialKind != .password { TextField("Email or username", text: $entry.username) }
            if vm.missingCredentialKind != .username { SecureField("Service password", text: $entry.password) }
            Text("The app saves this login in encrypted Keychain after the service accepts it.").font(.caption)
            if vm.activeSourceService == .slack && vm.missingCredentialKind == .password {
                Text("Signed in with Google or Apple? Slack may not have a local password yet. Its MFA settings still require one.").font(.caption)
                Button("I use Google / Apple — set up a Slack password") { entry.password = ""; vm.startSlackPasswordSetup() }
            }
            if !vm.credentialStorageMessage.isEmpty { Text(vm.credentialStorageMessage).font(.caption).foregroundStyle(.secondary) }
            HStack {
                Button("Cancel") { entry.password = ""; vm.showSourceCredentials = false; vm.cancelSourceSignIn() }
                Button("Continue") { vm.supplyRequestedCredentials(username: entry.username, password: entry.password); entry.password = "" }
                    .disabled(vm.missingCredentialKind != .username && entry.password.isEmpty)
            }
        }.padding(24).frame(width: 400).onDisappear { entry.password = "" }
    }
}

private struct SlackPasswordSetupEntry: View {
    @ObservedObject var vm: DemoViewModel
    @StateObject private var entry = SourceLoginEntry()
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Set up your Slack password").font(.title2.bold())
            Text(vm.slackWorkspaceHost).foregroundStyle(.secondary)
            Text(vm.slackPasswordSetupState.message).fixedSize(horizontal: false, vertical: true)
            if vm.slackPasswordSetupState == .ready {
                SecureField("New Slack password", text: $entry.password)
                SecureField("Confirm new Slack password", text: $entry.confirmation)
                Text("This changes your Slack password. Google and Apple passwords stay unchanged. The accepted Slack password will be saved in encrypted Keychain.").font(.caption)
                Button("Create Slack password and continue") {
                    vm.submitSlackPasswordSetup(password: entry.password, confirmation: entry.confirmation)
                    entry.password = ""; entry.confirmation = ""
                }.disabled(entry.password.isEmpty || entry.password != entry.confirmation)
            }
            if vm.slackPasswordSetupState == .failed {
                Button("Retry password setup") { vm.startSlackPasswordSetup() }
            }
            Button("Cancel") { vm.cancelSlackPasswordSetup() }
        }.padding(24).frame(width: 440).onDisappear { entry.password = ""; entry.confirmation = "" }
    }
}

private struct SlackWorkspaceEntry: View {
    @ObservedObject var vm: DemoViewModel
    @StateObject private var entry = SourceLoginEntry()
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Choose your Slack workspace").font(.title2.bold())
            Text("No single existing workspace session could be selected.")
            TextField("your-team.slack.com", text: $entry.username)
            Text(vm.sourceLoginMessage).font(.caption)
            HStack {
                Button("Cancel") { vm.showSlackWorkspace = false }
                Button("Continue") { vm.selectSlackWorkspace(entry.username) }.disabled(entry.username.isEmpty)
            }
        }.padding(24).frame(width: 420)
    }
}

struct SourceSignInView: View {
    @ObservedObject var vm: DemoViewModel
    @StateObject private var entry = SourceLoginEntry()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Move your authenticators").font(.system(size: 25, weight: .bold))
                    if let completed = vm.completedSourceService {
                        VStack(alignment: .leading, spacing: 10) {
                            Label(completed.name + " transfer complete", systemImage: "checkmark.circle.fill")
                                .font(.headline).foregroundStyle(.green)
                            Text("Saved at " + completed.name + ". A fresh private sign-in using the AuthN8 code succeeded.")
                                .fixedSize(horizontal: false, vertical: true)
                            if let next = vm.nextSourceService {
                                Button("Continue with " + next.name) {
                                    vm.beginSourceSignIn(next, transferAfterSignIn: true, saveAutomatically: true)
                                }.buttonStyle(.borderedProminent)
                                Text("The next transfer starts when you choose Continue.")
                                    .font(.caption).foregroundStyle(.secondary)
                            } else {
                                Text("All supplied services have been verified in AuthN8.")
                            }
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.green.opacity(0.1))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                        .accessibilityIdentifier("transfer-complete")
                    } else {
                        Text("The app signs in, moves the selected authenticator to AuthN8, saves the change, and checks a fresh private sign-in.")
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    if !vm.setupAccessReady {
                        Button("Set up all access first") { vm.startAccessSetup() }
                    }
                    Button(vm.sourceLogins.isEmpty ? "Choose supplied service logins" : "Change supplied service logins") { vm.loadSourceLogins() }
                        .disabled(vm.restoringSavedAssignment || vm.provisioningInProgress || vm.restoringSourceLogins || vm.transferBusy)
                    if vm.restoringSavedAssignment || vm.provisioningInProgress {
                        Text("Restoring your saved AuthN8 assignment…").font(.system(size: 12)).foregroundStyle(.secondary)
                    }
                    if vm.completedSourceService == nil {
                        Text(vm.sourceLoginMessage).font(.system(size: 12)).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if !vm.credentialStorageMessage.isEmpty {
                        Text(vm.credentialStorageMessage).font(.caption).foregroundStyle(.secondary)
                    }
                    ForEach(SourceService.allCases) { item in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(item.name).fontWeight(.semibold)
                                Spacer()
                                if vm.hasVerifiedAuthenticator(item) {
                                    Label("Verified", systemImage: "checkmark.circle.fill")
                                        .font(.caption).foregroundStyle(.green)
                                }
                            }
                            Text(vm.sourceProgressMessage(item))
                                .font(.system(size: 12)).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                            HStack {
                                if !vm.hasVerifiedAuthenticator(item) {
                                    Button("Start \(item.name) transfer") { vm.beginSourceSignIn(item, transferAfterSignIn: true, saveAutomatically: true) }
                                        .disabled(vm.transferBusy || (item != .slack && vm.sourceLogins[item] == nil) || vm.restoringSavedAssignment || vm.provisioningInProgress)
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
                            }
                        }.padding(10).background(Color(nsColor: .controlBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    if vm.completedSourceService == nil && !vm.transferBusy && SourceService.allCases.contains(where: { vm.hasImportedAuthenticator($0) && !vm.hasVerifiedAuthenticator($0) }) {
                        Text("An imported authenticator still needs verification. Choose Verify imported MFA to check a fresh private sign-in.")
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
                    if let active = vm.activeSourceService, vm.completedSourceService == nil {
                        Divider()
                        Text(active.name + ": " + vm.sourceLoginState.message).fontWeight(.medium)
                        if vm.sourceLoginState == .paused(.sharedMetaAccount) {
                            Button("Allow shared Meta Account transfer") { vm.approveSharedMetaAccount() }
                                .buttonStyle(.borderedProminent)
                        }
                        if vm.sourceLoginState == .paused(.credentialsNeeded) {
                            Button("Enter the requested sign-in detail") { vm.showSourceCredentials = true }
                        }
                        HStack {
                            Button("Pause") { vm.pauseSourceSignIn() }
                            Button("Resume") { vm.resumeSourceSignIn() }
                            Button("Cancel") { vm.cancelSourceSignIn() }
                        }
                        if vm.sourceLoginState == .readyForMFA && vm.transferState == .idle && !vm.hasVerifiedAuthenticator(active) {
                            Text("Sign-in is complete. Prepare the authenticator in AuthN8, then confirm the change at the service.")
                                .font(.system(size: 12)).foregroundStyle(.secondary)
                            Button("Prepare transfer to AuthN8") { vm.prepareAuthenticatorTransfer() }
                                .disabled(vm.transferBusy || vm.transferState == .paused || vm.transferState == .codeExpired || vm.transferState == .awaitingConfirmation || vm.transferState == .awaitingOriginalWindow || vm.transferState == .awaitingFinalSave || vm.transferState == .readyToConfirm || vm.transferState == .verified)
                        }
                    }
                    if vm.transferState != .idle && vm.completedSourceService == nil {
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
                                if vm.activeSourceService != .aws {
                                    Button("Copy fresh AuthN8 code") { vm.copyTransferCode() }
                                }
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
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            Button("Setup Checklist") { vm.pauseSourceSignIn(); vm.screen = .setup }
        }.padding(28).onDisappear { entry.password = "" }
        .sheet(isPresented: Binding(get: { vm.showSourceCredentials && !DesktopControlHost.shared.isAttached }, set: { vm.showSourceCredentials = $0 })) { RequestedSourceCredentials(vm: vm) }
        .sheet(isPresented: Binding(get: { vm.showSlackWorkspace && !DesktopControlHost.shared.isAttached }, set: { vm.showSlackWorkspace = $0 })) { SlackWorkspaceEntry(vm: vm) }
        .sheet(isPresented: Binding(get: { vm.showSlackPasswordSetup && !DesktopControlHost.shared.isAttached }, set: { vm.showSlackPasswordSetup = $0 })) { SlackPasswordSetupEntry(vm: vm) }
    }
}
