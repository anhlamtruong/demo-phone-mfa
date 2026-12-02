import Darwin
import Foundation

enum FlowEvent: String {
    case sourceStart, sourceState, browserObservation, browserSubmit, browserNavigate
    case sourceLoginsLoaded, sourceLoginsRejected, bridgeStart, bridgeExit
    case brokerRequest, brokerResponse
    case transferState
    case authSignInState
    case browserDriver
    case managedBrowser
    case aiPlan
    case desktopControl
    case setupAccess
}

final class FlowLog {
    static let shared = FlowLog()
    let url: URL
    private let lock = NSLock()
    private init() {
        url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("MFAOnboarding/Logs/flow.jsonl")
        #if !ONBOARDING_TESTS
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        #endif
    }
    func record(_ event: FlowEvent, service: SourceService? = nil, run: UUID? = nil,
                reason: String? = nil, counts: [String: Int] = [:], action: String? = nil,
                setupAudit: SetupAccessAuditEvent? = nil) {
        #if !ONBOARDING_TESTS
        lock.lock(); defer { lock.unlock() }
        if let size = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size]) as? NSNumber,
           size.intValue >= 5_000_000 {
            let previous = url.deletingLastPathComponent().appendingPathComponent("flow.previous.jsonl")
            try? FileManager.default.removeItem(at: previous)
            try? FileManager.default.moveItem(at: url, to: previous)
        }
        var item: [String: Any] = ["time": Date().timeIntervalSince1970, "component": "app", "event": event.rawValue,
                                 "event_id": UUID().uuidString.lowercased()]
        if let service = service { item["service"] = service.rawValue }
        if let run = run { item["run_id"] = run.uuidString.lowercased() }
        if event == .desktopControl, let action=action, DesktopControlRequest.actions.contains(action) { item["action"]=action }
        if event == .setupAccess, let setupAudit = setupAudit {
            for (key, value) in setupAudit.logFields { item[key] = value }
        }
        // Callers supply fixed reason labels only. Never accept free-form errors,
        // URLs, form contents, usernames, passwords or OTPs in this interface.
        let reasons = Set(["opening", "waiting", "username", "password", "primary", "totp", "waitingForResult", "readingPhone", "readingAuthN8", "paused",
            "checkingIdentity", "readyForMFA", "cancelled", "notVisible", "contextChanged", "humanCheck", "unsupportedStep",
            "credentialsRejected", "codeRejected", "phoneNeeded", "identityMismatch", "identityNeeded", "expired", "actionUncertain", "userPaused", "emailNeeded", "sharedMetaAccount", "credentialsNeeded", "credentialsProvided", "credentialsRestored", "credentialsSaved", "credentialSaveFailed", "workspaceNeeded", "workspaceDiscovery", "managedBySSO", "factorAlreadyEnabled",
            "permission", "window", "mode", "selection", "page", "address", "marker", "form", "identity", "success", "failed", "authenticatorChoice", "inputEntered", "inputInterrupted", "submitClicked", "passwordRecovery", "source_password_setup", "mailWindow", "mailMessage", "mailHeaders",
            "read-source-code", "check-phone", "discover-sources", "inventory-duo", "login-configuration", "otp", "record-observation", "record-otp",
            "idle", "preparing", "capturing", "importing", "assigningRecordGroup", "recordGroupUnavailable", "waitingForCode", "waitingForSecondCode", "fillingConfirmation", "savingConfirmation", "verifyingSavedMFA", "awaitingConfirmation", "awaitingOriginalWindow", "awaitingFinalSave", "codeExpired", "readyToConfirm", "verified", "needsTester", "needsReconciliation", "identityVerified", "bootstrap", "waitingForEmail",
            "start", "observe", "focus", "clear", "open_import", "observe_import", "import", "assign_group", "open_record", "read_code", "sourceNotVisible",
            "source_open", "source_focus", "source_observe", "source_navigate", "source_submit", "source_clear", "source_prepare_credential_retry", "source_authenticator", "source_next", "source_contains", "source_setup", "source_prepare_confirmation", "source_fill_confirmation", "source_save_confirmation", "source_confirmation_locked", "source_approve_meta_scope", "plan", "source_plan_controls", "source_apply_plan",
            "invalid_record_group", "wrong_identity", "wrong_record_group", "group_accounts_unavailable", "group_record_not_unique", "group_selection_changed", "page_not_ready"])
        if let reason = reason, reasons.contains(reason) { item["reason"] = reason }
        let allowedCounts: Set<String> = ["fields", "buttons", "usernames", "passwords", "codes", "services", "exit_status", "bytes", "status", "duration_ms", "network_error", "windows", "matches", "process_id", "a11y_activated", "pages", "markers", "menu_clicks", "stage"]
        item["counts"] = counts.filter { allowedCounts.contains($0.key) }
        guard var data = try? JSONSerialization.data(withJSONObject: item, options: [.sortedKeys]) else { return }
        data.append(10)
        let fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else { return }
        defer { close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { return }
        defer { flock(fd, LOCK_UN) }
        var status = stat()
        guard fstat(fd, &status) == 0, status.st_size < 5_000_000 else { return }
        fchmod(fd, mode_t(0o600))
        data.withUnsafeBytes { buffer in _ = Darwin.write(fd, buffer.baseAddress, buffer.count) }
        #endif
    }
}
