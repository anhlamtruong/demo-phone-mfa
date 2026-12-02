import Foundation

@main struct SetupAccessTests {
    static func snapshot(_ count: Int) -> SetupAccessSnapshot {
        SetupAccessSnapshot(accessibility: count > 0, screenRecording: count > 1,
            appManagement: count > 2, chromeProfile: count > 3, keychain: count > 4, phone: count > 5)
    }
    static func main() {
        let flow = SetupAccessCoordinator()
        var requested: [SetupAccessStep] = []
        var events: [SetupAccessAuditEvent] = []
        flow.onRequest = { requested.append($0) }
        flow.onAudit = { events.append($0) }
        flow.start(snapshot(0))
        let initialCount = events.count
        for _ in 0..<10 { flow.refresh(snapshot(0)) }
        precondition(requested == [.accessibility], "Polling must not repeatedly ask for the same denied permission")
        precondition(events.count == initialCount, "Unchanged polling must not duplicate audit rows")
        for count in 1...6 { flow.refresh(snapshot(count)) }
        precondition(requested == [.accessibility, .screenRecording, .appManagement, .chromeProfile, .keychain, .phone])
        precondition(!flow.active && flow.step == .complete)
        precondition(events.filter { $0.outcome == .observedReady }.count == 6)
        precondition(events.filter { $0.outcome == .requested }.map { $0.step } == requested)
        precondition(events.last?.outcome == .completed)
        precondition(Set(events.map { $0.runID }).count == 1)
        precondition(events.filter { $0.outcome == .observedReady }.allSatisfy { $0.actor == .system })
        precondition(Set(events[0].logFields.keys) == ["run_id", "step_id", "outcome", "actor"])

        let retry = SetupAccessCoordinator()
        var prompts = 0
        var retryEvents: [SetupAccessAuditEvent] = []
        retry.onRequest = { _ in prompts += 1 }
        retry.onAudit = { retryEvents.append($0) }
        retry.start(snapshot(2))
        retry.refresh(snapshot(2))
        precondition(prompts == 1 && retry.step == .appManagement)
        retry.retry(snapshot(2))
        precondition(prompts == 2, "Only an explicit retry reopens a denied step")
        retry.stop()
        let pausedCount = retryEvents.count
        retry.refresh(snapshot(5))
        precondition(prompts == 2 && !retry.active)
        precondition(retryEvents.count == pausedCount && retryEvents.last?.outcome == .paused)
        retry.retry(snapshot(5))
        precondition(retryEvents.contains { $0.outcome == .resumed })
        precondition(Set(retryEvents.map { $0.runID }).count == 1, "Resume must retain the audit session")

        let revoked = SetupAccessCoordinator()
        var changed: [SetupAccessAuditEvent] = []
        revoked.onAudit = { changed.append($0) }
        revoked.start(snapshot(1))
        revoked.refresh(snapshot(0))
        let afterRevoke = changed.count
        revoked.refresh(snapshot(0))
        precondition(changed.count == afterRevoke)
        precondition(changed.filter { $0.step == .accessibility && $0.outcome == .observedMissing }.count == 1)
        let originalRun = changed[0].runID
        revoked.start(snapshot(0))
        precondition(changed.last?.runID != originalRun, "A new setup run needs a new correlation id")

        let resumed = SetupAccessCoordinator()
        var remaining: [SetupAccessStep] = []
        resumed.onRequest = { remaining.append($0) }
        resumed.start(snapshot(5))
        precondition(snapshot(5).permissionsReady && snapshot(5).next == .phone,
                     "A temporarily hidden phone is not a revoked permission")
        precondition(!snapshot(2).permissionsReady, "Recovery must still enforce real permission grants")
        precondition(remaining == [.phone], "A restarted setup must skip access already granted")
        resumed.refresh(snapshot(6))
        precondition(resumed.step == .complete && !resumed.active)
        print("PASS: upfront access sequencing, no repeated prompts, explicit retry and restart continuation")
    }
}
