import Foundation

@main struct SetupAccessTests {
    static func snapshot(_ count: Int) -> SetupAccessSnapshot {
        SetupAccessSnapshot(accessibility: count > 0, screenRecording: count > 1,
            appManagement: count > 2, chromeProfile: count > 3, keychain: count > 4, phone: count > 5)
    }
    static func main() {
        let flow = SetupAccessCoordinator()
        var requested: [SetupAccessStep] = []
        flow.onRequest = { requested.append($0) }
        flow.start(snapshot(0))
        for _ in 0..<10 { flow.refresh(snapshot(0)) }
        precondition(requested == [.accessibility], "Polling must not repeatedly ask for the same denied permission")
        for count in 1...6 { flow.refresh(snapshot(count)) }
        precondition(requested == [.accessibility, .screenRecording, .appManagement, .chromeProfile, .keychain, .phone])
        precondition(!flow.active && flow.step == .complete)

        let retry = SetupAccessCoordinator()
        var prompts = 0
        retry.onRequest = { _ in prompts += 1 }
        retry.start(snapshot(2))
        retry.refresh(snapshot(2))
        precondition(prompts == 1 && retry.step == .appManagement)
        retry.retry(snapshot(2))
        precondition(prompts == 2, "Only an explicit retry reopens a denied step")
        retry.stop()
        retry.refresh(snapshot(5))
        precondition(prompts == 2 && !retry.active)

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
