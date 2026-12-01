import Foundation

@main struct SlackPasswordRecoveryTests {
    static func main() {
        let good=URL(string:"https://fixture.slack.com/x-p123-456/reset/public-fixture-token")!
        precondition(SlackPasswordRecoveryPolicy.validEmail("fixture@example.invalid"))
        precondition(!SlackPasswordRecoveryPolicy.validEmail("fixture@example.invalid OR in:anywhere"))
        precondition(SlackPasswordRecoveryPolicy.permits(good,workspace:"fixture.slack.com"))
        for invalid in ["http://fixture.slack.com/reset/token", "https://other.slack.com/reset/token", "https://fixture.slack.com.evil.invalid/reset/token", "https://fixture.slack.com/signin", "https://user@fixture.slack.com/reset/token"] {
            precondition(!SlackPasswordRecoveryPolicy.permits(URL(string:invalid)!,workspace:"fixture.slack.com"))
        }
        precondition(SlackPasswordRecoveryPolicy.matchesHeaders(sender:"from: Slack no-reply-random@slack.com",recipient:"to: fixture@example.invalid",signature:"signed-by: slack.com",email:"fixture@example.invalid"))
        precondition(!SlackPasswordRecoveryPolicy.matchesHeaders(sender:"from: no-reply@evilslack.com",recipient:"to: fixture@example.invalid",signature:"signed-by: evilslack.com",email:"fixture@example.invalid"))
        precondition(!SlackPasswordRecoveryPolicy.matchesHeaders(sender:"from: no-reply@slack.com",recipient:"to: other@example.invalid",signature:"signed-by: slack.com",email:"fixture@example.invalid"))
        precondition(!SlackPasswordRecoveryPolicy.matchesHeaders(sender:"from: no-reply@slack.com",recipient:"to: fixture@example.invalid",signature:"signed-by: spoof.invalid",email:"fixture@example.invalid"))
        let query=SlackPasswordRecoveryPolicy.query(email:"fixture@example.invalid",since:Date(timeIntervalSince1970:1700000000))
        precondition(query.contains("to:\"fixture@example.invalid\"") && query.contains("after:1699999970"))
        print("PASS: Slack reset links and email headers remain bound to the requested workspace, mailbox and request time")
    }
}
