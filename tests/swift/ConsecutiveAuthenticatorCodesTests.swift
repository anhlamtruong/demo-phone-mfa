import Foundation

@main struct ConsecutiveAuthenticatorCodesTests {
    static func main() throws {
        let target = AWSAccountSelection(kind: .iamUser, accountID: "123456789012", username: "tester")
        try target.validate()
        precondition(target.matchesIdentity(in: "User ARN arn:aws:iam::123456789012:user/team/tester"))
        precondition(!target.matchesIdentity(in: "User ARN arn:aws:iam::999999999999:user/tester"))
        precondition(!target.matchesIdentity(in: "arn:aws:iam::123456789012:user/tester arn:aws:iam::123456789012:user/other"))
        let run = try SourceBrowserRun(service: .aws, profileDirectory: "Default", awsAccount: target)
        precondition(run.startURL.host == "123456789012.signin.aws.amazon.com")
        precondition(run.hasMarker(run.startURL))
        let rootTarget = AWSAccountSelection(kind: .root, accountID: "123456789012", username: "owner@example.invalid")
        let rootRun = try SourceBrowserRun(service: .aws, profileDirectory: "Default", awsAccount: rootTarget)
        precondition(rootRun.startURL.fragment == "/security_credentials" && rootRun.hasMarker(rootRun.startURL))
        precondition(!run.permits(URL(string: "https://999999999999.signin.aws.amazon.com/console/")!))
        precondition(!AWSAccountSelection.isSecurityPage(URL(string: "http://console.aws.amazon.com/iam/home#/security_credentials")!))
        precondition(!AWSAccountSelection.permits(URL(string: "https://console.aws.amazon.com.evil.invalid/")!))
        precondition(SourceService.migrationOrder == [.github, .google, .aws, .slack])
        let supplied = try SourceCredentialFile.parse(Data("AWS_USER_TYPE=iamUser\nAWS_ACCOUNT_ID=123456789012\nAWS_USERNAME=tester\n".utf8))
        precondition(supplied[.aws]?.awsAccount == target && supplied[.aws]?.password == "")
        let id = UUID(), name = "AWS · MFA transfer 12345678"
        func code(_ value: String, at time: Double, record: UUID? = nil) -> AuthN8RecordCode {
            AuthN8RecordCode(recordID: record ?? id, name: name, value: value, observedAt: Date(timeIntervalSince1970: time))
        }
        var sequence = AuthenticatorCodeSequence(expectedName: name)
        func add(_ value: String, at time: Double) -> ConsecutiveAuthenticatorCodes? {
            try! sequence.observe(code(value, at: time), now: Date(timeIntervalSince1970: time))
        }
        precondition(add("123456", at: 901) == nil) // boundary is not stable evidence
        precondition(add("123456", at: 902) == nil)
        precondition(add("123456", at: 903) == nil)
        precondition(add("654321", at: 932) == nil)
        let pair = add("654321", at: 933)
        precondition(!String(describing: sequence).contains("123456") && !String(reflecting: sequence).contains("654321"))
        precondition(pair?.first == "123456" && pair?.second == "654321")
        precondition(pair?.expiresAt == Date(timeIntervalSince1970: 958))
        precondition(!String(describing: pair!).contains("123456"))
        do {
            _ = try sequence.observe(code("111111", at: 934, record: UUID()), now: Date(timeIntervalSince1970: 934))
            preconditionFailure("A different AuthN8 record cannot complete the pair")
        } catch AuthenticatorCodeSequence.Failure.recordChanged {}
        var skipped = AuthenticatorCodeSequence(expectedName: name)
        for time in [902.0, 903.0, 962.0, 963.0] {
            let result = try skipped.observe(code(time < 950 ? "123456" : "222222", at: time), now: Date(timeIntervalSince1970: time))
            precondition(result == nil, "Non-adjacent periods must never be submitted")
        }
        var duplicate = AuthenticatorCodeSequence(expectedName: name)
        for time in [902.0, 903.0, 932.0, 933.0] {
            let pair = try duplicate.observe(code("123456", at: time), now: Date(timeIntervalSince1970: time))
            precondition(pair == nil)
        }
        print("PASS: adjacent TOTP periods, stable record, boundary checks and redacted pair")
    }
}
