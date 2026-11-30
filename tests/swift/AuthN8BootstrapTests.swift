import Foundation

final class PublicAPIFixture: URLProtocol {
    static var observed: URLRequest?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.observed = request
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil,
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"code":"000123","accountId":"fixture-id"}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@main
struct AuthN8BootstrapTests {
    static func rejects(_ json: String) {
        do { _ = try AuthN8OTPClient.decode(Data(json.utf8), accountID: "fixture-id"); preconditionFailure("Invalid OTP response accepted") }
        catch {}
    }
    static func main() throws {
        let config = AuthN8LoginConfiguration(email: "tester@example.invalid", password: "public-fixture-password",
            apiToken: "ak_public_fixture", otpAccountID: "fixture-id")
        try config.validate()
        precondition(!String(describing: config).contains("public-fixture-password"))
        try AuthN8LoginConfiguration(email: "tester@example.invalid", password: "fixture", apiToken: "", otpAccountID: "").validate()
        for badID in ["../other", "a/b", "id?name=other", "", "id#other", "id%2fother"] {
            precondition(!AuthN8LoginConfiguration.validAccountID(badID))
        }
        do {
            try AuthN8LoginConfiguration(email: "tester@example.invalid", password: "fixture", apiToken: "ak_x\r\nCookie: x", otpAccountID: "fixture-id").validate()
            preconditionFailure("Header injection accepted")
        } catch {}
        let code = try AuthN8OTPClient.decode(Data(#"{"data":{"code":"000123","accountId":"fixture-id"},"success":true}"#.utf8), accountID: "fixture-id")
        precondition(code.value == "000123", "Leading zeroes must survive")
        precondition(!String(reflecting: code).contains("000123"))
        for json in [
            #"{"code":123456}"#, #"{"code":"12345"}"#, #"{"code":"１２３４５６"}"#,
            #"{"code":"123456","success":false}"#, #"{"code":"123456","success":"false"}"#,
            #"{"code":"123456","accountId":"another-id"}"#, #"{"code":"123456","accountId":123}"#,
            #"{"code":"123456","data":{"code":"000123"}}"#, #"{"message":"code 123456"}"#,
            #"{"code":"123456","data":[]}"#
        ] { rejects(json) }

        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [PublicAPIFixture.self]
        let client = AuthN8OTPClient(configuration: configuration)
        let completed = DispatchSemaphore(value: 0)
        var result: Result<AuthN8OneTimeCode, AuthN8BootstrapError>?
        client.fetch(accountID: "fixture-id", token: "ak_public_fixture") { value in
            result = value
            completed.signal()
        }
        precondition(completed.wait(timeout: .now() + 5) == .success)
        switch result {
        case .success(let code): precondition(code.value == "000123")
        default: preconditionFailure("Public API fixture request failed")
        }
        precondition(PublicAPIFixture.observed?.url?.host == "api.authn8.com")
        precondition(PublicAPIFixture.observed?.url?.path == "/api/v1/otp/fixture-id")
        precondition(PublicAPIFixture.observed?.url?.query == nil)
        precondition(PublicAPIFixture.observed?.httpShouldHandleCookies == false)
        precondition(PublicAPIFixture.observed?.value(forHTTPHeaderField: "Authorization") == "Bearer ak_public_fixture")
        precondition(PublicAPIFixture.observed?.value(forHTTPHeaderField: "Cookie") == nil)
        print("PASS: bootstrap validation, redaction, strict OTP response and cookie-independent fixed-endpoint transport")
    }
}
