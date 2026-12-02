import Foundation

struct AWSAccountSelection: Codable, Equatable {
    enum Kind: String, Codable, CaseIterable { case iamUser, root }
    let kind: Kind
    let accountID: String
    let username: String

    static func restore() -> Self? {
        #if ONBOARDING_TESTS
        return nil
        #else
        guard let data = UserDefaults.standard.data(forKey: "AWSOnboardingTarget"), data.count <= 2048,
              let target = try? JSONDecoder().decode(Self.self, from: data), (try? target.validate()) != nil else { return nil }
        return target
        #endif
    }
    func remember() {
        #if !ONBOARDING_TESTS
        if let data = try? JSONEncoder().encode(self) { UserDefaults.standard.set(data, forKey: "AWSOnboardingTarget") }
        #endif
    }

    func validate() throws {
        guard accountID.range(of: #"^[0-9]{12}$"#, options: .regularExpression) != nil else { throw ProvisioningClientError.invalidResponse }
        switch kind {
        case .iamUser:
            guard username.range(of: #"^[A-Za-z0-9_+=,.@-]{1,64}$"#, options: .regularExpression) != nil else { throw ProvisioningClientError.invalidResponse }
        case .root:
            guard username.count <= 320, username.range(of: #"^[^\s@]+@[^\s@]+\.[^\s@]+$"#, options: .regularExpression) != nil else { throw ProvisioningClientError.invalidResponse }
        }
    }
    var identity: String { "aws:" + kind.rawValue + ":" + accountID + ":" + username.lowercased() }
    var loginURL: URL {
        kind == .iamUser ? URL(string: "https://" + accountID + ".signin.aws.amazon.com/console/")! : URL(string: "https://console.aws.amazon.com/")!
    }
    var securityURL: URL { URL(string: "https://console.aws.amazon.com/iam/home#/security_credentials")! }

    static func permits(_ url: URL) -> Bool {
        guard url.scheme == "https", url.user == nil, url.password == nil, url.port == nil || url.port == 443,
              let host = url.host else { return false }
        return ["console.aws.amazon.com", "signin.aws.amazon.com"].contains(host) ||
            host.range(of: #"^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]\.(?:console|signin)\.aws\.amazon\.com$"#, options: .regularExpression) != nil ||
            host.range(of: #"^[0-9]{12}\.signin\.aws\.amazon\.com$"#, options: .regularExpression) != nil
    }
    static func isSecurityPage(_ url: URL) -> Bool {
        guard permits(url), let host = url.host,
              host == "console.aws.amazon.com" || host.hasSuffix(".console.aws.amazon.com") else { return false }
        return (url.fragment ?? "").contains("security_credentials") || url.path.contains("security_credentials")
    }
    func matchesIdentity(in text: String) -> Bool { observedIdentityMatch(in: text) == true }
    func observedIdentityMatch(in text: String) -> Bool? {
        let pattern = #"arn:aws(?:-us-gov|-cn)?:iam::[0-9]{12}:(?:root|user/[A-Za-z0-9_+=,.@/-]+)"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return false }
        let values = Set(regex.matches(in: text, range: NSRange(text.startIndex..., in: text)).compactMap {
            Range($0.range, in: text).map { String(text[$0]) }
        })
        if values.isEmpty { return nil }
        guard values.count == 1, let value = values.first else { return false }
        if kind == .root { return value == "arn:aws:iam::" + accountID + ":root" }
        let prefix = "arn:aws:iam::" + accountID + ":user/"
        return value.hasPrefix(prefix) && value.split(separator: "/").last.map(String.init) == username
    }
}
