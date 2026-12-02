import AppKit
import Foundation

enum SourceCredentialFile {
    static let preferenceKey = "SuppliedServiceLoginFile"

    static func read(_ url: URL) throws -> [SourceService: SourceCredentials] {
        guard url.isFileURL, let stream = InputStream(url: url) else { throw ProvisioningClientError.invalidResponse }
        stream.open(); defer { stream.close() }
        var bytes = [UInt8](repeating: 0, count: 65537)
        var count = 0
        while count < bytes.count {
            let read = bytes.withUnsafeMutableBufferPointer { buffer in
                stream.read(buffer.baseAddress!.advanced(by: count), maxLength: buffer.count - count)
            }
            guard read >= 0 else { throw ProvisioningClientError.invalidResponse }
            if read == 0 { break }
            count += read
        }
        return try parse(Data(bytes.prefix(count)))
    }

    // Persist only the chosen file location. Credentials are re-read into
    // memory on launch; passwords never enter preferences or the app bundle.
    static func remember(_ url: URL, defaults: UserDefaults = .standard) {
        defaults.set(url.path, forKey: preferenceKey)
    }
    static func restore(defaults: UserDefaults = .standard) throws -> [SourceService: SourceCredentials]? {
        guard let path = defaults.string(forKey: preferenceKey), !path.isEmpty else { return nil }
        return try read(URL(fileURLWithPath: path))
    }
    static func parse(_ data: Data) throws -> [SourceService: SourceCredentials] {
        guard data.count <= 65536, let text = String(data: data, encoding: .utf8) else { throw ProvisioningClientError.invalidResponse }
        let prefixes: [SourceService: String] = [.facebook: "FB", .github: "GITHUB", .slack: "SLACK", .google: "GOOGLE", .aws: "AWS"]
        let names = Set(prefixes.values.flatMap { prefix in ["USERNAME", "PASSWORD", "ACCOUNT_IDENTITY", "DUO_ACCOUNT"].map { prefix + "_" + $0 } }).union(["AWS_ACCOUNT_ID", "AWS_USER_TYPE"])
        var fields: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.hasPrefix("#"), let separator = trimmed.firstIndex(of: "=") else { continue }
            let key = String(trimmed[..<separator]).trimmingCharacters(in: .whitespaces)
            guard names.contains(key) else { continue }
            guard fields[key] == nil else { throw ProvisioningClientError.invalidResponse }
            var value = String(trimmed[trimmed.index(after: separator)...]).trimmingCharacters(in: .whitespaces)
            if value.count >= 2, let first = value.first, (first == "\"" || first == "'"), value.last == first {
                value = String(value.dropFirst().dropLast())
            }
            fields[key] = value
        }
        var result: [SourceService: SourceCredentials] = [:]
        for (service, prefix) in prefixes {
            let username = fields[prefix + "_USERNAME"], password = fields[prefix + "_PASSWORD"]
            if username == nil && password == nil { continue }
            guard let username = username else { throw ProvisioningClientError.invalidResponse }
            var aws: AWSAccountSelection?
            if service == .aws {
                guard let kind = fields["AWS_USER_TYPE"].flatMap(AWSAccountSelection.Kind.init(rawValue:)),
                      let account = fields["AWS_ACCOUNT_ID"] else { throw ProvisioningClientError.invalidResponse }
                aws = AWSAccountSelection(kind: kind, accountID: account, username: username)
                try aws?.validate()
            } else if password == nil { throw ProvisioningClientError.invalidResponse }
            let credentials = SourceCredentials(username: username, password: password ?? "",
                identity: aws?.identity ?? fields[prefix + "_ACCOUNT_IDENTITY"] ?? username,
                totpAccount: fields[prefix + "_DUO_ACCOUNT"], awsAccount: aws)
            try credentials.validate(allowMissingPassword: service == .aws); result[service] = credentials
        }
        guard !result.isEmpty else { throw ProvisioningClientError.invalidResponse }
        return result
    }

    static func choose(completion: @escaping (Result<[SourceService: SourceCredentials], Error>) -> Void) {
        let panel = NSOpenPanel()
        panel.title = "Use supplied service logins"
        panel.message = "Choose the supplied login file. Passwords stay in memory for this app session."
        panel.canChooseDirectories = false; panel.canChooseFiles = true; panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            do {
                let logins = try read(url)
                remember(url)
                completion(.success(logins))
            } catch { completion(.failure(ProvisioningClientError.invalidResponse)) }
        }
    }
}
