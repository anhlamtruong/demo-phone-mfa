import AppKit
import Foundation

enum SourceCredentialFile {
    static func parse(_ data: Data) throws -> [SourceService: SourceCredentials] {
        guard data.count <= 65536, let text = String(data: data, encoding: .utf8) else { throw ProvisioningClientError.invalidResponse }
        let prefixes: [SourceService: String] = [.facebook: "FB", .github: "GITHUB", .google: "GOOGLE"]
        let names = Set(prefixes.values.flatMap { prefix in ["USERNAME", "PASSWORD", "ACCOUNT_IDENTITY", "DUO_ACCOUNT"].map { prefix + "_" + $0 } })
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
            guard let username = username, let password = password else { throw ProvisioningClientError.invalidResponse }
            let credentials = SourceCredentials(username: username, password: password,
                identity: fields[prefix + "_ACCOUNT_IDENTITY"] ?? username, totpAccount: fields[prefix + "_DUO_ACCOUNT"])
            try credentials.validate(); result[service] = credentials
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
                let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? Int.max
                guard size <= 65536 else { throw ProvisioningClientError.invalidResponse }
                completion(.success(try parse(Data(contentsOf: url))))
            } catch { completion(.failure(ProvisioningClientError.invalidResponse)) }
        }
    }
}
