import SwiftUI
import Foundation

@main
struct MFADemoApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
        .windowResizability(.contentSize)
    }
}

enum DemoState: String {
    case ready = "Sẵn sàng"
    case running = "Đang chạy…"
    case done = "Xong ✅"
    case error = "Lỗi ❌"
}

class DemoViewModel: ObservableObject {
    @Published var logLines: [String] = []
    @Published var state: DemoState = .ready
    @Published var auth8Url = ""
    @Published var migrateAccounts = ""
    @Published var showMigrate = false

    private var process: Process?

    var isRunning: Bool { state == .running }

    func run(scenario: String) {
        guard !isRunning else { return }
        state = .running
        logLines = []
        addLog("Bắt đầu demo \(scenario)…")

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let base = appSupport.appendingPathComponent("MFADemo")
        let venvPython = base.appendingPathComponent("venv/bin/python").path
        let script = base.appendingPathComponent("demo.py").path
        let envFile = base.appendingPathComponent(".env").path

        guard FileManager.default.fileExists(atPath: venvPython) else {
            addLog("❌ Không tìm thấy venv. Chạy install.sh trước.")
            state = .error
            return
        }
        guard FileManager.default.fileExists(atPath: script) else {
            addLog("❌ Không tìm thấy demo.py.")
            state = .error
            return
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runProcess(python: venvPython, script: script, args: ["--scenario", scenario], envFile: envFile)
        }
    }

    func migrate(auth8Url: String, accounts: String) {
        guard !isRunning else { return }
        state = .running
        logLines = []
        addLog("Bắt đầu migration → Auth8…")

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let base = appSupport.appendingPathComponent("MFADemo")
        let venvPython = base.appendingPathComponent("venv/bin/python").path
        let script = base.appendingPathComponent("migrate.py").path
        let envFile = base.appendingPathComponent(".env").path

        guard FileManager.default.fileExists(atPath: venvPython) else {
            addLog("❌ Không tìm thấy venv. Chạy install.sh trước.")
            state = .error
            return
        }
        guard FileManager.default.fileExists(atPath: script) else {
            addLog("❌ Không tìm thấy migrate.py.")
            state = .error
            return
        }

        var args = ["--auth8-url", auth8Url]
        if !accounts.isEmpty {
            args += ["--accounts", accounts]
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runProcess(python: venvPython, script: script, args: args, envFile: envFile)
        }
    }

    func listDuoAccounts() {
        guard !isRunning else { return }
        state = .running
        logLines = []
        addLog("📱 Đang quét Duo Mobile…")

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let base = appSupport.appendingPathComponent("MFADemo")
        let venvPython = base.appendingPathComponent("venv/bin/python").path
        let script = base.appendingPathComponent("migrate.py").path
        let envFile = base.appendingPathComponent(".env").path

        guard FileManager.default.fileExists(atPath: venvPython) else {
            addLog("❌ Không tìm thấy venv. Chạy install.sh trước.")
            state = .error
            return
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runProcess(python: venvPython, script: script, args: ["--list-only"], envFile: envFile)
        }
    }

    func migrateToAuthN8(accounts: String) {
        guard !isRunning else { return }
        state = .running
        logLines = []
        addLog("📱 Scan Duo → AuthN8 vault…")

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let base = appSupport.appendingPathComponent("MFADemo")
        let venvPython = base.appendingPathComponent("venv/bin/python").path
        let script = base.appendingPathComponent("migrate.py").path
        let envFile = base.appendingPathComponent(".env").path

        guard FileManager.default.fileExists(atPath: venvPython) else {
            addLog("❌ Không tìm thấy venv. Chạy install.sh trước.")
            state = .error
            return
        }

        var args = ["--to-authn8"]
        if !accounts.isEmpty {
            args += ["--accounts", accounts]
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runProcess(python: venvPython, script: script, args: args, envFile: envFile)
        }
    }

    func extractSecrets(accounts: String) {
        guard !isRunning else { return }
        state = .running
        logLines = []
        addLog("🔑 Extract TOTP secrets → AuthN8…")

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let base = appSupport.appendingPathComponent("MFADemo")
        let venvPython = base.appendingPathComponent("venv/bin/python").path
        let script = base.appendingPathComponent("extract_secrets.py").path
        let envFile = base.appendingPathComponent(".env").path

        guard FileManager.default.fileExists(atPath: venvPython) else {
            addLog("❌ Không tìm thấy venv. Chạy install.sh trước.")
            state = .error
            return
        }

        var args: [String] = []
        if accounts.isEmpty {
            args = ["--all"]
        } else {
            args = ["--accounts", accounts]
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runProcess(python: venvPython, script: script, args: args, envFile: envFile)
        }
    }

    private func runProcess(python: String, script: String, args: [String], envFile: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: python)
        proc.arguments = [script] + args

        var env = ProcessInfo.processInfo.environment
        if FileManager.default.fileExists(atPath: envFile) {
            if let contents = try? String(contentsOfFile: envFile, encoding: .utf8) {
                for line in contents.split(separator: "\n") {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                    if let eq = trimmed.firstIndex(of: "=") {
                        let key = String(trimmed[trimmed.startIndex..<eq])
                        var val = String(trimmed[trimmed.index(after: eq)...])
                        if val.hasPrefix("\"") && val.hasSuffix("\"") && val.count >= 2 {
                            val = String(val.dropFirst().dropLast())
                        }
                        env[key] = val
                    }
                }
            }
        }
        proc.environment = env

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe

        let handle = pipe.fileHandleForReading
        handle.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            if data.isEmpty { return }
            if let text = String(data: data, encoding: .utf8) {
                let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
                for line in lines {
                    let s = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !s.isEmpty {
                        DispatchQueue.main.async { self?.addLog(s) }
                    }
                }
            }
        }

        do {
            try proc.run()
            self.process = proc
            proc.waitUntilExit()
        } catch {
            DispatchQueue.main.async { [weak self] in
                self?.addLog("❌ Lỗi khởi chạy: \(error.localizedDescription)")
                self?.state = .error
            }
            return
        }

        handle.readabilityHandler = nil

        DispatchQueue.main.async { [weak self] in
            if proc.terminationStatus == 0 {
                self?.state = .done
            } else {
                self?.addLog("❌ Backend thoát với mã \(proc.terminationStatus)")
                self?.state = .error
            }
        }
    }

    private func addLog(_ line: String) {
        DispatchQueue.main.async {
            self.logLines.append(line)
        }
    }
}

struct ContentView: View {
    @StateObject private var vm = DemoViewModel()

    var body: some View {
        VStack(spacing: 12) {
            Text("Demo MFA — AI + iPhone")
                .font(.system(size: 24, weight: .bold))
                .padding(.top, 8)

            HStack(spacing: 16) {
                Button("Demo Facebook") { vm.run(scenario: "facebook") }
                    .buttonStyle(.borderedProminent)
                    .tint(.blue)
                    .controlSize(.large)
                    .disabled(vm.isRunning)

                Button("Demo Google") { vm.run(scenario: "google") }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.large)
                    .disabled(vm.isRunning)

                Button(vm.showMigrate ? "Ẩn Auth8" : "Migrate → Auth8") {
                    vm.showMigrate.toggle()
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .disabled(vm.isRunning)
            }

            if vm.showMigrate {
                VStack(spacing: 8) {
                    HStack {
                        TextField("Accounts (để trống = tất cả)", text: $vm.migrateAccounts)
                            .textFieldStyle(.roundedBorder)
                        Button("Quét Duo") { vm.listDuoAccounts() }
                            .disabled(vm.isRunning)
                    }
                    HStack(spacing: 12) {
                        Button("Scan → AuthN8") {
                            vm.migrateToAuthN8(accounts: vm.migrateAccounts)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                        .controlSize(.large)
                        .disabled(vm.isRunning)

                        Button("🔑 Extract Secrets") {
                            vm.extractSecrets(accounts: vm.migrateAccounts)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.large)
                        .disabled(vm.isRunning)
                    }
                    HStack {
                        TextField("Auth8 URL (optional)", text: $vm.auth8Url)
                            .textFieldStyle(.roundedBorder)
                        Button("→ Auth8 Web") {
                            vm.migrate(auth8Url: vm.auth8Url, accounts: vm.migrateAccounts)
                        }
                        .disabled(vm.isRunning || vm.auth8Url.isEmpty)
                    }
                }
                .padding(.horizontal, 4)
            }

            HStack {
                Circle()
                    .fill(statusColor)
                    .frame(width: 10, height: 10)
                Text(vm.state.rawValue)
                    .font(.system(size: 14, weight: .medium))
            }

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(Array(vm.logLines.enumerated()), id: \.offset) { i, line in
                            Text(line)
                                .font(.system(size: 13, design: .monospaced))
                                .textSelection(.enabled)
                                .id(i)
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .onChange(of: vm.logLines.count) { _ in
                    if let last = vm.logLines.indices.last {
                        withAnimation { proxy.scrollTo(last, anchor: .bottom) }
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 680, height: 540)
    }

    private var statusColor: Color {
        switch vm.state {
        case .ready: return .gray
        case .running: return .orange
        case .done: return .green
        case .error: return .red
        }
    }
}
