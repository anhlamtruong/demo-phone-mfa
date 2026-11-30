import Foundation
import AppKit

enum ChromeProfileAccessError: Error {
    case selectionRequired, cancelled, unexpectedFolder, unreadable
}

protocol ChromeProfileReading {
    func load() throws -> [ChromeProfile]
    func requestSelection(completion: @escaping (Result<[ChromeProfile], ChromeProfileAccessError>) -> Void)
}

// This unsandboxed pilot reads only the standard Chrome metadata directory.
// Remember explicit in-app consent so updates do not repeat a folder picker.
final class ChromeProfileAccess: ChromeProfileReading {
    private let expectedRoot: URL
    private let approvalStore: UserDefaults
    private let approvalKey: String
    private var selectedRoot: URL?
    private var securityScopeActive = false
    private var requestingConsent = false

    init(expectedRoot: URL = ChromeProfileCatalog.defaultRoot, approvalStore: UserDefaults = .standard) {
        self.expectedRoot = expectedRoot; self.approvalStore = approvalStore
        approvalKey = "ChromeMetadataConsent:" + expectedRoot.standardizedFileURL.path
        if approvalStore.bool(forKey: approvalKey) { selectedRoot = expectedRoot }
    }
    deinit { releaseSelection() }

    private func releaseSelection() {
        if securityScopeActive { selectedRoot?.stopAccessingSecurityScopedResource() }
        selectedRoot = nil
        securityScopeActive = false
    }
    static func matchesExpectedRoot(_ selection: URL, expected: URL) -> Bool {
        guard selection.isFileURL, expected.isFileURL, selection.query == nil, selection.fragment == nil,
              selection.user == nil, selection.password == nil, selection.port == nil,
              selection.host == nil || selection.host == "" || selection.host == "localhost" else { return false }
        return selection.standardizedFileURL.resolvingSymlinksInPath() == expected.standardizedFileURL.resolvingSymlinksInPath()
    }

    func load() throws -> [ChromeProfile] {
        guard let root = selectedRoot else { throw ChromeProfileAccessError.selectionRequired }
        do { return try ChromeProfileCatalog.load(root: root) }
        catch {
            // Stop polling a denied/replaced/corrupt root. Another explicit
            // selection is required; a cached approval never turns a check green.
            releaseSelection()
            throw ChromeProfileAccessError.unreadable
        }
    }

    @discardableResult func acceptSelection(_ root: URL) throws -> [ChromeProfile] {
        guard Self.matchesExpectedRoot(root, expected: expectedRoot) else { throw ChromeProfileAccessError.unexpectedFolder }
        let scoped = root.startAccessingSecurityScopedResource()
        let profiles: [ChromeProfile]
        do { profiles = try ChromeProfileCatalog.load(root: root) }
        catch {
            if scoped { root.stopAccessingSecurityScopedResource() }
            throw ChromeProfileAccessError.unreadable
        }
        releaseSelection()
        selectedRoot = root
        securityScopeActive = scoped
        approvalStore.set(true, forKey: approvalKey)
        return profiles
    }

    func requestSelection(completion: @escaping (Result<[ChromeProfile], ChromeProfileAccessError>) -> Void) {
        guard !requestingConsent else { completion(.failure(.unreadable)); return }
        let owner = ([NSApp.keyWindow, NSApp.mainWindow].compactMap { $0 } + NSApp.windows)
            .first { $0.isVisible && !($0 is NSPanel) && $0.level == .normal }
        let prompt = NSAlert()
        prompt.messageText = "Allow Chrome profile checks?"
        prompt.informativeText = "Read profile names and AuthN8 extension settings from Chrome on this Mac. This choice is remembered for future launches."
        prompt.addButton(withTitle: "Allow Profile Checks")
        prompt.addButton(withTitle: "Cancel")
        requestingConsent = true
        let finished: (NSApplication.ModalResponse) -> Void = { [weak self] response in
            guard let self = self else { return }
            defer { self.requestingConsent = false }
            guard response == .alertFirstButtonReturn else { completion(.failure(.cancelled)); return }
            do { completion(.success(try self.acceptSelection(self.expectedRoot))) }
            catch let error as ChromeProfileAccessError { completion(.failure(error)) }
            catch { completion(.failure(.unreadable)) }
        }
        if let window = owner { prompt.beginSheetModal(for: window, completionHandler: finished) }
        else { finished(prompt.runModal()) }
    }
}
