import Foundation
import AppKit

enum ChromeProfileAccessError: Error {
    case selectionRequired, cancelled, unexpectedFolder, unreadable
}

protocol ChromeProfileReading {
    func load() throws -> [ChromeProfile]
    func requestSelection(completion: @escaping (Result<[ChromeProfile], ChromeProfileAccessError>) -> Void)
}

// User intent is obtained through the standard macOS folder picker. This
// unsandboxed pilot retains access for its current process only; no persistent
// grant, bookmark, full-disk permission or alternate Chrome data root is assumed.
final class ChromeProfileAccess: ChromeProfileReading {
    private let expectedRoot: URL
    private var selectedRoot: URL?
    private var securityScopeActive = false
    private var panel: NSOpenPanel?

    init(expectedRoot: URL = ChromeProfileCatalog.defaultRoot) { self.expectedRoot = expectedRoot }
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
        return profiles
    }

    func requestSelection(completion: @escaping (Result<[ChromeProfile], ChromeProfileAccessError>) -> Void) {
        guard panel == nil else { completion(.failure(.unreadable)); return }
        let owner = ([NSApp.keyWindow, NSApp.mainWindow].compactMap { $0 } + NSApp.windows)
            .first { $0.isVisible && !($0 is NSPanel) && $0.level == .normal }
        let picker = NSOpenPanel()
        picker.title = "Allow Chrome Profile Settings"
        picker.message = "Choose the Chrome folder to check tester profiles and AuthN8 extension permissions."
        picker.prompt = "Allow Chrome Folder"
        picker.canChooseFiles = false
        picker.canChooseDirectories = true
        picker.canCreateDirectories = false
        picker.allowsMultipleSelection = false
        picker.resolvesAliases = true
        // Show Chrome as a selectable folder. Starting inside it leaves the
        // confirmation button disabled until a child is selected.
        picker.directoryURL = expectedRoot.deletingLastPathComponent()
        panel = picker
        let finished: (NSApplication.ModalResponse) -> Void = { [weak self] response in
            guard let self = self else { return }
            defer { self.panel = nil }
            guard response == .OK, let root = picker.url else { completion(.failure(.cancelled)); return }
            do { completion(.success(try self.acceptSelection(root))) }
            catch let error as ChromeProfileAccessError { completion(.failure(error)) }
            catch { completion(.failure(.unreadable)) }
        }
        if let window = owner { picker.beginSheetModal(for: window, completionHandler: finished) }
        else { picker.begin(completionHandler: finished) }
    }
}
