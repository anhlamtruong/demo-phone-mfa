import AppKit
import ApplicationServices
import CoreGraphics

enum BrowserFocus {
    static func matches(processID: pid_t, accessibilityFrontmost: Bool, topWindowProcessID: pid_t?) -> Bool {
        accessibilityFrontmost && topWindowProcessID == processID
    }

    static func isFrontmost(processID: pid_t, application: AXUIElement) -> Bool {
        var raw: CFTypeRef?
        guard AXUIElementCopyAttributeValue(application, kAXFrontmostAttribute as CFString, &raw) == .success,
              let frontmost = raw as? Bool,
              let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] else { return false }
        let top = windows.first { window in
            guard (window[kCGWindowLayer as String] as? NSNumber)?.intValue == 0,
                  ((window[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1) > 0,
                  let bounds = window[kCGWindowBounds as String] as? [String: Any],
                  ((bounds["Width"] as? NSNumber)?.doubleValue ?? 0) > 50,
                  ((bounds["Height"] as? NSNumber)?.doubleValue ?? 0) > 50 else { return false }
            return true
        }
        let owner = (top?[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value
        return matches(processID: processID, accessibilityFrontmost: frontmost, topWindowProcessID: owner)
    }
}
