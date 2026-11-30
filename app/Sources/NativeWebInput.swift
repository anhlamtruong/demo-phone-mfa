import ApplicationServices
import CoreGraphics
import Foundation

enum NativeWebInput {
    private static func value(_ node: AXUIElement, _ attribute: String) -> CFTypeRef? {
        var result: CFTypeRef?
        return AXUIElementCopyAttributeValue(node, attribute as CFString, &result) == .success ? result : nil
    }
    private static func frame(_ node: AXUIElement) -> CGRect? {
        guard let position = value(node, kAXPositionAttribute), CFGetTypeID(position) == AXValueGetTypeID(),
              let dimensions = value(node, kAXSizeAttribute), CFGetTypeID(dimensions) == AXValueGetTypeID() else { return nil }
        var point = CGPoint.zero, size = CGSize.zero
        guard AXValueGetValue(position as! AXValue, .cgPoint, &point), AXValueGetValue(dimensions as! AXValue, .cgSize, &size),
              size.width > 0, size.height > 0 else { return nil }
        return CGRect(origin: point, size: size)
    }
    static func clickMenuItem(_ node: AXUIElement, allowed: () -> Bool) -> Bool {
        guard allowed(), value(node, kAXRoleAttribute) as? String == "AXMenuItem",
              value(node, kAXEnabledAttribute) as? Bool == true, let rect = frame(node) else { return false }
        let point = CGPoint(x: rect.midX, y: rect.midY)
        guard allowed(), let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: point, mouseButton: .left),
              let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: point, mouseButton: .left) else { return false }
        down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap); return true
    }
    static func click(_ node: AXUIElement, window: AXUIElement, allowed: () -> Bool) -> Bool {
        guard allowed() else { return false }
        var actions: CFArray?
        if AXUIElementCopyActionNames(node, &actions) == .success,
           (actions as? [String])?.contains("AXScrollToVisible") == true {
            _ = AXUIElementPerformAction(node, "AXScrollToVisible" as CFString)
        }
        let addressBar = [kAXTitleAttribute, kAXDescriptionAttribute].contains { (value(node, $0) as? String)?.lowercased() == "address and search bar" }
        var previousY: CGFloat?, unchanged = 0
        for _ in 0..<10 {
            guard allowed(), let outer = frame(window), let target = frame(node) else { return false }
            let visible = addressBar ? outer.insetBy(dx: 4, dy: 4) : CGRect(x: outer.minX + 8, y: outer.minY + 110, width: outer.width - 16, height: outer.height - 125)
            let point = CGPoint(x: target.midX, y: target.midY)
            if visible.contains(point) {
                guard allowed(), let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: point, mouseButton: .left),
                      let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: point, mouseButton: .left) else { return false }
                down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap); return true
            }
            guard !addressBar, point.x >= visible.minX, point.x <= visible.maxX else { return false }
            unchanged = previousY == point.y ? unchanged + 1 : 0; previousY = point.y
            guard unchanged < 2, allowed(),
                  let move = CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: CGPoint(x: visible.midX, y: visible.midY), mouseButton: .left),
                  let scroll = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 1, wheel1: point.y > visible.maxY ? -450 : 450, wheel2: 0, wheel3: 0) else { return false }
            move.post(tap: .cghidEventTap); scroll.post(tap: .cghidEventTap)
            Thread.sleep(forTimeInterval: 0.18)
        }
        return false
    }
}
