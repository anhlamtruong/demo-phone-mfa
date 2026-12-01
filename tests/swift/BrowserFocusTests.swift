import Foundation

@main struct BrowserFocusTests {
    static func main() {
        precondition(BrowserFocus.matches(processID: 42, accessibilityFrontmost: true, topWindowProcessID: 42))
        precondition(!BrowserFocus.matches(processID: 42, accessibilityFrontmost: false, topWindowProcessID: 42))
        precondition(!BrowserFocus.matches(processID: 42, accessibilityFrontmost: true, topWindowProcessID: 99))
        precondition(!BrowserFocus.matches(processID: 42, accessibilityFrontmost: true, topWindowProcessID: nil))
        print("PASS: native browser focus requires accessibility and window-order agreement")
    }
}
