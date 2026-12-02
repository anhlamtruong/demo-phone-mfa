import Foundation
import AppKit

@main struct DesktopControlTests {
    static func main() throws {
        if ProcessInfo.processInfo.arguments.contains("--server-fixture") {
            let app=NSApplication.shared
            app.setActivationPolicy(.prohibited)
            let model=DemoViewModel()
            precondition(DesktopControlHost.shared.attach(model))
            app.run()
            return
        }
        let request=try DesktopControlRequest.parse(Data(#"{"id":"fixture-1","action":"credentials","username":"fixture@example.invalid","password":"fixture-private"}"#.utf8))
        precondition(request.action=="credentials" && !request.description.contains("fixture-private"))
        for text in [#"{"id":"a","action":"shell","value":"rm -rf /"}"#,
                     #"{"id":"a","action":"snapshot","seed":"fixture-private"}"#,
                     #"{"id":"bad\nidentifier","action":"snapshot"}"#] {
            do { _=try DesktopControlRequest.parse(Data(text.utf8));preconditionFailure("Invalid control request accepted") } catch { }
        }
        let vm=DemoViewModel()
        vm.setSourceLogin(.github,username:"fixture@example.invalid",password:"fixture-private")
        let output=try JSONSerialization.data(withJSONObject:vm.desktopSnapshot)
        precondition(!String(decoding:output,as:UTF8.self).contains("fixture-private"))
        print("PASS: desktop control accepts only bounded, whitelisted requests and redacts descriptions")
    }
}
