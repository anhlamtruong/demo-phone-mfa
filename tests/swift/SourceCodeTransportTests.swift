import Foundation

private func until(_ condition: () -> Bool) {
    let deadline = Date().addingTimeInterval(5)
    while !condition() && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
    precondition(condition())
}

@main
struct SourceCodeTransportTests {
    static func main() throws {
        let python = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("MFADemo/venv/bin/python").path
        for mode in ["valid", "wrong_request", "wrong_service", "expired", "far_future", "duplicate"] {
            let root = FileManager.default.temporaryDirectory.appendingPathComponent("source-code-" + UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: root) }
            let bin = root.appendingPathComponent("venv/bin")
            try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
            try FileManager.default.createSymbolicLink(atPath: bin.appendingPathComponent("python").path, withDestinationPath: python)
            let source = #"""
import hashlib, json, sys, time
from pathlib import Path
root=Path(__file__).parent
request=json.load(sys.stdin)
assert sys.argv[1:]==['--read-source-code']
assert request['service']=='github' and request['account']=='fixture@example.invalid'
mode=(root/'mode').read_text()
reply={'type':'source_code','request_id':request['request_id'],'service':request['service'],
       'account_digest':hashlib.sha256(request['account'].encode()).hexdigest(),'code':'123456','expires_at':time.time()+10}
if mode=='wrong_request':reply['request_id']='00000000-0000-4000-8000-000000000002'
if mode=='wrong_service':reply['service']='google'
if mode=='expired':reply['expires_at']=time.time()-1
if mode=='far_future':reply['expires_at']=time.time()+1000
line='ONBOARDING_EVENT:'+json.dumps(reply)
print(line)
if mode=='duplicate':print(line)
"""#
            try source.write(to: root.appendingPathComponent("onboarding.py"), atomically: true, encoding: .utf8)
            try mode.write(to: root.appendingPathComponent("mode"), atomically: true, encoding: .utf8)
            let client = NativePhoneOnboardingClient(base: root)
            var finished = false, succeeded = false
            client.sourceCode(service: .github, account: "fixture@example.invalid") { result in
                if case .success(let code) = result {
                    succeeded = code.value == "123456" && !String(describing: code).contains("123456")
                }
                finished = true
            }
            until { finished }
            precondition(succeeded == (mode == "valid"), "Source-code binding validation failed")
        }
        print("PASS: source-code stdin transport, request/service/expiry binding and redacted values")
    }
}
