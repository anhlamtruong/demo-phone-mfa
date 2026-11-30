import Foundation

@main struct AuthenticatorTransferTests {
    static func main() throws {
        let publicURI = "otpauth://totp/GitHub:fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&digits=6&period=30"
        let material = try AuthenticatorMaterial(uri: publicURI, service: .github)
        precondition(material.account == "fixture" && !material.description.contains("GEZDG"))
        for uri in [publicURI + "&secret=OTHER", publicURI + "#unexpected", publicURI.replacingOccurrences(of: "digits=6", with: "digits=8"), publicURI.replacingOccurrences(of: "issuer=GitHub", with: "issuer=Unrelated")] {
            precondition((try? AuthenticatorMaterial(uri: uri, service: .github)) == nil)
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = TransferReceiptStore(root: root), assignment = UUID(), operation = UUID(), identity = "fixture@example.invalid"
        var receipt = TransferReceipt(assignment: assignment, service: .github, identityDigest: TransferReceiptStore.digest(identity),
            operation: operation, name: TransferReceiptStore.name(service: .github, operation: operation), stage: "importPending")
        try store.save(receipt, identity: identity, new: true)
        do { try store.save(receipt, identity: identity, new: true); preconditionFailure("Duplicate import permit") } catch CheckpointFailure.conflict {}
        let data = try String(contentsOf: store.file(assignment: assignment, service: .github, identity: identity), encoding: .utf8)
        precondition(!data.contains(identity) && !data.contains("GEZDG") && !data.contains("otpauth"))
        receipt.stage = "imported"; try store.save(receipt, identity: identity)
        let restored = try store.load(assignment: assignment, service: .github, identity: identity)
        let unrelated = try store.load(assignment: UUID(), service: .github, identity: identity)
        precondition(restored?.stage == "imported")
        precondition(unrelated == nil)
        let now = Date()
        precondition(!TransferAcceptanceGate.canVerify(observedAt: nil, expiresAt: now.addingTimeInterval(15), acceptedAt: now))
        precondition(!TransferAcceptanceGate.canVerify(observedAt: now, expiresAt: now.addingTimeInterval(-1), acceptedAt: now))
        precondition(TransferAcceptanceGate.canVerify(observedAt: now, expiresAt: now.addingTimeInterval(15), acceptedAt: now.addingTimeInterval(2)))
        print("PASS: setup URI binding, redaction, durable single import permit and secret-free receipt")
    }
}
