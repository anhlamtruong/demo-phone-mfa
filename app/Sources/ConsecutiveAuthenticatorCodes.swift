import Foundation

/// AWS enrollment consumes two adjacent periods from the same imported record.
/// Values stay in memory; neither description exposes an OTP.
struct ConsecutiveAuthenticatorCodes: Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let first: String
    let second: String
    let expiresAt: Date
    var description: String { "ConsecutiveAuthenticatorCodes(redacted)" }
    var debugDescription: String { description }
}

struct AuthenticatorCodeSequence: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String { "AuthenticatorCodeSequence(redacted)" }
    var debugDescription: String { description }
    enum Failure: Error { case invalidObservation, recordChanged }
    private struct Sample { let value: String; let period: Int64; let observedAt: Date }
    private let expectedName: String
    private var recordID: UUID?
    private var candidate: Sample?
    private var first: Sample?
    init(expectedName: String) { self.expectedName = expectedName }
    var awaitingNextPeriod: Bool { first != nil }

    mutating func observe(_ code: AuthN8RecordCode, now: Date) throws -> ConsecutiveAuthenticatorCodes? {
        guard code.name == expectedName, code.value.range(of: #"^[0-9]{6}$"#, options: .regularExpression) != nil,
              code.observedAt.timeIntervalSince1970.isFinite,
              now.timeIntervalSince1970.isFinite,
              (0...253402300799).contains(code.observedAt.timeIntervalSince1970),
              (-5...20).contains(now.timeIntervalSince(code.observedAt)) else { throw Failure.invalidObservation }
        if let recordID = recordID, recordID != code.recordID { throw Failure.recordChanged }
        recordID = code.recordID
        let period = Int64(floor(code.observedAt.timeIntervalSince1970 / 30))
        let current = Int64(floor(now.timeIntervalSince1970 / 30))
        // Discard the ambiguous boundary and stale cached responses.
        guard period == current, now.timeIntervalSince1970 - Double(period * 30) >= 2 else { return nil }
        let sample = Sample(value: code.value, period: period, observedAt: code.observedAt)
        guard let previous = candidate, previous.period == period, previous.value == code.value,
              code.observedAt.timeIntervalSince(previous.observedAt) >= 0.25 else {
            candidate = sample; return nil
        }
        candidate = sample
        if let first = first, period == first.period + 1, first.value != sample.value {
            let expiry = Date(timeIntervalSince1970: Double((period + 1) * 30) - 2)
            guard expiry.timeIntervalSince(now) >= 5 else { self.first = sample; return nil }
            return ConsecutiveAuthenticatorCodes(first: first.value, second: sample.value, expiresAt: expiry)
        }
        if first == nil || period > first!.period { first = sample }
        return nil
    }
}

final class ConsecutiveAuthenticatorCodeRequest: PhoneOperationRequest {
    private let lock = NSLock()
    private let worker = DispatchQueue(label: "com.demo.mfa.consecutive-codes")
    private var cancelled = false
    private var finished = false
    private var network: ProvisioningRequest?
    private var active: Bool { lock.lock(); defer { lock.unlock() }; return !cancelled && !finished }

    func cancel() {
        lock.lock(); cancelled = true; let request = network; network = nil; lock.unlock()
        request?.cancel()
    }
    func start(name: String, enrollment: StoredEnrollment, api: AuthN8RecordCodeReading,
               waitingForSecond: @escaping () -> Void,
               completion: @escaping (Result<ConsecutiveAuthenticatorCodes, PhoneBridgeFailure>) -> Void) {
        worker.async { [self] in
            func finish(_ result: Result<ConsecutiveAuthenticatorCodes, PhoneBridgeFailure>) {
                lock.lock(); let deliver = !cancelled && !finished; finished = true; lock.unlock()
                if deliver { DispatchQueue.main.async { [self] in
                    lock.lock(); let allowed = !cancelled; lock.unlock()
                    if allowed { completion(result) }
                } }
            }
            var sequence = AuthenticatorCodeSequence(expectedName: name)
            var announcedSecond = false
            let deadline = Date().addingTimeInterval(95)
            while active && Date() < deadline {
                guard (try? enrollment.validate(now: Date())) != nil else { finish(.failure(.invalidResponse)); return }
                let signal = DispatchSemaphore(value: 0)
                var answer: Result<AuthN8RecordCode, ProvisioningClientError>?
                let request = api.recordCode(name: name, enrollment: enrollment) { answer = $0; signal.signal() }
                lock.lock(); network = request; lock.unlock()
                let wait = Date().addingTimeInterval(12)
                var received = false
                while active && Date() < wait {
                    if signal.wait(timeout: .now() + 0.1) == .success { received = true; break }
                }
                lock.lock(); network = nil; lock.unlock()
                guard active else { request?.cancel(); return }
                guard received, case .success(let value) = answer else {
                    request?.cancel(); finish(.failure(.operationFailed)); return
                }
                do {
                    if let pair = try sequence.observe(value, now: Date()) { finish(.success(pair)); return }
                } catch { finish(.failure(.invalidResponse)); return }
                if sequence.awaitingNextPeriod && !announcedSecond {
                    announcedSecond = true
                    DispatchQueue.main.async { [self] in if active { waitingForSecond() } }
                }
                Thread.sleep(forTimeInterval: 0.5)
            }
            if active { finish(.failure(.timedOut)) }
        }
    }
}
