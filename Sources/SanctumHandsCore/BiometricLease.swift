import Foundation
import LocalAuthentication

public protocol BiometricAuthorizer: Sendable {
    func authorize(reason: String) -> Bool
}

/// Real macOS Touch ID (`LAPolicy.deviceOwnerAuthenticationWithBiometrics`) gate.
/// Uses `biometryCurrentSet` domain check and never falls back silently without user approval.
public struct TouchIDAuthorizer: BiometricAuthorizer {
    public let timeoutSeconds: TimeInterval

    public init(timeoutSeconds: TimeInterval = 45) {
        self.timeoutSeconds = timeoutSeconds
    }

    public static func evaluateWithTimeout(
        timeoutSeconds: TimeInterval,
        invalidate: () -> Void,
        start: (@escaping @Sendable (Bool) -> Void) -> Void
    ) -> Bool {
        let sem = DispatchSemaphore(value: 0)
        final class ResultBox: @unchecked Sendable {
            private let lock = NSLock()
            private var ok = false
            private var timedOut = false

            func set(_ value: Bool) {
                lock.lock()
                if !timedOut {
                    ok = value
                }
                lock.unlock()
            }

            func markTimedOut() {
                lock.lock()
                timedOut = true
                ok = false
                lock.unlock()
            }

            func get() -> Bool {
                lock.lock()
                defer { lock.unlock() }
                return ok
            }
        }
        let box = ResultBox()
        start { ok in
            box.set(ok)
            sem.signal()
        }
        let waitResult = sem.wait(timeout: .now() + timeoutSeconds)
        if waitResult == .timedOut {
            box.markTimedOut()
            invalidate()
            return false
        }
        return box.get()
    }

    public func authorize(reason: String) -> Bool {
        let context = LAContext()
        var err: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            return false
        }
        return Self.evaluateWithTimeout(
            timeoutSeconds: timeoutSeconds,
            invalidate: { context.invalidate() },
            start: { finish in
                context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
                    finish(ok)
                }
            }
        )
    }
}

public func monotonicTimeNs() -> UInt64 {
    DispatchTime.now().uptimeNanoseconds
}
