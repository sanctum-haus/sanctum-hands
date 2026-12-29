import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct CleanupCodeId: CodeIdentityProvider {
    let ids: [Int32: AppIdentity]
    let pids: [String: (Int32, String)]
    func inspect(pid: Int32) -> AppIdentity? { ids[pid] }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? { pids[bundleId] }
}

private struct CleanupBio: BiometricAuthorizer {
    func authorize(reason: String) -> Bool { true }
}

private final class CleanupCountingAx: AxBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var cleanedPids: [Int32] = []

    func recordedCleanups() -> [Int32] {
        lock.lock()
        defer { lock.unlock() }
        return cleanedPids
    }

    func isAccessibilityTrusted() -> Bool { true }
    func cleanupTarget(pid: Int32) {
        lock.lock()
        cleanedPids.append(pid)
        lock.unlock()
    }
    func snapshotTree(pid: Int32, maxNodes: Int, webScope: AxWebScope?, chatScope: AxChatScope?) -> AxTreeResult {
        AxTreeResult(nodes: [])
    }
    func performAction(
        pid: Int32, ref: String, action: AxActionKind, value: String?,
        webScope: AxWebScope?, chatScope: AxChatScope?,
        verifyTarget: (AxActionCheck) -> Decision
    ) -> Result<AxActionSuccess, AxActionFailure> {
        .success(AxActionSuccess(detail: "ok", helperPid: pid))
    }
}

final class RefCleanupAndTouchIDTimeoutTests: XCTestCase {
    func testHandleArmClearsOldRefsEvenForSamePid() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-i1-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let safFlag = tmp.appendingPathComponent("no-saf").path
        let token = String(repeating: "k", count: 64)
        let uid = getuid()
        let safariId = AppIdentity(bundleId: "com.apple.Safari", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "1.1")
        let ax = CleanupCountingAx()
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: CleanupCodeId(ids: [715: safariId], pids: ["com.apple.Safari": (715, "Safari")]),
            biometric: CleanupBio(), ax: ax, monoNow: { 1_000 },
            safariDisableFlagPath: safFlag
        )

        let arm1 = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Safari", "host": "developer.apple.com", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: arm1).status, 200)
        XCTAssertEqual(ax.recordedCleanups(), [])

        // Re-arm same Safari PID for another host -> MUST still clear stored references of the old target.
        let arm2 = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Safari", "host": "example.com", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: arm2).status, 200)
        XCTAssertEqual(ax.recordedCleanups(), [715])
    }

    func testTouchIDTimeoutInvalidatesAndReturnsFalse() {
        var invalidated = false
        let lateFired = expectation(description: "late callback ran")
        let ok = TouchIDAuthorizer.evaluateWithTimeout(
            timeoutSeconds: 0.05,
            invalidate: { invalidated = true },
            start: { finish in
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.15) {
                    finish(true)
                    lateFired.fulfill()
                }
            }
        )
        XCTAssertFalse(ok)
        XCTAssertTrue(invalidated)
        wait(for: [lateFired], timeout: 2.0)

        // Normal fast approval returns true without invalidation.
        var fastInvalidated = false
        let fastOk = TouchIDAuthorizer.evaluateWithTimeout(
            timeoutSeconds: 1.0,
            invalidate: { fastInvalidated = true },
            start: { finish in
                DispatchQueue.global().async {
                    finish(true)
                }
            }
        )
        XCTAssertTrue(fastOk)
        XCTAssertFalse(fastInvalidated)
    }
}
