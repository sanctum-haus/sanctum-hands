import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct PidTestCodeId: CodeIdentityProvider {
    let ids: [Int32: AppIdentity]
    func inspect(pid: Int32) -> AppIdentity? { ids[pid] }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? { nil }
}

private struct PidTestBio: BiometricAuthorizer {
    func authorize(reason: String) -> Bool { true }
}

private struct PidTestAx: AxBackend {
    func isAccessibilityTrusted() -> Bool { true }
    func cleanupTarget(pid: Int32) {}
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

final class ArmPidValidationTests: XCTestCase {
    func testHandleArmRejectsInvalidPidWithoutTrappingAndAcceptsValidPid() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-g-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "g", count: 64)
        let uid = getuid()
        let notesId = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "1.1")
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: PidTestCodeId(ids: [4242: notesId]), biometric: PidTestBio(), ax: PidTestAx(), monoNow: { 1_000 }
        )

        let invalidPayloads: [String] = [
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":0}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":-1}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":2147483648}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":99999999999999}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":1.5}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":\"4242\"}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":true}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":false}",
            "{\"bundle_id\":\"com.apple.Notes\",\"pid\":null}",
        ]

        for raw in invalidPayloads {
            let resp = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data(raw.utf8))
            XCTAssertEqual(resp.status, 400, "expected 400 for \(raw)")
            XCTAssertEqual(resp.body["error"] as? String, "invalid_pid", "expected invalid_pid for \(raw)")
        }

        // Valid whole number within 1...Int32.max succeeds.
        let good = "{\"bundle_id\":\"com.apple.Notes\",\"pid\":4242}"
        let rGood = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data(good.utf8))
        XCTAssertEqual(rGood.status, 200)
        XCTAssertEqual(rGood.body["target_pid"] as? Int32, 4242)
    }
}
