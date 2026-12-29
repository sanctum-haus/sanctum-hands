import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct ConcurrencyCodeId: CodeIdentityProvider {
    let identities: [Int32: AppIdentity]
    let pids: [String: (Int32, String)]
    func inspect(pid: Int32) -> AppIdentity? { identities[pid] }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? { pids[bundleId] }
}

private final class BlockingBiometric: BiometricAuthorizer, @unchecked Sendable {
    let entered = DispatchSemaphore(value: 0)
    let release = DispatchSemaphore(value: 0)
    let result: Bool
    init(result: Bool = true) { self.result = result }
    func authorize(reason: String) -> Bool {
        entered.signal()
        release.wait()
        return result
    }
}

private final class BlockingAx: AxBackend, @unchecked Sendable {
    let lock = NSLock()
    var onSnapshotEnter: (@Sendable () -> Void)?
    var onActEnter: (@Sendable () -> Void)?
    var onAfterVerifyAllow: (@Sendable () -> Void)?
    var actionExecutedCount = 0
    var activeOpCount = 0
    var maxObservedConcurrentOps = 0
    var snapshotNodes: [AxNodeSnapshot]
    var snapshotDeny: DenyReason?
    let elementPid: Int32

    init(elementPid: Int32, nodes: [AxNodeSnapshot] = []) {
        self.elementPid = elementPid
        self.snapshotNodes = nodes
    }

    func isAccessibilityTrusted() -> Bool { true }
    func cleanupTarget(pid: Int32) {}

    private func enterOp() {
        lock.lock()
        activeOpCount += 1
        if activeOpCount > maxObservedConcurrentOps {
            maxObservedConcurrentOps = activeOpCount
        }
        lock.unlock()
    }

    private func leaveOp() {
        lock.lock()
        activeOpCount -= 1
        lock.unlock()
    }

    func snapshotTree(pid: Int32, maxNodes: Int, webScope: AxWebScope?, chatScope: AxChatScope?) -> AxTreeResult {
        enterOp()
        defer { leaveOp() }
        onSnapshotEnter?()
        return AxTreeResult(nodes: snapshotNodes, denyReason: snapshotDeny)
    }

    func performAction(
        pid: Int32,
        ref: String,
        action: AxActionKind,
        value: String?,
        webScope: AxWebScope?,
        chatScope: AxChatScope?,
        verifyTarget: (AxActionCheck) -> Decision
    ) -> Result<AxActionSuccess, AxActionFailure> {
        enterOp()
        defer { leaveOp() }
        onActEnter?()
        let check = AxActionCheck(elementPid: elementPid, role: "AXButton", subrole: nil)
        if case .deny(let r) = verifyTarget(check) {
            return .failure(AxActionFailure(reason: r, helperPid: elementPid))
        }
        onAfterVerifyAllow?()
        lock.lock()
        actionExecutedCount += 1
        lock.unlock()
        return .success(AxActionSuccess(detail: "ok \(ref)", helperPid: elementPid))
    }
}

final class LeaseConcurrencyTests: XCTestCase {
    private let notesId = AppIdentity(
        bundleId: "com.apple.Notes",
        teamId: "",
        isApplePlatform: true,
        cdhash: "11223344556677889900aabbccddeeff00112233",
        instance: "1700000000.123456"
    )

    func testDisarmDoesNotWaitForTreeAndTreeReturnsNoNodesAfterDisarm() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-b1-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "a", count: 64)
        let uid = getuid()

        let codeId = ConcurrencyCodeId(identities: [5001: notesId], pids: ["com.apple.Notes": (5001, "Notes")])
        let ax = BlockingAx(
            elementPid: 5001,
            nodes: [AxNodeSnapshot(ref: "@ax1", role: "AXButton", subrole: nil, title: "Save", identifier: "", enabled: true, pid: 5001, secureRedacted: false)]
        )
        struct ImmediateBio: BiometricAuthorizer { func authorize(reason: String) -> Bool { true } }
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: ImmediateBio(), ax: ax, monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq).status, 200)

        let inTree = DispatchSemaphore(value: 0)
        let releaseTree = DispatchSemaphore(value: 0)
        ax.onSnapshotEnter = {
            inTree.signal()
            releaseTree.wait()
        }

        let treeDone = expectation(description: "tree finished")
        final class RespBox: @unchecked Sendable { var resp: HandsResponse? }
        let treeBox = RespBox()
        let actBox = RespBox()
        let actDone = expectation(description: "act finished")

        DispatchQueue.global().async {
            treeBox.resp = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data("{}".utf8))
            treeDone.fulfill()
        }
        inTree.wait()

        // Launch concurrent /hands/act which must serialize behind /hands/tree.
        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "click"])
        DispatchQueue.global().async {
            actBox.resp = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: actReq)
            actDone.fulfill()
        }
        usleep(30_000)

        // /hands/disarm MUST NOT wait for /hands/tree's operation lock.
        let start = Date()
        let rDisarm = svc.handle(method: "POST", path: "/hands/disarm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data())
        let disarmMs = Date().timeIntervalSince(start) * 1000.0
        XCTAssertEqual(rDisarm.status, 200)
        XCTAssertLessThan(disarmMs, 200.0)

        releaseTree.signal()
        wait(for: [treeDone, actDone], timeout: 5.0)

        // Tree and act never overlapped.
        XCTAssertEqual(ax.maxObservedConcurrentOps, 1)

        // Tree must fail with lease_revoked and return NO nodes.
        let tResp = try XCTUnwrap(treeBox.resp)
        XCTAssertEqual(tResp.status, 403)
        XCTAssertEqual(tResp.body["error"] as? String, DenyReason.leaseRevoked.rawValue)
        XCTAssertNil(tResp.body["nodes"])

        // Queued act must also fail with lease_revoked and not act.
        let aResp = try XCTUnwrap(actBox.resp)
        XCTAssertEqual(aResp.status, 403)
        XCTAssertEqual(aResp.body["error"] as? String, DenyReason.leaseRevoked.rawValue)
        XCTAssertEqual(ax.actionExecutedCount, 0)
    }

    func testActReservesActionCountBeforeActionAndBlocksDisarmRace() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-b2-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "b", count: 64)
        let uid = getuid()

        let codeId = ConcurrencyCodeId(identities: [5001: notesId], pids: ["com.apple.Notes": (5001, "Notes")])
        let ax = BlockingAx(elementPid: 5001)
        struct ImmediateBio: BiometricAuthorizer { func authorize(reason: String) -> Bool { true } }
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: ImmediateBio(), ax: ax, monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq).status, 200)

        // Verify actionCount is reserved BEFORE the Accessibility action executes.
        final class CountBox: @unchecked Sendable { var observedCountDuringAction: Int? }
        let countBox = CountBox()
        ax.onAfterVerifyAllow = {
            let health = svc.handle(method: "GET", path: "/health", peerUid: uid, peerPid: 10, bearerToken: nil, bodyData: Data())
            let active = health.body["active_lease"] as? [String: Any]
            countBox.observedCountDuringAction = active?["action_count"] as? Int
        }
        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "click"])
        let rAct = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rAct.status, 200)
        XCTAssertEqual(countBox.observedCountDuringAction, 1)

        // Verify disarm mid-performAction prevents action execution.
        ax.onAfterVerifyAllow = nil
        ax.onActEnter = {
            _ = svc.handle(method: "POST", path: "/hands/disarm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data())
        }
        let rDisarmed = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rDisarmed.status, 403)
        XCTAssertEqual(rDisarmed.body["error"] as? String, DenyReason.leaseRevoked.rawValue)
        XCTAssertEqual(ax.actionExecutedCount, 1)
    }

    func testRevokeLeaseByOldOperationDoesNotRevokeNewerLease() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-b3-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "c", count: 64)
        let uid = getuid()

        let codeId = ConcurrencyCodeId(identities: [5001: notesId], pids: ["com.apple.Notes": (5001, "Notes")])
        let ax = BlockingAx(elementPid: 5001)
        struct ImmediateBio: BiometricAuthorizer { func authorize(reason: String) -> Bool { true } }
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: ImmediateBio(), ax: ax, monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        let rArm1 = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rArm1.status, 200)
        let lease1 = try XCTUnwrap(rArm1.body["lease_id"] as? String)

        // While lease1's tree is in flight and will fail with a revoking denyReason, arm lease2.
        let inTree = DispatchSemaphore(value: 0)
        let releaseTree = DispatchSemaphore(value: 0)
        ax.snapshotDeny = .webOriginMismatch
        ax.onSnapshotEnter = {
            inTree.signal()
            releaseTree.wait()
        }

        let treeDone = expectation(description: "old tree done")
        DispatchQueue.global().async {
            _ = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data("{}".utf8))
            treeDone.fulfill()
        }
        inTree.wait()

        let rArm2 = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rArm2.status, 200)
        let lease2 = try XCTUnwrap(rArm2.body["lease_id"] as? String)
        XCTAssertNotEqual(lease1, lease2)

        releaseTree.signal()
        wait(for: [treeDone], timeout: 5.0)

        // lease2 must STILL be armed (lease1's revokeLease must NOT touch lease2).
        let health = svc.handle(method: "GET", path: "/health", peerUid: uid, peerPid: 10, bearerToken: nil, bodyData: Data())
        XCTAssertEqual(health.body["lease_state"] as? String, "armed")
        let active = health.body["active_lease"] as? [String: Any]
        XCTAssertEqual(active?["lease_id"] as? String, lease2)
    }

    func testSecondConcurrentArmReturns409ArmInProgress() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-b4-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "d", count: 64)
        let uid = getuid()

        let codeId = ConcurrencyCodeId(identities: [5001: notesId], pids: ["com.apple.Notes": (5001, "Notes")])
        let bio = BlockingBiometric(result: true)
        let ax = BlockingAx(elementPid: 5001)
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: bio, ax: ax, monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        let firstDone = expectation(description: "first arm done")
        final class RespBox: @unchecked Sendable { var resp: HandsResponse? }
        let firstBox = RespBox()

        DispatchQueue.global().async {
            firstBox.resp = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq)
            firstDone.fulfill()
        }

        bio.entered.wait()
        let secondResp = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(secondResp.status, 409)
        XCTAssertEqual(secondResp.body["error"] as? String, "arm_in_progress")

        bio.release.signal()
        wait(for: [firstDone], timeout: 5.0)
        XCTAssertEqual(firstBox.resp?.status, 200)
    }
}
