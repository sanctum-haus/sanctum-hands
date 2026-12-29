import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private final class MutableCodeId: CodeIdentityProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var identities: [Int32: AppIdentity]
    private var pids: [String: (Int32, String)]

    init(identities: [Int32: AppIdentity], pids: [String: (Int32, String)]) {
        self.identities = identities
        self.pids = pids
    }

    func setIdentity(_ id: AppIdentity?, for pid: Int32) {
        lock.lock()
        identities[pid] = id
        lock.unlock()
    }

    func inspect(pid: Int32) -> AppIdentity? {
        lock.lock()
        defer { lock.unlock() }
        return identities[pid]
    }

    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? {
        lock.lock()
        defer { lock.unlock() }
        return pids[bundleId]
    }
}

private final class HookBiometric: BiometricAuthorizer, @unchecked Sendable {
    let hook: @Sendable () -> Bool
    init(hook: @escaping @Sendable () -> Bool) { self.hook = hook }
    func authorize(reason: String) -> Bool { hook() }
}

private final class HookAx: AxBackend, @unchecked Sendable {
    var onSnapshot: (@Sendable () -> Void)?
    let nodes: [AxNodeSnapshot]
    init(nodes: [AxNodeSnapshot] = []) { self.nodes = nodes }
    func isAccessibilityTrusted() -> Bool { true }
    func cleanupTarget(pid: Int32) {}
    func snapshotTree(pid: Int32, maxNodes: Int, webScope: AxWebScope?, chatScope: AxChatScope?) -> AxTreeResult {
        onSnapshot?()
        return AxTreeResult(nodes: nodes)
    }
    func performAction(
        pid: Int32, ref: String, action: AxActionKind, value: String?,
        webScope: AxWebScope?, chatScope: AxChatScope?,
        verifyTarget: (AxActionCheck) -> Decision
    ) -> Result<AxActionSuccess, AxActionFailure> {
        .success(AxActionSuccess(detail: "ok", helperPid: pid))
    }
}

final class ProcessIdentityTests: XCTestCase {
    func testProcessInstanceFormatForLiveProcessAndInvalidPids() throws {
        let inst = try XCTUnwrap(LiveCodeIdentityProvider.processInstance(pid: getpid()))
        let parts = inst.split(separator: ".")
        XCTAssertEqual(parts.count, 2, "expected seconds.microseconds, got \(inst)")
        XCTAssertNotNil(UInt64(parts[0]))
        XCTAssertNotNil(UInt64(parts[1]))

        XCTAssertNil(LiveCodeIdentityProvider.processInstance(pid: 0))
        XCTAssertNil(LiveCodeIdentityProvider.processInstance(pid: -1))
        XCTAssertNil(LiveCodeIdentityProvider.processInstance(pid: Int32.max))
    }

    func testSamePidDifferentInstanceRejectedByPolicyAndWebKitHelperWorks() {
        let id1 = AppIdentity(
            bundleId: "com.apple.Notes",
            teamId: "",
            isApplePlatform: true,
            cdhash: "aaaa",
            instance: "1700000000.100"
        )
        let id2 = AppIdentity(
            bundleId: "com.apple.Notes",
            teamId: "",
            isApplePlatform: true,
            cdhash: "aaaa",
            instance: "1700000099.200"
        )
        XCTAssertNotEqual(id1, id2)

        let lease = Lease(
            leaseId: "l1", callerUid: 501, callerTokenHash: "h",
            targetPid: 4000, targetId: id1,
            issuedMonoNs: 1, expiresMonoNs: 1000, ttlSeconds: 60
        )
        let ctx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "h",
            nowMonoNs: 10, lease: lease, livePid: 4000, liveId: id2,
            axElementPid: 4000, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(ctx), .deny(.targetIdentityDrift))

        let webHelper = AppIdentity(
            bundleId: "com.apple.WebKit.WebContent",
            teamId: "",
            isApplePlatform: true,
            cdhash: "bbbb",
            instance: "1700000100.555"
        )
        XCTAssertTrue(HandsPolicy.isVerifiedWebContent(webHelper))
    }

    func testHandleArmRefusesIdentityDriftDuringTouchID() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-c1-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "a", count: 64)
        let uid = getuid()

        let id1 = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "100.1")
        let id2 = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "200.2")
        let codeId = MutableCodeId(identities: [5001: id1], pids: ["com.apple.Notes": (5001, "Notes")])
        let bio = HookBiometric {
            codeId.setIdentity(id2, for: 5001)
            return true
        }
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: bio, ax: HookAx(), monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        let resp = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(resp.status, 403)
        XCTAssertEqual(resp.body["error"] as? String, DenyReason.targetIdentityDrift.rawValue)

        let health = svc.handle(method: "GET", path: "/health", peerUid: uid, peerPid: 10, bearerToken: nil, bodyData: Data())
        XCTAssertEqual(health.body["lease_state"] as? String, "locked")
    }

    func testHandleTreeRefusesIdentityDriftDuringSnapshotWithNoNodes() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-c2-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "b", count: 64)
        let uid = getuid()

        let id1 = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "100.1")
        let id2 = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "200.2")
        let codeId = MutableCodeId(identities: [5001: id1], pids: ["com.apple.Notes": (5001, "Notes")])
        let ax = HookAx(nodes: [
            AxNodeSnapshot(ref: "@ax1", role: "AXButton", subrole: nil, title: "Done", identifier: "", enabled: true, pid: 5001, secureRedacted: false),
        ])
        ax.onSnapshot = {
            codeId.setIdentity(id2, for: 5001)
        }
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: HookBiometric { true }, ax: ax, monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq).status, 200)

        let rTree = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rTree.status, 403)
        XCTAssertEqual(rTree.body["error"] as? String, DenyReason.targetIdentityDrift.rawValue)
        XCTAssertNil(rTree.body["nodes"])
    }
}
