import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct RedactionCodeId: CodeIdentityProvider {
    let ids: [Int32: AppIdentity]
    let pids: [String: (Int32, String)]
    func inspect(pid: Int32) -> AppIdentity? { ids[pid] }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? { pids[bundleId] }
}

private struct RedactionBio: BiometricAuthorizer {
    func authorize(reason: String) -> Bool { true }
}

private final class RedactionAx: AxBackend, @unchecked Sendable {
    var observedUrl: String?
    var observedChat: String?
    let helperPid: Int32
    init(helperPid: Int32, observedUrl: String? = nil, observedChat: String? = nil) {
        self.helperPid = helperPid
        self.observedUrl = observedUrl
        self.observedChat = observedChat
    }
    func isAccessibilityTrusted() -> Bool { true }
    func cleanupTarget(pid: Int32) {}
    func snapshotTree(pid: Int32, maxNodes: Int, webScope: AxWebScope?, chatScope: AxChatScope?) -> AxTreeResult {
        if let scope = webScope {
            let host = HandsPolicy.extractHttpsHost(from: observedUrl)
            if !HandsPolicy.matchesExactHttpsOrigin(urlString: observedUrl, allowedHost: scope.allowedHost) {
                return AxTreeResult(
                    nodes: [],
                    observedHost: host ?? HandsPolicy.redactedOrigin(observedUrl),
                    helperPid: helperPid,
                    denyReason: .webOriginMismatch
                )
            }
            return AxTreeResult(nodes: [], observedHost: host, helperPid: helperPid)
        }
        if let cScope = chatScope {
            if !HandsPolicy.matchesExactChat(observed: observedChat, allowedChat: cScope.allowedChat) {
                return AxTreeResult(nodes: [], observedChat: observedChat, denyReason: .chatTargetMismatch)
            }
            return AxTreeResult(nodes: [], observedChat: observedChat)
        }
        return AxTreeResult(nodes: [])
    }
    func performAction(
        pid: Int32, ref: String, action: AxActionKind, value: String?,
        webScope: AxWebScope?, chatScope: AxChatScope?,
        verifyTarget: (AxActionCheck) -> Decision
    ) -> Result<AxActionSuccess, AxActionFailure> {
        let chatOk = chatScope == nil || HandsPolicy.matchesExactChat(observed: observedChat, allowedChat: chatScope?.allowedChat)
        let check = AxActionCheck(
            elementPid: helperPid, role: "AXButton", subrole: nil,
            observedChatOk: chatOk, observedChat: observedChat
        )
        if case .deny(let r) = verifyTarget(check) {
            return .failure(AxActionFailure(reason: r, helperPid: helperPid, observedChat: observedChat))
        }
        return .success(AxActionSuccess(detail: "ok", helperPid: helperPid, observedChat: observedChat))
    }
}

final class RedactionAndRefValidationTests: XCTestCase {
    func testRedactedOriginStripsPathQueryFragmentPortAndCredentials() {
        XCTAssertEqual(
            HandsPolicy.redactedOrigin("https://alice:secret@example.com:8443/private/page?tok=123#frag"),
            "https://example.com"
        )
        XCTAssertEqual(
            HandsPolicy.redactedOrigin("http://127.0.0.1:8080/admin?key=val"),
            "http://127.0.0.1"
        )
        XCTAssertEqual(
            HandsPolicy.redactedOrigin("file:///tmp/private-report.html?x=1"),
            "file://"
        )
        XCTAssertEqual(HandsPolicy.redactedOrigin("javascript:alert(1)"), "unknown")
        XCTAssertEqual(HandsPolicy.redactedOrigin("about:blank"), "unknown")
        XCTAssertEqual(HandsPolicy.redactedOrigin(""), "unknown")
        XCTAssertEqual(HandsPolicy.redactedOrigin(nil), "unknown")
        XCTAssertEqual(HandsPolicy.redactedOrigin("not a valid url"), "unknown")
    }

    func testForbiddenResponsesOmitObservedHostAndChatWhileAuditLogKeepsThem() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-e1-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let safFlag = tmp.appendingPathComponent("no-saf").path
        let waFlag = tmp.appendingPathComponent("no-wa").path
        let token = String(repeating: "e", count: 64)
        let uid = getuid()

        let safariId = AppIdentity(bundleId: "com.apple.Safari", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "1.1")
        let webId = AppIdentity(bundleId: "com.apple.WebKit.WebContent", teamId: "", isApplePlatform: true, cdhash: "bbbb", instance: "1.2")
        let waId = AppIdentity(bundleId: "net.whatsapp.WhatsApp", teamId: "57T9237FN3", isApplePlatform: false, isAppleGenericSigned: true, cdhash: "cccc", instance: "1.3")

        let codeId = RedactionCodeId(
            ids: [715: safariId, 32282: webId, 42264: waId],
            pids: ["com.apple.Safari": (715, "Safari"), "net.whatsapp.WhatsApp": (42264, "WhatsApp")]
        )
        let ax = RedactionAx(
            helperPid: 32282,
            observedUrl: "https://bank.example.com/secret/path?session=999",
            observedChat: "Private Chat"
        )
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: RedactionBio(), ax: ax, monoNow: { 1_000 },
            safariDisableFlagPath: safFlag, whatsappDisableFlagPath: waFlag
        )

        // Safari mismatch: 403 must NOT contain observed_host, audit log MUST contain it.
        let armSaf = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Safari", "host": "developer.apple.com", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armSaf).status, 200)
        let rSafDeny = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rSafDeny.status, 403)
        XCTAssertNil(rSafDeny.body["observed_host"])

        // WhatsApp mismatch on tree and act: 403 must NOT contain observed_chat, audit log MUST contain it.
        let axWa = RedactionAx(helperPid: 42264, observedChat: "Private Chat")
        let svcWa = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: RedactionBio(), ax: axWa, monoNow: { 1_000 },
            safariDisableFlagPath: safFlag, whatsappDisableFlagPath: waFlag
        )
        let armWa = try JSONSerialization.data(withJSONObject: ["bundle_id": "net.whatsapp.WhatsApp", "chat": "Book Club", "ttl_seconds": 60])
        XCTAssertEqual(svcWa.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armWa).status, 200)
        let rWaTree = svcWa.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rWaTree.status, 403)
        XCTAssertNil(rWaTree.body["observed_chat"])

        XCTAssertEqual(svcWa.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armWa).status, 200)
        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "click"])
        let rWaAct = svcWa.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rWaAct.status, 403)
        XCTAssertNil(rWaAct.body["observed_chat"])

        let auditText = try String(contentsOfFile: auditPath, encoding: .utf8)
        XCTAssertTrue(auditText.contains("bank.example.com"), auditText)
        XCTAssertTrue(auditText.contains("Private Chat"), auditText)
    }

    func testInvalidRefReturns400AndIsNotLogged() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-e2-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "f", count: 64)
        let uid = getuid()
        let notesId = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "1.1")
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: RedactionCodeId(ids: [5001: notesId], pids: ["com.apple.Notes": (5001, "Notes")]),
            biometric: RedactionBio(), ax: RedactionAx(helperPid: 5001), monoNow: { 1_000 }
        )

        XCTAssertTrue(HandsPolicy.isValidRef("@ax1"))
        XCTAssertTrue(HandsPolicy.isValidRef("@ax9999"))
        for bad in ["@ax", "@ax12345", "ax1", "@AX1", "@ax-1", "@ax1\nINJECTED_LOG_TOKEN"] {
            XCTAssertFalse(HandsPolicy.isValidRef(bad), "expected invalid ref: \(bad)")
            let req = try JSONSerialization.data(withJSONObject: ["ref": bad, "action": "click"])
            let resp = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: req)
            XCTAssertEqual(resp.status, 400)
            XCTAssertEqual(resp.body["error"] as? String, "invalid_ref")
        }

        // Nothing should have been written to the audit log before ref validation.
        XCTAssertFalse(FileManager.default.fileExists(atPath: auditPath))
    }
}
