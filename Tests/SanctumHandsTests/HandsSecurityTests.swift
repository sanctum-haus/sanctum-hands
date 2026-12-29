import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct MockCodeId: CodeIdentityProvider {
    let identities: [Int32: AppIdentity]
    let pids: [String: (Int32, String)]

    func inspect(pid: Int32) -> AppIdentity? { identities[pid] }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? { pids[bundleId] }
}

private final class CapturingBiometric: BiometricAuthorizer, @unchecked Sendable {
    let result: Bool
    var lastReason: String = ""
    init(result: Bool) { self.result = result }
    func authorize(reason: String) -> Bool {
        lastReason = reason
        return result
    }
}

private struct SlowBiometric: BiometricAuthorizer {
    let delayUs: useconds_t
    let result: Bool
    func authorize(reason: String) -> Bool {
        usleep(delayUs)
        return result
    }
}

private final class MockAx: AxBackend, @unchecked Sendable {
    var nodes: [AxNodeSnapshot]
    var elementPid: Int32
    var elementRole: String
    var elementSubrole: String?
    var inWebArea: Bool
    var observedUrl: String?
    var observedChat: String?
    var inChatScope: Bool
    var cleanupCount = 0

    init(
        nodes: [AxNodeSnapshot],
        elementPid: Int32,
        elementRole: String,
        elementSubrole: String?,
        inWebArea: Bool = true,
        observedUrl: String? = nil,
        observedChat: String? = nil,
        inChatScope: Bool = true
    ) {
        self.nodes = nodes
        self.elementPid = elementPid
        self.elementRole = elementRole
        self.elementSubrole = elementSubrole
        self.inWebArea = inWebArea
        self.observedUrl = observedUrl
        self.observedChat = observedChat
        self.inChatScope = inChatScope
    }

    func isAccessibilityTrusted() -> Bool { true }
    func cleanupTarget(pid: Int32) { cleanupCount += 1 }

    func snapshotTree(
        pid: Int32,
        maxNodes: Int,
        webScope: AxWebScope?,
        chatScope: AxChatScope?
    ) -> AxTreeResult {
        if let scope = webScope {
            let host = HandsPolicy.extractHttpsHost(from: observedUrl)
            guard HandsPolicy.matchesExactHttpsOrigin(urlString: observedUrl, allowedHost: scope.allowedHost) else {
                return AxTreeResult(
                    nodes: [],
                    observedHost: host ?? observedUrl,
                    helperPid: elementPid,
                    denyReason: .webOriginMismatch
                )
            }
            return AxTreeResult(nodes: nodes, observedHost: host, helperPid: elementPid, denyReason: nil)
        }
        if let cScope = chatScope {
            guard HandsPolicy.matchesExactChat(observed: observedChat, allowedChat: cScope.allowedChat) else {
                return AxTreeResult(
                    nodes: [],
                    observedChat: observedChat,
                    denyReason: .chatTargetMismatch
                )
            }
            return AxTreeResult(nodes: nodes, observedChat: observedChat, denyReason: nil)
        }
        return AxTreeResult(nodes: nodes)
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
        let host = webScope != nil ? (HandsPolicy.extractHttpsHost(from: observedUrl) ?? observedUrl) : nil
        let originOk = webScope == nil
            || HandsPolicy.matchesExactHttpsOrigin(urlString: observedUrl, allowedHost: webScope?.allowedHost)
        let chat = chatScope != nil ? observedChat : nil
        let chatOk = chatScope == nil
            || (inChatScope && HandsPolicy.matchesExactChat(observed: observedChat, allowedChat: chatScope?.allowedChat))
        let check = AxActionCheck(
            elementPid: elementPid,
            role: elementRole,
            subrole: elementSubrole,
            domClasses: [],
            inWebArea: inWebArea,
            observedOriginOk: originOk,
            observedHost: host,
            observedChatOk: chatOk,
            observedChat: chat
        )
        if case .deny(let r) = verifyTarget(check) {
            return .failure(AxActionFailure(reason: r, helperPid: elementPid, observedHost: host, observedChat: chat))
        }
        return .success(AxActionSuccess(detail: "acted \(ref)", helperPid: elementPid, observedHost: host, observedChat: chat))
    }
}

final class HandsSecurityTests: XCTestCase {
    private let xcodeId = AppIdentity(
        bundleId: "com.apple.dt.Xcode",
        teamId: "59GAB85EFG",
        isApplePlatform: false,
        isAppleGenericSigned: true,
        cdhash: "23411b5594754a1cc05d77048393b0a1ebfbdd67"
    )
    private let safariId = AppIdentity(
        bundleId: "com.apple.Safari",
        teamId: "",
        isApplePlatform: true,
        cdhash: "afefa7c0f117317500112233445566778899aaaa"
    )
    private let webContentId = AppIdentity(
        bundleId: "com.apple.WebKit.WebContent",
        teamId: "",
        isApplePlatform: true,
        cdhash: "8814a3acb2c7062600112233445566778899bbbb"
    )
    private let whatsappId = AppIdentity(
        bundleId: "net.whatsapp.WhatsApp",
        teamId: "57T9237FN3",
        isApplePlatform: false,
        isAppleGenericSigned: true,
        cdhash: "77aabbccddeeff0011223344556677889900aabb"
    )

    private func makeValidLease(
        uid: UInt32 = 501,
        tokenHash: String = "tokhash",
        pid: Int32 = 4242,
        targetId: AppIdentity? = nil,
        allowedHost: String? = nil,
        allowedChat: String? = nil,
        maxActions: Int = HandsPolicy.defaultMaxActions
    ) -> Lease {
        Lease(
            leaseId: "lease-1",
            callerUid: uid,
            callerTokenHash: tokenHash,
            targetPid: pid,
            targetId: targetId ?? xcodeId,
            allowedHost: allowedHost,
            allowedChat: allowedChat,
            maxActions: maxActions,
            issuedMonoNs: 100,
            expiresMonoNs: 60_000_000_100,
            ttlSeconds: 60,
            revoked: false,
            biometricOk: true
        )
    }

    func testAllCouncilRefusalInvariants() {
        let lease = makeValidLease()

        // 1. Happy path allows
        let okCtx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: lease, livePid: 4242, liveId: xcodeId,
            axElementPid: 4242, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(okCtx), .allow)

        // 2. Idle (no lease) never allows
        let idleCtx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: nil, livePid: 4242, liveId: xcodeId,
            axElementPid: 4242, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(idleCtx), .deny(.noActiveLease))

        // 3. Denylisted bundles (System Settings, 1Password, SecurityAgent, iTerm2, NSOpenPanel) ALWAYS denied
        for bad in [
            "com.apple.systempreferences",
            "com.apple.SystemSettings",
            "com.1password.1password",
            "com.apple.SecurityAgent",
            "com.googlecode.iterm2",
            "com.apple.appkit.xpc.openAndSavePanelService",
        ] {
            XCTAssertTrue(HandsPolicy.isDenylisted(bad), "expected denylisted: \(bad)")
            let badId = AppIdentity(bundleId: bad, teamId: "", isApplePlatform: true, cdhash: "deadbeef")
            let ctx = ActionContext(
                peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
                nowMonoNs: 10_000, lease: lease, livePid: 4242, liveId: badId,
                axElementPid: 4242, isSecureField: false, auditWritable: true
            )
            XCTAssertEqual(HandsPolicy.evaluate(ctx), .deny(.denylistedBundle))
        }

        // 4. Expired lease never allows
        let expCtx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: lease.expiresMonoNs, lease: lease, livePid: 4242, liveId: xcodeId,
            axElementPid: 4242, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(expCtx), .deny(.leaseExpired))

        // 5. cdhash drift (relaunch / binary swap TOCTOU) never allows
        let driftedId = AppIdentity(
            bundleId: "com.apple.dt.Xcode",
            teamId: "59GAB85EFG",
            isApplePlatform: false,
            isAppleGenericSigned: true,
            cdhash: "9999999999"
        )
        let driftCtx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: lease, livePid: 4242, liveId: driftedId,
            axElementPid: 4242, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(driftCtx), .deny(.targetIdentityDrift))

        // 6. Cross-process NSOpenPanel / AXUIElementGetPid escape never allows
        let escapeCtx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: lease, livePid: 4242, liveId: xcodeId,
            axElementPid: 9999, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(escapeCtx), .deny(.axElementPidEscape))

        // 7. AXSecureTextField & DOM password field never allow
        XCTAssertTrue(HandsPolicy.isSecureElement(role: "AXSecureTextField", subrole: nil))
        XCTAssertTrue(HandsPolicy.isSecureElement(role: "AXTextField", subrole: nil, domClasses: ["auth-password-input"]))
        let secCtx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: lease, livePid: 4242, liveId: xcodeId,
            axElementPid: 4242, isSecureField: true, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(secCtx), .deny(.secureFieldBlocked))

        // 8. Unwritable audit log fails closed
        let auditFailCtx = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: lease, livePid: 4242, liveId: xcodeId,
            axElementPid: 4242, isSecureField: false, auditWritable: false
        )
        XCTAssertEqual(HandsPolicy.evaluate(auditFailCtx), .deny(.auditLogUnavailable))

        // 9. Exact host normalization & equality (NO subdomain wildcards, NO HTTP, NO localhost/IP)
        XCTAssertEqual(HandsPolicy.normalizeExactHost("Developer.Apple.COM"), "developer.apple.com")
        XCTAssertNil(HandsPolicy.normalizeExactHost("*.apple.com"))
        XCTAssertNil(HandsPolicy.normalizeExactHost("https://developer.apple.com"))
        XCTAssertNil(HandsPolicy.normalizeExactHost("localhost"))
        XCTAssertNil(HandsPolicy.normalizeExactHost("127.0.0.1"))
        XCTAssertNil(HandsPolicy.normalizeExactHost("studio.local"))
        XCTAssertTrue(HandsPolicy.matchesExactHttpsOrigin(
            urlString: "https://developer.apple.com/account/resources/authkeys/add",
            allowedHost: "developer.apple.com"
        ))
        XCTAssertFalse(HandsPolicy.matchesExactHttpsOrigin(
            urlString: "https://evil.developer.apple.com/phish",
            allowedHost: "developer.apple.com"
        ))
        XCTAssertFalse(HandsPolicy.matchesExactHttpsOrigin(
            urlString: "http://developer.apple.com/account",
            allowedHost: "developer.apple.com"
        ))

        // 10. Safari Theorems 9, 10, 11 enforced by HandsPolicy.evaluate
        let safariLease = makeValidLease(pid: 715, targetId: safariId, allowedHost: "developer.apple.com", maxActions: 30)
        let safariOk = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: safariLease, livePid: 715, liveId: safariId,
            axElementPid: 32282, safariFlagDisabled: false, isVerifiedWebContent: true,
            inWebArea: true, observedOriginOk: true, actionCount: 0,
            isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(safariOk), .allow)

        let safariChrome = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: safariLease, livePid: 715, liveId: safariId,
            axElementPid: 715, safariFlagDisabled: false, isVerifiedWebContent: false,
            inWebArea: false, observedOriginOk: true, actionCount: 0,
            isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(safariChrome), .deny(.safariChromeEscape))

        let safariOriginBad = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: safariLease, livePid: 715, liveId: safariId,
            axElementPid: 32282, safariFlagDisabled: false, isVerifiedWebContent: true,
            inWebArea: true, observedOriginOk: false, actionCount: 0,
            isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(safariOriginBad), .deny(.webOriginMismatch))

        let safariFlagKilled = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: safariLease, livePid: 715, liveId: safariId,
            axElementPid: 32282, safariFlagDisabled: true, isVerifiedWebContent: true,
            inWebArea: true, observedOriginOk: true, actionCount: 0,
            isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(safariFlagKilled), .deny(.safariDisabledByFlag))

        // 11. WhatsApp Theorems 12 & 13 enforced by HandsPolicy.evaluate + exact chat normalization
        XCTAssertEqual(HandsPolicy.normalizeExactChat("  Book Club  "), "Book Club")
        XCTAssertNil(HandsPolicy.normalizeExactChat(""))
        XCTAssertNil(HandsPolicy.normalizeExactChat("*"))
        XCTAssertNil(HandsPolicy.normalizeExactChat("Book*"))
        XCTAssertNil(HandsPolicy.normalizeExactChat("Book\nClub"))
        XCTAssertTrue(HandsPolicy.matchesExactChat(observed: "book club", allowedChat: "Book Club"))
        XCTAssertFalse(HandsPolicy.matchesExactChat(observed: "Book", allowedChat: "Book Club"))
        XCTAssertFalse(HandsPolicy.matchesExactChat(observed: "Sam", allowedChat: "Book Club"))

        let waLease = makeValidLease(
            pid: 42264,
            targetId: whatsappId,
            allowedChat: "Book Club",
            maxActions: HandsPolicy.whatsappMaxActions
        )
        let waOk = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: waLease, livePid: 42264, liveId: whatsappId,
            axElementPid: 42264, whatsappFlagDisabled: false, observedChatOk: true,
            actionCount: 0, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(waOk), .allow)

        let waDrift = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: waLease, livePid: 42264, liveId: whatsappId,
            axElementPid: 42264, whatsappFlagDisabled: false, observedChatOk: false,
            actionCount: 0, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(waDrift), .deny(.chatTargetMismatch))

        let waKilled = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: waLease, livePid: 42264, liveId: whatsappId,
            axElementPid: 42264, whatsappFlagDisabled: true, observedChatOk: true,
            actionCount: 0, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(waKilled), .deny(.whatsappDisabledByFlag))

        let waNoChatLease = makeValidLease(
            pid: 42264,
            targetId: whatsappId,
            allowedChat: nil,
            maxActions: HandsPolicy.whatsappMaxActions
        )
        let waNoChat = ActionContext(
            peerUid: 501, expectedUid: 501, tokenValid: true, callerTokenHash: "tokhash",
            nowMonoNs: 10_000, lease: waNoChatLease, livePid: 42264, liveId: whatsappId,
            axElementPid: 42264, whatsappFlagDisabled: false, observedChatOk: true,
            actionCount: 0, isSecureField: false, auditWritable: true
        )
        XCTAssertEqual(HandsPolicy.evaluate(waNoChat), .deny(.chatTargetRequired))
    }

    func testSafariOriginLockAndBankTabCanary() throws {
        // Council Mothma Condition 5 + Yoda + Windu + Jocasta audit anchor canary.
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-saf-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let flagPath = tmp.appendingPathComponent("hands-disable-safari").path
        let token = String(repeating: "e", count: 64)
        let uid = getuid()

        let codeId = MockCodeId(
            identities: [715: safariId, 32282: webContentId],
            pids: ["com.apple.Safari": (715, "Safari")]
        )
        let bio = CapturingBiometric(result: true)
        let ax = MockAx(
            nodes: [AxNodeSnapshot(ref: "@ax1", role: "AXButton", subrole: nil, title: "Continue", identifier: "", enabled: true, pid: 32282, secureRedacted: false)],
            elementPid: 32282,
            elementRole: "AXButton",
            elementSubrole: nil,
            inWebArea: true,
            observedUrl: "https://developer.apple.com/account/resources/authkeys/add"
        )
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: bio, ax: ax, monoNow: { 1_000 },
            safariDisableFlagPath: flagPath
        )

        // 1. Arm Safari without host -> 400 web_host_required
        let noHostReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Safari", "ttl_seconds": 60])
        let rNoHost = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: noHostReq)
        XCTAssertEqual(rNoHost.status, 400)
        XCTAssertEqual(rNoHost.body["error"] as? String, DenyReason.webHostRequired.rawValue)

        // 2. Arm Safari with exact host developer.apple.com -> Touch ID names host verbatim
        let armReq = try JSONSerialization.data(withJSONObject: [
            "bundle_id": "com.apple.Safari",
            "host": "developer.apple.com",
            "ttl_seconds": 90,
        ])
        let rArm = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rArm.status, 200)
        XCTAssertEqual(rArm.body["allowed_host"] as? String, "developer.apple.com")
        XCTAssertTrue(bio.lastReason.contains("only on developer.apple.com"), bio.lastReason)

        // 3. Tree + act on developer.apple.com via Apple-signed WebKit.WebContent (pid 32282) -> 200 OK
        let rTree = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rTree.status, 200)
        XCTAssertEqual(rTree.body["web_host"] as? String, "developer.apple.com")
        XCTAssertEqual(rTree.body["helper_pid"] as? Int32, 32282)

        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "click"])
        let rAct = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rAct.status, 200)

        // 4. BANK-TAB CANARY: Switch Safari tab to bank login -> MUST fail closed AND revoke entire lease!
        ax.observedUrl = "https://bank.example.com/login"
        let rBank = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rBank.status, 403)
        XCTAssertEqual(rBank.body["error"] as? String, DenyReason.webOriginMismatch.rawValue)
        XCTAssertEqual(rBank.body["lease_revoked"] as? Bool, true)

        // 5. Even switching back to developer.apple.com MUST fail with lease_revoked (fresh Touch ID required!)
        ax.observedUrl = "https://developer.apple.com/account/resources/authkeys/add"
        let rAfter = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rAfter.status, 403)
        XCTAssertEqual(rAfter.body["error"] as? String, DenyReason.leaseRevoked.rawValue)

        // 6. Verify 0600 audit log recorded host, helperPid 32282, and bank-tab refusal
        let auditText = try String(contentsOfFile: auditPath, encoding: .utf8)
        XCTAssertTrue(auditText.contains("\"webHost\":\"developer.apple.com\""), auditText)
        XCTAssertTrue(auditText.contains("\"helperPid\":32282"), auditText)
        XCTAssertTrue(auditText.contains("deny:web_origin_mismatch"), auditText)
        XCTAssertTrue(auditText.contains("\"webHost\":\"bank.example.com\""), auditText)
    }

    func testSafariChromeEscapeRedirectRaceAndUntrustedHelperBlocked() throws {
        // Council Windu Gates: chrome escape, redirect-between-check-and-click, untrusted helper PID.
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-esc-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let flagPath = tmp.appendingPathComponent("hands-disable-safari").path
        let token = String(repeating: "f", count: 64)
        let uid = getuid()
        let openPanelId = AppIdentity(
            bundleId: "com.apple.appkit.xpc.openAndSavePanelService",
            teamId: "",
            isApplePlatform: true,
            cdhash: "deadbeef00"
        )
        let codeId = MockCodeId(
            identities: [715: safariId, 32282: webContentId, 9999: openPanelId],
            pids: ["com.apple.Safari": (715, "Safari")]
        )
        let armReq = try JSONSerialization.data(withJSONObject: [
            "bundle_id": "com.apple.Safari",
            "host": "developer.apple.com",
            "ttl_seconds": 60,
        ])
        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "click"])

        // Case A: Chrome escape (inWebArea = false, e.g. address bar or toolbar) -> 403 safari_chrome_escape + revoke
        let axChrome = MockAx(
            nodes: [], elementPid: 715, elementRole: "AXTextField", elementSubrole: nil,
            inWebArea: false, observedUrl: "https://developer.apple.com/account"
        )
        let svcChrome = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: CapturingBiometric(result: true), ax: axChrome, monoNow: { 1_000 },
            safariDisableFlagPath: flagPath
        )
        XCTAssertEqual(svcChrome.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq).status, 200)
        let rChrome = svcChrome.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rChrome.status, 403)
        XCTAssertEqual(rChrome.body["error"] as? String, DenyReason.safariChromeEscape.rawValue)
        XCTAssertEqual(rChrome.body["lease_revoked"] as? Bool, true)

        // Case B: Redirect between tree and click (TOCTOU) -> 403 web_origin_mismatch + revoke
        let axRace = MockAx(
            nodes: [], elementPid: 32282, elementRole: "AXButton", elementSubrole: nil,
            inWebArea: true, observedUrl: "https://developer.apple.com/account"
        )
        let svcRace = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: CapturingBiometric(result: true), ax: axRace, monoNow: { 1_000 },
            safariDisableFlagPath: flagPath
        )
        XCTAssertEqual(svcRace.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq).status, 200)
        XCTAssertEqual(svcRace.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data("{}".utf8)).status, 200)
        // Page redirects to evil subdomain right before click lands
        axRace.observedUrl = "https://evil.developer.apple.com/steal"
        let rRace = svcRace.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rRace.status, 403)
        XCTAssertEqual(rRace.body["error"] as? String, DenyReason.webOriginMismatch.rawValue)
        XCTAssertEqual(rRace.body["lease_revoked"] as? Bool, true)

        // Case C: Non-WebContent helper PID (NSOpenPanel pid 9999) -> 403 ax_element_pid_escape
        let axPanel = MockAx(
            nodes: [], elementPid: 9999, elementRole: "AXButton", elementSubrole: nil,
            inWebArea: true, observedUrl: "https://developer.apple.com/account"
        )
        let svcPanel = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: CapturingBiometric(result: true), ax: axPanel, monoNow: { 1_000 },
            safariDisableFlagPath: flagPath
        )
        XCTAssertEqual(svcPanel.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq).status, 200)
        let rPanel = svcPanel.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rPanel.status, 403)
        XCTAssertEqual(rPanel.body["error"] as? String, DenyReason.axElementPidEscape.rawValue)
    }

    func testSafariConfigFlagKillSwitchAndActionBudget() throws {
        // Council Mothma Condition 4 (flag-only Safari kill switch) + Yoda click cap.
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-flg-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let flagPath = tmp.appendingPathComponent("hands-disable-safari").path
        let token = String(repeating: "7", count: 64)
        let uid = getuid()
        let codeId = MockCodeId(
            identities: [715: safariId, 32282: webContentId],
            pids: ["com.apple.Safari": (715, "Safari")]
        )
        let ax = MockAx(
            nodes: [], elementPid: 32282, elementRole: "AXButton", elementSubrole: nil,
            inWebArea: true, observedUrl: "https://developer.apple.com/account"
        )
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: CapturingBiometric(result: true), ax: ax, monoNow: { 1_000 },
            safariDisableFlagPath: flagPath
        )

        let armReq = try JSONSerialization.data(withJSONObject: [
            "bundle_id": "com.apple.Safari",
            "host": "developer.apple.com",
            "ttl_seconds": 60,
        ])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq).status, 200)

        // Drop config kill-switch flag mid-lease -> immediate refusal + revocation!
        try "disabled\n".write(toFile: flagPath, atomically: true, encoding: .utf8)
        let rKilled = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rKilled.status, 403)
        XCTAssertEqual(rKilled.body["error"] as? String, DenyReason.safariDisabledByFlag.rawValue)

        // Arming while flag exists also fails with safari_disabled_by_flag
        let rArmBlocked = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rArmBlocked.status, 403)
        XCTAssertEqual(rArmBlocked.body["error"] as? String, DenyReason.safariDisabledByFlag.rawValue)

        // Remove flag -> re-arm -> hit safariMaxActions (30) cap -> 31st action fails with action_budget_exceeded
        try FileManager.default.removeItem(atPath: flagPath)
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq).status, 200)
        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "click"])
        for _ in 0..<HandsPolicy.safariMaxActions {
            XCTAssertEqual(svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq).status, 200)
        }
        let rOver = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rOver.status, 403)
        XCTAssertEqual(rOver.body["error"] as? String, DenyReason.actionBudgetExceeded.rawValue)
    }

    func testServiceLifecycleAndFailClosedAudit() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "a", count: 64)
        let uid = getuid()
        let codeId = MockCodeId(
            identities: [4242: xcodeId],
            pids: ["com.apple.dt.Xcode": (4242, "Xcode")]
        )
        let ax = MockAx(nodes: [], elementPid: 4242, elementRole: "AXButton", elementSubrole: nil)

        // Biometric denied -> refuses to arm
        let svcDenied = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: CapturingBiometric(result: false), ax: ax, monoNow: { 1_000 }
        )
        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.dt.Xcode", "ttl_seconds": 60])
        let rDenied = svcDenied.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rDenied.status, 403)
        XCTAssertEqual(rDenied.body["error"] as? String, "biometric_denied")

        // Biometric approved -> arms, allows act, disarm revokes
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: CapturingBiometric(result: true), ax: ax, monoNow: { 1_000 }
        )
        let rArm = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rArm.status, 200)

        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "press"])
        let rAct = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rAct.status, 200)

        let rDisarm = svc.handle(method: "POST", path: "/hands/disarm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data())
        XCTAssertEqual(rDisarm.status, 200)

        let rAfter = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rAfter.status, 403)
        XCTAssertEqual(rAfter.body["error"] as? String, DenyReason.leaseRevoked.rawValue)

        // Verify audit file mode 0600 and non-empty JSONL lines
        var st = stat()
        XCTAssertEqual(stat(auditPath, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)
        let lines = try String(contentsOfFile: auditPath, encoding: .utf8).split(separator: "\n")
        XCTAssertGreaterThanOrEqual(lines.count, 4)
    }

    func testUnixDomainSocketAuthAndHealth() throws {
        let tmp = URL(fileURLWithPath: "/tmp/sh-\(getpid())-\(Int.random(in: 1000...9999))")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let sockPath = tmp.appendingPathComponent("hands.sock").path
        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "b", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: auditPath),
            codeId: MockCodeId(identities: [:], pids: [:]),
            biometric: CapturingBiometric(result: false),
            ax: MockAx(nodes: [], elementPid: 0, elementRole: "AXButton", elementSubrole: nil)
        )
        let server = UnixSocketServer(socketPath: sockPath, service: svc)
        try server.start()
        defer { server.stop() }

        let bg = DispatchQueue.global()
        let served = expectation(description: "served 2 requests")
        bg.async {
            server.serveOnce()
            server.serveOnce()
            served.fulfill()
        }

        let healthResp = try sendUnixRequest(sockPath: sockPath, raw: "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        XCTAssertTrue(healthResp.contains("200 OK"), healthResp)
        XCTAssertTrue(healthResp.contains("haus.sanctum.hands"), healthResp)

        let unauthResp = try sendUnixRequest(sockPath: sockPath, raw: "POST /hands/tree HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}")
        XCTAssertTrue(unauthResp.contains("401 Unauthorized"), unauthResp)

        wait(for: [served], timeout: 5.0)
    }

    func testUnixSocketServerIsolatesHandsDirWithoutClobberingSharedRunDir() throws {
        let base = URL(fileURLWithPath: "/tmp/sh-iso-\(getpid())-\(Int.random(in: 1000...9999))")
        let sharedRun = base.appendingPathComponent("run")
        try FileManager.default.createDirectory(at: sharedRun, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }
        XCTAssertEqual(chmod(sharedRun.path, 0o770), 0)

        let handsDir = sharedRun.appendingPathComponent("hands")
        let sockPath = handsDir.appendingPathComponent("sanctum-hands.sock").path
        let auditPath = base.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "s", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: auditPath),
            codeId: MockCodeId(identities: [:], pids: [:]),
            biometric: CapturingBiometric(result: false),
            ax: MockAx(nodes: [], elementPid: 0, elementRole: "AXButton", elementSubrole: nil)
        )
        let server = UnixSocketServer(socketPath: sockPath, service: svc)
        try server.start()
        defer { server.stop() }

        var sharedSt = stat()
        XCTAssertEqual(stat(sharedRun.path, &sharedSt), 0)
        XCTAssertEqual(sharedSt.st_mode & 0o777, 0o770, "shared run dir must stay 0770 for sanctum service sockets")

        var handsSt = stat()
        XCTAssertEqual(stat(handsDir.path, &handsSt), 0)
        XCTAssertEqual(handsSt.st_mode & 0o777, 0o700, "dedicated hands dir must be 0700")

        var sockSt = stat()
        XCTAssertEqual(stat(sockPath, &sockSt), 0)
        XCTAssertEqual(sockSt.st_mode & 0o777, 0o600, "socket must stay 0600")
    }

    func testSigpipeEarlyCloseDoesNotKillServer() throws {
        signal(SIGPIPE, SIG_IGN)
        let tmp = URL(fileURLWithPath: "/tmp/sh-sp-\(getpid())-\(Int.random(in: 1000...9999))")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let sockPath = tmp.appendingPathComponent("hands.sock").path
        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "c", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: auditPath),
            codeId: MockCodeId(identities: [:], pids: [:]),
            biometric: CapturingBiometric(result: false),
            ax: MockAx(nodes: [], elementPid: 0, elementRole: "AXButton", elementSubrole: nil)
        )
        let server = UnixSocketServer(socketPath: sockPath, service: svc)
        try server.start()
        defer { server.stop() }

        let served = expectation(description: "served early-close + follow-up health")
        DispatchQueue.global().async {
            server.serveOnce()
            server.serveOnce()
            served.fulfill()
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(sockPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for i in 0..<bytes.count { buf[i] = bytes[i] }
            buf[bytes.count] = 0
        }
        let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(rc, 0)
        let req = Data("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8)
        req.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress!, $0.count) }
        close(fd)

        let healthResp = try sendUnixRequest(sockPath: sockPath, raw: "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        XCTAssertTrue(healthResp.contains("200 OK"), healthResp)
        wait(for: [served], timeout: 5.0)
    }

    func testConcurrentHealthDuringSlowBiometricArm() throws {
        signal(SIGPIPE, SIG_IGN)
        let tmp = URL(fileURLWithPath: "/tmp/sh-cc-\(getpid())-\(Int.random(in: 1000...9999))")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let sockPath = tmp.appendingPathComponent("hands.sock").path
        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "d", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: auditPath),
            codeId: MockCodeId(
                identities: [4242: xcodeId],
                pids: ["com.apple.dt.Xcode": (4242, "Xcode")]
            ),
            biometric: SlowBiometric(delayUs: 300_000, result: true),
            ax: MockAx(nodes: [], elementPid: 4242, elementRole: "AXButton", elementSubrole: nil)
        )
        let server = UnixSocketServer(socketPath: sockPath, service: svc)
        try server.start()
        defer { server.stop() }

        DispatchQueue.global().async {
            server.serveForever()
        }

        let armDone = expectation(description: "arm finished")
        let body = "{\"bundle_id\":\"com.apple.dt.Xcode\",\"ttl_seconds\":60}"
        let armHttp = "POST /hands/arm HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer \(token)\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        var armResp = ""
        DispatchQueue.global().async {
            armResp = (try? self.sendUnixRequest(sockPath: sockPath, raw: armHttp)) ?? ""
            armDone.fulfill()
        }

        usleep(40_000)
        let start = Date()
        let healthResp = try sendUnixRequest(sockPath: sockPath, raw: "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        let elapsedMs = Date().timeIntervalSince(start) * 1000.0
        XCTAssertTrue(healthResp.contains("200 OK"), healthResp)
        XCTAssertLessThan(elapsedMs, 200.0, "health blocked behind biometric arm: \(elapsedMs)ms")

        wait(for: [armDone], timeout: 5.0)
        XCTAssertTrue(armResp.contains("200 OK"), armResp)
    }

    func testXcodeTeam59GAB85EFGAllowlistedAndSelfSignedSpoofRejected() throws {
        XCTAssertTrue(HandsPolicy.isAllowlisted(xcodeId))

        // Self-signed spoof claiming TeamIdentifier 59GAB85EFG without Apple Root CA (`anchor apple generic`) -> DENIED
        let spoofedXcode = AppIdentity(
            bundleId: "com.apple.dt.Xcode",
            teamId: "59GAB85EFG",
            isApplePlatform: false,
            isAppleGenericSigned: false,
            cdhash: "23411b5594754a1cc05d77048393b0a1ebfbdd67"
        )
        XCTAssertFalse(HandsPolicy.isAllowlisted(spoofedXcode))

        // Third-party Developer ID binary claiming com.apple.dt.Xcode -> DENIED
        let wrongTeamXcode = AppIdentity(
            bundleId: "com.apple.dt.Xcode",
            teamId: "ABCDE12345",
            isApplePlatform: false,
            isAppleGenericSigned: true,
            cdhash: "23411b5594754a1cc05d77048393b0a1ebfbdd67"
        )
        XCTAssertFalse(HandsPolicy.isAllowlisted(wrongTeamXcode))

        // Live kernel SecCode check against running /Applications/Xcode.app when open on host
        let liveProvider = LiveCodeIdentityProvider()
        if let running = liveProvider.findRunningPid(bundleId: "com.apple.dt.Xcode") {
            let liveXcode = try XCTUnwrap(liveProvider.inspect(pid: running.pid))
            XCTAssertEqual(liveXcode.bundleId, "com.apple.dt.Xcode")
            XCTAssertEqual(liveXcode.teamId, "59GAB85EFG")
            XCTAssertTrue(liveXcode.isAppleGenericSigned)
            XCTAssertTrue(HandsPolicy.isAllowlisted(liveXcode))
        }
    }

    func testWhatsAppChatLockWrongChatCanaryKillSwitchAndTeamPinning() throws {
        // Team ID pinning: WhatsApp Meta team 57T9237FN3 allowed, spoofed/wrong team rejected.
        XCTAssertTrue(HandsPolicy.isAllowlisted(whatsappId))
        let spoofedWa = AppIdentity(
            bundleId: "net.whatsapp.WhatsApp",
            teamId: "57T9237FN3",
            isApplePlatform: false,
            isAppleGenericSigned: false,
            cdhash: "77aabbccddeeff0011223344556677889900aabb"
        )
        XCTAssertFalse(HandsPolicy.isAllowlisted(spoofedWa))
        let wrongTeamWa = AppIdentity(
            bundleId: "net.whatsapp.WhatsApp",
            teamId: "ABCDE12345",
            isApplePlatform: false,
            isAppleGenericSigned: true,
            cdhash: "77aabbccddeeff0011223344556677889900aabb"
        )
        XCTAssertFalse(HandsPolicy.isAllowlisted(wrongTeamWa))

        // Live kernel SecCode check against running /Applications/WhatsApp.app when open on host
        let liveProvider = LiveCodeIdentityProvider()
        if let running = liveProvider.findRunningPid(bundleId: "net.whatsapp.WhatsApp") {
            let liveWa = try XCTUnwrap(liveProvider.inspect(pid: running.pid))
            XCTAssertEqual(liveWa.bundleId, "net.whatsapp.WhatsApp")
            XCTAssertEqual(liveWa.teamId, "57T9237FN3")
            XCTAssertTrue(liveWa.isAppleGenericSigned)
            XCTAssertTrue(HandsPolicy.isAllowlisted(liveWa))
        }

        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-wa-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let flagPath = tmp.appendingPathComponent("hands-disable-whatsapp").path
        let token = String(repeating: "w", count: 64)
        let uid = getuid()

        let codeId = MockCodeId(
            identities: [42264: whatsappId],
            pids: ["net.whatsapp.WhatsApp": (42264, "WhatsApp")]
        )
        let bio = CapturingBiometric(result: true)
        let ax = MockAx(
            nodes: [
                AxNodeSnapshot(
                    ref: "@ax1", role: "AXTextArea", subrole: nil, title: "Type a message",
                    identifier: "composer", enabled: true, pid: 42264, secureRedacted: false
                ),
            ],
            elementPid: 42264,
            elementRole: "AXTextArea",
            elementSubrole: nil,
            observedChat: "Book Club",
            inChatScope: true
        )
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: bio, ax: ax, monoNow: { 1_000 },
            whatsappDisableFlagPath: flagPath
        )

        // 1. Arm WhatsApp without --chat -> 400 chat_target_required
        let noChatReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "net.whatsapp.WhatsApp", "ttl_seconds": 60])
        let rNoChat = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: noChatReq)
        XCTAssertEqual(rNoChat.status, 400)
        XCTAssertEqual(rNoChat.body["error"] as? String, DenyReason.chatTargetRequired.rawValue)

        // 2. Arm WhatsApp with exact chat -> Touch ID prompt names exact chat verbatim, max_actions == 20
        let armReq = try JSONSerialization.data(withJSONObject: [
            "bundle_id": "net.whatsapp.WhatsApp",
            "chat": "Book Club",
            "ttl_seconds": 90,
        ])
        let rArm = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rArm.status, 200)
        XCTAssertEqual(rArm.body["allowed_chat"] as? String, "Book Club")
        XCTAssertEqual(rArm.body["max_actions"] as? Int, HandsPolicy.whatsappMaxActions)
        XCTAssertTrue(bio.lastReason.contains("chat \"Book Club\""), bio.lastReason)

        // 3. Tree + set_value on matching chat -> 200 OK, typed text NEVER logged to audit
        let rTree = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rTree.status, 200)
        XCTAssertEqual(rTree.body["chat_target"] as? String, "Book Club")

        let secretDraft = "SUPER_SECRET_BOARD_MESSAGE_DO_NOT_LOG"
        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "set_value", "value": secretDraft])
        let rAct = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rAct.status, 200)
        XCTAssertEqual(rAct.body["chat_target"] as? String, "Book Club")

        // 4. WRONG-CHAT CANARY: Switch active WhatsApp chat to family chat -> MUST fail closed AND revoke entire lease!
        ax.observedChat = "Sam"
        let rWrong = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rWrong.status, 403)
        XCTAssertEqual(rWrong.body["error"] as? String, DenyReason.chatTargetMismatch.rawValue)
        XCTAssertEqual(rWrong.body["lease_revoked"] as? Bool, true)

        // 5. Switching back to Book Club MUST still fail with lease_revoked (fresh Touch ID required!)
        ax.observedChat = "Book Club"
        let rAfter = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rAfter.status, 403)
        XCTAssertEqual(rAfter.body["error"] as? String, DenyReason.leaseRevoked.rawValue)

        // 6. Config kill switch blocks both active leases and new arm attempts immediately
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq).status, 200)
        try "disabled\n".write(toFile: flagPath, atomically: true, encoding: .utf8)
        let rKilled = svc.handle(method: "POST", path: "/hands/tree", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: Data("{}".utf8))
        XCTAssertEqual(rKilled.status, 403)
        XCTAssertEqual(rKilled.body["error"] as? String, DenyReason.whatsappDisabledByFlag.rawValue)
        let rArmBlocked = svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq)
        XCTAssertEqual(rArmBlocked.status, 403)
        XCTAssertEqual(rArmBlocked.body["error"] as? String, DenyReason.whatsappDisabledByFlag.rawValue)

        // 7. Remove kill switch -> re-arm -> hit whatsappMaxActions (20) cap -> 21st action fails with action_budget_exceeded
        try FileManager.default.removeItem(atPath: flagPath)
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: armReq).status, 200)
        for _ in 0..<HandsPolicy.whatsappMaxActions {
            XCTAssertEqual(svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq).status, 200)
        }
        let rOver = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 100, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rOver.status, 403)
        XCTAssertEqual(rOver.body["error"] as? String, DenyReason.actionBudgetExceeded.rawValue)

        // 8. Verify 0600 audit log recorded chatTarget and refusal, and NEVER logged message text
        let auditText = try String(contentsOfFile: auditPath, encoding: .utf8)
        XCTAssertTrue(auditText.contains("\"chatTarget\":\"Book Club\""), auditText)
        XCTAssertTrue(auditText.contains("deny:chat_target_mismatch"), auditText)
        XCTAssertTrue(auditText.contains("\"chatTarget\":\"Sam\""), auditText)
        XCTAssertFalse(auditText.contains(secretDraft), "Typed message text must never enter audit log")
    }

    private func sendUnixRequest(sockPath: String, raw: String) throws -> String {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(sockPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for i in 0..<bytes.count { buf[i] = bytes[i] }
            buf[bytes.count] = 0
        }
        let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(rc, 0)
        let reqData = Data(raw.utf8)
        reqData.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress!, $0.count) }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n <= 0 { break }
            out.append(contentsOf: buf[0..<n])
        }
        return String(data: out, encoding: .utf8) ?? ""
    }
}
