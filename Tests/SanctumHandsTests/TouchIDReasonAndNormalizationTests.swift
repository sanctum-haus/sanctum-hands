import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct ReasonCodeId: CodeIdentityProvider {
    let ids: [Int32: AppIdentity]
    let pids: [String: (Int32, String)]
    func inspect(pid: Int32) -> AppIdentity? { ids[pid] }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? { pids[bundleId] }
}

private final class ReasonCaptureBio: BiometricAuthorizer, @unchecked Sendable {
    var lastReason = ""
    func authorize(reason: String) -> Bool {
        lastReason = reason
        return true
    }
}

private struct ReasonNoopAx: AxBackend {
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

final class TouchIDReasonAndNormalizationTests: XCTestCase {
    func testTouchIdReasonFormatAndFixedAppTable() throws {
        XCTAssertEqual(
            HandsPolicy.touchIdReason(bundleId: "com.apple.Safari", host: "developer.apple.com", chat: nil, ttl: 60),
            "Allow Sanctum Hands for 60 seconds in Safari, only on developer.apple.com"
        )
        XCTAssertEqual(
            HandsPolicy.touchIdReason(bundleId: "net.whatsapp.WhatsApp", host: nil, chat: "Book Club", ttl: 60),
            "Allow Sanctum Hands for 60 seconds in WhatsApp, only in the chat \"Book Club\""
        )
        XCTAssertEqual(
            HandsPolicy.touchIdReason(bundleId: "com.apple.Notes", host: nil, chat: nil, ttl: 60),
            "Allow Sanctum Hands for 60 seconds in Notes"
        )
        XCTAssertEqual(
            HandsPolicy.touchIdReason(bundleId: "com.apple.dt.Xcode", host: nil, chat: nil, ttl: 90),
            "Allow Sanctum Hands for 90 seconds in Xcode"
        )
        XCTAssertEqual(
            HandsPolicy.touchIdReason(bundleId: "com.apple.mail", host: nil, chat: nil, ttl: 30),
            "Allow Sanctum Hands for 30 seconds in Mail"
        )
        XCTAssertEqual(
            HandsPolicy.touchIdReason(bundleId: "com.example.other", host: nil, chat: nil, ttl: 60),
            "Allow Sanctum Hands for 60 seconds in com.example.other"
        )
        XCTAssertEqual(
            HandsPolicy.touchIdReason(bundleId: "com.example.CustomApp", host: nil, chat: nil, ttl: 45),
            "Allow Sanctum Hands for 45 seconds in com.example.CustomApp"
        )

        // handleArm must never use untrusted localizedName from findRunningPid.
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-f1-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "f", count: 64)
        let uid = getuid()
        let notesId = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "aaaa", instance: "1.1")
        let codeId = ReasonCodeId(
            ids: [7001: notesId],
            pids: ["com.apple.Notes": (7001, "Spoofed Localized App Name")]
        )
        let bio = ReasonCaptureBio()
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: codeId, biometric: bio, ax: ReasonNoopAx(), monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq).status, 200)
        XCTAssertEqual(bio.lastReason, "Allow Sanctum Hands for 60 seconds in Notes")
        XCTAssertFalse(bio.lastReason.contains("Spoofed"))
    }

    func testNormalizeExactChatHardening() {
        // Length boundary: 60 allowed, 61 refused.
        XCTAssertNotNil(HandsPolicy.normalizeExactChat(String(repeating: "a", count: 60)))
        XCTAssertNil(HandsPolicy.normalizeExactChat(String(repeating: "a", count: 61)))

        // Double quotes and typographic double quotes refused.
        for bad in [
            "Book \"Club\"",
            "Book \u{201C}Club\u{201D}",
            "Book \u{201E}Club\u{201F}",
            "Book \u{00AB}Club\u{00BB}",
            "Book \u{FF02}Club",
        ] {
            XCTAssertNil(HandsPolicy.normalizeExactChat(bad), "expected rejection for \(bad)")
        }

        // Control, format (bidi/ZWSP/non-emoji ZWJ), line/paragraph separators, private use, unassigned refused.
        for bad in [
            "Book\u{0085}Club",        // control (C1)
            "Book\u{202E}Club",        // format (RLO bidi override)
            "Book\u{200B}Club",        // format (ZWSP)
            "a\u{200D}b",              // ZWJ between letters
            "1\u{200D}2",              // ZWJ between ASCII digits
            "\u{200D}\u{1F468}",       // leading ZWJ
            "\u{1F468}\u{200D}",       // trailing ZWJ
            "Book\u{2028}Club",        // line separator
            "Book\u{2029}Club",        // paragraph separator
            "Book\u{E000}Club",        // private use
            "Book\u{0378}Club",        // unassigned
        ] {
            XCTAssertNil(HandsPolicy.normalizeExactChat(bad), "expected rejection for \(bad.debugDescription)")
        }

        // Emoji ZWJ sequences and variation selector U+FE0F allowed.
        XCTAssertEqual(
            HandsPolicy.normalizeExactChat("Family \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}"),
            "Family \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}"
        )
        XCTAssertEqual(
            HandsPolicy.normalizeExactChat("Heart \u{2764}\u{FE0F}"),
            "Heart \u{2764}\u{FE0F}"
        )
        XCTAssertEqual(
            HandsPolicy.normalizeExactChat("Spark \u{2764}\u{FE0F}\u{200D}\u{1F525}"),
            "Spark \u{2764}\u{FE0F}\u{200D}\u{1F525}"
        )
    }

    func testNormalizeExactHostLengthAndPunycode() {
        // 80 chars allowed, 81 chars refused.
        let host80 = String(repeating: "a", count: 60) + "." + String(repeating: "b", count: 15) + ".com"
        XCTAssertEqual(host80.count, 80)
        XCTAssertEqual(HandsPolicy.normalizeExactHost(host80), host80)

        let host81 = String(repeating: "a", count: 60) + "." + String(repeating: "b", count: 16) + ".com"
        XCTAssertEqual(host81.count, 81)
        XCTAssertNil(HandsPolicy.normalizeExactHost(host81))

        // Punycode labels starting with xn-- refused regardless of case or label position.
        XCTAssertNil(HandsPolicy.normalizeExactHost("xn--bcher-kva.example.com"))
        XCTAssertNil(HandsPolicy.normalizeExactHost("sub.XN--example.com"))
        XCTAssertNil(HandsPolicy.normalizeExactHost("example.xn--p1ai"))
        XCTAssertEqual(HandsPolicy.normalizeExactHost("my-xn--mid.example.com"), "my-xn--mid.example.com")
    }
}
