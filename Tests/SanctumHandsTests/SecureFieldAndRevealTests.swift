import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct RevealTestCodeId: CodeIdentityProvider {
    let id: AppIdentity
    let pid: Int32
    func inspect(pid: Int32) -> AppIdentity? { pid == self.pid ? id : nil }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? {
        bundleId == id.bundleId ? (pid, "Notes") : nil
    }
}

private struct RevealTestBio: BiometricAuthorizer {
    func authorize(reason: String) -> Bool { true }
}

private final class RevealTestAx: AxBackend, @unchecked Sendable {
    var role: String
    var label: String?
    var identifier: String?
    var autocomplete: String?
    let pid: Int32
    init(pid: Int32, role: String, label: String?, identifier: String? = nil, autocomplete: String? = nil) {
        self.pid = pid
        self.role = role
        self.label = label
        self.identifier = identifier
        self.autocomplete = autocomplete
    }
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
        let check = AxActionCheck(
            elementPid: self.pid,
            role: role,
            subrole: nil,
            domClasses: [],
            identifier: identifier,
            autocomplete: autocomplete,
            label: label
        )
        if case .deny(let r) = verifyTarget(check) {
            return .failure(AxActionFailure(reason: r, helperPid: self.pid))
        }
        return .success(AxActionSuccess(detail: "ok", helperPid: self.pid))
    }
}

final class SecureFieldAndRevealTests: XCTestCase {
    func testAutocompleteMarksElementSecure() {
        for ac in ["current-password", "new-password", "one-time-code", "section-login current-password", "ONE-TIME-CODE"] {
            XCTAssertTrue(
                HandsPolicy.isSecureElement(role: "AXTextField", subrole: nil, autocomplete: ac),
                "expected secure for autocomplete=\(ac)"
            )
            XCTAssertTrue(
                HandsPolicy.isSecureElement(role: "AXGroup", subrole: nil, autocomplete: ac),
                "expected secure even on non-text role for autocomplete=\(ac)"
            )
        }
        XCTAssertFalse(HandsPolicy.isSecureElement(role: "AXTextField", subrole: nil, autocomplete: "username"))
    }

    func testSecretTermsOnTextInputRolesOnlyAndStandaloneOtp() {
        let terms = [
            "Password", "passwd", "Passcode", "PASSPHRASE", "Mot de passe",
            "One-Time Code", "Enter OTP", "user_otp", "Verification Code",
            "Code de vérification", "Security Code", "API Key", "api_key",
            "Secret Key", "Private Key", "Recovery Key",
        ]
        for role in ["AXTextField", "AXTextArea", "AXComboBox"] {
            for term in terms {
                XCTAssertTrue(
                    HandsPolicy.isSecureElement(role: role, subrole: nil, label: term),
                    "expected secure for role=\(role) label=\(term)"
                )
                XCTAssertTrue(
                    HandsPolicy.isSecureElement(role: role, subrole: nil, identifier: term),
                    "expected secure for role=\(role) identifier=\(term)"
                )
            }
        }

        // OTP must be a word of its own, never matching substring inside normal words.
        for benign in ["laptop", "isotope", "photoshop", "stop", "username", "Email address"] {
            XCTAssertFalse(
                HandsPolicy.isSecureElement(role: "AXTextField", subrole: nil, identifier: benign, label: benign),
                "unexpected secure match for \(benign)"
            )
        }

        // Non-text roles should NOT be flagged by label/identifier heuristic alone.
        XCTAssertFalse(HandsPolicy.isSecureElement(role: "AXButton", subrole: nil, label: "Password"))
        XCTAssertFalse(HandsPolicy.isSecureElement(role: "AXStaticText", subrole: nil, label: "Enter password"))
    }

    func testIsRevealControlAndActRefusal() throws {
        for role in ["AXButton", "AXCheckBox", "AXLink", "AXImage", "AXSwitch"] {
            for label in [
                "Show password",
                "Reveal passcode",
                "View passphrase",
                "Afficher le mot de passe",
                "Voir le mot de passe",
                "Montrer le mot de passe",
            ] {
                XCTAssertTrue(
                    HandsPolicy.isRevealControl(role: role, label: label),
                    "expected reveal control for role=\(role) label=\(label)"
                )
            }
        }

        // Non-reveal links/buttons remain allowed.
        XCTAssertFalse(HandsPolicy.isRevealControl(role: "AXLink", label: "Forgot password?"))
        XCTAssertFalse(HandsPolicy.isRevealControl(role: "AXButton", label: "Reset password"))
        XCTAssertFalse(HandsPolicy.isRevealControl(role: "AXButton", label: "Show details"))
        XCTAssertFalse(HandsPolicy.isRevealControl(role: "AXButton", label: "Review password policy"))

        // End-to-end check through HandsService.handleAct.
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("hands-d-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let auditPath = tmp.appendingPathComponent("audit.jsonl").path
        let token = String(repeating: "d", count: 64)
        let uid = getuid()
        let notesId = AppIdentity(bundleId: "com.apple.Notes", teamId: "", isApplePlatform: true, cdhash: "cccc", instance: "1.1")
        let ax = RevealTestAx(pid: 6001, role: "AXButton", label: "Show password")
        let svc = HandsService(
            expectedUid: uid, expectedToken: token, auditLog: AuditLog(path: auditPath),
            codeId: RevealTestCodeId(id: notesId, pid: 6001), biometric: RevealTestBio(), ax: ax, monoNow: { 1_000 }
        )

        let armReq = try JSONSerialization.data(withJSONObject: ["bundle_id": "com.apple.Notes", "ttl_seconds": 60])
        XCTAssertEqual(svc.handle(method: "POST", path: "/hands/arm", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: armReq).status, 200)

        let actReq = try JSONSerialization.data(withJSONObject: ["ref": "@ax1", "action": "click"])
        let rBlocked = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rBlocked.status, 403)
        XCTAssertEqual(rBlocked.body["error"] as? String, DenyReason.secureFieldBlocked.rawValue)

        // "Forgot password?" link remains allowed.
        ax.role = "AXLink"
        ax.label = "Forgot password?"
        let rAllowed = svc.handle(method: "POST", path: "/hands/act", peerUid: uid, peerPid: 10, bearerToken: token, bodyData: actReq)
        XCTAssertEqual(rAllowed.status, 200)
    }
}
