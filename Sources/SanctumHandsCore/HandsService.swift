import Darwin
import Foundation

public struct HandsResponse: @unchecked Sendable {
    public let status: Int
    public let body: [String: Any]

    public init(status: Int, body: [String: Any]) {
        self.status = status
        self.body = body
    }

    public func jsonData() -> Data {
        (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])) ?? Data("{}".utf8)
    }
}

/// Core stateful request dispatcher enforcing every SPEC.md Section 2 invariant
/// and Lean 4 HandsLaw.lean theorem (including origin-locked Safari AXWebArea confinement).
public final class HandsService: @unchecked Sendable {
    private let expectedUid: UInt32
    private let expectedToken: String
    private let auditLog: AuditLog
    private let codeId: CodeIdentityProvider
    private let biometric: BiometricAuthorizer
    private let ax: AxBackend
    private let monoNow: @Sendable () -> UInt64
    private let safariDisableFlagPath: String?
    private let whatsappDisableFlagPath: String?

    private let lock = NSLock()
    private let opLock = NSLock()
    private var activeLease: Lease?
    private var armInProgress = false

    public init(
        expectedUid: UInt32 = getuid(),
        expectedToken: String,
        auditLog: AuditLog,
        codeId: CodeIdentityProvider = LiveCodeIdentityProvider(),
        biometric: BiometricAuthorizer = TouchIDAuthorizer(),
        ax: AxBackend = LiveAxBackend(),
        monoNow: @escaping @Sendable () -> UInt64 = monotonicTimeNs,
        safariDisableFlagPath: String? = nil,
        whatsappDisableFlagPath: String? = nil
    ) {
        self.expectedUid = expectedUid
        self.expectedToken = expectedToken
        self.auditLog = auditLog
        self.codeId = codeId
        self.biometric = biometric
        self.ax = ax
        self.monoNow = monoNow
        self.safariDisableFlagPath = safariDisableFlagPath
        self.whatsappDisableFlagPath = whatsappDisableFlagPath
    }

    private func tokenValid(_ bearer: String?) -> Bool {
        guard let b = bearer, !b.isEmpty, !expectedToken.isEmpty else { return false }
        return HandsPolicy.timingSafeEqual(b, expectedToken)
    }

    private func safariDisabled() -> Bool {
        HandsPolicy.isSafariFlagDisabled(flagPath: safariDisableFlagPath)
    }

    private func whatsappDisabled() -> Bool {
        HandsPolicy.isWhatsAppFlagDisabled(flagPath: whatsappDisableFlagPath)
    }

    private func isVerifiedWebContentPid(_ pid: Int32) -> Bool {
        HandsPolicy.isVerifiedWebContent(codeId.inspect(pid: pid))
    }

    private func currentLeaseState(now: UInt64) -> (state: String, lease: Lease?, remainingSec: Int) {
        guard let l = activeLease else {
            return ("locked", nil, 0)
        }
        if l.revoked {
            return ("revoked", l, 0)
        }
        if now >= l.expiresMonoNs {
            return ("expired", l, 0)
        }
        let remNs = l.expiresMonoNs - now
        return ("armed", l, max(1, Int(remNs / 1_000_000_000)))
    }

    public func handle(
        method: String,
        path: String,
        peerUid: UInt32,
        peerPid: Int32,
        bearerToken: String?,
        bodyData: Data
    ) -> HandsResponse {
        let now = monoNow()

        if method == "GET" && path == "/health" {
            guard peerUid == expectedUid else {
                return HandsResponse(status: 401, body: ["error": "caller_unauthorized"])
            }
            lock.lock()
            let (lState, leaseOpt, rem) = currentLeaseState(now: now)
            lock.unlock()
            var payload: [String: Any] = [
                "status": "ok",
                "bundle_id": "haus.sanctum.hands",
                "transport": "unix_domain_socket",
                "policy_sha256": HandsPolicy.policyHashSHA256,
                "ax_trusted": ax.isAccessibilityTrusted(),
                "lease_state": lState,
                "remaining_seconds": rem,
                "safari_enabled": !safariDisabled(),
                "whatsapp_enabled": !whatsappDisabled(),
                "allowlisted_bundles": HandsPolicy.allowlist.keys.sorted(),
            ]
            if let l = leaseOpt, lState == "armed" {
                var activeInfo: [String: Any] = [
                    "lease_id": l.leaseId,
                    "target_bundle": l.targetId.bundleId,
                    "target_pid": l.targetPid,
                    "target_cdhash_prefix": String(l.targetId.cdhash.prefix(16)),
                    "remaining_seconds": rem,
                    "action_count": l.actionCount,
                    "max_actions": l.maxActions,
                ]
                if let host = l.allowedHost {
                    activeInfo["allowed_host"] = host
                }
                if let chat = l.allowedChat {
                    activeInfo["allowed_chat"] = chat
                }
                payload["active_lease"] = activeInfo
            }
            return HandsResponse(status: 200, body: payload)
        }

        // All /hands/* endpoints require UID match + constant-time Bearer token.
        guard peerUid == expectedUid, tokenValid(bearerToken), let token = bearerToken else {
            return HandsResponse(status: 401, body: ["error": DenyReason.callerUnauthorized.rawValue])
        }
        let callerHash = HandsPolicy.sha256Hex(token)
        let reqObj: [String: Any]
        if bodyData.isEmpty {
            reqObj = [:]
        } else {
            guard let parsed = try? JSONSerialization.jsonObject(with: bodyData),
                  let dict = parsed as? [String: Any]
            else {
                return HandsResponse(status: 400, body: ["error": "invalid_json"])
            }
            reqObj = dict
        }

        switch (method, path) {
        case ("POST", "/hands/arm"):
            return handleArm(peerUid: peerUid, peerPid: peerPid, callerHash: callerHash, req: reqObj, now: now)
        case ("POST", "/hands/disarm"):
            return handleDisarm(peerUid: peerUid, peerPid: peerPid, now: now)
        case ("POST", "/hands/tree"):
            return handleTree(peerUid: peerUid, peerPid: peerPid, callerHash: callerHash, req: reqObj, now: now)
        case ("POST", "/hands/act"):
            return handleAct(peerUid: peerUid, peerPid: peerPid, callerHash: callerHash, req: reqObj, now: now)
        default:
            return HandsResponse(status: 404, body: ["error": "not_found"])
        }
    }

    private func handleArm(
        peerUid: UInt32,
        peerPid: Int32,
        callerHash: String,
        req: [String: Any],
        now: UInt64
    ) -> HandsResponse {
        let bundleReq = (req["bundle_id"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !bundleReq.isEmpty else {
            return HandsResponse(status: 400, body: ["error": "bundle_id_required"])
        }

        // Gate 2: Hardcoded denylist BEFORE anything else.
        if HandsPolicy.isDenylisted(bundleReq) {
            _ = auditLog.append(AuditEntry(
                leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: bundleReq, targetPid: 0, targetCdhash: "", axRole: nil,
                action: "arm", decision: "deny:\(DenyReason.denylistedBundle.rawValue)"
            ))
            return HandsResponse(status: 403, body: ["error": DenyReason.denylistedBundle.rawValue])
        }

        let isSafari = bundleReq == HandsPolicy.safariBundleId
        if isSafari && safariDisabled() {
            _ = auditLog.append(AuditEntry(
                leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: bundleReq, targetPid: 0, targetCdhash: "", axRole: nil,
                action: "arm", decision: "deny:\(DenyReason.safariDisabledByFlag.rawValue)"
            ))
            return HandsResponse(status: 403, body: ["error": DenyReason.safariDisabledByFlag.rawValue])
        }

        let isWhatsApp = bundleReq == HandsPolicy.whatsappBundleId
        if isWhatsApp && whatsappDisabled() {
            _ = auditLog.append(AuditEntry(
                leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: bundleReq, targetPid: 0, targetCdhash: "", axRole: nil,
                action: "arm", decision: "deny:\(DenyReason.whatsappDisabledByFlag.rawValue)"
            ))
            return HandsResponse(status: 403, body: ["error": DenyReason.whatsappDisabledByFlag.rawValue])
        }

        var allowedHost: String?
        if isSafari {
            guard let normHost = HandsPolicy.normalizeExactHost(req["host"] as? String) else {
                _ = auditLog.append(AuditEntry(
                    leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                    targetBundle: bundleReq, targetPid: 0, targetCdhash: "", axRole: nil,
                    action: "arm", decision: "deny:\(DenyReason.webHostRequired.rawValue)"
                ))
                return HandsResponse(status: 400, body: ["error": DenyReason.webHostRequired.rawValue])
            }
            allowedHost = normHost
        }

        var allowedChat: String?
        if isWhatsApp {
            guard let normChat = HandsPolicy.normalizeExactChat(req["chat"] as? String) else {
                _ = auditLog.append(AuditEntry(
                    leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                    targetBundle: bundleReq, targetPid: 0, targetCdhash: "", axRole: nil,
                    action: "arm", decision: "deny:\(DenyReason.chatTargetRequired.rawValue)"
                ))
                return HandsResponse(status: 400, body: ["error": DenyReason.chatTargetRequired.rawValue])
            }
            allowedChat = normChat
        }

        let ttlRaw: Int
        if let num = req["ttl_seconds"] as? NSNumber,
           CFGetTypeID(num) != CFBooleanGetTypeID(),
           !CFNumberIsFloatType(num as CFNumber),
           let v = Int(exactly: num.int64Value)
        {
            ttlRaw = v
        } else {
            ttlRaw = HandsPolicy.defaultTtlSeconds
        }
        let ttl = max(10, min(ttlRaw, HandsPolicy.maxTtlSeconds))

        let resolvedPid: Int32
        if let rawPid = req["pid"] {
            guard let num = rawPid as? NSNumber,
                  CFGetTypeID(num) != CFBooleanGetTypeID(),
                  !CFNumberIsFloatType(num as CFNumber)
            else {
                return HandsResponse(status: 400, body: ["error": "invalid_pid"])
            }
            let int64Val = num.int64Value
            guard int64Val >= 1 && int64Val <= Int64(Int32.max),
                  let pid32 = Int32(exactly: int64Val)
            else {
                return HandsResponse(status: 400, body: ["error": "invalid_pid"])
            }
            resolvedPid = pid32
        } else if let found = codeId.findRunningPid(bundleId: bundleReq) {
            resolvedPid = found.pid
        } else {
            return HandsResponse(status: 404, body: ["error": "target_not_running", "bundle_id": bundleReq])
        }

        guard let liveId = codeId.inspect(pid: resolvedPid), liveId.bundleId == bundleReq else {
            return HandsResponse(status: 403, body: ["error": DenyReason.targetIdentityDrift.rawValue])
        }

        // Gate 3: Signed-identity allowlist check.
        guard HandsPolicy.isAllowlisted(liveId) else {
            _ = auditLog.append(AuditEntry(
                leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: liveId.bundleId, targetPid: resolvedPid, targetCdhash: liveId.cdhash,
                axRole: nil, action: "arm", decision: "deny:\(DenyReason.notAllowlisted.rawValue)"
            ))
            return HandsResponse(status: 403, body: ["error": DenyReason.notAllowlisted.rawValue])
        }

        // Only 1 arm request at a time may wait for Touch ID.
        lock.lock()
        if armInProgress {
            lock.unlock()
            return HandsResponse(status: 409, body: ["error": "arm_in_progress"])
        }
        armInProgress = true
        lock.unlock()
        defer {
            lock.lock()
            armInProgress = false
            lock.unlock()
        }

        // Gate 4: Biometric Touch ID prompt naming target app, host/chat scope, and TTL.
        let reason = HandsPolicy.touchIdReason(
            bundleId: liveId.bundleId,
            host: allowedHost,
            chat: allowedChat,
            ttl: ttl
        )
        guard biometric.authorize(reason: reason) else {
            _ = auditLog.append(AuditEntry(
                leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: liveId.bundleId, targetPid: resolvedPid, targetCdhash: liveId.cdhash,
                axRole: nil, webHost: allowedHost, chatTarget: allowedChat, action: "arm", decision: "deny_biometric"
            ))
            return HandsResponse(status: 403, body: ["error": "biometric_denied"])
        }

        // Re-inspect target process after Touch ID and before storing the lease.
        guard let postAuthId = codeId.inspect(pid: resolvedPid), postAuthId == liveId else {
            _ = auditLog.append(AuditEntry(
                leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: liveId.bundleId, targetPid: resolvedPid, targetCdhash: liveId.cdhash,
                axRole: nil, webHost: allowedHost, chatTarget: allowedChat, action: "arm",
                decision: "deny:\(DenyReason.targetIdentityDrift.rawValue)"
            ))
            return HandsResponse(status: 403, body: ["error": DenyReason.targetIdentityDrift.rawValue])
        }

        let leaseId = UUID().uuidString.lowercased()
        // The time starts now, after the finger, as the question says.
        let expires = monoNow() &+ (UInt64(ttl) &* 1_000_000_000)
        let maxActions: Int
        if isSafari {
            maxActions = HandsPolicy.safariMaxActions
        } else if isWhatsApp {
            maxActions = HandsPolicy.whatsappMaxActions
        } else {
            maxActions = HandsPolicy.defaultMaxActions
        }
        let lease = Lease(
            leaseId: leaseId,
            callerUid: peerUid,
            callerTokenHash: callerHash,
            targetPid: resolvedPid,
            targetId: liveId,
            allowedHost: allowedHost,
            allowedChat: allowedChat,
            maxActions: maxActions,
            actionCount: 0,
            issuedMonoNs: now,
            expiresMonoNs: expires,
            ttlSeconds: ttl,
            revoked: false,
            biometricOk: true
        )

        // Gate 7: Fail-closed audit log BEFORE storing active lease.
        let logged = auditLog.append(AuditEntry(
            leaseId: leaseId, leaseState: "armed", callerPid: peerPid, callerUid: peerUid,
            targetBundle: liveId.bundleId, targetPid: resolvedPid, targetCdhash: liveId.cdhash,
            axRole: nil, webHost: allowedHost, chatTarget: allowedChat, action: "arm", decision: "allow"
        ))
        guard logged else {
            return HandsResponse(status: 500, body: ["error": DenyReason.auditLogUnavailable.rawValue])
        }

        lock.lock()
        let prevPid = activeLease?.targetPid
        activeLease = lease
        lock.unlock()
        if let p = prevPid {
            ax.cleanupTarget(pid: p)
        }

        var respBody: [String: Any] = [
            "ok": true,
            "lease_id": leaseId,
            "target_bundle": liveId.bundleId,
            "target_pid": resolvedPid,
            "target_cdhash": liveId.cdhash,
            "ttl_seconds": ttl,
            "max_actions": maxActions,
            "policy_sha256": HandsPolicy.policyHashSHA256,
        ]
        if let host = allowedHost {
            respBody["allowed_host"] = host
        }
        if let chat = allowedChat {
            respBody["allowed_chat"] = chat
        }
        return HandsResponse(status: 200, body: respBody)
    }

    private func handleDisarm(peerUid: UInt32, peerPid: Int32, now: UInt64) -> HandsResponse {
        lock.lock()
        let prev = activeLease
        if var l = activeLease {
            l.revoked = true
            activeLease = l
        }
        lock.unlock()

        if let p = prev {
            ax.cleanupTarget(pid: p.targetPid)
        }

        _ = auditLog.append(AuditEntry(
            leaseId: prev?.leaseId,
            leaseState: "revoked",
            callerPid: peerPid,
            callerUid: peerUid,
            targetBundle: prev?.targetId.bundleId ?? "",
            targetPid: prev?.targetPid ?? 0,
            targetCdhash: prev?.targetId.cdhash ?? "",
            axRole: nil,
            webHost: prev?.allowedHost,
            chatTarget: prev?.allowedChat,
            action: "disarm",
            decision: "disarm"
        ))
        return HandsResponse(status: 200, body: [
            "ok": true,
            "lease_state": "revoked",
            "disarmed_lease_id": prev?.leaseId ?? "",
            "ts_mono_ns": now,
        ])
    }

    private struct LeaseCheckError: Error {
        let code: Int
        let reason: DenyReason
    }

    private func verifyActiveLease(
        peerUid: UInt32,
        peerPid: Int32,
        callerHash: String,
        axElementPid: Int32?,
        isSecureField: Bool,
        action: String,
        axRole: String?,
        now: UInt64,
        writeAllowAudit: Bool = true
    ) -> Result<Lease, LeaseCheckError> {
        lock.lock()
        let leaseOpt = activeLease
        lock.unlock()

        guard let lease = leaseOpt else {
            _ = auditLog.append(AuditEntry(
                leaseId: nil, leaseState: "locked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: "", targetPid: 0, targetCdhash: "", axRole: axRole,
                action: action, decision: "deny:\(DenyReason.noActiveLease.rawValue)"
            ))
            return .failure(LeaseCheckError(code: 403, reason: .noActiveLease))
        }

        guard let liveId = codeId.inspect(pid: lease.targetPid) else {
            revokeLease(leaseId: lease.leaseId)
            _ = auditLog.append(AuditEntry(
                leaseId: lease.leaseId, leaseState: "revoked", callerPid: peerPid, callerUid: peerUid,
                targetBundle: lease.targetId.bundleId, targetPid: lease.targetPid, targetCdhash: "",
                axRole: axRole, webHost: lease.allowedHost, chatTarget: lease.allowedChat, action: action,
                decision: "deny:\(DenyReason.targetIdentityDrift.rawValue)"
            ))
            return .failure(LeaseCheckError(code: 403, reason: .targetIdentityDrift))
        }

        let elPid = axElementPid ?? lease.targetPid
        let prelimCtx = ActionContext(
            peerUid: peerUid,
            expectedUid: expectedUid,
            tokenValid: true,
            callerTokenHash: callerHash,
            nowMonoNs: now,
            lease: lease,
            livePid: lease.targetPid,
            liveId: liveId,
            axElementPid: elPid,
            safariFlagDisabled: safariDisabled(),
            whatsappFlagDisabled: whatsappDisabled(),
            isVerifiedWebContent: elPid != lease.targetPid ? isVerifiedWebContentPid(elPid) : false,
            inWebArea: true,
            observedOriginOk: true,
            observedChatOk: true,
            actionCount: lease.actionCount,
            isSecureField: isSecureField,
            auditWritable: true
        )
        let prelimDecision = HandsPolicy.evaluate(prelimCtx)
        if case .deny(let reason) = prelimDecision {
            if reason == .targetIdentityDrift || reason == .targetPidDrift
                || reason == .leaseExpired || reason == .safariDisabledByFlag
                || reason == .whatsappDisabledByFlag || reason == .actionBudgetExceeded
            {
                revokeLease(leaseId: lease.leaseId)
            }
            _ = auditLog.append(AuditEntry(
                leaseId: lease.leaseId, leaseState: "denied", callerPid: peerPid, callerUid: peerUid,
                targetBundle: liveId.bundleId, targetPid: lease.targetPid, targetCdhash: liveId.cdhash,
                axRole: axRole, webHost: lease.allowedHost, chatTarget: lease.allowedChat, action: action,
                decision: "deny:\(reason.rawValue)"
            ))
            return .failure(LeaseCheckError(code: 403, reason: reason))
        }

        if writeAllowAudit {
            let logged = auditLog.append(AuditEntry(
                leaseId: lease.leaseId, leaseState: "armed", callerPid: peerPid, callerUid: peerUid,
                targetBundle: liveId.bundleId, targetPid: lease.targetPid, targetCdhash: liveId.cdhash,
                axRole: axRole, webHost: lease.allowedHost, chatTarget: lease.allowedChat, action: action, decision: "allow"
            ))
            guard logged else {
                return .failure(LeaseCheckError(code: 500, reason: .auditLogUnavailable))
            }
        }
        return .success(lease)
    }

    private func revokeLease(leaseId: String) {
        var pidToCleanup: Int32?
        lock.lock()
        if var l = activeLease, l.leaseId == leaseId {
            l.revoked = true
            activeLease = l
            pidToCleanup = l.targetPid
        }
        lock.unlock()
        if let p = pidToCleanup {
            ax.cleanupTarget(pid: p)
        }
    }

    private func makeWebScope(for lease: Lease) -> AxWebScope? {
        guard lease.targetId.bundleId == HandsPolicy.safariBundleId,
              let host = lease.allowedHost
        else {
            return nil
        }
        return AxWebScope(allowedHost: host) { [self] helperPid in
            self.isVerifiedWebContentPid(helperPid)
        }
    }

    private func makeChatScope(for lease: Lease) -> AxChatScope? {
        guard lease.targetId.bundleId == HandsPolicy.whatsappBundleId,
              let chat = lease.allowedChat
        else {
            return nil
        }
        return AxChatScope(allowedChat: chat)
    }

    private func handleTree(
        peerUid: UInt32,
        peerPid: Int32,
        callerHash: String,
        req: [String: Any],
        now: UInt64
    ) -> HandsResponse {
        opLock.lock()
        defer { opLock.unlock() }

        switch verifyActiveLease(
            peerUid: peerUid, peerPid: peerPid, callerHash: callerHash,
            axElementPid: nil, isSecureField: false, action: "tree", axRole: nil,
            now: monoNow(), writeAllowAudit: false
        ) {
        case .failure(let err):
            return HandsResponse(status: err.code, body: ["error": err.reason.rawValue])
        case .success(let lease):
            let maxNodesRaw: Int
            if let num = req["max_nodes"] as? NSNumber,
               CFGetTypeID(num) != CFBooleanGetTypeID(),
               !CFNumberIsFloatType(num as CFNumber),
               let v = Int(exactly: num.int64Value)
            {
                maxNodesRaw = v
            } else {
                maxNodesRaw = 120
            }
            let maxNodes = max(1, min(maxNodesRaw, 400))
            let scope = makeWebScope(for: lease)
            let cScope = makeChatScope(for: lease)
            let treeRes = ax.snapshotTree(pid: lease.targetPid, maxNodes: maxNodes, webScope: scope, chatScope: cScope)

            if let deny = treeRes.denyReason {
                // Any web_origin_mismatch or chat_target_mismatch revokes this lease immediately.
                revokeLease(leaseId: lease.leaseId)
                _ = auditLog.append(AuditEntry(
                    leaseId: lease.leaseId, leaseState: "revoked", callerPid: peerPid, callerUid: peerUid,
                    targetBundle: lease.targetId.bundleId, targetPid: lease.targetPid,
                    targetCdhash: lease.targetId.cdhash, axRole: scope != nil ? "AXWebArea" : "AXWindow",
                    webHost: treeRes.observedHost ?? lease.allowedHost,
                    chatTarget: treeRes.observedChat ?? (deny == .chatTargetMismatch ? "unknown" : lease.allowedChat),
                    chatShape: treeRes.chatShape,
                    helperPid: treeRes.helperPid,
                    action: "tree", decision: "deny:\(deny.rawValue)"
                ))
                var denyBody: [String: Any] = [
                    "error": deny.rawValue,
                    "lease_revoked": true,
                ]
                if scope != nil {
                    denyBody["allowed_host"] = lease.allowedHost ?? ""
                }
                if cScope != nil {
                    denyBody["allowed_chat"] = lease.allowedChat ?? ""
                }
                return HandsResponse(status: 403, body: denyBody)
            }

            // Re-check that this lease is still the active, unrevoked, unexpired lease after snapshotTree.
            let postNow = monoNow()
            lock.lock()
            let postLease = activeLease
            lock.unlock()
            guard let cur = postLease, cur.leaseId == lease.leaseId, !cur.revoked, cur.biometricOk else {
                _ = auditLog.append(AuditEntry(
                    leaseId: lease.leaseId, leaseState: "revoked", callerPid: peerPid, callerUid: peerUid,
                    targetBundle: lease.targetId.bundleId, targetPid: lease.targetPid,
                    targetCdhash: lease.targetId.cdhash, axRole: scope != nil ? "AXWebArea" : nil,
                    webHost: treeRes.observedHost ?? lease.allowedHost,
                    chatTarget: treeRes.observedChat ?? lease.allowedChat,
                    helperPid: treeRes.helperPid,
                    action: "tree", decision: "deny:\(DenyReason.leaseRevoked.rawValue)"
                ))
                return HandsResponse(status: 403, body: ["error": DenyReason.leaseRevoked.rawValue])
            }
            if postNow >= cur.expiresMonoNs {
                revokeLease(leaseId: lease.leaseId)
                _ = auditLog.append(AuditEntry(
                    leaseId: lease.leaseId, leaseState: "revoked", callerPid: peerPid, callerUid: peerUid,
                    targetBundle: lease.targetId.bundleId, targetPid: lease.targetPid,
                    targetCdhash: lease.targetId.cdhash, axRole: scope != nil ? "AXWebArea" : nil,
                    webHost: treeRes.observedHost ?? lease.allowedHost,
                    chatTarget: treeRes.observedChat ?? lease.allowedChat,
                    helperPid: treeRes.helperPid,
                    action: "tree", decision: "deny:\(DenyReason.leaseExpired.rawValue)"
                ))
                return HandsResponse(status: 403, body: ["error": DenyReason.leaseExpired.rawValue])
            }

            // Re-inspect process identity after snapshotTree to prevent mid-snapshot PID reuse / drift.
            guard let postId = codeId.inspect(pid: lease.targetPid), postId == lease.targetId else {
                revokeLease(leaseId: lease.leaseId)
                _ = auditLog.append(AuditEntry(
                    leaseId: lease.leaseId, leaseState: "revoked", callerPid: peerPid, callerUid: peerUid,
                    targetBundle: lease.targetId.bundleId, targetPid: lease.targetPid,
                    targetCdhash: lease.targetId.cdhash, axRole: scope != nil ? "AXWebArea" : nil,
                    webHost: treeRes.observedHost ?? lease.allowedHost,
                    chatTarget: treeRes.observedChat ?? lease.allowedChat,
                    helperPid: treeRes.helperPid,
                    action: "tree", decision: "deny:\(DenyReason.targetIdentityDrift.rawValue)"
                ))
                return HandsResponse(status: 403, body: [
                    "error": DenyReason.targetIdentityDrift.rawValue,
                    "lease_revoked": true,
                ])
            }

            // Fail-closed audit recording verified host/chat + helper PID anchor.
            let logged = auditLog.append(AuditEntry(
                leaseId: lease.leaseId, leaseState: "armed", callerPid: peerPid, callerUid: peerUid,
                targetBundle: lease.targetId.bundleId, targetPid: lease.targetPid,
                targetCdhash: lease.targetId.cdhash, axRole: scope != nil ? "AXWebArea" : nil,
                webHost: treeRes.observedHost ?? lease.allowedHost,
                chatTarget: treeRes.observedChat ?? lease.allowedChat,
                helperPid: treeRes.helperPid,
                action: "tree", decision: "allow"
            ))
            guard logged else {
                return HandsResponse(status: 500, body: ["error": DenyReason.auditLogUnavailable.rawValue])
            }

            let encoded = (try? JSONSerialization.jsonObject(with: JSONEncoder().encode(treeRes.nodes))) ?? []
            var body: [String: Any] = [
                "ok": true,
                "lease_id": lease.leaseId,
                "target_bundle": lease.targetId.bundleId,
                "target_pid": lease.targetPid,
                "nodes": encoded,
            ]
            if let host = treeRes.observedHost ?? lease.allowedHost {
                body["web_host"] = host
            }
            if let chat = treeRes.observedChat ?? lease.allowedChat {
                body["chat_target"] = chat
            }
            if let hp = treeRes.helperPid {
                body["helper_pid"] = hp
            }
            return HandsResponse(status: 200, body: body)
        }
    }

    private func handleAct(
        peerUid: UInt32,
        peerPid: Int32,
        callerHash: String,
        req: [String: Any],
        now: UInt64
    ) -> HandsResponse {
        guard let ref = req["ref"] as? String, !ref.isEmpty,
              let actStr = req["action"] as? String,
              let actKind = AxActionKind(rawValue: actStr)
        else {
            return HandsResponse(status: 400, body: ["error": "ref_and_action_required"])
        }
        guard HandsPolicy.isValidRef(ref) else {
            return HandsResponse(status: 400, body: ["error": "invalid_ref"])
        }
        let value = req["value"] as? String

        opLock.lock()
        defer { opLock.unlock() }

        switch verifyActiveLease(
            peerUid: peerUid, peerPid: peerPid, callerHash: callerHash,
            axElementPid: nil, isSecureField: false, action: "act:\(actKind.rawValue)", axRole: ref,
            now: monoNow(), writeAllowAudit: false
        ) {
        case .failure(let err):
            return HandsResponse(status: err.code, body: ["error": err.reason.rawValue])
        case .success(let lease):
            let scope = makeWebScope(for: lease)
            let cScope = makeChatScope(for: lease)
            let result = ax.performAction(
                pid: lease.targetPid,
                ref: ref,
                action: actKind,
                value: value,
                webScope: scope,
                chatScope: cScope
            ) { check in
                let secure = HandsPolicy.isSecureElement(
                    role: check.role,
                    subrole: check.subrole,
                    domClasses: check.domClasses,
                    identifier: check.identifier,
                    autocomplete: check.autocomplete,
                    label: check.label
                ) || HandsPolicy.isRevealControl(role: check.role, label: check.label)
                guard let liveNow = self.codeId.inspect(pid: lease.targetPid) else {
                    return .deny(.targetIdentityDrift)
                }
                let verifiedHelper = check.elementPid != lease.targetPid
                    ? self.isVerifiedWebContentPid(check.elementPid)
                    : false

                self.lock.lock()
                let currentOpt = self.activeLease
                self.lock.unlock()
                guard let currentLease = currentOpt, currentLease.leaseId == lease.leaseId else {
                    return .deny(.leaseRevoked)
                }

                let ctx = ActionContext(
                    peerUid: peerUid,
                    expectedUid: self.expectedUid,
                    tokenValid: true,
                    callerTokenHash: callerHash,
                    nowMonoNs: self.monoNow(),
                    lease: currentLease,
                    livePid: lease.targetPid,
                    liveId: liveNow,
                    axElementPid: check.elementPid,
                    safariFlagDisabled: self.safariDisabled(),
                    whatsappFlagDisabled: self.whatsappDisabled(),
                    isVerifiedWebContent: verifiedHelper,
                    inWebArea: check.inWebArea,
                    observedOriginOk: check.observedOriginOk,
                    observedChatOk: check.observedChatOk,
                    actionCount: currentLease.actionCount,
                    isSecureField: secure,
                    auditWritable: true
                )
                let decision = HandsPolicy.evaluate(ctx)
                guard decision == .allow else {
                    return decision
                }

                // Gate 7: Fail-closed audit log BEFORE executing AX call (records host/chat + helper PID).
                let logged = self.auditLog.append(AuditEntry(
                    leaseId: lease.leaseId,
                    leaseState: "armed",
                    callerPid: peerPid,
                    callerUid: peerUid,
                    targetBundle: liveNow.bundleId,
                    targetPid: lease.targetPid,
                    targetCdhash: liveNow.cdhash,
                    axRole: check.role,
                    webHost: check.observedHost ?? lease.allowedHost,
                    chatTarget: check.observedChat ?? lease.allowedChat,
                    helperPid: check.elementPid != lease.targetPid ? check.elementPid : nil,
                    action: "act:\(actKind.rawValue)",
                    decision: "allow"
                ))
                guard logged else {
                    return .deny(.auditLogUnavailable)
                }

                // Directly before the Accessibility action, under the state lock:
                // re-read activeLease, verify same leaseId, not revoked, not expired, actionCount < maxActions,
                // and reserve actionCount before the action runs.
                self.lock.lock()
                guard var fresh = self.activeLease, fresh.leaseId == lease.leaseId else {
                    self.lock.unlock()
                    return .deny(.leaseRevoked)
                }
                if fresh.revoked || !fresh.biometricOk {
                    self.lock.unlock()
                    return .deny(.leaseRevoked)
                }
                if self.monoNow() >= fresh.expiresMonoNs {
                    self.lock.unlock()
                    return .deny(.leaseExpired)
                }
                if fresh.actionCount >= fresh.maxActions {
                    self.lock.unlock()
                    return .deny(.actionBudgetExceeded)
                }
                fresh.actionCount += 1
                self.activeLease = fresh
                self.lock.unlock()
                return .allow
            }
            switch result {
            case .success(let ok):
                var respBody: [String: Any] = [
                    "ok": true,
                    "lease_id": lease.leaseId,
                    "detail": ok.detail,
                ]
                if let host = ok.observedHost ?? lease.allowedHost {
                    respBody["web_host"] = host
                }
                if let chat = ok.observedChat ?? lease.allowedChat {
                    respBody["chat_target"] = chat
                }
                return HandsResponse(status: 200, body: respBody)
            case .failure(let fail):
                let revoking = fail.reason == .webOriginMismatch
                    || fail.reason == .safariChromeEscape
                    || fail.reason == .chatTargetMismatch
                    || fail.reason == .whatsappDisabledByFlag
                    || fail.reason == .targetIdentityDrift
                    || fail.reason == .targetPidDrift
                    || fail.reason == .safariDisabledByFlag
                    || fail.reason == .actionBudgetExceeded
                if revoking {
                    revokeLease(leaseId: lease.leaseId)
                } else if fail.reason == .leaseExpired {
                    revokeLease(leaseId: lease.leaseId)
                }
                _ = auditLog.append(AuditEntry(
                    leaseId: lease.leaseId,
                    leaseState: revoking ? "revoked" : "denied",
                    callerPid: peerPid,
                    callerUid: peerUid,
                    targetBundle: lease.targetId.bundleId,
                    targetPid: lease.targetPid,
                    targetCdhash: lease.targetId.cdhash,
                    axRole: ref,
                    webHost: fail.observedHost ?? lease.allowedHost,
                    chatTarget: fail.observedChat ?? lease.allowedChat,
                    helperPid: fail.helperPid,
                    action: "act:\(actKind.rawValue)",
                    decision: "deny:\(fail.reason.rawValue)"
                ))
                let statusCode = fail.reason == .auditLogUnavailable ? 500 : 403
                var errBody: [String: Any] = ["error": fail.reason.rawValue]
                if revoking {
                    errBody["lease_revoked"] = true
                }
                return HandsResponse(status: statusCode, body: errBody)
            }
        }
    }
}

/// POSIX `AF_UNIX` HTTP-over-socket server with `getpeereid` + `LOCAL_PEERPID` authentication.
public final class UnixSocketServer: @unchecked Sendable {
    public let socketPath: String
    private let service: HandsService
    private let stateLock = NSLock()
    private static let umaskLock = NSLock()
    private let connectionSlots = DispatchSemaphore(value: 8)
    /// A whole request must arrive in this time, so that a slow sender cannot keep a slot.
    private let requestSeconds: Double
    private var listenFd: Int32 = -1
    private var running = false

    public init(socketPath: String, service: HandsService, requestSeconds: Double = 15) {
        self.socketPath = socketPath
        self.service = service
        self.requestSeconds = requestSeconds
    }

    private func isRunning() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running
    }

    private func currentListenFd() -> Int32 {
        stateLock.lock()
        defer { stateLock.unlock() }
        return listenFd
    }

    public func start() throws {
        let parent = (socketPath as NSString).deletingLastPathComponent
        var parentSt = stat()
        var parentExisted = false
        if lstat(parent, &parentSt) == 0 {
            parentExisted = true
        } else if errno == ENOENT {
            try FileManager.default.createDirectory(
                atPath: parent,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            guard lstat(parent, &parentSt) == 0 else {
                let e = errno
                throw NSError(domain: "SanctumHands", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "lstat() on socket parent failed"])
            }
        } else {
            let e = errno
            throw NSError(domain: "SanctumHands", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "lstat() on socket parent failed"])
        }

        // Parent must be a real directory (not a symlink) owned by this user.
        guard (parentSt.st_mode & S_IFMT) == S_IFDIR, parentSt.st_uid == getuid() else {
            throw NSError(domain: "SanctumHands", code: Int(EACCES), userInfo: [NSLocalizedDescriptionKey: "unsafe socket parent directory"])
        }

        if !parentExisted {
            _ = chmod(parent, 0o700)
        } else if (parent as NSString).lastPathComponent == "hands" {
            // Dedicated Hands socket directory stays strictly owner-only (0700).
            // Never tighten a pre-existing shared directory (~/.sanctum/run can be 0770, shared with a service user).
            _ = chmod(parent, 0o700)
        } else if (parentSt.st_mode & 0o007) != 0 {
            _ = chmod(parent, parentSt.st_mode & ~mode_t(0o007))
        }
        unlink(socketPath)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: "SanctumHands", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket() failed"])
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            close(fd)
            throw NSError(domain: "SanctumHands", code: 2, userInfo: [NSLocalizedDescriptionKey: "socket path too long"])
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for i in 0..<pathBytes.count {
                buf[i] = pathBytes[i]
            }
            buf[pathBytes.count] = 0
        }

        Self.umaskLock.lock()
        let oldUmask = umask(0o177)
        let bindRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        let bindErrno = errno
        _ = umask(oldUmask)
        Self.umaskLock.unlock()

        guard bindRes == 0 else {
            close(fd)
            throw NSError(domain: "SanctumHands", code: Int(bindErrno), userInfo: [NSLocalizedDescriptionKey: "bind() failed"])
        }
        _ = chmod(socketPath, 0o600)

        guard listen(fd, 16) == 0 else {
            let e = errno
            close(fd)
            throw NSError(domain: "SanctumHands", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "listen() failed"])
        }

        stateLock.lock()
        listenFd = fd
        running = true
        stateLock.unlock()
    }

    private func configureClientSocket(_ clientFd: Int32) {
        var one: Int32 = 1
        _ = setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(clientFd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    public func serveOnce() {
        let fd = currentListenFd()
        guard fd >= 0 else { return }
        let clientFd = accept(fd, nil, nil)
        guard clientFd >= 0 else { return }
        configureClientSocket(clientFd)
        defer { close(clientFd) }
        handleConnection(clientFd)
    }

    public func serveForever() {
        let queue = DispatchQueue.global(qos: .userInitiated)
        while isRunning() && currentListenFd() >= 0 {
            connectionSlots.wait()
            if !isRunning() {
                connectionSlots.signal()
                break
            }
            let fd = currentListenFd()
            guard fd >= 0 else {
                connectionSlots.signal()
                break
            }
            let clientFd = accept(fd, nil, nil)
            if clientFd < 0 {
                connectionSlots.signal()
                if !isRunning() { break }
                usleep(50_000)
                continue
            }
            configureClientSocket(clientFd)
            queue.async { [self] in
                defer {
                    close(clientFd)
                    self.connectionSlots.signal()
                }
                self.handleConnection(clientFd)
            }
        }
    }

    public func stop() {
        stateLock.lock()
        running = false
        let fd = listenFd
        listenFd = -1
        stateLock.unlock()
        if fd >= 0 {
            close(fd)
        }
        unlink(socketPath)
    }

    private enum ContentLengthParse {
        case absent
        case valid(Int)
        case invalid
        case tooLarge
    }

    private func handleConnection(_ fd: Int32) {
        var peerUid: uid_t = UInt32.max
        var peerGid: gid_t = UInt32.max
        guard getpeereid(fd, &peerUid, &peerGid) == 0 else {
            writeHttp(fd, HandsResponse(status: 401, body: ["error": "peer_cred_unavailable"]))
            return
        }

        var peerPid: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        _ = getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPid, &pidLen)

        let maxHeaderBytes = 16384
        let maxBodyBytes = 65536
        let sepData = Data("\r\n\r\n".utf8)

        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        var headerSep: Range<Data.Index>?
        let deadline = DispatchTime.now() + requestSeconds
        var expectedBodyLen = 0

        while true {
            if DispatchTime.now() >= deadline { break }
            if let sep = headerSep {
                let bodyHave = raw.count - sep.upperBound
                if bodyHave >= expectedBodyLen { break }
                let remaining = expectedBodyLen - bodyHave
                let toRead = min(buf.count, remaining)
                let n = Darwin.read(fd, &buf, toRead)
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if n == 0 { break }
                raw.append(contentsOf: buf[0..<n])
            } else {
                if raw.count >= maxHeaderBytes { break }
                let n = Darwin.read(fd, &buf, min(buf.count, maxHeaderBytes - raw.count))
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if n == 0 { break }
                raw.append(contentsOf: buf[0..<n])
                if let sep = raw.range(of: sepData) {
                    headerSep = sep
                    guard let headerText = String(data: raw[..<sep.lowerBound], encoding: .utf8) else {
                        writeHttp(fd, HandsResponse(status: 400, body: ["error": "malformed_http"]))
                        return
                    }
                    switch parseContentLength(headerText) {
                    case .absent:
                        expectedBodyLen = 0
                    case .valid(let cl):
                        expectedBodyLen = cl
                    case .invalid:
                        writeHttp(fd, HandsResponse(status: 400, body: ["error": "invalid_content_length"]))
                        return
                    case .tooLarge:
                        writeHttp(fd, HandsResponse(status: 413, body: ["error": "payload_too_large"]))
                        return
                    }
                    if expectedBodyLen > maxBodyBytes {
                        writeHttp(fd, HandsResponse(status: 413, body: ["error": "payload_too_large"]))
                        return
                    }
                    if raw.count - sep.upperBound >= expectedBodyLen {
                        break
                    }
                }
            }
        }

        guard let sep = headerSep,
              let headerText = String(data: raw[..<sep.lowerBound], encoding: .utf8)
        else {
            writeHttp(fd, HandsResponse(status: 400, body: ["error": "malformed_http"]))
            return
        }

        let bodyHave = raw.count - sep.upperBound
        guard bodyHave >= expectedBodyLen else {
            writeHttp(fd, HandsResponse(status: 400, body: ["error": "truncated_body"]))
            return
        }

        let lines = headerText.components(separatedBy: "\r\n")
        let reqParts = (lines.first ?? "").split(separator: " ")
        guard reqParts.count >= 2 else {
            writeHttp(fd, HandsResponse(status: 400, body: ["error": "malformed_request_line"]))
            return
        }
        let method = String(reqParts[0])
        let path = String(reqParts[1])

        var bearer: String?
        var hasOrigin = false
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if k == "authorization", v.lowercased().hasPrefix("bearer ") {
                bearer = String(v.dropFirst(7)).trimmingCharacters(in: .whitespaces)
            } else if k == "origin" || (k == "sec-fetch-site" && v.lowercased() == "cross-site") {
                hasOrigin = true
            }
        }
        if hasOrigin {
            writeHttp(fd, HandsResponse(status: 403, body: ["error": "cross_origin_forbidden"]))
            return
        }

        let body = Data(raw[sep.upperBound..<(sep.upperBound + expectedBodyLen)])
        let resp = service.handle(
            method: method,
            path: path,
            peerUid: peerUid,
            peerPid: peerPid,
            bearerToken: bearer,
            bodyData: body
        )
        writeHttp(fd, resp)
    }

    private func parseContentLength(_ headers: String) -> ContentLengthParse {
        var result: ContentLengthParse = .absent
        for line in headers.components(separatedBy: "\r\n").dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            if k == "content-length" {
                if case .absent = result {
                    let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    guard !v.isEmpty, v.allSatisfy({ $0 >= "0" && $0 <= "9" }) else {
                        return .invalid
                    }
                    guard let n = Int(v) else {
                        return .tooLarge
                    }
                    if n > 65536 {
                        return .tooLarge
                    }
                    result = .valid(n)
                } else {
                    return .invalid
                }
            }
        }
        return result
    }

    private func statusText(for code: Int) -> String {
        switch code {
        case 200: return "OK"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 409: return "Conflict"
        case 413: return "Payload Too Large"
        case 500: return "Internal Server Error"
        default: return "Error"
        }
    }

    private func writeHttp(_ fd: Int32, _ resp: HandsResponse) {
        let body = resp.jsonData()
        let reason = statusText(for: resp.status)
        let header = "HTTP/1.1 \(resp.status) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var out = Data(header.utf8)
        out.append(body)
        out.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var sent = 0
            let total = rawBuf.count
            while sent < total {
                let n = Darwin.write(fd, base.advanced(by: sent), total - sent)
                if n > 0 {
                    sent += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    }
}
