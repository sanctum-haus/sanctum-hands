import CryptoKit
import Darwin
import Foundation

public enum DenyReason: String, Codable, Sendable, Equatable, Error {
    case callerUnauthorized = "caller_unauthorized"
    case denylistedBundle = "denylisted_bundle"
    case notAllowlisted = "not_allowlisted"
    case safariDisabledByFlag = "safari_disabled_by_flag"
    case whatsappDisabledByFlag = "whatsapp_disabled_by_flag"
    case noActiveLease = "lease_required"
    case leaseRevoked = "lease_revoked"
    case leaseExpired = "lease_expired"
    case leaseCallerMismatch = "lease_caller_mismatch"
    case targetPidDrift = "target_pid_drift"
    case targetIdentityDrift = "target_identity_drift"
    case actionBudgetExceeded = "action_budget_exceeded"
    case axElementPidEscape = "ax_element_pid_escape"
    case webHostRequired = "web_host_required"
    case safariChromeEscape = "safari_chrome_escape"
    case webOriginMismatch = "web_origin_mismatch"
    case chatTargetRequired = "chat_target_required"
    case chatTargetMismatch = "chat_target_mismatch"
    case secureFieldBlocked = "secure_field_blocked"
    case auditLogUnavailable = "audit_log_unavailable"
}

public enum Decision: Equatable, Sendable {
    case allow
    case deny(DenyReason)
}

public enum AllowedSigner: Equatable, Sendable {
    case applePlatform
    case teamId(String)

    public var label: String {
        switch self {
        case .applePlatform: return "APPLE_PLATFORM"
        case .teamId(let t): return "TEAM:\(t)"
        }
    }
}

public struct AppIdentity: Codable, Equatable, Sendable {
    public let bundleId: String
    public let teamId: String
    public let isApplePlatform: Bool
    public let isAppleGenericSigned: Bool
    public let cdhash: String
    public let instance: String

    public init(
        bundleId: String,
        teamId: String,
        isApplePlatform: Bool,
        isAppleGenericSigned: Bool? = nil,
        cdhash: String,
        instance: String = ""
    ) {
        self.bundleId = bundleId
        self.teamId = teamId
        self.isApplePlatform = isApplePlatform
        self.isAppleGenericSigned = isAppleGenericSigned ?? isApplePlatform
        self.cdhash = cdhash
        self.instance = instance
    }
}

public struct Lease: Codable, Equatable, Sendable {
    public let leaseId: String
    public let callerUid: UInt32
    public let callerTokenHash: String
    public let targetPid: Int32
    public let targetId: AppIdentity
    public let allowedHost: String?
    public let allowedChat: String?
    public let maxActions: Int
    public var actionCount: Int
    public let issuedMonoNs: UInt64
    public let expiresMonoNs: UInt64
    public let ttlSeconds: Int
    public var revoked: Bool
    public let biometricOk: Bool

    public init(
        leaseId: String,
        callerUid: UInt32,
        callerTokenHash: String,
        targetPid: Int32,
        targetId: AppIdentity,
        allowedHost: String? = nil,
        allowedChat: String? = nil,
        maxActions: Int = HandsPolicy.defaultMaxActions,
        actionCount: Int = 0,
        issuedMonoNs: UInt64,
        expiresMonoNs: UInt64,
        ttlSeconds: Int,
        revoked: Bool = false,
        biometricOk: Bool = true
    ) {
        self.leaseId = leaseId
        self.callerUid = callerUid
        self.callerTokenHash = callerTokenHash
        self.targetPid = targetPid
        self.targetId = targetId
        self.allowedHost = allowedHost
        self.allowedChat = allowedChat
        self.maxActions = maxActions
        self.actionCount = actionCount
        self.issuedMonoNs = issuedMonoNs
        self.expiresMonoNs = expiresMonoNs
        self.ttlSeconds = ttlSeconds
        self.revoked = revoked
        self.biometricOk = biometricOk
    }
}

public struct ActionContext: Sendable {
    public let peerUid: UInt32
    public let expectedUid: UInt32
    public let tokenValid: Bool
    public let callerTokenHash: String
    public let nowMonoNs: UInt64
    public let lease: Lease?
    public let livePid: Int32
    public let liveId: AppIdentity
    public let axElementPid: Int32
    public let safariFlagDisabled: Bool
    public let whatsappFlagDisabled: Bool
    public let isVerifiedWebContent: Bool
    public let inWebArea: Bool
    public let observedOriginOk: Bool
    public let observedChatOk: Bool
    public let actionCount: Int
    public let isSecureField: Bool
    public let auditWritable: Bool

    public init(
        peerUid: UInt32,
        expectedUid: UInt32,
        tokenValid: Bool,
        callerTokenHash: String,
        nowMonoNs: UInt64,
        lease: Lease?,
        livePid: Int32,
        liveId: AppIdentity,
        axElementPid: Int32,
        safariFlagDisabled: Bool = false,
        whatsappFlagDisabled: Bool = false,
        isVerifiedWebContent: Bool = false,
        inWebArea: Bool = true,
        observedOriginOk: Bool = true,
        observedChatOk: Bool = true,
        actionCount: Int = 0,
        isSecureField: Bool,
        auditWritable: Bool
    ) {
        self.peerUid = peerUid
        self.expectedUid = expectedUid
        self.tokenValid = tokenValid
        self.callerTokenHash = callerTokenHash
        self.nowMonoNs = nowMonoNs
        self.lease = lease
        self.livePid = livePid
        self.liveId = liveId
        self.axElementPid = axElementPid
        self.safariFlagDisabled = safariFlagDisabled
        self.whatsappFlagDisabled = whatsappFlagDisabled
        self.isVerifiedWebContent = isVerifiedWebContent
        self.inWebArea = inWebArea
        self.observedOriginOk = observedOriginOk
        self.observedChatOk = observedChatOk
        self.actionCount = actionCount
        self.isSecureField = isSecureField
        self.auditWritable = auditWritable
    }
}

public enum HandsPolicy {
    public static let defaultTtlSeconds = 60
    public static let maxTtlSeconds = 180
    public static let defaultMaxActions = 100
    public static let safariMaxActions = 30
    public static let whatsappMaxActions = 20
    public static let safariBundleId = "com.apple.Safari"
    public static let whatsappBundleId = "net.whatsapp.WhatsApp"
    public static let webContentBundleId = "com.apple.WebKit.WebContent"

    /// Hardcoded defense-in-depth denylist (SPEC.md Section 2, Gate 2).
    /// System Settings, password managers, shells, automation editors, and XPC file panels
    /// are unconditionally refused even if ever added to an allowlist.
    public static let denylistExact: Set<String> = [
        "com.apple.systempreferences",
        "com.apple.SystemSettings",
        "com.apple.keychainaccess",
        "com.apple.SecurityAgent",
        "com.apple.Passwords",
        "com.apple.ScriptEditor2",
        "com.apple.shortcuts",
        "com.apple.Automator",
        "com.apple.finder",
        "com.apple.Terminal",
        "com.googlecode.iterm2",
        "com.mitchellh.ghostty",
        "com.apple.Spotlight",
        "com.apple.appkit.xpc.openAndSavePanelService",
        "com.apple.loginwindow",
        "com.apple.AuthKitUI",
    ]

    public static let denylistPrefixes: [String] = [
        "com.1password.",
        "com.agilebits.onepassword",
        "dev.warp.",
    ]

    private static let pwLock = NSLock()

    /// Resolve the current user's home directory from `getpwuid(getuid())` rather than `$HOME`.
    public static func currentUserHomeDirectory() -> String? {
        pwLock.lock()
        defer { pwLock.unlock() }
        guard let pw = getpwuid(getuid()), let dirPtr = pw.pointee.pw_dir else {
            return nil
        }
        let path = String(cString: dirPtr)
        return path.isEmpty ? nil : path
    }

    /// Read the bearer token using `open(O_RDONLY | O_NOFOLLOW)` + `fstat` on the same descriptor:
    /// regular file, owned by `expectedUid`, zero group/other permission bits, at most 4096 bytes.
    public static func readTokenFile(at path: String, expectedUid: uid_t = getuid()) -> String? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0 else { return nil }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        guard st.st_uid == expectedUid else { return nil }
        guard (st.st_mode & 0o077) == 0 else { return nil }
        guard st.st_size >= 0, st.st_size <= 4096 else { return nil }

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4097)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 { break }
            if data.count + n > 4096 {
                return nil
            }
            data.append(contentsOf: buf[0..<n])
        }

        guard let text = String(data: data, encoding: .utf8) else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.count >= 32 ? trimmed : nil
    }

    public static func touchIdReason(
        bundleId: String,
        host: String? = nil,
        chat: String? = nil,
        ttl: Int
    ) -> String {
        let appName = knownAppNames[bundleId] ?? bundleId
        var scope = ""
        if let h = host, !h.isEmpty {
            scope += ", only on \(h)"
        }
        if let c = chat, !c.isEmpty {
            scope += ", only in the chat \"\(c)\""
        }
        return "Allow Sanctum Hands for \(ttl) seconds in \(appName)\(scope)"
    }

    public static func isValidRef(_ ref: String) -> Bool {
        let bytes = Array(ref.utf8)
        guard bytes.count >= 4 && bytes.count <= 7 else { return false }
        guard bytes[0] == 0x40, bytes[1] == 0x61, bytes[2] == 0x78 else { return false }
        for i in 3..<bytes.count {
            if bytes[i] < 0x30 || bytes[i] > 0x39 {
                return false
            }
        }
        return true
    }

    public static func redactedOrigin(_ urlString: String?) -> String {
        guard let raw = urlString?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let comps = URLComponents(string: raw),
              let scheme = comps.scheme?.lowercased(),
              !scheme.isEmpty
        else {
            return "unknown"
        }
        if scheme == "file" {
            return "file://"
        }
        guard let host = comps.host?.lowercased(), !host.isEmpty else {
            return "unknown"
        }
        return "\(scheme)://\(host)"
    }

    public static func defaultSafariDisableFlagPath() -> String {
        let home = currentUserHomeDirectory() ?? ""
        return "\(home)/.sanctum/config/hands-disable-safari"
    }

    public static func isSafariFlagDisabled(flagPath: String? = nil) -> Bool {
        if ProcessInfo.processInfo.environment["SANCTUM_HANDS_DISABLE_SAFARI"] == "1" {
            return true
        }
        if flagPath == nil && currentUserHomeDirectory() == nil {
            return true
        }
        let path = flagPath ?? defaultSafariDisableFlagPath()
        return FileManager.default.fileExists(atPath: path)
    }

    public static func defaultWhatsAppDisableFlagPath() -> String {
        let home = currentUserHomeDirectory() ?? ""
        return "\(home)/.sanctum/config/hands-disable-whatsapp"
    }

    public static func isWhatsAppFlagDisabled(flagPath: String? = nil) -> Bool {
        if ProcessInfo.processInfo.environment["SANCTUM_HANDS_DISABLE_WHATSAPP"] == "1" {
            return true
        }
        if flagPath == nil && currentUserHomeDirectory() == nil {
            return true
        }
        let path = flagPath ?? defaultWhatsAppDisableFlagPath()
        return FileManager.default.fileExists(atPath: path)
    }

    private static let forbiddenChatQuoteScalars: Set<UInt32> = [
        0x0022, // "
        0x00AB, // «
        0x00BB, // »
        0x201C, // “
        0x201D, // ”
        0x201E, // „
        0x201F, // ‟
        0x301D, // 〝
        0x301E, // 〞
        0x301F, // 〟
        0xFF02, // ＂
    ]

    private static func isEmojiScalar(_ scalar: Unicode.Scalar) -> Bool {
        !scalar.isASCII && scalar.properties.isEmoji
    }

    /// Normalize and validate an exact WhatsApp target chat name (no empty strings, quotes,
    /// control/format/separator/private-use/surrogate/unassigned scalars, or wildcards).
    public static func normalizeExactChat(_ raw: String?) -> String? {
        guard let trimmed = raw?
            .precomposedStringWithCanonicalMapping
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed.count <= 60
        else {
            return nil
        }
        if trimmed.contains("*") {
            return nil
        }
        let scalars = Array(trimmed.unicodeScalars)
        for i in 0..<scalars.count {
            let scalar = scalars[i]
            if forbiddenChatQuoteScalars.contains(scalar.value) {
                return nil
            }
            if scalar.value == 0xFE0F {
                continue
            }
            if scalar.value == 0x200D {
                let hasPrevEmoji: Bool
                if i > 0 && isEmojiScalar(scalars[i - 1]) {
                    hasPrevEmoji = true
                } else if i >= 2 && scalars[i - 1].value == 0xFE0F && isEmojiScalar(scalars[i - 2]) {
                    hasPrevEmoji = true
                } else {
                    hasPrevEmoji = false
                }
                let hasNextEmoji = (i + 1 < scalars.count) && isEmojiScalar(scalars[i + 1])
                if hasPrevEmoji && hasNextEmoji {
                    continue
                }
                return nil
            }
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator,
                 .privateUse, .surrogate, .unassigned:
                return nil
            default:
                break
            }
        }
        return trimmed
    }

    /// Apps put invisible direction marks around a name that they show. They are not part of it.
    private static func withoutOuterDirectionMarks(_ text: String?) -> String? {
        let marks: Set<UInt32> = [0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x2066, 0x2067, 0x2068, 0x2069]
        guard let text else { return nil }
        var s = Substring(text.trimmingCharacters(in: .whitespacesAndNewlines)).unicodeScalars
        while let f = s.first, marks.contains(f.value) { s.removeFirst() }
        while let l = s.last, marks.contains(l.value) { s.removeLast() }
        return String(s)
    }

    /// Strict exact chat name equality (NFC, case-insensitive, trimmed; never substring or wildcard).
    public static func matchesExactChat(observed: String?, allowedChat: String?) -> Bool {
        guard let expected = normalizeExactChat(allowedChat),
              let actual = normalizeExactChat(withoutOuterDirectionMarks(observed))
        else {
            return false
        }
        return actual.lowercased() == expected.lowercased()
    }

    public static func isDenylisted(_ bundleId: String) -> Bool {
        let lower = bundleId.lowercased()
        if denylistExact.contains(where: { $0.lowercased() == lower }) {
            return true
        }
        return denylistPrefixes.contains(where: { lower.hasPrefix($0.lowercased()) })
    }

    public static func isAllowlisted(_ identity: AppIdentity) -> Bool {
        if isDenylisted(identity.bundleId) {
            return false
        }
        guard let rule = allowlist[identity.bundleId] else {
            return false
        }
        guard !identity.cdhash.isEmpty else {
            return false
        }
        switch rule {
        case .applePlatform:
            return identity.isApplePlatform
        case .teamId(let expected):
            return identity.isApplePlatform
                || (identity.isAppleGenericSigned && !expected.isEmpty && identity.teamId == expected)
        }
    }

    public static func isVerifiedWebContent(_ identity: AppIdentity?) -> Bool {
        guard let id = identity else { return false }
        if isDenylisted(id.bundleId) {
            return false
        }
        return id.isApplePlatform
            && id.bundleId == webContentBundleId
            && !id.cdhash.isEmpty
    }

    /// Normalize and validate an exact public HTTPS DNS hostname (no wildcards, schemes,
    /// ports, paths, IPs, localhost, or LAN suffixes).
    public static func normalizeExactHost(_ raw: String?) -> String? {
        guard var host = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !host.isEmpty
        else {
            return nil
        }
        if host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty, host.count <= 80 else { return nil }
        if host.contains("://") || host.contains("/") || host.contains(":")
            || host.contains("*") || host.contains("?") || host.contains("#")
            || host.contains("@") || host.contains(" ")
        {
            return nil
        }
        if host == "localhost" || host.hasSuffix(".localhost") || host.hasSuffix(".local")
            || host.hasSuffix(".internal") || host.hasSuffix(".ts.net") || host.hasSuffix(".lan")
        {
            return nil
        }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return nil }
        // Reject numeric IPv4 literals (all labels purely digits).
        if labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isNumber) }) {
            return nil
        }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return nil }
            guard !label.hasPrefix("-"), !label.hasSuffix("-") else { return nil }
            guard !label.hasPrefix("xn--") else { return nil }
            for ch in label {
                let ok = (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || ch == "-"
                if !ok { return nil }
            }
        }
        return host
    }

    /// Extract normalized host from an `https://` URL string, returning nil for non-HTTPS or malformed URLs.
    public static func extractHttpsHost(from urlString: String?) -> String? {
        guard let raw = urlString?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let comps = URLComponents(string: raw),
              comps.scheme?.lowercased() == "https",
              let host = comps.host
        else {
            return nil
        }
        return normalizeExactHost(host)
    }

    /// Strict exact-host equality check (no subdomain wildcards).
    public static func matchesExactHttpsOrigin(urlString: String?, allowedHost: String?) -> Bool {
        guard let expected = normalizeExactHost(allowedHost),
              let actual = extractHttpsHost(from: urlString)
        else {
            return false
        }
        return actual == expected
    }

    private static let secureTextInputRoles: Set<String> = [
        "AXTextField",
        "AXTextArea",
        "AXComboBox",
    ]

    private static let secureAutocompleteTokens: [String] = [
        "current-password",
        "new-password",
        "one-time-code",
    ]

    private static let secureFieldTerms: [String] = [
        "password",
        "passwd",
        "passcode",
        "passphrase",
        "mot de passe",
        "one-time",
        "verification code",
        "code de vérification",
        "security code",
        "api key",
        "secret key",
        "private key",
        "recovery key",
    ]

    private static func splitWords(_ text: String) -> [String] {
        text.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init)
    }

    private static func containsSecretFieldHint(_ raw: String?) -> Bool {
        guard let raw = raw, !raw.isEmpty else { return false }
        let lower = raw.precomposedStringWithCanonicalMapping.lowercased()
        let spaced = lower.replacingOccurrences(of: "_", with: " ").replacingOccurrences(of: "-", with: " ")
        for term in secureFieldTerms {
            if lower.contains(term) || spaced.contains(term) {
                return true
            }
        }
        if splitWords(lower).contains("otp") {
            return true
        }
        return false
    }

    public static func isSecureElement(
        role: String,
        subrole: String?,
        domClasses: [String] = [],
        identifier: String? = nil,
        autocomplete: String? = nil,
        label: String? = nil
    ) -> Bool {
        if role == "AXSecureTextField" || subrole == "AXSecureTextField" {
            return true
        }
        if let sr = subrole?.lowercased(), sr.contains("password") || sr.contains("secure") {
            return true
        }
        for cls in domClasses {
            let l = cls.lowercased()
            if l.contains("password") || l.contains("passcode") || l.contains("otp") {
                return true
            }
        }
        if let ac = autocomplete?.lowercased() {
            for token in secureAutocompleteTokens {
                if ac.contains(token) {
                    return true
                }
            }
        }
        if secureTextInputRoles.contains(role) {
            if containsSecretFieldHint(identifier) || containsSecretFieldHint(label) {
                return true
            }
        }
        return false
    }

    private static let revealControlRoles: Set<String> = [
        "AXButton",
        "AXCheckBox",
        "AXLink",
        "AXImage",
        "AXSwitch",
        "AXToggleButton",
    ]

    private static let revealActionWords: Set<String> = [
        "show",
        "reveal",
        "view",
        "afficher",
        "voir",
        "montrer",
    ]

    private static let revealSecretTerms: [String] = [
        "password",
        "passcode",
        "passphrase",
        "mot de passe",
    ]

    public static func isRevealControl(role: String, label: String?) -> Bool {
        let roleMatches = revealControlRoles.contains(role) || role.lowercased().contains("switch")
        guard roleMatches, let raw = label, !raw.isEmpty else {
            return false
        }
        let lower = raw.precomposedStringWithCanonicalMapping.lowercased()
        let spaced = lower.replacingOccurrences(of: "_", with: " ").replacingOccurrences(of: "-", with: " ")
        let words = splitWords(lower)
        let hasAction = words.contains(where: { revealActionWords.contains($0) })
        guard hasAction else { return false }
        return revealSecretTerms.contains(where: { lower.contains($0) || spaced.contains($0) })
    }

    /// Deterministic SHA-256 of compiled policy rules (Cilghal diagnostic invariant).
    public static var policyHashSHA256: String {
        let denySorted = denylistExact.sorted().joined(separator: ",")
        let prefSorted = denylistPrefixes.sorted().joined(separator: ",")
        let allowSorted = allowlist.keys.sorted().map { "\($0)=\(allowlist[$0]!.label)" }.joined(separator: ",")
        let canonical = "deny=\(denySorted)|pref=\(prefSorted)|allow=\(allowSorted)|max_ttl=\(maxTtlSeconds)|safari_origin_lock=exact_https_webarea|safari_max_actions=\(safariMaxActions)|whatsapp_chat_lock=exact_active_chat|whatsapp_max_actions=\(whatsappMaxActions)"
        let digest = SHA256.hash(data: Data(canonical.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Exact fail-closed evaluator matching constitution/HandsLaw.lean (13 theorems).
    public static func evaluate(_ ctx: ActionContext) -> Decision {
        if ctx.peerUid != ctx.expectedUid || !ctx.tokenValid {
            return .deny(.callerUnauthorized)
        }
        if isDenylisted(ctx.liveId.bundleId) {
            return .deny(.denylistedBundle)
        }
        if !isAllowlisted(ctx.liveId) {
            return .deny(.notAllowlisted)
        }
        let isSafari = ctx.liveId.bundleId == safariBundleId
        if isSafari && ctx.safariFlagDisabled {
            return .deny(.safariDisabledByFlag)
        }
        let isWhatsApp = ctx.liveId.bundleId == whatsappBundleId
        if isWhatsApp && ctx.whatsappFlagDisabled {
            return .deny(.whatsappDisabledByFlag)
        }
        guard let lease = ctx.lease else {
            return .deny(.noActiveLease)
        }
        if lease.revoked || !lease.biometricOk {
            return .deny(.leaseRevoked)
        }
        if ctx.nowMonoNs >= lease.expiresMonoNs {
            return .deny(.leaseExpired)
        }
        if lease.callerUid != ctx.peerUid || lease.callerTokenHash != ctx.callerTokenHash {
            return .deny(.leaseCallerMismatch)
        }
        if ctx.livePid != lease.targetPid {
            return .deny(.targetPidDrift)
        }
        if ctx.liveId != lease.targetId {
            return .deny(.targetIdentityDrift)
        }
        if ctx.actionCount >= lease.maxActions {
            return .deny(.actionBudgetExceeded)
        }
        if ctx.axElementPid != lease.targetPid && !(isSafari && ctx.isVerifiedWebContent) {
            return .deny(.axElementPidEscape)
        }
        if isSafari && normalizeExactHost(lease.allowedHost) == nil {
            return .deny(.webHostRequired)
        }
        if isSafari && !ctx.inWebArea {
            return .deny(.safariChromeEscape)
        }
        if isSafari && !ctx.observedOriginOk {
            return .deny(.webOriginMismatch)
        }
        if isWhatsApp && normalizeExactChat(lease.allowedChat) == nil {
            return .deny(.chatTargetRequired)
        }
        if isWhatsApp && !ctx.observedChatOk {
            return .deny(.chatTargetMismatch)
        }
        if ctx.isSecureField {
            return .deny(.secureFieldBlocked)
        }
        if !ctx.auditWritable {
            return .deny(.auditLogUnavailable)
        }
        return .allow
    }

    public static func sha256Hex(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func timingSafeEqual(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        if ab.count != bb.count {
            return false
        }
        var diff: UInt8 = 0
        for i in 0..<ab.count {
            diff |= ab[i] ^ bb[i]
        }
        return diff == 0
    }
}
