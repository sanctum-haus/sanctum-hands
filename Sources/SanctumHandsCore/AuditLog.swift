import Darwin
import Foundation

public struct AuditEntry: Codable, Sendable {
    public let ts: String
    public let door: String
    public let policySha256: String
    public let leaseId: String?
    public let leaseState: String
    public let callerPid: Int32
    public let callerUid: UInt32
    public let targetBundle: String
    public let targetPid: Int32
    public let targetCdhash: String
    public let axRole: String?
    public let webHost: String?
    public let chatTarget: String?
    /// Only when a chat does not match: the shape of the title bar, never its text.
    public let chatShape: String?
    public let helperPid: Int32?
    public let action: String
    public let decision: String

    public init(
        leaseId: String?,
        leaseState: String,
        callerPid: Int32,
        callerUid: UInt32,
        targetBundle: String,
        targetPid: Int32,
        targetCdhash: String,
        axRole: String?,
        webHost: String? = nil,
        chatTarget: String? = nil,
        chatShape: String? = nil,
        helperPid: Int32? = nil,
        action: String,
        decision: String
    ) {
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        self.ts = iso.string(from: Date())
        self.door = "sanctum-hands"
        self.policySha256 = HandsPolicy.policyHashSHA256
        self.leaseId = leaseId
        self.leaseState = leaseState
        self.callerPid = callerPid
        self.callerUid = callerUid
        self.targetBundle = targetBundle
        self.targetPid = targetPid
        self.targetCdhash = targetCdhash
        self.axRole = axRole
        self.webHost = webHost
        self.chatTarget = chatTarget
        self.chatShape = chatShape
        self.helperPid = helperPid
        self.action = action
        self.decision = decision
    }
}

/// Fail-closed append-only JSONL audit writer (`O_APPEND | O_NOFOLLOW`, mode `0600`).
public final class AuditLog: @unchecked Sendable {
    public let path: String
    private let lock = NSLock()

    public init(path: String) {
        self.path = path
    }

    public func append(_ entry: AuditEntry) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        let parent = (path as NSString).deletingLastPathComponent
        do {
            try FileManager.default.createDirectory(
                atPath: parent,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            return false
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard var data = try? encoder.encode(entry) else {
            return false
        }
        data.append(0x0A)

        let fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
        if fd < 0 {
            return false
        }
        defer { close(fd) }

        var st = stat()
        if fstat(fd, &st) != 0 || (st.st_mode & S_IFMT) != S_IFREG {
            return false
        }
        _ = fchmod(fd, 0o600)

        return data.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            let written = Darwin.write(fd, base, rawBuf.count)
            return written == rawBuf.count
        }
    }
}
