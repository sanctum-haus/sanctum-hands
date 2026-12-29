import Darwin
import Foundation
import SanctumHandsCore

// Never die on SIGPIPE when a peer (e.g. SwiftBar 0.3s health probe) closes early.
signal(SIGPIPE, SIG_IGN)

guard let home = HandsPolicy.currentUserHomeDirectory() else {
    fputs("sanctum-handsd: refusing to start — could not resolve home directory from getpwuid\n", stderr)
    exit(78)
}

let socketPath = "\(home)/.sanctum/run/hands/sanctum-hands.sock"
let tokenFile = "\(home)/.sanctum/secrets/sanctum-hands.token"
let auditPath = "\(home)/.openclaw/logs/sanctum-hands-access.jsonl"

guard let token = HandsPolicy.readTokenFile(at: tokenFile) else {
    fputs("sanctum-handsd: refusing to start — missing or unsafe token at \(tokenFile)\n", stderr)
    exit(78)
}

let auditLog = AuditLog(path: auditPath)
let service = HandsService(expectedToken: token, auditLog: auditLog)
let server = UnixSocketServer(socketPath: socketPath, service: service)

do {
    try server.start()
    fputs("sanctum-handsd: listening on \(socketPath) (policy=\(HandsPolicy.policyHashSHA256.prefix(12)))\n", stderr)
    server.serveForever()
} catch {
    fputs("sanctum-handsd: fatal: \(error)\n", stderr)
    exit(1)
}
