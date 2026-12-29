import Darwin
import Foundation
import SanctumHandsCore
import XCTest

private struct SockTestCodeId: CodeIdentityProvider {
    func inspect(pid: Int32) -> AppIdentity? { nil }
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? { nil }
}

private struct SockTestBio: BiometricAuthorizer {
    func authorize(reason: String) -> Bool { false }
}

private struct SockTestAx: AxBackend {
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
        .failure(AxActionFailure(reason: .noActiveLease))
    }
}

final class SocketServerHardeningTests: XCTestCase {
    private static func connectUnix(_ sockPath: String) throws -> Int32 {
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
        guard rc == 0 else {
            close(fd)
            throw NSError(domain: "Test", code: Int(errno))
        }
        return fd
    }

    private static func sendAndRead(sockPath: String, raw: String, halfCloseWrite: Bool = false) throws -> String {
        let fd = try connectUnix(sockPath)
        defer { close(fd) }
        let data = Data(raw.utf8)
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var sent = 0
            while sent < rawBuf.count {
                let n = Darwin.write(fd, base.advanced(by: sent), rawBuf.count - sent)
                if n <= 0 { break }
                sent += n
            }
        }
        if halfCloseWrite {
            shutdown(fd, SHUT_WR)
        }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n <= 0 { break }
            out.append(contentsOf: buf[0..<n])
        }
        return String(data: out, encoding: .utf8) ?? ""
    }

    func testStartRefusesSymlinkParentAndRestoresUmask() throws {
        let base = URL(fileURLWithPath: "/tmp/sh-h1-\(getpid())-\(Int.random(in: 1000...9999))")
        let realDir = base.appendingPathComponent("real")
        let linkDir = base.appendingPathComponent("link")
        try FileManager.default.createDirectory(at: realDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }
        try FileManager.default.createSymbolicLink(atPath: linkDir.path, withDestinationPath: realDir.path)

        let token = String(repeating: "h", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: base.appendingPathComponent("audit.jsonl").path),
            codeId: SockTestCodeId(),
            biometric: SockTestBio(),
            ax: SockTestAx()
        )

        // Symlink parent directory must be refused by start().
        let badServer = UnixSocketServer(socketPath: linkDir.appendingPathComponent("hands.sock").path, service: svc)
        XCTAssertThrowsError(try badServer.start())

        // Valid owned directory: socket is 0600 and process umask is restored.
        let prevMask = umask(0o022)
        defer { _ = umask(prevMask) }
        let goodPath = realDir.appendingPathComponent("hands.sock").path
        let goodServer = UnixSocketServer(socketPath: goodPath, service: svc)
        try goodServer.start()
        defer { goodServer.stop() }

        let maskAfter = umask(0o022)
        XCTAssertEqual(maskAfter, 0o022, "start() must restore previous umask")

        var st = stat()
        XCTAssertEqual(lstat(goodPath, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)
    }

    func testSlowSenderLosesItsConnection() throws {
        signal(SIGPIPE, SIG_IGN)
        let base = URL(fileURLWithPath: "/tmp/sh-h2-\(getpid())-\(Int.random(in: 1000...9999))")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }

        let sockPath = base.appendingPathComponent("hands.sock").path
        let token = String(repeating: "i", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: base.appendingPathComponent("audit.jsonl").path),
            codeId: SockTestCodeId(),
            biometric: SockTestBio(),
            ax: SockTestAx()
        )
        let server = UnixSocketServer(socketPath: sockPath, service: svc, requestSeconds: 0.5)
        try server.start()
        defer { server.stop() }
        DispatchQueue.global().async { server.serveOnce() }
        let fd = try Self.connectUnix(sockPath)
        defer { close(fd) }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        let started = Date()
        var answered = false
        // 1 byte each 0.1 s: each read is fast enough, the whole request never ends.
        while Date().timeIntervalSince(started) < 4, !answered {
            _ = "G".withCString { Darwin.write(fd, $0, 1) }
            usleep(100_000)
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            answered = poll(&p, 1, 0) > 0
        }
        XCTAssertTrue(answered, "the server must end a request that does not arrive in time")
        XCTAssertLessThan(Date().timeIntervalSince(started), 3)
    }

    func testContentLengthTruncatedBodyAndInvalidJson() throws {
        signal(SIGPIPE, SIG_IGN)
        let base = URL(fileURLWithPath: "/tmp/sh-h2-\(getpid())-\(Int.random(in: 1000...9999))")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }

        let sockPath = base.appendingPathComponent("hands.sock").path
        let token = String(repeating: "i", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: base.appendingPathComponent("audit.jsonl").path),
            codeId: SockTestCodeId(),
            biometric: SockTestBio(),
            ax: SockTestAx()
        )
        let server = UnixSocketServer(socketPath: sockPath, service: svc)
        try server.start()
        defer { server.stop() }

        DispatchQueue.global().async {
            server.serveForever()
        }
        usleep(20_000)

        // Negative Content-Length -> 400
        let rNeg = try Self.sendAndRead(
            sockPath: sockPath,
            raw: "POST /hands/tree HTTP/1.1\r\nAuthorization: Bearer \(token)\r\nContent-Length: -5\r\n\r\n"
        )
        XCTAssertTrue(rNeg.contains("HTTP/1.1 400"), rNeg)

        // Non-numeric Content-Length -> 400
        let rNan = try Self.sendAndRead(
            sockPath: sockPath,
            raw: "POST /hands/tree HTTP/1.1\r\nAuthorization: Bearer \(token)\r\nContent-Length: nope\r\n\r\n"
        )
        XCTAssertTrue(rNan.contains("HTTP/1.1 400"), rNan)

        // Content-Length > 65536 -> 413
        let rTooBig = try Self.sendAndRead(
            sockPath: sockPath,
            raw: "POST /hands/tree HTTP/1.1\r\nAuthorization: Bearer \(token)\r\nContent-Length: 65537\r\n\r\n"
        )
        XCTAssertTrue(rTooBig.contains("HTTP/1.1 413"), rTooBig)

        // Body shorter than announced Content-Length -> 400
        let rShort = try Self.sendAndRead(
            sockPath: sockPath,
            raw: "POST /hands/tree HTTP/1.1\r\nAuthorization: Bearer \(token)\r\nContent-Length: 50\r\n\r\n{\"a\":1}",
            halfCloseWrite: true
        )
        XCTAssertTrue(rShort.contains("HTTP/1.1 400"), rShort)

        // Non-empty non-object JSON bodies -> 400 {"error": "invalid_json"}
        for badBody in ["[1,2,3]", "\"hello\"", "123", "{not-json"] {
            let rBad = try Self.sendAndRead(
                sockPath: sockPath,
                raw: "POST /hands/tree HTTP/1.1\r\nAuthorization: Bearer \(token)\r\nContent-Length: \(badBody.utf8.count)\r\n\r\n\(badBody)"
            )
            XCTAssertTrue(rBad.contains("HTTP/1.1 400"), rBad)
            XCTAssertTrue(rBad.contains("\"invalid_json\""), rBad)
        }
    }

    func testConnectionCapAllowsAtMostEightActiveAndQueuesNinth() throws {
        signal(SIGPIPE, SIG_IGN)
        let base = URL(fileURLWithPath: "/tmp/sh-h3-\(getpid())-\(Int.random(in: 1000...9999))")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }

        let sockPath = base.appendingPathComponent("hands.sock").path
        let token = String(repeating: "j", count: 64)
        let svc = HandsService(
            expectedUid: getuid(),
            expectedToken: token,
            auditLog: AuditLog(path: base.appendingPathComponent("audit.jsonl").path),
            codeId: SockTestCodeId(),
            biometric: SockTestBio(),
            ax: SockTestAx()
        )
        let server = UnixSocketServer(socketPath: sockPath, service: svc)
        try server.start()
        defer { server.stop() }

        DispatchQueue.global().async {
            server.serveForever()
        }
        usleep(20_000)

        // Open 8 connections and send incomplete headers so all 8 worker slots stay occupied.
        var heldFds: [Int32] = []
        defer {
            for fd in heldFds { close(fd) }
        }
        let partial = Data("GET /health HTTP/1.1\r\n".utf8)
        for _ in 0..<8 {
            let fd = try Self.connectUnix(sockPath)
            partial.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress!, $0.count) }
            heldFds.append(fd)
        }
        usleep(80_000)

        // 9th connection must wait in the listen queue until one of the 8 finishes.
        final class StateBox: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            private var response = ""
            func finish(_ resp: String) {
                lock.lock()
                response = resp
                done = true
                lock.unlock()
            }
            func isDone() -> Bool {
                lock.lock()
                defer { lock.unlock() }
                return done
            }
            func getResponse() -> String {
                lock.lock()
                defer { lock.unlock() }
                return response
            }
        }
        let ninthState = StateBox()
        let ninthDone = expectation(description: "9th connection completed after slot freed")
        DispatchQueue.global().async {
            let resp = (try? Self.sendAndRead(sockPath: sockPath, raw: "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")) ?? ""
            ninthState.finish(resp)
            ninthDone.fulfill()
        }

        usleep(120_000)
        XCTAssertFalse(ninthState.isDone(), "9th connection should wait while 8 connections are active")

        // Release one slot by closing the first held socket.
        close(heldFds.removeFirst())
        wait(for: [ninthDone], timeout: 5.0)
        XCTAssertTrue(ninthState.getResponse().contains("200 OK"), ninthState.getResponse())
    }
}
