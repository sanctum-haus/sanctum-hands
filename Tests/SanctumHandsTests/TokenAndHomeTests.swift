import Darwin
import Foundation
import SanctumHandsCore
import XCTest

final class TokenAndHomeTests: XCTestCase {
    func testCurrentUserHomeDirectoryUsesPwUidNotHomeEnv() {
        let originalHome = getenv("HOME").map { String(cString: $0) }
        defer {
            if let orig = originalHome {
                setenv("HOME", orig, 1)
            } else {
                unsetenv("HOME")
            }
        }

        let pwHome = getpwuid(getuid()).flatMap { $0.pointee.pw_dir }.map { String(cString: $0) }
        XCTAssertNotNil(pwHome)

        setenv("HOME", "/tmp/spoofed-home-\(UUID().uuidString)", 1)
        let resolved = HandsPolicy.currentUserHomeDirectory()
        XCTAssertEqual(resolved, pwHome)
    }

    func testReadTokenFileValidatesTypeOwnerModeAndSize() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("hands-tok-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let tokenValue = String(repeating: "a", count: 64)
        let validPath = tmp.appendingPathComponent("good.token").path
        try "\(tokenValue)\n".write(toFile: validPath, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(validPath, 0o600), 0)

        // Valid 0600 regular file owned by current user
        XCTAssertEqual(HandsPolicy.readTokenFile(at: validPath), tokenValue)

        // Wrong owner rejected
        XCTAssertNil(HandsPolicy.readTokenFile(at: validPath, expectedUid: getuid() &+ 1))

        // Group or other bits rejected
        for badMode: mode_t in [0o640, 0o620, 0o610, 0o604, 0o602, 0o601, 0o644] {
            XCTAssertEqual(chmod(validPath, badMode), 0)
            XCTAssertNil(HandsPolicy.readTokenFile(at: validPath), "expected rejection for mode \(String(badMode, radix: 8))")
        }
        XCTAssertEqual(chmod(validPath, 0o600), 0)

        // Symlink rejected (O_NOFOLLOW)
        let linkPath = tmp.appendingPathComponent("link.token").path
        try FileManager.default.createSymbolicLink(atPath: linkPath, withDestinationPath: validPath)
        XCTAssertNil(HandsPolicy.readTokenFile(at: linkPath))

        // Directory rejected
        XCTAssertNil(HandsPolicy.readTokenFile(at: tmp.path))

        // Exactly 4096 bytes allowed, 4097 bytes rejected
        let exactPath = tmp.appendingPathComponent("exact.token").path
        let exactContent = tokenValue + String(repeating: " ", count: 4096 - tokenValue.count)
        try exactContent.write(toFile: exactPath, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(exactPath, 0o600), 0)
        XCTAssertEqual(HandsPolicy.readTokenFile(at: exactPath), tokenValue)

        let overPath = tmp.appendingPathComponent("over.token").path
        let overContent = tokenValue + String(repeating: " ", count: 4097 - tokenValue.count)
        try overContent.write(toFile: overPath, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(overPath, 0o600), 0)
        XCTAssertNil(HandsPolicy.readTokenFile(at: overPath))
    }
}
