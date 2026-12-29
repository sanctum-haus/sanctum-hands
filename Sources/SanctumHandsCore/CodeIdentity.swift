import AppKit
import Darwin
import Foundation
import Security

public protocol CodeIdentityProvider: Sendable {
    func inspect(pid: Int32) -> AppIdentity?
    func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)?
}

/// Live macOS `Security.framework` code-signature inspector (`SecCodeCopyGuestWithAttributes`).
public struct LiveCodeIdentityProvider: CodeIdentityProvider {
    public init() {}

    public func findRunningPid(bundleId: String) -> (pid: Int32, appName: String)? {
        let apps = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
        guard let first = apps.first, first.processIdentifier > 0 else {
            return nil
        }
        return (first.processIdentifier, first.localizedName ?? bundleId)
    }

    /// Read process start time from `proc_pidinfo(PROC_PIDTBSDINFO)` as `"seconds.microseconds"`.
    public static func processInstance(pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let rc = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard rc == size else { return nil }
        return "\(info.pbi_start_tvsec).\(info.pbi_start_tvusec)"
    }

    public func inspect(pid: Int32) -> AppIdentity? {
        guard pid > 0 else { return nil }
        guard let startBefore = Self.processInstance(pid: pid) else {
            return nil
        }
        let attrs: NSDictionary = [kSecGuestAttributePid as String: NSNumber(value: pid)]
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs, SecCSFlags(), &guest) == errSecSuccess,
              let code = guest
        else {
            return nil
        }

        // Verify the dynamic signature is still valid on the running process.
        guard SecCodeCheckValidity(code, SecCSFlags(), nil) == errSecSuccess else {
            return nil
        }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess,
              let sc = staticCode
        else {
            return nil
        }

        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        guard SecCodeCopySigningInformation(sc, flags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any]
        else {
            return nil
        }

        let identifier = (info[kSecCodeInfoIdentifier as String] as? String) ?? ""
        let teamId = (info[kSecCodeInfoTeamIdentifier as String] as? String) ?? ""
        let cdhashData = info[kSecCodeInfoUnique as String] as? Data
        let cdhash = cdhashData?.map { String(format: "%02x", $0) }.joined() ?? ""

        // Check Apple platform binary requirement (`anchor apple`).
        var appleReq: SecRequirement?
        let isApplePlatform: Bool
        if SecRequirementCreateWithString("anchor apple" as CFString, SecCSFlags(), &appleReq) == errSecSuccess,
           let req = appleReq
        {
            isApplePlatform = SecCodeCheckValidity(code, SecCSFlags(), req) == errSecSuccess
        } else {
            isApplePlatform = false
        }

        // Check Apple-rooted distribution/developer signature (`anchor apple generic`, e.g. Xcode 59GAB85EFG).
        var genericReq: SecRequirement?
        let isAppleGeneric: Bool
        if isApplePlatform {
            isAppleGeneric = true
        } else if SecRequirementCreateWithString("anchor apple generic" as CFString, SecCSFlags(), &genericReq) == errSecSuccess,
                  let greq = genericReq
        {
            isAppleGeneric = SecCodeCheckValidity(code, SecCSFlags(), greq) == errSecSuccess
        } else {
            isAppleGeneric = false
        }

        guard let startAfter = Self.processInstance(pid: pid), startAfter == startBefore else {
            return nil
        }
        guard !identifier.isEmpty, !cdhash.isEmpty else {
            return nil
        }
        return AppIdentity(
            bundleId: identifier,
            teamId: teamId,
            isApplePlatform: isApplePlatform,
            isAppleGenericSigned: isAppleGeneric,
            cdhash: cdhash,
            instance: startAfter
        )
    }
}
