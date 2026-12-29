/// The apps that Sanctum Hands may use, each with its signer (SPEC.md Section 2, Gate 3).
///
/// This is the only source file that differs between the public version and the version of a
/// house. The denylist in Policy.swift wins over this list. Safari always needs an exact HTTPS
/// host, and WhatsApp an exact chat.
extension HandsPolicy {
    public static let allowlist: [String: AllowedSigner] = [
        "com.apple.dt.Xcode": .teamId("59GAB85EFG"),
        "com.apple.mail": .applePlatform,
        "com.apple.Notes": .applePlatform,
        "com.apple.Safari": .applePlatform,
        "net.whatsapp.WhatsApp": .teamId("57T9237FN3"),
    ]

    /// The names in the Touch ID question. They are written here, because a program can give
    /// itself any name. An app without a name here is shown with its bundle identifier.
    public static let knownAppNames: [String: String] = [
        "com.apple.dt.Xcode": "Xcode",
        "com.apple.mail": "Mail",
        "com.apple.Notes": "Notes",
        "com.apple.Safari": "Safari",
        "net.whatsapp.WhatsApp": "WhatsApp",
    ]
}
