import ApplicationServices
import Foundation

public struct AxNodeSnapshot: Codable, Sendable {
    public let ref: String
    public let role: String
    public let subrole: String?
    public let title: String
    public let value: String
    public let identifier: String
    public let enabled: Bool
    public let pid: Int32
    public let secureRedacted: Bool

    public init(
        ref: String,
        role: String,
        subrole: String?,
        title: String,
        value: String = "",
        identifier: String,
        enabled: Bool,
        pid: Int32,
        secureRedacted: Bool
    ) {
        self.ref = ref
        self.role = role
        self.subrole = subrole
        self.title = title
        self.value = value
        self.identifier = identifier
        self.enabled = enabled
        self.pid = pid
        self.secureRedacted = secureRedacted
    }
}

public enum AxActionKind: String, Codable, Sendable {
    case click
    case press
    case setValue = "set_value"
    case focus
    case select
}

public struct AxWebScope: Sendable {
    public let allowedHost: String
    public let verifyHelperPid: @Sendable (Int32) -> Bool

    public init(allowedHost: String, verifyHelperPid: @escaping @Sendable (Int32) -> Bool) {
        self.allowedHost = allowedHost
        self.verifyHelperPid = verifyHelperPid
    }
}

public struct AxChatScope: Sendable {
    public let allowedChat: String

    public init(allowedChat: String) {
        self.allowedChat = allowedChat
    }
}

public struct AxTreeResult: Sendable {
    public let nodes: [AxNodeSnapshot]
    public let observedHost: String?
    public let observedChat: String?
    public let helperPid: Int32?
    public let denyReason: DenyReason?
    public let chatShape: String?

    public init(
        nodes: [AxNodeSnapshot],
        observedHost: String? = nil,
        observedChat: String? = nil,
        helperPid: Int32? = nil,
        denyReason: DenyReason? = nil,
        chatShape: String? = nil
    ) {
        self.nodes = nodes
        self.observedHost = observedHost
        self.observedChat = observedChat
        self.helperPid = helperPid
        self.denyReason = denyReason
        self.chatShape = chatShape
    }
}

public struct WhatsAppHeaderCandidate: Equatable, Sendable {
    public let x: CGFloat
    public let y: CGFloat
    public let width: CGFloat
    public let height: CGFloat
    public let text: String
    public let part: WhatsAppPart

    public init(x: CGFloat, y: CGFloat, width: CGFloat = 0, height: CGFloat = 0, text: String, part: WhatsAppPart = .other) {
        self.x = x
        self.y = y
        self.width = width
        self.height = height
        self.text = text
        self.part = part
    }
}

/// What WhatsApp itself calls an element. A message or a name of a chat cannot change these.
public enum WhatsAppPart: String, Equatable, Sendable {
    case headerButton = "NavigationBar_HeaderViewButton"
    case headerTitle = "NavigationBar_TitleLabel"
    case messageList = "ChatMessagesTableView"
    case other

    public init(identifier: String?) {
        self = identifier.flatMap(WhatsAppPart.init(rawValue:)) ?? .other
    }
}

public struct AxActionCheck: Sendable {
    public let elementPid: Int32
    public let role: String
    public let subrole: String?
    public let domClasses: [String]
    public let identifier: String?
    public let autocomplete: String?
    public let label: String?
    public let inWebArea: Bool
    public let observedOriginOk: Bool
    public let observedHost: String?
    public let observedChatOk: Bool
    public let observedChat: String?

    public init(
        elementPid: Int32,
        role: String,
        subrole: String?,
        domClasses: [String] = [],
        identifier: String? = nil,
        autocomplete: String? = nil,
        label: String? = nil,
        inWebArea: Bool = true,
        observedOriginOk: Bool = true,
        observedHost: String? = nil,
        observedChatOk: Bool = true,
        observedChat: String? = nil
    ) {
        self.elementPid = elementPid
        self.role = role
        self.subrole = subrole
        self.domClasses = domClasses
        self.identifier = identifier
        self.autocomplete = autocomplete
        self.label = label
        self.inWebArea = inWebArea
        self.observedOriginOk = observedOriginOk
        self.observedHost = observedHost
        self.observedChatOk = observedChatOk
        self.observedChat = observedChat
    }
}

public struct AxActionSuccess: Sendable {
    public let detail: String
    public let helperPid: Int32
    public let observedHost: String?
    public let observedChat: String?

    public init(detail: String, helperPid: Int32, observedHost: String? = nil, observedChat: String? = nil) {
        self.detail = detail
        self.helperPid = helperPid
        self.observedHost = observedHost
        self.observedChat = observedChat
    }
}

public struct AxActionFailure: Error, Sendable {
    public let reason: DenyReason
    public let helperPid: Int32?
    public let observedHost: String?
    public let observedChat: String?

    public init(reason: DenyReason, helperPid: Int32? = nil, observedHost: String? = nil, observedChat: String? = nil) {
        self.reason = reason
        self.helperPid = helperPid
        self.observedHost = observedHost
        self.observedChat = observedChat
    }
}

public protocol AxBackend: Sendable {
    func isAccessibilityTrusted() -> Bool
    func snapshotTree(pid: Int32, maxNodes: Int, webScope: AxWebScope?, chatScope: AxChatScope?) -> AxTreeResult
    func performAction(
        pid: Int32,
        ref: String,
        action: AxActionKind,
        value: String?,
        webScope: AxWebScope?,
        chatScope: AxChatScope?,
        verifyTarget: (AxActionCheck) -> Decision
    ) -> Result<AxActionSuccess, AxActionFailure>
    func cleanupTarget(pid: Int32)
}

private struct StoredAxRef {
    let element: AXUIElement
    let topWebArea: AXUIElement?
    let enclosingWebArea: AXUIElement?
    let inWebArea: Bool
    let inChatScope: Bool
}

/// Native macOS `ApplicationServices` AXUIElement driver.
/// Never executes AppleScript; re-checks `AXUIElementGetPid`, `AXURL` origin confinement
/// (for Safari AXWebArea leases), and `isSecureElement` immediately before every action.
public final class LiveAxBackend: AxBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var lastRefs: [String: StoredAxRef] = [:]

    private static let skippedContainerRoles: Set<String> = [
        "AXMenuBar",
        "AXToolbar",
    ]

    private static let interactiveRoles: Set<String> = [
        "AXButton",
        "AXCheckBox",
        "AXRadioButton",
        "AXTextField",
        "AXSecureTextField",
        "AXTextArea",
        "AXPopUpButton",
        "AXComboBox",
        "AXLink",
        "AXTab",
        "AXMenuButton",
        "AXIncrementor",
        "AXSlider",
    ]

    private static let landmarkRoles: Set<String> = [
        "AXWindow",
        "AXWebArea",
        "AXSheet",
        "AXDialog",
        "AXHeading",
    ]

    private static let nativeExtraInteractiveRoles: Set<String> = [
        "AXMenuBarItem",
        "AXMenuItem",
        "AXRow",
        "AXCell",
        "AXDisclosureTriangle",
    ]

    public init() {}

    public func isAccessibilityTrusted() -> Bool {
        AXIsProcessTrusted()
    }

    public func cleanupTarget(pid: Int32) {
        lock.lock()
        lastRefs = [:]
        lock.unlock()
        if pid > 0 {
            let appEl = AXUIElementCreateApplication(pid)
            _ = AXUIElementSetAttributeValue(appEl, "AXEnhancedUserInterface" as CFString, kCFBooleanFalse)
        }
    }

    private func copyString(_ el: AXUIElement, _ attr: String) -> String? {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &val) == .success else { return nil }
        return val as? String
    }

    private func copyUrlString(_ el: AXUIElement) -> String? {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXURLAttribute as CFString, &val) == .success,
              let unwrapped = val
        else { return nil }
        if let u = unwrapped as? URL {
            return u.absoluteString
        }
        if let s = unwrapped as? String {
            return s
        }
        return nil
    }

    private func copyStringArray(_ el: AXUIElement, _ attr: String) -> [String] {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &val) == .success,
              let arr = val as? [String]
        else { return [] }
        return arr
    }

    private func copyValueString(_ el: AXUIElement) -> String {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXValueAttribute as CFString, &val) == .success,
              let unwrapped = val
        else { return "" }
        if let s = unwrapped as? String { return s }
        if let n = unwrapped as? NSNumber { return n.stringValue }
        return ""
    }

    private func copyBool(_ el: AXUIElement, _ attr: String) -> Bool {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &val) == .success else { return true }
        return (val as? Bool) ?? true
    }

    private func copyElement(_ el: AXUIElement, _ attr: String) -> AXUIElement? {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &val) == .success,
              let unwrapped = val,
              CFGetTypeID(unwrapped) == AXUIElementGetTypeID()
        else { return nil }
        return unsafeDowncast(unwrapped, to: AXUIElement.self)
    }

    private func copyChildren(_ el: AXUIElement) -> [AXUIElement] {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &val) == .success,
              let arr = val as? [AXUIElement]
        else { return [] }
        return arr
    }

    private func copyEffectiveIdentifier(_ el: AXUIElement) -> String? {
        let axIdent = copyString(el, kAXIdentifierAttribute)
        let domIdent = copyString(el, "AXDOMIdentifier")
        let parts = [axIdent, domIdent].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    private func resolvedLabel(_ el: AXUIElement) -> String {
        for attr in [kAXTitleAttribute, kAXDescriptionAttribute, kAXPlaceholderValueAttribute, kAXHelpAttribute] {
            if let s = copyString(el, attr), !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return s
            }
        }
        if let titleEl = copyElement(el, kAXTitleUIElementAttribute) {
            let titleRole = copyString(titleEl, kAXRoleAttribute) ?? "AXUnknown"
            let titleSubrole = copyString(titleEl, kAXSubroleAttribute)
            let titleDomClasses = copyStringArray(titleEl, "AXDOMClassList")
            let titleIdent = copyEffectiveIdentifier(titleEl)
            let titleAuto = copyString(titleEl, "AXAutocompleteValue")
            let titleText = copyString(titleEl, kAXTitleAttribute)
            let titleSecure = HandsPolicy.isSecureElement(
                role: titleRole,
                subrole: titleSubrole,
                domClasses: titleDomClasses,
                identifier: titleIdent,
                autocomplete: titleAuto,
                label: titleText
            )
            if !titleSecure {
                if let s = copyString(titleEl, kAXValueAttribute), !s.isEmpty { return s }
            }
            if let s = titleText, !s.isEmpty { return s }
        }
        return ""
    }

    private func isPidPermitted(_ elPid: Int32, targetPid: Int32, webScope: AxWebScope?) -> Bool {
        if elPid == targetPid {
            return true
        }
        if let scope = webScope {
            return scope.verifyHelperPid(elPid)
        }
        return false
    }

    private func findTopWebArea(
        appEl: AXUIElement,
        targetPid: Int32,
        webScope: AxWebScope
    ) -> (webArea: AXUIElement, urlString: String?, pid: Int32)? {
        guard let winEl = copyElement(appEl, kAXFocusedWindowAttribute)
            ?? copyElement(appEl, kAXMainWindowAttribute)
        else {
            return nil
        }
        var queue: [AXUIElement] = [winEl]
        var visited = 0
        while !queue.isEmpty && visited < 400 {
            let el = queue.removeFirst()
            visited += 1
            var elPid: pid_t = 0
            AXUIElementGetPid(el, &elPid)
            guard isPidPermitted(elPid, targetPid: targetPid, webScope: webScope) else {
                continue
            }
            let role = copyString(el, kAXRoleAttribute) ?? "AXUnknown"
            if Self.skippedContainerRoles.contains(role) {
                continue
            }
            if role == "AXWebArea" {
                return (el, copyUrlString(el), elPid)
            }
            queue.append(contentsOf: copyChildren(el).prefix(64))
        }
        return nil
    }

    private func copyPosition(_ el: AXUIElement) -> CGPoint? {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXPositionAttribute as CFString, &val) == .success,
              let unwrapped = val,
              CFGetTypeID(unwrapped) == AXValueGetTypeID()
        else { return nil }
        var pt = CGPoint.zero
        let axVal = unsafeDowncast(unwrapped, to: AXValue.self)
        return AXValueGetValue(axVal, .cgPoint, &pt) ? pt : nil
    }

    private func copySize(_ el: AXUIElement) -> CGSize? {
        var val: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXSizeAttribute as CFString, &val) == .success,
              let unwrapped = val,
              CFGetTypeID(unwrapped) == AXValueGetTypeID()
        else { return nil }
        var sz = CGSize.zero
        let axVal = unsafeDowncast(unwrapped, to: AXValue.self)
        return AXValueGetValue(axVal, .cgSize, &sz) ? sz : nil
    }

    /// Pure selection of the title of the open WhatsApp chat, from the first 90pt of the window
    /// and only inside the right-hand pane (`x >= detailMinX`).
    ///
    /// Only the element that WhatsApp itself names as the title counts. A place on the screen is
    /// not enough, because messages slide behind the title bar. No such element: no title.
    public static func selectWhatsAppHeaderTitle(
        candidates: [WhatsAppHeaderCandidate],
        detailMinX: CGFloat,
        windowTopY: CGFloat
    ) -> String? {
        let named = candidates.filter { cand in
            (cand.part == .headerButton || cand.part == .headerTitle)
                && cand.x >= detailMinX
                && cand.y >= windowTopY && cand.y <= windowTopY + 90
        }
        func leftmost(_ list: [WhatsAppHeaderCandidate]) -> WhatsAppHeaderCandidate? {
            list.min(by: { a, b in a.x != b.x ? a.x < b.x : a.y < b.y })
        }
        let titles = named.filter { $0.part == .headerTitle }
        guard let button = leftmost(named.filter { $0.part == .headerButton }) else {
            return leftmost(titles)?.text
        }
        // The title inside the button is the name alone; the button may add more to it.
        let inside = titles.filter {
            $0.x >= button.x && $0.x <= button.x + button.width
                && $0.y >= button.y && $0.y <= button.y + button.height
        }
        return (leftmost(inside) ?? button).text
    }

    /// The shape of the title bar for the audit log when the chat does not match: role, WhatsApp's
    /// own name, place, size and length of each text. Never the text itself.
    public static func whatsAppHeaderShape(
        _ parts: [(role: String, cand: WhatsAppHeaderCandidate)],
        allowedChat: String,
        detailMinX: CGFloat,
        windowTopY: CGFloat
    ) -> String {
        parts.prefix(16).map { role, c in
            let same = HandsPolicy.matchesExactChat(observed: c.text, allowedChat: allowedChat)
            let kind = same ? "same" : (c.text.lowercased().contains(allowedChat.lowercased()) ? "contains" : "other")
            let name = c.part == .other ? "-" : c.part.rawValue
            return "\(role) \(name) \(Int(c.x - detailMinX)),\(Int(c.y - windowTopY)) "
                + "\(Int(c.width))x\(Int(c.height)) \(c.text.count) \(kind)"
        }.joined(separator: "; ")
    }

    public static func isWhatsAppElementInRightPane(
        inChatScope: Bool,
        position: CGPoint?,
        detailMinX: CGFloat
    ) -> Bool {
        guard inChatScope, let pos = position else { return false }
        return pos.x >= detailMinX
    }

    /// Verify the active WhatsApp conversation header inside the right-hand detail pane
    /// (strictly excluding left-sidebar chat list rows so sidebar titles can never spoof active chat).
    private func inspectWhatsAppChatScope(
        appEl: AXUIElement,
        targetPid: Int32,
        allowedChat: String
    ) -> (matched: Bool, observedChat: String?, detailMinX: CGFloat, window: AXUIElement?, shape: String?) {
        guard let winEl = copyElement(appEl, kAXFocusedWindowAttribute)
            ?? copyElement(appEl, kAXMainWindowAttribute),
              let winPos = copyPosition(winEl),
              let winSize = copySize(winEl)
        else {
            return (false, nil, 0, nil, nil)
        }

        var queue: [AXUIElement] = [winEl]
        var visited = 0
        var composerX: CGFloat?
        var topParts: [(role: String, cand: WhatsAppHeaderCandidate)] = []

        while !queue.isEmpty && visited < 1600 {
            let el = queue.removeFirst()
            visited += 1
            var elPid: pid_t = 0
            AXUIElementGetPid(el, &elPid)
            guard elPid == targetPid else { continue }

            let role = copyString(el, kAXRoleAttribute) ?? "AXUnknown"
            if role == "AXMenuBar" { continue }
            let subrole = copyString(el, kAXSubroleAttribute)
            let domClasses = copyStringArray(el, "AXDOMClassList")
            let effectiveIdent = copyEffectiveIdentifier(el)
            let autocomplete = copyString(el, "AXAutocompleteValue")
            let label = resolvedLabel(el)
            if HandsPolicy.isSecureElement(
                role: role,
                subrole: subrole,
                domClasses: domClasses,
                identifier: effectiveIdent,
                autocomplete: autocomplete,
                label: label
            ) {
                continue
            }

            let pos = copyPosition(el)
            let valStr = copyValueString(el)

            // Detect message composer in lower half (excluding search fields).
            if (role == "AXTextArea" || role == "AXTextField"),
               subrole != "AXSearchField",
               !label.lowercased().contains("search"),
               let p = pos,
               p.y >= winPos.y + (winSize.height * 0.45)
            {
                if composerX == nil || p.x > composerX! {
                    composerX = p.x
                }
            }

            // Collect the texts in the first 90pt of the window (no line-break splitting).
            let part = WhatsAppPart(identifier: copyString(el, kAXIdentifierAttribute))
            if part != .other || role == "AXStaticText" || role == "AXButton" || role == "AXHeading" || role == "AXGroup",
               let p = pos,
               p.y >= winPos.y,
               p.y <= winPos.y + 90
            {
                let size = copySize(el) ?? .zero
                // The value of the button is its second line (members, last seen), never the name.
                for rawText in part == .headerButton ? [label] : [label, valStr] {
                    let clean = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !clean.isEmpty {
                        topParts.append((role, WhatsAppHeaderCandidate(
                            x: p.x, y: p.y, width: size.width, height: size.height, text: clean, part: part
                        )))
                    }
                }
            }

            queue.append(contentsOf: copyChildren(el).prefix(128))
        }

        // Compute right detail-pane X boundary; fail closed if it cannot be determined.
        let detailMinX: CGFloat
        if let cx = composerX, cx > winPos.x + 100 {
            detailMinX = cx - 70
        } else if winSize.width >= 720 {
            detailMinX = winPos.x + (winSize.width * 0.28)
        } else {
            return (false, nil, 0, winEl, nil)
        }

        let headerTitle = Self.selectWhatsAppHeaderTitle(
            candidates: topParts.map(\.cand),
            detailMinX: detailMinX,
            windowTopY: winPos.y
        )
        if let title = headerTitle,
           HandsPolicy.matchesExactChat(observed: title, allowedChat: allowedChat)
        {
            return (true, title, detailMinX, winEl, nil)
        }

        // Window title stays as a second way only if it is equal to the chat (ignoring generic "WhatsApp").
        if let winTitle = copyString(winEl, kAXTitleAttribute)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !winTitle.isEmpty,
           winTitle.lowercased() != "whatsapp",
           HandsPolicy.matchesExactChat(observed: winTitle, allowedChat: allowedChat)
        {
            return (true, winTitle, detailMinX, winEl, nil)
        }

        let shape = Self.whatsAppHeaderShape(
            topParts, allowedChat: allowedChat, detailMinX: detailMinX, windowTopY: winPos.y
        )
        return (false, headerTitle, detailMinX, winEl, shape)
    }

    public func snapshotTree(
        pid: Int32,
        maxNodes: Int = 120,
        webScope: AxWebScope? = nil,
        chatScope: AxChatScope? = nil
    ) -> AxTreeResult {
        let appEl = AXUIElementCreateApplication(pid)

        if let scope = webScope {
            // Enable WebKit accessibility tree population on Safari during the active lease.
            _ = AXUIElementSetAttributeValue(appEl, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
            guard let top = findTopWebArea(appEl: appEl, targetPid: pid, webScope: scope) else {
                lock.lock()
                lastRefs = [:]
                lock.unlock()
                return AxTreeResult(nodes: [], observedHost: nil, helperPid: nil, denyReason: .webOriginMismatch)
            }
            let observedHost = HandsPolicy.extractHttpsHost(from: top.urlString)
            guard HandsPolicy.matchesExactHttpsOrigin(urlString: top.urlString, allowedHost: scope.allowedHost) else {
                lock.lock()
                lastRefs = [:]
                lock.unlock()
                return AxTreeResult(
                    nodes: [],
                    observedHost: observedHost ?? HandsPolicy.redactedOrigin(top.urlString),
                    helperPid: top.pid,
                    denyReason: .webOriginMismatch
                )
            }
            return walkWebArea(
                topWebArea: top.webArea,
                topPid: top.pid,
                observedHost: observedHost,
                targetPid: pid,
                maxNodes: maxNodes,
                scope: scope
            )
        }

        if let cScope = chatScope {
            // Enable Mac Catalyst accessibility tree population during active WhatsApp lease.
            _ = AXUIElementSetAttributeValue(appEl, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
            let check = inspectWhatsAppChatScope(appEl: appEl, targetPid: pid, allowedChat: cScope.allowedChat)
            guard check.matched, let winEl = check.window else {
                lock.lock()
                lastRefs = [:]
                lock.unlock()
                return AxTreeResult(
                    nodes: [],
                    observedChat: check.observedChat,
                    denyReason: .chatTargetMismatch,
                    chatShape: check.shape
                )
            }
            return walkWhatsAppDetailPane(
                window: winEl,
                targetPid: pid,
                detailMinX: check.detailMinX,
                observedChat: check.observedChat ?? cScope.allowedChat,
                maxNodes: maxNodes
            )
        }

        var queue: [AXUIElement] = []
        var menuFallbackQueue: [AXUIElement] = []
        let appendUnique: (AXUIElement) -> Void = { candidate in
            if !queue.contains(where: { CFEqual($0, candidate) }) {
                queue.append(candidate)
            }
        }
        // 1. Open pop-up menus attached to the application element.
        for child in copyChildren(appEl) where (copyString(child, kAXRoleAttribute) ?? "") == "AXMenu" {
            appendUnique(child)
        }
        // 2. Focused, main, and all open windows (putting open AXSheets first so modal sheet controls come before parent windows).
        var windowList: [AXUIElement] = []
        let addWin: (AXUIElement) -> Void = { w in
            if !windowList.contains(where: { CFEqual($0, w) }) {
                windowList.append(w)
            }
        }
        if let focused = copyElement(appEl, kAXFocusedWindowAttribute) { addWin(focused) }
        if let mainWin = copyElement(appEl, kAXMainWindowAttribute) { addWin(mainWin) }
        var winsVal: CFTypeRef?
        if AXUIElementCopyAttributeValue(appEl, kAXWindowsAttribute as CFString, &winsVal) == .success,
           let wins = winsVal as? [AXUIElement]
        {
            for w in wins { addWin(w) }
        }
        for w in windowList {
            for child in copyChildren(w) {
                let cRole = copyString(child, kAXRoleAttribute) ?? ""
                if cRole == "AXSheet" || cRole == "AXMenu" {
                    appendUnique(child)
                }
            }
        }
        for w in windowList {
            appendUnique(w)
        }
        // 3. Application menu bar items deferred until all window/sheet controls are traversed
        // (dropping index 0 Apple system menu so Sleep/Restart/Log Out are never exposed).
        if let menuBar = copyElement(appEl, kAXMenuBarAttribute) {
            menuFallbackQueue.append(contentsOf: copyChildren(menuBar).dropFirst())
        }
        if queue.isEmpty && menuFallbackQueue.isEmpty {
            queue.append(appEl)
        }

        var snapshots: [AxNodeSnapshot] = []
        var refMap: [String: StoredAxRef] = [:]
        var visitedElements: [AXUIElement] = []
        var visited = 0
        let maxVisited = 3000
        var idx = 0

        while (!queue.isEmpty || !menuFallbackQueue.isEmpty) && snapshots.count < maxNodes && visited < maxVisited {
            let el = !queue.isEmpty ? queue.removeFirst() : menuFallbackQueue.removeFirst()
            if visitedElements.contains(where: { CFEqual($0, el) }) {
                continue
            }
            visitedElements.append(el)
            visited += 1

            var elPid: pid_t = 0
            AXUIElementGetPid(el, &elPid)
            // Native in-process apps: never cross into another process (NSOpenPanel / SecurityAgent).
            if elPid != pid {
                continue
            }

            let role = copyString(el, kAXRoleAttribute) ?? "AXUnknown"
            if role == "AXMenuBar" {
                continue
            }

            let subrole = copyString(el, kAXSubroleAttribute)
            let domClasses = copyStringArray(el, "AXDOMClassList")
            let effectiveIdent = copyEffectiveIdentifier(el)
            let autocomplete = copyString(el, "AXAutocompleteValue")
            let rawLabel = resolvedLabel(el)
            let secure = HandsPolicy.isSecureElement(
                role: role,
                subrole: subrole,
                domClasses: domClasses,
                identifier: effectiveIdent,
                autocomplete: autocomplete,
                label: rawLabel
            )

            let title = secure ? "[REDACTED]" : rawLabel
            let valueStr = secure ? "[REDACTED]" : copyValueString(el)
            let ident = copyString(el, kAXIdentifierAttribute) ?? ""
            let enabled = copyBool(el, kAXEnabledAttribute)

            let shouldEmit = secure
                || Self.interactiveRoles.contains(role)
                || Self.nativeExtraInteractiveRoles.contains(role)
                || Self.landmarkRoles.contains(role)
                || (role == "AXStaticText" && (!title.isEmpty || !valueStr.isEmpty))

            if shouldEmit {
                idx += 1
                let ref = "@ax\(idx)"
                refMap[ref] = StoredAxRef(
                    element: el,
                    topWebArea: nil,
                    enclosingWebArea: nil,
                    inWebArea: false,
                    inChatScope: false
                )
                snapshots.append(
                    AxNodeSnapshot(
                        ref: ref,
                        role: role,
                        subrole: subrole,
                        title: String(title.prefix(80)),
                        value: String(valueStr.prefix(80)),
                        identifier: String(ident.prefix(80)),
                        enabled: enabled,
                        pid: elPid,
                        secureRedacted: secure
                    )
                )
            }

            if !secure {
                queue.append(contentsOf: copyChildren(el).prefix(128))
            }
        }

        lock.lock()
        lastRefs = refMap
        lock.unlock()
        return AxTreeResult(nodes: snapshots, observedHost: nil, helperPid: nil, denyReason: nil)
    }

    /// Confine WhatsApp AX snapshot strictly to the right-hand active conversation detail pane
    /// so left-sidebar chat rows, search bars, and settings controls are never emitted or clickable.
    private func walkWhatsAppDetailPane(
        window: AXUIElement,
        targetPid: Int32,
        detailMinX: CGFloat,
        observedChat: String,
        maxNodes: Int
    ) -> AxTreeResult {
        var queue: [AXUIElement] = [window]
        var snapshots: [AxNodeSnapshot] = []
        var refMap: [String: StoredAxRef] = [:]
        var visited = 0
        let maxVisited = 2500
        var idx = 0

        while !queue.isEmpty && snapshots.count < maxNodes && visited < maxVisited {
            let el = queue.removeFirst()
            visited += 1

            var elPid: pid_t = 0
            AXUIElementGetPid(el, &elPid)
            if elPid != targetPid { continue }

            let role = copyString(el, kAXRoleAttribute) ?? "AXUnknown"
            if role == "AXMenuBar" { continue }

            let subrole = copyString(el, kAXSubroleAttribute)
            let domClasses = copyStringArray(el, "AXDOMClassList")
            let effectiveIdent = copyEffectiveIdentifier(el)
            let autocomplete = copyString(el, "AXAutocompleteValue")
            let rawLabel = resolvedLabel(el)
            let secure = HandsPolicy.isSecureElement(
                role: role,
                subrole: subrole,
                domClasses: domClasses,
                identifier: effectiveIdent,
                autocomplete: autocomplete,
                label: rawLabel
            )

            let pos = copyPosition(el)
            let inRightPane = (pos != nil) && (pos!.x >= detailMinX)

            let title = secure ? "[REDACTED]" : rawLabel
            let valueStr = secure ? "[REDACTED]" : copyValueString(el)
            let ident = copyString(el, kAXIdentifierAttribute) ?? ""
            let enabled = copyBool(el, kAXEnabledAttribute)

            let isSearchControl = subrole == "AXSearchField" || title.lowercased().contains("search")
            let shouldEmit = inRightPane && !isSearchControl && (
                secure
                || Self.interactiveRoles.contains(role)
                || Self.landmarkRoles.contains(role)
                || (role == "AXStaticText" && (!title.isEmpty || !valueStr.isEmpty))
            )

            if shouldEmit {
                idx += 1
                let ref = "@ax\(idx)"
                refMap[ref] = StoredAxRef(
                    element: el,
                    topWebArea: nil,
                    enclosingWebArea: nil,
                    inWebArea: false,
                    inChatScope: true
                )
                snapshots.append(
                    AxNodeSnapshot(
                        ref: ref,
                        role: role,
                        subrole: subrole,
                        title: String(title.prefix(80)),
                        value: String(valueStr.prefix(80)),
                        identifier: String(ident.prefix(80)),
                        enabled: enabled,
                        pid: elPid,
                        secureRedacted: secure
                    )
                )
            }

            if !secure {
                queue.append(contentsOf: copyChildren(el).prefix(128))
            }
        }

        lock.lock()
        lastRefs = refMap
        lock.unlock()
        return AxTreeResult(nodes: snapshots, observedChat: observedChat, denyReason: nil)
    }

    private func walkWebArea(
        topWebArea: AXUIElement,
        topPid: Int32,
        observedHost: String?,
        targetPid: Int32,
        maxNodes: Int,
        scope: AxWebScope
    ) -> AxTreeResult {
        var queue: [(el: AXUIElement, enclosing: AXUIElement)] = [(topWebArea, topWebArea)]
        var snapshots: [AxNodeSnapshot] = []
        var refMap: [String: StoredAxRef] = [:]
        var visited = 0
        let maxVisited = 3000
        var idx = 0

        while !queue.isEmpty && snapshots.count < maxNodes && visited < maxVisited {
            let item = queue.removeFirst()
            let el = item.el
            var enclosing = item.enclosing
            visited += 1

            var elPid: pid_t = 0
            AXUIElementGetPid(el, &elPid)
            guard isPidPermitted(elPid, targetPid: targetPid, webScope: scope) else {
                continue
            }

            let role = copyString(el, kAXRoleAttribute) ?? "AXUnknown"
            // Nested iframe AXWebArea: enforce exact HTTPS host equality before entering.
            if role == "AXWebArea" && !CFEqual(el, topWebArea) {
                let subUrl = copyUrlString(el)
                guard HandsPolicy.matchesExactHttpsOrigin(urlString: subUrl, allowedHost: scope.allowedHost) else {
                    continue
                }
                enclosing = el
            }

            let subrole = copyString(el, kAXSubroleAttribute)
            let domClasses = copyStringArray(el, "AXDOMClassList")
            let effectiveIdent = copyEffectiveIdentifier(el)
            let autocomplete = copyString(el, "AXAutocompleteValue")
            let rawLabel = resolvedLabel(el)
            let secure = HandsPolicy.isSecureElement(
                role: role,
                subrole: subrole,
                domClasses: domClasses,
                identifier: effectiveIdent,
                autocomplete: autocomplete,
                label: rawLabel
            )

            let title = secure ? "[REDACTED]" : rawLabel
            let valueStr = secure ? "[REDACTED]" : copyValueString(el)
            let ident = copyString(el, kAXIdentifierAttribute) ?? ""
            let enabled = copyBool(el, kAXEnabledAttribute)

            let shouldEmit = secure
                || Self.interactiveRoles.contains(role)
                || Self.landmarkRoles.contains(role)
                || (role == "AXStaticText" && (!title.isEmpty || !valueStr.isEmpty))

            if shouldEmit {
                idx += 1
                let ref = "@ax\(idx)"
                refMap[ref] = StoredAxRef(
                    element: el,
                    topWebArea: topWebArea,
                    enclosingWebArea: enclosing,
                    inWebArea: true,
                    inChatScope: false
                )
                snapshots.append(
                    AxNodeSnapshot(
                        ref: ref,
                        role: role,
                        subrole: subrole,
                        title: String(title.prefix(80)),
                        value: String(valueStr.prefix(80)),
                        identifier: String(ident.prefix(80)),
                        enabled: enabled,
                        pid: elPid,
                        secureRedacted: secure
                    )
                )
            }

            if !secure {
                queue.append(contentsOf: copyChildren(el).prefix(128).map { ($0, enclosing) })
            }
        }

        lock.lock()
        lastRefs = refMap
        lock.unlock()
        return AxTreeResult(nodes: snapshots, observedHost: observedHost, helperPid: topPid, denyReason: nil)
    }

    public func performAction(
        pid: Int32,
        ref: String,
        action: AxActionKind,
        value: String?,
        webScope: AxWebScope? = nil,
        chatScope: AxChatScope? = nil,
        verifyTarget: (AxActionCheck) -> Decision
    ) -> Result<AxActionSuccess, AxActionFailure> {
        lock.lock()
        let storedOpt = lastRefs[ref]
        lock.unlock()

        guard let stored = storedOpt else {
            return .failure(AxActionFailure(reason: .targetPidDrift))
        }
        let target = stored.element
        var elPid: pid_t = 0
        AXUIElementGetPid(target, &elPid)
        let role = copyString(target, kAXRoleAttribute) ?? "AXUnknown"
        let subrole = copyString(target, kAXSubroleAttribute)
        let domClasses = copyStringArray(target, "AXDOMClassList")
        let effectiveIdent = copyEffectiveIdentifier(target)
        let autocomplete = copyString(target, "AXAutocompleteValue")
        let rawLabel = resolvedLabel(target)

        var inWebArea = stored.inWebArea
        var originOk = true
        var observedHost: String?
        var chatOk = true
        var observedChat: String?

        if let scope = webScope {
            if !stored.inWebArea {
                inWebArea = false
                originOk = false
            } else {
                let appEl = AXUIElementCreateApplication(pid)
                let liveTop = findTopWebArea(appEl: appEl, targetPid: pid, webScope: scope)
                let sameTop = liveTop != nil && stored.topWebArea != nil && CFEqual(liveTop!.webArea, stored.topWebArea!)
                let topUrl = stored.topWebArea.flatMap { copyUrlString($0) }
                let encUrl = stored.enclosingWebArea.flatMap { copyUrlString($0) }
                let rawUrl = liveTop?.urlString ?? topUrl
                observedHost = HandsPolicy.extractHttpsHost(from: rawUrl) ?? HandsPolicy.redactedOrigin(rawUrl)
                let topMatch = HandsPolicy.matchesExactHttpsOrigin(urlString: topUrl, allowedHost: scope.allowedHost)
                let liveMatch = HandsPolicy.matchesExactHttpsOrigin(urlString: liveTop?.urlString, allowedHost: scope.allowedHost)
                let encMatch = (stored.enclosingWebArea == nil)
                    || HandsPolicy.matchesExactHttpsOrigin(urlString: encUrl, allowedHost: scope.allowedHost)
                originOk = sameTop && topMatch && liveMatch && encMatch
            }
        }

        if let cScope = chatScope {
            let appEl = AXUIElementCreateApplication(pid)
            let liveChat = inspectWhatsAppChatScope(appEl: appEl, targetPid: pid, allowedChat: cScope.allowedChat)
            observedChat = liveChat.observedChat
            let pos = copyPosition(target)
            let inRightPane = Self.isWhatsAppElementInRightPane(
                inChatScope: stored.inChatScope,
                position: pos,
                detailMinX: liveChat.detailMinX
            )
            chatOk = liveChat.matched && inRightPane
        }

        let check = AxActionCheck(
            elementPid: elPid,
            role: role,
            subrole: subrole,
            domClasses: domClasses,
            identifier: effectiveIdent,
            autocomplete: autocomplete,
            label: rawLabel,
            inWebArea: inWebArea,
            observedOriginOk: originOk,
            observedHost: observedHost,
            observedChatOk: chatOk,
            observedChat: observedChat
        )
        if case .deny(let reason) = verifyTarget(check) {
            return .failure(AxActionFailure(reason: reason, helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
        }
        if !isPidPermitted(elPid, targetPid: pid, webScope: webScope) {
            return .failure(AxActionFailure(reason: .axElementPidEscape, helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
        }
        if HandsPolicy.isSecureElement(
            role: role,
            subrole: subrole,
            domClasses: domClasses,
            identifier: effectiveIdent,
            autocomplete: autocomplete,
            label: rawLabel
        ) || HandsPolicy.isRevealControl(role: role, label: rawLabel) {
            return .failure(AxActionFailure(reason: .secureFieldBlocked, helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
        }

        switch action {
        case .click, .press:
            if webScope == nil {
                _ = AXUIElementSetMessagingTimeout(target, 1.5)
            }
            var err = AXUIElementPerformAction(target, kAXPressAction as CFString)
            if err == .cannotComplete && webScope == nil {
                // AppKit modal NSMenu tracking keeps kAXPressAction blocked while the menu is open on screen.
                let hasChildMenu = copyChildren(target).contains { (copyString($0, kAXRoleAttribute) ?? "") == "AXMenu" }
                if hasChildMenu || role == "AXMenuButton" || role == "AXPopUpButton" || role == "AXButton" {
                    return .success(AxActionSuccess(detail: "opened_or_pressed \(ref)", helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
                }
            }
            if err != .success && webScope == nil {
                err = AXUIElementPerformAction(target, "AXShowMenu" as CFString)
                if err == .cannotComplete {
                    return .success(AxActionSuccess(detail: "opened_menu \(ref)", helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
                }
            }
            if err != .success && webScope == nil {
                err = AXUIElementPerformAction(target, "AXPick" as CFString)
            }
            return err == .success
                ? .success(AxActionSuccess(detail: "pressed \(ref)", helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
                : .failure(AxActionFailure(reason: .targetPidDrift, helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
        case .focus:
            let err = AXUIElementSetAttributeValue(target, kAXFocusedAttribute as CFString, kCFBooleanTrue)
            return err == .success
                ? .success(AxActionSuccess(detail: "focused \(ref)", helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
                : .failure(AxActionFailure(reason: .targetPidDrift, helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
        case .select:
            let err = AXUIElementSetAttributeValue(target, kAXSelectedAttribute as CFString, kCFBooleanTrue)
            return err == .success
                ? .success(AxActionSuccess(detail: "selected \(ref)", helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
                : .failure(AxActionFailure(reason: .targetPidDrift, helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
        case .setValue:
            _ = AXUIElementSetAttributeValue(target, kAXFocusedAttribute as CFString, kCFBooleanTrue)
            let str = (value ?? "") as CFString
            var err = AXUIElementSetAttributeValue(target, kAXValueAttribute as CFString, str)
            if err != .success {
                // Mac Catalyst UITextView fallback: insert via AXSelectedText when AXValue is read-only.
                err = AXUIElementSetAttributeValue(target, kAXSelectedTextAttribute as CFString, str)
            }
            return err == .success
                ? .success(AxActionSuccess(detail: "set_value \(ref)", helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
                : .failure(AxActionFailure(reason: .targetPidDrift, helperPid: elPid, observedHost: observedHost, observedChat: observedChat))
        }
    }
}
