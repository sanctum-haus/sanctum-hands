import CoreGraphics
import Foundation
import SanctumHandsCore
import XCTest

final class WhatsAppHeaderSelectionTests: XCTestCase {
    func testOnlyTheRightPaneAndTheTopOfTheWindowCount() {
        func at(_ x: CGFloat, _ y: CGFloat) -> String? {
            LiveAxBackend.selectWhatsAppHeaderTitle(
                candidates: [WhatsAppHeaderCandidate(x: x, y: y, text: "Book Club", part: .headerButton)],
                detailMinX: 320, windowTopY: 100
            )
        }
        XCTAssertEqual(at(320, 100), "Book Club")
        XCTAssertEqual(at(320, 190), "Book Club")
        XCTAssertNil(at(319, 120), "left of the chat")
        XCTAssertNil(at(340, 191), "below the title bar")
        XCTAssertNil(at(340, 99), "above the window")
    }

    func testATitleWithMoreThanTheNameDoesNotMatch() {
        let chosen = title([WhatsAppHeaderCandidate(x: 320, y: 20, text: "Book Club\nSam, Alex", part: .headerButton)])
        XCTAssertEqual(chosen, "Book Club\nSam, Alex")
        XCTAssertFalse(HandsPolicy.matchesExactChat(observed: chosen, allowedChat: "Book Club"))
    }

    func testWhatsAppElementInRightPaneRefusesNilPositionAndLeftOfBoundary() {
        XCTAssertFalse(LiveAxBackend.isWhatsAppElementInRightPane(inChatScope: true, position: nil, detailMinX: 300))
        XCTAssertFalse(LiveAxBackend.isWhatsAppElementInRightPane(inChatScope: true, position: CGPoint(x: 299, y: 400), detailMinX: 300))
        XCTAssertFalse(LiveAxBackend.isWhatsAppElementInRightPane(inChatScope: false, position: CGPoint(x: 350, y: 400), detailMinX: 300))
        XCTAssertTrue(LiveAxBackend.isWhatsAppElementInRightPane(inChatScope: true, position: CGPoint(x: 300, y: 400), detailMinX: 300))
    }

    private func title(_ list: [WhatsAppHeaderCandidate]) -> String? {
        LiveAxBackend.selectWhatsAppHeaderTitle(candidates: list, detailMinX: 300, windowTopY: 0)
    }

    func testATextThatOnlyStandsAtTheTopIsNotTheTitle() {
        // The message list begins behind the title bar, and a message can slide under it.
        XCTAssertNil(title([WhatsAppHeaderCandidate(x: 310, y: 0, width: 900, height: 800, text: "Messages in chat with Book Club", part: .messageList)]))
        XCTAssertNil(title([WhatsAppHeaderCandidate(x: 360, y: 14, width: 200, height: 20, text: "Book Club")]))
    }

    func testTheNameThatWhatsAppGivesToItsTitleDecides() {
        let button = WhatsAppHeaderCandidate(x: 350, y: 10, width: 400, height: 40, text: "Sam", part: .headerButton)
        // A text further left, such as a message or a member's name, cannot win over it.
        XCTAssertEqual(title([WhatsAppHeaderCandidate(x: 305, y: 5, text: "Book Club"), button]), "Sam")
        // The title inside the button is the name alone.
        let long = WhatsAppHeaderCandidate(x: 350, y: 10, width: 400, height: 40, text: "Book Club, Sam, Alex", part: .headerButton)
        let inside = WhatsAppHeaderCandidate(x: 392, y: 14, width: 90, height: 18, text: "Book Club", part: .headerTitle)
        XCTAssertEqual(title([long, inside]), "Book Club")
        // The title of the info pane beside the chat is not the chat.
        let info = WhatsAppHeaderCandidate(x: 900, y: 14, width: 90, height: 18, text: "Book Club", part: .headerTitle)
        XCTAssertEqual(title([info, button]), "Sam")
        // The title of the list of chats on the left does not count.
        XCTAssertNil(title([WhatsAppHeaderCandidate(x: 90, y: 14, text: "Book Club", part: .headerTitle)]))
        // A chat with the name of a button of the app stays that chat.
        let more = WhatsAppHeaderCandidate(x: 350, y: 10, width: 400, height: 40, text: "More", part: .headerButton)
        XCTAssertEqual(title([more, WhatsAppHeaderCandidate(x: 392, y: 30, text: "Sam")]), "More")
    }

    func testDirectionMarksAroundANameAreNotPartOfIt() {
        XCTAssertTrue(HandsPolicy.matchesExactChat(observed: "\u{200E}Book Club", allowedChat: "Book Club"))
        XCTAssertTrue(HandsPolicy.matchesExactChat(observed: "\u{2068}Book Club\u{2069}", allowedChat: "Book Club"))
        XCTAssertFalse(HandsPolicy.matchesExactChat(observed: "Book\u{200E} Club", allowedChat: "Book Club"))
        XCTAssertFalse(HandsPolicy.matchesExactChat(observed: "\u{200E}Messages in chat with Book Club", allowedChat: "Book Club"))
        XCTAssertNil(HandsPolicy.normalizeExactChat("\u{200E}Book Club"))
    }

    func testTheShapeForTheLogHoldsNoText() {
        let shape = LiveAxBackend.whatsAppHeaderShape(
            [("AXButton", WhatsAppHeaderCandidate(x: 350, y: 10, width: 400, height: 40, text: "Secret Party", part: .headerButton)),
             ("AXGroup", WhatsAppHeaderCandidate(x: 310, y: 0, width: 900, height: 800, text: "Messages in chat with Book Club")),
             ("AXStaticText", WhatsAppHeaderCandidate(x: 392, y: 14, width: 90, height: 18, text: "Book Club"))],
            allowedChat: "Book Club", detailMinX: 300, windowTopY: 0
        )
        XCTAssertEqual(shape, "AXButton NavigationBar_HeaderViewButton 50,10 400x40 12 other; "
            + "AXGroup - 10,0 900x800 31 contains; AXStaticText - 92,14 90x18 9 same")
        XCTAssertFalse(shape.contains("Secret") || shape.contains("Book"))
    }
}
