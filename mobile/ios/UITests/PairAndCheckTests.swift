import XCTest

/// The whole app against the real phone gateway (mobile/e2e/server.mjs), with an invented message.
final class PairAndCheckTests: XCTestCase {
    func testPairAndCheck() throws {
        let given = ProcessInfo.processInfo.environment
        guard let address = given["ETIS_TEST_ADDRESS"], let code = given["ETIS_TEST_CODE"] else { throw XCTSkip("needs mobile/e2e/server.mjs") }
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)"]
        app.launch()
        let web = app.webViews.firstMatch
        XCTAssertTrue(web.staticTexts["Connect to ETIS on your PC"].waitForExistence(timeout: 60))
        picture("1-pair")
        func type(_ index: Int, _ text: String) { let field = web.textFields.element(boundBy: index); field.tap(); field.typeText(text) }
        type(0, address)
        type(1, code + "\n") // Return submits the form
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let allow = springboard.alerts.buttons["Allow"]
        if allow.waitForExistence(timeout: 5) { allow.tap() }
        XCTAssertTrue(web.staticTexts["Check a message or link"].waitForExistence(timeout: 60), app.debugDescription)
        let message = web.textViews.firstMatch
        message.tap(); message.typeText("Invented <b>test</b> message https://parcel-fees.test/pay")
        type(0, "\n")
        XCTAssertTrue(web.staticTexts["Strong phishing warning"].waitForExistence(timeout: 60), app.debugDescription)
        picture("2-result")
        // The pairing is still there after a restart.
        app.terminate(); app.launch()
        XCTAssertTrue(web.staticTexts["Check a message or link"].waitForExistence(timeout: 60))
    }

    private func picture(_ name: String) {
        let attachment = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        attachment.name = name; attachment.lifetime = .keepAlways
        add(attachment)
    }
}
