import XCTest

/// Drives the pause-check app (../PauseCheck) on a real iPhone: starts a proof,
/// sends the app home, waits, brings it back, and reads the app's verdict from
/// its labels. The app does the measuring: while the app is in the background
/// a UI test cannot read it, so the app samples the library's progress state
/// itself and shows the result once it is active again.
final class PauseCheckUITests: XCTestCase {
    /// How long the app stays in the background.
    static let background: TimeInterval = 6

    private func wait(for label: XCUIElement, _ predicate: String, _ argument: String, timeout: TimeInterval) {
        let expectation = XCTNSPredicateExpectation(
            predicate: NSPredicate(format: "label \(predicate) %@", argument), object: label)
        let result = XCTWaiter().wait(for: [expectation], timeout: timeout)
        XCTAssertEqual(result, .completed, "\(label.identifier) never \(predicate) \(argument); it reads \(label.label)")
    }

    func testTheProofPausesInTheBackgroundAndResumes() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-iterations", "15"]
        app.launch()
        app.buttons["start"].tap()

        // The first proof runs the artefacts' install and the accelerator's probe.
        let state = app.staticTexts["state"]
        wait(for: state, "==", "RUNNING", timeout: 300)
        _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a proof in flight")], timeout: 1.5)

        XCUIDevice.shared.press(.home)
        _ = XCTWaiter().wait(for: [XCTestExpectation(description: "in the background")], timeout: Self.background)
        app.activate()

        let report = app.staticTexts["report"]
        wait(for: report, "BEGINSWITH", "RESULT", timeout: 300)
        let log = app.staticTexts["log"]
        let attachment = XCTAttachment(string: report.label + "\n\n" + log.label)
        attachment.name = "pause-check"
        attachment.lifetime = .keepAlways
        add(attachment)
        print("pause-check: \(report.label)")
        XCTAssertTrue(report.label.hasPrefix("RESULT PASS"), report.label)
    }
}
