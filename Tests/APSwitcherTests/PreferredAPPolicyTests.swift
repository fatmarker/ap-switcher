import XCTest
@testable import APSwitcher

final class PreferredAPPolicyTests: XCTestCase {
    private func choose(_ candidates: [(String, Int)], current: String = "native",
                        rssi: Int = -55, preferred: Set<String> = ["office", "door"],
                        floor: Int = -70) -> String? {
        PreferredAPPolicy.target(candidates: candidates.map {
            .init(bssid: $0.0, rssi: $0.1)
        }, preferred: preferred, currentBSSID: current,
        currentRSSI: rssi, minimumRSSI: floor)
    }

    func testPrefersMarkedEvenIfNativeIsStronger() {
        XCTAssertEqual(choose([("native", -45), ("office", -65)]), "office")
    }
    func testStrongestMarkedWins() {
        XCTAssertEqual(choose([("office", -62), ("door", -51), ("other", -40)]), "door")
    }
    func testBelowFloorAndNoPreferencesLeaveMacOSInControl() {
        XCTAssertNil(choose([("office", -71), ("door", -80), ("other", -40)]))
        XCTAssertNil(choose([("office", -50)], preferred: []))
    }
    func testCurrentLiveSignalWinsOverStaleScanAndTies() {
        XCTAssertNil(choose([("office", -80), ("door", -55)], current: "office", rssi: -55))
        XCTAssertEqual(choose([("office", -45), ("door", -65)], current: "office", rssi: -75), "door")
    }
    func testThresholdIsInclusiveAndMissingBSSIDDoesNotTrigger() {
        XCTAssertEqual(choose([("office", -70)]), "office")
        XCTAssertNil(choose([("office", -50)], current: ""))
    }
}
