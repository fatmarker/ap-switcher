import XCTest
import Foundation
@testable import APSwitcher
import ForcedAssociationBridge

final class PassiveRoamRecordingTests: XCTestCase {
    private func recording(limit: Int = 1800) -> PassiveRoamRecording {
        PassiveRoamRecording(interfaceName: "en0", ssid: "test", ssidData: Data("test".utf8),
                             startedAt: Date(timeIntervalSince1970: 0), startUptime: 100, limit: limit)
    }

    func testAdjacentBSSIDChangesAreCountedNotCalledRoams() {
        var r = recording()
        r.append(interfaceName: "en0", ssid: "test", bssid: "AA", channel: 36, rssi: -60, connected: true, uptime: 100)
        r.append(interfaceName: "en0", ssid: "test", bssid: "aa", channel: 36, rssi: -61, connected: true, uptime: 101)
        r.append(interfaceName: "en0", ssid: "test", bssid: "bb", channel: 140, rssi: -56, connected: true, uptime: 102)
        XCTAssertEqual(r.transitions, 1)
        XCTAssertEqual(r.changesAcrossGap, 0)
        XCTAssertTrue(r.samples.last?.contains("adjacent matching samples") == true)
    }

    func testDisconnectedAndOtherNetworksAreDistinguishedAndRedacted() {
        var r = recording()
        r.append(interfaceName: "en0", ssid: "test", bssid: "aa", channel: 36, rssi: -60, connected: true, uptime: 100)
        r.append(interfaceName: nil, ssid: nil, bssid: nil, channel: nil, rssi: nil, connected: false, uptime: 101)
        r.append(interfaceName: "en0", ssid: "private-other-ssid", bssid: "private-other-bssid", channel: 1, rssi: -50, connected: true, uptime: 102)
        r.append(interfaceName: "en0", ssid: "test", bssid: "bb", channel: 140, rssi: -55, connected: true, uptime: 103)
        XCTAssertEqual(r.unassociatedSamples, 1)
        XCTAssertEqual(r.changesAcrossGap, 1)
        XCTAssertEqual(r.transitions, 0)
        XCTAssertFalse(r.samples.joined().contains("private-other"))
    }

    func testBoundedBuffer() {
        var r = recording(limit: 1)
        for i in 0..<3 {
            r.append(interfaceName: "en0", ssid: "test", bssid: "aa", channel: 36, rssi: -60, connected: true, uptime: 100 + Double(i))
        }
        XCTAssertEqual(r.samples.count, 1)
        XCTAssertTrue(r.isFull)
    }

    func testMissingNativeHistoryGetterReturnsUnavailable() {
        let report = APSWReadNativeRoamHistory(NSObject(), Data([65, 80]), Date(), Date())
        XCTAssertTrue(report.contains("unavailable"))
    }
}
