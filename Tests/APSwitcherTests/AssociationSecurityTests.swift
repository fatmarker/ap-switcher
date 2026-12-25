import XCTest
import CoreWLAN
@testable import APSwitcher

final class AssociationSecurityTests: XCTestCase {
    func testWPA2AndWPA3EnterpriseUseEnterprisePath() {
        XCTAssertEqual(AssociationSecurity.kind(for: .wpa2Enterprise), .enterprise)
        XCTAssertEqual(AssociationSecurity.kind(for: .wpa3Enterprise), .enterprise)
        XCTAssertEqual(AssociationSecurity.label(for: .wpa2Enterprise), "WPA2 Enterprise")
    }

    func testPersonalAndOpenAreSeparate() {
        XCTAssertEqual(AssociationSecurity.kind(for: .wpa2Personal), .personal)
        XCTAssertEqual(AssociationSecurity.kind(for: .wpa3Personal), .personal)
        XCTAssertEqual(AssociationSecurity.kind(for: .wpa3Transition), .personal)
        XCTAssertEqual(AssociationSecurity.kind(for: .none), .open)
    }

    func testFailClosedOnUnsupportedOrMismatchedSecurity() {
        XCTAssertFalse(AssociationSecurity.permits(current: .unknown, targetSupportsCurrent: true))
        XCTAssertFalse(AssociationSecurity.permits(current: .WEP, targetSupportsCurrent: true))
        XCTAssertFalse(AssociationSecurity.permits(current: .wpa2Enterprise, targetSupportsCurrent: false))
        XCTAssertTrue(AssociationSecurity.permits(current: .wpa2Enterprise, targetSupportsCurrent: true))
    }
}
