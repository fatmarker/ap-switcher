import XCTest
import Foundation
import ForcedAssociationBridge

private final class WrongSignature: NSObject {
    @objc(associateToNetwork:password:forceBSSID:remember:error:)
    func wrong(_ network: NSObject, password: NSString?, forceBSSID: NSNumber,
               remember: Bool, error: NSObject?) -> Bool {
        XCTFail("An incompatible selector must not be invoked")
        return false
    }
}

final class ForcedAssociationBridgeTests: XCTestCase {
    func testMissingSelectorsAreRejectedWithoutInvocation() {
        let object = NSObject()
        XCTAssertNotNil(APSWForcedAssociationAvailability(object, true))
        XCTAssertNotNil(APSWForcedAssociationAvailability(object, false))
        XCTAssertNotNil(APSWForceAssociate(object, object, nil, nil, false))
    }

    func testWrongSignatureIsRejectedWithoutInvocation() {
        let object = WrongSignature()
        XCTAssertNotNil(APSWForcedAssociationAvailability(object, false))
        XCTAssertNotNil(APSWForceAssociate(object, NSObject(), nil, nil, false))
    }
}
