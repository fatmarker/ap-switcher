import XCTest
import Foundation
import ForcedAssociationBridge
import AssociationTestFixtures

private final class WrongSignature: NSObject {
    @objc(associateToNetwork:password:forceBSSID:remember:error:)
    func wrong(_ network: NSObject, password: NSString?, forceBSSID: NSNumber,
               remember: Bool, error: NSObject?) -> Bool {
        XCTFail("An incompatible selector must not be invoked")
        return false
    }
}

final class ForcedAssociationBridgeTests: XCTestCase {
    func testValidEnterpriseSignatureForwardsExactArgumentsOnce() {
        let mock = APSWMockAssociation()
        let network = NSObject()
        XCTAssertNil(APSWForcedAssociationAvailability(mock, true))
        XCTAssertEqual(mock.invocationCount, 0)
        XCTAssertNil(APSWForceAssociate(mock, network, "fixture-user", "fixture-password", true))
        XCTAssertEqual(mock.invocationCount, 1)
        XCTAssertTrue(mock.capturedNetwork === network)
        XCTAssertTrue(mock.capturedEnterprise)
        XCTAssertTrue(mock.capturedIdentityWasNil)
        XCTAssertTrue(mock.capturedForce)
        XCTAssertFalse(mock.capturedRemember)
        XCTAssertTrue(mock.capturedErrorPointerWasPresent)
        XCTAssertEqual(mock.capturedUsername, "fixture-user")
        XCTAssertEqual(mock.capturedPassword, "fixture-password")
    }

    func testValidPersonalSignatureForwardsExactArgumentsOnce() {
        let mock = APSWMockAssociation()
        let network = NSObject()
        XCTAssertNil(APSWForcedAssociationAvailability(mock, false))
        XCTAssertEqual(mock.invocationCount, 0)
        XCTAssertNil(APSWForceAssociate(mock, network, nil, "fixture-password", false))
        XCTAssertEqual(mock.invocationCount, 1)
        XCTAssertTrue(mock.capturedNetwork === network)
        XCTAssertFalse(mock.capturedEnterprise)
        XCTAssertTrue(mock.capturedForce)
        XCTAssertFalse(mock.capturedRemember)
        XCTAssertTrue(mock.capturedErrorPointerWasPresent)
        XCTAssertNil(mock.capturedUsername)
        XCTAssertEqual(mock.capturedPassword, "fixture-password")
    }

    func testOpenNetworkPassesNilPassword() {
        let mock = APSWMockAssociation()
        XCTAssertNil(APSWForceAssociate(mock, NSObject(), nil, nil, false))
        XCTAssertEqual(mock.invocationCount, 1)
        XCTAssertNil(mock.capturedPassword)
        XCTAssertTrue(mock.capturedForce)
        XCTAssertFalse(mock.capturedRemember)
    }

    func testMissingEnterpriseCredentialsDoNotInvoke() {
        let mock = APSWMockAssociation()
        XCTAssertNotNil(APSWForceAssociate(mock, NSObject(), nil, "fixture-password", true))
        XCTAssertNotNil(APSWForceAssociate(mock, NSObject(), "fixture-user", "", true))
        XCTAssertEqual(mock.invocationCount, 0)
    }

    func testEnterpriseErrorIsSanitizedAndNotRetried() {
        let mock = APSWMockAssociation()
        mock.failureMode = 1
        let error = APSWForceAssociate(mock, NSObject(), "fixture-user", "fixture-password", true)
        XCTAssertEqual(error, "Forced CoreWLAN error APSWMockError (42)")
        XCTAssertEqual(mock.invocationCount, 1)
    }

    func testFalseWithoutErrorIsFailureAndNotRetried() {
        let mock = APSWMockAssociation()
        mock.failureMode = 2
        XCTAssertEqual(APSWForceAssociate(mock, NSObject(), nil, "fixture-password", false),
                       "Forced CoreWLAN returned false without an error.")
        XCTAssertEqual(mock.invocationCount, 1)
    }

    func testExceptionIsSanitizedAndNotRetried() {
        let mock = APSWMockAssociation()
        mock.failureMode = 3
        XCTAssertEqual(APSWForceAssociate(mock, NSObject(), nil, "fixture-password", false),
                       "Forced CoreWLAN invocation raised an Objective-C exception; no retry.")
        XCTAssertEqual(mock.invocationCount, 1)
    }

    func testInvalidDirectPreparationNeverCallsSubmissionGate() {
        let object = NSObject()
        let prepared = APSWPrepareCoreWiFiAssociation(object, object, "en0",
            "00:11:22:33:44:55", Data([65, 80]), true, false, "fixture-user", "fixture-password")
        XCTAssertFalse(prepared.ready)
        var gateCalls = 0
        XCTAssertNotNil(APSWSubmitCoreWiFiAssociation(prepared) {
            gateCalls += 1
            return true
        })
        XCTAssertEqual(gateCalls, 0)
    }

    func testNativeEAPOLSelectorSignatureDoesNotInvoke() {
        let mock = APSWMockAssociation()
        XCTAssertNil(APSWNativeEAPOLSelectorAvailability(mock))
        XCTAssertEqual(mock.invocationCount, 0)
    }

    func testNativeEAPOLMissingSelectorIsRejected() {
        XCTAssertNotNil(APSWNativeEAPOLSelectorAvailability(NSObject()))
    }

    func testNativeEAPOLInspectionRejectsMissingSelector() {
        let report = APSWInspectNativeEAPOLReference(NSObject(), NSObject(), Data([65, 80]))
        XCTAssertTrue(report.contains("Native EAPOL preflight: FAIL"))
        XCTAssertTrue(report.contains("No association submitted"))
    }

    private func requireNativeItemFunctions(_ mock: APSWMockAssociation, network: NSObject, ssid: Data) throws {
        let report = APSWInspectNativeEAPOLReference(mock, network, ssid)
        if report.contains("FAIL at EAP8021X read-only symbols") {
            throw XCTSkip("Private EAP8021X reference functions unavailable on this OS.")
        }
        XCTAssertTrue(report.contains("Native EAPOL preflight: PASS (local only)"), report)
        XCTAssertEqual(mock.invocationCount, 0)
    }

    func testNativeEAPOLLiveMissingSelectorDoesNotCallGate() {
        var gateCalls = 0
        XCTAssertNotNil(APSWSubmitNativeEAPOLAssociation(NSObject(), NSObject(), Data([65, 80])) {
            gateCalls += 1
            return true
        })
        XCTAssertEqual(gateCalls, 0)
    }

    func testNativeEAPOLLiveCancelledGateDoesNotInvoke() throws {
        let mock = APSWMockAssociation()
        let network = NSObject()
        let ssid = Data([65, 80])
        try requireNativeItemFunctions(mock, network: network, ssid: ssid)
        var gateCalls = 0
        XCTAssertNotNil(APSWSubmitNativeEAPOLAssociation(mock, network, ssid) {
            gateCalls += 1
            return false
        })
        XCTAssertEqual(gateCalls, 1)
        XCTAssertEqual(mock.invocationCount, 0)
    }

    func testNativeEAPOLLiveForwardsExactArgumentsOnce() throws {
        let mock = APSWMockAssociation()
        let network = NSObject()
        let ssid = Data([65, 80])
        try requireNativeItemFunctions(mock, network: network, ssid: ssid)
        var gateCalls = 0
        XCTAssertNil(APSWSubmitNativeEAPOLAssociation(mock, network, ssid) {
            gateCalls += 1
            return true
        })
        XCTAssertEqual(gateCalls, 1)
        XCTAssertEqual(mock.invocationCount, 1)
        XCTAssertTrue(mock.capturedNetwork === network)
        XCTAssertTrue(mock.capturedItemWasPresent)
        XCTAssertTrue(mock.capturedIdentityWasNil)
        XCTAssertNil(mock.capturedUsername)
        XCTAssertNil(mock.capturedPassword)
        XCTAssertTrue(mock.capturedForce)
        XCTAssertFalse(mock.capturedRemember)
        XCTAssertTrue(mock.capturedErrorPointerWasPresent)
    }

    func testNativeEAPOLLiveFailureIsSanitizedAndNotRetried() throws {
        let mock = APSWMockAssociation()
        let network = NSObject()
        let ssid = Data([65, 80])
        try requireNativeItemFunctions(mock, network: network, ssid: ssid)
        mock.failureMode = 1
        XCTAssertEqual(APSWSubmitNativeEAPOLAssociation(mock, network, ssid) { true },
                       "Native EAPOL error APSWMockError (42)")
        XCTAssertEqual(mock.invocationCount, 1)
    }

    func testNativeEAPOLLiveExceptionIsSanitizedAndNotRetried() throws {
        let mock = APSWMockAssociation()
        let network = NSObject()
        let ssid = Data([65, 80])
        try requireNativeItemFunctions(mock, network: network, ssid: ssid)
        mock.failureMode = 3
        XCTAssertEqual(APSWSubmitNativeEAPOLAssociation(mock, network, ssid) { true },
                       "Native EAPOL invocation raised an Objective-C exception; no retry.")
        XCTAssertEqual(mock.invocationCount, 1)
    }

    func testAutoJoinDryRunRejectsMissingCoreWiFiGetter() {
        let report = APSWInspectAutoJoinParameters(NSObject(), "en0")
        XCTAssertTrue(report.hasPrefix("FAIL:"), report)
        XCTAssertTrue(report.contains("CWInterface.corewifi getter"), report)
        XCTAssertTrue(report.contains("No AutoJoin request submitted"), report)
    }

    func testAutoJoinLiveRejectsMissingCoreWiFiGetterWithoutCallingGate() {
        var gateCalls = 0
        let report = APSWSubmitAutoJoin(NSObject(), "en0") {
            gateCalls += 1
            return true
        }
        XCTAssertEqual(gateCalls, 0)
        XCTAssertTrue(report.hasPrefix("FAIL:"), report)
        XCTAssertTrue(report.contains("No AutoJoin request submitted"), report)
    }

    func testAutoJoinLiveRejectsEmptyInterfaceNameWithoutCallingGate() {
        var gateCalls = 0
        let report = APSWSubmitAutoJoin(NSObject(), "") {
            gateCalls += 1
            return true
        }
        XCTAssertEqual(gateCalls, 0)
        XCTAssertTrue(report.contains("No AutoJoin request submitted"), report)
    }

    func testAutoJoinDryRunRejectsEmptyInterfaceName() {
        let report = APSWInspectAutoJoinParameters(NSObject(), "")
        XCTAssertTrue(report.hasPrefix("FAIL:"), report)
        XCTAssertTrue(report.contains("No AutoJoin request submitted"), report)
    }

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
