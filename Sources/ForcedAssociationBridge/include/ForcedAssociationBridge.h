#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
// Returns nil if the selector exists and its full ABI signature matches.
// Accept NSObject rather than hard-linking to a private CoreWLAN declaration.
FOUNDATION_EXPORT NSString * _Nullable APSWForcedAssociationAvailability(
    NSObject *interface, BOOL enterprise);

// Returns nil on API success, or a sanitized error. Never retries or logs credentials.
FOUNDATION_EXPORT NSString * _Nullable APSWForceAssociate(
    NSObject *interface, NSObject *network, NSString * _Nullable username,
    NSString * _Nullable password, BOOL enterprise);
// Constructs local CoreWiFi parameters only. Never invokes an association method.
FOUNDATION_EXPORT NSString *APSWInspectCoreWiFiParameters(
    NSObject *interface, NSObject *network, NSString *expectedInterfaceName,
    NSString *expectedBSSID, NSData *expectedSSID, BOOL enterprise, BOOL personal);
// Opaque, single-use local preparation. No credentials in its report.
@interface APSWCoreWiFiPreparation : NSObject
@property(nonatomic, readonly) BOOL ready;
@property(nonatomic, copy, readonly) NSString *report;
@end
FOUNDATION_EXPORT APSWCoreWiFiPreparation *APSWPrepareCoreWiFiAssociation(
    NSObject *interface, NSObject *network, NSString *expectedInterfaceName,
    NSString *expectedBSSID, NSData *expectedSSID, BOOL enterprise, BOOL personal,
    NSString * _Nullable username, NSString * _Nullable password);
// Calls the gate immediately before submission; false means no submission.
// A non-nil return is a sanitized failure. Never retries or falls back.
FOUNDATION_EXPORT NSString * _Nullable APSWSubmitCoreWiFiAssociation(
    APSWCoreWiFiPreparation *prepared, BOOL (^gate)(void));
// Whitelisted native status fields only, never profile or credential descriptions.
FOUNDATION_EXPORT NSString *APSWReadCoreWiFiStatus(NSObject *interface);
// Native EAPOL reference experiment: signature and local arguments.
FOUNDATION_EXPORT NSString * _Nullable APSWNativeEAPOLSelectorAvailability(NSObject *interface);
FOUNDATION_EXPORT NSString *APSWInspectNativeEAPOLReference(
    NSObject *interface, NSObject *network, NSData *expectedSSID);
// Repeat local validation, call the gate immediately before one invocation.
// No explicit credentials or certificate trust overrides. Nil on API success.
FOUNDATION_EXPORT NSString * _Nullable APSWSubmitNativeEAPOLAssociation(
    NSObject *interface, NSObject *network, NSData *expectedSSID, BOOL (^gate)(void));
// Read only timestamp-filtered roam history for the original SSID. No scans or mutations.
FOUNDATION_EXPORT NSString *APSWReadNativeRoamHistory(NSObject *interface,
    NSData *expectedSSID, NSDate *startedAt, NSDate *endedAt);
// AutoJoin local preflight: verify interface identity, selector ABI and
// local best/manual parameter labels. Never submit a request.
FOUNDATION_EXPORT NSString *APSWInspectAutoJoinParameters(NSObject *interface,
    NSString *expectedInterfaceName);
// Repeats local validation and submits exactly one request only if gate allows.
// Result is a sanitized report, not a guarantee of AP selection.
FOUNDATION_EXPORT NSString *APSWSubmitAutoJoin(NSObject *interface,
    NSString *expectedInterfaceName, BOOL (^gate)(void));
NS_ASSUME_NONNULL_END
