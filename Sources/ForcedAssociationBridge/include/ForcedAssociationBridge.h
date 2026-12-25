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
NS_ASSUME_NONNULL_END
