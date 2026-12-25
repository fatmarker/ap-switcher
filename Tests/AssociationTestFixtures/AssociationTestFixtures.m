#import "AssociationTestFixtures.h"
#import <Security/SecIdentity.h>

// Use real Objective-C BOOL, SecIdentityRef and NSError** ABI; no CoreWLAN dependency.
@interface APSWMockAssociation ()
@property(nonatomic, readwrite) NSUInteger invocationCount;
@property(nonatomic, readwrite) BOOL capturedForce;
@property(nonatomic, readwrite) BOOL capturedRemember;
@property(nonatomic, readwrite) BOOL capturedIdentityWasNil;
@property(nonatomic, readwrite) BOOL capturedErrorPointerWasPresent;
@property(nonatomic, readwrite) BOOL capturedEnterprise;
@property(nonatomic, strong, readwrite, nullable) NSObject *capturedNetwork;
@property(nonatomic, copy, readwrite, nullable) NSString *capturedUsername;
@property(nonatomic, copy, readwrite, nullable) NSString *capturedPassword;
@end

@implementation APSWMockAssociation
- (BOOL)recordNetwork:(NSObject *)network
             username:(NSString *)username
             password:(NSString *)password
           enterprise:(BOOL)enterprise
        identityIsNil:(BOOL)identityIsNil
           forceBSSID:(BOOL)forceBSSID
             remember:(BOOL)remember
                error:(out NSError **)error {
    self.invocationCount += 1;
    self.capturedNetwork = network;
    self.capturedUsername = username;
    self.capturedPassword = password;
    self.capturedEnterprise = enterprise;
    self.capturedIdentityWasNil = identityIsNil;
    self.capturedForce = forceBSSID;
    self.capturedRemember = remember;
    self.capturedErrorPointerWasPresent = error != NULL;
    if (self.failureMode == 1) {
        if (error) *error = [NSError errorWithDomain:@"APSWMockError" code:42
                                           userInfo:@{NSLocalizedDescriptionKey: @"fixture-secret-description"}];
        return NO;
    }
    if (self.failureMode == 2) return NO;
    if (self.failureMode == 3) {
        @throw [NSException exceptionWithName:@"APSWMockException"
                                       reason:@"fixture-secret-exception" userInfo:nil];
    }
    return YES;
}
- (BOOL)associateToNetwork:(NSObject *)network password:(NSString *)password
                forceBSSID:(BOOL)forceBSSID remember:(BOOL)remember
                     error:(out NSError **)error {
    return [self recordNetwork:network username:nil password:password enterprise:NO
                  identityIsNil:YES forceBSSID:forceBSSID remember:remember error:error];
}
- (BOOL)associateToEnterpriseNetwork:(NSObject *)network identity:(SecIdentityRef)identity
                            username:(NSString *)username password:(NSString *)password
                          forceBSSID:(BOOL)forceBSSID remember:(BOOL)remember
                               error:(out NSError **)error {
    return [self recordNetwork:network username:username password:password enterprise:YES
                  identityIsNil:identity == NULL forceBSSID:forceBSSID remember:remember error:error];
}
@end
