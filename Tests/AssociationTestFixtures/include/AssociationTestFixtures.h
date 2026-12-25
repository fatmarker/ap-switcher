#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
// Test-only, inert Objective-C object. Never creates or accesses a Wi-Fi interface.
@interface APSWMockAssociation : NSObject
@property(nonatomic, readonly) NSUInteger invocationCount;
@property(nonatomic, readonly) BOOL capturedForce;
@property(nonatomic, readonly) BOOL capturedRemember;
@property(nonatomic, readonly) BOOL capturedIdentityWasNil;
@property(nonatomic, readonly) BOOL capturedErrorPointerWasPresent;
@property(nonatomic, readonly) BOOL capturedEnterprise;
@property(nonatomic, readonly) BOOL capturedItemWasPresent;
@property(nonatomic, strong, readonly, nullable) NSObject *capturedNetwork;
@property(nonatomic, copy, readonly, nullable) NSString *capturedUsername;
@property(nonatomic, copy, readonly, nullable) NSString *capturedPassword;
// 0: success, 1: NSError, 2: false without NSError, 3: exception.
@property(nonatomic) NSInteger failureMode;
@end
NS_ASSUME_NONNULL_END
