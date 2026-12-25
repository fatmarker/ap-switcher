#import "ForcedAssociationBridge.h"
#import <objc/runtime.h>
#import <string.h>

// No private framework linking, fabricated entitlements, or OS-version assumptions.
// Objective-C invocation handles BOOL and out-argument ABI for the current architecture.
static const char *APSWUnqualified(const char *type) {
    while (type && *type && strchr("rnNoORV", *type)) ++type;
    return type ?: "";
}
static BOOL APSWType(const char *actual, const char *expected) {
    return strcmp(APSWUnqualified(actual), expected) == 0;
}
static BOOL APSWObject(const char *type) {
    type = APSWUnqualified(type);
    return strcmp(type, "@") == 0 || (type[0] == '@' && type[1] == '"');
}
static BOOL APSWIdentity(const char *type) {
    // Observed Sequoia encoding, plus the historical SDK opaque identity spelling.
    return APSWType(type, "^{__SecIdentity=}") ||
           APSWType(type, "^{OpaqueSecIdentityRef=}");
}
static SEL APSWSelector(BOOL enterprise) {
    return NSSelectorFromString(enterprise
        ? @"associateToEnterpriseNetwork:identity:username:password:forceBSSID:remember:error:"
        : @"associateToNetwork:password:forceBSSID:remember:error:");
}
static NSMethodSignature *APSWValidatedSignature(NSObject *interface, BOOL enterprise) {
    SEL sel = APSWSelector(enterprise);
    // Do not invoke forwarded or guessed selectors.
    if (!interface || !class_getInstanceMethod(object_getClass(interface), sel) ||
        ![interface respondsToSelector:sel]) return nil;
    NSMethodSignature *sig = [interface methodSignatureForSelector:sel];
    if (!sig || sig.numberOfArguments != (enterprise ? 9 : 7) ||
        !APSWType(sig.methodReturnType, @encode(BOOL)) ||
        sig.methodReturnLength != sizeof(BOOL) ||
        !APSWObject([sig getArgumentTypeAtIndex:0]) ||
        !APSWType([sig getArgumentTypeAtIndex:1], ":") ||
        !APSWObject([sig getArgumentTypeAtIndex:2])) return nil;
    if (enterprise) {
        if (!APSWIdentity([sig getArgumentTypeAtIndex:3]) ||
            !APSWObject([sig getArgumentTypeAtIndex:4]) ||
            !APSWObject([sig getArgumentTypeAtIndex:5]) ||
            !APSWType([sig getArgumentTypeAtIndex:6], @encode(BOOL)) ||
            !APSWType([sig getArgumentTypeAtIndex:7], @encode(BOOL)) ||
            !APSWType([sig getArgumentTypeAtIndex:8], "^@")) return nil;
    } else {
        if (!APSWObject([sig getArgumentTypeAtIndex:3]) ||
            !APSWType([sig getArgumentTypeAtIndex:4], @encode(BOOL)) ||
            !APSWType([sig getArgumentTypeAtIndex:5], @encode(BOOL)) ||
            !APSWType([sig getArgumentTypeAtIndex:6], "^@")) return nil;
    }
    return sig;
}
NSString *APSWForcedAssociationAvailability(NSObject *interface, BOOL enterprise) {
    @try {
        return APSWValidatedSignature(interface, enterprise) ? nil :
            @"Required forceBSSID selector missing or ABI signature incompatible.";
    } @catch (NSException *exception) {
        return @"Runtime signature inspection failed.";
    }
}
NSString *APSWForceAssociate(NSObject *interface, NSObject *network,
                            NSString *username, NSString *password, BOOL enterprise) {
    @try {
        NSMethodSignature *sig = APSWValidatedSignature(interface, enterprise);
        if (!sig) return @"Forced BSSID selector missing or incompatible; no fallback.";
        if (!network || (enterprise && (!username.length || !password.length)))
            return @"Forced BSSID authentication prerequisites missing.";
        NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:sig];
        invocation.target = interface;
        invocation.selector = APSWSelector(enterprise);
        BOOL force = YES;
        BOOL remember = NO;
        NSError *__autoreleasing error = nil;
        NSError *__autoreleasing *errorOut = &error;
        void *identity = NULL;
        [invocation setArgument:&network atIndex:2];
        if (enterprise) {
            [invocation setArgument:&identity atIndex:3];
            [invocation setArgument:&username atIndex:4];
            [invocation setArgument:&password atIndex:5];
            [invocation setArgument:&force atIndex:6];
            [invocation setArgument:&remember atIndex:7];
            [invocation setArgument:&errorOut atIndex:8];
        } else {
            [invocation setArgument:&password atIndex:3];
            [invocation setArgument:&force atIndex:4];
            [invocation setArgument:&remember atIndex:5];
            [invocation setArgument:&errorOut atIndex:6];
        }
        // Exactly one synchronous invocation; arguments remain alive until return.
        [invocation invoke];
        BOOL success = NO;
        [invocation getReturnValue:&success];
        if (success) return nil;
        return error ? [NSString stringWithFormat:@"Forced CoreWLAN error %@ (%ld)", error.domain, (long)error.code]
                     : @"Forced CoreWLAN returned false without an error.";
    } @catch (NSException *exception) {
        // Do not include exception reason: private APIs may embed sensitive arguments.
        return @"Forced CoreWLAN invocation raised an Objective-C exception; no retry.";
    }
}
