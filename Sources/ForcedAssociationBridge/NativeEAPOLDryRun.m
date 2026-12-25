#import "ForcedAssociationBridge.h"
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <string.h>

// The observed CWInterface selector takes a CF-style opaque item reference.
// C prototypes are based on Apple's published EAP8021X configuration headers.
// The inspection entry point never invokes an association. The separate live
// entry point requires a final caller-supplied submission gate.
typedef struct __EAPOLClientItemID *APSWItemID;
typedef APSWItemID (*APSWCreateSSIDItem)(CFDataRef);
typedef CFDataRef (*APSWGetItemSSID)(APSWItemID);
typedef CFTypeID (*APSWItemTypeID)(void);

static const char *APSWBaseType(const char *type) {
    while (type && *type && strchr("rnNoORV", *type)) ++type;
    return type ?: "";
}
static BOOL APSWTypeIs(const char *actual, const char *expected) {
    return strcmp(APSWBaseType(actual), expected) == 0;
}
static BOOL APSWObjectType(const char *type) {
    type = APSWBaseType(type);
    return strcmp(type, "@") == 0 || (type[0] == '@' && type[1] == '"');
}
static SEL APSWNativeSelector(void) {
    return NSSelectorFromString(@"associateToEnterpriseNetwork:clientItemID:username:password:identity:forceBSSID:remember:error:");
}
static NSMethodSignature *APSWNativeSignature(NSObject *interface) {
    SEL sel = APSWNativeSelector();
    if (!interface || !class_getInstanceMethod(object_getClass(interface), sel) ||
        ![interface respondsToSelector:sel]) return nil;
    NSMethodSignature *sig = [interface methodSignatureForSelector:sel];
    if (!sig || sig.numberOfArguments != 10 ||
        !APSWTypeIs(sig.methodReturnType, @encode(BOOL)) ||
        sig.methodReturnLength != sizeof(BOOL) ||
        !APSWObjectType([sig getArgumentTypeAtIndex:0]) ||
        !APSWTypeIs([sig getArgumentTypeAtIndex:1], ":") ||
        !APSWObjectType([sig getArgumentTypeAtIndex:2]) ||
        !APSWTypeIs([sig getArgumentTypeAtIndex:3], "^{__EAPOLClientItemID=}") ||
        !APSWObjectType([sig getArgumentTypeAtIndex:4]) ||
        !APSWObjectType([sig getArgumentTypeAtIndex:5]) ||
        !(APSWTypeIs([sig getArgumentTypeAtIndex:6], "^{__SecIdentity=}") ||
          APSWTypeIs([sig getArgumentTypeAtIndex:6], "^{OpaqueSecIdentityRef=}")) ||
        !APSWTypeIs([sig getArgumentTypeAtIndex:7], @encode(BOOL)) ||
        !APSWTypeIs([sig getArgumentTypeAtIndex:8], @encode(BOOL)) ||
        !APSWTypeIs([sig getArgumentTypeAtIndex:9], "^@")) return nil;
    return sig;
}
NSString *APSWNativeEAPOLSelectorAvailability(NSObject *interface) {
    @try {
        return APSWNativeSignature(interface) ? nil : @"Native item-ID selector missing or ABI incompatible.";
    } @catch (NSException *exception) {
        return @"Native item-ID selector inspection failed.";
    }
}

static void *APSWLoadEAPOL(void) {
    // Keep CF runtime class implementations loaded for this process.
    static void *handle = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        handle = dlopen("/System/Library/PrivateFrameworks/EAP8021X.framework/EAP8021X",
                        RTLD_LOCAL | RTLD_LAZY);
        if (!handle) handle = dlopen("/System/Library/PrivateFrameworks/EAP8021X.framework/Versions/A/EAP8021X",
                                     RTLD_LOCAL | RTLD_LAZY);
    });
    return handle;
}

static NSString *APSWNativeOperation(NSObject *interface, NSObject *network,
                                     NSData *expectedSSID, BOOL live, BOOL (^gate)(void),
                                     NSString **failureOut) {
    NSMutableArray<NSString *> *lines = [NSMutableArray arrayWithObject:
        live ? @"=== Native EAPOL reference submission ===" : @"=== Native EAPOL reference dry run ==="];
    NSString *failure = nil;
    BOOL submitted = NO;
    NSString *stage = @"selector ABI";
    BOOL passed = NO;
    APSWItemID item = NULL;
    @try {
        do {
            NSMethodSignature *sig = APSWNativeSignature(interface);
            if (!sig) break;
            [lines addObject:@"Native item-ID association selector: full ABI compatible (NOT invoked)"];
            stage = @"SSID input";
            if (!network || ![expectedSSID isKindOfClass:NSData.class] ||
                expectedSSID.length == 0 || expectedSSID.length > 32) break;
            stage = @"EAP8021X read-only symbols";
            void *handle = APSWLoadEAPOL();
            if (!handle) break;
            APSWCreateSSIDItem create = (APSWCreateSSIDItem)dlsym(handle, "EAPOLClientItemIDCreateWithWLANSSID");
            APSWGetItemSSID getSSID = (APSWGetItemSSID)dlsym(handle, "EAPOLClientItemIDGetWLANSSID");
            APSWItemTypeID typeID = (APSWItemTypeID)dlsym(handle, "EAPOLClientItemIDGetTypeID");
            if (!create || !getSSID || !typeID) break;
            [lines addObject:@"SSID reference constructor and readback functions: available"];
            stage = @"local item reference construction";
            item = create((__bridge CFDataRef)expectedSSID);
            if (!item || CFGetTypeID((CFTypeRef)item) != typeID()) break;
            CFDataRef actual = getSSID(item);
            if (!actual || CFGetTypeID(actual) != CFDataGetTypeID() ||
                !CFEqual(actual, (__bridge CFDataRef)expectedSSID)) break;
            [lines addObject:@"EAPOLClientItemID: correct CF type and exact SSID bytes verified"];

            // Build and inspect exactly the same arguments in both modes.
            // Keep the item reference alive through any synchronous invocation.
            stage = @"local argument round trip";
            NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
            inv.target = interface;
            inv.selector = APSWNativeSelector();
            __unsafe_unretained id networkArg = network;
            __unsafe_unretained id username = nil, password = nil;
            void *identity = NULL;
            BOOL force = YES, remember = NO;
            NSError *__autoreleasing error = nil;
            NSError *__autoreleasing *errorOut = &error;
            [inv setArgument:&networkArg atIndex:2];
            [inv setArgument:&item atIndex:3];
            [inv setArgument:&username atIndex:4];
            [inv setArgument:&password atIndex:5];
            [inv setArgument:&identity atIndex:6];
            [inv setArgument:&force atIndex:7];
            [inv setArgument:&remember atIndex:8];
            [inv setArgument:&errorOut atIndex:9];

            __unsafe_unretained id networkRead = nil;
            __unsafe_unretained id usernameRead = nil, passwordRead = nil;
            APSWItemID itemRead = NULL;
            void *identityRead = NULL;
            BOOL forceRead = NO, rememberRead = YES;
            NSError *__autoreleasing *errorOutRead = NULL;
            [inv getArgument:&networkRead atIndex:2];
            [inv getArgument:&itemRead atIndex:3];
            [inv getArgument:&usernameRead atIndex:4];
            [inv getArgument:&passwordRead atIndex:5];
            [inv getArgument:&identityRead atIndex:6];
            [inv getArgument:&forceRead atIndex:7];
            [inv getArgument:&rememberRead atIndex:8];
            [inv getArgument:&errorOutRead atIndex:9];
            if (networkRead != network || itemRead != item || usernameRead ||
                passwordRead || identityRead || !forceRead || rememberRead ||
                errorOutRead != errorOut) break;
            [lines addObject:@"Argument readback: exact selected network and item reference retained"];
            [lines addObject:@"Argument readback: username=nil; password=nil; identity=nil; forceBSSID=true; remember=false"];
            passed = YES;
            if (live) {
                if (!gate || !gate()) {
                    failure = @"Native EAPOL submission cancelled or original link changed.";
                    break;
                }
                // The only live invocation. No fallback or automatic retry.
                submitted = YES;
                [inv invoke];
                BOOL success = NO;
                [inv getReturnValue:&success];
                if (!success) {
                    failure = error ? [NSString stringWithFormat:@"Native EAPOL error %@ (%ld)",
                                      error.domain, (long)error.code]
                                    : @"Native EAPOL returned false without an error.";
                }
            }
        } while (0);
    } @catch (NSException *exception) {
        failure = submitted ? @"Native EAPOL invocation raised an Objective-C exception; no retry."
                            : @"Native EAPOL preflight raised an Objective-C exception; not submitted.";
        [lines addObject:@"Native reference operation raised an exception (details omitted)"];
    } @finally {
        if (item) CFRelease((CFTypeRef)item);
    }
    [lines addObject:passed ? @"Native EAPOL preflight: PASS (local only)"
        : [NSString stringWithFormat:@"Native EAPOL preflight: FAIL at %@", stage]];
    if (live) {
        if (!passed && !failure)
            failure = [NSString stringWithFormat:@"Native EAPOL preflight failed at %@; not submitted.", stage];
        if (!submitted && !failure) failure = @"Native EAPOL not submitted.";
        if (failureOut) *failureOut = failure;
        [lines addObject:submitted ? @"One association invocation attempted." : @"No association submitted."];
    } else {
        [lines addObject:@"No association submitted; no credential lookup or trust changes. Authorization, native credential resolution, trust reuse and target enforcement are unverified."];
    }
    return [lines componentsJoinedByString:@"\n"];
}

NSString *APSWInspectNativeEAPOLReference(NSObject *interface, NSObject *network,
                                        NSData *expectedSSID) {
    return APSWNativeOperation(interface, network, expectedSSID, NO, nil, NULL);
}

NSString *APSWSubmitNativeEAPOLAssociation(NSObject *interface, NSObject *network,
                                         NSData *expectedSSID, BOOL (^gate)(void)) {
    NSString *failure = nil;
    APSWNativeOperation(interface, network, expectedSSID, YES, gate, &failure);
    return failure;
}
