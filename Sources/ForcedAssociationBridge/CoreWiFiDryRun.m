#import "ForcedAssociationBridge.h"
#import <objc/runtime.h>
#import <string.h>

// Every private method is checked immediately before use. No KVC, raw IMP
// casts, direct XPC, service-type guesses, entitlement changes or fallback.
static const char *APSWTypeBase(const char *type) {
    while (type && *type && strchr("rnNoORV", *type)) ++type;
    return type ?: "";
}
static BOOL APSWIsType(const char *actual, const char *expected) {
    actual = APSWTypeBase(actual);
    if (strcmp(expected, "@") == 0)
        return strcmp(actual, "@") == 0 || (actual[0] == '@' && actual[1] == '"');
    return strcmp(actual, expected) == 0;
}
static NSMethodSignature *APSWCheck(id object, SEL selector, const char *result,
                                     NSUInteger count, const char *argument) {
    if (!object || !class_getInstanceMethod(object_getClass(object), selector) ||
        ![object respondsToSelector:selector]) return nil;
    NSMethodSignature *sig = [object methodSignatureForSelector:selector];
    if (!sig || sig.numberOfArguments != count ||
        !APSWIsType(sig.methodReturnType, result) ||
        !APSWIsType([sig getArgumentTypeAtIndex:0], "@") ||
        !APSWIsType([sig getArgumentTypeAtIndex:1], ":")) return nil;
    if (argument && !APSWIsType([sig getArgumentTypeAtIndex:2], argument)) return nil;
    return sig;
}
static id APSWGetObject(id object, NSString *name) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, "@", 2, NULL);
    if (!sig || sig.methodReturnLength != sizeof(id))
        @throw [NSException exceptionWithName:@"APSWInspection" reason:name userInfo:nil];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv invoke];
    __unsafe_unretained id value = nil;
    [inv getReturnValue:&value];
    return value;
}
static void APSWSetObject(id object, NSString *name, id value) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, "v", 3, "@");
    if (!sig) @throw [NSException exceptionWithName:@"APSWInspection" reason:name userInfo:nil];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv setArgument:&value atIndex:2];
    [inv invoke];
}
static BOOL APSWGetBool(id object, NSString *name) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, @encode(BOOL), 2, NULL);
    if (!sig || sig.methodReturnLength != sizeof(BOOL))
        @throw [NSException exceptionWithName:@"APSWInspection" reason:name userInfo:nil];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv invoke];
    BOOL value = NO;
    [inv getReturnValue:&value];
    return value;
}
static void APSWSetBool(id object, NSString *name, BOOL value) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, "v", 3, @encode(BOOL));
    if (!sig) @throw [NSException exceptionWithName:@"APSWInspection" reason:name userInfo:nil];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv setArgument:&value atIndex:2];
    [inv invoke];
}
static id APSWNewLocalObject(Class cls) {
    if (!cls || ![cls isSubclassOfClass:NSObject.class]) return nil;
    id object = [[cls alloc] init];
#if !__has_feature(objc_arc)
    return [object autorelease];
#else
    return object;
#endif
}
static BOOL APSWMatchesBSSID(id value, NSString *expected) {
    return [value isKindOfClass:NSString.class] &&
        [(NSString *)value caseInsensitiveCompare:expected] == NSOrderedSame;
}
static BOOL APSWMatchesSSID(id value, NSData *expected) {
    if ([value isKindOfClass:NSData.class]) return [value isEqualToData:expected];
    if ([value isKindOfClass:NSString.class])
        return [[value dataUsingEncoding:NSUTF8StringEncoding] isEqualToData:expected];
    return NO;
}
static BOOL APSWScanMatches(id object, Class cls, NSString *bssid, NSData *ssid) {
    return object && [object isKindOfClass:cls] &&
        APSWMatchesBSSID(APSWGetObject(object, @"BSSID"), bssid) &&
        APSWMatchesSSID(APSWGetObject(object, @"SSID"), ssid);
}
NSString *APSWInspectCoreWiFiParameters(NSObject *interface, NSObject *network,
    NSString *expectedInterfaceName, NSString *expectedBSSID, NSData *expectedSSID,
    BOOL enterprise, BOOL personal) {
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    NSString *stage = @"runtime class lookup";
    BOOL passed = NO;
    @try {
        do {
            Class interfaceClass = NSClassFromString(@"CWFInterface");
            Class scanClass = NSClassFromString(@"CWFScanResult");
            Class parametersClass = NSClassFromString(@"CWFAssocParameters");
            Class credentialsClass = NSClassFromString(@"CWFEAPCredentials");
            if (!interfaceClass || !scanClass || !parametersClass ||
                (enterprise && !credentialsClass) || (enterprise && personal)) break;
            [lines addObject:@"Required runtime classes: available"];
            stage = @"CWInterface.corewifi getter and type";
            id underlying = APSWGetObject(interface, @"corewifi");
            if (![underlying isKindOfClass:interfaceClass]) break;
            stage = @"underlying interface name";
            id name = APSWGetObject(underlying, @"interfaceName");
            if (![name isKindOfClass:NSString.class] || ![name isEqualToString:expectedInterfaceName]) break;
            [lines addObject:@"Underlying CWFInterface: exact interface name verified"];

            // Only inspect the prospective association selector. Never invoke it.
            stage = @"associateWithParameters:error: ABI";
            NSMethodSignature *sig = APSWCheck(underlying,
                NSSelectorFromString(@"associateWithParameters:error:"), @encode(BOOL), 4, "@");
            if (!sig || sig.methodReturnLength != sizeof(BOOL) ||
                !APSWIsType([sig getArgumentTypeAtIndex:3], "^@")) break;
            [lines addObject:@"Direct association selector ABI: compatible (NOT invoked)"];

            stage = @"CWNetwork.coreWiFiScanResult getter and target identity";
            id scan = APSWGetObject(network, @"coreWiFiScanResult");
            if (!APSWScanMatches(scan, scanClass, expectedBSSID, expectedSSID)) break;
            [lines addObject:@"Underlying CWFScanResult: exact BSSID and SSID verified"];

            stage = @"local CWFAssocParameters initialization";
            id params = APSWNewLocalObject(parametersClass);
            if (![params isKindOfClass:parametersClass]) break;
            stage = @"local association flags and scan result";
            APSWSetObject(params, @"setScanResult:", scan);
            APSWSetBool(params, @"setForceBSSID:", YES);
            APSWSetBool(params, @"setFindAndJoinNetwork:", NO);
            APSWSetBool(params, @"setRememberUponSuccessfulAssociation:", NO);

            stage = @"local authentication parameters";
            // Fixed dummy values, never real credentials; never send or log them.
            NSString *dummyUser = @"APSW-dry-run-user";
            NSString *dummyPassword = @"APSW-dry-run-password";
            if (enterprise) {
                id credentials = APSWNewLocalObject(credentialsClass);
                if (![credentials isKindOfClass:credentialsClass]) break;
                APSWSetObject(credentials, @"setUsername:", dummyUser);
                APSWSetObject(credentials, @"setPassword:", dummyPassword);
                APSWSetObject(params, @"setEAPCredentials:", credentials);
                id stored = APSWGetObject(params, @"EAPCredentials");
                if (![stored isKindOfClass:credentialsClass] ||
                    ![APSWGetObject(stored, @"username") isEqual:dummyUser] ||
                    ![APSWGetObject(stored, @"password") isEqual:dummyPassword] ||
                    APSWGetObject(params, @"password") != nil) break;
                [lines addObject:@"Dummy enterprise credentials: round trip verified"];
            } else if (personal) {
                APSWSetObject(params, @"setPassword:", dummyPassword);
                if (![APSWGetObject(params, @"password") isEqual:dummyPassword] ||
                    APSWGetObject(params, @"EAPCredentials") != nil) break;
                [lines addObject:@"Dummy personal password: round trip verified"];
            } else {
                if (APSWGetObject(params, @"password") != nil ||
                    APSWGetObject(params, @"EAPCredentials") != nil) break;
                [lines addObject:@"Open network parameters: no credentials"];
            }

            // Re-read the copy of the scan result and every flag after the
            // credential setters, to detect unexpected mutation of parameters.
            stage = @"final parameter readback";
            BOOL force = APSWGetBool(params, @"forceBSSID");
            BOOL find = APSWGetBool(params, @"findAndJoinNetwork");
            BOOL remember = APSWGetBool(params, @"rememberUponSuccessfulAssociation");
            [lines addObject:[NSString stringWithFormat:
                @"Readback: forceBSSID=%@; findAndJoinNetwork=%@; rememberUponSuccessfulAssociation=%@",
                force ? @"true" : @"false", find ? @"true" : @"false", remember ? @"true" : @"false"]];
            if (!force || find || remember ||
                !APSWScanMatches(APSWGetObject(params, @"scanResult"), scanClass, expectedBSSID, expectedSSID)) break;
            [lines addObject:@"Parameter scan result: exact BSSID and SSID retained"];
            stage = @"local known-network profile default";
            if (APSWGetObject(params, @"knownNetworkProfile") != nil) break;
            [lines addObject:@"Known network profile: nil (not retrieved or modified)"];
            passed = YES;
        } while (0);
    } @catch (NSException *exception) {
        // Never log arbitrary exception reasons or descriptions, including
        // parameter objects. Only the fixed diagnostic stage is reported.
        [lines addObject:@"Runtime inspection raised an Objective-C exception (details omitted)"];
    }
    [lines insertObject:passed ? @"PASS: Local CoreWiFi preflight verified."
        : [NSString stringWithFormat:@"FAIL: %@", stage] atIndex:0];
    return [lines componentsJoinedByString:@"\n"];
}
