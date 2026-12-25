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
@interface APSWCoreWiFiPreparation ()
@property(nonatomic, readwrite) BOOL ready;
@property(nonatomic, copy, readwrite) NSString *report;
@property(nonatomic, strong, nullable) id underlying;
@property(nonatomic, strong, nullable) id parameters;
@property(nonatomic, copy, nullable) NSString *targetBSSID;
@property(nonatomic, copy, nullable) NSData *targetSSID;
@property(nonatomic, copy, nullable) NSString *interfaceName;
@property(nonatomic) BOOL consumed;
@end
@implementation APSWCoreWiFiPreparation
#if !__has_feature(objc_arc)
- (void)dealloc {
    [_report release]; [_underlying release]; [_parameters release];
    [_targetBSSID release]; [_targetSSID release]; [_interfaceName release];
    [super dealloc];
}
#endif
@end

static id APSWGetObjectWithArgument(id object, NSString *name, id argument) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, "@", 3, "@");
    if (!sig || sig.methodReturnLength != sizeof(id))
        @throw [NSException exceptionWithName:@"APSWInspection" reason:name userInfo:nil];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv setArgument:&argument atIndex:2];
    [inv invoke];
    __unsafe_unretained id value = nil;
    [inv getReturnValue:&value];
    return value;
}
static BOOL APSWProfileMatches(id profile, Class profileClass, NSData *ssid, NSString *identifier) {
    if (!profile || !profileClass || ![profile isKindOfClass:profileClass]) return NO;
    id actual = APSWGetObject(profile, @"identifier");
    return [actual isKindOfClass:NSString.class] &&
        [(NSString *)actual length] > 0 &&
        (!identifier || [actual isEqualToString:identifier]) &&
        APSWMatchesSSID(APSWGetObject(profile, @"SSID"), ssid) &&
        APSWGetBool(profile, @"isEAP");
}

// Read-only profile diagnosis. Report presence and checks, never identifiers,
// EAP dictionaries, server names, credential values or raw object descriptions.
static BOOL APSWDescribeProfile(id profile, Class profileClass, NSData *ssid,
                                 NSString *label, NSMutableArray<NSString *> *lines,
                                 NSString **identifierOut) {
    if (!profile) {
        [lines addObject:[NSString stringWithFormat:@"%@: nil", label]];
        return NO;
    }
    if (!profileClass || ![profile isKindOfClass:profileClass]) {
        [lines addObject:[NSString stringWithFormat:@"%@: unexpected object type (%@)",
                          label, NSStringFromClass([profile class])]];
        return NO;
    }
    BOOL identifierOK = NO, ssidOK = NO, enterpriseOK = NO;
    @try {
        id identifier = APSWGetObject(profile, @"identifier");
        identifierOK = [identifier isKindOfClass:NSString.class] && [(NSString *)identifier length] > 0;
        if (identifierOK && identifierOut) *identifierOut = identifier;
        [lines addObject:[NSString stringWithFormat:@"%@ identifier: %@",
                          label, identifierOK ? @"nonempty string" : (identifier ?
                            [NSString stringWithFormat:@"missing/unsupported value type (%@)", NSStringFromClass([identifier class])] : @"nil")]];
    } @catch (NSException *exception) {
        [lines addObject:[NSString stringWithFormat:@"%@ identifier: getter unavailable", label]];
    }
    @try {
        id value = APSWGetObject(profile, @"SSID");
        ssidOK = APSWMatchesSSID(value, ssid);
        [lines addObject:[NSString stringWithFormat:@"%@ SSID: %@",
                          label, ssidOK ? @"matches target" : (value ? @"does not match or unsupported type" : @"nil")]];
    } @catch (NSException *exception) {
        [lines addObject:[NSString stringWithFormat:@"%@ SSID: getter unavailable", label]];
    }
    @try {
        enterpriseOK = APSWGetBool(profile, @"isEAP");
        [lines addObject:[NSString stringWithFormat:@"%@ isEAP: %@", label, enterpriseOK ? @"true" : @"false"]];
    } @catch (NSException *exception) {
        [lines addObject:[NSString stringWithFormat:@"%@ isEAP: getter unavailable", label]];
    }
    return identifierOK && ssidOK && enterpriseOK;
}

static id APSWInspectExistingEnterpriseProfile(id underlying, id scan, NSData *ssid,
                                                NSMutableArray<NSString *> *lines,
                                                BOOL *bothNil) {
    BOOL currentRead = NO, matchingRead = NO;
    if (bothNil) *bothNil = NO;
    Class profileClass = NSClassFromString(@"CWFNetworkProfile");
    id current = nil;
    id matching = nil;
    @try {
        current = APSWGetObject(underlying, @"currentKnownNetworkProfile");
        currentRead = YES;
    } @catch (NSException *exception) {
        [lines addObject:@"Current profile lookup: getter unavailable or raised exception"];
    }
    @try {
        matching = APSWGetObjectWithArgument(underlying, @"knownNetworkProfileMatchingScanResult:", scan);
        matchingRead = YES;
    } @catch (NSException *exception) {
        [lines addObject:@"Target profile lookup: getter unavailable or raised exception"];
    }
    if (bothNil) *bothNil = currentRead && matchingRead && !current && !matching;
    NSString *currentIdentifier = nil;
    NSString *matchingIdentifier = nil;
    BOOL currentOK = APSWDescribeProfile(current, profileClass, ssid, @"Current profile", lines, &currentIdentifier);
    BOOL matchingOK = APSWDescribeProfile(matching, profileClass, ssid, @"Target profile", lines, &matchingIdentifier);
    BOOL identifiersMatch = currentIdentifier && matchingIdentifier &&
        [currentIdentifier isEqualToString:matchingIdentifier];
    [lines addObject:[NSString stringWithFormat:@"Profile identifiers match: %@",
                      identifiersMatch ? @"yes" : (currentIdentifier && matchingIdentifier ? @"no" : @"not comparable")]];
    BOOL verified = currentOK && matchingOK && identifiersMatch;
    [lines addObject:verified ? @"Enterprise profile compatibility: verified" :
                     @"Enterprise profile compatibility: NOT verified (live association remains blocked)"];
    return verified ? current : nil;
}

// Read-only recovery experiment. Only used when both native getters actually
// returned nil, never when either getter failed or returned conflicting data.
static NSInteger APSWGetInteger(id object, NSString *name) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, @encode(NSInteger), 2, NULL);
    if (!sig || sig.methodReturnLength != sizeof(NSInteger))
        @throw [NSException exceptionWithName:@"APSWInspection" reason:name userInfo:nil];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv invoke];
    NSInteger value = 0;
    [inv getReturnValue:&value];
    return value;
}

static BOOL APSWEqualOrBothNil(id a, id b) {
    return (!a && !b) || (a && b && [a isEqual:b]);
}

// Only report the presence/shape of trust-related values, not the contents,
// identities, certificate names, EAP dictionaries or descriptions.
static NSString *APSWCollectionSummary(id value, Class expected) {
    if (!value) return @"nil";
    if (![value isKindOfClass:expected]) return @"unexpected type";
    return [NSString stringWithFormat:@"%lu entries", (unsigned long)[value count]];
}

static id APSWRecoverRememberedEnterpriseProfile(id interface, NSData *ssid,
                                                 NSMutableArray<NSString *> *lines) {
    NSString *stage = @"remembered configuration";
    @try {
        Class configClass = NSClassFromString(@"CWConfiguration");
        Class legacyClass = NSClassFromString(@"CWNetworkProfile");
        Class recoveredClass = NSClassFromString(@"CWFNetworkProfile");
        id config = APSWGetObject(interface, @"configuration");
        if (!configClass || !legacyClass || !recoveredClass ||
            ![config isKindOfClass:configClass]) {
            [lines addObject:@"Recovery: configuration or required classes unavailable"];
            return nil;
        }
        id profiles = APSWGetObject(config, @"networkProfiles");
        if (![profiles isKindOfClass:NSOrderedSet.class]) {
            [lines addObject:@"Recovery: expected ordered set of remembered profiles unavailable"];
            return nil;
        }

        stage = @"unique exact SSID/security match";
        NSInteger security = APSWGetInteger(interface, @"security");
        NSUInteger ssidMatches = 0, securityMatches = 0;
        id selected = nil;
        for (id profile in (NSOrderedSet *)profiles) {
            if (![profile isKindOfClass:legacyClass]) {
                [lines addObject:@"Recovery: unexpected remembered-profile type; cannot establish uniqueness"];
                return nil;
            }
            if (!APSWMatchesSSID(APSWGetObject(profile, @"ssidData"), ssid)) continue;
            ssidMatches++;
            if (APSWGetInteger(profile, @"security") != security) continue;
            securityMatches++;
            selected = profile;
        }
        [lines addObject:[NSString stringWithFormat:
            @"Remembered profiles: %lu; exact SSID matches: %lu; exact SSID and security matches: %lu",
            (unsigned long)[profiles count], (unsigned long)ssidMatches, (unsigned long)securityMatches]];
        if (securityMatches != 1) {
            [lines addObject:@"Recovery: no unique exact match"];
            return nil;
        }

        stage = @"CoreWLAN profile conversion";
        id converted = APSWGetObject(selected, @"coreWiFiNetworkProfile");
        if (![converted isKindOfClass:recoveredClass]) {
            [lines addObject:@"Recovery: conversion returned nil or unexpected object type"];
            return nil;
        }
        [lines addObject:@"Recovery: coreWiFiNetworkProfile returned CWFNetworkProfile"];
        NSString *identifier = nil;
        BOOL identityOK = APSWDescribeProfile(converted, recoveredClass, ssid,
            @"Converted profile", lines, &identifier);
        id originalIdentifier = APSWGetObject(selected, @"identifier");
        BOOL comparable = [originalIdentifier isKindOfClass:NSString.class] &&
            [(NSString *)originalIdentifier length] > 0 && identifier != nil;
        BOOL sameIdentifier = comparable && [originalIdentifier isEqual:identifier];
        [lines addObject:[NSString stringWithFormat:@"Original/converted identifiers: %@",
                          comparable ? (sameIdentifier ? @"equal" : @"different") : @"not comparable"]];

        stage = @"converted profile authentication metadata";
        id eap = APSWGetObject(converted, @"EAPProfile");
        id types = APSWGetObject(converted, @"acceptedEAPTypes");
        id innerTypes = APSWGetObject(converted, @"innerAcceptedEAPTypes");
        id names = APSWGetObject(converted, @"TLSTrustedServerNames");
        [lines addObject:[NSString stringWithFormat:@"Converted EAPProfile: %@",
                          APSWCollectionSummary(eap, NSDictionary.class)]];
        [lines addObject:[NSString stringWithFormat:@"Converted accepted EAP types: %@",
                          APSWCollectionSummary(types, NSArray.class)]];
        [lines addObject:[NSString stringWithFormat:@"Converted inner EAP types: %@",
                          APSWCollectionSummary(innerTypes, NSArray.class)]];
        [lines addObject:[NSString stringWithFormat:@"Converted TLS trusted server names: %@",
                          APSWCollectionSummary(names, NSArray.class)]];
        id originalPayload = APSWGetObject(selected, @"payloadUUID");
        id convertedPayload = APSWGetObject(converted, @"payloadUUID");
        BOOL payloadMatches = APSWEqualOrBothNil(originalPayload, convertedPayload);
        [lines addObject:[NSString stringWithFormat:@"Profile payload UUID: %@",
                          payloadMatches ? (originalPayload ? @"retained" : @"absent on both") : @"different or missing"]];

        [lines addObject:@"Trust preservation against the active 802.1X configuration: not established"];
        if (!identityOK || !sameIdentifier || !payloadMatches) {
            [lines addObject:@"Recovery candidate: identity/provenance checks incomplete; not attached"];
            return nil;
        }
        // Even a profile without explicit EAP metadata can be inspected locally.
        // This is NOT authorization for a live association or proof of trust.
        [lines addObject:@"Recovery candidate: identity checks passed; LOCAL COPY TEST ONLY"];
        return converted;
    } @catch (NSException *exception) {
        [lines addObject:[NSString stringWithFormat:@"Recovery stopped at %@ (exception details omitted)", stage]];
        return nil;
    }
}

static BOOL APSWRecoveredProfileCopyMatches(id original, id stored, NSData *ssid) {
    if (!APSWProfileMatches(stored, NSClassFromString(@"CWFNetworkProfile"), ssid,
                            APSWGetObject(original, @"identifier"))) return NO;
    // Explicit readback of the metadata exposed by the converted object.
    // Equality here cannot establish preservation from the original EAPOL profile.
    for (NSString *field in @[@"EAPProfile", @"acceptedEAPTypes", @"innerAcceptedEAPTypes",
                              @"TLSTrustedServerNames", @"payloadUUID"]) {
        if (!APSWEqualOrBothNil(APSWGetObject(original, field), APSWGetObject(stored, field)))
            return NO;
    }
    return YES;
}

static APSWCoreWiFiPreparation *APSWBuildParameters(NSObject *interface, NSObject *network,
    NSString *expectedInterfaceName, NSString *expectedBSSID, NSData *expectedSSID,
    BOOL enterprise, BOOL personal, BOOL live, NSString *username, NSString *password) {
    APSWCoreWiFiPreparation *result = APSWNewLocalObject(APSWCoreWiFiPreparation.class);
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

            // Only inspect the prospective association selector during preparation.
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
            // Dry runs use dummy values. Live preparation receives only the
            // existing SSID's authorized saved credentials; never log them.
            NSString *dummyUser = live ? username : @"APSW-dry-run-user";
            NSString *dummyPassword = live ? password : @"APSW-dry-run-password";
            if ((enterprise && (!dummyUser.length || !dummyPassword.length)) ||
                (personal && !dummyPassword.length)) break;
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
                [lines addObject:live ? @"Saved enterprise credentials: local round trip verified" : @"Dummy enterprise credentials: round trip verified"];
            } else if (personal) {
                APSWSetObject(params, @"setPassword:", dummyPassword);
                if (![APSWGetObject(params, @"password") isEqual:dummyPassword] ||
                    APSWGetObject(params, @"EAPCredentials") != nil) break;
                [lines addObject:live ? @"Saved personal password: local round trip verified" : @"Dummy personal password: round trip verified"];
            } else {
                if (APSWGetObject(params, @"password") != nil ||
                    APSWGetObject(params, @"EAPCredentials") != nil) break;
                [lines addObject:@"Open network parameters: no credentials"];
            }

            // Preserve the OS's existing enterprise network profile, rather than
            // constructing a new EAP profile or altering certificate settings.
            // If identity cannot be established, fail closed before submission.
            NSString *profileIdentifier = nil;
            id recovered = nil;
            Class profileClass = NSClassFromString(@"CWFNetworkProfile");
            if (enterprise) {
                stage = @"existing enterprise profile identity";
                BOOL bothNil = NO;
                id current = APSWInspectExistingEnterpriseProfile(underlying, scan, expectedSSID, lines, &bothNil);
                if (live) {
                    // Unchanged live policy: recovered profiles are NOT eligible.
                    if (!current) break;
                    profileIdentifier = APSWGetObject(current, @"identifier");
                    APSWSetObject(params, @"setKnownNetworkProfile:", current);
                    [lines addObject:@"Existing matching enterprise profile supplied unchanged; no trust overrides"];
                } else if (bothNil) {
                    [lines addObject:@"Profile recovery: both native getters returned nil; inspecting remembered CoreWLAN profile"];
                    recovered = APSWRecoverRememberedEnterpriseProfile(interface, expectedSSID, lines);
                    if (recovered) {
                        stage = @"recovered profile local copy";
                        APSWSetObject(params, @"setKnownNetworkProfile:", recovered);
                    }
                } else if (!current) {
                    [lines addObject:@"Profile recovery skipped: native getters did not both return nil successfully"];
                }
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
            stage = @"local known-network profile readback";
            id storedProfile = APSWGetObject(params, @"knownNetworkProfile");
            if (live && enterprise) {
                if (!APSWProfileMatches(storedProfile, profileClass, expectedSSID, profileIdentifier) ||
                    ![storedProfile isEqual:APSWGetObject(underlying, @"currentKnownNetworkProfile")]) break;
                [lines addObject:@"Existing enterprise profile: copy readback verified"];
            } else if (recovered) {
                stage = @"recovered profile local copy readback";
                if (!APSWRecoveredProfileCopyMatches(recovered, storedProfile, expectedSSID)) {
                    [lines addObject:@"Recovered profile copy: failed identity or metadata equality"];
                    break;
                }
                [lines addObject:@"Recovered profile copy: identity and exposed EAP/TLS metadata retained locally"];
                [lines addObject:@"Recovered profile live eligibility: BLOCKED pending trust/provenance review"];
            } else {
                if (storedProfile != nil) break;
                [lines addObject:enterprise ? @"Known network profile parameter: nil (no candidate attached)" : @"Known network profile: nil (not retrieved or modified)"];
            }
            if (live) {
                result.underlying = underlying;
                result.parameters = params;
                result.targetBSSID = expectedBSSID;
                result.targetSSID = expectedSSID;
                result.interfaceName = expectedInterfaceName;
            }
            passed = YES;
        } while (0);
    } @catch (NSException *exception) {
        // Never log arbitrary exception reasons or descriptions, including
        // parameter objects. Only the fixed diagnostic stage is reported.
        [lines addObject:@"Runtime inspection raised an Objective-C exception (details omitted)"];
    }
    [lines insertObject:passed ? @"PASS: Local CoreWiFi preflight verified."
        : [NSString stringWithFormat:@"FAIL: %@", stage] atIndex:0];
    result.ready = passed;
    result.report = [lines componentsJoinedByString:@"\n"];
    return result;
}

NSString *APSWInspectCoreWiFiParameters(NSObject *interface, NSObject *network,
    NSString *expectedInterfaceName, NSString *expectedBSSID, NSData *expectedSSID,
    BOOL enterprise, BOOL personal) {
    return APSWBuildParameters(interface, network, expectedInterfaceName,
        expectedBSSID, expectedSSID, enterprise, personal, NO, nil, nil).report;
}

APSWCoreWiFiPreparation *APSWPrepareCoreWiFiAssociation(NSObject *interface,
    NSObject *network, NSString *expectedInterfaceName, NSString *expectedBSSID,
    NSData *expectedSSID, BOOL enterprise, BOOL personal, NSString *username, NSString *password) {
    return APSWBuildParameters(interface, network, expectedInterfaceName,
        expectedBSSID, expectedSSID, enterprise, personal, YES, username, password);
}

NSString *APSWSubmitCoreWiFiAssociation(APSWCoreWiFiPreparation *prepared, BOOL (^gate)(void)) {
    if (!prepared.ready || prepared.consumed || !prepared.parameters || !prepared.underlying)
        return @"Direct CoreWiFi preparation is unavailable or already consumed.";
    prepared.consumed = YES;
    @try {
        id underlying = prepared.underlying;
        id params = prepared.parameters;
        SEL sel = NSSelectorFromString(@"associateWithParameters:error:");
        NSMethodSignature *sig = APSWCheck(underlying, sel, @encode(BOOL), 4, "@");
        if (!sig || sig.methodReturnLength != sizeof(BOOL) ||
            !APSWIsType([sig getArgumentTypeAtIndex:3], "^@"))
            return @"Direct CoreWiFi association ABI changed; not submitted.";
        if (![APSWGetObject(underlying, @"interfaceName") isEqual:prepared.interfaceName] ||
            !APSWScanMatches(APSWGetObject(params, @"scanResult"), NSClassFromString(@"CWFScanResult"),
                             prepared.targetBSSID, prepared.targetSSID) ||
            !APSWGetBool(params, @"forceBSSID") || APSWGetBool(params, @"findAndJoinNetwork") ||
            APSWGetBool(params, @"rememberUponSuccessfulAssociation"))
            return @"Direct CoreWiFi parameters changed; not submitted.";
        NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
        inv.target = underlying; inv.selector = sel;
        NSError *__autoreleasing error = nil;
        NSError *__autoreleasing *errorOut = &error;
        [inv setArgument:&params atIndex:2];
        [inv setArgument:&errorOut atIndex:3];
        // Last gate rechecks the live link and consumes the Swift attempt token.
        if (!gate || !gate()) return @"Direct CoreWiFi submission cancelled or original link changed.";
        [inv invoke];
        BOOL success = NO;
        [inv getReturnValue:&success];
        if (success) return nil;
        return error ? [NSString stringWithFormat:@"Direct CoreWiFi error %@ (%ld)", error.domain, (long)error.code]
                     : @"Direct CoreWiFi returned false without an error.";
    } @catch (NSException *exception) {
        return @"Direct CoreWiFi invocation or preflight raised an Objective-C exception; no retry.";
    } @finally {
        prepared.parameters = nil;
        prepared.underlying = nil;
    }
}

static NSString *APSWStatusDate(id status, NSString *name) {
    id date = APSWGetObject(status, name);
    if (![date isKindOfClass:NSDate.class]) return @"unavailable";
    NSISO8601DateFormatter *formatter = APSWNewLocalObject(NSISO8601DateFormatter.class);
    formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime | NSISO8601DateFormatWithFractionalSeconds;
    return [formatter stringFromDate:date] ?: @"unavailable";
}
static NSString *APSWStatusBSSID(id object, NSString *name) {
    id value = APSWGetObject(object, name);
    return [value isKindOfClass:NSString.class] ? value : @"unavailable";
}
static NSString *APSWStatusDuration(id object, NSString *name) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, "d", 2, NULL);
    if (!sig || sig.methodReturnLength != sizeof(double)) return @"unavailable";
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel; [inv invoke];
    double value = 0;
    [inv getReturnValue:&value];
    return value > 0 && value < 86400 ? [NSString stringWithFormat:@"%.0f ms", value * 1000] : @"unavailable";
}

NSString *APSWReadCoreWiFiStatus(NSObject *interface) {
    NSMutableArray *lines = [NSMutableArray array];
    @try {
        id underlying = APSWGetObject(interface, @"corewifi");
        if (![underlying isKindOfClass:NSClassFromString(@"CWFInterface")])
            return @"Native status unavailable: underlying interface missing.";
        id join = APSWGetObject(underlying, @"cachedJoinStatus");
        if ([join isKindOfClass:NSClassFromString(@"CWFJoinStatus")]) {
            id scan = APSWGetObject(join, @"scanResult");
            NSString *bssid = scan ? APSWStatusBSSID(scan, @"BSSID") : @"unavailable";
            id error = APSWGetObject(join, @"error");
            NSString *errorText = [error isKindOfClass:NSError.class]
                ? [NSString stringWithFormat:@"%@ (%ld)", [error domain], (long)[error code]] : @"none reported";
            [lines addObject:[NSString stringWithFormat:
                @"Cached join: start=%@; end=%@; scan BSSID=%@; autoJoin=%@; error=%@",
                APSWStatusDate(join, @"startedAt"), APSWStatusDate(join, @"endedAt"),
                bssid, APSWGetBool(join, @"isAutoJoin") ? @"yes" : @"no", errorText]];
            [lines addObject:[NSString stringWithFormat:
                @"Cached join timings: association=%@; authentication=%@; link=%@; IPv4 primary=%@",
                APSWStatusDuration(join, @"durationUntilAssociationEnded"),
                APSWStatusDuration(join, @"durationUntilAuthenticationEnded"),
                APSWStatusDuration(join, @"durationUntilLinkUp"),
                APSWStatusDuration(join, @"durationUntilIPv4Primary")]];
        } else [lines addObject:@"Cached join: unavailable"];
        id roam = APSWGetObject(underlying, @"cachedRoamStatus");
        if ([roam isKindOfClass:NSClassFromString(@"CWFRoamStatus")]) {
            [lines addObject:[NSString stringWithFormat:@"Cached roam: start=%@; end=%@; from=%@; to=%@; duration=%@",
                APSWStatusDate(roam, @"startedAt"), APSWStatusDate(roam, @"endedAt"),
                APSWStatusBSSID(roam, @"fromBSSID"), APSWStatusBSSID(roam, @"toBSSID"),
                APSWStatusDuration(roam, @"duration")]];
        } else [lines addObject:@"Cached roam: unavailable"];
    } @catch (NSException *exception) {
        [lines addObject:@"Native status inspection unavailable (exception details omitted)"];
    }
    return [lines componentsJoinedByString:@"\n"];
}

// Native CoreWLAN roam history is independent of the cached CoreWiFi status.
// Call only after explicit passive recording, filter to the selected SSID
// and time window, and never describe arbitrary native objects.
NSString *APSWReadNativeRoamHistory(NSObject *interface, NSData *expectedSSID,
                                    NSDate *startedAt, NSDate *endedAt) {
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    @try {
        id history = APSWGetObject(interface, @"roamHistory");
        if ([history isKindOfClass:NSOrderedSet.class]) history = [history array];
        if (![history isKindOfClass:NSArray.class])
            return @"Native roam history: unavailable or unexpected collection type.";
        Class statsClass = NSClassFromString(@"CWRoamStatistics");
        if (!statsClass) return @"Native roam history: CWRoamStatistics class unavailable.";
        NSUInteger matched = 0, rejected = 0;
        for (id entry in (NSArray *)history) {
            if (![entry isKindOfClass:statsClass]) { rejected++; continue; }
            @try {
                if (!APSWMatchesSSID(APSWGetObject(entry, @"ssid"), expectedSSID)) continue;
                id start = APSWGetObject(entry, @"startedAt");
                if (![start isKindOfClass:NSDate.class]) { rejected++; continue; }
                if ([start compare:startedAt] == NSOrderedAscending ||
                    [start compare:endedAt] == NSOrderedDescending) continue;
                matched++;
                if (matched > 40) continue;
                id finish = APSWGetObject(entry, @"endedAt");
                NSString *duration = @"unavailable";
                if ([finish isKindOfClass:NSDate.class]) {
                    NSTimeInterval seconds = [finish timeIntervalSinceDate:start];
                    if (seconds >= 0 && seconds < 86400)
                        duration = [NSString stringWithFormat:@"%.0f ms", seconds * 1000];
                }
                id fromChannel = APSWGetObject(entry, @"fromChannel");
                id toChannel = APSWGetObject(entry, @"toChannel");
                NSInteger fromNumber = fromChannel ? APSWGetInteger(fromChannel, @"channelNumber") : 0;
                NSInteger toNumber = toChannel ? APSWGetInteger(toChannel, @"channelNumber") : 0;
                [lines addObject:[NSString stringWithFormat:
                    @"start=%@; end=%@; duration=%@; from=%@ (ch %ld, %ld dBm); to=%@ (ch %ld, %ld dBm); reason=%ld; status=%ld",
                    APSWStatusDate(entry, @"startedAt"), APSWStatusDate(entry, @"endedAt"), duration,
                    APSWStatusBSSID(entry, @"fromBSSID"), (long)fromNumber,
                    (long)APSWGetInteger(entry, @"fromRSSI"),
                    APSWStatusBSSID(entry, @"toBSSID"), (long)toNumber,
                    (long)APSWGetInteger(entry, @"toRSSI"),
                    (long)APSWGetInteger(entry, @"reason"), (long)APSWGetInteger(entry, @"status")]];
            } @catch (NSException *exception) {
                rejected++;
                [lines addObject:@"Native entry could not be decoded (details omitted)."];
            }
        }
        [lines insertObject:[NSString stringWithFormat:
            @"Native roam history: %lu total cached entries; %lu matching SSID/session start time; %lu undecodable. At most 40 matching entries shown.",
            (unsigned long)[history count], (unsigned long)matched, (unsigned long)rejected] atIndex:0];
        if (!matched) [lines addObject:@"No matching native roam record; this does not prove no roam occurred."];
        [lines addObject:@"Native reason/status values are raw, not interpreted. History may be incomplete or delayed."];
        return [lines componentsJoinedByString:@"\n"];
    } @catch (NSException *exception) {
        return @"Native roam history unavailable (missing/incompatible getter or exception; details omitted).";
    }
}


// Set only the integer fields of a newly allocated local parameter object.
// Reuse the same ABI-checked invocation utilities as the other dry runs.
static void APSWSetAutoJoinInteger(id object, NSString *name, NSInteger value) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = APSWCheck(object, sel, "v", 3, @encode(NSInteger));
    if (!sig) @throw [NSException exceptionWithName:@"APSWInspection" reason:name userInfo:nil];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv setArgument:&value atIndex:2];
    [inv invoke];
}

static NSString *APSWRunAutoJoin(NSObject *interface, NSString *expectedInterfaceName,
                                 BOOL (^gate)(void)) {
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    NSString *stage = @"CWInterface.corewifi getter";
    BOOL passed = NO;
    BOOL submitted = NO;
    @try {
        do {
            if (!expectedInterfaceName.length ||
                !APSWCheck(interface, NSSelectorFromString(@"corewifi"), "@", 2, NULL)) break;
            stage = @"runtime class lookup";
            Class interfaceClass = NSClassFromString(@"CWFInterface");
            Class parametersClass = NSClassFromString(@"CWFAutoJoinParameters");
            if (!interfaceClass || !parametersClass) break;
            id underlying = APSWGetObject(interface, @"corewifi");
            stage = @"underlying interface identity";
            if (![underlying isKindOfClass:interfaceClass] ||
                ![APSWGetObject(underlying, @"interfaceName") isEqualToString:expectedInterfaceName]) break;
            [lines addObject:@"Underlying CWFInterface: exact interface name verified"];
            stage = @"performAutoJoinWithParameters:error: ABI";
            NSMethodSignature *sig = APSWCheck(underlying,
                NSSelectorFromString(@"performAutoJoinWithParameters:error:"), @encode(BOOL), 4, "@");
            if (!sig || sig.methodReturnLength != sizeof(BOOL) ||
                !APSWIsType([sig getArgumentTypeAtIndex:3], "^@")) break;
            [lines addObject:@"AutoJoin selector ABI: compatible"];
            stage = @"blank local parameter object";
            id params = APSWNewLocalObject(parametersClass);
            if (!params || ![params isKindOfClass:parametersClass]) break;
            if (APSWGetInteger(params, @"mode") != 0 ||
                APSWGetInteger(params, @"trigger") != 0 ||
                APSWGetObject(params, @"preferredChannels") != nil ||
                APSWGetObject(params, @"targetNetworkProfile") != nil) break;
            [lines addObject:@"Blank defaults: mode=0; trigger=0; preferredChannels=nil; targetNetworkProfile=nil"];
            stage = @"local best/manual readback";
            // Values verified on 15.8.5; also require the expected description
            // labels on the running OS. Do not infer request validity from this.
            APSWSetAutoJoinInteger(params, @"setMode:", 2);
            APSWSetAutoJoinInteger(params, @"setTrigger:", 16);
            if (APSWGetInteger(params, @"mode") != 2 ||
                APSWGetInteger(params, @"trigger") != 16 ||
                APSWGetObject(params, @"preferredChannels") != nil ||
                APSWGetObject(params, @"targetNetworkProfile") != nil) break;
            stage = @"local runtime enumeration labels";
            id description = APSWGetObject(params, @"description");
            if (![description isKindOfClass:NSString.class] ||
                [description rangeOfString:@"trigger=manual, mode=best,"].location == NSNotFound) break;
            [lines addObject:@"Readback: mode=2 (best); trigger=16 (manual)"];
            [lines addObject:@"Preferred channels: nil (not set)"];
            [lines addObject:@"Target network profile: nil (not queried, not set)"];
            [lines addObject:@"No target BSSID specified; selection is system-controlled."];
            if (!gate) {
                passed = YES;
                break;
            }
            stage = @"final interface and parameter validation";
            if (![APSWGetObject(underlying, @"interfaceName") isEqualToString:expectedInterfaceName] ||
                APSWGetInteger(params, @"mode") != 2 || APSWGetInteger(params, @"trigger") != 16 ||
                APSWGetObject(params, @"preferredChannels") != nil ||
                APSWGetObject(params, @"targetNetworkProfile") != nil) break;
            NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
            inv.target = underlying;
            inv.selector = NSSelectorFromString(@"performAutoJoinWithParameters:error:");
            NSError *__autoreleasing error = nil;
            NSError *__autoreleasing *errorPointer = &error;
            [inv setArgument:&params atIndex:2];
            [inv setArgument:&errorPointer atIndex:3];
            stage = @"final submission gate";
            if (!gate()) break;
            stage = @"AutoJoin API invocation";
            submitted = YES;
            [inv invoke];
            BOOL result = NO;
            [inv getReturnValue:&result];
            if (error) {
                [lines addObject:[NSString stringWithFormat:@"AutoJoin error %@ (%ld)",
                                  error.domain, (long)error.code]];
            } else if (!result) {
                [lines addObject:@"AutoJoin returned false without an error."];
            }
            passed = result && error == nil;
        } while (0);
    } @catch (NSException *exception) {
        [lines addObject:@"Runtime operation raised an exception; details omitted."];
    }
    NSString *headline = passed
        ? (submitted ? @"PASS: AutoJoin API returned success." : @"PASS: Local AutoJoin preflight verified.")
        : [NSString stringWithFormat:@"FAIL: AutoJoin %@ at %@.", submitted ? @"request" : @"preflight", stage];
    [lines insertObject:headline atIndex:0];
    if (submitted) {
        [lines addObject:@"One AutoJoin invocation attempted. No fallback or retry. API success does not verify a roam or authentication continuity."];
    } else {
        [lines addObject:@"No AutoJoin request submitted. Authorization, operational behavior and authentication continuity remain unverified."];
    }
    return [lines componentsJoinedByString:@"\n"];
}

NSString *APSWInspectAutoJoinParameters(NSObject *interface, NSString *expectedInterfaceName) {
    return APSWRunAutoJoin(interface, expectedInterfaceName, nil);
}

NSString *APSWSubmitAutoJoin(NSObject *interface, NSString *expectedInterfaceName, BOOL (^gate)(void)) {
    if (!gate) return @"FAIL: AutoJoin submission requires a gate. No AutoJoin request submitted.";
    return APSWRunAutoJoin(interface, expectedInterfaceName, gate);
}
