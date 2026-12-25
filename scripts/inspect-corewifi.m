// Runtime metadata only. No Wi-Fi object creation, selector invocation, scans,
// Keychain access, XPC requests, or settings changes.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

static BOOL Matches(NSString *value, NSArray<NSString *> *terms) {
    for (NSString *term in terms) {
        if ([value rangeOfString:term options:NSCaseInsensitiveSearch].location != NSNotFound)
            return YES;
    }
    return NO;
}

static BOOL LoadFramework(const char *first, const char *second) {
    void *handle = dlopen(first, RTLD_LAZY | RTLD_LOCAL);
    if (!handle) handle = dlopen(second, RTLD_LAZY | RTLD_LOCAL);
    if (!handle) {
        const char *error = dlerror();
        printf("LOAD FAILED: %s (%s)\n", first, error ?: "unknown");
        return NO;
    }
    printf("LOADED: %s\n", first);
    // Keep loaded until process exit so class metadata stays valid.
    return YES;
}

static void PrintMethods(Class cls, const char *prefix, BOOL allMethods) {
    unsigned count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    NSArray *terms = @[@"assoc", @"join", @"roam", @"bssid", @"ssid", @"candidate",
                       @"transition", @"handoff", @"8021x", @"eap", @"entitlement",
                       @"credential", @"security", @"channel", @"network", @"interface",
                       @"request", @"parameter", @"connect", @"init", @"client",
                       @"profile", @"force", @"remember", @"reply", @"scan", @"corewifi", @"activat"];
    for (unsigned i = 0; i < count; ++i) {
        NSString *name = NSStringFromSelector(method_getName(methods[i]));
        if (allMethods || Matches(name, terms)) {
            const char *encoding = method_getTypeEncoding(methods[i]);
            [lines addObject:[NSString stringWithFormat:@"%s %@ [%s]", prefix, name, encoding ?: "?"]];
        }
    }
    free(methods);
    for (NSString *line in [lines sortedArrayUsingSelector:@selector(compare:)])
        puts(line.UTF8String);
}

static void PrintClass(Class cls) {
    NSString *name = @(class_getName(cls));
    Class parent = class_getSuperclass(cls);
    printf("\n=== %s : %s ===\n", class_getName(cls), parent ? class_getName(parent) : "(none)");
    const char *image = class_getImageName(cls);
    printf("Image: %s\n", image ?: "?");
    unsigned count = 0;
    objc_property_t *props = class_copyPropertyList(cls, &count);
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (unsigned i = 0; i < count; ++i)
        [lines addObject:[NSString stringWithFormat:@"property %s [%s]",
                          property_getName(props[i]), property_getAttributes(props[i]) ?: "?"]];
    free(props);
    for (NSString *line in [lines sortedArrayUsingSelector:@selector(compare:)])
        puts(line.UTF8String);

    BOOL all = Matches(name, @[@"param", @"request", @"credential", @"status", @"bss", @"profile", @"network", @"join", @"roam", @"assoc"]);
    // Network/interface service classes can have hundreds of unrelated operations.
    if ([name hasSuffix:@"Interface"] || [name hasSuffix:@"Manager"] ||
        [name hasSuffix:@"Agent"] || [name hasSuffix:@"Client"]) all = NO;
    PrintMethods(cls, "-", all);
    PrintMethods(object_getClass(cls), "+", all);
}

int main(void) {
    @autoreleasepool {
        printf("OS: %s\n", NSProcessInfo.processInfo.operatingSystemVersionString.UTF8String);
        LoadFramework("/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN",
                      "/System/Library/Frameworks/CoreWLAN.framework/Versions/A/CoreWLAN");
        BOOL loaded = LoadFramework("/System/Library/PrivateFrameworks/CoreWiFi.framework/CoreWiFi",
                                    "/System/Library/PrivateFrameworks/CoreWiFi.framework/Versions/A/CoreWiFi");
        unsigned count = 0;
        Class *classes = objc_copyClassList(&count);
        NSMutableArray<NSString *> *inventory = [NSMutableArray array];
        NSMutableArray<NSString *> *selected = [NSMutableArray array];
        NSArray *exact = @[@"CWInterface", @"CWNetwork", @"CWWiFiClient"];
        NSArray *terms = @[@"interface", @"assoc", @"join", @"roam", @"request", @"bss",
                           @"eap", @"credential", @"profile", @"useragent", @"network",
                           @"xpcclient", @"parameter"];
        for (unsigned i = 0; i < count; ++i) {
            Class cls = classes[i];
            NSString *name = @(class_getName(cls));
            const char *image = class_getImageName(cls);
            BOOL coreWiFi = image && strstr(image, "/CoreWiFi.framework/");
            BOOL coreWLAN = image && strstr(image, "/CoreWLAN.framework/");
            if (coreWiFi || [name hasPrefix:@"CWF"]) {
                [inventory addObject:name];
                if ([name isEqualToString:@"CWFScanResult"] || (Matches(name, terms) && !Matches(name, @[@"scan", @"hotspot", @"hostap", @"sharing", @"bonjour", @"awdl", @"ranging", @"asset", @"telemetry", @"diagnostic", @"metric", @"statistics", @"throttle", @"context", @"background", @"history"]))) {
                    [selected addObject:name];
                }
            } else if ([exact containsObject:name] || (coreWLAN && Matches(name, @[@"join", @"assoc", @"roam", @"parameter"]))) {
                [selected addObject:name];
            }
        }
        free(classes);
        printf("\n=== CoreWiFi class inventory (%lu) ===\n", (unsigned long)inventory.count);
        for (NSString *name in [inventory sortedArrayUsingSelector:@selector(compare:)])
            puts(name.UTF8String);
        for (NSString *name in [selected sortedArrayUsingSelector:@selector(compare:)]) {
            Class cls = objc_lookUpClass(name.UTF8String);
            if (cls) PrintClass(cls);
        }
        puts("\nEND: metadata inspection only; no association attempted.");
        return loaded || inventory.count > 0 ? 0 : 1;
    }
}
