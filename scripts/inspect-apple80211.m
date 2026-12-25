// Metadata only: do not open a driver connection, instantiate Wi-Fi objects,
// invoke Wi-Fi selectors, send XPC requests, or perform driver operations.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <stdio.h>
#import <stdlib.h>

static BOOL HasAny(NSString *value, NSArray<NSString *> *terms) {
    for (NSString *term in terms)
        if ([value rangeOfString:term options:NSCaseInsensitiveSearch].location != NSNotFound)
            return YES;
    return NO;
}

static void *Load(NSString *root, NSString *name) {
    NSString *base = [NSString stringWithFormat:@"%@/%@.framework", root, name];
    NSArray<NSString *> *paths = @[
        [base stringByAppendingPathComponent:name],
        [base stringByAppendingPathComponent:[@"Versions/A" stringByAppendingPathComponent:name]]
    ];
    for (NSString *path in paths) {
        void *handle = dlopen(path.fileSystemRepresentation, RTLD_LOCAL | RTLD_LAZY);
        if (handle) {
            printf("LOADED: %s\n", path.UTF8String);
            // Keep the images loaded for the process lifetime.
            return handle;
        }
    }
    printf("UNAVAILABLE: %s at %s\n", name.UTF8String, root.UTF8String);
    return NULL;
}

static void PrintMethods(Class cls, const char *prefix, BOOL all) {
    if (!cls) return;
    unsigned count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    NSArray *terms = @[@"roam", @"reassoc", @"transition", @"handoff", @"steer",
                       @"candidate", @"80211", @"bssid", @"neighbor", @"associate",
                       @"join", @"request", @"linkchange"];
    for (unsigned i = 0; i < count; ++i) {
        NSString *name = NSStringFromSelector(method_getName(methods[i]));
        if (all || HasAny(name, terms)) {
            const char *encoding = method_getTypeEncoding(methods[i]);
            [lines addObject:[NSString stringWithFormat:@"%s %@ [%s]", prefix, name, encoding ?: "?"]];
        }
    }
    free(methods);
    for (NSString *line in [lines sortedArrayUsingSelector:@selector(compare:)])
        puts(line.UTF8String);
}

static void PrintClass(Class cls, BOOL all) {
    const char *image = class_getImageName(cls);
    Class parent = class_getSuperclass(cls);
    printf("\n=== %s : %s ===\n", class_getName(cls), parent ? class_getName(parent) : "(none)");
    printf("Image: %s\n", image ?: "?");
    unsigned count = 0;
    objc_property_t *props = class_copyPropertyList(cls, &count);
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (unsigned i = 0; i < count; ++i) {
        NSString *name = @(property_getName(props[i]));
        if (all || HasAny(name, @[@"roam", @"bssid", @"80211", @"request", @"candidate", @"interface", @"transition"]))
            [lines addObject:[NSString stringWithFormat:@"property %@ [%s]", name, property_getAttributes(props[i]) ?: "?"]];
    }
    free(props);
    for (NSString *line in [lines sortedArrayUsingSelector:@selector(compare:)])
        puts(line.UTF8String);
    PrintMethods(cls, "-", all);
    PrintMethods(object_getClass(cls), "+", all);
}

int main(void) {
    @autoreleasepool {
        printf("OS: %s\n", NSProcessInfo.processInfo.operatingSystemVersionString.UTF8String);
        NSString *publicRoot = @"/System/Library/Frameworks";
        NSString *privateRoot = @"/System/Library/PrivateFrameworks";
        NSArray *names = @[@"CoreWLAN", @"CoreWiFi", @"IO80211", @"Apple80211", @"EAP8021X", @"WiFiKit"];
        void *handles[6] = {NULL};
        for (NSUInteger i = 0; i < names.count; ++i) {
            NSString *first = i == 0 ? publicRoot : privateRoot;
            NSString *second = i == 0 ? privateRoot : publicRoot;
            handles[i] = Load(first, names[i]);
            if (!handles[i]) handles[i] = Load(second, names[i]);
        }

        // Candidate names only. A successful dlsym is not a prototype or
        // proof of permission, driver support, or useful roaming behavior.
        puts("\n=== C symbol presence (NOT CALLED) ===");
        NSArray *symbols = @[@"Apple80211Open", @"Apple80211Close",
            @"Apple80211BindToInterface", @"Apple80211BindToInterfaceWithService",
            @"Apple80211Get", @"Apple80211Set", @"Apple80211GetWithIOCTL", @"Apple80211SetWithIOCTL",
            @"Apple80211Associate", @"Apple80211Associate2", @"Apple80211Disassociate",
            @"Apple80211Roam", @"Apple80211RoamToBSSID", @"Apple80211TriggerRoam",
            @"Apple80211Reassociate", @"Apple80211SetRoam", @"Apple80211SetRoamProfile",
            @"Apple80211GetRoamProfile", @"Apple80211GetRoamStatus", @"Apple80211GetRoamHistory"];
        for (NSString *symbol in symbols) {
            void *address = NULL;
            for (NSUInteger i = 0; i < names.count && !address; ++i)
                if (handles[i]) address = dlsym(handles[i], symbol.UTF8String);
            if (!address) address = dlsym(RTLD_DEFAULT, symbol.UTF8String);
            Dl_info info = {0};
            const char *owner = address && dladdr(address, &info) && info.dli_fname ? info.dli_fname : "?";
            printf("%s: %s", symbol.UTF8String, address ? "present" : "not found");
            if (address) printf(" (%s)", owner);
            puts("");
        }

        // Unfiltered metadata for the low-level wrappers omitted by our first
        // CoreWiFi inventory, plus roam-related methods on other Wi-Fi classes.
        unsigned count = 0;
        Class *classes = objc_copyClassList(&count);
        NSMutableArray<NSString *> *selected = [NSMutableArray array];
        NSMutableArray<NSString *> *inventory = [NSMutableArray array];
        NSArray *allTerms = @[@"80211", @"roam", @"reassoc", @"transition", @"steer", @"candidate"];
        NSArray *focusNames = @[@"CWFInterface", @"CWInterface", @"CWFXPCClient",
                                 @"CWXPCClient", @"CWWiFiClient", @"CWFAutoJoinManager",
                                 @"CWFAssocParameters", @"CWFAutoJoinParameters"];
        for (unsigned i = 0; i < count; ++i) {
            Class cls = classes[i];
            NSString *name = @(class_getName(cls));
            const char *rawImage = class_getImageName(cls);
            NSString *image = rawImage ? @(rawImage) : @"";
            if (!HasAny(image, @[@"/CoreWiFi.framework/", @"/CoreWLAN.framework/",
                                @"/IO80211.framework/", @"/Apple80211.framework/",
                                @"/WiFiKit.framework/"]) &&
                ![name hasPrefix:@"CWF"] && !HasAny(name, @[@"Apple80211", @"IO80211"])) continue;
            [inventory addObject:name];
            if (HasAny(name, allTerms) || [focusNames containsObject:name])
                [selected addObject:name];
        }
        free(classes);
        printf("\n=== Wi-Fi class inventory (%lu) ===\n", (unsigned long)inventory.count);
        for (NSString *name in [inventory sortedArrayUsingSelector:@selector(compare:)])
            puts(name.UTF8String);
        printf("\n=== Low-level and roaming-related class metadata (%lu) ===\n", (unsigned long)selected.count);
        for (NSString *name in [selected sortedArrayUsingSelector:@selector(compare:)]) {
            Class cls = objc_lookUpClass(name.UTF8String);
            if (cls) PrintClass(cls, HasAny(name, allTerms));
        }

        puts("\nEND: framework and symbol metadata only. No driver handles, requests, Wi-Fi changes, or authorization changes.");
        return 0;
    }
}
