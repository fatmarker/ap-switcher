// Local parameter objects only. Never obtain a CWFInterface, instantiate
// AutoJoinManager, query a network profile or submit an AutoJoin request.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <string.h>
#import <stdlib.h>
#import <stdio.h>

static NSMethodSignature *Checked(id object, SEL sel, BOOL setter) {
    Method method = class_getInstanceMethod(object_getClass(object), sel);
    if (!method || ![object respondsToSelector:sel]) return nil;
    NSMethodSignature *sig = [object methodSignatureForSelector:sel];
    if (!sig || sig.numberOfArguments != (setter ? 3 : 2) ||
        strcmp([sig getArgumentTypeAtIndex:0], @encode(id)) ||
        strcmp([sig getArgumentTypeAtIndex:1], @encode(SEL))) return nil;
    if (setter) {
        if (strcmp(sig.methodReturnType, @encode(void)) ||
            strcmp([sig getArgumentTypeAtIndex:2], @encode(NSInteger))) return nil;
    } else if (strcmp(sig.methodReturnType, @encode(NSInteger)) ||
               sig.methodReturnLength != sizeof(NSInteger)) return nil;
    return sig;
}

static BOOL ReadInteger(id object, NSString *key, NSInteger *value) {
    SEL sel = NSSelectorFromString(key);
    NSMethodSignature *sig = Checked(object, sel, NO);
    if (!sig) return NO;
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv invoke]; [inv getReturnValue:value];
    return YES;
}

static BOOL WriteInteger(id object, NSString *name, NSInteger value) {
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = Checked(object, sel, YES);
    if (!sig) return NO;
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.target = object; inv.selector = sel;
    [inv setArgument:&value atIndex:2];
    [inv invoke];
    return YES;
}

// Only emit a short mode/trigger label, never a full object description.
static NSString *Label(id object, NSString *field) {
    NSString *description = [object description];
    if (![description isKindOfClass:NSString.class]) return @"(unresolved)";
    NSString *pattern = [NSString stringWithFormat:
        @"(?:^|[\\s,{(])%@\\s*[:=]\\s*([A-Za-z0-9_+./-]{1,64})(?=[\\s,;)}]|$)", field];
    NSRegularExpression *regex = [NSRegularExpression regularExpressionWithPattern:pattern
        options:NSRegularExpressionCaseInsensitive error:NULL];
    NSTextCheckingResult *match = [regex firstMatchInString:description options:0
        range:NSMakeRange(0, description.length)];
    if (!match || match.numberOfRanges < 2) return @"(unresolved)";
    return [description substringWithRange:[match rangeAtIndex:1]];
}

static void Inventory(NSString *name) {
    Class cls = NSClassFromString(name);
    printf("\n=== %s metadata (not instantiated) ===\n", name.UTF8String);
    if (!cls) { puts("Unavailable"); return; }
    unsigned count = 0;
    objc_property_t *props = class_copyPropertyList(cls, &count);
    for (unsigned i = 0; i < count; i++)
        printf("property %s [%s]\n", property_getName(props[i]), property_getAttributes(props[i]));
    free(props);
    for (int kind = 0; kind < 2; kind++) {
        Method *methods = class_copyMethodList(kind ? object_getClass(cls) : cls, &count);
        for (unsigned i = 0; i < count; i++)
            printf("%c %s [%s]\n", kind ? '+' : '-', sel_getName(method_getName(methods[i])),
                   method_getTypeEncoding(methods[i]));
        free(methods);
    }
}

int main(void) {
    @autoreleasepool {
        puts("=== Local AutoJoin parameter semantics probe ===");
        const char *path = "/System/Library/PrivateFrameworks/CoreWiFi.framework/Versions/A/CoreWiFi";
        void *handle = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
        if (!handle) handle = dlopen("/System/Library/PrivateFrameworks/CoreWiFi.framework/CoreWiFi",
                                    RTLD_LAZY | RTLD_LOCAL);
        if (!handle) { puts("CoreWiFi unavailable"); return 1; }
        Class cls = NSClassFromString(@"CWFAutoJoinParameters");
        if (!cls || ![cls isSubclassOfClass:NSObject.class]) {
            puts("Parameter class unavailable"); return 1;
        }
        // Every trial creates a fresh blank parameter object. No channel,
        // saved profile, credentials, interface or request is attached.
        @try {
            id p = [[cls alloc] init];
            NSInteger mode = 0, trigger = 0;
            if (!p || !ReadInteger(p, @"mode", &mode) || !ReadInteger(p, @"trigger", &trigger)) {
                puts("Parameter getter ABI mismatch"); return 1;
            }
            printf("Blank object defaults: mode=%ld (%s); trigger=%ld (%s)\n",
                   (long)mode, Label(p, @"mode").UTF8String,
                   (long)trigger, Label(p, @"trigger").UTF8String);
        } @catch (NSException *exception) {
            puts("Blank parameter initialization/read failed; details omitted."); return 1;
        }
        for (NSString *field in @[@"mode", @"trigger"]) {
            NSString *setter = [field isEqualToString:@"mode"] ? @"setMode:" : @"setTrigger:";
            printf("\n--- %s local description labels; not validated request values ---\n", field.UTF8String);
            for (NSInteger value = 0; value <= 31; value++) {
                @try {
                    id p = [[cls alloc] init];
                    NSInteger observed = 0;
                    if (!p || !WriteInteger(p, setter, value) ||
                        !ReadInteger(p, field, &observed) || observed != value) {
                        printf("%ld: ABI/readback failure\n", (long)value);
                        continue;
                    }
                    printf("%ld: %s\n", (long)value, Label(p, field).UTF8String);
                } @catch (NSException *exception) {
                    printf("%ld: local object rejected value or description failed\n", (long)value);
                }
            }
        }
        Inventory(@"CWFChannel");
        Inventory(@"CWFAutoJoinContext");
        puts("\nEND: local objects and class metadata only; no AutoJoin request, profile, scan, interface access or permission change.");
        puts("Description labels are not evidence of valid operational modes, authorization or actual roaming behavior.");
        return 0;
    }
}
