// Read-only EAPOL configuration inspection, standalone (not linked into app).
// Function prototypes checked against Apple's published EAP8021X headers.
// No start/stop/update/save, password/identity retrieval, or trust modification.
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct __EAPOLClientConfiguration *Configuration;
typedef struct __EAPOLClientProfile *Profile;
typedef Configuration (*CreateConfiguration)(CFAllocatorRef);
typedef Profile (*GetProfile)(Configuration, CFDataRef);
typedef CFDictionaryRef (*GetDefaultProperties)(Configuration);
typedef CFDictionaryRef (*GetProfileProperties)(Profile);
typedef CFDataRef (*GetProfileSSID)(Profile, CFStringRef *);
typedef CFTypeID (*GetTypeID)(void);
typedef int (*CopyStateAndStatus)(const char *, uint32_t *, CFDictionaryRef *);

static int isType(CFTypeRef value, CFTypeID type) {
    return value != NULL && CFGetTypeID(value) == type;
}

static CFTypeRef field(CFDictionaryRef dict, CFStringRef key) {
    return isType(dict, CFDictionaryGetTypeID()) ? CFDictionaryGetValue(dict, key) : NULL;
}

static void countField(CFDictionaryRef dict, CFStringRef key, const char *label) {
    CFTypeRef value = field(dict, key);
    if (!value) printf("%s: absent\n", label);
    else if (isType(value, CFArrayGetTypeID()))
        printf("%s: %ld entries\n", label, (long)CFArrayGetCount((CFArrayRef)value));
    else printf("%s: present (unexpected type)\n", label);
}

static void numberField(CFDictionaryRef dict, CFStringRef key, const char *label) {
    CFTypeRef value = field(dict, key);
    int64_t n = 0;
    if (isType(value, CFNumberGetTypeID()) &&
        CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &n))
        printf("%s: %lld\n", label, (long long)n);
    else printf("%s: unavailable\n", label);
}

static void boolField(CFDictionaryRef dict, CFStringRef key, const char *label) {
    CFTypeRef value = field(dict, key);
    if (!value) printf("%s: not explicitly set\n", label);
    else if (isType(value, CFBooleanGetTypeID()))
        printf("%s: %s\n", label, CFBooleanGetValue((CFBooleanRef)value) ? "true" : "false");
    else printf("%s: unexpected type\n", label);
}

static void eapTypes(CFDictionaryRef dict, CFStringRef key, const char *label) {
    CFTypeRef value = field(dict, key);
    if (!isType(value, CFArrayGetTypeID())) {
        printf("%s: %s\n", label, value ? "unexpected type" : "absent");
        return;
    }
    CFArrayRef values = (CFArrayRef)value;
    CFIndex count = CFArrayGetCount(values);
    printf("%s:", label);
    for (CFIndex i = 0; i < count && i < 32; ++i) {
        CFTypeRef item = CFArrayGetValueAtIndex(values, i);
        int n = 0;
        if (isType(item, CFNumberGetTypeID()) &&
            CFNumberGetValue((CFNumberRef)item, kCFNumberIntType, &n) && n >= 0 && n <= 255)
            printf(" %d", n);
        else printf(" [nonstandard]");
    }
    if (count > 32) printf(" [truncated]");
    if (count == 0) printf(" empty");
    puts("");
}

static void summarizeProperties(const char *label, CFDictionaryRef props) {
    printf("\n=== %s ===\n", label);
    if (!isType(props, CFDictionaryGetTypeID())) {
        puts("Authentication properties: unavailable");
        return;
    }
    puts("Authentication properties: available");
    eapTypes(props, CFSTR("AcceptEAPTypes"), "Accepted EAP types");
    eapTypes(props, CFSTR("InnerAcceptEAPTypes"), "Inner EAP types");
    countField(props, CFSTR("TLSTrustedServerNames"), "Explicit trusted server names");
    countField(props, CFSTR("TLSTrustedCertificates"), "Explicit trusted certificates");
    boolField(props, CFSTR("TLSVerifyServerCertificate"), "Verify server certificate");
    boolField(props, CFSTR("TLSCertificateIsRequired"), "Client certificate required");
    printf("Explicit trust domain and identifier: %s\n",
           field(props, CFSTR("TLSTrustExceptionsDomain")) &&
           field(props, CFSTR("TLSTrustExceptionsID")) ? "both present" : "not both present");
    // Never print or access username/password/identity material.
}

int main(int argc, char **argv) {
    if (argc != 3 || strlen(argv[1]) == 0 || strlen(argv[1]) > 32 ||
        strlen(argv[2]) == 0 || strlen(argv[2]) > 15) {
        fprintf(stderr, "Usage: inspect-eapol SSID interface\n");
        return 2;
    }
    CFDataRef ssid = CFDataCreate(NULL, (const UInt8 *)argv[1], (CFIndex)strlen(argv[1]));
    CFStringRef ssidString = CFStringCreateWithCString(NULL, argv[1], kCFStringEncodingUTF8);
    if (!ssid || !ssidString) {
        if (ssid) CFRelease(ssid);
        if (ssidString) CFRelease(ssidString);
        return 2;
    }
    void *lib = dlopen("/System/Library/PrivateFrameworks/EAP8021X.framework/EAP8021X", RTLD_LOCAL | RTLD_LAZY);
    if (!lib) lib = dlopen("/System/Library/PrivateFrameworks/EAP8021X.framework/Versions/A/EAP8021X", RTLD_LOCAL | RTLD_LAZY);
    if (!lib) {
        puts("EAP8021X framework unavailable; no fallback or elevated access.");
        CFRelease(ssidString); CFRelease(ssid);
        return 1;
    }

    puts("EAP8021X loaded. Read-only inspection.");
    CreateConfiguration create = (CreateConfiguration)dlsym(lib, "EAPOLClientConfigurationCreate");
    GetProfile getProfile = (GetProfile)dlsym(lib, "EAPOLClientConfigurationGetProfileWithWLANSSID");
    GetDefaultProperties getDefaults = (GetDefaultProperties)dlsym(lib, "EAPOLClientConfigurationGetDefaultAuthenticationProperties");
    GetProfileProperties getProperties = (GetProfileProperties)dlsym(lib, "EAPOLClientProfileGetAuthenticationProperties");
    GetProfileSSID getSSID = (GetProfileSSID)dlsym(lib, "EAPOLClientProfileGetWLANSSIDAndSecurityType");
    GetTypeID cfgType = (GetTypeID)dlsym(lib, "EAPOLClientConfigurationGetTypeID");
    GetTypeID profileType = (GetTypeID)dlsym(lib, "EAPOLClientProfileGetTypeID");
    CopyStateAndStatus copyStatus = (CopyStateAndStatus)dlsym(lib, "EAPOLControlCopyStateAndStatus");
    printf("Configuration read APIs: %s\n", create && getProfile && getDefaults && getProperties && getSSID && cfgType && profileType ? "available" : "incomplete");
    printf("Active status read API: %s\n", copyStatus ? "available" : "unavailable");
    printf("SSID item-reference constructor (presence only): %s\n",
           dlsym(lib, "EAPOLClientItemIDCreateWithWLANSSID") ? "available" : "unavailable");
    printf("Profile item-reference constructor (presence only): %s\n",
           dlsym(lib, "EAPOLClientItemIDCreateWithProfile") ? "available" : "unavailable");

    if (create && getProfile && getDefaults && getProperties && getSSID && cfgType && profileType) {
        Configuration cfg = create(NULL);
        if (isType(cfg, cfgType())) {
            Profile profile = getProfile(cfg, ssid);
            puts("\n=== SSID-specific EAPOL configuration ===");
            if (!profile) puts("SSID-specific profile: nil");
            else if (!isType(profile, profileType())) puts("SSID-specific profile: unexpected type");
            else {
                CFStringRef security = NULL;
                CFDataRef boundSSID = getSSID(profile, &security);
                int matches = isType(boundSSID, CFDataGetTypeID()) && CFEqual(boundSSID, ssid);
                printf("SSID-specific profile: present\nExact SSID bytes: %s\n", matches ? "match" : "not verified");
                if (matches) {
                    const char *label = "unavailable/other";
                    if (isType(security, CFStringGetTypeID())) {
                        if (CFEqual(security, CFSTR("WPA2"))) label = "WPA2";
                        else if (CFEqual(security, CFSTR("WPA"))) label = "WPA";
                        else if (CFEqual(security, CFSTR("Any"))) label = "Any";
                    }
                    printf("Profile WLAN security: %s\n", label);
                    summarizeProperties("SSID-specific authentication settings", getProperties(profile));
                }
            }
            summarizeProperties("Default authentication settings (not proof of active use)", getDefaults(cfg));
        } else puts("Configuration object unavailable or unexpected type.");
        if (cfg) CFRelease(cfg);
    }

    // Apple's published supplicant source also supports per-SSID trust
    // exceptions outside explicit profile fields. Only check entry presence.
    puts("\n=== Saved SSID trust binding (presence only) ===");
    CFPropertyListRef bindings = CFPreferencesCopyValue(CFSTR("WirelessSSID"),
        CFSTR("com.apple.network.eapclient.tls.TrustExceptions"),
        kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFTypeRef binding = isType(bindings, CFDictionaryGetTypeID())
        ? CFDictionaryGetValue((CFDictionaryRef)bindings, ssidString) : NULL;
    printf("SSID trust-exception binding: %s\n",
        !binding ? "not visible" : (isType(binding, CFDictionaryGetTypeID()) ? "present" : "unexpected type"));
    if (bindings) CFRelease(bindings);

    puts("\n=== Current interface EAPOL status ===");
    if (copyStatus) {
        uint32_t state = UINT32_MAX;
        CFDictionaryRef status = NULL;
        int result = copyStatus(argv[2], &state, &status);
        printf("Status API result: %d\n", result);
        if (result == 0) {
            printf("Control state: %u\n", state);
            numberField(status, CFSTR("Mode"), "Mode");
            numberField(status, CFSTR("SupplicantState"), "Supplicant state");
            numberField(status, CFSTR("ClientStatus"), "Client status");
            numberField(status, CFSTR("EAPType"), "Negotiated EAP type");
            CFTypeRef extra = field(status, CFSTR("AdditionalProperties"));
            if (isType(extra, CFDictionaryGetTypeID())) {
                numberField((CFDictionaryRef)extra, CFSTR("InnerEAPType"), "Negotiated inner EAP type");
                boolField((CFDictionaryRef)extra, CFSTR("TLSSessionWasResumed"), "TLS session resumed");
                countField((CFDictionaryRef)extra, CFSTR("TLSServerCertificateChain"), "Observed server certificate chain");
            } else puts("Additional status properties: unavailable");
        }
        if (status) CFRelease(status);
    }
    CFRelease(ssidString); CFRelease(ssid);
    // Keep framework loaded until process exit.
    puts("\nEND: No association, credential lookup, configuration write, or trust change requested.");
    return 0;
}
