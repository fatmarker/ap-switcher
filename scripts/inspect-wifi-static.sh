#!/bin/bash
# Static inspection of selected Apple system images. No Wi-Fi operations,
# driver requests, daemon execution, cache extraction or security changes.
set -euo pipefail
export LC_ALL=C

printf '=== Static Wi-Fi binary inspection ===\n'
/usr/bin/sw_vers
printf 'Architecture: %s\n' "$(uname -m)"
printf 'UTC: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

if ! DYLD_INFO="$(xcrun --find dyld_info 2>/dev/null)"; then
    printf 'UNAVAILABLE: dyld_info not found in the selected Xcode toolchain.\n'
    exit 1
fi
printf 'Tool: %s\n' "$DYLD_INFO"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/apsw-wifi-static.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# Separate likely roaming references from general dispatch symbols so the
# latter cannot crowd out the former. These are search terms, not requests.
ROAM='roam|reassoc|opportunistic.*transition|seamless.*transition|bss.*transition|neighbor.*report|fast.*transition|pmkid|pmksa|WCL_.*(join|link|transition)|wcl.*roam'
DISPATCH='Apple80211(Get|Set|Associate|Open|Bind)|APPLE80211_IOC_(ASSOCIATE|REASSOCIATE|ROAM)|driver-access|com\.apple\.private\.[^[:space:]]*(wifi|80211|wireless)|triggerRoam'
MAX_LINES=240

print_matches() {
    local pattern="$1" file="$2"
    /usr/bin/awk -v pattern="$pattern" -v limit="$MAX_LINES" '
        tolower($0) ~ tolower(pattern) {
            n++
            if (n <= limit) print
        }
        END {
            printf "Matching lines: %d", n
            if (n > limit) printf " (first %d shown)", limit
            printf "\n"
        }
    ' "$file"
}

probe() {
    local image="$1" label="$2"; shift 2
    printf '\n--- %s ---\n' "$label"
    if "$DYLD_INFO" "$@" "$image" > "$WORK/output" 2> "$WORK/errors"; then
        if [[ ! -s "$WORK/output" ]]; then
            printf 'No stdout; this probe is inconclusive.\n'
        else
            print_matches "$ROAM" "$WORK/output"
            printf 'Related dispatcher / access references:\n'
            print_matches "$DISPATCH" "$WORK/output"
        fi
        if [[ -s "$WORK/errors" ]]; then
            printf 'Tool diagnostics (first 12 lines):\n'
            /usr/bin/head -n 12 "$WORK/errors"
        fi
    else
        printf 'PROBE UNAVAILABLE (tool returned a nonzero status).\n'
        /usr/bin/head -n 12 "$WORK/errors"
        /usr/bin/head -n 8 "$WORK/output"
    fi
}

identify() {
    # dyld_info accepts canonical install names in the current shared cache
    # even when the file is absent on disk. Do not use a file existence gate.
    local path="$1"
    "$DYLD_INFO" -uuid "$path" > "$WORK/uuid" 2>&1 &&
        /usr/bin/grep -Eq '[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}' "$WORK/uuid"
}

inspect_image() {
    local label="$1" image="$2" alternate="${3:-}"
    printf '\n========================================\n'
    printf 'Image: %s\n' "$label"
    if ! identify "$image"; then
        if [[ -n "$alternate" ]] && identify "$alternate"; then
            image="$alternate"
        else
            printf 'IMAGE UNAVAILABLE or UUID could not be verified.\n'
            /usr/bin/head -n 8 "$WORK/uuid"
            return 0
        fi
    fi
    printf 'Resolved input: %s\n' "$image"
    /bin/cat "$WORK/uuid"
    if [[ -f "$image" ]]; then
        printf 'Standalone file: present\n'
    else
        printf 'Standalone file: absent; dyld_info resolved a cache image.\n'
    fi
    probe "$image" 'Exported symbols' -exports
    probe "$image" 'Imported symbols' -imports
    probe "$image" 'Objective-C metadata' -objc
    probe "$image" 'Named function starts (if symbols retained)' -function_starts
    probe "$image" 'C-string section' -section __TEXT __cstring
    # Shared-cache selector pools may contain shared strings. A selector name
    # here does not prove that the selected image implements that method.
    probe "$image" 'Objective-C selector strings (may be pooled)' -section __TEXT __objc_methname
    if [[ -f "$image" ]]; then
        printf '\n--- Standalone file strings (supplementary) ---\n'
        if /usr/bin/strings -a "$image" > "$WORK/output" 2> "$WORK/errors"; then
            print_matches "$ROAM" "$WORK/output"
            printf 'Related dispatcher / access references:\n'
            print_matches "$DISPATCH" "$WORK/output"
        else
            printf 'strings inspection unavailable.\n'
            /usr/bin/head -n 8 "$WORK/errors"
        fi
    fi
}

inspect_daemon_entitlements() {
    local image="$1"
    printf '\n--- Signed Wi-Fi/driver entitlement names: %s ---\n' "$image"
    if [[ ! -f "$image" ]]; then
        printf 'No standalone daemon executable.\n'
        return 0
    fi
    # Display key names only, never values. These are Apple's own signatures;
    # presence does not establish authorization rules for a particular request.
    if /usr/bin/codesign -d --entitlements :- "$image" > "$WORK/ent.raw" 2> "$WORK/errors" &&
       [[ -s "$WORK/ent.raw" ]] &&
       /usr/bin/plutil -convert xml1 -o "$WORK/ent.xml" "$WORK/ent.raw" 2>/dev/null; then
        /usr/bin/awk '
            /<key>/ {
                key=$0
                sub(/^.*<key>/, "", key)
                sub(/<\/key>.*$/, "", key)
                if (tolower(key) ~ /(wifi|wireless|airport|80211|driverkit|iokit)/) {
                    print key
                    n++
                }
            }
            END { printf "Matching entitlement names: %d\n", n }
        ' "$WORK/ent.xml"
    else
        printf 'Entitlement metadata not available or not parseable.\n'
    fi
}

PUBLIC=/System/Library/Frameworks
PRIVATE=/System/Library/PrivateFrameworks
inspect_image CoreWLAN "$PUBLIC/CoreWLAN.framework/Versions/A/CoreWLAN" "$PUBLIC/CoreWLAN.framework/CoreWLAN"
for name in CoreWiFi IO80211 Apple80211 WiFiPolicy WiFiManager; do
    inspect_image "$name" "$PRIVATE/$name.framework/Versions/A/$name" "$PRIVATE/$name.framework/$name"
done
for daemon in /usr/libexec/airportd /usr/libexec/wifid; do
    inspect_image "$(basename "$daemon")" "$daemon"
    inspect_daemon_entitlements "$daemon"
done

printf '\nEND: static metadata only. No driver handles, Apple80211 requests, Wi-Fi changes, entitlement modifications, or authentication operations.\n'
printf 'Interpretation: strings and symbols do not establish active dispatch, request ABI, access authorization, or roaming behavior. Kernel and firmware implementations are not inspected by this script.\n'
