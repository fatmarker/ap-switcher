#!/bin/bash
# Static client/daemon interface inventory only. Never executes airportd,
# connects to its service, invokes selectors, or submits Wi-Fi requests.
set -euo pipefail
export LC_ALL=C
/usr/bin/sw_vers
printf 'Architecture: %s\n' "$(uname -m)"
printf '=== Focused airportd client-interface analysis ===\n'
if ! TOOL="$(xcrun --find dyld_info 2>/dev/null)"; then
    printf 'dyld_info is unavailable.\n'
    exit 1
fi
printf 'Tool: %s\n' "$TOOL"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/apsw-airportd-static.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

DAEMON=/usr/libexec/airportd
COREWLAN=/System/Library/Frameworks/CoreWLAN.framework/Versions/A/CoreWLAN
COREWIFI=/System/Library/PrivateFrameworks/CoreWiFi.framework/Versions/A/CoreWiFi
# Prefer the native slice exclusively, not the Intel fallback.
ARCH=arm64e
if ! "$TOOL" -arch "$ARCH" -uuid "$DAEMON" > "$WORK/uuid" 2>&1 ||
   ! /usr/bin/grep -Eq '[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}' "$WORK/uuid"; then
    printf 'Native arm64e slice could not be verified; stopping rather than analyzing the wrong architecture.\n'
    /bin/cat "$WORK/uuid"
    exit 1
fi

run_probe() {
    local output="$1" image="$2"; shift 2
    if "$TOOL" -arch "$ARCH" "$@" "$image" > "$output" 2> "$WORK/errors"; then
        if [[ ! -s "$output" ]]; then
            printf 'Probe produced no output (%s %s).\n' "$image" "$*"
            return 1
        fi
        if [[ -s "$WORK/errors" ]]; then /usr/bin/head -n 8 "$WORK/errors"; fi
        return 0
    else
        printf 'Probe unavailable: %s %s\n' "$image" "$*"
        /usr/bin/head -n 12 "$WORK/errors"
        /usr/bin/head -n 4 "$output"
        return 1
    fi
}

matches() {
    local pattern="$1" input="$2"
    # awk -v interprets backslash escapes in values; use ENVIRON to
    # preserve literal ERE escapes (e.g. the opening bracket of a selector).
    APSW_PATTERN="$pattern" /usr/bin/awk '
        BEGIN { pattern = tolower(ENVIRON["APSW_PATTERN"]) }
        tolower($0) ~ pattern { print; n++ }
        END { printf "Matching lines: %d\n", n }
    ' "$input"
}

# Do not truncate the selected class/method lists at a fixed match count.
# These lists are the evidence for distinguishing client and daemon roles.
CLASSES='[-+]\[(CWXPC(Connection|Subsystem|InterfaceContext|Manager|ConnectionProxy)|CWFXPC(Connection|RequestProxy|Client|Manager)|CWWiFiClient|CWInterface|CWFInterface)(\([^]]*\))? '
TRANSITION='triggerRoam|roamToBssid|roamToChannel|roamHistory|queryRoamStatus|opportunistic.*roam|seamless.*transition|transition.*arbitrat|best.connected.roam|performAutoJoin|roam.*request|request.*roam|steer.*bss'
PROTOCOLS='@protocol.*(CW|WiFi|Airport|XPC)|NSXPCInterface|interfaceWithProtocol:|setExportedInterface:|setRemoteObjectInterface:'
# Smoke-test the regex on known method names before inspecting the binaries.
printf '    0x10009C8B8  -[CWXPCInterfaceContext __triggerRoamWithInterface:]\n    0x18D7F1CA4  -[CWInterface(Private) roamHistory]\n' > "$WORK/fixture"
if ! matches "$CLASSES" "$WORK/fixture" | /usr/bin/grep -qx 'Matching lines: 2'; then
    printf 'Class inventory regex self-test failed; stopping.\n'
    exit 1
fi
printf 'Class inventory regex self-test: PASS\n'
for image in "$DAEMON" "$COREWLAN" "$COREWIFI"; do
    printf '\n=== Image %s ===\n' "$image"
    if ! run_probe "$WORK/id" "$image" -uuid; then continue; fi
    /bin/cat "$WORK/id"
    printf '\n--- Complete matching client/daemon class method names ---\n'
    if run_probe "$WORK/functions" "$image" -function_starts; then
        matches "$CLASSES" "$WORK/functions"
        printf '\n--- Transition-related function names (all classes) ---\n'
        matches "$TRANSITION" "$WORK/functions"
    fi
    printf '\n--- Objective-C interface/protocol metadata ---\n'
    if run_probe "$WORK/objc" "$image" -objc; then
        matches "$CLASSES|$TRANSITION|$PROTOCOLS|@interface (CWXPC|CWFXPC|CWWiFiClient|CWInterface|CWFInterface)" "$WORK/objc"
        printf '\n--- Request protocol method inventory (where metadata exists) ---\n'
        /usr/bin/awk '
            /@protocol[[:space:]]/ {
                selected = ($0 ~ /@protocol[[:space:]]+(CWWiFiXPCRequestProtocol|CWFXPC[^[:space:]]*Request[^[:space:]]*|CWFXPCManagerDelegate)([[:space:]:]|$)/)
                if (selected) { print; n++ }
                next
            }
            /@interface|@end/ { selected = 0 }
            selected && /[-+]\[/ { print; n++ }
            END { printf "Selected protocol metadata lines: %d\n", n }
        ' "$WORK/objc"
    fi
    printf '\n--- Transition-related selector strings ---\n'
    if run_probe "$WORK/selectors" "$image" -section __TEXT __objc_methname; then
        matches "$TRANSITION" "$WORK/selectors"
    fi
    printf '\n--- Transition-related C strings ---\n'
    if run_probe "$WORK/strings" "$image" -section __TEXT __cstring; then
        matches "$TRANSITION|Roaming (started|ended)|ROAM_(START|END)" "$WORK/strings"
    fi
    printf '\n--- Relevant imports/exports ---\n'
    for flag in -imports -exports; do
        if run_probe "$WORK/symbols" "$image" "$flag"; then
            matches "$TRANSITION|Apple80211(Get|Set|Associate)|_OBJC_(META)?CLASS_.*(CWXPC|CWFXPC|CWInterface|CWFInterface)" "$WORK/symbols"
        fi
    done
done

printf '\n=== airportd: annotated references to the known private roaming method ===\n'
printf 'Only static disassembler annotations are collected, not instruction streams or driver payloads.\n'
if run_probe "$WORK/disasm" "$DAEMON" -disassemble; then
    # Tool versions differ in whether Objective-C sends get symbolic
    # annotations. This is a label/reference inventory, not a call graph.
    /usr/bin/awk '
        # Only track symbolic Objective-C labels, not instruction text.
        # The nearest preceding label is a heuristic, not a proven caller.
        {
            if ($0 ~ /^[[:space:]]*[-+]\[/ || $0 ~ /^[[:space:]]*0x[[:xdigit:]]+[[:space:]]+[-+]\[/) {
                owner = $0
                sub(/^.*[-+]\[/, "", owner)
                sub(/\].*$/, "", owner)
                if ($0 ~ /__triggerRoamWithInterface:/) {
                    print "Method label present"
                    nlabel++
                }
                next
            }
            if ($0 ~ /__triggerRoamWithInterface:|roamToBssid:roamToChannel:/) {
                print "Named reference: output line " NR
                print "  Nearest preceding Objective-C label: " (owner == "" ? "unavailable" : owner)
                nref++
            }
        }
        END {
            printf "Method labels: %d; other named references: %d\n", nlabel, nref
            if (!nlabel && !nref) print "No named references in disassembler output. Inconclusive; selector sends may be indirect or unannotated."
        }
    ' "$WORK/disasm"
else
    printf 'Disassembler unavailable; rely on metadata above.\n'
fi
printf '\nEND: Read-only analysis. No daemon execution, IPC calls, driver requests, settings or entitlement changes.\n'
printf 'A private server method is not a supported client API. Method names, selector strings and imports do not establish reachability, authorization, or session retention.\n'
