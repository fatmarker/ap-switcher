#!/bin/bash
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/apsw-autojoin.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
/usr/bin/sw_vers
printf 'Architecture: %s\n' "$(uname -m)"
# Purely static symbol and string inspection first, even if the local
# parameter probe is unsupported by this version of CoreWiFi.
if TOOL="$(xcrun --find dyld_info 2>/dev/null)"; then
    for image in /System/Library/PrivateFrameworks/CoreWiFi.framework/Versions/A/CoreWiFi /usr/libexec/airportd; do
        printf '\n=== Static AutoJoin symbols: %s ===\n' "$image"
        for flag in -function_starts -exports; do
            printf '\n--- %s ---\n' "$flag"
            if "$TOOL" -arch arm64e "$flag" "$image" > "$WORK/out" 2> "$WORK/errors"; then
                /usr/bin/grep -Ei 'autojoin.*(trigger|mode|parameters|preferredchannels|description)|((trigger|mode).*autojoin)|allowSameSSID|seamlessSSIDTransition|bestConnected' "$WORK/out" || true
            else
                /usr/bin/head -n 8 "$WORK/errors"
            fi
        done
        printf '\n--- AutoJoin diagnostic strings ---\n'
        if "$TOOL" -arch arm64e -section __TEXT __cstring "$image" > "$WORK/out" 2> "$WORK/errors"; then
            /usr/bin/grep -Ei 'auto.?join.*(trigger|mode|already associated|preferred channel|target|seamless)|allowSameSSID|preferredChannels|seamless SSID transition|trigger=.*mode=|best connected' "$WORK/out" || true
        else
            /usr/bin/head -n 8 "$WORK/errors"
        fi
    done
fi
printf '\n'
xcrun clang -fobjc-arc -Wall -Wextra -framework Foundation "$ROOT/scripts/inspect-autojoin.m" -o "$WORK/inspect-autojoin"
"$WORK/inspect-autojoin"
