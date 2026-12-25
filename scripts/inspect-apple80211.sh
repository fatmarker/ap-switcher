#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/apsw-apple80211.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
printf 'Architecture: %s\n' "$(uname -m)"
xcrun clang -fobjc-arc -Wall -Wextra -framework Foundation "$ROOT/scripts/inspect-apple80211.m" -o "$WORK/inspect-apple80211"
"$WORK/inspect-apple80211"
# On-disk Mach-O files, if available, can supplement the fixed runtime
# symbol list. Modern shared-cache-only images may not exist as files.
if DYLD_INFO="$(xcrun --find dyld_info 2>/dev/null)"; then
    printf '\n=== Optional on-disk export metadata ===\n'
    found=0
    for root in /System/Library/PrivateFrameworks /System/Library/Frameworks; do
        for name in IO80211 Apple80211 CoreWiFi; do
            binary="$root/$name.framework/Versions/A/$name"
            if [[ ! -f "$binary" ]]; then binary="$root/$name.framework/$name"; fi
            if [[ -f "$binary" ]]; then
                found=1
                printf '\n--- %s ---\n' "$binary"
                if "$DYLD_INFO" -exports "$binary" > "$WORK/exports.txt" 2>&1; then
                    grep -Ei '80211|roam|reassoc|handoff|transition|steer|candidate' "$WORK/exports.txt" || true
                else
                    printf 'Export inspection unavailable for this image.\n'
                fi
            fi
        done
    done
    if [[ "$found" -eq 0 ]]; then
        printf 'No standalone Mach-O files found; runtime metadata above is still valid.\n'
    fi
fi
