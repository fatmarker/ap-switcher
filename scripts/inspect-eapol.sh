#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 2 ]]; then
    echo "Usage: bash scripts/inspect-eapol.sh SSID interface" >&2
    exit 2
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/apsw-eapol.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
printf 'OS: %s (%s)\n' "$(sw_vers -productVersion)" "$(sw_vers -buildVersion)"
printf 'Architecture: %s\n' "$(uname -m)"
xcrun clang -Wall -Wextra -framework CoreFoundation "$ROOT/scripts/inspect-eapol.c" -o "$WORK/inspect-eapol"
"$WORK/inspect-eapol" "$1" "$2"
