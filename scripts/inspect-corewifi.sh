#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/apsw-corewifi.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
printf 'Architecture: %s\n' "$(uname -m)"
xcrun clang -fobjc-arc -framework Foundation "$ROOT/scripts/inspect-corewifi.m" -o "$WORK/inspect-corewifi"
"$WORK/inspect-corewifi"
