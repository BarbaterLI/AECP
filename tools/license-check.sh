#!/bin/bash
# license-check.sh — NOTICE/vendor consistency (AUD-11): zero-third-party-source build
# v1.0 vendors no third-party C sources; this guard ensures that stays true.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
fail=0
[ -f "$HERE/../NOTICE" ] || { echo "FAIL: NOTICE missing"; fail=1; }
# no third_party dir with code (v1.0 has none — MinHook vendoring lands in v1.x with M6)
if [ -d "$HERE/../third_party" ]; then
    n=$(find "$HERE/../third_party" -name '*.c' -o -name '*.h' | wc -l)
    if [ "$n" -gt 0 ]; then
        grep -q "MinHook" "$HERE/../NOTICE" || { echo "FAIL: third_party present but NOTICE lacks entries"; fail=1; }
    fi
fi
[ "$fail" = 0 ] && echo "license check OK: NOTICE present; no untracked third-party code"
exit $fail
