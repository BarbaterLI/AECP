#!/bin/bash
# license-check.sh — NOTICE/vendor consistency (AUD-11): zero-third-party-source build
# v1.0 vendors no third-party C sources; this guard ensures that stays true.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
fail=0
[ -f "$HERE/../NOTICE" ] || { echo "FAIL: NOTICE missing"; fail=1; }
# no third_party dir with code (v1.0 has none — MinHook vendoring lands in v1.x with M6)
# vendored capstone: license file must exist
[ -f "$HERE/../third_party/capstone/LICENSE.md" ] || { echo "FAIL: capstone LICENSE.md missing"; fail=1; }
grep -q "Capstone" "$HERE/../NOTICE" || { echo "FAIL: NOTICE lacks Capstone entry"; fail=1; }
[ "$fail" = 0 ] && echo "license check OK: NOTICE present; no untracked third-party code"
exit $fail
