#!/bin/bash
# size-assert.sh — binary size budget (AUD-17): fail if >4MB
set -u
OW=${1:?win64 dir}
MAX=${2:-15728640}
fail=0
for f in "$OW"/aecp.exe "$OW"/aecp-gui.exe; do
    [ -f "$f" ] || continue
    sz=$(stat -c%s "$f")
    if [ "$sz" -gt "$MAX" ]; then echo "SIZE FAIL: $f $sz > $MAX"; fail=1;
    else echo "ok: $(basename "$f") $(($sz/1024))KB (budget $((MAX/1024/1024))MB)"; fi
done
exit $fail
