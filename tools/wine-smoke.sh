#!/bin/bash
# wine-smoke.sh — headless smoke of cross-built aecp.exe under wine
# Fixes for Debian wine repack (research notes):
#   1. LD_PRELOAD path shim (redir.so) mapping /usr/lib/wine etc. into $AECP_WINE_ROOT
#   2. zlib1.dll copied into wine's x86_64-windows/ (user32 deps)
#   3. wineserver wrapper made self-locating (done by cross-install.sh or below)
# usage: tools/wine-smoke.sh <win64-build-dir>
set -u
OW=${1:?win64 build dir}
ROOT=${AECP_WINE_ROOT:-/home/z/tools/wine}
HERE=$(cd "$(dirname "$0")" && pwd)
WINE=$ROOT/usr/lib/wine/wine64
export WINEDEBUG=-all
export WINEPREFIX=${WINEPREFIX:-$HOME/.wine-aecp}
export AECP_WINE_ROOT=$ROOT
export PATH="$ROOT/usr/lib/wine:$PATH"

[ -x "$WINE" ] || { echo "SKIP: wine64 missing (tools/cross-install.sh)"; exit 0; }
[ -f "$HERE/../build/redir.so" ] || gcc -shared -fPIC -O2 "$HERE/redir.c" -o "$HERE/../build/redir.so" -ldl || exit 3
# gotcha 3: self-locating wineserver wrapper (once per root)
# wineserver wrapper must use absolute path (wine64 spawns it via PATH basename)
if ! grep -q "$ROOT/usr/lib/wine/wineserver64" "$ROOT/usr/lib/wine/wineserver" 2>/dev/null; then
    cat > "$ROOT/usr/lib/wine/wineserver" <<WEOF
#!/bin/sh -e
exec "$ROOT/usr/lib/wine/wineserver64" -p0 "\$@"
WEOF
    chmod +x "$ROOT/usr/lib/wine/wineserver"
fi
# gotcha 4: failed prefix creation leaves EMPTY system32 (wine expects symlink to loaders)
P32="$WINEPREFIX/drive_c/windows/system32"
if [ -d "$P32" ] && [ ! -L "$P32" ] && [ -z "$(ls -A "$P32" 2>/dev/null)" ]; then
    rmdir "$P32" 2>/dev/null && ln -s "$ROOT/usr/lib/x86_64-linux-gnu/wine/x86_64-windows" "$P32"
fi
# gotcha 2: zlib1.dll for wine's user32/dbghelp
WDIR="$ROOT/usr/lib/x86_64-linux-gnu/wine/x86_64-windows"
[ -f "$WDIR/zlib1.dll" ] || cp "$ROOT/../mingw/usr/x86_64-w64-mingw32/lib/zlib1.dll" "$WDIR/" 2>/dev/null

run(){ LD_PRELOAD="$HERE/../build/redir.so" timeout 120 "$WINE" "$@"; }

run "$OW/aecp.exe" version 2>/dev/null | grep -q "aecp 1" && echo "PASS: version" || { echo "FAIL: version"; exit 1; }

"$HERE/../build/mkpe" /tmp/wsmoke.exe plain 2>/dev/null || { echo "FAIL: mkpe"; exit 1; }
run "$OW/aecp.exe" check 'Z:\tmp\wsmoke.exe' --json 'Z:\tmp\wsmoke.json' >/dev/null 2>&1
python3 - <<'EOF' && echo "PASS: check under wine" || { echo "FAIL: check under wine"; exit 1; }
import json
d=json.load(open('/tmp/wsmoke.json'))
assert d['pe']['machine']=='x86_64'
assert 'KERNEL32.dll' in [i['dll'] for i in d['pe']['imports']]
assert d['pe']['sections'][0]['name']=='.text'
assert d['file']['md5']
EOF
echo "=== wine smoke OK ==="
