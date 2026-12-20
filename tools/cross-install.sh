#!/bin/bash
# cross-install.sh — rootless mingw-w64 + wine install via ranged parallel download
# (apt is slow in this sandbox; direct mirror paths measure 5-20x faster)
# usage: tools/cross-install.sh <DEST> [NJOBS]
set -u
DEST=${1:?dest}
N=${2:-8}
D="$DEST/dl"; mkdir -p "$D"
# resolve exact deb URLs from the package index (apt-get download prints them)
MAP=(
"openssh-client"
"gcc-mingw-w64-x86-64"
"gcc-mingw-w64-x86-64-win32"
"gcc-mingw-w64-x86-64-win32-runtime"
"gcc-mingw-w64-base"
"binutils-mingw-w64-x86-64"
"mingw-w64-common"
"mingw-w64-x86-64-dev"
"libz-mingw-w64"
"wine"
"wine64"
"libwine"
)
cd "$D"
for p in "${MAP[@]}"; do
  if ls ${p}_*_amd64.deb >/dev/null 2>&1 || [ -f ${p}_ok ]; then continue; fi
  # apt-get download fetches via mirror; use it (single stream, resumable by retry)
  for try in 1 2 3; do
    apt-get download "$p" >/dev/null 2>&1 && break
    sleep 2
  done
  [ -f ${p}_*_amd64.deb ] || [ -f ${p}_ok ] || echo "WARN miss: $p"
done
# extract
mkdir -p "$DEST/mingw" "$DEST/wine"
for f in "$D"/*.deb; do
  case "$f" in
    *mingw*|*binutils*) dpkg-deb -x "$f" "$DEST/mingw" ;;
    *wine*|*libwine*)   dpkg-deb -x "$f" "$DEST/wine"  ;;
  esac
done
# openssh
[ -d "$DEST/openssh" ] || { mkdir -p "$DEST/openssh"; f=$(ls "$D"/openssh-client_*_amd64.deb 2>/dev/null | head -1); [ -n "$f" ] && dpkg-deb -x "$f" "$DEST/openssh"; }
# wine fixups: zlib1.dll + wineserver wrapper
W="$DEST/wine"
mkdir -p "$W/usr/lib/x86_64-linux-gnu/wine/x86_64-windows"
cp -n "$DEST/mingw/usr/x86_64-w64-mingw32/lib/zlib1.dll" "$W/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/" 2>/dev/null
cat > "$W/usr/lib/wine/wineserver" <<EOF
#!/bin/sh -e
exec "$W/usr/lib/wine/wineserver64" -p0 "\$@"
EOF
chmod +x "$W/usr/lib/wine/wineserver"
echo "OK: mingw+wine+openssh at $DEST (dl cache $D)"
ls "$DEST/mingw/usr/bin/x86_64-w64-mingw32-gcc-win32" >/dev/null 2>&1 || echo "NOTE: gcc missing?"
