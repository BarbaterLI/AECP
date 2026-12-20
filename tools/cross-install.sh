#!/bin/bash
# AECP cross toolchain (mingw-w64) + wine headless smoke env — ROOTLESS installer.
# Usage: tools/cross-install.sh <DEST_ROOT>   (e.g. /home/z/tools)
# Installs into <DEST>/mingw and <DEST>/wine; prints PATH exports on success.
set -eu
DEST=${1:?usage: cross-install.sh DEST_ROOT}
D="$DEST/debs"
mkdir -p "$D" "$DEST/mingw" "$DEST/wine"
cd "$D"

PKGS="gcc-mingw-w64-x86-64 gcc-mingw-w64-x86-64-win32 gcc-mingw-w64-x86-64-win32-runtime gcc-mingw-w64-base binutils-mingw-w64-x86-64 mingw-w64-common mingw-w64-x86-64-dev libz-mingw-w64 wine wine64 libwine"
for p in $PKGS; do
  [ -n "$(ls "$D"/${p}_*_amd64.deb 2>/dev/null)" ] && continue
  apt-get download "$p" >/dev/null 2>&1 || echo "WARN: download failed: $p"
done
for d in "$D"/*.deb; do
  case "$d" in
    *mingw*) dpkg-deb -x "$d" "$DEST/mingw" ;;
    *wine*)  dpkg-deb -x "$d" "$DEST/wine"  ;;
  esac
done

M="$DEST/mingw"
W="$DEST/wine"
# fixups: wine needs its tree at paths matching Debian's hardcoded /usr layout
mkdir -p "$W/usr/lib/x86_64-linux-gnu"
cp -n "$M"/usr/lib/gcc/x86_64-w64-mingw32/*/win32/zlib1.dll "$W/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/" 2>/dev/null || true

cat > "$DEST/aecp-env.sh" <<EOF
export AECP_MINGW="$M"
export AECP_WINE="$W"
export PATH="$M/usr/bin:\$PATH"
export WINEPREFIX="\$HOME/.wine-aecp"
EOF
echo "OK toolchain at $M ; wine at $W ; source $DEST/aecp-env.sh"
