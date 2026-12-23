#!/bin/bash
# dist.sh — package release zip into dist/
set -u
OW=${1:?win64 dir}
B=${2:-build}
D=dist
mkdir -p $D
cp "$OW/aecp.exe" "$OW/aecp-gui.exe" "$OW/aecp-agent.dll" $D/ 2>/dev/null
[ -f "$B/linux/aecp" ] && cp "$B/linux/aecp" $D/aecp-linux 2>/dev/null
(cd $D && zip -q -9 aecp-v1.0.0-win64.zip aecp.exe aecp-gui.exe aecp-agent.dll)
echo "dist:"
ls -la $D/aecp-v1.0.0-win64.zip
