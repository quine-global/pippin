#!/bin/bash
# Regenerates pippin.icns from assets/pippin.svg (needs rsvg-convert, from
# librsvg). Run it after changing the SVG, and commit the result.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ICONSET=$(mktemp -d)/pippin.iconset
mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  rsvg-convert -w $s -h $s "$HERE/../../assets/pippin.svg" -o "$ICONSET/icon_${s}x${s}.png"
  rsvg-convert -w $((s * 2)) -h $((s * 2)) "$HERE/../../assets/pippin.svg" -o "$ICONSET/icon_${s}x${s}@2x.png"
done
iconutil -c icns "$ICONSET" -o "$HERE/pippin.icns"
rm -rf "$(dirname "$ICONSET")"
