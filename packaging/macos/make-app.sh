#!/bin/bash
# Wraps a built pippin binary in Pippin.app, ad-hoc signed.
#   packaging/macos/make-app.sh <binary> <version> <build number> <out dir>
# pippin.icns is made from assets/pippin.svg by make-icon.sh.
# Opened from Finder there's no terminal, so pippin shows its connect dialog.
set -euo pipefail
BIN=$1 VERSION=$2 BUILD=$3 OUT=$4
HERE=$(cd "$(dirname "$0")" && pwd)
APP="$OUT/Pippin.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/pippin"
sed -e "s/@VERSION@/$VERSION/" -e "s/@BUILD@/$BUILD/" "$HERE/Info.plist" > "$APP/Contents/Info.plist"

cp "$HERE/pippin.icns" "$APP/Contents/Resources/pippin.icns"

# Ad-hoc: no Apple certificate. The cask strips the quarantine flag, so
# Gatekeeper lets it open.
codesign --force --sign - "$APP"
codesign --verify --strict "$APP"
echo "$APP"
