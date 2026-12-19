#!/bin/bash
# The inside of flatpak-publish.sh: build the app, then the extension
# against it, export a bundle of each and upload them to
# $INCOMING/<id>/<arch>/ for quine-global/flatpak-repo to publish.
set -euo pipefail

APP=dev.getpippin.Pippin
EXT=dev.getpippin.Pippin.FdkAac
DIR=packaging/flatpak

dnf -y -q install flatpak flatpak-builder ostree rclone git >/dev/null
flatpak remote-add --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo

mkdir -p /work
cp -a /src /work/src

# The build directories sit beside the state directory in the cache
# volume: flatpak-builder needs them on the same filesystem.
ARCH=$(flatpak --default-arch)
echo "== building $APP for $ARCH"
flatpak-builder --disable-rofiles-fuse --force-clean \
  --state-dir=/cache/state \
  --install-deps-from=flathub \
  --default-branch=stable \
  --repo=/work/build-repo \
  /cache/build "/work/src/$DIR/$APP.yml"

# The extension's runtime is the app: install it, for this container
# only (--user), from what was just built.
flatpak --user remote-add --no-gpg-verify --if-not-exists build /work/build-repo
flatpak --user install -y --noninteractive build "$APP//stable"

# No --install-deps-from here: it would look for the app on Flathub, and
# everything is installed already (the SDK by the app's build).
echo "== building $EXT for $ARCH"
flatpak-builder --disable-rofiles-fuse --force-clean \
  --state-dir=/cache/state \
  --default-branch=stable \
  --repo=/work/build-repo \
  /cache/build-ext "/work/src/$DIR/$EXT.yml"

stamp="$(date -u +%Y%m%dT%H%M%SZ)-${COMMIT:0:12}.flatpak"
flatpak build-bundle /work/build-repo /work/app.flatpak "$APP" stable --arch="$ARCH"
flatpak build-bundle --runtime /work/build-repo /work/ext.flatpak "$EXT" stable --arch="$ARCH"
echo "== uploading $APP/$ARCH/$stamp and $EXT/$ARCH/$stamp"
rclone copyto /work/app.flatpak "$INCOMING/$APP/$ARCH/$stamp"
rclone copyto /work/ext.flatpak "$INCOMING/$EXT/$ARCH/$stamp"
