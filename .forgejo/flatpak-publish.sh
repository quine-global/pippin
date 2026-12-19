#!/bin/bash
# Builds pippin's Flatpak and its fdk-aac extension (packaging/flatpak/)
# from this checkout and uploads both as bundles to
# s3://<bucket>/flatpak/incoming/, where quine-global/flatpak-repo's
# publish workflow signs them into Quine Linux's Flatpak repo
# (flatpak.quineglobal.com). As Quple's .forgejo/flatpak-publish.sh.
#
# Run by .forgejo/workflows/flatpak.yml, once per architecture. On the
# runner it only starts a Fedora container (flatpak-builder needs to run
# privileged, for bubblewrap). The SDK and build cache live under
# /var/cache/quine-flatpak/ on the root disk, not in podman volumes, which
# share the containers disk with the live ISO build (see Quple's script).
#
# Environment: MINIO_ENDPOINT, MINIO_BUCKET, MINIO_ACCESS_KEY,
# MINIO_SECRET_KEY; GITHUB_SHA (the commit, for the bundles' names).
set -euo pipefail

: "${MINIO_ACCESS_KEY:?}" "${MINIO_SECRET_KEY:?}" "${MINIO_ENDPOINT:?}" "${MINIO_BUCKET:?}"

cache=/var/cache/quine-flatpak
mkdir -p "$cache/sdk" "$cache/pippin"

exec podman run --rm --privileged \
  -v "$PWD":/src:ro \
  -v "$cache/sdk":/var/lib/flatpak \
  -v "$cache/pippin":/cache \
  -e COMMIT="${GITHUB_SHA:-unknown}" \
  -e RCLONE_CONFIG_STORE_TYPE=s3 \
  -e RCLONE_CONFIG_STORE_PROVIDER=Minio \
  -e RCLONE_CONFIG_STORE_ENDPOINT="$MINIO_ENDPOINT" \
  -e RCLONE_CONFIG_STORE_ACCESS_KEY_ID="$MINIO_ACCESS_KEY" \
  -e RCLONE_CONFIG_STORE_SECRET_ACCESS_KEY="$MINIO_SECRET_KEY" \
  -e INCOMING="store:$MINIO_BUCKET/flatpak/incoming" \
  quay.io/fedora/fedora:latest \
  bash /src/.forgejo/flatpak-build-in-container.sh
