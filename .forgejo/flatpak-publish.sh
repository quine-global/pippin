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

# The architecture to build: the job's FLATPAK_ARCH, or the host's own.
# The aarch64 job runs on runner-arm64-linux-emulated (since 2026-12-19,
# off runner-arm64-linux, whose root disk these caches filled): x86 hosts
# that run aarch64 under QEMU (binfmt), so the container is asked for by
# platform. Each architecture has its own build cache; the SDK
# installation holds both.
arch=${FLATPAK_ARCH:-$(uname -m)}
case $arch in
  x86_64) platform=linux/amd64 ;;
  aarch64) platform=linux/arm64 ;;
  *)
    echo "unknown architecture: $arch" >&2
    exit 1
    ;;
esac
mkdir -p "$cache/sdk" "$cache/pippin-$arch"

exec podman run --rm --privileged --platform "$platform" \
  -v "$PWD":/src:ro \
  -v "$cache/sdk":/var/lib/flatpak \
  -v "$cache/pippin-$arch":/cache \
  -e COMMIT="${GITHUB_SHA:-unknown}" \
  -e RCLONE_CONFIG_STORE_TYPE=s3 \
  -e RCLONE_CONFIG_STORE_PROVIDER=Minio \
  -e RCLONE_CONFIG_STORE_ENDPOINT="$MINIO_ENDPOINT" \
  -e RCLONE_CONFIG_STORE_ACCESS_KEY_ID="$MINIO_ACCESS_KEY" \
  -e RCLONE_CONFIG_STORE_SECRET_ACCESS_KEY="$MINIO_SECRET_KEY" \
  -e INCOMING="store:$MINIO_BUCKET/flatpak/incoming" \
  quay.io/fedora/fedora:latest \
  bash /src/.forgejo/flatpak-build-in-container.sh
