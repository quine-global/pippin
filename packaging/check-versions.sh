#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 pippin contributors.
#
# Checks that the files a version bump touches agree: Cargo.toml,
# Cargo.lock, the Flatpak's crate list and its release notes. The
# packages build with --locked, which refuses a stale Cargo.lock.
# Needs neither cargo nor network.
set -euo pipefail
cd "$(dirname "$0")/.."

flatpak=packaging/flatpak
failed=0
fail() {
  echo "error: $1" >&2
  failed=1
}

version=$(awk -F'"' '/^version = / { print $2; exit }' Cargo.toml)
locked=$(awk -F'"' '/^name = "pippin"$/ { ours = 1; next } ours && /^version = / { print $2; exit }' Cargo.lock)

if [ "$version" != "$locked" ]; then
  fail "Cargo.toml is at $version but Cargo.lock at $locked; run: cargo update --workspace"
fi

if ! diff -q \
  <(awk -F'"' '/^checksum = / { print $2 }' Cargo.lock | sort) \
  <(awk -F'"' '/^ *"sha256": / { print $4 }' "$flatpak/cargo-sources.json" | sort) >/dev/null; then
  fail "cargo-sources.json doesn't match Cargo.lock; run: python3 $flatpak/cargo-sources.py"
fi

if ! grep -qF "<release version=\"$version\"" "$flatpak/dev.getpippin.Pippin.metainfo.xml"; then
  fail "dev.getpippin.Pippin.metainfo.xml has no release entry for $version"
fi

[ "$failed" = 0 ] && echo "Versions agree: $version"
exit "$failed"
