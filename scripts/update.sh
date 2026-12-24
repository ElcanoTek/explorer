#!/usr/bin/env bash

# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 ElcanoTek, Inc.

# scripts/update.sh — bridge from installs that still update through a checkout.
#
# `explorer update` is implemented in the explorer binary and needs none of
# this. The script stays for a box running the Python-era bash CLI: its update
# fast-forwards /opt/explorer-src, sees this file changed and re-executes it.
# It runs ../install.sh --update, which downloads and verifies the signed
# release and hands over to that binary's `explorer update`. After that the box
# is binary-only, and `explorer doctor` says how to remove the checkout.
#
# To recover a box whose binary is missing or broken, no checkout is needed:
#   curl -fsSL https://raw.githubusercontent.com/ElcanoTek/explorer/main/install.sh | sudo bash -s -- --update

set -euo pipefail

die() { printf '✗ %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root: sudo bash scripts/update.sh"

# install.sh is about to run as root, so only root may be able to change it: a
# regular file, and it and every directory above it owned by root and not
# group- or world-writable. Inline, because sourcing a helper to find out
# would already be running it.
installer="$(cd -- "$(dirname -- "$0")/.." && pwd -P)/install.sh"
[[ -f $installer && ! -L $installer ]] || die "no install.sh at $installer"
p=$installer
while :; do
  read -r uid mode < <(stat -c '%u %a' "$p")
  (( uid == 0 && (8#$mode & 8#022) == 0 )) \
    || die "$p can be changed by a user other than root — run install.sh from a root-owned copy"
  [[ $p == / ]] && break
  p=$(dirname -- "$p")
done

# The Python-era update.sh held its flock on fd 9 and exec'd us with it open;
# the Go updater takes the same lock and must not find it held.
{ exec 9>&-; } 2>/dev/null || true

exec bash "$installer" --update "$@"
