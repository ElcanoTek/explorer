#!/usr/bin/env bash

# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 ElcanoTek, Inc.

# scripts/bootstrap.sh — install or reconfigure Explorer on Fedora/RHEL 9+.
#
# A shim for a root-owned copy of this repository: it runs ../install.sh, which
# downloads and verifies the signed release binary and hands over to
# `explorer bootstrap`. Nothing is built, and the copy can be deleted
# afterwards. A box needs no copy at all: see install.sh for the one-liner, and
# use `explorer bootstrap` to reconfigure an installed box.
#
# Usage: sudo bash scripts/bootstrap.sh [--tag vYYYY.MM.DD.N]
#
# Scripted installs pre-answer prompts through the environment (docs/DEPLOYMENT.md).

set -euo pipefail

die() { printf '✗ %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root: sudo bash scripts/bootstrap.sh"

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

exec bash "$installer" "$@"
