#!/usr/bin/env bash

# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 ElcanoTek, Inc.

# Compatibility shim: provisioning lives in the explorer binary
# (`explorer provision [--client=NAME] [--no-restart] [--non-interactive]`).
set -euo pipefail
bin="${EXPLORER_APP_DIR:-${APP_DIR:-/opt/explorer}}/bin/explorer"
if [[ ! -x $bin ]]; then
  echo "explorer is not installed at $bin — run: curl -fsSL https://raw.githubusercontent.com/ElcanoTek/explorer/main/install.sh | sudo bash" >&2
  exit 1
fi
exec "$bin" provision "$@"
