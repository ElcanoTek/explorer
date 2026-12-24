#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 ElcanoTek, Inc.
#
# install.sh — put a signed Explorer release on this box.
#
#   curl -fsSL https://raw.githubusercontent.com/ElcanoTek/explorer/main/install.sh | sudo bash
#
# It downloads one release binary from GitHub Releases (public: no token, no
# SSH key), verifies it, and hands over to that binary: `explorer bootstrap`,
# or `explorer update` with --update (which recovers a box whose binary is
# missing or broken). Nothing is cloned and nothing is built on the box.
#
# Checks, in order, before the binary is made executable: the cosign used is
# the pinned build (SHA-256 below), SHA256SUMS is signed by Explorer's release
# workflow on main, the binary and release.json match the signed sums,
# release.json names the requested tag, and the binary carries its own valid
# signature. There is no unverified fallback. The binary then repeats all of
# this with the pins compiled into it (internal/ops/release.go).
#
# Bash parses the complete functions before running anything, so a truncated
# download cannot execute a partial installation.
set -euo pipefail

REPO="ElcanoTek/explorer"
IDENTITY="https://github.com/${REPO}/.github/workflows/release.yml@refs/heads/main"
ISSUER="https://token.actions.githubusercontent.com"
# Must equal cosign.lock (a Go test compares them): this script is piped from
# the network, so it has no lock file beside it to read.
COSIGN_VERSION="v3.1.4"
COSIGN_SHA256_AMD64="424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa"
COSIGN_SHA256_ARM64="ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2"
# Download ceilings, as in internal/ops: a broken server cannot fill the disk.
MAX_META=$((4 << 20))
MAX_BINARY=$((512 << 20))
TAG_RE='^v[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[1-9][0-9]*$'

STAGING=""
# Empty when bash reads this script from a pipe (curl … | sudo bash).
SCRIPT_FILE="${BASH_SOURCE[0]:-}"

die() { printf '✗ %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
Usage: sudo bash install.sh [--tag vYYYY.MM.DD.N]
       sudo bash install.sh --update [--tag vYYYY.MM.DD.N] [--yes] [--allow-downgrade]

Installs the latest signed Explorer release (or --tag) into /opt/explorer.
--update replaces the binary of an existing install and asks no setup questions.
USAGE
}

# fetch URL OUT MAX — download to OUT (0600) under a size ceiling.
fetch() {
  local url=$1 out=$2 max=$3
  if ! curl -fsSL --retry 3 --max-filesize "$max" -o "$out" "$url" \
    || (( $(stat -c %s "$out") > max )); then
    rm -f "$out"
    echo "could not download $url" >&2
    return 1
  fi
  chmod 0600 "$out"
}

# latest_tag — the newest published release, from GitHub's Releases API.
latest_tag() {
  local url json="" tag token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
  local get=(curl -fsSL --retry 3 --max-filesize "$MAX_META" -H 'Accept: application/vnd.github+json')
  url="${EXPLORER_RELEASE_LATEST_URL:-https://api.github.com/repos/${REPO}/releases/latest}"
  # A token only raises the rate limit. It goes to GitHub's API and nowhere
  # else, through stdin so that it is not in the process list, and a token
  # GitHub rejects is no reason to fail a public read.
  if [[ -n $token && $url == https://api.github.com/* ]]; then
    json=$(printf 'Authorization: Bearer %s\n' "$token" | "${get[@]}" -H @- "$url" 2>/dev/null) || json=""
  fi
  [[ -n $json ]] || json=$("${get[@]}" "$url") || return 1
  tag=$(grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' <<<"$json" | head -n1 | sed 's/.*"\([^"]*\)"$/\1/') || return 1
  [[ $tag =~ $TAG_RE ]] || { echo "unexpected latest release tag: ${tag:-none}" >&2; return 1; }
  printf '%s' "$tag"
}

# private_dir DIR — DIR is ours, 0700, and nobody else can replace it: every
# directory above is owned by root or us, and not writable by others (or sticky).
private_dir() {
  local p owner mode me
  me=$(id -u)
  p=$(readlink -f -- "$1") || return 1
  read -r owner mode < <(stat -c '%u %a' "$p")
  [[ -d $p && $owner == "$me" && $mode == 700 ]] || { echo "$p must be a directory owned by uid $me, mode 0700" >&2; return 1; }
  while [[ $p != / ]]; do
    p=$(dirname -- "$p")
    read -r owner mode < <(stat -c '%u %a' "$p")
    if [[ $owner != 0 && $owner != "$me" ]] || (( (8#$mode & 8#022) != 0 && (8#$mode & 8#1000) == 0 )); then
      echo "$p can be changed by another user — refusing to install through it" >&2
      return 1
    fi
  done
}

sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

# ensure_cosign CACHE ARCH — print the path of the pinned cosign. The digest is
# checked on every call; EXPLORER_COSIGN_BIN supplies a local copy instead.
ensure_cosign() {
  local cache=$1 arch=$2 want path
  case $arch in amd64) want=$COSIGN_SHA256_AMD64 ;; *) want=$COSIGN_SHA256_ARM64 ;; esac
  install -d -m 0700 "$cache" && private_dir "$cache" || return 1
  path="$cache/cosign-${COSIGN_VERSION}-linux-${arch}"
  if [[ -n ${EXPLORER_COSIGN_BIN:-} || ! -f $path || $(sha256_of "$path") != "$want" ]]; then
    if [[ -n ${EXPLORER_COSIGN_BIN:-} ]]; then
      cp -f --no-preserve=all "$EXPLORER_COSIGN_BIN" "$path.new" || return 1
    else
      fetch "${EXPLORER_COSIGN_URL:-https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}}/cosign-linux-${arch}" \
        "$path.new" "$MAX_BINARY" || return 1
    fi
    if [[ $(sha256_of "$path.new") != "$want" ]]; then
      rm -f "$path.new"
      echo "cosign ${COSIGN_VERSION} for linux/${arch} is not the pinned build — refusing to run it" >&2
      return 1
    fi
    chmod 0755 "$path.new" && mv -f "$path.new" "$path" || return 1
  fi
  printf '%s' "$path"
}

# verify_blob COSIGN FILE — FILE.sigstore.json is a signature over FILE by
# Explorer's release workflow.
verify_blob() {
  local extra=()
  [[ -n ${EXPLORER_SIGSTORE_TRUSTED_ROOT:-} ]] && extra=(--trusted-root "$EXPLORER_SIGSTORE_TRUSTED_ROOT")
  "$1" verify-blob --bundle "$2.sigstore.json" --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" "${extra[@]}" "$2" >/dev/null 2>&1 \
    || { echo "signature verification FAILED for ${2##*/} (signer must be ${IDENTITY})" >&2; return 1; }
}

# verify_release COSIGN DIR TAG ARCH — every check on the files in DIR.
verify_release() {
  local cosign=$1 dir=$2 tag=$3 bin="explorer-linux-$4" name want
  verify_blob "$cosign" "$dir/SHA256SUMS" || return 1
  for name in "$bin" release.json; do
    want=$(awk -v n="$name" '$2 == n || $2 == "*" n {print $1}' "$dir/SHA256SUMS")
    [[ ${#want} -eq 64 && $want == "$(sha256_of "$dir/$name")" ]] \
      || { echo "${name} does not match the signed SHA256SUMS — refusing it" >&2; return 1; }
  done
  grep -Eq "\"tag\"[[:space:]]*:[[:space:]]*\"${tag//./\\.}\"" "$dir/release.json" \
    || { echo "release.json does not name ${tag} — refusing a release served under another tag" >&2; return 1; }
  verify_blob "$cosign" "$dir/$bin"
}

main() {
  local verb=bootstrap tag="${EXPLORER_RELEASE_TAG:-${EXPLORER_UPDATE_TAG:-}}" pass=()
  while (( $# )); do
    case $1 in
      -h|--help) usage; exit 0 ;;
      --update) verb=update; shift ;;
      --tag) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; tag=$2; pass+=(--tag "$2"); shift 2 ;;
      --tag=*) tag=${1#--tag=}; pass+=(--tag "$tag"); shift ;;
      --from-source)
        echo 'Explorer installs signed CI releases only and never builds on the box' >&2; exit 2 ;;
      *) pass+=("$1"); shift ;;
    esac
  done
  if [[ $verb == bootstrap && ${#pass[@]} -gt 0 && ${pass[0]} != --tag ]]; then
    echo "Unknown argument ${pass[0]}; try --help" >&2; exit 2
  fi
  [[ $EUID == 0 ]] || die 'run as root: sudo bash install.sh'
  [[ -z $tag || $tag =~ $TAG_RE ]] || die "not a release tag: $tag (want vYYYY.MM.DD.N)"
  if [[ $verb == bootstrap ]]; then
    command -v dnf >/dev/null || die 'Fedora/RHEL with dnf is required (see docs/DEPLOYMENT.md, "Manual install")'
  fi
  local tool
  for tool in curl awk; do
    command -v "$tool" >/dev/null || dnf install -y "$tool" ca-certificates >/dev/null || die "could not install $tool"
  done

  local arch app cache base bin name max
  case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die "no Explorer release is published for $(uname -m) (amd64 and arm64 are)" ;;
  esac
  app="${EXPLORER_APP_DIR:-${APP_DIR:-/opt/explorer}}"
  cache="${EXPLORER_COSIGN_CACHE:-${EXPLORER_BUILD_CACHE:-/var/cache/explorer-build}/cosign}"
  [[ -n $tag ]] || tag=$(latest_tag) || die 'could not resolve the latest published Explorer release'

  # Beside the app directory: same filesystem and SELinux context, root-only.
  install -d -m 0755 "$(dirname -- "$app")"
  STAGING=$(mktemp -d "$(dirname -- "$app")/.explorer-install.XXXXXX")
  trap 'rm -rf "$STAGING"' EXIT
  private_dir "$STAGING" || die 'nothing was installed'

  printf '▸ Downloading and verifying signed release %s\n' "$tag"
  local cosign
  cosign=$(ensure_cosign "$cache" "$arch") || die 'no trusted cosign — nothing was installed'
  base="${EXPLORER_RELEASE_BASE_URL:-https://github.com/${REPO}/releases/download}/${tag}"
  bin="explorer-linux-${arch}"
  for name in SHA256SUMS SHA256SUMS.sigstore.json release.json "$bin.sigstore.json" "$bin"; do
    max=$MAX_META
    [[ $name == "$bin" ]] && max=$MAX_BINARY
    fetch "$base/$name" "$STAGING/$name" "$max" || die "release ${tag} is incomplete or unavailable — nothing was installed"
  done
  verify_release "$cosign" "$STAGING" "$tag" "$arch" \
    || die "release verification failed for ${tag} — nothing was installed"
  chmod 0755 "$STAGING/$bin"
  printf '✓ Verified %s\n' "$tag"

  # Prompts come from the terminal when stdin is a pipe: always for the
  # installer, and for --update when the pipe is this script itself
  # (`echo y | bash update.sh` must still reach the question).
  if [[ ! -t 0 && -t 1 && ( $verb == bootstrap || -z $SCRIPT_FILE ) ]]; then
    exec </dev/tty
  fi
  local rc=0
  EXPLORER_COSIGN_CACHE="$cache" EXPLORER_RELEASE_STAGING="$STAGING" \
    "$STAGING/$bin" "$verb" "${pass[@]}" || rc=$?
  # exit, not return: with stdin moved to the terminal, bash must not go on
  # reading "the script" from there.
  exit "$rc"
}

main "$@"
