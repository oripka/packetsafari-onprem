#!/usr/bin/env bash
# Build the offline host package set (host-deps/) for a release directory.
#
# Downloads docker.io, docker-compose-v2, zstd, curl, openssl, python3 and their
# dependency closure for Ubuntu 24.04 of the given architecture, using a clean
# Ubuntu container so the result does not depend on this machine's packages.
#
#   scripts/build_host_deps.sh --arch amd64 --output ./release/host-deps
#   scripts/build_host_deps.sh --arch arm64 --output ./release/host-deps
#
# Copy the resulting directory next to bootstrap.sh in the release directory.
# bootstrap.sh uses it only when no package mirror is reachable.
set -euo pipefail

ARCH="amd64"
OUTPUT=""
UBUNTU="24.04"
PACKAGES="ca-certificates curl python3 tar openssl zstd docker.io docker-compose-v2 restic openssh-client"

while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --ubuntu) UBUNTU="$2"; shift 2 ;;
    --packages) PACKAGES="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done
[ -n "$OUTPUT" ] || { echo "--output is required" >&2; exit 1; }
case "$ARCH" in amd64|arm64) ;; *) echo "--arch must be amd64 or arm64" >&2; exit 1 ;; esac

mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"

docker run --rm --platform "linux/${ARCH}" -v "${OUTPUT}:/out" "ubuntu:${UBUNTU}" bash -euo pipefail -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update >/dev/null
  apt-get install -y --no-install-recommends apt-rdepends >/dev/null
  # Resolve the closure against a minimal image so every runtime dependency is included.
  pkgs=$(apt-rdepends '"$PACKAGES"' 2>/dev/null | grep -v "^ " | sort -u)
  cd /out
  rm -f ./*.deb
  for p in $pkgs; do
    apt-get download "$p" >/dev/null 2>&1 || echo "skip (virtual or already essential): $p" >&2
  done
  ls -1 ./*.deb | wc -l
'
cat > "${OUTPUT}/README.txt" <<EOF
PacketSafari host packages for Ubuntu ${UBUNTU} ${ARCH}.
Used by bootstrap.sh when the host cannot reach a package mirror.
Manual install:  sudo apt-get install -y ./*.deb
Packages:        ${PACKAGES} and their dependencies.
EOF
echo "host-deps written to ${OUTPUT}"
