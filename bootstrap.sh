#!/usr/bin/env bash
set -euo pipefail

REPO_RAW_BASE="${PACKETSAFARI_ONPREM_RAW_BASE:-https://raw.githubusercontent.com/oripka/packetsafari-onprem/main}"
ARCHIVE_URL="${PACKETSAFARI_ONPREM_ARCHIVE_URL:-https://github.com/oripka/packetsafari-onprem/archive/refs/heads/main.tar.gz}"
BOOTSTRAP_MANIFEST_URL="${PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL:-}"
SCRIPT_SOURCE="${BASH_SOURCE[0]:-$0}"
if [ "${SCRIPT_SOURCE}" = "bash" ] || [ "${SCRIPT_SOURCE}" = "-" ]; then
  SCRIPT_DIR="$(pwd)"
else
  SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_SOURCE}")" && pwd)"
fi
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# --release-url URL: one address for everything (signed bootstrap manifest, tooling archive, bundle). Without --bundle or
# --manifest, install/upgrade use the release's own bundle (URL/packetsafari-<VERSION>-offline.tar.zst).
RELEASE_URL=""
PASS_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --release-url) RELEASE_URL="${2:?--release-url needs a URL}"; shift 2 ;;
    --release-url=*) RELEASE_URL="${1#*=}"; shift ;;
    *) PASS_ARGS+=("$1"); shift ;;
  esac
done
set -- ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
if [ -n "${RELEASE_URL}" ]; then
  RELEASE_URL="${RELEASE_URL%/}"
  REPO_RAW_BASE="${RELEASE_URL}"
  ARCHIVE_URL="${RELEASE_URL}/packetsafari-onprem.tar.gz"
fi

CURL_ARGS=(-fsSL)
if [ -n "${PACKETSAFARI_ONPREM_BEARER_TOKEN:-}" ]; then
  CURL_ARGS+=(-H "Authorization: Bearer ${PACKETSAFARI_ONPREM_BEARER_TOKEN}")
fi
if [ -n "${PACKETSAFARI_ONPREM_BASIC_AUTH:-}" ]; then
  CURL_ARGS+=(-u "${PACKETSAFARI_ONPREM_BASIC_AUTH}")
fi
if [ -n "${PACKETSAFARI_ONPREM_DOWNLOAD_HEADER:-}" ]; then
  while IFS= read -r header; do
    if [ -n "${header}" ]; then
      CURL_ARGS+=(-H "${header}")
    fi
  done <<< "${PACKETSAFARI_ONPREM_DOWNLOAD_HEADER//;;/$'\n'}"
fi
if [ "${PACKETSAFARI_ONPREM_INSECURE_TLS:-}" = "true" ]; then
  CURL_ARGS+=(-k)
fi

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Required command not found: $1" >&2
    exit 1
  }
}

# Release public key of this release, pinned at build time (scripts/build_local_release.py replaces the placeholder).
RELEASE_PUBLIC_KEY_PEM='@@PACKETSAFARI_RELEASE_PUBLIC_KEY@@'
RELEASE_SLHDSA_PUBLIC_KEY_PEM='@@PACKETSAFARI_RELEASE_SLHDSA_PUBLIC_KEY@@'
PQVERIFY_BIN=""

verify_classical_manifest() {
  local key="$1" signature="$2" manifest="$3"
  if openssl dgst -sha256 -verify "$key" -signature "$signature" "$manifest" >/dev/null 2>&1; then
    return 0
  fi
  if openssl pkeyutl -verify -rawin -pubin -inkey "$key" -sigfile "$signature" -in "$manifest" >/dev/null 2>&1; then
    return 0
  fi
  local hdr="${TMP_DIR}/bootstrap-manifest.hdr"
  python3 - "$manifest" "$hdr" <<'PY' >/dev/null 2>&1 || return 1
import hashlib, struct, sys
data = open(sys.argv[1], "rb").read()
header = b"packetsafari-sig\x01\x01" + struct.pack(">Q", len(data)) + hashlib.sha512(data).digest()
open(sys.argv[2], "wb").write(header)
PY
  openssl pkeyutl -verify -rawin -pubin -inkey "$key" -sigfile "$signature" -in "$hdr" >/dev/null 2>&1
}

resolve_pqverify() {
  local manifest="$1"
  local candidate=""
  if [ -n "${PACKETSAFARI_PQVERIFY_BIN:-}" ] && [ -x "${PACKETSAFARI_PQVERIFY_BIN}" ]; then
    candidate="${PACKETSAFARI_PQVERIFY_BIN}"
  elif [ -x "${SCRIPT_DIR}/packetsafari-pqverify" ]; then
    candidate="${SCRIPT_DIR}/packetsafari-pqverify"
  elif [ -x "${SCRIPT_DIR}/bin/packetsafari-pqverify" ]; then
    candidate="${SCRIPT_DIR}/bin/packetsafari-pqverify"
  elif [ -x "/opt/packetsafari/bin/packetsafari-pqverify" ]; then
    candidate="/opt/packetsafari/bin/packetsafari-pqverify"
  elif command -v packetsafari-pqverify >/dev/null 2>&1; then
    candidate="$(command -v packetsafari-pqverify)"
  elif fetch "packetsafari-pqverify" "${TMP_DIR}/packetsafari-pqverify" 2>/dev/null; then
    chmod 0755 "${TMP_DIR}/packetsafari-pqverify"
    candidate="${TMP_DIR}/packetsafari-pqverify"
  fi
  if [ -z "$candidate" ] || [ ! -x "$candidate" ]; then
    return 1
  fi
  local expected_pq_sha
  expected_pq_sha="$(python3 - <<'PY' "$manifest"
import json, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
print(((data.get("files") or {}).get("packetsafari-pqverify") or {}).get("sha256", ""))
PY
)"
  if [ -n "$expected_pq_sha" ]; then
    local actual_pq_sha
    actual_pq_sha="$(sha256_file "$candidate")"
    if [ "$expected_pq_sha" != "$actual_pq_sha" ]; then
      echo "packetsafari-pqverify checksum verification failed." >&2
      return 1
    fi
  fi
  PQVERIFY_BIN="$candidate"
  return 0
}

verify_bootstrap_manifest() {
  local manifest="$1" signature="$2" slhdsa_signature="$3"
  local key="${TMP_DIR}/release-public.pem"
  local slhdsa_key="${TMP_DIR}/release-slhdsa-public.pem"
  local slhdsa_required=0
  BOOTSTRAP_UNSIGNED=0
  # Test the content, never the placeholder text: the release build substitutes every occurrence of the placeholder,
  # so comparing against it would always match on a built release and drop the pinned key.
  case "${RELEASE_PUBLIC_KEY_PEM}" in
    *"BEGIN PUBLIC KEY"*) printf '%s\n' "${RELEASE_PUBLIC_KEY_PEM}" > "$key" ;;
    *) if [ -f "${SCRIPT_DIR}/keys/release-public.pem" ]; then cp "${SCRIPT_DIR}/keys/release-public.pem" "$key"; else key=""; fi ;;
  esac
  case "${RELEASE_SLHDSA_PUBLIC_KEY_PEM}" in
    *"BEGIN PUBLIC KEY"*)
      printf '%s\n' "${RELEASE_SLHDSA_PUBLIC_KEY_PEM}" > "$slhdsa_key"
      slhdsa_required=1
      ;;
    *)
      if [ -f "${SCRIPT_DIR}/keys/release-slhdsa-public.pem" ]; then
        cp "${SCRIPT_DIR}/keys/release-slhdsa-public.pem" "$slhdsa_key"
        slhdsa_required=1
      elif [ -s "$slhdsa_signature" ] && [ -f "${SCRIPT_DIR}/keys/ng-release-slhdsa-public.pem" ]; then
        cp "${SCRIPT_DIR}/keys/ng-release-slhdsa-public.pem" "$slhdsa_key"
        slhdsa_required=1
      else
        slhdsa_key=""
      fi
      ;;
  esac
  if [ -s "$slhdsa_signature" ]; then
    slhdsa_required=1
  fi
  if [ -n "$key" ] && [ -s "$signature" ] && verify_classical_manifest "$key" "$signature" "$manifest"; then
    if [ "$slhdsa_required" = "0" ]; then
      return 0
    fi
    if [ -n "$slhdsa_key" ] && [ -s "$slhdsa_signature" ] && resolve_pqverify "$manifest" \
        && "${PQVERIFY_BIN}" -pub "$slhdsa_key" -context packetsafari-release-v1 -sig "$slhdsa_signature" -in "$manifest" >/dev/null 2>&1; then
      return 0
    fi
  fi
  if [ "${PACKETSAFARI_BOOTSTRAP_ALLOW_UNSIGNED:-}" = "1" ]; then
    echo "WARNING: bootstrap manifest signature missing or invalid; continuing because PACKETSAFARI_BOOTSTRAP_ALLOW_UNSIGNED=1." >&2
    BOOTSTRAP_UNSIGNED=1
    return 0
  fi
  echo "Bootstrap manifest signature missing or invalid; refusing to run downloaded code." >&2
  echo "Use the bootstrap.sh shipped with the release (it pins the release key)." >&2
  exit 1
}

fetch() {
  local rel="$1"
  local out="$2"
  curl "${CURL_ARGS[@]}" "${REPO_RAW_BASE}/${rel}" -o "$out"
}

fetch_url() {
  local url="$1"
  local out="$2"
  curl "${CURL_ARGS[@]}" "$url" -o "$out"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

install_ubuntu_host_deps() {
  if [ "${PACKETSAFARI_ONPREM_INSTALL_HOST_DEPS:-auto}" = "false" ]; then
    return
  fi
  if [ "$(id -u)" -ne 0 ]; then
    return
  fi
  if ! command -v apt-get >/dev/null 2>&1; then
    return
  fi

  local missing=()
  for cmd in curl python3 tar openssl zstd docker; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  if ! docker compose version >/dev/null 2>&1; then
    missing+=("docker-compose-v2")
  fi
  if [ "${#missing[@]}" -eq 0 ]; then
    return
  fi

  echo "Installing PacketSafari host prerequisites with apt-get: ${missing[*]}" >&2
  export DEBIAN_FRONTEND=noninteractive
  local host_deps_dir="${PACKETSAFARI_ONPREM_HOST_DEPS_DIR:-${SCRIPT_DIR}/host-deps}"
  if apt-get update >/dev/null 2>&1 && apt-get install -y --no-install-recommends \
      ca-certificates curl python3 tar openssl zstd docker.io docker-compose-v2; then
    :
  elif ls "${host_deps_dir}"/*.deb >/dev/null 2>&1; then
    # Offline host: install the package set shipped next to this script.
    echo "No package mirror reachable; installing host packages from ${host_deps_dir}" >&2
    apt-get install -y --no-install-recommends "${host_deps_dir}"/*.deb \
      || dpkg -i "${host_deps_dir}"/*.deb
  else
    echo "Cannot install host packages: no package mirror is reachable and ${host_deps_dir} has no .deb files." >&2
    echo "Either install Docker, docker-compose-v2, zstd, curl, openssl and python3 yourself, or copy the host-deps directory from the release into ${host_deps_dir}." >&2
    exit 1
  fi
  systemctl enable --now docker >/dev/null 2>&1 || service docker start >/dev/null 2>&1 || true
}

install_ubuntu_host_deps

require_cmd curl
require_cmd python3
require_cmd tar
require_cmd openssl
require_cmd docker
if ! docker compose version >/dev/null 2>&1; then
  echo "Required command not found: docker compose" >&2
  exit 1
fi

if [ -f "${SCRIPT_DIR}/packetsafari_onprem/cli.py" ] && [ -f "${SCRIPT_DIR}/pyproject.toml" ]; then
  BUNDLE_DIR="${SCRIPT_DIR}"
  cp "${SCRIPT_DIR}/bootstrap-manifest.json" "${TMP_DIR}/bootstrap-manifest.json"
else
  if [ -f "${SCRIPT_DIR}/bootstrap-manifest.json" ]; then
    cp "${SCRIPT_DIR}/bootstrap-manifest.json" "${TMP_DIR}/bootstrap-manifest.json"
  elif [ -n "${BOOTSTRAP_MANIFEST_URL}" ]; then
    fetch_url "${BOOTSTRAP_MANIFEST_URL}" "${TMP_DIR}/bootstrap-manifest.json"
  else
    fetch "bootstrap-manifest.json" "${TMP_DIR}/bootstrap-manifest.json"
  fi

  ARCHIVE_PATH="${TMP_DIR}/packetsafari-onprem.tar.gz"
  if [ -f "${SCRIPT_DIR}/packetsafari-onprem.tar.gz" ]; then
    cp "${SCRIPT_DIR}/packetsafari-onprem.tar.gz" "${ARCHIVE_PATH}"
  else
    fetch_url "${ARCHIVE_URL}" "${ARCHIVE_PATH}"
  fi

  # Release round 1: the manifest that carries the checksums must be signed by the release key pinned below.
  if [ -f "${SCRIPT_DIR}/bootstrap-manifest.json.sig" ]; then
    cp "${SCRIPT_DIR}/bootstrap-manifest.json.sig" "${TMP_DIR}/bootstrap-manifest.json.sig"
  elif [ -n "${BOOTSTRAP_MANIFEST_URL}" ]; then
    fetch_url "${BOOTSTRAP_MANIFEST_URL}.sig" "${TMP_DIR}/bootstrap-manifest.json.sig" 2>/dev/null || true
  else
    fetch "bootstrap-manifest.json.sig" "${TMP_DIR}/bootstrap-manifest.json.sig" 2>/dev/null || true
  fi
  if [ -f "${SCRIPT_DIR}/bootstrap-manifest.json.slhdsa.sig" ]; then
    cp "${SCRIPT_DIR}/bootstrap-manifest.json.slhdsa.sig" "${TMP_DIR}/bootstrap-manifest.json.slhdsa.sig"
  elif [ -n "${BOOTSTRAP_MANIFEST_URL}" ]; then
    fetch_url "${BOOTSTRAP_MANIFEST_URL}.slhdsa.sig" "${TMP_DIR}/bootstrap-manifest.json.slhdsa.sig" 2>/dev/null || true
  else
    fetch "bootstrap-manifest.json.slhdsa.sig" "${TMP_DIR}/bootstrap-manifest.json.slhdsa.sig" 2>/dev/null || true
  fi
  verify_bootstrap_manifest "${TMP_DIR}/bootstrap-manifest.json" "${TMP_DIR}/bootstrap-manifest.json.sig" "${TMP_DIR}/bootstrap-manifest.json.slhdsa.sig"

  EXPECTED_ARCHIVE_SHA="$(python3 - <<'PY' "${TMP_DIR}/bootstrap-manifest.json"
import json, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
print(((data.get("files") or {}).get("packetsafari-onprem.tar.gz") or {}).get("sha256", ""))
PY
)"
  ACTUAL_ARCHIVE_SHA="$(sha256_file "$ARCHIVE_PATH")"
  if [ "${BOOTSTRAP_UNSIGNED:-0}" != "1" ] && { [ -z "$EXPECTED_ARCHIVE_SHA" ] || [ "$EXPECTED_ARCHIVE_SHA" = "REPLACE_ARCHIVE_SHA256" ]; }; then
    echo "The signed bootstrap manifest has no checksum for packetsafari-onprem.tar.gz; refusing to run it." >&2
    exit 1
  fi
  if [ -n "$EXPECTED_ARCHIVE_SHA" ] && [ "$EXPECTED_ARCHIVE_SHA" != "REPLACE_ARCHIVE_SHA256" ] && [ "$EXPECTED_ARCHIVE_SHA" != "$ACTUAL_ARCHIVE_SHA" ]; then
    echo "PacketSafari on-prem archive checksum verification failed." >&2
    exit 1
  fi

  tar -xzf "${ARCHIVE_PATH}" -C "${TMP_DIR}"

  BUNDLE_DIR="$(find "${TMP_DIR}" -maxdepth 1 -type d -name 'packetsafari-onprem-*' | head -n1)"
  if [ -z "${BUNDLE_DIR}" ] || [ ! -d "${BUNDLE_DIR}" ]; then
    echo "Unable to unpack PacketSafari on-prem bundle." >&2
    exit 1
  fi
fi

ENTRYPOINT="${BUNDLE_DIR}/packetsafari_onprem/cli.py"
if [ ! -f "${ENTRYPOINT}" ]; then
  echo "Python CLI entrypoint not found inside the downloaded bundle." >&2
  exit 1
fi

EXPECTED_SHA="$(python3 - <<'PY' "${TMP_DIR}/bootstrap-manifest.json"
import json, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
print(((data.get("files") or {}).get("packetsafari_onprem/cli.py") or {}).get("sha256", ""))
PY
)"
ACTUAL_SHA="$(sha256_file "$ENTRYPOINT")"

if [ -n "$EXPECTED_SHA" ] && [ "$EXPECTED_SHA" != "REPLACE_INSTALL_SHA256" ] && [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "Python CLI checksum verification failed." >&2
  exit 1
fi

# The key that verified the signed manifest is the release key of this install: put it where the tooling looks
# (bundle_root()/keys), so `install` needs no --bundle-public-key and seeds the host's trust set from it.
if [ "${BOOTSTRAP_UNSIGNED:-0}" != "1" ] && [ -s "${TMP_DIR}/release-public.pem" ]; then
  mkdir -p "${BUNDLE_DIR}/keys"
  cp "${TMP_DIR}/release-public.pem" "${BUNDLE_DIR}/keys/release-public.pem"
fi
if [ "${BOOTSTRAP_UNSIGNED:-0}" != "1" ] && [ -s "${TMP_DIR}/release-slhdsa-public.pem" ]; then
  mkdir -p "${BUNDLE_DIR}/keys"
  cp "${TMP_DIR}/release-slhdsa-public.pem" "${BUNDLE_DIR}/keys/release-slhdsa-public.pem"
fi
if [ "${BOOTSTRAP_UNSIGNED:-0}" != "1" ] && [ -n "${PQVERIFY_BIN:-}" ] && [ -x "${PQVERIFY_BIN}" ]; then
  mkdir -p "${BUNDLE_DIR}/bin"
  cp "${PQVERIFY_BIN}" "${BUNDLE_DIR}/bin/packetsafari-pqverify"
  chmod 0755 "${BUNDLE_DIR}/bin/packetsafari-pqverify"
fi

ACTION="${1:-install}"
export PYTHONPATH="${BUNDLE_DIR}${PYTHONPATH:+:${PYTHONPATH}}"

if [ -n "${RELEASE_URL}" ] && { [ "${ACTION}" = "install" ] || [ "${ACTION}" = "upgrade" ]; }; then
  case " $* " in
    *" --bundle "*|*" --bundle="*|*" --manifest "*|*" --manifest="*) ;;
    *)
      RELEASE_VERSION="$(curl "${CURL_ARGS[@]}" "${RELEASE_URL}/RELEASE" | tr -d '[:space:]')"
      [ -n "${RELEASE_VERSION}" ] || { echo "No RELEASE file at ${RELEASE_URL}." >&2; exit 1; }
      set -- "$@" --bundle "${RELEASE_URL}/packetsafari-${RELEASE_VERSION}-offline.tar.zst"
      ;;
  esac
fi

case "${ACTION}" in
  install|setup|storage|backup|status|doctor|update|upgrade|rollback|tui|tune|onboard|config|iam|diagnostics)
    exec python3 "${ENTRYPOINT}" "$@"
    ;;
  *)
    echo "Unknown action: ${ACTION}" >&2
    echo "Supported actions: install, setup, storage, backup, status, doctor, update, upgrade, rollback, tui, tune, onboard, config, iam, diagnostics" >&2
    exit 1
    ;;
esac
