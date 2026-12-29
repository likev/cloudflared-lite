#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS_DIR="${DEPS_DIR:-$ROOT_DIR/deps}"
FORCE=0

for arg in "$@"; do
  case "$arg" in
    --force)
      FORCE=1
      ;;
    -h|--help)
      echo "Usage: $0 [--force]"
      echo "Downloads and extracts pinned C dependencies into \$DEPS_DIR (default: $ROOT_DIR/deps)."
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

WOLFSSL_VERSION="v5.9.6-stable"
WOLFSSL_URL="https://github.com/wolfSSL/wolfssl/archive/refs/tags/${WOLFSSL_VERSION}.tar.gz"
WOLFSSL_DIR="wolfssl-5.9.6-stable"

NGTCP2_VERSION="1.27.1"
NGTCP2_URL="https://github.com/ngtcp2/ngtcp2/releases/download/v${NGTCP2_VERSION}/ngtcp2-${NGTCP2_VERSION}.tar.gz"
NGTCP2_DIR="ngtcp2-${NGTCP2_VERSION}"

NGHTTP2_VERSION="1.72.0"
NGHTTP2_URL="https://github.com/nghttp2/nghttp2/releases/download/v${NGHTTP2_VERSION}/nghttp2-${NGHTTP2_VERSION}.tar.gz"
NGHTTP2_DIR="nghttp2-${NGHTTP2_VERSION}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$DEPS_DIR"

fetch_dep() {
  local name="$1"
  local url="$2"
  local extracted_dir="$3"
  local dest="$DEPS_DIR/$name"

  if [[ -d "$dest" && "$FORCE" -eq 0 ]]; then
    echo "Skipping $name (already present at $dest; use --force to re-download)"
    return 0
  fi

  echo "Downloading $name from $url..."
  local archive="$TMP_DIR/${name}.tar.gz"
  curl -fsSL "$url" -o "$archive"

  local unpack="$TMP_DIR/${name}_unpack"
  mkdir -p "$unpack"
  tar -xzf "$archive" -C "$unpack"

  if [[ ! -d "$unpack/$extracted_dir" ]]; then
    echo "Expected directory '$extracted_dir' not found inside $name archive" >&2
    exit 1
  fi

  rm -rf "$dest"
  mv "$unpack/$extracted_dir" "$dest"
  echo "Installed $name -> $dest"
}

fetch_dep "wolfssl" "$WOLFSSL_URL" "$WOLFSSL_DIR"
fetch_dep "ngtcp2"  "$NGTCP2_URL"  "$NGTCP2_DIR"
fetch_dep "nghttp2" "$NGHTTP2_URL" "$NGHTTP2_DIR"
