#!/bin/sh
# Checksum-verifying POSIX installer for nightlatch.
set -eu

REPO="david-engelmann/nightlatch"
BIN_NAME="nightlatch"
VERSION="v0.3.0"
BASE_URL=""
BIN_DIR=""
TARGET_OVERRIDE=""

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --version TAG     Release tag to install (default: v0.3.0)
  --bin-dir DIR     Destination directory for binary (default: ~/.cargo/bin)
  --base-url URL    Override release download base URL (for offline or mirror testing)
  --target TRIPLE   Override target triple detection
  -h, --help        Show this help text and exit
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "error: --version requires a value" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --bin-dir)
      [ "$#" -ge 2 ] || { echo "error: --bin-dir requires a value" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --base-url)
      [ "$#" -ge 2 ] || { echo "error: --base-url requires a value" >&2; exit 2; }
      BASE_URL="$2"
      shift 2
      ;;
    --target)
      [ "$#" -ge 2 ] || { echo "error: --target requires a value" >&2; exit 2; }
      TARGET_OVERRIDE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$BIN_DIR" ]; then
  if [ -n "${CARGO_HOME:-}" ]; then
    BIN_DIR="$CARGO_HOME/bin"
  elif [ -n "${HOME:-}" ]; then
    BIN_DIR="$HOME/.cargo/bin"
  else
    echo "error: pass --bin-dir DIR or set HOME or CARGO_HOME" >&2
    exit 2
  fi
fi

case "$VERSION" in
  v*) ;;
  *) VERSION="v$VERSION" ;;
esac

if [ -n "$TARGET_OVERRIDE" ]; then
  TARGET="$TARGET_OVERRIDE"
else
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"
  case "$os_raw" in
  Linux) target_os="unknown-linux-gnu" ;;
  Darwin) target_os="apple-darwin" ;;
  *)
    echo "error: unsupported operating system $os_raw" >&2
    exit 1
    ;;
esac
  case "$arch_raw" in
    x86_64|amd64) target_arch="x86_64" ;;
    aarch64|arm64) target_arch="aarch64" ;;
    *)
      echo "error: unsupported architecture $arch_raw" >&2
      exit 1
      ;;
  esac
  if [ "$target_os" = "apple-darwin" ] && [ "$target_arch" = "x86_64" ]; then
  echo "error: prebuilt macOS archives target aarch64-apple-darwin; build from source with cargo install nightlatch" >&2
  exit 1
fi
TARGET="${target_arch}-${target_os}"
fi

if [ -z "$BASE_URL" ]; then
  BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
fi

ARCHIVE="${BIN_NAME}-${VERSION}-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nightlatch-install.XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

fetch_to() {
  url="$1"
  dest="$2"
  case "$url" in
    file://*)
      src_path="${url#file://}"
      [ -f "$src_path" ] || return 1
      cp "$src_path" "$dest"
      ;;
    *)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$dest" "$url"
      elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$dest" "$url"
      else
        echo "error: curl or wget is required to download release assets" >&2
        exit 1
      fi
      ;;
  esac
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print $NF}'
  else
    echo "error: sha256sum, shasum, or openssl is required to verify archives" >&2
    exit 1
  fi
}

fetch_to "$BASE_URL/$ARCHIVE" "$TMP_DIR/$ARCHIVE" || {
  echo "error: failed to download $BASE_URL/$ARCHIVE" >&2
  exit 1
}

EXPECTED_SHA=""
if fetch_to "$BASE_URL/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED_SHA="$(awk -v name="$ARCHIVE" '{ sub(/\r$/, ""); if ($2 == name || $2 == ("*" name)) { print $1; exit } }' "$TMP_DIR/SHA256SUMS.txt")"
fi
if [ -z "$EXPECTED_SHA" ]; then
  fetch_to "$BASE_URL/${ARCHIVE}.sha256" "$TMP_DIR/${ARCHIVE}.sha256" || {
    echo "error: failed to download SHA256SUMS.txt or ${ARCHIVE}.sha256" >&2
    exit 1
  }
  EXPECTED_SHA="$(awk '{ sub(/\r$/, ""); print $1; exit }' "$TMP_DIR/${ARCHIVE}.sha256")"
fi

if [ "${#EXPECTED_SHA}" -ne 64 ]; then
  echo "error: invalid expected SHA-256 digest for $ARCHIVE" >&2
  exit 1
fi

ACTUAL_SHA="$(compute_sha256 "$TMP_DIR/$ARCHIVE")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "error: SHA-256 mismatch for $ARCHIVE (expected $EXPECTED_SHA, got $ACTUAL_SHA)" >&2
  exit 1
fi

mkdir -p "$TMP_DIR/extract"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR/extract"
[ -f "$TMP_DIR/extract/$BIN_NAME" ] && [ ! -L "$TMP_DIR/extract/$BIN_NAME" ] || {
  echo "error: archive $ARCHIVE did not contain regular file $BIN_NAME" >&2
  exit 1
}

mkdir -p "$BIN_DIR"
cp "$TMP_DIR/extract/$BIN_NAME" "$BIN_DIR/$BIN_NAME"
chmod 0755 "$BIN_DIR/$BIN_NAME"
echo "installed $BIN_NAME ($VERSION) to $BIN_DIR/$BIN_NAME"
