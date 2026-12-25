#!/usr/bin/env sh
set -eu

# Wrapped in a function so that `curl | sh` runs nothing if the script itself is cut off mid-download.
main() {
  REPO="justcompile/vartio"
  BINARY="vartio"
  INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$OS" in
    linux|darwin) ;;
    *)
      echo "Unsupported OS: $OS (supported: linux, darwin)" >&2
      exit 1
      ;;
  esac

  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *)
      echo "Unsupported architecture: $ARCH (supported: amd64, arm64)" >&2
      exit 1
      ;;
  esac

  VERSION="${VERSION:-$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name":' | sed -E 's/.*"v?([^"]+)".*/\1/')}"
  if [ -z "$VERSION" ]; then
    echo "Failed to resolve latest release version for ${REPO}" >&2
    exit 1
  fi

  VERSION="${VERSION#v}"

  ARCHIVE="${BINARY}_${VERSION}_${OS}_${ARCH}.tar.gz"
  BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"

  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  echo "Downloading ${BASE_URL}/${ARCHIVE}..."
  curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
  curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

  # Verify before unpacking. Every failure here stops the install.
  EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f { print $1; exit }' "${TMP_DIR}/checksums.txt")"
  if [ -z "$EXPECTED" ]; then
    echo "No checksum published for ${ARCHIVE}; refusing to install" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum < "${TMP_DIR}/${ARCHIVE}")"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 < "${TMP_DIR}/${ARCHIVE}")"
  else
    echo "Need sha256sum or shasum to verify the download; refusing to install" >&2
    exit 1
  fi
  ACTUAL="${ACTUAL%% *}"
  if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "Checksum mismatch for ${ARCHIVE}; refusing to install" >&2
    echo "  expected: ${EXPECTED}" >&2
    echo "  actual:   ${ACTUAL}" >&2
    exit 1
  fi
  echo "Checksum verified"

  tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"

  if [ -w "$INSTALL_DIR" ]; then
    mv "${TMP_DIR}/${BINARY}" "${INSTALL_DIR}/${BINARY}"
  else
    echo "Installing to ${INSTALL_DIR} (requires sudo)..."
    sudo mv "${TMP_DIR}/${BINARY}" "${INSTALL_DIR}/${BINARY}"
  fi

  chmod +x "${INSTALL_DIR}/${BINARY}"
  echo "Installed ${BINARY} v${VERSION} to ${INSTALL_DIR}/${BINARY}"
}

main
