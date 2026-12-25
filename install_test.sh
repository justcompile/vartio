#!/usr/bin/env sh
# Tests install.sh against a simulated release by putting a fake curl on PATH. Needs no network.
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export RELEASE="$WORK/release"
mkdir -p "$WORK/bin" "$RELEASE" "$WORK/src"

cat > "$WORK/bin/curl" <<'CURL'
#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
case "$url" in
  */releases/latest) echo '  "tag_name": "v1.2.3",'; exit 0 ;;
  */releases/download/v1.2.3/*) cp "$RELEASE/${url##*/}" "$out" 2>/dev/null || exit 22 ;;
  *) echo "unexpected URL: $url" >&2; exit 22 ;;
esac
CURL
chmod +x "$WORK/bin/curl"
export PATH="$WORK/bin:$PATH"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in x86_64|amd64) ARCH=amd64 ;; *) ARCH=arm64 ;; esac
ARCHIVE="vartio_1.2.3_${OS}_${ARCH}.tar.gz"

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }

make_release() {
  printf '#!/bin/sh\necho installed\n' > "$WORK/src/vartio"
  tar -czf "$RELEASE/$ARCHIVE" -C "$WORK/src" vartio
  (cd "$RELEASE" && sha "$ARCHIVE" > checksums.txt)
}

# check NAME ok|EXPECTED_ERROR [VERSION]
check() {
  dest="$WORK/dest"
  rm -rf "$dest" && mkdir "$dest"
  code=0
  output="$(INSTALL_DIR="$dest" VERSION="${3:-}" sh < "$ROOT/install.sh" 2>&1)" || code=$?
  if [ "$2" = ok ]; then
    [ "$code" -eq 0 ] && [ "$("$dest/vartio")" = installed ] && echo "ok: $1" && return
  else
    case "$output" in
      *"$2"*) [ "$code" -ne 0 ] && [ ! -e "$dest/vartio" ] && echo "ok: $1" && return ;;
    esac
  fi
  echo "FAIL: $1 (exit $code)" >&2
  echo "$output" >&2
  exit 1
}

make_release
check "installs the latest release" ok
check "accepts a version" ok 1.2.3
check "accepts a version with a leading v" ok v1.2.3

echo tampered >> "$RELEASE/$ARCHIVE"
check "refuses a modified archive" "Checksum mismatch"

make_release
sed 's/vartio_/other_/' "$RELEASE/checksums.txt" > "$RELEASE/tmp" && mv "$RELEASE/tmp" "$RELEASE/checksums.txt"
check "refuses an archive with no checksum" "No checksum published"

rm "$RELEASE/checksums.txt"
check "refuses a release without checksums" "Downloading"
