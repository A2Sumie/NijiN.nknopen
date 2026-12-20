#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_android.sh — Cross-compile static nknopen binary for Android ARM64 (Termux).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_PATH="${ROOT_DIR}/dist/nknopen-android-arm64"
BUILD_TAGS=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      OUT_PATH="${2:?--output requires a path}"
      shift 2
      ;;
    --full)
      BUILD_TAGS="full"
      OUT_PATH="${ROOT_DIR}/dist/nknopen-android-arm64-full"
      shift
      ;;
    *)
      echo "Usage: $0 [--full] [--output PATH]" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$(dirname "${OUT_PATH}")"

STAGE_SAPP_DIR="${ROOT_DIR}/internal/sappbundle/payloads"
trap 'rm -rf "${STAGE_SAPP_DIR}"' EXIT
rm -rf "${STAGE_SAPP_DIR}"
ALL_TAGS="${BUILD_TAGS}"
for f in "${ROOT_DIR}"/dist/nknboot-*-SAPPLED.BIN; do
  if [[ -f "${f}" ]]; then
    mkdir -p "${STAGE_SAPP_DIR}"
    cp "${f}" "${STAGE_SAPP_DIR}/$(basename "${f}")"
    if [[ -z "${ALL_TAGS}" ]]; then
      ALL_TAGS="embed_sapp"
    elif [[ "${ALL_TAGS}" != *"embed_sapp"* ]]; then
      ALL_TAGS="embed_sapp ${ALL_TAGS}"
    fi
  fi
done

echo "==> Cross-compiling nknopen for Android ARM64 (linux/arm64, CGO_ENABLED=0, tags=${ALL_TAGS:-public})"
(
  cd "${ROOT_DIR}"
  if [[ -n "${ALL_TAGS}" ]]; then
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build \
      -trimpath \
      -tags "${ALL_TAGS}" \
      -ldflags "-s -w" \
      -o "${OUT_PATH}" \
      ./cmd/nknopen
  else
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build \
      -trimpath \
      -ldflags "-s -w" \
      -o "${OUT_PATH}" \
      ./cmd/nknopen
  fi
)
rm -rf "${STAGE_SAPP_DIR}"

SIZE_BYTES="$(wc -c < "${OUT_PATH}" | tr -d ' ')"
echo "==> Built: ${OUT_PATH} (${SIZE_BYTES} bytes)"

cat <<'EOF'

Termux + termux-usb quick-start (Android ARM64, no root required):

  1. Install Termux and Termux:API from F-Droid, then inside Termux:
       pkg update && pkg install termux-api libusb
       mkdir -p "$HOME/bin"
       cp /sdcard/Download/nknopen-android-arm64 "$HOME/bin/nknopen"
       chmod +x "$HOME/bin/nknopen"

  2. Verify binary locally (offline self-test):
       "$HOME/bin/nknopen" selftest
       "$HOME/bin/nknopen" info

  3. Connect camera in SAPP mode via USB-C OTG cable and inspect USB device path:
       termux-usb -l
       # Example output: ["/dev/bus/usb/001/002"]

  4. Request Android USB permission and pass the opened file descriptor to a command:
       DEV="$(termux-usb -l | tr -d '[]" ')"
       termux-usb -r "$DEV"
       termux-usb -e "$HOME/bin/nknopen" "$DEV"

  Notes:
  - For zero-install WebUSB backup/recovery directly in Android Chrome, serve
    mobile/webusb/ over http://localhost (or HTTPS) — see mobile/README.md.
  - Physical silicon bring-up (qual_level=2) is required before live camera writes.
EOF
