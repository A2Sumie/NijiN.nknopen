#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_macos.sh — Build native macOS Apple Silicon (arm64) nknopen binaries
# with zero-scan IOKit direct USB-PTP + EXPEED 7 SAPP rescue/backup, plus the
# AArch64 EL3 SAPPLED.BIN rescue payload.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

BUILD_FULL=1
BUILD_NKNBOOT=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-only)
      BUILD_FULL=0
      shift
      ;;
    --no-nknboot)
      BUILD_NKNBOOT=0
      shift
      ;;
    *)
      echo "Usage: $0 [--public-only] [--no-nknboot]" >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build_macos.sh must run on macOS (needs Apple IOKit/CoreFoundation SDK)" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
STAGE_SAPP_DIR="${ROOT_DIR}/internal/sappbundle/payloads"
STAGE_ZFK_DIR="${ROOT_DIR}/internal/sappbundle/zfk_payloads"
cleanup() {
  rm -rf "${TMP_DIR}" "${STAGE_SAPP_DIR}" "${STAGE_ZFK_DIR}"
}
trap cleanup EXIT
mkdir -p dist

EMBED_SAPP_TAG=""
EMBED_ZFK_TAG=""
stage_embedded_sapp() {
  rm -rf "${STAGE_SAPP_DIR}"
  local count=0
  for f in dist/nknboot-*-SAPPLED.BIN; do
    if [[ -f "${f}" ]]; then
      mkdir -p "${STAGE_SAPP_DIR}"
      cp "${f}" "${STAGE_SAPP_DIR}/$(basename "${f}")"
      count=$((count + 1))
    fi
  done
  if [[ "${count}" -gt 0 ]]; then
    EMBED_SAPP_TAG="embed_sapp"
    echo "==> Embedding ${count} built-in clean-room SAPP payloads into Go binaries (-tags embed_sapp)"
  fi
}

stage_embedded_zfk_full() {
  rm -rf "${STAGE_ZFK_DIR}"
  EMBED_ZFK_TAG=""
  local count=0
  for f in dist/internal-zfk/zfk-dev-*-SAPPLED.BIN; do
    if [[ -f "${f}" ]]; then
      mkdir -p "${STAGE_ZFK_DIR}"
      cp "${f}" "${STAGE_ZFK_DIR}/$(basename "${f}")"
      count=$((count + 1))
    fi
  done
  if [[ "${count}" -gt 0 ]]; then
    EMBED_ZFK_TAG="embed_zfk"
    echo "==> Embedding ${count} internal-only ZFK dev-extract SAPP payloads into FULL binary ONLY (-tags \"full embed_zfk\")"
  fi
}

build_arm64() {
  local out_path="$1"
  local extra_tags="${2:-}"
  local all_tags=""
  if [[ -n "${EMBED_SAPP_TAG}" && -n "${extra_tags}" ]]; then
    all_tags="${EMBED_SAPP_TAG} ${extra_tags}"
  elif [[ -n "${EMBED_SAPP_TAG}" ]]; then
    all_tags="${EMBED_SAPP_TAG}"
  else
    all_tags="${extra_tags}"
  fi

  echo "==> Building ${out_path} (darwin/arm64, CGO_ENABLED=1 IOKit USB-PTP, tags=${all_tags:-default})"
  rm -f "${out_path}"
  if [[ -n "${all_tags}" ]]; then
    CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CC="clang -arch arm64" \
      go build -trimpath -ldflags "-s -w" -tags "${all_tags}" -o "${out_path}" ./cmd/nknopen
  else
    CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CC="clang -arch arm64" \
      go build -trimpath -ldflags "-s -w" -o "${out_path}" ./cmd/nknopen
  fi

  chmod +x "${out_path}"
  codesign --force --sign - "${out_path}" >/dev/null 2>&1 || true
}

if [[ "${BUILD_NKNBOOT}" -eq 1 ]]; then
  if [[ -x /opt/homebrew/bin/aarch64-linux-gnu-gcc ]] || command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
    echo "==> Building all 10 AArch64 EL3 nknboot SAPP payloads (7 models + 3 generic read-only) -> dist/nknboot-*-SAPPLED.BIN"
    python3 firmware/nknboot/build.py --all-models --out-dir dist
  else
    echo "==> Skipping nknboot rebuild (aarch64-linux-gnu-gcc not found)"
  fi
fi

echo "==> go vet & go test (darwin/arm64 CGO IOKit + pure Go)"
CGO_ENABLED=1 go vet ./...
CGO_ENABLED=1 go test -count=1 ./...
if [[ "${BUILD_FULL}" -eq 1 ]]; then
  CGO_ENABLED=1 go vet -tags full ./...
  CGO_ENABLED=1 go test -count=1 -tags full ./...
fi

stage_embedded_sapp
build_arm64 "dist/nknopen-macos" ""
if [[ "${BUILD_FULL}" -eq 1 ]]; then
  stage_embedded_zfk_full
  if [[ -n "${EMBED_ZFK_TAG}" ]]; then
    build_arm64 "dist/nknopen-macos-full" "full ${EMBED_ZFK_TAG}"
  else
    build_arm64 "dist/nknopen-macos-full" "full"
  fi
  rm -rf "${STAGE_ZFK_DIR}"
fi
rm -rf "${STAGE_SAPP_DIR}"

echo "==> Verifying macOS arm64 binary linkage & offline selftest"
file dist/nknopen-macos
otool -L dist/nknopen-macos
dist/nknopen-macos info
dist/nknopen-macos selftest | tail -n 5
if [[ "${BUILD_FULL}" -eq 1 ]]; then
  dist/nknopen-macos-full selftest | tail -n 3
  dist/nknopen-macos-full sapp zfk list
fi
if [[ -f dist/nknboot-z8-SAPPLED.BIN ]]; then
  dist/nknopen-macos sapp verify-sapp Z8
  dist/nknopen-macos sapp verify-sapp Z6III
  dist/nknopen-macos sapp verify-sapp ZR
fi

echo "==> Refreshing manifest, redline scan, source archive, and checksums"
python3 scripts/write_manifest.py
python3 scripts/redline_scan.py
python3 scripts/package_src.py
python3 scripts/sha256sums.py
echo "==> macOS arm64 build complete"
