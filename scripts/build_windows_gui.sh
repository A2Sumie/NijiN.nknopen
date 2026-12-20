#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_windows_gui.sh — Cross-compile native Win32 Unicode GUI
# (dist/nknopen-gui.exe) via MinGW-w64, verify zero external runtime DLLs,
# and run host C11 unit tests on macOS/Linux.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

MINGW_CC="${MINGW_CC:-}"
if [[ -z "${MINGW_CC}" ]]; then
  if [[ -x /opt/homebrew/bin/x86_64-w64-mingw32-gcc ]]; then
    MINGW_CC="/opt/homebrew/bin/x86_64-w64-mingw32-gcc"
  else
    MINGW_CC="$(command -v x86_64-w64-mingw32-gcc || true)"
  fi
fi
if [[ -z "${MINGW_CC}" ]]; then
  echo "ERROR: x86_64-w64-mingw32-gcc not found (install mingw-w64)" >&2
  exit 1
fi

MINGW_BIN_DIR="$(dirname "${MINGW_CC}")"
MINGW_WINDRES="${MINGW_BIN_DIR}/x86_64-w64-mingw32-windres"
MINGW_OBJDUMP="${MINGW_BIN_DIR}/x86_64-w64-mingw32-objdump"

HOST_CC="${HOST_CC:-clang}"
if ! command -v "${HOST_CC}" >/dev/null 2>&1; then
  HOST_CC="cc"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
mkdir -p dist

echo "==> Running host C11 unit tests (cmd_builder + i18n)"
"${HOST_CC}" -std=c11 -O2 -Wall -Wextra -Werror \
  gui/windows/cmd_builder.c \
  gui/windows/i18n.c \
  gui/windows/cmd_builder_test.c \
  -o "${TMP_DIR}/cmd_builder_test"
"${TMP_DIR}/cmd_builder_test"

echo "==> Compiling Win32 resource manifest & version info"
"${MINGW_WINDRES}" -I gui/windows -O coff \
  gui/windows/nknopen_gui.rc \
  -o "${TMP_DIR}/nknopen_gui_res.o"

echo "==> Cross-compiling dist/nknopen-gui.exe (x86_64-w64-mingw32-gcc)"
"${MINGW_CC}" -std=c11 -O2 -s -Wall -Wextra -Werror -municode -mwindows -static-libgcc \
  gui/windows/main.c \
  gui/windows/cmd_builder.c \
  gui/windows/i18n.c \
  "${TMP_DIR}/nknopen_gui_res.o" \
  -o dist/nknopen-gui.exe \
  -lcomctl32 -lcomdlg32 -lshell32 -ladvapi32 -lgdi32 -luser32 -lkernel32

if [[ -d locales ]]; then
  echo "==> Syncing locales/*.json -> dist/locales/"
  mkdir -p dist/locales
  cp -f locales/*.json dist/locales/ 2>/dev/null || true
fi

echo "==> Verifying PE DLL imports (standard Windows system DLLs only)"
DLL_LIST="$("${MINGW_OBJDUMP}" -p dist/nknopen-gui.exe | awk '/DLL Name:/ {print $3}')"
echo "${DLL_LIST}" | sed 's/^/  - /'

BAD_DLLS="$(echo "${DLL_LIST}" | grep -Eiv '^(kernel32|user32|gdi32|comctl32|comdlg32|shell32|advapi32|msvcrt|ucrtbase|api-ms-win-crt-[a-z0-9-]+)\.dll$' || true)"
if [[ -n "${BAD_DLLS}" ]]; then
  echo "ERROR: Unexpected non-system PE DLL imports detected:" >&2
  echo "${BAD_DLLS}" >&2
  exit 1
fi

SIZE_BYTES="$(wc -c < dist/nknopen-gui.exe | tr -d ' ')"
echo "==> OK dist/nknopen-gui.exe (${SIZE_BYTES} bytes, zero external DLLs)"
