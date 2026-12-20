#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_macos_app.sh — Build native Apple Silicon (arm64-only) Swift + AppKit
# macOS desktop app bundle(s): dist/nknopen-macos.app and optional --full
# dist/nknopen-macos-full.app. Zero third-party deps, Apple frameworks only.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

BUILD_PUBLIC=1
BUILD_FULL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --full)
      BUILD_PUBLIC=0
      BUILD_FULL=1
      shift
      ;;
    --both)
      BUILD_PUBLIC=1
      BUILD_FULL=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--full | --both]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (usage: $0 [--full | --both])" >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build_macos_app.sh must run on macOS" >&2
  exit 1
fi

if [[ ! -x /usr/bin/swiftc ]]; then
  echo "/usr/bin/swiftc not found (install Apple Command Line Tools)" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p dist

# Generate AppIcon.icns in TMP_DIR (zero binaries stored under gui/macos/)
ICON_ICNS=""
ICON_SRC="${ROOT_DIR}/assets/icon/nijin-icon-transparent.png"
if [[ -f "${ICON_SRC}" ]] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  ICONSET="${TMP_DIR}/AppIcon.iconset"
  mkdir -p "${ICONSET}"
  for sz in 16 32 128 256 512; do
    sips -z "${sz}" "${sz}" "${ICON_SRC}" --out "${ICONSET}/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "${sz2}" "${sz2}" "${ICON_SRC}" --out "${ICONSET}/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  if iconutil -c icns "${ICONSET}" -o "${TMP_DIR}/AppIcon.icns" >/dev/null 2>&1; then
    ICON_ICNS="${TMP_DIR}/AppIcon.icns"
  fi
fi

# Compile Swift sources (arm64 ONLY, macOS 13.0+, AppKit + Foundation only).
# Public and full editions are compiled separately so internal service UI code
# is never compiled into the public .app bundle.
SWIFT_SRCS_COMMON=(
  gui/macos/I18n.swift
  gui/macos/Models.swift
  gui/macos/Parsers.swift
  gui/macos/ProcessRunner.swift
  gui/macos/UIHelpers.swift
  gui/macos/TabPTPViewController.swift
  gui/macos/TabCardPrepViewController.swift
  gui/macos/TabSAPPBackupViewController.swift
  gui/macos/TabEGRecoveryViewController.swift
  gui/macos/TabZ8ServiceViewController.swift
  gui/macos/TabCameraControlViewController.swift
  gui/macos/TabPatchBinViewController.swift
  gui/macos/TabLensDebugViewController.swift
  gui/macos/MainWindowController.swift
  gui/macos/SelfCheck.swift
  gui/macos/main.swift
)

compile_gui_bin() {
  local out_bin="$1"
  local is_full="$2"
  local extra_flags=()
  local srcs=("${SWIFT_SRCS_COMMON[@]}")
  if [[ "${is_full}" -eq 1 ]]; then
    extra_flags+=("-DFULL_EDITION")
    srcs+=("gui/macos/TabInternalServiceViewController.swift")
    echo "==> Compiling gui/macos FULL (Apple Silicon arm64 ONLY, -DFULL_EDITION)"
  else
    echo "==> Compiling gui/macos PUBLIC (Apple Silicon arm64 ONLY, -target arm64-apple-macosx13.0)"
  fi

  /usr/bin/swiftc \
    -O \
    -target arm64-apple-macosx13.0 \
    ${extra_flags[@]+"${extra_flags[@]}"} \
    -framework AppKit \
    -framework Foundation \
    "${srcs[@]}" \
    -o "${out_bin}"

  # Enforce strict arm64-only Mach-O verification
  local file_desc
  file_desc="$(file "${out_bin}")"
  echo "    file: ${file_desc}"
  if [[ "${file_desc}" != *"arm64"* ]] || [[ "${file_desc}" == *"x86_64"* ]] || [[ "${file_desc}" == *"universal"* ]]; then
    echo "ERROR: Compiled binary is not pure arm64: ${file_desc}" >&2
    exit 1
  fi

  # Enforce strict Apple system framework linkage only
  echo "==> Verifying linkage (Apple system frameworks only)"
  local otool_out bad_libs
  otool_out="$(otool -L "${out_bin}")"
  echo "${otool_out}"
  bad_libs="$(echo "${otool_out}" | tail -n +2 | awk '{print $1}' | grep -Ev '^(/System/Library/Frameworks/|/usr/lib/)' || true)"
  if [[ -n "${bad_libs}" ]]; then
    echo "ERROR: Non-system dynamic library linkage detected:" >&2
    echo "${bad_libs}" >&2
    exit 1
  fi
}

assemble_bundle() {
  local app_path="$1"
  local cli_src="$2"
  local cli_dest_name="$3"
  local is_full="$4"
  local gui_bin="$5"

  echo "==> Assembling ${app_path}"
  rm -rf "${app_path}"
  mkdir -p "${app_path}/Contents/MacOS" "${app_path}/Contents/Resources"

  cp "${gui_bin}" "${app_path}/Contents/MacOS/nknopen-gui"
  chmod +x "${app_path}/Contents/MacOS/nknopen-gui"

  cp gui/macos/Info.plist "${app_path}/Contents/Info.plist"
  if [[ "${is_full}" -eq 1 ]]; then
    /usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier org.nknopen.macos.full" "${app_path}/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName 'nknopen (Full)'" "${app_path}/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set :CFBundleName 'nknopen-full'" "${app_path}/Contents/Info.plist"
  fi

  if [[ -n "${ICON_ICNS}" && -f "${ICON_ICNS}" ]]; then
    cp "${ICON_ICNS}" "${app_path}/Contents/Resources/AppIcon.icns"
  fi
  if [[ -f "${ICON_SRC}" ]]; then
    cp "${ICON_SRC}" "${app_path}/Contents/Resources/nijin-icon.png"
  fi

  if [[ -x "${cli_src}" ]]; then
    cp "${cli_src}" "${app_path}/Contents/Resources/${cli_dest_name}"
    chmod +x "${app_path}/Contents/Resources/${cli_dest_name}"
    codesign --force --sign - "${app_path}/Contents/Resources/${cli_dest_name}" >/dev/null 2>&1 || true
    echo "    embedded CLI: ${cli_src} -> Contents/Resources/${cli_dest_name}"
  else
    echo "WARNING: ${cli_src} not found; app will fall back to sibling binary or NKNOPEN_BIN" >&2
  fi

  # Embed SAPP rescue payload(s) if present in dist/
  local payload_count=0
  for payload in dist/nknboot-*-SAPPLED.BIN; do
    if [[ -f "${payload}" ]]; then
      cp "${payload}" "${app_path}/Contents/Resources/$(basename "${payload}")"
      payload_count=$((payload_count + 1))
    fi
  done
  if [[ "${payload_count}" -gt 0 ]]; then
    echo "    embedded ${payload_count} SAPPLED payload(s)"
  fi

  # For FULL internal edition ONLY, embed dist/internal-zfk/ (CC BY-NC-SA 4.0 ZFlashCore dev-extract + ZFlashCli)
  if [[ "${is_full}" -eq 1 && -d dist/internal-zfk ]]; then
    mkdir -p "${app_path}/Contents/Resources/internal-zfk"
    local zfk_count=0
    for zf in dist/internal-zfk/*; do
      if [[ -f "${zf}" ]]; then
        local zbase
        zbase="$(basename "${zf}")"
        cp "${zf}" "${app_path}/Contents/Resources/internal-zfk/${zbase}"
        if [[ -x "${zf}" ]]; then
          chmod +x "${app_path}/Contents/Resources/internal-zfk/${zbase}"
          codesign --force --sign - "${app_path}/Contents/Resources/internal-zfk/${zbase}" >/dev/null 2>&1 || true
        fi
        zfk_count=$((zfk_count + 1))
      fi
    done
    if [[ "${zfk_count}" -gt 0 ]]; then
      echo "    embedded ${zfk_count} internal-only ZFK asset(s) -> Contents/Resources/internal-zfk/ (FULL edition only)"
    fi
  fi

  # Bundle external multi-language locale files (locales/*.json) if present
  if [[ -d locales ]]; then
    mkdir -p "${app_path}/Contents/Resources/locales"
    local loc_count=0
    for lf in locales/*.json; do
      if [[ -f "${lf}" ]]; then
        cp "${lf}" "${app_path}/Contents/Resources/locales/$(basename "${lf}")"
        loc_count=$((loc_count + 1))
      fi
    done
    if [[ "${loc_count}" -gt 0 ]]; then
      echo "    embedded ${loc_count} locale file(s) -> Contents/Resources/locales/"
    fi
  fi

  # Bundle clean-room Z8 Wave-4 NKNMOD + ml_stub + NKNEXT/NKNMDL assets if staged in dist/nknmod/
  if [[ -d dist/nknmod ]]; then
    mkdir -p "${app_path}/Contents/Resources/nknmod"
    cp -R dist/nknmod/. "${app_path}/Contents/Resources/nknmod/"
    echo "    embedded dist/nknmod/ -> Contents/Resources/nknmod/"
  fi

  # Ad-hoc codesign bundle cleanly
  codesign --force --deep --sign - "${app_path}" >/dev/null 2>&1 || true

  echo "==> Running headless --self-check on ${app_path}"
  "${app_path}/Contents/MacOS/nknopen-gui" --self-check
  echo "==> Running live AppKit --ui-smoke on ${app_path}"
  "${app_path}/Contents/MacOS/nknopen-gui" --ui-smoke
}

if [[ "${BUILD_PUBLIC}" -eq 1 ]]; then
  GUI_BIN_PUBLIC="${TMP_DIR}/nknopen-gui-public"
  compile_gui_bin "${GUI_BIN_PUBLIC}" 0
  assemble_bundle "dist/nknopen-macos.app" "dist/nknopen-macos" "nknopen-macos" 0 "${GUI_BIN_PUBLIC}"
fi

if [[ "${BUILD_FULL}" -eq 1 ]]; then
  GUI_BIN_FULL="${TMP_DIR}/nknopen-gui-full"
  compile_gui_bin "${GUI_BIN_FULL}" 1
  assemble_bundle "dist/nknopen-macos-full.app" "dist/nknopen-macos-full" "nknopen-macos-full" 1 "${GUI_BIN_FULL}"
fi

echo "==> macOS app bundle build complete (arm64-only)"
