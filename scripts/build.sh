#!/usr/bin/env bash
# build.sh — 非 Windows 主机上的交叉编译（仅用于本地产物比对，不作为交付口径）。
# 交付构建走 Windows 机：scripts/build.ps1。
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> go vet"
go vet ./...
go vet -tags full ./...
echo "==> go test"
go test ./...
go test -tags full ./...
mkdir -p dist
STAGE_SAPP_DIR="internal/sappbundle/payloads"
trap 'rm -rf "${STAGE_SAPP_DIR}"' EXIT
rm -rf "${STAGE_SAPP_DIR}"
EMBED_TAG=""
for f in dist/nknboot/nknboot-*-SAPPLED.BIN; do
  if [[ -f "${f}" ]]; then
    base="$(basename "${f}")"
    if [[ ! -f "dist/${base}" || "${f}" -nt "dist/${base}" ]]; then
      cp -f "${f}" "dist/${base}"
    fi
  fi
done
for f in dist/nknboot-*-SAPPLED.BIN; do
  if [[ -f "${f}" ]]; then
    mkdir -p "${STAGE_SAPP_DIR}"
    cp "${f}" "${STAGE_SAPP_DIR}/$(basename "${f}")"
    EMBED_TAG="embed_sapp"
  fi
done
echo "==> 交叉编译公开版 -> dist/nknopen.exe"
if [[ -n "${EMBED_TAG}" ]]; then
  GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -tags "${EMBED_TAG}" -o dist/nknopen.exe ./cmd/nknopen
else
  GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/nknopen.exe ./cmd/nknopen
fi
echo "==> 交叉编译本地私有版 -> dist/nknopen-full.exe"
if [[ -n "${EMBED_TAG}" ]]; then
  GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -tags "${EMBED_TAG} full" -o dist/nknopen-full.exe ./cmd/nknopen
else
  GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -tags full -o dist/nknopen-full.exe ./cmd/nknopen
fi
rm -rf "${STAGE_SAPP_DIR}"
echo "==> 交付清单"
python3 scripts/write_manifest.py
echo "==> 红线扫描"
python3 scripts/redline_scan.py
echo "==> 打包"
python3 scripts/package_src.py
python3 scripts/sha256sums.py
echo "完成（交叉编译产物仅供比对；正式构建请在 Windows 机跑 scripts/build.ps1）"
