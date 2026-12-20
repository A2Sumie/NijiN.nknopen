#!/usr/bin/env pwsh
# build.ps1 — Windows 机（16 Plus / x570）上的构建 + 自测 + 打包。
#
#   .\scripts\build.ps1              # 公开版 + 私有版 + 自测 + 校验和 + 打包
#   .\scripts\build.ps1 -PublicOnly  # 只构建公开版
#
# 交付目录 dist\（产物与源码一并交用户）:
#   nknopen.exe        公开版（可发布项；**发布等用户发字**）
#   nknopen-full.exe   本地私有构建（**不发布**；见 MANIFEST.md）
#   nknopen-src.zip    源码 + 文档 + LICENSE + NOTICE
#   SHA256SUMS.txt     校验和
#   MANIFEST.md        发布/不发布边界

param([switch]$PublicOnly)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Say($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }

Say "go version"
go version
if ($LASTEXITCODE -ne 0) { throw "需要 Go 1.21+（https://go.dev/dl/）" }

Say "go vet"
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet 失败" }
go vet -tags full ./...
if ($LASTEXITCODE -ne 0) { throw "go vet -tags full 失败" }

Say "go test"
go test ./...
if ($LASTEXITCODE -ne 0) { throw "公开版测试失败" }
go test -tags full ./...
if ($LASTEXITCODE -ne 0) { throw "私有版测试失败" }

New-Item -ItemType Directory -Force -Path dist | Out-Null

$stageSappDir = Join-Path $root "internal\sappbundle\payloads"
$embedTag = ""
try {
    if (Test-Path $stageSappDir) { Remove-Item -Recurse -Force $stageSappDir }
    $sappFiles = Get-ChildItem -Path (Join-Path $root "dist") -Filter "nknboot-*-SAPPLED.BIN" -ErrorAction SilentlyContinue
    if ($sappFiles -and $sappFiles.Count -gt 0) {
        New-Item -ItemType Directory -Force -Path $stageSappDir | Out-Null
        foreach ($sf in $sappFiles) {
            Copy-Item -Force $sf.FullName (Join-Path $stageSappDir $sf.Name)
        }
        $embedTag = "embed_sapp"
        Say "嵌入 $($sappFiles.Count) 个内置 SAPP 载荷 (-tags embed_sapp)"
    }

    Say "构建公开版 -> dist\nknopen.exe"
    if ($embedTag -ne "") {
        go build -trimpath -ldflags "-s -w" -tags $embedTag -o dist\nknopen.exe .\cmd\nknopen
    } else {
        go build -trimpath -ldflags "-s -w" -o dist\nknopen.exe .\cmd\nknopen
    }
    if ($LASTEXITCODE -ne 0) { throw "公开版构建失败" }

    if (-not $PublicOnly) {
        Say "构建本地私有版 -> dist\nknopen-full.exe（-tags full）"
        $fullTags = if ($embedTag -ne "") { "$embedTag full" } else { "full" }
        go build -trimpath -ldflags "-s -w" -tags $fullTags -o dist\nknopen-full.exe .\cmd\nknopen
        if ($LASTEXITCODE -ne 0) { throw "私有版构建失败" }
    }
} finally {
    if (Test-Path $stageSappDir) { Remove-Item -Recurse -Force $stageSappDir }
}

Say "exe 自测（81 条）"
& .\dist\nknopen.exe selftest
if ($LASTEXITCODE -ne 0) { throw "公开版自测失败" }
if (-not $PublicOnly) {
    & .\dist\nknopen-full.exe selftest
    if ($LASTEXITCODE -ne 0) { throw "私有版自测失败" }
}

Say "交付清单"
python scripts\write_manifest.py
if ($LASTEXITCODE -ne 0) { throw "清单生成失败" }

Say "红线扫描"
python scripts\redline_scan.py
if ($LASTEXITCODE -ne 0) { throw "红线扫描失败" }

Say "打包源码与文档 -> dist\nknopen-src.zip"
python scripts\package_src.py
if ($LASTEXITCODE -ne 0) { throw "打包失败" }

Say "校验和 -> dist\SHA256SUMS.txt"
python scripts\sha256sums.py
if ($LASTEXITCODE -ne 0) { throw "校验和失败" }

Say "完成"
