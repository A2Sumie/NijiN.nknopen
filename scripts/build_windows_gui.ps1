#!/usr/bin/env pwsh
# SPDX-License-Identifier: Apache-2.0
# build_windows_gui.ps1 — Native Windows build script for dist\nknopen-gui.exe.
# Supports MinGW-w64 (x86_64-w64-mingw32-gcc / gcc) or MSVC (cl + rc).
# Links ONLY standard Windows system DLLs (zero external runtime DLLs).

param(
    [ValidateSet("auto", "mingw", "msvc")]
    [string]$Toolchain = "auto",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Say($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }

New-Item -ItemType Directory -Force -Path dist | Out-Null
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nknopen-win-gui-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $gcc = Get-Command x86_64-w64-mingw32-gcc -ErrorAction SilentlyContinue
    if (-not $gcc) { $gcc = Get-Command gcc -ErrorAction SilentlyContinue }
    $cl = Get-Command cl -ErrorAction SilentlyContinue

    if ($Toolchain -eq "auto") {
        if ($gcc) { $Toolchain = "mingw" }
        elseif ($cl) { $Toolchain = "msvc" }
        else { throw "No C compiler found. Install MinGW-w64 (gcc) or Visual Studio Build Tools (cl.exe)." }
    }

    if ($Toolchain -eq "mingw") {
        if (-not $gcc) { throw "MinGW gcc not found in PATH." }
        $gccPath = $gcc.Source
        $windres = Get-Command x86_64-w64-mingw32-windres -ErrorAction SilentlyContinue
        if (-not $windres) { $windres = Get-Command windres -ErrorAction SilentlyContinue }
        if (-not $windres) { throw "windres not found in PATH." }

        if (-not $SkipTests) {
            Say "Running unit tests (cmd_builder + i18n)"
            $testExe = Join-Path $tmpDir "cmd_builder_test.exe"
            & $gccPath -std=c11 -O2 -Wall -Wextra -Werror -static-libgcc `
                gui\windows\cmd_builder.c gui\windows\i18n.c gui\windows\cmd_builder_test.c `
                -o $testExe
            if ($LASTEXITCODE -ne 0) { throw "Unit test compile failed" }
            & $testExe
            if ($LASTEXITCODE -ne 0) { throw "Unit tests failed" }
        }

        Say "Compiling Win32 resources"
        $resObj = Join-Path $tmpDir "nknopen_gui_res.o"
        & $windres.Source -I gui\windows -O coff gui\windows\nknopen_gui.rc -o $resObj
        if ($LASTEXITCODE -ne 0) { throw "windres failed" }

        Say "Building dist\nknopen-gui.exe (MinGW-w64)"
        & $gccPath -std=c11 -O2 -s -Wall -Wextra -Werror -municode -mwindows -static-libgcc `
            gui\windows\main.c gui\windows\cmd_builder.c gui\windows\i18n.c $resObj `
            -o dist\nknopen-gui.exe `
            -lcomctl32 -lcomdlg32 -lshell32 -ladvapi32 -lgdi32 -luser32 -lkernel32
        if ($LASTEXITCODE -ne 0) { throw "MinGW link failed" }

        $objdump = Get-Command x86_64-w64-mingw32-objdump -ErrorAction SilentlyContinue
        if (-not $objdump) { $objdump = Get-Command objdump -ErrorAction SilentlyContinue }
        if ($objdump) {
            Say "Checking PE DLL imports"
            $imports = & $objdump.Source -p dist\nknopen-gui.exe | Select-String "DLL Name:"
            foreach ($line in $imports) {
                $dll = ($line.ToString().Trim() -split "\s+")[-1]
                Write-Host "  - $dll"
                if ($dll -notmatch '^(kernel32|user32|gdi32|comctl32|comdlg32|shell32|advapi32|msvcrt|ucrtbase|api-ms-win-crt-[a-z0-9-]+)\.dll$') {
                    throw "Unexpected external DLL import: $dll"
                }
            }
        }
    }
    elseif ($Toolchain -eq "msvc") {
        if (-not $cl) { throw "MSVC cl.exe not found. Run from Visual Studio Developer PowerShell." }
        $rc = Get-Command rc -ErrorAction Stop

        if (-not $SkipTests) {
            Say "Running unit tests (MSVC /MT)"
            $testExe = Join-Path $tmpDir "cmd_builder_test.exe"
            & $cl.Source /nologo /W4 /WX /O2 /MT /std:c11 /D_CRT_SECURE_NO_WARNINGS `
                gui\windows\cmd_builder.c gui\windows\i18n.c gui\windows\cmd_builder_test.c `
                "/Fo$tmpDir\" "/Fe:$testExe"
            if ($LASTEXITCODE -ne 0) { throw "Unit test compile failed" }
            & $testExe
            if ($LASTEXITCODE -ne 0) { throw "Unit tests failed" }
        }

        Say "Compiling Win32 resources (rc.exe)"
        $resFile = Join-Path $tmpDir "nknopen_gui.res"
        & $rc.Source /nologo /i gui\windows /fo $resFile gui\windows\nknopen_gui.rc
        if ($LASTEXITCODE -ne 0) { throw "rc.exe failed" }

        Say "Building dist\nknopen-gui.exe (MSVC /MT static CRT)"
        & $cl.Source /nologo /W4 /WX /O2 /MT /std:c11 /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS `
            gui\windows\main.c gui\windows\cmd_builder.c gui\windows\i18n.c $resFile `
            "/Fo$tmpDir\" /Fe:dist\nknopen-gui.exe `
            /link /SUBSYSTEM:WINDOWS comctl32.lib comdlg32.lib shell32.lib advapi32.lib gdi32.lib user32.lib kernel32.lib
        if ($LASTEXITCODE -ne 0) { throw "MSVC link failed" }
    }

    if (Test-Path locales) {
        Say "Syncing locales\*.json -> dist\locales\"
        New-Item -ItemType Directory -Force -Path dist\locales | Out-Null
        Copy-Item -Force locales\*.json dist\locales\
    }

    $len = (Get-Item dist\nknopen-gui.exe).Length
    Say "Done: dist\nknopen-gui.exe ($len bytes)"
}
finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Recurse -Force $tmpDir
    }
}
