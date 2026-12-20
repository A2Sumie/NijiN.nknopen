#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 nknopen contributors
"""package_src.py — 打包公开源码与文档到 dist/nknopen-src.zip（相对路径、可直接分发）。

排除:
  - 闭源/非公开源码目录: firmware/nknmod/（NKNMOD 暂不开源，仅于 A2Sumie/NijiN.nknmod 发布二进制）、tools/nknssd/
  - 内部文档与脚本: docs/ 与 scripts/ 仅纳入公开主机/SAPP/ABI 允许清单（排除内部 RE 专论、训练/策展/Unicorn/CEVA/X570 脚本）
  - 目录: dist/、__pycache__、live_run_*、.git、.agent、.venv、node_modules、zfk_payloads、payloads、NKNDUMP
  - 产物/转储: *.pyc、*.pyo、*.o、*.a、*.elf、*.bin、*.rom、*.dump、*.img、*.fw、*.dll、*.exe、*.sys、*.dat、
               *.so、*.dylib、*.apk、*.nkx、*.zmd、*.zlg、*.zlt、*.gcsv、*.nef、*.dng、*.log、*.tmp 等
  - 内部私有资产: 内部 ZFK 集成文件与 TabInternalServiceViewController.swift
并在落盘前按 scripts/redline_scan.py 规则复核归档清单。
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
OUT = HERE / "dist" / "nknopen-src.zip"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import redline_scan  # noqa: E402

EXCLUDE_DIRS_LOWER = frozenset({
    "dist",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".git",
    ".agent",
    ".venv",
    "venv",
    "node_modules",
    "zfk_payloads",
    "payloads",
    "internal-zfk",
    "nkndump",
})

EXCLUDE_SUFFIX_LOWER = frozenset(
    set(redline_scan.BINARY_SUFFIX)
    | {
        ".pyc",
        ".pyo",
        ".o",
        ".a",
        ".obj",
        ".d",
        ".su",
        ".map",
        ".lo",
        ".la",
        ".so",
        ".dylib",
        ".apk",
        ".idsig",
        ".keystore",
        ".nkx",
        ".zmd",
        ".zlg",
        ".zlt",
        ".gcsv",
        ".nef",
        ".dng",
        ".tif",
        ".tiff",
        ".raw",
        ".zip",
        ".tar",
        ".gz",
        ".xz",
        ".7z",
        ".log",
        ".tmp",
        ".bak",
        ".orig",
        ".swp",
        ".swo",
    }
)

EXCLUDE_EXACT_NAMES_LOWER = frozenset({
    ".ds_store",
    "thumbs.db",
    ".debug.keystore",
    "tabinternalserviceviewcontroller.swift",
    "svc_enabled.go",
    "edition_full.go",
    "subcodes_full.go",
    "advanced_enabled.go",
    "advanced_enabled_test.go",
    "guard_advanced_test.go",
})

# Public Apache-2.0 allowlists for docs/ and scripts/.
# Camera-side NKNMOD sources (firmware/nknmod/, tools/nknssd/) and internal RE /
# ML training / Unicorn / CEVA / X570 / Colab tooling are NOT part of public NijiN.nknopen.
PUBLIC_DOCS_ALLOWLIST = frozenset({
    "BUILD.md",
    "CLOUD.md",
    "FEATURES.md",
    "REAL_HARDWARE_CHECKLIST.md",
    "RELEASE.md",
    "SAPP_RECOVERY_SPEC.md",
    "Z8_CARD_LAYOUT_SPEC.md",
    "Z8_MODULE_MASK_ABI.md",
    "Z8_NKNOPEN_PATCHBIN_AND_LENS_CLI.md",
})

PUBLIC_SCRIPTS_ALLOWLIST = frozenset({
    "build.ps1",
    "build.sh",
    "build_android.sh",
    "build_apk.sh",
    "build_macos.sh",
    "build_macos_app.sh",
    "build_version.py",
    "build_windows_gui.ps1",
    "build_windows_gui.sh",
    "gen_golden.py",
    "gen_opcode_callsites.py",
    "package_src.py",
    "redline_scan.py",
    "sha256sums.py",
    "test_sha256sums.py",
    "verify_sapp_safety_gates.py",
    "wre_build.py",
    "write_manifest.py",
})

BANNED_THIRD_PARTY_TOKENS = (
    "wpdmtpextensions.h",
    "portabledeviceapi.h",
    "portabledevicetypes.h",
    "portabledevice.h",
    "capstone",
    "libusb",
    "wpdpack",
)


def should_include(rel_path: pathlib.Path) -> bool:
    """Return True iff repo-relative path belongs in the public Apache-2.0 source archive."""
    parts = rel_path.parts
    if not parts:
        return False

    for part in parts[:-1]:
        pl = part.lower()
        if pl in EXCLUDE_DIRS_LOWER or pl == "live_run" or pl.startswith("live_run_"):
            return False

    # Hard exclusion: camera-side NKNMOD sources (binary-only release in A2Sumie/NijiN.nknmod).
    if len(parts) >= 2 and parts[0].lower() == "firmware" and parts[1].lower() == "nknmod":
        return False
    if parts[0].lower() == "tools":
        return False

    # Strict public allowlist for docs/ and scripts/.
    if parts[0].lower() == "docs":
        if len(parts) != 2 or parts[1] not in PUBLIC_DOCS_ALLOWLIST:
            return False
    if parts[0].lower() == "scripts":
        if len(parts) != 2 or parts[1] not in PUBLIC_SCRIPTS_ALLOWLIST:
            return False

    name = parts[-1]
    name_lo = name.lower()
    if (
        name_lo in EXCLUDE_EXACT_NAMES_LOWER
        or name_lo == "live_run"
        or name_lo.startswith("live_run_")
        or name.endswith("~")
    ):
        return False

    if rel_path.suffix.lower() in EXCLUDE_SUFFIX_LOWER:
        return False

    # Exclude internal-only ZFK integration files from public Apache-2.0 source archive.
    if "zfk" in name_lo and name != "zfk_public_test.go":
        return False

    return True


def collect_source_files(root: pathlib.Path = HERE) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if should_include(rel):
            files.append(p)
    return files


def audit_archive_entries(root: pathlib.Path, files: list[pathlib.Path]) -> list[str]:
    """Validate candidate source archive entries against redline_scan.py rules."""
    errors: list[str] = []
    rel_set = {p.relative_to(root).as_posix() for p in files}

    for req in ("LICENSE", "NOTICE.md", "README.md"):
        if req not in rel_set:
            errors.append(f"R3 missing required file in archive: {req}")

    lic = root / "LICENSE"
    if lic.is_file():
        head = lic.read_text(encoding="utf-8", errors="replace")[:200]
        if "Apache License" not in head or "Version 2.0" not in head:
            errors.append("R3 LICENSE is not Apache License Version 2.0")

    for p in files:
        rel = p.relative_to(root)
        rel_str = rel.as_posix()
        rel_lo = rel_str.lower()
        sfx_lo = p.suffix.lower()

        if any(
            part.lower() in EXCLUDE_DIRS_LOWER or part.lower().startswith("live_run_")
            for part in rel.parts
        ):
            errors.append(f"Excluded directory leaked into archive: {rel_str}")
        if rel_lo.startswith("firmware/nknmod/") or rel_lo.startswith("tools/"):
            errors.append(f"Non-public NKNMOD source leaked into archive: {rel_str}")
        if sfx_lo == ".go":
            head_lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[:3]
            if any(
                line.strip().startswith("//go:build")
                and ("service_mod" in line or " full" in line)
                and "!(" not in line
                and "!full" not in line
                for line in head_lines
            ):
                errors.append(f"R8 private full/service_mod source leaked into archive: {rel_str}")
        if sfx_lo in redline_scan.BINARY_SUFFIX or sfx_lo in {".o", ".elf", ".bin", ".pyc"}:
            errors.append(f"R1 forbidden binary/object suffix ({sfx_lo}) in archive: {rel_str}")
        if sfx_lo in redline_scan.CODE_SUFFIX or sfx_lo == "":
            if p.stat().st_size > 0 and not redline_scan.is_text(p):
                errors.append(f"R1 non-UTF-8 text file in archive: {rel_str}")
        for tok in BANNED_THIRD_PARTY_TOKENS:
            if tok in rel_lo:
                errors.append(f"R4 banned third-party path ({tok}) in archive: {rel_str}")

    return errors


def package_source(
    out_path: pathlib.Path = OUT,
    *,
    root: pathlib.Path = HERE,
    dry_run: bool = False,
) -> tuple[int, int]:
    files = collect_source_files(root)
    audit_errs = audit_archive_entries(root, files)
    if audit_errs:
        raise RuntimeError("Source archive redline audit FAILED:\n  " + "\n  ".join(audit_errs))

    if dry_run:
        return len(files), 0

    out_path = out_path.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".nknopen-src-", suffix=".zip.tmp", dir=str(out_path.parent))
    os.close(fd)
    tmp_path = pathlib.Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as z:
            for p in files:
                rel = p.relative_to(root)
                z.write(p, rel.as_posix())
        os.replace(tmp_path, out_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    return len(files), out_path.stat().st_size


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Package public Apache-2.0 source archive")
    ap.add_argument(
        "--out",
        type=pathlib.Path,
        default=OUT,
        help="Destination zip path (default: dist/nknopen-src.zip)",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Collect & audit files against redline rules without writing zip",
    )
    args = ap.parse_args(argv)

    count, size = package_source(args.out, root=HERE, dry_run=args.dry_run)
    if args.dry_run:
        print(f"[DRY-RUN] audited {count} files (0 redline violations)")
    else:
        print(f"wrote {args.out} ({count} files, {size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
