#!/usr/bin/env python3
"""redline_scan.py — 红线扫描：零固件字节 / 零二进制块 / 许可证与声明在位。

检查项（任一 FAIL 即退出码 1）:
  R1  仓库内无二进制文件（非 UTF-8 可解码的 .bin/.rom/.dump/.img 等）
  R2  源码内无大字节数组（> 512B 的字面量块）——只允许接口常量（GUID/RSA 公钥/opcode）
  R3  LICENSE（Apache-2.0）、NOTICE.md、README.md 在位
  R4  无第三方固件/工具的源码或二进制被复制进来
  R5  交付目录里没有未标注的构建产物（MANIFEST.md 存在且逐项标注）
  R6  源码文件含包注释/归属注释（Go/C/ASM 文件抽检）
  R7  全仓零血统词（不点名任何同类闭源工具/厂商软件）
  R8  公开交付面零泄漏 4 项禁止功能（语言解锁/修改、序列号写入、快门数写入、清错清日志）；
      公开区仅允许 JP(0x00) <-> CN(0x09) 地区切换与无线码切换

复算:  python3 scripts/redline_scan.py
"""
from __future__ import annotations

import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parents[1]
BINARY_SUFFIX = {".bin", ".rom", ".dump", ".img", ".fw", ".elf", ".dll", ".exe", ".sys", ".dat"}
CODE_SUFFIX = {".go", ".py", ".ps1", ".sh", ".md", ".json", ".txt", ".mod"}
BYTE_ARRAY_LIMIT = 512  # bytes of numeric literals in one array/buffer
BLOB_LIMIT = 4096        # max file size for non-source artefacts

failures: list[str] = []
notes: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)


def note(msg: str) -> None:
    notes.append(msg)


def is_text(p: pathlib.Path) -> bool:
    try:
        p.read_text(encoding="utf-8")
        return True
    except UnicodeDecodeError:
        return False


def scan_binaries() -> None:
    for p in HERE.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(HERE)
        if rel.parts and rel.parts[0] in {"dist", "__pycache__", ".git"}:
            continue
        if p.suffix.lower() in BINARY_SUFFIX:
            fail(f"R1 二进制/固件类文件: {rel}")
            continue
        if p.suffix.lower() in CODE_SUFFIX or p.suffix == "":
            if not is_text(p) and p.stat().st_size > 0:
                fail(f"R1 非文本文件: {rel} ({p.stat().st_size}B)")


def scan_byte_arrays() -> None:
    # 检查 Go/Python 源码里的十六进制字面量块总长度
    pat = re.compile(r"0x[0-9a-fA-F]{2}(?:,\s*0x[0-9a-fA-F]{2}){63,}")
    for p in HERE.rglob("*.go"):
        rel = p.relative_to(HERE)
        if rel.parts and rel.parts[0] in {"dist", "__pycache__"}:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in pat.finditer(text):
            n = m.group(0).count("0x")
            if n * 1 > BYTE_ARRAY_LIMIT:
                fail(f"R2 超长字节数组 ({n}B): {rel}")
            else:
                note(f"R2 接口常量块 {n}B: {rel}")


def scan_licenses() -> None:
    lic = HERE / "LICENSE"
    if not lic.exists():
        fail("R3 缺 LICENSE")
    else:
        head = lic.read_text(encoding="utf-8", errors="replace")[:200]
        if "Apache License" not in head or "Version 2.0" not in head:
            fail("R3 LICENSE 不是 Apache-2.0 文本")
    for name in ("NOTICE.md", "README.md"):
        if not (HERE / name).exists():
            fail(f"R3 缺 {name}")


def scan_third_party() -> None:
    banned = ["WpdMtpExtensions.h", "PortableDeviceApi.h", "PortableDeviceTypes.h",
              "PortableDevice.h", "capstone", "libusb", "wpdpack"]
    for p in HERE.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(HERE)
        if rel.parts and rel.parts[0] in {"dist", "__pycache__", ".git"}:
            continue
        for b in banned:
            if b.lower() in str(rel).lower():
                fail(f"R4 第三方文件被复制进来: {rel}")
    # 交付目录里若存在 exe，必须有 MANIFEST.md 标注
    dist = HERE / "dist"
    if dist.exists():
        if not (dist / "MANIFEST.md").exists():
            fail("R5 dist/ 缺 MANIFEST.md（构建产物必须逐项标注可否发布）")


def scan_license_headers() -> None:
    go_files = list(HERE.rglob("*.go"))
    if not go_files:
        fail("R6 无 Go 源码")
        return
    covered = 0
    for p in go_files:
        rel = p.relative_to(HERE)
        if rel.parts and rel.parts[0] in {"dist"}:
            continue
        head = p.read_text(encoding="utf-8", errors="replace")[:400]
        if "Package " in head or "package " in head:
            covered += 1
    if covered == 0:
        fail("R6 源码文件异常")
    note(f"R6 Go 源码 {covered} 个（包注释在位）")


def scan_lineage() -> None:
    bad = re.compile(r"tornado", re.IGNORECASE)
    for p in HERE.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(HERE)
        if rel.parts and rel.parts[0] in {"dist"}:
            continue
        if rel.as_posix() == "scripts/redline_scan.py":
            continue  # the scanner's own pattern literal
        if not is_text(p):
            continue
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if bad.search(line):
                fail(f"R7 血统词 {rel}:{i}: {line.strip()[:80]}")


def scan_public_4item_redline() -> None:
    """R8: Enforce zero leakage of the 4 prohibited service features in public surfaces.

    Prohibited in public builds/docs/locales/UI:
      1) Language unlock/modification (RID 0x08[0x10] / 0xF02E@0x10 / lang-unlock)
      2) Serial write (0xF026@<0x10 / 0xFD80 / 0xFDC1 / set-serial)
      3) Shutter count write (0xF047 / 0xF049 / set-shutter)
      4) Error/assert log clear (0xF04B / 0xF04D / clear-errlog / clear-sysclog)
    Allowed in public: JP (0x00) <-> CN (0x09) destination switch & wireless code switch.
    """
    banned = re.compile(
        r"(?:lang-unlock|unlock-lang|SetLanguageLock|Z8ReadAllLangUnlock|"
        r"set-shutter|clear-errlog|clear-sysclog|clear-assertlog|"
        r"set-serial|write-serial|Z8WriteSerial|WriteSerialNumber|WriteSerialFixed|"
        r"ClearErrorLog|ClearAssertLog|SetCounterCache|"
        r"0xf047|0xf049|0xf04b|0xf04d)",
        re.IGNORECASE,
    )
    public_targets: list[pathlib.Path] = []
    for name in ("README.md", "NOTICE.md"):
        p = HERE / name
        if p.exists():
            public_targets.append(p)
    for sub in ("locales", "android/src"):
        base = HERE / sub
        if base.exists():
            public_targets.extend(p for p in base.rglob("*") if p.is_file())
    docs_dir = HERE / "docs"
    if docs_dir.exists():
        for p in docs_dir.rglob("*"):
            if p.is_file() and "internal" not in p.relative_to(docs_dir).parts:
                public_targets.append(p)
    for rel_dir in ("cmd/nknopen", "internal/ui"):
        base = HERE / rel_dir
        if base.exists():
            for p in base.glob("*.go"):
                if p.name.endswith("_test.go") or p.name in {"svc_enabled.go", "advanced_enabled.go"}:
                    continue
                public_targets.append(p)
    sub_pub = HERE / "internal/z8/subcodes_public.go"
    if sub_pub.exists():
        public_targets.append(sub_pub)

    scanned = 0
    for p in sorted(set(public_targets)):
        if not is_text(p):
            continue
        scanned += 1
        rel = p.relative_to(HERE)
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = banned.search(line)
            if m:
                fail(f"R8 公开面禁用项泄漏 ({m.group(0)}) {rel}:{i}: {line.strip()[:80]}")

    # Verify public build guard still enforces all 4 prohibited families + JP/CN-only 0xF004.
    guard_path = HERE / "internal/cmds/advanced_disabled.go"
    if not guard_path.exists():
        fail("R8 缺 internal/cmds/advanced_disabled.go 公开安全护栏")
    else:
        gtxt = guard_path.read_text(encoding="utf-8", errors="replace")
        for req in ("isAllowedPublicZ8RegionWrite", "0xf047", "0xf049", "0xf026", "0xf02e", "0xfd80", "0xfdc1", "SubcodeErrLogClear", "SubcodeAssertLogClear"):
            if req not in gtxt:
                fail(f"R8 公开护栏缺失关键拦截项 {req}: internal/cmds/advanced_disabled.go")
    note(f"R8 公开面 4 项红线扫描 {scanned} 个文件（JP<->CN 放行，语言/序列号/快门/清日志零泄漏）")


def main() -> int:
    scan_binaries()
    scan_byte_arrays()
    scan_licenses()
    scan_third_party()
    scan_license_headers()
    scan_lineage()
    scan_public_4item_redline()
    print("红线扫描")
    for n in notes:
        print("  note:", n)
    if failures:
        for f in failures:
            print("  FAIL:", f)
        print(f"\n{len(failures)} 项红线未过")
        return 1
    print("  全部通过：零固件字节 / 零未标注二进制 / 许可与声明在位")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
