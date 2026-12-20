#!/usr/bin/env python3
"""wre_build.py — 在 WRE 的 Windows 机（16Plus）上真·构建 + 自测，并把 exe 拉回交付目录。

为什么在 Windows 机上构建：交付形态是**单体无依赖 Windows 可执行文件**，
PTP/WPD 链路只在 Windows 驱动栈成立；交叉编译产物只用于比对，不作交付口径。

用法:
    python3 scripts/wre_build.py            # 部署源码 + 构建双版本 + 自测 + 拉回产物
    python3 scripts/wre_build.py --no-build # 只跑自测/拉回
"""
from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import sys

WS = pathlib.Path(__file__).resolve().parents[3]
WRE = WS / "windows-remote-executor-public"
HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WRE))

from v6.controller import sftp  # noqa: E402
from v6.controller.client import call  # noqa: E402
from v6.controller.targets import load_target  # noqa: E402

TARGET = "16Plus"
REMOTE_DIR = os.environ["NKNOPEN_REMOTE_DIR"]
GO = "C:/Program Files/Go/bin/go.exe"
PY = "C:/WRE/wre/python/python.exe"
EXCLUDE = {"dist", "__pycache__", ".git", ".agent"}


def run(t, exe: str, args: list[str], cwd: str = REMOTE_DIR, timeout: int = 900000):
    r = call(t, "process.run", {"exe": exe, "args": args, "cwd": cwd,
                               "timeoutMs": timeout, "captureKB": 512})
    if not r.ok:
        print(f"  !! process.run failed: {r.error_class} {r.message}")
        return None
    d = r.data or {}
    print(f"  [exit={d.get('exitCode')} dur={d.get('durationMs')}ms]")
    out = (d.get("stdout") or "") + (d.get("stderr") or "")
    if out.strip():
        text = out.strip()
        if len(text) > 12000:  # 只留头尾，保住汇总行
            text = text[:2000] + "\n...\n" + text[-8000:]
        print("  " + text.replace("\n", "\n  "))
    return d


def upload(t) -> None:
    call(t, "file.mkdir", {"path": REMOTE_DIR})
    n = 0
    for p in sorted(HERE.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(HERE)
        if rel.parts and rel.parts[0] in EXCLUDE:
            continue
        if any(part in EXCLUDE for part in rel.parts):
            continue
        if rel.suffix in {".pyc", ".pyo", ".log"}:
            continue
        remote = REMOTE_DIR + "/" + rel.as_posix()
        parent = remote.rsplit("/", 1)[0]
        call(t, "file.mkdir", {"path": parent})
        sftp.put(t, p, remote)
        n += 1
    print(f"uploaded {n} source files -> {REMOTE_DIR}")


def download(t) -> None:
    dist = HERE / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    for name in ("nknopen.exe", "nknopen-full.exe", "nknopen-src.zip", "SHA256SUMS.txt", "MANIFEST.md"):
        remote = f"{REMOTE_DIR}/dist/{name}"
        local = dist / name
        try:
            sftp.get(t, remote, local)
        except Exception as e:  # noqa: BLE001
            print(f"  !! get {name}: {e}")
            continue
        h = hashlib.sha256(local.read_bytes()).hexdigest()
        print(f"pulled {name}  {local.stat().st_size}B  sha256={h}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-build", action="store_true", help="跳过部署与构建，只自测/拉回")
    args = ap.parse_args()

    t = load_target(TARGET)
    print(f"== WRE 构建主机: {TARGET} ==")
    if not args.no_build:
        print("-- 部署源码")
        upload(t)
        print("-- go version")
        run(t, GO, ["version"], timeout=120000)
        print("-- go vet")
        run(t, GO, ["vet", "./..."])
        print("-- go test（72 条协议与 Z8 维护态回归 + 单元测试）")
        run(t, GO, ["test", "./..."])
        print("-- 构建公开版")
        run(t, GO, ["build", "-trimpath", "-ldflags", "-s -w",
                    "-o", "dist/nknopen.exe", "./cmd/nknopen"])
        print("-- 构建全功能私有版（-tags full）")
        run(t, GO, ["build", "-trimpath", "-ldflags", "-s -w", "-tags", "full",
                    "-o", "dist/nknopen-full.exe", "./cmd/nknopen"])
        print("-- 交付清单 + 红线扫描 + 打包")
        run(t, PY, ["scripts/write_manifest.py"])
        run(t, PY, ["scripts/redline_scan.py"])
        run(t, PY, ["scripts/package_src.py"])
        run(t, PY, ["scripts/sha256sums.py"])

    print("-- exe 自测（公开版）")
    d = run(t, f"{REMOTE_DIR}/dist/nknopen.exe", ["selftest"])
    if d and d.get("exitCode") not in (0, None):
        print("  !! 公开版自测失败")
    print("-- exe 自测（私有版）")
    run(t, f"{REMOTE_DIR}/dist/nknopen-full.exe", ["selftest"])
    print("-- exe 冒烟: info / probe devices / features")
    run(t, f"{REMOTE_DIR}/dist/nknopen.exe", ["info"])
    run(t, f"{REMOTE_DIR}/dist/nknopen.exe", ["--transport", "wpd", "probe", "devices"])
    run(t, f"{REMOTE_DIR}/dist/nknopen.exe", ["cloud", "status"])

    print("-- 拉回交付物")
    download(t)
    print("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
