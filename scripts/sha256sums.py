#!/usr/bin/env python3
"""sha256sums.py — 交付目录 dist/ 的校验和清单。"""
from __future__ import annotations

import hashlib
import pathlib

HERE = pathlib.Path(__file__).resolve().parents[1]
DIST = HERE / "dist"


def main() -> int:
    if not DIST.exists():
        print("dist/ 不存在")
        return 1
    entries: list[tuple[str, pathlib.Path]] = []
    for p in sorted(DIST.iterdir()):
        if not p.is_file() or p.name == "SHA256SUMS.txt" or p.name.startswith(".") or p.name.endswith(".idsig"):
            continue
        entries.append((p.name, p))
    nknmod_dir = DIST / "nknmod"
    if nknmod_dir.is_dir():
        for p in sorted(nknmod_dir.rglob("*")):
            if not p.is_file() or p.name.endswith(".idsig"):
                continue
            rel = p.relative_to(DIST)
            if any(part.startswith(".") for part in rel.parts):
                continue
            entries.append((rel.as_posix(), p))
    lines = []
    for rel_name, p in sorted(entries, key=lambda item: item[0]):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{h}  {rel_name}")
    out = DIST / "SHA256SUMS.txt"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
