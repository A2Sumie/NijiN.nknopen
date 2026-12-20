#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 nknopen contributors
"""Shared daily build-ID manager for Z 8 firmware targets (YYMMDD + A..Z)."""

from __future__ import annotations

import datetime
import json
import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SEQ_FILE = REPO_ROOT / "build_seq.json"
BUILD_ID_RE = re.compile(r"^[0-9]{6}[A-Z]{1,2}$")


def _today_yymmdd() -> str:
    return datetime.datetime.now().strftime("%y%m%d")


def _seq_to_suffix(seq: int) -> str:
    if seq < 0:
        seq = 0
    if seq < 26:
        return chr(ord("A") + seq)
    hi = (seq - 26) // 26
    lo = (seq - 26) % 26
    return chr(ord("A") + min(hi, 25)) + chr(ord("A") + lo)


def _format_id(date_str: str, seq: int) -> str:
    return f"{date_str}{_seq_to_suffix(seq)}"


def load_state() -> dict[str, object]:
    today = _today_yymmdd()
    if SEQ_FILE.is_file():
        try:
            data = json.loads(SEQ_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("date"), str) and isinstance(data.get("seq"), int):
                return data
        except Exception:
            pass
    return {"date": today, "seq": 0, "build_id": _format_id(today, 0)}


def resolve_build_id(*, explicit: str | None = None, bump: bool = False) -> str:
    """Return active YYMMDD[A-Z] build ID (optionally bumping today's sequence)."""
    if explicit:
        tag = explicit.strip().upper()
        if not tag or len(tag) > 11:
            raise ValueError(f"Invalid --build-id {explicit!r} (max 11 ASCII chars)")
        return tag

    today = _today_yymmdd()
    st = load_state()
    cur_date = str(st.get("date", today))
    cur_seq = int(st.get("seq", 0))

    if cur_date != today:
        cur_date = today
        cur_seq = 0
        changed = True
    elif bump:
        cur_seq += 1
        changed = True
    else:
        changed = not SEQ_FILE.is_file()

    bid = _format_id(cur_date, cur_seq)
    if changed:
        SEQ_FILE.write_text(
            json.dumps({"date": cur_date, "seq": cur_seq, "build_id": bid}, indent=2) + "\n",
            encoding="utf-8",
        )
    return bid


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Show or bump the daily YYMMDD[A-Z] build ID")
    ap.add_argument("--bump", action="store_true", help="Advance today's build letter (A->B->...)")
    ap.add_argument("--build-id", type=str, default=None, help="Validate and echo an explicit build ID")
    args = ap.parse_args()
    print(resolve_build_id(explicit=args.build_id, bump=args.bump))
