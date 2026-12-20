#!/usr/bin/env python3
"""Small stdlib-only client for the loopback ptpd test daemon."""
from __future__ import annotations

import argparse
import json
import urllib.request

BASE = "http://127.0.0.1:17863"


def call(base: str, path: str, payload: dict | None = None) -> dict:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(base + path, data=data)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=60) as response:
        return json.load(response)


def number(text: str) -> int:
    return int(text, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=BASE, help="ptpd base URL")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("health", "devices", "device-props", "info", "stop"):
        sub.add_parser(name)
    session = sub.add_parser("session")
    session.add_argument("action", choices=("open", "close"))
    area = sub.add_parser("area")
    area.add_argument("action", choices=("open", "close"))
    read = sub.add_parser("read")
    read.add_argument("opcode", help="0x1001, 0x1014, 0x1015 or 0x94ff")
    read.add_argument("--params", default="", help="comma-separated integer words")
    read.add_argument("--size", type=number, default=0, help="read bytes; 0 uses device size")
    read.add_argument("--no-maint", action="store_true", help="do not auto-enable 0xf001")
    addr_read = sub.add_parser("addr-read")
    addr_read.add_argument("addr", help="64-bit virtual address (e.g. 0x0a02808000)")
    addr_read.add_argument("--size", type=number, default=64, help="byte count")
    addr_read.add_argument("--allow-mmio", action="store_true", help="allow SC2007 MMIO window")
    args = parser.parse_args()

    if args.command == "health":
        out = call(args.base, "/health")
    elif args.command == "devices":
        out = call(args.base, "/devices")
    elif args.command == "device-props":
        out = call(args.base, "/device-props")
    elif args.command == "info":
        out = call(args.base, "/get-device-info", {})
    elif args.command == "stop":
        out = call(args.base, "/shutdown", {})
    elif args.command == "session":
        out = call(args.base, "/session", {"open": args.action == "open"})
    elif args.command == "area":
        out = call(args.base, "/area", {"open": args.action == "open"})
    elif args.command == "addr-read":
        out = call(args.base, "/addr-read", {
            "addr": args.addr,
            "size": args.size,
            "allowMMIO": args.allow_mmio,
        })
    else:
        params = [number(x.strip()) for x in args.params.split(",") if x.strip()]
        out = call(args.base, "/read", {
            "opcode": args.opcode,
            "params": params,
            "readSize": args.size,
            "noMaint": args.no_maint,
        })
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
