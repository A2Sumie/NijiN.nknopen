#!/usr/bin/env python3
"""gen_golden.py — 生成黄金字节向量，口径对齐 wire 实录（真机 USB/PTP 抓包）。

复算:  NKNOPEN_WIRE=/path/to/wire-record python3 scripts/gen_golden.py
产物:  internal/verify/data/golden.json（embed 进自测）+ testdata/golden.json（同份副本）

两类向量（source 字段）:
  * wire —— 真实抓包里逐事务的容器原字节（URB bulk 流重组，不经任何编码器）：
      command / response 容器整段 hex；data 容器只落 12B 头 + payload_len
      （载荷是机身数据，不入库）。
      这是权威口径：0x94xx = 5 参数 [area, addr/记录号, len, flags, 0]、
      0x94xx 响应 = 32B [0x2001,0,0,0,0]、标准 op 响应 = 12B 裸 OK。
  * ctor —— 静态数据集（opcode_dataset.json）调用点 pushes 的容器编码，覆盖
      wire 未出现的 opcode；hex 由本脚本的 Python 参考编码器独立产生，
      用于 Go 侧容器编解码逐字节对照。

NKNOPEN_WIRE 目录需含 urbs.jsonl（逐 URB data hex）与 ptp_sessions.jsonl（事务视图）。
"""
from __future__ import annotations

import json
import os
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parents[1]
WIRE = pathlib.Path(os.environ.get("NKNOPEN_WIRE", ""))
DATASET = HERE / "internal/verify/data/opcode_dataset.json"
OUT = HERE / "internal/verify/data/golden.json"
OUT_COPY = HERE / "testdata" / "golden.json"

WIRE_OPCODES = {0x94ff, 0x94fd, 0x1014, 0x1015}  # wire 实录里出现的 opcode

# ---------------- 参考编码器（独立实现，仅用于 ctor 向量） ----------------


def encode(code: int, trans_id: int, params: list[int], ptype: int = 1,
           payload: bytes = b"") -> bytes:
    body = b"".join(struct.pack("<I", p) for p in params) if ptype in (1, 3) else payload
    return struct.pack("<IHHI", 12 + len(body), ptype, code, trans_id) + body


# ---------------- wire 原字节重组（URB bulk 流） ----------------


def reassemble(urbs_path: pathlib.Path) -> list[dict]:
    streams: dict[tuple[int, int], list[tuple[int, bytes]]] = {}
    for line in urbs_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        u = json.loads(line)
        if u["transfer"] != 3 or not u["data"]:
            continue
        streams.setdefault((u["device"], u["endpoint"]), []).append(
            (u["frame"], bytes.fromhex(u["data"])))

    containers = []
    for (dev, ep), chunks in streams.items():
        buf = b""
        start = None
        for frame, d in chunks:
            if not d:
                continue
            if not buf:
                start = frame
            buf += d
            while len(buf) >= 12:
                length, ctype, code, tid = struct.unpack_from("<IHHI", buf, 0)
                if length < 12 or length > 1 << 24:
                    buf = buf[1:]
                    continue
                if len(buf) < length:
                    break
                blob = buf[:length]
                buf = buf[length:]
                containers.append(dict(device=dev, ep=ep, frame=start, length=length,
                                       type=ctype, code=code, tid=tid, raw=blob))
                if buf:
                    start = frame
    containers.sort(key=lambda c: (c["frame"], c["type"]))
    return containers


def wire_vectors(containers: list[dict]) -> list[dict]:
    out = []
    for c in containers:
        if c["type"] == 1:  # Command
            nparam = (c["length"] - 12) // 4
            params = list(struct.unpack_from("<%dI" % nparam, c["raw"], 12))
            out.append({"kind": "command", "source": "wire", "frame": c["frame"],
                        "code": c["code"], "trans_id": c["tid"], "params": params,
                        "hex": c["raw"].hex(), "source_site": "wire f%d" % c["frame"]})
        elif c["type"] == 3:  # Response
            nparam = (c["length"] - 12) // 4
            params = list(struct.unpack_from("<%dI" % nparam, c["raw"], 12))
            out.append({"kind": "response", "source": "wire", "frame": c["frame"],
                        "code": c["code"], "trans_id": c["tid"], "params": params,
                        "hex": c["raw"].hex(), "source_site": "wire f%d" % c["frame"]})
        elif c["type"] == 2:  # Data：只落 12B 头 + 载荷长度（载荷=机身数据，不入库）
            out.append({"kind": "data", "source": "wire", "frame": c["frame"],
                        "code": c["code"], "trans_id": c["tid"], "params": [],
                        "payload_len": c["length"] - 12,
                        "hex": c["raw"][:12].hex(), "source_site": "wire f%d" % c["frame"]})
    return out


def ctor_vectors() -> list[dict]:
    data = json.loads(DATASET.read_text(encoding="utf-8"))
    out = []
    for op in sorted(data["opcodes"], key=lambda s: int(s, 16)):
        code = int(op, 16)
        if code in WIRE_OPCODES:
            continue  # wire 向量已覆盖（参数形以 wire 为准）
        for i, cs in enumerate(data["opcodes"][op]):
            pushes = [int(p, 16) for p in cs.get("pushes", [])]
            tid = 0x11 + i
            out.append({"kind": "command", "source": "ctor", "frame": 0,
                        "code": code, "trans_id": tid, "params": pushes,
                        "hex": encode(code, tid, pushes).hex(),
                        "source_site": cs.get("site", "")})
    # 标准 PTP 会话族（规格形，wire 未出现）
    for code, params in ((0x1002, [1]), (0x1003, [1]), (0x1001, [])):
        out.append({"kind": "command", "source": "ctor", "frame": 0, "code": code,
                    "trans_id": 7, "params": params,
                    "hex": encode(code, 7, params).hex(), "source_site": "ptp-spec"})
    return out


def main() -> int:
    if not WIRE.exists() or not (WIRE / "urbs.jsonl").exists():
        print("NKNOPEN_WIRE 未设置或其中无 urbs.jsonl", file=sys.stderr)
        return 2
    containers = reassemble(WIRE / "urbs.jsonl")
    wire = wire_vectors(containers)
    ctor = ctor_vectors()
    vectors = wire + ctor

    sessions = [json.loads(l) for l in
                (WIRE / "ptp_sessions.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    payload = {
        "generator": "scripts/gen_golden.py",
        "reference": "wire record (URB bulk reassembly) + opcode_dataset.json ctor shapes",
        "note": "wire 向量 = 真实抓包容器原字节（data 只落 12B 头 + payload_len，载荷不入库）；"
                "ctor 向量 = 静态数据集调用点的容器编码（Python 参考编码器）",
        "vectors": vectors,
        "counts": {
            "containers": len(vectors),
            "wire_command": sum(1 for v in vectors if v["source"] == "wire" and v["kind"] == "command"),
            "wire_response": sum(1 for v in vectors if v["source"] == "wire" and v["kind"] == "response"),
            "wire_data": sum(1 for v in vectors if v["source"] == "wire" and v["kind"] == "data"),
            "ctor": len(ctor),
            "transactions": len(sessions),
        },
    }
    text = json.dumps(payload, indent=1, ensure_ascii=False) + "\n"
    OUT.write_text(text, encoding="utf-8")
    OUT_COPY.parent.mkdir(parents=True, exist_ok=True)
    OUT_COPY.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({len(vectors)} vectors: "
          f"{payload['counts']['wire_command']} cmd / {payload['counts']['wire_response']} resp / "
          f"{payload['counts']['wire_data']} data / {len(ctor)} ctor)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
