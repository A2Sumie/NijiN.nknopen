#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 nknopen contributors
"""Dynamic end-to-end verification of nknboot inside NijiN.z8-qemu.

Verifies all 8 dynamic QEMU scenarios plus all 10 EXPEED 7 model SAPP builds:
  Scenario 1: Fail-safe boot with missing NKNREC.TXT + fault-safe DWC3 probe
              (0 NOR erases/programs, clean non-blocking exit).
  Scenario 2: Wrong SHA-256 negative gate + in-guest NKNS v1 14-step self-test
              (including BootFW/tail DANGER_BLOCKED and EL3 fault-trapped MEM_READ).
  Scenario 3: Positive offline card-only EG unbrick (strips 2B CRC-16-XMODEM
              trailer, erases & programs EG units 22..24, verifies Z8_NOR stderr
              logs + independent host QMP pmemsave bit-exact proof).
  Scenario 4: LIVE HOST-TO-QEMU NKNS v1 END-TO-END TEST over Unix socket chardev
              with NKNLIVE.TXT, executing the real compiled Go host CLI (`nknopen
              sapp --port unix://...`) for `hello`, `status`, `nor-hash`,
              `nand-info`, `mem-read` (valid + EL3 fault trap), `backup`,
              `card-backup` (0x0042), and clean `EXIT_SERVER` shutdown.
  Scenario 5: Zero-USB autonomous FAT32 SD backup (`NKNBKP.TXT -> NKNBKP.DON`)
              with bit-exact file + FAT1==FAT2 verification.
  Scenario 6: Patched Generic CFB read-only SAPP (`disc=0x09`) safety lockout.
  Scenario 7: SDHCI + exFAT full read/write/rename (`NKNBKP.TXT -> NKNBKP.DON`)
              formatted with macOS `/sbin/newfs_exfat` and verified before &
              after QEMU with `/sbin/fsck_exfat -n` (exit 0) + bit-exact files.
  Scenario 8: Real SC2007 DWC PCIe Gen3 + NVMe 1.4 CFexpress cold-init + exFAT
              (single-card, NO SDHCI card attached; 32 KiB clusters exercising
              NVMe PRP lists, `NKNBKP.TXT -> NKNBKP.DON`, clean `nvme_cfe_shutdown()`,
              QMP `pcie-dbi-state`, and `/sbin/fsck_exfat -n` exit 0).
  10-Profile Check: Builds all 10 EXPEED 7 profiles (7 known + 3 generic RO,
              with ZR/generic-cfb-lo linked at 0x800200000) via `build.py --all-models`
              and verifies every image with `nknopen sapp verify-sapp` + `gen-custom`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import build as nkn_build  # noqa: E402

DEFAULT_QEMU_V3 = pathlib.Path(
    os.environ.get("Z8_QEMU_BIN", "") or str(REPO_ROOT / "qemu" / "build-v3" / "qemu-system-aarch64")
)
DEFAULT_QEMU_V2 = pathlib.Path(
    str(REPO_ROOT / "qemu" / "build-v2" / "qemu-system-aarch64")
)
QEMU_BIN = DEFAULT_QEMU_V3 if DEFAULT_QEMU_V3.is_file() else DEFAULT_QEMU_V2

STRICT_HW_FAULT_KEYS = (
    "clock_gate_faults",
    "clut_locked_reads",
    "clut_locked_writes",
    "grch1_overlap_faults",
    "grch1_oob_rejects",
    "grch1_align_rejects",
    "grch1_reset_hazard_faults",
    "grch1_dma_rejects",
    "grch1_format_conflicts",
    "scaler_rejects",
    "dma_rejects",
    "snor_xip_faults",
    "usb0_quirk_faults",
    "tenc_oob_faults",
    "af_roi_oob_faults",
    "coproc_faults",
    "pipe0_overlap_faults",
)


def query_hw_fault_state_opt(qmp: QmpClient) -> dict | None:
    try:
        val = qmp.cmd("qom-get", {"path": "/machine", "property": "hw-fault-state"})
    except RuntimeError:
        return None
    if isinstance(val, dict):
        return val
    return json.loads(str(val))


def assert_clean_qemu_faults(
    label: str,
    stderr_text: str,
    hw_faults: dict | None = None,
    *,
    allow_hw_keys: tuple[str, ...] = (),
) -> None:
    """Fail loudly if QEMU reported any strict hardware fault tag or counter."""
    bad_tags = (
        "Z8_UNKNOWN",
        "Z8_CLOCK_GATE_FAULT",
        "Z8_DMA_REJECT",
        "Z8_DISP_REJECT",
        "Z8_DISP_GRCH_REJECT",
        "Z8_GRAPHICS_REJECT",
        "Z8_SNOR_XIP_FAULT",
        "Z8_WATCHDOG_POWER_CUTOFF",
    )
    hits: list[str] = []
    for line in stderr_text.splitlines():
        s = line.strip()
        if any(s.startswith(tag) for tag in bad_tags):
            hits.append(s[:200])
            if len(hits) >= 5:
                break
    assert not hits, f"{label}: unexpected QEMU fault tag(s) on stderr: {hits}"
    if hw_faults is not None:
        allowed = set(allow_hw_keys)
        bad_hw = [
            f"{k}={hw_faults[k]}"
            for k in STRICT_HW_FAULT_KEYS
            if k not in allowed and int(hw_faults.get(k, 0) or 0) > 0
        ]
        assert not bad_hw, (
            f"{label}: non-zero hw-fault-state counters {bad_hw} "
            f"(last_addr={hw_faults.get('last_fault_addr')}, "
            f"reason={hw_faults.get('last_fault_reason')!r})"
        )
SAPP_LOAD_ADDR = 0x840200000
SNOR_WIN_BASE = 0x40000000
SNOR_SIZE = 128 * 1024 * 1024
SNOR_BOOT_END = 0x00160000
SNOR_EG_START = 0x00160000
SNOR_EG_END = 0x05980000
SNOR_TAIL_SIZE = SNOR_SIZE - SNOR_EG_END


def crc16_xmodem(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def det_bytes(seed: int, length: int) -> bytes:
    """Generate deterministic non-trivial bytes quickly using SHA-256 CTR."""
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha256(struct.pack("<QQ", seed, ctr)).digest())
        ctr += 1
    return bytes(out[:length])


def encode_83(name: str) -> bytes:
    parts = name.upper().split(".")
    if len(parts) == 1:
        stem, ext = parts[0], ""
    elif len(parts) == 2:
        stem, ext = parts
    else:
        raise ValueError(f"Not a valid 8.3 name: {name}")
    if not (1 <= len(stem) <= 8) or len(ext) > 3:
        raise ValueError(f"Not a valid 8.3 name: {name}")
    return (stem.ljust(8) + ext.ljust(3)).encode("ascii")


def _fat_short_checksum(name11: bytes) -> int:
    s = 0
    for b in name11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _encode_vfat_entries(fname: str, alias_idx: int) -> tuple[bytes, bytes]:
    """Return (lfn_prefix_bytes, short_name11). Emits standard VFAT LFN entries
    whenever fname is not a strict uppercase 8.3 filename (e.g. key.json)."""
    parts = fname.split(".")
    strict_83 = (
        len(parts) <= 2
        and fname == fname.upper()
        and 1 <= len(parts[0]) <= 8
        and (len(parts) == 1 or len(parts[1]) <= 3)
        and all(32 <= ord(c) < 127 for c in fname)
    )
    if strict_83:
        return b"", encode_83(fname)

    up_stem = "".join(c for c in parts[0].upper() if c.isalnum() or c == "_")
    up_ext = "".join(c for c in (parts[1].upper() if len(parts) > 1 else "") if c.isalnum() or c == "_")[:3]
    tilde = f"~{alias_idx}"
    short_stem = (up_stem[: 8 - len(tilde)] + tilde).ljust(8)
    name11 = (short_stem + up_ext.ljust(3)).encode("ascii")
    csum = _fat_short_checksum(name11)

    units = [ord(c) for c in fname]
    if len(units) % 13 != 0:
        units.append(0x0000)
        while len(units) % 13 != 0:
            units.append(0xFFFF)
    n_lfn = len(units) // 13
    offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
    lfn = bytearray()
    for seq in range(n_lfn, 0, -1):
        ent = bytearray(32)
        ent[0] = (0x40 if seq == n_lfn else 0x00) | seq
        ent[11] = 0x0F
        ent[12] = 0x00
        ent[13] = csum
        chunk = units[(seq - 1) * 13 : seq * 13]
        for idx, ch in enumerate(chunk):
            struct.pack_into("<H", ent, offs[idx], ch)
        lfn.extend(ent)
    return bytes(lfn), name11


def make_fat32_sd_image(path: pathlib.Path, files: dict[str, bytes]) -> None:
    """Build a standards-compliant 64 MiB (power-of-2) MBR Entry 0 + FAT32 raw disk image."""
    part_lba = 2048
    total_secs = 131072  # 64 MiB (power-of-2 required by QEMU sd-card)
    part_secs = total_secs - part_lba
    rsvd_secs = 32
    num_fats = 2
    fat_sz = 1024        # 1024 * 128 = 131072 FAT32 entries (> part_secs)
    sec_per_clus = 1
    root_clus = 2

    fat_start = part_lba + rsvd_secs
    data_start = fat_start + num_fats * fat_sz

    fat = [0] * (fat_sz * 128)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    fat[root_clus] = 0x0FFFFFFF

    next_clus = 3
    dir_entries = bytearray()
    cluster_data: dict[int, bytes] = {}

    for alias_idx, (fname, content) in enumerate(files.items(), 1):
        lfn_bytes, name11 = _encode_vfat_entries(fname, alias_idx)
        fsize = len(content)
        if fsize == 0:
            first_clus = 0
        else:
            first_clus = next_clus
            n_clus = (fsize + 511) // 512
            for i in range(n_clus):
                c = first_clus + i
                fat[c] = (c + 1) if (i + 1 < n_clus) else 0x0FFFFFFF
                chunk = content[i * 512 : (i + 1) * 512]
                cluster_data[c] = chunk.ljust(512, b"\x00")
            next_clus += n_clus

        ent = bytearray(32)
        ent[0:11] = name11
        ent[11] = 0x20  # Archive
        struct.pack_into("<H", ent, 20, (first_clus >> 16) & 0xFFFF)
        struct.pack_into("<H", ent, 26, first_clus & 0xFFFF)
        struct.pack_into("<I", ent, 28, fsize)
        dir_entries.extend(lfn_bytes)
        dir_entries.extend(ent)

    if len(dir_entries) > 512:
        raise ValueError("Test root directory exceeds single cluster")
    cluster_data[root_clus] = bytes(dir_entries).ljust(512, b"\x00")

    with path.open("wb") as f:
        f.truncate(total_secs * 512)

        mbr = bytearray(512)
        struct.pack_into(
            "<BBBBBBBBII",
            mbr,
            0x1BE,
            0x80,
            0x00, 0x02, 0x00,
            0x0C,
            0xFE, 0xFF, 0xFF,
            part_lba,
            part_secs,
        )
        mbr[510] = 0x55
        mbr[511] = 0xAA
        f.seek(0)
        f.write(mbr)

        bpb = bytearray(512)
        bpb[0:3] = b"\xEB\x58\x90"
        bpb[3:11] = b"NKNOPEN "
        struct.pack_into("<H", bpb, 11, 512)
        bpb[13] = sec_per_clus
        struct.pack_into("<H", bpb, 14, rsvd_secs)
        bpb[16] = num_fats
        struct.pack_into("<H", bpb, 17, 0)
        bpb[21] = 0xF8
        struct.pack_into("<H", bpb, 22, 0)
        struct.pack_into("<I", bpb, 28, part_lba)
        struct.pack_into("<I", bpb, 32, part_secs)
        struct.pack_into("<I", bpb, 36, fat_sz)
        struct.pack_into("<I", bpb, 44, root_clus)
        struct.pack_into("<H", bpb, 48, 1)
        struct.pack_into("<H", bpb, 50, 6)
        bpb[66] = 0x29
        struct.pack_into("<I", bpb, 67, 0x20260008)
        bpb[71:82] = b"NKNREC_TEST"
        bpb[82:90] = b"FAT32   "
        bpb[510] = 0x55
        bpb[511] = 0xAA
        f.seek(part_lba * 512)
        f.write(bpb)

        fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
        for copy_idx in range(num_fats):
            f.seek((fat_start + copy_idx * fat_sz) * 512)
            f.write(fat_bytes)

        for clus, data in cluster_data.items():
            lba = data_start + (clus - 2) * sec_per_clus
            f.seek(lba * 512)
            f.write(data)


def read_fat32_root_files(path: pathlib.Path) -> tuple[dict[str, bytes], bool]:
    """Parse MBR Entry 0 + FAT32 image, verify FAT1 == FAT2, and extract all root 8.3 files."""
    raw = path.read_bytes()
    assert raw[510:512] == b"\x55\xAA", "Missing MBR signature"
    part_lba = struct.unpack_from("<I", raw, 0x1BE + 8)[0]
    bpb_off = part_lba * 512
    assert raw[bpb_off + 510 : bpb_off + 512] == b"\x55\xAA", "Missing FAT32 BPB signature"
    bytes_per_sec = struct.unpack_from("<H", raw, bpb_off + 11)[0]
    sec_per_clus = raw[bpb_off + 13]
    rsvd_secs = struct.unpack_from("<H", raw, bpb_off + 14)[0]
    num_fats = raw[bpb_off + 16]
    fat_sz = struct.unpack_from("<I", raw, bpb_off + 36)[0]
    root_clus = struct.unpack_from("<I", raw, bpb_off + 44)[0]
    assert bytes_per_sec == 512 and sec_per_clus >= 1 and num_fats >= 2

    fat1_off = (part_lba + rsvd_secs) * 512
    fat2_off = (part_lba + rsvd_secs + fat_sz) * 512
    fat_bytes = fat_sz * 512
    fat1 = raw[fat1_off : fat1_off + fat_bytes]
    fat2 = raw[fat2_off : fat2_off + fat_bytes]
    fats_equal = (fat1 == fat2)

    data_start = part_lba + rsvd_secs + num_fats * fat_sz
    clus_bytes = sec_per_clus * 512

    def next_clus(c: int) -> int:
        return struct.unpack_from("<I", fat1, c * 4)[0] & 0x0FFFFFFF

    def read_chain(start_c: int, max_len: int | None = None) -> bytes:
        if start_c < 2:
            return b""
        out = bytearray()
        c = start_c
        seen: set[int] = set()
        while 2 <= c < 0x0FFFFFF8:
            assert c not in seen, f"FAT32 cluster loop at {c}"
            seen.add(c)
            off = (data_start + (c - 2) * sec_per_clus) * 512
            out.extend(raw[off : off + clus_bytes])
            if max_len is not None and len(out) >= max_len:
                break
            c = next_clus(c)
        return bytes(out[:max_len] if max_len is not None else out)

    files: dict[str, bytes] = {}

    def walk_dir(dir_clus: int, prefix: str = "") -> None:
        dir_data = read_chain(dir_clus)
        for pos in range(0, len(dir_data), 32):
            ent = dir_data[pos : pos + 32]
            if len(ent) < 32 or ent[0] == 0x00:
                break
            if ent[0] == 0xE5:
                continue
            attr = ent[11]
            if attr == 0x0F or (attr & 0x08) != 0:
                continue
            stem = ent[0:8].decode("ascii", "replace").rstrip(" ")
            ext = ent[8:11].decode("ascii", "replace").rstrip(" ")
            fname = f"{stem}.{ext}" if ext else stem
            first_c = (struct.unpack_from("<H", ent, 20)[0] << 16) | struct.unpack_from("<H", ent, 26)[0]
            if (attr & 0x10) != 0:
                if fname not in (".", "..") and first_c >= 2:
                    walk_dir(first_c, f"{prefix}{fname}/")
                continue
            fsize = struct.unpack_from("<I", ent, 28)[0]
            data = read_chain(first_c, fsize)
            rel = f"{prefix}{fname}"
            files[rel] = data
            if prefix and fname not in files:
                files[fname] = data

    walk_dir(root_clus)
    return files, fats_equal


def exfat_name_hash(name: str) -> int:
    h = 0
    for ch in name.upper():
        for b in ch.encode("utf-16-le"):
            h = (((h & 1) << 15) | (h >> 1)) + b
            h &= 0xFFFF
    return h


def exfat_entry_set_checksum(entries: bytes) -> int:
    ck = 0
    for i, b in enumerate(entries):
        if i in (2, 3):
            continue
        ck = (((ck & 1) << 15) | (ck >> 1)) + b
        ck &= 0xFFFF
    return ck


def _attach_mbr_disk_image(path: pathlib.Path) -> tuple[str, str]:
    att = subprocess.run(
        [
            "hdiutil",
            "attach",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-nomount",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    lines = [ln.strip() for ln in att.stdout.splitlines() if ln.strip()]
    assert lines, f"Empty hdiutil attach output for {path}"
    base_dev = lines[0].split()[0]
    part_dev = None
    for ln in lines[1:]:
        tok = ln.split()[0]
        if tok.startswith(base_dev + "s"):
            part_dev = tok
            break
    assert part_dev is not None, f"No MBR partition slice discovered for {path}: {lines}"
    return base_dev, part_dev


def fsck_exfat_mbr_image(path: pathlib.Path) -> str:
    """Run macOS `/sbin/fsck_exfat -n` on MBR Entry 0 partition slice; assert exit 0."""
    base_dev, part_dev = _attach_mbr_disk_image(path)
    try:
        part_rdev = part_dev.replace("/dev/disk", "/dev/rdisk")
        proc = subprocess.run(
            ["/sbin/fsck_exfat", "-n", part_rdev],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"/sbin/fsck_exfat -n failed on {path} (rc={proc.returncode})\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        assert "appears to be OK" in proc.stdout, (
            f"Unexpected fsck_exfat output:\n{proc.stdout}\n{proc.stderr}"
        )
        return proc.stdout
    finally:
        subprocess.run(
            ["hdiutil", "detach", base_dev],
            capture_output=True,
            text=True,
            check=True,
        )


def make_exfat_disk_image(
    path: pathlib.Path,
    files: dict[str, bytes],
    sec_per_clus: int = 8,
    volume_label: str = "NKNEXFAT",
    use_no_fat_chain: bool = True,
    total_mib: int = 64,
) -> None:
    """Create an MBR Entry 0 (0x07) + real macOS `/sbin/newfs_exfat` disk image,
    inject root files, and validate with `/sbin/fsck_exfat -n` before returning."""
    part_lba = 2048
    total_secs = total_mib * 2048  # 512B sectors
    part_secs = total_secs - part_lba

    with path.open("wb") as f:
        f.truncate(total_secs * 512)
        mbr = bytearray(512)
        struct.pack_into(
            "<BBBBBBBBII",
            mbr,
            0x1BE,
            0x80,
            0x00, 0x02, 0x00,
            0x07,  # exFAT / IFS
            0xFE, 0xFF, 0xFF,
            part_lba,
            part_secs,
        )
        mbr[510] = 0x55
        mbr[511] = 0xAA
        f.seek(0)
        f.write(mbr)

    base_dev, part_dev = _attach_mbr_disk_image(path)
    try:
        part_rdev = part_dev.replace("/dev/disk", "/dev/rdisk")
        subprocess.run(
            ["/sbin/newfs_exfat", "-c", str(sec_per_clus), "-v", volume_label, part_rdev],
            capture_output=True,
            text=True,
            check=True,
        )
    finally:
        subprocess.run(
            ["hdiutil", "detach", base_dev],
            capture_output=True,
            text=True,
            check=True,
        )

    if files:
        raw = bytearray(path.read_bytes())
        vbr_off = part_lba * 512
        assert raw[vbr_off + 3 : vbr_off + 11] == b"EXFAT   "
        fat_off = struct.unpack_from("<I", raw, vbr_off + 80)[0]
        heap_off = struct.unpack_from("<I", raw, vbr_off + 88)[0]
        clus_cnt = struct.unpack_from("<I", raw, vbr_off + 92)[0]
        root_clus = struct.unpack_from("<I", raw, vbr_off + 96)[0]
        bps = 1 << raw[vbr_off + 108]
        spc = 1 << raw[vbr_off + 109]
        assert bps == 512
        clus_bytes = bps * spc

        def clus_off(c: int) -> int:
            return (part_lba + heap_off + (c - 2) * spc) * 512

        def fat_entry_off(c: int) -> int:
            return (part_lba + fat_off) * 512 + c * 4

        root_o = clus_off(root_clus)
        bm_clus = None
        free_slot = None
        for idx in range(clus_bytes // 32):
            ent = raw[root_o + idx * 32 : root_o + (idx + 1) * 32]
            if ent[0] == 0x81:
                bm_clus = struct.unpack_from("<I", ent, 20)[0]
            if ent[0] == 0x00:
                free_slot = idx
                break
        assert bm_clus is not None and free_slot is not None
        bm_o = clus_off(bm_clus)

        def alloc_contiguous(n_clus: int) -> int:
            run_start = -1
            run_len = 0
            for bit in range(clus_cnt):
                used = (raw[bm_o + (bit >> 3)] & (1 << (bit & 7))) != 0
                if not used:
                    if run_start < 0:
                        run_start = bit
                    run_len += 1
                    if run_len == n_clus:
                        for k in range(n_clus):
                            b = run_start + k
                            raw[bm_o + (b >> 3)] |= 1 << (b & 7)
                            if not use_no_fat_chain:
                                c = b + 2
                                nxt = (c + 1) if (k + 1 < n_clus) else 0xFFFFFFFF
                                struct.pack_into("<I", raw, fat_entry_off(c), nxt)
                        return run_start + 2
                else:
                    run_start = -1
                    run_len = 0
            raise RuntimeError(f"No {n_clus} contiguous free exFAT clusters")

        for fname, content in files.items():
            assert 1 <= len(fname) <= 15, f"Expected <=15-char exFAT filename: {fname}"
            fsize = len(content)
            if fsize == 0:
                first_c = 0
                sec_flags = 0x01
            else:
                n_clus = (fsize + clus_bytes - 1) // clus_bytes
                first_c = alloc_contiguous(n_clus)
                sec_flags = 0x03 if use_no_fat_chain else 0x01
                for k in range(n_clus):
                    chunk = content[k * clus_bytes : (k + 1) * clus_bytes]
                    co = clus_off(first_c + k)
                    raw[co : co + clus_bytes] = chunk.ljust(clus_bytes, b"\x00")

            ent96 = bytearray(96)
            ent96[0] = 0x85
            ent96[1] = 2
            struct.pack_into("<H", ent96, 4, 0x0020)
            ts = ((2026 - 1980) << 25) | (1 << 21) | (1 << 16)
            struct.pack_into("<III", ent96, 8, ts, ts, ts)
            ent96[32] = 0xC0
            ent96[33] = sec_flags
            ent96[35] = len(fname)
            struct.pack_into("<H", ent96, 36, exfat_name_hash(fname))
            struct.pack_into("<Q", ent96, 40, fsize)
            struct.pack_into("<I", ent96, 52, first_c)
            struct.pack_into("<Q", ent96, 56, fsize)
            ent96[64] = 0xC1
            ent96[65] = 0x00
            for i, ch in enumerate(fname.upper()):
                struct.pack_into("<H", ent96, 66 + i * 2, ord(ch))
            struct.pack_into("<H", ent96, 2, exfat_entry_set_checksum(bytes(ent96)))
            raw[root_o + free_slot * 32 : root_o + (free_slot + 3) * 32] = ent96
            free_slot += 3

        path.write_bytes(bytes(raw))

    fsck_exfat_mbr_image(path)


def read_exfat_root_files(path: pathlib.Path) -> dict[str, bytes]:
    """Parse MBR Entry 0 (0x07) + exFAT image, validate checksums & Allocation Bitmap,
    and extract all root files."""
    raw = path.read_bytes()
    assert raw[510:512] == b"\x55\xAA", "Missing MBR signature"
    ptype = raw[0x1BE + 4]
    assert ptype == 0x07, f"Expected MBR Entry 0 type 0x07, got 0x{ptype:02x}"
    part_lba = struct.unpack_from("<I", raw, 0x1BE + 8)[0]
    vbr_off = part_lba * 512
    assert raw[vbr_off + 3 : vbr_off + 11] == b"EXFAT   ", "Missing EXFAT VBR magic"
    assert raw[vbr_off + 510 : vbr_off + 512] == b"\x55\xAA", "Missing EXFAT VBR signature"

    fat_off = struct.unpack_from("<I", raw, vbr_off + 80)[0]
    fat_len = struct.unpack_from("<I", raw, vbr_off + 84)[0]
    heap_off = struct.unpack_from("<I", raw, vbr_off + 88)[0]
    clus_cnt = struct.unpack_from("<I", raw, vbr_off + 92)[0]
    root_clus = struct.unpack_from("<I", raw, vbr_off + 96)[0]
    vol_flags = struct.unpack_from("<H", raw, vbr_off + 106)[0]
    bps = 1 << raw[vbr_off + 108]
    spc = 1 << raw[vbr_off + 109]
    num_fats = raw[vbr_off + 110]
    assert bps == 512 and spc >= 1 and 1 <= num_fats <= 2

    active_fat = (vol_flags & 1) if num_fats == 2 else 0
    fat_base = (part_lba + fat_off + active_fat * fat_len) * 512
    clus_bytes = bps * spc

    def clus_off(c: int) -> int:
        return (part_lba + heap_off + (c - 2) * spc) * 512

    def next_clus(c: int) -> int:
        return struct.unpack_from("<I", raw, fat_base + c * 4)[0]

    def read_chain(start_c: int, no_fat_chain: bool, length: int | None, bm: bytes | None = None) -> bytes:
        if start_c < 2:
            return b""
        out = bytearray()
        c = start_c
        seen: set[int] = set()
        need_clus = None if length is None else (length + clus_bytes - 1) // clus_bytes
        while 2 <= c < 0xFFFFFFF8:
            assert c not in seen, f"exFAT cluster loop at {c}"
            seen.add(c)
            if bm is not None:
                bit = c - 2
                assert 0 <= bit < clus_cnt, f"Cluster {c} out of range"
                assert (bm[bit >> 3] & (1 << (bit & 7))) != 0, (
                    f"Cluster {c} not marked allocated in exFAT Allocation Bitmap!"
                )
            co = clus_off(c)
            out.extend(raw[co : co + clus_bytes])
            if need_clus is not None and len(seen) >= need_clus:
                break
            c = (c + 1) if no_fat_chain else next_clus(c)
        return bytes(out[:length] if length is not None else out)

    root_data = read_chain(root_clus, no_fat_chain=False, length=None)
    bm_clus = None
    bm_len = None
    for pos in range(0, len(root_data), 32):
        ent = root_data[pos : pos + 32]
        if ent[0] == 0x00:
            break
        if ent[0] == 0x81 and (bm_clus is None or (ent[1] & 1) == active_fat):
            bm_clus = struct.unpack_from("<I", ent, 20)[0]
            bm_len = struct.unpack_from("<Q", ent, 24)[0]
    assert bm_clus is not None and bm_len is not None, "Missing exFAT Allocation Bitmap entry"
    bm_data = read_chain(bm_clus, no_fat_chain=True, length=bm_len)

    files: dict[str, bytes] = {}

    def walk_exfat_dir(dir_data: bytes, prefix: str = "") -> None:
        pos = 0
        while pos + 32 <= len(dir_data):
            ent = dir_data[pos : pos + 32]
            if ent[0] == 0x00:
                break
            if ent[0] != 0x85:
                pos += 32
                continue
            sec_cnt = ent[1]
            set_bytes = dir_data[pos : pos + (1 + sec_cnt) * 32]
            assert len(set_bytes) == (1 + sec_cnt) * 32
            got_ck = struct.unpack_from("<H", set_bytes, 2)[0]
            exp_ck = exfat_entry_set_checksum(set_bytes)
            assert got_ck == exp_ck, f"exFAT entry set checksum mismatch: got=0x{got_ck:04x} exp=0x{exp_ck:04x}"
            attrs = struct.unpack_from("<H", set_bytes, 4)[0]
            e1 = set_bytes[32:64]
            assert e1[0] == 0xC0
            no_fat_chain = (e1[1] & 0x02) != 0
            name_len = e1[3]
            got_nh = struct.unpack_from("<H", e1, 4)[0]
            first_c = struct.unpack_from("<I", e1, 20)[0]
            data_len = struct.unpack_from("<Q", e1, 24)[0]
            chars: list[str] = []
            for s in range(2, 1 + sec_cnt):
                es = set_bytes[s * 32 : (s + 1) * 32]
                assert es[0] == 0xC1
                for k in range(15):
                    if len(chars) >= name_len:
                        break
                    chars.append(chr(struct.unpack_from("<H", es, 2 + k * 2)[0]))
            fname = "".join(chars)
            assert got_nh == exfat_name_hash(fname), (
                f"exFAT NameHash mismatch for {fname}: got=0x{got_nh:04x} exp=0x{exfat_name_hash(fname):04x}"
            )
            if (attrs & 0x10) != 0:
                if first_c >= 2:
                    sub_data = read_chain(first_c, no_fat_chain, data_len if data_len else None, bm=bm_data)
                    walk_exfat_dir(sub_data, f"{prefix}{fname}/")
            else:
                data = read_chain(first_c, no_fat_chain, data_len, bm=bm_data)
                rel = f"{prefix}{fname}"
                files[rel] = data
                if prefix and fname not in files:
                    files[fname] = data
            pos += (1 + sec_cnt) * 32

    walk_exfat_dir(root_data)
    return files


def make_snor_fixture(path: pathlib.Path) -> tuple[bytes, bytes, int, int]:
    """Build a 128 MiB SNOR image with BootFW, corrupted EG, and calibration tail."""
    boot_data = det_bytes(0xB0070001, SNOR_BOOT_END)
    corrupt_eg = b"\xDE\xAD\xBE\xEF" * (0x40000 // 4)
    tail_sample = det_bytes(0xCA11B001, 0x20000)

    boot_crc = zlib.crc32(boot_data) & 0xFFFFFFFF
    tail_crc = zlib.crc32(tail_sample)
    ff_chunk = b"\xFF" * (1024 * 1024)
    rem = SNOR_TAIL_SIZE - len(tail_sample)
    while rem > 0:
        n = min(rem, len(ff_chunk))
        tail_crc = zlib.crc32(ff_chunk[:n], tail_crc)
        rem -= n
    tail_crc &= 0xFFFFFFFF

    with path.open("wb") as f:
        for _ in range(128):
            f.write(ff_chunk)
        f.seek(0)
        f.write(boot_data)
        f.seek(SNOR_EG_START)
        f.write(corrupt_eg)
        f.seek(SNOR_EG_END)
        f.write(tail_sample)

    return boot_data, tail_sample, boot_crc, tail_crc


def make_nand_nisi_fixture(path: pathlib.Path) -> bytes:
    """Create a 4-page NISI volume image for sc2007_exs_nand ANAND FTL auto-format."""
    data = bytearray(4 * 2048)
    data[0:4] = b"NISI"
    data[4:16] = b"_NKNBOOT_Z8_"
    data[16:64] = det_bytes(0x4E495349, 48)
    path.write_bytes(bytes(data))
    return bytes(data)


class QmpClient:
    def __init__(self, sock_path: pathlib.Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        deadline = time.monotonic() + 10.0
        while True:
            try:
                self.sock.connect(str(sock_path))
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        self.sock.settimeout(10.0)
        self.f = self.sock.makefile("rwb", buffering=0)
        self._recv_json()
        self.cmd("qmp_capabilities")

    def _recv_json(self) -> dict:
        line = self.f.readline()
        if not line:
            raise RuntimeError("QMP connection closed unexpectedly")
        return json.loads(line.decode("utf-8"))

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        req: dict = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        self.f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            msg = self._recv_json()
            if "event" in msg:
                continue
            if "error" in msg:
                raise RuntimeError(f"QMP {execute} error: {msg['error']}")
            return msg.get("return", {})

    def close(self) -> None:
        try:
            self.f.close()
        finally:
            self.sock.close()


def nkns_encode_frame(flags: int, opcode: int, seq: int, payload: bytes = b"") -> bytes:
    hdr = b"NKNS" + struct.pack("<BBHII", 1, flags, opcode, seq, len(payload)) + payload
    crc = zlib.crc32(hdr) & 0xFFFFFFFF
    return hdr + struct.pack("<I", crc)


def nkns_recv_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    def recv_exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise RuntimeError("EOF while reading NKNS frame from QEMU socket")
            buf.extend(chunk)
        return bytes(buf)

    hdr = recv_exact(16)
    assert hdr[0:4] == b"NKNS", f"Bad NKNS magic: {hdr[0:4]!r}"
    ver, flags, opcode, seq, plen = struct.unpack("<BBHII", hdr[4:16])
    assert ver == 1, f"Bad NKNS version: {ver}"
    body_crc = recv_exact(plen + 4)
    payload = body_crc[:plen]
    got_crc = struct.unpack("<I", body_crc[plen:])[0]
    exp_crc = zlib.crc32(hdr + payload) & 0xFFFFFFFF
    assert got_crc == exp_crc, f"NKNS CRC mismatch: got=0x{got_crc:08x} exp=0x{exp_crc:08x}"
    return flags, opcode, seq, payload


def find_or_build_host_cli(tmpdir: pathlib.Path) -> pathlib.Path:
    """Build fresh Go nknopen CLI into tmpdir (fallback to dist/nknopen-macos)."""
    go_bin = shutil.which("go")
    if go_bin:
        built = tmpdir / "nknopen-host-cli"
        subprocess.run(
            [go_bin, "build", "-o", str(built), "./cmd/nknopen"],
            cwd=str(REPO_ROOT),
            check=True,
        )
        return built
    dist_bin = REPO_ROOT / "dist" / "nknopen-macos"
    if dist_bin.is_file() and os.access(dist_bin, os.X_OK):
        return dist_bin
    raise FileNotFoundError("Neither 'go' toolchain nor dist/nknopen-macos found")


def run_host_cli(
    cli_bin: pathlib.Path,
    args: list[str],
    expect_rc: int = 0,
    timeout_s: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(cli_bin), *args],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != expect_rc:
        raise RuntimeError(
            f"Host CLI {args} exited rc={proc.returncode} (expected {expect_rc})\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def run_qemu_scenario(
    name: str,
    sapp_bin: pathlib.Path,
    snor_img: pathlib.Path,
    nand_img: pathlib.Path,
    sd_img: pathlib.Path | None,
    tmpdir: pathlib.Path,
    dump_ranges: list[tuple[str, int, int]] | None = None,
    nvme_img: pathlib.Path | None = None,
    qmp_props: list[tuple[str, str]] | None = None,
    timeout_s: float = 30.0,
) -> tuple[str, str, dict[str, bytes]]:
    qmp_sock = tmpdir / f"{name}.qmp.sock"
    if qmp_sock.exists():
        qmp_sock.unlink()

    mach_opts = (
        f"nikon-z8,profile=full-4core,nor-model=on,"
        f"snor-image={snor_img},nand-fixture=on,nand-nisi-image={nand_img}"
    )
    if nvme_img is not None:
        mach_opts += (
            ",pcie-empty-fixture=on,pcie-link-diagnostic-mask=4,"
            "pcie-dbi-model=on,pcie-ram-dma-input=on,pcie-image-ram-dma-input=on"
        )

    cmd = [
        str(QEMU_BIN),
        "-M",
        mach_opts,
        "-m", "1G",
        "-display", "none",
        "-serial", "none",
        "-monitor", "none",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
    ]
    if sd_img is not None:
        cmd.extend([
            "-drive", f"id=sd0,if=none,format=raw,file={sd_img}",
            "-device", "sd-card,drive=sd0",
        ])
    if nvme_img is not None:
        cmd.extend([
            "-drive", f"id=cfe0,if=none,format=raw,file={nvme_img}",
            "-device", "nvme,drive=cfe0,serial=NKNOPEN_CFE,bus=dw-pcie,addr=0",
        ])
    cmd.extend([
        "-device", f"loader,file={sapp_bin},addr=0x{SAPP_LOAD_ADDR:x},force-raw=on",
        "-device", f"loader,addr=0x{SAPP_LOAD_ADDR:x},cpu-num=0",
    ])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    assert proc.stdout is not None and proc.stderr is not None

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    done_seen = False
    deadline = time.monotonic() + timeout_s

    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)

    try:
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([proc.stdout, proc.stderr], [], [], 0.05)
            for stream in rlist:
                chunk = stream.read(65536)
                if chunk:
                    if stream is proc.stdout:
                        stdout_buf.extend(chunk)
                    else:
                        stderr_buf.extend(chunk)
            if b"NKNBOOT:DONE" in stdout_buf:
                idx = stdout_buf.find(b"NKNBOOT:DONE")
                if b"\n" in stdout_buf[idx:]:
                    done_seen = True
                    break
            if b"NKNBOOT:PANIC" in stdout_buf:
                done_seen = True
                break
            if proc.poll() is not None:
                break

        dumped: dict[str, bytes] = {}
        if done_seen and qmp_sock.exists():
            qmp = QmpClient(qmp_sock)
            try:
                qmp.cmd("stop")
                if dump_ranges:
                    for tag, phys_addr, size in dump_ranges:
                        dump_file = tmpdir / f"{name}_{tag}.dump"
                        qmp.cmd(
                            "pmemsave",
                            {"val": phys_addr, "size": size, "filename": str(dump_file)},
                        )
                        dumped[tag] = dump_file.read_bytes()
                if qmp_props:
                    for obj_path, prop_name in qmp_props:
                        val = qmp.cmd("qom-get", {"path": obj_path, "property": prop_name})
                        dumped[f"qom:{prop_name}"] = (
                            val.encode("utf-8")
                            if isinstance(val, str)
                            else json.dumps(val).encode("utf-8")
                        )
                hw_faults = query_hw_fault_state_opt(qmp)
                if hw_faults is not None:
                    dumped["qom:hw-fault-state"] = json.dumps(hw_faults).encode("utf-8")
                qmp.cmd("quit")
            finally:
                qmp.close()
        else:
            proc.terminate()

        try:
            rem_out, rem_err = proc.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            rem_out, rem_err = proc.communicate()
        if rem_out:
            stdout_buf.extend(rem_out)
        if rem_err:
            stderr_buf.extend(rem_err)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    if not done_seen:
        raise RuntimeError(
            f"Scenario '{name}' timed out or exited before NKNBOOT:DONE.\n"
            f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}\n"
            f"STDERR:\n{stderr_buf.decode('utf-8', 'replace')}"
        )

    stderr_text = stderr_buf.decode("utf-8", "replace")
    hw_faults = (
        json.loads(dumped["qom:hw-fault-state"].decode("utf-8"))
        if "qom:hw-fault-state" in dumped
        else None
    )
    assert_clean_qemu_faults(name, stderr_text, hw_faults)
    return (
        stdout_buf.decode("utf-8", "replace"),
        stderr_text,
        dumped,
    )


def run_scenario_4_live_host_to_qemu(
    sapp_bin: pathlib.Path,
    snor_img: pathlib.Path,
    nand_img: pathlib.Path,
    boot_data: bytes,
    nand_data: bytes,
    boot_crc: int,
    tail_crc: int,
    cli_bin: pathlib.Path,
    tmpdir: pathlib.Path,
) -> str:
    """Scenario 4: Boot live nknboot in QEMU with Unix socket chardev + NKNLIVE.TXT
    and drive real Go host CLI (`nknopen sapp --port unix://...`) end-to-end."""
    sd4 = tmpdir / "sd_live.raw"
    make_fat32_sd_image(sd4, {"NKNLIVE.TXT": b"TRANSPORT=SEMIHOST\n"})

    # Keep Unix socket path short (< 104 chars on macOS AF_UNIX limit).
    live_sock = pathlib.Path(tempfile.gettempdir()) / f"nknlive_{os.getpid()}.sock"
    qmp_sock = pathlib.Path(tempfile.gettempdir()) / f"nknlive_{os.getpid()}.qmp"
    for p in (live_sock, qmp_sock):
        if p.exists():
            p.unlink()

    cmd = [
        str(QEMU_BIN),
        "-M",
        (
            f"nikon-z8,profile=full-4core,nor-model=on,"
            f"snor-image={snor_img},nand-fixture=on,nand-nisi-image={nand_img},"
            f"watchdog-timeout-ms=0"
        ),
        "-m", "1G",
        "-display", "none",
        "-serial", "none",
        "-monitor", "none",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-chardev", f"socket,id=nkns,path={live_sock},server=on,wait=off",
        "-semihosting-config", "enable=on,target=native,chardev=nkns",
        "-drive", f"id=sd0,if=none,format=raw,file={sd4}",
        "-device", "sd-card,drive=sd0",
        "-device", f"loader,file={sapp_bin},addr=0x{SAPP_LOAD_ADDR:x},force-raw=on",
        "-device", f"loader,addr=0x{SAPP_LOAD_ADDR:x},cpu-num=0",
    ]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    assert proc.stdout is not None and proc.stderr is not None
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)

    stdout_buf = bytearray()
    stderr_buf = bytearray()

    def drain_streams(wait_s: float = 0.02) -> None:
        rlist, _, _ = select.select([proc.stdout, proc.stderr], [], [], wait_s)
        for stream in rlist:
            chunk = stream.read(65536)
            if chunk:
                if stream is proc.stdout:
                    stdout_buf.extend(chunk)
                else:
                    stderr_buf.extend(chunk)

    boot_sha = hashlib.sha256(boot_data).hexdigest()
    port_arg = f"unix://{live_sock}"

    try:
        # Wait until nknboot announces live NKNS v1 service ready on UART0 stdout.
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            drain_streams(0.05)
            if b"NKNBOOT:LIVE transport=semihost" in stdout_buf and live_sock.exists():
                break
            if b"NKNBOOT:PANIC" in stdout_buf or proc.poll() is not None:
                raise RuntimeError(
                    f"Scenario 4 QEMU exited/panicked before LIVE ready:\n"
                    f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}\n"
                    f"STDERR:\n{stderr_buf.decode('utf-8', 'replace')}"
                )
        else:
            raise RuntimeError(
                f"Scenario 4 timed out waiting for NKNBOOT:LIVE:\n"
                f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}\n"
                f"STDERR:\n{stderr_buf.decode('utf-8', 'replace')}"
            )

        print("\n=== Scenario 4 (LIVE Host Go CLI <-> QEMU EL3 nknboot over Unix Socket) ===")

        # 4.1 HELLO
        r_hello = run_host_cli(cli_bin, ["sapp", "--port", port_arg, "hello"])
        print("[host -> qemu] hello:")
        for ln in r_hello.stdout.strip().splitlines():
            print(f"  {ln}")
        assert "Model:      Z8 (disc=0x02)" in r_hello.stdout
        assert "QualLevel:  1 (qemu)" in r_hello.stdout
        assert "BuildTag:   z8 build " in r_hello.stdout
        assert "NOR:        size=0x8000000 unit=0x10000 boot_end=0x160000 eg_end=0x5980000" in r_hello.stdout
        assert "NAND:       blocks=1024 ppb=64 (65536 phys pages)" in r_hello.stdout

        # 4.2 STATUS
        r_status = run_host_cli(cli_bin, ["sapp", "--port", port_arg, "status"])
        print("[host -> qemu] status:")
        for ln in r_status.stdout.strip().splitlines():
            print(f"  {ln}")
        assert f"BootCRC32:   0x{boot_crc:08x}" in r_status.stdout
        assert "NORErases:   0" in r_status.stdout
        assert "NORPrograms: 0" in r_status.stdout
        assert "CardReady:   true" in r_status.stdout
        assert "NANDReady:   true" in r_status.stdout

        # 4.3 NOR_HASH (full 1.4 MiB BootFW region)
        r_hash = run_host_cli(cli_bin, ["sapp", "--port", port_arg, "nor-hash", "0", f"0x{SNOR_BOOT_END:x}"])
        print(f"[host -> qemu] nor-hash: {r_hash.stdout.strip()}")
        assert f"crc32=0x{boot_crc:08x}" in r_hash.stdout
        assert f"sha256={boot_sha}" in r_hash.stdout

        # 4.4 NAND_INFO
        r_nand = run_host_cli(cli_bin, ["sapp", "--port", port_arg, "nand-info"])
        print("[host -> qemu] nand-info:")
        for ln in r_nand.stdout.strip().splitlines():
            print(f"  {ln}")
        assert "Mounted:      true" in r_nand.stdout
        assert "TotalBlocks:  1024" in r_nand.stdout
        assert 'NISIMagic:    "NISI"' in r_nand.stdout

        # 4.5 MEM_READ valid (SNOR XIP 0x40000000, 16 bytes)
        r_mem = run_host_cli(cli_bin, ["sapp", "--port", port_arg, "mem-read", "0x40000000", "16"])
        print("[host -> qemu] mem-read valid (0x40000000, 16B):")
        for ln in r_mem.stdout.strip().splitlines():
            print(f"  {ln}")
        assert "OK MEM_READ 0x0040000000 (16B)" in r_mem.stdout
        assert boot_data[:16].hex() in r_mem.stdout

        # 4.6 MEM_READ unmapped physical address 0x50000000 -> live EL3 fault trap (no crash!)
        r_fault = run_host_cli(
            cli_bin, ["sapp", "--port", port_arg, "mem-read", "0x50000000", "4"], expect_rc=1
        )
        print(f"[host -> qemu] mem-read fault-trap (0x50000000): {r_fault.stderr.strip()}")
        assert "FAR=0x0000000050000000" in r_fault.stderr
        assert "ESR=0x" in r_fault.stderr

        # 4.7 LIVE BACKUP (NOR 64 KiB + 8 phys NAND pages + 4 logical NISI NAND pages)
        backup_dir = tmpdir / "live_backup"
        r_bak = run_host_cli(
            cli_bin,
            [
                "sapp", "--port", port_arg, "backup",
                "--nor-bytes", "65536",
                "--nand-pages", "8",
                "--nand-logical-pages", "4",
                str(backup_dir),
            ],
            timeout_s=60.0,
        )
        print("[host -> qemu] backup:")
        for ln in r_bak.stdout.strip().splitlines():
            print(f"  {ln}")
        assert "qual=qemu" in r_bak.stdout

        man = json.loads((backup_dir / "backup_manifest.json").read_text(encoding="utf-8"))
        assert man["model"] == "Z8"
        assert man["qual_level"] == 1 and man["qual_label"] == "qemu"
        assert man["boot_crc32"] == f"0x{boot_crc:08x}"
        assert man["boot_sha256"] == boot_sha
        assert man["tail_crc32"] == f"0x{tail_crc:08x}"
        assert man["nand_mounted"] is True
        assert man["nand_nisi_magic"] == "NISI"
        assert len(man["files"]) == 3

        nor_dump = (backup_dir / "nor_full.bin").read_bytes()
        assert nor_dump == boot_data[:65536], "Live backup nor_full.bin mismatch!"

        phys_dump = (backup_dir / "nand_phys.bin").read_bytes()
        assert len(phys_dump) == 8 * 2112
        assert phys_dump[:32] == b".__ANAND_DEVICE_DRIVER_SIG_TJ__."
        assert phys_dump[2048 + 1] == 8

        log_dump = (backup_dir / "nand_logical.bin").read_bytes()
        assert log_dump == nand_data, "Live backup nand_logical.bin != NISI fixture!"
        print("  [VERIFY] backup_manifest.json + nor_full.bin (64 KiB) + nand_phys.bin (8 pages) + nand_logical.bin (8 KiB NISI) bit-exact match!")

        # 4.7b LIVE CARD_BACKUP (0x0042): command camera to write NAND+NOR+NKNBKP.LOG directly to FAT32 SD card!
        r_cb = run_host_cli(
            cli_bin,
            [
                "sapp", "--port", port_arg, "card-backup",
                "--scope", "all",
                "--nor-bytes", "65536",
                "--nand-pages", "8",
            ],
            timeout_s=60.0,
        )
        print("[host -> qemu] card-backup (0x0042 -> camera FAT32 SD):")
        for ln in r_cb.stdout.strip().splitlines():
            print(f"  {ln}")
        assert "OK camera SD card backup complete" in r_cb.stdout
        assert "NAND_PHY.BIN  pages=8" in r_cb.stdout
        assert "NAND_LOG.BIN  pages=4" in r_cb.stdout
        assert "NOR_FULL.BIN  bytes=65536" in r_cb.stdout

        # 4.8 Clean EXIT_SERVER (opcode 0x0003) -> verify graceful server termination
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10.0)
        s.connect(str(live_sock))
        try:
            s.sendall(nkns_encode_frame(0, 0x0003, 99, b""))
            rflags, rop, rseq, rpay = nkns_recv_frame(s)
            assert (rflags & 0x01) != 0 and (rflags & 0x02) == 0
            assert rop == 0x0003 and rseq == 99 and len(rpay) == 4
        finally:
            s.close()

        done_deadline = time.monotonic() + 10.0
        while time.monotonic() < done_deadline:
            drain_streams(0.05)
            idx = stdout_buf.find(b"NKNBOOT:DONE")
            if idx != -1 and b"\n" in stdout_buf[idx:]:
                break
        assert b"NKNBOOT:LIVE_EXIT rc=0" in stdout_buf
        assert b"NKNBOOT:DONE erases=0 programs=0" in stdout_buf
        print("  [VERIFY] EXIT_SERVER cleanly exited live loop -> NKNBOOT:DONE erases=0 programs=0")

        hw_faults4 = None
        if qmp_sock.exists():
            qmp = QmpClient(qmp_sock)
            try:
                hw_faults4 = query_hw_fault_state_opt(qmp)
                qmp.cmd("quit")
            finally:
                qmp.close()
        proc.communicate(timeout=5.0)
        assert_clean_qemu_faults(
            "scenario_4_live", stderr_buf.decode("utf-8", "replace"), hw_faults4
        )

        # Independently parse FAT32 SD card image after QEMU exit to verify 0x0042 outputs!
        sd4_files, sd4_fats_eq = read_fat32_root_files(sd4)
        assert sd4_fats_eq, "Scenario 4 FAT1 != FAT2 after CARD_BACKUP!"
        assert sd4_files["NAND_PHY.BIN"] == phys_dump, "SD NAND_PHY.BIN != USB phys_dump!"
        assert sd4_files["NAND_LOG.BIN"] == nand_data, "SD NAND_LOG.BIN != NISI fixture!"
        assert sd4_files["NOR_FULL.BIN"] == boot_data[:65536], "SD NOR_FULL.BIN != boot_data[:65536]!"
        assert b"STATUS=OK\n" in sd4_files["NKNBKP.LOG"], f"Bad NKNBKP.LOG: {sd4_files['NKNBKP.LOG']!r}"
        print("  [VERIFY] Online CARD_BACKUP (0x0042) FAT32 SD files bit-exact + FAT1 == FAT2!")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for p in (live_sock, qmp_sock):
            if p.exists():
                p.unlink()

    return stdout_buf.decode("utf-8", "replace")


def run_scenario_9_lcd_keypad_power(
    sapp_bin: pathlib.Path,
    snor_img: pathlib.Path,
    nand_img: pathlib.Path,
    boot_crc: int,
    tail_crc: int,
    tmpdir: pathlib.Path,
) -> None:
    """Scenario 9: Verify SC2007 DISP 1024x682 framebuffer PNG rendering,
    live EX2070 D-pad + command-dial + OK menu execution, and physical
    power-switch OFF clean shutdown in NijiN.z8-qemu."""
    sd9 = tmpdir / "sd_ui.raw"
    make_fat32_sd_image(sd9, {"NKNUI.TXT": b"1\n"})

    qmp_sock = pathlib.Path(tempfile.gettempdir()) / f"nknui_{os.getpid()}.qmp"
    if qmp_sock.exists():
        qmp_sock.unlink()

    screenshot_dir = os.environ.get("NKNBOOT_SCREENSHOT_DIR")
    out_dir = pathlib.Path(screenshot_dir) if screenshot_dir else tmpdir
    out_dir.mkdir(parents=True, exist_ok=True)
    png_home = out_dir / "nknboot_ui_home.png"
    png_verify = out_dir / "nknboot_ui_verify.png"
    for p in (png_home, png_verify):
        if p.exists():
            p.unlink()

    cmd = [
        str(QEMU_BIN),
        "-M",
        (
            f"nikon-z8,profile=full-4core,nor-model=on,"
            f"snor-image={snor_img},nand-fixture=on,nand-nisi-image={nand_img},"
            f"watchdog-timeout-ms=0"
        ),
        "-m", "1G",
        "-display", "none",
        "-serial", "none",
        "-monitor", "none",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-drive", f"id=sd0,if=none,format=raw,file={sd9}",
        "-device", "sd-card,drive=sd0",
        "-device", f"loader,file={sapp_bin},addr=0x{SAPP_LOAD_ADDR:x},force-raw=on",
        "-device", f"loader,addr=0x{SAPP_LOAD_ADDR:x},cpu-num=0",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    assert proc.stdout is not None and proc.stderr is not None
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)

    stdout_buf = bytearray()
    stderr_buf = bytearray()

    def drain(wait_s: float = 0.03) -> None:
        rlist, _, _ = select.select([proc.stdout, proc.stderr], [], [], wait_s)
        for stream in rlist:
            chunk = stream.read(65536)
            if chunk:
                if stream is proc.stdout:
                    stdout_buf.extend(chunk)
                else:
                    stderr_buf.extend(chunk)

    def wait_for(token: bytes, timeout_s: float = 15.0) -> None:
        dl = time.monotonic() + timeout_s
        while time.monotonic() < dl:
            drain(0.03)
            if token in stdout_buf:
                return
            if b"NKNBOOT:PANIC" in stdout_buf or proc.poll() is not None:
                raise RuntimeError(
                    f"Scenario 9 aborted waiting for {token!r}:\n"
                    f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}\n"
                    f"STDERR:\n{stderr_buf.decode('utf-8', 'replace')}"
                )
        raise RuntimeError(
            f"Scenario 9 timed out waiting for {token!r}:\n"
            f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}\n"
            f"STDERR:\n{stderr_buf.decode('utf-8', 'replace')}"
        )

    try:
        wait_for(b"NKNBOOT:UI interactive_enter\n", timeout_s=20.0)
        qmp = QmpClient(qmp_sock)
        try:
            # Wait for initial EX2070 switch scan report AND at least 1 DISP scanout frame.
            dl = time.monotonic() + 10.0
            disp_state: dict = {}
            mcu_state: dict = {}
            while time.monotonic() < dl:
                drain(0.02)
                disp_state = json.loads(
                    qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"})
                )
                mcu_state = json.loads(
                    qmp.cmd("qom-get", {"path": "/machine", "property": "ex2070-state"})
                )
                if disp_state.get("frames", 0) >= 1 and mcu_state.get("switch_reports", 0) >= 1:
                    break
                time.sleep(0.05)

            assert disp_state.get("frames", 0) >= 1, f"DISP never scanned a frame: {disp_state}"
            assert disp_state["width"] == 1024 and disp_state["height"] == 682, f"Unexpected DISP size: {disp_state}"
            assert mcu_state.get("switch_reports", 0) >= 1, f"EX2070 initial switch scan missing: {mcu_state}"

            # Allow 2 scanout frames after initial EX2070 switch report so top strip reflects PWR: ON.
            home_target = disp_state["frames"] + 2
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                drain(0.02)
                cur_disp = json.loads(
                    qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"})
                )
                if cur_disp.get("frames", 0) >= home_target:
                    disp_state = cur_disp
                    break
                time.sleep(0.04)

            # Dump initial on-camera home UI screenshot via QEMU SC2007 DISP scanout!
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_home)})
            assert png_home.is_file() and png_home.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # Navigate down 2 steps via D-pad 'down' and 3 steps via main command dial -> item 5 (6. Verify BootFW & Tail)
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "down"})
            wait_for(b"NKNBOOT:UI select=1\n")
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "none"})
            time.sleep(0.05)

            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "down"})
            wait_for(b"NKNBOOT:UI select=2\n")
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "none"})
            time.sleep(0.05)

            for idx in (3, 4, 5, 6, 7):
                qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
                wait_for(f"NKNBOOT:UI select={idx}\n".encode("ascii"))

            # Press OK to toggle index 7: RED Allow Patching WITHOUT Backup bar
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "ok"})
            wait_for(b"NKNBOOT:UI allow_no_backup=1\n", timeout_s=15.0)
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "none"})

            # Wait for at least two fresh DISP scanout frames AFTER verify_ok completes!
            after_verify = json.loads(
                qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"})
            )
            target_frames = after_verify.get("frames", 0) + 2
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                drain(0.02)
                cur_disp = json.loads(
                    qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"})
                )
                if cur_disp.get("frames", 0) >= target_frames:
                    disp_state = cur_disp
                    break
                time.sleep(0.04)

            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_verify)})
            assert png_verify.is_file() and png_verify.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
            assert png_verify.read_bytes() != png_home.read_bytes(), "UI screenshot did not update after navigation & verify!"

            # Flip physical main power switch to OFF -> verify clean shutdown sequence!
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-main-switch", "value": False})
            wait_for(b"NKNBOOT:POWEROFF reason=switch_off hw_pin=0\n", timeout_s=10.0)
            wait_for(b"NKNBOOT:DONE erases=0 programs=0\n", timeout_s=10.0)
            hw_faults9 = query_hw_fault_state_opt(qmp)
            qmp.cmd("quit")
        finally:
            qmp.close()

        proc.communicate(timeout=5.0)
        assert_clean_qemu_faults(
            "scenario_9_lcd_ui", stderr_buf.decode("utf-8", "replace"), hw_faults9
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if qmp_sock.exists():
            qmp_sock.unlink()

    out_s = stdout_buf.decode("utf-8", "replace")
    print("\n=== Scenario 9 (Z8 SC2007 DISP 1024x682 UI + EX2070 Keypad/Dial + Power-Switch Clean Shutdown) ===")
    print(out_s.strip())
    assert "NKNBOOT:DISP ready 1024x682" in out_s
    assert "NKNBOOT:KEYPAD ready" in out_s
    assert "NKNBOOT:UI select=1" in out_s
    assert "NKNBOOT:UI select=2" in out_s
    assert "NKNBOOT:UI select=3" in out_s
    assert "NKNBOOT:UI select=5" in out_s
    assert "NKNBOOT:UI select=6" in out_s
    assert "NKNBOOT:UI select=7" in out_s
    assert "NKNBOOT:UI allow_no_backup=1" in out_s
    assert "NKNBOOT:POWEROFF reason=switch_off hw_pin=0" in out_s
    assert "NKNBOOT:DONE erases=0 programs=0" in out_s
    print(
        f"  [VERIFY] SC2007 DISP 1024x682 PNG scanout ({png_home.stat().st_size}B -> {png_verify.stat().st_size}B) "
        f"+ EX2070 D-pad/dial/OK + physical power-switch OFF clean shutdown PASS!"
    )


def make_synthetic_legacy_nikon_pkg(
    t1: bytes,
    t2: bytes,
    t3: bytes,
    modules: list[tuple[str, bytes]],
) -> bytes:
    """Build a synthetic encrypted legacy Nikon .bin container (32B header + 32B
    spaces + encrypted directory + CRC-16-tagged modules + 16B outer trailer).
    Zero Nikon firmware bytes and zero real key bytes are used."""
    assert len(t1) == 256 and len(t2) == 256 and len(t3) == 256
    hdr = det_bytes(0x9A010001, 0x20)
    dir_size = 48 + 32 * len(modules)
    body = bytearray(b" " * 32)
    body.extend(struct.pack(">II", len(modules), dir_size))
    body.extend(b"\x00" * 8)

    mod_blobs: list[bytes] = []
    cur_off = dir_size
    for name, payload in modules:
        nm_b = name.encode("ascii")
        assert len(nm_b) <= 16
        mod_crc = crc16_xmodem(payload)
        blob = payload + struct.pack(">H", mod_crc)
        body.extend(nm_b.ljust(16, b"\x00"))
        body.extend(struct.pack(">II", cur_off, len(blob)))
        body.extend(b"\x00" * 8)
        mod_blobs.append(blob)
        cur_off += len(blob)

    for blob in mod_blobs:
        body.extend(blob)

    pkg_crc = crc16_xmodem(bytes(body))
    body.extend(struct.pack(">H", pkg_crc))
    body.extend(b"\x00" * 14)

    enc = bytearray(hdr)
    enc.extend(body[:0x20])
    for i in range(0x20, len(body)):
        enc.append(body[i] ^ t1[i & 0xFF] ^ t2[(i >> 8) & 0xFF] ^ t3[(i >> 16) & 0xFF])
    return bytes(enc)


def make_synthetic_key_json(t1: bytes, t2: bytes, t3: bytes) -> bytes:
    obj = {
        "scheme": "synthetic-test-xor",
        "body_offset": 32,
        "period_bytes": 16777216,
        "T1": t1.hex(),
        "T2": t2.hex(),
        "T3": t3.hex(),
        "self_check": {
            "T1": hashlib.sha256(t1).hexdigest(),
            "T2": hashlib.sha256(t2).hexdigest(),
            "T3": hashlib.sha256(t3).hexdigest(),
        },
    }
    return (json.dumps(obj, indent=2) + "\n").encode("utf-8")


def run_scenario_10_official_pkg_auto_consume(
    sapp_bin: pathlib.Path,
    snor_img: pathlib.Path,
    nand_img: pathlib.Path,
    boot_data: bytes,
    tail_sample: bytes,
    boot_crc: int,
    tail_crc: int,
    eg_payload_bytes: bytes,
    eg_payload_sha: str,
    eg_payload_crc: int,
    tmpdir: pathlib.Path,
) -> None:
    """Scenario 10: End-to-end official legacy Nikon .bin auto-consume in nknboot:
    10a) Missing key.json rejected safely (0 NOR writes)
    10b) Wrong model (Z9 eg1990 on Z8) rejected safely (0 NOR writes)
    10c) 1-bit corrupted encrypted .bin rejected safely (0 NOR writes)
    10d) Positive FAT32 VFAT LFN key.json + ACTION=FLASH_PKG auto-discover + QMP NOR proof
    10e) Positive exFAT zero-NKNREC.TXT on-camera LCD UI direct .BIN flash + QMP NOR proof + screenshot
    """
    t1 = det_bytes(0x71000001, 256)
    t2 = det_bytes(0x72000002, 256)
    t3 = det_bytes(0x73000003, 256)
    key_json_bytes = make_synthetic_key_json(t1, t2, t3)

    li_payload = b"NISI" + det_bytes(0x11207001, 4092)
    z8_pkg = make_synthetic_legacy_nikon_pkg(
        t1, t2, t3,
        [("eg2070_031200.bi", eg_payload_bytes), ("li2070_031200.bi", li_payload)],
    )
    z9_pkg = make_synthetic_legacy_nikon_pkg(
        t1, t2, t3,
        [("eg1990_053200.bi", eg_payload_bytes), ("li1990_053200.bi", li_payload)],
    )
    z8_corrupt = bytearray(z8_pkg)
    z8_corrupt[0x500] ^= 0x01
    z8_corrupt_bytes = bytes(z8_corrupt)

    cfg_auto_pkg = b"NKNREC=1\nMODEL=Z8\nACTION=FLASH_PKG\n"

    # 10a: Missing key.json
    sd10a = tmpdir / "sd10a_nokey.raw"
    make_fat32_sd_image(sd10a, {"NKNREC.TXT": cfg_auto_pkg, "Z_8_0312.bin": z8_pkg})
    out10a, err10a, _ = run_qemu_scenario("s10a_nokey", sapp_bin, snor_img, nand_img, sd10a, tmpdir)
    assert "NKNREC:ERR reason=fw_key_not_found" in out10a, f"10a failed:\n{out10a}"
    assert "NKNBOOT:DONE erases=0 programs=0" in out10a
    assert "Z8_NOR media" not in err10a

    # 10b: Wrong model (Z9 eg1990 on Z8)
    sd10b = tmpdir / "sd10b_wrongmodel.raw"
    make_fat32_sd_image(
        sd10b,
        {"NKNREC.TXT": cfg_auto_pkg, "key.json": key_json_bytes, "Z_9_0532.bin": z9_pkg},
    )
    out10b, err10b, _ = run_qemu_scenario("s10b_wrongmodel", sapp_bin, snor_img, nand_img, sd10b, tmpdir)
    assert "NKNREC:ERR reason=pkg_model_mismatch" in out10b, f"10b failed:\n{out10b}"
    assert "NKNBOOT:DONE erases=0 programs=0" in out10b
    assert "Z8_NOR media" not in err10b

    # 10c: Corrupted 1-bit encrypted .bin
    sd10c = tmpdir / "sd10c_corrupt.raw"
    make_fat32_sd_image(
        sd10c,
        {"NKNREC.TXT": cfg_auto_pkg, "key.json": key_json_bytes, "Z_8_0312.bin": z8_corrupt_bytes},
    )
    out10c, err10c, _ = run_qemu_scenario("s10c_corrupt", sapp_bin, snor_img, nand_img, sd10c, tmpdir)
    assert "NKNREC:ERR reason=pkg_crc_mismatch" in out10c, f"10c failed:\n{out10c}"
    assert "NKNBOOT:DONE erases=0 programs=0" in out10c
    assert "Z8_NOR media" not in err10c

    # 10d: Positive FAT32 VFAT LFN key.json + ACTION=FLASH_PKG auto-discover + QMP NOR proof
    sd10d = tmpdir / "sd10d_pkg_ok.raw"
    make_fat32_sd_image(
        sd10d,
        {"NKNREC.TXT": cfg_auto_pkg, "key.json": key_json_bytes, "Z_8_0312.bin": z8_pkg},
    )
    out10d, err10d, dumps10d = run_qemu_scenario(
        "s10d_pkg_ok",
        sapp_bin,
        snor_img,
        nand_img,
        sd10d,
        tmpdir,
        dump_ranges=[
            ("boot", SNOR_WIN_BASE, SNOR_BOOT_END),
            ("eg", SNOR_WIN_BASE + SNOR_EG_START, 3 * 65536),
            ("tail", SNOR_WIN_BASE + SNOR_EG_END, len(tail_sample)),
        ],
    )
    print("\n=== Scenario 10a-d (Official Nikon .BIN Auto-Consume + VFAT LFN key.json + Safety Gates) ===")
    print(out10d.strip())
    assert "NKNREC:PKG file=Z_8_0312.bin key=key.json mods=2 eg=eg2070_031200.bi" in out10d
    assert "li=li2070_031200.bi li_nisi=1" in out10d
    assert (
        f"NKNREC:OK source=pkg pkg=Z_8_0312.bin mod=eg2070_031200.bi units=3 bytes={len(eg_payload_bytes)} "
        f"boot_crc=0x{boot_crc:08x} tail_crc=0x{tail_crc:08x} eg_crc=0x{eg_payload_crc:08x} sha256={eg_payload_sha}"
    ) in out10d
    assert "NKNBOOT:DONE erases=3 programs=528" in out10d
    expected_eg_3units = eg_payload_bytes + (b"\xFF" * (3 * 65536 - len(eg_payload_bytes)))
    assert dumps10d["boot"] == boot_data, "10d QMP FAILED: BootFW modified!"
    assert dumps10d["tail"] == tail_sample, "10d QMP FAILED: Calibration tail modified!"
    assert dumps10d["eg"] == expected_eg_3units, "10d QMP FAILED: Flashed EG mismatch!"

    # 10e: Zero-NKNREC.TXT interactive LCD UI direct official .BIN flash on exFAT
    sd10e = tmpdir / "sd10e_ui_pkg_exfat.raw"
    make_exfat_disk_image(
        sd10e,
        {"key.json": key_json_bytes, "Z_8_0312.bin": z8_pkg, "NKNUI.TXT": b"1\n"},
        sec_per_clus=8,
        volume_label="NKNPKG",
        use_no_fat_chain=True,
    )
    qmp_sock = pathlib.Path(tempfile.gettempdir()) / f"nknui_pkg_{os.getpid()}.qmp"
    if qmp_sock.exists():
        qmp_sock.unlink()
    screenshot_dir = os.environ.get("NKNBOOT_SCREENSHOT_DIR")
    out_dir = pathlib.Path(screenshot_dir) if screenshot_dir else tmpdir
    out_dir.mkdir(parents=True, exist_ok=True)
    png_pkg = out_dir / "nknboot_ui_pkg.png"
    if png_pkg.exists():
        png_pkg.unlink()

    cmd = [
        str(QEMU_BIN),
        "-M",
        (
            f"nikon-z8,profile=full-4core,nor-model=on,"
            f"snor-image={snor_img},nand-fixture=on,nand-nisi-image={nand_img},"
            f"watchdog-timeout-ms=0"
        ),
        "-m", "1G",
        "-display", "none",
        "-serial", "none",
        "-monitor", "none",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-drive", f"id=sd0,if=none,format=raw,file={sd10e}",
        "-device", "sd-card,drive=sd0",
        "-device", f"loader,file={sapp_bin},addr=0x{SAPP_LOAD_ADDR:x},force-raw=on",
        "-device", f"loader,addr=0x{SAPP_LOAD_ADDR:x},cpu-num=0",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    assert proc.stdout is not None and proc.stderr is not None
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)
    stdout_buf = bytearray()
    stderr_buf = bytearray()

    def drain(wait_s: float = 0.03) -> None:
        rlist, _, _ = select.select([proc.stdout, proc.stderr], [], [], wait_s)
        for stream in rlist:
            chunk = stream.read(65536)
            if chunk:
                if stream is proc.stdout:
                    stdout_buf.extend(chunk)
                else:
                    stderr_buf.extend(chunk)

    def wait_for(token: bytes, timeout_s: float = 20.0) -> None:
        dl = time.monotonic() + timeout_s
        while time.monotonic() < dl:
            drain(0.03)
            if token in stdout_buf:
                return
            if b"NKNBOOT:PANIC" in stdout_buf or proc.poll() is not None:
                raise RuntimeError(
                    f"Scenario 10e aborted waiting for {token!r}:\n"
                    f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}\n"
                    f"STDERR:\n{stderr_buf.decode('utf-8', 'replace')}"
                )
        raise RuntimeError(
            f"Scenario 10e timed out waiting for {token!r}:\n"
            f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}"
        )

    eg_dump_path = tmpdir / "s10e_eg.bin"
    try:
        wait_for(b"NKNBOOT:UI interactive_enter\n", timeout_s=20.0)
        assert b"NKNREC:NONE\n" in stdout_buf, "Idle boot must NOT auto-flash without NKNREC.TXT!"
        qmp = QmpClient(qmp_sock)
        try:
            dl = time.monotonic() + 10.0
            while time.monotonic() < dl:
                drain(0.02)
                st = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
                mc = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "ex2070-state"}))
                if st.get("frames", 0) >= 2 and mc.get("switch_reports", 0) >= 1:
                    break
                time.sleep(0.05)

            # Capture UI screenshot showing detected OfficialPkg: Z_8_0312.bin [KEY]
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_pkg)})
            assert png_pkg.is_file() and png_pkg.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # Navigate to menu item 4 (Firmware .BIN Restore) via 4 dial clicks
            for idx in (1, 2, 3, 4):
                qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
                wait_for(f"NKNBOOT:UI select={idx}\n".encode("ascii"))

            # First OK -> arms 2-step confirmation (must NOT flash yet!)
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "ok"})
            time.sleep(0.08)
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "none"})
            time.sleep(0.08)
            drain(0.02)
            assert b"NKNREC:OK" not in stdout_buf, "Single OK must not bypass two-step confirmation!"

            # Second OK -> executes direct official .BIN flash without NKNREC.TXT!
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "ok"})
            wait_for(b"NKNREC:OK source=pkg pkg=Z_8_0312.BIN mod=eg2070_031200.bi", timeout_s=25.0)
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "none"})

            # Power switch OFF -> clean shutdown + host QMP pmemsave verification
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-main-switch", "value": False})
            wait_for(b"NKNBOOT:DONE erases=3 programs=528\n", timeout_s=10.0)
            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE + SNOR_EG_START, "size": 3 * 65536, "filename": str(eg_dump_path)})
            hw_faults10e = query_hw_fault_state_opt(qmp)
            qmp.cmd("quit")
        finally:
            qmp.close()
        proc.communicate(timeout=5.0)
        assert_clean_qemu_faults(
            "scenario_10e_ui_pkg", stderr_buf.decode("utf-8", "replace"), hw_faults10e
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if qmp_sock.exists():
            qmp_sock.unlink()

    assert eg_dump_path.read_bytes() == expected_eg_3units, "10e QMP FAILED: LCD UI flashed EG mismatch!"
    print(
        "  [VERIFY] 10a(no-key) + 10b(Z9-on-Z8 model guard) + 10c(1-bit corrupt CRC) + "
        "10d(FAT32 VFAT LFN key.json + ACTION=FLASH_PKG QMP bit-exact) + "
        f"10e(exFAT zero-NKNREC.TXT LCD UI 2xOK flash QMP bit-exact + {png_pkg.name}) PASS!"
    )


def run_scenario_11_touch_ui_5flows_and_nand_restore(
    sapp_bin: pathlib.Path,
    nand_img: pathlib.Path,
    eg_file_bytes: bytes,
    eg_payload_bytes: bytes,
    tmpdir: pathlib.Path,
) -> None:
    """Scenario 11: Full 5-flow Z 8 Rear-LCD Recovery UI + EXS_NF ANAND/NISI Restore:
    1) Backup + Install Patch (Z8 3.12): full NOR+NAND backup to NKNDUMP/DUMP0001/
       strictly BEFORE installing 8 KiB Cave #0 ml_stub + 0xD6AFB8 hook (QMP proof)
    2) Uninstall Patch (Stock 8K): restores 0xD6AFB8 -> 0x97D06B72 + zeroes Cave #0
    3) Backup Only (NOR + NAND): creates NKNDUMP/DUMP0002/ with zero NOR writes
    4) Advanced Restore (Select NOR + NAND): opens sub-screen, selects Card Root
       containing EG_STOCK.BIN + alternate NISI NAND_LOG.BIN, restores BOTH NOR EG
       and EXS_NF ANAND/NISI (bad-block-aware format + remount + exact logical CRC)
    5) Captures 3 DISP 1024x682 PNG screenshots (Home, Confirm, Advanced Restore).
    """
    # Build Z 8 v3.12-faithful 128 MiB SNOR fixture (zeroed Cave #0 + Canary, stock 0xD6AFB8 hook).
    snor11 = tmpdir / "snor11_z8_312.raw"
    boot_data = det_bytes(0xB0071101, SNOR_BOOT_END)
    tail_sample = det_bytes(0xCA111101, 0x20000)
    boot_crc = zlib.crc32(boot_data) & 0xFFFFFFFF
    tail_crc = zlib.crc32(tail_sample) & 0xFFFFFFFF
    ff_mb = b"\xFF" * (1024 * 1024)
    rem = SNOR_TAIL_SIZE - len(tail_sample)
    while rem > 0:
        n = min(rem, len(ff_mb))
        tail_crc = zlib.crc32(ff_mb[:n], tail_crc) & 0xFFFFFFFF
        rem -= n

    with snor11.open("wb") as f:
        for _ in range(128):
            f.write(ff_mb)
        f.seek(0)
        f.write(boot_data)
        # Valid AArch64 EG entry word at 0x00160000 (for real NOR_FULL.BIN backup validation)
        f.seek(SNOR_EG_START)
        f.write(struct.pack("<I", 0xD503201F))
        # Cave #0 [0x196000..0x196FFF] & Canary [0x1C0000..0x1C1FFF] = all-0x00
        f.seek(0x00196000)
        f.write(b"\x00" * 4096)
        f.seek(0x001C0000)
        f.write(b"\x00" * 8192)
        # Hook subsector [0xD6A000..0xD6AFFF] with exact Z8 v3.12 stock & guard opcodes
        hook_sec = bytearray(det_bytes(0x0D6A0001, 4096))
        struct.pack_into("<I", hook_sec, 0xFB4, 0x941066CC)
        struct.pack_into("<I", hook_sec, 0xFB8, 0x97D06B72)
        struct.pack_into("<I", hook_sec, 0xFBC, 0xA9417BF3)
        f.seek(0x00D6A000)
        f.write(hook_sec)
        # Official Z8 v3.12 EG firmware version trailer at exact hardware offset 0x04F64950
        f.seek(0x04F64950)
        f.write(b"Ver.03.12.00\x00")
        f.seek(SNOR_EG_END)
        f.write(tail_sample)

    # Synthetic valid AArch64 ML_STUB.BIN (2048 B) + companion ML_STUB.TXT descriptor
    stub_raw = bytearray(det_bytes(0x570B0001, 2048))
    struct.pack_into("<I", stub_raw, 0, 0xD503201F)  # NOP
    stub_bytes = bytes(stub_raw)
    stub_crc = zlib.crc32(stub_bytes) & 0xFFFFFFFF
    stub_desc_bytes = (
        "NKNSTUB=1\nMODEL=Z8\nFW_VER=Ver.03.12.00\nSTUB_FILE=ML_STUB.BIN\n"
        f"STUB_SIZE={len(stub_bytes)}\nSTUB_CRC32=0x{stub_crc:08x}\n"
        "CAVE_OFF=0x00196000\nCANARY_OFF=0x001C0000\nHOOK_OFF=0x00D6AFB8\n"
        "HOOK_STOCK=0x97D06B72\nHOOK_PATCH=0x97D0AC12\n"
        "GUARD_PREV=0x941066CC\nGUARD_NEXT=0xA9417BF3\n"
    ).encode("ascii")
    stub_4k_expected = stub_bytes + (b"\x00" * (4096 - len(stub_bytes)))

    # Distinct alternate NISI image (16 pages = 32 KiB) for Advanced Restore NAND test
    alt_nisi_pages = 16
    alt_nisi = b"NISI" + det_bytes(0xA1700001, alt_nisi_pages * 2048 - 4)
    alt_nisi_crc = zlib.crc32(alt_nisi) & 0xFFFFFFFF

    # 640 MiB sparse exFAT CFexpress NVMe image (fits 2 full NOR+NAND dumps + restore files)
    cfe11 = tmpdir / "cfe11_touch_ui.raw"
    make_exfat_disk_image(
        cfe11,
        {
            "NKNUI.TXT": b"1\n",
            "ML_STUB.BIN": stub_bytes,
            "ML_STUB.TXT": stub_desc_bytes,
            "EG_STOCK.BIN": eg_file_bytes,
            "NAND_LOG.BIN": alt_nisi,
        },
        sec_per_clus=64,
        volume_label="NKNTOUCH",
        use_no_fat_chain=True,
        total_mib=640,
    )

    qmp_sock = pathlib.Path(tempfile.gettempdir()) / f"nknui_s11_{os.getpid()}.qmp"
    if qmp_sock.exists():
        qmp_sock.unlink()
    screenshot_dir = os.environ.get("NKNBOOT_SCREENSHOT_DIR")
    out_dir = pathlib.Path(screenshot_dir) if screenshot_dir else tmpdir
    out_dir.mkdir(parents=True, exist_ok=True)
    png_nobkp = out_dir / "nknboot_s11_home_nobackup.png"
    png_unlocked = out_dir / "nknboot_s11_home_unlocked.png"
    png_confirm = out_dir / "nknboot_s11_confirm.png"
    png_home = out_dir / "nknboot_s11_home_with_backup.png"
    png_adv = out_dir / "nknboot_s11_adv_restore.png"

    cmd = [
        str(QEMU_BIN),
        "-M",
        (
            f"nikon-z8,profile=full-4core,nor-model=on,"
            f"snor-image={snor11},nand-fixture=on,nand-nisi-image={nand_img},"
            f"pcie-empty-fixture=on,pcie-link-diagnostic-mask=4,"
            f"pcie-dbi-model=on,pcie-ram-dma-input=on,pcie-image-ram-dma-input=on,"
            f"watchdog-timeout-ms=0"
        ),
        "-m", "1G",
        "-display", "none",
        "-serial", "none",
        "-monitor", "none",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-drive", f"id=cfe0,if=none,format=raw,file={cfe11}",
        "-device", "nvme,drive=cfe0,serial=NKNTOUCH11,bus=dw-pcie,addr=0",
        "-device", f"loader,file={sapp_bin},addr=0x{SAPP_LOAD_ADDR:x},force-raw=on",
        "-device", f"loader,addr=0x{SAPP_LOAD_ADDR:x},cpu-num=0",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    assert proc.stdout is not None and proc.stderr is not None
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)
    stdout_buf = bytearray()
    stderr_buf = bytearray()

    def drain(wait_s: float = 0.03) -> None:
        rlist, _, _ = select.select([proc.stdout, proc.stderr], [], [], wait_s)
        for stream in rlist:
            chunk = stream.read(65536)
            if chunk:
                if stream is proc.stdout:
                    stdout_buf.extend(chunk)
                else:
                    stderr_buf.extend(chunk)

    def wait_for(token: bytes, timeout_s: float = 90.0, start: int = 0) -> int:
        dl = time.monotonic() + timeout_s
        while time.monotonic() < dl:
            drain(0.03)
            pos = stdout_buf.find(token, start)
            if pos >= 0:
                return pos + len(token)
            if b"NKNBOOT:PANIC" in stdout_buf or proc.poll() is not None:
                raise RuntimeError(
                    f"Scenario 11 aborted waiting for {token!r}:\n"
                    f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}\n"
                    f"STDERR:\n{stderr_buf.decode('utf-8', 'replace')}"
                )
        raise RuntimeError(
            f"Scenario 11 timed out waiting for {token!r} (from offset {start}):\n"
            f"STDOUT:\n{stdout_buf.decode('utf-8', 'replace')}"
        )

    def tap_ok(qmp: QmpClient) -> None:
        qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "ok"})
        time.sleep(0.10)
        qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "none"})
        time.sleep(0.10)

    def wait_frames(qmp: QmpClient, delta: int = 2) -> None:
        st0 = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
        target = st0.get("frames", 0) + delta
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            drain(0.02)
            st1 = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
            if st1.get("frames", 0) >= target:
                return
            time.sleep(0.04)

    cave_after_patch = tmpdir / "s11_cave_patched.bin"
    hook_after_patch = tmpdir / "s11_hook_patched.bin"
    cave_after_uninst = tmpdir / "s11_cave_uninst.bin"
    hook_after_uninst = tmpdir / "s11_hook_uninst.bin"
    eg_after_adv = tmpdir / "s11_eg_adv.bin"
    boot_after = tmpdir / "s11_boot_after.bin"
    tail_after = tmpdir / "s11_tail_after.bin"

    try:
        wait_for(b"NKNBOOT:UI interactive_enter\n", timeout_s=25.0)
        qmp = QmpClient(qmp_sock)
        try:
            dl = time.monotonic() + 10.0
            while time.monotonic() < dl:
                drain(0.02)
                st = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
                mc = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "ex2070-state"}))
                if st.get("frames", 0) >= 2 and mc.get("switch_reports", 0) >= 1:
                    break
                time.sleep(0.05)

            # 1. Capture Home UI with NO backup on card (Patch-only tiles locked + RED Allow No-Backup bar)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_nobkp)})
            assert png_nobkp.is_file() and png_nobkp.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # 1b. Verify item 1 (Install/Upgrade ml_stub Only) is LOCKED when no backup exists!
            mark = len(stdout_buf)
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            mark = wait_for(b"NKNBOOT:UI select=1\n", timeout_s=10.0, start=mark)
            tap_ok(qmp)
            mark = wait_for(b"NKNBOOT:UI locked_no_backup item=1\n", timeout_s=10.0, start=mark)

            # 1c. Step back to index 7 (RED Allow Patching WITHOUT Backup bar) and unlock it!
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:-1"})
            mark = wait_for(b"NKNBOOT:UI select=0\n", timeout_s=10.0, start=mark)
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:-1"})
            mark = wait_for(b"NKNBOOT:UI select=7\n", timeout_s=10.0, start=mark)
            tap_ok(qmp)
            mark = wait_for(b"NKNBOOT:UI allow_no_backup=1\n", timeout_s=10.0, start=mark)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_unlocked)})
            assert png_unlocked.is_file() and png_unlocked.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # 1d. Now Upgrade/Install ml_stub Only (item 1) is unlocked -> open Full-Screen Confirm -> run!
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            mark = wait_for(b"NKNBOOT:UI select=0\n", timeout_s=10.0, start=mark)
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            mark = wait_for(b"NKNBOOT:UI select=1\n", timeout_s=10.0, start=mark)
            tap_ok(qmp)  # Opens Giant Full-Screen Confirm Modal
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_confirm)})
            assert png_confirm.is_file() and png_confirm.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
            drain(0.02)
            assert b"NKNBOOT:UI upgrade_stub_ok" not in stdout_buf[mark:], "Single OK must not bypass confirm!"
            tap_ok(qmp)  # Executes 8K ml_stub install without backup!
            mark = wait_for(b"NKNBOOT:UI upgrade_stub_ok units=2", timeout_s=30.0, start=mark)

            # 2. Flow 1: Backup + Install Patch (item 0) -> creates DUMP0001/NOR_FULL.BIN & 4K in-place stub!
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:-1"})
            mark = wait_for(b"NKNBOOT:UI select=0\n", timeout_s=10.0, start=mark)
            tap_ok(qmp)  # Opens Confirm modal
            wait_frames(qmp, 1)
            tap_ok(qmp)  # Confirms -> Full Backup (DUMP0001) THEN 4K in-place ml_stub upgrade (units=1)
            mark = wait_for(b"NKNBOOT:UI backup_patch_ok slot=1 units=1", timeout_s=120.0, start=mark)
            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE + 0x00196000, "size": 4096, "filename": str(cave_after_patch)})
            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE + 0x00D6AFB8, "size": 4, "filename": str(hook_after_patch)})
            # Now has_valid_backup==true (red bar removed, tiles expand to 491x135)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_home)})
            assert png_home.is_file() and png_home.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # 2b. Flow 2: Upgrade ml_stub Only (item 1) with backup present -> 1x4K in-place upgrade!
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            mark = wait_for(b"NKNBOOT:UI select=1\n", timeout_s=10.0, start=mark)
            tap_ok(qmp)
            wait_frames(qmp, 1)
            tap_ok(qmp)
            mark = wait_for(b"NKNBOOT:UI upgrade_stub_ok units=1", timeout_s=30.0, start=mark)

            # 3. Flow 3: Uninstall Patch (item 2) -> restores 100% stock Z8 3.12!
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            mark = wait_for(b"NKNBOOT:UI select=2\n", timeout_s=10.0, start=mark)
            tap_ok(qmp)  # Opens Confirm modal
            wait_frames(qmp, 1)
            tap_ok(qmp)  # Confirms Uninstall Patch
            mark = wait_for(b"NKNBOOT:UI uninstall_patch_ok", timeout_s=30.0, start=mark)
            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE + 0x00196000, "size": 4096, "filename": str(cave_after_uninst)})
            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE + 0x00D6AFB8, "size": 4, "filename": str(hook_after_uninst)})

            # 4. Flow 4: Backup Only (item 3) -> Confirm modal -> creates DUMP0002 with zero NOR writes
            qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            mark = wait_for(b"NKNBOOT:UI select=3\n", timeout_s=10.0, start=mark)
            tap_ok(qmp)  # Opens Confirm modal
            wait_frames(qmp, 1)
            tap_ok(qmp)  # Confirms Backup Only
            mark = wait_for(b"NKNBOOT:UI backup_only_ok slot=2", timeout_s=120.0, start=mark)

            # 5. Flow 6: Advanced Restore (item 5) -> NOR (EG_STOCK.BIN) + NAND (alt NAND_LOG.BIN)
            for idx in (4, 5):
                qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
                mark = wait_for(f"NKNBOOT:UI select={idx}\n".encode("ascii"), timeout_s=10.0, start=mark)
            tap_ok(qmp)  # Opens Advanced Restore sub-screen
            mark = wait_for(b"NKNBOOT:UI screen=adv_restore srcs=3\n", timeout_s=15.0, start=mark)

            # Sources are [0]=DUMP0002, [1]=DUMP0001, [2]=Card Root (0:/).
            # Cycle twice on focus=0 (Source) to pick Card Root (0:/), which holds EG_STOCK.BIN + alt NAND_LOG.BIN.
            tap_ok(qmp)
            mark = wait_for(b"NKNBOOT:UI adv_src=1 ", timeout_s=10.0, start=mark)
            tap_ok(qmp)
            mark = wait_for(b"NKNBOOT:UI adv_src=2 Card Root\n", timeout_s=10.0, start=mark)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_adv)})
            assert png_adv.is_file() and png_adv.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # Move focus 0 -> 1 -> 2 -> 3 (START RESTORE: NOR + NAND)
            for fidx in (1, 2, 3):
                qmp.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
                mark = wait_for(f"NKNBOOT:UI adv_focus={fidx}\n".encode("ascii"), timeout_s=10.0, start=mark)
            tap_ok(qmp)  # Opens Full-Screen Confirm modal
            wait_frames(qmp, 1)
            tap_ok(qmp)  # Executes NOR EG + EXS_NF bad-block-aware ANAND/NISI Restore!
            mark = wait_for(b"NKNNAND:RESTORE_OK file=NAND_LOG.BIN", timeout_s=60.0, start=mark)
            mark = wait_for(b"NKNBOOT:UI adv_restore_ok src=Card Root nor=1", timeout_s=30.0, start=mark)

            # Power switch OFF -> clean shutdown + final QMP pmemsave verification
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-main-switch", "value": False})
            mark = wait_for(b"NKNBOOT:POWEROFF reason=switch_off hw_pin=0\n", timeout_s=15.0, start=mark)
            wait_for(b"NKNBOOT:DONE ", timeout_s=15.0, start=mark)

            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE + SNOR_EG_START, "size": 3 * 65536, "filename": str(eg_after_adv)})
            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE, "size": SNOR_BOOT_END, "filename": str(boot_after)})
            qmp.cmd("pmemsave", {"val": SNOR_WIN_BASE + SNOR_EG_END, "size": len(tail_sample), "filename": str(tail_after)})
            hw_faults11 = query_hw_fault_state_opt(qmp)
            qmp.cmd("quit")
        finally:
            qmp.close()
        proc.communicate(timeout=5.0)
        assert_clean_qemu_faults(
            "scenario_11_touch_ui_5flows", stderr_buf.decode("utf-8", "replace"), hw_faults11
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if qmp_sock.exists():
            qmp_sock.unlink()

    out11 = stdout_buf.decode("utf-8", "replace")
    print("\n=== Scenario 11 (Z8 5-Flow Touch UI + Backup+Patch + Uninstall + Backup Only + Adv Restore NOR+NAND) ===")
    for line in out11.splitlines():
        if any(k in line for k in ("NKNBOOT:UI", "NKNNAND:", "NKNBKP:", "NKNREC:", "NKNBOOT:POWEROFF", "NKNBOOT:DONE")):
            print(" ", line)

    assert cave_after_patch.read_bytes() == stub_4k_expected, "S11 FAILED: Cave #0 != ML_STUB.BIN after Backup+Patch!"
    assert struct.unpack("<I", hook_after_patch.read_bytes())[0] == 0x97D0AC12, "S11 FAILED: Hook != 0x97D0AC12!"
    assert cave_after_uninst.read_bytes() == (b"\x00" * 4096), "S11 FAILED: Cave #0 not zeroed after Uninstall!"
    assert struct.unpack("<I", hook_after_uninst.read_bytes())[0] == 0x97D06B72, "S11 FAILED: Hook != 0x97D06B72!"
    expected_eg_3units = eg_payload_bytes + (b"\xFF" * (3 * 65536 - len(eg_payload_bytes)))
    assert eg_after_adv.read_bytes() == expected_eg_3units, "S11 FAILED: Advanced Restore NOR EG mismatch!"
    assert boot_after.read_bytes() == boot_data, "S11 FAILED: BootFW modified!"
    assert tail_after.read_bytes() == tail_sample, "S11 FAILED: Calibration Tail modified!"
    assert f"NKNNAND:RESTORE_OK file=NAND_LOG.BIN pages={alt_nisi_pages} erased=1024 bad_f=0 bad_r=0 sb_blk=0 root_blk=10 crc=0x{alt_nisi_crc:08x}" in out11, (
        f"S11 FAILED: Expected exact NAND restore line with crc=0x{alt_nisi_crc:08x}!"
    )
    fsck11_out = fsck_exfat_mbr_image(cfe11)
    print(
        f"  [VERIFY] S11 ALL FLOWS PASS: Backup+Patch(DUMP0001+Cave#0+0xD6AFB8) + Uninstall(100% stock) + "
        f"BackupOnly(DUMP0002) + AdvRestore(NOR EG bit-exact + EXS_NF ANAND 1024-blk format/remount/CRC=0x{alt_nisi_crc:08x}) + "
        f"BootFW/Tail locked + fsck_exfat EXIT 0 ({fsck11_out.splitlines()[-1]})!"
    )

    # Scenario 11b: Negative safety proof — incompatible live FW (Ver.03.20.00 vs Ver.03.12.00 ML_STUB.TXT)
    # AND bogus/corrupt 128 MiB NOR_FULL.BIN must BOTH be blocked with 0 NOR mutations!
    snor11b = tmpdir / "snor11b_fw320.raw"
    with snor11b.open("wb") as f:
        for _ in range(128):
            f.write(ff_mb)
        f.seek(0)
        f.write(boot_data)
        f.seek(SNOR_EG_START)
        f.write(struct.pack("<I", 0xD503201F))
        f.seek(0x00196000)
        f.write(b"\x00" * 4096)
        f.seek(0x001C0000)
        f.write(b"\x00" * 8192)
        f.seek(0x00D6A000)
        f.write(hook_sec)
        f.seek(0x04F64950)
        f.write(b"Ver.03.20.00\x00")
        f.seek(SNOR_EG_END)
        f.write(tail_sample)

    fake_nor = bytearray(128 * 1024 * 1024)
    fake_nor[:16] = b"NOT_THIS_CAMERA!"
    cfe11b = tmpdir / "cfe11b_neg.raw"
    make_exfat_disk_image(
        cfe11b,
        {
            "NKNUI.TXT": b"1\n",
            "ML_STUB.BIN": stub_bytes,
            "ML_STUB.TXT": stub_desc_bytes,
            "NOR_FULL.BIN": bytes(fake_nor),
            "NAND_LOG.BIN": alt_nisi,
        },
        sec_per_clus=64,
        volume_label="NKNNEG",
        use_no_fat_chain=True,
        total_mib=256,
    )
    qmp_sock_b = pathlib.Path(tempfile.gettempdir()) / f"nknui_s11b_{os.getpid()}.qmp"
    if qmp_sock_b.exists():
        qmp_sock_b.unlink()
    cmd_b = [
        str(QEMU_BIN),
        "-M",
        (
            f"nikon-z8,profile=full-4core,nor-model=on,"
            f"snor-image={snor11b},nand-fixture=on,nand-nisi-image={nand_img},"
            f"pcie-empty-fixture=on,pcie-link-diagnostic-mask=4,"
            f"pcie-dbi-model=on,pcie-ram-dma-input=on,pcie-image-ram-dma-input=on,"
            f"watchdog-timeout-ms=0"
        ),
        "-m", "1G", "-display", "none", "-serial", "none", "-monitor", "none",
        "-qmp", f"unix:{qmp_sock_b},server=on,wait=off",
        "-drive", f"id=cfe0,if=none,format=raw,file={cfe11b}",
        "-device", "nvme,drive=cfe0,serial=NKNNEG11,bus=dw-pcie,addr=0",
        "-device", f"loader,file={sapp_bin},addr=0x{SAPP_LOAD_ADDR:x},force-raw=on",
        "-device", f"loader,addr=0x{SAPP_LOAD_ADDR:x},cpu-num=0",
    ]
    proc_b = subprocess.Popen(cmd_b, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    assert proc_b.stdout is not None and proc_b.stderr is not None
    os.set_blocking(proc_b.stdout.fileno(), False)
    os.set_blocking(proc_b.stderr.fileno(), False)
    sb_out = bytearray()
    sb_err = bytearray()

    def drain_b(wait_s: float = 0.03) -> None:
        rlist, _, _ = select.select([proc_b.stdout, proc_b.stderr], [], [], wait_s)
        for stream in rlist:
            chunk = stream.read(65536)
            if chunk:
                (sb_out if stream is proc_b.stdout else sb_err).extend(chunk)

    def wait_b(token: bytes, timeout_s: float = 25.0, start: int = 0) -> int:
        dl = time.monotonic() + timeout_s
        while time.monotonic() < dl:
            drain_b(0.03)
            pos = sb_out.find(token, start)
            if pos >= 0:
                return pos + len(token)
            if b"NKNBOOT:PANIC" in sb_out or proc_b.poll() is not None:
                raise RuntimeError(f"S11b aborted waiting for {token!r}:\n{sb_out.decode('utf-8', 'replace')}")
        raise RuntimeError(f"S11b timeout waiting for {token!r}:\n{sb_out.decode('utf-8', 'replace')}")

    try:
        m = wait_b(b"NKNBOOT:UI interactive_enter\n")
        qmp_b = QmpClient(qmp_sock_b)
        try:
            dl = time.monotonic() + 10.0
            while time.monotonic() < dl:
                drain_b(0.02)
                st = json.loads(qmp_b.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
                mc = json.loads(qmp_b.cmd("qom-get", {"path": "/machine", "property": "ex2070-state"}))
                if st.get("frames", 0) >= 2 and mc.get("switch_reports", 0) >= 1:
                    break
                time.sleep(0.05)

            # 1. Item 0 (Backup and Patch) must be BLOCKED due to Ver.03.20.00 != Ver.03.12.00!
            tap_ok(qmp_b)
            m = wait_b(b"NKNBOOT:UI blocked_compat item=0 status=5\n", timeout_s=10.0, start=m)

            # 2. Fake NOR_FULL.BIN must be REJECTED so index 7 (Red Bar) is present!
            qmp_b.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:-1"})
            m = wait_b(b"NKNBOOT:UI select=7\n", timeout_s=10.0, start=m)
            tap_ok(qmp_b)
            m = wait_b(b"NKNBOOT:UI allow_no_backup=1\n", timeout_s=10.0, start=m)

            # 3. Even AFTER unlocking red bar, item 1 (Patch ml_stub) must STILL be BLOCKED by FW mismatch!
            qmp_b.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            m = wait_b(b"NKNBOOT:UI select=0\n", timeout_s=10.0, start=m)
            qmp_b.cmd("qom-set", {"path": "/machine", "property": "body-command-dial", "value": "main:+1"})
            m = wait_b(b"NKNBOOT:UI select=1\n", timeout_s=10.0, start=m)
            tap_ok(qmp_b)
            m = wait_b(b"NKNBOOT:UI blocked_compat item=1 status=5\n", timeout_s=10.0, start=m)

            qmp_b.cmd("qom-set", {"path": "/machine", "property": "ex2070-main-switch", "value": False})
            wait_b(b"NKNBOOT:DONE erases=0 programs=0\n", timeout_s=15.0, start=m)
            hw_faults11b = query_hw_fault_state_opt(qmp_b)
            qmp_b.cmd("quit")
        finally:
            qmp_b.close()
        proc_b.communicate(timeout=5.0)
        assert_clean_qemu_faults("scenario_11b_fw_and_bkp_guards", sb_err.decode("utf-8", "replace"), hw_faults11b)
    finally:
        if proc_b.poll() is None:
            proc_b.kill()
            proc_b.wait()
        if qmp_sock_b.exists():
            qmp_sock_b.unlink()
    print("  [VERIFY] S11b NEGATIVE GUARDS PASS: Corrupt NOR_FULL.BIN rejected + FW Ver.03.20.00 vs 3.12 ML_STUB.TXT blocked even after red-bar unlock (erases=0 programs=0)!")


def run_scenario_12_preflight_and_live_battery(
    sapp_bin: pathlib.Path,
    nand_img: pathlib.Path,
    tmpdir: pathlib.Path,
) -> None:
    """Scenario 12: Card Pre-Flight Mismatch Guards + SAPP Container Anti-Brick + Live EX2070 Battery Safety UI:
    12a-1) ML_STUB.BIN 1-bit CRC32 corruption on Z 8 v3.12 -> NKNBOOT:PREFLIGHT bin_err=5,
           Patch tile blocked (status=4), DISP screenshot captured, 0 NOR writes.
    12a-2) ML_STUB.BIN truncated size (-4B) -> NKNBOOT:PREFLIGHT bin_err=2, blocked, 0 NOR writes.
    12a-3) SAPPLED.BIN passed as EG_STOCK.BIN to ACTION=FLASH_EG -> rejected (sapp_container), 0 NOR writes.
    12b)   Live EX2070 SPI1 msg_id=4 battery telemetry:
           - Initial unknown state: clean Home UI screenshot (zero fake '%').
           - Genuine EN-EL15c (76%, type=0x04, SOH=104) -> Home + Confirm modal screenshots.
           - Live switch to 3P low battery (18%, type=0x03) while Confirm modal open ->
             NKNBOOT:BATT pct=18 fg=1 type=0x03 + dynamic DISP framebuffer update with red <25% banner!
    """
    snor12 = tmpdir / "snor12_z8_312.raw"
    boot_data = det_bytes(0xB0071201, SNOR_BOOT_END)
    tail_sample = det_bytes(0xCA111201, 0x20000)
    ff_mb = b"\xFF" * (1024 * 1024)
    hook_sec = bytearray(det_bytes(0x0D6A0001, 4096))
    struct.pack_into("<I", hook_sec, 0xFB4, 0x941066CC)
    struct.pack_into("<I", hook_sec, 0xFB8, 0x97D06B72)
    struct.pack_into("<I", hook_sec, 0xFBC, 0xA9417BF3)

    with snor12.open("wb") as f:
        for _ in range(128):
            f.write(ff_mb)
        f.seek(0)
        f.write(boot_data)
        f.seek(SNOR_EG_START)
        f.write(struct.pack("<I", 0xD503201F))
        f.seek(0x00196000)
        f.write(b"\x00" * 4096)
        f.seek(0x001C0000)
        f.write(b"\x00" * 8192)
        f.seek(0x00D6A000)
        f.write(hook_sec)
        f.seek(0x04F64950)
        f.write(b"Ver.03.12.00\x00")
        f.seek(SNOR_EG_END)
        f.write(tail_sample)

    stub_raw = bytearray(det_bytes(0x570B1219, 2048))
    struct.pack_into("<I", stub_raw, 0, 0xD503201F)
    stub_bytes = bytes(stub_raw)
    stub_crc = zlib.crc32(stub_bytes) & 0xFFFFFFFF
    stub_desc_bytes = (
        "NKNSTUB=1\nMODEL=Z8\nFW_VER=Ver.03.12.00\nSTUB_FILE=ML_STUB.BIN\n"
        f"STUB_SIZE={len(stub_bytes)}\nSTUB_CRC32=0x{stub_crc:08x}\n"
        "CAVE_OFF=0x00196000\nCANARY_OFF=0x001C0000\nHOOK_OFF=0x00D6AFB8\n"
        "HOOK_STOCK=0x97D06B72\nHOOK_PATCH=0x97D0AC12\n"
        "GUARD_PREV=0x941066CC\nGUARD_NEXT=0xA9417BF3\n"
    ).encode("ascii")

    stub_bad_crc = bytearray(stub_bytes)
    stub_bad_crc[128] ^= 0x01
    stub_bad_size = stub_bytes[:-4]

    screenshot_dir = os.environ.get("NKNBOOT_SCREENSHOT_DIR")
    out_dir = pathlib.Path(screenshot_dir) if screenshot_dir else tmpdir
    out_dir.mkdir(parents=True, exist_ok=True)

    # 12a-3: SAPPLED.BIN container passed as EG_STOCK.BIN to ACTION=FLASH_EG -> rejected!
    sapp_bytes = sapp_bin.read_bytes()
    sapp_sha = hashlib.sha256(sapp_bytes).hexdigest()
    sd12_sapp = tmpdir / "sd12_sapp_guard.raw"
    make_fat32_sd_image(
        sd12_sapp,
        {
            "NKNREC.TXT": (
                f"NKNREC=1\nMODEL=Z8\nACTION=FLASH_EG\nIMAGE=EG_STOCK.BIN\nSHA256={sapp_sha}\n"
            ).encode("ascii"),
            "EG_STOCK.BIN": sapp_bytes,
        },
    )
    out_sapp, err_sapp, _ = run_qemu_scenario("s12a3_sapp_guard", sapp_bin, snor12, nand_img, sd12_sapp, tmpdir)
    assert "NKNREC:ERR reason=image_is_sapp_container" in out_sapp, f"S12a3 failed:\n{out_sapp}"
    assert "NKNBOOT:DONE erases=0 programs=0" in out_sapp
    assert "Z8_NOR media" not in err_sapp

    def _run_ui_probe(
        tag: str,
        files: dict[str, bytes],
        expect_preflight: bytes,
        check_fn,
    ) -> str:
        sd_img = tmpdir / f"{tag}.raw"
        make_fat32_sd_image(sd_img, files)
        qmp_sock = pathlib.Path(tempfile.gettempdir()) / f"nknui_{tag}_{os.getpid()}.qmp"
        if qmp_sock.exists():
            qmp_sock.unlink()
        cmd = [
            str(QEMU_BIN),
            "-M",
            (
                f"nikon-z8,profile=full-4core,nor-model=on,"
                f"snor-image={snor12},nand-fixture=on,nand-nisi-image={nand_img},"
                f"watchdog-timeout-ms=0"
            ),
            "-m", "1G", "-display", "none", "-serial", "none", "-monitor", "none",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-drive", f"id=sd0,if=none,format=raw,file={sd_img}",
            "-device", "sd-card,drive=sd0",
            "-device", f"loader,file={sapp_bin},addr=0x{SAPP_LOAD_ADDR:x},force-raw=on",
            "-device", f"loader,addr=0x{SAPP_LOAD_ADDR:x},cpu-num=0",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        obuf = bytearray()
        ebuf = bytearray()

        def drain(wait_s: float = 0.03) -> None:
            rlist, _, _ = select.select([proc.stdout, proc.stderr], [], [], wait_s)
            for stream in rlist:
                chunk = stream.read(65536)
                if chunk:
                    (obuf if stream is proc.stdout else ebuf).extend(chunk)

        def wait_for(token: bytes, timeout_s: float = 20.0, start: int = 0) -> int:
            dl = time.monotonic() + timeout_s
            while time.monotonic() < dl:
                drain(0.03)
                pos = obuf.find(token, start)
                if pos >= 0:
                    return pos + len(token)
                if b"NKNBOOT:PANIC" in obuf or proc.poll() is not None:
                    raise RuntimeError(f"{tag} aborted waiting for {token!r}:\n{obuf.decode('utf-8', 'replace')}")
            raise RuntimeError(f"{tag} timeout waiting for {token!r}:\n{obuf.decode('utf-8', 'replace')}")

        def wait_frames(qmp: QmpClient, delta: int = 2) -> None:
            st0 = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
            target = st0.get("frames", 0) + delta
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                drain(0.02)
                st1 = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
                if st1.get("frames", 0) >= target:
                    return
                time.sleep(0.04)

        def tap_ok(qmp: QmpClient) -> None:
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "ok"})
            time.sleep(0.10)
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-keys", "value": "none"})
            time.sleep(0.10)

        try:
            wait_for(b"NKNBOOT:UI interactive_enter\n", timeout_s=25.0)
            assert expect_preflight in obuf, (
                f"{tag}: missing {expect_preflight!r} in:\n{obuf.decode('utf-8', 'replace')}"
            )
            qmp = QmpClient(qmp_sock)
            try:
                dl = time.monotonic() + 10.0
                while time.monotonic() < dl:
                    drain(0.02)
                    st = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "engine1548-scanout-state"}))
                    mc = json.loads(qmp.cmd("qom-get", {"path": "/machine", "property": "ex2070-state"}))
                    if st.get("frames", 0) >= 2 and mc.get("switch_reports", 0) >= 1:
                        break
                    time.sleep(0.05)

                check_fn(qmp, obuf, wait_for, wait_frames, tap_ok)

                qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-main-switch", "value": False})
                wait_for(b"NKNBOOT:DONE erases=0 programs=0\n", timeout_s=15.0)
                hw_f = query_hw_fault_state_opt(qmp)
                qmp.cmd("quit")
            finally:
                qmp.close()
            proc.communicate(timeout=5.0)
            assert_clean_qemu_faults(tag, ebuf.decode("utf-8", "replace"), hw_f)
            assert "Z8_NOR media" not in ebuf.decode("utf-8", "replace")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if qmp_sock.exists():
                qmp_sock.unlink()
        return obuf.decode("utf-8", "replace")

    # 12a-1: CRC32 corrupted ML_STUB.BIN
    png_crc = out_dir / "nknboot_s12a_preflight_crc_err.png"

    def _chk_crc(qmp, obuf, wait_for, wait_frames, tap_ok):
        wait_frames(qmp, 2)
        qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_crc)})
        assert png_crc.is_file() and png_crc.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
        mark = len(obuf)
        tap_ok(qmp)
        wait_for(b"NKNBOOT:UI blocked_compat item=0 status=3\n", timeout_s=10.0, start=mark)

    _run_ui_probe(
        "s12a1_crc",
        {"NKNUI.TXT": b"1\n", "ML_STUB.TXT": stub_desc_bytes, "ML_STUB.BIN": bytes(stub_bad_crc)},
        b"NKNBOOT:PREFLIGHT fw=Ver.03.12.00 stub_status=3 bin_err=5",
        _chk_crc,
    )

    # 12a-2: Truncated ML_STUB.BIN size mismatch
    def _chk_size(qmp, obuf, wait_for, wait_frames, tap_ok):
        mark = len(obuf)
        tap_ok(qmp)
        wait_for(b"NKNBOOT:UI blocked_compat item=0 status=3\n", timeout_s=10.0, start=mark)

    _run_ui_probe(
        "s12a2_size",
        {"NKNUI.TXT": b"1\n", "ML_STUB.TXT": stub_desc_bytes, "ML_STUB.BIN": stub_bad_size},
        b"NKNBOOT:PREFLIGHT fw=Ver.03.12.00 stub_status=3 bin_err=2",
        _chk_size,
    )

    # 12b: Live EX2070 SPI1 battery telemetry + EN-EL15c / 3P low-battery (< 25%) confirmation modal
    png_unk = out_dir / "nknboot_s12b_home_batt_unknown.png"
    png_15c_home = out_dir / "nknboot_s12b_home_15c_76.png"
    png_15c_cfm = out_dir / "nknboot_s12b_confirm_15c_76.png"
    png_3p_low = out_dir / "nknboot_s12b_confirm_3p_18_low.png"
    batt_profile_supported = {"value": False}

    def _chk_batt(qmp, obuf, wait_for, wait_frames, tap_ok):
        wait_frames(qmp, 2)
        qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_unk)})
        assert png_unk.is_file() and png_unk.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

        # Probe whether build-v3 supports silicon-synced ex2070-battery-profile / ex2070-battery-pct
        try:
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-battery-profile", "value": "genuine-enel15c"})
            batt_profile_supported["value"] = True
        except RuntimeError:
            batt_profile_supported["value"] = False

        if batt_profile_supported["value"]:
            wait_for(b"NKNBOOT:BATT pct=76 fg=1 type=0x04", timeout_s=10.0)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_15c_home)})
            assert png_15c_home.is_file() and png_15c_home.read_bytes() != png_unk.read_bytes()

            # Open Backup and Patch confirmation modal (Tile 0) at 76% EN-EL15c
            tap_ok(qmp)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_15c_cfm)})
            assert png_15c_cfm.is_file() and png_15c_cfm.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # Live swap to 3P battery at 18% (< 25%) while modal is open -> red warning banner appears!
            mark = len(obuf)
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-battery-profile", "value": "3p-enel15b"})
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-battery-pct", "value": "18"})
            wait_for(b"NKNBOOT:BATT pct=18 fg=1 type=0x03", timeout_s=10.0, start=mark)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_3p_low)})
            assert png_3p_low.is_file() and png_3p_low.read_bytes() != png_15c_cfm.read_bytes(), (
                "S12b: DISP framebuffer did not dynamically update for 18% 3P LOW BATTERY banner!"
            )
        else:
            # Fallback for older QEMU builds lacking ex2070-battery-profile
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-battery-installed", "value": True})
            qmp.cmd("qom-set", {"path": "/machine", "property": "ex2070-battery-adc", "value": "0x0900"})
            wait_for(b"NKNBOOT:BATT pct=", timeout_s=10.0)
            wait_frames(qmp, 2)
            qmp.cmd("qom-set", {"path": "/machine", "property": "x-z8-dump-display", "value": str(png_15c_home)})
            assert png_15c_home.is_file() and png_15c_home.read_bytes() != png_unk.read_bytes()

    _run_ui_probe(
        "s12b_batt",
        {"NKNUI.TXT": b"1\n", "ML_STUB.TXT": stub_desc_bytes, "ML_STUB.BIN": stub_bytes},
        b"NKNBOOT:PREFLIGHT fw=Ver.03.12.00 stub_status=1 bin_err=0",
        _chk_batt,
    )

    mode_str = (
        "full EN-EL15c(76%) + live 3P(18%) LOW-BATTERY modal DISP proof"
        if batt_profile_supported["value"]
        else "legacy SPI1 msg_id=4 NKNBOOT:BATT proof (upgrade build-v3 for EN-EL15c/3P profiles)"
    )
    print("\n=== Scenario 12 (Card Pre-Flight Mismatches + SAPP Container Guard + Live EX2070 Battery UI) ===")
    print(f"  [VERIFY] S12a(CRC32 bin_err=5 + size bin_err=2 + SAPPLED.BIN EG guard) + S12b({mode_str}) PASS!")


def verify_sapp_header(sapp_path: pathlib.Path, expected_load: int = SAPP_LOAD_ADDR, expected_disc: int = 0x02) -> None:
    data = sapp_path.read_bytes()
    assert len(data) % 4096 == 0, f"SAPP size {len(data)} not 4096B aligned"
    branch = struct.unpack_from("<I", data, 0x0000)[0]
    assert branch == 0x14000580, f"Expected B +0x1600 (0x14000580), got 0x{branch:08x}"
    load_addr = struct.unpack_from("<Q", data, 0x1500)[0]
    assert load_addr == expected_load, f"Expected load_addr 0x{expected_load:x}, got 0x{load_addr:x}"
    assert data[0x1510:0x1514] == b"SAPP", "Missing SAPP magic at 0x1510"
    assert data[0x1524] == 0x04 and data[0x1525] == expected_disc, (
        f"Invalid SAPP header version/model disc: 0x{data[0x1524]:02x}/0x{data[0x1525]:02x}"
    )


def main(argv: list[str] | None = None) -> int:
    global QEMU_BIN
    ap = argparse.ArgumentParser(description="Dynamic end-to-end verification of nknboot inside NijiN.z8-qemu")
    ap.add_argument(
        "--qemu",
        type=pathlib.Path,
        default=QEMU_BIN,
        help=f"Path to qemu-system-aarch64 (default: {QEMU_BIN})",
    )
    args = ap.parse_args(argv)
    QEMU_BIN = args.qemu.resolve()
    if not QEMU_BIN.is_file():
        print(f"ERROR: NijiN.z8-qemu binary not found at {QEMU_BIN}", file=sys.stderr)
        return 1
    print(f"[QEMU] Using {QEMU_BIN}")

    with tempfile.TemporaryDirectory(prefix="nknboot_verify_") as td:
        tmpdir = pathlib.Path(td)
        cli_bin = find_or_build_host_cli(tmpdir)
        print(f"[HOST CLI] Using {cli_bin}")

        # Build & verify ALL 10 EXPEED 7 SAPP profiles (7 known + 3 generic read-only) via build.py --all-models
        all_dir = tmpdir / "all_models"
        all_res = nkn_build.build_all_models(all_dir)
        assert len(all_res) == 10
        print("\n=== 10-Profile EXPEED 7 SAPP Build & Go `verify-sapp` Matrix (7 Known + 3 Generic RO) ===")
        for slug in nkn_build.MODEL_ORDER:
            r = all_res[slug]
            sp = r["sapp"]
            assert isinstance(sp, pathlib.Path)
            spec = nkn_build.MODELS[slug]
            verify_sapp_header(sp, expected_load=spec.load_addr, expected_disc=spec.disc)
            vr = run_host_cli(cli_bin, ["sapp", "verify-sapp", str(sp)])
            line = vr.stdout.strip()
            if not spec.readonly_nor:
                assert f"OK SAPP model={spec.canonical_name}" in line, f"Unexpected verify-sapp: {line}"
            else:
                assert "OK SAPP model=" in line, f"Unexpected generic verify-sapp: {line}"
            assert f"disc=0x{spec.disc:02x}" in line
            assert f"load=0x{spec.load_addr:x}" in line
            assert "aligned4K=true" in line
            print(f"  {slug:<14} -> {line}")

        # Verify zero-recompile offline custom discriminator patching (gen-custom)
        custom_out = tmpdir / "custom_disc09_SAPPLED.BIN"
        env_custom = os.environ.copy()
        env_custom["NKNOPEN_SAPP_DIR"] = str(all_dir)
        gen_proc = subprocess.run(
            [str(cli_bin), "sapp", "gen-custom", "--profile", "generic-cfb", "--disc", "0x09", str(custom_out)],
            env=env_custom,
            capture_output=True,
            text=True,
            check=True,
        )
        print(f"  gen-custom     -> {gen_proc.stdout.strip()}")
        verify_sapp_header(custom_out, expected_load=SAPP_LOAD_ADDR, expected_disc=0x09)
        vr_cust = run_host_cli(cli_bin, ["sapp", "verify-sapp", str(custom_out)])
        assert "disc=0x09" in vr_cust.stdout and "aligned4K=true" in vr_cust.stdout

        sapp_bin = all_res["z8"]["sapp"]
        assert isinstance(sapp_bin, pathlib.Path)

        # Shared synthetic SNOR + NAND fixtures
        snor_img = tmpdir / "snor_128m.raw"
        nand_img = tmpdir / "nisi_nand.raw"
        boot_data, tail_sample, boot_crc, tail_crc = make_snor_fixture(snor_img)
        nand_data = make_nand_nisi_fixture(nand_img)
        print(
            f"\n[FIXTURE] SNOR 128 MiB boot_crc=0x{boot_crc:08x} tail_crc=0x{tail_crc:08x}; "
            f"NAND NISI {len(nand_data)}B"
        )

        # Synthetic valid unpacked EG payload (135,168 B = 2 full 64KiB units + 4KiB partial)
        # + valid 2-byte big-endian CRC-16-XMODEM member trailer!
        eg_payload_len = 2 * 65536 + 4096
        eg_payload = bytearray(det_bytes(0xE6570C01, eg_payload_len))
        struct.pack_into("<I", eg_payload, 0, 0x14000001)
        eg_payload[0x260:0x280] = b"\x1F\x20\x03\xD5" * 8
        eg_payload_bytes = bytes(eg_payload)
        eg_payload_sha = hashlib.sha256(eg_payload_bytes).hexdigest()
        eg_payload_crc = zlib.crc32(eg_payload_bytes) & 0xFFFFFFFF

        trailer = struct.pack(">H", crc16_xmodem(eg_payload_bytes))
        eg_file_bytes = eg_payload_bytes + trailer
        eg_file_sha = hashlib.sha256(eg_file_bytes).hexdigest()

        # --- Scenario 1: Fail-safe missing NKNREC.TXT + Fault-Safe DWC3 Probe ---
        sd1 = tmpdir / "sd_none.raw"
        make_fat32_sd_image(sd1, {"EG_STOCK.BIN": eg_file_bytes})
        out1, err1, _ = run_qemu_scenario("s1_none", sapp_bin, snor_img, nand_img, sd1, tmpdir)
        print("\n=== Scenario 1 (Missing NKNREC.TXT fail-safe + Fault-Safe DWC3 Probe) ===")
        print(out1.strip())
        assert "NKNBOOT:START model=Z8 tag=z8 build " in out1 and " el=3" in out1
        assert f"NKNBOOT:SNOR ready boot_crc=0x{boot_crc:08x} tail_crc=0x{tail_crc:08x}" in out1
        assert "NKNBOOT:NAND mounted" in out1 and "lpn0=NISI" in out1
        assert "NKNBOOT:CARD mounted backend=SDHCI fs=FAT32" in out1
        assert "NKNBOOT:USB dwc3 unavailable base=0x0000000017880000 snpsid=0x00000000 fault=0" in out1
        assert "NKNREC:NONE" in out1
        assert "NKNBOOT:DONE erases=0 programs=0" in out1
        assert "Z8_NOR media" not in err1, "Unexpected SNOR media mutation in Scenario 1"

        # --- Scenario 2: Wrong SHA-256 negative gate + full NKNS v1 self-test ---
        bad_sha = ("0" * 63) + "f"
        cfg_bad = (
            f"NKNREC=1\nMODEL=Z8\nACTION=FLASH_EG\nIMAGE=EG_STOCK.BIN\nSHA256={bad_sha}\n"
        ).encode("ascii")
        sd2 = tmpdir / "sd_neg.raw"
        make_fat32_sd_image(
            sd2,
            {
                "NKNREC.TXT": cfg_bad,
                "EG_STOCK.BIN": eg_file_bytes,
                "NKNTEST.TXT": b"1\n",
            },
        )
        out2, err2, _ = run_qemu_scenario("s2_neg", sapp_bin, snor_img, nand_img, sd2, tmpdir)
        print("\n=== Scenario 2 (Wrong SHA-256 + NKNS v1 Self-Test + EL3 Fault Trap) ===")
        print(out2.strip())
        assert f"NKNREC:ERR reason=sha256_mismatch got={eg_file_sha}" in out2
        assert "NKNS_SELFTEST:BOOT_DANGER_ERASE ok status=DANGER_BLOCKED" in out2
        assert "NKNS_SELFTEST:TAIL_DANGER_ERASE ok status=DANGER_BLOCKED" in out2
        assert "NKNS_SELFTEST:NAND ok magic=NISI" in out2
        assert "NKNS_SELFTEST:MEM_READ_FAULT ok status=FAULT_TRAPPED" in out2
        assert "far=0x0000000050000000" in out2
        assert "NKNS_SELFTEST:PASS all=14" in out2
        assert "NKNBOOT:DONE erases=0 programs=0" in out2
        assert "Z8_NOR media" not in err2, "Unexpected SNOR media mutation in Scenario 2"

        # --- Scenario 3: Positive Offline Card-Only Unbrick + Host QMP Memory Proof ---
        cfg_ok = (
            f"NKNREC=1\nMODEL=Z8\nACTION=FLASH_EG\nIMAGE=EG_STOCK.BIN\nSHA256={eg_file_sha}\n"
        ).encode("ascii")
        sd3 = tmpdir / "sd_ok.raw"
        make_fat32_sd_image(
            sd3,
            {
                "NKNREC.TXT": cfg_ok,
                "EG_STOCK.BIN": eg_file_bytes,
                "NKNTEST.TXT": b"1\n",
            },
        )
        out3, err3, dumps3 = run_qemu_scenario(
            "s3_unbrick",
            sapp_bin,
            snor_img,
            nand_img,
            sd3,
            tmpdir,
            dump_ranges=[
                ("boot", SNOR_WIN_BASE, SNOR_BOOT_END),
                ("eg", SNOR_WIN_BASE + SNOR_EG_START, 3 * 65536),
                ("tail", SNOR_WIN_BASE + SNOR_EG_END, len(tail_sample)),
            ],
        )
        print("\n=== Scenario 3 (Positive Offline Card-Only Unbrick + QMP Verification) ===")
        print(out3.strip())

        assert f"NKNREC:TRAILER stripped=2 flash_len={eg_payload_len}" in out3
        expected_ok_line = (
            f"NKNREC:OK units=3 bytes={eg_payload_len} "
            f"boot_crc=0x{boot_crc:08x} tail_crc=0x{tail_crc:08x} "
            f"eg_crc=0x{eg_payload_crc:08x} sha256={eg_payload_sha}"
        )
        assert expected_ok_line in out3, f"Missing expected line:\n  {expected_ok_line}"
        assert "NKNS_SELFTEST:PASS all=14" in out3
        assert "NKNBOOT:DONE erases=3 programs=528" in out3

        erase_offsets = re.findall(r"Z8_NOR media offset=([0-9a-f]{8}) bytes=65536 erases=(\d+)", err3)
        prog_matches = re.findall(r"Z8_NOR media offset=([0-9a-f]{8}) bytes=256 erases=(\d+) programs=(\d+)", err3)
        assert [off for off, _ in erase_offsets] == ["00160000", "00170000", "00180000"], (
            f"Unexpected Z8_NOR erase offsets: {erase_offsets}"
        )
        assert len(prog_matches) == 528, f"Expected 528 Z8_NOR page programs, got {len(prog_matches)}"
        for off_hex, _, _ in prog_matches:
            off_val = int(off_hex, 16)
            assert SNOR_EG_START <= off_val < SNOR_EG_START + eg_payload_len

        assert dumps3["boot"] == boot_data, "HOST QMP CHECK FAILED: BootFW modified!"
        assert dumps3["tail"] == tail_sample, "HOST QMP CHECK FAILED: Calibration tail modified!"
        expected_eg_3units = eg_payload_bytes + (b"\xFF" * (3 * 65536 - eg_payload_len))
        assert dumps3["eg"] == expected_eg_3units, "HOST QMP CHECK FAILED: Flashed EG mismatch!"

        print("\n[QEMU Z8_NOR LOG SUMMARY]")
        print(f"  Erases   : {len(erase_offsets)} units ({', '.join('0x' + o for o, _ in erase_offsets)})")
        print(f"  Programs : {len(prog_matches)} x 256B pages (0x00160000..0x{SNOR_EG_START + eg_payload_len - 256:08x})")
        print("  QMP Proof: BootFW (1.4 MiB) bit-exact unchanged; Tail (128 KiB) bit-exact unchanged; EG (192 KiB) bit-exact match!")

        # --- Scenario 4: Live Host Go CLI <-> QEMU EL3 nknboot over Unix Socket ---
        run_scenario_4_live_host_to_qemu(
            sapp_bin=sapp_bin,
            snor_img=snor_img,
            nand_img=nand_img,
            boot_data=boot_data,
            nand_data=nand_data,
            boot_crc=boot_crc,
            tail_crc=tail_crc,
            cli_bin=cli_bin,
            tmpdir=tmpdir,
        )

        # --- Scenario 5: Zero-USB Autonomous SD Card Backup (NKNBKP.TXT -> NKNBKP.DON) ---
        sd5 = tmpdir / "sd_autobkp.raw"
        nknbkp_cfg = (
            "NKNBKP=1\n"
            "MODEL=Z8\n"
            "SCOPE=ALL\n"
            "NOR_BYTES=65536\n"
            "NAND_PAGES=8\n"
            "AUTO_RENAME=1\n"
        ).encode("ascii")
        make_fat32_sd_image(sd5, {"NKNBKP.TXT": nknbkp_cfg})
        out5, err5, _ = run_qemu_scenario("s5_autobkp", sapp_bin, snor_img, nand_img, sd5, tmpdir)
        print("\n=== Scenario 5 (Zero-USB Autonomous NKNBKP.TXT SD Backup + Auto-Rename) ===")
        print(out5.strip())
        assert "NKNBKP:START scope=0x07" in out5
        assert re.search(r"NKNBKP:OK\b.*\bscope=0x07\b.*\bnor=65536\b.*\bnand_phys=8\b.*\bnand_log=4\b", out5)
        assert "NKNBOOT:DONE erases=0 programs=0" in out5
        assert "Z8_NOR media" not in err5
        sd5_files, sd5_fats_eq = read_fat32_root_files(sd5)
        assert sd5_fats_eq, "Scenario 5 FAT1 != FAT2!"
        assert "NKNBKP.TXT" not in sd5_files and "NKNBKP.DON" in sd5_files, (
            f"Expected NKNBKP.TXT renamed to NKNBKP.DON, got keys={sorted(sd5_files)}"
        )
        assert len(sd5_files["NAND_PHY.BIN"]) == 8 * 2112
        assert sd5_files["NAND_PHY.BIN"][:32] == b".__ANAND_DEVICE_DRIVER_SIG_TJ__."
        assert sd5_files["NAND_LOG.BIN"] == nand_data
        assert sd5_files["NOR_FULL.BIN"] == boot_data[:65536]
        assert b"STATUS=OK\n" in sd5_files["NKNBKP.LOG"]
        print("  [VERIFY] Zero-USB NKNBKP.TXT -> NKNBKP.DON + NAND_PHY/NAND_LOG/NOR_FULL/NKNBKP.LOG bit-exact + FAT1 == FAT2!")

        # --- Scenario 6: Patched Generic Read-Only SAPP (disc=0x09, NKN_READONLY_NOR=1) ---
        sd6 = tmpdir / "sd_generic_ro.raw"
        make_fat32_sd_image(
            sd6,
            {
                "NKNREC.TXT": cfg_ok,
                "EG_STOCK.BIN": eg_file_bytes,
                "NKNTEST.TXT": b"1\n",
            },
        )
        out6, err6, _ = run_qemu_scenario("s6_generic_ro", custom_out, snor_img, nand_img, sd6, tmpdir)
        print("\n=== Scenario 6 (Patched Generic CFB Read-Only SAPP disc=0x09 Safety Lockout) ===")
        print(out6.strip())
        assert "NKNREC:READONLY_PROFILE" in out6
        assert "NKNS_SELFTEST:HELLO ok disc=0x09" in out6
        assert "NKNS_SELFTEST:READONLY_EG_ERASE ok status=DANGER_BLOCKED" in out6
        assert "NKNS_SELFTEST:PASS all=14" in out6
        assert "NKNBOOT:DONE erases=0 programs=0" in out6
        assert "Z8_NOR media" not in err6, "Generic read-only profile mutated SNOR!"
        print("  [VERIFY] Patched disc=0x09 reported live at EL3; NKNREC refused with READONLY_PROFILE; 0 NOR mutations!")

        # --- Scenario 7: SDHCI + exFAT Full Read/Write/Rename + macOS /sbin/fsck_exfat -n ---
        sd7 = tmpdir / "sd_exfat.raw"
        make_exfat_disk_image(
            sd7,
            {"NKNBKP.TXT": nknbkp_cfg},
            sec_per_clus=8,
            volume_label="NKNEXFAT",
            use_no_fat_chain=True,
        )
        out7, err7, _ = run_qemu_scenario("s7_sdhci_exfat", sapp_bin, snor_img, nand_img, sd7, tmpdir)
        print("\n=== Scenario 7 (SDHCI + exFAT Full Read/Write/Rename + /sbin/fsck_exfat -n) ===")
        print(out7.strip())
        assert "NKNBOOT:CARD mounted backend=SDHCI fs=EXFAT" in out7
        assert "NKNBKP:START scope=0x07" in out7
        assert re.search(r"NKNBKP:OK\b.*\bscope=0x07\b.*\bnor=65536\b.*\bnand_phys=8\b.*\bnand_log=4\b", out7)
        assert "NKNBOOT:DONE erases=0 programs=0" in out7
        assert "Z8_NOR media" not in err7
        fsck7_out = fsck_exfat_mbr_image(sd7)
        sd7_files = read_exfat_root_files(sd7)
        assert "NKNBKP.TXT" not in sd7_files and "NKNBKP.DON" in sd7_files, (
            f"Expected NKNBKP.TXT renamed to NKNBKP.DON on exFAT, got keys={sorted(sd7_files)}"
        )
        assert sd7_files["NKNBKP.DON"] == nknbkp_cfg
        assert sd7_files["NAND_PHY.BIN"] == sd5_files["NAND_PHY.BIN"]
        assert sd7_files["NAND_LOG.BIN"] == nand_data
        assert sd7_files["NOR_FULL.BIN"] == boot_data[:65536]
        assert b"CARD_BACKEND=SDHCI" in sd7_files["NKNBKP.LOG"]
        assert b"CARD_FS=EXFAT" in sd7_files["NKNBKP.LOG"]
        assert b"STATUS=OK\n" in sd7_files["NKNBKP.LOG"]
        print(f"  [VERIFY] SDHCI exFAT NKNBKP.TXT -> NKNBKP.DON + all 4 files bit-exact + fsck_exfat -n EXIT 0 ({fsck7_out.splitlines()[-1]})!")

        # --- Scenario 8: Real SC2007 PCIe Gen3 + NVMe 1.4 CFexpress Cold-Init + exFAT (NO SD card!) ---
        cfe8 = tmpdir / "cfe_nvme_exfat.raw"
        nknbkp_cfg_cfe = (
            "NKNBKP=1\n"
            "MODEL=Z8\n"
            "SCOPE=ALL\n"
            "NOR_BYTES=131072\n"
            "NAND_PAGES=8\n"
            "AUTO_RENAME=1\n"
        ).encode("ascii")
        # 32 KiB clusters (spc=64) match Nikon Z8 CFexpress cards and exercise multi-page NVMe PRP lists!
        make_exfat_disk_image(
            cfe8,
            {"NKNBKP.TXT": nknbkp_cfg_cfe},
            sec_per_clus=64,
            volume_label="NKNCFE",
            use_no_fat_chain=True,
        )
        out8, err8, dumps8 = run_qemu_scenario(
            "s8_cfe_nvme_exfat",
            sapp_bin,
            snor_img,
            nand_img,
            sd_img=None,
            tmpdir=tmpdir,
            nvme_img=cfe8,
            qmp_props=[("/machine", "pcie-dbi-state")],
        )
        print("\n=== Scenario 8 (Real PCIe + NVMe CFexpress Cold-Init + exFAT, NO SD Card) ===")
        print(out8.strip())
        assert "NKNBOOT:CARD mounted backend=CFE_NVME fs=EXFAT" in out8
        assert "NKNBKP:START scope=0x07" in out8
        assert re.search(r"NKNBKP:OK\b.*\bscope=0x07\b.*\bnor=131072\b.*\bnand_phys=8\b.*\bnand_log=4\b", out8)
        assert "NKNBOOT:CFE_NVME shutdown port=2 flush_rc=0 shst=2 rdy=0" in out8
        assert "NKNBOOT:DONE erases=0 programs=0" in out8
        assert "Z8_PCIE_LINK_INPUT endpoint=1 enable=1 reset=0 value=11" in err8
        assert "Z8_NOR media" not in err8
        pcie_state = json.loads(dumps8["qom:pcie-dbi-state"].decode("utf-8"))
        assert pcie_state["enabled"] is True
        assert pcie_state["image_ram_dma_input"] is True
        assert pcie_state["dbi_writes"] > 0 and pcie_state["atu_writes"] >= 14
        assert pcie_state["cpu_aperture_reads"] > 0 and pcie_state["cpu_aperture_writes"] > 0
        fsck8_out = fsck_exfat_mbr_image(cfe8)
        cfe8_files = read_exfat_root_files(cfe8)
        assert "NKNBKP.TXT" not in cfe8_files and "NKNBKP.DON" in cfe8_files, (
            f"Expected NKNBKP.TXT renamed to NKNBKP.DON on CFE NVMe exFAT, got keys={sorted(cfe8_files)}"
        )
        assert cfe8_files["NKNBKP.DON"] == nknbkp_cfg_cfe
        assert cfe8_files["NAND_PHY.BIN"] == sd5_files["NAND_PHY.BIN"]
        assert cfe8_files["NAND_LOG.BIN"] == nand_data
        assert cfe8_files["NOR_FULL.BIN"] == boot_data[:131072]
        assert b"CARD_BACKEND=CFE_NVME" in cfe8_files["NKNBKP.LOG"]
        assert b"CARD_FS=EXFAT" in cfe8_files["NKNBKP.LOG"]
        assert b"STATUS=OK\n" in cfe8_files["NKNBKP.LOG"]
        print(
            f"  [VERIFY] CFE NVMe Port 2 cold-init + 32KiB-cluster exFAT + PRP-list DMA + clean shutdown "
            f"(dbi_wr={pcie_state['dbi_writes']}, atu_wr={pcie_state['atu_writes']}, "
            f"cpu_rd={pcie_state['cpu_aperture_reads']}, cpu_wr={pcie_state['cpu_aperture_writes']}) "
            f"+ all 4 files bit-exact + fsck_exfat -n EXIT 0 ({fsck8_out.splitlines()[-1]})!"
        )

        # --- Scenario 9: Z8 SC2007 DISP LCD Framebuffer + EX2070 Keypad/Dial + Power-Switch OFF ---
        run_scenario_9_lcd_keypad_power(
            sapp_bin=sapp_bin,
            snor_img=snor_img,
            nand_img=nand_img,
            boot_crc=boot_crc,
            tail_crc=tail_crc,
            tmpdir=tmpdir,
        )

        # --- Scenario 10: Official Legacy Nikon .BIN Auto-Consume (VFAT LFN + exFAT + LCD UI + Guards) ---
        run_scenario_10_official_pkg_auto_consume(
            sapp_bin=sapp_bin,
            snor_img=snor_img,
            nand_img=nand_img,
            boot_data=boot_data,
            tail_sample=tail_sample,
            boot_crc=boot_crc,
            tail_crc=tail_crc,
            eg_payload_bytes=eg_payload_bytes,
            eg_payload_sha=eg_payload_sha,
            eg_payload_crc=eg_payload_crc,
            tmpdir=tmpdir,
        )

        # --- Scenario 11: Full 5-Flow Rear-LCD Recovery UI + EXS_NF Bad-Block-Aware ANAND/NISI Restore ---
        run_scenario_11_touch_ui_5flows_and_nand_restore(
            sapp_bin=sapp_bin,
            nand_img=nand_img,
            eg_file_bytes=eg_file_bytes,
            eg_payload_bytes=eg_payload_bytes,
            tmpdir=tmpdir,
        )

        # --- Scenario 12: Card Pre-Flight Mismatches + SAPP Guard + Live EX2070 EN-EL15c/3P Battery UI ---
        run_scenario_12_preflight_and_live_battery(
            sapp_bin=sapp_bin,
            nand_img=nand_img,
            tmpdir=tmpdir,
        )

        print("\nALL 12 NKNBOOT QEMU SCENARIOS + ALL 10 EXPEED 7 PROFILES + CUSTOM DISC PATCH PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
