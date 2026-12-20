#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 nknopen contributors
"""Cross-compile nknboot (AArch64 EL3) and pack into Nikon SAPP containers.

Supports all 7 EXPEED 7 models (z8, z9, z6iii, zf, z5ii, z50ii, zr), including
Nikon ZR's 0x800200000 load address (nknboot_zr.ld) and --all-models batch mode.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
import build_version  # noqa: E402

SOURCES = [
    "start.S",
    "uart.c",
    "led.c",
    "crypto.c",
    "snor.c",
    "nand.c",
    "nvme_cfe.c",
    "sdhci_fat32.c",
    "usb_dwc3.c",
    "display.c",
    "keypad.c",
    "power.c",
    "camera_ui.c",
    "fw_pkg.c",
    "recovery.c",
    "backup_card.c",
    "nkns_proto.c",
    "main.c",
]


@dataclass(frozen=True)
class ModelTarget:
    slug: str
    canonical_name: str
    disc: int
    load_addr: int
    ld_script: str
    nor_unit_size: int
    nor_units: int
    nor_boot_units: int
    nor_eg_end: int
    nor_tail_unit: int
    usb_primary_base: int
    cfe_port_mask: int = 0
    readonly_nor: bool = False
    eg_prefix: str = ""


# Exact EXPEED 7 model geometry per docs/SAPP_RECOVERY_SPEC.md §1.3
MODELS: dict[str, ModelTarget] = {
    "z8": ModelTarget(
        slug="z8",
        canonical_name="Z8",
        disc=0x02,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x10000,
        nor_units=2048,
        nor_boot_units=22,
        nor_eg_end=0x05980000,
        nor_tail_unit=1432,
        usb_primary_base=0x17880000,
        cfe_port_mask=(1 << 2),
        eg_prefix="eg2070",
    ),
    "z9": ModelTarget(
        slug="z9",
        canonical_name="Z9",
        disc=0x01,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x20000,
        nor_units=1024,
        nor_boot_units=11,
        nor_eg_end=0x05980000,
        nor_tail_unit=716,
        usb_primary_base=0x17980000,
        cfe_port_mask=(1 << 2) | (1 << 0),
        eg_prefix="eg1990",
    ),
    "z6iii": ModelTarget(
        slug="z6iii",
        canonical_name="Z6III",
        disc=0x04,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x20000,
        nor_units=1024,
        nor_boot_units=11,
        nor_eg_end=0x05980000,
        nor_tail_unit=716,
        usb_primary_base=0x17880000,
        cfe_port_mask=(1 << 2),
        eg_prefix="eg2010",
    ),
    "zf": ModelTarget(
        slug="zf",
        canonical_name="Zf",
        disc=0x03,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x10000,
        nor_units=2048,
        nor_boot_units=22,
        nor_eg_end=0x05980000,
        nor_tail_unit=1432,
        usb_primary_base=0x17880000,
    ),
    "z5ii": ModelTarget(
        slug="z5ii",
        canonical_name="Z5II",
        disc=0x07,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x10000,
        nor_units=2048,
        nor_boot_units=22,
        nor_eg_end=0x05980000,
        nor_tail_unit=1432,
        usb_primary_base=0x17880000,
    ),
    "z50ii": ModelTarget(
        slug="z50ii",
        canonical_name="Z50II",
        disc=0x05,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x10000,
        nor_units=2048,
        nor_boot_units=22,
        nor_eg_end=0x05980000,
        nor_tail_unit=1432,
        usb_primary_base=0x17880000,
    ),
    "zr": ModelTarget(
        slug="zr",
        canonical_name="ZR",
        disc=0x06,
        load_addr=0x800200000,
        ld_script="nknboot_zr.ld",
        nor_unit_size=0x20000,
        nor_units=1024,
        nor_boot_units=11,
        nor_eg_end=0x06400000,
        nor_tail_unit=800,
        usb_primary_base=0x17880000,
        cfe_port_mask=(1 << 2),
    ),
    # Experimental read-only generic EXPEED 7 profiles for unknown/future bodies.
    # Header byte 0x1525 (disc) can be patched offline without recompiling C;
    # NOR writes and NKNREC flashing are permanently disabled (readonly_nor=True).
    "generic-cfb": ModelTarget(
        slug="generic-cfb",
        canonical_name="GENERIC-CFB",
        disc=0x08,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x10000,
        nor_units=2048,
        nor_boot_units=22,
        nor_eg_end=0x05980000,
        nor_tail_unit=1432,
        usb_primary_base=0x17880000,
        cfe_port_mask=(1 << 2) | (1 << 0),
        readonly_nor=True,
    ),
    "generic-cfb-lo": ModelTarget(
        slug="generic-cfb-lo",
        canonical_name="GENERIC-CFB-LO",
        disc=0x08,
        load_addr=0x800200000,
        ld_script="nknboot_zr.ld",
        nor_unit_size=0x20000,
        nor_units=1024,
        nor_boot_units=11,
        nor_eg_end=0x06400000,
        nor_tail_unit=800,
        usb_primary_base=0x17880000,
        cfe_port_mask=(1 << 2) | (1 << 0),
        readonly_nor=True,
    ),
    "generic-sd": ModelTarget(
        slug="generic-sd",
        canonical_name="GENERIC-SD",
        disc=0x08,
        load_addr=0x840200000,
        ld_script="nknboot.ld",
        nor_unit_size=0x10000,
        nor_units=2048,
        nor_boot_units=22,
        nor_eg_end=0x05980000,
        nor_tail_unit=1432,
        usb_primary_base=0x17880000,
        readonly_nor=True,
    ),
}

MODEL_ORDER = ["z8", "z9", "z6iii", "zf", "z5ii", "z50ii", "zr", "generic-cfb", "generic-cfb-lo", "generic-sd"]

SAPP_BODY_OFFSET = 0x1600
SAPP_HEADER_OFFSET = 0x1500
SAPP_ALIGN = 4096


def find_tool(preferred: str, fallback: str) -> str:
    if pathlib.Path(preferred).is_file():
        return preferred
    found = shutil.which(fallback)
    if found:
        return found
    raise FileNotFoundError(f"Missing required cross-toolchain binary: {fallback}")


def pack_sapp(payload: bytes, load_addr: int, model_disc: int) -> bytes:
    """Wrap raw AArch64 binary linked at load_addr+0x1600 into SAPP format."""
    if not payload:
        raise ValueError("Refusing to pack empty payload")
    total_raw = SAPP_BODY_OFFSET + len(payload)
    total_padded = (total_raw + SAPP_ALIGN - 1) & ~(SAPP_ALIGN - 1)

    buf = bytearray(total_padded)
    # Offset 0x0000: AArch64 unconditional branch B +0x1600 (0x14000580)
    branch_insn = 0x14000000 | (SAPP_BODY_OFFSET >> 2)
    struct.pack_into("<I", buf, 0x0000, branch_insn)

    # Offset 0x1500: 256-byte Nikon BootFW SAPP header
    struct.pack_into("<Q", buf, SAPP_HEADER_OFFSET + 0x00, load_addr)
    buf[SAPP_HEADER_OFFSET + 0x10 : SAPP_HEADER_OFFSET + 0x14] = b"SAPP"
    buf[SAPP_HEADER_OFFSET + 0x24] = 0x04
    buf[SAPP_HEADER_OFFSET + 0x25] = model_disc

    # Offset 0x1600: EL3 bare-metal payload
    buf[SAPP_BODY_OFFSET : SAPP_BODY_OFFSET + len(payload)] = payload
    return bytes(buf)


def build(
    out_dir: pathlib.Path,
    model: str,
    *,
    build_id: str | None = None,
    bump: bool = False,
    headless_led: bool = False,
    usb_only: bool = False,
) -> dict[str, pathlib.Path | int | str]:
    key = model.lower()
    if key not in MODELS:
        raise ValueError(f"Unsupported model '{model}', expected one of {sorted(MODELS)}")
    spec = MODELS[key]
    active_bid = build_version.resolve_build_id(explicit=build_id, bump=bump)
    if usb_only:
        tag_slug = f"{spec.slug}-usb"
    elif headless_led:
        tag_slug = f"{spec.slug}-led"
    else:
        tag_slug = spec.slug
    build_tag = f"{tag_slug} build {active_bid}"

    gcc = find_tool("/opt/homebrew/bin/aarch64-linux-gnu-gcc", "aarch64-linux-gnu-gcc")
    objcopy = find_tool("/opt/homebrew/bin/aarch64-linux-gnu-objcopy", "aarch64-linux-gnu-objcopy")

    out_dir.mkdir(parents=True, exist_ok=True)
    obj_dir = out_dir / "obj" / tag_slug
    obj_dir.mkdir(parents=True, exist_ok=True)

    cflags = [
        "-std=gnu11",
        "-ffreestanding",
        "-nostdlib",
        "-nostdinc",
        "-mgeneral-regs-only",
        "-mstrict-align",
        "-fno-pic",
        "-fno-pie",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        f"-I{HERE}",
        f'-DNKN_MODEL_NAME="{spec.canonical_name}"',
        f"-DNKN_MODEL_DISC=0x{spec.disc:02x}u",
        f'-DNKN_BUILD_TAG="{build_tag}"',
        f"-DSC2007_SAPP_LOAD_ADDR=0x{spec.load_addr:x}ULL",
        f"-DSC2007_SNOR_UNIT_SIZE=0x{spec.nor_unit_size:x}u",
        f"-DSC2007_SNOR_UNITS={spec.nor_units}u",
        f"-DSC2007_SNOR_BOOT_UNITS={spec.nor_boot_units}u",
        f"-DSC2007_SNOR_EG_END=0x{spec.nor_eg_end:x}u",
        f"-DSC2007_SNOR_TAIL_UNIT={spec.nor_tail_unit}u",
        f"-DSC2007_USB_PRIMARY_BASE=0x{spec.usb_primary_base:x}ULL",
        f"-DSC2007_CFE_PORT_MASK=0x{spec.cfe_port_mask:x}u",
        f"-DNKN_READONLY_NOR={1 if spec.readonly_nor else 0}",
        f"-DNKN_HEADLESS_LED_ONLY={1 if (headless_led or usb_only) else 0}",
        f"-DNKN_USB_ONLY={1 if usb_only else 0}",
        f'-DNKN_MODEL_EG_PREFIX="{spec.eg_prefix}"',
    ]

    objs: list[pathlib.Path] = []
    for src_name in SOURCES:
        src = HERE / src_name
        obj = obj_dir / (src.stem + ".o")
        cmd = [gcc, *cflags, "-c", str(src), "-o", str(obj)]
        subprocess.run(cmd, check=True)
        objs.append(obj)

    elf_path = out_dir / "nknboot.elf"
    raw_path = out_dir / "nknboot.bin"
    sapp_path = out_dir / "SAPPLED.BIN"
    ld_script = HERE / spec.ld_script

    link_cmd = [
        gcc,
        "-nostdlib",
        "-Wl,--build-id=none",
        "-Wl,--no-warn-rwx-segments",
        "-Wl,-z,max-page-size=4096",
        f"-T{ld_script}",
        *[str(o) for o in objs],
        "-o",
        str(elf_path),
    ]
    subprocess.run(link_cmd, check=True)

    subprocess.run([objcopy, "-O", "binary", str(elf_path), str(raw_path)], check=True)

    raw_bytes = raw_path.read_bytes()
    sapp_bytes = pack_sapp(raw_bytes, spec.load_addr, spec.disc)
    sapp_path.write_bytes(sapp_bytes)

    return {
        "model": spec.slug,
        "canonical_name": spec.canonical_name,
        "build_id": active_bid,
        "build_tag": build_tag,
        "disc": spec.disc,
        "load_addr": spec.load_addr,
        "elf": elf_path,
        "raw": raw_path,
        "sapp": sapp_path,
        "raw_size": len(raw_bytes),
        "sapp_size": len(sapp_bytes),
    }


def build_all_models(
    out_dir: pathlib.Path,
    keep_intermediates: bool = False,
    *,
    build_id: str | None = None,
    bump: bool = False,
) -> dict[str, dict[str, pathlib.Path | int | str]]:
    """Build all EXPEED 7 models and emit nknboot-<model>-SAPPLED.BIN into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    active_bid = build_version.resolve_build_id(explicit=build_id, bump=bump)
    results: dict[str, dict[str, pathlib.Path | int | str]] = {}

    if keep_intermediates:
        for slug in MODEL_ORDER:
            sub_dir = out_dir / slug
            res = build(sub_dir, slug, build_id=active_bid)
            dst = out_dir / f"nknboot-{slug}-SAPPLED.BIN"
            shutil.copyfile(res["sapp"], dst)
            res["dist_sapp"] = dst
            results[slug] = res
        return results

    with tempfile.TemporaryDirectory(prefix="nknboot_all_") as td:
        tmp_root = pathlib.Path(td)
        for slug in MODEL_ORDER:
            res = build(tmp_root / slug, slug, build_id=active_bid)
            dst = out_dir / f"nknboot-{slug}-SAPPLED.BIN"
            shutil.copyfile(res["sapp"], dst)
            results[slug] = {
                "model": slug,
                "canonical_name": res["canonical_name"],
                "build_id": res["build_id"],
                "build_tag": res["build_tag"],
                "disc": res["disc"],
                "load_addr": res["load_addr"],
                "sapp": dst,
                "dist_sapp": dst,
                "raw_size": res["raw_size"],
                "sapp_size": res["sapp_size"],
            }
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="Build and SAPP-pack nknboot AArch64 EL3 firmware")
    ap.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=REPO_ROOT / "dist" / "nknboot",
        help="Output directory for build artifacts (default: <repo>/dist/nknboot)",
    )
    ap.add_argument("--model", default="z8", choices=MODEL_ORDER, help="Target EXPEED 7 model (default: z8)")
    ap.add_argument(
        "--all-models",
        action="store_true",
        help="Build all EXPEED 7 models as nknboot-<model>-SAPPLED.BIN",
    )
    ap.add_argument(
        "--keep-intermediates",
        action="store_true",
        help="With --all-models, keep per-model obj/elf/raw subdirectories under --out-dir",
    )
    ap.add_argument("--build-id", type=str, default=None, help="Explicit build ID (e.g. 261213A)")
    ap.add_argument("--bump", action="store_true", help="Advance today's build letter (A->B->...)")
    ap.add_argument(
        "--headless-led",
        action="store_true",
        help="Build headless LED-only SAPP (skips LCD/DISP & keypad init; LED status + auto backup->patch)",
    )
    ap.add_argument(
        "--usb-only",
        action="store_true",
        help="Build pure USB CDC-ACM headless SAPP (never auto-mounts card or runs offline triggers)",
    )
    args = ap.parse_args()

    out_dir = args.out_dir.resolve()
    if args.all_models:
        results = build_all_models(
            out_dir,
            keep_intermediates=args.keep_intermediates,
            build_id=args.build_id,
            bump=args.bump,
        )
        sample_bid = results[MODEL_ORDER[0]]["build_id"]
        print(f"Built all {len(results)} EXPEED 7 nknboot SAPP payloads (build {sample_bid}) -> {out_dir}:")
        for slug in MODEL_ORDER:
            r = results[slug]
            print(
                f"  {r['canonical_name']:<5} [{r['build_tag']}] (disc=0x{int(r['disc']):02x}, load=0x{int(r['load_addr']):x}): "
                f"{r['sapp']} (raw={r['raw_size']}B, sapp={r['sapp_size']}B)"
            )
        return 0

    res = build(
        out_dir,
        args.model,
        build_id=args.build_id,
        bump=args.bump,
        headless_led=args.headless_led,
        usb_only=args.usb_only,
    )
    print(f"Built nknboot ({args.model}, {res['build_tag']}):")
    print(f"  ELF : {res['elf']}")
    print(f"  RAW : {res['raw']} ({res['raw_size']} bytes)")
    print(f"  SAPP: {res['sapp']} ({res['sapp_size']} bytes, 4096B aligned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
