#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 nknopen contributors
"""Automated Static, Cross-Compile & Host-C Safety Gate Suite for Z 8 SAPP (`firmware/nknboot/`).

Zero-QEMU, zero-repo-mutation regression suite verifying all 5 safety gates for
Nikon Z 8 bare-metal AArch64 EL3 SAPP recovery payloads (`firmware/nknboot/`):

  Gate S1 : Clean Bare-Metal AArch64 Cross-Compile (`z8-usb`, `z8-led`, & full `z8`)
            into `tempfile.TemporaryDirectory()` with zero edits to `dist/` or
            `build_seq.json`, zero compiler/linker warnings, valid BootFW SAPP
            header (`B +0x1600`, `0x840200000`, `"SAPP"`, `0x04/0x02`, 4096 B
            alignment), valid ELF symbols (`_start == 0x840201600`, 0x800-aligned
            vectors, `_stack_top <= 0x840400000`), and zero undefined libcalls.
  Gate S2 : SAPP-Region Avoidance in FW Restore & Advanced Restore (Anti-Brick)
            Static + native host-C unit tests compiled against the real `snor.c`,
            `fw_pkg.c`, `recovery.c`, and `crypto.c` proving BootFW/SAPP loader
            (`0x000000..0x15FFFF`, units 0..21) and calibration tail
            (`0x05980000..0x07FFFFFF`, units 1432..2047) are hard-locked against
            all FW Restore, Advanced Restore (`NOR_FULL.BIN` & `EG_STOCK.BIN`),
            stub patch/revert, and NAND restore paths.
  Gate S3 : Backup Completeness, Firmware Version & `ML_STUB.TXT` Validation
            Static + native host-C unit tests proving backup validity/completeness
            gates (`NOR_FULL.BIN` BootFW CRC + AArch64 entry + `NAND_LOG.BIN` +
            `NAND_PHY.BIN` size + clean `NKNBKP.LOG`), live FW detection
            (`Ver.03.12.00`), guard-word & canary verification, and `ML_STUB.TXT`
            descriptor parsing/rejection (`MODEL=Z8`, `FW_VER=Ver.03.12.00`,
            `STUB_CRC32`, `HOOK_OFF`, `HOOK_STOCK`, `GUARD_PREV`, `GUARD_NEXT`).
  Gate S4 : Official Root `.BIN` Filename Whitelist & UI Safety Copy Contract
            Static + native host-C unit tests proving Firmware Restore accepts
            only official Nikon Z 8 root `.bin` filenames (`Z_8_DDDD.bin` + key,
            greyed out when absent/wrong-model), every flash-writing confirmation
            modal carries `"WILL DAMAGE"` power-loss warnings and `"Proceed"`
            labels, selection markers use strictly `'O'` / `'-'` (zero forbidden
            checkmarks), and all screens enforce two-step select-then-tap touch.
  Gate S5 : Zero Hardcoded Nikon Firmware Blobs / Redline Cleanliness
            Zero binaries/non-UTF-8 files under `firmware/nknboot/`, zero
            embedded Nikon firmware blobs or 256 B XOR key tables, audited
            Apache-2.0 UI assets only, 100% Apache-2.0 SPDX headers, zero lineage
            terms, zero third-party copies, and zero prohibited service leaks.

Usage:
  python3 scripts/verify_sapp_safety_gates.py
  python3 scripts/verify_sapp_safety_gates.py --verbose
  python3 scripts/verify_sapp_safety_gates.py --json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import pathlib
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
NKNBOOT_DIR = REPO_ROOT / "firmware" / "nknboot"
NKNMOD_DIR = REPO_ROOT / "firmware" / "nknmod"
DIST_DIR = REPO_ROOT / "dist"
BUILD_SEQ_PATH = REPO_ROOT / "build_seq.json"

# Physical Nikon Z 8 SAPP & NOR geometry constants (docs/SAPP_RECOVERY_SPEC.md §1.2-1.3 & nknboot.ld)
Z8_MODEL_DISC = 0x02
Z8_SAPP_LOAD_ADDR = 0x840200000
Z8_SAPP_BODY_OFFSET = 0x1600
Z8_SAPP_ENTRY_ADDR = Z8_SAPP_LOAD_ADDR + Z8_SAPP_BODY_OFFSET
Z8_SAPP_RAM_CEILING = 0x840400000
Z8_SAPP_MAX_BYTES = Z8_SAPP_RAM_CEILING - Z8_SAPP_LOAD_ADDR  # 2 MiB (0x200000)
Z8_SAPP_ALIGN = 4096
Z8_SAPP_BRANCH_INSN = 0x14000000 | (Z8_SAPP_BODY_OFFSET >> 2)  # 0x14000580 (B +0x1600)

Z8_SNOR_BOOT_END = 0x00160000
Z8_SNOR_EG_START = 0x00160000
Z8_SNOR_EG_END = 0x05980000
Z8_SNOR_UNIT_SIZE = 0x10000
Z8_SNOR_BOOT_UNITS = 22
Z8_SNOR_TAIL_UNIT = 1432

# Audited clean-room Apache-2.0 bitmap assets permitted to exceed 512 B in firmware/nknboot/
ALLOWED_CLEANROOM_ASSET_HEADERS = {
    "ui_fonts.h",    # Google Roboto 2-bpp glyphs (Apache-2.0)
    "nijin_logo.h",  # 30x30 RGB888 NijiN icon (Apache-2.0)
}

BINARY_EXTENSIONS = {
    ".bin", ".rom", ".dump", ".img", ".fw", ".elf",
    ".dll", ".exe", ".sys", ".dat", ".o", ".a", ".so",
}

FORBIDDEN_CHECKMARK_CHARS = ("\u2713", "\u2714", "\u2611", "\u2717", "\u2718", "\u221a")
FORBIDDEN_CHECKBOX_RE = re.compile(r"\[[xXvV✓✔☑✗✘√]\]")


@dataclasses.dataclass
class GateResult:
    gate_id: str
    title: str
    passed: bool
    checks: list[str] = dataclasses.field(default_factory=list)
    failures: list[str] = dataclasses.field(default_factory=list)
    metrics: dict[str, object] = dataclasses.field(default_factory=dict)


def find_tool(preferred: str, fallback: str) -> str:
    if pathlib.Path(preferred).is_file():
        return preferred
    found = shutil.which(fallback)
    if found:
        return found
    raise FileNotFoundError(f"Missing required tool: {fallback}")


def snapshot_tree(root: pathlib.Path) -> dict[str, tuple[int, int]]:
    if not root.exists():
        return {}
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            st = p.stat()
            snap[p.relative_to(root).as_posix()] = (st.st_size, st.st_mtime_ns)
    return snap


def read_text_strict(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


# =============================================================================
# Host-C Unit Test Harness Sources (compiled into TemporaryDirectory only)
# =============================================================================

HOST_PREINCLUDE_H = r"""
#ifndef HOST_NKNBOOT_PREINCLUDE_H
#define HOST_NKNBOOT_PREINCLUDE_H

#include "nknboot.h"

#undef SC2007_REC_UNIT_BUF
extern uint8_t g_host_rec_unit_buf[256u * 1024u];
#define SC2007_REC_UNIT_BUF ((uint64_t)(unsigned long)g_host_rec_unit_buf)

#endif
"""

HOST_SNOR_GUARDS_C = r"""
#include "snor.h"
#include "crypto.h"

extern int printf(const char *fmt, ...);

/* Minimal stubs required to link unmodified firmware/nknboot/snor.c */
int probe_read32(uint64_t addr, uint32_t *out_val, fault_info_t *out_fault) {
    (void)addr;
    if (out_val) *out_val = 0u;
    if (out_fault) {
        out_fault->esr = 0;
        out_fault->far = 0;
        out_fault->elr = 0;
        out_fault->trapped = 1u;
        out_fault->reserved = 0u;
    }
    return -1;
}

bool usb_dwc3_present(void) { return false; }
void usb_cdc_poll(void) {}

void *kmemcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *kmemset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

int kmemcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

static int g_fails = 0;
static int g_checks = 0;

static void check_eq(const char *name, int got, int want) {
    g_checks++;
    if (got != want) {
        printf("FAIL:%s got=%d want=%d\n", name, got, want);
        g_fails++;
    }
}

int main(void) {
    uint8_t page[256];
    kmemset(page, 0x5A, sizeof(page));

#if NKN_READONLY_NOR
    /* Read-only generic profile MUST reject even EG-window erases and programs. */
    check_eq("ro_eg_erase64k", snor_erase_unit_64k(22u, 0u, 0u), NKNS_ERR_DANGER);
    check_eq("ro_eg_erase4k", snor_erase_subsector_4k(0x00196000u, 0u, 0u), NKNS_ERR_DANGER);
    check_eq("ro_eg_prog256", snor_program_page(0x00196000u, page, 256u, 0u), NKNS_ERR_DANGER);
    check_eq("ro_boot_erase64k", snor_erase_unit_64k(0u, 0u, SNOR_FLAG_ALLOW_TAIL_DANGER), NKNS_ERR_DANGER);
#else
    /* Every single BootFW/SAPP loader unit 0..21 (0x000000..0x15FFFF) MUST be hard-locked,
       even if SNOR_FLAG_ALLOW_TAIL_DANGER is explicitly passed! */
    for (uint32_t u = 0u; u < SC2007_SNOR_BOOT_UNITS; u++) {
        check_eq("boot_unit_erase_plain", snor_erase_unit_64k(u, 0u, 0u), NKNS_ERR_DANGER);
        check_eq("boot_unit_erase_crc", snor_erase_unit_64k(u, 0u, SNOR_FLAG_CHECK_CRC), NKNS_ERR_DANGER);
        check_eq("boot_unit_erase_tailflag",
                 snor_erase_unit_64k(u, 0u, SNOR_FLAG_ALLOW_TAIL_DANGER | SNOR_FLAG_CHECK_CRC),
                 NKNS_ERR_DANGER);
    }

    /* BootFW/SAPP 4 KiB subsector erase boundaries */
    static const uint32_t boot_4k_offs[] = { 0x000000u, 0x001000u, 0x010000u, 0x15E000u, 0x15F000u };
    for (size_t i = 0; i < sizeof(boot_4k_offs) / sizeof(boot_4k_offs[0]); i++) {
        check_eq("boot_4k_plain", snor_erase_subsector_4k(boot_4k_offs[i], 0u, 0u), NKNS_ERR_DANGER);
        check_eq("boot_4k_tailflag",
                 snor_erase_subsector_4k(boot_4k_offs[i], 0u, SNOR_FLAG_ALLOW_TAIL_DANGER),
                 NKNS_ERR_DANGER);
    }

    /* BootFW/SAPP page program boundaries (including last 4 bytes before EG start) */
    static const uint32_t boot_pg_offs[] = { 0x000000u, 0x001500u, 0x001600u, 0x15FF00u, 0x15FFFCu };
    for (size_t i = 0; i < sizeof(boot_pg_offs) / sizeof(boot_pg_offs[0]); i++) {
        uint32_t len = (boot_pg_offs[i] == 0x15FFFCu) ? 4u : 256u;
        check_eq("boot_prog_plain", snor_program_page(boot_pg_offs[i], page, len, 0u), NKNS_ERR_DANGER);
        check_eq("boot_prog_tailflag",
                 snor_program_page(boot_pg_offs[i], page, len, SNOR_FLAG_ALLOW_TAIL_DANGER),
                 NKNS_ERR_DANGER);
    }

    /* Calibration tail units (1432..2047) MUST be blocked without SNOR_FLAG_ALLOW_TAIL_DANGER */
    static const uint32_t tail_units[] = { 1432u, 1433u, 1800u, 2047u };
    for (size_t i = 0; i < sizeof(tail_units) / sizeof(tail_units[0]); i++) {
        check_eq("tail_unit_blocked", snor_erase_unit_64k(tail_units[i], 0u, 0u), NKNS_ERR_DANGER);
        check_eq("tail_unit_crc_blocked", snor_erase_unit_64k(tail_units[i], 0u, SNOR_FLAG_CHECK_CRC), NKNS_ERR_DANGER);
    }
    check_eq("tail_4k_start_blocked", snor_erase_subsector_4k(SC2007_SNOR_EG_END, 0u, 0u), NKNS_ERR_DANGER);
    check_eq("tail_4k_end_blocked", snor_erase_subsector_4k(0x07FFF000u, 0u, 0u), NKNS_ERR_DANGER);
    check_eq("tail_prog_start_blocked", snor_program_page(SC2007_SNOR_EG_END, page, 256u, 0u), NKNS_ERR_DANGER);
    check_eq("tail_prog_end_blocked", snor_program_page(0x07FFFF00u, page, 256u, 0u), NKNS_ERR_DANGER);

    /* Bounds, alignment, and overflow checks */
    check_eq("oob_unit_2048", snor_erase_unit_64k(2048u, 0u, 0u), NKNS_ERR_BAD_ARG);
    check_eq("oob_unit_max", snor_erase_unit_64k(0xFFFFFFFFu, 0u, 0u), NKNS_ERR_BAD_ARG);
    check_eq("unaligned_4k", snor_erase_subsector_4k(0x00160004u, 0u, 0u), NKNS_ERR_BAD_ARG);
    check_eq("cross_256b_page", snor_program_page(0x001600FCu, page, 8u, 0u), NKNS_ERR_BAD_ARG);
    check_eq("zero_len_prog", snor_program_page(0x00160000u, page, 0u, 0u), NKNS_ERR_BAD_ARG);
    check_eq("oob_prog_end", snor_program_page(SC2007_SNOR_WIN_SIZE, page, 4u, SNOR_FLAG_ALLOW_TAIL_DANGER), NKNS_ERR_BAD_ARG);
#endif

    printf("SNOR_GUARDS_SUMMARY readonly=%d checks=%d fails=%d\n", NKN_READONLY_NOR, g_checks, g_fails);
    return g_fails ? 1 : 0;
}
"""

HOST_SAPP_FLOWS_C = r"""
#include "nknboot.h"
#include "crypto.h"
#include "snor.h"
#include "nand.h"
#include "sdhci_fat32.h"
#include "usb_dwc3.h"
#include "display.h"
#include "keypad.h"
#include "power.h"
#include "fw_pkg.h"
#include "recovery.h"
#include "backup_card.h"
#include "camera_ui.h"

extern int printf(const char *fmt, ...);
extern void *calloc(size_t nmemb, size_t size);
extern void free(void *ptr);

uint8_t g_host_rec_unit_buf[256u * 1024u];

/* ========================================================================= */
/* Freestanding String/Memory Helpers (matching uart.c)                      */
/* ========================================================================= */

void *kmemcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *kmemset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

int kmemcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

size_t kstrlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

int kstrcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int kstrncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
        }
    }
    return 0;
}

static char h_up(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c; }
static bool h_ieq(const char *a, const char *b) {
    while (*a && *b) {
        if (h_up(*a++) != h_up(*b++)) return false;
    }
    return *a == '\0' && *b == '\0';
}
static bool h_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nl = kstrlen(needle);
    for (size_t i = 0; hay[i]; i++) {
        if (kstrncmp(hay + i, needle, nl) == 0) return true;
    }
    return false;
}

static void h_copy(char *dst, size_t cap, const char *src) {
    size_t i = 0;
    while (src && src[i] && i + 1u < cap) { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

/* ========================================================================= */
/* Silent UART / LED / Power / USB / Keypad / Backup Stubs                   */
/* ========================================================================= */

void uart_puts(const char *s) { (void)s; }
void uart_putc(char c) { (void)c; }
void uart_puthex8(uint8_t v) { (void)v; }
void uart_puthex32(uint32_t v) { (void)v; }
void uart_puthex64(uint64_t v) { (void)v; }
void uart_putdec(uint64_t v) { (void)v; }
void uart_putbytes_hex(const uint8_t *buf, size_t len) { (void)buf; (void)len; }
void led_blink(uint32_t count, uint32_t on_us, uint32_t off_us) { (void)count; (void)on_us; (void)off_us; }
bool power_poll_switch_off(void) { return false; }
bool usb_dwc3_present(void) { return false; }
void usb_dwc3_get_status(usb_dwc3_status_t *out) { if (out) kmemset(out, 0, sizeof(*out)); }
void usb_cdc_poll(void) {}
bool usb_cdc_saw_host(void) { return false; }
bool usb_cdc_is_ready(void) { return false; }
int probe_read32(uint64_t addr, uint32_t *out_val, fault_info_t *out_fault) {
    (void)addr;
    if (out_val) *out_val = 0u;
    if (out_fault) kmemset(out_fault, 0, sizeof(*out_fault));
    return -1;
}
int display_bus_i2c0_read(uint8_t addr, uint8_t reg, uint8_t *buf, size_t len, uint32_t *out_stat, uint32_t *out_err) {
    (void)addr; (void)reg; (void)buf; (void)len; (void)out_stat; (void)out_err;
    return NKNS_ERR_NOT_READY;
}
int display_bus_i2c0_write(uint8_t addr, uint8_t reg, uint8_t val, uint32_t *out_stat, uint32_t *out_err) {
    (void)addr; (void)reg; (void)val; (void)out_stat; (void)out_err;
    return NKNS_ERR_NOT_READY;
}
int display_bus_i2c0_write_buf(uint8_t addr, const uint8_t *buf, size_t len, uint32_t *out_stat, uint32_t *out_err) {
    (void)addr; (void)buf; (void)len; (void)out_stat; (void)out_err;
    return NKNS_ERR_NOT_READY;
}
void card_backup_set_progress_cb(card_backup_progress_fn cb, void *ctx) { (void)cb; (void)ctx; }
int card_backup_execute(uint32_t scope_mask, uint32_t max_nor_bytes, uint32_t max_nand_pages, card_backup_result_t *out) {
    (void)scope_mask; (void)max_nor_bytes; (void)max_nand_pages;
    if (out) kmemset(out, 0, sizeof(*out));
    return NKNS_ERR_NOT_READY;
}

/* ========================================================================= */
/* Mock Display Capturing Every Rendered String                              */
/* ========================================================================= */

#define MAX_DRAWN_STRS 256
static char g_drawn_strs[MAX_DRAWN_STRS][128];
static uint32_t g_drawn_count = 0u;

static void mock_display_clear_log(void) { g_drawn_count = 0u; }

bool display_is_ready(void) { return true; }
uint32_t display_width(void) { return DISPLAY_DEFAULT_WIDTH; }
uint32_t display_height(void) { return DISPLAY_DEFAULT_HEIGHT; }
void display_clear(uint32_t rgb) { (void)rgb; }
void display_fill_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t rgb) {
    (void)x; (void)y; (void)w; (void)h; (void)rgb;
}
void display_draw_hline(uint32_t x, uint32_t y, uint32_t w, uint32_t rgb) {
    (void)x; (void)y; (void)w; (void)rgb;
}
void display_draw_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t t, uint32_t rgb) {
    (void)x; (void)y; (void)w; (void)h; (void)t; (void)rgb;
}
uint32_t display_measure_text(const char *s, uint32_t scale) {
    return (uint32_t)kstrlen(s) * ((scale >= 2u) ? 12u : 8u);
}
uint32_t display_font_height(uint32_t scale) { return (scale >= 2u) ? 27u : 18u; }
void display_present(void) {}

void display_draw_text(uint32_t x, uint32_t y, const char *s, uint32_t fg, uint32_t bg, bool op, uint32_t scale) {
    (void)x; (void)y; (void)fg; (void)bg; (void)op; (void)scale;
    if (s && g_drawn_count < MAX_DRAWN_STRS) {
        h_copy(g_drawn_strs[g_drawn_count++], 128u, s);
    }
}

void display_draw_text_n(uint32_t x, uint32_t y, const char *s, uint32_t max_chars, uint32_t fg, uint32_t bg, bool op, uint32_t scale) {
    (void)x; (void)y; (void)fg; (void)bg; (void)op; (void)scale;
    if (s && g_drawn_count < MAX_DRAWN_STRS) {
        size_t n = kstrlen(s);
        if (n > max_chars) n = max_chars;
        if (n >= 128u) n = 127u;
        kmemcpy(g_drawn_strs[g_drawn_count], s, n);
        g_drawn_strs[g_drawn_count][n] = '\0';
        g_drawn_count++;
    }
}

static bool mock_display_has_exact(const char *want) {
    for (uint32_t i = 0; i < g_drawn_count; i++) {
        if (kstrcmp(g_drawn_strs[i], want) == 0) return true;
    }
    return false;
}

static bool mock_display_has_substr(const char *sub) {
    for (uint32_t i = 0; i < g_drawn_count; i++) {
        if (h_contains(g_drawn_strs[i], sub)) return true;
    }
    return false;
}

/* ========================================================================= */
/* Mock 128 MiB SNOR with Strict Anti-Brick Boundary Monitors                */
/* ========================================================================= */

static uint8_t *g_snor_mem = NULL;
static uint32_t g_mock_erases = 0u;
static uint32_t g_mock_programs = 0u;
static uint32_t g_mock_danger_violations = 0u;
static uint32_t g_mock_min_write = 0xFFFFFFFFu;
static uint32_t g_mock_max_write = 0u;

static void mock_snor_reset_stats(void) {
    g_mock_erases = 0u;
    g_mock_programs = 0u;
    g_mock_danger_violations = 0u;
    g_mock_min_write = 0xFFFFFFFFu;
    g_mock_max_write = 0u;
}

static void mock_snor_record_write(uint32_t off, uint32_t len, uint32_t flags) {
    if (off < SC2007_SNOR_BOOT_END || off + len > SC2007_SNOR_EG_END ||
        (flags & SNOR_FLAG_ALLOW_TAIL_DANGER) != 0u) {
        g_mock_danger_violations++;
    }
    if (off < g_mock_min_write) g_mock_min_write = off;
    if (off + len > g_mock_max_write) g_mock_max_write = off + len;
}

uint32_t snor_unit_size(void) { return SC2007_SNOR_UNIT_SIZE; }
uint32_t snor_detected_size(void) { return SC2007_SNOR_WIN_SIZE; }

int snor_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (!g_snor_mem || !dst || off > SC2007_SNOR_WIN_SIZE || len > SC2007_SNOR_WIN_SIZE - off) {
        return NKNS_ERR_BAD_ARG;
    }
    kmemcpy(dst, g_snor_mem + off, len);
    return NKNS_OK;
}

int snor_crc32(uint32_t off, uint32_t len, uint32_t *out_crc) {
    if (!g_snor_mem || !out_crc || off > SC2007_SNOR_WIN_SIZE || len > SC2007_SNOR_WIN_SIZE - off) {
        return NKNS_ERR_BAD_ARG;
    }
    *out_crc = crc32_calc(g_snor_mem + off, len);
    return NKNS_OK;
}

int snor_hash(uint32_t off, uint32_t len, uint32_t *out_crc, uint8_t out_sha256[32]) {
    if (!g_snor_mem || off > SC2007_SNOR_WIN_SIZE || len > SC2007_SNOR_WIN_SIZE - off) {
        return NKNS_ERR_BAD_ARG;
    }
    if (out_crc) *out_crc = crc32_calc(g_snor_mem + off, len);
    if (out_sha256) sha256_calc(g_snor_mem + off, len, out_sha256);
    return NKNS_OK;
}

int snor_erase_unit_64k(uint32_t unit, uint32_t expected_crc32, uint32_t flags) {
    if (unit >= SC2007_SNOR_UNITS) return NKNS_ERR_BAD_ARG;
    uint32_t off = unit * SC2007_SNOR_UNIT_SIZE;
    mock_snor_record_write(off, SC2007_SNOR_UNIT_SIZE, flags);
    if (off < SC2007_SNOR_BOOT_END) return NKNS_ERR_DANGER;
    if (off + SC2007_SNOR_UNIT_SIZE > SC2007_SNOR_EG_END && !(flags & SNOR_FLAG_ALLOW_TAIL_DANGER)) {
        return NKNS_ERR_DANGER;
    }
    if (flags & SNOR_FLAG_CHECK_CRC) {
        if (crc32_calc(g_snor_mem + off, SC2007_SNOR_UNIT_SIZE) != expected_crc32) {
            return NKNS_ERR_CRC;
        }
    }
    kmemset(g_snor_mem + off, 0xFF, SC2007_SNOR_UNIT_SIZE);
    g_mock_erases++;
    return NKNS_OK;
}

int snor_erase_subsector_4k(uint32_t off, uint32_t expected_crc32, uint32_t flags) {
    if ((off & 0xFFFu) != 0u || off + 4096u > SC2007_SNOR_WIN_SIZE) return NKNS_ERR_BAD_ARG;
    mock_snor_record_write(off, 4096u, flags);
    if (off < SC2007_SNOR_BOOT_END) return NKNS_ERR_DANGER;
    if (off + 4096u > SC2007_SNOR_EG_END && !(flags & SNOR_FLAG_ALLOW_TAIL_DANGER)) {
        return NKNS_ERR_DANGER;
    }
    if (flags & SNOR_FLAG_CHECK_CRC) {
        if (crc32_calc(g_snor_mem + off, 4096u) != expected_crc32) {
            return NKNS_ERR_CRC;
        }
    }
    kmemset(g_snor_mem + off, 0xFF, 4096u);
    g_mock_erases++;
    return NKNS_OK;
}

int snor_program_page(uint32_t off, const uint8_t *data, uint32_t len, uint32_t flags) {
    if (!data || len == 0u || len > 256u || (len & 3u) != 0u || (off & 3u) != 0u) return NKNS_ERR_BAD_ARG;
    if (((off & 255u) + len) > 256u) return NKNS_ERR_BAD_ARG;
    mock_snor_record_write(off, len, flags);
    if (off < SC2007_SNOR_BOOT_END) return NKNS_ERR_DANGER;
    if (off + len > SC2007_SNOR_EG_END && !(flags & SNOR_FLAG_ALLOW_TAIL_DANGER)) {
        return NKNS_ERR_DANGER;
    }
    kmemcpy(g_snor_mem + off, data, len);
    g_mock_programs++;
    return NKNS_OK;
}

/* ========================================================================= */
/* Mock Virtual FAT32 Card Filesystem                                        */
/* ========================================================================= */

#define MOCK_MAX_VFILES 48
typedef struct {
    bool           used;
    uint32_t       parent_clus;
    uint32_t       self_clus;
    bool           is_dir;
    char           name[64];
    const uint8_t *data;
    uint32_t       size;
} mock_vfile_t;

static mock_vfile_t g_vfiles[MOCK_MAX_VFILES];
static bool g_mock_card_ready = true;
static bool g_mock_nand_ready = true;

static void vfs_clear(void) {
    kmemset(g_vfiles, 0, sizeof(g_vfiles));
}

static uint32_t vfs_add_dir(uint32_t parent_clus, const char *name, uint32_t dir_clus) {
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (!g_vfiles[i].used) {
            g_vfiles[i].used = true;
            g_vfiles[i].parent_clus = parent_clus;
            g_vfiles[i].self_clus = dir_clus;
            g_vfiles[i].is_dir = true;
            h_copy(g_vfiles[i].name, sizeof(g_vfiles[i].name), name);
            return dir_clus;
        }
    }
    return 0u;
}

static void vfs_add_file(uint32_t parent_clus, const char *name, const uint8_t *data, uint32_t size) {
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (g_vfiles[i].used && !g_vfiles[i].is_dir &&
            g_vfiles[i].parent_clus == parent_clus && h_ieq(g_vfiles[i].name, name)) {
            g_vfiles[i].data = data;
            g_vfiles[i].size = size;
            return;
        }
    }
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (!g_vfiles[i].used) {
            g_vfiles[i].used = true;
            g_vfiles[i].parent_clus = parent_clus;
            g_vfiles[i].self_clus = 100u + i;
            g_vfiles[i].is_dir = false;
            h_copy(g_vfiles[i].name, sizeof(g_vfiles[i].name), name);
            g_vfiles[i].data = data;
            g_vfiles[i].size = size;
            return;
        }
    }
}

int card_init_and_mount(void) { return g_mock_card_ready ? NKNS_OK : NKNS_ERR_NOT_READY; }
bool card_is_ready(void) { return g_mock_card_ready; }
void card_get_info(card_info_t *out) {
    if (!out) return;
    kmemset(out, 0, sizeof(*out));
    out->ready = g_mock_card_ready ? 1u : 0u;
    out->backend = CARD_BACKEND_NVME_CFE;
    out->fs_type = CARD_FS_EXFAT;
}

uint32_t fat32_root_cluster(void) { return 2u; }

int fat32_find_subdir(uint32_t parent_clus, const char *name, uint32_t *out_clus) {
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (g_vfiles[i].used && g_vfiles[i].is_dir &&
            g_vfiles[i].parent_clus == parent_clus && h_ieq(g_vfiles[i].name, name)) {
            if (out_clus) *out_clus = g_vfiles[i].self_clus;
            return NKNS_OK;
        }
    }
    return NKNS_ERR_NOT_READY;
}

int fat32_enum_dir(uint32_t dir_clus, bool include_dirs, fat32_enum_cb_t cb, void *ctx) {
    if (!g_mock_card_ready || !cb) return NKNS_ERR_NOT_READY;
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (!g_vfiles[i].used || g_vfiles[i].parent_clus != dir_clus) continue;
        if (g_vfiles[i].is_dir && !include_dirs) continue;
        fat32_root_entry_t ent;
        kmemset(&ent, 0, sizeof(ent));
        h_copy(ent.name, sizeof(ent.name), g_vfiles[i].name);
        h_copy(ent.short83, sizeof(ent.short83), g_vfiles[i].name);
        ent.first_clus = g_vfiles[i].self_clus;
        ent.file_size = g_vfiles[i].size;
        ent.is_dir = g_vfiles[i].is_dir;
        if (!cb(&ent, ctx)) break;
    }
    return NKNS_OK;
}

int fat32_enum_root(fat32_enum_cb_t cb, void *ctx) {
    return fat32_enum_dir(2u, false, cb, ctx);
}

int fat32_open_entry(const fat32_root_entry_t *ent, fat32_file_t *out) {
    if (!ent || !out) return NKNS_ERR_BAD_ARG;
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (g_vfiles[i].used && !g_vfiles[i].is_dir && g_vfiles[i].self_clus == ent->first_clus) {
            kmemset(out, 0, sizeof(*out));
            out->first_clus = i + 1u; /* encode slot index + 1 */
            out->file_size = g_vfiles[i].size;
            out->pos = 0u;
            return NKNS_OK;
        }
    }
    return NKNS_ERR_NOT_READY;
}

int fat32_open_in_dir(uint32_t dir_clus, const char *name, fat32_file_t *out) {
    if (!g_mock_card_ready || !name || !out) return NKNS_ERR_NOT_READY;
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (g_vfiles[i].used && !g_vfiles[i].is_dir &&
            g_vfiles[i].parent_clus == dir_clus && h_ieq(g_vfiles[i].name, name)) {
            kmemset(out, 0, sizeof(*out));
            out->first_clus = i + 1u;
            out->file_size = g_vfiles[i].size;
            out->pos = 0u;
            return NKNS_OK;
        }
    }
    return NKNS_ERR_NOT_READY;
}

int fat32_open_root(const char *name, fat32_file_t *out) {
    return fat32_open_in_dir(2u, name, out);
}

int fat32_seek(fat32_file_t *f, uint32_t pos) {
    if (!f || f->first_clus == 0u || pos > f->file_size) return NKNS_ERR_BAD_ARG;
    f->pos = pos;
    return NKNS_OK;
}

int fat32_read(fat32_file_t *f, void *buf, uint32_t len, uint32_t *out_read) {
    if (!f || !buf || f->first_clus == 0u || f->first_clus > MOCK_MAX_VFILES) return NKNS_ERR_BAD_ARG;
    const mock_vfile_t *vf = &g_vfiles[f->first_clus - 1u];
    uint32_t avail = (f->pos < vf->size) ? (vf->size - f->pos) : 0u;
    uint32_t take = (len < avail) ? len : avail;
    if (take > 0u && vf->data) {
        kmemcpy(buf, vf->data + f->pos, take);
    }
    f->pos += take;
    if (out_read) *out_read = take;
    return NKNS_OK;
}

int fat32_rename_root(const char *old_name, const char *new_name) {
    for (uint32_t i = 0; i < MOCK_MAX_VFILES; i++) {
        if (g_vfiles[i].used && g_vfiles[i].parent_clus == 2u && h_ieq(g_vfiles[i].name, old_name)) {
            h_copy(g_vfiles[i].name, sizeof(g_vfiles[i].name), new_name);
            return NKNS_OK;
        }
    }
    return NKNS_ERR_NOT_READY;
}

/* Mock NAND stubs for camera_ui.c */
int nand_init_and_mount(void) { return g_mock_nand_ready ? NKNS_OK : NKNS_ERR_NOT_READY; }
bool nand_is_ready(void) { return g_mock_nand_ready; }
uint32_t nand_page_size(void) { return NAND_MAIN_SIZE; }
uint32_t nand_oob_size(void) { return NAND_OOB_SIZE; }
uint32_t nand_ppb(void) { return NAND_PPB; }
uint32_t nand_total_blocks(void) { return NAND_TOTAL_BLOCKS; }
void nand_get_info(nand_info_t *out) {
    if (!out) return;
    kmemset(out, 0, sizeof(*out));
    out->mounted = g_mock_nand_ready ? 1u : 0u;
    out->total_blocks = NAND_TOTAL_BLOCKS;
    out->logical_pages = 55104u;
    out->mapped_pages = 16u;
    kmemcpy(out->nisi_magic, "NISI", 4u);
}
bool nand_probe_nisi_file(uint32_t dir_clus, const char *filename, uint32_t *out_pages) {
    fat32_file_t f;
    if (fat32_open_in_dir(dir_clus, filename, &f) != NKNS_OK) return false;
    uint32_t rem = f.file_size % NAND_MAIN_SIZE;
    if (f.file_size < NAND_MAIN_SIZE || (rem != 0u && rem != 2u)) return false;
    uint8_t magic[4];
    uint32_t got = 0u;
    if (fat32_read(&f, magic, 4u, &got) != NKNS_OK || got != 4u) return false;
    if (kmemcmp(magic, "NISI", 4u) != 0) return false;
    if (out_pages) *out_pages = (f.file_size - rem) / NAND_MAIN_SIZE;
    return true;
}
int nand_restore_nisi_from_file(uint32_t dir_clus, const char *filename,
                                nand_progress_fn prog_cb, void *prog_ctx,
                                nand_restore_result_t *out) {
    (void)dir_clus; (void)filename; (void)prog_cb; (void)prog_ctx;
    if (out) kmemset(out, 0, sizeof(*out));
    return NKNS_OK;
}

/* ========================================================================= */
/* Synthetic Fixture Builders                                                */
/* ========================================================================= */

static void wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void fill_det(uint8_t *buf, uint32_t len, uint32_t seed) {
    uint32_t x = seed;
    for (uint32_t i = 0; i < len; i++) {
        x = x * 1664525u + 1013904223u;
        buf[i] = (uint8_t)(x >> 24);
    }
}

static void hex_encode(const uint8_t *src, size_t n, char *dst) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        dst[i * 2u]     = hx[(src[i] >> 4) & 0xFu];
        dst[i * 2u + 1] = hx[src[i] & 0xFu];
    }
    dst[n * 2u] = '\0';
}

static size_t append_s(char *dst, size_t pos, size_t cap, const char *s) {
    while (s && *s && pos + 1u < cap) dst[pos++] = *s++;
    dst[pos] = '\0';
    return pos;
}

static size_t append_u32(char *dst, size_t pos, size_t cap, uint32_t v) {
    char tmp[16];
    int n = 0;
    if (v == 0u) tmp[n++] = '0';
    else while (v > 0u) { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (n > 0 && pos + 1u < cap) dst[pos++] = tmp[--n];
    dst[pos] = '\0';
    return pos;
}

static size_t append_hex32(char *dst, size_t pos, size_t cap, uint32_t v) {
    static const char hx[] = "0123456789abcdef";
    for (int sh = 28; sh >= 0 && pos + 1u < cap; sh -= 4) {
        dst[pos++] = hx[(v >> sh) & 0xFu];
    }
    dst[pos] = '\0';
    return pos;
}

/* Build deterministic synthetic key.json (zero real Nikon keys!) */
static uint32_t build_test_key_json(fw_pkg_key_t *out_key, char *json_buf, size_t cap) {
    kmemset(out_key, 0, sizeof(*out_key));
    for (uint32_t i = 0; i < 256u; i++) {
        out_key->t1[i] = (uint8_t)((i * 37u + 0x11u) & 0xFFu);
        out_key->t2[i] = (uint8_t)((i * 53u + 0x29u) & 0xFFu);
        out_key->t3[i] = (uint8_t)((i * 97u + 0x43u) & 0xFFu);
    }
    out_key->loaded = true;

    char h1[513], h2[513], h3[513];
    uint8_t s1[32], s2[32], s3[32];
    char sh1[65], sh2[65], sh3[65];
    hex_encode(out_key->t1, 256u, h1);
    hex_encode(out_key->t2, 256u, h2);
    hex_encode(out_key->t3, 256u, h3);
    sha256_calc(out_key->t1, 256u, s1);
    sha256_calc(out_key->t2, 256u, s2);
    sha256_calc(out_key->t3, 256u, s3);
    hex_encode(s1, 32u, sh1);
    hex_encode(s2, 32u, sh2);
    hex_encode(s3, 32u, sh3);

    size_t p = 0;
    p = append_s(json_buf, p, cap, "{\"T1\":\"");
    p = append_s(json_buf, p, cap, h1);
    p = append_s(json_buf, p, cap, "\",\"T2\":\"");
    p = append_s(json_buf, p, cap, h2);
    p = append_s(json_buf, p, cap, "\",\"T3\":\"");
    p = append_s(json_buf, p, cap, h3);
    p = append_s(json_buf, p, cap, "\",\"self_check\":{\"T1\":\"");
    p = append_s(json_buf, p, cap, sh1);
    p = append_s(json_buf, p, cap, "\",\"T2\":\"");
    p = append_s(json_buf, p, cap, sh2);
    p = append_s(json_buf, p, cap, "\",\"T3\":\"");
    p = append_s(json_buf, p, cap, sh3);
    p = append_s(json_buf, p, cap, "\"}}\n");
    return (uint32_t)p;
}

/* Build valid synthetic encrypted legacy Nikon .bin firmware package */
static uint32_t build_legacy_pkg(uint8_t *out, uint32_t cap,
                                 const fw_pkg_key_t *key,
                                 const char *eg_name,
                                 const uint8_t *eg_payload, uint32_t eg_len,
                                 const char *li_name,
                                 const uint8_t *li_payload, uint32_t li_len) {
    uint32_t count = 2u;
    uint32_t dir_size = 48u + 32u * count; /* 112 */
    uint32_t eg_mod_len = eg_len + 2u;
    uint32_t li_mod_len = li_len + 2u;
    uint32_t payload_end = dir_size + eg_mod_len + li_mod_len;
    uint32_t body_len = payload_end + FW_PKG_TRAILER_LEN;
    uint32_t total = FW_PKG_HEADER_SIZE + body_len;
    if (total > cap) return 0u;

    kmemset(out, 0, total);
    /* Outer 32B header (opaque metadata) */
    kmemcpy(out, "TEST_LEGACY_PKG_HEADER_00000000", 31u);
    uint8_t *body = out + FW_PKG_HEADER_SIZE;
    /* 32 ASCII spaces at body[0..31] (file offset 0x20..0x3F) */
    kmemset(body, 0x20, FW_PKG_SPACE_LEN);

    /* Directory header */
    wr_be32(body + 0x20u, count);
    wr_be32(body + 0x24u, dir_size);
    /* Entry 0: EG */
    uint8_t *e0 = body + 0x30u;
    kmemcpy(e0, eg_name, kstrlen(eg_name));
    wr_be32(e0 + 16u, dir_size);
    wr_be32(e0 + 20u, eg_mod_len);
    /* Entry 1: LI */
    uint8_t *e1 = body + 0x50u;
    kmemcpy(e1, li_name, kstrlen(li_name));
    wr_be32(e1 + 16u, dir_size + eg_mod_len);
    wr_be32(e1 + 20u, li_mod_len);

    /* Module 0: EG + BE16 CRC-16-XMODEM */
    kmemcpy(body + dir_size, eg_payload, eg_len);
    uint16_t eg_c16 = crc16_xmodem_update(0u, eg_payload, eg_len);
    wr_be16(body + dir_size + eg_len, eg_c16);

    /* Module 1: LI + BE16 CRC-16-XMODEM */
    kmemcpy(body + dir_size + eg_mod_len, li_payload, li_len);
    uint16_t li_c16 = crc16_xmodem_update(0u, li_payload, li_len);
    wr_be16(body + dir_size + eg_mod_len + li_len, li_c16);

    /* Outer package CRC-16-XMODEM over body[0..payload_end) + 14 zero bytes */
    uint16_t pkg_c16 = crc16_xmodem_update(0u, body, payload_end);
    wr_be16(body + payload_end, pkg_c16);

    /* Encrypt body[0x20..body_len) in place using symmetric 3-table XOR */
    fw_pkg_decrypt_body_range(key, 0u, body, body_len);
    return total;
}

static uint32_t build_legacy_pkg_3(uint8_t *out, uint32_t cap,
                                   const fw_pkg_key_t *key,
                                   const char *n0, const uint8_t *p0, uint32_t l0,
                                   const char *n1, const uint8_t *p1, uint32_t l1,
                                   const char *n2, const uint8_t *p2, uint32_t l2) {
    uint32_t count = 3u;
    uint32_t dir_size = 48u + 32u * count; /* 144 */
    uint32_t m0 = l0 + 2u, m1 = l1 + 2u, m2 = l2 + 2u;
    uint32_t payload_end = dir_size + m0 + m1 + m2;
    uint32_t body_len = payload_end + FW_PKG_TRAILER_LEN;
    uint32_t total = FW_PKG_HEADER_SIZE + body_len;
    if (total > cap) return 0u;

    kmemset(out, 0, total);
    kmemcpy(out, "TEST_LEGACY_PKG_HEADER_00000000", 31u);
    uint8_t *body = out + FW_PKG_HEADER_SIZE;
    kmemset(body, 0x20, FW_PKG_SPACE_LEN);
    wr_be32(body + 0x20u, count);
    wr_be32(body + 0x24u, dir_size);

    uint32_t o0 = dir_size;
    uint32_t o1 = o0 + m0;
    uint32_t o2 = o1 + m1;
    uint8_t *e0 = body + 0x30u;
    uint8_t *e1 = body + 0x50u;
    uint8_t *e2 = body + 0x70u;
    kmemcpy(e0, n0, kstrlen(n0)); wr_be32(e0 + 16u, o0); wr_be32(e0 + 20u, m0);
    kmemcpy(e1, n1, kstrlen(n1)); wr_be32(e1 + 16u, o1); wr_be32(e1 + 20u, m1);
    kmemcpy(e2, n2, kstrlen(n2)); wr_be32(e2 + 16u, o2); wr_be32(e2 + 20u, m2);

    kmemcpy(body + o0, p0, l0); wr_be16(body + o0 + l0, crc16_xmodem_update(0u, p0, l0));
    kmemcpy(body + o1, p1, l1); wr_be16(body + o1 + l1, crc16_xmodem_update(0u, p1, l1));
    kmemcpy(body + o2, p2, l2); wr_be16(body + o2 + l2, crc16_xmodem_update(0u, p2, l2));
    wr_be16(body + payload_end, crc16_xmodem_update(0u, body, payload_end));
    fw_pkg_decrypt_body_range(key, 0u, body, body_len);
    return total;
}

static void init_stock_z8_snor(const char *fw_ver_str) {
    /* Deterministic BootFW [0..0x160000), erased EG [0x160000..0x05980000), deterministic Tail */
    fill_det(g_snor_mem, SC2007_SNOR_BOOT_END, 0xB0070001u);
    kmemset(g_snor_mem + SC2007_SNOR_EG_START, 0xFF, SC2007_SNOR_EG_SIZE);
    fill_det(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, 0x7A110001u);

    /* Valid AArch64 EG entry word (NOP 0xD503201F) */
    wr_le32(g_snor_mem + SC2007_SNOR_EG_START, 0xD503201Fu);

    /* Cave #0 [0x196000..0x196FFF] & Canary [0x1C0000..0x1C1FFF] = all-0x00 */
    kmemset(g_snor_mem + 0x00196000u, 0x00, 4096u);
    kmemset(g_snor_mem + 0x001C0000u, 0x00, 8192u);

    /* Hook subsector [0xD6A000..0xD6AFFF] with exact Z 8 v3.12 stock & guard words */
    fill_det(g_snor_mem + 0x00D6A000u, 4096u, 0x0D6A0001u);
    wr_le32(g_snor_mem + 0x00D6AFB4u, 0x941066CCu); /* GUARD_PREV */
    wr_le32(g_snor_mem + 0x00D6AFB8u, 0x97D06B72u); /* HOOK_STOCK */
    wr_le32(g_snor_mem + 0x00D6AFBCu, 0xA9417BF3u); /* GUARD_NEXT */

    /* Official Z 8 EG version trailer at 0x04F64950 */
    if (fw_ver_str && fw_ver_str[0]) {
        kmemcpy(g_snor_mem + 0x04F64950u, fw_ver_str, kstrlen(fw_ver_str) + 1u);
    }
}

static uint32_t build_stub_txt(char *out, size_t cap,
                               const char *model, const char *fw_ver,
                               uint32_t stub_size, uint32_t stub_crc,
                               uint32_t cave_off, uint32_t canary_off,
                               uint32_t hook_off, uint32_t hook_stock,
                               uint32_t hook_patch, uint32_t guard_prev,
                               uint32_t guard_next) {
    size_t p = 0;
    p = append_s(out, p, cap, "NKNSTUB=1\nMODEL=");
    p = append_s(out, p, cap, model);
    p = append_s(out, p, cap, "\nFW_VER=");
    p = append_s(out, p, cap, fw_ver);
    p = append_s(out, p, cap, "\nSTUB_FILE=ML_STUB.BIN\nSTUB_SIZE=");
    p = append_u32(out, p, cap, stub_size);
    p = append_s(out, p, cap, "\nSTUB_CRC32=0x");
    p = append_hex32(out, p, cap, stub_crc);
    p = append_s(out, p, cap, "\nCAVE_OFF=0x");
    p = append_hex32(out, p, cap, cave_off);
    p = append_s(out, p, cap, "\nCANARY_OFF=0x");
    p = append_hex32(out, p, cap, canary_off);
    p = append_s(out, p, cap, "\nHOOK_OFF=0x");
    p = append_hex32(out, p, cap, hook_off);
    p = append_s(out, p, cap, "\nHOOK_STOCK=0x");
    p = append_hex32(out, p, cap, hook_stock);
    p = append_s(out, p, cap, "\nHOOK_PATCH=0x");
    p = append_hex32(out, p, cap, hook_patch);
    p = append_s(out, p, cap, "\nGUARD_PREV=0x");
    p = append_hex32(out, p, cap, guard_prev);
    p = append_s(out, p, cap, "\nGUARD_NEXT=0x");
    p = append_hex32(out, p, cap, guard_next);
    p = append_s(out, p, cap, "\n");
    return (uint32_t)p;
}

static keypad_state_t make_tap(uint16_t x, uint16_t y) {
    keypad_state_t ks;
    kmemset(&ks, 0, sizeof(ks));
    ks.ready = true;
    ks.touch_mode = true;
    ks.touch_tapped = true;
    ks.touch_x = x;
    ks.touch_y = y;
    ks.power_switch_known = true;
    ks.power_switch_on = true;
    return ks;
}

static keypad_state_t make_key(uint32_t key_mask) {
    keypad_state_t ks;
    kmemset(&ks, 0, sizeof(ks));
    ks.ready = true;
    ks.pressed = key_mask;
    ks.power_switch_known = true;
    ks.power_switch_on = true;
    return ks;
}

static int g_gate_fails[6];
static int g_gate_checks[6];

static void record_check(int gate, const char *name, bool ok, const char *detail) {
    g_gate_checks[gate]++;
    if (ok) {
        printf("CHECK:S%d:PASS:%s:%s\n", gate, name, detail ? detail : "");
    } else {
        g_gate_fails[gate]++;
        printf("CHECK:S%d:FAIL:%s:%s\n", gate, name, detail ? detail : "");
    }
}

static bool modal_has_will_damage(const camera_ui_t *ui) {
    return h_contains(ui->confirm_line1, "WILL DAMAGE") ||
           h_contains(ui->confirm_line2, "WILL DAMAGE") ||
           h_contains(ui->confirm_line3, "WILL DAMAGE") ||
           h_contains(ui->confirm_line4, "WILL DAMAGE");
}

static bool has_forbidden_marker(const char *s) {
    if (!s) return false;
    for (size_t i = 0; s[i]; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c >= 0x80u) return true; /* non-ASCII glyph (e.g. UTF-8 checkmark) */
        if (s[i] == '[' && s[i + 1] != '\0' && s[i + 2] == ']') {
            char m = s[i + 1];
            if (m == 'x' || m == 'X' || m == 'v' || m == 'V') return true;
        }
    }
    return false;
}

/* ========================================================================= */
/* Gate S2 Dynamic Tests: FW Restore & Advanced Restore SAPP-Region Avoidance*/
/* ========================================================================= */

static void run_gate_s2_tests(void) {
    fw_pkg_key_t key;
    static char key_json[4096];
    uint32_t key_len = build_test_key_json(&key, key_json, sizeof(key_json));

    static uint8_t eg_pay[2u * 65536u + 1024u];
    fill_det(eg_pay, sizeof(eg_pay), 0xE6207001u);
    wr_le32(eg_pay, 0xD503201Fu); /* valid AArch64 NOP */

    static uint8_t li_pay[4096u];
    fill_det(li_pay, sizeof(li_pay), 0x11207001u);
    kmemcpy(li_pay, "NISI", 4u);

    static uint8_t pkg_z8[256u * 1024u];
    uint32_t pkg_z8_len = build_legacy_pkg(pkg_z8, sizeof(pkg_z8), &key,
                                           "eg207000.bin", eg_pay, sizeof(eg_pay),
                                           "li207000.bin", li_pay, sizeof(li_pay));

    static uint8_t pkg_z9[256u * 1024u];
    uint32_t pkg_z9_len = build_legacy_pkg(pkg_z9, sizeof(pkg_z9), &key,
                                           "eg199000.bin", eg_pay, sizeof(eg_pay),
                                           "li199000.bin", li_pay, sizeof(li_pay));

    /* 2A: Official Z_8_0312.bin FW Restore */
    init_stock_z8_snor("Ver.03.12.00");
    uint32_t boot_crc0 = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    uint32_t tail_crc0 = crc32_calc(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE);
    vfs_clear();
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "Z_8_0312.bin", pkg_z8, pkg_z8_len);

    mock_snor_reset_stats();
    recovery_result_t rres;
    int rc = recovery_flash_official_pkg("Z_8_0312.bin", NULL, &rres);
    uint32_t boot_crc1 = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    uint32_t tail_crc1 = crc32_calc(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE);
    bool s2a_ok = (rc == NKNS_OK &&
                   g_mock_danger_violations == 0u &&
                   g_mock_min_write >= SC2007_SNOR_EG_START &&
                   g_mock_max_write <= SC2007_SNOR_EG_END &&
                   boot_crc0 == boot_crc1 && tail_crc0 == tail_crc1 &&
                   kmemcmp(g_snor_mem + SC2007_SNOR_EG_START, eg_pay, sizeof(eg_pay)) == 0);
    record_check(2, "fw_restore_official_pkg_skips_sapp_and_tail", s2a_ok,
                 "Z_8_0312.bin flashed strictly inside [0x160000..0x05980000); BootFW+Tail bit-exact");

    /* 2B: Wrong-model official package (Z_9_0500.bin with eg1990) MUST be rejected with 0 writes */
    vfs_clear();
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "Z_9_0500.bin", pkg_z9, pkg_z9_len);
    mock_snor_reset_stats();
    rc = recovery_flash_official_pkg("Z_9_0500.bin", NULL, &rres);
    bool s2b_ok = (rc == NKNS_ERR_BAD_IMAGE && g_mock_erases == 0u && g_mock_programs == 0u);
    record_check(2, "fw_restore_wrong_model_eg1990_blocked", s2b_ok,
                 "Z_9_0500.bin (eg1990) rejected on Z 8 with 0 NOR erases/programs");

    /* 2C: Advanced Restore from full 128 MiB NOR_FULL.BIN with POISONED BootFW & Tail */
    init_stock_z8_snor("Ver.03.12.00");
    boot_crc0 = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    tail_crc0 = crc32_calc(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE);

    uint8_t *poison_nor = (uint8_t *)calloc(1u, SC2007_SNOR_WIN_SIZE);
    kmemcpy(poison_nor, g_snor_mem, SC2007_SNOR_WIN_SIZE);
    /* Poison BootFW/SAPP region and Calibration Tail inside backup image */
    kmemset(poison_nor, 0xA5, SC2007_SNOR_BOOT_END);
    kmemset(poison_nor + SC2007_SNOR_EG_END, 0x5A, SC2007_SNOR_TAIL_SIZE);
    /* Modify exactly 2 EG units (units 22 and 23) to prove EG restore happens while skipping unchanged */
    fill_det(poison_nor + SC2007_SNOR_EG_START, 2u * SC2007_SNOR_UNIT_SIZE, 0xAD002223u);
    wr_le32(poison_nor + SC2007_SNOR_EG_START, 0xD503201Fu);

    vfs_clear();
    uint32_t nkndump_c = vfs_add_dir(2u, "NKNDUMP", 10u);
    uint32_t dump1_c = vfs_add_dir(nkndump_c, "DUMP0001", 11u);
    vfs_add_file(dump1_c, "NOR_FULL.BIN", poison_nor, SC2007_SNOR_WIN_SIZE);

    mock_snor_reset_stats();
    rc = recovery_flash_eg_from_dir(dump1_c, "NOR_FULL.BIN", NULL, true, &rres);
    boot_crc1 = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    tail_crc1 = crc32_calc(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE);
    bool s2c_ok = (rc == NKNS_OK &&
                   rres.units_written == 2u &&
                   g_mock_danger_violations == 0u &&
                   g_mock_min_write == SC2007_SNOR_EG_START &&
                   g_mock_max_write == SC2007_SNOR_EG_START + 2u * SC2007_SNOR_UNIT_SIZE &&
                   boot_crc0 == boot_crc1 && tail_crc0 == tail_crc1 &&
                   kmemcmp(g_snor_mem + SC2007_SNOR_EG_START, poison_nor + SC2007_SNOR_EG_START,
                           2u * SC2007_SNOR_UNIT_SIZE) == 0);
    record_check(2, "adv_restore_full_nor_skips_poisoned_sapp_and_tail", s2c_ok,
                 "128 MiB NOR_FULL.BIN wrote only 2 changed EG units; poisoned BootFW/Tail never touched");
    free(poison_nor);

    /* 2D: Advanced Restore EG_STOCK.BIN with 2B CRC-16 trailer + negative NISI rejection */
    static uint8_t eg_with_tr[65536u + 2u];
    fill_det(eg_with_tr, 65536u, 0xE6570C01u);
    wr_le32(eg_with_tr, 0xD503201Fu);
    wr_be16(eg_with_tr + 65536u, crc16_xmodem_update(0u, eg_with_tr, 65536u));

    vfs_clear();
    vfs_add_file(2u, "EG_STOCK.BIN", eg_with_tr, sizeof(eg_with_tr));
    vfs_add_file(2u, "BAD_NISI.BIN", li_pay, sizeof(li_pay));
    mock_snor_reset_stats();
    rc = recovery_flash_eg_from_dir(2u, "EG_STOCK.BIN", NULL, false, &rres);
    bool s2d_ok = (rc == NKNS_OK && rres.bytes_written == 65536u &&
                   g_mock_danger_violations == 0u &&
                   g_mock_min_write >= SC2007_SNOR_EG_START &&
                   g_mock_max_write <= SC2007_SNOR_EG_END);
    record_check(2, "adv_restore_eg_stock_confined", s2d_ok,
                 "EG_STOCK.BIN trailer stripped and flashed strictly inside EG");

    mock_snor_reset_stats();
    rc = recovery_flash_eg_from_dir(2u, "BAD_NISI.BIN", NULL, false, &rres);
    bool s2e_ok = (rc == NKNS_ERR_BAD_IMAGE && g_mock_erases == 0u && g_mock_programs == 0u);
    record_check(2, "adv_restore_rejects_nisi_as_nor", s2e_ok,
                 "NISI image rejected for NOR restore with 0 writes");

    /* 2F: Official .bin containing POISONED bt207000.bin (BootFW) alongside eg207000.bin
     * MUST ignore bt207000.bin completely and flash ONLY eg207000.bin inside [0x160000..0x05980000) */
    init_stock_z8_snor("Ver.03.12.00");
    boot_crc0 = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    tail_crc0 = crc32_calc(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE);
    static uint8_t poison_bt[8192u];
    kmemset(poison_bt, 0xDE, sizeof(poison_bt));
    static uint8_t pkg_z8_bt[256u * 1024u];
    uint32_t pkg_z8_bt_len = build_legacy_pkg_3(pkg_z8_bt, sizeof(pkg_z8_bt), &key,
                                                "bt207000.bin", poison_bt, sizeof(poison_bt),
                                                "eg207000.bin", eg_pay, sizeof(eg_pay),
                                                "li207000.bin", li_pay, sizeof(li_pay));
    vfs_clear();
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "Z_8_0312.bin", pkg_z8_bt, pkg_z8_bt_len);
    mock_snor_reset_stats();
    rc = recovery_flash_official_pkg("Z_8_0312.bin", NULL, &rres);
    boot_crc1 = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    tail_crc1 = crc32_calc(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE);
    bool s2f_ok = (rc == NKNS_OK && g_mock_danger_violations == 0u &&
                   g_mock_min_write >= SC2007_SNOR_EG_START &&
                   g_mock_max_write <= SC2007_SNOR_EG_END &&
                   boot_crc0 == boot_crc1 && tail_crc0 == tail_crc1 &&
                   kmemcmp(g_snor_mem + SC2007_SNOR_EG_START, eg_pay, sizeof(eg_pay)) == 0);
    record_check(2, "fw_restore_ignores_bt2070_bootfw_module", s2f_ok,
                 "Official .bin with poisoned bt207000.bin flashes only eg207000.bin; BootFW+Tail bit-exact");

    /* 2G: BootFW-only .bin (bt207000.bin + li207000.bin, no eg*) MUST fail with 0 NOR writes */
    static uint8_t pkg_bt_only[32u * 1024u];
    uint32_t pkg_bt_only_len = build_legacy_pkg(pkg_bt_only, sizeof(pkg_bt_only), &key,
                                                "bt207000.bin", poison_bt, sizeof(poison_bt),
                                                "li207000.bin", li_pay, sizeof(li_pay));
    vfs_clear();
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "Z_8_0312.bin", pkg_bt_only, pkg_bt_only_len);
    mock_snor_reset_stats();
    rc = recovery_flash_official_pkg("Z_8_0312.bin", NULL, &rres);
    bool s2g_ok = (rc == NKNS_ERR_BAD_IMAGE && g_mock_erases == 0u && g_mock_programs == 0u);
    record_check(2, "fw_restore_rejects_bootfw_only_pkg", s2g_ok,
                 "BootFW-only .bin (no eg2070*) rejected with 0 writes");

    /* 2H: SAPPLED.BIN container MUST be rejected both as Advanced Restore EG_STOCK.BIN
     * AND if embedded as eg207000.bin inside an official .bin package (0 NOR writes) */
    static uint8_t fake_sapp[0x2000u];
    kmemset(fake_sapp, 0, sizeof(fake_sapp));
    wr_le32(fake_sapp + 0x0000u, 0x14000580u); /* B +0x1600 */
    kmemcpy(fake_sapp + 0x1510u, "SAPP", 4u);
    fake_sapp[0x1524u] = 0x04u;
    fake_sapp[0x1525u] = 0x02u;
    wr_le32(fake_sapp + 0x1600u, 0xD503201Fu);

    vfs_clear();
    vfs_add_file(2u, "EG_STOCK.BIN", fake_sapp, sizeof(fake_sapp));
    mock_snor_reset_stats();
    int rc_sapp_adv = recovery_flash_eg_from_dir(2u, "EG_STOCK.BIN", NULL, false, &rres);
    bool s2h_adv = (rc_sapp_adv == NKNS_ERR_BAD_IMAGE && g_mock_erases == 0u && g_mock_programs == 0u);

    static uint8_t pkg_sapp_eg[32u * 1024u];
    uint32_t pkg_sapp_eg_len = build_legacy_pkg(pkg_sapp_eg, sizeof(pkg_sapp_eg), &key,
                                                "eg207000.bin", fake_sapp, sizeof(fake_sapp),
                                                "li207000.bin", li_pay, sizeof(li_pay));
    vfs_clear();
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "Z_8_0312.bin", pkg_sapp_eg, pkg_sapp_eg_len);
    mock_snor_reset_stats();
    int rc_sapp_pkg = recovery_flash_official_pkg("Z_8_0312.bin", NULL, &rres);
    bool s2h_pkg = (rc_sapp_pkg == NKNS_ERR_BAD_IMAGE && g_mock_erases == 0u && g_mock_programs == 0u);

    record_check(2, "sapp_container_rejected_in_adv_and_fw_restore", s2h_adv && s2h_pkg,
                 "SAPPLED.BIN signature blocked in both Advanced Restore and Official .bin FW Restore (0 writes)");
}

/* ========================================================================= */
/* Gate S3 Dynamic Tests: Backup Validity, FW Version & ML_STUB.TXT          */
/* ========================================================================= */

static void run_gate_s3_tests(void) {
    /* 3A: Live FW version detection */
    char fver[20], fshort[16];
    init_stock_z8_snor("Ver.03.12.00");
    bool det312 = recovery_detect_fw_version(fver, fshort) &&
                  kstrcmp(fver, "Ver.03.12.00") == 0 && kstrcmp(fshort, "3.12") == 0;
    init_stock_z8_snor("Ver.03.20.00");
    bool det320 = recovery_detect_fw_version(fver, fshort) &&
                  kstrcmp(fver, "Ver.03.20.00") == 0 && kstrcmp(fshort, "3.20") == 0;
    init_stock_z8_snor(NULL);
    bool det_unk = !recovery_detect_fw_version(fver, fshort);
    record_check(3, "live_fw_version_detection", det312 && det320 && det_unk,
                 "Detects Ver.03.12.00 / Ver.03.20.00 and rejects blank EG");

    /* Prepare valid synthetic ML_STUB.BIN */
    static uint8_t stub_bin[2048];
    fill_det(stub_bin, sizeof(stub_bin), 0x570B1234u);
    wr_le32(stub_bin, 0xD503201Fu); /* valid AArch64 NOP */
    uint32_t stub_crc = crc32_calc(stub_bin, sizeof(stub_bin));
    static char desc_buf[1024];

    /* 3B: Valid ML_STUB.TXT + install + revert round-trip */
    init_stock_z8_snor("Ver.03.12.00");
    uint32_t boot_crc0 = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    uint32_t tail_crc0 = crc32_calc(g_snor_mem + SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE);
    vfs_clear();
    uint32_t dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                                   sizeof(stub_bin), stub_crc,
                                   0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                                   0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);

    recovery_fw_compat_t compat;
    recovery_probe_fw_compat(&compat);
    bool probe_ok = (compat.fw_known && kstrcmp(compat.fw_ver, "Ver.03.12.00") == 0 &&
                     compat.desc_status == STUB_DESC_OK &&
                     compat.bin_err == STUB_BIN_ERR_NONE &&
                     compat.bin_found && compat.bin_size_ok && compat.bin_crc_ok &&
                     compat.bin_size_actual == sizeof(stub_bin) &&
                     compat.bin_crc32_actual == stub_crc &&
                     compat.stub_state == RECOVERY_STUB_STOCK &&
                     compat.can_patch && !compat.can_revert &&
                     compat.active_desc.guard_prev == 0x941066CCu &&
                     compat.active_desc.guard_next == 0xA9417BF3u);
    record_check(3, "ml_stub_txt_valid_probe", probe_ok,
                 "Valid Z8 Ver.03.12.00 ML_STUB.TXT + size/CRC32/guard/canary -> STUB_DESC_OK, bin_err=OK");

    mock_snor_reset_stats();
    recovery_result_t rres;
    int irc = recovery_install_stub_from_card("ML_STUB.BIN", NULL, &rres);
    recovery_probe_fw_compat(&compat);
    bool inst_ok = (irc == NKNS_OK && g_mock_danger_violations == 0u &&
                    rd_le32(g_snor_mem + 0x00D6AFB8u) == 0x97D0AC12u &&
                    kmemcmp(g_snor_mem + 0x00196000u, stub_bin, sizeof(stub_bin)) == 0 &&
                    compat.stub_state == RECOVERY_STUB_PATCHED && compat.can_revert &&
                    rres.boot_crc_after == boot_crc0 && rres.tail_crc_after == tail_crc0);
    int urc = recovery_uninstall_stub(&rres);
    recovery_probe_fw_compat(&compat);
    bool uninst_ok = (urc == NKNS_OK && g_mock_danger_violations == 0u &&
                      rd_le32(g_snor_mem + 0x00D6AFB8u) == 0x97D06B72u &&
                      compat.stub_state == RECOVERY_STUB_STOCK && !compat.can_revert);
    record_check(3, "ml_stub_install_and_revert_roundtrip", inst_ok && uninst_ok,
                 "Canary selftest + Cave#0 + Hook flip + clean revert with BootFW/Tail CRCs unchanged");

    /* 3C: Exhaustive ML_STUB.TXT & guard-word negative matrix */
    /* Missing ML_STUB.TXT */
    init_stock_z8_snor("Ver.03.12.00");
    vfs_clear();
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    recovery_probe_fw_compat(&compat);
    mock_snor_reset_stats();
    int blk_missing = recovery_install_stub_from_card("ML_STUB.BIN", NULL, &rres);
    record_check(3, "ml_stub_missing_txt_blocked",
                 compat.desc_status == STUB_DESC_MISSING && !compat.can_patch &&
                 blk_missing == NKNS_ERR_UNSUPPORTED && g_mock_erases == 0u,
                 "Missing ML_STUB.TXT blocks patching (can_patch=0, 0 writes)");

    /* Wrong MODEL=Z9 */
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z9", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    record_check(3, "ml_stub_wrong_model_blocked",
                 compat.desc_status == STUB_DESC_MODEL_MISMATCH && !compat.can_patch,
                 "MODEL=Z9 rejected on Z8 (STUB_DESC_MODEL_MISMATCH)");

    /* Wrong FW_VER (live Ver.03.20.00 vs Ver.03.12.00 descriptor) */
    init_stock_z8_snor("Ver.03.20.00");
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    mock_snor_reset_stats();
    int blk_fw = recovery_install_stub_from_card("ML_STUB.BIN", NULL, &rres);
    record_check(3, "ml_stub_fw_mismatch_blocked",
                 compat.desc_status == STUB_DESC_FW_MISMATCH && !compat.can_patch &&
                 blk_fw == NKNS_ERR_UNSUPPORTED && g_mock_erases == 0u,
                 "Live Ver.03.20.00 vs Ver.03.12.00 descriptor blocked (STUB_DESC_FW_MISMATCH, 0 writes)");

    /* Bad STUB_CRC32 + granular Card Pre-Flight bin_err diagnostics */
    init_stock_z8_snor("Ver.03.12.00");
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc ^ 1u,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    bool bad_crc_ok = (compat.desc_status == STUB_DESC_BIN_MISMATCH &&
                       compat.bin_err == STUB_BIN_ERR_CRC32 &&
                       compat.bin_found && compat.bin_size_ok && !compat.bin_crc_ok &&
                       compat.bin_crc32_actual == stub_crc && !compat.can_patch);
    record_check(3, "ml_stub_bad_crc32_blocked", bad_crc_ok,
                 "Corrupted STUB_CRC32 rejected (STUB_DESC_BIN_MISMATCH, bin_err=CRC32)");

    /* Card Pre-Flight granular negative checks: missing bin, size mismatch, bad entry insn,
     * bad HOOK_PATCH branch target, unsafe path traversal STUB_FILE */
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    bool pf_missing = (compat.desc_status == STUB_DESC_BIN_MISMATCH &&
                       compat.bin_err == STUB_BIN_ERR_MISSING && !compat.bin_found && !compat.can_patch);

    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin) - 4u);
    recovery_probe_fw_compat(&compat);
    bool pf_size = (compat.desc_status == STUB_DESC_BIN_MISMATCH &&
                    compat.bin_err == STUB_BIN_ERR_SIZE && compat.bin_found &&
                    !compat.bin_size_ok && compat.bin_size_actual == sizeof(stub_bin) - 4u &&
                    !compat.can_patch);

    static uint8_t bad_entry_stub[2048];
    kmemcpy(bad_entry_stub, stub_bin, sizeof(bad_entry_stub));
    wr_le32(bad_entry_stub, 0x00000000u); /* invalid AArch64 entry */
    uint32_t bad_entry_crc = crc32_calc(bad_entry_stub, sizeof(bad_entry_stub));
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(bad_entry_stub), bad_entry_crc,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", bad_entry_stub, sizeof(bad_entry_stub));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    bool pf_entry = (compat.desc_status == STUB_DESC_BIN_MISMATCH &&
                     compat.bin_err == STUB_BIN_ERR_ENTRY_INSN && !compat.can_patch);

    /* HOOK_PATCH pointing to cave_off + 4 instead of cave_off -> rejected */
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC13u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    bool pf_hook_tgt = (compat.desc_status == STUB_DESC_BAD_FORMAT && !compat.can_patch);

    /* Unsafe path traversal STUB_FILE=../ML_STUB.BIN -> rejected */
    static char bad_file_txt[512];
    size_t bp = 0u;
    bp = append_s(bad_file_txt, bp, sizeof(bad_file_txt),
                  "NKNSTUB=1\nMODEL=Z8\nFW_VER=Ver.03.12.00\nSTUB_FILE=../ML_STUB.BIN\nSTUB_SIZE=2048\n"
                  "STUB_CRC32=0x");
    bp = append_hex32(bad_file_txt, bp, sizeof(bad_file_txt), stub_crc);
    bp = append_s(bad_file_txt, bp, sizeof(bad_file_txt),
                  "\nCAVE_OFF=0x00196000\nCANARY_OFF=0x001C0000\nHOOK_OFF=0x00D6AFB8\n"
                  "HOOK_STOCK=0x97D06B72\nHOOK_PATCH=0x97D0AC12\nGUARD_PREV=0x941066CC\nGUARD_NEXT=0xA9417BF3\n");
    vfs_clear();
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)bad_file_txt, (uint32_t)bp);
    recovery_probe_fw_compat(&compat);
    bool pf_path = (compat.desc_status == STUB_DESC_BAD_FORMAT && !compat.can_patch);

    record_check(3, "card_preflight_granular_bin_hook_and_path_checks",
                 pf_missing && pf_size && pf_entry && pf_hook_tgt && pf_path,
                 "Pre-flight blocks missing bin, size mismatch, bad AArch64 entry, wrong HOOK_PATCH target, path traversal");

    /* Guard-word mismatches (GUARD_PREV, GUARD_NEXT, HOOK_STOCK, non-zero canary) */
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);

    init_stock_z8_snor("Ver.03.12.00");
    wr_le32(g_snor_mem + 0x00D6AFB4u, 0xDEADBEEFu); /* tamper GUARD_PREV */
    recovery_probe_fw_compat(&compat);
    bool gprev_blk = (compat.desc_status == STUB_DESC_SIG_MISMATCH && !compat.can_patch);

    init_stock_z8_snor("Ver.03.12.00");
    wr_le32(g_snor_mem + 0x00D6AFBCu, 0xDEADBEEFu); /* tamper GUARD_NEXT */
    recovery_probe_fw_compat(&compat);
    bool gnext_blk = (compat.desc_status == STUB_DESC_SIG_MISMATCH && !compat.can_patch);

    init_stock_z8_snor("Ver.03.12.00");
    wr_le32(g_snor_mem + 0x00D6AFB8u, 0xDEADBEEFu); /* tamper HOOK_STOCK */
    recovery_probe_fw_compat(&compat);
    bool hook_blk = (compat.desc_status == STUB_DESC_SIG_MISMATCH && !compat.can_patch);

    init_stock_z8_snor("Ver.03.12.00");
    g_snor_mem[0x001C0010u] = 0x01u; /* tamper canary */
    recovery_probe_fw_compat(&compat);
    bool canary_blk = (compat.desc_status == STUB_DESC_SIG_MISMATCH && !compat.can_patch);

    record_check(3, "ml_stub_guard_words_and_canary_enforced",
                 gprev_blk && gnext_blk && hook_blk && canary_blk,
                 "Tampered GUARD_PREV / GUARD_NEXT / HOOK_STOCK / canary all blocked (STUB_DESC_SIG_MISMATCH)");

    /* Out-of-bounds descriptor offsets into BootFW or Calibration Tail */
    init_stock_z8_snor("Ver.03.12.00");
    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00010000u, 0x001C0000u, 0x00D6AFB8u, /* CAVE_OFF inside BootFW! */
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    bool oob_cave = (compat.desc_status == STUB_DESC_BAD_FORMAT && !compat.can_patch);

    vfs_clear();
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00196000u, 0x001C0000u, 0x05980100u, /* HOOK_OFF inside Tail! */
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    recovery_probe_fw_compat(&compat);
    bool oob_hook = (compat.desc_status == STUB_DESC_BAD_FORMAT && !compat.can_patch);
    record_check(3, "ml_stub_oob_boot_or_tail_offsets_rejected", oob_cave && oob_hook,
                 "BootFW CAVE_OFF and Calibration-Tail HOOK_OFF rejected (STUB_DESC_BAD_FORMAT)");

    /* 3D: Backup Validity & Completeness Gate in camera_ui.c */
    init_stock_z8_snor("Ver.03.12.00");
    g_mock_card_ready = true;
    g_mock_nand_ready = true;
    uint32_t live_boot_crc = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);

    static uint8_t valid_nisi[4096];
    fill_det(valid_nisi, sizeof(valid_nisi), 0x11510001u);
    kmemcpy(valid_nisi, "NISI", 4u);

    uint8_t *bad_nor = (uint8_t *)calloc(1u, SC2007_SNOR_WIN_SIZE);
    kmemcpy(bad_nor, g_snor_mem, SC2007_SNOR_WIN_SIZE);
    bad_nor[0] ^= 0xFFu; /* foreign camera BootFW */

    static char good_log[512];
    size_t lp = 0;
    lp = append_s(good_log, lp, sizeof(good_log), "NKNOPEN_CARD_BACKUP=2\nMODEL=Z8\nBOOT_CRC32=0x");
    lp = append_hex32(good_log, lp, sizeof(good_log), live_boot_crc);
    lp = append_s(good_log, lp, sizeof(good_log), "\nFILE_NOR=NOR_FULL.BIN bytes=");
    lp = append_u32(good_log, lp, sizeof(good_log), SC2007_SNOR_WIN_SIZE);
    lp = append_s(good_log, lp, sizeof(good_log), " crc32=0x12345678\nSTATUS=OK\n");

    static char err_log[512];
    size_t ep = 0;
    ep = append_s(err_log, ep, sizeof(err_log), good_log);
    ep = append_s(err_log, ep, sizeof(err_log), "ERR_NOR=5\n");

    uint32_t exp_phy_sz = NAND_TOTAL_BLOCKS * NAND_PPB * (NAND_MAIN_SIZE + NAND_OOB_SIZE);

    camera_ui_t ui;
    /* Case 1: Empty card -> no valid backup */
    vfs_clear();
    camera_ui_init(&ui);
    bool bkp_empty = (!ui.has_valid_backup);

    /* Case 2: Foreign/corrupt NOR_FULL.BIN -> rejected */
    vfs_clear();
    uint32_t nd = vfs_add_dir(2u, "NKNDUMP", 10u);
    uint32_t d1 = vfs_add_dir(nd, "DUMP0001", 11u);
    vfs_add_file(d1, "NOR_FULL.BIN", bad_nor, SC2007_SNOR_WIN_SIZE);
    vfs_add_file(d1, "NAND_LOG.BIN", valid_nisi, sizeof(valid_nisi));
    vfs_add_file(d1, "NAND_PHY.BIN", NULL, exp_phy_sz);
    vfs_add_file(d1, "NKNBKP.LOG", (const uint8_t *)good_log, (uint32_t)lp);
    camera_ui_init(&ui);
    bool bkp_bad_nor = (!ui.has_valid_backup);

    /* Case 3: Missing NAND_LOG.BIN when NAND mounted -> incomplete */
    vfs_clear();
    nd = vfs_add_dir(2u, "NKNDUMP", 10u);
    d1 = vfs_add_dir(nd, "DUMP0001", 11u);
    vfs_add_file(d1, "NOR_FULL.BIN", g_snor_mem, SC2007_SNOR_WIN_SIZE);
    vfs_add_file(d1, "NAND_PHY.BIN", NULL, exp_phy_sz);
    vfs_add_file(d1, "NKNBKP.LOG", (const uint8_t *)good_log, (uint32_t)lp);
    camera_ui_init(&ui);
    bool bkp_no_nand = (!ui.has_valid_backup);

    /* Case 4: Truncated NAND_PHY.BIN alongside NKNBKP.LOG -> incomplete */
    vfs_clear();
    nd = vfs_add_dir(2u, "NKNDUMP", 10u);
    d1 = vfs_add_dir(nd, "DUMP0001", 11u);
    vfs_add_file(d1, "NOR_FULL.BIN", g_snor_mem, SC2007_SNOR_WIN_SIZE);
    vfs_add_file(d1, "NAND_LOG.BIN", valid_nisi, sizeof(valid_nisi));
    vfs_add_file(d1, "NAND_PHY.BIN", NULL, exp_phy_sz - 2112u);
    vfs_add_file(d1, "NKNBKP.LOG", (const uint8_t *)good_log, (uint32_t)lp);
    camera_ui_init(&ui);
    bool bkp_trunc_phy = (!ui.has_valid_backup);

    /* Case 5: NKNBKP.LOG has ERR_NOR=5 -> rejected */
    vfs_clear();
    nd = vfs_add_dir(2u, "NKNDUMP", 10u);
    d1 = vfs_add_dir(nd, "DUMP0001", 11u);
    vfs_add_file(d1, "NOR_FULL.BIN", g_snor_mem, SC2007_SNOR_WIN_SIZE);
    vfs_add_file(d1, "NAND_LOG.BIN", valid_nisi, sizeof(valid_nisi));
    vfs_add_file(d1, "NAND_PHY.BIN", NULL, exp_phy_sz);
    vfs_add_file(d1, "NKNBKP.LOG", (const uint8_t *)err_log, (uint32_t)ep);
    camera_ui_init(&ui);
    bool bkp_err_log = (!ui.has_valid_backup);

    /* Case 6: Complete valid backup -> unlocks has_valid_backup */
    vfs_clear();
    nd = vfs_add_dir(2u, "NKNDUMP", 10u);
    d1 = vfs_add_dir(nd, "DUMP0001", 11u);
    vfs_add_file(d1, "NOR_FULL.BIN", g_snor_mem, SC2007_SNOR_WIN_SIZE);
    vfs_add_file(d1, "NAND_LOG.BIN", valid_nisi, sizeof(valid_nisi));
    vfs_add_file(d1, "NAND_PHY.BIN", NULL, exp_phy_sz);
    vfs_add_file(d1, "NKNBKP.LOG", (const uint8_t *)good_log, (uint32_t)lp);
    dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                          sizeof(stub_bin), stub_crc,
                          0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                          0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    camera_ui_init(&ui);
    bool bkp_valid = (ui.has_valid_backup && ui.adv_src_count == 1u);

    free(bad_nor);
    record_check(3, "backup_completeness_validation_matrix",
                 bkp_empty && bkp_bad_nor && bkp_no_nand && bkp_trunc_phy && bkp_err_log && bkp_valid,
                 "Rejects empty/foreign NOR/missing NAND/truncated PHY/ERR log; accepts complete backup");
}

/* ========================================================================= */
/* Gate S4 Dynamic Tests: Root .BIN Whitelist, Two-Step Touch & UI Copy      */
/* ========================================================================= */

static void run_gate_s4_tests(void) {
    init_stock_z8_snor("Ver.03.12.00");
    g_mock_card_ready = true;
    g_mock_nand_ready = true;

    fw_pkg_key_t key;
    static char key_json[4096];
    uint32_t key_len = build_test_key_json(&key, key_json, sizeof(key_json));

    /* Minimal valid legacy header (4096 B, 32 spaces at offset 0x20) */
    static uint8_t dummy_legacy[4096];
    kmemset(dummy_legacy, 0, sizeof(dummy_legacy));
    kmemset(dummy_legacy + 0x20u, 0x20, 0x20u);

    camera_ui_t ui;

    /* 4A: Official Z 8 root .bin filename whitelist */
    static const char *rejected_names[] = {
        "CUSTOM.BIN", "EG_STOCK.BIN", "SAPPLED.BIN",
        "Z_8_312.bin", "Z_8_0312_MOD.bin", "Z8_0312.bin", "Z_9_0500.bin"
    };
    bool all_rejected = true;
    for (size_t i = 0; i < sizeof(rejected_names) / sizeof(rejected_names[0]); i++) {
        vfs_clear();
        vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
        vfs_add_file(2u, rejected_names[i], dummy_legacy, sizeof(dummy_legacy));
        camera_ui_init(&ui);
        /* Try activating UI_MENU_RESTORE_BIN (index 4): must remain disabled and NOT open confirm */
        ui.selected = UI_MENU_RESTORE_BIN;
        keypad_state_t ok_k = make_key(KEY_OK);
        (void)camera_ui_handle_input(&ui, &ok_k);
        if (ui.screen == UI_SCREEN_CONFIRM) {
            all_rejected = false;
        }
    }

    /* Official Z_8_0312.bin WITHOUT key.json -> MUST stay greyed out / disabled */
    vfs_clear();
    vfs_add_file(2u, "Z_8_0312.bin", dummy_legacy, sizeof(dummy_legacy));
    camera_ui_init(&ui);
    ui.selected = UI_MENU_RESTORE_BIN;
    keypad_state_t ok_k = make_key(KEY_OK);
    (void)camera_ui_handle_input(&ui, &ok_k);
    bool no_key_blocked = (ui.pkg_probe.matches_model && !ui.pkg_probe.has_key && ui.screen == UI_SCREEN_HOME);

    /* Official Z_8_0312.bin AND lowercase z_8_0312.bin WITH key.json -> ENABLED */
    vfs_clear();
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "Z_8_0312.bin", dummy_legacy, sizeof(dummy_legacy));
    camera_ui_init(&ui);
    ui.selected = UI_MENU_RESTORE_BIN;
    (void)camera_ui_handle_input(&ui, &ok_k);
    bool z8_upper_ok = (ui.pkg_probe.matches_model && ui.pkg_probe.has_key && ui.screen == UI_SCREEN_CONFIRM);

    vfs_clear();
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "z_8_0312.bin", dummy_legacy, sizeof(dummy_legacy));
    camera_ui_init(&ui);
    ui.selected = UI_MENU_RESTORE_BIN;
    (void)camera_ui_handle_input(&ui, &ok_k);
    bool z8_lower_ok = (ui.pkg_probe.matches_model && ui.pkg_probe.has_key && ui.screen == UI_SCREEN_CONFIRM);

    record_check(4, "official_z8_root_bin_whitelist",
                 all_rejected && no_key_blocked && z8_upper_ok && z8_lower_ok,
                 "Only Z_8_DDDD.bin + key.json enables Firmware Restore; non-official/Z_9/no-key greyed out");

    /* Setup complete card with valid backup + ML_STUB + Z_8_0312.bin for UI touch & modal checks */
    static uint8_t stub_bin[2048];
    fill_det(stub_bin, sizeof(stub_bin), 0x570B5678u);
    wr_le32(stub_bin, 0xD503201Fu);
    uint32_t stub_crc = crc32_calc(stub_bin, sizeof(stub_bin));
    static char desc_buf[1024];
    uint32_t dlen = build_stub_txt(desc_buf, sizeof(desc_buf), "Z8", "Ver.03.12.00",
                                   sizeof(stub_bin), stub_crc,
                                   0x00196000u, 0x001C0000u, 0x00D6AFB8u,
                                   0x97D06B72u, 0x97D0AC12u, 0x941066CCu, 0xA9417BF3u);
    static uint8_t valid_nisi[4096];
    fill_det(valid_nisi, sizeof(valid_nisi), 0x11510002u);
    kmemcpy(valid_nisi, "NISI", 4u);
    uint32_t live_boot_crc = crc32_calc(g_snor_mem, SC2007_SNOR_BOOT_END);
    uint32_t exp_phy_sz = NAND_TOTAL_BLOCKS * NAND_PPB * (NAND_MAIN_SIZE + NAND_OOB_SIZE);
    static char good_log[512];
    size_t lp = 0;
    lp = append_s(good_log, lp, sizeof(good_log), "NKNOPEN_CARD_BACKUP=2\nMODEL=Z8\nBOOT_CRC32=0x");
    lp = append_hex32(good_log, lp, sizeof(good_log), live_boot_crc);
    lp = append_s(good_log, lp, sizeof(good_log), "\nFILE_NOR=NOR_FULL.BIN bytes=");
    lp = append_u32(good_log, lp, sizeof(good_log), SC2007_SNOR_WIN_SIZE);
    lp = append_s(good_log, lp, sizeof(good_log), " crc32=0x12345678\nSTATUS=OK\n");

    vfs_clear();
    uint32_t nd = vfs_add_dir(2u, "NKNDUMP", 10u);
    uint32_t d1 = vfs_add_dir(nd, "DUMP0001", 11u);
    vfs_add_file(d1, "NOR_FULL.BIN", g_snor_mem, SC2007_SNOR_WIN_SIZE);
    vfs_add_file(d1, "NAND_LOG.BIN", valid_nisi, sizeof(valid_nisi));
    vfs_add_file(d1, "NAND_PHY.BIN", NULL, exp_phy_sz);
    vfs_add_file(d1, "NKNBKP.LOG", (const uint8_t *)good_log, (uint32_t)lp);
    vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
    vfs_add_file(2u, "ML_STUB.TXT", (const uint8_t *)desc_buf, dlen);
    vfs_add_file(2u, "key.json", (const uint8_t *)key_json, key_len);
    vfs_add_file(2u, "Z_8_0312.bin", dummy_legacy, sizeof(dummy_legacy));

    /* 4B: Two-step select-then-tap touch flow across Home, Confirm, and Advanced Restore */
    camera_ui_init(&ui);
    /* Home (has_valid_backup=true): Tile 0 center (259, 91), Tile 3 center (764, 257), Tile 5 center (764, 423) */
    keypad_state_t t0 = make_tap(259u, 91u);
    camera_ui_action_t a1 = camera_ui_handle_input(&ui, &t0);
    bool h_step1 = (a1 == UI_ACTION_NONE && ui.screen == UI_SCREEN_HOME &&
                    ui.selected == UI_MENU_BACKUP_PATCH && ui.home_touch_armed);

    keypad_state_t t3 = make_tap(764u, 257u);
    camera_ui_action_t a2 = camera_ui_handle_input(&ui, &t3);
    bool h_switch = (a2 == UI_ACTION_NONE && ui.screen == UI_SCREEN_HOME &&
                     ui.selected == UI_MENU_BACKUP_ONLY && ui.home_touch_armed);

    camera_ui_action_t a3 = camera_ui_handle_input(&ui, &t3);
    bool h_step2 = (a3 == UI_ACTION_NONE && ui.screen == UI_SCREEN_CONFIRM &&
                    !ui.home_touch_armed && !ui.confirm_touch_armed);

    /* Confirm modal: Proceed center (764, 564), Cancel center (259, 564) */
    keypad_state_t t_ok = make_tap(764u, 564u);
    camera_ui_action_t c1 = camera_ui_handle_input(&ui, &t_ok);
    bool c_step1 = (c1 == UI_ACTION_NONE && ui.screen == UI_SCREEN_CONFIRM &&
                    ui.confirm_focus == 1u && ui.confirm_touch_armed);

    keypad_state_t t_can = make_tap(259u, 564u);
    camera_ui_action_t c_sw = camera_ui_handle_input(&ui, &t_can);
    bool c_switch = (c_sw == UI_ACTION_NONE && ui.screen == UI_SCREEN_CONFIRM &&
                     ui.confirm_focus == 0u && ui.confirm_touch_armed);

    camera_ui_action_t c_can2 = camera_ui_handle_input(&ui, &t_can);
    bool c_cancel = (c_can2 == UI_ACTION_NONE && ui.screen == UI_SCREEN_HOME);

    /* Re-open confirm via 2 taps on Tile 3, then 2 taps on Proceed -> UI_ACTION_RUN_ITEM */
    (void)camera_ui_handle_input(&ui, &t3);
    (void)camera_ui_handle_input(&ui, &t3);
    camera_ui_action_t c_arm = camera_ui_handle_input(&ui, &t_ok);
    camera_ui_action_t c_go = camera_ui_handle_input(&ui, &t_ok);
    bool c_step2_go = (c_arm == UI_ACTION_NONE && c_go == UI_ACTION_RUN_ITEM);

    /* Advanced Restore screen: 2 taps on Tile 5 -> execute item -> enter UI_SCREEN_ADV_RESTORE */
    camera_ui_init(&ui);
    keypad_state_t t5 = make_tap(764u, 423u);
    (void)camera_ui_handle_input(&ui, &t5);
    camera_ui_action_t adv_act = camera_ui_handle_input(&ui, &t5);
    if (adv_act == UI_ACTION_RUN_ITEM) (void)camera_ui_execute_current(&ui);
    bool adv_entered = (ui.screen == UI_SCREEN_ADV_RESTORE && !ui.adv_touch_armed && ui.adv_sel_nor);

    /* 1st tap on NOR toggle (512, 233) arms without flipping adv_sel_nor; 2nd tap flips it */
    keypad_state_t t_nor = make_tap(512u, 233u);
    (void)camera_ui_handle_input(&ui, &t_nor);
    bool adv_arm = (ui.adv_touch_armed && ui.adv_focus == 1u && ui.adv_sel_nor);
    (void)camera_ui_handle_input(&ui, &t_nor);
    bool adv_tog = (!ui.adv_sel_nor);

    /* 1st tap on Proceed (678, 544) arms without leaving screen; 2nd tap opens Confirm modal */
    keypad_state_t t_start = make_tap(678u, 544u);
    (void)camera_ui_handle_input(&ui, &t_start);
    bool adv_s1 = (ui.screen == UI_SCREEN_ADV_RESTORE && ui.adv_touch_armed && ui.adv_focus == 3u);
    (void)camera_ui_handle_input(&ui, &t_start);
    bool adv_s2 = (ui.screen == UI_SCREEN_CONFIRM && ui.confirm_from_adv && !ui.confirm_touch_armed);

    record_check(4, "two_step_select_then_tap_touch_flow",
                 h_step1 && h_switch && h_step2 && c_step1 && c_switch && c_cancel &&
                 c_step2_go && adv_entered && adv_arm && adv_tog && adv_s1 && adv_s2,
                 "All 3 screens (Home, Confirm, Adv Restore) require 1st tap select + 2nd tap execute");

    /* 4C: Rendered Proceed labels & selection markers ('[O]' / '[-]', zero checkmarks) */
    mock_display_clear_log();
    camera_ui_render(&ui); /* currently on UI_SCREEN_CONFIRM */
    bool has_proceed_btn = mock_display_has_exact("Proceed");
    bool has_cancel_btn = mock_display_has_exact("Cancel");

    /* Render Adv Restore with NOR=off ('[-]') and NAND=on ('[O]') */
    ui.screen = UI_SCREEN_ADV_RESTORE;
    mock_display_clear_log();
    camera_ui_render(&ui);
    bool has_nor_off = mock_display_has_exact("[-] Restore NOR");
    bool has_nand_on = mock_display_has_exact("[O] Restore NAND");
    bool has_adv_proceed = mock_display_has_substr("Proceed: ");

    /* Flip NOR=on ('[O]') and NAND=off ('[-]') and re-render */
    ui.adv_sel_nor = true;
    ui.adv_sel_nand = false;
    mock_display_clear_log();
    camera_ui_render(&ui);
    bool has_nor_on = mock_display_has_exact("[O] Restore NOR");
    bool has_nand_off = mock_display_has_exact("[-] Restore NAND");

    bool no_bad_markers = true;
    for (uint32_t i = 0; i < g_drawn_count; i++) {
        if (has_forbidden_marker(g_drawn_strs[i])) no_bad_markers = false;
    }

    record_check(4, "ui_proceed_labels_and_O_dash_markers",
                 has_proceed_btn && has_cancel_btn && has_adv_proceed &&
                 has_nor_off && has_nand_on && has_nor_on && has_nand_off && no_bad_markers,
                 "Confirm='Proceed'/'Cancel', Adv='Proceed: ...', markers strictly '[O]'/'[-]'");

    /* 4D: Every flash-writing confirmation modal MUST carry 'WILL DAMAGE' power-loss warning */
    /* Modal 1: UI_MENU_BACKUP_PATCH (Backup and Patch) */
    camera_ui_init(&ui);
    ui.selected = UI_MENU_BACKUP_PATCH;
    (void)camera_ui_handle_input(&ui, &ok_k);
    record_check(4, "confirm_modal_backup_and_patch_will_damage",
                 ui.screen == UI_SCREEN_CONFIRM && modal_has_will_damage(&ui),
                 ui.confirm_line3);

    /* Modal 2a: UI_MENU_UPGRADE_STUB (with backup) */
    camera_ui_init(&ui);
    ui.selected = UI_MENU_UPGRADE_STUB;
    (void)camera_ui_handle_input(&ui, &ok_k);
    record_check(4, "confirm_modal_patch_stub_with_backup_will_damage",
                 ui.screen == UI_SCREEN_CONFIRM && modal_has_will_damage(&ui),
                 ui.confirm_line2);

    /* Modal 2b: UI_MENU_UPGRADE_STUB (without backup, red bar unlocked) */
    ui.screen = UI_SCREEN_HOME;
    ui.has_valid_backup = false;
    ui.allow_no_backup = true;
    ui.selected = UI_MENU_UPGRADE_STUB;
    (void)camera_ui_handle_input(&ui, &ok_k);
    record_check(4, "confirm_modal_patch_stub_no_backup_will_damage",
                 ui.screen == UI_SCREEN_CONFIRM && modal_has_will_damage(&ui),
                 ui.confirm_line3);

    /* Modal 3a & 3b: UI_MENU_UNINSTALL_PATCH (Revert Patch, with & without backup) */
    wr_le32(g_snor_mem + 0x00D6AFB8u, 0x97D0AC12u); /* patched state so Revert is enabled */
    camera_ui_init(&ui);
    ui.selected = UI_MENU_UNINSTALL_PATCH;
    (void)camera_ui_handle_input(&ui, &ok_k);
    bool rev_bkp_ok = (ui.screen == UI_SCREEN_CONFIRM && modal_has_will_damage(&ui));
    ui.screen = UI_SCREEN_HOME;
    ui.has_valid_backup = false;
    ui.allow_no_backup = true;
    ui.selected = UI_MENU_UNINSTALL_PATCH;
    (void)camera_ui_handle_input(&ui, &ok_k);
    bool rev_nobkp_ok = (ui.screen == UI_SCREEN_CONFIRM && modal_has_will_damage(&ui));
    record_check(4, "confirm_modal_revert_patch_will_damage",
                 rev_bkp_ok && rev_nobkp_ok,
                 ui.confirm_line3);
    wr_le32(g_snor_mem + 0x00D6AFB8u, 0x97D06B72u); /* restore stock */

    /* Modal 4: UI_MENU_RESTORE_BIN (Firmware Restore) */
    camera_ui_init(&ui);
    ui.selected = UI_MENU_RESTORE_BIN;
    (void)camera_ui_handle_input(&ui, &ok_k);
    record_check(4, "confirm_modal_fw_restore_will_damage",
                 ui.screen == UI_SCREEN_CONFIRM && modal_has_will_damage(&ui),
                 ui.confirm_line2);

    /* Modal 5: Advanced Restore Confirm */
    camera_ui_init(&ui);
    ui.selected = UI_MENU_ADV_RESTORE;
    camera_ui_action_t act = camera_ui_handle_input(&ui, &ok_k);
    if (act == UI_ACTION_RUN_ITEM) (void)camera_ui_execute_current(&ui);
    ui.adv_focus = 3u;
    (void)camera_ui_handle_input(&ui, &ok_k);
    record_check(4, "confirm_modal_adv_restore_will_damage",
                 ui.screen == UI_SCREEN_CONFIRM && ui.confirm_from_adv && modal_has_will_damage(&ui),
                 ui.confirm_line3);

    /* 4E: EX2070 SPI Battery SoC (body[0x15]/body[0x14]/pack-type/SOH) + SAPP PG12 safety */
    {
        uint8_t body[0x28];
        keypad_state_t bks;

        /* Case 1: Genuine EN-EL15c + PD (261219_ORIG_PD): body[0x14]=77, body[0x15]=76,
         * mv=8031, type=0x04, soh=104 (>100!), temp=27C, dual=1 -> MUST report 76% (NOT 84%) */
        kmemset(body, 0, sizeof(body));
        kmemset(&bks, 0, sizeof(bks));
        body[0x00] = 3u;
        body[0x06] = 0u;
        body[0x0A] = 0u;
        body[0x0C] = 1u;
        body[0x0D] = 1u;
        body[0x10] = 0u;
        body[0x12] = 104u;
        body[0x14] = 77u;
        body[0x15] = 76u;
        body[0x16] = 0u;
        wr_le16(body + 0x18, 8031u);
        wr_le32(body + 0x1C, 0u);
        body[0x24] = 27u;
        body[0x25] = KEYPAD_BATT_TYPE_EN_EL15C;
        body[0x27] = 1u;
        bool orig_ok = keypad_decode_battery_body(body, sizeof(body), &bks) &&
                       bks.battery_known && bks.battery_dual_soc && bks.battery_soc_from_fg &&
                       bks.battery_pct == 76u && bks.battery_soc_ch1 == 77u && bks.battery_soc_ch2 == 76u &&
                       bks.battery_type == 0x04u && bks.battery_soh_pct == 104u &&
                       bks.battery_temp_valid && bks.battery_temp_c == 27 &&
                       bks.battery_age == 0u && bks.battery_level == 1u &&
                       bks.external_power == 0u && bks.pd_charging == 0u && bks.battery_err == 0u &&
                       bks.battery_mv == 8031u && bks.battery_shots == 0u;

        /* Case 2: 3P + PD (261209_3P_PD): body[0x14]=31, body[0x15]=26, mv=7684,
         * type=0x03, soh=100, temp=29C, shots=3 -> MUST report 26% (NOT 63%!) */
        kmemset(body, 0, sizeof(body));
        kmemset(&bks, 0, sizeof(bks));
        body[0x00] = 3u;
        body[0x0C] = 3u;
        body[0x0D] = 3u;
        body[0x12] = 100u;
        body[0x14] = 31u;
        body[0x15] = 26u;
        wr_le16(body + 0x18, 7684u);
        wr_le32(body + 0x1C, 3u);
        body[0x24] = 29u;
        body[0x25] = KEYPAD_BATT_TYPE_EN_EL15B;
        body[0x27] = 1u;
        bool tp_pd_ok = keypad_decode_battery_body(body, sizeof(body), &bks) &&
                        bks.battery_pct == 26u && bks.battery_type == 0x03u &&
                        bks.battery_soh_pct == 100u && bks.battery_temp_c == 29 &&
                        bks.battery_level == 3u && bks.battery_shots == 3u;

        /* Case 3: 3P No-PD (261214_3P_NOPD): body[0x14]=35, body[0x15]=30, mv=7383, shots=1489 */
        body[0x14] = 35u;
        body[0x15] = 30u;
        wr_le16(body + 0x18, 7383u);
        wr_le32(body + 0x1C, 1489u);
        bool tp_nopd_ok = keypad_decode_battery_body(body, sizeof(body), &bks) &&
                          bks.battery_pct == 30u && bks.battery_shots == 1489u;

        /* Case 4: Single-channel fallback (body[0x27]=0 -> body[0x14] + body[0x0C]) & 21B short frame */
        kmemset(body, 0, sizeof(body));
        kmemset(&bks, 0, sizeof(bks));
        body[0x00] = 3u;
        body[0x0C] = 2u;
        body[0x0D] = 4u;
        body[0x12] = 98u;
        body[0x14] = 55u;
        body[0x15] = 0xFFu;
        wr_le16(body + 0x18, 7700u);
        body[0x24] = (uint8_t)(int8_t)-5;
        body[0x27] = 0u;
        bool single_ch_ok = keypad_decode_battery_body(body, sizeof(body), &bks) &&
                            !bks.battery_dual_soc && bks.battery_soc_from_fg &&
                            bks.battery_pct == 55u && bks.battery_level == 2u &&
                            bks.battery_temp_valid && bks.battery_temp_c == -5;

        kmemset(&bks, 0, sizeof(bks));
        bool short_21_ok = keypad_decode_battery_body(body, 0x15u, &bks) &&
                           bks.battery_known && bks.battery_pct == 55u &&
                           bks.battery_mv == 0u && !bks.battery_temp_valid;

        /* Case 5: Fuel-gauge absent (0xFF/0xFF) -> piecewise 2S Li-Ion voltage LUT (monotonic) */
        body[0x14] = 0xFFu;
        body[0x15] = 0xFFu;
        wr_le16(body + 0x18, 8031u);
        bool lut_orig_ok = keypad_decode_battery_body(body, sizeof(body), &bks) &&
                           !bks.battery_soc_from_fg && bks.battery_pct == 76u;
        wr_le16(body + 0x18, 7383u);
        bool lut_3p_ok = keypad_decode_battery_body(body, sizeof(body), &bks) &&
                         !bks.battery_soc_from_fg && bks.battery_pct == 30u;
        bool lut_mono = true;
        uint8_t prev_p = 0u;
        for (uint16_t mv = 6500u; mv <= 8500u; mv += 20u) {
            wr_le16(body + 0x18, mv);
            if (!keypad_decode_battery_body(body, sizeof(body), &bks) || bks.battery_pct < prev_p || bks.battery_pct > 100u) {
                lut_mono = false;
                break;
            }
            prev_p = bks.battery_pct;
        }
        /* Reject invalid sub-tag, truncated frame, absent-rail sentinel (0xFF/mv=0), or bogus mv=0 LUT */
        body[0x00] = 2u;
        bool bad_tag_ok = !keypad_decode_battery_body(body, sizeof(body), &bks);
        body[0x00] = 3u;
        bool bad_len_ok = !keypad_decode_battery_body(body, 0x14u, &bks) &&
                          !keypad_decode_battery_body(body, 0x15u, &bks);
        kmemset(body, 0, sizeof(body));
        body[0x00] = 3u;
        body[0x04] = 0xFFu;
        body[0x14] = 0u;
        body[0x15] = 0u;
        wr_le16(body + 0x18, 0u);
        bool absent_rail_ok = !keypad_decode_battery_body(body, sizeof(body), &bks);
        kmemset(body, 0, sizeof(body));
        body[0x00] = 3u;
        body[0x14] = 0xFFu;
        body[0x15] = 0xFFu;
        wr_le16(body + 0x18, 0u);
        bool bogus_mv0_ok = !keypad_decode_battery_body(body, sizeof(body), &bks);

        bool pack_lbl_ok = (keypad_battery_pack_label(KEYPAD_BATT_TYPE_EN_EL15C) != NULL &&
                            kstrcmp(keypad_battery_pack_label(KEYPAD_BATT_TYPE_EN_EL15C), "EN-EL15c") == 0 &&
                            keypad_battery_pack_label(KEYPAD_BATT_TYPE_3P_OR_15B) != NULL &&
                            kstrcmp(keypad_battery_pack_label(KEYPAD_BATT_TYPE_3P_OR_15B), "3P") == 0 &&
                            keypad_battery_pack_label(0x00u) == NULL &&
                            keypad_battery_pack_label(0xFFu) == NULL);

        /* Case 6: UI hides battery cleanly when !battery_known OR voltage-LUT-only (!battery_soc_from_fg),
         * and shows compact SoC + pack badge (EN-EL15c / 3P / bare % when pack unknown) ONLY when live FG verified */
        camera_ui_init(&ui);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_hidden_when_unknown = !mock_display_has_substr("%");

        kmemset(&bks, 0, sizeof(bks));
        bks.ready = true;
        bks.battery_known = true;
        bks.battery_soc_from_fg = false; /* LUT-only MUST stay hidden (no fake FG %) */
        bks.battery_pct = 18u;
        bks.battery_type = KEYPAD_BATT_TYPE_3P_OR_15B;
        (void)camera_ui_handle_input(&ui, &bks);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_hidden_when_lut_only = !mock_display_has_substr("%") && !mock_display_has_substr("3P");

        bks.battery_soc_from_fg = true;
        bks.battery_pct = 76u;
        bks.battery_type = KEYPAD_BATT_TYPE_EN_EL15C;
        bks.battery_soh_pct = 104u;
        (void)camera_ui_handle_input(&ui, &bks);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_shows_15c = mock_display_has_exact("76% EN-EL15c");

        bks.battery_pct = 26u;
        bks.battery_type = KEYPAD_BATT_TYPE_3P_OR_15B;
        (void)camera_ui_handle_input(&ui, &bks);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_shows_3p = mock_display_has_exact("26% 3P");

        bks.battery_pct = 64u;
        bks.battery_type = 0x00u; /* unknown pack -> show bare % with no fake pack label */
        (void)camera_ui_handle_input(&ui, &bks);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_shows_bare = mock_display_has_exact("64%") &&
                             !mock_display_has_substr("EN-EL15c") && !mock_display_has_substr("3P");

        record_check(4, "ex2070_battery_soc_fg_pack_soh_lut_and_ui",
                     orig_ok && tp_pd_ok && tp_nopd_ok && single_ch_ok && short_21_ok &&
                     lut_orig_ok && lut_3p_ok && lut_mono && bad_tag_ok && bad_len_ok &&
                     absent_rail_ok && bogus_mv0_ok && pack_lbl_ok &&
                     ui_hidden_when_unknown && ui_hidden_when_lut_only &&
                     ui_shows_15c && ui_shows_3p && ui_shows_bare,
                     "EN-EL15c(76%)/3P(26%)/bare(%)/absent-rail/LUT-hidden/PG12 battery decode & footer verified");

        /* 4F: Red LOW BATTERY (< 25%) warning banner on ALL 5 destructive modals,
         * hidden on >= 25%, hidden on non-destructive modals, hidden when !battery_soc_from_fg */
        const char *low_banner = "LOW BATTERY (< 25%) - CONNECT USB-PD OR CHARGE BEFORE FLASHING";
        keypad_state_t low_3p;
        kmemset(&low_3p, 0, sizeof(low_3p));
        low_3p.ready = true;
        low_3p.battery_known = true;
        low_3p.battery_soc_from_fg = true;
        low_3p.battery_pct = 18u;
        low_3p.battery_type = KEYPAD_BATT_TYPE_3P_OR_15B;

        /* Destructive 1: Backup and Patch + Pre-flight OK note */
        camera_ui_init(&ui);
        (void)camera_ui_handle_input(&ui, &low_3p);
        ui.selected = UI_MENU_BACKUP_PATCH;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool d1_low = mock_display_has_exact(low_banner) && mock_display_has_exact("LOW 18% 3P") &&
                      mock_display_has_substr("Pre-flight OK: Z8 3.12") &&
                      mock_display_has_substr("WILL DAMAGE");
        bool d1_ascii = true;
        for (uint32_t i = 0; i < g_drawn_count; i++) {
            if (has_forbidden_marker(g_drawn_strs[i])) d1_ascii = false;
        }

        /* Destructive 2: Install Bootloader (no-backup + 24% EN-EL15c boundary) */
        keypad_state_t low_15c = low_3p;
        low_15c.battery_pct = 24u;
        low_15c.battery_type = KEYPAD_BATT_TYPE_EN_EL15C;
        camera_ui_init(&ui);
        ui.has_valid_backup = false;
        ui.allow_no_backup = true;
        (void)camera_ui_handle_input(&ui, &low_15c);
        ui.selected = UI_MENU_UPGRADE_STUB;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool d2_low = mock_display_has_exact(low_banner) && mock_display_has_exact("LOW 24% EN-EL15c");

        /* Destructive 3: Revert Patch */
        wr_le32(g_snor_mem + 0x00D6AFB8u, 0x97D0AC12u);
        camera_ui_init(&ui);
        (void)camera_ui_handle_input(&ui, &low_3p);
        ui.selected = UI_MENU_UNINSTALL_PATCH;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool d3_low = mock_display_has_exact(low_banner) && mock_display_has_exact("LOW 18% 3P");
        wr_le32(g_snor_mem + 0x00D6AFB8u, 0x97D06B72u);

        /* Destructive 4: Firmware Restore (+ SAPP write-protection note) */
        camera_ui_init(&ui);
        (void)camera_ui_handle_input(&ui, &low_3p);
        ui.selected = UI_MENU_RESTORE_BIN;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool d4_low = mock_display_has_exact(low_banner) &&
                      mock_display_has_substr("SAPP BootFW (0x000000-0x15FFFF)");

        /* Destructive 5: Advanced Restore */
        camera_ui_init(&ui);
        (void)camera_ui_handle_input(&ui, &low_3p);
        ui.selected = UI_MENU_ADV_RESTORE;
        camera_ui_action_t a_adv = camera_ui_handle_input(&ui, &ok_k);
        if (a_adv == UI_ACTION_RUN_ITEM) (void)camera_ui_execute_current(&ui);
        ui.adv_focus = 3u;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool d5_low = mock_display_has_exact(low_banner) && mock_display_has_exact("LOW 18% 3P") &&
                      mock_display_has_substr("SAPP BootFW (0x000000-0x15FFFF)");

        /* Boundary: 25% (>= threshold) MUST NOT show red LOW BATTERY banner, shows normal "25% 3P" pill */
        keypad_state_t ok_25 = low_3p;
        ok_25.battery_pct = 25u;
        (void)camera_ui_handle_input(&ui, &ok_25);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool b25_ok = !mock_display_has_substr("LOW BATTERY") && mock_display_has_exact("25% 3P");

        /* Non-destructive modals (Backup Only, Exit / Reboot) at 18% MUST NOT show red flashing banner */
        camera_ui_init(&ui);
        (void)camera_ui_handle_input(&ui, &low_3p);
        ui.selected = UI_MENU_BACKUP_ONLY;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool nd_bkp = !mock_display_has_substr("LOW BATTERY") && mock_display_has_exact("LOW 18% 3P");

        camera_ui_init(&ui);
        (void)camera_ui_handle_input(&ui, &low_3p);
        ui.selected = UI_MENU_EXIT_REBOOT;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool nd_exit = !mock_display_has_substr("LOW BATTERY");

        /* Unknown / LUT-only battery on destructive modal MUST hide pill AND hide low-battery banner */
        camera_ui_init(&ui);
        ui.selected = UI_MENU_BACKUP_PATCH;
        (void)camera_ui_handle_input(&ui, &ok_k);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool unk_modal = !mock_display_has_substr("LOW BATTERY") && !mock_display_has_substr("%");

        record_check(4, "low_battery_lt25_destructive_modal_warning_and_boundaries",
                     d1_low && d1_ascii && d2_low && d3_low && d4_low && d5_low &&
                     b25_ok && nd_bkp && nd_exit && unk_modal,
                     "Red <25% banner + EN-EL15c/3P pill shown on all 5 destructive modals; hidden at 25%, non-destructive, or unknown");

        /* 4G: Card Pre-Flight granular UI feedback on Home screen (CRC32, size, FW mismatch) */
        vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin) - 4u);
        camera_ui_init(&ui);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_pf_size = mock_display_has_exact("ML_STUB.BIN size mismatch");

        static uint8_t bad_crc_stub[2048];
        kmemcpy(bad_crc_stub, stub_bin, sizeof(bad_crc_stub));
        bad_crc_stub[128] ^= 0x01u;
        vfs_add_file(2u, "ML_STUB.BIN", bad_crc_stub, sizeof(bad_crc_stub));
        camera_ui_init(&ui);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_pf_crc = mock_display_has_exact("ML_STUB.BIN CRC32 mismatch");

        vfs_add_file(2u, "ML_STUB.BIN", stub_bin, sizeof(stub_bin));
        init_stock_z8_snor("Ver.03.20.00");
        camera_ui_init(&ui);
        mock_display_clear_log();
        camera_ui_render(&ui);
        bool ui_pf_fw = mock_display_has_exact("FW mismatch (cam 3.20 != stub 3.12)");
        init_stock_z8_snor("Ver.03.12.00");

        record_check(4, "card_preflight_ui_mismatch_messages",
                     ui_pf_size && ui_pf_crc && ui_pf_fw,
                     "Home tile displays exact pre-flight cause (size / CRC32 / FW version mismatch)");
    }
}

int main(void) {
    crc32_init_table();
    g_snor_mem = (uint8_t *)calloc(1u, SC2007_SNOR_WIN_SIZE);
    if (!g_snor_mem) {
        printf("CHECK:S2:FAIL:alloc_snor:calloc failed\n");
        return 1;
    }

    run_gate_s2_tests();
    run_gate_s3_tests();
    run_gate_s4_tests();

    free(g_snor_mem);

    int total_fails = g_gate_fails[2] + g_gate_fails[3] + g_gate_fails[4];
    printf("FLOWS_SUMMARY s2_ok=%d/%d s3_ok=%d/%d s4_ok=%d/%d total_fails=%d\n",
           g_gate_checks[2] - g_gate_fails[2], g_gate_checks[2],
           g_gate_checks[3] - g_gate_fails[3], g_gate_checks[3],
           g_gate_checks[4] - g_gate_fails[4], g_gate_checks[4],
           total_fails);
    return total_fails ? 1 : 0;
}
"""


# =============================================================================
# Gate S1: Clean Bare-Metal AArch64 Cross-Compile (z8-usb, z8-led, z8)
# =============================================================================

def run_gate_s1() -> GateResult:
    res = GateResult("S1", "Clean Bare-Metal AArch64 Cross-Compile (z8-usb, z8-led, z8)", True)
    nm_bin = find_tool("/opt/homebrew/bin/aarch64-linux-gnu-nm", "aarch64-linux-gnu-nm")
    dist_before = snapshot_tree(DIST_DIR)
    seq_before = BUILD_SEQ_PATH.read_bytes() if BUILD_SEQ_PATH.is_file() else None

    targets = [
        ("z8-usb", ["--usb-only"]),
        ("z8-led", ["--headless-led"]),
        ("z8", []),
    ]

    def _build_one(name: str, extra_flags: list[str], out_dir: pathlib.Path) -> dict[str, object]:
        cmd = [
            sys.executable,
            str(NKNBOOT_DIR / "build.py"),
            "--model",
            "z8",
            "--build-id",
            "QA0000A",
            "--out-dir",
            str(out_dir),
            *extra_flags,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        info: dict[str, object] = {
            "name": name,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
        if proc.returncode != 0:
            return info

        elf_path = out_dir / "nknboot.elf"
        raw_path = out_dir / "nknboot.bin"
        sapp_path = out_dir / "SAPPLED.BIN"
        raw_bytes = raw_path.read_bytes()
        sapp_bytes = sapp_path.read_bytes()

        nm_u = subprocess.check_output([nm_bin, "-u", str(elf_path)], text=True).strip()
        nm_all = subprocess.check_output([nm_bin, str(elf_path)], text=True)
        syms: dict[str, int] = {}
        for line in nm_all.splitlines():
            parts = line.split()
            if len(parts) == 3:
                try:
                    syms[parts[2]] = int(parts[0], 16)
                except ValueError:
                    pass

        info.update(
            {
                "raw_size": len(raw_bytes),
                "sapp_size": len(sapp_bytes),
                "branch_word": struct.unpack_from("<I", sapp_bytes, 0x0000)[0],
                "hdr_load_addr": struct.unpack_from("<Q", sapp_bytes, 0x1500)[0],
                "hdr_magic": sapp_bytes[0x1510:0x1514].decode("ascii", errors="replace"),
                "hdr_ver": sapp_bytes[0x1524],
                "hdr_disc": sapp_bytes[0x1525],
                "payload_matches_raw": sapp_bytes[Z8_SAPP_BODY_OFFSET : Z8_SAPP_BODY_OFFSET + len(raw_bytes)] == raw_bytes,
                "has_tag_in_raw": f"{name} build QA0000A".encode("ascii") in raw_bytes,
                "nm_undefined": nm_u,
                "start_addr": syms.get("_start", 0),
                "vectors_el3": syms.get("vectors_el3", 0),
                "vectors_el1": syms.get("vectors_el1", 0),
                "stack_top": syms.get("_stack_top", 0),
                "has_ui_symbols": "camera_ui_render" in syms and "camera_ui_handle_input" in syms,
            }
        )
        return info

    target_metrics: dict[str, dict[str, object]] = {}
    with tempfile.TemporaryDirectory(prefix="nknboot_gate_s1_") as td:
        tmp_root = pathlib.Path(td)
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
            futs = [pool.submit(_build_one, name, flags, tmp_root / name) for name, flags in targets]
            built = [f.result() for f in futs]

    for b in built:
        name = str(b["name"])
        if b["returncode"] != 0:
            res.failures.append(f"{name}: cross-compile failed (rc={b['returncode']}): {b['stderr']}")
            continue
        if str(b["stderr"]).strip():
            res.failures.append(f"{name}: non-empty compiler/linker stderr warnings: {b['stderr']!r}")
        raw_sz = int(b["raw_size"])
        sapp_sz = int(b["sapp_size"])
        start_addr = int(b["start_addr"])
        vec_el3 = int(b["vectors_el3"])
        vec_el1 = int(b["vectors_el1"])
        stack_top = int(b["stack_top"])
        ram_used = stack_top - Z8_SAPP_LOAD_ADDR

        if b["branch_word"] != Z8_SAPP_BRANCH_INSN:
            res.failures.append(f"{name}: bad entry branch 0x{int(b['branch_word']):08x} (want 0x{Z8_SAPP_BRANCH_INSN:08x})")
        if b["hdr_load_addr"] != Z8_SAPP_LOAD_ADDR:
            res.failures.append(f"{name}: bad load_addr 0x{int(b['hdr_load_addr']):x}")
        if b["hdr_magic"] != "SAPP" or b["hdr_ver"] != 0x04 or b["hdr_disc"] != Z8_MODEL_DISC:
            res.failures.append(
                f"{name}: bad SAPP header magic={b['hdr_magic']!r} ver=0x{int(b['hdr_ver']):02x} disc=0x{int(b['hdr_disc']):02x}"
            )
        if sapp_sz <= Z8_SAPP_BODY_OFFSET or sapp_sz % Z8_SAPP_ALIGN != 0 or sapp_sz > Z8_SAPP_MAX_BYTES:
            res.failures.append(f"{name}: SAPPLED.BIN size {sapp_sz}B violates 4096B align or 2 MiB ceiling")
        if not b["payload_matches_raw"]:
            res.failures.append(f"{name}: SAPPLED.BIN payload at +0x1600 differs from nknboot.bin")
        if not b["has_tag_in_raw"]:
            res.failures.append(f"{name}: expected build tag '{name} build QA0000A' not embedded in binary")
        if start_addr != Z8_SAPP_ENTRY_ADDR:
            res.failures.append(f"{name}: _start=0x{start_addr:x} != 0x{Z8_SAPP_ENTRY_ADDR:x}")
        if (vec_el3 & 0x7FF) != 0 or (vec_el1 & 0x7FF) != 0:
            res.failures.append(f"{name}: misaligned vectors_el3=0x{vec_el3:x} / vectors_el1=0x{vec_el1:x}")
        if stack_top == 0 or stack_top > Z8_SAPP_RAM_CEILING:
            res.failures.append(f"{name}: _stack_top=0x{stack_top:x} exceeds 0x{Z8_SAPP_RAM_CEILING:x}")
        if str(b["nm_undefined"]).strip():
            res.failures.append(f"{name}: undefined external symbols: {b['nm_undefined']}")
        if name == "z8" and not b["has_ui_symbols"]:
            res.failures.append("z8: missing camera_ui_render/camera_ui_handle_input symbols in full UI ELF")

        target_metrics[name] = {
            "raw_bytes": raw_sz,
            "sapp_bytes": sapp_sz,
            "ram_footprint_bytes": ram_used,
            "ram_ceiling_bytes": Z8_SAPP_MAX_BYTES,
            "entry": f"0x{start_addr:x}",
            "vectors_el3": f"0x{vec_el3:x}",
            "stack_top": f"0x{stack_top:x}",
        }
        res.checks.append(
            f"{name}: raw={raw_sz:,}B, SAPPLED.BIN={sapp_sz:,}B ({sapp_sz // 4096}x4K), "
            f"RAM={ram_used:,}B/{Z8_SAPP_MAX_BYTES:,}B ({100.0 * ram_used / Z8_SAPP_MAX_BYTES:.1f}%), "
            f"_start=0x{start_addr:x}, 0 warnings, 0 undef syms"
        )

    dist_after = snapshot_tree(DIST_DIR)
    seq_after = BUILD_SEQ_PATH.read_bytes() if BUILD_SEQ_PATH.is_file() else None
    if dist_before != dist_after:
        res.failures.append("dist/ directory was modified during Gate S1 temp-dir compile!")
    else:
        res.checks.append("Zero edits to dist/ verified via pre/post filesystem snapshot")
    if seq_before != seq_after:
        res.failures.append("build_seq.json was modified during Gate S1 compile!")
    else:
        res.checks.append("Zero edits to build_seq.json verified")

    res.metrics["targets"] = target_metrics
    res.passed = len(res.failures) == 0
    return res


# =============================================================================
# Host-C Compilation & Execution Engine (shared across Gates S2, S3, S4)
# =============================================================================

def run_host_c_harnesses() -> tuple[dict[str, object], list[str]]:
    """Compile and execute native host-C unit tests against unmodified firmware/nknboot/*.c."""
    cc_bin = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc_bin:
        return {}, ["Missing host C compiler (cc/clang/gcc) for dynamic unit harnesses"]

    arch = platform.machine().lower()
    if arch not in ("arm64", "aarch64"):
        return {}, [f"Host-C harness requires AArch64 host for nknboot.h inline barriers (got {arch})"]

    out: dict[str, object] = {
        "snor_guards_rw": None,
        "snor_guards_ro": None,
        "flows_checks": [],
        "flows_summary": "",
    }
    errors: list[str] = []

    z8_defs = [
        '-DNKN_MODEL_NAME="Z8"',
        "-DNKN_MODEL_DISC=0x02u",
        '-DNKN_BUILD_TAG="z8-host-test"',
        "-DSC2007_SAPP_LOAD_ADDR=0x840200000ULL",
        "-DSC2007_SNOR_UNIT_SIZE=0x10000u",
        "-DSC2007_SNOR_UNITS=2048u",
        "-DSC2007_SNOR_BOOT_UNITS=22u",
        "-DSC2007_SNOR_EG_END=0x05980000u",
        "-DSC2007_SNOR_TAIL_UNIT=1432u",
        "-DSC2007_USB_PRIMARY_BASE=0x17880000ULL",
        "-DSC2007_CFE_PORT_MASK=0x4u",
        "-DNKN_HEADLESS_LED_ONLY=0",
        "-DNKN_USB_ONLY=0",
        '-DNKN_MODEL_EG_PREFIX="eg2070"',
    ]

    with tempfile.TemporaryDirectory(prefix="nknboot_host_c_") as td:
        tmp = pathlib.Path(td)
        preinc = tmp / "host_preinclude.h"
        preinc.write_text(HOST_PREINCLUDE_H, encoding="utf-8")

        common_cflags = [
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{NKNBOOT_DIR}",
            "-include",
            str(preinc),
            *z8_defs,
        ]

        # 1. Compile & run snor.c direct guard harness (both RW and RO profiles)
        snor_src = tmp / "test_snor_guards.c"
        snor_src.write_text(HOST_SNOR_GUARDS_C, encoding="utf-8")
        for key, ro_val in (("snor_guards_rw", 0), ("snor_guards_ro", 1)):
            bin_path = tmp / f"bin_{key}"
            cmd = [
                cc_bin,
                *common_cflags,
                f"-DNKN_READONLY_NOR={ro_val}",
                str(snor_src),
                str(NKNBOOT_DIR / "snor.c"),
                str(NKNBOOT_DIR / "crypto.c"),
                "-o",
                str(bin_path),
            ]
            cp = subprocess.run(cmd, capture_output=True, text=True)
            if cp.returncode != 0:
                errors.append(f"Host-C compile failed ({key}): {cp.stderr.strip()}")
                continue
            rp = subprocess.run([str(bin_path)], capture_output=True, text=True)
            out[key] = {"returncode": rp.returncode, "stdout": rp.stdout.strip(), "stderr": rp.stderr.strip()}

        # 2. Compile & run full flows harness (crypto.c + fw_pkg.c + recovery.c + camera_ui.c)
        flows_src = tmp / "test_sapp_flows.c"
        flows_src.write_text(HOST_SAPP_FLOWS_C, encoding="utf-8")
        flows_bin = tmp / "bin_sapp_flows"
        cmd = [
            cc_bin,
            *common_cflags,
            "-DNKN_READONLY_NOR=0",
            str(flows_src),
            str(NKNBOOT_DIR / "crypto.c"),
            str(NKNBOOT_DIR / "fw_pkg.c"),
            str(NKNBOOT_DIR / "recovery.c"),
            str(NKNBOOT_DIR / "camera_ui.c"),
            str(NKNBOOT_DIR / "keypad.c"),
            "-o",
            str(flows_bin),
        ]
        cp = subprocess.run(cmd, capture_output=True, text=True)
        if cp.returncode != 0:
            errors.append(f"Host-C compile failed (sapp_flows): {cp.stderr.strip()}")
        else:
            rp = subprocess.run([str(flows_bin)], capture_output=True, text=True)
            if rp.returncode < 0:
                errors.append(
                    f"Host-C sapp_flows crashed with signal {-rp.returncode}: {rp.stderr.strip()}"
                )
            checks = []
            for line in rp.stdout.splitlines():
                if line.startswith("CHECK:"):
                    parts = line.split(":", 4)
                    if len(parts) == 5:
                        checks.append(
                            {
                                "gate": parts[1],
                                "status": parts[2],
                                "name": parts[3],
                                "detail": parts[4],
                            }
                        )
                elif line.startswith("FLOWS_SUMMARY"):
                    out["flows_summary"] = line
            if not out["flows_summary"] and not errors:
                errors.append(
                    f"Host-C sapp_flows exited rc={rp.returncode} without FLOWS_SUMMARY: {rp.stderr.strip()}"
                )
            out["flows_checks"] = checks
            out["flows_rc"] = rp.returncode

    return out, errors


# =============================================================================
# Gate S2: SAPP-Region Avoidance in FW Restore & Advanced Restore
# =============================================================================

def run_gate_s2(host_out: dict[str, object], host_errors: list[str]) -> GateResult:
    res = GateResult("S2", "SAPP-Region Avoidance in FW Restore & Advanced Restore (Anti-Brick)", True)

    nknboot_h = read_text_strict(NKNBOOT_DIR / "nknboot.h")
    snor_c = read_text_strict(NKNBOOT_DIR / "snor.c")
    recovery_c = read_text_strict(NKNBOOT_DIR / "recovery.c")
    nand_c = read_text_strict(NKNBOOT_DIR / "nand.c")
    build_py = read_text_strict(NKNBOOT_DIR / "build.py")

    # Static S2.1: Exact Z 8 BootFW/EG/Tail geometry constants
    for label, pattern, src in [
        ("nknboot.h BootFW end 0x00160000", r"#define\s+SC2007_SNOR_BOOT_END\s+0x00160000u", nknboot_h),
        ("nknboot.h EG start 0x00160000", r"#define\s+SC2007_SNOR_EG_START\s+0x00160000u", nknboot_h),
        ("nknboot.h EG end 0x05980000", r"#define\s+SC2007_SNOR_EG_END\s+0x05980000u", nknboot_h),
        ("build.py Z8 boot_units=22 / tail_unit=1432", r"nor_boot_units=22,\s*nor_eg_end=0x05980000,\s*nor_tail_unit=1432", build_py),
    ]:
        if re.search(pattern, src):
            res.checks.append(f"Static: {label}")
        else:
            res.failures.append(f"Static: missing/altered {label}")

    # Static S2.2: snor.c unconditional BootFW hard-lock & write-path coverage
    if re.search(r"if\s*\(\s*off\s*<\s*SC2007_SNOR_BOOT_END\s*\)\s*\{\s*return\s+NKNS_ERR_DANGER;", snor_c):
        res.checks.append("Static: snor.c unconditionally blocks writes/erases below SC2007_SNOR_BOOT_END (0x160000)")
    else:
        res.failures.append("Static: snor.c missing unconditional BootFW hard-lock (off < SC2007_SNOR_BOOT_END)")

    if re.search(r"off\s*\+\s*len\s*>\s*SC2007_SNOR_EG_END\s*&&\s*!\(\s*flags\s*&\s*SNOR_FLAG_ALLOW_TAIL_DANGER\s*\)", snor_c):
        res.checks.append("Static: snor.c blocks Calibration Tail writes unless explicit SNOR_FLAG_ALLOW_TAIL_DANGER")
    else:
        res.failures.append("Static: snor.c missing Calibration Tail danger gate")

    # Static S2.3: recovery.c NEVER uses SNOR_FLAG_ALLOW_TAIL_DANGER & skips BootFW/Tail on NOR_FULL.BIN
    if "SNOR_FLAG_ALLOW_TAIL_DANGER" in recovery_c:
        res.failures.append("Static: recovery.c must NEVER reference or set SNOR_FLAG_ALLOW_TAIL_DANGER")
    else:
        res.checks.append("Static: recovery.c contains zero SNOR_FLAG_ALLOW_TAIL_DANGER references")

    if re.search(r"is_full_nor\s*=\s*true;\s*start_off\s*=\s*SC2007_SNOR_EG_START;\s*scan_len\s*=\s*SC2007_SNOR_EG_SIZE;", recovery_c):
        res.checks.append("Static: recovery_flash_eg_from_dir() skips BootFW [0..0x160000) & Tail [0x05980000..) for full NOR_FULL.BIN")
    else:
        res.failures.append("Static: recovery_flash_eg_from_dir() missing full NOR_FULL.BIN BootFW/Tail skip")

    if re.search(r"nor_unit\s*<\s*boot_units\s*\|\|\s*nor_unit\s*>=\s*tail_unit", recovery_c) and \
       re.search(r"boot_crc_after\s*!=\s*res->boot_crc_before\s*\|\|\s*res->tail_crc_after\s*!=\s*res->tail_crc_before", recovery_c):
        res.checks.append("Static: flash_eg_units_from_file() enforces unit bounds [boot_units..tail_unit) + post-write BootFW/Tail CRC sweep")
    else:
        res.failures.append("Static: flash_eg_units_from_file() missing unit-range guard or post-write BootFW/Tail CRC verification")

    fw_pkg_c_s2 = read_text_strict(NKNBOOT_DIR / "fw_pkg.c")
    if "is_sapp_container_sig" in recovery_c and "pkg_eg_is_sapp" in fw_pkg_c_s2:
        res.checks.append("Static: recovery.c & fw_pkg.c reject SAPPLED.BIN containers from flashing into EG")
    else:
        res.failures.append("Static: missing SAPP container rejection guard in recovery.c or fw_pkg.c")

    # Static S2.4: nand.c cannot touch NOR and preserves factory bad blocks + crash-atomic superblock commit
    if re.search(r"\bsnor_", nand_c):
        res.failures.append("Static: nand.c references snor_* symbols (must stay isolated from NOR SAPP loader)")
    else:
        res.checks.append("Static: nand.c has zero NOR (snor_*) calls")
    if ("nand_block_is_good(blk)" in nand_c and
            "if (bmap_is_good(good_bmap, blk))" in nand_c and
            "Commit Superblock LAST" in nand_c and
            "post_restore_crc_mismatch" in nand_c and
            "#if NKN_READONLY_NOR" in nand_c):
        res.checks.append("Static: nand_restore_nisi_from_file() enforces NKN_READONLY_NOR, factory bad-block preservation, atomic SB-last commit & post-restore CRC verify")
    else:
        res.failures.append("Static: nand_restore_nisi_from_file() missing bad-block / atomic-commit / verify invariant")

    # Dynamic S2.5: Host-C snor.c direct guard harness (RW + RO)
    for err in host_errors:
        res.failures.append(err)
    for key in ("snor_guards_rw", "snor_guards_ro"):
        info = host_out.get(key)
        if not isinstance(info, dict):
            res.failures.append(f"Dynamic ({key}): harness did not run")
        elif info["returncode"] != 0:
            res.failures.append(f"Dynamic ({key}) FAILED: {info['stdout']} {info['stderr']}")
        else:
            res.checks.append(f"Dynamic ({key}): {info['stdout']}")

    # Dynamic S2.6: Host-C recovery.c + fw_pkg.c flow tests
    s2_dyn_seen = 0
    for chk in host_out.get("flows_checks", []):
        if chk["gate"] != "S2":
            continue
        s2_dyn_seen += 1
        line = f"Dynamic ({chk['name']}): {chk['detail']}"
        if chk["status"] == "PASS":
            res.checks.append(line)
        else:
            res.failures.append(line)
    if s2_dyn_seen == 0:
        res.failures.append("Dynamic (sapp_flows S2): zero S2 dynamic checks executed")

    res.passed = len(res.failures) == 0
    return res


# =============================================================================
# Gate S3: Backup Completeness, FW Version & ML_STUB.TXT Descriptor Validation
# =============================================================================

def run_gate_s3(host_out: dict[str, object], host_errors: list[str]) -> GateResult:
    res = GateResult("S3", "Backup Completeness, FW Version & ML_STUB.TXT Validation", True)

    recovery_c = read_text_strict(NKNBOOT_DIR / "recovery.c")
    camera_ui_c = read_text_strict(NKNBOOT_DIR / "camera_ui.c")
    main_c = read_text_strict(NKNBOOT_DIR / "main.c")

    # Static S3.1: Required ML_STUB.TXT keys parsed & validated in recovery.c
    req_keys = (
        "NKNSTUB", "MODEL", "FW_VER", "STUB_FILE", "STUB_SIZE", "STUB_CRC32",
        "CAVE_OFF", "CANARY_OFF", "HOOK_OFF", "HOOK_STOCK", "HOOK_PATCH",
        "GUARD_PREV", "GUARD_NEXT",
    )
    missing_keys = [k for k in req_keys if f'"{k}"' not in recovery_c]
    if missing_keys:
        res.failures.append(f"Static: recovery.c missing ML_STUB.TXT parser keys: {missing_keys}")
    else:
        res.checks.append(f"Static: recovery.c parses all {len(req_keys)} ML_STUB.TXT descriptor keys ({', '.join(req_keys)})")

    # Static S3.2: Cross-check Z 8 Ver.03.12.00 constants against firmware/nknmod/build.py (if present)
    nknmod_build = NKNMOD_DIR / "build.py"
    z8_consts = {
        "FW_VER": "Ver.03.12.00",
        "CAVE_OFF": "0x00196000",
        "CANARY_OFF": "0x001C0000",
        "HOOK_OFF": "0x00D6AFB8",
        "HOOK_STOCK": "0x97D06B72",
        "HOOK_PATCH": "0x97D0AC12",
        "GUARD_PREV": "0x941066CC",
        "GUARD_NEXT": "0xA9417BF3",
    }
    bad_consts = [f"{k}={v}" for k, v in z8_consts.items() if v not in recovery_c]
    if bad_consts:
        res.failures.append(f"Static: recovery.c missing expected Z8 v3.12 constants: {bad_consts}")
    else:
        res.checks.append("Static: recovery.c Z 8 Ver.03.12.00 hook/cave/canary/guard constants intact")
    if nknmod_build.is_file():
        mod_txt = read_text_strict(nknmod_build)
        mismatches = [f"{k}={v}" for k, v in z8_consts.items() if f"{k}={v}" not in mod_txt]
        if mismatches:
            res.failures.append(f"Static: recovery.c vs firmware/nknmod/build.py ML_STUB.TXT mismatch: {mismatches}")
        else:
            res.checks.append("Static: recovery.c Z 8 v3.12 descriptor constants match firmware/nknmod/build.py 100%")

    # Static S3.3: Mandatory backup-before-patch abort in both offline pipeline (main.c) & UI (camera_ui.c)
    if re.search(r"if\s*\(\s*pr\.brc\s*!=\s*NKNS_OK\s*\).*?return;", main_c, re.S) and \
       "NKNREC:ABORT reason=backup_failed" in main_c:
        res.checks.append("Static: main.c offline pipeline aborts patch if backup fails (zero SNOR writes)")
    else:
        res.failures.append("Static: main.c missing mandatory backup-before-patch abort gate")

    if "Backup failed - camera flash unchanged" in camera_ui_c and \
       "ui_verify_nor_full_backup" in camera_ui_c and \
       "ui_verify_bkp_log" in camera_ui_c and \
       "ui_item_is_backup_locked" in camera_ui_c:
        res.checks.append("Static: camera_ui.c enforces NOR BootFW CRC + NKNBKP.LOG + backup-lock + backup-before-patch abort")
    else:
        res.failures.append("Static: camera_ui.c missing backup verification/lock guards")

    # Static S3.4: 4K canary self-test & neighbor-CRC guard before stub writes
    if "snor_4k_canary_selftest(canary_off)" in recovery_c and \
       "snor_rewrite_4k_with_neighbor_guard(cave_off" in recovery_c and \
       "snor_rewrite_4k_with_neighbor_guard(hook_sec" in recovery_c:
        res.checks.append("Static: recovery.c runs 4 KiB canary self-test + prev/next neighbor-CRC guards around Cave#0 and Hook writes")
    else:
        res.failures.append("Static: recovery.c missing canary self-test or neighbor-CRC guard")

    # Dynamic S3.5: Host-C tests
    for err in host_errors:
        res.failures.append(err)
    s3_dyn_seen = 0
    for chk in host_out.get("flows_checks", []):
        if chk["gate"] != "S3":
            continue
        s3_dyn_seen += 1
        line = f"Dynamic ({chk['name']}): {chk['detail']}"
        if chk["status"] == "PASS":
            res.checks.append(line)
        else:
            res.failures.append(line)
    if s3_dyn_seen == 0:
        res.failures.append("Dynamic (sapp_flows S3): zero S3 dynamic checks executed")

    res.passed = len(res.failures) == 0
    return res


# =============================================================================
# Gate S4: Official Root .BIN Filename Whitelist & UI Safety Copy Contract
# =============================================================================

def run_gate_s4(host_out: dict[str, object], host_errors: list[str]) -> GateResult:
    res = GateResult("S4", "Official Root .BIN Whitelist & UI Safety Copy Contract", True)

    fw_pkg_c = read_text_strict(NKNBOOT_DIR / "fw_pkg.c")
    camera_ui_c = read_text_strict(NKNBOOT_DIR / "camera_ui.c")
    display_c = read_text_strict(NKNBOOT_DIR / "display.c")

    # Static S4.1: fw_pkg.c Z 8 official root filename whitelist (strictly Z_8_DDDD.bin)
    if re.search(r"case\s+0x02u:\s*/\*\s*Z 8\s*\*/\s*return\s+match_official_prefix_4d_bin\(\s*name\s*,\s*\"Z_8_\"\s*\);", fw_pkg_c) and \
       "is_any_official_nikon_fw_name(fname)" in fw_pkg_c:
        res.checks.append("Static: fw_pkg.c restricts Z 8 official root packages strictly to Z_8_DDDD.bin")
    else:
        res.failures.append("Static: fw_pkg.c Z 8 official root .bin whitelist altered or missing")

    if "ui_item_has_fw_restore_file" in camera_ui_c and \
       "ui->pkg_probe.pkg_count > 0u && ui->pkg_probe.matches_model && ui->pkg_probe.has_key" in camera_ui_c:
        res.checks.append("Static: camera_ui.c disables (greys out) Firmware Restore unless model-matched official .bin + key present")
    else:
        res.failures.append("Static: camera_ui.c missing Firmware Restore grey-out availability gate")

    # Static S4.2: Check for weak "MAY DAMAGE" wording in confirmation modals (must be "WILL DAMAGE")
    may_damage_hits: list[str] = []
    for lineno, line in enumerate(camera_ui_c.splitlines(), 1):
        if "MAY DAMAGE" in line:
            may_damage_hits.append(f"firmware/nknboot/camera_ui.c:{lineno}: {line.strip()}")
    if may_damage_hits:
        for hit in may_damage_hits:
            res.failures.append(
                f"Static: Weak power-loss warning ('MAY DAMAGE' instead of required 'WILL DAMAGE') at {hit}"
            )
    else:
        res.checks.append("Static: Zero 'MAY DAMAGE' downgrades in camera_ui.c (all flash-write warnings use 'WILL DAMAGE')")

    # Static S4.3: Confirmation modal button label ("Proceed") & selection markers ('[O]' / '[-]', zero checkmarks)
    if '"Proceed"' in camera_ui_c and '"Proceed: "' in camera_ui_c:
        res.checks.append("Static: camera_ui.c uses 'Proceed' labels on Confirm and Advanced Restore buttons")
    else:
        res.failures.append("Static: camera_ui.c missing 'Proceed' button label")

    if '"[O] Restore NOR"' in camera_ui_c and '"[-] Restore NOR"' in camera_ui_c and \
       '"[O] Restore NAND"' in camera_ui_c and '"[-] Restore NAND"' in camera_ui_c:
        res.checks.append("Static: camera_ui.c Advanced Restore toggles use strictly '[O]' / '[-]'")
    else:
        res.failures.append("Static: camera_ui.c missing '[O]' / '[-]' selection toggle labels")

    bad_marker_hits: list[str] = []
    for fname, txt in (("camera_ui.c", camera_ui_c), ("display.c", display_c)):
        for lineno, line in enumerate(txt.splitlines(), 1):
            for ch in FORBIDDEN_CHECKMARK_CHARS:
                if ch in line:
                    bad_marker_hits.append(f"firmware/nknboot/{fname}:{lineno}: forbidden glyph U+{ord(ch):04X}")
            for m in FORBIDDEN_CHECKBOX_RE.finditer(line):
                bad_marker_hits.append(f"firmware/nknboot/{fname}:{lineno}: forbidden checkbox '{m.group(0)}'")
    if bad_marker_hits:
        res.failures.extend(bad_marker_hits)
    else:
        res.checks.append("Static: Zero forbidden checkmarks/checkboxes across camera_ui.c & display.c")

    # Static S4.4: Two-step touch arming flags present across all 3 screens
    for flag in ("home_touch_armed", "confirm_touch_armed", "adv_touch_armed"):
        if flag in camera_ui_c:
            res.checks.append(f"Static: camera_ui.c enforces two-step touch arming state '{flag}'")
        else:
            res.failures.append(f"Static: camera_ui.c missing two-step touch state '{flag}'")

    # Static S4.4b: EX2070 SPI battery decoder uses fuel-gauge body[0x15]/body[0x14] & preserves PG12 gate
    keypad_c = read_text_strict(NKNBOOT_DIR / "keypad.c")
    if "(mv - 6600u) * 100u" in keypad_c or "(mv - 6600) * 100" in keypad_c:
        res.failures.append("Static: keypad.c still contains linear voltage-estimate battery formula")
    elif ("body[0x15]" in keypad_c and "body[0x14]" in keypad_c and
          "body[0x25]" in keypad_c and "body[0x12]" in keypad_c and
          "(mmio_read32(SC2007_GPIO_BANK0_PORT) & GPIO0_EX2070_SPI0_ACK) == 0u" in keypad_c):
        res.checks.append("Static: keypad.c decodes SPI body[0x15]/body[0x14]/body[0x25]/body[0x12] & preserves SPI0_RDY PG12 gate")
    else:
        res.failures.append("Static: keypad.c missing SPI fuel-gauge battery decode or SPI0_RDY PG12 gate")

    if ("LOW BATTERY (< 25%) - CONNECT USB-PD OR CHARGE BEFORE FLASHING" in camera_ui_c and
            "ui->battery_soc_from_fg" in camera_ui_c):
        res.checks.append("Static: camera_ui.c gates battery UI on live FG SPI telemetry & renders red <25% destructive warning")
    else:
        res.failures.append("Static: camera_ui.c missing live FG battery gate or <25% destructive warning banner")

    # Dynamic S4.5: Host-C tests (whitelist, two-step touch, rendered markers & all 5 flash-write modals)
    for err in host_errors:
        res.failures.append(err)
    s4_dyn_seen = 0
    for chk in host_out.get("flows_checks", []):
        if chk["gate"] != "S4":
            continue
        s4_dyn_seen += 1
        line = f"Dynamic ({chk['name']}): {chk['detail']}"
        if chk["status"] == "PASS":
            res.checks.append(line)
        else:
            res.failures.append(line)
    if s4_dyn_seen == 0:
        res.failures.append("Dynamic (sapp_flows S4): zero S4 dynamic checks executed")

    res.passed = len(res.failures) == 0
    return res


# =============================================================================
# Gate S5: Zero Hardcoded Nikon Firmware Blobs / Redline Cleanliness
# =============================================================================

def run_gate_s5() -> GateResult:
    res = GateResult("S5", "Zero Hardcoded Nikon Firmware Blobs & Redline Cleanliness", True)

    # R1: Zero binary / non-UTF-8 files inside firmware/nknboot/
    scanned_files = 0
    bin_violations: list[str] = []
    for p in sorted(NKNBOOT_DIR.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        scanned_files += 1
        rel = p.relative_to(REPO_ROOT).as_posix()
        if p.suffix.lower() in BINARY_EXTENSIONS:
            bin_violations.append(f"R1 binary extension: {rel}")
            continue
        try:
            p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            bin_violations.append(f"R1 non-UTF-8 binary content: {rel} ({p.stat().st_size}B)")
    if bin_violations:
        res.failures.extend(bin_violations)
    else:
        res.checks.append(f"R1: 0 binary/non-UTF-8 files across {scanned_files} files in firmware/nknboot/")

    # R2: Zero large byte-literal blocks (> 512 B) outside audited Apache-2.0 clean-room UI assets
    #     AND zero hardcoded 256-byte Nikon XOR key tables (T1/T2/T3)
    hex_block_re = re.compile(r"0x[0-9a-fA-F]{2}(?:,\s*0x[0-9a-fA-F]{2}){63,}")
    key_array_re = re.compile(r"\b(?:t1|t2|t3|T1|T2|T3)\s*\[\s*256\s*\]\s*=\s*\{")
    blob_violations: list[str] = []
    audited_assets_seen: list[str] = []
    for p in sorted(NKNBOOT_DIR.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        if p.suffix.lower() not in {".c", ".h", ".s", ".py"}:
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(REPO_ROOT).as_posix()
        if key_array_re.search(txt):
            blob_violations.append(f"R2 hardcoded 256B XOR key table in {rel}")
        for m in hex_block_re.finditer(txt):
            nbytes = m.group(0).count("0x")
            if nbytes > 512:
                if p.name in ALLOWED_CLEANROOM_ASSET_HEADERS:
                    audited_assets_seen.append(f"{p.name}({nbytes}B)")
                else:
                    blob_violations.append(f"R2 large hex byte blob ({nbytes}B) in {rel}")
    if blob_violations:
        res.failures.extend(blob_violations)
    else:
        res.checks.append(
            f"R2: 0 hardcoded firmware blobs or XOR key tables (audited Apache-2.0 UI assets: {', '.join(audited_assets_seen) or 'none'})"
        )

    # Confirm fw_pkg.c loads external key files only
    fw_pkg_c = read_text_strict(NKNBOOT_DIR / "fw_pkg.c")
    if 'load_key_json_file("key.json"' in fw_pkg_c and 'load_key_bin_file("NKNKEY.BIN"' in fw_pkg_c:
        res.checks.append("R2: fw_pkg.c loads decryption key tables strictly from external card files (key.json / KEY.JSN / NKNKEY.BIN)")
    else:
        res.failures.append("R2: fw_pkg.c external key loader missing")

    # R3: Repo Apache-2.0 LICENSE, NOTICE.md, README.md + 100% SPDX headers in firmware/nknboot/
    lic = REPO_ROOT / "LICENSE"
    if not lic.is_file() or "Apache License" not in lic.read_text(encoding="utf-8", errors="replace")[:200]:
        res.failures.append("R3: missing or non-Apache-2.0 repo LICENSE")
    for req_doc in ("NOTICE.md", "README.md"):
        if not (REPO_ROOT / req_doc).is_file():
            res.failures.append(f"R3: missing repo {req_doc}")

    missing_spdx: list[str] = []
    spdx_checked = 0
    for p in sorted(NKNBOOT_DIR.iterdir()):
        if not p.is_file() or p.suffix not in {".c", ".h", ".S", ".py", ".ld"}:
            continue
        spdx_checked += 1
        head = p.read_text(encoding="utf-8", errors="replace")[:400]
        if "SPDX-License-Identifier: Apache-2.0" not in head:
            missing_spdx.append(p.relative_to(REPO_ROOT).as_posix())
    if missing_spdx:
        res.failures.append(f"R3/R6: missing Apache-2.0 SPDX header in: {missing_spdx}")
    else:
        res.checks.append(f"R3/R6: 100% Apache-2.0 SPDX coverage across {spdx_checked} source/linker/script files + repo LICENSE/NOTICE/README")

    # R4, R7, R8: Zero third-party copies, zero lineage terms, zero prohibited 4-item service leaks
    banned_third_party = ("wpdmtpextensions.h", "portabledeviceapi.h", "portabledevicetypes.h",
                          "portabledevice.h", "capstone", "libusb", "wpdpack")
    lineage_re = re.compile("tor" + "nado", re.IGNORECASE)
    prohib_re = re.compile(
        r"(?:lang-unlock|unlock-lang|SetLanguageLock|Z8ReadAllLangUnlock|"
        r"set-shutter|clear-errlog|clear-sysclog|clear-assertlog|"
        r"set-serial|write-serial|Z8WriteSerial|WriteSerialNumber|WriteSerialFixed|"
        r"ClearErrorLog|ClearAssertLog|SetCounterCache|"
        r"0xf047|0xf049|0xf04b|0xf04d)",
        re.IGNORECASE,
    )
    redline_hits: list[str] = []
    for p in sorted(NKNBOOT_DIR.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(REPO_ROOT).as_posix()
        low = rel.lower()
        for b in banned_third_party:
            if b in low:
                redline_hits.append(f"R4 third-party file copied: {rel}")
        txt = p.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(txt.splitlines(), 1):
            if lineage_re.search(line):
                redline_hits.append(f"R7 lineage term at {rel}:{lineno}")
            m = prohib_re.search(line)
            if m:
                redline_hits.append(f"R8 prohibited service item ({m.group(0)}) at {rel}:{lineno}")
    if redline_hits:
        res.failures.extend(redline_hits)
    else:
        res.checks.append("R4/R7/R8: 0 third-party copies, 0 lineage terms, 0 prohibited 4-item service leaks in firmware/nknboot/")

    res.metrics["files_scanned"] = scanned_files
    res.passed = len(res.failures) == 0
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Z 8 SAPP (firmware/nknboot/) safety gates S1-S5")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--verbose", action="store_true", help="Print every passing sub-check")
    args = ap.parse_args()

    t0 = time.monotonic()
    s1 = run_gate_s1()
    host_out, host_errors = run_host_c_harnesses()
    s2 = run_gate_s2(host_out, host_errors)
    s3 = run_gate_s3(host_out, host_errors)
    s4 = run_gate_s4(host_out, host_errors)
    s5 = run_gate_s5()
    elapsed = time.monotonic() - t0

    gates = [s1, s2, s3, s4, s5]
    all_passed = all(g.passed for g in gates)

    if args.json:
        payload = {
            "passed": all_passed,
            "elapsed_sec": round(elapsed, 2),
            "gates": [dataclasses.asdict(g) for g in gates],
        }
        print(json.dumps(payload, indent=2))
        return 0 if all_passed else 1

    print("=" * 78)
    print(f"Z 8 SAPP Safety Regression Suite (firmware/nknboot/) — {elapsed:.2f}s")
    print("=" * 78)
    for g in gates:
        badge = "PASS" if g.passed else "FAIL"
        print(f"\n[{badge}] Gate {g.gate_id} — {g.title} ({len(g.checks)} passed, {len(g.failures)} failed)")
        if args.verbose or g.gate_id == "S1":
            for c in g.checks:
                print(f"  + {c}")
        for f in g.failures:
            print(f"  ! FAIL: {f}")

    passed_cnt = sum(1 for g in gates if g.passed)
    print("\n" + "=" * 78)
    print(f"OVERALL: {'PASS' if all_passed else 'FAIL'} ({passed_cnt}/{len(gates)} gates passed)")
    print("=" * 78)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
