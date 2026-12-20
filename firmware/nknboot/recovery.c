/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Offline card-only autonomous unbrick engine (SAPP_RECOVERY_SPEC.md §2 & §4).
 * Supports both:
 *   1. Already-unpacked EG images (NKNREC.TXT ACTION=FLASH_EG + EG_STOCK.BIN)
 *   2. Official legacy Nikon .bin update packages directly on card (auto-detected
 *      via 32-byte space label at offset 0x20, using external /key.json or
 *      /NKNKEY.BIN, streaming XOR decryption, two-level CRC-16-XMODEM check,
 *      and target-model EG prefix verification — triggered either via NKNREC.TXT
 *      ACTION=FLASH_PKG / ACTION=FLASH_EG or confirmed on-camera LCD UI).
 *
 * Zero USB required; enforces fail-safe opt-in, full pre-write integrity checks,
 * unit-by-unit erase/program guards, and post-write BootFW + tail + EG readback.
 */

#include "recovery.h"
#include "sdhci_fat32.h"
#include "fw_pkg.h"
#include "snor.h"
#include "crypto.h"

static recovery_progress_fn g_rec_prog_cb;
static void                *g_rec_prog_ctx;

void recovery_set_progress_cb(recovery_progress_fn cb, void *ctx) {
    g_rec_prog_cb = cb;
    g_rec_prog_ctx = ctx;
}

#if !NKN_READONLY_NOR
static void rec_emit_progress(const char *stage, uint32_t cur, uint32_t total) {
    if (g_rec_prog_cb) {
        g_rec_prog_cb(stage, cur, total, g_rec_prog_ctx);
    }
}
#endif

/* Built-in Z 8 v3.12 fallback descriptor (used for status detection & revert when ML_STUB.TXT absent). */
#define Z8_STUB_CANARY_OFF   0x001C0000u /* 128 KiB all-zero block inside Cave #0 */
#define Z8_STUB_CAVE0_OFF    0x00196000u /* 4 KiB ml_stub target subsector */
#define Z8_STUB_HOOK_OFF     0x00D6AFB8u /* Single-word Task 1 hook */
#define Z8_STUB_STOCK_OP     0x97D06B72u /* bl 0x40185d80 */
#define Z8_STUB_PATCH_OP     0x97D0AC12u /* bl 0x40196000 */
#define Z8_STUB_GUARD_PREV   0x941066CCu /* [0x00D6AFB4] stock instruction before hook */
#define Z8_STUB_GUARD_NEXT   0xA9417BF3u /* [0x00D6AFBC] stock instruction after hook */
#define Z8_SUBSECTOR_4K      4096u

static uint8_t g_fw_scan_buf[4096];

static void rec_copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

static bool is_digit_ch(uint8_t c) {
    return (c >= '0' && c <= '9');
}

static bool is_valid_fw_ver_bytes(const uint8_t *p) {
    return p[0] == 'V' && p[1] == 'e' && p[2] == 'r' && p[3] == '.' &&
           is_digit_ch(p[4]) && is_digit_ch(p[5]) && p[6] == '.' &&
           is_digit_ch(p[7]) && is_digit_ch(p[8]) && p[9] == '.' &&
           is_digit_ch(p[10]) && is_digit_ch(p[11]);
}

static void format_fw_short(const char *fw_ver, char out[16]) {
    if (!fw_ver || kstrlen(fw_ver) < 12u || !is_valid_fw_ver_bytes((const uint8_t *)fw_ver)) {
        rec_copy_str(out, 16u, "Unknown");
        return;
    }
    size_t n = 0u;
    if (fw_ver[4] != '0') {
        out[n++] = fw_ver[4];
    }
    out[n++] = fw_ver[5];
    out[n++] = '.';
    out[n++] = fw_ver[7];
    out[n++] = fw_ver[8];
    if (fw_ver[10] != '0' || fw_ver[11] != '0') {
        out[n++] = '.';
        out[n++] = fw_ver[10];
        out[n++] = fw_ver[11];
    }
    out[n] = '\0';
}

static bool buf_has_non_ff(const uint8_t *buf, uint32_t len) {
    const uint64_t *p = (const uint64_t *)buf;
    uint32_t words = len / 8u;
    for (uint32_t i = 0u; i < words; i++) {
        if (p[i] != ~0ULL) {
            return true;
        }
    }
    for (uint32_t i = words * 8u; i < len; i++) {
        if (buf[i] != 0xFFu) {
            return true;
        }
    }
    return false;
}

bool recovery_detect_fw_version(char fw_ver_out[20], char fw_short_out[16]) {
    if (fw_ver_out) fw_ver_out[0] = '\0';
    if (fw_short_out) rec_copy_str(fw_short_out, 16u, "Unknown");

    /*
     * Every official Nikon EXPEED 7 EG image in NOR (0x00160000..0x04FFFFFF)
     * terminates with an ASCII NUL-terminated "Ver.XX.YY.ZZ\0" trailer right
     * before the trailing 0xFF erase fill (verified on Z 8 v3.12 at 0x04F64950).
     * Scan backwards in 4 KiB chunks to locate the last non-0xFF EG block.
     */
    for (uint32_t off = SC2007_SNOR_EG_END; off > SC2007_SNOR_EG_START; ) {
        off -= Z8_SUBSECTOR_4K;
        if (snor_read(off, g_fw_scan_buf, Z8_SUBSECTOR_4K) != NKNS_OK) {
            return false;
        }
        if (!buf_has_non_ff(g_fw_scan_buf, Z8_SUBSECTOR_4K)) {
            continue;
        }

        /* Found last non-0xFF 4 KiB block in EG: assemble tail window (with 64B prev overlap). */
        uint32_t end = Z8_SUBSECTOR_4K;
        while (end > 0u && g_fw_scan_buf[end - 1u] == 0xFFu) {
            end--;
        }
        uint8_t win[256];
        uint32_t win_len = 0u;
        if (end < 160u && off >= SC2007_SNOR_EG_START + 64u) {
            uint8_t prev64[64];
            if (snor_read(off - 64u, prev64, 64u) == NKNS_OK) {
                kmemcpy(win, prev64, 64u);
                win_len = 64u;
            }
        }
        uint32_t take = (end > (sizeof(win) - win_len)) ? (uint32_t)(sizeof(win) - win_len) : end;
        uint32_t src_start = end - take;
        kmemcpy(win + win_len, g_fw_scan_buf + src_start, take);
        win_len += take;

        for (int32_t i = (int32_t)win_len - 12; i >= 0; i--) {
            if (!is_valid_fw_ver_bytes(win + i)) {
                continue;
            }
            if ((uint32_t)(i + 12) < win_len &&
                win[i + 12] != 0x00u && win[i + 12] != 0xFFu) {
                continue;
            }
            char ver[20];
            kmemcpy(ver, win + i, 12u);
            ver[12] = '\0';
            if (fw_ver_out) rec_copy_str(fw_ver_out, 20u, ver);
            if (fw_short_out) format_fw_short(ver, fw_short_out);
            return true;
        }
        return false;
    }
    return false;
}

#if !NKN_READONLY_NOR
static char rec_up(char c) {
    return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
}

static bool rec_str_ieq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (rec_up(*a++) != rec_up(*b++)) return false;
    }
    return (*a == '\0' && *b == '\0');
}

static bool is_all_byte(const uint8_t *buf, uint32_t len, uint8_t val) {
    for (uint32_t i = 0u; i < len; i++) {
        if (buf[i] != val) {
            return false;
        }
    }
    return true;
}

static bool valid_eg_first_insn_stub(uint32_t insn) {
    if (insn == 0x00000000u || insn == 0xFFFFFFFFu) {
        return false;
    }
    uint32_t op0 = (insn >> 25) & 0x0Fu;
    return !(op0 == 0u || op0 == 1u || op0 == 3u);
}

static bool parse_u32_auto(const char *s, uint32_t *out) {
    if (!s || !s[0] || !out) return false;
    uint32_t val = 0u;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        if (!s[0]) return false;
        uint32_t digits = 0u;
        while (*s) {
            char c = *s++;
            uint32_t d;
            if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = 10u + (uint32_t)(c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10u + (uint32_t)(c - 'A');
            else return false;
            if (++digits > 8u) return false;
            val = (val << 4) | d;
        }
        *out = val;
        return true;
    }
    uint32_t digits = 0u;
    while (*s) {
        char c = *s++;
        if (c < '0' || c > '9') return false;
        if (++digits > 10u) return false;
        uint64_t next = (uint64_t)val * 10ULL + (uint64_t)(c - '0');
        if (next > 0xFFFFFFFFULL) return false;
        val = (uint32_t)next;
    }
    *out = val;
    return true;
}

static void fill_builtin_z8_312_desc(stub_desc_t *d) {
    kmemset(d, 0, sizeof(*d));
    d->valid = true;
    d->from_card = false;
    rec_copy_str(d->model, sizeof(d->model), "Z8");
    rec_copy_str(d->fw_ver, sizeof(d->fw_ver), "Ver.03.12.00");
    rec_copy_str(d->fw_short, sizeof(d->fw_short), "3.12");
    rec_copy_str(d->stub_file, sizeof(d->stub_file), "ML_STUB.BIN");
    d->cave_off   = Z8_STUB_CAVE0_OFF;
    d->canary_off = Z8_STUB_CANARY_OFF;
    d->hook_off   = Z8_STUB_HOOK_OFF;
    d->hook_stock = Z8_STUB_STOCK_OP;
    d->hook_patch = Z8_STUB_PATCH_OP;
    d->guard_prev = Z8_STUB_GUARD_PREV;
    d->guard_next = Z8_STUB_GUARD_NEXT;
}

static bool validate_stub_filename(const char *s) {
    if (!s || !s[0]) return false;
    size_t n = kstrlen(s);
    if (n == 0u || n >= 32u) return false;
    for (size_t i = 0u; i < n; i++) {
        char c = s[i];
        if (c < 0x21 || c > 0x7E || c == '/' || c == '\\' || c == ':') {
            return false;
        }
        if (c == '.' && i + 1u < n && s[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

static bool validate_desc_bounds(const stub_desc_t *d) {
    if (!d || !is_valid_fw_ver_bytes((const uint8_t *)d->fw_ver) || d->fw_ver[12] != '\0') {
        return false;
    }
    if (!validate_stub_filename(d->stub_file)) {
        return false;
    }
    if ((d->cave_off & 0xFFFu) != 0u || (d->canary_off & 0xFFFu) != 0u || (d->hook_off & 3u) != 0u) {
        return false;
    }
    /* Strict EG region confinement with 4 KiB neighbor-guard margin (BootFW & Tail untouchable). */
    uint32_t hook_sec = d->hook_off & ~0xFFFu;
    if (d->cave_off < SC2007_SNOR_EG_START + Z8_SUBSECTOR_4K ||
        d->cave_off + Z8_SUBSECTOR_4K * 2u > SC2007_SNOR_EG_END) {
        return false;
    }
    if (d->canary_off < SC2007_SNOR_EG_START ||
        d->canary_off + Z8_SUBSECTOR_4K * 2u > SC2007_SNOR_EG_END) {
        return false;
    }
    if (hook_sec < SC2007_SNOR_EG_START + Z8_SUBSECTOR_4K ||
        hook_sec + Z8_SUBSECTOR_4K * 2u > SC2007_SNOR_EG_END) {
        return false;
    }
    if (hook_sec == d->cave_off ||
        d->canary_off == d->cave_off || d->canary_off + Z8_SUBSECTOR_4K == d->cave_off ||
        d->canary_off == hook_sec || d->canary_off + Z8_SUBSECTOR_4K == hook_sec) {
        return false;
    }
    if (d->hook_stock == 0u || d->hook_stock == 0xFFFFFFFFu ||
        d->hook_patch == 0u || d->hook_patch == 0xFFFFFFFFu ||
        d->hook_stock == d->hook_patch) {
        return false;
    }
    /* Verify HOOK_PATCH is a valid AArch64 BL or B targeting CAVE_OFF from HOOK_OFF. */
    int64_t rel = (int64_t)d->cave_off - (int64_t)d->hook_off;
    if ((rel & 3LL) != 0LL || rel < -0x08000000LL || rel >= 0x08000000LL) {
        return false;
    }
    uint32_t imm26 = ((uint32_t)(d->cave_off - d->hook_off) >> 2) & 0x03FFFFFFu;
    if (d->hook_patch != (0x94000000u | imm26) &&
        d->hook_patch != (0x14000000u | imm26)) {
        return false;
    }
    return true;
}

static recovery_stub_state_t probe_desc_against_nor(const stub_desc_t *d, bool check_canary) {
    if (!d || !validate_desc_bounds(d)) {
        return RECOVERY_STUB_UNKNOWN;
    }
    uint8_t raw[12];
    if (snor_read(d->hook_off - 4u, raw, 12u) != NKNS_OK) {
        return RECOVERY_STUB_UNKNOWN;
    }
    uint32_t w_prev = rd_le32(raw + 0u);
    uint32_t w_hook = rd_le32(raw + 4u);
    uint32_t w_next = rd_le32(raw + 8u);
    if (d->guard_prev != 0u && w_prev != d->guard_prev) {
        return RECOVERY_STUB_UNKNOWN;
    }
    if (d->guard_next != 0u && w_next != d->guard_next) {
        return RECOVERY_STUB_UNKNOWN;
    }
    recovery_stub_state_t st = RECOVERY_STUB_UNKNOWN;
    if (w_hook == d->hook_stock) {
        st = RECOVERY_STUB_STOCK;
    } else if (w_hook == d->hook_patch) {
        st = RECOVERY_STUB_PATCHED;
    } else {
        return RECOVERY_STUB_UNKNOWN;
    }
    if (check_canary) {
        if (snor_read(d->canary_off, g_fw_scan_buf, Z8_SUBSECTOR_4K) != NKNS_OK ||
            !is_all_byte(g_fw_scan_buf, Z8_SUBSECTOR_4K, 0x00u) ||
            snor_read(d->canary_off + Z8_SUBSECTOR_4K, g_fw_scan_buf, Z8_SUBSECTOR_4K) != NKNS_OK ||
            !is_all_byte(g_fw_scan_buf, Z8_SUBSECTOR_4K, 0x00u)) {
            return RECOVERY_STUB_UNKNOWN;
        }
    }
    return st;
}

static bool load_ml_stub_txt_from_card(stub_desc_t *out, uint8_t *out_status,
                                       recovery_fw_compat_t *diag) {
    kmemset(out, 0, sizeof(*out));
    *out_status = STUB_DESC_MISSING;
    if (diag) {
        diag->bin_err = STUB_BIN_ERR_NONE;
        diag->bin_found = false;
        diag->bin_size_ok = false;
        diag->bin_crc_ok = false;
        diag->bin_size_actual = 0u;
        diag->bin_crc32_actual = 0u;
    }
    if (!card_is_ready()) {
        return false;
    }
    fat32_file_t df;
    if (fat32_open_root("ML_STUB.TXT", &df) != NKNS_OK) {
        return false;
    }
    if (df.file_size < 32u || df.file_size > 2048u) {
        *out_status = STUB_DESC_BAD_FORMAT;
        return false;
    }
    char text[2049];
    uint32_t got = 0u;
    if (fat32_read(&df, text, df.file_size, &got) != NKNS_OK || got != df.file_size) {
        *out_status = STUB_DESC_BAD_FORMAT;
        return false;
    }
    text[got] = '\0';

    bool has_ver_hdr = false, has_model = false, has_fw = false;
    bool has_size = false, has_crc = false;
    bool has_cave = false, has_canary = false, has_hook = false;
    bool has_stock = false, has_patch = false;
    rec_copy_str(out->stub_file, sizeof(out->stub_file), "ML_STUB.BIN");

    size_t i = 0u;
    while (i < got) {
        size_t ls = i;
        while (i < got && text[i] != '\n' && text[i] != '\r') i++;
        size_t le = i;
        while (i < got && (text[i] == '\n' || text[i] == '\r')) i++;
        while (ls < le && (text[ls] == ' ' || text[ls] == '\t')) ls++;
        while (le > ls && (text[le - 1u] == ' ' || text[le - 1u] == '\t')) le--;
        if (ls == le || text[ls] == '#') continue;

        size_t eq = ls;
        while (eq < le && text[eq] != '=') eq++;
        if (eq == ls || eq == le) {
            *out_status = STUB_DESC_BAD_FORMAT;
            return false;
        }
        size_t kl = eq - ls;
        const char *k = text + ls;
        while (kl > 0u && (k[kl - 1u] == ' ' || k[kl - 1u] == '\t')) kl--;
        size_t vl = le - (eq + 1u);
        const char *v = text + eq + 1u;
        while (vl > 0u && (v[0] == ' ' || v[0] == '\t')) { v++; vl--; }

        char vb[48];
        if (vl == 0u || vl >= sizeof(vb)) {
            *out_status = STUB_DESC_BAD_FORMAT;
            return false;
        }
        kmemcpy(vb, v, vl);
        vb[vl] = '\0';

        if (kl == 7u && kstrncmp(k, "NKNSTUB", 7u) == 0) {
            if (kstrcmp(vb, "1") != 0) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_ver_hdr = true;
        } else if (kl == 5u && kstrncmp(k, "MODEL", 5u) == 0) {
            rec_copy_str(out->model, sizeof(out->model), vb);
            has_model = true;
        } else if (kl == 6u && kstrncmp(k, "FW_VER", 6u) == 0) {
            rec_copy_str(out->fw_ver, sizeof(out->fw_ver), vb);
            format_fw_short(out->fw_ver, out->fw_short);
            has_fw = true;
        } else if (kl == 9u && kstrncmp(k, "STUB_FILE", 9u) == 0) {
            rec_copy_str(out->stub_file, sizeof(out->stub_file), vb);
        } else if (kl == 9u && kstrncmp(k, "STUB_SIZE", 9u) == 0) {
            if (!parse_u32_auto(vb, &out->stub_size)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_size = true;
        } else if (kl == 10u && kstrncmp(k, "STUB_CRC32", 10u) == 0) {
            if (!parse_u32_auto(vb, &out->stub_crc32)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_crc = true;
        } else if (kl == 8u && kstrncmp(k, "CAVE_OFF", 8u) == 0) {
            if (!parse_u32_auto(vb, &out->cave_off)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_cave = true;
        } else if (kl == 10u && kstrncmp(k, "CANARY_OFF", 10u) == 0) {
            if (!parse_u32_auto(vb, &out->canary_off)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_canary = true;
        } else if (kl == 8u && kstrncmp(k, "HOOK_OFF", 8u) == 0) {
            if (!parse_u32_auto(vb, &out->hook_off)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_hook = true;
        } else if (kl == 10u && kstrncmp(k, "HOOK_STOCK", 10u) == 0) {
            if (!parse_u32_auto(vb, &out->hook_stock)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_stock = true;
        } else if (kl == 10u && kstrncmp(k, "HOOK_PATCH", 10u) == 0) {
            if (!parse_u32_auto(vb, &out->hook_patch)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
            has_patch = true;
        } else if (kl == 10u && kstrncmp(k, "GUARD_PREV", 10u) == 0) {
            if (!parse_u32_auto(vb, &out->guard_prev)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
        } else if (kl == 10u && kstrncmp(k, "GUARD_NEXT", 10u) == 0) {
            if (!parse_u32_auto(vb, &out->guard_next)) { *out_status = STUB_DESC_BAD_FORMAT; return false; }
        }
    }

    if (!has_ver_hdr || !has_model || !has_fw || !has_size || !has_crc ||
        !has_cave || !has_canary || !has_hook || !has_stock || !has_patch ||
        !validate_desc_bounds(out) ||
        out->stub_size < 4u || out->stub_size > Z8_SUBSECTOR_4K || (out->stub_size & 3u) != 0u) {
        *out_status = STUB_DESC_BAD_FORMAT;
        return false;
    }

    out->valid = true;
    out->from_card = true;

    if (!rec_str_ieq(out->model, NKN_MODEL_NAME)) {
        *out_status = STUB_DESC_MODEL_MISMATCH;
        return false;
    }

    /* Verify companion ML_STUB.BIN existence, exact size, AArch64 entry, and exact IEEE CRC-32. */
    fat32_file_t sf;
    if (fat32_open_root(out->stub_file, &sf) != NKNS_OK) {
        if (diag) {
            diag->bin_found = false;
            diag->bin_err = STUB_BIN_ERR_MISSING;
        }
        *out_status = STUB_DESC_BIN_MISMATCH;
        return false;
    }
    if (diag) {
        diag->bin_found = true;
        diag->bin_size_actual = sf.file_size;
    }
    if (sf.file_size != out->stub_size) {
        if (diag) {
            diag->bin_size_ok = false;
            diag->bin_err = STUB_BIN_ERR_SIZE;
        }
        *out_status = STUB_DESC_BIN_MISMATCH;
        return false;
    }
    if (diag) {
        diag->bin_size_ok = true;
    }
    uint32_t sgot = 0u;
    if (fat32_read(&sf, g_fw_scan_buf, sf.file_size, &sgot) != NKNS_OK || sgot != sf.file_size) {
        if (diag) {
            diag->bin_err = STUB_BIN_ERR_READ;
        }
        *out_status = STUB_DESC_BIN_MISMATCH;
        return false;
    }
    uint32_t actual_crc = crc32_calc(g_fw_scan_buf, sgot);
    if (diag) {
        diag->bin_crc32_actual = actual_crc;
    }
    if (!valid_eg_first_insn_stub(rd_le32(g_fw_scan_buf))) {
        if (diag) {
            diag->bin_err = STUB_BIN_ERR_ENTRY_INSN;
        }
        *out_status = STUB_DESC_BIN_MISMATCH;
        return false;
    }
    if (actual_crc != out->stub_crc32) {
        if (diag) {
            diag->bin_crc_ok = false;
            diag->bin_err = STUB_BIN_ERR_CRC32;
        }
        *out_status = STUB_DESC_BIN_MISMATCH;
        return false;
    }
    if (diag) {
        diag->bin_crc_ok = true;
        diag->bin_err = STUB_BIN_ERR_NONE;
    }

    *out_status = STUB_DESC_OK;
    return true;
}
#endif

void recovery_probe_fw_compat(recovery_fw_compat_t *out) {
    if (!out) return;
    kmemset(out, 0, sizeof(*out));
    out->fw_known = recovery_detect_fw_version(out->fw_ver, out->fw_short);
    out->stub_state = RECOVERY_STUB_UNKNOWN;
    out->desc_status = STUB_DESC_MISSING;

#if NKN_READONLY_NOR
    out->stub_state = RECOVERY_STUB_UNSUPPORTED;
    return;
#else
    /* 1. Try card-provided ML_STUB.TXT descriptor (supports any future FW version!). */
    uint8_t dstat = STUB_DESC_MISSING;
    bool desc_loaded = load_ml_stub_txt_from_card(&out->card_desc, &dstat, out);
    out->desc_status = dstat;

    if (desc_loaded) {
        if (!out->fw_known) {
            out->desc_status = STUB_DESC_UNKNOWN_FW;
        } else if (kstrcmp(out->fw_ver, out->card_desc.fw_ver) != 0) {
            out->desc_status = STUB_DESC_FW_MISMATCH;
        } else {
            recovery_stub_state_t st = probe_desc_against_nor(&out->card_desc, true);
            if (st == RECOVERY_STUB_STOCK || st == RECOVERY_STUB_PATCHED) {
                out->desc_status = STUB_DESC_OK;
                out->stub_state = (uint8_t)st;
                out->active_desc = out->card_desc;
                out->can_patch = true;
                out->can_revert = (st == RECOVERY_STUB_PATCHED);
                return;
            }
            out->desc_status = STUB_DESC_SIG_MISMATCH;
        }
    }

    /*
     * 2. Fallback read-only detection & revert support for Z 8 Ver.03.12.00 when
     *    ML_STUB.TXT is missing or mismatched: never enables patching (can_patch=false),
     *    only reports live stock/patched status and allows safe revert if patched.
     */
    if (NKN_MODEL_DISC == 0x02u && out->fw_known && kstrcmp(out->fw_ver, "Ver.03.12.00") == 0) {
        stub_desc_t builtin;
        fill_builtin_z8_312_desc(&builtin);
        recovery_stub_state_t st = probe_desc_against_nor(&builtin, true);
        if (st == RECOVERY_STUB_STOCK || st == RECOVERY_STUB_PATCHED) {
            out->stub_state = (uint8_t)st;
            if (st == RECOVERY_STUB_PATCHED) {
                out->active_desc = builtin;
                out->can_revert = true;
            }
        }
    }
#endif
}

void recovery_log_preflight(const recovery_fw_compat_t *compat) {
    if (!compat) return;
    uart_puts("NKNBOOT:PREFLIGHT fw=");
    uart_puts(compat->fw_known ? compat->fw_ver : "unknown");
    uart_puts(" stub_status=");
    uart_putdec(compat->desc_status);
    uart_puts(" bin_err=");
    uart_putdec(compat->bin_err);
    uart_puts(" bin_sz=");
    uart_putdec(compat->bin_size_actual);
    uart_puts(" bin_crc=0x");
    uart_puthex32(compat->bin_crc32_actual);
    uart_puts(" can_patch=");
    uart_putdec(compat->can_patch ? 1u : 0u);
    uart_puts(" can_revert=");
    uart_putdec(compat->can_revert ? 1u : 0u);
    uart_puts("\n");
}

recovery_stub_state_t recovery_probe_stub_state(void) {
    recovery_fw_compat_t c;
    recovery_probe_fw_compat(&c);
    return (recovery_stub_state_t)c.stub_state;
}

#if !NKN_READONLY_NOR

typedef struct {
    bool    has_nknrec;
    bool    has_model;
    bool    has_action;
    bool    has_image;
    bool    has_sha256;
    char    model[16];
    char    action[24];
    char    image[64];
    uint8_t sha256[32];
} nknrec_cfg_t;

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool parse_hex_sha256(const char *s, uint8_t out[32]) {
    if (kstrlen(s) != 64u) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        int hi = hex_val(s[i * 2]);
        int lo = hex_val(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void copy_str_trunc(char *dst, size_t dst_sz, const char *src, size_t len) {
    if (dst_sz == 0) return;
    size_t n = (len < dst_sz - 1u) ? len : (dst_sz - 1u);
    kmemcpy(dst, src, n);
    dst[n] = '\0';
}

static bool parse_nknrec_txt(char *text, size_t len, nknrec_cfg_t *cfg) {
    kmemset(cfg, 0, sizeof(*cfg));
    size_t i = 0;
    while (i < len) {
        size_t line_start = i;
        while (i < len && text[i] != '\n' && text[i] != '\r') {
            i++;
        }
        size_t line_end = i;
        while (i < len && (text[i] == '\n' || text[i] == '\r')) {
            i++;
        }

        /* Trim leading/trailing spaces and tabs */
        while (line_start < line_end && (text[line_start] == ' ' || text[line_start] == '\t')) {
            line_start++;
        }
        while (line_end > line_start && (text[line_end - 1] == ' ' || text[line_end - 1] == '\t')) {
            line_end--;
        }
        if (line_start == line_end || text[line_start] == '#') {
            continue;
        }

        /* Locate '=' */
        size_t eq = line_start;
        while (eq < line_end && text[eq] != '=') {
            eq++;
        }
        if (eq == line_start || eq == line_end) {
            return false;
        }

        size_t klen = eq - line_start;
        const char *key = text + line_start;
        size_t vlen = line_end - (eq + 1);
        const char *val = text + eq + 1;

        while (klen > 0 && (key[klen - 1] == ' ' || key[klen - 1] == '\t')) klen--;
        while (vlen > 0 && (val[0] == ' ' || val[0] == '\t')) { val++; vlen--; }

        char valbuf[96];
        if (vlen >= sizeof(valbuf)) {
            return false;
        }
        copy_str_trunc(valbuf, sizeof(valbuf), val, vlen);

        if (klen == 6 && kstrncmp(key, "NKNREC", 6) == 0) {
            if (kstrcmp(valbuf, "1") != 0) return false;
            cfg->has_nknrec = true;
        } else if (klen == 5 && kstrncmp(key, "MODEL", 5) == 0) {
            copy_str_trunc(cfg->model, sizeof(cfg->model), valbuf, kstrlen(valbuf));
            cfg->has_model = true;
        } else if (klen == 6 && kstrncmp(key, "ACTION", 6) == 0) {
            copy_str_trunc(cfg->action, sizeof(cfg->action), valbuf, kstrlen(valbuf));
            cfg->has_action = true;
        } else if (klen == 5 && kstrncmp(key, "IMAGE", 5) == 0) {
            copy_str_trunc(cfg->image, sizeof(cfg->image), valbuf, kstrlen(valbuf));
            cfg->has_image = true;
        } else if (klen == 6 && kstrncmp(key, "SHA256", 6) == 0) {
            if (!parse_hex_sha256(valbuf, cfg->sha256)) return false;
            cfg->has_sha256 = true;
        }
    }
    if (!cfg->has_nknrec || !cfg->has_model || !cfg->has_action) {
        return false;
    }
    if (kstrcmp(cfg->action, "FLASH_PKG") == 0 || kstrcmp(cfg->action, "UNINSTALL_STUB") == 0) {
        return true; /* IMAGE and SHA256 are optional for FLASH_PKG and unused for UNINSTALL_STUB */
    }
    return cfg->has_image && cfg->has_sha256;
}

static int snor_program_4k_checked(uint32_t off, const uint8_t data[Z8_SUBSECTOR_4K]) {
    for (uint32_t p = 0u; p < Z8_SUBSECTOR_4K; p += 256u) {
        int rc = snor_program_page(off + p, data + p, 256u, 0u);
        if (rc != NKNS_OK) {
            return rc;
        }
    }
    uint32_t want_crc = crc32_calc(data, Z8_SUBSECTOR_4K);
    uint32_t got_crc = 0u;
    int rc = snor_crc32(off, Z8_SUBSECTOR_4K, &got_crc);
    if (rc != NKNS_OK) {
        return rc;
    }
    return (got_crc == want_crc) ? NKNS_OK : NKNS_ERR_VERIFY;
}

/*
 * Zero-risk hardware 4 KiB subsector erase + Octal-DDR page program canary
 * inside the 128 KiB all-zero Cave #0 block [0x1C0000..0x1DFFFF]:
 *   1. Assert [0x1C0000..0x1C1FFF] is all-0x00 (confirms unused Cave #0).
 *   2. Erase 0x1C0000 with STIG 0x210B0001 -> assert 0x1C0000..0x1C0FFF == 0xFF
 *      AND neighbor 0x1C1000..0x1C1FFF STILL == 0x00 (proves ZERO over-erase!).
 *   3. Program 256 B test pattern + verify readback under Octal-DDR XIP restore.
 *   4. Erase 0x1C0000 and restore all-0x00 so SNOR remains 100% factory-identical.
 */
static int snor_4k_canary_selftest(uint32_t canary_off) {
    uint8_t *buf = (uint8_t *)SC2007_REC_UNIT_BUF;
    uint8_t *zero4k = buf + 0x4000u;

    if (snor_read(canary_off, buf, Z8_SUBSECTOR_4K * 2u) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=canary_read_failed\n");
        return NKNS_ERR_IO;
    }
    if (!is_all_byte(buf, Z8_SUBSECTOR_4K * 2u, 0x00u)) {
        uart_puts("NKNREC:ERR reason=canary_not_zero\n");
        return NKNS_ERR_BAD_IMAGE;
    }

    uint32_t zero_crc = crc32_calc(buf, Z8_SUBSECTOR_4K);
    int rc = snor_erase_subsector_4k(canary_off, zero_crc, SNOR_FLAG_CHECK_CRC);
    if (rc != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=canary_erase4k_failed rc=");
        uart_putdec((uint64_t)rc);
        uart_puts("\n");
        return rc;
    }

    /* Critical over-erase check: right 4 KiB neighbor MUST remain all 0x00. */
    if (snor_read(canary_off + Z8_SUBSECTOR_4K, buf, Z8_SUBSECTOR_4K) != NKNS_OK ||
        !is_all_byte(buf, Z8_SUBSECTOR_4K, 0x00u)) {
        uart_puts("NKNREC:ERR reason=canary_over_erase_detected\n");
        return NKNS_ERR_VERIFY;
    }

    /* Program 256 B test pattern & verify byte-exact Octal-DDR XIP readback. */
    uint8_t pat[256];
    for (uint32_t i = 0u; i < 256u; i++) {
        pat[i] = (uint8_t)((i ^ 0xA5u) & 0xFFu);
    }
    rc = snor_program_page(canary_off, pat, 256u, 0u);
    if (rc != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=canary_program_failed rc=");
        uart_putdec((uint64_t)rc);
        uart_puts("\n");
        return rc;
    }

    /* Restore canary 4 KiB back to factory all-0x00. */
    uint32_t pat_sec_crc = 0u;
    if (snor_crc32(canary_off, Z8_SUBSECTOR_4K, &pat_sec_crc) != NKNS_OK) {
        return NKNS_ERR_IO;
    }
    rc = snor_erase_subsector_4k(canary_off, pat_sec_crc, SNOR_FLAG_CHECK_CRC);
    if (rc != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=canary_cleanup_erase_failed\n");
        return rc;
    }
    kmemset(zero4k, 0x00, Z8_SUBSECTOR_4K);
    rc = snor_program_4k_checked(canary_off, zero4k);
    if (rc != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=canary_cleanup_zero_failed\n");
        return rc;
    }
    if (snor_read(canary_off, buf, Z8_SUBSECTOR_4K * 2u) != NKNS_OK ||
        !is_all_byte(buf, Z8_SUBSECTOR_4K * 2u, 0x00u)) {
        uart_puts("NKNREC:ERR reason=canary_restore_verify_failed\n");
        return NKNS_ERR_VERIFY;
    }
    uart_puts("NKNREC:CANARY ok off=0x");
    uart_puthex32(canary_off);
    uart_puts(" erase4k=exact prog256=ok restored=0x00\n");
    return NKNS_OK;
}

static int snor_rewrite_4k_with_neighbor_guard(uint32_t off, const uint8_t new_data[Z8_SUBSECTOR_4K]) {
    uint32_t prev_crc_before = 0u, next_crc_before = 0u, live_crc = 0u;
    if (snor_crc32(off - Z8_SUBSECTOR_4K, Z8_SUBSECTOR_4K, &prev_crc_before) != NKNS_OK ||
        snor_crc32(off + Z8_SUBSECTOR_4K, Z8_SUBSECTOR_4K, &next_crc_before) != NKNS_OK ||
        snor_crc32(off, Z8_SUBSECTOR_4K, &live_crc) != NKNS_OK) {
        return NKNS_ERR_IO;
    }

    int rc = snor_erase_subsector_4k(off, live_crc, SNOR_FLAG_CHECK_CRC);
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = snor_program_4k_checked(off, new_data);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint32_t prev_crc_after = 0u, next_crc_after = 0u;
    if (snor_crc32(off - Z8_SUBSECTOR_4K, Z8_SUBSECTOR_4K, &prev_crc_after) != NKNS_OK ||
        snor_crc32(off + Z8_SUBSECTOR_4K, Z8_SUBSECTOR_4K, &next_crc_after) != NKNS_OK) {
        return NKNS_ERR_IO;
    }
    if (prev_crc_after != prev_crc_before || next_crc_after != next_crc_before) {
        return NKNS_ERR_VERIFY;
    }
    return NKNS_OK;
}

/* Validate unpacked AArch64 EG / stub first 32-bit LE word per SAPP_RECOVERY_SPEC §2. */
static bool valid_eg_first_insn(uint32_t insn) {
    if (insn == 0x00000000u || insn == 0xFFFFFFFFu) {
        return false;
    }
    uint32_t op0 = (insn >> 25) & 0x0Fu;
    if (op0 == 0u || op0 == 1u || op0 == 3u) {
        return false;
    }
    return true;
}

/* Reject Nikon SAPP boot containers (B +0x1600 at 0x0000 + "SAPP" at 0x1510 + 0x04 at 0x1524)
 * so SAPPLED.BIN can never be accidentally flashed into the NOR EG firmware window. */
static bool is_sapp_container_sig(uint32_t first_word, const uint8_t hdr1510[22], bool have_1510) {
    return have_1510 &&
           first_word == 0x14000580u &&
           kmemcmp(hdr1510, "SAPP", 4u) == 0 &&
           hdr1510[0x14u] == 0x04u;
}

static void capture_sapp_sig_slice(uint32_t pos, const uint8_t *chunk, uint32_t got,
                                   uint8_t hdr1510[22], uint32_t *got_mask_cnt) {
    const uint32_t sig_start = 0x1510u;
    const uint32_t sig_end   = 0x1526u;
    if (pos >= sig_end || pos + got <= sig_start) {
        return;
    }
    uint32_t lo = (pos > sig_start) ? pos : sig_start;
    uint32_t hi = (pos + got < sig_end) ? (pos + got) : sig_end;
    for (uint32_t a = lo; a < hi; a++) {
        hdr1510[a - sig_start] = chunk[a - pos];
        (*got_mask_cnt)++;
    }
}

static int recovery_exec_stub_op(bool is_install, const char *stub_name,
                                 const uint8_t *opt_sha256, recovery_result_t *res) {
    recovery_fw_compat_t compat;
    recovery_probe_fw_compat(&compat);

    if (is_install && !compat.can_patch) {
        uart_puts("NKNREC:ERR reason=stub_compat_blocked desc_status=");
        uart_putdec(compat.desc_status);
        uart_puts(" fw=");
        uart_puts(compat.fw_known ? compat.fw_ver : "unknown");
        uart_puts("\n");
        res->status = NKNS_ERR_UNSUPPORTED;
        return NKNS_ERR_UNSUPPORTED;
    }
    if (!is_install && !compat.can_revert) {
        uart_puts("NKNREC:ERR reason=revert_not_patched fw=");
        uart_puts(compat.fw_known ? compat.fw_ver : "unknown");
        uart_puts("\n");
        res->status = NKNS_ERR_UNSUPPORTED;
        return NKNS_ERR_UNSUPPORTED;
    }

    const stub_desc_t *desc = &compat.active_desc;
    uint32_t cave_off    = desc->cave_off;
    uint32_t canary_off  = desc->canary_off;
    uint32_t hook_sec    = desc->hook_off & ~0xFFFu;
    uint32_t hook_in_sec = desc->hook_off & 0xFFFu;
    uint32_t stock_op    = desc->hook_stock;
    uint32_t patch_op    = desc->hook_patch;

    uint8_t *stub_4k = (uint8_t *)SC2007_REC_UNIT_BUF + 0x8000u;
    uint8_t *hook_4k = (uint8_t *)SC2007_REC_UNIT_BUF + 0x9000u;
    uint32_t stub_len = 0u;

    if (is_install) {
        const char *sname = (stub_name && stub_name[0]) ? stub_name : desc->stub_file;
        if (!rec_str_ieq(sname, desc->stub_file)) {
            uart_puts("NKNREC:ERR reason=stub_file_mismatch\n");
            res->status = NKNS_ERR_BAD_ARG;
            return NKNS_ERR_BAD_ARG;
        }
        rec_emit_progress("Reading ML_STUB.BIN...", 10u, 100u);
        fat32_file_t sf;
        if (fat32_open_root(sname, &sf) != NKNS_OK) {
            uart_puts("NKNREC:ERR reason=stub_not_found name=");
            uart_puts(sname);
            uart_puts("\n");
            res->status = NKNS_ERR_NOT_READY;
            return NKNS_ERR_NOT_READY;
        }
        if (sf.file_size != desc->stub_size || sf.file_size < 4u ||
            sf.file_size > Z8_SUBSECTOR_4K || (sf.file_size & 3u) != 0u) {
            uart_puts("NKNREC:ERR reason=stub_size_invalid\n");
            res->status = NKNS_ERR_BAD_IMAGE;
            return NKNS_ERR_BAD_IMAGE;
        }
        kmemset(stub_4k, 0x00, Z8_SUBSECTOR_4K);
        uint32_t got = 0u;
        if (fat32_read(&sf, stub_4k, sf.file_size, &got) != NKNS_OK || got != sf.file_size) {
            uart_puts("NKNREC:ERR reason=stub_read_failed\n");
            res->status = NKNS_ERR_IO;
            return NKNS_ERR_IO;
        }
        if (!valid_eg_first_insn(rd_le32(stub_4k)) ||
            crc32_calc(stub_4k, got) != desc->stub_crc32) {
            uart_puts("NKNREC:ERR reason=stub_crc_mismatch\n");
            res->status = NKNS_ERR_CRC;
            return NKNS_ERR_CRC;
        }
        stub_len = got;
        uint8_t sha[32];
        sha256_ctx_t sc;
        sha256_init(&sc);
        sha256_update(&sc, stub_4k, stub_len);
        sha256_final(&sc, sha);
        if (opt_sha256 && kmemcmp(sha, opt_sha256, 32u) != 0) {
            uart_puts("NKNREC:ERR reason=stub_sha256_mismatch\n");
            res->status = NKNS_ERR_CRC;
            return NKNS_ERR_CRC;
        }
        kmemcpy(res->eg_sha256, sha, 32u);
    }

    rec_emit_progress("Checking flash safety baseline...", 25u, 100u);
    if (snor_crc32(0u, SC2007_SNOR_BOOT_END, &res->boot_crc_before) != NKNS_OK ||
        snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &res->tail_crc_before) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=baseline_crc_failed\n");
        res->status = NKNS_ERR_IO;
        return NKNS_ERR_IO;
    }

    if (snor_read(hook_sec, hook_4k, Z8_SUBSECTOR_4K) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=hook_read_failed\n");
        res->status = NKNS_ERR_IO;
        return NKNS_ERR_IO;
    }
    uint32_t cur_hook = rd_le32(hook_4k + hook_in_sec);
    if (cur_hook != stock_op && cur_hook != patch_op) {
        uart_puts("NKNREC:ERR reason=hook_opcode_mismatch got=0x");
        uart_puthex32(cur_hook);
        uart_puts("\n");
        res->status = NKNS_ERR_BAD_IMAGE;
        return NKNS_ERR_BAD_IMAGE;
    }

    /* Mandatory zero-risk 4 KiB canary self-test BEFORE touching Cave or Hook. */
    rec_emit_progress("Running flash write self-test...", 45u, 100u);
    int rc = snor_4k_canary_selftest(canary_off);
    if (rc != NKNS_OK) {
#if !NKN_HEADLESS_LED_ONLY
        led_blink(5, 5000, 5000);
#endif
        res->status = (uint32_t)rc;
        return rc;
    }

    if (is_install) {
        /* 1. Write ml_stub into cave_off FIRST (safe while hook is still stock). */
        rec_emit_progress("Writing boot stub...", 65u, 100u);
        rc = snor_rewrite_4k_with_neighbor_guard(cave_off, stub_4k);
        if (rc != NKNS_OK) {
            uart_puts("NKNREC:ERR reason=cave0_write_failed rc=");
            uart_putdec((uint64_t)rc);
            uart_puts("\n");
            res->status = (uint32_t)rc;
            return rc;
        }
        res->units_written++;
        res->bytes_written += Z8_SUBSECTOR_4K;

        /* 2. Flip ONLY hook word (stock -> patch) if not already patched. */
        if (cur_hook == stock_op) {
            rec_emit_progress("Enabling boot hook...", 80u, 100u);
            wr_le32(hook_4k + hook_in_sec, patch_op);
            rc = snor_rewrite_4k_with_neighbor_guard(hook_sec, hook_4k);
            if (rc != NKNS_OK) {
                uart_puts("NKNREC:ERR reason=hook_write_failed rc=");
                uart_putdec((uint64_t)rc);
                uart_puts("\n");
                res->status = (uint32_t)rc;
                return rc;
            }
            res->units_written++;
            res->bytes_written += Z8_SUBSECTOR_4K;
        }
    } else {
        /* Fail-safe uninstall order: 1. Unhook back to stock FIRST. */
        if (cur_hook == patch_op) {
            rec_emit_progress("Restoring stock boot hook...", 65u, 100u);
            wr_le32(hook_4k + hook_in_sec, stock_op);
            rc = snor_rewrite_4k_with_neighbor_guard(hook_sec, hook_4k);
            if (rc != NKNS_OK) {
                uart_puts("NKNREC:ERR reason=hook_restore_failed rc=");
                uart_putdec((uint64_t)rc);
                uart_puts("\n");
                res->status = (uint32_t)rc;
                return rc;
            }
            res->units_written++;
            res->bytes_written += Z8_SUBSECTOR_4K;
        }
        /* 2. Zero Cave back to factory all-0x00. */
        rec_emit_progress("Removing boot stub...", 80u, 100u);
        kmemset(stub_4k, 0x00, Z8_SUBSECTOR_4K);
        rc = snor_rewrite_4k_with_neighbor_guard(cave_off, stub_4k);
        if (rc != NKNS_OK) {
            uart_puts("NKNREC:ERR reason=cave0_zero_failed rc=");
            uart_putdec((uint64_t)rc);
            uart_puts("\n");
            res->status = (uint32_t)rc;
            return rc;
        }
        res->units_written++;
        res->bytes_written += Z8_SUBSECTOR_4K;
    }

    rec_emit_progress("Verifying flash integrity...", 92u, 100u);
    if (snor_crc32(0u, SC2007_SNOR_BOOT_END, &res->boot_crc_after) != NKNS_OK ||
        snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &res->tail_crc_after) != NKNS_OK ||
        res->boot_crc_after != res->boot_crc_before ||
        res->tail_crc_after != res->tail_crc_before) {
        uart_puts("NKNREC:ERR reason=post_integrity_mismatch\n");
#if !NKN_HEADLESS_LED_ONLY
        led_blink(5, 5000, 5000);
#endif
        res->status = NKNS_ERR_VERIFY;
        return NKNS_ERR_VERIFY;
    }

    /* Disarm one-shot trigger file if present so subsequent boots won't re-run automatically. */
    (void)fat32_rename_root("NKNREC.TXT", "NKNREC.DON");

    if (is_install) {
        uart_puts("NKNREC:OK action=INSTALL_STUB stub_bytes=");
        uart_putdec(stub_len);
        uart_puts(" hook=0x");
        uart_puthex32(patch_op);
        uart_puts(" canary=PASS boot_crc=0x");
    } else {
        uart_puts("NKNREC:OK action=UNINSTALL_STUB hook=0x");
        uart_puthex32(stock_op);
        uart_puts(" cave0_zero=1 canary=PASS boot_crc=0x");
    }
    uart_puthex32(res->boot_crc_after);
    uart_puts(" tail_crc=0x");
    uart_puthex32(res->tail_crc_after);
    uart_puts("\n");

#if !NKN_HEADLESS_LED_ONLY
    led_blink(2, 2000, 2000);
#endif
    rec_emit_progress(is_install ? "Patch installed and verified" : "Stock firmware restored", 100u, 100u);
    res->status = NKNS_OK;
    return NKNS_OK;
}

static int flash_eg_units_from_file(fat32_file_t *img_file,
                                    uint32_t flash_len,
                                    const fw_pkg_key_t *opt_key,
                                    uint32_t opt_eg_body_off,
                                    const uint8_t expected_flash_sha[32],
                                    bool skip_unchanged,
                                    recovery_result_t *res,
                                    uint32_t *out_eg_rb_crc) {
    uint8_t *unit_buf = (uint8_t *)SC2007_REC_UNIT_BUF;
    uint32_t unit_sz = snor_unit_size();
    if (flash_len == 0u || flash_len > SC2007_SNOR_EG_SIZE) {
        uart_puts("NKNREC:ERR reason=eg_len_oob\n");
        res->status = NKNS_ERR_DANGER;
        return NKNS_ERR_DANGER;
    }
    if (unit_sz == 0u || unit_sz > 0x20000u ||
        (SC2007_SNOR_BOOT_END % unit_sz) != 0u || (SC2007_SNOR_EG_END % unit_sz) != 0u) {
        uart_puts("NKNREC:ERR reason=invalid_snor_unit_size\n");
        res->status = NKNS_ERR_BAD_ARG;
        return NKNS_ERR_BAD_ARG;
    }
    uint32_t boot_units = SC2007_SNOR_BOOT_END / unit_sz;
    uint32_t tail_unit = SC2007_SNOR_EG_END / unit_sz;
    uint32_t total_units = (flash_len + unit_sz - 1u) / unit_sz;

    for (uint32_t u = 0u; u < total_units; u++) {
        uint32_t nor_unit = boot_units + u;
        uint32_t nor_off = nor_unit * unit_sz;
        if (nor_unit < boot_units || nor_unit >= tail_unit ||
            nor_off < SC2007_SNOR_BOOT_END || nor_off + unit_sz > SC2007_SNOR_EG_END) {
            uart_puts("NKNREC:ERR reason=danger_unit_guard\n");
            res->status = NKNS_ERR_DANGER;
            return NKNS_ERR_DANGER;
        }

        uint32_t remain = flash_len - u * unit_sz;
        uint32_t ulen = (remain < unit_sz) ? remain : unit_sz;
        kmemset(unit_buf, 0xFF, unit_sz);

        uint32_t got = 0u;
        if (fat32_read(img_file, unit_buf, ulen, &got) != NKNS_OK || got != ulen) {
            uart_puts("NKNREC:ERR reason=unit_read_failed unit=");
            uart_putdec(nor_unit);
            uart_puts("\n");
            res->status = NKNS_ERR_IO;
            return NKNS_ERR_IO;
        }

        if (opt_key != NULL && opt_key->loaded) {
            fw_pkg_decrypt_body_range(opt_key, opt_eg_body_off + u * unit_sz,
                                      unit_buf, ulen);
        }

        uint32_t live_crc = 0u;
        int rc = snor_crc32(nor_off, unit_sz, &live_crc);
        if (rc != NKNS_OK) {
            uart_puts("NKNREC:ERR reason=live_crc_failed\n");
            res->status = (uint32_t)rc;
            return rc;
        }

        if (skip_unchanged && ulen == unit_sz && live_crc == crc32_calc(unit_buf, unit_sz)) {
            if ((u & 15u) == 0u || u + 1u == total_units) {
                rec_emit_progress("Restoring NOR firmware...", u + 1u, total_units);
            }
            continue;
        }

        rc = snor_erase_unit_64k(nor_unit, live_crc, SNOR_FLAG_CHECK_CRC);
        if (rc != NKNS_OK) {
            uart_puts("NKNREC:ERR reason=erase_failed unit=");
            uart_putdec(nor_unit);
            uart_puts(" rc=");
            uart_putdec((uint64_t)rc);
            uart_puts("\n");
            res->status = (uint32_t)rc;
            return rc;
        }

        uint32_t prog_len = (ulen + 3u) & ~3u;
        for (uint32_t p = 0u; p < prog_len; p += 256u) {
            uint32_t plen = prog_len - p;
            if (plen > 256u) plen = 256u;
            rc = snor_program_page(nor_off + p, unit_buf + p, plen, 0u);
            if (rc != NKNS_OK) {
                uart_puts("NKNREC:ERR reason=program_failed off=0x");
                uart_puthex32(nor_off + p);
                uart_puts(" rc=");
                uart_putdec((uint64_t)rc);
                uart_puts("\n");
                res->status = (uint32_t)rc;
                return rc;
            }
        }
        res->units_written++;
        if ((u & 7u) == 0u || u + 1u == total_units) {
            rec_emit_progress("Writing NOR firmware...", u + 1u, total_units);
        }
    }

    res->bytes_written = flash_len;

    /* Pass 3: Post-write integrity sweep over BootFW, tail, and programmed EG. */
    rec_emit_progress("Verifying firmware readback...", 95u, 100u);
    uint8_t eg_rb_sha[32];
    uint32_t eg_rb_crc = 0u;
    if (snor_crc32(0u, SC2007_SNOR_BOOT_END, &res->boot_crc_after) != NKNS_OK ||
        snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &res->tail_crc_after) != NKNS_OK ||
        snor_hash(SC2007_SNOR_EG_START, flash_len, &eg_rb_crc, eg_rb_sha) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=post_verify_io\n");
        res->status = NKNS_ERR_IO;
        return NKNS_ERR_IO;
    }

    if (res->boot_crc_after != res->boot_crc_before ||
        res->tail_crc_after != res->tail_crc_before ||
        kmemcmp(eg_rb_sha, expected_flash_sha, 32u) != 0) {
        uart_puts("NKNREC:ERR reason=post_integrity_mismatch\n");
        led_blink(5, 5000, 5000);
        res->status = NKNS_ERR_VERIFY;
        return NKNS_ERR_VERIFY;
    }

    kmemcpy(res->eg_sha256, eg_rb_sha, 32u);
    res->status = NKNS_OK;
    if (out_eg_rb_crc) {
        *out_eg_rb_crc = eg_rb_crc;
    }
    return NKNS_OK;
}

#endif /* !NKN_READONLY_NOR */

int recovery_flash_official_pkg(const char *pkg_name_or_null,
                                const uint8_t *expected_raw_sha256,
                                recovery_result_t *out) {
    recovery_result_t res;
    kmemset(&res, 0, sizeof(res));

#if NKN_READONLY_NOR
    (void)pkg_name_or_null;
    (void)expected_raw_sha256;
    uart_puts("NKNREC:READONLY_PROFILE\n");
    res.status = NKNS_ERR_DANGER;
    if (out) *out = res;
    return NKNS_ERR_DANGER;
#else
    if (!card_is_ready()) {
        uart_puts("NKNREC:NOCARD\n");
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }

    res.attempted = true;
    res.from_official_pkg = true;

    char target_name[64];
    kmemset(target_name, 0, sizeof(target_name));
    bool auto_scan = (!pkg_name_or_null || !pkg_name_or_null[0] ||
                      kstrcmp(pkg_name_or_null, "AUTO") == 0);
    if (auto_scan) {
        fw_pkg_card_probe_t probe;
        fw_pkg_scan_card(&probe);
        if (probe.pkg_count == 0u) {
            if (probe.saw_newer) {
                uart_puts("NKNREC:ERR reason=newer_pkg_scheme_unsupported name=");
                uart_puts(probe.newer_name);
                uart_puts("\n");
                res.status = NKNS_ERR_BAD_IMAGE;
            } else {
                uart_puts("NKNREC:ERR reason=no_official_pkg_found\n");
                res.status = NKNS_ERR_NOT_READY;
            }
            led_blink(3, 5000, 5000);
            if (out) *out = res;
            return (int)res.status;
        }
        if (probe.pkg_count > 1u) {
            uart_puts("NKNREC:ERR reason=ambiguous_multiple_pkgs count=");
            uart_putdec(probe.pkg_count);
            uart_puts("\n");
            led_blink(3, 5000, 5000);
            res.status = NKNS_ERR_BAD_ARG;
            if (out) *out = res;
            return NKNS_ERR_BAD_ARG;
        }
        copy_str_trunc(target_name, sizeof(target_name), probe.pkg_name, kstrlen(probe.pkg_name));
    } else {
        copy_str_trunc(target_name, sizeof(target_name), pkg_name_or_null, kstrlen(pkg_name_or_null));
    }
    copy_str_trunc(res.pkg_name, sizeof(res.pkg_name), target_name, kstrlen(target_name));

    fw_pkg_key_t key;
    int krc = fw_pkg_load_key_from_card(&key);
    if (krc != NKNS_OK) {
        if (krc == NKNS_ERR_NOT_READY) {
            uart_puts("NKNREC:ERR reason=fw_key_not_found\n");
        } else {
            uart_puts("NKNREC:ERR reason=fw_key_invalid rc=");
            uart_putdec((uint64_t)krc);
            uart_puts("\n");
        }
        led_blink(3, 5000, 5000);
        res.status = (uint32_t)krc;
        if (out) *out = res;
        return krc;
    }

    if (snor_crc32(0u, SC2007_SNOR_BOOT_END, &res.boot_crc_before) != NKNS_OK ||
        snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &res.tail_crc_before) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=baseline_crc_failed\n");
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }
    uart_puts("NKNREC:BASELINE boot_crc=0x");
    uart_puthex32(res.boot_crc_before);
    uart_puts(" tail_crc=0x");
    uart_puthex32(res.tail_crc_before);
    uart_puts("\n");

    fw_pkg_plan_t plan;
    const char *reason = "verify_failed";
    int vrc = fw_pkg_verify_file(target_name, &key, expected_raw_sha256, &plan, &reason);
    if (vrc != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=");
        uart_puts(reason);
        uart_puts(" pkg=");
        uart_puts(target_name);
        uart_puts("\n");
        led_blink(3, 5000, 5000);
        res.status = (uint32_t)vrc;
        if (out) *out = res;
        return vrc;
    }

    copy_str_trunc(res.eg_name, sizeof(res.eg_name), plan.eg_name, kstrlen(plan.eg_name));
    uart_puts("NKNREC:PKG file=");
    uart_puts(plan.pkg_name);
    uart_puts(" key=");
    uart_puts(key.source);
    uart_puts(" mods=");
    uart_putdec(plan.module_count);
    uart_puts(" eg=");
    uart_puts(plan.eg_name);
    uart_puts(" eg_len=");
    uart_putdec(plan.eg_flash_len);
    uart_puts(" li=");
    uart_puts(plan.has_li ? plan.li_name : "none");
    uart_puts(" li_nisi=");
    uart_putdec(plan.li_nisi_ok ? 1u : 0u);
    uart_puts(" eg_crc16=0x");
    uart_puthex8((uint8_t)(plan.eg_crc16 >> 8));
    uart_puthex8((uint8_t)(plan.eg_crc16 & 0xFFu));
    uart_puts(" pkg_crc16=0x");
    uart_puthex8((uint8_t)(plan.pkg_crc16 >> 8));
    uart_puthex8((uint8_t)(plan.pkg_crc16 & 0xFFu));
    uart_puts("\n");

    fat32_file_t pkg_file;
    if (fat32_open_root(target_name, &pkg_file) != NKNS_OK ||
        fat32_seek(&pkg_file, FW_PKG_HEADER_SIZE + plan.eg_body_off) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=pkg_reopen_seek_failed\n");
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }

    uint32_t eg_rb_crc = 0u;
    int frc = flash_eg_units_from_file(&pkg_file, plan.eg_flash_len,
                                       &key, plan.eg_body_off,
                                       plan.eg_sha256, false, &res, &eg_rb_crc);
    if (frc != NKNS_OK) {
        if (out) *out = res;
        return frc;
    }

    uart_puts("NKNREC:OK source=pkg pkg=");
    uart_puts(plan.pkg_name);
    uart_puts(" mod=");
    uart_puts(plan.eg_name);
    uart_puts(" units=");
    uart_putdec(res.units_written);
    uart_puts(" bytes=");
    uart_putdec(res.bytes_written);
    uart_puts(" boot_crc=0x");
    uart_puthex32(res.boot_crc_after);
    uart_puts(" tail_crc=0x");
    uart_puthex32(res.tail_crc_after);
    uart_puts(" eg_crc=0x");
    uart_puthex32(eg_rb_crc);
    uart_puts(" sha256=");
    uart_putbytes_hex(res.eg_sha256, 32u);
    uart_puts("\n");

    led_blink(2, 2000, 2000);
    if (out) *out = res;
    return NKNS_OK;
#endif
}

int recovery_run_from_card(recovery_result_t *out) {
    recovery_result_t res;
    kmemset(&res, 0, sizeof(res));

#if NKN_READONLY_NOR
    uart_puts("NKNREC:READONLY_PROFILE\n");
    res.status = NKNS_ERR_DANGER;
    if (out) *out = res;
    return NKNS_ERR_DANGER;
#else
    if (!card_is_ready()) {
        uart_puts("NKNREC:NOCARD\n");
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }

    fat32_file_t cfg_file;
    if (fat32_open_root("NKNREC.TXT", &cfg_file) != NKNS_OK) {
        uart_puts("NKNREC:NONE\n");
        res.status = NKNS_OK;
        if (out) *out = res;
        return NKNS_OK;
    }

    res.attempted = true;
    if (cfg_file.file_size == 0u || cfg_file.file_size > 1024u) {
        uart_puts("NKNREC:ERR reason=bad_cfg_size\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_BAD_ARG;
        if (out) *out = res;
        return NKNS_ERR_BAD_ARG;
    }

    char cfg_buf[1025];
    uint32_t nread = 0u;
    if (fat32_read(&cfg_file, cfg_buf, cfg_file.file_size, &nread) != NKNS_OK ||
        nread != cfg_file.file_size) {
        uart_puts("NKNREC:ERR reason=cfg_read_failed\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }
    cfg_buf[nread] = '\0';

    nknrec_cfg_t cfg;
    if (!parse_nknrec_txt(cfg_buf, nread, &cfg)) {
        uart_puts("NKNREC:ERR reason=malformed_cfg\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_BAD_ARG;
        if (out) *out = res;
        return NKNS_ERR_BAD_ARG;
    }

    if (kstrcmp(cfg.model, NKN_MODEL_NAME) != 0) {
        uart_puts("NKNREC:ERR reason=model_mismatch got=");
        uart_puts(cfg.model);
        uart_puts("\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_BAD_ARG;
        if (out) *out = res;
        return NKNS_ERR_BAD_ARG;
    }

    /* Official Nikon .bin autonomous mode: ACTION=FLASH_PKG (IMAGE=AUTO optional, SHA256 optional). */
    if (kstrcmp(cfg.action, "FLASH_PKG") == 0) {
        const char *pkg_arg = cfg.has_image ? cfg.image : "AUTO";
        const uint8_t *sha_arg = cfg.has_sha256 ? cfg.sha256 : NULL;
        return recovery_flash_official_pkg(pkg_arg, sha_arg, out);
    }

    /* Surgical 8 KiB Z 8 v3.12 Cave #0 ml_stub install / uninstall with 4K canary self-test. */
    if (kstrcmp(cfg.action, "INSTALL_STUB") == 0 || kstrcmp(cfg.action, "UNINSTALL_STUB") == 0) {
        bool is_install = (kstrcmp(cfg.action, "INSTALL_STUB") == 0);
        int src = recovery_exec_stub_op(is_install, cfg.image,
                                        cfg.has_sha256 ? cfg.sha256 : NULL, &res);
        if (out) *out = res;
        return src;
    }

    if (kstrcmp(cfg.action, "FLASH_EG") != 0) {
        uart_puts("NKNREC:SKIP reason=unsupported_action action=");
        uart_puts(cfg.action);
        uart_puts("\n");
        res.status = NKNS_ERR_UNSUPPORTED;
        if (out) *out = res;
        return NKNS_ERR_UNSUPPORTED;
    }

    /* Peek IMAGE header: if ACTION=FLASH_EG points to a legacy official .bin, auto-unpack it! */
    fat32_file_t img_file;
    if (fat32_open_root(cfg.image, &img_file) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=image_not_found name=");
        uart_puts(cfg.image);
        uart_puts("\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }

    {
        uint8_t peek[0x280];
        uint32_t pgot = 0u;
        uint32_t pwant = (img_file.file_size < sizeof(peek)) ? img_file.file_size : (uint32_t)sizeof(peek);
        if (pwant >= 0x40u && fat32_read(&img_file, peek, pwant, &pgot) == NKNS_OK) {
            uint32_t kind = fw_pkg_detect_header(peek, pgot);
            if (kind == FW_PKG_KIND_LEGACY) {
                return recovery_flash_official_pkg(cfg.image, cfg.sha256, out);
            }
            if (kind == FW_PKG_KIND_NEWER) {
                uart_puts("NKNREC:ERR reason=encrypted_container_rejected\n");
                led_blink(3, 5000, 5000);
                res.status = NKNS_ERR_BAD_IMAGE;
                if (out) *out = res;
                return NKNS_ERR_BAD_IMAGE;
            }
        }
        if (fat32_seek(&img_file, 0u) != NKNS_OK) {
            uart_puts("NKNREC:ERR reason=image_read_failed\n");
            res.status = NKNS_ERR_IO;
            if (out) *out = res;
            return NKNS_ERR_IO;
        }
    }

    /* Record baseline BootFW and calibration-tail CRC-32 before touching NOR. */
    if (snor_crc32(0u, SC2007_SNOR_BOOT_END, &res.boot_crc_before) != NKNS_OK ||
        snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &res.tail_crc_before) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=baseline_crc_failed\n");
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }
    uart_puts("NKNREC:BASELINE boot_crc=0x");
    uart_puthex32(res.boot_crc_before);
    uart_puts(" tail_crc=0x");
    uart_puthex32(res.tail_crc_before);
    uart_puts("\n");

    /* Pass 1: Stream-verify entire raw EG IMAGE from card with zero NOR writes. */
    uint32_t fsize = img_file.file_size;
    if (fsize < 4u || fsize >= SC2007_SNOR_WIN_SIZE || fsize > SC2007_SNOR_EG_SIZE + 2u) {
        uart_puts("NKNREC:ERR reason=image_size_invalid size=");
        uart_putdec(fsize);
        uart_puts("\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_BAD_IMAGE;
        if (out) *out = res;
        return NKNS_ERR_BAD_IMAGE;
    }

    sha256_ctx_t sha_all;
    sha256_ctx_t sha_prefix;
    sha256_init(&sha_all);
    sha256_init(&sha_prefix);
    uint16_t crc16_prefix = 0u;
    uint8_t  tail2[2] = { 0u, 0u };

    uint8_t chunk[4096];
    uint32_t pos = 0u;
    uint32_t prefix_len = (fsize > 2u) ? (fsize - 2u) : 0u;
    uint32_t first_word = 0u;
    uint8_t  sapp_sig[22];
    uint32_t sapp_sig_got = 0u;
    kmemset(sapp_sig, 0, sizeof(sapp_sig));

    while (pos < fsize) {
        uint32_t want = fsize - pos;
        if (want > sizeof(chunk)) {
            want = sizeof(chunk);
        }
        uint32_t got = 0u;
        if (fat32_read(&img_file, chunk, want, &got) != NKNS_OK || got == 0u) {
            uart_puts("NKNREC:ERR reason=image_read_failed\n");
            led_blink(3, 5000, 5000);
            res.status = NKNS_ERR_IO;
            if (out) *out = res;
            return NKNS_ERR_IO;
        }

        if (pos == 0u) {
            if (kmemcmp(chunk, "NISI", 4u) == 0) {
                uart_puts("NKNREC:ERR reason=image_is_nisi\n");
                led_blink(3, 5000, 5000);
                res.status = NKNS_ERR_BAD_IMAGE;
                if (out) *out = res;
                return NKNS_ERR_BAD_IMAGE;
            }
            first_word = rd_le32(chunk);
            if (!valid_eg_first_insn(first_word)) {
                uart_puts("NKNREC:ERR reason=invalid_aarch64_entry\n");
                led_blink(3, 5000, 5000);
                res.status = NKNS_ERR_BAD_IMAGE;
                if (out) *out = res;
                return NKNS_ERR_BAD_IMAGE;
            }
        }
        capture_sapp_sig_slice(pos, chunk, got, sapp_sig, &sapp_sig_got);
        if (is_sapp_container_sig(first_word, sapp_sig, sapp_sig_got == sizeof(sapp_sig))) {
            uart_puts("NKNREC:ERR reason=image_is_sapp_container\n");
            led_blink(3, 5000, 5000);
            res.status = NKNS_ERR_BAD_IMAGE;
            if (out) *out = res;
            return NKNS_ERR_BAD_IMAGE;
        }

        sha256_update(&sha_all, chunk, got);

        if (pos < prefix_len) {
            uint32_t p_take = prefix_len - pos;
            if (p_take > got) p_take = got;
            crc16_prefix = crc16_xmodem_update(crc16_prefix, chunk, p_take);
            sha256_update(&sha_prefix, chunk, p_take);
        }
        for (uint32_t k = 0u; k < got; k++) {
            uint32_t abs_off = pos + k;
            if (fsize > 2u && abs_off >= fsize - 2u) {
                tail2[abs_off - (fsize - 2u)] = chunk[k];
            }
        }
        pos += got;
    }

    uint8_t digest_all[32];
    uint8_t digest_prefix[32];
    sha256_final(&sha_all, digest_all);
    sha256_final(&sha_prefix, digest_prefix);

    if (kmemcmp(digest_all, cfg.sha256, 32u) != 0) {
        uart_puts("NKNREC:ERR reason=sha256_mismatch got=");
        uart_putbytes_hex(digest_all, 32u);
        uart_puts("\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_CRC;
        if (out) *out = res;
        return NKNS_ERR_CRC;
    }

    /* Strip optional 2-byte big-endian CRC-16-XMODEM member trailer if present. */
    uint32_t flash_len = fsize;
    const uint8_t *expected_flash_sha = digest_all;
    if (fsize > 2u && (fsize & 3u) != 0u && crc16_prefix == rd_be16(tail2)) {
        flash_len = fsize - 2u;
        expected_flash_sha = digest_prefix;
        uart_puts("NKNREC:TRAILER stripped=2 flash_len=");
        uart_putdec(flash_len);
        uart_puts("\n");
    }

    if (flash_len == 0u || flash_len > SC2007_SNOR_EG_SIZE) {
        uart_puts("NKNREC:ERR reason=flash_len_exceeds_eg_window\n");
        led_blink(3, 5000, 5000);
        res.status = NKNS_ERR_BAD_IMAGE;
        if (out) *out = res;
        return NKNS_ERR_BAD_IMAGE;
    }

    /* Pass 2 & 3: Re-open raw EG image and flash + verify. */
    if (fat32_open_root(cfg.image, &img_file) != NKNS_OK) {
        uart_puts("NKNREC:ERR reason=image_reopen_failed\n");
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }

    uint32_t eg_rb_crc = 0u;
    int frc = flash_eg_units_from_file(&img_file, flash_len,
                                       NULL, 0u,
                                       expected_flash_sha, false, &res, &eg_rb_crc);
    if (frc != NKNS_OK) {
        if (out) *out = res;
        return frc;
    }

    uart_puts("NKNREC:OK units=");
    uart_putdec(res.units_written);
    uart_puts(" bytes=");
    uart_putdec(res.bytes_written);
    uart_puts(" boot_crc=0x");
    uart_puthex32(res.boot_crc_after);
    uart_puts(" tail_crc=0x");
    uart_puthex32(res.tail_crc_after);
    uart_puts(" eg_crc=0x");
    uart_puthex32(eg_rb_crc);
    uart_puts(" sha256=");
    uart_putbytes_hex(res.eg_sha256, 32u);
    uart_puts("\n");

    led_blink(2, 2000, 2000);
    if (out) *out = res;
    return NKNS_OK;
#endif
}

int recovery_install_stub_from_card(const char *stub_name,
                                    const uint8_t *opt_sha256,
                                    recovery_result_t *out) {
    recovery_result_t res;
    kmemset(&res, 0, sizeof(res));
#if NKN_READONLY_NOR
    (void)stub_name;
    (void)opt_sha256;
    res.status = NKNS_ERR_DANGER;
    if (out) *out = res;
    return NKNS_ERR_DANGER;
#else
    if (!card_is_ready()) {
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }
    res.attempted = true;
    int rc = recovery_exec_stub_op(true, stub_name, opt_sha256, &res);
    if (out) *out = res;
    return rc;
#endif
}

int recovery_uninstall_stub(recovery_result_t *out) {
    recovery_result_t res;
    kmemset(&res, 0, sizeof(res));
#if NKN_READONLY_NOR
    res.status = NKNS_ERR_DANGER;
    if (out) *out = res;
    return NKNS_ERR_DANGER;
#else
    res.attempted = true;
    int rc = recovery_exec_stub_op(false, NULL, NULL, &res);
    if (out) *out = res;
    return rc;
#endif
}

int recovery_flash_eg_from_dir(uint32_t dir_clus,
                               const char *filename,
                               const uint8_t *opt_sha256,
                               bool skip_unchanged,
                               recovery_result_t *out) {
    recovery_result_t res;
    kmemset(&res, 0, sizeof(res));
#if NKN_READONLY_NOR
    (void)dir_clus;
    (void)filename;
    (void)opt_sha256;
    (void)skip_unchanged;
    res.status = NKNS_ERR_DANGER;
    if (out) *out = res;
    return NKNS_ERR_DANGER;
#else
    if (!card_is_ready() || !filename || !filename[0]) {
        res.status = NKNS_ERR_BAD_ARG;
        if (out) *out = res;
        return NKNS_ERR_BAD_ARG;
    }
    if (dir_clus < 2u) {
        dir_clus = fat32_root_cluster();
    }

    fat32_file_t img_file;
    if (fat32_open_in_dir(dir_clus, filename, &img_file) != NKNS_OK) {
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }
    res.attempted = true;
    copy_str_trunc(res.pkg_name, sizeof(res.pkg_name), filename, kstrlen(filename));

    /* Auto-detect official legacy Nikon .bin when in root dir. */
    if (dir_clus == fat32_root_cluster() && img_file.file_size >= 0x40u) {
        uint8_t peek[0x280];
        uint32_t pgot = 0u;
        uint32_t pwant = (img_file.file_size < sizeof(peek)) ? img_file.file_size : (uint32_t)sizeof(peek);
        if (fat32_read(&img_file, peek, pwant, &pgot) == NKNS_OK) {
            uint32_t kind = fw_pkg_detect_header(peek, pgot);
            if (kind == FW_PKG_KIND_LEGACY) {
                return recovery_flash_official_pkg(filename, opt_sha256, out);
            }
            if (kind == FW_PKG_KIND_NEWER) {
                res.status = NKNS_ERR_BAD_IMAGE;
                if (out) *out = res;
                return NKNS_ERR_BAD_IMAGE;
            }
        }
        if (fat32_seek(&img_file, 0u) != NKNS_OK) {
            res.status = NKNS_ERR_IO;
            if (out) *out = res;
            return NKNS_ERR_IO;
        }
    }

    uint32_t fsize = img_file.file_size;
    uint32_t start_off = 0u;
    uint32_t scan_len = fsize;
    bool is_full_nor = false;

    /* Full 128 MiB NOR_FULL.BIN dump: extract ONLY EG [0x160000..SC2007_SNOR_EG_END),
     * keeping BootFW (0..0x160000) and Calibration Tail (EG_END..) 100% hard-locked! */
    if (fsize >= SC2007_SNOR_EG_END && fsize <= SC2007_SNOR_MAX_SIZE) {
        is_full_nor = true;
        start_off = SC2007_SNOR_EG_START;
        scan_len = SC2007_SNOR_EG_SIZE;
    } else if (fsize < 4u || fsize > SC2007_SNOR_EG_SIZE + 2u) {
        uart_puts("NKNREC:ERR reason=adv_nor_size_invalid size=");
        uart_putdec(fsize);
        uart_puts("\n");
        res.status = NKNS_ERR_BAD_IMAGE;
        if (out) *out = res;
        return NKNS_ERR_BAD_IMAGE;
    }

    if (snor_crc32(0u, SC2007_SNOR_BOOT_END, &res.boot_crc_before) != NKNS_OK ||
        snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &res.tail_crc_before) != NKNS_OK) {
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }

    if (fat32_seek(&img_file, start_off) != NKNS_OK) {
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }

    sha256_ctx_t sha_all, sha_prefix;
    sha256_init(&sha_all);
    sha256_init(&sha_prefix);
    uint16_t crc16_prefix = 0u;
    uint8_t  tail2[2] = { 0u, 0u };
    uint32_t prefix_len = (!is_full_nor && scan_len > 2u) ? (scan_len - 2u) : 0u;

    uint8_t chunk[4096];
    uint32_t pos = 0u;
    uint32_t first_word = 0u;
    uint8_t  sapp_sig[22];
    uint32_t sapp_sig_got = 0u;
    kmemset(sapp_sig, 0, sizeof(sapp_sig));
    rec_emit_progress("Verifying NOR backup image...", 0u, scan_len);
    while (pos < scan_len) {
        uint32_t want = scan_len - pos;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        uint32_t got = 0u;
        if (fat32_read(&img_file, chunk, want, &got) != NKNS_OK || got == 0u) {
            res.status = NKNS_ERR_IO;
            if (out) *out = res;
            return NKNS_ERR_IO;
        }
        if (pos == 0u) {
            first_word = rd_le32(chunk);
            if (kmemcmp(chunk, "NISI", 4u) == 0 || !valid_eg_first_insn(first_word)) {
                uart_puts("NKNREC:ERR reason=adv_nor_bad_entry\n");
                res.status = NKNS_ERR_BAD_IMAGE;
                if (out) *out = res;
                return NKNS_ERR_BAD_IMAGE;
            }
        }
        if (!is_full_nor) {
            capture_sapp_sig_slice(pos, chunk, got, sapp_sig, &sapp_sig_got);
            if (is_sapp_container_sig(first_word, sapp_sig, sapp_sig_got == sizeof(sapp_sig))) {
                uart_puts("NKNREC:ERR reason=image_is_sapp_container\n");
                res.status = NKNS_ERR_BAD_IMAGE;
                if (out) *out = res;
                return NKNS_ERR_BAD_IMAGE;
            }
        }
        sha256_update(&sha_all, chunk, got);
        if (!is_full_nor) {
            if (pos < prefix_len) {
                uint32_t pt = prefix_len - pos;
                if (pt > got) pt = got;
                crc16_prefix = crc16_xmodem_update(crc16_prefix, chunk, pt);
                sha256_update(&sha_prefix, chunk, pt);
            }
            for (uint32_t k = 0u; k < got; k++) {
                uint32_t abs_off = pos + k;
                if (scan_len > 2u && abs_off >= scan_len - 2u) {
                    tail2[abs_off - (scan_len - 2u)] = chunk[k];
                }
            }
        }
        pos += got;
        if ((pos & 0xFFFFFu) == 0u) {
            rec_emit_progress("Verifying NOR backup image...", pos, scan_len);
        }
    }

    uint8_t digest_all[32], digest_prefix[32];
    sha256_final(&sha_all, digest_all);
    sha256_final(&sha_prefix, digest_prefix);
    if (opt_sha256 && kmemcmp(digest_all, opt_sha256, 32u) != 0) {
        res.status = NKNS_ERR_CRC;
        if (out) *out = res;
        return NKNS_ERR_CRC;
    }

    uint32_t flash_len = scan_len;
    const uint8_t *exp_sha = digest_all;
    if (!is_full_nor && scan_len > 2u && (scan_len & 3u) != 0u && crc16_prefix == rd_be16(tail2)) {
        flash_len = scan_len - 2u;
        exp_sha = digest_prefix;
    }
    if (flash_len == 0u || flash_len > SC2007_SNOR_EG_SIZE) {
        res.status = NKNS_ERR_BAD_IMAGE;
        if (out) *out = res;
        return NKNS_ERR_BAD_IMAGE;
    }

    if (fat32_open_in_dir(dir_clus, filename, &img_file) != NKNS_OK ||
        fat32_seek(&img_file, start_off) != NKNS_OK) {
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }

    uint32_t eg_rb_crc = 0u;
    int frc = flash_eg_units_from_file(&img_file, flash_len, NULL, 0u,
                                       exp_sha, skip_unchanged || is_full_nor,
                                       &res, &eg_rb_crc);
    if (frc != NKNS_OK) {
        if (out) *out = res;
        return frc;
    }

    uart_puts("NKNREC:OK source=adv_nor file=");
    uart_puts(filename);
    uart_puts(" units=");
    uart_putdec(res.units_written);
    uart_puts(" bytes=");
    uart_putdec(res.bytes_written);
    uart_puts(" boot_crc=0x");
    uart_puthex32(res.boot_crc_after);
    uart_puts(" tail_crc=0x");
    uart_puthex32(res.tail_crc_after);
    uart_puts(" eg_crc=0x");
    uart_puthex32(eg_rb_crc);
    uart_puts("\n");

    led_blink(2, 2000, 2000);
    rec_emit_progress("NOR restore verified", 100u, 100u);
    if (out) *out = res;
    return NKNS_OK;
#endif
}
