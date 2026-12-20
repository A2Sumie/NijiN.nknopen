/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Finger-friendly full-screen bare-metal touch recovery UI for Nikon Z 8
 * (SC2007 DISP 1024x682 + I2C0 0x55 capacitive touch + EX2070 keypad fallback).
 * Strictly freestanding AArch64 EL3 C11 (no libc, no floating point).
 */

#include "camera_ui.h"
#include "display.h"
#include "keypad.h"
#include "power.h"
#include "snor.h"
#include "nand.h"
#include "sdhci_fat32.h"
#include "usb_dwc3.h"
#include "backup_card.h"
#include "recovery.h"
#include "crypto.h"

static uint8_t g_ui_bkp_chk_buf[16384];

/* High-contrast dark-slate palette optimized for Z 8 3.2" LCD touch visibility */
#define COL_BG             DISPLAY_RGB(12, 16, 22)
#define COL_TILE_BG        DISPLAY_RGB(22, 31, 44)
#define COL_TILE_SEL_BG    DISPLAY_RGB(34, 49, 72)
#define COL_TILE_BDR       DISPLAY_RGB(52, 70, 96)
#define COL_TILE_SEL_BDR   DISPLAY_RGB(245, 197, 24)
#define COL_DISABLED_BG    DISPLAY_RGB(16, 20, 27)
#define COL_DISABLED_BDR   DISPLAY_RGB(36, 44, 56)
#define COL_DISABLED_TXT   DISPLAY_RGB(88, 100, 118)
#define COL_DISABLED_SUB   DISPLAY_RGB(68, 78, 94)

#define COL_ACCENT         DISPLAY_RGB(245, 197, 24)
#define COL_TEXT           DISPLAY_RGB(242, 246, 252)
#define COL_TEXT_SUB       DISPLAY_RGB(162, 180, 204)
#define COL_DARK_TEXT      DISPLAY_RGB(12, 16, 22)

#define COL_OK             DISPLAY_RGB(52, 211, 153)
#define COL_OK_BG          DISPLAY_RGB(18, 56, 44)
#define COL_OK_BTN         DISPLAY_RGB(32, 168, 118)
#define COL_WARN           DISPLAY_RGB(251, 191, 36)
#define COL_WARN_BG        DISPLAY_RGB(56, 42, 16)
#define COL_CYAN           DISPLAY_RGB(56, 189, 248)
#define COL_CYAN_BG        DISPLAY_RGB(18, 44, 62)

#define COL_DANGER         DISPLAY_RGB(248, 113, 113)
#define COL_DANGER_BDR     DISPLAY_RGB(220, 62, 62)
#define COL_DANGER_BG      DISPLAY_RGB(68, 20, 24)
#define COL_DANGER_ACTIVE  DISPLAY_RGB(186, 36, 44)
#define COL_CANCEL_BG      DISPLAY_RGB(46, 54, 68)
#define COL_TRACK_BG       DISPLAY_RGB(28, 38, 52)
#define COL_STRIP_BG       DISPLAY_RGB(17, 24, 34)

/* Tiny bounds-checked freestanding string builder */
typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
} strbuf_t;

static void sb_init(strbuf_t *sb, char *buf, size_t cap) {
    sb->buf = buf;
    sb->cap = cap;
    sb->len = 0u;
    if (cap > 0u) {
        buf[0] = '\0';
    }
}

static void sb_putc(strbuf_t *sb, char c) {
    if (sb->len + 1u < sb->cap) {
        sb->buf[sb->len++] = c;
        sb->buf[sb->len] = '\0';
    }
}

static void sb_puts(strbuf_t *sb, const char *s) {
    if (!s) return;
    while (*s && sb->len + 1u < sb->cap) {
        sb->buf[sb->len++] = *s++;
    }
    if (sb->cap > 0u) {
        sb->buf[sb->len] = '\0';
    }
}

static void sb_putdec(strbuf_t *sb, uint64_t v) {
    char tmp[24];
    size_t n = 0u;
    if (v == 0ULL) {
        sb_putc(sb, '0');
        return;
    }
    while (v > 0ULL && n < sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0u) {
        sb_putc(sb, tmp[--n]);
    }
}

static char ui_up_ch(char c) {
    return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
}

static bool ui_str_ieq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (ui_up_ch(*a++) != ui_up_ch(*b++)) return false;
    }
    return (*a == '\0' && *b == '\0');
}

static bool ui_str_ends_bin(const char *name) {
    size_t n = kstrlen(name);
    if (n < 4u) return false;
    return ui_str_ieq(name + n - 4u, ".BIN");
}

static void ui_copy_str(char *dst, size_t cap, const char *src) {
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

static uint32_t ui_parse_dump_slot(const char *name) {
    if (!name || ui_up_ch(name[0]) != 'D' || ui_up_ch(name[1]) != 'U' ||
        ui_up_ch(name[2]) != 'M' || ui_up_ch(name[3]) != 'P') {
        return 0u;
    }
    uint32_t v = 0u;
    for (uint32_t i = 4u; i < 8u; i++) {
        if (name[i] < '0' || name[i] > '9') return 0u;
        v = v * 10u + (uint32_t)(name[i] - '0');
    }
    return (name[8] == '\0') ? v : 0u;
}

static uint32_t tone_to_color(uint8_t level) {
    switch (level) {
    case UI_LOG_OK:   return COL_OK;
    case UI_LOG_WARN: return COL_WARN;
    case UI_LOG_ERR:  return COL_DANGER;
    default:          return COL_TEXT;
    }
}

void camera_ui_log(camera_ui_t *ui, camera_ui_log_level_t level, const char *msg) {
    if (!ui || !msg) return;
    ui_copy_str(ui->progress_label, sizeof(ui->progress_label), msg);
    ui->progress_cur = 0u;
    ui->progress_total = 0u;
    ui->progress_tone = (uint8_t)level;
    ui->dirty = true;
}

void camera_ui_set_progress(camera_ui_t *ui, const char *label,
                            uint32_t cur, uint32_t total,
                            camera_ui_log_level_t tone) {
    if (!ui) return;
    ui_copy_str(ui->progress_label, sizeof(ui->progress_label), label);
    ui->progress_cur = cur;
    ui->progress_total = total;
    ui->progress_tone = (uint8_t)tone;
    ui->dirty = true;
    if (display_is_ready()) {
        camera_ui_render(ui);
    }
}

/* ---- Backup & Advanced Restore Source Scanning ---- */

typedef struct {
    camera_ui_adv_src_t *src;
} adv_file_scan_ctx_t;

static bool adv_file_scan_cb(const fat32_root_entry_t *ent, void *ctx) {
    adv_file_scan_ctx_t *sc = (adv_file_scan_ctx_t *)ctx;
    camera_ui_adv_src_t *src = sc->src;
    if (ent->is_dir || ent->file_size == 0u) {
        return true;
    }
    const char *nm = ent->name[0] ? ent->name : ent->short83;

    if (ui_str_ieq(nm, "NOR_FULL.BIN") || ui_str_ieq(ent->short83, "NOR_FULL.BIN")) {
        uint32_t expect_sz = snor_detected_size();
        if (expect_sz == 0u) expect_sz = SC2007_SNOR_MAX_SIZE;
        if (ent->file_size == expect_sz) {
            src->has_nor = true;
            src->nor_is_full = true;
            ui_copy_str(src->nor_file, sizeof(src->nor_file), nm);
        }
    } else if (!src->has_nor &&
               (ui_str_ieq(nm, "EG_STOCK.BIN") || ui_str_ieq(ent->short83, "EG_STOCK.BIN"))) {
        if (ent->file_size >= 65536u && ent->file_size <= SC2007_SNOR_EG_SIZE + 2u) {
            src->has_nor = true;
            src->nor_is_full = false;
            ui_copy_str(src->nor_file, sizeof(src->nor_file), nm);
        }
    }

    if (ui_str_ieq(nm, "NAND_LOG.BIN") || ui_str_ieq(ent->short83, "NAND_LOG.BIN") ||
        ui_str_ieq(nm, "NAND_LOGICAL.BIN") ||
        (!src->has_nand && ui_str_ends_bin(nm) &&
         ui_up_ch(nm[0]) == 'L' && ui_up_ch(nm[1]) == 'I')) {
        uint32_t pages = 0u;
        if (nand_probe_nisi_file(src->dir_clus, nm, &pages)) {
            src->has_nand = true;
            src->nand_pages = pages;
            ui_copy_str(src->nand_file, sizeof(src->nand_file), nm);
        }
    } else if (ui_str_ieq(nm, "NAND_PHY.BIN") || ui_str_ieq(ent->short83, "NAND_PHY.BIN")) {
        src->has_nand_phy_only = true;
        src->nand_phy_size = ent->file_size;
    } else if (ui_str_ieq(nm, "NKNBKP.LOG") || ui_str_ieq(ent->short83, "NKNBKP.LOG")) {
        src->has_bkp_log = true;
    }

    return true;
}

static bool ui_str_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nl = kstrlen(needle);
    for (size_t i = 0u; hay[i]; i++) {
        if (kstrncmp(hay + i, needle, nl) == 0) {
            return true;
        }
    }
    return false;
}

static bool ui_valid_aarch64_entry(uint32_t insn) {
    if (insn == 0x00000000u || insn == 0xFFFFFFFFu) {
        return false;
    }
    uint32_t op0 = (insn >> 25) & 0x0Fu;
    return !(op0 == 0u || op0 == 1u || op0 == 3u);
}

static void ui_fmt_hex32_lower(uint32_t v, char out[9]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        out[i] = hx[(v >> (28 - i * 4)) & 0xFu];
    }
    out[8] = '\0';
}

/*
 * Verify that NOR_FULL.BIN in `dir_clus` is a genuinely complete, non-corrupt
 * full NOR backup belonging to THIS camera:
 *   - Exact size == snor_detected_size() (128 MiB on Z 8)
 *   - BootFW [0..0x160000) CRC-32 matches live camera boot_crc32
 *   - EG entry word at 0x160000 is a valid AArch64 instruction
 */
static bool ui_verify_nor_full_backup(const camera_ui_t *ui, uint32_t dir_clus, const char *fname) {
    if (!ui || !ui->boot_crc_valid || !fname || !fname[0]) return false;
    uint32_t expect_sz = snor_detected_size();
    if (expect_sz == 0u) expect_sz = SC2007_SNOR_MAX_SIZE;

    fat32_file_t f;
    if (fat32_open_in_dir(dir_clus, fname, &f) != NKNS_OK || f.file_size != expect_sz) {
        return false;
    }

    uint32_t rem = SC2007_SNOR_BOOT_END;
    uint32_t crc = 0u;
    while (rem > 0u) {
        uint32_t chunk = (rem > sizeof(g_ui_bkp_chk_buf)) ? (uint32_t)sizeof(g_ui_bkp_chk_buf) : rem;
        uint32_t got = 0u;
        if (fat32_read(&f, g_ui_bkp_chk_buf, chunk, &got) != NKNS_OK || got != chunk) {
            return false;
        }
        crc = crc32_update(crc, g_ui_bkp_chk_buf, got);
        rem -= got;
    }
    if (crc != ui->boot_crc32) {
        return false;
    }

    uint8_t eg_hdr[4];
    uint32_t got = 0u;
    if (fat32_read(&f, eg_hdr, 4u, &got) != NKNS_OK || got != 4u) {
        return false;
    }
    if (!ui_valid_aarch64_entry(rd_le32(eg_hdr))) {
        return false;
    }
    return true;
}

static bool ui_verify_bkp_log(const camera_ui_t *ui, uint32_t dir_clus, uint32_t expect_nor_sz) {
    fat32_file_t lf;
    if (fat32_open_in_dir(dir_clus, "NKNBKP.LOG", &lf) != NKNS_OK) {
        return false;
    }
    if (lf.file_size < 32u || lf.file_size > 4096u) {
        return false;
    }
    char buf[4097];
    uint32_t got = 0u;
    if (fat32_read(&lf, buf, lf.file_size, &got) != NKNS_OK || got != lf.file_size) {
        return false;
    }
    buf[got] = '\0';

    if (ui_str_contains(buf, "ERR_LOW_SPACE=") ||
        ui_str_contains(buf, "ERR_NOR=") ||
        ui_str_contains(buf, "ERR_NAND_LOG=") ||
        ui_str_contains(buf, "ERR_NAND_PHY_")) {
        return false;
    }
    if (!ui_str_contains(buf, "MODEL=" NKN_MODEL_NAME)) {
        return false;
    }
    char want_boot[32];
    char hex_b[9];
    ui_fmt_hex32_lower(ui->boot_crc32, hex_b);
    strbuf_t sb;
    sb_init(&sb, want_boot, sizeof(want_boot));
    sb_puts(&sb, "BOOT_CRC32=0x");
    sb_puts(&sb, hex_b);
    if (!ui_str_contains(buf, want_boot)) {
        return false;
    }
    char want_nor[48];
    sb_init(&sb, want_nor, sizeof(want_nor));
    sb_puts(&sb, "FILE_NOR=NOR_FULL.BIN bytes=");
    sb_putdec(&sb, expect_nor_sz);
    sb_puts(&sb, " crc32=0x");
    if (!ui_str_contains(buf, want_nor)) {
        return false;
    }
    return true;
}

static void ui_validate_adv_candidate(const camera_ui_t *ui, camera_ui_adv_src_t *cand) {
    if (!ui || !cand) return;
    if (cand->has_nand) {
        cand->has_nand_phy_only = false;
    }
    if (cand->has_nor && cand->nor_is_full) {
        if (!ui_verify_nor_full_backup(ui, cand->dir_clus, cand->nor_file)) {
            /* Reject truncated, corrupt, or foreign-camera NOR_FULL.BIN */
            cand->has_nor = false;
            cand->nor_is_full = false;
            cand->nor_file[0] = '\0';
            return;
        }
        uint32_t expect_nor_sz = snor_detected_size();
        if (expect_nor_sz == 0u) expect_nor_sz = SC2007_SNOR_MAX_SIZE;

        bool nand_ok = true;
        if (nand_is_ready()) {
            nand_ok = cand->has_nand;
            if (nand_ok && cand->has_bkp_log) {
                uint64_t exp_phy = (uint64_t)nand_total_blocks() * (uint64_t)nand_ppb() *
                                   (uint64_t)(nand_page_size() + nand_oob_size());
                if (exp_phy > 0ULL && (uint64_t)cand->nand_phy_size != exp_phy) {
                    nand_ok = false;
                }
            }
        }
        bool log_ok = true;
        if (cand->has_bkp_log) {
            log_ok = ui_verify_bkp_log(ui, cand->dir_clus, expect_nor_sz);
        }
        cand->is_complete_backup = (nand_ok && log_ok);
    }
}

typedef struct {
    camera_ui_adv_src_t items[CAMERA_UI_ADV_MAX_SRCS];
    uint32_t count;
    uint32_t total_dumps;
} dump_dir_scan_ctx_t;

static bool dump_dir_scan_cb(const fat32_root_entry_t *ent, void *ctx) {
    dump_dir_scan_ctx_t *dc = (dump_dir_scan_ctx_t *)ctx;
    if (!ent->is_dir || ent->first_clus < 2u) {
        return true;
    }
    const char *nm = ent->name[0] ? ent->name : ent->short83;
    uint32_t slot = ui_parse_dump_slot(nm);
    if (slot == 0u) {
        slot = ui_parse_dump_slot(ent->short83);
    }
    if (slot == 0u) {
        return true;
    }
    dc->total_dumps++;

    const uint32_t max_dumps = CAMERA_UI_ADV_MAX_SRCS - 1u;
    uint32_t pos = dc->count;
    for (uint32_t i = 0u; i < dc->count; i++) {
        if (slot > dc->items[i].slot_num) {
            pos = i;
            break;
        }
    }
    if (pos >= max_dumps) {
        return true;
    }
    uint32_t last = (dc->count < max_dumps) ? dc->count : (max_dumps - 1u);
    for (uint32_t j = last; j > pos; j--) {
        dc->items[j] = dc->items[j - 1u];
    }
    if (dc->count < max_dumps) {
        dc->count++;
    }

    camera_ui_adv_src_t *dst = &dc->items[pos];
    kmemset(dst, 0, sizeof(*dst));
    dst->dir_clus = ent->first_clus;
    dst->slot_num = slot;
    strbuf_t sb;
    sb_init(&sb, dst->label, sizeof(dst->label));
    sb_puts(&sb, "NKNDUMP/");
    sb_puts(&sb, nm);
    return true;
}

static void ui_sync_adv_defaults_for_selected_src(camera_ui_t *ui) {
    if (!ui) return;
    if (ui->adv_src_count == 0u) {
        ui->adv_src_idx = 0u;
        ui->adv_sel_nor = false;
        ui->adv_sel_nand = false;
        return;
    }
    if (ui->adv_src_idx >= ui->adv_src_count) {
        ui->adv_src_idx = 0u;
    }
    const camera_ui_adv_src_t *s = &ui->adv_sources[ui->adv_src_idx];
    ui->adv_sel_nor = s->has_nor;
    ui->adv_sel_nand = s->has_nand;
}

void camera_ui_scan_adv_sources(camera_ui_t *ui) {
    if (!ui) return;
    ui->adv_src_count = 0u;
    ui->dump_count = 0u;
    ui->has_valid_backup = false;
    if (!card_is_ready()) {
        ui_sync_adv_defaults_for_selected_src(ui);
        return;
    }

    if (!ui->boot_crc_valid) {
        camera_ui_compute_boot_crc(ui);
    }

    uint32_t root_clus = fat32_root_cluster();
    uint32_t nkndump_clus = 0u;
    if (fat32_find_subdir(root_clus, "NKNDUMP", &nkndump_clus) == NKNS_OK && nkndump_clus >= 2u) {
        dump_dir_scan_ctx_t dc;
        kmemset(&dc, 0, sizeof(dc));
        (void)fat32_enum_dir(nkndump_clus, true, dump_dir_scan_cb, &dc);
        ui->dump_count = dc.total_dumps;
        for (uint32_t i = 0u; i < dc.count && ui->adv_src_count < CAMERA_UI_ADV_MAX_SRCS; i++) {
            camera_ui_adv_src_t cand = dc.items[i];
            adv_file_scan_ctx_t fsc;
            fsc.src = &cand;
            (void)fat32_enum_dir(cand.dir_clus, false, adv_file_scan_cb, &fsc);
            ui_validate_adv_candidate(ui, &cand);
            if (cand.is_complete_backup) {
                ui->has_valid_backup = true;
            }
            if (cand.has_nor || cand.has_nand || cand.has_nand_phy_only) {
                ui->adv_sources[ui->adv_src_count++] = cand;
            }
        }
    }

    if (ui->adv_src_count < CAMERA_UI_ADV_MAX_SRCS) {
        camera_ui_adv_src_t rsrc;
        kmemset(&rsrc, 0, sizeof(rsrc));
        rsrc.dir_clus = root_clus;
        ui_copy_str(rsrc.label, sizeof(rsrc.label), "Card Root");
        adv_file_scan_ctx_t fsc;
        fsc.src = &rsrc;
        (void)fat32_enum_dir(root_clus, false, adv_file_scan_cb, &fsc);
        ui_validate_adv_candidate(ui, &rsrc);
        if (rsrc.is_complete_backup) {
            ui->has_valid_backup = true;
        }
        if (rsrc.has_nor || rsrc.has_nand || rsrc.has_nand_phy_only) {
            ui->adv_sources[ui->adv_src_count++] = rsrc;
        }
    }

    if (ui->has_valid_backup) {
        ui->allow_no_backup = false;
        if (ui->selected >= CAMERA_UI_MENU_COUNT) {
            ui->selected = UI_MENU_BACKUP_PATCH;
        }
    }

    ui_sync_adv_defaults_for_selected_src(ui);
    ui->dirty = true;
}

void camera_ui_refresh_telemetry(camera_ui_t *ui) {
    if (!ui) return;

    recovery_probe_fw_compat(&ui->fw_compat);
    ui->stub_state = ui->fw_compat.stub_state;
    ui->card_ready = card_is_ready();
    if (ui->card_ready) {
        card_info_t ci;
        card_get_info(&ci);
        ui->card_backend = ci.backend;
        ui->card_fs = ci.fs_type;
        fat32_file_t probe;
        ui->has_nknrec   = (fat32_open_root("NKNREC.TXT", &probe) == NKNS_OK);
        ui->has_ml_stub  = (fat32_open_root("ML_STUB.BIN", &probe) == NKNS_OK);
        ui->has_eg_stock = (fat32_open_root("EG_STOCK.BIN", &probe) == NKNS_OK);
        fw_pkg_scan_card(&ui->pkg_probe);

        uint32_t prev_idx = ui->adv_src_idx;
        bool prev_nor = ui->adv_sel_nor;
        bool prev_nand = ui->adv_sel_nand;
        bool was_adv = (ui->screen == UI_SCREEN_ADV_RESTORE && ui->adv_src_count > 0u);
        camera_ui_scan_adv_sources(ui);
        if (was_adv && prev_idx < ui->adv_src_count) {
            ui->adv_src_idx = prev_idx;
            ui->adv_sel_nor = prev_nor && ui->adv_sources[prev_idx].has_nor;
            ui->adv_sel_nand = prev_nand && ui->adv_sources[prev_idx].has_nand;
        }
    } else {
        ui->card_backend = CARD_BACKEND_NONE;
        ui->card_fs = CARD_FS_NONE;
        ui->has_nknrec = false;
        ui->has_ml_stub = false;
        ui->has_eg_stock = false;
        ui->dump_count = 0u;
        ui->has_valid_backup = false;
        ui->adv_src_count = 0u;
        ui->adv_src_idx = 0u;
        ui->adv_sel_nor = false;
        ui->adv_sel_nand = false;
        kmemset(&ui->pkg_probe, 0, sizeof(ui->pkg_probe));
    }

    ui->nand_ready = nand_is_ready();
    if (ui->nand_ready) {
        nand_info_t ni;
        nand_get_info(&ni);
        ui->nand_blocks = ni.total_blocks;
        ui->nand_mapped = ni.mapped_pages;
        for (int i = 0; i < 4; i++) {
            char c = (char)ni.nisi_magic[i];
            ui->nand_magic[i] = (c >= 0x20 && c <= 0x7E) ? c : '.';
        }
        ui->nand_magic[4] = '\0';
    } else {
        ui->nand_blocks = 0u;
        ui->nand_mapped = 0u;
        ui->nand_magic[0] = '\0';
    }

    usb_dwc3_status_t ust;
    usb_dwc3_get_status(&ust);
    ui->usb_present = (ust.present != 0u);
    ui->usb_configured = usb_cdc_is_ready();
    ui->usb_saw_host = usb_cdc_saw_host();

    /* Pull any already-received live EX2070 SPI battery snapshot (stays hidden when unknown). */
    keypad_state_t ks_peek;
    keypad_peek(&ks_peek);
    if (ks_peek.battery_known) {
        ui->battery_known       = true;
        ui->battery_soc_from_fg = ks_peek.battery_soc_from_fg;
        ui->battery_dual_soc    = ks_peek.battery_dual_soc;
        ui->battery_pct         = ks_peek.battery_pct;
        ui->battery_type        = ks_peek.battery_type;
        ui->battery_soh_pct     = ks_peek.battery_soh_pct;
        ui->battery_temp_c      = ks_peek.battery_temp_c;
        ui->battery_mv          = ks_peek.battery_mv;
        ui->battery_err         = ks_peek.battery_err;
        ui->external_power      = ks_peek.external_power;
        ui->pd_charging         = ks_peek.pd_charging;
    }
    ui->dirty = true;
}

void camera_ui_compute_boot_crc(camera_ui_t *ui) {
    if (!ui) return;
    uint32_t bcrc = 0u, tcrc = 0u;
    if (snor_crc32(0u, SC2007_SNOR_BOOT_END, &bcrc) == NKNS_OK &&
        snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &tcrc) == NKNS_OK) {
        ui->boot_crc_valid = true;
        ui->boot_crc32 = bcrc;
        ui->tail_crc32 = tcrc;
    } else {
        ui->boot_crc_valid = false;
    }
    ui->dirty = true;
}

void camera_ui_init(camera_ui_t *ui) {
    if (!ui) return;
    kmemset(ui, 0, sizeof(*ui));
    ui->screen = UI_SCREEN_HOME;
    ui->prev_screen = UI_SCREEN_HOME;
    ui->selected = UI_MENU_BACKUP_PATCH;
    ui->confirm_focus = 1u;
    ui->progress_tone = UI_LOG_INFO;

    camera_ui_refresh_telemetry(ui);
    if (!ui->card_ready) {
        ui_copy_str(ui->progress_label, sizeof(ui->progress_label),
                    "Insert CFexpress or SD card");
        ui->progress_tone = UI_LOG_WARN;
    } else if (!ui->has_valid_backup) {
        ui_copy_str(ui->progress_label, sizeof(ui->progress_label),
                    "No valid backup found on card");
        ui->progress_tone = UI_LOG_WARN;
    } else {
        ui_copy_str(ui->progress_label, sizeof(ui->progress_label),
                    "Select an item, then tap again");
        ui->progress_tone = UI_LOG_OK;
    }
    ui->dirty = true;
}

/* ---- Backup Gate & Availability Rules ---- */

static bool ui_item_is_backup_locked(const camera_ui_t *ui, uint32_t item) {
    if (!ui || ui->has_valid_backup || ui->allow_no_backup) {
        return false;
    }
    if (item == UI_MENU_UPGRADE_STUB && ui->fw_compat.can_patch) {
        return true;
    }
    if (item == UI_MENU_UNINSTALL_PATCH && ui->fw_compat.can_revert) {
        return true;
    }
    return false;
}

static bool ui_item_has_fw_restore_file(const camera_ui_t *ui) {
    if (!ui || !ui->card_ready) return false;
    return (ui->pkg_probe.pkg_count > 0u && ui->pkg_probe.matches_model && ui->pkg_probe.has_key);
}

static void ui_format_patch_block_reason(const camera_ui_t *ui, char *out, size_t cap) {
    strbuf_t sb;
    sb_init(&sb, out, cap);
    if (!ui->card_ready) {
        sb_puts(&sb, "Insert CFexpress or SD card");
        return;
    }
    switch (ui->fw_compat.desc_status) {
    case STUB_DESC_UNKNOWN_FW:
        sb_puts(&sb, "Unknown camera firmware");
        break;
    case STUB_DESC_FW_MISMATCH:
        sb_puts(&sb, "FW mismatch (cam ");
        sb_puts(&sb, ui->fw_compat.fw_short[0] ? ui->fw_compat.fw_short : "?");
        sb_puts(&sb, " != stub ");
        sb_puts(&sb, ui->fw_compat.card_desc.fw_short[0] ? ui->fw_compat.card_desc.fw_short : "?");
        sb_putc(&sb, ')');
        break;
    case STUB_DESC_MODEL_MISMATCH:
        sb_puts(&sb, "Wrong model ML_STUB.TXT");
        break;
    case STUB_DESC_SIG_MISMATCH:
        sb_puts(&sb, "Incompatible firmware");
        break;
    case STUB_DESC_BIN_MISMATCH:
        switch (ui->fw_compat.bin_err) {
        case STUB_BIN_ERR_MISSING:
            sb_puts(&sb, "ML_STUB.BIN missing on card");
            break;
        case STUB_BIN_ERR_SIZE:
            sb_puts(&sb, "ML_STUB.BIN size mismatch");
            break;
        case STUB_BIN_ERR_CRC32:
            sb_puts(&sb, "ML_STUB.BIN CRC32 mismatch");
            break;
        case STUB_BIN_ERR_ENTRY_INSN:
            sb_puts(&sb, "ML_STUB.BIN invalid AArch64");
            break;
        default:
            sb_puts(&sb, "ML_STUB.BIN mismatch");
            break;
        }
        break;
    case STUB_DESC_BAD_FORMAT:
        sb_puts(&sb, "Invalid ML_STUB.TXT");
        break;
    case STUB_DESC_MISSING:
    default:
        sb_puts(&sb, ui->has_ml_stub ? "ML_STUB.TXT missing" : "Bootloader patch files missing (ML_STUB)");
        break;
    }
}

static bool ui_item_is_disabled(const camera_ui_t *ui, uint32_t item) {
    if (!ui) return true;
    if (item == UI_MENU_BACKUP_PATCH && (!ui->card_ready || !ui->fw_compat.can_patch)) {
        return true;
    }
    if (item == UI_MENU_UPGRADE_STUB && (!ui->card_ready || !ui->fw_compat.can_patch)) {
        return true;
    }
    if (item == UI_MENU_UNINSTALL_PATCH && !ui->fw_compat.can_revert) {
        return true;
    }
    if (ui_item_is_backup_locked(ui, item)) {
        return true;
    }
    if (item == UI_MENU_RESTORE_BIN && !ui_item_has_fw_restore_file(ui)) {
        return true;
    }
    if (item == UI_MENU_ADV_RESTORE && (!ui->has_valid_backup || ui->adv_src_count == 0u)) {
        return true;
    }
    return false;
}

static bool ui_item_needs_confirm(uint32_t item) {
    switch (item) {
    case UI_MENU_BACKUP_PATCH:
    case UI_MENU_UPGRADE_STUB:
    case UI_MENU_UNINSTALL_PATCH:
    case UI_MENU_BACKUP_ONLY:
    case UI_MENU_RESTORE_BIN:
    case UI_MENU_EXIT_REBOOT:
        return true;
    default:
        return false;
    }
}

/* ---- Responsive Giant-Touch Geometry (No Top Bar!) ---- */

typedef struct {
    uint32_t x, y, w, h;
} ui_rect_t;

typedef struct {
    uint32_t  W, H;
    bool      show_red_bar;
    ui_rect_t tiles[CAMERA_UI_MENU_COUNT];
    ui_rect_t red_bar;
    ui_rect_t status_bar;
    /* Full-screen confirm modal */
    ui_rect_t cfm_card;
    ui_rect_t cfm_cancel;
    ui_rect_t cfm_ok;
    /* Full-screen Advanced Restore controls */
    ui_rect_t adv_prev;
    ui_rect_t adv_src;
    ui_rect_t adv_next;
    ui_rect_t adv_nor;
    ui_rect_t adv_nand;
    ui_rect_t adv_back;
    ui_rect_t adv_start;
    ui_rect_t adv_status;
} ui_layout_t;

static bool point_in_r(uint16_t px, uint16_t py, const ui_rect_t *r) {
    return r->w > 0u && r->h > 0u &&
           (uint32_t)px >= r->x && (uint32_t)px < (r->x + r->w) &&
           (uint32_t)py >= r->y && (uint32_t)py < (r->y + r->h);
}

static void compute_ui_layout(const camera_ui_t *ui, uint32_t W, uint32_t H, ui_layout_t *L) {
    kmemset(L, 0, sizeof(*L));
    L->W = W;
    L->H = H;
    L->show_red_bar = ui ? !ui->has_valid_backup : true;

    const uint32_t pad = 14u;
    const uint32_t gap_x = 14u;
    const uint32_t full_w = (W > pad * 2u) ? (W - pad * 2u) : W;
    const uint32_t col_w = (full_w > gap_x) ? ((full_w - gap_x) / 2u) : full_w;
    const uint32_t col1_x = pad + col_w + gap_x;

    /* Home Screen: 2 cols x 3 rows of huge touch tiles + full-width Exit SAPP (+ red bar when no backup) */
    uint32_t status_h = L->show_red_bar ? 46u : 54u;
    uint32_t status_y = (H > status_h + 10u) ? (H - status_h - 10u) : 0u;
    L->status_bar = (ui_rect_t){ pad, status_y, full_w, status_h };

    uint32_t bottom_cursor = status_y - 10u;
    if (L->show_red_bar) {
        uint32_t red_h = 80u;
        uint32_t red_y = (bottom_cursor > red_h + 10u) ? (bottom_cursor - red_h) : 0u;
        L->red_bar = (ui_rect_t){ pad, red_y, full_w, red_h };
        bottom_cursor = (red_y > 10u) ? (red_y - 10u) : 0u;
    }

    uint32_t gap_y = L->show_red_bar ? 10u : 12u;
    uint32_t exit_h = L->show_red_bar ? 74u : 84u;
    uint32_t exit_y = (bottom_cursor > exit_h + gap_y) ? (bottom_cursor - exit_h) : 0u;
    L->tiles[UI_MENU_EXIT_REBOOT] = (ui_rect_t){ pad, exit_y, full_w, exit_h };

    uint32_t grid_bottom = (exit_y > gap_y) ? (exit_y - gap_y) : 0u;
    uint32_t avail_h = (grid_bottom > pad + gap_y * 2u) ? (grid_bottom - pad - gap_y * 2u) : 200u;
    uint32_t tile_h = avail_h / 3u;

    for (uint32_t i = 0u; i < 6u; i++) {
        uint32_t row = i / 2u;
        uint32_t col = i % 2u;
        L->tiles[i].x = (col == 0u) ? pad : col1_x;
        L->tiles[i].y = pad + row * (tile_h + gap_y);
        L->tiles[i].w = col_w;
        L->tiles[i].h = tile_h;
    }

    /* Full-Screen Confirmation Modal: huge top info card + 2 massive 491x210 buttons */
    uint32_t cfm_btn_h = 208u;
    uint32_t cfm_btn_y = (H > cfm_btn_h + pad) ? (H - cfm_btn_h - pad) : 0u;
    uint32_t cfm_card_h = (cfm_btn_y > pad * 2u) ? (cfm_btn_y - pad * 2u) : 200u;
    L->cfm_card   = (ui_rect_t){ pad, pad, full_w, cfm_card_h };
    L->cfm_cancel = (ui_rect_t){ pad, cfm_btn_y, col_w, cfm_btn_h };
    L->cfm_ok     = (ui_rect_t){ col1_x, cfm_btn_y, col_w, cfm_btn_h };

    /* Full-Screen Advanced Restore Page: 4 giant rows + compact bottom status bar */
    uint32_t adv_st_h = 48u;
    uint32_t adv_st_y = (H > adv_st_h + 10u) ? (H - adv_st_h - 10u) : 0u;
    L->adv_status = (ui_rect_t){ pad, adv_st_y, full_w, adv_st_h };

    uint32_t adv_gap = 12u;
    uint32_t adv_usable = (adv_st_y > pad + adv_gap * 4u) ? (adv_st_y - pad - adv_gap * 4u) : 400u;
    uint32_t r0_h = (adv_usable * 24u) / 100u;
    uint32_t r1_h = (adv_usable * 26u) / 100u;
    uint32_t r2_h = (adv_usable * 26u) / 100u;
    uint32_t r3_h = (adv_usable > r0_h + r1_h + r2_h) ? (adv_usable - r0_h - r1_h - r2_h) : 100u;

    uint32_t nav_w = 176u;
    uint32_t src_w = (full_w > (nav_w * 2u + adv_gap * 2u)) ? (full_w - nav_w * 2u - adv_gap * 2u) : 300u;
    uint32_t y0 = pad;
    L->adv_prev = (ui_rect_t){ pad, y0, nav_w, r0_h };
    L->adv_src  = (ui_rect_t){ pad + nav_w + adv_gap, y0, src_w, r0_h };
    L->adv_next = (ui_rect_t){ L->adv_src.x + src_w + adv_gap, y0, nav_w, r0_h };

    uint32_t y1 = y0 + r0_h + adv_gap;
    L->adv_nor  = (ui_rect_t){ pad, y1, full_w, r1_h };

    uint32_t y2 = y1 + r1_h + adv_gap;
    L->adv_nand = (ui_rect_t){ pad, y2, full_w, r2_h };

    uint32_t y3 = y2 + r2_h + adv_gap;
    uint32_t back_w = 320u;
    uint32_t start_w = (full_w > back_w + adv_gap) ? (full_w - back_w - adv_gap) : 300u;
    L->adv_back  = (ui_rect_t){ pad, y3, back_w, r3_h };
    L->adv_start = (ui_rect_t){ pad + back_w + adv_gap, y3, start_w, r3_h };
}

/* ---- Live Battery & Drawing Helpers ---- */

static bool ui_battery_live_valid(const camera_ui_t *ui) {
    return ui && ui->battery_known && ui->battery_soc_from_fg && ui->battery_pct <= 100u;
}

static bool ui_battery_is_low(const camera_ui_t *ui) {
    return ui_battery_live_valid(ui) && ui->battery_pct < KEYPAD_BATT_LOW_PCT_THRESH;
}

static bool ui_confirm_is_destructive(const camera_ui_t *ui) {
    if (!ui) return false;
    if (ui->confirm_from_adv) return true;
    switch (ui->confirm_item) {
    case UI_MENU_BACKUP_PATCH:
    case UI_MENU_UPGRADE_STUB:
    case UI_MENU_UNINSTALL_PATCH:
    case UI_MENU_RESTORE_BIN:
        return true;
    default:
        return false;
    }
}

static void ui_format_battery_badge(const camera_ui_t *ui, bool include_low_prefix,
                                    char *out, size_t cap) {
    strbuf_t sb;
    sb_init(&sb, out, cap);
    if (!ui_battery_live_valid(ui)) {
        return;
    }
    if (include_low_prefix && ui_battery_is_low(ui)) {
        sb_puts(&sb, "LOW ");
    }
    sb_putdec(&sb, ui->battery_pct);
    sb_putc(&sb, '%');
    const char *pack = keypad_battery_pack_label(ui->battery_type);
    if (pack) {
        sb_putc(&sb, ' ');
        sb_puts(&sb, pack);
    }
}

static uint32_t ui_fit_chars_px(const char *s, uint32_t max_px, uint32_t scale) {
    if (!s || !s[0] || max_px == 0u) return 0u;
    size_t len = kstrlen(s);
    if (display_measure_text(s, scale) <= max_px) {
        return (uint32_t)len;
    }
    uint32_t lo = 0u;
    uint32_t hi = (uint32_t)len;
    char tmp[96];
    if (hi >= sizeof(tmp)) hi = (uint32_t)(sizeof(tmp) - 1u);
    while (lo < hi) {
        uint32_t mid = (lo + hi + 1u) / 2u;
        kmemcpy(tmp, s, mid);
        tmp[mid] = '\0';
        if (display_measure_text(tmp, scale) <= max_px) {
            lo = mid;
        } else {
            hi = mid - 1u;
        }
    }
    return lo;
}

static void draw_centered_text(const ui_rect_t *r, uint32_t y, const char *s,
                               uint32_t fg, uint32_t bg, uint32_t scale) {
    if (!s || !s[0]) return;
    uint32_t max_px = (r->w > 24u) ? (r->w - 24u) : r->w;
    uint32_t max_c = ui_fit_chars_px(s, max_px, scale);
    if (max_c == 0u) return;
    uint32_t tw = display_measure_text(s, scale);
    if (tw > max_px) tw = max_px;
    uint32_t x = (r->w > tw) ? (r->x + (r->w - tw) / 2u) : (r->x + 12u);
    display_draw_text_n(x, y, s, max_c, fg, bg, false, scale);
}

static void draw_status_strip(const camera_ui_t *ui, const ui_rect_t *r) {
    display_fill_rect(r->x, r->y, r->w, r->h, COL_STRIP_BG);
    display_draw_rect(r->x, r->y, r->w, r->h, 1u, COL_TILE_BDR);

    /* Right-aligned known-only compact tag (Model + Live FW + State + Card + USB + Live Batt) */
    char base_tag[64];
    char batt_badge[24];
    strbuf_t sb;
    sb_init(&sb, base_tag, sizeof(base_tag));
    sb_puts(&sb, NKN_MODEL_NAME " ");
    sb_puts(&sb, ui->fw_compat.fw_known ? ui->fw_compat.fw_short : "Unknown FW");
    if (ui->stub_state == RECOVERY_STUB_PATCHED) {
        sb_puts(&sb, " | Patched");
    } else if (ui->stub_state == RECOVERY_STUB_STOCK) {
        sb_puts(&sb, " | Stock");
    }
    if (ui->card_ready) {
        sb_puts(&sb, " | ");
        sb_puts(&sb, ui->card_backend == CARD_BACKEND_NVME_CFE ? "CFexpress" : "SD");
    }
    if (ui->usb_configured) {
        sb_puts(&sb, " | USB");
    }

    batt_badge[0] = '\0';
    bool has_live_batt = ui_battery_live_valid(ui);
    if (has_live_batt) {
        ui_format_battery_badge(ui, false, batt_badge, sizeof(batt_badge));
    }

    uint32_t base_w = display_measure_text(base_tag, 1u);
    uint32_t sep_w  = has_live_batt ? display_measure_text(" | ", 1u) : 0u;
    uint32_t batt_w = has_live_batt ? display_measure_text(batt_badge, 1u) : 0u;
    uint32_t tag_w  = base_w + sep_w + batt_w;

    uint32_t pct = 0u;
    if (ui->progress_total > 0u) {
        pct = (ui->progress_cur >= ui->progress_total)
                  ? 100u
                  : (uint32_t)(((uint64_t)ui->progress_cur * 100ULL) / (uint64_t)ui->progress_total);
    }

    uint32_t fh1 = display_font_height(1u);
    uint32_t label_y = (r->h >= 54u) ? (r->y + 8u) : (r->y + 5u);
    uint32_t right_x = (r->w > tag_w + 14u) ? (r->x + r->w - tag_w - 14u) : (r->x + 14u);
    uint32_t left_max_px = (right_x > r->x + 34u) ? (right_x - (r->x + 14u) - 20u) : 120u;
    uint32_t max_c = ui_fit_chars_px(ui->progress_label, left_max_px, 1u);
    if (max_c > 0u) {
        display_draw_text_n(r->x + 14u, label_y, ui->progress_label, max_c,
                            tone_to_color(ui->progress_tone), COL_STRIP_BG, false, 1u);
    }

    if (base_tag[0]) {
        uint32_t tag_col = ui->usb_configured ? COL_OK : COL_TEXT_SUB;
        display_draw_text(right_x, label_y, base_tag,
                          tag_col, COL_STRIP_BG, false, 1u);
        if (has_live_batt && batt_badge[0]) {
            uint32_t sep_x = right_x + base_w;
            display_draw_text(sep_x, label_y, " | ", COL_TEXT_SUB, COL_STRIP_BG, false, 1u);
            display_draw_text(sep_x + sep_w, label_y, batt_badge,
                              ui_battery_is_low(ui) ? COL_DANGER : COL_OK,
                              COL_STRIP_BG, false, 1u);
        }
    }

    uint32_t bar_y = label_y + fh1 + 6u;
    uint32_t bar_h = (r->y + r->h > bar_y + 8u) ? (r->y + r->h - bar_y - 8u) : 10u;
    if (bar_h > 14u) bar_h = 14u;
    uint32_t bar_x = r->x + 14u;
    uint32_t bar_w = (r->w > 28u) ? (r->w - 28u) : 0u;
    if (bar_w > 0u && bar_h >= 6u) {
        display_fill_rect(bar_x, bar_y, bar_w, bar_h, COL_TRACK_BG);
        if (pct > 0u) {
            uint32_t fw = (bar_w * pct) / 100u;
            if (fw > bar_w) fw = bar_w;
            display_fill_rect(bar_x, bar_y, fw, bar_h,
                              (ui->progress_tone == UI_LOG_ERR) ? COL_DANGER
                              : (ui->progress_tone == UI_LOG_OK) ? COL_OK : COL_ACCENT);
        }
    }
}

static void render_home_screen(const camera_ui_t *ui, const ui_layout_t *L) {
    char title[40];
    char sub[56];
    strbuf_t sb;

    uint32_t fh2 = display_font_height(2u);
    uint32_t fh1 = display_font_height(1u);

    for (uint32_t i = 0u; i < CAMERA_UI_MENU_COUNT; i++) {
        const ui_rect_t *r = &L->tiles[i];
        bool locked = ui_item_is_backup_locked(ui, i);
        bool disabled = ui_item_is_disabled(ui, i);
        bool selected = (ui->selected == i);
        bool danger_unlocked = (!disabled && !ui->has_valid_backup && ui->allow_no_backup &&
                                (i == UI_MENU_UPGRADE_STUB || i == UI_MENU_UNINSTALL_PATCH));

        uint32_t accent = COL_ACCENT;
        title[0] = '\0';
        sub[0] = '\0';

        switch (i) {
        case UI_MENU_BACKUP_PATCH:
            ui_copy_str(title, sizeof(title), "Backup and Patch");
            accent = COL_OK;
            if (!ui->fw_compat.can_patch || !ui->card_ready) {
                ui_format_patch_block_reason(ui, sub, sizeof(sub));
            } else {
                ui_copy_str(sub, sizeof(sub), "Full backup, then install patch");
            }
            break;

        case UI_MENU_UPGRADE_STUB:
            ui_copy_str(title, sizeof(title), "Install Bootloader");
            accent = danger_unlocked ? COL_DANGER : COL_ACCENT;
            if (!ui->fw_compat.can_patch || !ui->card_ready) {
                ui_format_patch_block_reason(ui, sub, sizeof(sub));
            } else if (locked) {
                ui_copy_str(sub, sizeof(sub), "Valid Backup required");
            } else if (ui->stub_state == RECOVERY_STUB_PATCHED) {
                ui_copy_str(sub, sizeof(sub), "Update bootloader only");
            } else {
                ui_copy_str(sub, sizeof(sub), "Install bootloader only");
            }
            break;

        case UI_MENU_UNINSTALL_PATCH:
            ui_copy_str(title, sizeof(title), "Revert Patch");
            accent = danger_unlocked ? COL_DANGER : COL_WARN;
            if (!ui->fw_compat.can_revert) {
                ui_copy_str(sub, sizeof(sub), "Not patched");
            } else if (locked) {
                ui_copy_str(sub, sizeof(sub), "Valid Backup required");
            } else {
                ui_copy_str(sub, sizeof(sub), "Restore Stock");
            }
            break;

        case UI_MENU_BACKUP_ONLY:
            ui_copy_str(title, sizeof(title), "Backup Only");
            accent = COL_CYAN;
            if (ui->dump_count > 0u) {
                sb_init(&sb, sub, sizeof(sub));
                sb_puts(&sb, "Save backup to card (");
                sb_putdec(&sb, ui->dump_count);
                sb_puts(&sb, " on card)");
            } else {
                ui_copy_str(sub, sizeof(sub), "Save full backup to card");
            }
            break;

        case UI_MENU_RESTORE_BIN:
            ui_copy_str(title, sizeof(title), "Firmware Restore");
            accent = COL_CYAN;
            if (ui->pkg_probe.pkg_count > 0u && ui->pkg_probe.matches_model) {
                sb_init(&sb, sub, sizeof(sub));
                sb_puts(&sb, ui->pkg_probe.pkg_name);
                if (!ui->pkg_probe.has_key) {
                    sb_puts(&sb, " (missing key.json)");
                }
            } else {
                ui_copy_str(sub, sizeof(sub), "No Nikon .bin firmware on card root");
            }
            break;

        case UI_MENU_ADV_RESTORE:
            ui_copy_str(title, sizeof(title), "Advanced Restore");
            accent = COL_ACCENT;
            if (!ui->has_valid_backup || ui->adv_src_count == 0u) {
                ui_copy_str(sub, sizeof(sub), "Valid Backup required");
            }
            break;

        case UI_MENU_EXIT_REBOOT:
            ui_copy_str(title, sizeof(title), "Exit / Reboot");
            accent = COL_TEXT;
            break;

        default:
            break;
        }

        uint32_t bg = disabled ? COL_DISABLED_BG
                               : (danger_unlocked ? DISPLAY_RGB(48, 22, 26)
                                                  : (selected ? COL_TILE_SEL_BG : COL_TILE_BG));
        uint32_t bdr = disabled ? (selected ? COL_TEXT_SUB : COL_DISABLED_BDR)
                                : (selected ? COL_TILE_SEL_BDR
                                            : (danger_unlocked ? COL_DANGER_BDR : COL_TILE_BDR));
        uint32_t bar_c = disabled ? COL_DISABLED_BDR : accent;
        uint32_t t_col = disabled ? COL_DISABLED_TXT : COL_TEXT;
        uint32_t s_col = disabled ? COL_DISABLED_SUB
                                  : (danger_unlocked ? COL_DANGER : COL_TEXT_SUB);

        display_fill_rect(r->x, r->y, r->w, r->h, bg);
        display_draw_rect(r->x, r->y, r->w, r->h, selected ? 3u : 2u, bdr);
        display_fill_rect(r->x, r->y, 10u, r->h, bar_c);

        uint32_t tx = r->x + 26u;
        uint32_t max_t = (r->w > 42u) ? ((r->w - 42u) / 11u) : 10u;
        uint32_t max_s = (r->w > 42u) ? ((r->w - 42u) / 8u) : 14u;

        if (sub[0] != '\0') {
            uint32_t text_gap = 12u;
            uint32_t block_h = fh2 + text_gap + fh1;
            uint32_t ty = r->y + ((r->h > block_h) ? ((r->h - block_h) / 2u) : 14u);
            display_draw_text_n(tx, ty, title, max_t, t_col, bg, false, 2u);
            display_draw_text_n(tx, ty + fh2 + text_gap, sub, max_s, s_col, bg, false, 1u);
        } else {
            uint32_t ty = r->y + ((r->h > fh2) ? ((r->h - fh2) / 2u) : 14u);
            display_draw_text_n(tx, ty, title, max_t, t_col, bg, false, 2u);
        }

        if (selected && ui->home_touch_armed && !disabled) {
            const char *hint = "Tap again";
            uint32_t hw = display_measure_text(hint, 1u);
            uint32_t pw = hw + 20u;
            uint32_t ph = fh1 + 10u;
            uint32_t px = r->x + r->w - pw - 14u;
            uint32_t py = (sub[0] != '\0') ? (r->y + 12u) : (r->y + (r->h - ph) / 2u);
            display_fill_rect(px, py, pw, ph, COL_WARN_BG);
            display_draw_rect(px, py, pw, ph, 1u, COL_ACCENT);
            display_draw_text(px + 10u, py + 5u, hint, COL_ACCENT, COL_WARN_BG, false, 1u);
        }
    }

    /* Full-width RED Allow No-Backup override bar (shown when no backup on card) */
    if (L->show_red_bar) {
        const ui_rect_t *rb = &L->red_bar;
        bool sel = (ui->selected == CAMERA_UI_HOME_NOBKP_IDX);
        uint32_t bg = ui->allow_no_backup ? COL_DANGER_ACTIVE : COL_DANGER_BG;
        uint32_t bdr = sel ? COL_ACCENT : (ui->allow_no_backup ? COL_TEXT : COL_DANGER_BDR);
        display_fill_rect(rb->x, rb->y, rb->w, rb->h, bg);
        display_draw_rect(rb->x, rb->y, rb->w, rb->h, 3u, bdr);

        const char *r_title = ui->allow_no_backup
            ? "UNSAFE: No-Backup Patching Unlocked"
            : "Allow Patching WITHOUT Backup?";
        const char *r_sub = ui->allow_no_backup
            ? ((sel && ui->home_touch_armed)
                   ? "Tap again to lock"
                   : "Warning: Patching unlocked without valid backup")
            : ((sel && ui->home_touch_armed)
                   ? "Tap again to unlock (UNSAFE)"
                   : "Select and tap to unlock (UNSAFE)");
        uint32_t bh = fh2 + 8u + fh1;
        uint32_t ry = rb->y + ((rb->h > bh) ? ((rb->h - bh) / 2u) : 8u);
        draw_centered_text(rb, ry, r_title, COL_TEXT, bg, 2u);
        draw_centered_text(rb, ry + fh2 + 8u, r_sub,
                           ui->allow_no_backup ? COL_ACCENT : COL_DANGER, bg, 1u);
    }

    draw_status_strip(ui, &L->status_bar);
}

static uint32_t confirm_line_color(uint8_t tone) {
    switch (tone) {
    case 1u:  return COL_TEXT_SUB;
    case 2u:  return COL_WARN;
    case 3u:  return COL_DANGER;
    default:  return COL_TEXT;
    }
}

static void render_confirm_screen(const camera_ui_t *ui, const ui_layout_t *L) {
    const ui_rect_t *card = &L->cfm_card;
    bool destructive = ui_confirm_is_destructive(ui);
    bool live_batt = ui_battery_live_valid(ui);
    bool low_batt = destructive && ui_battery_is_low(ui);
    uint8_t eff_tone = low_batt ? UI_CONFIRM_DANGER : ui->confirm_tone;

    uint32_t card_bdr = COL_TILE_BDR;
    uint32_t hdr_bg = COL_TILE_SEL_BG;
    uint32_t hdr_fg = COL_TEXT;
    uint32_t ok_bg = COL_OK_BTN;
    uint32_t ok_fg = COL_DARK_TEXT;

    if (eff_tone == UI_CONFIRM_DANGER) {
        card_bdr = COL_DANGER_BDR;
        hdr_bg = COL_DANGER_BG;
        hdr_fg = COL_DANGER;
        ok_bg = COL_DANGER_ACTIVE;
        ok_fg = COL_TEXT;
    } else if (eff_tone == UI_CONFIRM_WARN) {
        card_bdr = COL_ACCENT;
        hdr_bg = COL_WARN_BG;
        hdr_fg = COL_ACCENT;
        ok_bg = COL_OK_BTN;
        ok_fg = COL_DARK_TEXT;
    }

    display_fill_rect(card->x, card->y, card->w, card->h, COL_TILE_BG);
    display_draw_rect(card->x, card->y, card->w, card->h, 3u, card_bdr);
    display_fill_rect(card->x + 3u, card->y + 3u, card->w - 6u, 78u, hdr_bg);
    display_draw_hline(card->x, card->y + 81u, card->w, card_bdr);

    uint32_t fh2 = display_font_height(2u);
    uint32_t fh1 = display_font_height(1u);
    uint32_t title_y = card->y + ((80u > fh2) ? ((80u - fh2) / 2u) : 20u);
    draw_centered_text(card, title_y, ui->confirm_title, hdr_fg, hdr_bg, 2u);

    /* Right-side compact live battery badge in modal header (hidden cleanly when unknown). */
    if (live_batt) {
        char batt_badge[28];
        ui_format_battery_badge(ui, true, batt_badge, sizeof(batt_badge));
        if (batt_badge[0]) {
            uint32_t bw = display_measure_text(batt_badge, 1u);
            uint32_t pw = bw + 24u;
            uint32_t ph = fh1 + 14u;
            uint32_t px = card->x + card->w - pw - 20u;
            uint32_t py = card->y + 3u + ((78u > ph) ? ((78u - ph) / 2u) : 18u);
            bool batt_warn = ui_battery_is_low(ui);
            uint32_t pbg = batt_warn ? COL_DANGER_ACTIVE : COL_OK_BG;
            uint32_t pbdr = batt_warn ? COL_TEXT : COL_OK;
            uint32_t pfg = batt_warn ? COL_TEXT : COL_OK;
            display_fill_rect(px, py, pw, ph, pbg);
            display_draw_rect(px, py, pw, ph, 2u, pbdr);
            display_draw_text(px + 12u, py + 7u, batt_badge, pfg, pbg, false, 1u);
        }
    }

    /* Optional compact pre-flight / SAPP-protection footer note inside confirmation card */
    char foot_note[88];
    uint32_t foot_col = COL_TEXT_SUB;
    foot_note[0] = '\0';
    if (!ui->confirm_from_adv &&
        (ui->confirm_item == UI_MENU_BACKUP_PATCH || ui->confirm_item == UI_MENU_UPGRADE_STUB) &&
        ui->fw_compat.can_patch) {
        strbuf_t sb;
        sb_init(&sb, foot_note, sizeof(foot_note));
        sb_puts(&sb, "Pre-flight OK: " NKN_MODEL_NAME " ");
        sb_puts(&sb, ui->fw_compat.fw_short);
        sb_puts(&sb, " | ");
        sb_puts(&sb, ui->fw_compat.active_desc.stub_file);
        sb_putc(&sb, ' ');
        sb_putdec(&sb, ui->fw_compat.active_desc.stub_size);
        sb_puts(&sb, "B CRC32 verified");
        foot_col = COL_OK;
    } else if (ui->confirm_from_adv || ui->confirm_item == UI_MENU_RESTORE_BIN) {
        ui_copy_str(foot_note, sizeof(foot_note),
                    "SAPP BootFW (0x000000-0x15FFFF) & Calibration Tail are write-protected.");
        foot_col = COL_TEXT_SUB;
    }

    uint32_t body_y = card->y + 84u;
    uint32_t body_bottom = card->y + card->h - 10u;

    /* High-visibility red LOW BATTERY (< 25%) banner on destructive Patch / Restore modals */
    if (low_batt) {
        const uint32_t ban_h = 56u;
        ui_rect_t ban = {
            card->x + 24u,
            card->y + card->h - ban_h - 16u,
            (card->w > 48u) ? (card->w - 48u) : card->w,
            ban_h,
        };
        display_fill_rect(ban.x, ban.y, ban.w, ban.h, COL_DANGER_ACTIVE);
        display_draw_rect(ban.x, ban.y, ban.w, ban.h, 2u, COL_DANGER);
        uint32_t bty = ban.y + ((ban.h > fh2) ? ((ban.h - fh2) / 2u) : 14u);
        draw_centered_text(&ban, bty,
                           "LOW BATTERY (< 25%) - CONNECT USB-PD OR CHARGE BEFORE FLASHING",
                           COL_TEXT, COL_DANGER_ACTIVE, 2u);
        body_bottom = (ban.y > 10u) ? (ban.y - 10u) : body_y;
    }

    if (foot_note[0] != '\0' && body_bottom > body_y + fh1 + 12u) {
        uint32_t fy = body_bottom - fh1 - 4u;
        uint32_t fx = card->x + 38u;
        uint32_t fmax = ui_fit_chars_px(foot_note, (card->w > 76u) ? (card->w - 76u) : card->w, 1u);
        display_draw_text_n(fx, fy, foot_note, fmax, foot_col, COL_TILE_BG, false, 1u);
        body_bottom = (fy > 8u) ? (fy - 8u) : body_y;
    }

    const char *lines[4] = {
        ui->confirm_line1, ui->confirm_line2, ui->confirm_line3, ui->confirm_line4
    };
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < 4u; i++) {
        if (lines[i][0] != '\0') count++;
    }
    uint32_t body_h = (body_bottom > body_y) ? (body_bottom - body_y) : 120u;
    uint32_t step = low_batt ? 50u : 60u;
    uint32_t total_h = (count > 0u) ? ((count - 1u) * step + fh2) : fh2;
    uint32_t ly = body_y + ((body_h > total_h) ? ((body_h - total_h) / 2u) : 12u);
    uint32_t lx = card->x + 38u;
    uint32_t line_max_px = (card->w > 76u) ? (card->w - 76u) : card->w;

    for (uint32_t i = 0u; i < 4u; i++) {
        if (lines[i][0] != '\0') {
            uint32_t max_c = ui_fit_chars_px(lines[i], line_max_px, 2u);
            display_draw_text_n(lx, ly, lines[i], max_c,
                                confirm_line_color(ui->confirm_line_tone[i]),
                                COL_TILE_BG, false, 2u);
            ly += step;
        }
    }

    /* Giant Cancel button (Left) */
    const ui_rect_t *can = &L->cfm_cancel;
    bool can_sel = (ui->confirm_focus == 0u);
    bool can_armed = (can_sel && ui->confirm_touch_armed);
    display_fill_rect(can->x, can->y, can->w, can->h, COL_CANCEL_BG);
    display_draw_rect(can->x, can->y, can->w, can->h, can_sel ? 4u : 2u,
                      can_sel ? COL_ACCENT : COL_TILE_BDR);
    if (can_armed) {
        uint32_t cy = can->y + ((can->h > fh2 + fh1 + 14u) ? ((can->h - fh2 - fh1 - 14u) / 2u) : 60u);
        draw_centered_text(can, cy, "Cancel", COL_TEXT, COL_CANCEL_BG, 2u);
        draw_centered_text(can, cy + fh2 + 14u, "Tap again to cancel", COL_ACCENT, COL_CANCEL_BG, 1u);
    } else {
        uint32_t cy = can->y + ((can->h > fh2) ? ((can->h - fh2) / 2u) : 80u);
        draw_centered_text(can, cy, "Cancel", COL_TEXT, COL_CANCEL_BG, 2u);
    }

    /* Giant Proceed button (Right) */
    const ui_rect_t *ok = &L->cfm_ok;
    bool ok_sel = (ui->confirm_focus != 0u);
    bool ok_armed = (ok_sel && ui->confirm_touch_armed);
    display_fill_rect(ok->x, ok->y, ok->w, ok->h, ok_bg);
    display_draw_rect(ok->x, ok->y, ok->w, ok->h, ok_sel ? 4u : 2u,
                      ok_sel ? COL_ACCENT : COL_TEXT);
    if (ok_armed) {
        uint32_t cy = ok->y + ((ok->h > fh2 + fh1 + 14u) ? ((ok->h - fh2 - fh1 - 14u) / 2u) : 60u);
        draw_centered_text(ok, cy, "Proceed", ok_fg, ok_bg, 2u);
        draw_centered_text(ok, cy + fh2 + 14u, "Tap again to proceed", ok_fg, ok_bg, 1u);
    } else {
        uint32_t cy = ok->y + ((ok->h > fh2) ? ((ok->h - fh2) / 2u) : 80u);
        draw_centered_text(ok, cy, "Proceed", ok_fg, ok_bg, 2u);
    }
}

static void render_adv_restore_screen(const camera_ui_t *ui, const ui_layout_t *L) {
    uint32_t fh2 = display_font_height(2u);
    uint32_t fh1 = display_font_height(1u);
    char line[76];
    strbuf_t sb;

    bool has_srcs = (ui->adv_src_count > 0u && ui->adv_src_idx < ui->adv_src_count);
    const camera_ui_adv_src_t *src = has_srcs ? &ui->adv_sources[ui->adv_src_idx] : NULL;

    /* Row 1: < Prev | Backup Source | Next > */
    bool multi = (ui->adv_src_count > 1u);
    uint32_t nav_bg = multi ? COL_TILE_SEL_BG : COL_DISABLED_BG;
    uint32_t nav_fg = multi ? COL_TEXT : COL_DISABLED_TXT;
    bool prev_bdr = (ui->adv_focus == 0u && (!ui->adv_touch_armed || ui->adv_touch_target == 0u));
    bool next_bdr = (ui->adv_focus == 0u && (!ui->adv_touch_armed || ui->adv_touch_target == 2u));

    display_fill_rect(L->adv_prev.x, L->adv_prev.y, L->adv_prev.w, L->adv_prev.h, nav_bg);
    display_draw_rect(L->adv_prev.x, L->adv_prev.y, L->adv_prev.w, L->adv_prev.h,
                      prev_bdr ? 3u : 2u, prev_bdr ? COL_ACCENT : COL_TILE_BDR);
    draw_centered_text(&L->adv_prev,
                       L->adv_prev.y + ((L->adv_prev.h > fh2) ? ((L->adv_prev.h - fh2) / 2u) : 20u),
                       "< Prev", nav_fg, nav_bg, 2u);

    display_fill_rect(L->adv_next.x, L->adv_next.y, L->adv_next.w, L->adv_next.h, nav_bg);
    display_draw_rect(L->adv_next.x, L->adv_next.y, L->adv_next.w, L->adv_next.h,
                      next_bdr ? 3u : 2u, next_bdr ? COL_ACCENT : COL_TILE_BDR);
    draw_centered_text(&L->adv_next,
                       L->adv_next.y + ((L->adv_next.h > fh2) ? ((L->adv_next.h - fh2) / 2u) : 20u),
                       "Next >", nav_fg, nav_bg, 2u);

    bool src_bdr = (ui->adv_focus == 0u && (!ui->adv_touch_armed || ui->adv_touch_target == 1u));
    uint32_t s_bg = src_bdr ? COL_TILE_SEL_BG : COL_TILE_BG;
    display_fill_rect(L->adv_src.x, L->adv_src.y, L->adv_src.w, L->adv_src.h, s_bg);
    display_draw_rect(L->adv_src.x, L->adv_src.y, L->adv_src.w, L->adv_src.h,
                      src_bdr ? 3u : 2u,
                      src_bdr ? COL_ACCENT : COL_TILE_BDR);
    sb_init(&sb, line, sizeof(line));
    if (src) {
        sb_puts(&sb, "Backup (");
        sb_putdec(&sb, ui->adv_src_idx + 1u);
        sb_putc(&sb, '/');
        sb_putdec(&sb, ui->adv_src_count);
        sb_puts(&sb, "): ");
        sb_puts(&sb, src->label);
    } else {
        sb_puts(&sb, "No Backup Found");
    }
    uint32_t sy = L->adv_src.y + ((L->adv_src.h > fh2 + fh1 + 14u) ? ((L->adv_src.h - fh2 - fh1 - 14u) / 2u) : 18u);
    draw_centered_text(&L->adv_src, sy, line, src ? COL_TEXT : COL_DANGER, s_bg, 2u);

    sb_init(&sb, line, sizeof(line));
    if (src) {
        if (src->has_nor) { sb_puts(&sb, "NOR: "); sb_puts(&sb, src->nor_file); }
        else { sb_puts(&sb, "NOR: none"); }
        sb_puts(&sb, "  |  ");
        if (src->has_nand) { sb_puts(&sb, "NAND: "); sb_puts(&sb, src->nand_file); }
        else if (src->has_nand_phy_only) { sb_puts(&sb, "NAND: raw dump only"); }
        else { sb_puts(&sb, "NAND: none"); }
    } else {
        sb_puts(&sb, "Put backups in NKNDUMP/ or on card root");
    }
    draw_centered_text(&L->adv_src, sy + fh2 + 14u, line, COL_TEXT_SUB, s_bg, 1u);

    /* Row 2: Giant NOR Toggle Card */
    {
        bool avail = (src != NULL && src->has_nor);
        bool on = avail && ui->adv_sel_nor;
        bool foc = (ui->adv_focus == 1u);
        uint32_t bg = !avail ? COL_DISABLED_BG : (on ? COL_OK_BG : COL_TILE_BG);
        uint32_t bdr = foc ? COL_ACCENT : (on ? COL_OK : (avail ? COL_TILE_BDR : COL_DISABLED_BDR));
        display_fill_rect(L->adv_nor.x, L->adv_nor.y, L->adv_nor.w, L->adv_nor.h, bg);
        display_draw_rect(L->adv_nor.x, L->adv_nor.y, L->adv_nor.w, L->adv_nor.h, foc ? 3u : 2u, bdr);
        display_fill_rect(L->adv_nor.x, L->adv_nor.y, 12u, L->adv_nor.h,
                          !avail ? COL_DISABLED_BDR : (on ? COL_OK : COL_TILE_BDR));

        uint32_t ny = L->adv_nor.y + ((L->adv_nor.h > fh2 + fh1 + 14u) ? ((L->adv_nor.h - fh2 - fh1 - 14u) / 2u) : 20u);
        display_draw_text(L->adv_nor.x + 30u, ny,
                          on ? "[O] Restore NOR" : "[-] Restore NOR",
                          !avail ? COL_DISABLED_TXT : (on ? COL_OK : COL_TEXT), bg, false, 2u);
        sb_init(&sb, line, sizeof(line));
        if (avail) {
            sb_puts(&sb, src->nor_file);
        } else {
            sb_puts(&sb, "Not available");
        }
        display_draw_text(L->adv_nor.x + 30u, ny + fh2 + 14u, line,
                          avail ? COL_TEXT_SUB : COL_DISABLED_SUB, bg, false, 1u);
    }

    /* Row 3: Giant NAND Toggle Card */
    {
        bool avail = (src != NULL && src->has_nand);
        bool on = avail && ui->adv_sel_nand;
        bool foc = (ui->adv_focus == 2u);
        uint32_t bg = !avail ? COL_DISABLED_BG : (on ? COL_OK_BG : COL_TILE_BG);
        uint32_t bdr = foc ? COL_ACCENT : (on ? COL_OK : (avail ? COL_TILE_BDR : COL_DISABLED_BDR));
        display_fill_rect(L->adv_nand.x, L->adv_nand.y, L->adv_nand.w, L->adv_nand.h, bg);
        display_draw_rect(L->adv_nand.x, L->adv_nand.y, L->adv_nand.w, L->adv_nand.h, foc ? 3u : 2u, bdr);
        display_fill_rect(L->adv_nand.x, L->adv_nand.y, 12u, L->adv_nand.h,
                          !avail ? COL_DISABLED_BDR : (on ? COL_OK : COL_TILE_BDR));

        uint32_t ny = L->adv_nand.y + ((L->adv_nand.h > fh2 + fh1 + 14u) ? ((L->adv_nand.h - fh2 - fh1 - 14u) / 2u) : 20u);
        display_draw_text(L->adv_nand.x + 30u, ny,
                          on ? "[O] Restore NAND" : "[-] Restore NAND",
                          !avail ? COL_DISABLED_TXT : (on ? COL_OK : COL_TEXT), bg, false, 2u);
        sb_init(&sb, line, sizeof(line));
        if (avail) {
            sb_puts(&sb, src->nand_file);
        } else if (src && src->has_nand_phy_only) {
            sb_puts(&sb, "Raw NAND_PHY.BIN not flashable; select NAND_LOG.BIN");
        } else {
            sb_puts(&sb, "Not available");
        }
        display_draw_text(L->adv_nand.x + 30u, ny + fh2 + 14u, line,
                          avail ? COL_TEXT_SUB : (src && src->has_nand_phy_only ? COL_DANGER : COL_DISABLED_SUB),
                          bg, false, 1u);
    }

    /* Row 4: Giant < Back | Proceed */
    {
        bool bfoc = (ui->adv_focus == 4u);
        display_fill_rect(L->adv_back.x, L->adv_back.y, L->adv_back.w, L->adv_back.h, COL_CANCEL_BG);
        display_draw_rect(L->adv_back.x, L->adv_back.y, L->adv_back.w, L->adv_back.h,
                          bfoc ? 3u : 2u, bfoc ? COL_ACCENT : COL_TILE_BDR);
        draw_centered_text(&L->adv_back,
                           L->adv_back.y + ((L->adv_back.h > fh2) ? ((L->adv_back.h - fh2) / 2u) : 20u),
                           "< Back", COL_TEXT, COL_CANCEL_BG, 2u);
    }
    {
        bool can_go = (src != NULL) && ((src->has_nor && ui->adv_sel_nor) ||
                                        (src->has_nand && ui->adv_sel_nand));
        bool gfoc = (ui->adv_focus == 3u);
        uint32_t bg = !can_go ? COL_DISABLED_BG : (gfoc ? COL_OK_BTN : COL_OK_BG);
        uint32_t fg = !can_go ? COL_DISABLED_TXT : (gfoc ? COL_DARK_TEXT : COL_OK);
        uint32_t bdr = gfoc ? COL_ACCENT : (can_go ? COL_OK : COL_DISABLED_BDR);
        display_fill_rect(L->adv_start.x, L->adv_start.y, L->adv_start.w, L->adv_start.h, bg);
        display_draw_rect(L->adv_start.x, L->adv_start.y, L->adv_start.w, L->adv_start.h,
                          gfoc ? 3u : 2u, bdr);
        sb_init(&sb, line, sizeof(line));
        if (!can_go) {
            sb_puts(&sb, "Select NOR or NAND");
        } else {
            sb_puts(&sb, "Proceed: ");
            if (src->has_nor && ui->adv_sel_nor) sb_puts(&sb, "NOR");
            if (src->has_nor && ui->adv_sel_nor && src->has_nand && ui->adv_sel_nand) sb_puts(&sb, " + ");
            if (src->has_nand && ui->adv_sel_nand) sb_puts(&sb, "NAND");
        }
        draw_centered_text(&L->adv_start,
                           L->adv_start.y + ((L->adv_start.h > fh2) ? ((L->adv_start.h - fh2) / 2u) : 20u),
                           line, fg, bg, 2u);
    }

    draw_status_strip(ui, &L->adv_status);
}

void camera_ui_render(camera_ui_t *ui) {
    if (!ui || !display_is_ready()) return;

    uint32_t W = display_width();
    uint32_t H = display_height();
    ui_layout_t L;
    compute_ui_layout(ui, W, H, &L);

    display_clear(COL_BG);

    if (ui->screen == UI_SCREEN_CONFIRM) {
        render_confirm_screen(ui, &L);
    } else if (ui->screen == UI_SCREEN_ADV_RESTORE) {
        render_adv_restore_screen(ui, &L);
    } else {
        render_home_screen(ui, &L);
    }

    display_present();
    ui->dirty = false;
}

/* ---- Confirmation Screen Builders ---- */

static void ui_open_home_confirm(camera_ui_t *ui, uint32_t item) {
    ui->prev_screen = UI_SCREEN_HOME;
    ui->screen = UI_SCREEN_CONFIRM;
    ui->confirm_from_adv = false;
    ui->confirm_item = item;
    ui->confirm_focus = 1u; /* Proceed focused for 2x OK button flow */
    ui->confirm_touch_armed = false;
    ui->home_touch_armed = false;
    ui->confirm_tone = UI_CONFIRM_WARN;
    ui->confirm_line_tone[0] = 0u;
    ui->confirm_line_tone[1] = 1u;
    ui->confirm_line_tone[2] = 2u;
    ui->confirm_line_tone[3] = 1u;
    ui->confirm_title[0] = '\0';
    ui->confirm_line1[0] = '\0';
    ui->confirm_line2[0] = '\0';
    ui->confirm_line3[0] = '\0';
    ui->confirm_line4[0] = '\0';

    strbuf_t sb;

    switch (item) {
    case UI_MENU_BACKUP_PATCH:
        ui->confirm_tone = UI_CONFIRM_WARN;
        ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Backup and Patch");
        ui_copy_str(ui->confirm_line1, sizeof(ui->confirm_line1), "1. Save full backup to NKNDUMP/");
        ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "2. Install patch from ML_STUB.BIN");
        ui_copy_str(ui->confirm_line3, sizeof(ui->confirm_line3), "Power off during patching WILL DAMAGE your device.");
        ui->confirm_line_tone[0] = 0u;
        ui->confirm_line_tone[1] = 1u;
        ui->confirm_line_tone[2] = 3u;
        break;

    case UI_MENU_UPGRADE_STUB:
        ui->confirm_tone = ui->has_valid_backup ? UI_CONFIRM_WARN : UI_CONFIRM_DANGER;
        ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Install Bootloader");
        if (!ui->has_valid_backup) {
            ui_copy_str(ui->confirm_line1, sizeof(ui->confirm_line1), "Installs ML_STUB.BIN bootloader without a backup.");
            ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "WARNING: No valid backup on this card!");
            ui_copy_str(ui->confirm_line3, sizeof(ui->confirm_line3), "Power off during patching WILL DAMAGE your device.");
            ui->confirm_line_tone[0] = 0u;
            ui->confirm_line_tone[1] = 3u;
            ui->confirm_line_tone[2] = 3u;
        } else {
            ui_copy_str(ui->confirm_line1, sizeof(ui->confirm_line1), "Installs ML_STUB.BIN bootloader (backup on card).");
            ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "Power off during patching WILL DAMAGE your device.");
            ui->confirm_line_tone[0] = 0u;
            ui->confirm_line_tone[1] = 3u;
        }
        break;

    case UI_MENU_UNINSTALL_PATCH:
        ui->confirm_tone = ui->has_valid_backup ? UI_CONFIRM_WARN : UI_CONFIRM_DANGER;
        ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Revert Patch");
        ui_copy_str(ui->confirm_line1, sizeof(ui->confirm_line1), "Restores stock Nikon bootloader in camera flash.");
        if (!ui->has_valid_backup) {
            ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "WARNING: No valid backup on this card!");
            ui_copy_str(ui->confirm_line3, sizeof(ui->confirm_line3), "Power off during patching WILL DAMAGE your device.");
            ui->confirm_line_tone[0] = 0u;
            ui->confirm_line_tone[1] = 3u;
            ui->confirm_line_tone[2] = 3u;
        } else {
            ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "Power off during patching WILL DAMAGE your device.");
            ui->confirm_line_tone[0] = 0u;
            ui->confirm_line_tone[1] = 3u;
        }
        break;

    case UI_MENU_BACKUP_ONLY:
        ui->confirm_tone = UI_CONFIRM_WARN;
        ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Backup Only");
        ui_copy_str(ui->confirm_line1, sizeof(ui->confirm_line1), "Saves full NOR and NAND backup to NKNDUMP/.");
        ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "Keep battery and card inserted until done.");
        ui->confirm_line_tone[0] = 0u;
        ui->confirm_line_tone[1] = 2u;
        break;

    case UI_MENU_RESTORE_BIN:
        ui->confirm_tone = UI_CONFIRM_WARN;
        ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Firmware Restore");
        sb_init(&sb, ui->confirm_line1, sizeof(ui->confirm_line1));
        sb_puts(&sb, "Flashes ");
        sb_puts(&sb, (ui->pkg_probe.pkg_count > 0u && ui->pkg_probe.matches_model)
                         ? ui->pkg_probe.pkg_name : "official .bin");
        sb_puts(&sb, " to camera.");
        ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "Power off during flashing WILL DAMAGE your device.");
        ui->confirm_line_tone[0] = 0u;
        ui->confirm_line_tone[1] = 3u;
        break;

    case UI_MENU_EXIT_REBOOT:
        ui->confirm_tone = UI_CONFIRM_NEUTRAL;
        ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Exit / Reboot");
        ui_copy_str(ui->confirm_line1, sizeof(ui->confirm_line1), "Power switch ON: Reboot camera");
        ui_copy_str(ui->confirm_line2, sizeof(ui->confirm_line2), "Power switch OFF: Power off camera");
        ui->confirm_line_tone[0] = 0u;
        ui->confirm_line_tone[1] = 0u;
        break;

    default:
        ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Confirm");
        break;
    }

    ui->dirty = true;
}

static void ui_open_adv_confirm(camera_ui_t *ui) {
    if (ui->adv_src_count == 0u || ui->adv_src_idx >= ui->adv_src_count) return;
    const camera_ui_adv_src_t *src = &ui->adv_sources[ui->adv_src_idx];
    bool do_nor = src->has_nor && ui->adv_sel_nor;
    bool do_nand = src->has_nand && ui->adv_sel_nand;
    if (!do_nor && !do_nand) {
        camera_ui_log(ui, UI_LOG_WARN, "Select NOR or NAND first");
        return;
    }

    ui->prev_screen = UI_SCREEN_ADV_RESTORE;
    ui->screen = UI_SCREEN_CONFIRM;
    ui->confirm_from_adv = true;
    ui->confirm_focus = 1u;
    ui->confirm_touch_armed = false;
    ui->adv_touch_armed = false;
    ui->confirm_tone = UI_CONFIRM_DANGER;
    ui->confirm_title[0] = '\0';
    ui->confirm_line1[0] = '\0';
    ui->confirm_line2[0] = '\0';
    ui->confirm_line3[0] = '\0';
    ui->confirm_line4[0] = '\0';
    ui_copy_str(ui->confirm_title, sizeof(ui->confirm_title), "Advanced Restore");

    strbuf_t sb;
    sb_init(&sb, ui->confirm_line1, sizeof(ui->confirm_line1));
    sb_puts(&sb, "Source: ");
    sb_puts(&sb, src->label);

    sb_init(&sb, ui->confirm_line2, sizeof(ui->confirm_line2));
    sb_puts(&sb, "Restore: ");
    if (do_nor) { sb_puts(&sb, "NOR ("); sb_puts(&sb, src->nor_file); sb_putc(&sb, ')'); }
    if (do_nor && do_nand) sb_puts(&sb, " + ");
    if (do_nand) { sb_puts(&sb, "NAND ("); sb_puts(&sb, src->nand_file); sb_putc(&sb, ')'); }

    ui_copy_str(ui->confirm_line3, sizeof(ui->confirm_line3),
                "Power off during restore WILL DAMAGE your device.");
    ui->confirm_line_tone[0] = 0u;
    ui->confirm_line_tone[1] = 1u;
    ui->confirm_line_tone[2] = 3u;
    ui->dirty = true;
}

/* ---- Input Handlers (Two-Step Touch: First Tap Selects, Second Tap Enters) ---- */

static camera_ui_action_t handle_confirm_input(camera_ui_t *ui, const keypad_state_t *ks,
                                               const ui_layout_t *L) {
    uint32_t eff = ks->pressed;
    if (ks->touch_tapped) {
        uint32_t target = 0xFFFFFFFFu;
        if (point_in_r(ks->touch_x, ks->touch_y, &L->cfm_cancel)) {
            target = 0u;
        } else if (point_in_r(ks->touch_x, ks->touch_y, &L->cfm_ok)) {
            target = 1u;
        }
        if (target != 0xFFFFFFFFu) {
            if (!ui->confirm_touch_armed || ui->confirm_focus != target) {
                ui->confirm_focus = target;
                ui->confirm_touch_armed = true;
                ui->dirty = true;
                return UI_ACTION_NONE;
            }
            ui->confirm_touch_armed = false;
            eff |= (target == 1u) ? KEY_OK : KEY_MENU;
        }
    }

    if ((eff & (KEY_LEFT | KEY_RIGHT)) != 0u || ks->main_dial != 0 || ks->sub_dial != 0) {
        ui->confirm_focus ^= 1u;
        ui->confirm_touch_armed = false;
        ui->dirty = true;
        return UI_ACTION_NONE;
    }

    if ((eff & KEY_BACK_MASK) != 0u) {
        ui->screen = ui->prev_screen;
        ui->confirm_touch_armed = false;
        ui->home_touch_armed = false;
        ui->adv_touch_armed = false;
        camera_ui_log(ui, UI_LOG_INFO, "Cancelled");
        return UI_ACTION_NONE;
    }

    if ((eff & KEY_CONFIRM_MASK) != 0u) {
        ui->confirm_touch_armed = false;
        if (ui->confirm_focus == 0u) {
            ui->screen = ui->prev_screen;
            ui->home_touch_armed = false;
            ui->adv_touch_armed = false;
            camera_ui_log(ui, UI_LOG_INFO, "Cancelled");
            return UI_ACTION_NONE;
        }
        /* Return to backing screen so progress bar is visible while executing */
        ui->screen = ui->prev_screen;
        ui->home_touch_armed = false;
        ui->adv_touch_armed = false;
        ui->dirty = true;
        return UI_ACTION_RUN_ITEM;
    }

    return UI_ACTION_NONE;
}

static camera_ui_action_t handle_adv_restore_input(camera_ui_t *ui, const keypad_state_t *ks,
                                                   const ui_layout_t *L) {
    uint32_t eff = ks->pressed;

    if (ks->touch_tapped) {
        uint16_t tx = ks->touch_x, ty = ks->touch_y;
        uint32_t target = 0xFFFFFFFFu;
        uint32_t focus_for_target = 0u;
        const char *arm_hint = NULL;

        if (point_in_r(tx, ty, &L->adv_prev)) {
            target = 0u; focus_for_target = 0u; arm_hint = "Tap again for previous backup";
        } else if (point_in_r(tx, ty, &L->adv_src)) {
            target = 1u; focus_for_target = 0u; arm_hint = "Tap again to switch backup";
        } else if (point_in_r(tx, ty, &L->adv_next)) {
            target = 2u; focus_for_target = 0u; arm_hint = "Tap again for next backup";
        } else if (point_in_r(tx, ty, &L->adv_nor)) {
            target = 3u; focus_for_target = 1u; arm_hint = "Tap again to toggle NOR";
        } else if (point_in_r(tx, ty, &L->adv_nand)) {
            target = 4u; focus_for_target = 2u; arm_hint = "Tap again to toggle NAND";
        } else if (point_in_r(tx, ty, &L->adv_start)) {
            target = 5u; focus_for_target = 3u; arm_hint = "Tap again to review and start";
        } else if (point_in_r(tx, ty, &L->adv_back)) {
            target = 6u; focus_for_target = 4u; arm_hint = "Tap again to go back";
        }

        if (target != 0xFFFFFFFFu) {
            if (!ui->adv_touch_armed || ui->adv_touch_target != target) {
                ui->adv_focus = focus_for_target;
                ui->adv_touch_target = target;
                ui->adv_touch_armed = true;
                if (arm_hint) {
                    camera_ui_log(ui, UI_LOG_INFO, arm_hint);
                } else {
                    ui->dirty = true;
                }
                return UI_ACTION_NONE;
            }

            /* Second tap on the already-selected control: execute! */
            if (target == 0u) {
                if (ui->adv_src_count > 1u) {
                    ui->adv_src_idx = (ui->adv_src_idx == 0u) ? (ui->adv_src_count - 1u) : (ui->adv_src_idx - 1u);
                    ui_sync_adv_defaults_for_selected_src(ui);
                    ui->dirty = true;
                }
            } else if (target == 1u || target == 2u) {
                if (ui->adv_src_count > 1u) {
                    ui->adv_src_idx = (ui->adv_src_idx + 1u) % ui->adv_src_count;
                    ui_sync_adv_defaults_for_selected_src(ui);
                    ui->dirty = true;
                }
            } else if (target == 3u) {
                if (ui->adv_src_count > 0u && ui->adv_sources[ui->adv_src_idx].has_nor) {
                    ui->adv_sel_nor = !ui->adv_sel_nor;
                    ui->dirty = true;
                }
            } else if (target == 4u) {
                if (ui->adv_src_count > 0u && ui->adv_sources[ui->adv_src_idx].has_nand) {
                    ui->adv_sel_nand = !ui->adv_sel_nand;
                    ui->dirty = true;
                }
            } else if (target == 5u) {
                ui->adv_touch_armed = false;
                ui_open_adv_confirm(ui);
            } else if (target == 6u) {
                ui->adv_touch_armed = false;
                ui->home_touch_armed = false;
                ui->screen = UI_SCREEN_HOME;
                ui->dirty = true;
            }
            return UI_ACTION_NONE;
        }
    }

    int32_t move = 0;
    if ((eff & KEY_UP) != 0u) move -= 1;
    if ((eff & KEY_DOWN) != 0u) move += 1;
    if (ks->main_dial != 0) move += (ks->main_dial > 0) ? 1 : -1;
    else if (ks->sub_dial != 0) move += (ks->sub_dial > 0) ? 1 : -1;

    if (move != 0) {
        int32_t next = (int32_t)ui->adv_focus + move;
        while (next < 0) next += 5;
        while (next >= 5) next -= 5;
        ui->adv_focus = (uint32_t)next;
        ui->adv_touch_armed = false;
        ui->dirty = true;
        uart_puts("NKNBOOT:UI adv_focus=");
        uart_putdec(ui->adv_focus);
        uart_puts("\n");
        return UI_ACTION_NONE;
    }

    if (ui->adv_focus == 0u && ((eff & KEY_LEFT) != 0u || (eff & KEY_RIGHT) != 0u)) {
        if (ui->adv_src_count > 1u) {
            if ((eff & KEY_LEFT) != 0u) {
                ui->adv_src_idx = (ui->adv_src_idx == 0u) ? (ui->adv_src_count - 1u) : (ui->adv_src_idx - 1u);
            } else {
                ui->adv_src_idx = (ui->adv_src_idx + 1u) % ui->adv_src_count;
            }
            ui_sync_adv_defaults_for_selected_src(ui);
            ui->adv_touch_armed = false;
            ui->dirty = true;
            uart_puts("NKNBOOT:UI adv_src=");
            uart_putdec(ui->adv_src_idx);
            uart_putc(' ');
            uart_puts(ui->adv_sources[ui->adv_src_idx].label);
            uart_puts("\n");
        }
        return UI_ACTION_NONE;
    }

    if ((eff & KEY_BACK_MASK) != 0u) {
        ui->adv_touch_armed = false;
        ui->home_touch_armed = false;
        ui->screen = UI_SCREEN_HOME;
        ui->dirty = true;
        return UI_ACTION_NONE;
    }

    if ((eff & KEY_CONFIRM_MASK) != 0u) {
        if (ui->adv_focus == 0u) {
            if (ui->adv_src_count > 1u) {
                ui->adv_src_idx = (ui->adv_src_idx + 1u) % ui->adv_src_count;
                ui_sync_adv_defaults_for_selected_src(ui);
                ui->dirty = true;
                uart_puts("NKNBOOT:UI adv_src=");
                uart_putdec(ui->adv_src_idx);
                uart_putc(' ');
                uart_puts(ui->adv_sources[ui->adv_src_idx].label);
                uart_puts("\n");
            }
        } else if (ui->adv_focus == 1u) {
            if (ui->adv_src_count > 0u && ui->adv_sources[ui->adv_src_idx].has_nor) {
                ui->adv_sel_nor = !ui->adv_sel_nor;
                ui->dirty = true;
            }
        } else if (ui->adv_focus == 2u) {
            if (ui->adv_src_count > 0u && ui->adv_sources[ui->adv_src_idx].has_nand) {
                ui->adv_sel_nand = !ui->adv_sel_nand;
                ui->dirty = true;
            }
        } else if (ui->adv_focus == 3u) {
            ui_open_adv_confirm(ui);
        } else {
            ui->adv_touch_armed = false;
            ui->home_touch_armed = false;
            ui->screen = UI_SCREEN_HOME;
            ui->dirty = true;
        }
        return UI_ACTION_NONE;
    }

    return UI_ACTION_NONE;
}

static camera_ui_action_t ui_activate_home_item(camera_ui_t *ui, uint32_t item) {
    ui->home_touch_armed = false;
    if (item == CAMERA_UI_HOME_NOBKP_IDX) {
        if (!ui->has_valid_backup) {
            ui->allow_no_backup = !ui->allow_no_backup;
            ui->dirty = true;
            uart_puts("NKNBOOT:UI allow_no_backup=");
            uart_putdec(ui->allow_no_backup ? 1u : 0u);
            uart_puts("\n");
            camera_ui_log(ui, ui->allow_no_backup ? UI_LOG_ERR : UI_LOG_WARN,
                          ui->allow_no_backup
                              ? "UNSAFE: Patching unlocked without valid backup"
                              : "No-backup patching locked");
        }
        return UI_ACTION_NONE;
    }

    if (ui_item_is_backup_locked(ui, item)) {
        uart_puts("NKNBOOT:UI locked_no_backup item=");
        uart_putdec(item);
        uart_puts("\n");
        camera_ui_log(ui, UI_LOG_ERR, "Valid Backup required");
        return UI_ACTION_NONE;
    }
    if (ui_item_is_disabled(ui, item)) {
        if (item == UI_MENU_BACKUP_PATCH || item == UI_MENU_UPGRADE_STUB) {
            char why[64];
            ui_format_patch_block_reason(ui, why, sizeof(why));
            uart_puts("NKNBOOT:UI blocked_compat item=");
            uart_putdec(item);
            uart_puts(" status=");
            uart_putdec(ui->fw_compat.desc_status);
            uart_puts("\n");
            camera_ui_log(ui, UI_LOG_ERR, why);
        } else if (item == UI_MENU_UNINSTALL_PATCH) {
            camera_ui_log(ui, UI_LOG_WARN, "Not patched");
        } else if (item == UI_MENU_ADV_RESTORE) {
            camera_ui_log(ui, UI_LOG_WARN, "Valid Backup required");
        } else if (item == UI_MENU_RESTORE_BIN) {
            camera_ui_log(ui, UI_LOG_WARN,
                          (ui->pkg_probe.pkg_count > 0u && ui->pkg_probe.matches_model && !ui->pkg_probe.has_key)
                              ? "Missing key.json on card root"
                              : "No Nikon .bin firmware on card root");
        }
        return UI_ACTION_NONE;
    }

    ui->selected = item;
    if (ui_item_needs_confirm(item)) {
        ui_open_home_confirm(ui, item);
        return UI_ACTION_NONE;
    }
    ui->confirm_from_adv = false;
    ui->confirm_item = item;
    return UI_ACTION_RUN_ITEM;
}

camera_ui_action_t camera_ui_handle_input(camera_ui_t *ui, const keypad_state_t *ks) {
    if (!ui || !ks) return UI_ACTION_NONE;

    if (ks->power_switch_known && !ks->power_switch_on) {
        return UI_ACTION_POWER_OFF;
    }

    if (ks->battery_known) {
        if (!ui->battery_known ||
            ui->battery_soc_from_fg != ks->battery_soc_from_fg ||
            ui->battery_dual_soc != ks->battery_dual_soc ||
            ui->battery_pct != ks->battery_pct ||
            ui->battery_type != ks->battery_type ||
            ui->battery_soh_pct != ks->battery_soh_pct ||
            ui->battery_temp_c != ks->battery_temp_c ||
            ui->battery_mv != ks->battery_mv ||
            ui->battery_err != ks->battery_err ||
            ui->external_power != ks->external_power ||
            ui->pd_charging != ks->pd_charging) {
            ui->battery_known       = true;
            ui->battery_soc_from_fg = ks->battery_soc_from_fg;
            ui->battery_dual_soc    = ks->battery_dual_soc;
            ui->battery_pct         = ks->battery_pct;
            ui->battery_type        = ks->battery_type;
            ui->battery_soh_pct     = ks->battery_soh_pct;
            ui->battery_temp_c      = ks->battery_temp_c;
            ui->battery_mv          = ks->battery_mv;
            ui->battery_err         = ks->battery_err;
            ui->external_power      = ks->external_power;
            ui->pd_charging         = ks->pd_charging;
            ui->dirty = true;
        }
    } else if (ui->battery_known && ks->packets_rx > 0u) {
        ui->battery_known = false;
        ui->battery_soc_from_fg = false;
        ui->dirty = true;
    }

    uint32_t W = display_is_ready() ? display_width() : DISPLAY_DEFAULT_WIDTH;
    uint32_t H = display_is_ready() ? display_height() : DISPLAY_DEFAULT_HEIGHT;
    ui_layout_t L;
    compute_ui_layout(ui, W, H, &L);

    if (ui->screen == UI_SCREEN_CONFIRM) {
        return handle_confirm_input(ui, ks, &L);
    }
    if (ui->screen == UI_SCREEN_ADV_RESTORE) {
        return handle_adv_restore_input(ui, ks, &L);
    }

    /* Home Screen: Two-step touch — first tap selects, second tap on same item enters */
    if (ks->touch_tapped) {
        uint16_t tx = ks->touch_x, ty = ks->touch_y;
        uint32_t hit = 0xFFFFFFFFu;
        if (L.show_red_bar && point_in_r(tx, ty, &L.red_bar)) {
            hit = CAMERA_UI_HOME_NOBKP_IDX;
        } else {
            for (uint32_t i = 0u; i < CAMERA_UI_MENU_COUNT; i++) {
                if (point_in_r(tx, ty, &L.tiles[i])) {
                    hit = i;
                    break;
                }
            }
        }
        if (hit != 0xFFFFFFFFu) {
            if (!ui->home_touch_armed || ui->selected != hit) {
                ui->selected = hit;
                ui->home_touch_armed = true;
                if (hit == CAMERA_UI_HOME_NOBKP_IDX) {
                    camera_ui_log(ui, UI_LOG_WARN,
                                  ui->allow_no_backup
                                      ? "Tap again to lock"
                                      : "Tap again to unlock (UNSAFE)");
                } else if (ui_item_is_backup_locked(ui, hit)) {
                    camera_ui_log(ui, UI_LOG_ERR, "Valid Backup required");
                } else if (ui_item_is_disabled(ui, hit)) {
                    if (hit == UI_MENU_BACKUP_PATCH || hit == UI_MENU_UPGRADE_STUB) {
                        char why[64];
                        ui_format_patch_block_reason(ui, why, sizeof(why));
                        camera_ui_log(ui, UI_LOG_ERR, why);
                    } else if (hit == UI_MENU_UNINSTALL_PATCH) {
                        camera_ui_log(ui, UI_LOG_WARN, "Not patched");
                    } else if (hit == UI_MENU_ADV_RESTORE) {
                        camera_ui_log(ui, UI_LOG_WARN, "Valid Backup required");
                    } else if (hit == UI_MENU_RESTORE_BIN) {
                        camera_ui_log(ui, UI_LOG_WARN,
                                      (ui->pkg_probe.pkg_count > 0u && ui->pkg_probe.matches_model && !ui->pkg_probe.has_key)
                                          ? "Missing key.json on card root"
                                          : "No Nikon .bin firmware on card root");
                    }
                } else {
                    camera_ui_log(ui, UI_LOG_INFO, "Selected - tap again to proceed");
                }
                return UI_ACTION_NONE;
            }
            return ui_activate_home_item(ui, hit);
        }
    }

    /* D-pad / Dial fallback (for QEMU / hardware buttons) */
    uint32_t max_items = L.show_red_bar ? (CAMERA_UI_MENU_COUNT + 1u) : CAMERA_UI_MENU_COUNT;
    int32_t move = 0;
    if ((ks->pressed & KEY_UP) != 0u) move -= 1;
    if ((ks->pressed & KEY_DOWN) != 0u) move += 1;
    if (ks->main_dial != 0) move += (ks->main_dial > 0) ? 1 : -1;
    else if (ks->sub_dial != 0) move += (ks->sub_dial > 0) ? 1 : -1;

    if (move != 0) {
        int32_t next = (int32_t)ui->selected + move;
        while (next < 0) next += (int32_t)max_items;
        while (next >= (int32_t)max_items) next -= (int32_t)max_items;
        ui->selected = (uint32_t)next;
        ui->home_touch_armed = false;
        ui->dirty = true;
        uart_puts("NKNBOOT:UI select=");
        uart_putdec(ui->selected);
        uart_puts("\n");
        return UI_ACTION_NONE;
    }

    if ((ks->pressed & (KEY_LEFT | KEY_RIGHT)) != 0u && ui->selected < 6u) {
        ui->selected ^= 1u;
        ui->home_touch_armed = false;
        ui->dirty = true;
        uart_puts("NKNBOOT:UI select=");
        uart_putdec(ui->selected);
        uart_puts("\n");
        return UI_ACTION_NONE;
    }

    if ((ks->pressed & KEY_BACK_MASK) != 0u) {
        return UI_ACTION_REFRESH;
    }

    if ((ks->pressed & KEY_CONFIRM_MASK) != 0u) {
        return ui_activate_home_item(ui, ui->selected);
    }

    return UI_ACTION_NONE;
}

/* ---- Live Progress Bridges & Execution ---- */

static void ui_bkp_progress_cb(const char *stage, uint32_t cur, uint32_t total, void *ctx) {
    camera_ui_t *ui = (camera_ui_t *)ctx;
    if (usb_dwc3_present()) usb_cdc_poll();
    camera_ui_set_progress(ui, stage, cur, total, UI_LOG_WARN);
}

static void ui_rec_progress_cb(const char *stage, uint32_t cur, uint32_t total, void *ctx) {
    camera_ui_t *ui = (camera_ui_t *)ctx;
    if (usb_dwc3_present()) usb_cdc_poll();
    camera_ui_set_progress(ui, stage, cur, total, UI_LOG_WARN);
}

static void ui_nand_progress_cb(const char *stage, uint32_t cur, uint32_t total, void *ctx) {
    camera_ui_t *ui = (camera_ui_t *)ctx;
    if (usb_dwc3_present()) usb_cdc_poll();
    camera_ui_set_progress(ui, stage, cur, total, UI_LOG_WARN);
}

static bool ui_ensure_card_and_nand(camera_ui_t *ui, bool need_nand) {
    if (!card_is_ready()) {
        if (card_init_and_mount() != NKNS_OK) {
            camera_ui_set_progress(ui, "Insert CFexpress or SD card first",
                                   0u, 100u, UI_LOG_ERR);
            camera_ui_refresh_telemetry(ui);
            return false;
        }
    }
    if (need_nand && !nand_is_ready()) {
        (void)nand_init_and_mount();
    }
    camera_ui_refresh_telemetry(ui);
    return true;
}

static int ui_run_backup(camera_ui_t *ui, uint32_t scope_mask, const char *title,
                         card_backup_result_t *out_bres) {
    char msg[72];
    strbuf_t sb;

    camera_ui_set_progress(ui, title, 2u, 100u, UI_LOG_INFO);
    if (!ui_ensure_card_and_nand(ui, (scope_mask & (CARD_BKP_NAND_PHYS | CARD_BKP_NAND_LOGICAL)) != 0u)) {
        return NKNS_ERR_NOT_READY;
    }

    card_backup_result_t bres;
    kmemset(&bres, 0, sizeof(bres));
    card_backup_set_progress_cb(ui_bkp_progress_cb, ui);
    int rc = card_backup_execute(scope_mask, 0u, 0u, &bres);
    card_backup_set_progress_cb(NULL, NULL);
    camera_ui_refresh_telemetry(ui);
    if (out_bres) *out_bres = bres;

    if (rc == NKNS_OK && bres.scope_done != 0u) {
        ui->boot_crc_valid = true;
        ui->boot_crc32 = bres.boot_crc32;
        ui->tail_crc32 = bres.tail_crc32;
        sb_init(&sb, msg, sizeof(msg));
        sb_puts(&sb, "Backup saved to NKNDUMP/DUMP");
        sb_putdec(&sb, bres.dump_slot);
        camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_OK);
        return NKNS_OK;
    }

    sb_init(&sb, msg, sizeof(msg));
    sb_puts(&sb, "Backup failed (err ");
    sb_putdec(&sb, (uint64_t)rc);
    sb_puts(&sb, ") - check card space");
    camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_ERR);
    return (rc != NKNS_OK) ? rc : NKNS_ERR_IO;
}

static void ui_run_backup_and_patch(camera_ui_t *ui) {
    char msg[72];
    strbuf_t sb;

    camera_ui_set_progress(ui, "Checking firmware and ML_STUB.TXT...", 2u, 100u, UI_LOG_INFO);
    if (!ui_ensure_card_and_nand(ui, true)) return;

    if (!ui->fw_compat.can_patch) {
        char why[64];
        recovery_log_preflight(&ui->fw_compat);
        ui_format_patch_block_reason(ui, why, sizeof(why));
        camera_ui_set_progress(ui, why, 0u, 100u, UI_LOG_ERR);
        return;
    }

    card_backup_result_t bres;
    int brc = ui_run_backup(ui, CARD_BKP_ALL, "Step 1/2: Saving full backup...", &bres);
    if (brc != NKNS_OK) {
        camera_ui_set_progress(ui, "Backup failed - camera flash unchanged",
                               100u, 100u, UI_LOG_ERR);
        uart_puts("NKNBOOT:UI backup_patch_aborted brc=");
        uart_putdec((uint64_t)brc);
        uart_puts("\n");
        return;
    }

    recovery_result_t rres;
    kmemset(&rres, 0, sizeof(rres));
    recovery_set_progress_cb(ui_rec_progress_cb, ui);
    int rrc = recovery_install_stub_from_card(ui->fw_compat.active_desc.stub_file, NULL, &rres);
    recovery_set_progress_cb(NULL, NULL);
    camera_ui_refresh_telemetry(ui);

    if (rrc == NKNS_OK) {
        ui->boot_crc_valid = true;
        ui->boot_crc32 = rres.boot_crc_after;
        ui->tail_crc32 = rres.tail_crc_after;
        sb_init(&sb, msg, sizeof(msg));
        sb_puts(&sb, "Backup (DUMP");
        sb_putdec(&sb, bres.dump_slot);
        sb_puts(&sb, ") & patch installed. Safe to exit.");
        camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_OK);
        uart_puts("NKNBOOT:UI backup_patch_ok slot=");
        uart_putdec(bres.dump_slot);
        uart_puts(" units=");
        uart_putdec(rres.units_written);
        uart_puts(" boot_crc=0x");
        uart_puthex32(rres.boot_crc_after);
        uart_puts(" tail_crc=0x");
        uart_puthex32(rres.tail_crc_after);
        uart_puts("\n");
    } else {
        sb_init(&sb, msg, sizeof(msg));
        sb_puts(&sb, "Patch failed (err ");
        sb_putdec(&sb, (uint64_t)rrc);
        sb_puts(&sb, ") - backup saved");
        camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_ERR);
    }
}

static void ui_run_upgrade_stub(camera_ui_t *ui) {
    char msg[72];
    strbuf_t sb;

    if (ui_item_is_backup_locked(ui, UI_MENU_UPGRADE_STUB)) {
        camera_ui_set_progress(ui, "Valid Backup required", 0u, 100u, UI_LOG_ERR);
        return;
    }
    camera_ui_set_progress(ui, "Checking ML_STUB.TXT...", 5u, 100u, UI_LOG_WARN);
    if (!ui_ensure_card_and_nand(ui, false)) return;

    if (!ui->fw_compat.can_patch) {
        char why[64];
        recovery_log_preflight(&ui->fw_compat);
        ui_format_patch_block_reason(ui, why, sizeof(why));
        camera_ui_set_progress(ui, why, 0u, 100u, UI_LOG_ERR);
        return;
    }

    recovery_result_t rres;
    kmemset(&rres, 0, sizeof(rres));
    recovery_set_progress_cb(ui_rec_progress_cb, ui);
    int rrc = recovery_install_stub_from_card(ui->fw_compat.active_desc.stub_file, NULL, &rres);
    recovery_set_progress_cb(NULL, NULL);
    camera_ui_refresh_telemetry(ui);

    if (rrc == NKNS_OK) {
        ui->boot_crc_valid = true;
        ui->boot_crc32 = rres.boot_crc_after;
        ui->tail_crc32 = rres.tail_crc_after;
        camera_ui_set_progress(ui,
                               (rres.units_written == 1u)
                                   ? "Bootloader updated and verified. Safe to exit."
                                   : "Bootloader installed and verified. Safe to exit.",
                               100u, 100u, UI_LOG_OK);
        uart_puts("NKNBOOT:UI upgrade_stub_ok units=");
        uart_putdec(rres.units_written);
        uart_puts(" bytes=");
        uart_putdec(rres.bytes_written);
        uart_puts(" boot_crc=0x");
        uart_puthex32(rres.boot_crc_after);
        uart_puts(" tail_crc=0x");
        uart_puthex32(rres.tail_crc_after);
        uart_puts("\n");
    } else {
        sb_init(&sb, msg, sizeof(msg));
        sb_puts(&sb, "Bootloader update failed (err ");
        sb_putdec(&sb, (uint64_t)rrc);
        sb_putc(&sb, ')');
        camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_ERR);
    }
}

static void ui_run_uninstall_patch(camera_ui_t *ui) {
    char msg[72];
    strbuf_t sb;

    if (ui_item_is_backup_locked(ui, UI_MENU_UNINSTALL_PATCH)) {
        camera_ui_set_progress(ui, "Valid Backup required", 0u, 100u, UI_LOG_ERR);
        return;
    }

    camera_ui_set_progress(ui, "Restoring stock firmware...", 5u, 100u, UI_LOG_WARN);
    recovery_result_t rres;
    kmemset(&rres, 0, sizeof(rres));
    recovery_set_progress_cb(ui_rec_progress_cb, ui);
    int rc = recovery_uninstall_stub(&rres);
    recovery_set_progress_cb(NULL, NULL);
    camera_ui_refresh_telemetry(ui);

    if (rc == NKNS_OK) {
        ui->boot_crc_valid = true;
        ui->boot_crc32 = rres.boot_crc_after;
        ui->tail_crc32 = rres.tail_crc_after;
        camera_ui_set_progress(ui, "Stock firmware restored. Safe to exit.",
                               100u, 100u, UI_LOG_OK);
        uart_puts("NKNBOOT:UI uninstall_patch_ok units=");
        uart_putdec(rres.units_written);
        uart_puts(" boot_crc=0x");
        uart_puthex32(rres.boot_crc_after);
        uart_puts(" tail_crc=0x");
        uart_puthex32(rres.tail_crc_after);
        uart_puts("\n");
    } else {
        sb_init(&sb, msg, sizeof(msg));
        sb_puts(&sb, "Uninstall failed (err ");
        sb_putdec(&sb, (uint64_t)rc);
        sb_putc(&sb, ')');
        camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_ERR);
    }
}

static void ui_run_adv_restore_exec(camera_ui_t *ui) {
    if (ui->adv_src_count == 0u || ui->adv_src_idx >= ui->adv_src_count) {
        camera_ui_set_progress(ui, "No backup selected", 0u, 100u, UI_LOG_ERR);
        return;
    }
    camera_ui_adv_src_t src = ui->adv_sources[ui->adv_src_idx];
    bool do_nor = ui->adv_sel_nor && src.has_nor;
    bool do_nand = ui->adv_sel_nand && src.has_nand;
    if (!do_nor && !do_nand) {
        camera_ui_set_progress(ui, "Select NOR or NAND first", 0u, 100u, UI_LOG_WARN);
        return;
    }

    char msg[72];
    strbuf_t sb;
    uint32_t nor_units = 0u;
    uint32_t nand_pages = 0u;

    if (do_nor) {
        recovery_result_t rres;
        kmemset(&rres, 0, sizeof(rres));
        recovery_set_progress_cb(ui_rec_progress_cb, ui);
        int rc = recovery_flash_eg_from_dir(src.dir_clus, src.nor_file, NULL, true, &rres);
        recovery_set_progress_cb(NULL, NULL);
        if (rc != NKNS_OK) {
            sb_init(&sb, msg, sizeof(msg));
            sb_puts(&sb, "NOR restore failed (err ");
            sb_putdec(&sb, (uint64_t)rc);
            sb_putc(&sb, ')');
            camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_ERR);
            camera_ui_refresh_telemetry(ui);
            return;
        }
        nor_units = rres.units_written;
        ui->boot_crc_valid = true;
        ui->boot_crc32 = rres.boot_crc_after;
        ui->tail_crc32 = rres.tail_crc_after;
    }

    if (do_nand) {
        nand_restore_result_t nres;
        kmemset(&nres, 0, sizeof(nres));
        int rc = nand_restore_nisi_from_file(src.dir_clus, src.nand_file,
                                             ui_nand_progress_cb, ui, &nres);
        if (rc != NKNS_OK) {
            sb_init(&sb, msg, sizeof(msg));
            sb_puts(&sb, "NAND restore failed (err ");
            sb_putdec(&sb, (uint64_t)rc);
            sb_putc(&sb, ')');
            camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_ERR);
            camera_ui_refresh_telemetry(ui);
            return;
        }
        nand_pages = nres.pages_written;
    }

    camera_ui_refresh_telemetry(ui);
    camera_ui_set_progress(ui, "Restore complete and verified. Safe to exit.",
                           100u, 100u, UI_LOG_OK);
    uart_puts("NKNBOOT:UI adv_restore_ok src=");
    uart_puts(src.label);
    uart_puts(" nor=");
    uart_putdec(do_nor ? 1u : 0u);
    uart_puts(" nor_units=");
    uart_putdec(nor_units);
    uart_puts(" nand=");
    uart_putdec(do_nand ? 1u : 0u);
    uart_puts(" nand_pages=");
    uart_putdec(nand_pages);
    uart_puts("\n");
}

camera_ui_exec_t camera_ui_execute_item(camera_ui_t *ui, camera_ui_item_t item) {
    if (!ui) return UI_EXEC_CONTINUE;

    uart_puts("NKNBOOT:UI exec=");
    uart_putdec((uint64_t)item);
    uart_puts("\n");

    char msg[72];
    strbuf_t sb;

    switch (item) {
    case UI_MENU_BACKUP_PATCH:
        ui_run_backup_and_patch(ui);
        return UI_EXEC_CONTINUE;

    case UI_MENU_UPGRADE_STUB:
        ui_run_upgrade_stub(ui);
        return UI_EXEC_CONTINUE;

    case UI_MENU_UNINSTALL_PATCH:
        ui_run_uninstall_patch(ui);
        return UI_EXEC_CONTINUE;

    case UI_MENU_BACKUP_ONLY: {
        card_backup_result_t bres;
        if (ui_run_backup(ui, CARD_BKP_ALL, "Backing up camera (NOR + NAND)...", &bres) == NKNS_OK) {
            uart_puts("NKNBOOT:UI backup_only_ok slot=");
            uart_putdec(bres.dump_slot);
            uart_puts(" nor=");
            uart_putdec(bres.nor_bytes);
            uart_puts(" nand_log=");
            uart_putdec(bres.nand_log_pages);
            uart_puts("\n");
        }
        return UI_EXEC_CONTINUE;
    }

    case UI_MENU_RESTORE_BIN:
        camera_ui_set_progress(ui, "Checking official firmware .bin on root...", 10u, 100u, UI_LOG_WARN);
        if (!ui_ensure_card_and_nand(ui, false)) return UI_EXEC_CONTINUE;
        {
            recovery_result_t rres;
            kmemset(&rres, 0, sizeof(rres));
            int rc = NKNS_OK;
            recovery_set_progress_cb(ui_rec_progress_cb, ui);
            if (ui->pkg_probe.pkg_count > 0u && ui->pkg_probe.matches_model && ui->pkg_probe.has_key) {
                rc = recovery_flash_official_pkg(ui->pkg_probe.pkg_name, NULL, &rres);
            } else {
                rres.attempted = false;
            }
            recovery_set_progress_cb(NULL, NULL);
            camera_ui_refresh_telemetry(ui);

            if (!rres.attempted) {
                camera_ui_set_progress(ui, "No official .bin + key.json on card root.",
                                       0u, 100u, UI_LOG_WARN);
            } else if (rc == NKNS_OK) {
                ui->boot_crc_valid = true;
                ui->boot_crc32 = rres.boot_crc_after;
                ui->tail_crc32 = rres.tail_crc_after;
                camera_ui_set_progress(ui, "Firmware restored and verified. Safe to exit.",
                                       100u, 100u, UI_LOG_OK);
            } else {
                sb_init(&sb, msg, sizeof(msg));
                sb_puts(&sb, "Firmware restore failed (err ");
                sb_putdec(&sb, (uint64_t)rc);
                sb_putc(&sb, ')');
                camera_ui_set_progress(ui, msg, 100u, 100u, UI_LOG_ERR);
            }
        }
        return UI_EXEC_CONTINUE;

    case UI_MENU_ADV_RESTORE:
        if (!card_is_ready()) (void)card_init_and_mount();
        if (!nand_is_ready()) (void)nand_init_and_mount();
        camera_ui_refresh_telemetry(ui);
        camera_ui_scan_adv_sources(ui);
        if (!ui->has_valid_backup || ui->adv_src_count == 0u) {
            camera_ui_set_progress(ui, "Valid Backup required", 0u, 100u, UI_LOG_WARN);
            return UI_EXEC_CONTINUE;
        }
        ui->screen = UI_SCREEN_ADV_RESTORE;
        ui->adv_focus = 0u;
        ui->adv_touch_armed = false;
        ui->dirty = true;
        uart_puts("NKNBOOT:UI screen=adv_restore srcs=");
        uart_putdec(ui->adv_src_count);
        uart_puts("\n");
        return UI_EXEC_CONTINUE;

    case UI_MENU_EXIT_REBOOT:
        camera_ui_set_progress(ui, "Exiting Recovery Mode...", 100u, 100u, UI_LOG_WARN);
        return UI_EXEC_POWER_OFF;

    default:
        return UI_EXEC_CONTINUE;
    }
}

camera_ui_exec_t camera_ui_execute_current(camera_ui_t *ui) {
    if (!ui) return UI_EXEC_CONTINUE;
    if (ui->confirm_from_adv) {
        ui->confirm_from_adv = false;
        ui_run_adv_restore_exec(ui);
        return UI_EXEC_CONTINUE;
    }
    return camera_ui_execute_item(ui, (camera_ui_item_t)ui->confirm_item);
}

camera_ui_exec_t camera_ui_run_loop(camera_ui_t *ui, uint32_t max_idle_ms) {
    if (!ui) return UI_EXEC_CONTINUE;

    camera_ui_render(ui);

    uint64_t freq = arch_cntfrq();
    uint64_t last_activity = arch_cntpct();
    uint64_t last_refresh = last_activity;
    uint64_t idle_limit = (max_idle_ms > 0u)
                              ? ((freq / 1000ULL) * (uint64_t)max_idle_ms)
                              : 0ULL;
    uint64_t refresh_period = freq / 2ULL;

    for (;;) {
        if (usb_dwc3_present()) {
            usb_cdc_poll();
        }

        if (power_poll_switch_off()) {
            camera_ui_set_progress(ui, "Power switch OFF - clean shutdown...",
                                   100u, 100u, UI_LOG_WARN);
            return UI_EXEC_POWER_OFF;
        }

        keypad_state_t ks;
        keypad_poll(&ks);

        camera_ui_action_t act = camera_ui_handle_input(ui, &ks);
        if (act != UI_ACTION_NONE || ks.pressed != 0u ||
            ks.touch_tapped || ks.main_dial != 0 || ks.sub_dial != 0) {
            last_activity = arch_cntpct();
        }

        if (act == UI_ACTION_POWER_OFF) {
            camera_ui_set_progress(ui, "Power switch OFF - clean shutdown...",
                                   100u, 100u, UI_LOG_WARN);
            return UI_EXEC_POWER_OFF;
        } else if (act == UI_ACTION_REFRESH) {
            if (!card_is_ready()) (void)card_init_and_mount();
            if (!nand_is_ready()) (void)nand_init_and_mount();
            camera_ui_refresh_telemetry(ui);
            camera_ui_log(ui, UI_LOG_INFO, "Card refreshed");
        } else if (act == UI_ACTION_RUN_ITEM) {
            camera_ui_exec_t ex = camera_ui_execute_current(ui);
            if (ex != UI_EXEC_CONTINUE) {
                return ex;
            }
            last_activity = arch_cntpct();
        }

        uint64_t now = arch_cntpct();
        if ((now - last_refresh) >= refresh_period) {
            last_refresh = now;
            bool now_usb = usb_cdc_is_ready();
            bool now_saw = usb_cdc_saw_host();
            if (now_usb != ui->usb_configured || now_saw != ui->usb_saw_host) {
                camera_ui_refresh_telemetry(ui);
            }
        }

        if (ui->dirty) {
            camera_ui_render(ui);
        }

        if (idle_limit > 0ULL && (now - last_activity) >= idle_limit) {
            return UI_EXEC_CONTINUE;
        }

        delay_us(5000u);
    }
}
