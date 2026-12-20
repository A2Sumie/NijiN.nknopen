/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Streams NAND physical/logical images and NOR flash directly into numbered,
 * non-overwriting 0:/NKNDUMP/DUMPxxxx/ directories on the mounted FAT32/exFAT
 * card, supporting multi-copy physical NAND passes (NAND_COPIES=1..8), dynamic
 * NOR/NAND geometry telemetry, fault isolation (NOR quirks never skip NAND),
 * and append-only 0:/NKNDUMP/INDEX.LOG summaries.
 * Supports both online NKNS CARD_BACKUP (0x0042) and zero-USB NKNBKP.TXT boot.
 */

#include "backup_card.h"
#include "sdhci_fat32.h"
#include "snor.h"
#include "nand.h"
#include "crypto.h"
#include "usb_dwc3.h"

static uint8_t g_bkp_io_buf[65536] __attribute__((aligned(64))); /* 64 KiB staging buffer matching NVMe DMA max */
static char    g_bkp_log[4096];
static size_t  g_bkp_log_len;
static card_backup_progress_fn g_bkp_prog_cb;
static void   *g_bkp_prog_ctx;

void card_backup_set_progress_cb(card_backup_progress_fn cb, void *ctx) {
    g_bkp_prog_cb = cb;
    g_bkp_prog_ctx = ctx;
}

static void bkp_emit_progress(const char *stage, uint32_t cur, uint32_t total) {
    if (g_bkp_prog_cb) {
        g_bkp_prog_cb(stage, cur, total, g_bkp_prog_ctx);
    }
}

static void log_reset(void) {
    g_bkp_log_len = 0u;
    g_bkp_log[0] = '\0';
}

static void log_puts(const char *s) {
    while (s && *s && g_bkp_log_len + 1u < sizeof(g_bkp_log)) {
        g_bkp_log[g_bkp_log_len++] = *s++;
    }
    g_bkp_log[g_bkp_log_len] = '\0';
}

static void log_put_hex8(uint8_t v) {
    static const char hx[] = "0123456789abcdef";
    char s[3];
    s[0] = hx[(v >> 4) & 0xFu];
    s[1] = hx[v & 0xFu];
    s[2] = '\0';
    log_puts(s);
}

static void log_put_hex32(uint32_t v) {
    for (int i = 24; i >= 0; i -= 8) {
        log_put_hex8((uint8_t)(v >> i));
    }
}

static void log_put_u64(uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0ULL) {
        log_puts("0");
        return;
    }
    while (v > 0ULL && n < (int)sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0) {
        char c[2] = { tmp[--n], '\0' };
        log_puts(c);
    }
}

static void fmt_dump_slot_name(uint32_t slot, char out[12]) {
    out[0] = 'D';
    out[1] = 'U';
    out[2] = 'M';
    out[3] = 'P';
    out[4] = (char)('0' + (slot / 1000u) % 10u);
    out[5] = (char)('0' + (slot / 100u) % 10u);
    out[6] = (char)('0' + (slot / 10u) % 10u);
    out[7] = (char)('0' + (slot % 10u));
    out[8] = '\0';
}

static void fmt_nand_phys_name(uint32_t copy_idx, char out[16]) {
    if (copy_idx <= 1u) {
        kmemcpy(out, "NAND_PHY.BIN", 13u);
        return;
    }
    out[0] = 'N'; out[1] = 'A'; out[2] = 'N'; out[3] = 'D';
    out[4] = (char)('0' + (copy_idx % 10u));
    out[5] = '_'; out[6] = 'P'; out[7] = 'H';
    out[8] = '.'; out[9] = 'B'; out[10] = 'I'; out[11] = 'N';
    out[12] = '\0';
}

static char up_ch(char c) {
    return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
}

static uint32_t parse_dump_slot_dir(const char *name) {
    if (!name || up_ch(name[0]) != 'D' || up_ch(name[1]) != 'U' ||
        up_ch(name[2]) != 'M' || up_ch(name[3]) != 'P') {
        return 0u;
    }
    uint32_t v = 0u;
    for (uint32_t i = 4u; i < 8u; i++) {
        if (name[i] < '0' || name[i] > '9') {
            return 0u;
        }
        v = v * 10u + (uint32_t)(name[i] - '0');
    }
    return (name[8] == '\0') ? v : 0u;
}

typedef struct {
    uint32_t max_slot;
} slot_scan_ctx_t;

static bool slot_scan_cb(const fat32_root_entry_t *ent, void *ctx) {
    slot_scan_ctx_t *sc = (slot_scan_ctx_t *)ctx;
    uint32_t n = parse_dump_slot_dir(ent->name);
    if (n == 0u) {
        n = parse_dump_slot_dir(ent->short83);
    }
    if (n > sc->max_slot) {
        sc->max_slot = n;
    }
    return true;
}

static int alloc_next_dump_dir(uint32_t *out_nkndump_clus,
                               uint32_t *out_slot_num,
                               uint32_t *out_slot_clus) {
    uint32_t root_clus = fat32_root_cluster();
    if (root_clus < 2u) {
        return NKNS_ERR_NOT_READY;
    }
    uint32_t nkndump_clus = 0u;
    int rc = fat32_mkdir_in(root_clus, "NKNDUMP", &nkndump_clus);
    if (rc != NKNS_OK || nkndump_clus < 2u) {
        return rc ? rc : NKNS_ERR_IO;
    }

    slot_scan_ctx_t sc;
    sc.max_slot = 0u;
    (void)fat32_enum_dir(nkndump_clus, true, slot_scan_cb, &sc);

    for (uint32_t slot = sc.max_slot + 1u; slot <= 9999u; slot++) {
        char dname[12];
        fmt_dump_slot_name(slot, dname);
        uint32_t existing = 0u;
        if (fat32_find_subdir(nkndump_clus, dname, &existing) == NKNS_OK) {
            continue;
        }
        uint32_t sclus = 0u;
        rc = fat32_mkdir_in(nkndump_clus, dname, &sclus);
        if (rc != NKNS_OK || sclus < 2u) {
            return rc ? rc : NKNS_ERR_IO;
        }
        *out_nkndump_clus = nkndump_clus;
        *out_slot_num = slot;
        *out_slot_clus = sclus;
        return NKNS_OK;
    }
    return NKNS_ERR_IO;
}

static uint8_t read_live_sapp_disc(void) {
    uint32_t w = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_SAPP_LOAD_ADDR + 0x1524ULL, &w, &fi) == 0) {
        return (uint8_t)((w >> 8) & 0xFFu);
    }
    return (uint8_t)NKN_MODEL_DISC;
}

static int dump_nand_phys_pass(uint32_t dir_clus,
                               const char *file_name,
                               uint32_t max_pages,
                               uint32_t *out_pages,
                               uint32_t *out_bytes_per_page,
                               uint32_t *out_crc32) {
    uint32_t page_bytes = nand_page_size();
    uint32_t oob_bytes  = nand_oob_size();
    uint32_t ppb        = nand_ppb();
    uint32_t stride     = page_bytes + oob_bytes;
    if (stride == 0u || stride > NAND_MAX_PAGE_SIZE) {
        return NKNS_ERR_BAD_ARG;
    }

    uint32_t total = nand_total_blocks() * ppb;
    if (max_pages > 0u && max_pages < total) {
        total = max_pages;
    }
    if (total == 0u) {
        return NKNS_ERR_NOT_READY;
    }

    fat32_write_file_t wf;
    int rc = fat32_create_in_dir(dir_clus, file_name, &wf);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint32_t crc = 0u;

    uint8_t page[NAND_MAX_PAGE_SIZE];
    uint32_t buf_used = 0u;
    bool led_on = true;

    for (uint32_t p = 0; p < total; p++) {
        rc = nand_read_phys_ex(p, page, page_bytes, page + page_bytes, oob_bytes);
        if (rc != NKNS_OK) {
            (void)fat32_close(&wf);
            return rc;
        }
        crc = crc32_update(crc, page, stride);

        /* Pack into 64 KiB staging buffer for full-DMA multi-sector card bursts. */
        uint32_t off = 0u;
        while (off < stride) {
            uint32_t space = (uint32_t)sizeof(g_bkp_io_buf) - buf_used;
            uint32_t take = stride - off;
            if (take > space) {
                take = space;
            }
            kmemcpy(g_bkp_io_buf + buf_used, page + off, take);
            buf_used += take;
            off += take;
            if (buf_used == (uint32_t)sizeof(g_bkp_io_buf)) {
                rc = fat32_write(&wf, g_bkp_io_buf, buf_used);
                if (rc != NKNS_OK) {
                    (void)fat32_close(&wf);
                    return rc;
                }
                buf_used = 0u;
            }
        }

        if ((p & 127u) == 0u) {
            if (usb_dwc3_present()) {
                usb_cdc_poll();
            }
            if ((p & 511u) == 0u) {
                led_on = !led_on;
                led_set(led_on);
                bkp_emit_progress("Backing up NAND (raw)...", p, total);
            }
        }
    }
    bkp_emit_progress("Backing up NAND (raw)...", total, total);

    if (buf_used > 0u) {
        rc = fat32_write(&wf, g_bkp_io_buf, buf_used);
        if (rc != NKNS_OK) {
            (void)fat32_close(&wf);
            return rc;
        }
    }
    rc = fat32_close(&wf);
    if (rc != NKNS_OK) {
        return rc;
    }

    if (out_pages) *out_pages = total;
    if (out_bytes_per_page) *out_bytes_per_page = stride;
    if (out_crc32) *out_crc32 = crc;
    return NKNS_OK;
}

static int dump_nand_logical_to_dir(uint32_t dir_clus,
                                    uint32_t max_pages,
                                    uint32_t *out_pages,
                                    uint32_t *out_crc32) {
    if (!nand_is_ready()) {
        return NKNS_ERR_NOT_READY;
    }
    nand_info_t ni;
    nand_get_info(&ni);
    uint32_t total = (ni.mapped_pages > 0u) ? ni.mapped_pages : ni.logical_pages;
    if (max_pages > 0u && max_pages < total) {
        total = max_pages;
    }
    if (total == 0u) {
        return NKNS_ERR_NOT_READY;
    }

    fat32_write_file_t wf;
    int rc = fat32_create_in_dir(dir_clus, "NAND_LOG.BIN", &wf);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint32_t crc = 0u;

    uint32_t buf_used = 0u;
    bool led_on = true;

    for (uint32_t lpn = 0; lpn < total; lpn++) {
        rc = nand_read_logical(lpn, g_bkp_io_buf + buf_used);
        if (rc != NKNS_OK) {
            (void)fat32_close(&wf);
            return rc;
        }
        crc = crc32_update(crc, g_bkp_io_buf + buf_used, NAND_MAIN_SIZE);
        buf_used += NAND_MAIN_SIZE;

        if (buf_used >= (uint32_t)sizeof(g_bkp_io_buf)) {
            rc = fat32_write(&wf, g_bkp_io_buf, buf_used);
            if (rc != NKNS_OK) {
                (void)fat32_close(&wf);
                return rc;
            }
            buf_used = 0u;
        }
        if ((lpn & 127u) == 0u) {
            if (usb_dwc3_present()) {
                usb_cdc_poll();
            }
            if ((lpn & 511u) == 0u) {
                led_on = !led_on;
                led_set(led_on);
                bkp_emit_progress("Backing up NAND (logical)...", lpn, total);
            }
        }
    }
    bkp_emit_progress("Backing up NAND (logical)...", total, total);

    if (buf_used > 0u) {
        rc = fat32_write(&wf, g_bkp_io_buf, buf_used);
        if (rc != NKNS_OK) {
            (void)fat32_close(&wf);
            return rc;
        }
    }
    rc = fat32_close(&wf);
    if (rc != NKNS_OK) {
        return rc;
    }

    if (out_pages) *out_pages = total;
    if (out_crc32) *out_crc32 = crc;
    return NKNS_OK;
}

static int dump_nor_to_dir(uint32_t dir_clus,
                           uint32_t max_bytes,
                           uint32_t *out_bytes,
                           uint32_t *out_crc32) {
    uint32_t total = snor_detected_size();
    if (max_bytes > 0u && max_bytes < total) {
        total = max_bytes;
    }

    fat32_write_file_t wf;
    int rc = fat32_create_in_dir(dir_clus, "NOR_FULL.BIN", &wf);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint32_t crc = 0u;

    uint32_t done = 0u;
    bool led_on = true;
    while (done < total) {
        uint32_t chunk = total - done;
        if (chunk > (uint32_t)sizeof(g_bkp_io_buf)) {
            chunk = (uint32_t)sizeof(g_bkp_io_buf);
        }
        rc = snor_read(done, g_bkp_io_buf, chunk);
        if (rc != NKNS_OK) {
            (void)fat32_close(&wf);
            return rc;
        }
        crc = crc32_update(crc, g_bkp_io_buf, chunk);

        rc = fat32_write(&wf, g_bkp_io_buf, chunk);
        if (rc != NKNS_OK) {
            (void)fat32_close(&wf);
            return rc;
        }
        done += chunk;

        if ((done & 0x3FFFFu) == 0u && usb_dwc3_present()) {
            usb_cdc_poll();
        }
        if ((done & 0xFFFFFu) == 0u) {
            led_on = !led_on;
            led_set(led_on);
            bkp_emit_progress("Backing up NOR flash...", done, total);
        }
    }
    bkp_emit_progress("Backing up NOR flash...", total, total);

    rc = fat32_close(&wf);
    if (rc != NKNS_OK) {
        return rc;
    }

    if (out_bytes) *out_bytes = total;
    if (out_crc32) *out_crc32 = crc;
    return NKNS_OK;
}

static void append_index_entry(uint32_t nkndump_clus,
                               uint32_t slot_num,
                               uint8_t live_disc,
                               const card_backup_result_t *res,
                               uint32_t nand_copies_req,
                               const char *status_label) {
    char prev[15872];
    uint32_t prev_len = 0u;
    fat32_file_t rf;
    if (fat32_open_in_dir(nkndump_clus, "INDEX.LOG", &rf) == NKNS_OK && rf.file_size > 0u) {
        uint32_t to_read = rf.file_size;
        if (to_read > sizeof(prev) - 512u) {
            to_read = sizeof(prev) - 512u;
        }
        (void)fat32_read(&rf, prev, to_read, &prev_len);
    }

    /* Build one summary line into g_bkp_log? Keep g_bkp_log intact; format into line[]. */
    char saved[256];
    char dname[12];
    fmt_dump_slot_name(slot_num, dname);

    size_t saved_len = g_bkp_log_len;
    size_t cap_save = (saved_len < sizeof(saved)) ? saved_len : sizeof(saved);
    (void)cap_save;

    /* Temporarily reuse tail of prev buffer to compose the 1-line summary. */
    char *line = prev + prev_len;
    uint32_t lcap = (uint32_t)(sizeof(prev) - prev_len);
    uint32_t ln = 0u;

#define IDX_PUTS(s) do { const char *_p = (s); while (_p && *_p && ln + 1u < lcap) line[ln++] = *_p++; } while (0)
#define IDX_HEX8(v) do { static const char _h[] = "0123456789abcdef"; \
    if (ln + 2u < lcap) { line[ln++] = _h[((v)>>4)&0xFu]; line[ln++] = _h[(v)&0xFu]; } } while (0)
#define IDX_U64(v) do { char _t[24]; int _n = 0; uint64_t _x = (v); \
    if (!_x) _t[_n++] = '0'; else while (_x && _n < 24) { _t[_n++] = (char)('0' + (_x % 10ULL)); _x /= 10ULL; } \
    while (_n > 0 && ln + 1u < lcap) line[ln++] = _t[--_n]; } while (0)

    IDX_PUTS(dname);
    IDX_PUTS(" MODEL=" NKN_MODEL_NAME " DISC=0x");
    IDX_HEX8(live_disc);
    IDX_PUTS(" NOR=");
    IDX_U64(res->nor_bytes);
    IDX_PUTS(" NAND=");
    IDX_U64(res->nand_phys_pages);
    IDX_PUTS(" COPIES=");
    IDX_U64(res->nand_copies_done);
    IDX_PUTS("/");
    IDX_U64(nand_copies_req);
    IDX_PUTS(" MATCH=");
    IDX_U64(res->nand_all_match);
    IDX_PUTS(" STATUS=");
    IDX_PUTS(status_label);
    IDX_PUTS("\n");

#undef IDX_PUTS
#undef IDX_HEX8
#undef IDX_U64
    (void)saved;

    fat32_write_file_t wf;
    if (fat32_create_in_dir(nkndump_clus, "INDEX.LOG", &wf) == NKNS_OK) {
        (void)fat32_write(&wf, prev, prev_len + ln);
        (void)fat32_close(&wf);
    }
}

int card_backup_execute_ex(uint32_t scope_mask,
                           uint32_t max_nor_bytes,
                           uint32_t max_nand_pages,
                           uint32_t nand_copies,
                           const char *req_model,
                           card_backup_result_t *out) {
    card_backup_result_t res;
    kmemset(&res, 0, sizeof(res));

    if ((scope_mask & CARD_BKP_ALL) == 0u) {
        res.status = NKNS_ERR_BAD_ARG;
        if (out) *out = res;
        return NKNS_ERR_BAD_ARG;
    }
    if (nand_copies == 0u) {
        nand_copies = 1u;
    }
    if (nand_copies > CARD_BKP_MAX_COPIES) {
        nand_copies = CARD_BKP_MAX_COPIES;
    }

    if (!card_is_ready()) {
        (void)card_init_and_mount();
    }
    if (!card_is_ready()) {
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }

    if ((scope_mask & (CARD_BKP_NAND_PHYS | CARD_BKP_NAND_LOGICAL)) != 0u && !nand_hw_is_ready()) {
        (void)nand_init_and_mount();
    }

    uint32_t nkndump_clus = 0u, slot_num = 0u, slot_clus = 0u;
    int dir_rc = alloc_next_dump_dir(&nkndump_clus, &slot_num, &slot_clus);
    if (dir_rc != NKNS_OK) {
        res.status = (uint32_t)dir_rc;
        if (out) *out = res;
        return dir_rc;
    }
    res.dump_slot = slot_num;

    uint8_t live_disc = read_live_sapp_disc();
    uint64_t midr = 0ULL, mpidr = 0ULL;
    __asm__ volatile("mrs %0, midr_el1" : "=r"(midr));
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));

    (void)snor_crc32(0u, SC2007_SNOR_BOOT_END, &res.boot_crc32);
    (void)snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &res.tail_crc32);

    char dname[12];
    fmt_dump_slot_name(slot_num, dname);

    log_reset();
    log_puts("NKNOPEN_CARD_BACKUP=2\n");
    log_puts("DUMP_DIR=0:/NKNDUMP/");
    log_puts(dname);
    log_puts("\nMODEL=" NKN_MODEL_NAME);
    if (req_model && req_model[0]) {
        log_puts(" REQ_MODEL=");
        log_puts(req_model);
    }
    log_puts("\nBUILD_TAG=" NKN_BUILD_TAG "\n");
    log_puts("DISC=0x");
    log_put_hex8(live_disc);
    log_puts(" MIDR=0x");
    log_put_hex32((uint32_t)midr);
    log_puts(" MPIDR=0x");
    log_put_hex32((uint32_t)mpidr);
    log_puts("\n");

    card_info_t ci;
    card_get_info(&ci);
    log_puts("CARD_BACKEND=");
    log_puts(ci.backend == CARD_BACKEND_NVME_CFE ? "CFE_NVME" : "SDHCI");
    log_puts(" CARD_FS=");
    log_puts(ci.fs_type == CARD_FS_EXFAT ? "EXFAT" : "FAT32");
    log_puts(" READONLY_NOR=");
    log_puts(NKN_READONLY_NOR ? "1\n" : "0\n");

    uint32_t nor_det = snor_detected_size();
    log_puts("SNOR_UNIT_SIZE=0x");
    log_put_hex32(snor_unit_size());
    log_puts(" NOR_DETECTED=");
    log_put_u64(nor_det);
    log_puts(" NOR_JEDEC=0x");
    log_put_hex32(snor_jedec_id());
    log_puts(" NOR_JEDEC_OP=0x");
    log_put_hex8(snor_jedec_opcode());
    log_puts(" NOR_ALIAS_MIB=");
    log_put_u64(snor_alias_mib());
    log_puts("\nBOOT_CRC32=0x");
    log_put_hex32(res.boot_crc32);
    log_puts(" TAIL_CRC32=0x");
    log_put_hex32(res.tail_crc32);
    log_puts("\n");

    nand_info_t ni;
    nand_get_info(&ni);
    nand_hw_diag_t nhw;
    nand_get_full_diag(&nhw);
    log_puts("NAND_HW_READY=");
    log_puts(nand_hw_is_ready() ? "1" : "0");
    log_puts(" NAND_MOUNTED=");
    log_puts(ni.mounted ? "1" : "0");
    log_puts(" NAND_REAL=");
    log_puts(nand_is_real_silicon() ? "1" : "0");
    log_puts(" NAND_DMA=0x");
    log_put_hex32((uint32_t)(nand_dma_buf_addr() >> 32));
    log_put_hex32((uint32_t)(nand_dma_buf_addr() & 0xFFFFFFFFu));
    log_puts(" NAND_MFR=0x");
    log_put_hex8(nhw.mfr_id);
    log_puts(" NAND_DID=0x");
    log_put_hex8(nhw.dev_id);
    log_puts(" NAND_ONFI=");
    log_put_u64(nhw.onfi);
    log_puts("\nNAND_PAGE_BYTES=");
    log_put_u64(nand_page_size());
    log_puts(" NAND_SPARE_BYTES=");
    log_put_u64(nand_oob_size());
    log_puts(" NAND_PPB=");
    log_put_u64(nand_ppb());
    log_puts(" NAND_LUNS=");
    log_put_u64(nhw.luns ? nhw.luns : 1u);
    log_puts(" NAND_BLOCKS=");
    log_put_u64(nand_total_blocks());
    log_puts("\nNAND_CTRL_VER=0x");
    log_put_hex32(nhw.ctrl_ver);
    log_puts(" NAND_DEV_GEOM=0x");
    log_put_hex32(nhw.dev_geom);
    log_puts(" NAND_DEV_BLKS=0x");
    log_put_hex32(nhw.dev_blks);
    log_puts(" NAND_DEV_FEAT=0x");
    log_put_hex32(nhw.dev_feat);
    log_puts("\n");

    /* Pre-check free space BEFORE writing files (prior DUMPxxxx folders untouched!). */
    uint64_t free_bytes = 0ULL;
    (void)fat32_free_bytes(&free_bytes);
    uint64_t need_bytes = 131072ULL;
    if ((scope_mask & CARD_BKP_NOR) != 0u) {
        uint32_t nb = (max_nor_bytes > 0u && max_nor_bytes < nor_det) ? max_nor_bytes : nor_det;
        need_bytes += (uint64_t)nb;
    }
    if ((scope_mask & CARD_BKP_NAND_PHYS) != 0u && nand_hw_is_ready()) {
        uint32_t tp = nand_total_blocks() * nand_ppb();
        if (max_nand_pages > 0u && max_nand_pages < tp) tp = max_nand_pages;
        need_bytes += (uint64_t)nand_copies * (uint64_t)tp * (uint64_t)(nand_page_size() + nand_oob_size());
    }
    if ((scope_mask & CARD_BKP_NAND_LOGICAL) != 0u && nand_is_ready()) {
        uint32_t lp = (ni.mapped_pages > 0u) ? ni.mapped_pages : ni.logical_pages;
        if (max_nand_pages > 0u && max_nand_pages < lp) lp = max_nand_pages;
        need_bytes += (uint64_t)lp * (uint64_t)NAND_MAIN_SIZE;
    }
    log_puts("FREE_BYTES=");
    log_put_u64(free_bytes);
    log_puts(" NEED_BYTES=");
    log_put_u64(need_bytes);
    log_puts("\n");

    int final_rc = NKNS_OK;
    bool low_space = (free_bytes > 0ULL && free_bytes < need_bytes);
    uint32_t copy1_crc = 0u;
    uint32_t copy1_pages = 0u;

    uint64_t t_bkp_start = arch_cntpct();
    uint64_t t_ms_div = arch_cntfrq() / 1000ULL;
    if (t_ms_div == 0ULL) t_ms_div = 1ULL;

    if (low_space) {
        final_rc = NKNS_ERR_IO;
        log_puts("ERR_LOW_SPACE=1\n");
    } else {
        /* Fault-isolated execution: NOR quirks never skip NAND, NAND quirks never skip NOR! */
        if ((scope_mask & CARD_BKP_NOR) != 0u) {
            uint64_t t0 = arch_cntpct();
            int rc = dump_nor_to_dir(slot_clus, max_nor_bytes, &res.nor_bytes, &res.nor_crc32);
            uint64_t nor_ms = (arch_cntpct() - t0) / t_ms_div;
            if (rc == NKNS_OK) {
                res.scope_done |= CARD_BKP_NOR;
                log_puts("FILE_NOR=NOR_FULL.BIN bytes=");
                log_put_u64(res.nor_bytes);
                log_puts(" crc32=0x");
                log_put_hex32(res.nor_crc32);
                log_puts(" ms=");
                log_put_u64(nor_ms);
                log_puts("\n");
            } else {
                log_puts("ERR_NOR=");
                log_put_u64((uint64_t)rc);
                log_puts(" ms=");
                log_put_u64(nor_ms);
                log_puts("\n");
                if (final_rc == NKNS_OK) final_rc = rc;
            }
        }

        if ((scope_mask & CARD_BKP_NAND_PHYS) != 0u) {
            res.nand_all_match = 1u;
            for (uint32_t copy = 1u; copy <= nand_copies; copy++) {
                char fname[16];
                fmt_nand_phys_name(copy, fname);
                uint32_t pages = 0u, stride = 0u, crc = 0u;
                uint64_t t0 = arch_cntpct();
                int rc = dump_nand_phys_pass(slot_clus, fname, max_nand_pages, &pages, &stride, &crc);
                uint64_t np_ms = (arch_cntpct() - t0) / t_ms_div;
                if (rc == NKNS_OK) {
                    res.scope_done |= CARD_BKP_NAND_PHYS;
                    res.nand_copies_done = copy;
                    uint32_t match1 = 1u;
                    if (copy == 1u) {
                        copy1_pages = pages;
                        copy1_crc = crc;
                        res.nand_phys_pages = pages;
                        res.nand_phys_crc32 = crc;
                    } else {
                        match1 = (pages == copy1_pages && crc == copy1_crc) ? 1u : 0u;
                        if (!match1) {
                            res.nand_all_match = 0u;
                        }
                    }
                    log_puts("FILE_NAND_PHY_");
                    log_put_u64(copy);
                    log_puts("=");
                    log_puts(fname);
                    log_puts(" pages=");
                    log_put_u64(pages);
                    log_puts(" bytes=");
                    log_put_u64((uint64_t)pages * (uint64_t)stride);
                    log_puts(" crc32=0x");
                    log_put_hex32(crc);
                    log_puts(" match1=");
                    log_put_u64(match1);
                    log_puts(" ms=");
                    log_put_u64(np_ms);
                    log_puts("\n");
                } else {
                    res.nand_all_match = 0u;
                    log_puts("ERR_NAND_PHY_");
                    log_put_u64(copy);
                    log_puts("=");
                    log_put_u64((uint64_t)rc);
                    log_puts(" stage=");
                    log_put_u64(nand_last_err_stage());
                    log_puts(" st=0x");
                    log_put_hex32(nand_last_nf_status());
                    log_puts(" ms=");
                    log_put_u64(np_ms);
                    log_puts("\n");
                    if (final_rc == NKNS_OK) final_rc = rc;
                    break;
                }
            }
            log_puts("NAND_COPIES=");
            log_put_u64(nand_copies);
            log_puts(" NAND_COPIES_DONE=");
            log_put_u64(res.nand_copies_done);
            log_puts(" NAND_ALL_MATCH=");
            log_put_u64(res.nand_all_match);
            log_puts("\n");
        }

        if ((scope_mask & CARD_BKP_NAND_LOGICAL) != 0u) {
            if (nand_is_ready()) {
                uint64_t t0 = arch_cntpct();
                int rc = dump_nand_logical_to_dir(slot_clus, max_nand_pages,
                                                  &res.nand_log_pages, &res.nand_log_crc32);
                uint64_t nl_ms = (arch_cntpct() - t0) / t_ms_div;
                if (rc == NKNS_OK) {
                    res.scope_done |= CARD_BKP_NAND_LOGICAL;
                    log_puts("FILE_NAND_LOG=NAND_LOG.BIN pages=");
                    log_put_u64(res.nand_log_pages);
                    log_puts(" bytes=");
                    log_put_u64((uint64_t)res.nand_log_pages * (uint64_t)NAND_MAIN_SIZE);
                    log_puts(" crc32=0x");
                    log_put_hex32(res.nand_log_crc32);
                    log_puts(" ms=");
                    log_put_u64(nl_ms);
                    log_puts("\n");
                } else {
                    log_puts("ERR_NAND_LOG=");
                    log_put_u64((uint64_t)rc);
                    log_puts(" stage=");
                    log_put_u64(nand_last_err_stage());
                    log_puts(" st=0x");
                    log_put_hex32(nand_last_nf_status());
                    log_puts(" ms=");
                    log_put_u64(nl_ms);
                    log_puts("\n");
                    if (final_rc == NKNS_OK) final_rc = rc;
                }
            } else {
                log_puts("SKIP_NAND_LOG=unmounted stage=");
                log_put_u64(nand_last_err_stage());
                log_puts(" st=0x");
                log_put_hex32(nand_last_nf_status());
                log_puts("\n");
                if ((scope_mask & (CARD_BKP_NAND_PHYS | CARD_BKP_NOR)) == 0u && final_rc == NKNS_OK) {
                    final_rc = NKNS_ERR_NOT_READY;
                }
            }
        }
    }
    log_puts("TOTAL_MS=");
    log_put_u64((arch_cntpct() - t_bkp_start) / t_ms_div);
    log_puts("\n");

    const char *status_label = low_space ? "LOW_SPACE" : (final_rc == NKNS_OK ? "OK" : "ERROR");
    log_puts("STATUS=");
    if (low_space) {
        log_puts("LOW_SPACE\n");
    } else if (final_rc == NKNS_OK) {
        log_puts("OK\n");
    } else {
        log_puts("ERR_");
        log_put_u64((uint64_t)final_rc);
        log_puts("\n");
    }

    /* Persist NKNBKP.LOG inside 0:/NKNDUMP/DUMPxxxx/NKNBKP.LOG and append INDEX.LOG. */
    fat32_write_file_t lf;
    if (fat32_create_in_dir(slot_clus, "NKNBKP.LOG", &lf) == NKNS_OK) {
        (void)fat32_write(&lf, g_bkp_log, (uint32_t)g_bkp_log_len);
        (void)fat32_close(&lf);
    }
    append_index_entry(nkndump_clus, slot_num, live_disc, &res, nand_copies, status_label);

    if (usb_dwc3_present() && usb_cdc_is_ready()) {
        led_set(true);
    }

    res.status = (uint32_t)final_rc;
    if (out) {
        *out = res;
    }
    return final_rc;
}

int card_backup_execute(uint32_t scope_mask,
                        uint32_t max_nor_bytes,
                        uint32_t max_nand_pages,
                        card_backup_result_t *out) {
    return card_backup_execute_ex(scope_mask, max_nor_bytes, max_nand_pages, 1u, NULL, out);
}

/* --- Offline Zero-USB NKNBKP.TXT Autonomous Backup Trigger --- */

static uint32_t parse_u32_dec_or_hex(const char *s) {
    if (!s || !s[0]) return 0u;
    uint32_t v = 0u;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        while (*s) {
            char c = *s++;
            uint32_t d;
            if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = 10u + (uint32_t)(c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10u + (uint32_t)(c - 'A');
            else break;
            v = (v << 4) | d;
        }
        return v;
    }
    while (*s >= '0' && *s <= '9') {
        v = v * 10u + (uint32_t)(*s++ - '0');
    }
    return v;
}

static bool streq_icase(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'a' && ca <= 'z') ca = (char)(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z') cb = (char)(cb - 'a' + 'A');
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

int card_backup_run_from_card(card_backup_result_t *out) {
    card_backup_result_t res;
    kmemset(&res, 0, sizeof(res));

    if (!card_is_ready()) {
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }

    fat32_file_t tf;
    if (fat32_open_root("NKNBKP.TXT", &tf) != NKNS_OK) {
        uart_puts("NKNBKP:NONE\n");
        res.status = NKNS_OK;
        if (out) *out = res;
        return NKNS_OK;
    }

    if (tf.file_size == 0u || tf.file_size > 1024u) {
        uart_puts("NKNBKP:ERR reason=bad_size\n");
        res.status = NKNS_ERR_BAD_ARG;
        if (out) *out = res;
        return NKNS_ERR_BAD_ARG;
    }

    char txt[1025];
    uint32_t got = 0u;
    int rc = fat32_read(&tf, txt, tf.file_size, &got);
    if (rc != NKNS_OK) {
        res.status = (uint32_t)rc;
        if (out) *out = res;
        return rc;
    }
    txt[got] = '\0';

    bool enabled = false;
    bool auto_rename = false; /* MULTI=1 default: keep NKNBKP.TXT intact across boots/cameras */
    uint32_t scope = CARD_BKP_ALL;
    uint32_t max_nor_bytes = 0u;
    uint32_t max_nand_pages = 0u;
    uint32_t nand_copies = 1u;
    char req_model[24];
    req_model[0] = '\0';

    size_t i = 0u;
    while (i < got) {
        size_t ls = i;
        while (i < got && txt[i] != '\n' && txt[i] != '\r') i++;
        size_t le = i;
        while (i < got && (txt[i] == '\n' || txt[i] == '\r')) i++;
        while (ls < le && (txt[ls] == ' ' || txt[ls] == '\t')) ls++;
        while (le > ls && (txt[le - 1] == ' ' || txt[le - 1] == '\t')) le--;
        if (ls == le || txt[ls] == '#') continue;

        size_t eq = ls;
        while (eq < le && txt[eq] != '=') eq++;
        if (eq == ls || eq == le) continue;

        size_t klen = eq - ls;
        const char *k = txt + ls;
        while (klen > 0u && (k[klen - 1] == ' ' || k[klen - 1] == '\t')) klen--;

        const char *v = txt + eq + 1;
        size_t vlen = le - (eq + 1);
        while (vlen > 0u && (v[0] == ' ' || v[0] == '\t')) { v++; vlen--; }

        char vb[48];
        size_t cp = (vlen < sizeof(vb) - 1u) ? vlen : (sizeof(vb) - 1u);
        kmemcpy(vb, v, cp);
        vb[cp] = '\0';

        if (klen == 6 && kstrncmp(k, "NKNBKP", 6) == 0) {
            enabled = (kstrcmp(vb, "1") == 0);
        } else if (klen == 5 && kstrncmp(k, "MODEL", 5) == 0) {
            /* Audit-only: NEVER abort on MODEL mismatch so unknown/any bodies always dump. */
            size_t mc = (cp < sizeof(req_model) - 1u) ? cp : (sizeof(req_model) - 1u);
            kmemcpy(req_model, vb, mc);
            req_model[mc] = '\0';
        } else if (klen == 5 && kstrncmp(k, "SCOPE", 5) == 0) {
            if (streq_icase(vb, "ALL")) {
                scope = CARD_BKP_ALL;
            } else if (streq_icase(vb, "NAND")) {
                scope = CARD_BKP_NAND_PHYS | CARD_BKP_NAND_LOGICAL;
            } else if (streq_icase(vb, "NAND_PHYS")) {
                scope = CARD_BKP_NAND_PHYS;
            } else if (streq_icase(vb, "NAND_LOGICAL") || streq_icase(vb, "NAND_LOG")) {
                scope = CARD_BKP_NAND_LOGICAL;
            } else if (streq_icase(vb, "NOR")) {
                scope = CARD_BKP_NOR;
            }
        } else if (klen == 9 && kstrncmp(k, "NOR_BYTES", 9) == 0) {
            max_nor_bytes = parse_u32_dec_or_hex(vb);
        } else if (klen == 10 && kstrncmp(k, "NAND_PAGES", 10) == 0) {
            max_nand_pages = parse_u32_dec_or_hex(vb);
        } else if (klen == 11 && kstrncmp(k, "NAND_COPIES", 11) == 0) {
            uint32_t nc = parse_u32_dec_or_hex(vb);
            if (nc < 1u) nc = 1u;
            if (nc > CARD_BKP_MAX_COPIES) nc = CARD_BKP_MAX_COPIES;
            nand_copies = nc;
        } else if (klen == 5 && kstrncmp(k, "MULTI", 5) == 0) {
            auto_rename = (parse_u32_dec_or_hex(vb) == 0u);
        } else if (klen == 4 && kstrncmp(k, "ONCE", 4) == 0) {
            auto_rename = (parse_u32_dec_or_hex(vb) != 0u);
        } else if (klen == 11 && kstrncmp(k, "AUTO_RENAME", 11) == 0) {
            auto_rename = (parse_u32_dec_or_hex(vb) != 0u);
        }
    }

    if (!enabled) {
        uart_puts("NKNBKP:DISABLED\n");
        res.status = NKNS_OK;
        if (out) *out = res;
        return NKNS_OK;
    }

    uart_puts("NKNBKP:START scope=0x");
    uart_puthex8((uint8_t)scope);
    uart_puts(" copies=");
    uart_putdec(nand_copies);
    uart_puts("\n");

    rc = card_backup_execute_ex(scope, max_nor_bytes, max_nand_pages, nand_copies, req_model, &res);
    if (rc == NKNS_OK) {
        if (auto_rename) {
            (void)fat32_rename_root("NKNBKP.TXT", "NKNBKP.DON");
        }
        uart_puts("NKNBKP:OK slot=");
        uart_putdec(res.dump_slot);
        uart_puts(" scope=0x");
        uart_puthex8((uint8_t)res.scope_done);
        uart_puts(" nor=");
        uart_putdec(res.nor_bytes);
        uart_puts(" nand_phys=");
        uart_putdec(res.nand_phys_pages);
        uart_puts(" copies=");
        uart_putdec(res.nand_copies_done);
        uart_puts(" match=");
        uart_putdec(res.nand_all_match);
        uart_puts(" nand_log=");
        uart_putdec(res.nand_log_pages);
        uart_puts("\n");
#if !NKN_HEADLESS_LED_ONLY
        /* Visible completion cadence: 3 crisp slow blinks. */
        led_blink(3u, 220000u, 220000u);
#endif
    } else {
        uart_puts("NKNBKP:ERR rc=");
        uart_putdec((uint64_t)rc);
        uart_puts("\n");
    }

    if (out) {
        *out = res;
    }
    return rc;
}
