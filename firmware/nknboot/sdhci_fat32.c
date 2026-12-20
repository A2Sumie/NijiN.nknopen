/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Unified card storage stack:
 *   - Primary: SC2007 CFexpress Type B PCIe Gen3 / NVMe 1.4 (nvme_cfe.c)
 *   - Fallback: SC2007 F_SDH30 SDHCI v3 PIO driver (0x1782_0000)
 *   - Filesystems: MBR / VBR FAT32 AND exFAT read/write/create/rename engine
 *     with fsck-clean Allocation Bitmap, dual/active FAT sync, and NVMe FLUSH.
 */

#include "sdhci_fat32.h"
#include "nvme_cfe.h"
#include "usb_dwc3.h"

/* Standard SDHCI v3 MMIO Register Offsets */
#define SDHCI_BLKSIZE     0x04ULL
#define SDHCI_BLKCNT      0x06ULL
#define SDHCI_ARGUMENT    0x08ULL
#define SDHCI_TRNMOD      0x0CULL
#define SDHCI_CMDREG      0x0EULL
#define SDHCI_RESP0       0x10ULL
#define SDHCI_BDATA       0x20ULL
#define SDHCI_PRNSTS      0x24ULL
#define SDHCI_HOSTCTL     0x28ULL
#define SDHCI_PWRCON      0x29ULL
#define SDHCI_CLKCON      0x2CULL
#define SDHCI_TIMEOUTCON  0x2EULL
#define SDHCI_SWRST       0x2FULL
#define SDHCI_NORINTSTS   0x30ULL
#define SDHCI_ERRINTSTS   0x32ULL
#define SDHCI_NORINTSTSEN 0x34ULL
#define SDHCI_ERRINTSTSEN 0x36ULL
#define SDHCI_NORINTSIGEN 0x38ULL
#define SDHCI_ERRINTSIGEN 0x3AULL
#define SDHCI_CAPABILITIES 0x40ULL

/* Socionext SC2007 F_SDH30/F_SDH40 vendor wrapper offsets (sec2 0x40290d4c) */
#define SDHCI_VENDOR_CTL  0x200ULL
#define SDHCI_VENDOR_CLK  0x210ULL
#define SDHCI_VENDOR_MODE 0x230ULL

/* SDHCI Present State bits */
#define PRNSTS_CMD_INHIBIT   (1u << 0)
#define PRNSTS_DAT_INHIBIT   (1u << 1)
#define PRNSTS_BUF_WR_ENABLE (1u << 10)
#define PRNSTS_BUF_RD_ENABLE (1u << 11)
#define PRNSTS_CARD_INSERTED (1u << 16)

/* SDHCI Normal Interrupt Status bits */
#define INT_CMD_COMPLETE    0x0001u
#define INT_TRANS_COMPLETE  0x0002u
#define INT_BUF_WRITE_READY 0x0010u
#define INT_BUF_READ_READY  0x0020u
#define INT_ERR             0x8000u

/* SDHCI Command Register flags */
#define CMD_RESP_NONE 0x0000u
#define CMD_RESP_136  0x0001u
#define CMD_RESP_48   0x0002u
#define CMD_RESP_48B  0x0003u
#define CMD_CRC_CHK   0x0008u
#define CMD_IDX_CHK   0x0010u
#define CMD_DATA      0x0020u

static card_info_t g_card;
static bool        g_sd_hw_ready;
static uint8_t     g_blk_backend;

static uint8_t     g_fat_cache[512];
static uint64_t    g_fat_cache_lba;
static bool        g_fat_cache_valid;
static bool        g_fat_cache_dirty;

static uint8_t     g_bm_cache[512];
static uint64_t    g_bm_cache_lba;
static bool        g_bm_cache_valid;
static bool        g_bm_cache_dirty;

static uint32_t    g_alloc_hint;

/* ========================================================================= */
/* Low-Level SDHCI PIO Driver                                                */
/* ========================================================================= */

static void sdhci_delay_ms(uint32_t ms) {
    for (uint32_t i = 0u; i < ms; i++) {
        delay_us(1000u);
        if (usb_dwc3_present() && ((i & 3u) == 0u)) {
            usb_cdc_poll();
        }
    }
}

static int sdhci_wait_inhibit(uint32_t mask) {
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq(); /* 1000 ms */
    while (mmio_read32(SC2007_SDHCI_BASE + SDHCI_PRNSTS) & mask) {
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }
    return NKNS_OK;
}

static int sdhci_send_cmd(uint16_t cmd_idx, uint32_t arg, uint16_t flags, uint32_t *resp0_out) {
    uint32_t mask = PRNSTS_CMD_INHIBIT;
    if ((flags & CMD_DATA) || ((flags & 3u) == CMD_RESP_48B)) {
        mask |= PRNSTS_DAT_INHIBIT;
    }
    int rc = sdhci_wait_inhibit(mask);
    if (rc != NKNS_OK) {
        return rc;
    }

    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);

    if (!(flags & CMD_DATA)) {
        mmio_write16(SC2007_SDHCI_BASE + SDHCI_TRNMOD, 0x0000u);
    }
    mmio_write32(SC2007_SDHCI_BASE + SDHCI_ARGUMENT, arg);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_CMDREG, (uint16_t)((cmd_idx << 8) | (flags & 0xFFu)));

    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 2ULL;
    for (;;) {
        uint16_t sts = mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS);
        if (sts & INT_ERR) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
            return NKNS_ERR_IO;
        }
        if (sts & INT_CMD_COMPLETE) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, INT_CMD_COMPLETE);
            break;
        }
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }

    if (resp0_out) {
        *resp0_out = mmio_read32(SC2007_SDHCI_BASE + SDHCI_RESP0);
    }

    if ((flags & 3u) == CMD_RESP_48B) {
        uint16_t sts = mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS);
        if (sts & INT_TRANS_COMPLETE) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, INT_TRANS_COMPLETE);
        }
    }
    return NKNS_OK;
}

static void sc2007_sdhci_platform_init(void) {
    uint32_t v = 0u;
    fault_info_t fi;

    if (probe_read32(SC2007_CRG_CLK_SDHCI, &v, &fi) == 0 && v != 0u) {
        mmio_write32(SC2007_CRG_CLK_SDHCI, 0x000A00AAu);
        delay_us(200);
    }

    if (probe_read32(SC2007_SDHCI_BASE + SDHCI_VENDOR_CTL, &v, &fi) == 0 &&
        probe_read32(SC2007_SDHCI_BASE + SDHCI_VENDOR_MODE, &v, &fi) == 0) {
        mmio_write32(SC2007_SDHCI_BASE + SDHCI_VENDOR_CTL, 0u);
        uint32_t mode = mmio_read32(SC2007_SDHCI_BASE + SDHCI_VENDOR_MODE);
        mmio_write32(SC2007_SDHCI_BASE + SDHCI_VENDOR_MODE, (mode & ~0xFu) | 1u);
        uint32_t clk = mmio_read32(SC2007_SDHCI_BASE + SDHCI_VENDOR_CLK);
        mmio_write32(SC2007_SDHCI_BASE + SDHCI_VENDOR_CLK, (clk & 0xFFFCFCFCu) | 2u);
        delay_us(1000);
        mmio_write32(SC2007_SDHCI_BASE + SDHCI_VENDOR_CTL, 1u);
    }

    if (probe_read32(SC2007_EXS_BASE + 0x0CULL, &v, &fi) == 0 && v != 0u) {
        mmio_write32(SC2007_EXS_BASE + 0x0CULL, (v & 0xFEFCFCFFu) | 0x01010200u);
    }
}

static int sdhci_set_clock(uint32_t target_hz) {
    uint32_t caps = mmio_read32(SC2007_SDHCI_BASE + SDHCI_CAPABILITIES);
    uint32_t base_mhz = (caps >> 8) & 0xFFu;
    if (base_mhz == 0u) {
        base_mhz = 200u;
    }
    uint32_t base_hz = base_mhz * 1000000u;
    uint32_t div = 0u;
    if (target_hz > 0u && base_hz > target_hz) {
        div = (base_hz + (2u * target_hz) - 1u) / (2u * target_hz);
        if (div == 0u) {
            div = 1u;
        } else if (div > 1023u) {
            div = 1023u;
        }
    }
    uint16_t clkcon = (uint16_t)(((div & 0xFFu) << 8) | (((div >> 8) & 0x03u) << 6) | 0x0001u);

    /* Stop SDCLK cleanly before changing divider (SDHCI v3 spec). */
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_CLKCON,
                 (uint16_t)(mmio_read16(SC2007_SDHCI_BASE + SDHCI_CLKCON) & ~0x0004u));
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_CLKCON, clkcon);

    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 2ULL;
    while ((mmio_read16(SC2007_SDHCI_BASE + SDHCI_CLKCON) & 0x0002u) == 0u) {
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_CLKCON, (uint16_t)(clkcon | 0x0004u));
    return NKNS_OK;
}

static int sdhci_hw_init(void) {
    g_sd_hw_ready = false;

    sc2007_sdhci_platform_init();

    uint32_t prnsts = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_SDHCI_BASE + SDHCI_PRNSTS, &prnsts, &fi) != 0) {
        return NKNS_ERR_NOT_READY;
    }
    if ((prnsts & PRNSTS_CARD_INSERTED) == 0u) {
        return NKNS_ERR_NOT_READY;
    }

    mmio_write8(SC2007_SDHCI_BASE + SDHCI_SWRST, 0x01u);
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 2ULL;
    while (mmio_read8(SC2007_SDHCI_BASE + SDHCI_SWRST) & 0x01u) {
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }

    if ((mmio_read32(SC2007_SDHCI_BASE + SDHCI_PRNSTS) & PRNSTS_CARD_INSERTED) == 0u) {
        return NKNS_ERR_NOT_READY;
    }

    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTSEN, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTSEN, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSIGEN, 0x0000u);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSIGEN, 0x0000u);

    mmio_write8(SC2007_SDHCI_BASE + SDHCI_HOSTCTL, 0x00u);
    /* Power-cycle SD slot so UHS-II cards drop cleanly into UHS-I fallback, then <=400 kHz ID clock. */
    mmio_write8(SC2007_SDHCI_BASE + SDHCI_PWRCON, 0x00u);
    sdhci_delay_ms(10u);
    mmio_write8(SC2007_SDHCI_BASE + SDHCI_PWRCON, 0x0Fu);
    sdhci_delay_ms(10u);
    mmio_write8(SC2007_SDHCI_BASE + SDHCI_TIMEOUTCON, 0x0Eu);

    int rc = sdhci_set_clock(400000u);
    if (rc != NKNS_OK) {
        return rc;
    }
    sdhci_delay_ms(2u);

    rc = sdhci_send_cmd(0u, 0u, CMD_RESP_NONE, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint32_t resp = 0;
    bool v2_card = false;
    rc = sdhci_send_cmd(8u, 0x000001AAu, CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, &resp);
    if (rc == NKNS_OK && (resp & 0xFFu) == 0xAAu) {
        v2_card = true;
    }

    uint32_t acmd41_arg = v2_card ? 0x40FF8000u : 0x00FF8000u;
    uint32_t ocr = 0;
    bool ready = false;
    for (uint32_t tries = 0; tries < 1000u; tries++) {
        rc = sdhci_send_cmd(55u, 0u, CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, &resp);
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = sdhci_send_cmd(41u, acmd41_arg, CMD_RESP_48, &ocr);
        if (rc != NKNS_OK) {
            return rc;
        }
        if (ocr & 0x80000000u) {
            ready = true;
            break;
        }
        sdhci_delay_ms(1u);
    }
    if (!ready) {
        return NKNS_ERR_NOT_READY;
    }
    g_card.sdhc = (ocr & 0x40000000u) ? 1u : 0u;

    rc = sdhci_send_cmd(2u, 0u, CMD_RESP_136 | CMD_CRC_CHK, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint32_t rca_resp = 0;
    rc = sdhci_send_cmd(3u, 0u, CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, &rca_resp);
    if (rc != NKNS_OK) {
        return rc;
    }
    uint32_t rca = rca_resp & 0xFFFF0000u;

    rc = sdhci_send_cmd(7u, rca, CMD_RESP_48B | CMD_CRC_CHK | CMD_IDX_CHK, &resp);
    if (rc != NKNS_OK) {
        return rc;
    }

    rc = sdhci_send_cmd(16u, 512u, CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, &resp);
    if (rc != NKNS_OK) {
        return rc;
    }

    g_card.bus_width = 1u;
    if (sdhci_send_cmd(55u, rca, CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, &resp) == NKNS_OK &&
        sdhci_send_cmd(6u, 2u, CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, &resp) == NKNS_OK) {
        mmio_write8(SC2007_SDHCI_BASE + SDHCI_HOSTCTL,
                    mmio_read8(SC2007_SDHCI_BASE + SDHCI_HOSTCTL) | 0x02u);
        g_card.bus_width = 4u;
    }

    (void)sdhci_set_clock(25000000u);
    g_sd_hw_ready = true;
    return NKNS_OK;
}

static int sdhci_hw_read_sector(uint32_t lba, uint8_t out[512]) {
    if (!g_sd_hw_ready || !out) {
        return NKNS_ERR_NOT_READY;
    }

    int rc = sdhci_wait_inhibit(PRNSTS_CMD_INHIBIT | PRNSTS_DAT_INHIBIT);
    if (rc != NKNS_OK) {
        return rc;
    }

    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_BLKSIZE, 0x7000u | 512u);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_BLKCNT, 1u);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_TRNMOD, 0x0010u);

    uint32_t arg = g_card.sdhc ? lba : (lba * 512u);
    rc = sdhci_send_cmd(17u, arg, CMD_DATA | CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 2ULL;
    for (;;) {
        uint16_t sts = mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS);
        if (sts & INT_ERR) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
            return NKNS_ERR_IO;
        }
        if ((sts & INT_BUF_READ_READY) ||
            (mmio_read32(SC2007_SDHCI_BASE + SDHCI_PRNSTS) & PRNSTS_BUF_RD_ENABLE)) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, INT_BUF_READ_READY);
            break;
        }
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }

    for (uint32_t i = 0; i < 128u; i++) {
        uint32_t w = mmio_read32(SC2007_SDHCI_BASE + SDHCI_BDATA);
        wr_le32(out + i * 4u, w);
    }

    start = arch_cntpct();
    while ((mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS) & (INT_TRANS_COMPLETE | INT_ERR)) == 0u) {
        if ((arch_cntpct() - start) > limit) {
            break;
        }
    }
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
    return NKNS_OK;
}

static int sdhci_hw_write_sector(uint32_t lba, const uint8_t in[512]) {
    if (!g_sd_hw_ready || !in) {
        return NKNS_ERR_NOT_READY;
    }

    int rc = sdhci_wait_inhibit(PRNSTS_CMD_INHIBIT | PRNSTS_DAT_INHIBIT);
    if (rc != NKNS_OK) {
        return rc;
    }

    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_BLKSIZE, 0x7000u | 512u);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_BLKCNT, 1u);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_TRNMOD, 0x0000u);

    uint32_t arg = g_card.sdhc ? lba : (lba * 512u);
    rc = sdhci_send_cmd(24u, arg, CMD_DATA | CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq();
    for (;;) {
        uint16_t sts = mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS);
        if (sts & INT_ERR) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
            return NKNS_ERR_IO;
        }
        if ((sts & INT_BUF_WRITE_READY) ||
            (mmio_read32(SC2007_SDHCI_BASE + SDHCI_PRNSTS) & PRNSTS_BUF_WR_ENABLE)) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, INT_BUF_WRITE_READY);
            break;
        }
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }

    for (uint32_t i = 0; i < 128u; i++) {
        mmio_write32(SC2007_SDHCI_BASE + SDHCI_BDATA, rd_le32(in + i * 4u));
    }

    start = arch_cntpct();
    for (;;) {
        uint16_t sts = mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS);
        if (sts & INT_ERR) {
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
            mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
            return NKNS_ERR_IO;
        }
        if (sts & INT_TRANS_COMPLETE) {
            break;
        }
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
    return sdhci_wait_inhibit(PRNSTS_DAT_INHIBIT);
}

static int sdhci_hw_write_sectors(uint32_t lba, const uint8_t *in, uint32_t count) {
    if (!g_sd_hw_ready || !in) {
        return NKNS_ERR_NOT_READY;
    }
    if (count == 0u) {
        return NKNS_OK;
    }
    if (count == 1u) {
        return sdhci_hw_write_sector(lba, in);
    }

    uint32_t done = 0u;
    while (done < count) {
        uint32_t chunk = count - done;
        if (chunk > 64u) {
            chunk = 64u;
        }
        if (chunk == 1u) {
            int rc = sdhci_hw_write_sector(lba + done, in + done * 512u);
            if (rc != NKNS_OK) {
                return rc;
            }
            done += 1u;
            continue;
        }

        int rc = sdhci_wait_inhibit(PRNSTS_CMD_INHIBIT | PRNSTS_DAT_INHIBIT);
        if (rc != NKNS_OK) {
            return rc;
        }

        mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
        mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
        mmio_write16(SC2007_SDHCI_BASE + SDHCI_BLKSIZE, 0x7000u | 512u);
        mmio_write16(SC2007_SDHCI_BASE + SDHCI_BLKCNT, (uint16_t)chunk);
        mmio_write16(SC2007_SDHCI_BASE + SDHCI_TRNMOD, 0x0026u);

        uint32_t cur_lba = lba + done;
        uint32_t arg = g_card.sdhc ? cur_lba : (cur_lba * 512u);
        rc = sdhci_send_cmd(25u, arg, CMD_DATA | CMD_RESP_48 | CMD_CRC_CHK | CMD_IDX_CHK, NULL);
        if (rc != NKNS_OK) {
            return rc;
        }

        uint64_t limit = arch_cntfrq() * 2ULL;
        for (uint32_t b = 0; b < chunk; b++) {
            uint64_t start = arch_cntpct();
            for (;;) {
                uint16_t sts = mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS);
                if (sts & INT_ERR) {
                    mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
                    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
                    return NKNS_ERR_IO;
                }
                if ((sts & INT_BUF_WRITE_READY) ||
                    (mmio_read32(SC2007_SDHCI_BASE + SDHCI_PRNSTS) & PRNSTS_BUF_WR_ENABLE)) {
                    mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, INT_BUF_WRITE_READY);
                    break;
                }
                if ((arch_cntpct() - start) > limit) {
                    return NKNS_ERR_IO;
                }
            }
            const uint8_t *blk = in + (done + b) * 512u;
            for (uint32_t i = 0; i < 128u; i++) {
                mmio_write32(SC2007_SDHCI_BASE + SDHCI_BDATA, rd_le32(blk + i * 4u));
            }
        }

        uint64_t start = arch_cntpct();
        for (;;) {
            uint16_t sts = mmio_read16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS);
            if (sts & INT_ERR) {
                mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
                mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
                return NKNS_ERR_IO;
            }
            if (sts & INT_TRANS_COMPLETE) {
                break;
            }
            if ((arch_cntpct() - start) > limit) {
                return NKNS_ERR_IO;
            }
        }
        mmio_write16(SC2007_SDHCI_BASE + SDHCI_NORINTSTS, 0xFFFFu);
        mmio_write16(SC2007_SDHCI_BASE + SDHCI_ERRINTSTS, 0xFFFFu);
        rc = sdhci_wait_inhibit(PRNSTS_DAT_INHIBIT);
        if (rc != NKNS_OK) {
            return rc;
        }
        done += chunk;
    }
    return NKNS_OK;
}

/* ========================================================================= */
/* Unified Block Device Dispatch (CFexpress NVMe + SDHCI)                    */
/* ========================================================================= */

static int blk_read_sector(uint64_t lba, uint8_t out[512]) {
    if (g_blk_backend == CARD_BACKEND_NVME_CFE) {
        return nvme_cfe_read_sectors(lba, out, 1u);
    }
    if (g_blk_backend == CARD_BACKEND_SDHCI) {
        if (lba > 0xFFFFFFFFULL) return NKNS_ERR_BAD_ARG;
        return sdhci_hw_read_sector((uint32_t)lba, out);
    }
    return NKNS_ERR_NOT_READY;
}

static int blk_write_sector(uint64_t lba, const uint8_t in[512]) {
    if (g_blk_backend == CARD_BACKEND_NVME_CFE) {
        return nvme_cfe_write_sectors(lba, in, 1u);
    }
    if (g_blk_backend == CARD_BACKEND_SDHCI) {
        if (lba > 0xFFFFFFFFULL) return NKNS_ERR_BAD_ARG;
        return sdhci_hw_write_sector((uint32_t)lba, in);
    }
    return NKNS_ERR_NOT_READY;
}

static int blk_write_sectors(uint64_t lba, const uint8_t *in, uint32_t count) {
    if (g_blk_backend == CARD_BACKEND_NVME_CFE) {
        return nvme_cfe_write_sectors(lba, in, count);
    }
    if (g_blk_backend == CARD_BACKEND_SDHCI) {
        if (lba > 0xFFFFFFFFULL) return NKNS_ERR_BAD_ARG;
        return sdhci_hw_write_sectors((uint32_t)lba, in, count);
    }
    return NKNS_ERR_NOT_READY;
}

static int blk_flush(void) {
    if (g_blk_backend == CARD_BACKEND_NVME_CFE) {
        return nvme_cfe_flush();
    }
    return NKNS_OK;
}

int sdhci_read_sector(uint32_t lba, uint8_t out[512]) {
    return blk_read_sector((uint64_t)lba, out);
}

int sdhci_write_sector(uint32_t lba, const uint8_t in[512]) {
    return blk_write_sector((uint64_t)lba, in);
}

int sdhci_write_sectors(uint32_t lba, const uint8_t *in, uint32_t count) {
    return blk_write_sectors((uint64_t)lba, in, count);
}

/* ========================================================================= */
/* Common Cluster / FAT / exFAT Allocation Bitmap Helpers                    */
/* ========================================================================= */

static uint64_t clus_to_lba64(uint32_t clus) {
    return g_card.data_start_lba64 + (uint64_t)(clus - 2u) * (uint64_t)g_card.sec_per_clus_u32;
}

static bool fs_is_eof_cluster(uint32_t clus) {
    if (g_card.fs_type == CARD_FS_EXFAT) {
        return clus >= 0xFFFFFFF8u;
    }
    return clus >= 0x0FFFFFF8u;
}

static int fat_flush_cache(void) {
    if (!g_fat_cache_valid || !g_fat_cache_dirty) {
        return NKNS_OK;
    }
    int rc = blk_write_sector(g_fat_cache_lba, g_fat_cache);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (g_card.fs_type == CARD_FS_FAT32) {
        for (uint32_t f = 1u; f < (uint32_t)g_card.num_fats; f++) {
            rc = blk_write_sector(g_fat_cache_lba + (uint64_t)f * (uint64_t)g_card.fat_sz_32, g_fat_cache);
            if (rc != NKNS_OK) {
                return rc;
            }
        }
    }
    g_fat_cache_dirty = false;
    return NKNS_OK;
}

static int fat_load_sector(uint64_t fat_sec) {
    if (g_fat_cache_valid && g_fat_cache_lba == fat_sec) {
        return NKNS_OK;
    }
    int rc = fat_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = blk_read_sector(fat_sec, g_fat_cache);
    if (rc != NKNS_OK) {
        g_fat_cache_valid = false;
        return rc;
    }
    g_fat_cache_lba = fat_sec;
    g_fat_cache_valid = true;
    g_fat_cache_dirty = false;
    return NKNS_OK;
}

static int fat_next_cluster(uint32_t clus, uint32_t *next_out) {
    uint64_t fat_sec = g_card.fat_start_lba64 + ((uint64_t)clus / 128ULL);
    uint32_t ent_off = (clus % 128u) * 4u;
    int rc = fat_load_sector(fat_sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    uint32_t val = rd_le32(g_fat_cache + ent_off);
    *next_out = (g_card.fs_type == CARD_FS_EXFAT) ? val : (val & 0x0FFFFFFFu);
    return NKNS_OK;
}

static int fat_set_cluster(uint32_t clus, uint32_t val) {
    uint64_t fat_sec = g_card.fat_start_lba64 + ((uint64_t)clus / 128ULL);
    uint32_t ent_off = (clus % 128u) * 4u;
    int rc = fat_load_sector(fat_sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (g_card.fs_type == CARD_FS_EXFAT) {
        wr_le32(g_fat_cache + ent_off, val);
    } else {
        uint32_t cur = rd_le32(g_fat_cache + ent_off);
        wr_le32(g_fat_cache + ent_off, (cur & 0xF0000000u) | (val & 0x0FFFFFFFu));
    }
    g_fat_cache_dirty = true;
    return NKNS_OK;
}

/* --- exFAT Allocation Bitmap Cache & Bit Helpers --- */

static int bm_flush_cache(void) {
    if (!g_bm_cache_valid || !g_bm_cache_dirty) {
        return NKNS_OK;
    }
    int rc = blk_write_sector(g_bm_cache_lba, g_bm_cache);
    if (rc != NKNS_OK) {
        return rc;
    }
    g_bm_cache_dirty = false;
    return NKNS_OK;
}

static int bm_lba_for_byte(uint64_t byte_off, uint64_t *out_lba) {
    uint64_t clus_bytes = (uint64_t)g_card.sec_per_clus_u32 * 512ULL;
    uint64_t clus_steps = byte_off / clus_bytes;
    uint64_t sec_in_clus = (byte_off % clus_bytes) / 512ULL;
    uint32_t c = g_card.exfat_bitmap_clus;
    for (uint64_t s = 0ULL; s < clus_steps; s++) {
        uint32_t nxt = 0u;
        int rc = fat_next_cluster(c, &nxt);
        if (rc != NKNS_OK) {
            return rc;
        }
        if (nxt >= 2u && nxt < 0xFFFFFFF8u) {
            c = nxt;
        } else {
            c = c + 1u;
        }
    }
    *out_lba = clus_to_lba64(c) + sec_in_clus;
    return NKNS_OK;
}

static int bm_load_sector_for_byte(uint64_t byte_off) {
    uint64_t lba = 0ULL;
    int rc = bm_lba_for_byte(byte_off, &lba);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (g_bm_cache_valid && g_bm_cache_lba == lba) {
        return NKNS_OK;
    }
    rc = bm_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = blk_read_sector(lba, g_bm_cache);
    if (rc != NKNS_OK) {
        g_bm_cache_valid = false;
        return rc;
    }
    g_bm_cache_lba = lba;
    g_bm_cache_valid = true;
    g_bm_cache_dirty = false;
    return NKNS_OK;
}

static int exfat_bm_set_bit(uint32_t clus, bool used) {
    if (clus < 2u || clus >= 2u + g_card.total_clusters) {
        return NKNS_ERR_BAD_ARG;
    }
    uint32_t bit = clus - 2u;
    uint64_t byte_off = (uint64_t)(bit >> 3);
    if (byte_off >= g_card.exfat_bitmap_len) {
        return NKNS_ERR_IO;
    }
    int rc = bm_load_sector_for_byte(byte_off);
    if (rc != NKNS_OK) {
        return rc;
    }
    uint32_t in_sec = (uint32_t)(byte_off & 511ULL);
    uint8_t mask = (uint8_t)(1u << (bit & 7u));
    if (used) {
        g_bm_cache[in_sec] |= mask;
    } else {
        g_bm_cache[in_sec] &= (uint8_t)(~mask);
    }
    g_bm_cache_dirty = true;
    return NKNS_OK;
}

static int exfat_alloc_cluster(uint32_t prev_clus, uint32_t *out_clus) {
    if (!out_clus || g_card.total_clusters == 0u) {
        return NKNS_ERR_IO;
    }
    uint32_t total = g_card.total_clusters;
    uint32_t start = (g_alloc_hint >= 2u && g_alloc_hint < 2u + total) ? (g_alloc_hint - 2u) : 0u;

    for (uint32_t pass = 0u; pass < 2u; pass++) {
        uint32_t lo = (pass == 0u) ? start : 0u;
        uint32_t hi = (pass == 0u) ? total : start;
        uint32_t bit = lo;
        while (bit < hi) {
            uint64_t byte_off = (uint64_t)(bit >> 3);
            if (byte_off >= g_card.exfat_bitmap_len) {
                break;
            }
            int rc = bm_load_sector_for_byte(byte_off);
            if (rc != NKNS_OK) {
                return rc;
            }
            uint32_t sec_end_bit = ((bit / 4096u) + 1u) * 4096u;
            if (sec_end_bit > hi) {
                sec_end_bit = hi;
            }
            while (bit < sec_end_bit) {
                uint32_t in_sec = (uint32_t)((bit >> 3) & 511u);
                uint8_t b = g_bm_cache[in_sec];
                if (b == 0xFFu) {
                    bit = ((bit >> 3) + 1u) << 3;
                    continue;
                }
                uint32_t sub = bit & 7u;
                for (; sub < 8u && bit < sec_end_bit; sub++, bit++) {
                    if ((b & (1u << sub)) == 0u) {
                        uint32_t clus = 2u + bit;
                        g_bm_cache[in_sec] = (uint8_t)(b | (1u << sub));
                        g_bm_cache_dirty = true;
                        int wrc = fat_set_cluster(clus, 0xFFFFFFFFu);
                        if (wrc != NKNS_OK) {
                            return wrc;
                        }
                        if (prev_clus >= 2u) {
                            wrc = fat_set_cluster(prev_clus, clus);
                            if (wrc != NKNS_OK) {
                                return wrc;
                            }
                        }
                        g_alloc_hint = (clus + 1u < 2u + total) ? (clus + 1u) : 2u;
                        *out_clus = clus;
                        return NKNS_OK;
                    }
                }
            }
        }
    }
    return NKNS_ERR_IO;
}

static int fat32_alloc_cluster(uint32_t prev_clus, uint32_t *out_clus) {
    if (g_card.fs_type == CARD_FS_EXFAT) {
        return exfat_alloc_cluster(prev_clus, out_clus);
    }
    if (!out_clus || g_card.total_clusters == 0u) {
        return NKNS_ERR_IO;
    }
    uint32_t max_clus = 2u + g_card.total_clusters;
    uint32_t start = g_alloc_hint;
    if (start < 2u || start >= max_clus) {
        start = 2u;
    }

    for (uint32_t pass = 0u; pass < 2u; pass++) {
        uint32_t lo = (pass == 0u) ? start : 2u;
        uint32_t hi = (pass == 0u) ? max_clus : start;
        uint32_t c = lo;
        while (c < hi) {
            uint64_t fat_sec = g_card.fat_start_lba64 + ((uint64_t)c / 128ULL);
            int rc = fat_load_sector(fat_sec);
            if (rc != NKNS_OK) {
                return rc;
            }
            uint32_t idx = c % 128u;
            uint32_t sec_end = ((c / 128u) + 1u) * 128u;
            if (sec_end > hi) {
                sec_end = hi;
            }
            for (; c < sec_end; c++, idx++) {
                uint32_t v = rd_le32(g_fat_cache + idx * 4u) & 0x0FFFFFFFu;
                if (v == 0u) {
                    int wrc = fat_set_cluster(c, 0x0FFFFFFFu);
                    if (wrc != NKNS_OK) {
                        return wrc;
                    }
                    if (prev_clus >= 2u) {
                        wrc = fat_set_cluster(prev_clus, c);
                        if (wrc != NKNS_OK) {
                            return wrc;
                        }
                    }
                    g_alloc_hint = (c + 1u < max_clus) ? (c + 1u) : 2u;
                    *out_clus = c;
                    return NKNS_OK;
                }
            }
        }
    }
    return NKNS_ERR_IO;
}

static int fat32_free_chain(uint32_t first_clus) {
    uint32_t clus = first_clus;
    uint32_t guard = 0u;
    uint32_t max_clus = 2u + g_card.total_clusters;
    while (clus >= 2u && !fs_is_eof_cluster(clus) && clus < max_clus && guard++ < g_card.total_clusters) {
        uint32_t next = 0u;
        int rc = fat_next_cluster(clus, &next);
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = fat_set_cluster(clus, 0u);
        if (rc != NKNS_OK) {
            return rc;
        }
        clus = next;
    }
    if (first_clus >= 2u && first_clus < g_alloc_hint) {
        g_alloc_hint = first_clus;
    }
    return fat_flush_cache();
}

static int exfat_free_chain(uint32_t first_clus, bool no_fat_chain, uint64_t data_len) {
    if (first_clus < 2u) {
        return NKNS_OK;
    }
    uint32_t max_clus = 2u + g_card.total_clusters;
    if (no_fat_chain) {
        uint64_t clus_bytes = (uint64_t)g_card.sec_per_clus_u32 * 512ULL;
        uint64_t n = (data_len + clus_bytes - 1ULL) / clus_bytes;
        for (uint64_t i = 0ULL; i < n && (first_clus + i) < max_clus; i++) {
            int rc = exfat_bm_set_bit(first_clus + (uint32_t)i, false);
            if (rc != NKNS_OK) {
                return rc;
            }
        }
    } else {
        uint32_t clus = first_clus;
        uint32_t guard = 0u;
        while (clus >= 2u && clus < 0xFFFFFFF8u && clus < max_clus && guard++ < g_card.total_clusters) {
            uint32_t next = 0u;
            int rc = fat_next_cluster(clus, &next);
            if (rc != NKNS_OK) {
                return rc;
            }
            rc = exfat_bm_set_bit(clus, false);
            if (rc != NKNS_OK) {
                return rc;
            }
            rc = fat_set_cluster(clus, 0u);
            if (rc != NKNS_OK) {
                return rc;
            }
            clus = next;
        }
    }
    if (first_clus < g_alloc_hint) {
        g_alloc_hint = first_clus;
    }
    int rc = bm_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }
    return fat_flush_cache();
}

static void fat32_invalidate_fsinfo(void) {
    if (g_card.fs_type != CARD_FS_FAT32 ||
        g_card.fsinfo_sec == 0u || g_card.fsinfo_sec >= g_card.rsvd_sec_cnt) {
        return;
    }
    uint64_t lba = g_card.part_lba64 + (uint64_t)g_card.fsinfo_sec;
    uint8_t sec[512];
    if (blk_read_sector(lba, sec) != NKNS_OK) {
        return;
    }
    if (rd_le32(sec + 0) != 0x41615252u || rd_le32(sec + 484) != 0x61417272u) {
        return;
    }
    wr_le32(sec + 488, 0xFFFFFFFFu);
    wr_le32(sec + 492, g_alloc_hint >= 2u ? g_alloc_hint : 0xFFFFFFFFu);
    (void)blk_write_sector(lba, sec);
}

static int zero_cluster(uint32_t clus) {
    static uint8_t zero_buf[4096];
    kmemset(zero_buf, 0, sizeof(zero_buf));
    uint64_t base_lba = clus_to_lba64(clus);
    uint32_t rem = g_card.sec_per_clus_u32;
    uint32_t done = 0u;
    while (done < rem) {
        uint32_t chunk = rem - done;
        if (chunk > 8u) chunk = 8u;
        int rc = blk_write_sectors(base_lba + (uint64_t)done, zero_buf, chunk);
        if (rc != NKNS_OK) {
            return rc;
        }
        done += chunk;
    }
    return NKNS_OK;
}

/* ========================================================================= */
/* Mount Logic (FAT32 & exFAT)                                               */
/* ========================================================================= */

static int mount_fat32_vbr(uint64_t p_lba, uint64_t p_secs, const uint8_t sec[512]) {
    uint16_t bytes_per_sec = rd_le16(sec + 11);
    uint8_t  sec_per_clus  = sec[13];
    uint16_t rsvd_sec_cnt  = rd_le16(sec + 14);
    uint8_t  num_fats      = sec[16];
    uint16_t root_ent_cnt  = rd_le16(sec + 17);
    uint16_t fat_sz_16     = rd_le16(sec + 22);
    uint32_t tot_sec_32    = rd_le32(sec + 32);
    uint32_t fat_sz_32     = rd_le32(sec + 36);
    uint32_t root_clus     = rd_le32(sec + 44);
    uint16_t fsinfo_sec    = rd_le16(sec + 48);

    if (bytes_per_sec != 512u || sec_per_clus == 0u ||
        (sec_per_clus & (sec_per_clus - 1u)) != 0u ||
        rsvd_sec_cnt == 0u || num_fats == 0u ||
        root_ent_cnt != 0u || fat_sz_16 != 0u ||
        fat_sz_32 == 0u || root_clus < 2u) {
        return NKNS_ERR_NOT_READY;
    }

    uint64_t vol_secs = tot_sec_32 ? (uint64_t)tot_sec_32 : p_secs;
    uint64_t data_off = (uint64_t)rsvd_sec_cnt + (uint64_t)num_fats * (uint64_t)fat_sz_32;
    if (vol_secs <= data_off) {
        return NKNS_ERR_NOT_READY;
    }
    uint64_t data_secs = vol_secs - data_off;
    uint64_t tot_clus64 = data_secs / (uint64_t)sec_per_clus;
    uint64_t fat_cap = (uint64_t)fat_sz_32 * 128ULL;
    if (fat_cap > 2ULL && tot_clus64 > fat_cap - 2ULL) {
        tot_clus64 = fat_cap - 2ULL;
    }
    if (tot_clus64 > 0x0FFFFFF0ULL) {
        tot_clus64 = 0x0FFFFFF0ULL;
    }

    g_card.ready            = 1u;
    g_card.part_lba         = (p_lba <= 0xFFFFFFFFULL) ? (uint32_t)p_lba : 0xFFFFFFFFu;
    g_card.part_sectors     = (p_secs <= 0xFFFFFFFFULL) ? (uint32_t)p_secs : 0xFFFFFFFFu;
    g_card.fs_type          = CARD_FS_FAT32;
    g_card.sec_per_clus     = sec_per_clus;
    g_card.sec_per_clus_u32 = (uint32_t)sec_per_clus;
    g_card.num_fats         = num_fats;
    g_card.rsvd_sec_cnt     = rsvd_sec_cnt;
    g_card.fsinfo_sec       = fsinfo_sec;
    g_card.fat_start_lba64  = p_lba + (uint64_t)rsvd_sec_cnt;
    g_card.data_start_lba64 = p_lba + data_off;
    g_card.fat_start_lba    = (uint32_t)g_card.fat_start_lba64;
    g_card.data_start_lba   = (uint32_t)g_card.data_start_lba64;
    g_card.part_lba64       = p_lba;
    g_card.part_sectors64   = vol_secs;
    g_card.root_clus        = root_clus;
    g_card.fat_sz_32        = fat_sz_32;
    g_card.total_clusters   = (uint32_t)tot_clus64;
    return NKNS_OK;
}

static int mount_exfat_vbr(uint64_t p_lba, uint64_t p_secs, const uint8_t sec[512]) {
    if (kmemcmp(sec + 3, "EXFAT   ", 8) != 0) {
        return NKNS_ERR_NOT_READY;
    }
    uint64_t vol_len   = rd_le64(sec + 72);
    uint32_t fat_off   = rd_le32(sec + 80);
    uint32_t fat_len   = rd_le32(sec + 84);
    uint32_t heap_off  = rd_le32(sec + 88);
    uint32_t clus_cnt  = rd_le32(sec + 92);
    uint32_t root_clus = rd_le32(sec + 96);
    uint16_t vol_flags = rd_le16(sec + 106);
    uint8_t  bps_shift = sec[108];
    uint8_t  spc_shift = sec[109];
    uint8_t  num_fats  = sec[110];

    if (bps_shift != 9u || spc_shift > 16u || num_fats == 0u || num_fats > 2u ||
        fat_off < 24u || fat_len == 0u || clus_cnt == 0u || root_clus < 2u ||
        heap_off < fat_off + fat_len * (uint32_t)num_fats) {
        return NKNS_ERR_NOT_READY;
    }

    uint32_t spc = 1u << spc_shift;
    uint32_t active_fat = (num_fats == 2u) ? (uint32_t)(vol_flags & 1u) : 0u;
    uint64_t vol_secs = vol_len ? vol_len : p_secs;

    g_card.part_lba64       = p_lba;
    g_card.part_sectors64   = vol_secs;
    g_card.part_lba         = (p_lba <= 0xFFFFFFFFULL) ? (uint32_t)p_lba : 0xFFFFFFFFu;
    g_card.part_sectors     = (vol_secs <= 0xFFFFFFFFULL) ? (uint32_t)vol_secs : 0xFFFFFFFFu;
    g_card.fs_type          = CARD_FS_EXFAT;
    g_card.sec_per_clus_u32 = spc;
    g_card.sec_per_clus     = (spc > 255u) ? 255u : (uint8_t)spc;
    g_card.num_fats         = num_fats;
    g_card.exfat_active_fat = active_fat;
    g_card.fat_start_lba64  = p_lba + (uint64_t)fat_off + (uint64_t)active_fat * (uint64_t)fat_len;
    g_card.data_start_lba64 = p_lba + (uint64_t)heap_off;
    g_card.fat_start_lba    = (uint32_t)g_card.fat_start_lba64;
    g_card.data_start_lba   = (uint32_t)g_card.data_start_lba64;
    g_card.root_clus        = root_clus;
    g_card.fat_sz_32        = fat_len;
    g_card.total_clusters   = clus_cnt;

    /* Scan root directory for Allocation Bitmap entry (0x81). */
    uint8_t dir_sec[512];
    uint32_t clus = root_clus;
    uint32_t guard = 0u;
    bool found_bm = false;

    while (clus >= 2u && clus < 0xFFFFFFF8u && guard++ < 64u) {
        uint64_t base_lba = clus_to_lba64(clus);
        bool hit_end = false;
        for (uint32_t s = 0u; s < spc; s++) {
            int rc = blk_read_sector(base_lba + (uint64_t)s, dir_sec);
            if (rc != NKNS_OK) {
                return rc;
            }
            for (uint32_t e = 0u; e < 16u; e++) {
                const uint8_t *ent = dir_sec + e * 32u;
                if (ent[0] == 0x00u) {
                    hit_end = true;
                    break;
                }
                if (ent[0] == 0x81u) {
                    uint32_t bm_idx = (uint32_t)(ent[1] & 1u);
                    if (!found_bm || bm_idx == active_fat) {
                        g_card.exfat_bitmap_clus = rd_le32(ent + 20);
                        g_card.exfat_bitmap_len  = rd_le64(ent + 24);
                        found_bm = true;
                        if (bm_idx == active_fat) {
                            hit_end = true;
                            break;
                        }
                    }
                }
            }
            if (hit_end) break;
        }
        if (hit_end) break;
        uint32_t nxt = 0u;
        if (fat_next_cluster(clus, &nxt) != NKNS_OK || nxt < 2u || nxt >= 0xFFFFFFF8u) {
            break;
        }
        clus = nxt;
    }

    if (!found_bm || g_card.exfat_bitmap_clus < 2u || g_card.exfat_bitmap_len == 0ULL) {
        return NKNS_ERR_NOT_READY;
    }
    g_card.ready = 1u;
    return NKNS_OK;
}

static int mount_current_backend(void) {
    uint8_t mbr[512];
    int rc = blk_read_sector(0ULL, mbr);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (mbr[510] != 0x55u || mbr[511] != 0xAAu) {
        return NKNS_ERR_NOT_READY;
    }

    /* Check MBR partition entries 0..3 (prefer Entry 0 per Nikon BootFW spec). */
    for (uint32_t p = 0u; p < 4u; p++) {
        const uint8_t *pe = mbr + 0x1BEu + p * 16u;
        uint8_t ptype = pe[4];
        uint32_t p_lba = rd_le32(pe + 8);
        uint32_t p_secs = rd_le32(pe + 12);
        if (p_lba == 0u || p_secs == 0u) {
            continue;
        }
        if (ptype != 0x0Bu && ptype != 0x0Cu && ptype != 0x07u) {
            continue;
        }
        uint8_t vbr[512];
        if (blk_read_sector((uint64_t)p_lba, vbr) != NKNS_OK) {
            continue;
        }
        if (vbr[510] != 0x55u || vbr[511] != 0xAAu) {
            continue;
        }
        if (ptype == 0x07u && mount_exfat_vbr((uint64_t)p_lba, (uint64_t)p_secs, vbr) == NKNS_OK) {
            return NKNS_OK;
        }
        if ((ptype == 0x0Bu || ptype == 0x0Cu) &&
            mount_fat32_vbr((uint64_t)p_lba, (uint64_t)p_secs, vbr) == NKNS_OK) {
            return NKNS_OK;
        }
    }

    /* Superfloppy fallback (VBR directly at LBA 0). */
    if (kmemcmp(mbr + 3, "EXFAT   ", 8) == 0) {
        return mount_exfat_vbr(0ULL, 0ULL, mbr);
    }
    return mount_fat32_vbr(0ULL, 0ULL, mbr);
}

int card_init_and_mount(void) {
    kmemset(&g_card, 0, sizeof(g_card));
    g_card.cfe_port = 0xFFu;
    g_blk_backend = CARD_BACKEND_NONE;
    g_fat_cache_valid = false;
    g_fat_cache_dirty = false;
    g_bm_cache_valid = false;
    g_bm_cache_dirty = false;
    g_alloc_hint = 2u;

    /* 1. Try CFexpress Type B PCIe NVMe first on CFexpress-equipped bodies. */
    if (nvme_cfe_init() == NKNS_OK) {
        g_blk_backend = CARD_BACKEND_NVME_CFE;
        g_card.backend = CARD_BACKEND_NVME_CFE;
        g_card.cfe_port = (uint8_t)nvme_cfe_active_port();
        if (mount_current_backend() == NKNS_OK) {
            return NKNS_OK;
        }
        nvme_cfe_shutdown();
        kmemset(&g_card, 0, sizeof(g_card));
        g_card.cfe_port = 0xFFu;
        g_blk_backend = CARD_BACKEND_NONE;
        g_fat_cache_valid = false;
        g_bm_cache_valid = false;
    }

    /* 2. Fall back to SC2007 F_SDH30 SDHCI card slot (Slot 2 / SD-only bodies / QEMU). */
    int rc = sdhci_hw_init();
    if (rc != NKNS_OK) {
        return rc;
    }
    g_blk_backend = CARD_BACKEND_SDHCI;
    g_card.backend = CARD_BACKEND_SDHCI;
    rc = mount_current_backend();
    if (rc != NKNS_OK) {
        g_blk_backend = CARD_BACKEND_NONE;
        g_card.backend = CARD_BACKEND_NONE;
        return rc;
    }
    return NKNS_OK;
}

void card_shutdown(void) {
    if (g_card.ready) {
        (void)bm_flush_cache();
        (void)fat_flush_cache();
        (void)blk_flush();
    }
    if (g_blk_backend == CARD_BACKEND_NVME_CFE) {
        nvme_cfe_shutdown();
    }
    g_card.ready = 0u;
    g_blk_backend = CARD_BACKEND_NONE;
    g_fat_cache_valid = false;
    g_fat_cache_dirty = false;
    g_bm_cache_valid = false;
    g_bm_cache_dirty = false;
}

bool card_is_ready(void) {
    return g_card.ready != 0u;
}

void card_get_info(card_info_t *out) {
    if (out) {
        *out = g_card;
    }
}

/* ========================================================================= */
/* exFAT Directory & Entry Set Helpers                                       */
/* ========================================================================= */

static char ascii_upper(char c) {
    return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
}

static uint16_t exfat_name_hash(const char *name, uint32_t len) {
    uint16_t h = 0u;
    for (uint32_t i = 0u; i < len; i++) {
        uint8_t c = (uint8_t)ascii_upper(name[i]);
        h = (uint16_t)(((h & 1u) ? 0x8000u : 0u) + (h >> 1) + (uint16_t)c);
        h = (uint16_t)(((h & 1u) ? 0x8000u : 0u) + (h >> 1));
    }
    return h;
}

static uint16_t exfat_entry_set_checksum(const uint8_t *entries, uint32_t entry_count) {
    uint16_t ck = 0u;
    uint32_t total = entry_count * 32u;
    for (uint32_t i = 0u; i < total; i++) {
        if (i == 2u || i == 3u) {
            continue;
        }
        ck = (uint16_t)(((ck & 1u) ? 0x8000u : 0u) + (ck >> 1) + (uint16_t)entries[i]);
    }
    return ck;
}

typedef struct {
    uint32_t cur_clus;
    uint32_t last_clus;
    uint32_t sec_idx;
    uint32_t ent_idx;
    uint32_t guard;
    uint64_t sec_lba;
    uint8_t  sec_buf[512];
    bool     sec_valid;
    bool     done;
} exfat_dir_iter_t;

static void exfat_iter_init_clus(exfat_dir_iter_t *it, uint32_t start_clus) {
    kmemset(it, 0, sizeof(*it));
    it->cur_clus = start_clus;
    it->last_clus = start_clus;
}

static int exfat_iter_next(exfat_dir_iter_t *it, uint64_t *out_lba, uint32_t *out_idx, uint8_t out_ent[32]) {
    if (it->done || it->cur_clus < 2u || it->cur_clus >= 0xFFFFFFF8u) {
        it->done = true;
        return NKNS_ERR_NOT_READY;
    }
    if (!it->sec_valid) {
        it->sec_lba = clus_to_lba64(it->cur_clus) + (uint64_t)it->sec_idx;
        int rc = blk_read_sector(it->sec_lba, it->sec_buf);
        if (rc != NKNS_OK) {
            return rc;
        }
        it->sec_valid = true;
    }
    *out_lba = it->sec_lba;
    *out_idx = it->ent_idx;
    kmemcpy(out_ent, it->sec_buf + it->ent_idx * 32u, 32u);

    it->ent_idx++;
    if (it->ent_idx >= 16u) {
        it->ent_idx = 0u;
        it->sec_valid = false;
        it->sec_idx++;
        if (it->sec_idx >= g_card.sec_per_clus_u32) {
            it->sec_idx = 0u;
            it->last_clus = it->cur_clus;
            if (++it->guard >= 1024u) {
                it->done = true;
            } else {
                uint32_t nxt = 0u;
                if (fat_next_cluster(it->cur_clus, &nxt) != NKNS_OK || nxt < 2u || nxt >= 0xFFFFFFF8u) {
                    it->done = true;
                } else {
                    it->cur_clus = nxt;
                }
            }
        }
    }
    return NKNS_OK;
}

static int exfat_write_slot(uint64_t lba, uint32_t idx, const uint8_t ent32[32]) {
    uint8_t sec[512];
    int rc = blk_read_sector(lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    kmemcpy(sec + idx * 32u, ent32, 32u);
    return blk_write_sector(lba, sec);
}

static int exfat_mark_slot_deleted(uint64_t lba, uint32_t idx) {
    uint8_t sec[512];
    int rc = blk_read_sector(lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    sec[idx * 32u] &= 0x7Fu;
    return blk_write_sector(lba, sec);
}

typedef struct {
    uint32_t first_clus;
    uint64_t data_len;
    bool     no_fat_chain;
    uint32_t total_slots;
    uint64_t slot_lba[20];
    uint32_t slot_idx[20];
    uint8_t  ent0[32];
    uint8_t  ent1[32];
} exfat_found_t;

static int exfat_find_in_dir(uint32_t dir_clus, const char *name, bool want_dir, exfat_found_t *out) {
    if (!name || !name[0] || dir_clus < 2u) {
        return NKNS_ERR_BAD_ARG;
    }
    size_t nlen = kstrlen(name);
    if (nlen == 0u || nlen > 255u) {
        return NKNS_ERR_BAD_ARG;
    }

    exfat_dir_iter_t it;
    exfat_iter_init_clus(&it, dir_clus);

    uint64_t lba = 0ULL;
    uint32_t idx = 0u;
    uint8_t ent[32];

    while (exfat_iter_next(&it, &lba, &idx, ent) == NKNS_OK) {
        if (ent[0] == 0x00u) {
            return NKNS_ERR_NOT_READY;
        }
        if (ent[0] != 0x85u) {
            continue;
        }
        uint32_t sec_cnt = ent[1];
        uint16_t attrs = rd_le16(ent + 4);
        if (sec_cnt < 2u || sec_cnt > 19u) {
            continue;
        }

        exfat_found_t cand;
        kmemset(&cand, 0, sizeof(cand));
        cand.total_slots = 1u + sec_cnt;
        cand.slot_lba[0] = lba;
        cand.slot_idx[0] = idx;
        kmemcpy(cand.ent0, ent, 32u);

        bool valid_set = true;
        uint32_t got_name_len = 0u;
        uint32_t name_pos = 0u;
        bool is_dir = ((attrs & 0x10u) != 0u);
        bool name_match = (is_dir == want_dir);

        for (uint32_t s = 1u; s <= sec_cnt; s++) {
            uint64_t slba = 0ULL;
            uint32_t sidx = 0u;
            uint8_t sent[32];
            if (exfat_iter_next(&it, &slba, &sidx, sent) != NKNS_OK) {
                valid_set = false;
                break;
            }
            cand.slot_lba[s] = slba;
            cand.slot_idx[s] = sidx;
            if (s == 1u) {
                if (sent[0] != 0xC0u) {
                    valid_set = false;
                    break;
                }
                kmemcpy(cand.ent1, sent, 32u);
                cand.no_fat_chain = (sent[1] & 0x02u) != 0u;
                got_name_len = sent[3];
                cand.first_clus = rd_le32(sent + 20);
                cand.data_len = rd_le64(sent + 24);
                if (got_name_len != (uint32_t)nlen) {
                    name_match = false;
                }
            } else {
                if (sent[0] != 0xC1u) {
                    valid_set = false;
                    break;
                }
                for (uint32_t c = 0u; c < 15u && name_pos < got_name_len; c++, name_pos++) {
                    uint16_t ch = rd_le16(sent + 2u + c * 2u);
                    if (ch > 0x7Fu || ascii_upper((char)ch) != ascii_upper(name[name_pos])) {
                        name_match = false;
                    }
                }
            }
        }
        if (valid_set && name_match && name_pos == (uint32_t)nlen) {
            if (out) {
                *out = cand;
            }
            return NKNS_OK;
        }
    }
    return NKNS_ERR_NOT_READY;
}

static int exfat_find_root(const char *name, exfat_found_t *out) {
    return exfat_find_in_dir(g_card.root_clus, name, false, out);
}

static int exfat_delete_found(const exfat_found_t *f) {
    for (uint32_t s = 0u; s < f->total_slots; s++) {
        int rc = exfat_mark_slot_deleted(f->slot_lba[s], f->slot_idx[s]);
        if (rc != NKNS_OK) {
            return rc;
        }
    }
    return exfat_free_chain(f->first_clus, f->no_fat_chain, f->data_len);
}

static void exfat_build_3entries_attr(uint8_t out96[96], const char *name,
                                      uint16_t attrs, uint32_t first_clus, uint64_t data_len) {
    size_t nlen = kstrlen(name);
    if (nlen > 15u) nlen = 15u;
    kmemset(out96, 0, 96u);

    /* Entry 0: File Directory Entry (0x85) */
    uint8_t *e0 = out96 + 0;
    e0[0] = 0x85u;
    e0[1] = 2u; /* SecondaryCount: 0xC0 + 0xC1 */
    wr_le16(e0 + 4, attrs);
    uint32_t ts = ((2026u - 1980u) << 25) | (12u << 21) | (13u << 16);
    wr_le32(e0 + 8, ts);
    wr_le32(e0 + 12, ts);
    wr_le32(e0 + 16, ts);

    /* Entry 1: Stream Extension (0xC0) */
    uint8_t *e1 = out96 + 32;
    e1[0] = 0xC0u;
    e1[1] = 0x01u; /* AllocationPossible=1, NoFatChain=0 (FAT-chained) */
    e1[3] = (uint8_t)nlen;
    wr_le16(e1 + 4, exfat_name_hash(name, (uint32_t)nlen));
    wr_le64(e1 + 8, data_len);
    wr_le32(e1 + 20, first_clus);
    wr_le64(e1 + 24, data_len);

    /* Entry 2: File Name (0xC1) */
    uint8_t *e2 = out96 + 64;
    e2[0] = 0xC1u;
    e2[1] = 0x00u;
    for (size_t i = 0u; i < nlen; i++) {
        wr_le16(e2 + 2u + i * 2u, (uint16_t)(uint8_t)ascii_upper(name[i]));
    }

    wr_le16(e0 + 2, exfat_entry_set_checksum(out96, 3u));
}

static int exfat_alloc_3slots(uint32_t dir_clus, uint64_t run_lba[3], uint32_t run_idx[3]) {
    exfat_dir_iter_t it;
    exfat_iter_init_clus(&it, dir_clus);
    uint32_t run_len = 0u;
    bool have_slots = false;

    uint64_t lba = 0ULL;
    uint32_t idx = 0u;
    uint8_t ent[32];
    while (exfat_iter_next(&it, &lba, &idx, ent) == NKNS_OK) {
        if (ent[0] == 0x00u || (ent[0] & 0x80u) == 0u) {
            run_lba[run_len] = lba;
            run_idx[run_len] = idx;
            run_len++;
            if (run_len == 3u) {
                have_slots = true;
                break;
            }
        } else {
            run_len = 0u;
        }
    }

    if (!have_slots) {
        uint32_t new_clus = 0u;
        int rc = exfat_alloc_cluster(it.last_clus, &new_clus);
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = bm_flush_cache();
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = fat_flush_cache();
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = zero_cluster(new_clus);
        if (rc != NKNS_OK) {
            return rc;
        }
        uint64_t nlba = clus_to_lba64(new_clus);
        for (uint32_t k = 0u; k < 3u; k++) {
            run_lba[k] = nlba;
            run_idx[k] = k;
        }
    }
    return NKNS_OK;
}

static int exfat_create_in_dir(uint32_t dir_clus, const char *name, fat32_write_file_t *out) {
    size_t nlen = name ? kstrlen(name) : 0u;
    if (nlen == 0u || nlen > 15u || dir_clus < 2u) {
        return NKNS_ERR_BAD_ARG;
    }

    exfat_found_t existing;
    if (exfat_find_in_dir(dir_clus, name, false, &existing) == NKNS_OK) {
        int rc = exfat_delete_found(&existing);
        if (rc != NKNS_OK) {
            return rc;
        }
    }

    uint64_t run_lba[3];
    uint32_t run_idx[3];
    int rc = exfat_alloc_3slots(dir_clus, run_lba, run_idx);
    if (rc != NKNS_OK) {
        return rc;
    }

    kmemset(out, 0, sizeof(*out));
    exfat_build_3entries_attr(out->exfat_entries, name, 0x0020u, 0u, 0ULL);
    for (uint32_t k = 0u; k < 3u; k++) {
        out->exfat_slot_lba[k] = run_lba[k];
        out->exfat_slot_idx[k] = run_idx[k];
        rc = exfat_write_slot(run_lba[k], run_idx[k], out->exfat_entries + k * 32u);
        if (rc != NKNS_OK) {
            return rc;
        }
    }
    out->open = true;
    return NKNS_OK;
}

static int exfat_mkdir_in_dir(uint32_t parent_clus, const char *name, uint32_t *out_clus) {
    size_t nlen = name ? kstrlen(name) : 0u;
    if (nlen == 0u || nlen > 15u || parent_clus < 2u || !out_clus) {
        return NKNS_ERR_BAD_ARG;
    }

    exfat_found_t existing;
    if (exfat_find_in_dir(parent_clus, name, true, &existing) == NKNS_OK && existing.first_clus >= 2u) {
        *out_clus = existing.first_clus;
        return NKNS_OK;
    }

    uint32_t new_clus = 0u;
    int rc = exfat_alloc_cluster(0u, &new_clus);
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = bm_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = fat_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = zero_cluster(new_clus);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint64_t run_lba[3];
    uint32_t run_idx[3];
    rc = exfat_alloc_3slots(parent_clus, run_lba, run_idx);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint8_t entries[96];
    uint64_t clus_bytes = (uint64_t)g_card.sec_per_clus_u32 * 512ULL;
    exfat_build_3entries_attr(entries, name, 0x0010u, new_clus, clus_bytes);
    for (uint32_t k = 0u; k < 3u; k++) {
        rc = exfat_write_slot(run_lba[k], run_idx[k], entries + k * 32u);
        if (rc != NKNS_OK) {
            return rc;
        }
    }
    *out_clus = new_clus;
    return blk_flush();
}

static int exfat_rename_root(const char *old_name, const char *new_name) {
    size_t nlen = new_name ? kstrlen(new_name) : 0u;
    if (nlen == 0u || nlen > 15u) {
        return NKNS_ERR_BAD_ARG;
    }

    exfat_found_t dst;
    if (exfat_find_root(new_name, &dst) == NKNS_OK) {
        int rc = exfat_delete_found(&dst);
        if (rc != NKNS_OK) {
            return rc;
        }
    }

    exfat_found_t src;
    int rc = exfat_find_root(old_name, &src);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (src.total_slots != 3u) {
        return NKNS_ERR_UNSUPPORTED;
    }

    uint8_t set96[96];
    kmemcpy(set96 + 0, src.ent0, 32u);
    kmemcpy(set96 + 32, src.ent1, 32u);
    kmemset(set96 + 64, 0, 32u);

    set96[32 + 3] = (uint8_t)nlen;
    wr_le16(set96 + 32 + 4, exfat_name_hash(new_name, (uint32_t)nlen));

    set96[64 + 0] = 0xC1u;
    set96[64 + 1] = 0x00u;
    for (size_t i = 0u; i < nlen; i++) {
        wr_le16(set96 + 64 + 2u + i * 2u, (uint16_t)(uint8_t)ascii_upper(new_name[i]));
    }
    wr_le16(set96 + 2, exfat_entry_set_checksum(set96, 3u));

    for (uint32_t k = 0u; k < 3u; k++) {
        rc = exfat_write_slot(src.slot_lba[k], src.slot_idx[k], set96 + k * 32u);
        if (rc != NKNS_OK) {
            return rc;
        }
    }
    return blk_flush();
}

/* ========================================================================= */
/* Public FAT32 / exFAT Unified File Operations                              */
/* ========================================================================= */

static bool format_name_83(const char *src, uint8_t out11[11]) {
    if (!src || !src[0]) {
        return false;
    }
    kmemset(out11, ' ', 11);
    int i = 0;
    int pos = 0;
    while (src[i] && src[i] != '.') {
        if (pos >= 8) {
            return false;
        }
        out11[pos++] = (uint8_t)ascii_upper(src[i++]);
    }
    if (pos == 0) {
        return false;
    }
    if (src[i] == '.') {
        i++;
        pos = 8;
        while (src[i]) {
            if (pos >= 11 || src[i] == '.') {
                return false;
            }
            out11[pos++] = (uint8_t)ascii_upper(src[i++]);
        }
    }
    return true;
}

static bool ascii_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (ascii_upper(*a) != ascii_upper(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static uint8_t fat_short_checksum(const uint8_t name11[11]) {
    uint8_t sum = 0u;
    for (uint32_t i = 0u; i < 11u; i++) {
        sum = (uint8_t)(((sum & 1u) ? 0x80u : 0u) + (sum >> 1) + name11[i]);
    }
    return sum;
}

static void fat_decode_83(const uint8_t name11[11], char out16[16]) {
    uint32_t b_end = 8u;
    while (b_end > 0u && name11[b_end - 1u] == ' ') {
        b_end--;
    }
    uint32_t e_end = 3u;
    while (e_end > 0u && name11[8u + e_end - 1u] == ' ') {
        e_end--;
    }
    uint32_t pos = 0u;
    for (uint32_t i = 0u; i < b_end && pos < 15u; i++) {
        out16[pos++] = (char)name11[i];
    }
    if (e_end > 0u && pos < 15u) {
        out16[pos++] = '.';
        for (uint32_t i = 0u; i < e_end && pos < 15u; i++) {
            out16[pos++] = (char)name11[8u + i];
        }
    }
    out16[pos] = '\0';
}

static void fat_extract_lfn_chunk(const uint8_t ent[32], char lfn[260], uint32_t seq) {
    static const uint8_t offs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
    uint32_t base = (seq - 1u) * 13u;
    for (uint32_t i = 0u; i < 13u; i++) {
        uint32_t idx = base + i;
        if (idx >= 259u) {
            break;
        }
        uint16_t ch = rd_le16(ent + offs[i]);
        if (ch == 0x0000u || ch == 0xFFFFu) {
            lfn[idx] = '\0';
        } else if (ch <= 0x7Fu) {
            lfn[idx] = (char)ch;
        } else {
            lfn[idx] = '?';
        }
    }
}

int fat32_open_entry(const fat32_root_entry_t *ent, fat32_file_t *out) {
    if (!g_card.ready || !ent || !out) {
        return NKNS_ERR_BAD_ARG;
    }
    kmemset(out, 0, sizeof(*out));
    out->first_clus   = ent->first_clus;
    out->cur_clus     = ent->first_clus;
    out->file_size    = ent->file_size;
    out->no_fat_chain = ent->no_fat_chain;
    return NKNS_OK;
}

uint32_t fat32_root_cluster(void) {
    return g_card.ready ? g_card.root_clus : 0u;
}

int fat32_enum_dir(uint32_t dir_clus, bool include_dirs, fat32_enum_cb_t cb, void *ctx) {
    if (!g_card.ready || !cb || dir_clus < 2u) {
        return NKNS_ERR_NOT_READY;
    }

    if (g_card.fs_type == CARD_FS_EXFAT) {
        exfat_dir_iter_t it;
        exfat_iter_init_clus(&it, dir_clus);
        uint64_t lba = 0ULL;
        uint32_t idx = 0u;
        uint8_t ent[32];

        while (exfat_iter_next(&it, &lba, &idx, ent) == NKNS_OK) {
            if (ent[0] == 0x00u) {
                return NKNS_OK;
            }
            if (ent[0] != 0x85u) {
                continue;
            }
            uint32_t sec_cnt = ent[1];
            uint16_t attrs = rd_le16(ent + 4);
            if (sec_cnt < 2u || sec_cnt > 19u) {
                continue;
            }

            bool valid_set = true;
            bool is_dir = ((attrs & 0x10u) != 0u);
            uint32_t got_name_len = 0u;
            uint32_t name_pos = 0u;
            fat32_root_entry_t item;
            kmemset(&item, 0, sizeof(item));
            item.is_dir = is_dir;

            for (uint32_t s = 1u; s <= sec_cnt; s++) {
                uint64_t slba = 0ULL;
                uint32_t sidx = 0u;
                uint8_t sent[32];
                if (exfat_iter_next(&it, &slba, &sidx, sent) != NKNS_OK) {
                    valid_set = false;
                    break;
                }
                if (s == 1u) {
                    if (sent[0] != 0xC0u) {
                        valid_set = false;
                        break;
                    }
                    item.no_fat_chain = (sent[1] & 0x02u) != 0u;
                    got_name_len = sent[3];
                    item.first_clus = rd_le32(sent + 20);
                    uint64_t dlen = rd_le64(sent + 24);
                    item.file_size = (dlen <= 0xFFFFFFFFULL) ? (uint32_t)dlen : 0xFFFFFFFFu;
                } else {
                    if (sent[0] != 0xC1u) {
                        valid_set = false;
                        break;
                    }
                    for (uint32_t c = 0u; c < 15u && name_pos < got_name_len; c++, name_pos++) {
                        uint16_t ch = rd_le16(sent + 2u + c * 2u);
                        if (name_pos + 1u < sizeof(item.name)) {
                            item.name[name_pos] = (ch <= 0x7Fu) ? (char)ch : '?';
                        }
                    }
                }
            }
            if (!valid_set || got_name_len == 0u || (is_dir && !include_dirs)) {
                continue;
            }
            uint32_t term = (got_name_len < sizeof(item.name) - 1u)
                                ? got_name_len
                                : (uint32_t)(sizeof(item.name) - 1u);
            item.name[term] = '\0';
            uint32_t s_len = (term < sizeof(item.short83) - 1u)
                                 ? term
                                 : (uint32_t)(sizeof(item.short83) - 1u);
            kmemcpy(item.short83, item.name, s_len);
            item.short83[s_len] = '\0';

            if (!cb(&item, ctx)) {
                return NKNS_OK;
            }
        }
        return NKNS_OK;
    }

    /* FAT32 directory enumeration with VFAT LFN reconstruction */
    uint8_t sec[512];
    uint32_t clus = dir_clus;
    uint32_t guard = 0u;

    char     lfn_buf[260];
    bool     lfn_active = false;
    uint8_t  lfn_csum = 0u;
    uint32_t lfn_expect_seq = 0u;

    while (clus >= 2u && !fs_is_eof_cluster(clus) && guard++ < 4096u) {
        uint64_t base_lba = clus_to_lba64(clus);
        for (uint32_t s = 0u; s < g_card.sec_per_clus_u32; s++) {
            int rc = blk_read_sector(base_lba + (uint64_t)s, sec);
            if (rc != NKNS_OK) {
                return rc;
            }
            for (uint32_t e = 0u; e < 16u; e++) {
                const uint8_t *ent = sec + e * 32u;
                if (ent[0] == 0x00u) {
                    return NKNS_OK;
                }
                if (ent[0] == 0xE5u) {
                    lfn_active = false;
                    continue;
                }
                if ((ent[11] & 0x3Fu) == 0x0Fu && ent[12] == 0u && rd_le16(ent + 26) == 0u) {
                    uint8_t ord = ent[0];
                    uint32_t seq = (uint32_t)(ord & 0x3Fu);
                    if (seq >= 1u && seq <= 20u) {
                        if ((ord & 0x40u) != 0u) {
                            kmemset(lfn_buf, 0, sizeof(lfn_buf));
                            lfn_active = true;
                            lfn_csum = ent[13];
                            lfn_expect_seq = seq;
                            fat_extract_lfn_chunk(ent, lfn_buf, seq);
                            lfn_expect_seq--;
                        } else if (lfn_active && ent[13] == lfn_csum && seq == lfn_expect_seq) {
                            fat_extract_lfn_chunk(ent, lfn_buf, seq);
                            lfn_expect_seq--;
                        } else {
                            lfn_active = false;
                        }
                    } else {
                        lfn_active = false;
                    }
                    continue;
                }
                if ((ent[11] & 0x08u) != 0u) {
                    lfn_active = false;
                    continue;
                }
                bool is_dir = ((ent[11] & 0x10u) != 0u);
                if (is_dir && (!include_dirs || ent[0] == '.')) {
                    lfn_active = false;
                    continue;
                }

                fat32_root_entry_t item;
                kmemset(&item, 0, sizeof(item));
                item.is_dir = is_dir;
                fat_decode_83(ent, item.short83);
                if (lfn_active && lfn_expect_seq == 0u &&
                    lfn_csum == fat_short_checksum(ent) && lfn_buf[0] != '\0') {
                    size_t n = kstrlen(lfn_buf);
                    if (n >= sizeof(item.name)) {
                        n = sizeof(item.name) - 1u;
                    }
                    kmemcpy(item.name, lfn_buf, n);
                    item.name[n] = '\0';
                } else {
                    size_t n = kstrlen(item.short83);
                    kmemcpy(item.name, item.short83, n);
                    item.name[n] = '\0';
                }
                lfn_active = false;

                item.first_clus = ((uint32_t)rd_le16(ent + 20) << 16) | (uint32_t)rd_le16(ent + 26);
                item.file_size  = rd_le32(ent + 28);
                if (!cb(&item, ctx)) {
                    return NKNS_OK;
                }
            }
        }
        uint32_t next = 0u;
        int rc = fat_next_cluster(clus, &next);
        if (rc != NKNS_OK) {
            return rc;
        }
        clus = next;
    }
    return NKNS_OK;
}

int fat32_enum_root(fat32_enum_cb_t cb, void *ctx) {
    return fat32_enum_dir(g_card.root_clus, false, cb, ctx);
}

typedef struct {
    const char *want;
    bool        want_dir;
    bool        found;
    fat32_root_entry_t match;
} fat32_find_ctx_t;

static bool fat32_find_cb(const fat32_root_entry_t *ent, void *ctx) {
    fat32_find_ctx_t *fc = (fat32_find_ctx_t *)ctx;
    if (ent->is_dir == fc->want_dir &&
        (ascii_ieq(ent->name, fc->want) || ascii_ieq(ent->short83, fc->want))) {
        fc->match = *ent;
        fc->found = true;
        return false;
    }
    return true;
}

int fat32_find_subdir(uint32_t parent_clus, const char *name, uint32_t *out_clus) {
    if (!g_card.ready || !name || !name[0] || !out_clus || parent_clus < 2u) {
        return NKNS_ERR_BAD_ARG;
    }
    if (g_card.fs_type == CARD_FS_EXFAT) {
        exfat_found_t f;
        int rc = exfat_find_in_dir(parent_clus, name, true, &f);
        if (rc != NKNS_OK || f.first_clus < 2u) {
            return NKNS_ERR_NOT_READY;
        }
        *out_clus = f.first_clus;
        return NKNS_OK;
    }
    fat32_find_ctx_t fc;
    kmemset(&fc, 0, sizeof(fc));
    fc.want = name;
    fc.want_dir = true;
    int rc = fat32_enum_dir(parent_clus, true, fat32_find_cb, &fc);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (!fc.found || fc.match.first_clus < 2u) {
        return NKNS_ERR_NOT_READY;
    }
    *out_clus = fc.match.first_clus;
    return NKNS_OK;
}

int fat32_open_in_dir(uint32_t dir_clus, const char *name, fat32_file_t *out) {
    if (!g_card.ready || !out || !name || !name[0] || dir_clus < 2u) {
        return NKNS_ERR_NOT_READY;
    }
    if (g_card.fs_type == CARD_FS_EXFAT) {
        exfat_found_t f;
        int rc = exfat_find_in_dir(dir_clus, name, false, &f);
        if (rc != NKNS_OK) {
            return rc;
        }
        kmemset(out, 0, sizeof(*out));
        out->first_clus   = f.first_clus;
        out->cur_clus     = f.first_clus;
        out->file_size    = (f.data_len <= 0xFFFFFFFFULL) ? (uint32_t)f.data_len : 0xFFFFFFFFu;
        out->no_fat_chain = f.no_fat_chain;
        return NKNS_OK;
    }

    fat32_find_ctx_t fc;
    kmemset(&fc, 0, sizeof(fc));
    fc.want = name;
    fc.want_dir = false;
    int rc = fat32_enum_dir(dir_clus, false, fat32_find_cb, &fc);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (!fc.found) {
        return NKNS_ERR_NOT_READY;
    }
    return fat32_open_entry(&fc.match, out);
}

int fat32_open_root(const char *name, fat32_file_t *out) {
    return fat32_open_in_dir(g_card.root_clus, name, out);
}

int fat32_seek(fat32_file_t *f, uint32_t target_pos) {
    if (!g_card.ready || !f) {
        return NKNS_ERR_BAD_ARG;
    }
    if (target_pos > f->file_size) {
        return NKNS_ERR_BAD_ARG;
    }
    if (target_pos == f->pos) {
        return NKNS_OK;
    }
    if (target_pos == f->file_size) {
        f->pos = target_pos;
        f->sec_valid = false;
        return NKNS_OK;
    }
    uint32_t clus_bytes = g_card.sec_per_clus_u32 * 512u;
    if (clus_bytes == 0u || f->first_clus < 2u) {
        return NKNS_ERR_IO;
    }
    uint32_t target_clus_idx = target_pos / clus_bytes;
    uint32_t clus = f->first_clus;
    if (f->no_fat_chain) {
        clus = f->first_clus + target_clus_idx;
    } else {
        uint32_t cur_idx = f->pos / clus_bytes;
        uint32_t hops = target_clus_idx;
        if (target_pos >= f->pos && f->cur_clus >= 2u && !fs_is_eof_cluster(f->cur_clus)) {
            clus = f->cur_clus;
            hops = target_clus_idx - cur_idx;
        }
        for (uint32_t i = 0u; i < hops; i++) {
            uint32_t next = 0u;
            int rc = fat_next_cluster(clus, &next);
            if (rc != NKNS_OK || next < 2u || fs_is_eof_cluster(next)) {
                return NKNS_ERR_IO;
            }
            clus = next;
        }
    }
    uint32_t in_clus = target_pos % clus_bytes;
    f->cur_clus = clus;
    f->clus_sec_idx = in_clus / 512u;
    f->sec_off = in_clus % 512u;
    f->pos = target_pos;
    f->sec_valid = false;
    return NKNS_OK;
}

int fat32_read(fat32_file_t *f, void *buf, uint32_t len, uint32_t *out_read) {
    if (!g_card.ready || !f || !buf) {
        return NKNS_ERR_BAD_ARG;
    }
    uint8_t *dst = (uint8_t *)buf;
    uint32_t total = 0u;
    if (f->pos >= f->file_size) {
        if (out_read) {
            *out_read = 0u;
        }
        return NKNS_OK;
    }
    uint32_t remain = f->file_size - f->pos;
    if (len > remain) {
        len = remain;
    }

    while (len > 0u) {
        if (f->cur_clus < 2u || fs_is_eof_cluster(f->cur_clus)) {
            return NKNS_ERR_IO;
        }
        if (!f->sec_valid) {
            uint64_t lba = clus_to_lba64(f->cur_clus) + (uint64_t)f->clus_sec_idx;
            int rc = blk_read_sector(lba, f->sec_buf);
            if (rc != NKNS_OK) {
                return rc;
            }
            f->sec_valid = true;
        }
        uint32_t avail = 512u - f->sec_off;
        uint32_t take = (len < avail) ? len : avail;
        kmemcpy(dst, f->sec_buf + f->sec_off, take);
        dst    += take;
        total  += take;
        len    -= take;
        f->pos += take;
        f->sec_off += take;

        if (f->sec_off >= 512u) {
            f->sec_off = 0u;
            f->sec_valid = false;
            f->clus_sec_idx++;
            if (f->clus_sec_idx >= g_card.sec_per_clus_u32) {
                f->clus_sec_idx = 0u;
                if (f->no_fat_chain) {
                    f->cur_clus++;
                } else {
                    uint32_t next = 0u;
                    int rc = fat_next_cluster(f->cur_clus, &next);
                    if (rc != NKNS_OK) {
                        return rc;
                    }
                    f->cur_clus = next;
                }
            }
        }
    }

    if (out_read) {
        *out_read = total;
    }
    return NKNS_OK;
}

int fat32_create_in_dir(uint32_t dir_clus, const char *name83, fat32_write_file_t *out) {
    if (!g_card.ready || !out || dir_clus < 2u) {
        return NKNS_ERR_NOT_READY;
    }
    if (g_card.fs_type == CARD_FS_EXFAT) {
        return exfat_create_in_dir(dir_clus, name83, out);
    }

    uint8_t target[11];
    if (!format_name_83(name83, target)) {
        return NKNS_ERR_BAD_ARG;
    }

    uint8_t sec[512];
    uint32_t clus = dir_clus;
    uint32_t last_clus = clus;
    uint32_t guard = 0u;
    bool have_free = false;
    uint64_t free_lba = 0ULL;
    uint32_t free_idx = 0u;
    bool found_existing = false;
    uint64_t exist_lba = 0ULL;
    uint32_t exist_idx = 0u;
    uint32_t exist_fclus = 0u;

    while (clus >= 2u && !fs_is_eof_cluster(clus) && guard++ < 4096u) {
        last_clus = clus;
        uint64_t base_lba = clus_to_lba64(clus);
        bool hit_end = false;
        for (uint32_t s = 0u; s < g_card.sec_per_clus_u32; s++) {
            uint64_t lba = base_lba + (uint64_t)s;
            int rc = blk_read_sector(lba, sec);
            if (rc != NKNS_OK) {
                return rc;
            }
            for (uint32_t e = 0u; e < 16u; e++) {
                const uint8_t *ent = sec + e * 32u;
                if (ent[0] == 0x00u) {
                    if (!have_free) {
                        have_free = true;
                        free_lba = lba;
                        free_idx = e;
                    }
                    hit_end = true;
                    break;
                }
                if (ent[0] == 0xE5u) {
                    if (!have_free) {
                        have_free = true;
                        free_lba = lba;
                        free_idx = e;
                    }
                    continue;
                }
                if ((ent[11] & 0x0Fu) == 0x0Fu || (ent[11] & 0x18u) != 0u) {
                    continue;
                }
                if (kmemcmp(ent, target, 11) == 0) {
                    found_existing = true;
                    exist_lba = lba;
                    exist_idx = e;
                    exist_fclus = ((uint32_t)rd_le16(ent + 20) << 16) | (uint32_t)rd_le16(ent + 26);
                    break;
                }
            }
            if (found_existing || hit_end) break;
        }
        if (found_existing || hit_end) break;
        uint32_t next = 0u;
        int rc = fat_next_cluster(clus, &next);
        if (rc != NKNS_OK) {
            return rc;
        }
        clus = next;
    }

    uint64_t slot_lba = 0ULL;
    uint32_t slot_idx = 0u;
    if (found_existing) {
        if (exist_fclus >= 2u) {
            int rc = fat32_free_chain(exist_fclus);
            if (rc != NKNS_OK) {
                return rc;
            }
        }
        slot_lba = exist_lba;
        slot_idx = exist_idx;
    } else if (have_free) {
        slot_lba = free_lba;
        slot_idx = free_idx;
    } else {
        uint32_t new_dir_clus = 0u;
        int rc = fat32_alloc_cluster(last_clus, &new_dir_clus);
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = fat_flush_cache();
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = zero_cluster(new_dir_clus);
        if (rc != NKNS_OK) {
            return rc;
        }
        slot_lba = clus_to_lba64(new_dir_clus);
        slot_idx = 0u;
    }

    int rc = blk_read_sector(slot_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    uint8_t *ent = sec + slot_idx * 32u;
    kmemset(ent, 0, 32);
    kmemcpy(ent, target, 11);
    ent[11] = 0x20u;
    wr_le16(ent + 16, (uint16_t)(((2026u - 1980u) << 9) | (12u << 5) | 13u));
    wr_le16(ent + 18, (uint16_t)(((2026u - 1980u) << 9) | (12u << 5) | 13u));
    wr_le16(ent + 24, (uint16_t)(((2026u - 1980u) << 9) | (12u << 5) | 13u));
    rc = blk_write_sector(slot_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }

    kmemset(out, 0, sizeof(*out));
    out->dir_lba = slot_lba;
    out->dir_idx = slot_idx;
    out->open = true;
    return NKNS_OK;
}

int fat32_create_root(const char *name83, fat32_write_file_t *out) {
    return fat32_create_in_dir(g_card.root_clus, name83, out);
}

int fat32_mkdir_in(uint32_t parent_clus, const char *name83, uint32_t *out_clus) {
    if (!g_card.ready || !name83 || !out_clus || parent_clus < 2u) {
        return NKNS_ERR_NOT_READY;
    }
    if (g_card.fs_type == CARD_FS_EXFAT) {
        return exfat_mkdir_in_dir(parent_clus, name83, out_clus);
    }

    uint32_t exist = 0u;
    if (fat32_find_subdir(parent_clus, name83, &exist) == NKNS_OK && exist >= 2u) {
        *out_clus = exist;
        return NKNS_OK;
    }

    uint8_t target[11];
    if (!format_name_83(name83, target)) {
        return NKNS_ERR_BAD_ARG;
    }

    uint32_t new_clus = 0u;
    int rc = fat32_alloc_cluster(0u, &new_clus);
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = fat_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = zero_cluster(new_clus);
    if (rc != NKNS_OK) {
        return rc;
    }

    /* Populate standard FAT32 "." and ".." directory entries in sector 0 of new_clus. */
    uint8_t sec[512];
    kmemset(sec, 0, sizeof(sec));
    uint16_t dt = (uint16_t)(((2026u - 1980u) << 9) | (12u << 5) | 13u);
    kmemset(sec + 0, ' ', 11);
    sec[0] = '.';
    sec[11] = 0x10u;
    wr_le16(sec + 16, dt);
    wr_le16(sec + 18, dt);
    wr_le16(sec + 24, dt);
    wr_le16(sec + 20, (uint16_t)(new_clus >> 16));
    wr_le16(sec + 26, (uint16_t)(new_clus & 0xFFFFu));

    uint32_t dotdot_clus = (parent_clus == g_card.root_clus) ? 0u : parent_clus;
    kmemset(sec + 32, ' ', 11);
    sec[32] = '.';
    sec[33] = '.';
    sec[32 + 11] = 0x10u;
    wr_le16(sec + 32 + 16, dt);
    wr_le16(sec + 32 + 18, dt);
    wr_le16(sec + 32 + 24, dt);
    wr_le16(sec + 32 + 20, (uint16_t)(dotdot_clus >> 16));
    wr_le16(sec + 32 + 26, (uint16_t)(dotdot_clus & 0xFFFFu));

    rc = blk_write_sector(clus_to_lba64(new_clus), sec);
    if (rc != NKNS_OK) {
        return rc;
    }

    /* Locate free/deleted slot in parent_clus (growing parent_clus if full). */
    uint32_t clus = parent_clus;
    uint32_t last_clus = clus;
    uint32_t guard = 0u;
    bool have_free = false;
    uint64_t free_lba = 0ULL;
    uint32_t free_idx = 0u;

    while (clus >= 2u && !fs_is_eof_cluster(clus) && guard++ < 4096u) {
        last_clus = clus;
        uint64_t base_lba = clus_to_lba64(clus);
        bool hit_end = false;
        for (uint32_t s = 0u; s < g_card.sec_per_clus_u32; s++) {
            uint64_t lba = base_lba + (uint64_t)s;
            rc = blk_read_sector(lba, sec);
            if (rc != NKNS_OK) {
                return rc;
            }
            for (uint32_t e = 0u; e < 16u; e++) {
                uint8_t b0 = sec[e * 32u];
                if (b0 == 0x00u) {
                    if (!have_free) {
                        have_free = true;
                        free_lba = lba;
                        free_idx = e;
                    }
                    hit_end = true;
                    break;
                }
                if (b0 == 0xE5u && !have_free) {
                    have_free = true;
                    free_lba = lba;
                    free_idx = e;
                }
            }
            if (have_free || hit_end) break;
        }
        if (have_free || hit_end) break;
        uint32_t next = 0u;
        rc = fat_next_cluster(clus, &next);
        if (rc != NKNS_OK) {
            return rc;
        }
        clus = next;
    }

    if (!have_free) {
        uint32_t grow_clus = 0u;
        rc = fat32_alloc_cluster(last_clus, &grow_clus);
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = fat_flush_cache();
        if (rc != NKNS_OK) {
            return rc;
        }
        rc = zero_cluster(grow_clus);
        if (rc != NKNS_OK) {
            return rc;
        }
        free_lba = clus_to_lba64(grow_clus);
        free_idx = 0u;
    }

    rc = blk_read_sector(free_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    uint8_t *ent = sec + free_idx * 32u;
    kmemset(ent, 0, 32);
    kmemcpy(ent, target, 11);
    ent[11] = 0x10u;
    wr_le16(ent + 16, dt);
    wr_le16(ent + 18, dt);
    wr_le16(ent + 24, dt);
    wr_le16(ent + 20, (uint16_t)(new_clus >> 16));
    wr_le16(ent + 26, (uint16_t)(new_clus & 0xFFFFu));
    rc = blk_write_sector(free_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }

    fat32_invalidate_fsinfo();
    *out_clus = new_clus;
    return blk_flush();
}

int fat32_free_bytes(uint64_t *out_free) {
    if (!g_card.ready || !out_free) {
        return NKNS_ERR_NOT_READY;
    }
    (void)bm_flush_cache();
    (void)fat_flush_cache();

    uint64_t clus_bytes = (uint64_t)g_card.sec_per_clus_u32 * 512ULL;
    uint32_t total = g_card.total_clusters;
    uint64_t free_clus = 0ULL;

    if (g_card.fs_type == CARD_FS_EXFAT) {
        uint32_t bit = 0u;
        while (bit < total) {
            uint64_t byte_off = (uint64_t)(bit >> 3);
            if (byte_off >= g_card.exfat_bitmap_len) {
                break;
            }
            int rc = bm_load_sector_for_byte(byte_off);
            if (rc != NKNS_OK) {
                return rc;
            }
            uint32_t sec_end = ((bit / 4096u) + 1u) * 4096u;
            if (sec_end > total) {
                sec_end = total;
            }
            while (bit + 8u <= sec_end && (bit & 7u) == 0u) {
                uint8_t b = (uint8_t)(~g_bm_cache[(bit >> 3) & 511u]);
                while (b) {
                    b &= (uint8_t)(b - 1u);
                    free_clus++;
                }
                bit += 8u;
            }
            while (bit < sec_end) {
                uint8_t b = g_bm_cache[(bit >> 3) & 511u];
                if ((b & (1u << (bit & 7u))) == 0u) {
                    free_clus++;
                }
                bit++;
            }
        }
    } else {
        uint32_t max_c = 2u + total;
        uint32_t c = 2u;
        while (c < max_c) {
            uint64_t fat_sec = g_card.fat_start_lba64 + ((uint64_t)c / 128ULL);
            int rc = fat_load_sector(fat_sec);
            if (rc != NKNS_OK) {
                return rc;
            }
            uint32_t idx = c % 128u;
            uint32_t sec_end = ((c / 128u) + 1u) * 128u;
            if (sec_end > max_c) {
                sec_end = max_c;
            }
            for (; c < sec_end; c++, idx++) {
                if ((rd_le32(g_fat_cache + idx * 4u) & 0x0FFFFFFFu) == 0u) {
                    free_clus++;
                }
            }
        }
    }

    *out_free = free_clus * clus_bytes;
    return NKNS_OK;
}

static int write_ensure_cluster(fat32_write_file_t *f) {
    if (f->cur_clus >= 2u && f->clus_sec_idx < g_card.sec_per_clus_u32) {
        return NKNS_OK;
    }
    uint32_t next_clus = 0u;
    int rc = fat32_alloc_cluster(f->cur_clus, &next_clus);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (f->first_clus == 0u) {
        f->first_clus = next_clus;
    }
    f->cur_clus = next_clus;
    f->clus_sec_idx = 0u;
    return NKNS_OK;
}

int fat32_write(fat32_write_file_t *f, const void *buf, uint32_t len) {
    if (!g_card.ready || !f || !f->open || (!buf && len > 0u)) {
        return NKNS_ERR_BAD_ARG;
    }
    const uint8_t *src = (const uint8_t *)buf;

    while (len > 0u) {
        int rc = write_ensure_cluster(f);
        if (rc != NKNS_OK) {
            return rc;
        }

        if (f->sec_off == 0u && len >= 512u) {
            uint32_t avail_secs = g_card.sec_per_clus_u32 - f->clus_sec_idx;
            uint32_t want_secs = len / 512u;
            uint32_t run = (want_secs < avail_secs) ? want_secs : avail_secs;
            uint64_t lba = clus_to_lba64(f->cur_clus) + (uint64_t)f->clus_sec_idx;
            rc = blk_write_sectors(lba, src, run);
            if (rc != NKNS_OK) {
                return rc;
            }
            uint32_t nbytes = run * 512u;
            src += nbytes;
            len -= nbytes;
            f->bytes_written += nbytes;
            f->clus_sec_idx += run;
            continue;
        }

        uint32_t avail = 512u - f->sec_off;
        uint32_t take = (len < avail) ? len : avail;
        kmemcpy(f->sec_buf + f->sec_off, src, take);
        src += take;
        len -= take;
        f->sec_off += take;
        f->bytes_written += take;

        if (f->sec_off == 512u) {
            uint64_t lba = clus_to_lba64(f->cur_clus) + (uint64_t)f->clus_sec_idx;
            rc = blk_write_sector(lba, f->sec_buf);
            if (rc != NKNS_OK) {
                return rc;
            }
            f->sec_off = 0u;
            f->clus_sec_idx++;
        }
    }
    return NKNS_OK;
}

int fat32_close(fat32_write_file_t *f) {
    if (!g_card.ready || !f || !f->open) {
        return NKNS_ERR_BAD_ARG;
    }

    if (f->sec_off > 0u) {
        int rc = write_ensure_cluster(f);
        if (rc != NKNS_OK) {
            return rc;
        }
        kmemset(f->sec_buf + f->sec_off, 0, 512u - f->sec_off);
        uint64_t lba = clus_to_lba64(f->cur_clus) + (uint64_t)f->clus_sec_idx;
        rc = blk_write_sector(lba, f->sec_buf);
        if (rc != NKNS_OK) {
            return rc;
        }
        f->sec_off = 0u;
    }

    int rc = bm_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = fat_flush_cache();
    if (rc != NKNS_OK) {
        return rc;
    }

    if (g_card.fs_type == CARD_FS_EXFAT) {
        uint8_t *e1 = f->exfat_entries + 32;
        wr_le64(e1 + 8, (uint64_t)f->bytes_written);
        wr_le32(e1 + 20, f->first_clus);
        wr_le64(e1 + 24, (uint64_t)f->bytes_written);
        wr_le16(f->exfat_entries + 2, exfat_entry_set_checksum(f->exfat_entries, 3u));
        for (uint32_t k = 0u; k < 3u; k++) {
            rc = exfat_write_slot(f->exfat_slot_lba[k], f->exfat_slot_idx[k],
                                  f->exfat_entries + k * 32u);
            if (rc != NKNS_OK) {
                return rc;
            }
        }
        f->open = false;
        return blk_flush();
    }

    uint8_t sec[512];
    rc = blk_read_sector(f->dir_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    uint8_t *ent = sec + f->dir_idx * 32u;
    wr_le16(ent + 20, (uint16_t)(f->first_clus >> 16));
    wr_le16(ent + 26, (uint16_t)(f->first_clus & 0xFFFFu));
    wr_le32(ent + 28, f->bytes_written);
    rc = blk_write_sector(f->dir_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }

    fat32_invalidate_fsinfo();
    f->open = false;
    return blk_flush();
}

int fat32_rename_root(const char *old_name83, const char *new_name83) {
    if (!g_card.ready) {
        return NKNS_ERR_NOT_READY;
    }
    if (g_card.fs_type == CARD_FS_EXFAT) {
        return exfat_rename_root(old_name83, new_name83);
    }

    uint8_t old11[11], new11[11];
    if (!format_name_83(old_name83, old11) || !format_name_83(new_name83, new11)) {
        return NKNS_ERR_BAD_ARG;
    }

    uint8_t sec[512];
    uint32_t clus = g_card.root_clus;
    uint32_t guard = 0u;
    bool found_old = false;
    uint64_t old_lba = 0ULL;
    uint32_t old_idx = 0u;

    while (clus >= 2u && !fs_is_eof_cluster(clus) && guard++ < 4096u) {
        uint64_t base_lba = clus_to_lba64(clus);
        bool hit_end = false;
        for (uint32_t s = 0u; s < g_card.sec_per_clus_u32; s++) {
            uint64_t lba = base_lba + (uint64_t)s;
            int rc = blk_read_sector(lba, sec);
            if (rc != NKNS_OK) {
                return rc;
            }
            bool dirty = false;
            for (uint32_t e = 0u; e < 16u; e++) {
                uint8_t *ent = sec + e * 32u;
                if (ent[0] == 0x00u) {
                    hit_end = true;
                    break;
                }
                if (ent[0] == 0xE5u || (ent[11] & 0x0Fu) == 0x0Fu || (ent[11] & 0x18u) != 0u) {
                    continue;
                }
                if (kmemcmp(ent, new11, 11) == 0) {
                    uint32_t fclus = ((uint32_t)rd_le16(ent + 20) << 16) | (uint32_t)rd_le16(ent + 26);
                    ent[0] = 0xE5u;
                    dirty = true;
                    if (fclus >= 2u) {
                        (void)fat32_free_chain(fclus);
                    }
                } else if (kmemcmp(ent, old11, 11) == 0) {
                    found_old = true;
                    old_lba = lba;
                    old_idx = e;
                }
            }
            if (dirty) {
                rc = blk_write_sector(lba, sec);
                if (rc != NKNS_OK) {
                    return rc;
                }
            }
            if (hit_end) break;
        }
        if (hit_end) break;
        uint32_t next = 0u;
        int rc = fat_next_cluster(clus, &next);
        if (rc != NKNS_OK) {
            return rc;
        }
        clus = next;
    }

    if (!found_old) {
        return NKNS_ERR_NOT_READY;
    }
    int rc = blk_read_sector(old_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    kmemcpy(sec + old_idx * 32u, new11, 11);
    rc = blk_write_sector(old_lba, sec);
    if (rc != NKNS_OK) {
        return rc;
    }
    return blk_flush();
}
