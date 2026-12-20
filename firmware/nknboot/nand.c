/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 EXS_NF NAND controller (0x1780_0000) and read-only ANAND FTL mount.
 */

#include "nand.h"
#include "usb_dwc3.h"
#include "sdhci_fat32.h"
#include "crypto.h"

static void nand_dcache_clean_inv(uint64_t addr, size_t len) {
    uint64_t el = arch_current_el();
    uint64_t sctlr = 0;
    if (el == 3ULL) {
        __asm__ volatile("mrs %0, sctlr_el3" : "=r"(sctlr));
    } else if (el == 2ULL) {
        __asm__ volatile("mrs %0, sctlr_el2" : "=r"(sctlr));
    } else {
        __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    }
    if ((sctlr & (1ULL << 2)) != 0ULL) {
        uint64_t p = addr & ~63ULL;
        uint64_t end = addr + (uint64_t)len;
        while (p < end) {
            __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
            p += 64ULL;
        }
    }
    dsb_sy();
    isb();
}

#define NF_REG_CMD      0x000ULL
#define NF_REG_ADDR     0x004ULL
#define NF_REG_DMA_LO   0x008ULL
#define NF_REG_DMA_HI   0x00CULL
#define NF_REG_STATUS   0x014ULL
#define NF_REG_IRQ_ST   0x110ULL
#define NF_REG_IRQ_EN   0x114ULL
#define NF_REG_READY    0x118ULL
#define NF_REG_FIFO_ST  0x120ULL
#define NF_REG_IRQ_128  0x128ULL
#define NF_REG_IRQ_138  0x138ULL
#define NF_REG_IRQ_14C  0x14CULL
#define NF_REG_SEC_CFG  0x400ULL
#define NF_REG_SEC_SIZE 0x404ULL
#define NF_REG_DMA_CTRL 0x410ULL
#define NF_REG_DEV_GEOM 0x424ULL
#define NF_REG_DEV_AREA 0x428ULL
#define NF_REG_ECC_CFG  0x42CULL
#define NF_REG_CTRL_43C 0x43CULL
#define NF_REG_BURST    0x440ULL
#define NF_REG_CTRL_VER 0x800ULL
#define NF_REG_CTRL_FT  0x804ULL
#define NF_REG_DEV_P0   0x808ULL
#define NF_REG_DEV_P1   0x80CULL
#define NF_REG_DEV_FEAT 0x814ULL
#define NF_REG_DEV_BLKS 0x818ULL
#define NF_REG_DEV_REV  0x81CULL
#define NF_REG_WR_GATE  0x1000ULL /* sec2 0x40c5ec90: mandatory bit0 write gate around CMD_PROG_1P */
#define NF_REG_ECC_100C 0x100CULL
#define NF_REG_ECC_1010 0x1010ULL
#define SC2007_EXS_NF_HEALTH 0x17A00304ULL /* sec2 0x40c5ed9c: bit 0 must be 0 when ready */

#define NF_CMD_BLOCK_ERASE  0x40001000u
#define NF_CMD_DEVICE_RESET 0x40001100u
#define NF_CMD_PROG_1P      0x40202100u
#define NF_CMD_READ_1P      0x40202200u
#define NF_CMD_CLEAR_ERR    0x80000201u
#define NF_STATUS_DONE      0x8000u
#define NF_STATUS_ERR       0x4000u
#define NF_STATUS_ERASED    0x0002u
#define NF_OOB_USER_BYTES   24u
#define NF_SEC_SIZE_2K_24B  (((0x0400u + NF_OOB_USER_BYTES) << 16) | 0x0400u)
#define NF_ANAND_SB_BLKS    10u
#define NF_ANAND_ROOT_BLKS  4u
#define NF_ANAND_LOG_BLKS   2u
#define NF_ANAND_USER_BLKS  (NAND_TOTAL_BLOCKS - NF_ANAND_SB_BLKS) /* 1014 */
#define NF_ANAND_LOG_BLK_N  ((NF_ANAND_USER_BLKS * 850u) / 1000u)  /* 861 */
#define NF_ANAND_LOG_PAGES  (NF_ANAND_LOG_BLK_N * NAND_PPB)        /* 55104 */

/* Real SC2007 silicon physical DDR4 base (32-bit DMA 0x4100_0000 -> 0x08_0100_0000). */
#define SC2007_PHYS_NAND_DMA_BUF 0x0801000000ULL
#define SC2007_PHYS_NAND_L2P_BUF 0x0802000000ULL

static const char ANAND_SIG[33] = ".__ANAND_DEVICE_DRIVER_SIG_TJ__.";

static nand_info_t    g_nand;
static nand_hw_diag_t g_nf_diag;
static bool           g_nf_hw_ready;
static bool           g_nf_real_silicon;
static uint32_t       g_nf_phys_blocks;
static uint32_t       g_nf_page_bytes = NAND_MAIN_SIZE;
static uint32_t       g_nf_oob_bytes  = NAND_OOB_SIZE;
static uint32_t       g_nf_meta_bytes = NF_OOB_USER_BYTES;
static uint32_t       g_nf_ppb        = NAND_PPB;
static uint32_t       g_nf_dev_geom;
static uint32_t       g_nf_dev_blks;
static uint32_t       g_nf_dev_feat;
static uint64_t       g_nf_dma_buf = SC2007_NAND_DMA_BUF;
static uint64_t       g_nf_l2p_buf = SC2007_NAND_L2P_BUF;
static uint32_t       g_nf_last_err_stage; /* 0=none, 1=fifo_to, 2=status_to, 3=ecc_err_nonreal */
static uint32_t       g_nf_last_status;
#if !NKN_READONLY_NOR
static uint32_t       g_nf_blk_state[NAND_TOTAL_BLOCKS];
static uint8_t        g_nf_valid_bmap[8192];
#endif

static void nand_set_ecc_mode(bool ecc_on) {
    uint32_t ecc = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_ECC_CFG);
    uint32_t page_b = g_nf_page_bytes ? g_nf_page_bytes : NAND_MAIN_SIZE;
    if (ecc_on) {
        mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_CFG, (ecc & ~0x701u) | 0x301u);
        mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_100C, 0xFFFF0002u);
    } else {
        mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_CFG, ecc & ~0x701u);
        mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_100C, 0xFFFF0000u);
    }
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_1010, page_b);
    dsb_sy();
}

static bool nand_wait_fifo_ready(uint64_t limit_ticks) {
    uint64_t start = arch_cntpct();
    while ((mmio_read32(SC2007_EXS_NF_BASE + NF_REG_FIFO_ST) & 0xFFu) == 1u) {
        if (usb_dwc3_present()) {
            usb_cdc_poll();
        }
        if ((arch_cntpct() - start) > limit_ticks) {
            return false;
        }
        delay_us(2);
    }
    return true;
}

static bool nand_wait_cmd_done(uint64_t limit_ticks, uint32_t *out_st) {
    uint64_t start = arch_cntpct();
    uint32_t st = 0u;
    for (;;) {
        st = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_STATUS);
        if ((st & (NF_STATUS_DONE | NF_STATUS_ERR)) != 0u) {
            if (out_st) {
                *out_st = st;
            }
            return true;
        }
        if (usb_dwc3_present()) {
            usb_cdc_poll();
        }
        if ((arch_cntpct() - start) > limit_ticks) {
            if (out_st) {
                *out_st = st;
            }
            return false;
        }
    }
}

static void nand_clear_irq_status(void) {
    uint32_t v;
    v = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_IRQ_ST) & 0x00770000u;
    if (v) mmio_write32(SC2007_EXS_NF_BASE + NF_REG_IRQ_ST, v);
    v = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_IRQ_128) & 0xFFu;
    if (v) mmio_write32(SC2007_EXS_NF_BASE + NF_REG_IRQ_128, v);
    v = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_IRQ_138) & 0xFFu;
    if (v) mmio_write32(SC2007_EXS_NF_BASE + NF_REG_IRQ_138, v);
    v = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_IRQ_14C) & 0xFFu;
    if (v) mmio_write32(SC2007_EXS_NF_BASE + NF_REG_IRQ_14C, v);
}

static void nand_clear_ecc_err(void) {
    /* Exact sec2 0x40c5ec14 sequence: clear latched EXS_NF ECC/erased error state. */
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 10ULL; /* 100 ms */
    while ((mmio_read32(SC2007_EXS_NF_BASE + NF_REG_FIFO_ST) & 0xFFu) == 1u) {
        if (usb_dwc3_present()) usb_cdc_poll();
        if ((arch_cntpct() - start) > limit) return;
        delay_us(2);
    }
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ADDR, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_LO, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_HI, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_CMD, NF_CMD_CLEAR_ERR);
    start = arch_cntpct();
    while ((mmio_read32(SC2007_EXS_NF_BASE + NF_REG_STATUS) & NF_STATUS_DONE) == 0u) {
        if (usb_dwc3_present()) usb_cdc_poll();
        if ((arch_cntpct() - start) > limit) break;
    }
    nand_clear_irq_status();
}

int nand_device_reset(void) {
    if (!g_nf_hw_ready) {
        return NKNS_ERR_NOT_READY;
    }
    uint64_t limit = arch_cntfrq() / 2ULL; /* 500 ms */
    if (!nand_wait_fifo_ready(limit)) {
        g_nf_last_err_stage = 1u;
        return NKNS_ERR_IO;
    }
    if (g_nf_real_silicon) {
        nand_clear_irq_status();
    }
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ADDR, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_LO, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_HI, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_CMD, NF_CMD_DEVICE_RESET);
    uint32_t st = 0u;
    if (!nand_wait_cmd_done(limit, &st)) {
        g_nf_last_err_stage = 2u;
        g_nf_last_status = st;
        return NKNS_ERR_IO;
    }
    g_nf_last_status = st;
    if ((st & NF_STATUS_ERR) != 0u) {
        nand_clear_ecc_err();
        return NKNS_ERR_IO;
    }
    return NKNS_OK;
}

static int nand_read_phys_strict(uint32_t phys_page, bool ecc_on,
                                 uint8_t *main_out, uint32_t main_cap,
                                 uint8_t *oob_out, uint32_t oob_cap,
                                 uint32_t *out_st) {
    if (!g_nf_hw_ready) {
        return NKNS_ERR_NOT_READY;
    }
    uint32_t ppb = g_nf_ppb ? g_nf_ppb : NAND_PPB;
    uint32_t max_pages = (g_nf_phys_blocks ? g_nf_phys_blocks : NAND_TOTAL_BLOCKS) * ppb;
    if (phys_page >= max_pages) {
        return NKNS_ERR_BAD_ARG;
    }

    uint32_t page_bytes = g_nf_page_bytes ? g_nf_page_bytes : NAND_MAIN_SIZE;
    uint32_t oob_bytes  = g_nf_oob_bytes ? g_nf_oob_bytes : NAND_OOB_SIZE;
    uint32_t meta_bytes = g_nf_meta_bytes ? g_nf_meta_bytes : NF_OOB_USER_BYTES;
    uint32_t total_dma  = page_bytes + oob_bytes;
    if (total_dma > NAND_MAX_PAGE_SIZE) {
        total_dma = NAND_MAX_PAGE_SIZE;
    }

    nand_set_ecc_mode(ecc_on);

    uint64_t dma_buf = g_nf_dma_buf;
    kmemset((void *)dma_buf, 0xFF, total_dma);
    nand_dcache_clean_inv(dma_buf, total_dma);

    if (g_nf_real_silicon) {
        nand_clear_irq_status();
    }

    uint64_t limit = arch_cntfrq() / 2ULL; /* 500 ms */
    if (!nand_wait_fifo_ready(limit)) {
        g_nf_last_err_stage = 1u;
        g_nf_last_status = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_FIFO_ST);
        return NKNS_ERR_IO;
    }

    uint32_t sec_cnt = page_bytes / 1024u;
    if (sec_cnt < 2u || sec_cnt > 4u) {
        sec_cnt = 2u;
    }
    uint32_t sec_sz = ((0x0400u + meta_bytes) << 16) | 0x0400u;
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_SEC_CFG, sec_cnt);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_SEC_SIZE, sec_sz);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ADDR, phys_page);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_LO, 0x41000000u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_HI, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_CMD, NF_CMD_READ_1P);

    uint32_t st = 0u;
    if (!nand_wait_cmd_done(limit, &st)) {
        g_nf_last_err_stage = 2u;
        g_nf_last_status = st;
        return NKNS_ERR_IO;
    }
    g_nf_last_status = st;
    if (out_st) {
        *out_st = st;
    }
    if ((st & NF_STATUS_ERR) != 0u) {
        nand_clear_ecc_err();
    }

    nand_dcache_clean_inv(dma_buf, total_dma);
    const uint8_t *src = (const uint8_t *)dma_buf;
    if (main_out && main_cap > 0u) {
        uint32_t cp = (page_bytes < main_cap) ? page_bytes : main_cap;
        kmemcpy(main_out, src, cp);
    }
    if (oob_out && oob_cap > 0u) {
        uint32_t cp = (oob_bytes < oob_cap) ? oob_bytes : oob_cap;
        kmemcpy(oob_out, src + page_bytes, cp);
    }
    return NKNS_OK;
}

/*
 * Exact sec2 0x41192ae8 -> 0x41188334 two-step factory/runtime bad-block probe:
 *   1. Read page (blk * 64 + 0) with ECC-ON (SKIP=2).
 *   2. If erased / unencoded ECC error (st & 0x4002 == 0x4002), re-read with
 *      ECC-OFF / SKIP=0 so physical spare byte 2048 lands in oob[0].
 *   3. Retry once after DEVICE_RESET on hard bus errors; good iff oob[0] == 0xFF.
 */
bool nand_block_is_good(uint32_t blk) {
    if (!g_nf_hw_ready || blk >= NAND_TOTAL_BLOCKS) {
        return false;
    }
    uint32_t phys_page = blk * NAND_PPB;
    uint8_t oob[NAND_OOB_SIZE];

    for (uint32_t attempt = 0u; attempt < 2u; attempt++) {
        uint32_t st = 0u;
        kmemset(oob, 0x00, sizeof(oob));
        int rc = nand_read_phys_strict(phys_page, true, NULL, 0u, oob, sizeof(oob), &st);
        if (rc == NKNS_OK) {
            if ((st & NF_STATUS_ERR) == 0u) {
                return (oob[0] == 0xFFu);
            }
            if ((st & (NF_STATUS_ERR | NF_STATUS_ERASED)) == (NF_STATUS_ERR | NF_STATUS_ERASED)) {
                uint32_t st2 = 0u;
                kmemset(oob, 0x00, sizeof(oob));
                int rc2 = nand_read_phys_strict(phys_page, false, NULL, 0u, oob, sizeof(oob), &st2);
                nand_set_ecc_mode(true);
                if (rc2 == NKNS_OK && (st2 & NF_STATUS_ERR) == 0u) {
                    return (oob[0] == 0xFFu);
                }
            }
        }
        nand_set_ecc_mode(true);
        if (attempt == 0u) {
            (void)nand_device_reset();
        }
    }
    nand_set_ecc_mode(true);
    return false;
}

int nand_erase_block(uint32_t blk) {
#if NKN_READONLY_NOR
    (void)blk;
    return NKNS_ERR_DANGER;
#else
    if (!g_nf_hw_ready) {
        return NKNS_ERR_NOT_READY;
    }
    if (blk >= NAND_TOTAL_BLOCKS) {
        return NKNS_ERR_BAD_ARG;
    }

    nand_set_ecc_mode(true);
    if (g_nf_real_silicon) {
        nand_clear_irq_status();
    }

    uint64_t limit = arch_cntfrq() / 2ULL; /* 500 ms */
    if (!nand_wait_fifo_ready(limit)) {
        g_nf_last_err_stage = 1u;
        return NKNS_ERR_IO;
    }

    /* Exact sec2 0x41188054: do NOT touch 0x1000, 0x400, or 0x404 on block erase. */
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ADDR, blk * NAND_PPB);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_LO, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_HI, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_CMD, NF_CMD_BLOCK_ERASE);

    uint32_t st = 0u;
    if (!nand_wait_cmd_done(limit, &st)) {
        g_nf_last_err_stage = 2u;
        g_nf_last_status = st;
        return NKNS_ERR_IO;
    }
    g_nf_last_status = st;
    if ((st & NF_STATUS_ERR) != 0u) {
        nand_clear_ecc_err();
        return NKNS_ERR_IO;
    }
    return NKNS_OK;
#endif
}

int nand_program_page(uint32_t phys_page, const uint8_t *main_in, const uint8_t oob24[24]) {
#if NKN_READONLY_NOR
    (void)phys_page;
    (void)main_in;
    (void)oob24;
    return NKNS_ERR_DANGER;
#else
    if (!g_nf_hw_ready) {
        return NKNS_ERR_NOT_READY;
    }
    if (phys_page >= NAND_TOTAL_PAGES || !oob24) {
        return NKNS_ERR_BAD_ARG;
    }

    nand_set_ecc_mode(true);

    uint64_t dma_buf = g_nf_dma_buf;
    uint8_t *dst = (uint8_t *)dma_buf;
    if (main_in) {
        kmemcpy(dst, main_in, NAND_MAIN_SIZE);
    } else {
        kmemset(dst, 0xFF, NAND_MAIN_SIZE);
    }
    kmemcpy(dst + NAND_MAIN_SIZE, oob24, NF_OOB_USER_BYTES);
    nand_dcache_clean_inv(dma_buf, NAND_MAIN_SIZE + NF_OOB_USER_BYTES);

    if (g_nf_real_silicon) {
        nand_clear_irq_status();
    }

    /* Exact sec2 0x40c5e050..0x40c5e0e8 mandatory EXS_NF+0x1000 bit 0 write gate:
     * set bit 0 BEFORE pushing CMD_PROG_1P and clear IMMEDIATELY after push (and
     * on FIFO timeout) BEFORE polling CMD_STATUS (0x014). */
    uint32_t wg = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_WR_GATE);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_WR_GATE, wg | 1u);

    uint64_t limit = arch_cntfrq() / 2ULL; /* 500 ms */
    if (!nand_wait_fifo_ready(limit)) {
        mmio_write32(SC2007_EXS_NF_BASE + NF_REG_WR_GATE,
                     mmio_read32(SC2007_EXS_NF_BASE + NF_REG_WR_GATE) & ~1u);
        g_nf_last_err_stage = 1u;
        return NKNS_ERR_IO;
    }

    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_SEC_CFG, 2u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_SEC_SIZE, NF_SEC_SIZE_2K_24B);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ADDR, phys_page);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_LO, 0x41000000u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_HI, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_CMD, NF_CMD_PROG_1P);

    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_WR_GATE,
                 mmio_read32(SC2007_EXS_NF_BASE + NF_REG_WR_GATE) & ~1u);

    uint32_t st = 0u;
    if (!nand_wait_cmd_done(limit, &st)) {
        g_nf_last_err_stage = 2u;
        g_nf_last_status = st;
        return NKNS_ERR_IO;
    }
    g_nf_last_status = st;
    if ((st & NF_STATUS_ERR) != 0u) {
        nand_clear_ecc_err();
        return NKNS_ERR_IO;
    }
    return NKNS_OK;
#endif
}

int nand_mark_block_bad(uint32_t blk) {
#if NKN_READONLY_NOR
    (void)blk;
    return NKNS_ERR_DANGER;
#else
    if (!g_nf_hw_ready || blk >= NAND_TOTAL_BLOCKS) {
        return NKNS_ERR_BAD_ARG;
    }
    /* Exact sec2 0x41192b4c: best-effort erase, then ECC-ON page 0 program with oob[0]=0x00. */
    (void)nand_erase_block(blk);
    uint8_t oob[NF_OOB_USER_BYTES];
    kmemset(oob, 0xFF, sizeof(oob));
    oob[0] = 0x00u;
    return nand_program_page(blk * NAND_PPB, NULL, oob);
#endif
}

int nand_read_phys_ex(uint32_t phys_page,
                      uint8_t *main_out, uint32_t main_cap,
                      uint8_t *oob_out, uint32_t oob_cap) {
    if (!g_nf_hw_ready) {
        return NKNS_ERR_NOT_READY;
    }
    uint32_t ppb = g_nf_ppb ? g_nf_ppb : NAND_PPB;
    uint32_t max_pages = (g_nf_phys_blocks ? g_nf_phys_blocks : NAND_TOTAL_BLOCKS) * ppb;
    if (phys_page >= max_pages) {
        return NKNS_ERR_BAD_ARG;
    }

    uint32_t page_bytes = g_nf_page_bytes ? g_nf_page_bytes : NAND_MAIN_SIZE;
    uint32_t oob_bytes  = g_nf_oob_bytes ? g_nf_oob_bytes : NAND_OOB_SIZE;
    uint32_t meta_bytes = g_nf_meta_bytes ? g_nf_meta_bytes : NF_OOB_USER_BYTES;
    uint32_t total_dma  = page_bytes + oob_bytes;
    if (total_dma > NAND_MAX_PAGE_SIZE) {
        total_dma = NAND_MAX_PAGE_SIZE;
    }

    uint64_t dma_buf = g_nf_dma_buf;
    /* EXS_NF 32-bit DMA alias 0x4100_0000 -> physical 0x08_0100_0000 on real SC2007
     * (and 0x0A_0100_0000 on QEMU nikon-z8). */
    uint32_t dma_local = 0x41000000u;

    /* Pre-fill entire DMA page (main + OOB) with 0xFF so erased/bad pages
     * never leak stale bytes from a prior transfer on real silicon. */
    kmemset((void *)dma_buf, 0xFF, total_dma);
    nand_dcache_clean_inv(dma_buf, total_dma);

    if (g_nf_real_silicon) {
        nand_clear_irq_status();
    }

    /* Wait for EXS_NF command FIFO ready (bit[7:0] != 1, per sec2 0x40c5e774). */
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 2ULL; /* 500 ms */
    while ((mmio_read32(SC2007_EXS_NF_BASE + NF_REG_FIFO_ST) & 0xFFu) == 1u) {
        if (usb_dwc3_present()) {
            usb_cdc_poll();
        }
        if ((arch_cntpct() - start) > limit) {
            g_nf_last_err_stage = 1u;
            g_nf_last_status = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_FIFO_ST);
            return NKNS_ERR_IO;
        }
        delay_us(2);
    }

    /* Program dynamic sector count (2 for 2K, 4 for 4K) + ECC-protected user OOB. */
    uint32_t sec_cnt = page_bytes / 1024u;
    if (sec_cnt < 2u || sec_cnt > 4u) {
        sec_cnt = 2u;
    }
    uint32_t sec_sz = ((0x0400u + meta_bytes) << 16) | 0x0400u;
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_SEC_CFG, sec_cnt);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_SEC_SIZE, sec_sz);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ADDR, phys_page);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_LO, dma_local);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_HI, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_CMD, NF_CMD_READ_1P);

    start = arch_cntpct();
    uint32_t st = 0;
    for (;;) {
        st = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_STATUS);
        if (st & (NF_STATUS_DONE | NF_STATUS_ERR)) {
            break;
        }
        if (usb_dwc3_present()) {
            usb_cdc_poll();
        }
        if ((arch_cntpct() - start) > limit) {
            g_nf_last_err_stage = 2u;
            g_nf_last_status = st;
            return NKNS_ERR_IO;
        }
    }
    g_nf_last_status = st;
    if ((st & NF_STATUS_ERR) != 0u) {
        if (g_nf_real_silicon) {
            nand_clear_ecc_err();
        } else {
            g_nf_last_err_stage = 3u;
            return NKNS_ERR_IO;
        }
    }

    nand_dcache_clean_inv(dma_buf, total_dma);

    const uint8_t *src = (const uint8_t *)dma_buf;
    if (main_out && main_cap > 0u) {
        uint32_t cp = (page_bytes < main_cap) ? page_bytes : main_cap;
        kmemcpy(main_out, src, cp);
    }
    if (oob_out && oob_cap > 0u) {
        uint32_t cp = (oob_bytes < oob_cap) ? oob_bytes : oob_cap;
        kmemcpy(oob_out, src + page_bytes, cp);
    }
    return NKNS_OK;
}

int nand_read_phys(uint32_t phys_page, uint8_t *main_out, uint8_t *oob_out) {
    return nand_read_phys_ex(phys_page, main_out, NAND_MAIN_SIZE, oob_out, NAND_OOB_SIZE);
}

int nand_init_and_mount(void) {
    kmemset(&g_nand, 0, sizeof(g_nand));
    kmemset(&g_nf_diag, 0, sizeof(g_nf_diag));
    g_nf_hw_ready = false;
    g_nf_real_silicon = false;
    g_nf_phys_blocks = NAND_TOTAL_BLOCKS;
    g_nf_page_bytes = NAND_MAIN_SIZE;
    g_nf_oob_bytes = NAND_OOB_SIZE;
    g_nf_meta_bytes = NF_OOB_USER_BYTES;
    g_nf_ppb = NAND_PPB;
    g_nf_dev_geom = 0u;
    g_nf_dev_blks = 0u;
    g_nf_dev_feat = 0u;

    /* Detect real SC2007 silicon via USB DWC3 / CRG responsiveness (independent of
     * cable attach, so offline card-only dumps on real silicon always use physical
     * DDR4 0x08_0100_0000 and real-silicon erased-page ECC error clearing). */
    uint32_t tmp = 0u, rdy = 0u;
    fault_info_t fi;
    usb_dwc3_status_t ust;
    usb_dwc3_get_status(&ust);
    bool crg_live = (ust.crg_live != 0u) || usb_dwc3_present();
    if (!crg_live && probe_read32(SC2007_CRG_CLK_USB, &tmp, &fi) == 0 && tmp != 0u) {
        crg_live = true;
    }
    if (!crg_live && probe_read32(SC2007_CRG_CLK_SDHCI, &tmp, &fi) == 0 && tmp != 0u) {
        crg_live = true;
    }
    g_nf_real_silicon = crg_live;
    g_nf_last_err_stage = 0u;
    g_nf_last_status = 0u;

    /* Select real SC2007 physical DDR4 (0x08_0100_0000) vs QEMU DRAM (0x0A_0100_0000). */
    if (g_nf_real_silicon && probe_read32(SC2007_PHYS_NAND_DMA_BUF, &tmp, &fi) == 0) {
        g_nf_dma_buf = SC2007_PHYS_NAND_DMA_BUF;
        g_nf_l2p_buf = SC2007_PHYS_NAND_L2P_BUF;
    } else {
        g_nf_dma_buf = SC2007_NAND_DMA_BUF;
        g_nf_l2p_buf = SC2007_NAND_L2P_BUF;
    }

    /* Fault-safe probe of EXS & EXS_NF before touching controller registers. */
    if (probe_read32(SC2007_EXS_CTRL_ADDR, &tmp, &fi) != 0 ||
        probe_read32(SC2007_EXS_RST_ADDR, &tmp, &fi) != 0) {
        return NKNS_ERR_NOT_READY;
    }

    /* Enable SC2007 CRG EXS_NF clocks (clk_id 0x2d & 0x2c at 0x0D15_20AC, sec2 0x40c5d3d4). */
    if (probe_read32(SC2007_CRG_CLK_USB, &tmp, &fi) == 0) {
        mmio_write32(SC2007_CRG_CLK_USB, 0x00800000u);
        mmio_write32(SC2007_CRG_CLK_USB, 0x00020000u);
        delay_us(100);
    }

    /* Release EXS NAND control and staged reset lines via exact sec2 0x40c5ecfc RMW
     * so upper EXS reset bits [31:3] (PCIe/SDHCI/USB) are strictly preserved. */
    mmio_write32(SC2007_EXS_CTRL_ADDR, 1u);
    uint32_t exs_rst = mmio_read32(SC2007_EXS_RST_ADDR);
    mmio_write32(SC2007_EXS_RST_ADDR, exs_rst & ~1u);
    mmio_write32(SC2007_EXS_RST_ADDR, exs_rst & ~3u);
    mmio_write32(SC2007_EXS_RST_ADDR, exs_rst & ~7u);
    delay_us(2000);
    mmio_write32(SC2007_EXS_RST_ADDR, (exs_rst & ~7u) | 1u);
    mmio_write32(SC2007_EXS_RST_ADDR, (exs_rst & ~7u) | 3u);
    mmio_write32(SC2007_EXS_RST_ADDR, exs_rst | 7u);
    dsb_sy();

    /* Poll EXS_NF ready bit 9 (0x200) up to 1000 ms for ONFI/chip auto-discovery. */
    uint64_t t0 = arch_cntpct();
    uint64_t tlim = arch_cntfrq(); /* 1000 ms */
    bool got_rdy = false;
    while ((arch_cntpct() - t0) < tlim) {
        if (usb_dwc3_present()) {
            usb_cdc_poll();
        }
        if (probe_read32(SC2007_EXS_NF_BASE + NF_REG_READY, &rdy, &fi) != 0) {
            return NKNS_ERR_NOT_READY;
        }
        if ((rdy & 0x200u) != 0u) {
            got_rdy = true;
            break;
        }
        delay_us(500);
    }
    if (!got_rdy) {
        return NKNS_ERR_NOT_READY;
    }
    /* Exact sec2 0x40c5ed9c health check: EXS syscon +0x304 bit 0 must be 0 when present. */
    uint32_t nf_health = 0u;
    if (probe_read32(SC2007_EXS_NF_HEALTH, &nf_health, &fi) == 0 && (nf_health & 1u) != 0u) {
        return NKNS_ERR_NOT_READY;
    }

    /* Probe complete EXS_NF ID / ONFI / geometry registers latched during auto-discovery. */
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_CTRL_VER, &g_nf_diag.ctrl_ver, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_CTRL_FT,  &g_nf_diag.ctrl_feat, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_P0,   &g_nf_diag.dev_params0, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_P1,   &g_nf_diag.dev_params1, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_GEOM, &g_nf_diag.dev_geom, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_AREA, &g_nf_diag.dev_areas, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_FEAT, &g_nf_diag.dev_feat, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_BLKS, &g_nf_diag.dev_blks, &fi);
    (void)probe_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_REV,  &g_nf_diag.dev_rev, &fi);

    g_nf_dev_geom = g_nf_diag.dev_geom;
    g_nf_dev_blks = g_nf_diag.dev_blks;
    g_nf_dev_feat = g_nf_diag.dev_feat;

    g_nf_diag.mfr_id = (uint8_t)(g_nf_diag.dev_params0 & 0xFFu);
    g_nf_diag.dev_id = (uint8_t)((g_nf_diag.dev_params0 >> 8) & 0xFFu);
    g_nf_diag.onfi   = ((g_nf_diag.dev_params1 & 0x1u) != 0u ||
                        ((g_nf_diag.dev_params0 >> 31) & 1u) != 0u) ? 1u : 0u;

    /* Decode dynamic page size & spare area from DEV_AREAS (0x428) when populated. */
    uint32_t raw_main  = g_nf_diag.dev_areas & 0xFFFFu;
    uint32_t raw_spare = (g_nf_diag.dev_areas >> 16) & 0xFFFFu;
    if (raw_main == 2048u || raw_main == 4096u) {
        g_nf_page_bytes = raw_main;
    }
    if (raw_spare >= 64u && raw_spare <= NAND_MAX_OOB_SIZE) {
        g_nf_oob_bytes = raw_spare;
    } else if (g_nf_page_bytes == 4096u) {
        g_nf_oob_bytes = 224u;
    }
    g_nf_meta_bytes = (g_nf_page_bytes >= 4096u) ? 48u : NF_OOB_USER_BYTES;

    /* Decode dynamic pages-per-block & LUN count from DEV_GEOM (0x424) + DEV_BLKS (0x818). */
    uint32_t raw_ppb = g_nf_diag.dev_geom & 0xFFFFu;
    if (raw_ppb == 32u || raw_ppb == 64u || raw_ppb == 128u || raw_ppb == 256u) {
        g_nf_ppb = raw_ppb;
    }
    uint32_t luns = (g_nf_diag.dev_geom >> 20) & 0xFu;
    if (luns == 0u || luns > 8u) {
        luns = 1u;
    }
    g_nf_diag.luns = (uint8_t)luns;

    if (g_nf_diag.dev_blks > 0u) {
        uint32_t hw_blocks = luns * g_nf_diag.dev_blks;
        if (hw_blocks >= 256u && hw_blocks <= NAND_MAX_BLOCKS) {
            g_nf_phys_blocks = hw_blocks;
        }
    }

    g_nf_diag.page_bytes   = g_nf_page_bytes;
    g_nf_diag.spare_bytes  = g_nf_oob_bytes;
    g_nf_diag.meta_bytes   = g_nf_meta_bytes;
    g_nf_diag.ppb          = g_nf_ppb;
    g_nf_diag.total_blocks = g_nf_phys_blocks;

    /* Configure EXS_NF DMA/burst/BCH-ECC registers per sec2 0x40c5e5cc & 0x40c5e670. */
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_DMA_CTRL,
                 mmio_read32(SC2007_EXS_NF_BASE + NF_REG_DMA_CTRL) | 1u);
    uint32_t c43c = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_CTRL_43C) & ~3u;
    uint32_t feat = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_DEV_FEAT);
    g_nf_dev_feat = feat;
    g_nf_diag.dev_feat = feat;
    if ((feat & (1u << 17)) != 0u) c43c |= 1u;
    if ((feat & (1u << 16)) != 0u) c43c |= 2u;
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_CTRL_43C, c43c);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_IRQ_EN, 0u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_BURST, 0x0001001Fu);
    uint32_t ecc = mmio_read32(SC2007_EXS_NF_BASE + NF_REG_ECC_CFG);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_CFG, (ecc & ~0x701u) | 0x301u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_100C, 0xFFFF0002u);
    mmio_write32(SC2007_EXS_NF_BASE + NF_REG_ECC_1010, g_nf_page_bytes);
    dsb_sy();

    g_nf_hw_ready = true;
    g_nand.total_blocks = g_nf_phys_blocks;
    (void)nand_device_reset();

    uint8_t page_main[NAND_MAX_MAIN_SIZE];
    uint8_t page_oob[NAND_MAX_OOB_SIZE];

    bool     found_sb = false;
    uint64_t best_seq = 0;
    uint32_t total_blocks = 0;
    uint32_t logical_pages = 0;
    uint32_t root_block = 0;
    uint16_t root_blks[4] = { 0u, 0u, 0u, 0u };

    /* Scan superblock candidate blocks 0..31, even pages 0,2..62 (OOB type 8),
     * stopping early in each block on the first non-SB/erased page. */
    for (uint32_t blk = 0; blk < 32u; blk++) {
        for (uint32_t pg = 0; pg < g_nf_ppb; pg += 2u) {
            int rc = nand_read_phys_ex(blk * g_nf_ppb + pg, page_main, sizeof(page_main), page_oob, sizeof(page_oob));
            if (rc != NKNS_OK) {
                break;
            }
            if (page_oob[0] != 0xFFu || page_oob[1] != 8u) {
                break;
            }
            if (kmemcmp(page_main, ANAND_SIG, 32) != 0) {
                break;
            }
            uint64_t seq = ((uint64_t)rd_le32(page_oob + 16) << 32) | (uint64_t)rd_le32(page_oob + 20);
            if (!found_sb || seq >= best_seq) {
                found_sb = true;
                best_seq = seq;
                total_blocks = rd_le16(page_main + 0x2C);
                root_block = rd_le16(page_main + 0xD0);
                for (uint32_t r = 0u; r < 4u; r++) {
                    root_blks[r] = rd_le16(page_main + 0xD0u + r * 2u);
                }
                logical_pages = rd_le32(page_main + 0xE0);
            }
        }
    }

    if (!found_sb) {
        return NKNS_ERR_NOT_READY;
    }
    if (total_blocks == 0u || total_blocks > NAND_MAX_BLOCKS) {
        total_blocks = g_nf_phys_blocks;
    }
    if (total_blocks > g_nf_phys_blocks) {
        g_nf_phys_blocks = total_blocks;
    }
    if (logical_pages > NAND_ANAND_MAX_LPNS) {
        logical_pages = NAND_ANAND_MAX_LPNS;
    }

    uint32_t l2p_pages = (logical_pages + 511u) / 512u;
    if (l2p_pages == 0u) {
        l2p_pages = NAND_ANAND_L2P_PAGES;
    }
    if (l2p_pages > NAND_ANAND_MAX_L2P_P) {
        l2p_pages = NAND_ANAND_MAX_L2P_P;
    }

    uint32_t total_pages = total_blocks * g_nf_ppb;
    if (root_block >= total_blocks) {
        return NKNS_ERR_IO;
    }

    /* Populate L2P cache in DRAM from SB root_blks[0..3] (OOB type 4), handling
     * non-contiguous root blocks when bad blocks sit between root_blks[0] and [1]. */
    uint32_t *l2p = (uint32_t *)g_nf_l2p_buf;
    uint32_t mapped = 0;
    for (uint32_t t = 0; t < l2p_pages; t++) {
        uint32_t rel = 1u + t;
        uint32_t rslot = rel / g_nf_ppb;
        uint32_t rpg = rel % g_nf_ppb;
        uint32_t rblk = (rslot < 4u && root_blks[rslot] > 0u && root_blks[rslot] < total_blocks)
                            ? (uint32_t)root_blks[rslot]
                            : (root_block + rslot);
        uint32_t paddr = rblk * g_nf_ppb + rpg;
        if (paddr >= total_pages) {
            return NKNS_ERR_IO;
        }
        int rc = nand_read_phys_ex(paddr, page_main, sizeof(page_main), page_oob, sizeof(page_oob));
        if (rc != NKNS_OK) {
            return rc;
        }
        if (page_oob[0] != 0xFFu || page_oob[1] != 4u) {
            return NKNS_ERR_IO;
        }
        for (uint32_t k = 0; k < 512u; k++) {
            uint32_t ppage = rd_le32(page_main + k * 4u);
            uint32_t lpn = t * 512u + k;
            l2p[lpn] = ppage;
            if (lpn < logical_pages && ppage < total_pages) {
                mapped++;
            }
        }
    }

    g_nand.mounted       = 1u;
    g_nand.total_blocks  = total_blocks;
    g_nand.logical_pages = logical_pages;
    g_nand.mapped_pages  = mapped;
    g_nand.sb_seq        = best_seq;
    g_nand.root_block    = root_block;

    /* Probe logical LPN 0 to capture volume magic (expected "NISI"). */
    if (nand_read_logical(0u, page_main) == NKNS_OK) {
        kmemcpy(g_nand.nisi_magic, page_main, 4);
    }

    return NKNS_OK;
}

int nand_read_logical(uint32_t lpn, uint8_t *main_out) {
    if (!g_nand.mounted) {
        return NKNS_ERR_NOT_READY;
    }
    if (!main_out || lpn >= g_nand.logical_pages) {
        return NKNS_ERR_BAD_ARG;
    }
    const uint32_t *l2p = (const uint32_t *)g_nf_l2p_buf;
    uint32_t ppage = l2p[lpn];
    if (ppage == 0xFFFFFFFFu || ppage >= g_nand.total_blocks * NAND_PPB) {
        /* Unmapped logical page reads as erased 0xFF. */
        kmemset(main_out, 0xFF, NAND_MAIN_SIZE);
        return NKNS_OK;
    }
    return nand_read_phys(ppage, main_out, NULL);
}

void nand_get_info(nand_info_t *out) {
    if (out) {
        *out = g_nand;
    }
}

void nand_get_hw_diag(uint32_t *geom, uint32_t *blks, uint32_t *feat) {
    if (geom) *geom = g_nf_dev_geom;
    if (blks) *blks = g_nf_dev_blks;
    if (feat) *feat = g_nf_dev_feat;
}

void nand_get_full_diag(nand_hw_diag_t *out) {
    if (out) {
        *out = g_nf_diag;
    }
}

uint32_t nand_page_size(void) {
    return g_nf_page_bytes ? g_nf_page_bytes : NAND_MAIN_SIZE;
}

uint32_t nand_oob_size(void) {
    return g_nf_oob_bytes ? g_nf_oob_bytes : NAND_OOB_SIZE;
}

uint32_t nand_ppb(void) {
    return g_nf_ppb ? g_nf_ppb : NAND_PPB;
}

uint32_t nand_total_blocks(void) {
    if (g_nand.total_blocks > 0u) {
        return g_nand.total_blocks;
    }
    return g_nf_phys_blocks ? g_nf_phys_blocks : NAND_TOTAL_BLOCKS;
}

bool nand_hw_is_ready(void) {
    return g_nf_hw_ready;
}

bool nand_is_ready(void) {
    return g_nand.mounted != 0u;
}

bool nand_is_real_silicon(void) {
    return g_nf_real_silicon;
}

uint64_t nand_dma_buf_addr(void) {
    return g_nf_dma_buf;
}

uint32_t nand_last_err_stage(void) {
    return g_nf_last_err_stage;
}

uint32_t nand_last_nf_status(void) {
    return g_nf_last_status;
}

bool nand_probe_nisi_file(uint32_t dir_clus, const char *filename, uint32_t *out_pages) {
    if (!card_is_ready() || !filename || !filename[0]) {
        return false;
    }
    if (dir_clus < 2u) {
        dir_clus = fat32_root_cluster();
    }
    fat32_file_t f;
    if (fat32_open_in_dir(dir_clus, filename, &f) != NKNS_OK) {
        return false;
    }
    uint32_t rem = f.file_size % NAND_MAIN_SIZE;
    if (f.file_size < NAND_MAIN_SIZE || (rem != 0u && rem != 2u)) {
        return false;
    }
    uint32_t pages = (f.file_size - rem) / NAND_MAIN_SIZE;
    if (pages == 0u || pages > NF_ANAND_LOG_PAGES) {
        return false;
    }
    uint8_t magic[4];
    uint32_t got = 0u;
    if (fat32_read(&f, magic, 4u, &got) != NKNS_OK || got != 4u) {
        return false;
    }
    if (kmemcmp(magic, "NISI", 4u) != 0) {
        return false;
    }
    if (out_pages) {
        *out_pages = pages;
    }
    return true;
}

#if !NKN_READONLY_NOR
static bool bmap_is_good(const uint8_t bmap[128], uint32_t blk) {
    return (blk < NAND_TOTAL_BLOCKS) && ((bmap[blk >> 3] & (1u << (blk & 7u))) != 0u);
}

static void bmap_set_good(uint8_t bmap[128], uint32_t blk, bool good) {
    if (blk >= NAND_TOTAL_BLOCKS) {
        return;
    }
    if (good) {
        bmap[blk >> 3] |= (uint8_t)(1u << (blk & 7u));
    } else {
        bmap[blk >> 3] &= (uint8_t)~(1u << (blk & 7u));
    }
}

static bool page_is_all_ff(const uint8_t buf[NAND_MAIN_SIZE]) {
    for (uint32_t i = 0u; i < NAND_MAIN_SIZE; i++) {
        if (buf[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

static void anand_build_oob(uint8_t oob[NF_OOB_USER_BYTES], uint8_t ptype,
                            uint32_t f0, uint32_t f1, uint32_t f2, uint64_t *seq_io) {
    kmemset(oob, 0, NF_OOB_USER_BYTES);
    oob[0] = 0xFFu;
    oob[1] = ptype;
    wr_le32(oob + 4, f0);
    wr_le32(oob + 8, f1);
    wr_le32(oob + 12, f2);
    wr_le32(oob + 16, (uint32_t)((*seq_io) >> 32));
    wr_le32(oob + 20, (uint32_t)((*seq_io) & 0xFFFFFFFFu));
    (*seq_io)++;
}

static int nand_verify_page_exact(uint32_t phys_page, const uint8_t *want_main,
                                  const uint8_t want_oob[NF_OOB_USER_BYTES]) {
    uint8_t rb_main[NAND_MAIN_SIZE];
    uint8_t rb_oob[NAND_OOB_SIZE];
    uint32_t st = 0u;
    int rc = nand_read_phys_strict(phys_page, true, rb_main, sizeof(rb_main),
                                   rb_oob, sizeof(rb_oob), &st);
    if (rc != NKNS_OK || (st & NF_STATUS_ERR) != 0u) {
        return NKNS_ERR_VERIFY;
    }
    uint32_t ecc_bits = (st >> 2) & 0xFFu;
    if (ecc_bits >= 15u) {
        return NKNS_ERR_VERIFY;
    }
    if (want_main && kmemcmp(rb_main, want_main, NAND_MAIN_SIZE) != 0) {
        return NKNS_ERR_VERIFY;
    }
    if (want_oob && kmemcmp(rb_oob, want_oob, NF_OOB_USER_BYTES) != 0) {
        return NKNS_ERR_VERIFY;
    }
    return NKNS_OK;
}
#endif

int nand_restore_nisi_from_file(uint32_t dir_clus,
                                const char *filename,
                                nand_progress_fn prog_cb,
                                void *prog_ctx,
                                nand_restore_result_t *out) {
    nand_restore_result_t res;
    kmemset(&res, 0, sizeof(res));
#if NKN_READONLY_NOR
    (void)dir_clus;
    (void)filename;
    (void)prog_cb;
    (void)prog_ctx;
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

    /* Bring up EXS_NF hardware even if current NAND is blank/corrupt (unmount OK). */
    if (!g_nf_hw_ready) {
        (void)nand_init_and_mount();
    }
    if (!g_nf_hw_ready) {
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }
    if (g_nf_page_bytes != NAND_MAIN_SIZE || g_nf_ppb != NAND_PPB) {
        uart_puts("NKNNAND:ERR reason=unsupported_geometry\n");
        res.status = NKNS_ERR_UNSUPPORTED;
        if (out) *out = res;
        return NKNS_ERR_UNSUPPORTED;
    }

    /* Pass 1 (Zero NAND writes): validate NISI header, size/CRC16 trailer & readability. */
    fat32_file_t f;
    if (fat32_open_in_dir(dir_clus, filename, &f) != NKNS_OK) {
        res.status = NKNS_ERR_NOT_READY;
        if (out) *out = res;
        return NKNS_ERR_NOT_READY;
    }
    uint32_t rem = f.file_size % NAND_MAIN_SIZE;
    if (f.file_size < NAND_MAIN_SIZE || (rem != 0u && rem != 2u)) {
        res.status = NKNS_ERR_BAD_IMAGE;
        if (out) *out = res;
        return NKNS_ERR_BAD_IMAGE;
    }
    uint32_t data_bytes = f.file_size - rem;
    uint32_t nisi_pages = data_bytes / NAND_MAIN_SIZE;
    if (nisi_pages == 0u || nisi_pages > NF_ANAND_LOG_PAGES) {
        res.status = NKNS_ERR_BAD_IMAGE;
        if (out) *out = res;
        return NKNS_ERR_BAD_IMAGE;
    }

    uint8_t page_buf[NAND_MAIN_SIZE];
    uint32_t crc_state = 0u;
    uint16_t crc16 = 0u;
    if (prog_cb) prog_cb("Checking NAND backup file...", 0u, nisi_pages, prog_ctx);
    for (uint32_t p = 0u; p < nisi_pages; p++) {
        uint32_t got = 0u;
        if (fat32_read(&f, page_buf, NAND_MAIN_SIZE, &got) != NKNS_OK || got != NAND_MAIN_SIZE) {
            res.status = NKNS_ERR_IO;
            if (out) *out = res;
            return NKNS_ERR_IO;
        }
        if (p == 0u && kmemcmp(page_buf, "NISI", 4u) != 0) {
            uart_puts("NKNNAND:ERR reason=bad_nisi_magic\n");
            res.status = NKNS_ERR_BAD_IMAGE;
            if (out) *out = res;
            return NKNS_ERR_BAD_IMAGE;
        }
        crc_state = crc32_update(crc_state, page_buf, NAND_MAIN_SIZE);
        if (rem == 2u) {
            crc16 = crc16_xmodem_update(crc16, page_buf, NAND_MAIN_SIZE);
        }
        if (prog_cb && ((p & 255u) == 0u || p + 1u == nisi_pages)) {
            prog_cb("Checking NAND backup file...", p + 1u, nisi_pages, prog_ctx);
        }
    }
    if (rem == 2u) {
        uint8_t tr[2];
        uint32_t got = 0u;
        if (fat32_read(&f, tr, 2u, &got) != NKNS_OK || got != 2u || crc16 != rd_be16(tr)) {
            uart_puts("NKNNAND:ERR reason=nisi_crc16_mismatch\n");
            res.status = NKNS_ERR_CRC;
            if (out) *out = res;
            return NKNS_ERR_CRC;
        }
    }
    res.nisi_crc32 = crc_state;

    /* Pass 2 (Zero NAND writes): exact two-step factory/runtime bad-block scan 0..1023. */
    uint8_t good_bmap[128];
    kmemset(good_bmap, 0, sizeof(good_bmap));
    uint32_t good_cnt = 0u;
    if (prog_cb) prog_cb("Scanning NAND blocks...", 0u, NAND_TOTAL_BLOCKS, prog_ctx);
    for (uint32_t blk = 0u; blk < NAND_TOTAL_BLOCKS; blk++) {
        if (nand_block_is_good(blk)) {
            bmap_set_good(good_bmap, blk, true);
            good_cnt++;
        } else {
            res.bad_blocks_factory++;
        }
        if (prog_cb && ((blk & 63u) == 0u || blk + 1u == NAND_TOTAL_BLOCKS)) {
            prog_cb("Scanning NAND blocks...", blk + 1u, NAND_TOTAL_BLOCKS, prog_ctx);
        }
    }

    uint32_t need_data_blks = (nisi_pages + NAND_PPB - 1u) / NAND_PPB;
    uint32_t min_needed = NF_ANAND_SB_BLKS + NF_ANAND_ROOT_BLKS + NF_ANAND_LOG_BLKS + need_data_blks + 8u;
    if (good_cnt < min_needed) {
        uart_puts("NKNNAND:ERR reason=too_many_bad_blocks good=");
        uart_putdec(good_cnt);
        uart_puts("\n");
        res.status = NKNS_ERR_IO;
        if (out) *out = res;
        return NKNS_ERR_IO;
    }

    /* Pass 3: Erase ALL good blocks (NEVER touching bad blocks!) so no stale higher-seq SB survives. */
    if (prog_cb) prog_cb("Erasing NAND blocks...", 0u, NAND_TOTAL_BLOCKS, prog_ctx);
    for (uint32_t blk = 0u; blk < NAND_TOTAL_BLOCKS; blk++) {
        if (bmap_is_good(good_bmap, blk)) {
            if (nand_erase_block(blk) != NKNS_OK) {
                bmap_set_good(good_bmap, blk, false);
                (void)nand_mark_block_bad(blk);
                res.bad_blocks_runtime++;
            } else {
                res.blocks_erased++;
            }
        }
        if (prog_cb && ((blk & 31u) == 0u || blk + 1u == NAND_TOTAL_BLOCKS)) {
            prog_cb("Erasing NAND blocks...", blk + 1u, NAND_TOTAL_BLOCKS, prog_ctx);
        }
    }

    /* Pass 4: Allocate 10 SB blocks, 4 root blocks, 2 log blocks from verified good blocks. */
    uint16_t sb_blks[NF_ANAND_SB_BLKS];
    uint16_t root_blks[NF_ANAND_ROOT_BLKS];
    uint16_t log_blks[NF_ANAND_LOG_BLKS];
    uint32_t cursor = 0u;

    for (uint32_t i = 0u; i < NF_ANAND_SB_BLKS; i++) {
        while (cursor < NAND_TOTAL_BLOCKS && !bmap_is_good(good_bmap, cursor)) cursor++;
        if (cursor >= NAND_TOTAL_BLOCKS) { res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO; }
        sb_blks[i] = (uint16_t)cursor++;
    }
    uint32_t sb_blk = sb_blks[0];
    uint32_t first_user_blk = (uint32_t)sb_blks[NF_ANAND_SB_BLKS - 1u] + 1u;
    cursor = first_user_blk;

    for (uint32_t i = 0u; i < NF_ANAND_ROOT_BLKS; i++) {
        while (cursor < NAND_TOTAL_BLOCKS && !bmap_is_good(good_bmap, cursor)) cursor++;
        if (cursor >= NAND_TOTAL_BLOCKS) { res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO; }
        root_blks[i] = (uint16_t)cursor++;
    }
    for (uint32_t i = 0u; i < NF_ANAND_LOG_BLKS; i++) {
        while (cursor < NAND_TOTAL_BLOCKS && !bmap_is_good(good_bmap, cursor)) cursor++;
        if (cursor >= NAND_TOTAL_BLOCKS) { res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO; }
        log_blks[i] = (uint16_t)cursor++;
    }

    /* Initialize L2P, block-state, and valid-page bitmap tables. */
    uint32_t *l2p = (uint32_t *)g_nf_l2p_buf;
    for (uint32_t i = 0u; i < NAND_ANAND_L2P_PAGES * 512u; i++) {
        l2p[i] = 0xFFFFFFFFu;
    }
    kmemset(g_nf_blk_state, 0, sizeof(g_nf_blk_state));
    kmemset(g_nf_valid_bmap, 0, sizeof(g_nf_valid_bmap));
    for (uint32_t b = first_user_blk; b < NAND_TOTAL_BLOCKS; b++) {
        g_nf_blk_state[b - first_user_blk] = bmap_is_good(good_bmap, b) ? 0x00000004u : 0x00000007u;
    }
    for (uint32_t i = 0u; i < NF_ANAND_ROOT_BLKS; i++) {
        g_nf_blk_state[(uint32_t)root_blks[i] - first_user_blk] = 0x00000005u;
    }
    for (uint32_t i = 0u; i < NF_ANAND_LOG_BLKS; i++) {
        g_nf_blk_state[(uint32_t)log_blks[i] - first_user_blk] = 0x00000001u;
    }

    uint64_t seq = 1ULL;
    uint8_t oob[NF_OOB_USER_BYTES];

    /* Pass 5: Program NISI data blocks (skipping all-0xFF pages & relocating on program error). */
    if (prog_cb) prog_cb("Writing NAND data...", 0u, nisi_pages, prog_ctx);
    for (uint32_t lpn_base = 0u; lpn_base < nisi_pages; lpn_base += NAND_PPB) {
        uint32_t chunk_pages = nisi_pages - lpn_base;
        if (chunk_pages > NAND_PPB) {
            chunk_pages = NAND_PPB;
        }

        /* Quick check if all pages in this chunk are all-0xFF (unmapped). */
        if (fat32_seek(&f, lpn_base * NAND_MAIN_SIZE) != NKNS_OK) {
            res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO;
        }
        bool any_non_ff = false;
        for (uint32_t k = 0u; k < chunk_pages; k++) {
            uint32_t got = 0u;
            if (fat32_read(&f, page_buf, NAND_MAIN_SIZE, &got) != NKNS_OK || got != NAND_MAIN_SIZE) {
                res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO;
            }
            if (!page_is_all_ff(page_buf)) {
                any_non_ff = true;
                break;
            }
        }
        if (!any_non_ff) {
            continue;
        }

        bool blk_done = false;
        while (!blk_done) {
            while (cursor < NAND_TOTAL_BLOCKS && !bmap_is_good(good_bmap, cursor)) cursor++;
            if (cursor >= NAND_TOTAL_BLOCKS) {
                uart_puts("NKNNAND:ERR reason=out_of_good_data_blocks\n");
                res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO;
            }
            uint32_t dblk = cursor++;

            if (fat32_seek(&f, lpn_base * NAND_MAIN_SIZE) != NKNS_OK) {
                res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO;
            }

            uint32_t pg_in_blk = 0u;
            bool prog_failed = false;
            for (uint32_t k = 0u; k < chunk_pages; k++) {
                uint32_t got = 0u;
                if (fat32_read(&f, page_buf, NAND_MAIN_SIZE, &got) != NKNS_OK || got != NAND_MAIN_SIZE) {
                    res.status = NKNS_ERR_IO; if (out) *out = res; return NKNS_ERR_IO;
                }
                if (page_is_all_ff(page_buf)) {
                    l2p[lpn_base + k] = 0xFFFFFFFFu;
                    continue;
                }
                uint32_t ppage = dblk * NAND_PPB + pg_in_blk;
                anand_build_oob(oob, 2u, lpn_base + k, 0xFFFFFFFFu, 0x0000000Fu, &seq);
                if (nand_program_page(ppage, page_buf, oob) != NKNS_OK ||
                    nand_verify_page_exact(ppage, page_buf, oob) != NKNS_OK) {
                    prog_failed = true;
                    break;
                }
                l2p[lpn_base + k] = ppage;
                pg_in_blk++;
                res.pages_written++;
            }

            if (prog_failed) {
                /* Retire failed block and retry this 64-page chunk on next good block. */
                for (uint32_t k = 0u; k < chunk_pages; k++) {
                    l2p[lpn_base + k] = 0xFFFFFFFFu;
                }
                bmap_set_good(good_bmap, dblk, false);
                g_nf_blk_state[dblk - first_user_blk] = 0x00000007u;
                (void)nand_mark_block_bad(dblk);
                res.bad_blocks_runtime++;
            } else {
                uint32_t ublk = dblk - first_user_blk;
                g_nf_blk_state[ublk] = 0x00000001u;
                for (uint32_t j = 0u; j < pg_in_blk; j++) {
                    g_nf_valid_bmap[ublk * 8u + (j >> 3)] |= (uint8_t)(1u << (j & 7u));
                }
                blk_done = true;
            }
        }
        if (prog_cb) {
            uint32_t done_p = lpn_base + chunk_pages;
            if ((done_p & 255u) == 0u || done_p == nisi_pages) {
                prog_cb("Writing NAND data...", done_p, nisi_pages, prog_ctx);
            }
        }
    }

    /* Pass 6: Program Root Map across root_blks[0..1] (leaving tail & root_blks[2..3] erased). */
    if (prog_cb) prog_cb("Writing NAND storage table...", 0u, 115u, prog_ctx);
    {
        /* Root page 0 (type 3): active log blocks (both empty -> pg=0). */
        kmemset(page_buf, 0x00, sizeof(page_buf));
        wr_le16(page_buf + 0, log_blks[0]);
        wr_le16(page_buf + 2, log_blks[1]);
        page_buf[4] = 0u;
        page_buf[5] = 0u;
        anand_build_oob(oob, 3u, 0xFFFFFFFFu, 0xFFFFFFFFu, first_user_blk, &seq);
        uint32_t p0 = (uint32_t)root_blks[0] * NAND_PPB + 0u;
        if (nand_program_page(p0, page_buf, oob) != NKNS_OK ||
            nand_verify_page_exact(p0, page_buf, oob) != NKNS_OK) {
            res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
        }
        res.pages_written++;

        /* Root pages 1..108 (type 4): 108 L2P pages across root_blks[0] p1..63 + root_blks[1] p0..44. */
        for (uint32_t t = 0u; t < NAND_ANAND_L2P_PAGES; t++) {
            uint32_t rel = 1u + t;
            uint32_t paddr = (uint32_t)root_blks[rel / NAND_PPB] * NAND_PPB + (rel % NAND_PPB);
            for (uint32_t k = 0u; k < 512u; k++) {
                wr_le32(page_buf + k * 4u, l2p[t * 512u + k]);
            }
            anand_build_oob(oob, 4u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, &seq);
            if (nand_program_page(paddr, page_buf, oob) != NKNS_OK ||
                nand_verify_page_exact(paddr, page_buf, oob) != NKNS_OK) {
                res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
            }
            res.pages_written++;
            if (prog_cb && ((t & 15u) == 0u || t + 1u == NAND_ANAND_L2P_PAGES)) {
                prog_cb("Writing NAND storage table...", 1u + t, 115u, prog_ctx);
            }
        }

        /* Root pages 109..110 (root_blks[1] p45..46, type 5): 1024 x u32 block state table. */
        for (uint32_t p = 0u; p < 2u; p++) {
            uint32_t rel = 1u + NAND_ANAND_L2P_PAGES + p;
            uint32_t paddr = (uint32_t)root_blks[rel / NAND_PPB] * NAND_PPB + (rel % NAND_PPB);
            for (uint32_t k = 0u; k < 512u; k++) {
                wr_le32(page_buf + k * 4u, g_nf_blk_state[p * 512u + k]);
            }
            anand_build_oob(oob, 5u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, &seq);
            if (nand_program_page(paddr, page_buf, oob) != NKNS_OK ||
                nand_verify_page_exact(paddr, page_buf, oob) != NKNS_OK) {
                res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
            }
            res.pages_written++;
        }

        /* Root pages 111..114 (root_blks[1] p47..50, type 6): 8192 B valid-page bitmap. */
        for (uint32_t p = 0u; p < 4u; p++) {
            uint32_t rel = 1u + NAND_ANAND_L2P_PAGES + 2u + p;
            uint32_t paddr = (uint32_t)root_blks[rel / NAND_PPB] * NAND_PPB + (rel % NAND_PPB);
            kmemcpy(page_buf, g_nf_valid_bmap + p * NAND_MAIN_SIZE, NAND_MAIN_SIZE);
            anand_build_oob(oob, 6u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, &seq);
            if (nand_program_page(paddr, page_buf, oob) != NKNS_OK ||
                nand_verify_page_exact(paddr, page_buf, oob) != NKNS_OK) {
                res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
            }
            res.pages_written++;
        }
    }

    /* Pass 7: Commit Superblock LAST (crash-atomic: sb_blk p0 type 8 + p1 type 9). */
    if (prog_cb) prog_cb("Finalizing NAND storage...", 114u, 115u, prog_ctx);
    {
        uint16_t total_bad = (uint16_t)(res.bad_blocks_factory + res.bad_blocks_runtime);
        kmemset(page_buf, 0x00, sizeof(page_buf));
        kmemset(page_buf, 0xFF, 0x2F8u);
        kmemcpy(page_buf, ANAND_SIG, 33u);
        kmemset(page_buf + 0x24u, 0x00, 8u);
        wr_le16(page_buf + 0x2Cu, NAND_TOTAL_BLOCKS);
        wr_le16(page_buf + 0x2Eu, 0u);
        wr_le16(page_buf + 0x30u, NF_ANAND_USER_BLKS);
        wr_le16(page_buf + 0x32u, NF_ANAND_LOG_BLK_N);
        wr_le16(page_buf + 0x34u, NF_ANAND_SB_BLKS);
        wr_le16(page_buf + 0x36u, 0xFFFFu);
        wr_le32(page_buf + 0x38u, 0x00020000u);
        wr_le32(page_buf + 0x3Cu, 0x00400800u);
        wr_le32(page_buf + 0x40u, 0x00040100u);
        wr_le16(page_buf + 0x44u, total_bad);
        wr_le16(page_buf + 0x46u, 0u);
        wr_le16(page_buf + 0x48u, 0u);
        wr_le16(page_buf + 0x4Au, (uint16_t)first_user_blk);
        wr_le16(page_buf + 0x4Cu, total_bad);
        wr_le16(page_buf + 0x4Eu, 0xFFFFu);
        kmemcpy(page_buf + 0x50u, good_bmap, 128u);
        for (uint32_t r = 0u; r < NF_ANAND_ROOT_BLKS; r++) {
            wr_le16(page_buf + 0xD0u + r * 2u, root_blks[r]);
        }
        wr_le32(page_buf + 0xD8u, 1u);
        wr_le32(page_buf + 0xDCu, 0u);
        wr_le32(page_buf + 0xE0u, NF_ANAND_LOG_PAGES);
        wr_le32(page_buf + 0xE4u, 1u);
        kmemset(page_buf + 0xE8u, 0x00, 0x2DCu - 0xE8u);

        anand_build_oob(oob, 8u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, &seq);
        uint32_t sbp0 = sb_blk * NAND_PPB + 0u;
        if (nand_program_page(sbp0, page_buf, oob) != NKNS_OK ||
            nand_verify_page_exact(sbp0, page_buf, oob) != NKNS_OK) {
            res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
        }
        res.pages_written++;

        kmemset(page_buf, 0x00, sizeof(page_buf));
        anand_build_oob(oob, 9u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, &seq);
        uint32_t sbp1 = sb_blk * NAND_PPB + 1u;
        if (nand_program_page(sbp1, page_buf, oob) != NKNS_OK ||
            nand_verify_page_exact(sbp1, page_buf, oob) != NKNS_OK) {
            res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
        }
        res.pages_written++;
    }

    /* Pass 8: Fresh remount & full logical NISI CRC-32 verification! */
    if (prog_cb) prog_cb("Verifying NAND restore...", 0u, nisi_pages, prog_ctx);
    int mrc = nand_init_and_mount();
    if (mrc != NKNS_OK) {
        uart_puts("NKNNAND:ERR reason=post_restore_remount_failed rc=");
        uart_putdec((uint64_t)mrc);
        uart_puts("\n");
        res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
    }

    uint32_t rb_crc = 0u;
    for (uint32_t p = 0u; p < nisi_pages; p++) {
        if (nand_read_logical(p, page_buf) != NKNS_OK) {
            res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
        }
        rb_crc = crc32_update(rb_crc, page_buf, NAND_MAIN_SIZE);
        if (prog_cb && ((p & 255u) == 0u || p + 1u == nisi_pages)) {
            prog_cb("Verifying NAND restore...", p + 1u, nisi_pages, prog_ctx);
        }
    }
    if (rb_crc != res.nisi_crc32) {
        uart_puts("NKNNAND:ERR reason=post_restore_crc_mismatch\n");
        res.status = NKNS_ERR_VERIFY; if (out) *out = res; return NKNS_ERR_VERIFY;
    }

    res.sb_block = sb_blk;
    res.root_block = root_blks[0];
    res.status = NKNS_OK;

    uart_puts("NKNNAND:RESTORE_OK file=");
    uart_puts(filename);
    uart_puts(" pages=");
    uart_putdec(nisi_pages);
    uart_puts(" erased=");
    uart_putdec(res.blocks_erased);
    uart_puts(" bad_f=");
    uart_putdec(res.bad_blocks_factory);
    uart_puts(" bad_r=");
    uart_putdec(res.bad_blocks_runtime);
    uart_puts(" sb_blk=");
    uart_putdec(res.sb_block);
    uart_puts(" root_blk=");
    uart_putdec(res.root_block);
    uart_puts(" crc=0x");
    uart_puthex32(res.nisi_crc32);
    uart_puts("\n");

    if (out) *out = res;
    return NKNS_OK;
#endif
}
