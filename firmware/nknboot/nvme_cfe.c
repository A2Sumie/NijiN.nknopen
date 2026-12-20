/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Clean-room bare-metal AArch64 EL3 SC2007 DWC PCIe Gen3 cold-init and polled
 * NVMe 1.4 CFexpress Type B block driver (Port 2 PCIE10 primary for Z8/Z6III/ZR,
 * plus Port 0 PCIE00 for Z9 Slot 1).
 *
 * BootFW completely tears down NVMe, PCIe RC, resets, clocks, PERST#, and 3.3V
 * card power before jumping to SAPP; this module performs full fault-safe
 * cold-init and clean CC.SHN=1 shutdown.
 */

#include "nvme_cfe.h"
#include "usb_dwc3.h"

#if SC2007_CFE_PORT_MASK == 0u

int nvme_cfe_init(void) { return NKNS_ERR_NOT_READY; }
bool nvme_cfe_is_ready(void) { return false; }
uint32_t nvme_cfe_active_port(void) { return 0xFFu; }
uint32_t nvme_cfe_sector_size(void) { return 0u; }
uint64_t nvme_cfe_sector_count_512(void) { return 0ULL; }
int nvme_cfe_read_sectors(uint64_t lba512, uint8_t *out, uint32_t count) {
    (void)lba512; (void)out; (void)count;
    return NKNS_ERR_NOT_READY;
}
int nvme_cfe_write_sectors(uint64_t lba512, const uint8_t *in, uint32_t count) {
    (void)lba512; (void)in; (void)count;
    return NKNS_ERR_NOT_READY;
}
int nvme_cfe_flush(void) { return NKNS_OK; }
void nvme_cfe_shutdown(void) {}

#else /* SC2007_CFE_PORT_MASK != 0u */

/* SC2007 CRG / Reset / GPIO / EXS addresses for PCIe CFexpress ports */
#define SC2007_SYS_RST_030C      0x0D15030CULL
#define SC2007_SYS_RST_0310      0x0D150310ULL
#define SC2007_CFE_GPIO_PDR      0x0D151048ULL
#define SC2007_CFE_GPIO_DDR      0x0D151148ULL
#define SC2007_EXS_PCIE_BUS      0x17A00080ULL

/* NVMe Controller MMIO register offsets (all 64-bit regs accessed as 2x u32) */
#define NVME_REG_CAP_LO          0x0000ULL
#define NVME_REG_CAP_HI          0x0004ULL
#define NVME_REG_VS              0x0008ULL
#define NVME_REG_INTMS           0x000CULL
#define NVME_REG_INTMC           0x0010ULL
#define NVME_REG_CC              0x0014ULL
#define NVME_REG_CSTS            0x001CULL
#define NVME_REG_AQA             0x0024ULL
#define NVME_REG_ASQ_LO          0x0028ULL
#define NVME_REG_ASQ_HI          0x002CULL
#define NVME_REG_ACQ_LO          0x0030ULL
#define NVME_REG_ACQ_HI          0x0034ULL
#define NVME_REG_DBS             0x1000ULL

/* NVMe Opcodes */
#define NVME_ADMIN_CREATE_IOSQ   0x01u
#define NVME_ADMIN_CREATE_IOCQ   0x05u
#define NVME_ADMIN_IDENTIFY      0x06u

#define NVME_IO_FLUSH            0x00u
#define NVME_IO_WRITE            0x01u
#define NVME_IO_READ             0x02u

#define NVME_Q_DEPTH             32u
#define NVME_DMA_BUF_BYTES       65536u /* 64 KiB (16 x 4 KiB pages) */
#define NVME_PRP_MAX_ENTRIES     512u

typedef struct {
    uint32_t port_id;
    uint64_t dbi_base;
    uint64_t iatu_base;
    uint64_t cpu_win_base;
    uint64_t wrap_base;
    uint64_t exs_base;
    uint64_t cd_reg;
    uint32_t crg_clk_common_on;
    uint32_t crg_clk_lane_on;
    uint32_t crg_clk_off;
    uint32_t rst_030c_mask;
    uint32_t rst_0310_mask;
    uint32_t exs_bus_clear;
    uint32_t exs_bus_set;
    uint32_t gpio_pwr_bit;
    uint32_t gpio_oc_bit;
    uint32_t gpio_perst_bit;
} pcie_port_cfg_t;

static const pcie_port_cfg_t g_port_cfgs[2] = {
    /* Port 2 (PCIE10): Z8 Slot 1, Z9 Slot 2, ZR, Z6III */
    {
        .port_id           = 2u,
        .dbi_base          = 0x1A800000ULL,
        .iatu_base         = 0x1AB00000ULL,
        .cpu_win_base      = 0x600000000ULL,
        .wrap_base         = 0x17B80000ULL,
        .exs_base          = 0x17A00800ULL,
        .cd_reg            = 0x17A00044ULL,
        .crg_clk_common_on = 0x00080000u,
        .crg_clk_lane_on   = 0x02000000u,
        .crg_clk_off       = 0x030C0000u,
        .rst_030c_mask     = 0x00000100u,
        .rst_0310_mask     = 0x00200000u,
        .exs_bus_clear     = 0x00000006u,
        .exs_bus_set       = 0x00000004u,
        .gpio_pwr_bit      = (1u << 3),
        .gpio_oc_bit       = (1u << 9),
        .gpio_perst_bit    = (1u << 2),
    },
    /* Port 0 (PCIE00): Z9 Slot 1 */
    {
        .port_id           = 0u,
        .dbi_base          = 0x1A000000ULL,
        .iatu_base         = 0x1A300000ULL,
        .cpu_win_base      = 0x400000000ULL,
        .wrap_base         = 0x17B00000ULL,
        .exs_base          = 0x17A00700ULL,
        .cd_reg            = 0x17A00034ULL,
        .crg_clk_common_on = 0x00020000u,
        .crg_clk_lane_on   = 0x00200000u,
        .crg_clk_off       = 0x00330000u,
        .rst_030c_mask     = 0x00000040u,
        .rst_0310_mask     = 0x00100000u,
        .exs_bus_clear     = 0x00000003u,
        .exs_bus_set       = 0x00000001u,
        .gpio_pwr_bit      = (1u << 1),
        .gpio_oc_bit       = (1u << 7),
        .gpio_perst_bit    = (1u << 0),
    },
};

/* 4 KiB-aligned NVMe DMA structures placed directly in SAPP RAM (.bss). */
typedef struct __attribute__((packed)) {
    uint32_t cdw0;
    uint32_t nsid;
    uint32_t rsvd2;
    uint32_t rsvd3;
    uint64_t mptr;
    uint64_t prp1;
    uint64_t prp2;
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
} nvme_sqe_t;

typedef struct __attribute__((packed)) {
    uint32_t dw0;
    uint32_t dw1;
    uint16_t sq_head;
    uint16_t sq_id;
    uint16_t cid;
    uint16_t status_phase;
} nvme_cqe_t;

static nvme_sqe_t g_asq[NVME_Q_DEPTH]           __attribute__((aligned(4096)));
static nvme_cqe_t g_acq[NVME_Q_DEPTH]           __attribute__((aligned(4096)));
static nvme_sqe_t g_iosq[NVME_Q_DEPTH]          __attribute__((aligned(4096)));
static nvme_cqe_t g_iocq[NVME_Q_DEPTH]          __attribute__((aligned(4096)));
static uint64_t   g_prp_list[NVME_PRP_MAX_ENTRIES] __attribute__((aligned(4096)));
static uint8_t    g_nvme_dma[NVME_DMA_BUF_BYTES] __attribute__((aligned(4096)));

typedef struct {
    bool                    ready;
    const pcie_port_cfg_t  *cfg;
    uint64_t                bar0;
    uint32_t                db_stride;
    uint32_t                ready_timeout_ms;
    uint32_t                max_xfer_bytes;
    uint32_t                lba_size;     /* native sector size: 512 or 4096 */
    uint64_t                nsze_native;  /* total native sectors */
    uint64_t                nsze_512;     /* total 512-byte sectors */
    uint16_t                asq_tail;
    uint16_t                acq_head;
    uint8_t                 acq_phase;
    uint16_t                iosq_tail;
    uint16_t                iocq_head;
    uint8_t                 iocq_phase;
    uint16_t                next_cid;
} nvme_state_t;

static nvme_state_t g_nvme;

static void cfe_delay_ms(uint32_t ms) {
    for (uint32_t i = 0u; i < ms; i++) {
        delay_us(1000u);
        if (usb_dwc3_present() && ((i & 3u) == 0u)) {
            usb_cdc_poll();
        }
    }
}

static void gpio_masked_set(uint64_t reg, uint32_t bit_mask, bool val) {
    uint32_t tmp = 0u;
    fault_info_t fi;
    if (probe_read32(reg, &tmp, &fi) == 0) {
        uint32_t w = (bit_mask << 16) | (val ? bit_mask : 0u);
        mmio_write32(reg, w);
    }
}

static bool safe_mmio_r32(uint64_t addr, uint32_t *out) {
    fault_info_t fi;
    return probe_read32(addr, out, &fi) == 0;
}

static void nvme_dcache_clean_inv(const void *ptr, size_t len) {
    uint64_t sctlr = 0ULL;
    if (arch_current_el() == 3u) {
        __asm__ volatile("mrs %0, sctlr_el3" : "=r"(sctlr));
    } else {
        __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    }
    if ((sctlr & (1ULL << 2)) == 0ULL) {
        dsb_sy();
        return;
    }
    uint64_t start = ((uint64_t)ptr) & ~63ULL;
    uint64_t end = ((uint64_t)ptr + (uint64_t)len + 63ULL) & ~63ULL;
    for (uint64_t a = start; a < end; a += 64ULL) {
        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    }
    dsb_sy();
}

static uint32_t nvme_rd32(uint64_t off) {
    return mmio_read32(g_nvme.bar0 + off);
}

static void nvme_wr32(uint64_t off, uint32_t v) {
    mmio_write32(g_nvme.bar0 + off, v);
}

static void nvme_ring_sq(uint16_t qid, uint16_t tail) {
    uint64_t off = NVME_REG_DBS + (uint64_t)(2u * (uint32_t)qid) * (uint64_t)g_nvme.db_stride;
    dsb_sy();
    nvme_wr32(off, (uint32_t)tail);
}

static void nvme_ring_cq(uint16_t qid, uint16_t head) {
    uint64_t off = NVME_REG_DBS + (uint64_t)(2u * (uint32_t)qid + 1u) * (uint64_t)g_nvme.db_stride;
    nvme_wr32(off, (uint32_t)head);
}

static int nvme_submit_sync(bool is_admin, const nvme_sqe_t *cmd, uint32_t timeout_ms) {
    nvme_sqe_t *sq = is_admin ? g_asq : g_iosq;
    nvme_cqe_t *cq = is_admin ? g_acq : g_iocq;
    uint16_t *sq_tail = is_admin ? &g_nvme.asq_tail : &g_nvme.iosq_tail;
    uint16_t *cq_head = is_admin ? &g_nvme.acq_head : &g_nvme.iocq_head;
    uint8_t  *cq_phase = is_admin ? &g_nvme.acq_phase : &g_nvme.iocq_phase;
    uint16_t qid = is_admin ? 0u : 1u;

    uint16_t cid = ++g_nvme.next_cid;
    if (cid == 0u) {
        cid = ++g_nvme.next_cid;
    }

    nvme_sqe_t sqe = *cmd;
    sqe.cdw0 = (sqe.cdw0 & 0x0000FFFFu) | ((uint32_t)cid << 16);

    uint16_t slot = *sq_tail;
    sq[slot] = sqe;
    nvme_dcache_clean_inv(&sq[slot], sizeof(nvme_sqe_t));

    slot = (uint16_t)((slot + 1u) % NVME_Q_DEPTH);
    *sq_tail = slot;
    nvme_ring_sq(qid, slot);

    uint64_t freq = arch_cntfrq();
    uint64_t limit = (freq / 1000ULL) * (uint64_t)timeout_ms;
    uint64_t start = arch_cntpct();
    uint32_t polls = 0u;

    for (;;) {
        nvme_cqe_t *cqe = &cq[*cq_head];
        nvme_dcache_clean_inv(cqe, sizeof(nvme_cqe_t));
        uint16_t sp = cqe->status_phase;
        if ((uint8_t)(sp & 1u) == *cq_phase) {
            uint16_t got_cid = cqe->cid;
            uint16_t status = (uint16_t)(sp >> 1);

            uint16_t next_head = (uint16_t)(*cq_head + 1u);
            if (next_head >= NVME_Q_DEPTH) {
                next_head = 0u;
                *cq_phase ^= 1u;
            }
            *cq_head = next_head;
            nvme_ring_cq(qid, next_head);

            if (got_cid != cid) {
                continue;
            }
            if ((status & 0x7FFu) != 0u) {
                return NKNS_ERR_IO;
            }
            return NKNS_OK;
        }
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
        if (usb_dwc3_present() && ((++polls & 0xFFu) == 0u)) {
            usb_cdc_poll();
        }
        __asm__ volatile("yield");
    }
}

static void nvme_fill_prps(nvme_sqe_t *cmd, uint64_t buf_phys, uint32_t nbytes) {
    cmd->prp1 = buf_phys;
    cmd->prp2 = 0ULL;
    uint32_t first_pg = 4096u - (uint32_t)(buf_phys & 0xFFFULL);
    if (nbytes <= first_pg) {
        return;
    }
    uint32_t rem = nbytes - first_pg;
    uint64_t next_pg = (buf_phys & ~0xFFFULL) + 4096ULL;
    if (rem <= 4096u) {
        cmd->prp2 = next_pg;
        return;
    }
    uint32_t npages = (rem + 4095u) / 4096u;
    if (npages > NVME_PRP_MAX_ENTRIES) {
        npages = NVME_PRP_MAX_ENTRIES;
    }
    for (uint32_t i = 0u; i < npages; i++) {
        g_prp_list[i] = next_pg + (uint64_t)i * 4096ULL;
    }
    nvme_dcache_clean_inv(g_prp_list, (size_t)npages * sizeof(uint64_t));
    cmd->prp2 = (uint64_t)g_prp_list;
}

static void pcie_port_power_off(const pcie_port_cfg_t *cfg) {
    uint32_t v = 0u;
    if (safe_mmio_r32(cfg->wrap_base + 0xB4ULL, &v)) {
        mmio_write32(cfg->wrap_base + 0xB4ULL, v | 0x00080000u); /* PME_Turn_Off */
        for (uint32_t i = 0u; i < 200u; i++) {
            if ((mmio_read32(cfg->wrap_base + 0xB4ULL) & 0x3Fu) == 0x15u) {
                break; /* L2_IDLE */
            }
            cfe_delay_ms(1u);
        }
    }
    if (safe_mmio_r32(cfg->exs_base + 0x00ULL, &v)) {
        mmio_write32(cfg->exs_base + 0x00ULL, v & ~1u);
    }
    if (safe_mmio_r32(SC2007_SYS_RST_0310, &v)) {
        mmio_write32(SC2007_SYS_RST_0310, v | cfg->rst_0310_mask);
    }
    if (safe_mmio_r32(SC2007_SYS_RST_030C, &v)) {
        mmio_write32(SC2007_SYS_RST_030C, v | cfg->rst_030c_mask);
    }
    if (safe_mmio_r32(SC2007_CRG_CLK_SDHCI, &v) && v != 0u) {
        mmio_write32(SC2007_CRG_CLK_SDHCI, cfg->crg_clk_off);
    }
    gpio_masked_set(SC2007_CFE_GPIO_PDR, cfg->gpio_perst_bit, false);
    cfe_delay_ms(2u);
    gpio_masked_set(SC2007_CFE_GPIO_DDR, cfg->gpio_oc_bit, false);
    cfe_delay_ms(2u);
    gpio_masked_set(SC2007_CFE_GPIO_PDR, cfg->gpio_pwr_bit, false);
}

static int pcie_nvme_init_port(const pcie_port_cfg_t *cfg) {
    uint32_t cd = 0u;
    if (!safe_mmio_r32(cfg->cd_reg, &cd) || (cd & 0x2u) == 0u) {
        return NKNS_ERR_NOT_READY;
    }

    /* Step 1: 3.3V card power ON -> wait 110 ms -> bit 9 low -> PERST# deassert. */
    uint32_t crg_val = 0u;
    bool real_silicon_crg = safe_mmio_r32(SC2007_CRG_CLK_SDHCI, &crg_val) && crg_val != 0u;
    if (real_silicon_crg) {
        gpio_masked_set(SC2007_CFE_GPIO_DDR, cfg->gpio_pwr_bit, true);
        gpio_masked_set(SC2007_CFE_GPIO_PDR, cfg->gpio_pwr_bit, true);
        cfe_delay_ms(110u);

        gpio_masked_set(SC2007_CFE_GPIO_DDR, cfg->gpio_oc_bit, true);
        gpio_masked_set(SC2007_CFE_GPIO_PDR, cfg->gpio_oc_bit, false);
        cfe_delay_ms(6u);

        gpio_masked_set(SC2007_CFE_GPIO_DDR, cfg->gpio_perst_bit, true);
        gpio_masked_set(SC2007_CFE_GPIO_PDR, cfg->gpio_perst_bit, true);

        /* Step 2: CRG clocks ON & System resets deassert. */
        mmio_write32(SC2007_CRG_CLK_SDHCI, cfg->crg_clk_common_on);
        mmio_write32(SC2007_CRG_CLK_SDHCI, cfg->crg_clk_lane_on);
        uint32_t r0 = 0u, r1 = 0u;
        if (safe_mmio_r32(SC2007_SYS_RST_030C, &r0)) {
            mmio_write32(SC2007_SYS_RST_030C, r0 & ~cfg->rst_030c_mask);
        }
        if (safe_mmio_r32(SC2007_SYS_RST_0310, &r1)) {
            mmio_write32(SC2007_SYS_RST_0310, r1 & ~cfg->rst_0310_mask);
        }
    }

    uint32_t v = 0u;
    if (safe_mmio_r32(SC2007_EXS_PCIE_BUS, &v)) {
        mmio_write32(SC2007_EXS_PCIE_BUS, (v & ~cfg->exs_bus_clear) | cfg->exs_bus_set);
    }

    /* Step 3: EXS RC mode & PHY/wrapper lane-A reset bring-up. */
    if (!safe_mmio_r32(cfg->exs_base + 0x04ULL, &v)) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return NKNS_ERR_NOT_READY;
    }
    mmio_write32(cfg->exs_base + 0x04ULL, v | 0x00000031u);
    if (safe_mmio_r32(cfg->exs_base + 0x08ULL, &v)) {
        mmio_write32(cfg->exs_base + 0x08ULL, (v & ~0xFu) | 0x4u); /* Root Complex */
    }
    if (safe_mmio_r32(cfg->exs_base + 0x00ULL, &v)) {
        mmio_write32(cfg->exs_base + 0x00ULL, v & ~1u);
    }
    if (safe_mmio_r32(cfg->wrap_base + 0xE4CULL, &v)) {
        mmio_write32(cfg->wrap_base + 0xE4CULL, v | 0x7u);
    }
    if (safe_mmio_r32(cfg->wrap_base + 0x58ULL, &v)) {
        mmio_write32(cfg->wrap_base + 0x58ULL, v & ~1u); /* Disable LTSSM */
    }
    if (safe_mmio_r32(cfg->exs_base + 0x00ULL, &v)) {
        mmio_write32(cfg->exs_base + 0x00ULL, v | 1u);
    }
    if (safe_mmio_r32(cfg->wrap_base + 0xE4CULL, &v)) {
        mmio_write32(cfg->wrap_base + 0xE4CULL, v & ~3u);
        mmio_write32(cfg->wrap_base + 0xE4CULL, (v & ~3u) & ~4u);
    }
    cfe_delay_ms(2u);

    mmio_write32(cfg->wrap_base + 0xE4ULL, 0xFE010000u);
    mmio_write32(cfg->wrap_base + 0xE8ULL, 0xF0000000u);
    if (safe_mmio_r32(cfg->wrap_base + 0x54ULL, &v)) {
        mmio_write32(cfg->wrap_base + 0x54ULL, v & ~0x700u);
    }
    if (safe_mmio_r32(cfg->wrap_base + 0xE4CULL, &v)) {
        mmio_write32(cfg->wrap_base + 0xE4CULL, v & ~2u);
    }

    /* Step 4: DWC PCIe DBI & Unrolled iATU setup (exact BootFW sequence). */
    uint64_t dbi = cfg->dbi_base;
    uint64_t iatu = cfg->iatu_base;
    if (!safe_mmio_r32(dbi + 0x000ULL, &v)) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return NKNS_ERR_NOT_READY;
    }

    mmio_write32(dbi + 0x8BCULL, 1u); /* DBI_RO_WR_EN = 1 */
    mmio_write32(dbi + 0x004ULL, mmio_read32(dbi + 0x004ULL) | 0x0147u);

    mmio_write32(dbi + 0x078ULL, (mmio_read32(dbi + 0x078ULL) & 0xFFF00B00u) | 0x00002010u);
    mmio_write32(dbi + 0x07CULL, (mmio_read32(dbi + 0x07CULL) & 0xFFFC0FFFu) | 0x00026000u);
    mmio_write32(dbi + 0x080ULL, (mmio_read32(dbi + 0x080ULL) & 0x3FFFF00Cu) | 0xC0000D00u);
    mmio_write32(dbi + 0x088ULL, (mmio_read32(dbi + 0x088ULL) & 0xFEDFC000u) | 0x000003C0u);
    mmio_write32(dbi + 0x08CULL, (mmio_read32(dbi + 0x08CULL) & 0xFFFFFFF0u) | 0x00000006u);
    mmio_write32(dbi + 0x090ULL, mmio_read32(dbi + 0x090ULL) & ~0x00010000u);
    mmio_write32(dbi + 0x098ULL, mmio_read32(dbi + 0x098ULL) & 0xFFFFFBE0u);
    mmio_write32(dbi + 0x0A0ULL, (mmio_read32(dbi + 0x0A0ULL) & 0xFFDF0040u) | 0x00000003u);
    mmio_write32(dbi + 0x050ULL, (mmio_read32(dbi + 0x050ULL) & 0xF980FFFFu) | 0x00130000u);

    uint32_t g2 = mmio_read32(dbi + 0x80CULL);
    mmio_write32(dbi + 0x80CULL, g2 & ~0x00020000u);
    mmio_write32(dbi + 0x80CULL, g2 | 0x00020000u);

    (void)mmio_read32(dbi + 0x010ULL);
    mmio_write32(dbi + 0x010ULL, 0x00010000u);
    (void)mmio_read32(dbi + 0x014ULL);
    mmio_write32(dbi + 0x014ULL, 0x00000000u);

    /* Ensure Type-1 bridge Memory Base/Limit covers 0x0000_0000..0x000F_FFFF (needed by upstream DWC root). */
    mmio_write32(dbi + 0x020ULL, 0x00000000u);

    /* Unrolled iATU Region 0 (Outbound CFG0: local 0x0000_0000..0x0000_FFFF -> BDF 0:0.0). */
    mmio_write32(iatu + 0x008ULL, 0x00000000u);
    mmio_write32(iatu + 0x00CULL, 0x00000000u); /* UPPER_BASE MUST BE 0 (SC2007 strips CPU[35:32]) */
    mmio_write32(iatu + 0x010ULL, 0x0000FFFFu);
    mmio_write32(iatu + 0x014ULL, 0x00000000u);
    mmio_write32(iatu + 0x018ULL, 0x00000000u);
    mmio_write32(iatu + 0x000ULL, (mmio_read32(iatu + 0x000ULL) & 0xFF80C000u) | 0x00000004u);
    mmio_write32(iatu + 0x004ULL, (mmio_read32(iatu + 0x004ULL) & 0x47000000u) | 0x80000000u);

    /* Unrolled iATU Region 1 (Outbound MEM: local 0x0001_0000..0x000F_FFFF -> NVMe BAR0). */
    mmio_write32(iatu + 0x208ULL, 0x00010000u);
    mmio_write32(iatu + 0x20CULL, 0x00000000u);
    mmio_write32(iatu + 0x210ULL, 0x000FFFFFu);
    mmio_write32(iatu + 0x214ULL, 0x00010000u);
    mmio_write32(iatu + 0x218ULL, 0x00000000u);
    mmio_write32(iatu + 0x200ULL, (mmio_read32(iatu + 0x200ULL) & 0xFF80C000u) | 0x00000000u);
    mmio_write32(iatu + 0x204ULL, (mmio_read32(iatu + 0x204ULL) & 0x47000000u) | 0x80000000u);

    mmio_write32(dbi + 0x8A8ULL, (mmio_read32(dbi + 0x8A8ULL) & 0xFF0000FFu) | 0x0007FF00u);
    mmio_write32(dbi + 0x8BCULL, 0u); /* DBI_RO_WR_EN = 0 */

    /* Step 5: Enable LTSSM and poll for L0 (0x11) up to 500 ms. */
    mmio_write32(cfg->wrap_base + 0x58ULL, mmio_read32(cfg->wrap_base + 0x58ULL) | 1u);
    bool link_up = false;
    for (uint32_t i = 0u; i < 500u; i++) {
        uint32_t st = 0u;
        if (safe_mmio_r32(cfg->wrap_base + 0xB4ULL, &st) && (st & 0x3Fu) == 0x11u) {
            link_up = true;
            break;
        }
        cfe_delay_ms(1u);
    }
    if (!link_up) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return NKNS_ERR_NOT_READY;
    }

    /* Step 6: RC finalize + mask RC MSI controller + probe Endpoint NVMe BAR0. */
    mmio_write32(dbi + 0x014ULL, 0u);
    mmio_write32(dbi + 0x004ULL, 0x0106u); /* MEM | BME | SERR */
    mmio_write32(dbi + 0x03CULL, 3u);
    mmio_write32(dbi + 0x08CULL, 6u);
    mmio_write32(dbi + 0x830ULL, 0xFFFFFFFFu);
    mmio_write32(dbi + 0x828ULL, 0x00000000u);
    mmio_write32(dbi + 0x82CULL, 0xFFFFFFFFu);

    uint64_t ep_cfg = cfg->cpu_win_base;
    uint64_t nvme_bar = cfg->cpu_win_base + 0x00010000ULL;

    uint32_t vid_did = 0u, class_rev = 0u;
    if (!safe_mmio_r32(ep_cfg + 0x00ULL, &vid_did) ||
        vid_did == 0xFFFFFFFFu || vid_did == 0u ||
        !safe_mmio_r32(ep_cfg + 0x08ULL, &class_rev) ||
        (class_rev & 0x00FFFF00u) != 0x00080200u) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return NKNS_ERR_NOT_READY;
    }

    mmio_write32(ep_cfg + 0x10ULL, 0x00010000u);
    mmio_write32(ep_cfg + 0x14ULL, 0x00000000u);
    mmio_write32(ep_cfg + 0x04ULL, mmio_read32(ep_cfg + 0x04ULL) | 0x0106u);
    dsb_sy();

    /* Step 7: Bare-metal polled NVMe Admin + I/O Queue 1 bring-up. */
    uint32_t cap_lo = 0u, cap_hi = 0u;
    if (!safe_mmio_r32(nvme_bar + NVME_REG_CAP_LO, &cap_lo) ||
        !safe_mmio_r32(nvme_bar + NVME_REG_CAP_HI, &cap_hi) ||
        (cap_lo == 0xFFFFFFFFu && cap_hi == 0xFFFFFFFFu)) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return NKNS_ERR_IO;
    }

    kmemset(&g_nvme, 0, sizeof(g_nvme));
    g_nvme.cfg = cfg;
    g_nvme.bar0 = nvme_bar;
    uint32_t dstrd = cap_hi & 0xFu;
    g_nvme.db_stride = 4u << dstrd;
    uint32_t to_units = (cap_lo >> 24) & 0xFFu;
    g_nvme.ready_timeout_ms = (to_units ? to_units : 2u) * 500u;
    if (g_nvme.ready_timeout_ms < 2000u) {
        g_nvme.ready_timeout_ms = 2000u;
    }
    uint32_t mpsmin = (cap_hi >> 16) & 0xFu;

    /* Mask NVMe interrupts & disable controller (CC.EN = 0). */
    nvme_wr32(NVME_REG_INTMS, 0xFFFFFFFFu);
    uint32_t cc = nvme_rd32(NVME_REG_CC);
    if (cc & 1u) {
        nvme_wr32(NVME_REG_CC, cc & ~1u);
        bool disabled = false;
        for (uint32_t i = 0u; i < g_nvme.ready_timeout_ms; i++) {
            if ((nvme_rd32(NVME_REG_CSTS) & 1u) == 0u) {
                disabled = true;
                break;
            }
            cfe_delay_ms(1u);
        }
        if (!disabled) {
            if (real_silicon_crg) {
                pcie_port_power_off(cfg);
            }
            return NKNS_ERR_IO;
        }
    }

    /* Zero and configure Admin SQ/CQ & I/O SQ/CQ in 4 KiB-aligned SAPP RAM. */
    kmemset(g_asq, 0, sizeof(g_asq));
    kmemset(g_acq, 0, sizeof(g_acq));
    kmemset(g_iosq, 0, sizeof(g_iosq));
    kmemset(g_iocq, 0, sizeof(g_iocq));
    nvme_dcache_clean_inv(g_asq, sizeof(g_asq));
    nvme_dcache_clean_inv(g_acq, sizeof(g_acq));
    nvme_dcache_clean_inv(g_iosq, sizeof(g_iosq));
    nvme_dcache_clean_inv(g_iocq, sizeof(g_iocq));

    uint64_t asq_phys = (uint64_t)g_asq;
    uint64_t acq_phys = (uint64_t)g_acq;
    nvme_wr32(NVME_REG_AQA, ((NVME_Q_DEPTH - 1u) << 16) | (NVME_Q_DEPTH - 1u));
    nvme_wr32(NVME_REG_ASQ_LO, (uint32_t)(asq_phys & 0xFFFFFFFFu));
    nvme_wr32(NVME_REG_ASQ_HI, (uint32_t)(asq_phys >> 32));
    nvme_wr32(NVME_REG_ACQ_LO, (uint32_t)(acq_phys & 0xFFFFFFFFu));
    nvme_wr32(NVME_REG_ACQ_HI, (uint32_t)(acq_phys >> 32));
    g_nvme.asq_tail = 0u;
    g_nvme.acq_head = 0u;
    g_nvme.acq_phase = 1u;

    /* Enable controller: IOCQES=4 (16B), IOSQES=6 (64B), MPS=0 (4 KiB), CSS=0, EN=1. */
    nvme_wr32(NVME_REG_CC, 0x00460001u);
    bool rdy = false;
    for (uint32_t i = 0u; i < g_nvme.ready_timeout_ms; i++) {
        uint32_t csts = nvme_rd32(NVME_REG_CSTS);
        if (csts & 2u) {
            if (real_silicon_crg) {
                pcie_port_power_off(cfg);
            }
            return NKNS_ERR_IO; /* CFS fatal status */
        }
        if (csts & 1u) {
            rdy = true;
            break;
        }
        cfe_delay_ms(1u);
    }
    if (!rdy) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return NKNS_ERR_IO;
    }

    /* Admin Identify Controller (CNS=1) -> read MDTS. */
    kmemset(g_nvme_dma, 0, 4096u);
    nvme_dcache_clean_inv(g_nvme_dma, 4096u);
    nvme_sqe_t cmd;
    kmemset(&cmd, 0, sizeof(cmd));
    cmd.cdw0  = NVME_ADMIN_IDENTIFY;
    cmd.nsid  = 0u;
    cmd.prp1  = (uint64_t)g_nvme_dma;
    cmd.cdw10 = 1u; /* CNS = 1 (Controller) */
    int rc = nvme_submit_sync(true, &cmd, 3000u);
    if (rc != NKNS_OK) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return rc;
    }
    nvme_dcache_clean_inv(g_nvme_dma, 4096u);
    uint8_t mdts = g_nvme_dma[77];
    uint32_t max_xfer = NVME_DMA_BUF_BYTES;
    if (mdts > 0u && mdts < 20u) {
        uint64_t hw_max = (4096ULL << mpsmin) << mdts;
        if (hw_max < (uint64_t)max_xfer) {
            max_xfer = (uint32_t)hw_max;
        }
    }
    if (max_xfer < 4096u) {
        max_xfer = 4096u;
    }
    g_nvme.max_xfer_bytes = max_xfer;

    /* Admin Identify Namespace 1 (CNS=0) -> read NSZE & active LBA sector size. */
    kmemset(g_nvme_dma, 0, 4096u);
    nvme_dcache_clean_inv(g_nvme_dma, 4096u);
    kmemset(&cmd, 0, sizeof(cmd));
    cmd.cdw0  = NVME_ADMIN_IDENTIFY;
    cmd.nsid  = 1u;
    cmd.prp1  = (uint64_t)g_nvme_dma;
    cmd.cdw10 = 0u; /* CNS = 0 (Namespace) */
    rc = nvme_submit_sync(true, &cmd, 3000u);
    if (rc != NKNS_OK) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return rc;
    }
    nvme_dcache_clean_inv(g_nvme_dma, 4096u);
    uint64_t nsze = rd_le64(g_nvme_dma + 0);
    uint8_t flbas = g_nvme_dma[26] & 0x0Fu;
    uint32_t lbaf = rd_le32(g_nvme_dma + 128u + (uint32_t)flbas * 4u);
    uint32_t lbads = (lbaf >> 16) & 0xFFu;
    if (nsze == 0ULL || (lbads != 9u && lbads != 12u)) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return NKNS_ERR_UNSUPPORTED;
    }
    g_nvme.lba_size = 1u << lbads;
    g_nvme.nsze_native = nsze;
    g_nvme.nsze_512 = nsze * (uint64_t)(g_nvme.lba_size / 512u);

    /* Create I/O Completion Queue QID=1 (polled: PC=1, IEN=0). */
    kmemset(&cmd, 0, sizeof(cmd));
    cmd.cdw0  = NVME_ADMIN_CREATE_IOCQ;
    cmd.prp1  = (uint64_t)g_iocq;
    cmd.cdw10 = ((NVME_Q_DEPTH - 1u) << 16) | 1u;
    cmd.cdw11 = 0x00000001u;
    rc = nvme_submit_sync(true, &cmd, 3000u);
    if (rc != NKNS_OK) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return rc;
    }

    /* Create I/O Submission Queue QID=1 linked to CQID=1 (PC=1). */
    kmemset(&cmd, 0, sizeof(cmd));
    cmd.cdw0  = NVME_ADMIN_CREATE_IOSQ;
    cmd.prp1  = (uint64_t)g_iosq;
    cmd.cdw10 = ((NVME_Q_DEPTH - 1u) << 16) | 1u;
    cmd.cdw11 = (1u << 16) | 0x00000001u;
    rc = nvme_submit_sync(true, &cmd, 3000u);
    if (rc != NKNS_OK) {
        if (real_silicon_crg) {
            pcie_port_power_off(cfg);
        }
        return rc;
    }

    g_nvme.iosq_tail = 0u;
    g_nvme.iocq_head = 0u;
    g_nvme.iocq_phase = 1u;
    g_nvme.ready = true;
    return NKNS_OK;
}

static int nvme_rw_native(bool is_write, uint64_t nlba, uint32_t nblocks) {
    nvme_sqe_t cmd;
    kmemset(&cmd, 0, sizeof(cmd));
    cmd.cdw0  = is_write ? NVME_IO_WRITE : NVME_IO_READ;
    cmd.nsid  = 1u;
    cmd.cdw10 = (uint32_t)(nlba & 0xFFFFFFFFu);
    cmd.cdw11 = (uint32_t)(nlba >> 32);
    cmd.cdw12 = nblocks - 1u;
    uint32_t nbytes = nblocks * g_nvme.lba_size;
    nvme_fill_prps(&cmd, (uint64_t)g_nvme_dma, nbytes);
    nvme_dcache_clean_inv(g_nvme_dma, nbytes);
    int rc = nvme_submit_sync(false, &cmd, 5000u);
    if (rc == NKNS_OK && !is_write) {
        nvme_dcache_clean_inv(g_nvme_dma, nbytes);
    }
    return rc;
}

int nvme_cfe_init(void) {
    if (g_nvme.ready) {
        return NKNS_OK;
    }
    /* Prefer Port 2 (Z8/ZR/Z6III/Z9-slot2) and optionally Port 0 (Z9-slot1). */
    for (uint32_t i = 0u; i < 2u; i++) {
        uint32_t pid = g_port_cfgs[i].port_id;
        if (((uint32_t)SC2007_CFE_PORT_MASK & (1u << pid)) == 0u) {
            continue;
        }
        if (pcie_nvme_init_port(&g_port_cfgs[i]) == NKNS_OK) {
            return NKNS_OK;
        }
    }
    return NKNS_ERR_NOT_READY;
}

bool nvme_cfe_is_ready(void) {
    return g_nvme.ready;
}

uint32_t nvme_cfe_active_port(void) {
    return (g_nvme.ready && g_nvme.cfg) ? g_nvme.cfg->port_id : 0xFFu;
}

uint32_t nvme_cfe_sector_size(void) {
    return g_nvme.ready ? g_nvme.lba_size : 0u;
}

uint64_t nvme_cfe_sector_count_512(void) {
    return g_nvme.ready ? g_nvme.nsze_512 : 0ULL;
}

int nvme_cfe_read_sectors(uint64_t lba512, uint8_t *out, uint32_t count) {
    if (!g_nvme.ready || !out) {
        return NKNS_ERR_NOT_READY;
    }
    if (count == 0u) {
        return NKNS_OK;
    }
    if (lba512 + (uint64_t)count > g_nvme.nsze_512) {
        return NKNS_ERR_BAD_ARG;
    }

    if (g_nvme.lba_size == 512u) {
        uint32_t max_secs = g_nvme.max_xfer_bytes / 512u;
        uint32_t done = 0u;
        while (done < count) {
            uint32_t chunk = count - done;
            if (chunk > max_secs) {
                chunk = max_secs;
            }
            int rc = nvme_rw_native(false, lba512 + (uint64_t)done, chunk);
            if (rc != NKNS_OK) {
                return rc;
            }
            kmemcpy(out + (size_t)done * 512u, g_nvme_dma, (size_t)chunk * 512u);
            done += chunk;
        }
        return NKNS_OK;
    }

    /* 4096-byte native sector translation (8 x 512B logical sectors per native LBA). */
    uint32_t done = 0u;
    while (done < count) {
        uint64_t cur_lba512 = lba512 + (uint64_t)done;
        uint64_t nlba = cur_lba512 >> 3;
        uint32_t sub = (uint32_t)(cur_lba512 & 7ULL);
        uint32_t take = 8u - sub;
        if (take > count - done) {
            take = count - done;
        }
        int rc = nvme_rw_native(false, nlba, 1u);
        if (rc != NKNS_OK) {
            return rc;
        }
        kmemcpy(out + (size_t)done * 512u, g_nvme_dma + (size_t)sub * 512u, (size_t)take * 512u);
        done += take;
    }
    return NKNS_OK;
}

int nvme_cfe_write_sectors(uint64_t lba512, const uint8_t *in, uint32_t count) {
    if (!g_nvme.ready || !in) {
        return NKNS_ERR_NOT_READY;
    }
    if (count == 0u) {
        return NKNS_OK;
    }
    if (lba512 + (uint64_t)count > g_nvme.nsze_512) {
        return NKNS_ERR_BAD_ARG;
    }

    if (g_nvme.lba_size == 512u) {
        uint32_t max_secs = g_nvme.max_xfer_bytes / 512u;
        uint32_t done = 0u;
        while (done < count) {
            uint32_t chunk = count - done;
            if (chunk > max_secs) {
                chunk = max_secs;
            }
            kmemcpy(g_nvme_dma, in + (size_t)done * 512u, (size_t)chunk * 512u);
            int rc = nvme_rw_native(true, lba512 + (uint64_t)done, chunk);
            if (rc != NKNS_OK) {
                return rc;
            }
            done += chunk;
        }
        return NKNS_OK;
    }

    /* 4096-byte native sector read-modify-write fallback. */
    uint32_t done = 0u;
    while (done < count) {
        uint64_t cur_lba512 = lba512 + (uint64_t)done;
        uint64_t nlba = cur_lba512 >> 3;
        uint32_t sub = (uint32_t)(cur_lba512 & 7ULL);
        uint32_t take = 8u - sub;
        if (take > count - done) {
            take = count - done;
        }
        if (sub != 0u || take < 8u) {
            int rc = nvme_rw_native(false, nlba, 1u);
            if (rc != NKNS_OK) {
                return rc;
            }
        }
        kmemcpy(g_nvme_dma + (size_t)sub * 512u, in + (size_t)done * 512u, (size_t)take * 512u);
        int rc = nvme_rw_native(true, nlba, 1u);
        if (rc != NKNS_OK) {
            return rc;
        }
        done += take;
    }
    return NKNS_OK;
}

int nvme_cfe_flush(void) {
    if (!g_nvme.ready) {
        return NKNS_OK;
    }
    nvme_sqe_t cmd;
    kmemset(&cmd, 0, sizeof(cmd));
    cmd.cdw0 = NVME_IO_FLUSH;
    cmd.nsid = 1u;
    return nvme_submit_sync(false, &cmd, 5000u);
}

void nvme_cfe_shutdown(void) {
    if (!g_nvme.ready || !g_nvme.cfg) {
        return;
    }
    const pcie_port_cfg_t *cfg = g_nvme.cfg;
    int flush_rc = nvme_cfe_flush();

    /* Normal NVMe controller shutdown (CC.SHN = 1 -> wait CSTS.SHST == 2 -> CC.EN = 0). */
    uint32_t cc = nvme_rd32(NVME_REG_CC);
    nvme_wr32(NVME_REG_CC, (cc & ~(3u << 14)) | (1u << 14));
    uint32_t shst = 0u;
    for (uint32_t i = 0u; i < 1000u; i++) {
        shst = (nvme_rd32(NVME_REG_CSTS) >> 2) & 3u;
        if (shst == 2u) {
            break;
        }
        cfe_delay_ms(1u);
    }
    nvme_wr32(NVME_REG_CC, nvme_rd32(NVME_REG_CC) & ~1u);
    uint32_t rdy = 1u;
    for (uint32_t i = 0u; i < 1000u; i++) {
        rdy = nvme_rd32(NVME_REG_CSTS) & 1u;
        if (rdy == 0u) {
            break;
        }
        cfe_delay_ms(1u);
    }

    uart_puts("NKNBOOT:CFE_NVME shutdown port=");
    uart_putdec(cfg->port_id);
    uart_puts(" flush_rc=");
    uart_putdec((uint64_t)flush_rc);
    uart_puts(" shst=");
    uart_putdec(shst);
    uart_puts(" rdy=");
    uart_putdec(rdy);
    uart_puts("\n");

    uint32_t crg_val = 0u;
    if (safe_mmio_r32(SC2007_CRG_CLK_SDHCI, &crg_val) && crg_val != 0u) {
        pcie_port_power_off(cfg);
    }
    g_nvme.ready = false;
}

#endif /* SC2007_CFE_PORT_MASK != 0u */
