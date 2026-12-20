/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 DISP1 (0x1548_4000) / Output Bridge 2 (0x1549_2000) / TPS65132 PMIC
 * (I2C0 0x3E) / 9-bit SPI9 ("HAIMENMONI") Rear LCD 1024x682 driver for Nikon Z 8.
 *
 * Dual-target hardware-safe design:
 *   - Strictly gated at compile time to NKN_MODEL_DISC == 0x02u (Nikon Z 8)
 *     and fault-guarded via probe_read32() so non-Z8 bodies never touch DISP MMIO.
 *   - Runtime SC2007 CRG/PLL detection (`is_real_z8_silicon()`) automatically
 *     selects:
 *       * Real Z 8 silicon: full binary-verified pinmux, CRG clocks, PLL2/PLL4,
 *         DISP1 + Output Bridge 2 3-lane RGB888 Sub-LVDS timing/CSC/matrix,
 *         TPS65132 +/-5.5V I2C0 bias rails, 9-bit SPI9 111-word panel init,
 *         SLPOUT, backlight PWM (0x51/0x53/0xA3), and DISPON (plus clean
 *         DISPOFF -> SLPIN -> 50 ms -> DISP stop -> rail power-down).
 *       * NijiN.z8-qemu: clean DISP1 Unit 1 Layer 0 1024x682 YYUV422+A8 setup
 *         matching engine1548 scanout without emitting unmodeled PLL/I2C writes.
 */

#include "display.h"
#include "ui_fonts.h"
#include "usb_dwc3.h"

#define SC2007_DISP_BUS_OFFSET     0x0400000000ULL /* DRAM 0xA_xxxx -> DISP 0xE_xxxx */

/* Masked SC2007 GPIO controller (0x0D15_1xxx) */
#define SC2007_GPIO_DATA_BASE      0x0D151000ULL
#define SC2007_GPIO_DIR_BASE       0x0D151100ULL
#define SC2007_GPIO_MUX_BASE       0x0D151200ULL
#define SC2007_GPIO_PULL_EN_BASE   0x0D151300ULL
#define SC2007_GPIO_PULL_SEL_BASE  0x0D151400ULL

/* PMU power domain controller (0x0D15_8000) — DISP domain = bit 27 */
#define SC2007_PMU_BASE            0x0D158000ULL
#define SC2007_PMU_CMD             (SC2007_PMU_BASE + 0x00ULL)
#define SC2007_PMU_INT_EN          (SC2007_PMU_BASE + 0x08ULL)
#define SC2007_PMU_INT_CLR         (SC2007_PMU_BASE + 0x10ULL)
#define SC2007_PMU_PWR_STAT        (SC2007_PMU_BASE + 0x18ULL)
#define SC2007_PMU_PWR_ON_REQ      (SC2007_PMU_BASE + 0x20ULL)
#define SC2007_PMU_PWR_OFF_REQ     (SC2007_PMU_BASE + 0x40ULL)
#define SC2007_PMU_DISP_BIT        0x08000000u

/* CRG Clocks & PLL2/PLL4 (verified sec2 0x402d2ba8 / 0x402d4cd8 / 0x40c2d364/4bc) */
#define SC2007_CRG_DISP_MUX        0x0D150188ULL
#define SC2007_CRG_PLL_DIV14       0x0D152014ULL
#define SC2007_CRG_PLL_EN40        0x0D152040ULL
#define SC2007_CRG_PLL_EN44        0x0D152044ULL
#define SC2007_CRG_PLL_MODE48      0x0D152048ULL
#define SC2007_CRG_PLL_MULT60      0x0D152060ULL
#define SC2007_CRG_PLL2_FRAC68     0x0D152068ULL
#define SC2007_CRG_PLL4_FRAC70     0x0D152070ULL
#define SC2007_CRG_CLK_I2C         0x0D1520A4ULL
#define SC2007_CRG_CLK_DISP        0x0D1520D4ULL

/* Cadence I2C0 (0x0E00_5000) -> TPS65132 +/-5.5V LCD bias PMIC (slave 0x3E) */
#define SC2007_I2C0_BASE           0x0E005000ULL
#define I2C_CR                     0x00ULL
#define I2C_SR                     0x04ULL
#define I2C_ADDR                   0x08ULL
#define I2C_DATA                   0x0CULL
#define I2C_ISR                    0x10ULL
#define I2C_TRANS_SIZE             0x14ULL
#define I2C_SLV_PAUSE              0x18ULL
#define I2C_TIMEOUT                0x1CULL
#define I2C_IDR                    0x28ULL
#define TPS65132_I2C_ADDR          0x3Eu

/* SC2007 SPI9 (0x0E70_0900) -> Rear LCD 9-bit 3-wire control bus (1 MHz) */
#define SC2007_SPI9_BASE           0x0E700900ULL

/* SC2007 DISP1 (0x1548_4000..7xxx) & Output Bridge 2 (0x1549_2000..249C) */
#define SC2007_DISP_U1_LCH_RST     0x15484000ULL
#define SC2007_DISP_U1_HOLD        0x15485000ULL
#define SC2007_DISP_U1_CH0_CTRL    0x15485200ULL
#define SC2007_DISP_U1_GR0_RST     0x15486000ULL
#define SC2007_DISP_U1_GR0_CTRL    0x15486100ULL
#define SC2007_DISP_U1_GR0_ARM     0x15486110ULL
#define SC2007_DISP_U1_GR1_RST     0x15487000ULL
#define SC2007_DISP_U1_GR1_ARM     0x15487110ULL
#define SC2007_DISP_U1_L0_FMT      0x15486200ULL
#define SC2007_DISP_U1_L0_IN_SIZE  0x15486204ULL
#define SC2007_DISP_U1_L0_ORIGIN   0x15486208ULL /* Display origin (Y0<<16)|X0 = 0 (NOT size!) */
#define SC2007_DISP_U1_L0_ORDER    0x15486210ULL
#define SC2007_DISP_U1_REQ_BANK    0x15486214ULL
#define SC2007_DISP_U1_L0_SIZE     0x15486400ULL
#define SC2007_DISP_U1_L0_B0_LO    0x15486440ULL
#define SC2007_DISP_U1_L0_B0_HI    0x15486444ULL
#define SC2007_DISP_U1_L0_B1_LO    0x15486448ULL
#define SC2007_DISP_U1_L0_B1_HI    0x1548644CULL
#define SC2007_DISP_U1_L0_ALPHA_LO 0x15486500ULL
#define SC2007_DISP_U1_L0_ALPHA_HI 0x15486504ULL
#define SC2007_DISP_U1_L0_Y_STRIDE 0x15486580ULL
#define SC2007_DISP_U1_L0_A_STRIDE 0x154865C0ULL
#define SC2007_DISP_U1_L0_POS      0x15486600ULL
#define SC2007_DISP_U1_L0_ENABLE   0x15486640ULL
#define SC2007_DISP_U1_L0_BLINK_EN 0x15486644ULL
#define SC2007_DISP_U1_L0_CLIP_EN  0x15486680ULL
#define SC2007_DISP_U1_L0_REQ      0x15486684ULL
#define SC2007_DISP_U1_L0_AUX690   0x15486690ULL
#define SC2007_DISP_U1_L0_RSZ_EN   0x15486810ULL
#define SC2007_DISP_U1_L0_RSZ_H    0x15486814ULL
#define SC2007_DISP_U1_L0_RSZ_V    0x15486818ULL
#define SC2007_DISP_U1_L0_RSZ_PH   0x1548681CULL
#define SC2007_DISP_U1_L0_CSC_EN   0x15486860ULL
#define SC2007_DISP_U1_L0_MAT_R    0x15486864ULL
#define SC2007_DISP_U1_L0_MAT_G    0x15486868ULL
#define SC2007_DISP_U1_L0_MAT_B    0x1548686CULL
#define SC2007_DISP_U1_L0_DEGAMMA  0x15486870ULL
#define SC2007_DISP_U1_L0_GALPHA   0x15486890ULL

#define SC2007_OUT2_BASE           0x15492000ULL

/* Full-range BT.601 YUV->RGB Q6 signed int8 matrix rows [cY, cU, cV]:
 *   R = ( 64*Y +   0*(U-128) +  90*(V-128) + 32) >> 6  -> 0x005A0040
 *   G = ( 64*Y -  22*(U-128) -  46*(V-128) + 32) >> 6  -> 0x00D2EA40
 *   B = ( 64*Y + 113*(U-128) +   0*(V-128) + 32) >> 6  -> 0x00007140
 */
#define DISP_MAT_BT601_R           0x005A0040u
#define DISP_MAT_BT601_G           0x00D2EA40u
#define DISP_MAT_BT601_B           0x00007140u

typedef struct {
    display_info_t info;
    uint32_t      *rgb_buf;
    uint32_t      *yyuv_bank[2];
    uint8_t       *alpha_buf;
    uint64_t       fb_color0;
    uint64_t       fb_color1;
    uint64_t       fb_alpha;
    uint64_t       fb_rgb;
    uint32_t       active_bank;
    bool           real_hw;
    bool           use_low_dram;
    bool           spi9_ok;
    int32_t        last_rc;
    uint32_t       stage_reached;
    uint32_t       ddrc_alt;
    uint8_t        i2c0_vpos_rc;
    uint8_t        i2c0_vneg_rc;
    uint16_t       i2c0_last_isr;
} display_ctx_t;

static display_ctx_t g_disp;

#if NKN_MODEL_DISC == 0x02u

/* Verified Z 8 Rear LCD 111-word 9-bit SPI9 init sequence (block 0x18 "HAIMENMONI").
 * Bit 8 = 0: panel command; bit 8 = 1 (0x1xx): data parameter. */
static const uint16_t g_z8_lcd_spi_init[111] = {
    0x036u, 0x100u,
    0x003u, 0x101u,
    0x03Bu, 0x100u,
    0x051u, 0x1FFu,
    0x053u, 0x124u,
    0x05Bu, 0x100u,
    0x000u, 0x100u, 0x0FFu, 0x151u, 0x117u, 0x101u, 0x100u,
    0x000u, 0x180u, 0x0FFu, 0x151u, 0x117u,
    0x000u, 0x100u, 0x0A3u, 0x1B0u, 0x110u,
    0x000u, 0x105u, 0x0A3u, 0x1FFu, 0x125u,
    0x000u, 0x110u, 0x0A3u, 0x115u, 0x100u, 0x100u, 0x100u,
    0x000u, 0x120u, 0x0A3u, 0x185u, 0x1FFu,
    0x000u, 0x123u, 0x0A3u, 0x160u,
    0x000u, 0x125u, 0x0A3u, 0x100u, 0x15Du,
    0x000u, 0x130u, 0x0A3u, 0x1C3u, 0x10Cu,
    0x000u, 0x183u, 0x0A4u, 0x107u,
    0x000u, 0x193u, 0x0B2u, 0x107u,
    0x000u, 0x197u, 0x0B2u, 0x160u,
    0x000u, 0x184u, 0x0C6u, 0x109u,
    0x000u, 0x18Du, 0x0C6u, 0x109u,
    0x000u, 0x18Du, 0x0C0u, 0x109u,
    0x000u, 0x182u, 0x0C6u, 0x100u, 0x159u,
    0x000u, 0x18Bu, 0x0C6u, 0x100u, 0x159u,
    0x000u, 0x18Bu, 0x0C0u, 0x100u, 0x159u,
    0x000u, 0x1B0u, 0x0CAu, 0x105u,
    0x000u, 0x1B3u, 0x0CAu, 0x150u,
    0x000u, 0x100u, 0x0FBu, 0x101u,
};

/* Verified Z 8 DISP1 dither PRNG seed words (sec2 0x4167bc80..0x4167bcaf -> 0x15485560..0x1548558C). */
static const uint32_t g_z8_disp_dither_seeds[12] = {
    0x002E0D1Fu, 0x2709C43Du, 0xBA8A1114u, 0x3B3783B2u,
    0x24438F4Cu, 0x716B34FEu, 0x25A15F9Eu, 0x7A28475Au,
    0xF991167Fu, 0x08AA3AEEu, 0x89349DE9u, 0xBFB210BBu,
};

static uint64_t disp_sctlr_cur(void) {
    uint64_t el = arch_current_el();
    uint64_t v = 0;
    if (el == 3ULL) {
        __asm__ volatile("mrs %0, sctlr_el3" : "=r"(v));
    } else if (el == 2ULL) {
        __asm__ volatile("mrs %0, sctlr_el2" : "=r"(v));
    } else {
        __asm__ volatile("mrs %0, sctlr_el1" : "=r"(v));
    }
    return v;
}

static void disp_dcache_clean(uint64_t addr, size_t len) {
    if ((disp_sctlr_cur() & (1ULL << 2)) != 0ULL) {
        uint64_t start = addr & ~63ULL;
        uint64_t end = (addr + (uint64_t)len + 63ULL) & ~63ULL;
        for (uint64_t p = start; p < end; p += 64ULL) {
            __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
        }
    }
    dsb_sy();
}

static inline void gpio_masked_write(uint64_t base, uint32_t slot, uint32_t bit, uint32_t val) {
    mmio_write32(base + (uint64_t)slot * 4ULL,
                 (1u << (bit + 16u)) | ((val & 1u) << bit));
}

static inline void z8_gpio_data(uint32_t slot, uint32_t bit, uint32_t val) {
    gpio_masked_write(SC2007_GPIO_DATA_BASE, slot, bit, val);
}

static inline void z8_gpio_dir(uint32_t slot, uint32_t bit, uint32_t out) {
    gpio_masked_write(SC2007_GPIO_DIR_BASE, slot, bit, out);
}

static inline void z8_gpio_mux(uint32_t slot, uint32_t bit, uint32_t alt) {
    gpio_masked_write(SC2007_GPIO_MUX_BASE, slot, bit, alt);
}

static inline void z8_gpio_pull(uint32_t slot, uint32_t bit, uint32_t en, uint32_t up) {
    if (en != 0u) {
        gpio_masked_write(SC2007_GPIO_PULL_SEL_BASE, slot, bit, up);
    }
    gpio_masked_write(SC2007_GPIO_PULL_EN_BASE, slot, bit, en);
}

static void delay_ms(uint32_t ms) {
    for (uint32_t i = 0u; i < ms; i++) {
        delay_us(1000ULL);
        if (usb_dwc3_present()) {
            usb_cdc_poll();
        }
    }
}

static bool is_real_z8_silicon(void) {
    usb_dwc3_status_t ust;
    usb_dwc3_get_status(&ust);
    if (ust.crg_live != 0u) {
        return true;
    }
    uint32_t pll_en = 0u;
    fault_info_t fi;
    return (probe_read32(SC2007_CRG_PLL_EN40, &pll_en, &fi) == 0 && pll_en != 0u);
}

static void i2c0_init_hw(void) {
    uint32_t tmp = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_CRG_CLK_I2C, &tmp, &fi) == 0) {
        mmio_write32(SC2007_CRG_CLK_I2C, 0x00000002u); /* CRG clk_id 0x0C */
    }
    if (probe_read32(SC2007_I2C0_BASE + I2C_CR, &tmp, &fi) != 0) {
        return;
    }
    mmio_write32(SC2007_I2C0_BASE + I2C_IDR, 0x000002FFu);
    mmio_write32(SC2007_I2C0_BASE + I2C_SLV_PAUSE, 0x0000000Au);
    mmio_write32(SC2007_I2C0_BASE + I2C_TIMEOUT, 0x0000001Fu);
    mmio_write32(SC2007_I2C0_BASE + I2C_CR, (0x0Bu << 8) | 0x26u); /* Master, 7-bit, ~400 kHz (HOLD|ACKEN set per TX) */
}

static int i2c0_write_buf_hw_diag(uint8_t addr7, const uint8_t *buf, size_t len,
                                  uint32_t *out_isr, uint32_t *out_sr) {
    uint32_t sr = 0u;
    uint32_t isr_final = 0u;
    fault_info_t fi;
    if (!buf || len == 0u || len > 64u) {
        if (out_isr) *out_isr = 0u;
        if (out_sr) *out_sr = 0u;
        return NKNS_ERR_BAD_ARG;
    }
    if (probe_read32(SC2007_I2C0_BASE + I2C_SR, &sr, &fi) != 0) {
        if (out_isr) *out_isr = 0u;
        if (out_sr) *out_sr = 0xFFFFFFFFu;
        return NKNS_ERR_IO;
    }

    uint64_t t0 = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * 25ULL; /* 25 ms bounded wait */
    while ((mmio_read32(SC2007_I2C0_BASE + I2C_SR) & (1u << 8)) != 0u) {
        if ((arch_cntpct() - t0) >= limit) {
            if (out_isr) *out_isr = mmio_read32(SC2007_I2C0_BASE + I2C_ISR);
            if (out_sr) *out_sr = mmio_read32(SC2007_I2C0_BASE + I2C_SR);
            return NKNS_ERR_IO;
        }
        __asm__ volatile("yield");
    }

    /* Per sec2 0x40c16e50..0x40c17070: CLR_FIFO & TX -> fill up to 16B -> HOLD|ACKEN -> clear ISR -> ADDR -> refill -> clear HOLD. */
    uint32_t cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
    mmio_write32(SC2007_I2C0_BASE + I2C_CR, (cr | 0x40u) & ~1u); /* CLR_FIFO, TX */
    size_t pos = 0u;
    while (pos < len && pos < 16u) {
        mmio_write32(SC2007_I2C0_BASE + I2C_DATA, (uint32_t)buf[pos++]);
    }
    cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
    uint32_t tx_cr = (cr & ~0x41u) | 0x08u; /* ACKEN, TX */
    bool holding = (len > 16u);
    mmio_write32(SC2007_I2C0_BASE + I2C_CR, tx_cr | 0x10u); /* HOLD | ACKEN, TX */
    mmio_write32(SC2007_I2C0_BASE + I2C_ISR, mmio_read32(SC2007_I2C0_BASE + I2C_ISR));
    mmio_write32(SC2007_I2C0_BASE + I2C_ADDR, (uint32_t)addr7);

    int rc = NKNS_ERR_IO;
    t0 = arch_cntpct();
    while ((arch_cntpct() - t0) < limit) {
        while (pos < len && (mmio_read32(SC2007_I2C0_BASE + I2C_TRANS_SIZE) & 0x1Fu) < 14u) {
            mmio_write32(SC2007_I2C0_BASE + I2C_DATA, (uint32_t)buf[pos++]);
        }
        if (pos >= len && holding) {
            mmio_write32(SC2007_I2C0_BASE + I2C_CR, tx_cr); /* release HOLD -> STOP after final byte */
            holding = false;
        }
        uint32_t isr = mmio_read32(SC2007_I2C0_BASE + I2C_ISR);
        if ((isr & 0x0000026Cu) != 0u) {
            isr_final = isr;
            mmio_write32(SC2007_I2C0_BASE + I2C_ISR, isr);
            rc = NKNS_ERR_IO;
            break;
        }
        if (pos >= len && (isr & 1u) != 0u) {
            isr_final = isr;
            mmio_write32(SC2007_I2C0_BASE + I2C_ISR, isr);
            rc = NKNS_OK;
            break;
        }
        __asm__ volatile("yield");
    }

    sr = mmio_read32(SC2007_I2C0_BASE + I2C_SR);
    /* Clear HOLD, flush FIFO, and clear any residual ISR flags. */
    cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
    mmio_write32(SC2007_I2C0_BASE + I2C_CR, (cr & ~0x10u) | 0x40u);
    mmio_write32(SC2007_I2C0_BASE + I2C_ISR, mmio_read32(SC2007_I2C0_BASE + I2C_ISR));
    g_disp.i2c0_last_isr = (uint16_t)(isr_final & 0xFFFFu);
    if (out_isr) *out_isr = isr_final;
    if (out_sr) *out_sr = sr;
    return rc;
}

static int i2c0_write2_hw_diag(uint8_t addr7, uint8_t reg, uint8_t val,
                               uint32_t *out_isr, uint32_t *out_sr) {
    uint8_t pair[2] = { reg, val };
    return i2c0_write_buf_hw_diag(addr7, pair, sizeof(pair), out_isr, out_sr);
}

static int i2c0_write2_hw(uint8_t addr7, uint8_t reg, uint8_t val) {
    return i2c0_write2_hw_diag(addr7, reg, val, NULL, NULL);
}

static int i2c0_read_reg_hw(uint8_t addr7, uint8_t reg, uint8_t *dst, size_t len,
                            uint32_t *out_isr, uint32_t *out_sr) {
    uint32_t sr = 0u;
    uint32_t isr_final = 0u;
    fault_info_t fi;
    if (!dst || len == 0u || len > 16u) {
        return NKNS_ERR_BAD_ARG;
    }
    if (probe_read32(SC2007_I2C0_BASE + I2C_SR, &sr, &fi) != 0) {
        if (out_isr) *out_isr = 0u;
        if (out_sr) *out_sr = 0xFFFFFFFFu;
        return NKNS_ERR_IO;
    }
    uint64_t t0 = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * 15ULL;
    while ((mmio_read32(SC2007_I2C0_BASE + I2C_SR) & (1u << 8)) != 0u) {
        if ((arch_cntpct() - t0) >= limit) {
            if (out_isr) *out_isr = mmio_read32(SC2007_I2C0_BASE + I2C_ISR);
            if (out_sr) *out_sr = mmio_read32(SC2007_I2C0_BASE + I2C_SR);
            return NKNS_ERR_IO;
        }
        __asm__ volatile("yield");
    }

    /* Phase 1: write 1-byte register index with HOLD=1 for repeated START. */
    uint32_t cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
    mmio_write32(SC2007_I2C0_BASE + I2C_CR, (cr | 0x40u) & ~1u);
    mmio_write32(SC2007_I2C0_BASE + I2C_DATA, (uint32_t)reg);
    cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
    mmio_write32(SC2007_I2C0_BASE + I2C_CR, (cr & ~0x41u) | 0x18u);
    mmio_write32(SC2007_I2C0_BASE + I2C_ISR, mmio_read32(SC2007_I2C0_BASE + I2C_ISR));
    mmio_write32(SC2007_I2C0_BASE + I2C_ADDR, (uint32_t)addr7);

    int rc = NKNS_ERR_IO;
    t0 = arch_cntpct();
    while ((arch_cntpct() - t0) < limit) {
        uint32_t isr = mmio_read32(SC2007_I2C0_BASE + I2C_ISR);
        if ((isr & 0x0000026Du) != 0u) {
            isr_final = isr;
            mmio_write32(SC2007_I2C0_BASE + I2C_ISR, isr);
            rc = ((isr & 0x0000026Cu) == 0u && (isr & 1u) != 0u) ? NKNS_OK : NKNS_ERR_IO;
            break;
        }
        __asm__ volatile("yield");
    }

    size_t got = 0u;
    if (rc == NKNS_OK) {
        /* Phase 2: repeated START RX len bytes with HOLD=0 so controller issues STOP. */
        cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
        mmio_write32(SC2007_I2C0_BASE + I2C_CR, (cr | 0x41u | 0x08u) & ~0x10u);
        cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
        mmio_write32(SC2007_I2C0_BASE + I2C_CR, (cr & ~0x50u) | 0x09u);
        mmio_write32(SC2007_I2C0_BASE + I2C_ISR, mmio_read32(SC2007_I2C0_BASE + I2C_ISR));
        mmio_write32(SC2007_I2C0_BASE + I2C_TRANS_SIZE, (uint32_t)len);
        mmio_write32(SC2007_I2C0_BASE + I2C_ADDR, (uint32_t)addr7);

        rc = NKNS_ERR_IO;
        t0 = arch_cntpct();
        while ((arch_cntpct() - t0) < limit) {
            while (got < len && (mmio_read32(SC2007_I2C0_BASE + I2C_SR) & (1u << 5)) != 0u) {
                dst[got++] = (uint8_t)(mmio_read32(SC2007_I2C0_BASE + I2C_DATA) & 0xFFu);
            }
            uint32_t isr = mmio_read32(SC2007_I2C0_BASE + I2C_ISR);
            if ((isr & 0x0000026Du) != 0u) {
                isr_final = isr;
                mmio_write32(SC2007_I2C0_BASE + I2C_ISR, isr);
                while (got < len && (mmio_read32(SC2007_I2C0_BASE + I2C_SR) & (1u << 5)) != 0u) {
                    dst[got++] = (uint8_t)(mmio_read32(SC2007_I2C0_BASE + I2C_DATA) & 0xFFu);
                }
                rc = ((isr & 0x0000026Cu) == 0u && (isr & 1u) != 0u && got == len) ? NKNS_OK : NKNS_ERR_IO;
                break;
            }
            __asm__ volatile("yield");
        }
    }

    sr = mmio_read32(SC2007_I2C0_BASE + I2C_SR);
    cr = mmio_read32(SC2007_I2C0_BASE + I2C_CR);
    mmio_write32(SC2007_I2C0_BASE + I2C_CR, (cr & ~0x11u) | 0x40u);
    mmio_write32(SC2007_I2C0_BASE + I2C_ISR, mmio_read32(SC2007_I2C0_BASE + I2C_ISR));
    g_disp.i2c0_last_isr = (uint16_t)(isr_final & 0xFFFFu);
    if (out_isr) *out_isr = isr_final;
    if (out_sr) *out_sr = sr;
    return rc;
}

static bool spi9_init_hw(void) {
    uint32_t tmp = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_SPI9_BASE + 0x60ULL, &tmp, &fi) != 0) {
        return false;
    }

    mmio_write32(SC2007_SPI9_BASE + 0x60ULL, tmp & ~1u); /* wake */
    mmio_write32(SC2007_SPI9_BASE + 0x3CULL, mmio_read32(SC2007_SPI9_BASE + 0x3CULL) & ~1u);
    uint64_t t0 = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * 5ULL;
    while ((mmio_read32(SC2007_SPI9_BASE + 0x3CULL) & 1u) != 0u) {
        if ((arch_cntpct() - t0) >= limit) {
            break;
        }
        __asm__ volatile("yield");
    }

    /* Master bit 5 = 1, CTRL0 = 0x3F, 9-bit word (8 << 8 = 0x0800), DIV = 0x27 (1 MHz). */
    mmio_write32(SC2007_SPI9_BASE + 0x0CULL, 0x0000003Fu);
    mmio_write32(SC2007_SPI9_BASE + 0x10ULL, 0x00000800u);
    mmio_write32(SC2007_SPI9_BASE + 0x08ULL, (mmio_read32(SC2007_SPI9_BASE + 0x08ULL) & ~0xFFu) | 0x27u);
    mmio_write32(SC2007_SPI9_BASE + 0x38ULL, mmio_read32(SC2007_SPI9_BASE + 0x38ULL) & ~0xFFu);
    mmio_write32(SC2007_SPI9_BASE + 0x18ULL, 0u);
    mmio_write32(SC2007_SPI9_BASE + 0x1CULL, 0u);
    mmio_write32(SC2007_SPI9_BASE + 0x34ULL, 0x00FFFFFFu);
    mmio_write32(SC2007_SPI9_BASE + 0x20ULL, 0u);
    mmio_write32(SC2007_SPI9_BASE + 0x28ULL, 0x000001FFu);
    mmio_write32(SC2007_SPI9_BASE + 0x4CULL, 0u);
    return true;
}

static void lcd_spi9_send_hw(uint16_t w9) {
    /* GPIO 0x82 (slot 9 bit 5) manual CS# LOW -> 1x 9-bit word -> CS# HIGH. */
    z8_gpio_data(9u, 5u, 0u);

    uint64_t t0 = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * 2ULL;

    mmio_write32(SC2007_SPI9_BASE + 0x3CULL, mmio_read32(SC2007_SPI9_BASE + 0x3CULL) & ~1u);
    while ((mmio_read32(SC2007_SPI9_BASE + 0x3CULL) & 1u) != 0u && (arch_cntpct() - t0) < limit) {
        __asm__ volatile("yield");
    }
    mmio_write32(SC2007_SPI9_BASE + 0x0CULL, mmio_read32(SC2007_SPI9_BASE + 0x0CULL) & ~0x400u);
    mmio_write32(SC2007_SPI9_BASE + 0x3CULL, mmio_read32(SC2007_SPI9_BASE + 0x3CULL) | 1u);

    t0 = arch_cntpct();
    while (((mmio_read32(SC2007_SPI9_BASE + 0x14ULL) & 0x24u) != 0x24u) &&
           (arch_cntpct() - t0) < limit) {
        __asm__ volatile("yield");
    }
    mmio_write32(SC2007_SPI9_BASE + 0x00ULL, (uint32_t)(w9 & 0x1FFu));

    /* Drain shifted-in dummy RX word from +0x04 once STATUS (+0x14) bit 5 (RX_EMPTY)
     * clears to 0 (verified sec2 0x40c1459c / 0x40c153c4), confirming full 9-bit shift-out. */
    t0 = arch_cntpct();
    while (((mmio_read32(SC2007_SPI9_BASE + 0x14ULL) & (1u << 5)) != 0u) &&
           (arch_cntpct() - t0) < limit) {
        __asm__ volatile("yield");
    }
    if ((mmio_read32(SC2007_SPI9_BASE + 0x14ULL) & (1u << 5)) == 0u) {
        (void)mmio_read32(SC2007_SPI9_BASE + 0x04ULL);
    }
    delay_us(5u);

    mmio_write32(SC2007_SPI9_BASE + 0x3CULL, mmio_read32(SC2007_SPI9_BASE + 0x3CULL) & ~1u);
    t0 = arch_cntpct();
    while ((mmio_read32(SC2007_SPI9_BASE + 0x3CULL) & 1u) != 0u && (arch_cntpct() - t0) < limit) {
        __asm__ volatile("yield");
    }

    z8_gpio_data(9u, 5u, 1u);
}

static void z8_hw_pre_disp_setup(void) {
    /* 0. Ensure PMU DISP power domain (0x0D15_8000 bit 27) is powered on before CRG/DISP1 MMIO. */
    uint32_t pmu_stat = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_PMU_PWR_STAT, &pmu_stat, &fi) == 0 &&
        (pmu_stat & SC2007_PMU_DISP_BIT) == 0u) {
        mmio_write32(SC2007_PMU_PWR_ON_REQ, SC2007_PMU_DISP_BIT);
        mmio_write32(SC2007_PMU_PWR_OFF_REQ, 0u);
        mmio_write32(SC2007_PMU_INT_CLR, 0x10u);
        mmio_write32(SC2007_PMU_INT_EN, 0x10u);
        mmio_write32(SC2007_PMU_CMD, 0x0000AA01u);

        uint64_t t0 = arch_cntpct();
        uint64_t limit = (arch_cntfrq() / 1000ULL) * 20ULL;
        while ((mmio_read32(SC2007_PMU_PWR_STAT) & SC2007_PMU_DISP_BIT) == 0u) {
            if ((arch_cntpct() - t0) >= limit) {
                break;
            }
            __asm__ volatile("yield");
        }
    }

    /* A. Pinmux (verified sec2 0x40ca59cc, 0x402cb694 + .data 0xA_0280_8BF8 / 0xA_0281_3FE8) */
    /* I2C0 (0x0E00_5000) SDA/SCL -> ALT FUNC so TPS65132 0x3E writes reach pins after BootFW:
     *   ch[0] +0x1C SCL = logical GPIO 0x01 -> slot 0 bit 1 (0x0D15_1200 bit 1)
     *   ch[0] +0x20 SDA = logical GPIO 0x00 -> slot 0 bit 0 (0x0D15_1200 bit 0) */
    z8_gpio_mux(0u, 1u, 1u); /* I2C0 SCL */
    z8_gpio_mux(0u, 0u, 1u); /* I2C0 SDA */

    /* Output Bridge 2 Sub-LVDS 8 pins (GPIO 0xEA..0xF1 = slot 17 bits 0..7) */
    for (uint32_t b = 0u; b < 8u; b++) {
        z8_gpio_dir(17u, b, 1u);
        z8_gpio_data(17u, b, 0u);
        z8_gpio_mux(17u, b, 1u);
        z8_gpio_pull(17u, b, 1u, 0u);
    }
    /* SPI9 SCLK (0x46: slot 5 bit 7), MOSI (0x48: slot 5 bit 9), MISO (0x47: slot 5 bit 8) */
    z8_gpio_dir(5u, 7u, 1u);  z8_gpio_data(5u, 7u, 1u);  z8_gpio_mux(5u, 7u, 1u); z8_gpio_pull(5u, 7u, 1u, 1u);
    z8_gpio_dir(5u, 9u, 1u);  z8_gpio_data(5u, 9u, 0u);  z8_gpio_mux(5u, 9u, 1u); z8_gpio_pull(5u, 9u, 1u, 0u);
    z8_gpio_dir(5u, 8u, 0u);  z8_gpio_data(5u, 8u, 0u);  z8_gpio_mux(5u, 8u, 1u); z8_gpio_pull(5u, 8u, 1u, 0u);
    /* Manual CS# (0x82: slot 9 bit 5), RST# (0x83: slot 9 bit 6),
     * LCD bridge aux GPIOs 0x84/0x85 (slot 9 bits 7/8 HIGH per sec2 0x402d2bbc -> 0x402d8f9c),
     * PWR1/2 (0x68/0x69: slot 7 bits 11/12). */
    z8_gpio_dir(9u, 5u, 1u);  z8_gpio_data(9u, 5u, 1u);  z8_gpio_mux(9u, 5u, 0u); z8_gpio_pull(9u, 5u, 1u, 1u);
    z8_gpio_dir(9u, 6u, 1u);  z8_gpio_data(9u, 6u, 0u);  z8_gpio_mux(9u, 6u, 0u);
    z8_gpio_mux(9u, 7u, 0u);  z8_gpio_dir(9u, 7u, 1u);   z8_gpio_data(9u, 7u, 1u); /* GPIO 0x84 */
    z8_gpio_mux(9u, 8u, 0u);  z8_gpio_dir(9u, 8u, 1u);   z8_gpio_data(9u, 8u, 1u); /* GPIO 0x85 */
    z8_gpio_mux(7u, 11u, 0u); z8_gpio_dir(7u, 11u, 1u); z8_gpio_data(7u, 11u, 0u); /* PWR1 0x68 */
    z8_gpio_mux(7u, 12u, 0u); z8_gpio_dir(7u, 12u, 1u); z8_gpio_data(7u, 12u, 0u); /* PWR2 0x69 */

    /* B. CRG Base Clocks + PLL2 + PLL4 (exact sec2 0x402a9e58, 0x402aa1bc, 0x402d2ba8 order) */
    mmio_write32(SC2007_CRG_CLK_DISP, 0x00080000u); /* clk 0xA1 */
    mmio_write32(SC2007_CRG_CLK_DISP, 0x00200000u); /* clk 0xA2 */
    mmio_write32(SC2007_CRG_CLK_DISP, 0x00800000u); /* clk 0xA3 */
    mmio_write32(SC2007_CRG_DISP_MUX, mmio_read32(SC2007_CRG_DISP_MUX) & ~0x40000000u);

    /* PLL2: mult=0x2D, post_div=0x28 -> 0x00930000, frac=0 */
    mmio_write32(SC2007_CRG_PLL_EN44, mmio_read32(SC2007_CRG_PLL_EN44) & ~0x04000000u);
    mmio_write32(SC2007_CRG_PLL_EN40, mmio_read32(SC2007_CRG_PLL_EN40) & ~0x04000000u);
    delay_ms(1u);
    mmio_write32(SC2007_CRG_PLL_MODE48, mmio_read32(SC2007_CRG_PLL_MODE48) & ~0x00000400u);
    mmio_write32(SC2007_CRG_PLL_MULT60, (mmio_read32(SC2007_CRG_PLL_MULT60) & ~0x0000FF00u) | (0x2Du << 8));
    mmio_write32(SC2007_CRG_PLL_DIV14, (mmio_read32(SC2007_CRG_PLL_DIV14) & ~0x00FF0000u) | 0x00930000u);
    mmio_write32(SC2007_CRG_PLL2_FRAC68, 0u);
    mmio_write32(SC2007_CRG_PLL_EN40, mmio_read32(SC2007_CRG_PLL_EN40) | 0x04000000u);
    delay_ms(1u);
    mmio_write32(SC2007_CRG_PLL_EN44, mmio_read32(SC2007_CRG_PLL_EN44) | 0x04000000u);

    /* PLL4: mult=0x2D, post_div=4 -> 0x00008300, frac=0x00010000 */
    mmio_write32(SC2007_CRG_PLL_EN44, mmio_read32(SC2007_CRG_PLL_EN44) & ~0x00040000u);
    mmio_write32(SC2007_CRG_PLL_EN40, mmio_read32(SC2007_CRG_PLL_EN40) & ~0x00040000u);
    delay_ms(1u);
    mmio_write32(SC2007_CRG_PLL_MODE48, mmio_read32(SC2007_CRG_PLL_MODE48) & ~0x00000004u);
    mmio_write32(SC2007_CRG_PLL_MULT60, (mmio_read32(SC2007_CRG_PLL_MULT60) & 0x00FFFFFFu) | (0x2Du << 24));
    mmio_write32(SC2007_CRG_PLL_DIV14, (mmio_read32(SC2007_CRG_PLL_DIV14) & ~0x0000FF00u) | 0x00008300u);
    mmio_write32(SC2007_CRG_PLL4_FRAC70, 0x00010000u);
    mmio_write32(SC2007_CRG_PLL_EN40, mmio_read32(SC2007_CRG_PLL_EN40) | 0x00040000u);
    delay_ms(1u);
    mmio_write32(SC2007_CRG_PLL_EN44, mmio_read32(SC2007_CRG_PLL_EN44) | 0x00040000u);

    /* C. DISP1 + Output Bridge 2 Reset, Clock-Mux, 1024x682 Timing, CSC0/CSC1, & Sub-LVDS Matrix */
    mmio_write32(SC2007_DISP_U1_LCH_RST, 1u);
    mmio_write32(SC2007_DISP_U1_GR0_RST, 1u);
    mmio_write32(SC2007_DISP_U1_GR1_RST, 1u);
    mmio_write32(SC2007_DISP_U1_HOLD, 1u);
    mmio_write32(SC2007_OUT2_BASE + 0x000ULL, 1u);
    delay_ms(1u);

    mmio_write32(SC2007_OUT2_BASE + 0x100ULL, 0x00000502u);
    mmio_write32(SC2007_OUT2_BASE + 0x104ULL, 1u);
    /* Exact sec2 0x402d2ba8 mux/clock sequence while SC2007_DISP_U1_HOLD == 1:
     * 0x15485100 -> enable 0x9E/0xA0 -> 0x15485104 -> enable 0x9D/0x9F. */
    mmio_write32(0x15485100ULL, 0x00002010u);
    mmio_write32(SC2007_CRG_CLK_DISP, 0x00000800u); /* clk 0x9E */
    mmio_write32(SC2007_CRG_CLK_DISP, 0x00008000u); /* clk 0xA0 */
    mmio_write32(0x15485104ULL, 0x00000120u);
    mmio_write32(SC2007_CRG_CLK_DISP, 0x00000200u); /* clk 0x9D */
    mmio_write32(SC2007_CRG_CLK_DISP, 0x00002000u); /* clk 0x9F */

    mmio_write32(SC2007_DISP_U1_LCH_RST, 0u);
    mmio_write32(SC2007_DISP_U1_GR0_RST, 0u);
    mmio_write32(SC2007_DISP_U1_GR1_RST, 0u);
    mmio_write32(SC2007_DISP_U1_HOLD, 0u);
    uint32_t rst_tmp = 0u;
    if (probe_read32(0x15490900ULL, &rst_tmp, &fi) == 0) {
        mmio_write32(0x15490900ULL, 0u);
    }
    if (probe_read32(0x15491000ULL, &rst_tmp, &fi) == 0) {
        mmio_write32(0x15491000ULL, 0u);
    }
    mmio_write32(SC2007_OUT2_BASE + 0x000ULL, 0u);
    delay_ms(1u);

    mmio_write32(0x154855CCULL, 0u);
    mmio_write32(0x154855C4ULL, 1u);
    mmio_write32(0x154855C8ULL, 0u);
    mmio_write32(0x15485204ULL, 0u);
    mmio_write32(0x15485208ULL, 0u); /* Rear LCD internal free-running timing (0x100 is EVF external-sync) */
    mmio_write32(0x1548520CULL, 3u);
    mmio_write32(0x15485210ULL, 0x0011F1F1u);
    mmio_write32(0x15485214ULL, 0x0011F1F1u);
    mmio_write32(0x15485300ULL, 0x00000011u);
    mmio_write32(0x15485304ULL, 0u);
    mmio_write32(0x15485308ULL, 0x030C030Cu); /* Vtotal = 780 */
    mmio_write32(0x1548530CULL, 0x00000483u); /* Htotal = 1155 */
    mmio_write32(0x15485310ULL, 0x00010003u);
    mmio_write32(0x15485314ULL, 0x00000003u);
    mmio_write32(0x15485318ULL, 0x00000707u);
    mmio_write32(0x1548531CULL, 0x00000060u);
    mmio_write32(0x15485320ULL, 0u);
    mmio_write32(0x15485324ULL, 0u);
    mmio_write32(0x15485328ULL, 0x000002AAu); /* VACTIVE = 682 */
    mmio_write32(0x1548532CULL, 0x00000400u); /* HACTIVE = 1024 */
    mmio_write32(0x15485330ULL, 0u);
    mmio_write32(0x15485338ULL, 0u);
    mmio_write32(0x15485400ULL, 0u);
    mmio_write32(0x154855D0ULL, 0u);
    mmio_write32(0x15485420ULL, 0u);
    mmio_write32(0x15485424ULL, 0u);

    /* DISP1 Layer Z-order (stock sec2 0x00002130: MAIN=0 bottom, GRCH1=1, GRCH0=2 top) + CSC0/CSC1 */
    mmio_write32(0x15485480ULL, 0x00002130u);
    mmio_write32(0x1548548CULL, 1u);
    mmio_write32(0x15485490ULL, 0x0096004Du);
    mmio_write32(0x15485494ULL, 0x0000001Du);
    mmio_write32(0x15485498ULL, 0x03AB03D5u);
    mmio_write32(0x1548549CULL, 0x00000080u);
    mmio_write32(0x154854A0ULL, 0x03950080u);
    mmio_write32(0x154854A4ULL, 0x000003EBu);

    mmio_write32(0x15485510ULL, 0x00001000u);
    mmio_write32(0x15485514ULL, 0x0000166Fu);
    mmio_write32(0x15485518ULL, 0x3A7E1000u);
    mmio_write32(0x1548551CULL, 0x00003493u);
    mmio_write32(0x15485520ULL, 0x1C5A1000u);
    mmio_write32(0x15485524ULL, 0x00000000u);

    /* Output YUV clamp/clip registers (sec2 0x402d5764(0)) */
    mmio_write32(0x154854B0ULL, 0x00010000u);
    mmio_write32(0x154854B4ULL, 0u);
    mmio_write32(0x154854B8ULL, 0u);
    mmio_write32(0x154854C0ULL, 0x0000FFFFu);
    mmio_write32(0x154854C8ULL, 0x00008000u);
    mmio_write32(0x154854CCULL, 0u);
    mmio_write32(0x154854D0ULL, 0x0000FFFFu);
    mmio_write32(0x154854D8ULL, 0x00008000u);
    mmio_write32(0x154854DCULL, 0u);
    mmio_write32(0x154854E0ULL, 0x0000FFFFu);

    mmio_write32(0x154854F0ULL, 0x00210210u);
    mmio_write32(0x154854F4ULL, 0u);
    mmio_write32(0x154854F8ULL, 0u);
    mmio_write32(0x15485500ULL, 0u);
    mmio_write32(0x15485504ULL, 0u);
    mmio_write32(0x15485550ULL, 0x0000FFFFu);
    mmio_write32(0x15485554ULL, 0x0000FFFFu);
    for (uint32_t i = 0u; i < 12u; i++) {
        mmio_write32(0x15485560ULL + (uint64_t)i * 4ULL, g_z8_disp_dither_seeds[i]);
    }
    mmio_write32(0x1548555CULL, 0x00000010u);
    mmio_write32(0x15485530ULL, 0u); /* Bypass unpopulated output gamma/degamma LUT RAM */
    mmio_write32(0x15485590ULL, 0u); /* Clear post-dither / color-bar control */
    mmio_write32(0x15485598ULL, 0u);
    mmio_write32(0x1548559CULL, 0u);

    /* Output Bridge 2 3-lane RGB888 Sub-LVDS serializer matrix */
    mmio_write32(SC2007_OUT2_BASE + 0x200ULL, 0x00000101u);
    mmio_write32(SC2007_OUT2_BASE + 0x300ULL, 2u);
    mmio_write32(SC2007_OUT2_BASE + 0x304ULL, 0u);
    mmio_write32(SC2007_OUT2_BASE + 0x308ULL, 0x10u);

    mmio_write32(SC2007_OUT2_BASE + 0x400ULL, 0x00000000u);
    mmio_write32(SC2007_OUT2_BASE + 0x404ULL, 0x16020500u);
    mmio_write32(SC2007_OUT2_BASE + 0x408ULL, 0x1A191817u);
    mmio_write32(SC2007_OUT2_BASE + 0x40CULL, 0x001D1C1Bu);

    mmio_write32(SC2007_OUT2_BASE + 0x410ULL, 0x00000000u);
    mmio_write32(SC2007_OUT2_BASE + 0x414ULL, 0x0E030100u);
    mmio_write32(SC2007_OUT2_BASE + 0x418ULL, 0x1211100Fu);
    mmio_write32(SC2007_OUT2_BASE + 0x41CULL, 0x00151413u);

    mmio_write32(SC2007_OUT2_BASE + 0x420ULL, 0x00000000u);
    mmio_write32(SC2007_OUT2_BASE + 0x424ULL, 0x06040100u);
    mmio_write32(SC2007_OUT2_BASE + 0x428ULL, 0x0A090807u);
    mmio_write32(SC2007_OUT2_BASE + 0x42CULL, 0x000D0C0Bu);

    for (uint64_t off = 0x430ULL; off <= 0x49CULL; off += 4ULL) {
        mmio_write32(SC2007_OUT2_BASE + off, 0u);
    }
}

static void z8_hw_panel_power_on(void) {
    /* E. Power rails (GPIO 0x68/0x69) + TPS65132 +/-5.5V (I2C0 0x3E) + video start + SPI9 init */
    i2c0_init_hw();
    z8_gpio_data(7u, 11u, 1u); /* GPIO 0x68 PWR1 ON */
    delay_ms(3u);
    z8_gpio_data(7u, 12u, 1u); /* GPIO 0x69 PWR2 ON */
    delay_ms(3u);
    g_disp.i2c0_vpos_rc = (uint8_t)i2c0_write2_hw(TPS65132_I2C_ADDR, 0x00u, 0x0Fu); /* VPOS = +5.5V */
    g_disp.i2c0_vneg_rc = (uint8_t)i2c0_write2_hw(TPS65132_I2C_ADDR, 0x01u, 0x0Fu); /* VNEG = -5.5V */

    /* Start DISP1 Bank 0 video clock/sync BEFORE SPI9 SLPOUT/DISPON. */
    mmio_write32(SC2007_DISP_U1_GR0_ARM, 1u);
    mmio_write32(SC2007_DISP_U1_GR1_ARM, 1u);
    mmio_write32(0x15485220ULL, 1u);
    mmio_write32(0x154852A0ULL, 1u);
    mmio_write32(0x15485224ULL, 1u);
    mmio_write32(SC2007_DISP_U1_GR0_CTRL, 1u);
    mmio_write32(SC2007_DISP_U1_L0_REQ, 1u);
    mmio_write32(SC2007_DISP_U1_CH0_CTRL, 0x00000001u); /* Free-running CH0 start (bit 4 waits for sensor VD) */
    mmio_write32(0x15485224ULL, 1u);

    g_disp.spi9_ok = spi9_init_hw();
    if (!g_disp.spi9_ok) {
        return;
    }

    /* Hardware RST# pulse (GPIO 0x83 = slot 9 bit 6) */
    delay_ms(6u);
    z8_gpio_data(9u, 6u, 1u);
    delay_ms(2u);
    z8_gpio_data(9u, 6u, 0u);
    delay_ms(1u);
    z8_gpio_data(9u, 6u, 1u);
    delay_ms(3u);
    delay_ms(2u);

    /* Send verified 111-word "HAIMENMONI" panel init sequence */
    for (size_t i = 0u; i < (sizeof(g_z8_lcd_spi_init) / sizeof(g_z8_lcd_spi_init[0])); i++) {
        lcd_spi9_send_hw(g_z8_lcd_spi_init[i]);
        if ((i & 31u) == 31u && usb_dwc3_present()) {
            usb_cdc_poll();
        }
    }

    delay_ms(4u);
    lcd_spi9_send_hw(0x011u); /* SLPOUT */
    delay_ms(12u);

    /* Backlight PWM brightness (~80% = 0xCC) + DISPON */
    static const uint16_t bl_on[5] = { 0x000u, 0x105u, 0x0A3u, 0x1CCu, 0x125u };
    for (size_t i = 0u; i < 5u; i++) {
        lcd_spi9_send_hw(bl_on[i]);
    }
    lcd_spi9_send_hw(0x029u); /* DISPON */

    g_disp.info.hw_panel_active = true;
    g_disp.info.backlight_on = true;
}

static void z8_hw_panel_power_off(void) {
    if (!g_disp.info.hw_panel_active) {
        return;
    }
    /* Verified clean panel teardown: DISPOFF -> SLPIN -> 50 ms -> DISP stop -> rails OFF */
    lcd_spi9_send_hw(0x028u); /* DISPOFF */
    lcd_spi9_send_hw(0x010u); /* SLPIN */
    delay_ms(50u);
    mmio_write32(SC2007_DISP_U1_CH0_CTRL, 0x00000002u);
    delay_ms(20u);
    /* Hold capacitive touch IC in reset before cutting LCD power rails. */
    z8_gpio_data(9u, 15u, 0u); /* GPIO 0x8C touch RST# LOW */
    z8_gpio_data(7u, 12u, 0u); /* GPIO 0x69 OFF */
    delay_ms(2u);
    z8_gpio_data(7u, 11u, 0u); /* GPIO 0x68 OFF */

    g_disp.info.hw_panel_active = false;
    g_disp.info.backlight_on = false;
}

static inline uint8_t clamp_u8(int32_t v) {
    if (v < 0) {
        return 0u;
    }
    if (v > 255) {
        return 255u;
    }
    return (uint8_t)v;
}

/* Convert XRGB8888 shadow canvas into packed 4:2:2 YYUV [Y0, Y1, U, V]. */
static void convert_rgb_to_yyuv(const uint32_t *src, uint32_t *dst,
                                uint32_t width, uint32_t height) {
    size_t pairs = ((size_t)width * (size_t)height) >> 1;
    for (size_t i = 0u; i < pairs; i++) {
        uint32_t p0 = src[i * 2u];
        uint32_t p1 = src[i * 2u + 1u];

        int32_t r0 = (int32_t)((p0 >> 16) & 0xFFu);
        int32_t g0 = (int32_t)((p0 >> 8) & 0xFFu);
        int32_t b0 = (int32_t)(p0 & 0xFFu);

        int32_t r1 = (int32_t)((p1 >> 16) & 0xFFu);
        int32_t g1 = (int32_t)((p1 >> 8) & 0xFFu);
        int32_t b1 = (int32_t)(p1 & 0xFFu);

        uint8_t y0 = clamp_u8((77 * r0 + 150 * g0 + 29 * b0 + 128) >> 8);
        uint8_t y1 = clamp_u8((77 * r1 + 150 * g1 + 29 * b1 + 128) >> 8);

        int32_t ra = (r0 + r1 + 1) >> 1;
        int32_t ga = (g0 + g1 + 1) >> 1;
        int32_t ba = (b0 + b1 + 1) >> 1;

        uint8_t u = clamp_u8(((-43 * ra - 85 * ga + 128 * ba + 128) >> 8) + 128);
        uint8_t v = clamp_u8(((128 * ra - 107 * ga - 21 * ba + 128) >> 8) + 128);

        dst[i] = (uint32_t)y0
               | ((uint32_t)y1 << 8)
               | ((uint32_t)u << 16)
               | ((uint32_t)v << 24);
    }
}

#endif /* NKN_MODEL_DISC == 0x02u */

static void fill_u32_buf(uint32_t *dst, uint32_t word, size_t count) {
    for (size_t i = 0u; i < count; i++) {
        dst[i] = word;
    }
}

void display_set_backlight_duty(uint8_t duty, bool also_dcs51) {
#if NKN_MODEL_DISC == 0x02u
    if (!g_disp.info.ready) {
        return;
    }
    if (g_disp.real_hw && g_disp.info.hw_panel_active) {
        const uint16_t seq[5] = { 0x000u, 0x105u, 0x0A3u, (uint16_t)(0x100u | duty), 0x125u };
        for (size_t i = 0u; i < 5u; i++) {
            lcd_spi9_send_hw(seq[i]);
        }
        if (also_dcs51) {
            lcd_spi9_send_hw(0x051u);
            lcd_spi9_send_hw((uint16_t)(0x100u | duty));
        }
    }
    g_disp.info.backlight_on = (duty != 0u);
#else
    (void)duty;
    (void)also_dcs51;
#endif
}

void display_set_backlight(bool on) {
    display_set_backlight_duty(on ? 0xCCu : 0x00u, false);
}

int display_reinit_panel(void) {
#if NKN_MODEL_DISC != 0x02u
    return NKNS_ERR_UNSUPPORTED;
#else
    if (!g_disp.info.ready) {
        return NKNS_ERR_NOT_READY;
    }
    if (g_disp.real_hw) {
        z8_hw_panel_power_on();
    } else {
        uint32_t ctrl_val = mmio_read32(SC2007_DISP_U1_CH0_CTRL);
        if ((ctrl_val & 3u) != 3u) {
            mmio_write32(SC2007_DISP_U1_CH0_CTRL, (ctrl_val & 0x110u) | 1u);
        }
        mmio_write32(SC2007_DISP_U1_L0_REQ, 1u);
        g_disp.info.backlight_on = true;
    }
    return NKNS_OK;
#endif
}

#if NKN_MODEL_DISC == 0x02u
static void disp_fmt_hex64(char *dst, uint64_t v) {
    static const char hx[] = "0123456789ABCDEF";
    dst[0] = '0';
    dst[1] = 'x';
    for (int i = 0; i < 10; i++) {
        dst[2 + i] = hx[(v >> (36 - i * 4)) & 0xFu];
    }
    dst[12] = '\0';
}
#endif

void display_draw_test_pattern(uint32_t pattern_id, uint32_t rgb_override) {
#if NKN_MODEL_DISC == 0x02u
    if (!g_disp.info.ready || !g_disp.rgb_buf) {
        return;
    }
    uint32_t W = g_disp.info.width;
    uint32_t H = g_disp.info.height;
    switch (pattern_id) {
    case 1u:
        display_clear(0x00FF0000u);
        break;
    case 2u:
        display_clear(0x0000FF00u);
        break;
    case 3u:
        display_clear(0x000000FFu);
        break;
    case 4u:
        display_clear(0x00FFFFFFu);
        break;
    case 5u:
        display_clear(0x00000000u);
        break;
    case 6u: {
        display_clear(0x00404040u);
        for (uint32_t y = 0u; y < H; y += 64u) {
            for (uint32_t x = 0u; x < W; x += 64u) {
                uint32_t col = (((x >> 6) ^ (y >> 6)) & 1u) ? 0x00C0C0C0u : 0x00282828u;
                display_fill_rect(x, y, 64u, 64u, col);
            }
        }
        display_fill_rect(8u, 8u, 72u, 72u, 0x00FF0000u);
        display_fill_rect(W - 80u, 8u, 72u, 72u, 0x0000FF00u);
        display_fill_rect(8u, H - 80u, 72u, 72u, 0x000000FFu);
        display_fill_rect(W - 80u, H - 80u, 72u, 72u, 0x00FFFFFFu);
        display_draw_hline(0u, H / 2u, W, 0x00FFFF00u);
        display_draw_vline(W / 2u, 0u, H, 0x00FFFF00u);
        display_draw_rect(0u, 0u, W, H, 4u, 0x00FFFFFFu);
        break;
    }
    case 7u: {
        uint32_t band_h = H / 4u;
        for (uint32_t x = 0u; x < W; x++) {
            uint32_t v = (x * 255u) / (W > 1u ? W - 1u : 1u);
            display_draw_vline(x, 0u, band_h, v << 16);
            display_draw_vline(x, band_h, band_h, v << 8);
            display_draw_vline(x, band_h * 2u, band_h, v);
            display_draw_vline(x, band_h * 3u, H - band_h * 3u, (v << 16) | (v << 8) | v);
        }
        display_draw_rect(0u, 0u, W, H, 3u, 0x00FFFFFFu);
        break;
    }
    case 8u:
        display_clear(rgb_override & 0x00FFFFFFu);
        break;
    default: {
        static const uint32_t bars[8] = {
            0x00FFFFFFu, 0x00FFFF00u, 0x0000FFFFu, 0x0000FF00u,
            0x00FF00FFu, 0x00FF0000u, 0x000000FFu, 0x00101010u,
        };
        uint32_t bw = W / 8u;
        for (uint32_t i = 0u; i < 8u; i++) {
            uint32_t x0 = i * bw;
            uint32_t w = (i == 7u) ? (W - x0) : bw;
            display_fill_rect(x0, 0u, w, H, bars[i]);
        }
        display_fill_rect(24u, 24u, W - 48u, 88u, 0x00101824u);
        display_draw_rect(24u, 24u, W - 48u, 88u, 2u, 0x00F5C400u);
        display_draw_text(44u, 36u, "NKNOPEN Z8 LIVE DISP TEST (" NKN_BUILD_TAG ")",
                          0x00FFFFFFu, 0x00101824u, false, 2u);
        char line[96];
        char fbhex[16];
        disp_fmt_hex64(fbhex, g_disp.fb_color0);
        size_t pos = 0u;
        const char *pfx = g_disp.real_hw ? "HW=1 FB=" : "HW=0 FB=";
        while (*pfx) line[pos++] = *pfx++;
        for (int i = 0; fbhex[i]; i++) line[pos++] = fbhex[i];
        const char *mid = " 1024x682 YYUV422+A8";
        while (*mid) line[pos++] = *mid++;
        line[pos] = '\0';
        display_draw_text(44u, 74u, line, 0x00A8E6FFu, 0x00101824u, false, 1u);
        display_draw_rect(0u, 0u, W, H, 4u, 0x00FFFFFFu);
        break;
    }
    }
#else
    (void)pattern_id;
    (void)rgb_override;
#endif
}

void display_get_diag(display_diag_t *out) {
    if (!out) {
        return;
    }
    kmemset(out, 0, sizeof(*out));
    out->last_rc = g_disp.last_rc;
    uint32_t flags = 0u;
    if (g_disp.info.ready)               flags |= (1u << 0);
    if (g_disp.real_hw)                  flags |= (1u << 1);
    if (g_disp.info.hw_panel_active)     flags |= (1u << 2);
    if (g_disp.info.backlight_on)        flags |= (1u << 3);
    if (g_disp.info.disp_scanout_active) flags |= (1u << 4);
    if (g_disp.use_low_dram)             flags |= (1u << 5);
    if (g_disp.spi9_ok)                  flags |= (1u << 6);
    out->flags = flags;
    out->width = g_disp.info.width;
    out->height = g_disp.info.height;
    out->frames_presented = g_disp.info.frames_presented;
    out->stage_reached = g_disp.stage_reached;
    out->color_phys = g_disp.info.color_phys;
    out->i2c0_diag = (uint32_t)g_disp.i2c0_vpos_rc
                   | ((uint32_t)g_disp.i2c0_vneg_rc << 8)
                   | ((uint32_t)g_disp.i2c0_last_isr << 16);
    out->ddrc_alt = g_disp.ddrc_alt;
    out->fault_trapped = g_disp.info.fault_trapped;
#if NKN_MODEL_DISC == 0x02u
    uint32_t v = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_PMU_PWR_STAT, &v, &fi) == 0) out->pmu_pwr_stat = v;
    if (probe_read32(SC2007_DISP_U1_CH0_CTRL, &v, &fi) == 0) out->disp_ch0_ctrl = v;
    if (probe_read32(SC2007_DISP_U1_L0_SIZE, &v, &fi) == 0) out->disp_l0_size = v;
    if (probe_read32(0x13809F08ULL, &v, &fi) == 0) out->ddrc_alt = v;
#endif
}

int display_bus_spi9_send(const uint16_t *words, size_t count, bool init_hw, uint16_t delay_after_ms) {
#if NKN_MODEL_DISC != 0x02u
    (void)words; (void)count; (void)init_hw; (void)delay_after_ms;
    return NKNS_ERR_UNSUPPORTED;
#else
    if (!words || count == 0u || count > 128u) {
        return NKNS_ERR_BAD_ARG;
    }
    if (init_hw || !g_disp.spi9_ok) {
        g_disp.spi9_ok = spi9_init_hw();
        if (!g_disp.spi9_ok) {
            return NKNS_ERR_NOT_READY;
        }
    }
    for (size_t i = 0u; i < count; i++) {
        lcd_spi9_send_hw(words[i]);
        if ((i & 15u) == 15u && usb_dwc3_present()) {
            usb_cdc_poll();
        }
    }
    if (delay_after_ms > 0u) {
        delay_ms(delay_after_ms > 500u ? 500u : delay_after_ms);
    }
    return NKNS_OK;
#endif
}

int display_bus_i2c0_write(uint8_t addr7, uint8_t reg, uint8_t val, uint32_t *out_isr, uint32_t *out_sr) {
#if NKN_MODEL_DISC != 0x02u
    (void)addr7; (void)reg; (void)val; (void)out_isr; (void)out_sr;
    return NKNS_ERR_UNSUPPORTED;
#else
    z8_gpio_mux(0u, 1u, 1u);
    z8_gpio_mux(0u, 0u, 1u);
    i2c0_init_hw();
    return i2c0_write2_hw_diag(addr7, reg, val, out_isr, out_sr);
#endif
}

int display_bus_i2c0_write_buf(uint8_t addr7, const uint8_t *buf, size_t len, uint32_t *out_isr, uint32_t *out_sr) {
#if NKN_MODEL_DISC != 0x02u
    (void)addr7; (void)buf; (void)len; (void)out_isr; (void)out_sr;
    return NKNS_ERR_UNSUPPORTED;
#else
    z8_gpio_mux(0u, 1u, 1u);
    z8_gpio_mux(0u, 0u, 1u);
    i2c0_init_hw();
    return i2c0_write_buf_hw_diag(addr7, buf, len, out_isr, out_sr);
#endif
}

int display_bus_i2c0_read(uint8_t addr7, uint8_t reg, uint8_t *dst, size_t len, uint32_t *out_isr, uint32_t *out_sr) {
#if NKN_MODEL_DISC != 0x02u
    (void)addr7; (void)reg; (void)dst; (void)len; (void)out_isr; (void)out_sr;
    return NKNS_ERR_UNSUPPORTED;
#else
    z8_gpio_mux(0u, 1u, 1u);
    z8_gpio_mux(0u, 0u, 1u);
    i2c0_init_hw();
    return i2c0_read_reg_hw(addr7, reg, dst, len, out_isr, out_sr);
#endif
}

int display_init(void) {
    kmemset(&g_disp, 0, sizeof(g_disp));

#if NKN_MODEL_DISC != 0x02u
    /* Strictly gated to Nikon Z 8 (disc 0x02); never touch DISP MMIO on other bodies. */
    return NKNS_ERR_UNSUPPORTED;
#else
    const uint32_t width = DISPLAY_DEFAULT_WIDTH;
    const uint32_t height = DISPLAY_DEFAULT_HEIGHT;
    const size_t pixels = (size_t)width * (size_t)height;

    uint32_t tmp = 0u;
    fault_info_t fi;

    /* 1. Detect real Z 8 silicon (live CRG/PLLs) vs NijiN.z8-qemu, and directly
     *    probe LDR.BIN's SAPP DDRC alternate bit33 rule (0x13809F08 == 0x00010021):
     *      - Real Z 8 SAPP (0x13809F08 != 0): bit33==0 DRAM (0x08_4100_0000 ->
     *        DISP1 0x0C_4100_0000) avoids 0x13809f04/08 & unprogrammed 0x14424xxx.
     *      - QEMU / normal DDR map (0x13809F08 == 0): 0x0A_0200_0000 -> 0x0E_0200_0000. */
    bool real_hw = is_real_z8_silicon();
    g_disp.real_hw = real_hw;

    uint32_t ddrc_alt = 0u;
    bool use_low_dram = (real_hw &&
                         probe_read32(0x13809F08ULL, &ddrc_alt, &fi) == 0 &&
                         (ddrc_alt & 0xFFFFu) != 0u);
    g_disp.ddrc_alt = ddrc_alt;
    g_disp.use_low_dram = use_low_dram;
    if (use_low_dram) {
        g_disp.fb_color0 = SC2007_DISP_HW_FB_COLOR0;
        g_disp.fb_color1 = SC2007_DISP_HW_FB_COLOR1;
        g_disp.fb_alpha  = SC2007_DISP_HW_FB_ALPHA;
        g_disp.fb_rgb    = SC2007_DISP_HW_FB_RGB;
    } else {
        g_disp.fb_color0 = SC2007_DISP_FB_COLOR0;
        g_disp.fb_color1 = SC2007_DISP_FB_COLOR1;
        g_disp.fb_alpha  = SC2007_DISP_FB_ALPHA;
        g_disp.fb_rgb    = SC2007_DISP_FB_RGB;
    }

    /* 2. Fault-guard DRAM framebuffer aperture before touching any DISP register. */
    if (probe_read32(g_disp.fb_color0, &tmp, &fi) != 0 ||
        probe_read32(g_disp.fb_color1, &tmp, &fi) != 0 ||
        probe_read32(g_disp.fb_alpha + pixels - 4u, &tmp, &fi) != 0 ||
        probe_read32(g_disp.fb_rgb + pixels * 4u - 4u, &tmp, &fi) != 0) {
        g_disp.info.fault_trapped = fi.trapped ? fi.trapped : 1u;
        g_disp.last_rc = NKNS_ERR_NOT_READY;
        return NKNS_ERR_NOT_READY;
    }
    g_disp.stage_reached = 1u;

    if (real_hw) {
        z8_hw_pre_disp_setup();
    }
    g_disp.stage_reached = 2u;

    /* 3. Fault-guard SC2007 DISP1 Unit 1 MMIO aperture. */
    uint32_t ctrl_val = 0u;
    if (probe_read32(SC2007_DISP_U1_CH0_CTRL, &ctrl_val, &fi) != 0 ||
        probe_read32(SC2007_DISP_U1_L0_SIZE, &tmp, &fi) != 0) {
        g_disp.info.fault_trapped = fi.trapped ? fi.trapped : 1u;
        g_disp.last_rc = NKNS_ERR_NOT_READY;
        return NKNS_ERR_NOT_READY;
    }
    g_disp.stage_reached = 3u;

    /* 4. Verify DISP Layer 0 size register retains writes (detects absent/unclocked DISP). */
    uint32_t size_word = ((height & 0x7FFFu) << 16) | (width & 0x7FFFu);
    if (!real_hw && (ctrl_val & 3u) == 3u) {
        mmio_write32(SC2007_DISP_U1_CH0_CTRL, (ctrl_val & 0x110u) | 2u);
    }
    if (!real_hw) {
        mmio_write32(SC2007_DISP_U1_HOLD, 1u);
    }
    mmio_write32(SC2007_DISP_U1_L0_SIZE, size_word);
    uint32_t rb_size = mmio_read32(SC2007_DISP_U1_L0_SIZE);
    if (rb_size != size_word) {
        if (!real_hw) {
            mmio_write32(SC2007_DISP_U1_HOLD, 0u);
        }
        g_disp.last_rc = NKNS_ERR_NOT_READY;
        return NKNS_ERR_NOT_READY;
    }
    g_disp.stage_reached = 4u;

    /* 5. Initialize DRAM shadow canvas, double-buffered YYUV planes, and opaque alpha. */
    g_disp.rgb_buf = (uint32_t *)g_disp.fb_rgb;
    g_disp.yyuv_bank[0] = (uint32_t *)g_disp.fb_color0;
    g_disp.yyuv_bank[1] = (uint32_t *)g_disp.fb_color1;
    g_disp.alpha_buf = (uint8_t *)g_disp.fb_alpha;
    g_disp.active_bank = 0u;

    fill_u32_buf(g_disp.rgb_buf, 0x00000000u, pixels);
    /* Neutral black in packed YYUV [Y0=0, Y1=0, U=128, V=128] = 0x80800000 */
    fill_u32_buf(g_disp.yyuv_bank[0], 0x80800000u, pixels >> 1);
    fill_u32_buf(g_disp.yyuv_bank[1], 0x80800000u, pixels >> 1);
    kmemset(g_disp.alpha_buf, 0xFF, pixels);
    disp_dcache_clean((uint64_t)(size_t)g_disp.yyuv_bank[0], pixels * 2u);
    disp_dcache_clean((uint64_t)(size_t)g_disp.yyuv_bank[1], pixels * 2u);
    disp_dcache_clean((uint64_t)(size_t)g_disp.alpha_buf, pixels);

    /* 6. Program GRCH0 Layer 0 (1024x682 YYUV422 + A8) & BT.601 CSC matrix.
     *    Verified against stock sec2 (0x402ad628, 0x402b9268, 0x402ad8b0, 0x402aa9f4)
     *    and live Z 8 RAM.BIN GRCH0 descriptor:
     *      - 0x15486208 is Display Origin (Y0<<16)|X0 = 0 (NOT size!)
     *      - 0x15486210 is 0x02000301 ([1,3,0,2]) for [Y0,Y1,U,V] -> hardware UYVY
     *      - 0x15486814/6818 require H_den=1, V_den=1 (0x0101) even with RSZ_EN=0
     *      - 0x15486890 global alpha = 0xFF (opaque) */
    uint64_t bus_b0 = g_disp.fb_color0 + SC2007_DISP_BUS_OFFSET;
    uint64_t bus_b1 = g_disp.fb_color1 + SC2007_DISP_BUS_OFFSET;
    uint64_t bus_al = g_disp.fb_alpha  + SC2007_DISP_BUS_OFFSET;

    mmio_write32(SC2007_DISP_U1_L0_FMT, 0x00030026u); /* YYUV422 + A8 */
    mmio_write32(SC2007_DISP_U1_L0_IN_SIZE, size_word);
    mmio_write32(SC2007_DISP_U1_L0_ORIGIN, 0u);
    mmio_write32(SC2007_DISP_U1_L0_ORDER, 0x02000301u);
    mmio_write32(SC2007_DISP_U1_REQ_BANK, 0u);

    mmio_write32(SC2007_DISP_U1_L0_B0_LO, (uint32_t)(bus_b0 & 0xFFFFFFFFu));
    mmio_write32(SC2007_DISP_U1_L0_B0_HI, (uint32_t)((bus_b0 >> 32) & 0xFu));
    mmio_write32(SC2007_DISP_U1_L0_B1_LO, (uint32_t)(bus_b1 & 0xFFFFFFFFu));
    mmio_write32(SC2007_DISP_U1_L0_B1_HI, (uint32_t)((bus_b1 >> 32) & 0xFu));
    mmio_write32(SC2007_DISP_U1_L0_ALPHA_LO, (uint32_t)(bus_al & 0xFFFFFFFFu));
    mmio_write32(SC2007_DISP_U1_L0_ALPHA_HI, (uint32_t)((bus_al >> 32) & 0xFu));

    mmio_write32(SC2007_DISP_U1_L0_Y_STRIDE, width * 2u);
    mmio_write32(SC2007_DISP_U1_L0_A_STRIDE, width);
    mmio_write32(SC2007_DISP_U1_L0_POS, 0u);
    mmio_write32(SC2007_DISP_U1_L0_ENABLE, 1u);
    mmio_write32(SC2007_DISP_U1_L0_BLINK_EN, 0u);
    for (uint64_t off = 0x15486660ULL; off <= 0x15486670ULL; off += 4ULL) {
        mmio_write32(off, 0u);
    }
    mmio_write32(SC2007_DISP_U1_L0_CLIP_EN, 0u);
    mmio_write32(SC2007_DISP_U1_L0_AUX690, 0u);

    mmio_write32(SC2007_DISP_U1_L0_RSZ_EN, 0u);
    mmio_write32(SC2007_DISP_U1_L0_RSZ_H, 0x00000101u);
    mmio_write32(SC2007_DISP_U1_L0_RSZ_V, 0x00000101u);
    mmio_write32(SC2007_DISP_U1_L0_RSZ_PH, 0u);

    mmio_write32(SC2007_DISP_U1_L0_CSC_EN, 1u);
    mmio_write32(SC2007_DISP_U1_L0_MAT_R, DISP_MAT_BT601_R);
    mmio_write32(SC2007_DISP_U1_L0_MAT_G, DISP_MAT_BT601_G);
    mmio_write32(SC2007_DISP_U1_L0_MAT_B, DISP_MAT_BT601_B);
    mmio_write32(SC2007_DISP_U1_L0_DEGAMMA, 0u);
    mmio_write32(SC2007_DISP_U1_L0_GALPHA, 0x000000FFu);

    if (real_hw) {
        /* Power rails + TPS65132 +/-5.5V + DISP1 start + SPI9 111-word init + DISPON */
        z8_hw_panel_power_on();
    } else {
        mmio_write32(SC2007_DISP_U1_HOLD, 0u);
        mmio_write32(SC2007_DISP_U1_L0_REQ, 1u);
        ctrl_val = mmio_read32(SC2007_DISP_U1_CH0_CTRL);
        if ((ctrl_val & 3u) != 3u) {
            mmio_write32(SC2007_DISP_U1_CH0_CTRL, (ctrl_val & 0x110u) | 1u);
        }
        g_disp.info.backlight_on = true;
    }

    g_disp.info.ready = true;
    g_disp.info.disp_scanout_active = true;
    g_disp.info.width = width;
    g_disp.info.height = height;
    g_disp.info.color_phys = g_disp.fb_color0;
    g_disp.info.alpha_phys = g_disp.fb_alpha;
    g_disp.stage_reached = 5u;
    g_disp.last_rc = NKNS_OK;
    return NKNS_OK;
#endif
}

void display_shutdown(void) {
#if NKN_MODEL_DISC == 0x02u
    if (!g_disp.info.ready) {
        return;
    }

    /* Blank visible framebuffers to black before stopping scanout. */
    size_t pixels = (size_t)g_disp.info.width * (size_t)g_disp.info.height;
    fill_u32_buf(g_disp.yyuv_bank[0], 0x80800000u, pixels >> 1);
    fill_u32_buf(g_disp.yyuv_bank[1], 0x80800000u, pixels >> 1);
    disp_dcache_clean((uint64_t)(size_t)g_disp.yyuv_bank[0], pixels * 2u);
    disp_dcache_clean((uint64_t)(size_t)g_disp.yyuv_bank[1], pixels * 2u);

    if (g_disp.real_hw) {
        z8_hw_panel_power_off();
    } else {
        uint32_t ctrl_val = 0u;
        fault_info_t fi;
        if (probe_read32(SC2007_DISP_U1_CH0_CTRL, &ctrl_val, &fi) == 0) {
            if ((ctrl_val & 3u) == 3u) {
                mmio_write32(SC2007_DISP_U1_CH0_CTRL, (ctrl_val & 0x110u) | 2u);
            }
        }
        g_disp.info.backlight_on = false;
    }

    g_disp.info.disp_scanout_active = false;
    g_disp.info.ready = false;
#endif
}

bool display_is_ready(void) {
    return g_disp.info.ready;
}

uint32_t display_width(void) {
    return g_disp.info.width;
}

uint32_t display_height(void) {
    return g_disp.info.height;
}

void display_get_info(display_info_t *out) {
    if (out) {
        *out = g_disp.info;
    }
}

void display_clear(uint32_t rgb) {
    if (!g_disp.info.ready || !g_disp.rgb_buf) {
        return;
    }
    size_t pixels = (size_t)g_disp.info.width * (size_t)g_disp.info.height;
    fill_u32_buf(g_disp.rgb_buf, rgb & 0x00FFFFFFu, pixels);
}

void display_put_pixel(uint32_t x, uint32_t y, uint32_t rgb) {
    if (!g_disp.info.ready || !g_disp.rgb_buf) {
        return;
    }
    if (x >= g_disp.info.width || y >= g_disp.info.height) {
        return;
    }
    g_disp.rgb_buf[(size_t)y * g_disp.info.width + x] = rgb & 0x00FFFFFFu;
}

void display_fill_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t rgb) {
    if (!g_disp.info.ready || !g_disp.rgb_buf || w == 0u || h == 0u) {
        return;
    }
    if (x >= g_disp.info.width || y >= g_disp.info.height) {
        return;
    }
    if (w > g_disp.info.width - x) {
        w = g_disp.info.width - x;
    }
    if (h > g_disp.info.height - y) {
        h = g_disp.info.height - y;
    }
    uint32_t col = rgb & 0x00FFFFFFu;
    uint32_t stride = g_disp.info.width;
    for (uint32_t row = 0u; row < h; row++) {
        uint32_t *dst = g_disp.rgb_buf + (size_t)(y + row) * stride + x;
        for (uint32_t dx = 0u; dx < w; dx++) {
            dst[dx] = col;
        }
    }
}

void display_draw_hline(uint32_t x, uint32_t y, uint32_t w, uint32_t rgb) {
    display_fill_rect(x, y, w, 1u, rgb);
}

void display_draw_vline(uint32_t x, uint32_t y, uint32_t h, uint32_t rgb) {
    display_fill_rect(x, y, 1u, h, rgb);
}

void display_draw_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                       uint32_t thickness, uint32_t rgb) {
    if (thickness == 0u || w == 0u || h == 0u) {
        return;
    }
    if (thickness * 2u >= w || thickness * 2u >= h) {
        display_fill_rect(x, y, w, h, rgb);
        return;
    }
    display_fill_rect(x, y, w, thickness, rgb);
    display_fill_rect(x, y + h - thickness, w, thickness, rgb);
    display_fill_rect(x, y + thickness, thickness, h - thickness * 2u, rgb);
    display_fill_rect(x + w - thickness, y + thickness, thickness, h - thickness * 2u, rgb);
}

void display_draw_rgb_sprite(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                             const uint8_t *rgb888) {
    if (!g_disp.info.ready || !g_disp.rgb_buf || !rgb888 || w == 0u || h == 0u) {
        return;
    }
    uint32_t W = g_disp.info.width;
    uint32_t H = g_disp.info.height;
    if (x >= W || y >= H) {
        return;
    }
    uint32_t cw = (w > W - x) ? (W - x) : w;
    uint32_t ch = (h > H - y) ? (H - y) : h;
    for (uint32_t row = 0u; row < ch; row++) {
        uint32_t *dst = g_disp.rgb_buf + (size_t)(y + row) * W + x;
        const uint8_t *src = rgb888 + (size_t)row * w * 3u;
        for (uint32_t col = 0u; col < cw; col++) {
            const uint8_t *p = src + (size_t)col * 3u;
            dst[col] = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
        }
    }
}

static const nkn_aa_font_t *disp_select_font(uint32_t scale) {
    if (scale >= 2u) {
        return &nkn_font_title;
    }
    return &nkn_font_body;
}

static inline uint32_t disp_blend_rgb(uint32_t dst, uint32_t fg, uint32_t lvl) {
    if (lvl >= 3u) {
        return fg & 0x00FFFFFFu;
    }
    uint32_t w = (lvl == 2u) ? 178u : 92u;
    uint32_t inv = 255u - w;
    uint32_t r = ((((dst >> 16) & 0xFFu) * inv) + (((fg >> 16) & 0xFFu) * w) + 127u) / 255u;
    uint32_t g = ((((dst >>  8) & 0xFFu) * inv) + (((fg >>  8) & 0xFFu) * w) + 127u) / 255u;
    uint32_t b = ((( dst        & 0xFFu) * inv) + (( fg        & 0xFFu) * w) + 127u) / 255u;
    return (r << 16) | (g << 8) | b;
}

uint32_t display_font_height(uint32_t scale) {
    return (uint32_t)disp_select_font(scale)->line_height;
}

uint32_t display_measure_text(const char *s, uint32_t scale) {
    if (!s) {
        return 0u;
    }
    const nkn_aa_font_t *font = disp_select_font(scale);
    uint32_t w = 0u;
    while (*s) {
        uint32_t ch = (uint32_t)(uint8_t)(*s++);
        if (ch < NKN_FONT_FIRST_CH || ch > NKN_FONT_LAST_CH) {
            ch = (uint32_t)'?';
        }
        w += (uint32_t)font->glyphs[ch - NKN_FONT_FIRST_CH].x_adv;
    }
    return w;
}

static uint32_t disp_draw_glyph_aa(int32_t x, int32_t y, char c,
                                   uint32_t fg, uint32_t bg, bool opaque_bg,
                                   const nkn_aa_font_t *font) {
    uint32_t ch = (uint32_t)(uint8_t)c;
    if (ch < NKN_FONT_FIRST_CH || ch > NKN_FONT_LAST_CH) {
        ch = (uint32_t)'?';
    }
    const nkn_aa_glyph_t *g = &font->glyphs[ch - NKN_FONT_FIRST_CH];
    uint32_t W = g_disp.info.width;
    uint32_t H = g_disp.info.height;
    uint32_t fg_col = fg & 0x00FFFFFFu;
    uint32_t bg_col = bg & 0x00FFFFFFu;

    if (opaque_bg && x >= 0 && y >= 0) {
        display_fill_rect((uint32_t)x, (uint32_t)y, (uint32_t)g->x_adv,
                          (uint32_t)font->line_height, bg_col);
    }

    if (g->w > 0u && g->h > 0u) {
        const uint8_t *src = font->bitmap + g->offset;
        uint32_t row_bytes = ((uint32_t)g->w + 3u) >> 2;
        int32_t gx0 = x + (int32_t)g->x_off;
        int32_t gy0 = y + (int32_t)g->y_off;

        for (uint32_t r = 0u; r < (uint32_t)g->h; r++) {
            int32_t py = gy0 + (int32_t)r;
            if (py < 0 || py >= (int32_t)H) {
                continue;
            }
            uint32_t *dst_row = g_disp.rgb_buf + (size_t)(uint32_t)py * W;
            const uint8_t *src_row = src + r * row_bytes;
            for (uint32_t col = 0u; col < (uint32_t)g->w; col++) {
                uint8_t byte_v = src_row[col >> 2];
                uint32_t lvl = (uint32_t)((byte_v >> (6u - ((col & 3u) << 1))) & 3u);
                if (lvl == 0u) {
                    continue;
                }
                int32_t px = gx0 + (int32_t)col;
                if (px >= 0 && px < (int32_t)W) {
                    uint32_t dst_col = opaque_bg ? bg_col : dst_row[(uint32_t)px];
                    dst_row[(uint32_t)px] = disp_blend_rgb(dst_col, fg_col, lvl);
                }
            }
        }
    }
    return (uint32_t)g->x_adv;
}

void display_draw_char(uint32_t x, uint32_t y, char c,
                       uint32_t fg, uint32_t bg, bool opaque_bg, uint32_t scale) {
    if (!g_disp.info.ready || !g_disp.rgb_buf) {
        return;
    }
    disp_draw_glyph_aa((int32_t)x, (int32_t)y, c, fg, bg, opaque_bg,
                       disp_select_font(scale));
}

void display_draw_text(uint32_t x, uint32_t y, const char *s,
                       uint32_t fg, uint32_t bg, bool opaque_bg, uint32_t scale) {
    if (!s || !g_disp.info.ready || !g_disp.rgb_buf) {
        return;
    }
    const nkn_aa_font_t *font = disp_select_font(scale);
    int32_t cx = (int32_t)x;
    int32_t lim = (int32_t)g_disp.info.width;
    while (*s && cx < lim) {
        cx += (int32_t)disp_draw_glyph_aa(cx, (int32_t)y, *s++, fg, bg, opaque_bg, font);
    }
}

void display_draw_text_n(uint32_t x, uint32_t y, const char *s, uint32_t max_chars,
                         uint32_t fg, uint32_t bg, bool opaque_bg, uint32_t scale) {
    if (!s || max_chars == 0u || !g_disp.info.ready || !g_disp.rgb_buf) {
        return;
    }
    const nkn_aa_font_t *font = disp_select_font(scale);
    int32_t cx = (int32_t)x;
    int32_t lim = (int32_t)g_disp.info.width;
    for (uint32_t i = 0u; i < max_chars && s[i] && cx < lim; i++) {
        cx += (int32_t)disp_draw_glyph_aa(cx, (int32_t)y, s[i], fg, bg, opaque_bg, font);
    }
}

void display_present(void) {
#if NKN_MODEL_DISC == 0x02u
    if (!g_disp.info.ready || !g_disp.rgb_buf) {
        return;
    }
    uint32_t next_bank = g_disp.active_bank ^ 1u;
    convert_rgb_to_yyuv(g_disp.rgb_buf, g_disp.yyuv_bank[next_bank],
                        g_disp.info.width, g_disp.info.height);
    disp_dcache_clean((uint64_t)(size_t)g_disp.yyuv_bank[next_bank],
                      (size_t)g_disp.info.width * (size_t)g_disp.info.height * 2u);

    mmio_write32(SC2007_DISP_U1_REQ_BANK, (next_bank & 3u) << 8);
    if (!g_disp.real_hw || (((~mmio_read32(SC2007_DISP_U1_L0_REQ)) & 3u) != 0u)) {
        mmio_write32(SC2007_DISP_U1_L0_REQ, 1u);
    }
    if (g_disp.real_hw) {
        mmio_write32(0x15485224ULL, 1u);
    }
    dsb_sy();

    g_disp.active_bank = next_bank;
    g_disp.info.color_phys = (next_bank == 0u) ? g_disp.fb_color0 : g_disp.fb_color1;
    g_disp.info.frames_presented++;
#endif
}
