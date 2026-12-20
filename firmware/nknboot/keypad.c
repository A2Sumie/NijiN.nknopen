/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Nikon Z 8 input driver:
 *   1. Primary path (EX2070 Sub-MCU over SC2007 SPI0/SPI1 16-bit Master PIO):
 *      - SPI0 (0x0E70_0000) & SPI1 (0x0E70_0100): CTRL0 = 0x2B (Master bit5=1),
 *        CTRL1 = 0x0F00 (16-bit), DIV = 1 (20 MHz).
 *      - GPIO Bank 0 (0x0D15_100C): bit 2 = TX_READY (0x21), bit 3 = RX_READY (0x22).
 *      - Family 2 switch snapshots: D-pad, Sub-Selector, OK, MENU, DISP,
 *        Main/Sub dials, and Main power switch (used on NijiN.z8-qemu).
 *   2. Real-silicon Z 8 SAPP capacitive touchscreen path (verified on live Z 8):
 *      - In SAPP mode EX2070 parks in PowMg PG12 wait and freezes all physical
 *        buttons + SPI0/SPI1. The Rear LCD capacitive touch IC is wired directly
 *        to SC2007 I2C0 (0x0E00_5000, 7-bit addr 0x55), RST# GPIO 0x8C
 *        (0x0D15_1024 bit 15), INT# GPIO 0x2D (0x0D15_100C bit 14).
 *      - Dynamically loads the camera's own factory "TPL" (RID 0x1A) tuning block
 *        from live SNOR (zero vendor tables embedded), initializes 0x55, and
 *        reports native 1:1 1024x682 pixel coordinates.
 *
 * Strictly gated behind NKN_MODEL_DISC == 0x02u and fault-guarded via probe_read32().
 */

#include "keypad.h"
#include "display.h"
#include "snor.h"
#include "usb_dwc3.h"

#define SC2007_SPI_BASE          0x0E700000ULL
#define SC2007_SPI_STRIDE        0x00000100ULL
#define SC2007_GPIO_BANK0_PORT   0x0D15100CULL
#define SC2007_GPIO_BANK0_DIR    0x0D15110CULL
#define SC2007_GPIO_BANK4_PORT   0x0D151010ULL
#define SC2007_GPIO_BANK4_DIR    0x0D151110ULL
#define SC2007_GPIO_BANK4_MUX    0x0D151210ULL
#define SC2007_GPIO_SLOT9_DATA   0x0D151024ULL
#define SC2007_GPIO_SLOT9_DIR    0x0D151124ULL
#define SC2007_GPIO_SLOT9_MUX    0x0D151224ULL
#define Z8_TOUCH_I2C_ADDR        0x55u
#define Z8_TOUCH_RST_MASK_HI     0x80008000u /* slot 9 bit 15 (GPIO 0x8C) = 1 */
#define Z8_TOUCH_RST_MASK_LO     0x80000000u /* slot 9 bit 15 (GPIO 0x8C) = 0 */
#define Z8_TOUCH_INT_BIT         (1u << 14)  /* slot 3 bit 14 (GPIO 0x2D) */

/* Bank 4 EX2070 SPI0/SPI1 pins (masked writes: mask<<16 | val; NEVER touch PG12!) */
#define GPIO4_EX2070_SPI0_ACK    (1u << 3)   /* GPIO 0x32: input, EX2070 SPI0 RX ACK */
#define GPIO4_EX2070_SPI1_ACK    (1u << 7)   /* GPIO 0x36: output, SC2007 SPI1 RX ACK */
#define GPIO4_SPI_PFR_BITS       0x0034u     /* bits 2,4,5: SPI0_CLK/MOSI, SPI1_CLK */
#define GPIO4_SPI_DIR_BITS       0x0088u     /* bit 7 out (0x36), bit 3 in (0x32) */
#define GPIO0_SPI_DIR_BITS       0x000Cu     /* bits 2,3 in (0x21, 0x22) */

#define SPI_REG_TX               0x00ULL
#define SPI_REG_RX               0x04ULL
#define SPI_REG_DIV              0x08ULL
#define SPI_REG_CTRL0            0x0CULL /* bit5=1 Master, bit10=0 PIO -> 0x2B */
#define SPI_REG_CTRL1            0x10ULL /* bits[12:8] = word_bits - 1 -> 0x0F00 */
#define SPI_REG_STATUS           0x14ULL /* bit2=TX_EMPTY, bit4=TX_FULL, bit5=RX_EMPTY, bit8=ERR */
#define SPI_REG_CS_SETUP         0x18ULL
#define SPI_REG_CS_HOLD          0x1CULL
#define SPI_REG_IRQ_MASK         0x20ULL
#define SPI_REG_IRQ_PEND         0x24ULL
#define SPI_REG_IRQ_CLR          0x28ULL
#define SPI_REG_TIMEOUT          0x34ULL
#define SPI_REG_DLY              0x38ULL
#define SPI_REG_ENABLE           0x3CULL
#define SPI_REG_FIFO_CAP         0x48ULL
#define SPI_REG_THRESH           0x4CULL
#define SPI_REG_RESET            0x60ULL
#define SPI_REG_START            0x64ULL

/* Verified in sec2 0x40c1459c / 0x40c153c4 AND NijiN.z8-qemu nikon-z8-lab.c:
 *   - STATUS (+0x14) bit 5 (0x20) = RX_EMPTY (0 = RX data ready at +0x04; 1 = empty)
 *   - STATUS (+0x14) bit 2 (0x04) = TX_EMPTY (1 = TX FIFO empty; 0x24 = TX & RX empty)
 *   - STATUS (+0x14) bit 4 (0x10) = TX_FULL
 *   - STATUS (+0x14) bit 8 (0x100) = ERR/TIMEOUT */
#define SPI_STAT_TX_EMPTY        (1u << 2)
#define SPI_STAT_TX_FULL         (1u << 4)
#define SPI_STAT_RX_EMPTY        (1u << 5)
#define SPI_STAT_ERR             (1u << 8)

#define GPIO0_EX2070_SPI0_ACK    (1u << 2)
#define GPIO0_EX2070_SPI1_RDY    (1u << 3)
#define GPIO0_SHUTTER_HALF       (1u << 4)
#define GPIO0_SHUTTER_FULL       (1u << 5)

#define EX2070_FRAME_BYTES       256u
#define EX2070_FIFO_WORDS        64u  /* 64 x 16-bit = 128 bytes per burst */

typedef struct {
    keypad_state_t st;
    uint32_t       prev_held;
    int32_t        acc_main_dial;
    int32_t        acc_sub_dial;
    uint32_t       synth_pressed;
    bool           spi_enabled;
    bool           spi_real_hw;
    bool           saw_sw0_main_15;
    uint64_t       last_spi_activity;

    /* Real-silicon Z 8 I2C0 0x55 capacitive touchscreen state */
    bool           touch_active;
    bool           touch_was_down;
    bool           pending_tap;
    uint16_t       pending_tap_x;
    uint16_t       pending_tap_y;
    uint64_t       last_touch_poll_tick;
    uint64_t       last_tap_tick;
} keypad_ctx_t;

static keypad_ctx_t g_kp;

static uint8_t liion_2s_mv_to_pct(uint16_t mv) {
    /* Piecewise 2S Li-Ion discharge LUT (EN-EL15c 7.0 V nominal / 8.4 V max).
     * Fallback ONLY when EX2070 fuel-gauge SoC bytes (body[0x15]/body[0x14])
     * are absent or invalid (> 100 / 0xFF). */
    static const uint16_t mv_pts[] = {
        6600u, 6800u, 7000u, 7200u, 7380u, 7520u,
        7680u, 7860u, 8030u, 8160u, 8280u, 8360u
    };
    static const uint8_t pct_pts[] = {
        0u, 5u, 10u, 18u, 30u, 45u,
        58u, 68u, 76u, 88u, 98u, 100u
    };
    const uint32_t n = (uint32_t)(sizeof(mv_pts) / sizeof(mv_pts[0]));
    if (mv <= mv_pts[0]) {
        return 0u;
    }
    if (mv >= mv_pts[n - 1u]) {
        return 100u;
    }
    for (uint32_t i = 0u; i + 1u < n; i++) {
        if (mv <= mv_pts[i + 1u]) {
            uint32_t dm = (uint32_t)(mv_pts[i + 1u] - mv_pts[i]);
            uint32_t dp = (uint32_t)(pct_pts[i + 1u] - pct_pts[i]);
            uint32_t num = (uint32_t)(mv - mv_pts[i]) * dp;
            return (uint8_t)((uint32_t)pct_pts[i] + (num + (dm >> 1)) / dm);
        }
    }
    return 100u;
}

const char *keypad_battery_pack_label(uint8_t battery_type) {
    if (battery_type == KEYPAD_BATT_TYPE_EN_EL15C) {
        return "EN-EL15c";
    }
    if (battery_type == KEYPAD_BATT_TYPE_EN_EL15B) {
        return "3P";
    }
    return NULL;
}

bool keypad_decode_battery_body(const uint8_t *body, uint16_t plen, keypad_state_t *out) {
    if (!body || !out || plen < 0x15u || body[0] != 3u) {
        return false;
    }

    bool dual_soc = (plen >= 0x28u && body[0x27] != 0u);
    uint8_t soc1 = body[0x14];
    uint8_t soc2 = (plen >= 0x16u) ? body[0x15] : 0xFFu;
    uint16_t mv = (plen >= 0x1Au) ? rd_le16(body + 0x18) : 0u;
    uint8_t pct = 0u;
    uint8_t level = body[0x0C];
    bool soc_from_fg = false;

    /* Reject explicit EX2070 absent-rail sentinel (body[0x04]==0xFF with 0 mV)
     * so missing/unreadable packs never fabricate a bogus 0% reading. */
    if (plen >= 0x1Au && body[0x04] == 0xFFu && mv == 0u) {
        return false;
    }

    /*
     * Verified against live Nikon Z 8 v3.12 BatteryCheckService and genuine
     * EN-EL15c vs. third-party live-silicon telemetry:
     *   - Dual-channel packets (plen >= 0x28 && body[0x27] != 0) select
     *     body[0x15] (and discrete level body[0x0D]) as authoritative SoC.
     *   - Otherwise fall back to body[0x14] (body[0x0C]), then body[0x15].
     *   - Use piecewise 2S Li-Ion voltage LUT only if both SoC bytes are >100
     *     AND pack voltage is within a plausible 2S Li-Ion range (5000..10000 mV).
     */
    if (dual_soc && soc2 <= 100u) {
        pct = soc2;
        level = body[0x0D];
        soc_from_fg = true;
    } else if (soc1 <= 100u) {
        pct = soc1;
        level = body[0x0C];
        soc_from_fg = true;
    } else if (soc2 <= 100u) {
        pct = soc2;
        level = body[0x0D];
        soc_from_fg = true;
    } else if (plen >= 0x1Au && mv >= 5000u && mv <= 10000u) {
        pct = liion_2s_mv_to_pct(mv);
        level = dual_soc ? body[0x0D] : body[0x0C];
    } else {
        return false;
    }

    out->battery_known       = true;
    out->battery_dual_soc    = dual_soc;
    out->battery_soc_from_fg = soc_from_fg;
    out->battery_pct         = pct;
    out->battery_soc_ch1     = soc1;
    out->battery_soc_ch2     = soc2;
    out->battery_mv          = mv;
    out->battery_level       = level;
    out->battery_age         = body[0x10];
    out->battery_soh_pct     = body[0x12]; /* Unclamped: genuine EN-EL15c reports >100 (e.g. 104) */
    out->external_power      = body[0x06];
    out->pd_charging         = (plen >= 0x17u) ? body[0x16] : 0u;
    out->battery_err         = body[0x0A];
    out->battery_shots       = (plen >= 0x20u) ? rd_le32(body + 0x1C) : 0u;
    out->battery_temp_valid  = (plen >= 0x25u);
    out->battery_temp_c      = (plen >= 0x25u) ? (int8_t)body[0x24] : 0;
    out->battery_type        = (plen >= 0x26u) ? body[0x25] : KEYPAD_BATT_TYPE_UNKNOWN;
    return true;
}

#if NKN_MODEL_DISC == 0x02u

static inline uint64_t spi_ch_base(uint32_t ch) {
    return SC2007_SPI_BASE + (uint64_t)ch * SC2007_SPI_STRIDE;
}

static int spi_init_pio16(uint32_t ch) {
    uint64_t base = spi_ch_base(ch);
    uint32_t cap = 0u;
    fault_info_t fi;

    if (probe_read32(base + SPI_REG_FIFO_CAP, &cap, &fi) != 0) {
        g_kp.st.fault_trapped = fi.trapped ? fi.trapped : 1u;
        return NKNS_ERR_NOT_READY;
    }
    if (cap == 0u || cap > 256u) {
        return NKNS_ERR_NOT_READY;
    }

    /* Disable & reset channel cleanly before 16-bit Master PIO setup. */
    mmio_write32(base + SPI_REG_ENABLE, 0u);
    mmio_write32(base + SPI_REG_RESET, 1u);
    mmio_write32(base + SPI_REG_RESET, 0u);

    /* Verified sec2 SPI0/SPI1 config: Master bit5=1 (CTRL0=0x2B), 16-bit (0x0F00), DIV=1. */
    mmio_write32(base + SPI_REG_DIV, 0x00000001u);
    mmio_write32(base + SPI_REG_CTRL0, 0x0000002Bu);
    mmio_write32(base + SPI_REG_CTRL1, 0x00000F00u);
    mmio_write32(base + SPI_REG_CS_SETUP, 0u);
    mmio_write32(base + SPI_REG_CS_HOLD, 0u);
    mmio_write32(base + SPI_REG_TIMEOUT, 0x00FFFFFFu);
    mmio_write32(base + SPI_REG_DLY, 0u);
    mmio_write32(base + SPI_REG_THRESH, 0x00000001u);
    mmio_write32(base + SPI_REG_IRQ_MASK, 0u);       /* Polled mode */
    mmio_write32(base + SPI_REG_IRQ_CLR, 0xFFu);
    mmio_write32(base + SPI_REG_ENABLE, 1u);
    return NKNS_OK;
}

static int spi_xfer_pio16(uint32_t ch, const uint8_t *tx, uint8_t *rx, uint32_t nbytes) {
    if ((nbytes & 1u) != 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    uint64_t base = spi_ch_base(ch);
    uint32_t off = 0u;

    while (off < nbytes) {
        uint32_t chunk_bytes = nbytes - off;
        if (chunk_bytes > EX2070_FIFO_WORDS * 2u) {
            chunk_bytes = EX2070_FIFO_WORDS * 2u;
        }
        uint32_t words = chunk_bytes >> 1;

        /* Wait for TX FIFO empty (STATUS bit 2, verified sec2 0x40c1459c & nikon-z8-lab.c)
         * before loading the next 64-word burst so TX FIFO never overruns on real silicon. */
        uint64_t t_rdy = arch_cntpct();
        uint64_t rdy_limit = (arch_cntfrq() / 1000ULL) * 2ULL;
        while (((mmio_read32(base + SPI_REG_STATUS) & SPI_STAT_TX_EMPTY) == 0u) &&
               (arch_cntpct() - t_rdy) < rdy_limit) {
            __asm__ volatile("yield");
        }

        for (uint32_t i = 0u; i < words; i++) {
            uint16_t w = 0u;
            if (tx) {
                w = (uint16_t)tx[off + i * 2u] | ((uint16_t)tx[off + i * 2u + 1u] << 8);
            }
            mmio_write32(base + SPI_REG_TX, (uint32_t)w);
        }
        mmio_write32(base + SPI_REG_START, 1u);

        /* Drain RX FIFO from +0x04 while STATUS bit 5 (RX_EMPTY) == 0 (verified sec2 0x40c153c4
         * & nikon-z8-lab.c), bounded so missing peer never hangs. */
        uint32_t got = 0u;
        uint64_t t0 = arch_cntpct();
        uint64_t limit = (arch_cntfrq() / 1000ULL) * 10ULL; /* 10 ms per 128B chunk */
        while (got < words) {
            uint32_t st = mmio_read32(base + SPI_REG_STATUS);
            if ((st & SPI_STAT_ERR) != 0u) {
                mmio_write32(base + SPI_REG_START, 0u);
                return NKNS_ERR_IO;
            }
            if ((st & SPI_STAT_RX_EMPTY) == 0u) {
                uint32_t rw = mmio_read32(base + SPI_REG_RX);
                if (rx) {
                    rx[off + got * 2u] = (uint8_t)(rw & 0xFFu);
                    rx[off + got * 2u + 1u] = (uint8_t)((rw >> 8) & 0xFFu);
                }
                got++;
                continue;
            }
            if ((arch_cntpct() - t0) >= limit) {
                mmio_write32(base + SPI_REG_START, 0u);
                return NKNS_ERR_IO;
            }
            __asm__ volatile("yield");
        }
        mmio_write32(base + SPI_REG_START, 0u);
        off += chunk_bytes;
    }

    g_kp.last_spi_activity = arch_cntpct();
    return NKNS_OK;
}

static void spi_wait_disable(uint64_t base) {
    uint32_t en = mmio_read32(base + SPI_REG_ENABLE) & ~1u;
    mmio_write32(base + SPI_REG_ENABLE, en);
    uint64_t t0 = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * 5ULL;
    while ((mmio_read32(base + SPI_REG_ENABLE) & 1u) != 0u &&
           (arch_cntpct() - t0) < limit) {
        __asm__ volatile("yield");
    }
}

static int spi_init_pio16_hw(uint32_t ch) {
    uint64_t base = spi_ch_base(ch);
    uint32_t cap = 0u;
    fault_info_t fi;

    if (probe_read32(base + SPI_REG_FIFO_CAP, &cap, &fi) != 0) {
        g_kp.st.fault_trapped = fi.trapped ? fi.trapped : 1u;
        return NKNS_ERR_NOT_READY;
    }
    cap &= 0x1FFu;
    if (cap == 0u || cap > 256u) {
        return NKNS_ERR_NOT_READY;
    }

    spi_wait_disable(base);
    mmio_write32(base + SPI_REG_RESET, 1u);
    delay_us(10u);
    mmio_write32(base + SPI_REG_RESET, 0u);

    uint32_t wm = (cap >= 2u) ? (cap >> 1) : 1u;
    mmio_write32(base + SPI_REG_DIV, 0x00000001u);
    mmio_write32(base + SPI_REG_CTRL0, 0x0000002Bu);
    mmio_write32(base + SPI_REG_CTRL1, 0x00000F00u);
    mmio_write32(base + SPI_REG_CS_SETUP, 0u);
    mmio_write32(base + SPI_REG_CS_HOLD, 0u);
    mmio_write32(base + SPI_REG_TIMEOUT, 0x0000003Cu);
    mmio_write32(base + SPI_REG_DLY, 0u);
    mmio_write32(base + SPI_REG_THRESH, (wm << 8) | wm);
    mmio_write32(base + SPI_REG_IRQ_MASK, 0u);
    mmio_write32(base + SPI_REG_IRQ_CLR, 0x1FFu);
    return NKNS_OK;
}

static int spi_xfer_pio16_hw(uint32_t ch, const uint8_t *tx, uint8_t *rx, uint32_t nbytes) {
    if ((nbytes & 1u) != 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    uint64_t base = spi_ch_base(ch);
    uint32_t cap = mmio_read32(base + SPI_REG_FIFO_CAP) & 0x1FFu;
    uint32_t burst = (cap > 1u) ? (cap - 1u) : 1u;
    uint32_t words = nbytes >> 1;

    spi_wait_disable(base);
    mmio_write32(base + SPI_REG_CTRL0, mmio_read32(base + SPI_REG_CTRL0) & ~0x400u);
    mmio_write32(base + SPI_REG_ENABLE, mmio_read32(base + SPI_REG_ENABLE) | 1u);

    uint32_t tx_done = 0u;
    uint32_t rx_done = 0u;
    uint64_t t0 = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * 25ULL;
    int rc = NKNS_OK;

    while (tx_done < words || rx_done < words) {
        uint32_t st = mmio_read32(base + SPI_REG_STATUS);
        if ((st & SPI_STAT_ERR) != 0u) {
            rc = NKNS_ERR_IO;
            break;
        }
        if (tx_done < words &&
            (st & (SPI_STAT_TX_EMPTY | SPI_STAT_TX_FULL)) == SPI_STAT_TX_EMPTY) {
            uint32_t n = words - tx_done;
            if (n > burst) {
                n = burst;
            }
            for (uint32_t i = 0u; i < n; i++) {
                uint16_t w = 0u;
                if (tx) {
                    uint32_t bi = (tx_done + i) * 2u;
                    w = (uint16_t)tx[bi] | ((uint16_t)tx[bi + 1u] << 8);
                }
                mmio_write32(base + SPI_REG_TX, (uint32_t)w);
            }
            tx_done += n;
        }
        while (rx_done < words &&
               (mmio_read32(base + SPI_REG_STATUS) & SPI_STAT_RX_EMPTY) == 0u) {
            uint32_t rw = mmio_read32(base + SPI_REG_RX);
            if (rx) {
                uint32_t bi = rx_done * 2u;
                rx[bi]      = (uint8_t)(rw & 0xFFu);
                rx[bi + 1u] = (uint8_t)((rw >> 8) & 0xFFu);
            }
            rx_done++;
        }
        if ((arch_cntpct() - t0) >= limit) {
            rc = NKNS_ERR_IO;
            break;
        }
        __asm__ volatile("yield");
    }

    mmio_write32(base + SPI_REG_START, mmio_read32(base + SPI_REG_START) & ~1u);
    spi_wait_disable(base);
    if (rc == NKNS_OK) {
        g_kp.last_spi_activity = arch_cntpct();
    }
    return rc;
}

static bool ex2070_verify_frame(const uint8_t pkt[EX2070_FRAME_BYTES]);

static int ex2070_tx_frame_hw(const uint8_t frame[EX2070_FRAME_BYTES]) {
    uint64_t t0 = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * 50ULL;
    while ((mmio_read32(SC2007_GPIO_BANK0_PORT) & GPIO0_EX2070_SPI0_ACK) == 0u) {
        if ((arch_cntpct() - t0) >= limit) {
            return NKNS_ERR_NOT_READY;
        }
        __asm__ volatile("yield");
    }
    int rc = spi_xfer_pio16_hw(0u, frame, NULL, EX2070_FRAME_BYTES);
    if (rc != NKNS_OK) {
        return rc;
    }
    t0 = arch_cntpct();
    while ((mmio_read32(SC2007_GPIO_BANK4_PORT) & GPIO4_EX2070_SPI0_ACK) == 0u) {
        if ((arch_cntpct() - t0) >= limit) {
            return NKNS_ERR_IO;
        }
        __asm__ volatile("yield");
    }
    return NKNS_OK;
}

static int ex2070_rx_frame_hw(uint8_t rx[EX2070_FRAME_BYTES]) {
    mmio_write32(SC2007_GPIO_BANK4_PORT, ((uint32_t)GPIO4_EX2070_SPI1_ACK << 16));
    int rc = spi_xfer_pio16_hw(1u, NULL, rx, EX2070_FRAME_BYTES);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (!ex2070_verify_frame(rx)) {
        return NKNS_ERR_IO;
    }
    mmio_write32(SC2007_GPIO_BANK4_PORT,
                 ((uint32_t)GPIO4_EX2070_SPI1_ACK << 16) | GPIO4_EX2070_SPI1_ACK);
    return NKNS_OK;
}

static bool ex2070_verify_frame(const uint8_t pkt[EX2070_FRAME_BYTES]) {
    if (pkt[0xFC] != 1u || pkt[0xFD] != 1u) {
        return false;
    }
    uint8_t sum = 0u;
    for (uint32_t i = 0u; i < EX2070_FRAME_BYTES; i++) {
        sum = (uint8_t)(sum + pkt[i]);
    }
    return (sum == 0xFFu);
}

static void ex2070_decode_switch_snapshot(const uint8_t *body, uint16_t plen) {
    if (plen < 0x54u || body[0] != 1u) {
        return;
    }

    /* Real sec2 places ID_SW0_MAIN at body[0x15]; NijiN.z8-qemu places it at body[0x04]. */
    if (body[0x15] != 0u) {
        g_kp.saw_sw0_main_15 = true;
    }
    g_kp.st.power_switch_known = true;
    g_kp.st.power_switch_on = g_kp.saw_sw0_main_15 ? (body[0x15] != 0u) : (body[0x04] != 0u);

    uint32_t mask = 0u;
    if (body[0x07] != 0u) mask |= KEY_SHUTTER_HALF;
    if (body[0x08] != 0u) mask |= KEY_SHUTTER_FULL;
    if (body[0x09] != 0u) mask |= KEY_MOVIE;
    if (body[0x0E] != 0u) mask |= KEY_MODE;
    if (body[0x16] != 0u) mask |= KEY_ISO;
    if (body[0x1B] != 0u) mask |= KEY_AF_ON;
    /* Rear D-pad (0x22..0x25) + Sub-Selector Joystick (0x2B..0x2E, 0x33) */
    if (body[0x22] != 0u || body[0x2B] != 0u) mask |= KEY_RIGHT;
    if (body[0x23] != 0u || body[0x2C] != 0u) mask |= KEY_LEFT;
    if (body[0x24] != 0u || body[0x2D] != 0u) mask |= KEY_UP;
    if (body[0x25] != 0u || body[0x2E] != 0u) mask |= KEY_DOWN;
    if (body[0x2A] != 0u || body[0x33] != 0u) mask |= KEY_CENTER;
    if (body[0x3B] != 0u) mask |= KEY_FN1;
    if (body[0x3C] != 0u) mask |= KEY_FN2;
    if (body[0x43] != 0u) mask |= KEY_MENU;
    if (body[0x44] != 0u) mask |= KEY_PLAY;
    if (body[0x45] != 0u) mask |= KEY_DELETE;
    if (body[0x48] != 0u) mask |= KEY_I_MENU;
    if (body[0x4A] != 0u) mask |= KEY_OK;
    if (body[0x53] != 0u) mask |= KEY_DISP;

    g_kp.st.held = mask;
    g_kp.acc_main_dial += (int32_t)(signed char)body[0x0B];
    g_kp.acc_sub_dial  += (int32_t)(signed char)body[0x0C];
    g_kp.st.switch_reports++;
}

static void ex2070_decode_battery(const uint8_t *body, uint16_t plen) {
    if (body && plen >= 0x1Au && body[0] == 3u && body[0x04] == 0xFFu && rd_le16(body + 0x18) == 0u) {
        g_kp.st.battery_known = false;
        g_kp.st.battery_soc_from_fg = false;
        return;
    }
    bool prev_known = g_kp.st.battery_known;
    uint8_t prev_pct = g_kp.st.battery_pct;
    uint8_t prev_type = g_kp.st.battery_type;
    if (keypad_decode_battery_body(body, plen, &g_kp.st)) {
        if (!prev_known || prev_pct != g_kp.st.battery_pct || prev_type != g_kp.st.battery_type) {
            uart_puts("NKNBOOT:BATT pct=");
            uart_putdec(g_kp.st.battery_pct);
            uart_puts(" fg=");
            uart_putdec(g_kp.st.battery_soc_from_fg ? 1u : 0u);
            uart_puts(" type=0x");
            uart_puthex8(g_kp.st.battery_type);
            uart_puts(" mv=");
            uart_putdec(g_kp.st.battery_mv);
            uart_puts(" soh=");
            uart_putdec(g_kp.st.battery_soh_pct);
            uart_puts("\n");
        }
    }
}

static void ex2070_handle_rx_frame(const uint8_t pkt[EX2070_FRAME_BYTES]) {
    if (!ex2070_verify_frame(pkt)) {
        return;
    }
    g_kp.st.packets_rx++;
    uint8_t msg_id = pkt[0];
    uint16_t plen = rd_le16(pkt + 2);
    if (plen > 240u) {
        plen = 240u;
    }
    const uint8_t *body = pkt + 8;

    if (msg_id == 2u) {
        ex2070_decode_switch_snapshot(body, plen);
    } else if (msg_id == 4u) {
        ex2070_decode_battery(body, plen);
    } else if (msg_id == 1u && plen >= 0x1Du && body[0] == 3u) {
        /* Boot report: body[0x1C] == 2 indicates main power switch ON at startup. */
        if (!g_kp.st.power_switch_known) {
            g_kp.st.power_switch_known = true;
            g_kp.st.power_switch_on = (body[0x1C] != 1u);
        }
    }
}

static void ex2070_drain_spi1(uint32_t max_frames) {
    if (!g_kp.spi_enabled) {
        return;
    }
    for (uint32_t i = 0u; i < max_frames; i++) {
        uint32_t gpio0 = mmio_read32(SC2007_GPIO_BANK0_PORT);
        if ((gpio0 & GPIO0_EX2070_SPI1_RDY) == 0u) {
            break;
        }
        uint8_t rx[EX2070_FRAME_BYTES];
        kmemset(rx, 0, sizeof(rx));
        if (g_kp.spi_real_hw) {
            if (ex2070_rx_frame_hw(rx) != NKNS_OK) {
                break;
            }
            ex2070_handle_rx_frame(rx);
        } else {
            if (spi_xfer_pio16(1u, NULL, rx, EX2070_FRAME_BYTES) != NKNS_OK) {
                break;
            }
            ex2070_handle_rx_frame(rx);
        }
    }
}

static bool ex2070_init_real_silicon(void) {
    /* On stock 3-button-chord Z 8 SAPP, EX2070 parks in PowMg PG12 wait and never
     * starts McuRx, leaving GPIO 0x21 (SPI0_RDY) LOW. Never touch SPI0/1 or Bank 4
     * pads unless EX2070 is actively advertising SPI0_RDY HIGH. */
    if ((mmio_read32(SC2007_GPIO_BANK0_PORT) & GPIO0_EX2070_SPI0_ACK) == 0u) {
        return false;
    }

    uint32_t old_ddr3 = 0u, old_pdr4 = 0u, old_ddr4 = 0u, old_pfr4 = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_GPIO_BANK0_DIR,  &old_ddr3, &fi) != 0 ||
        probe_read32(SC2007_GPIO_BANK4_PORT, &old_pdr4, &fi) != 0 ||
        probe_read32(SC2007_GPIO_BANK4_DIR,  &old_ddr4, &fi) != 0 ||
        probe_read32(SC2007_GPIO_BANK4_MUX,  &old_pfr4, &fi) != 0) {
        g_kp.st.fault_trapped = fi.trapped ? fi.trapped : 1u;
        return false;
    }

    /* Masked writes touch ONLY EX2070 SPI pins; PG12 (bank 0 bit 11) is NEVER touched. */
    mmio_write32(SC2007_GPIO_BANK4_PORT, ((uint32_t)GPIO4_EX2070_SPI1_ACK << 16));
    mmio_write32(SC2007_GPIO_BANK4_DIR,
                 ((uint32_t)GPIO4_SPI_DIR_BITS << 16) | GPIO4_EX2070_SPI1_ACK);
    mmio_write32(SC2007_GPIO_BANK0_DIR, ((uint32_t)GPIO0_SPI_DIR_BITS << 16));
    mmio_write32(SC2007_GPIO_BANK4_MUX,
                 ((uint32_t)GPIO4_SPI_PFR_BITS << 16) | GPIO4_SPI_PFR_BITS);

    if (spi_init_pio16_hw(0u) == NKNS_OK && spi_init_pio16_hw(1u) == NKNS_OK) {
        g_kp.spi_enabled = true;
        g_kp.spi_real_hw = true;

        static const uint8_t ver_req[28] = {
            0x01u, 0x02u, 0x00u, 0x00u,
            '0', '3', '.', '1', '2', '.', '0', '0', 0u, 0u, 0u, 0u,
            'Z', ' ', '8', 0u, 0u, 0u, 0u, 0u,
            0x6Cu, 0x00u, 0x00u, 0x00u,
        };
        if (keypad_send_submcu_frame(1u, 1u, ver_req, sizeof(ver_req)) == NKNS_OK) {
            uint64_t t0 = arch_cntpct();
            uint64_t limit = (arch_cntfrq() / 1000ULL) * 150ULL;
            while ((arch_cntpct() - t0) < limit && g_kp.st.packets_rx < 2u) {
                ex2070_drain_spi1(4u);
                if (usb_dwc3_present()) {
                    usb_cdc_poll();
                }
                delay_us(200u);
            }
        }
        if (g_kp.st.packets_rx > 0u) {
            return true;
        }
        spi_wait_disable(spi_ch_base(0u));
        spi_wait_disable(spi_ch_base(1u));
        g_kp.spi_enabled = false;
        g_kp.spi_real_hw = false;
    }

    /* Cleanly restore only the exact pin bits modified above. */
    mmio_write32(SC2007_GPIO_BANK4_MUX,
                 ((uint32_t)GPIO4_SPI_PFR_BITS << 16) | (old_pfr4 & GPIO4_SPI_PFR_BITS));
    mmio_write32(SC2007_GPIO_BANK4_DIR,
                 ((uint32_t)GPIO4_SPI_DIR_BITS << 16) | (old_ddr4 & GPIO4_SPI_DIR_BITS));
    mmio_write32(SC2007_GPIO_BANK4_PORT,
                 ((uint32_t)GPIO4_EX2070_SPI1_ACK << 16) | (old_pdr4 & GPIO4_EX2070_SPI1_ACK));
    mmio_write32(SC2007_GPIO_BANK0_DIR,
                 ((uint32_t)GPIO0_SPI_DIR_BITS << 16) | (old_ddr3 & GPIO0_SPI_DIR_BITS));
    return false;
}

static bool touch_load_tpl_from_snor(uint8_t out_pairs[8], uint8_t out_blk[64], uint8_t *out_blk_len) {
    uint8_t tpl[0xB0];
    static const uint32_t fast_off = 0x062EB000u;
    if (snor_read(fast_off, tpl, sizeof(tpl)) == NKNS_OK &&
        tpl[0] == 'T' && tpl[1] == 'P' && tpl[2] == 'L' && tpl[3] == 0u &&
        tpl[0x60] >= 1u && tpl[0x60] <= 62u && tpl[0x61] == 0x30u) {
        kmemcpy(out_pairs, tpl + 0x58, 8u);
        uint8_t blen = (uint8_t)(tpl[0x60] + 1u);
        kmemcpy(out_blk, tpl + 0x61, blen);
        *out_blk_len = blen;
        return true;
    }

    for (uint32_t off = 0x062E0000u; off < 0x06310000u; off += 0x400u) {
        if (off == fast_off) {
            continue;
        }
        uint8_t tag[4];
        if (snor_read(off, tag, 4u) != NKNS_OK) {
            break;
        }
        if (tag[0] == 'T' && tag[1] == 'P' && tag[2] == 'L' && tag[3] == 0u &&
            snor_read(off, tpl, sizeof(tpl)) == NKNS_OK &&
            tpl[0x60] >= 1u && tpl[0x60] <= 62u && tpl[0x61] == 0x30u) {
            kmemcpy(out_pairs, tpl + 0x58, 8u);
            uint8_t blen = (uint8_t)(tpl[0x60] + 1u);
            kmemcpy(out_blk, tpl + 0x61, blen);
            *out_blk_len = blen;
            return true;
        }
    }
    return false;
}

static bool touch_i2c0_init(void) {
    if (!display_is_ready()) {
        return false;
    }

    uint8_t pairs[8];
    uint8_t reg30_blk[64];
    uint8_t reg30_len = 0u;
    if (!touch_load_tpl_from_snor(pairs, reg30_blk, &reg30_len)) {
        return false;
    }

    /* Configure GPIO 0x8C (slot 9 bit 15) as GPIO output and pulse RST# LOW->HIGH. */
    mmio_write32(SC2007_GPIO_SLOT9_MUX, 0x80000000u);
    mmio_write32(SC2007_GPIO_SLOT9_DIR, 0x80008000u);
    mmio_write32(SC2007_GPIO_SLOT9_DATA, Z8_TOUCH_RST_MASK_LO);
    for (uint32_t ms = 0u; ms < 20u; ms++) {
        delay_us(1000u);
        if (usb_dwc3_present()) usb_cdc_poll();
    }
    mmio_write32(SC2007_GPIO_SLOT9_DATA, Z8_TOUCH_RST_MASK_HI);

    /* Wait up to 250 ms for touch IC boot-ready (INT# HIGH & reg 0x10 byte1 bit7 == 1). */
    uint8_t r10[2] = { 0u, 0u };
    bool ic_ready = false;
    for (uint32_t ms = 0u; ms < 250u; ms += 10u) {
        for (uint32_t k = 0u; k < 10u; k++) {
            delay_us(1000u);
            if (usb_dwc3_present()) usb_cdc_poll();
        }
        uint32_t gpio0 = mmio_read32(SC2007_GPIO_BANK0_PORT);
        if ((gpio0 & Z8_TOUCH_INT_BIT) != 0u &&
            display_bus_i2c0_read(Z8_TOUCH_I2C_ADDR, 0x10u, r10, 2u, NULL, NULL) == NKNS_OK &&
            (r10[1] & 0x80u) != 0u) {
            ic_ready = true;
            break;
        }
    }
    if (!ic_ready) {
        return false;
    }

    /* Exact sec2 0x40cc0a44..0x40cc0b9c + 0x40cc1090 active-scan init sequence. */
    if (display_bus_i2c0_write(Z8_TOUCH_I2C_ADDR, 0x02u, 0x01u, NULL, NULL) != NKNS_OK ||
        display_bus_i2c0_write(Z8_TOUCH_I2C_ADDR, 0x01u, 0x01u, NULL, NULL) != NKNS_OK) {
        return false;
    }
    for (uint32_t i = 0u; i < 4u; i++) {
        if (display_bus_i2c0_write(Z8_TOUCH_I2C_ADDR, pairs[i * 2u], pairs[i * 2u + 1u], NULL, NULL) != NKNS_OK) {
            return false;
        }
    }
    if (display_bus_i2c0_write_buf(Z8_TOUCH_I2C_ADDR, reg30_blk, (size_t)reg30_len, NULL, NULL) != NKNS_OK) {
        return false;
    }

    g_kp.touch_active = true;
    g_kp.touch_was_down = false;
    g_kp.pending_tap = false;
    g_kp.last_touch_poll_tick = arch_cntpct();
    g_kp.last_tap_tick = 0ULL;
    g_kp.st.touch_mode = true;
    g_kp.st.ready = true;
    return true;
}

static void poll_touch_i2c0(void) {
    if (!g_kp.touch_active || !display_is_ready()) {
        return;
    }
    uint64_t now = arch_cntpct();
    uint64_t period = (arch_cntfrq() / 1000ULL) * 15ULL; /* ~66 Hz */
    if ((now - g_kp.last_touch_poll_tick) < period) {
        return;
    }
    g_kp.last_touch_poll_tick = now;

    uint8_t r10[2] = { 0u, 0u };
    if (display_bus_i2c0_read(Z8_TOUCH_I2C_ADDR, 0x10u, r10, 2u, NULL, NULL) != NKNS_OK) {
        return;
    }
    uint8_t cnt = r10[0];
    uint8_t status = r10[1];
    if ((status & 0x18u) != 0u) {
        return;
    }

    bool down = false;
    uint16_t tx = g_kp.st.touch_x;
    uint16_t ty = g_kp.st.touch_y;
    if (cnt > 0u) {
        uint32_t n = (cnt > 2u) ? 2u : (uint32_t)cnt;
        for (uint32_t i = 0u; i < n; i++) {
            uint8_t pt[7];
            if (display_bus_i2c0_read(Z8_TOUCH_I2C_ADDR, 0x11u, pt, 7u, NULL, NULL) != NKNS_OK) {
                break;
            }
            if (!down && (pt[0] & 0x80u) != 0u) {
                down = true;
                tx = (uint16_t)((uint16_t)pt[1] | ((uint16_t)pt[2] << 8));
                ty = (uint16_t)((uint16_t)pt[3] | ((uint16_t)pt[4] << 8));
                if (tx >= DISPLAY_DEFAULT_WIDTH)  tx = (uint16_t)(DISPLAY_DEFAULT_WIDTH - 1u);
                if (ty >= DISPLAY_DEFAULT_HEIGHT) ty = (uint16_t)(DISPLAY_DEFAULT_HEIGHT - 1u);
            }
        }
    }

    g_kp.st.touch_down = down;
    g_kp.st.touch_x = tx;
    g_kp.st.touch_y = ty;

    if (down && !g_kp.touch_was_down) {
        uint64_t cooldown = (arch_cntfrq() / 1000ULL) * 220ULL;
        if (g_kp.last_tap_tick == 0ULL || (now - g_kp.last_tap_tick) >= cooldown) {
            g_kp.pending_tap = true;
            g_kp.pending_tap_x = tx;
            g_kp.pending_tap_y = ty;
            g_kp.last_tap_tick = now;
        }
    }
    g_kp.touch_was_down = down;
}

#endif /* NKN_MODEL_DISC == 0x02u */

int keypad_send_submcu_frame(uint8_t msg_id, uint8_t prio,
                             const uint8_t *payload, uint16_t payload_len) {
#if NKN_MODEL_DISC != 0x02u
    (void)msg_id;
    (void)prio;
    (void)payload;
    (void)payload_len;
    return NKNS_ERR_UNSUPPORTED;
#else
    if (!g_kp.spi_enabled) {
        return NKNS_ERR_NOT_READY;
    }
    if (payload_len > 240u) {
        return NKNS_ERR_BAD_ARG;
    }

    uint8_t frame[EX2070_FRAME_BYTES];
    kmemset(frame, 0, sizeof(frame));
    frame[0] = msg_id;
    frame[1] = prio ? prio : 1u;
    wr_le16(frame + 2, payload_len);
    if (payload && payload_len > 0u) {
        kmemcpy(frame + 8, payload, payload_len);
    }
    frame[0xFC] = 1u;
    frame[0xFD] = 1u;
    uint8_t sum = 0u;
    for (uint32_t i = 0u; i < 0xFFu; i++) {
        sum = (uint8_t)(sum + frame[i]);
    }
    frame[0xFF] = (uint8_t)(~sum);

    if (g_kp.spi_real_hw) {
        return ex2070_tx_frame_hw(frame);
    }
    return spi_xfer_pio16(0u, frame, NULL, EX2070_FRAME_BYTES);
#endif
}

int keypad_init(void) {
    kmemset(&g_kp, 0, sizeof(g_kp));

#if NKN_MODEL_DISC != 0x02u
    return NKNS_ERR_UNSUPPORTED;
#else
    uint32_t gpio0 = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_GPIO_BANK0_PORT, &gpio0, &fi) != 0) {
        g_kp.st.fault_trapped = fi.trapped ? fi.trapped : 1u;
        return NKNS_ERR_NOT_READY;
    }

    usb_dwc3_status_t ust;
    usb_dwc3_get_status(&ust);

    if (ust.crg_live != 0u) {
        /* Real Z 8 silicon: try live EX2070 SPI0/1 (if GPIO 0x21 == 1) AND Rear LCD
         * capacitive touch (I2C0 0x55) independently so both work when available. */
        (void)ex2070_init_real_silicon();
        (void)touch_i2c0_init();
    } else {
        /* QEMU SC2007 EX2070 Sub-MCU SPI0/SPI1 16-bit Master PIO handshake. */
        if (spi_init_pio16(0u) == NKNS_OK && spi_init_pio16(1u) == NKNS_OK) {
            g_kp.spi_enabled = true;
            static const uint8_t ver_req[28] = {
                0x01u, 0x02u, 0x00u, 0x00u,
                '0', '3', '.', '1', '2', '.', '0', '0', 0u, 0u, 0u, 0u,
                'Z', ' ', '8', 0u, 0u, 0u, 0u, 0u,
                0x6Cu, 0x00u, 0x00u, 0x00u,
            };
            if (keypad_send_submcu_frame(1u, 1u, ver_req, sizeof(ver_req)) == NKNS_OK) {
                uint64_t t0 = arch_cntpct();
                uint64_t limit = (arch_cntfrq() / 1000ULL) * 5ULL;
                while ((arch_cntpct() - t0) < limit && g_kp.st.packets_rx < 2u) {
                    ex2070_drain_spi1(4u);
                    if (usb_dwc3_present()) {
                        usb_cdc_poll();
                    }
                    delay_us(200u);
                }
            }
            if (g_kp.st.packets_rx == 0u) {
                mmio_write32(spi_ch_base(0u) + SPI_REG_ENABLE, 0u);
                mmio_write32(spi_ch_base(1u) + SPI_REG_ENABLE, 0u);
                g_kp.spi_enabled = false;
            }
        }
    }

    if (g_kp.spi_enabled || g_kp.touch_active) {
        g_kp.st.ready = true;
        g_kp.prev_held = g_kp.st.held;
        return NKNS_OK;
    }

    return NKNS_ERR_NOT_READY;
#endif
}

bool keypad_is_ready(void) {
    return g_kp.st.ready;
}

void keypad_poll(keypad_state_t *out) {
#if NKN_MODEL_DISC == 0x02u
    if (g_kp.spi_enabled) {
        ex2070_drain_spi1(8u);
    }
    if (g_kp.touch_active) {
        poll_touch_i2c0();
    }
#endif

    uint32_t cur = g_kp.st.held;
    g_kp.st.pressed  = (cur & ~g_kp.prev_held) | g_kp.synth_pressed;
    g_kp.st.released = g_kp.prev_held & ~cur;
    g_kp.prev_held = cur;
    g_kp.synth_pressed = 0u;

    g_kp.st.main_dial = g_kp.acc_main_dial;
    g_kp.st.sub_dial  = g_kp.acc_sub_dial;
    g_kp.acc_main_dial = 0;
    g_kp.acc_sub_dial  = 0;

    if (g_kp.pending_tap) {
        g_kp.st.touch_tapped = true;
        g_kp.st.touch_x = g_kp.pending_tap_x;
        g_kp.st.touch_y = g_kp.pending_tap_y;
        g_kp.pending_tap = false;
    } else {
        g_kp.st.touch_tapped = false;
    }

    if (out) {
        *out = g_kp.st;
    }
}

void keypad_peek(keypad_state_t *out) {
    if (out) {
        *out = g_kp.st;
        out->pressed = 0u;
        out->released = 0u;
        out->touch_tapped = false;
        out->main_dial = g_kp.acc_main_dial;
        out->sub_dial = g_kp.acc_sub_dial;
    }
}

bool keypad_power_switch_is_off(void) {
    return g_kp.st.power_switch_known && !g_kp.st.power_switch_on;
}

void keypad_inject_state(uint32_t held_mask, int32_t main_dial_delta,
                         bool power_switch_known, bool power_switch_on) {
    g_kp.st.ready = true;
    g_kp.st.held = held_mask;
    g_kp.acc_main_dial += main_dial_delta;
    g_kp.st.power_switch_known = power_switch_known;
    g_kp.st.power_switch_on = power_switch_on;
}

void keypad_inject_touch(uint16_t x, uint16_t y, bool down) {
    g_kp.st.ready = true;
    g_kp.st.touch_mode = true;
    g_kp.st.touch_down = down;
    g_kp.st.touch_x = x;
    g_kp.st.touch_y = y;
    if (down && !g_kp.touch_was_down) {
        g_kp.pending_tap = true;
        g_kp.pending_tap_x = x;
        g_kp.pending_tap_y = y;
    }
    g_kp.touch_was_down = down;
}

bool keypad_inject_battery_body(const uint8_t *body, uint16_t plen) {
    if (body && plen >= 0x1Au && body[0] == 3u && body[0x04] == 0xFFu && rd_le16(body + 0x18) == 0u) {
        g_kp.st.battery_known = false;
        g_kp.st.battery_soc_from_fg = false;
        return false;
    }
    return keypad_decode_battery_body(body, plen, &g_kp.st);
}
