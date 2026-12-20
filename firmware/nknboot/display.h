/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 DISP / OSD framebuffer driver HAL for Nikon Z 8 (EXPEED 7).
 *
 * Design:
 *   - Strictly gated behind NKN_MODEL_DISC == 0x02u (Nikon Z 8) and
 *     fault-guarded via probe_read32() so non-Z8 targets and QEMU setups
 *     without display/DRAM support never panic or touch unverified MMIO.
 *   - Renders into a DRAM XRGB8888 shadow canvas, then converts cleanly
 *     into SC2007 DISP Unit 1 Layer 0 (YYUV 4:2:2 + 8-bit Alpha) during
 *     display_present(), keeping SAPP RAM .bss usage near zero.
 */

#ifndef NKNBOOT_DISPLAY_H
#define NKNBOOT_DISPLAY_H

#include "nknboot.h"

/* Default Z 8 rear LCD 3:2 framebuffer geometry (even width required by DISP). */
#define DISPLAY_DEFAULT_WIDTH    1024u
#define DISPLAY_DEFAULT_HEIGHT   682u

/* RGB888 color helper (0x00RRGGBB). */
#define DISPLAY_RGB(r, g, b) \
    ((((uint32_t)(r) & 0xFFu) << 16) | (((uint32_t)(g) & 0xFFu) << 8) | ((uint32_t)(b) & 0xFFu))

/* DRAM framebuffer allocation:
 *   - Real Z 8 silicon (SAPP LDR leaves DDRC 0x13809f08 bit33 alternate rule active
 *     and skips sec2 0x14424xxx/8xxx Region-1 remap): place framebuffers in bit33==0
 *     DRAM (0x08_4100_0000+, DISP1 bus 0x0C_4100_0000+), clear of SAPP (0x08_4020_0000..4040_0000).
 *   - QEMU (NijiN.z8-qemu maps machine->ram at 0x0A_0000_0000): keep 0x0A_0200_0000+. */
#define SC2007_DISP_HW_FB_COLOR0 0x0841000000ULL /* 2 MiB: YYUV plane bank 0 (real HW) */
#define SC2007_DISP_HW_FB_COLOR1 0x0841200000ULL /* 2 MiB: YYUV plane bank 1 (real HW) */
#define SC2007_DISP_HW_FB_ALPHA  0x0841400000ULL /* 1 MiB: Alpha plane (real HW) */
#define SC2007_DISP_HW_FB_RGB    0x0841800000ULL /* 4 MiB: XRGB8888 draw canvas (real HW) */

#define SC2007_DISP_FB_COLOR0    0x0A02000000ULL /* 2 MiB: YYUV plane bank 0 (QEMU) */
#define SC2007_DISP_FB_COLOR1    0x0A02200000ULL /* 2 MiB: YYUV plane bank 1 (QEMU) */
#define SC2007_DISP_FB_ALPHA     0x0A02400000ULL /* 1 MiB: Alpha plane (QEMU) */
#define SC2007_DISP_FB_RGB       0x0A02800000ULL /* 4 MiB: XRGB8888 draw canvas (QEMU) */

typedef struct {
    bool     ready;
    bool     backlight_on;
    bool     hw_panel_active;
    bool     disp_scanout_active;
    uint32_t width;
    uint32_t height;
    uint64_t color_phys;
    uint64_t alpha_phys;
    uint32_t frames_presented;
    uint32_t fault_trapped;
} display_info_t;

typedef struct {
    int32_t  last_rc;
    uint32_t flags;          /* bit0=ready,1=real_hw,2=panel,3=bl,4=scanout,5=low_dram,6=spi9_ok */
    uint32_t width;
    uint32_t height;
    uint32_t frames_presented;
    uint32_t stage_reached;  /* 0=none,1=fb_ok,2=pmu_ok,3=disp_mmio,4=size_rb,5=panel_done */
    uint64_t color_phys;
    uint32_t pmu_pwr_stat;
    uint32_t i2c0_diag;      /* b0=vpos_rc, b1=vneg_rc, b2..3=last_isr */
    uint32_t disp_ch0_ctrl;
    uint32_t disp_l0_size;
    uint32_t ddrc_alt;
    uint32_t fault_trapped;
} display_diag_t;

/* Lifecycle (all fault-guarded & model-gated) */
int      display_init(void);
void     display_shutdown(void);
bool     display_is_ready(void);
void     display_set_backlight(bool on);
void     display_set_backlight_duty(uint8_t duty, bool also_dcs51);
int      display_reinit_panel(void);
void     display_draw_test_pattern(uint32_t pattern_id, uint32_t rgb_override);
uint32_t display_width(void);
uint32_t display_height(void);
void     display_get_info(display_info_t *out);
void     display_get_diag(display_diag_t *out);

/* Live hardware bus helpers for USB bring-up & tuning (Z 8 only, fault-safe) */
int display_bus_spi9_send(const uint16_t *words, size_t count, bool init_hw, uint16_t delay_after_ms);
int display_bus_i2c0_write(uint8_t addr7, uint8_t reg, uint8_t val, uint32_t *out_isr, uint32_t *out_sr);
int display_bus_i2c0_write_buf(uint8_t addr7, const uint8_t *buf, size_t len, uint32_t *out_isr, uint32_t *out_sr);
int display_bus_i2c0_read(uint8_t addr7, uint8_t reg, uint8_t *dst, size_t len, uint32_t *out_isr, uint32_t *out_sr);

/* 2D drawing primitives into shadow canvas */
void display_clear(uint32_t rgb);
void display_put_pixel(uint32_t x, uint32_t y, uint32_t rgb);
void display_fill_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t rgb);
void display_draw_hline(uint32_t x, uint32_t y, uint32_t w, uint32_t rgb);
void display_draw_vline(uint32_t x, uint32_t y, uint32_t h, uint32_t rgb);
void display_draw_rect(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t thickness, uint32_t rgb);
void display_draw_rgb_sprite(uint32_t x, uint32_t y, uint32_t w, uint32_t h, const uint8_t *rgb888);
void     display_draw_char(uint32_t x, uint32_t y, char c, uint32_t fg, uint32_t bg, bool opaque_bg, uint32_t scale);
void     display_draw_text(uint32_t x, uint32_t y, const char *s, uint32_t fg, uint32_t bg, bool opaque_bg, uint32_t scale);
void     display_draw_text_n(uint32_t x, uint32_t y, const char *s, uint32_t max_chars, uint32_t fg, uint32_t bg, bool opaque_bg, uint32_t scale);
uint32_t display_measure_text(const char *s, uint32_t scale);
uint32_t display_font_height(uint32_t scale);

/* Flush shadow canvas to SC2007 DISP scanout buffer */
void display_present(void);

#endif /* NKNBOOT_DISPLAY_H */
