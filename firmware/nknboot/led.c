/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 LED GPIO (0x0D15_1024, DDR 0x0D15_1124, EPCR 0x0D15_1224) helper.
 */

#include "nknboot.h"

void timer_init(void) {
    uint32_t cntcr = 0u;
    fault_info_t fi;
    /*
     * OCSRAM BootLoader (0x082021b0) stops SC2007's ARM Generic Timer system
     * counter (0x0D14_0000) and zeroes CNTFRQ_EL0 before handoff. Restart it
     * at 24 MHz (exact OCSRAM 0x082021dc sequence) so CNTPCT_EL0 ticks live.
     */
    if (probe_read32(SC2007_CNTCR_ADDR, &cntcr, &fi) == 0 && (cntcr & 1u) == 0u) {
        mmio_write32(SC2007_CNTFID0_ADDR, 0x016E3600u); /* 24,000,000 Hz */
        mmio_write32(SC2007_CNTCR_ADDR, cntcr | 3u);    /* EN=1 | HDBG=1 */
    }
    if (arch_current_el() == 3u) {
        uint64_t frq = 0ULL;
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frq));
        if (frq == 0ULL) {
            frq = 24000000ULL;
            __asm__ volatile("msr cntfrq_el0, %0\nisb" :: "r"(frq));
        }
    }
}

static bool g_led_ok = true;

void led_init(void) {
    uint32_t tmp = 0;
    fault_info_t fi;
    if (probe_read32(SC2007_LED_DDR_ADDR, &tmp, &fi) == 0) {
        /* Bit 14 output (WE=bit 30, val=bit 14 -> 0x40004000). */
        mmio_write32(SC2007_LED_DDR_ADDR, SC2007_LED_ON_VAL);
    }
    if (probe_read32(SC2007_LED_EPCR_ADDR, &tmp, &fi) == 0) {
        /* Bit 14 GPIO function (WE=bit 30, val=0 -> 0x40000000). */
        mmio_write32(SC2007_LED_EPCR_ADDR, SC2007_LED_OFF_VAL);
    }
    g_led_ok = (probe_read32(SC2007_LED_GPIO_ADDR, &tmp, &fi) == 0);
}

void led_set(bool on) {
    if (!g_led_ok) {
        return;
    }
    mmio_write32(SC2007_LED_GPIO_ADDR, on ? SC2007_LED_ON_VAL : SC2007_LED_OFF_VAL);
}

void led_blink(uint32_t count, uint32_t on_us, uint32_t off_us) {
    for (uint32_t i = 0; i < count; i++) {
        led_set(true);
        delay_us(on_us);
        led_set(false);
        delay_us(off_us);
    }
}
