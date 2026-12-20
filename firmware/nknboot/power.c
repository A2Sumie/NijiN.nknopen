/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Nikon Z 8 physical power-switch OFF detection and binary-verified clean
 * hardware shutdown / cold-reboot via EX2070 PG12 release (0x0D15_100C[11]=0).
 */

#include "power.h"
#include "keypad.h"
#include "display.h"
#include "sdhci_fat32.h"
#include "usb_dwc3.h"

/* Verified Nikon Z 8 SC2007 <-> EX2070 SAPP power-hold GPIO registers */
#define SC2007_Z8_PG12_PDR       0x0D15100CULL /* bit 11 = PG12 keep-alive to EX2070 */
#define SC2007_Z8_PG12_DDR       0x0D15110CULL /* bit 11 = 1 (output) when BootFW armed */
#define SC2007_Z8_PG12_EPCR      0x0D15120CULL /* bit 11 = 0 (GPIO mode) when BootFW armed */
#define SC2007_Z8_PG12_MASK      0x00000800u
#define SC2007_Z8_PG12_CLR_VAL   0x08000000u   /* write-mask bit 27=1, data bit 11=0 */

#define SC2007_Z8_PC4_PDR        0x0D151058ULL /* bit 0 = PC4 handshake from EX2070 (0=ready) */
#define SC2007_Z8_PC4_BIT        0x00000001u

#define POWER_OFF_DEBOUNCE_COUNT 2u

static power_status_t g_pwr;
static uint32_t       g_off_streak;

static const char *reason_name(power_reason_t reason) {
    switch (reason) {
    case POWER_REASON_SWITCH_OFF:  return "switch_off";
    case POWER_REASON_UI_MENU:     return "ui_menu";
    case POWER_REASON_HOST_REBOOT: return "host_reboot";
    case POWER_REASON_HOST_EXIT:   return "host_exit";
    case POWER_REASON_CARD_DONE:   return "card_done";
    default:                       return "unknown";
    }
}

bool power_hw_pin_ok(void) {
#if (NKN_MODEL_DISC == 0x02u)
    uint32_t ddr = 0u;
    uint32_t epcr = 0u;
    uint32_t pdr = 0u;
    fault_info_t fi;

    if (probe_read32(SC2007_Z8_PG12_DDR, &ddr, &fi) != 0 ||
        probe_read32(SC2007_Z8_PG12_EPCR, &epcr, &fi) != 0 ||
        probe_read32(SC2007_Z8_PG12_PDR, &pdr, &fi) != 0) {
        return false;
    }

    return ((ddr  & SC2007_Z8_PG12_MASK) != 0u) &&
           ((epcr & SC2007_Z8_PG12_MASK) == 0u) &&
           ((pdr  & SC2007_Z8_PG12_MASK) != 0u);
#else
    return false;
#endif
}

void power_init(void) {
    kmemset(&g_pwr, 0, sizeof(g_pwr));
    g_off_streak = 0u;
    g_pwr.initialized = true;
    g_pwr.hw_pin_ok = power_hw_pin_ok();
}

bool power_poll_switch_off(void) {
    if (!g_pwr.initialized) {
        power_init();
    }
    if (g_pwr.switch_off_detected) {
        return true;
    }
    if (keypad_power_switch_is_off()) {
        g_off_streak++;
        if (g_off_streak >= POWER_OFF_DEBOUNCE_COUNT) {
            g_pwr.switch_off_detected = true;
            g_pwr.reason = (uint32_t)POWER_REASON_SWITCH_OFF;
            return true;
        }
    } else {
        g_off_streak = 0u;
    }
    return false;
}

void power_get_status(power_status_t *out) {
    if (out) {
        *out = g_pwr;
    }
}

void power_shutdown_clean(power_reason_t reason, bool halt_if_still_alive) {
    if (g_pwr.shutdown_executed) {
        return;
    }
    g_pwr.shutdown_executed = true;
    g_pwr.reason = (uint32_t)reason;

    bool pin_ok = power_hw_pin_ok();
    g_pwr.hw_pin_ok = pin_ok;

    uart_puts("NKNBOOT:POWEROFF reason=");
    uart_puts(reason_name(reason));
    uart_puts(" hw_pin=");
    uart_putdec(pin_ok ? 1u : 0u);
    uart_puts("\n");

    /* 1. Quiesce USB DWC3 gadget cleanly (DCTL.RUN_STOP = 0). */
    usb_dwc3_stop();

    /* 2. Flush and unmount CFexpress NVMe (CC.SHN=1 + 3.3V OFF) / SDHCI cleanly. */
    card_shutdown();

    /* 3. Turn off LCD backlight and SC2007 DISP scanout cleanly. */
    display_shutdown();

#if (NKN_MODEL_DISC == 0x02u)
    if (pin_ok) {
        /* 4. Bounded 500 ms wait for EX2070 PC4 (0x0D15_1058 bit 0) == 0. */
        uint64_t t0 = arch_cntpct();
        uint64_t limit = (arch_cntfrq() / 1000ULL) * 500ULL;
        uint32_t pc4 = 0u;
        fault_info_t fi;
        while (probe_read32(SC2007_Z8_PC4_PDR, &pc4, &fi) == 0 &&
               (pc4 & SC2007_Z8_PC4_BIT) != 0u) {
            if ((arch_cntpct() - t0) >= limit) {
                break;
            }
            __asm__ volatile("yield");
        }

        /* 5. Turn off card-access LED (0x0D15_1024 = 0x40000000u). */
        led_set(false);
        dsb_sy();
        isb();

        /*
         * 6. Release PG12 (0x0D15_100C bit 11 -> 0 via high-halfword write mask):
         *    50 ms later EX2070 executes SYSRESETREQ (clean power-off if power
         *    lever is OFF, or clean cold-boot into stock Z 8 firmware if ON).
         */
        mmio_write32(SC2007_Z8_PG12_PDR, SC2007_Z8_PG12_CLR_VAL);
        dsb_sy();
        isb();

        for (;;) {
            __asm__ volatile("wfi");
        }
    }
#endif

    /* Fallback path (QEMU or non-Z8 body where PG12 is not armed). */
    led_set(false);
    dsb_sy();
    isb();

    if (halt_if_still_alive) {
        for (;;) {
            __asm__ volatile("wfi");
        }
    }
}

void power_shutdown(void) {
    power_shutdown_clean(POWER_REASON_HOST_REBOOT, false);
}
