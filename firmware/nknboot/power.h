/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Nikon Z 8 physical power-switch OFF detection and clean hardware shutdown /
 * cold-reboot driver (binary-verified from sec0_ex2070_030000.bi + Z 8 BootFW).
 *
 * Verified Z 8 SAPP-mode EX2070 handoff contract:
 *   - During Z 8 SAPP mode, EX2070 blocks PowMg in 0x0803cd68(1, 0), polling
 *     PG12 (SC2007 0x0D15_100C bit 11) every 10 ms after PC4 (0x0D15_1058 bit 0)
 *     drops low.
 *   - Driving 0x0D15_100C = 0x08000000u (clearing PG12 bit 11 via SC2007 GPIO
 *     high-halfword write-mask) causes EX2070 to execute SYSRESETREQ 50 ms later:
 *       * Power lever OFF -> clean camera power-off (zero battery removal!)
 *       * Power lever ON  -> clean cold-boot into stock Nikon Z 8 firmware!
 *   - Strictly gated at compile time (NKN_MODEL_DISC == 0x02u) AND runtime
 *     pin verification (DDR[11]==1, EPCR[11]==0, PDR[11]==1 via probe_read32).
 */

#ifndef NKNBOOT_POWER_H
#define NKNBOOT_POWER_H

#include "nknboot.h"

typedef enum {
    POWER_REASON_NONE        = 0,
    POWER_REASON_SWITCH_OFF  = 1, /* Physical power switch rotated OFF */
    POWER_REASON_UI_MENU     = 2, /* User selected Power Off in on-camera UI */
    POWER_REASON_HOST_REBOOT = 3, /* Host NKNS_OP_REBOOT */
    POWER_REASON_HOST_EXIT   = 4, /* Host NKNS_OP_EXIT_SERVER */
    POWER_REASON_CARD_DONE   = 5, /* Offline NKNBKP/NKNREC card job complete */
} power_reason_t;

typedef struct {
    bool     initialized;
    bool     hw_pin_ok;
    bool     switch_off_detected;
    bool     shutdown_executed;
    uint32_t reason;
} power_status_t;

/* Initialize power subsystem and probe Z 8 SAPP PG12 keep-alive pin state. */
void power_init(void);

/*
 * True ONLY when built for Nikon Z 8 (disc 0x02) AND runtime GPIO check
 * confirms BootFW armed PG12 (DDR[11]=1, EPCR[11]=0, PDR[11]=1).
 * Protects QEMU and non-Z8 bodies from unintended GPIO writes or WFI hangs.
 */
bool power_hw_pin_ok(void);

/*
 * Non-blocking check for physical power-switch OFF transition (with debounce).
 * Safe to call frequently from UI loops and USB CDC-ACM idle/wait loops.
 */
bool power_poll_switch_off(void);

/* Snapshot current power subsystem status. */
void power_get_status(power_status_t *out);

/*
 * Perform ordered clean teardown and hardware power-off / reboot:
 *   1. Quiesce USB DWC3 gadget cleanly (usb_dwc3_stop() -> DCTL.RUN_STOP = 0)
 *   2. Flush and unmount card storage cleanly (card_shutdown())
 *   3. Turn off LCD backlight and SC2007 DISP scanout (display_shutdown())
 *   4. On verified Z 8 SAPP hardware (power_hw_pin_ok()):
 *        - Bounded 500 ms wait for (0x0D15_1058 & 1) == 0 (PC4 low)
 *        - LED OFF (0x0D15_1024 = 0x40000000u)
 *        - dsb sy; isb
 *        - mmio_write32(0x0D15_100C, 0x08000000u) (PG12 -> 0 -> EX2070 SYSRESETREQ)
 *        - WFI loop
 *   5. On QEMU / non-Z8 (hw_pin_ok == false): LED OFF and either WFI
 *      (if halt_if_still_alive) or clean return to caller.
 */
void power_shutdown_clean(power_reason_t reason, bool halt_if_still_alive);

/* Convenience alias for host/offline clean shutdown (halts only when hw_pin_ok). */
void power_shutdown(void);

#endif /* NKNBOOT_POWER_H */
