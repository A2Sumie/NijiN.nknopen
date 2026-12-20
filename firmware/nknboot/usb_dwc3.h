/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Clean-room Synopsys DesignWare USB3 (DWC3) Device Controller (Gadget)
 * CDC-ACM bare-metal driver for Nikon EXPEED 7 / Socionext SC2007.
 *
 * Grounded SC2007 USB3 MMIO apertures (from EXPEED 7 DTB & QEMU analysis):
 *   - usb0 (Type-C primary on Z8/Z6III/Zf/Z5II/Z50II/ZR):
 *       Core/DWC3 : 0x1788_0000 (size 0x10000, DWC3 core regs at +0xC100..+0xCFFF)
 *       Subsys    : 0x17A2_0000 (size 0x20000)
 *       TCA Mux   : 0x17A4_0000 (size 0x20000)
 *       EXS Reset : 0x17A0_0500 (RSTX), 0x17A0_0504 (IOCNT)
 *       Mux GPIO  : 0x0D15_1058 (bit 7 = Type-C orientation sense)
 *   - usb1 (non-Type-C primary on Z9):
 *       Core/DWC3 : 0x1798_0000 (size 0x10000, DWC3 core regs at +0xC100..+0xCFFF)
 *       PHY6      : 0x17A6_0000 (size 0x1000)
 *       EXS Reset : 0x17A0_0600 (RSTX), 0x17A0_0604 (IOCNT)
 *
 * Qualification boundary:
 *   - qual_level=1 (QEMU): fault-safe probe_read32() on GSNPSID (+0xC120) cleanly
 *     detects unmodeled/absent DWC3 without hanging or panicking.
 *   - qual_level=2 (physical silicon): full DWC3 device-mode enumeration & bulk
 *     CDC-ACM data path (VID 0x1209, PID 0x4E4B, EP 0x81 IN / 0x02 OUT / 0x83 INT)
 *     requires staged M1->M2 bring-up on physical Z8 hardware.
 */

#ifndef NKNBOOT_USB_DWC3_H
#define NKNBOOT_USB_DWC3_H

#include "nknboot.h"

/* USB CDC-ACM device identity (open-source pid.codes VID + "NK" PID) */
#define NKN_USB_VID           0x1209u
#define NKN_USB_PID           0x4E4Bu

/* USB endpoint addresses matching internal/sapp/transport.go defaults */
#define NKN_USB_EP_BULK_IN    0x81u /* physical EP 3 */
#define NKN_USB_EP_BULK_OUT   0x02u /* physical EP 4 */
#define NKN_USB_EP_INTR_IN    0x83u /* physical EP 7 */

typedef struct {
    uint64_t base_addr;
    uint32_t snpsid;
    uint32_t fault_trapped;
    uint8_t  present;
    uint8_t  configured;
    uint8_t  speed;          /* 0=HS, 1=FS, 4=SS */
    uint8_t  ctrl_line_state;/* bit0=DTR, bit1=RTS */
    uint8_t  crg_live;       /* 1 if real SC2007 CRG responded */
    uint8_t  init_fail_code; /* 0=ok, 3=snpsid, 4=csftrst, 5=depcmd */
} usb_dwc3_status_t;

/*
 * Probe SC2007 DWC3 GSNPSID (+0xC120) fault-safely using probe_read32().
 * Returns NKNS_OK if a valid Synopsys DWC3 core is detected and initialized in
 * USB Device (CDC-ACM) mode, or NKNS_ERR_NOT_READY if absent/unmodeled.
 */
int  usb_dwc3_init(void);

/* Cleanly quiesce DWC3 device mode (DCTL.RUN_STOP=0 + wait DEVCTRLHLT). */
void usb_dwc3_stop(void);

/* Status inspection */
bool usb_dwc3_present(void);
void usb_dwc3_get_status(usb_dwc3_status_t *out);

/* Polling & CDC-ACM byte-stream primitives */
void     usb_cdc_poll(void);
bool     usb_cdc_saw_host(void);
bool     usb_cdc_is_ready(void);
bool     usb_cdc_host_dtr(void);
uint32_t usb_cdc_rx_available(void);
int      usb_cdc_read_byte(uint8_t *out); /* 1=byte read, 0=empty, -1=not ready */
int  usb_cdc_read_exact(uint8_t *dst, size_t len);
int  usb_cdc_write_bytes(const uint8_t *data, size_t len);

#endif /* NKNBOOT_USB_DWC3_H */
