/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Clean-room Synopsys DWC3 USB Device Controller (Gadget) CDC-ACM bare-metal
 * driver for Socionext SC2007 / Nikon EXPEED 7.
 *
 * Implements:
 *   - Fault-safe GSNPSID (+0xC120) detection via EL3 probe_read32()
 *   - Full DWC3 Device-mode init (DCTL/GCTL/DCFG/DEVTEN/GEVNT/DEPCMD/DALEPENA)
 *   - EP0 Control state machine (GET_DESCRIPTOR device/config/qualifier/string,
 *     SET_ADDRESS, SET_CONFIGURATION, GET_STATUS, CLEAR/SET_FEATURE, CDC-ACM
 *     SET_LINE_CODING / GET_LINE_CODING / SET_CONTROL_LINE_STATE / SEND_BREAK)
 *   - Bulk-OUT (EP 0x02) continuous RX into ring buffer & Bulk-IN (EP 0x81) TX
 */

#include "usb_dwc3.h"
#include "power.h"

/* --- Synopsys DWC3 Global & Device MMIO Register Offsets --- */
#define DWC3_GCTL                0xC110ULL
#define DWC3_GSTS                0xC118ULL
#define DWC3_GUCTL1              0xC11CULL
#define DWC3_GSNPSID             0xC120ULL
#define DWC3_GUCTL               0xC12CULL
#define DWC3_GUSB2PHYCFG0        0xC200ULL
#define DWC3_GUSB3PIPECTL0       0xC2C0ULL

/* SC2007 USB0 Type-C Assist (TCA, base 0x17A4_0000) & SUBSYS (0x17A2_0000) */
#define TCA_INTR_EN              0x0004ULL
#define TCA_INTR_STS             0x0008ULL
#define TCA_GCFG                 0x0010ULL
#define TCA_TCPC                 0x0014ULL
#define TCA_CLK_RST              0x0024ULL
#define TCA_VBUS_CTRL            0x0040ULL
#define USB_SUBSYS_ISOLATION     0x0010ULL
#define USB_SUBSYS_ISO_MASK      0x0003C000u

/* PHY config fields */
#define GUSB2PHYCFG_SUSPHY       (1u << 6)
#define GUSB2PHYCFG_ENBLSLPM     (1u << 8)
#define GUSB2PHYCFG_DEPCMD_CLR   (GUSB2PHYCFG_SUSPHY | GUSB2PHYCFG_ENBLSLPM)
#define GUSB3PIPECTL_SUSPHY      (1u << 17)

#define DWC3_GEVNTADRLO(n)       (0xC400ULL + (uint64_t)(n) * 0x10ULL)
#define DWC3_GEVNTADRHI(n)       (0xC404ULL + (uint64_t)(n) * 0x10ULL)
#define DWC3_GEVNTSIZ(n)         (0xC408ULL + (uint64_t)(n) * 0x10ULL)
#define DWC3_GEVNTCOUNT(n)       (0xC40CULL + (uint64_t)(n) * 0x10ULL)

#define DWC3_DCFG                0xC700ULL
#define DWC3_DCTL                0xC704ULL
#define DWC3_DEVTEN              0xC708ULL
#define DWC3_DSTS                0xC70CULL
#define DWC3_DGCMDPAR            0xC710ULL
#define DWC3_DGCMD               0xC714ULL
#define DWC3_DALEPENA            0xC720ULL

#define DWC3_DEPCMDPAR2(ep)      (0xC800ULL + (uint64_t)(ep) * 0x10ULL)
#define DWC3_DEPCMDPAR1(ep)      (0xC804ULL + (uint64_t)(ep) * 0x10ULL)
#define DWC3_DEPCMDPAR0(ep)      (0xC808ULL + (uint64_t)(ep) * 0x10ULL)
#define DWC3_DEPCMD(ep)          (0xC80CULL + (uint64_t)(ep) * 0x10ULL)

/* GCTL fields */
#define GCTL_DSBLCLKGTNG         (1u << 0)
#define GCTL_CORESOFTRESET       (1u << 11)
#define GCTL_PRTCAPDIR_SHIFT     12u
#define GCTL_PRTCAPDIR_MASK      (3u << 12)
#define GCTL_PRTCAPDIR_DEV       (2u << 12)

/* PHY config fields */
#define GUSB2PHYCFG_SUSPHY       (1u << 6)
#define GUSB3PIPECTL_SUSPHY      (1u << 17)

/* DCFG fields */
#define DCFG_SPEED_MASK          0x7u
#define DCFG_SPEED_HS            0u
#define DCFG_SPEED_FS            1u
#define DCFG_SPEED_SS            4u
#define DCFG_DEVADDR_SHIFT       3u
#define DCFG_DEVADDR_MASK        (0x7Fu << 3)
#define DCFG_NUMP_SHIFT          17u
#define DCFG_NUMP_MASK           (0x1Fu << 17)

/* DCTL fields */
#define DCTL_RUN_STOP            (1u << 31)
#define DCTL_CSFTRST             (1u << 30)

/* DEVTEN fields */
#define DEVTEN_DISCONNEVTEN      (1u << 0)
#define DEVTEN_USBRSTEN          (1u << 1)
#define DEVTEN_CONNECTDONEEVTEN  (1u << 2)
#define DEVTEN_ULSTCNGEN         (1u << 3)

/* DSTS fields */
#define DSTS_CONNECTSPD_MASK     0x7u
#define DSTS_DEVCTRLHLT          (1u << 22)

/* DEPCMD command IDs and flags */
#define DEPCMD_SETEPCONFIG       0x01u
#define DEPCMD_SETTRANSFRES      0x02u
#define DEPCMD_SETSTALL          0x04u
#define DEPCMD_CLEARSTALL        0x05u
#define DEPCMD_STARTTRANSFER     0x06u
#define DEPCMD_UPDATETRANSFER    0x07u
#define DEPCMD_ENDTRANSFER       0x08u
#define DEPCMD_STARTCFG          0x09u

#define DEPCMD_CMDIOC            (1u << 8)
#define DEPCMD_CMDACT            (1u << 10)
#define DEPCMD_HIPRI_FORCERM     (1u << 11)
#define DEPCMD_PARAM_SHIFT       16u
#define DEPCMD_RSCIDX_MASK       0x7Fu

/* DEPCFG PAR0 fields */
#define DEPCFG_EPTYPE_CTRL       0u
#define DEPCFG_EPTYPE_BULK       2u
#define DEPCFG_EPTYPE_INTR       3u
#define DEPCFG_EPTYPE_SHIFT      1u
#define DEPCFG_MPS_SHIFT         3u
#define DEPCFG_FIFONUM_SHIFT     17u
#define DEPCFG_ACTION_INIT       (0u << 30)
#define DEPCFG_ACTION_MODIFY     (2u << 30)

/* DEPCFG PAR1 fields */
#define DEPCFG_XFER_CMPL_EN      (1u << 8)
#define DEPCFG_XFER_INPROG_EN    (1u << 9)
#define DEPCFG_XFER_NRDY_EN      (1u << 10)
#define DEPCFG_EPNUM_SHIFT       25u

/* DWC3 Physical Endpoint Indices: phys_ep = (usb_ep_num * 2) + dir_in */
#define PHYS_EP0_OUT             0u /* EP 0x00 */
#define PHYS_EP0_IN              1u /* EP 0x80 */
#define PHYS_EP_BULK_IN          3u /* EP 0x81 */
#define PHYS_EP_BULK_OUT         4u /* EP 0x02 */
#define PHYS_EP_INTR_IN          7u /* EP 0x83 */

/* DWC3 TRB control bits */
#define TRB_CTRL_HWO             (1u << 0)
#define TRB_CTRL_LST             (1u << 1)
#define TRB_CTRL_CHN             (1u << 2)
#define TRB_CTRL_CSP             (1u << 3)
#define TRB_CTRL_ISP_IMI         (1u << 10)
#define TRB_CTRL_IOC             (1u << 11)
#define TRB_CTL_NORMAL           (1u << 4)
#define TRB_CTL_CTRL_SETUP       (2u << 4)
#define TRB_CTL_CTRL_STATUS2     (3u << 4)
#define TRB_CTL_CTRL_STATUS3     (4u << 4)
#define TRB_CTL_CTRL_DATA        (5u << 4)

/* DWC3 Event Buffer constants */
#define DWC3_EVT_BUF_BYTES       4096u
#define DWC3_EVT_BUF_WORDS       (DWC3_EVT_BUF_BYTES / 4u)
#define DWC3_GEVNTCOUNT_MASK     0xFFFCu

/* Event types */
#define EVT_DEV_DISCONN          0u
#define EVT_DEV_USBRST           1u
#define EVT_DEV_CONNECTDONE      2u
#define EVT_DEV_ULSTCHNG         3u

#define EVT_EP_XFERCOMPLETE      1u
#define EVT_EP_XFERINPROGRESS    2u
#define EVT_EP_XFERNOTREADY      3u
#define EVT_EP_EPCMDCOMPLETE     7u

/* USB Standard Request Codes */
#define USB_REQ_GET_STATUS        0x00u
#define USB_REQ_CLEAR_FEATURE     0x01u
#define USB_REQ_SET_FEATURE       0x03u
#define USB_REQ_SET_ADDRESS       0x05u
#define USB_REQ_GET_DESCRIPTOR    0x06u
#define USB_REQ_GET_CONFIGURATION 0x08u
#define USB_REQ_SET_CONFIGURATION 0x09u
#define USB_REQ_GET_INTERFACE     0x0Au
#define USB_REQ_SET_INTERFACE     0x0Bu

/* DWC3 EP0 Event Status values (evt[15:12]) */
#define DEPEVT_STATUS_CONTROL_DATA   1u
#define DEPEVT_STATUS_CONTROL_STATUS 2u

/* USB Descriptor Types */
#define USB_DESC_DEVICE           0x01u
#define USB_DESC_CONFIGURATION    0x02u
#define USB_DESC_STRING           0x03u
#define USB_DESC_DEVICE_QUALIFIER 0x06u
#define USB_DESC_OTHER_SPEED_CFG  0x07u

/* USB CDC-ACM Class Request Codes */
#define CDC_REQ_SET_LINE_CODING        0x20u
#define CDC_REQ_GET_LINE_CODING        0x21u
#define CDC_REQ_SET_CONTROL_LINE_STATE 0x22u
#define CDC_REQ_SEND_BREAK             0x23u

/* DMA pool layout inside SC2007_USB_DMA_BASE (64 KiB DRAM region) */
#define DMA_OFF_EVT_RING         0x0000ULL /* 4096 B, 4 KiB aligned */
#define DMA_OFF_EP0_TRB          0x1000ULL /* 64 B */
#define DMA_OFF_BULK_OUT_TRB     0x1040ULL /* 64 B */
#define DMA_OFF_BULK_IN_TRB      0x1080ULL /* 64 B */
#define DMA_OFF_INTR_IN_TRB      0x10C0ULL /* 64 B */
#define DMA_OFF_EP0_SETUP        0x1100ULL /* 64 B */
#define DMA_OFF_EP0_DATA         0x1200ULL /* 512 B */
#define DMA_OFF_BULK_OUT_BUF     0x1400ULL /* 1024 B */
#define DMA_OFF_BULK_IN_BUF      0x2000ULL /* 66048 B (64.5 KiB) single-TRB Bulk-IN buffer */
#define USB_BULK_IN_MAX          66048u    /* 129 * 512 B: fits 64 KiB NKNS frame in 1 TRB */

typedef struct {
    uint32_t bpl;
    uint32_t bph;
    uint32_t size;
    uint32_t ctrl;
} dwc3_trb_t;

typedef enum {
    EP0_ST_SETUP = 0,
    EP0_ST_DATA_IN,
    EP0_ST_DATA_OUT,
    EP0_ST_WAIT_STATUS2_IN,
    EP0_ST_WAIT_STATUS3_IN,
    EP0_ST_WAIT_STATUS3_OUT,
    EP0_ST_STATUS_IN,
    EP0_ST_STATUS_OUT,
} ep0_state_t;

#define CDC_RX_RING_SIZE 8192u
#define CDC_RX_RING_MASK (CDC_RX_RING_SIZE - 1u)

typedef struct {
    uint64_t    base;
    uint64_t    dma_base;
    uint32_t    snpsid;
    uint32_t    fault_trapped;
    bool        present;
    bool        configured;
    uint8_t     config_val;
    uint8_t     speed;
    uint8_t     usb0_orient;
    bool        tca_live;
    bool        crg_live;
    uint8_t     init_fail_code;
    uint32_t    bus_events;
    uint32_t    host_events;
    uint16_t    bulk_mps;
    uint8_t     ctrl_line_state;
    uint8_t     line_coding[7];

    uint32_t    evt_idx;
    ep0_state_t ep0_state;
    bool        ep0_setup_armed;
    uint8_t     ep0_rsc;
    uint8_t     ep0_active_phys;
    uint8_t     ep0_setup_pkt[8];
    uint32_t    ep0_data_len;
    bool        ep0_expect_line_coding;

    uint8_t     bulk_out_rsc;
    uint8_t     bulk_in_rsc;
    bool        bulk_out_armed;
    bool        bulk_in_busy;

    uint8_t     rx_ring[CDC_RX_RING_SIZE];
    uint32_t    rx_head;
    uint32_t    rx_tail;
} dwc3_state_t;

static dwc3_state_t g_usb;

/* --- USB 2.0 CDC-ACM Descriptors --- */
static const uint8_t g_dev_desc[18] = {
    18u, USB_DESC_DEVICE,
    0x00u, 0x02u,                                     /* bcdUSB = 2.00 */
    0x02u, 0x00u, 0x00u,                              /* Class = CDC, Sub/Proto = 0 */
    64u,                                              /* bMaxPacketSize0 */
    (uint8_t)(NKN_USB_VID & 0xFFu),
    (uint8_t)((NKN_USB_VID >> 8) & 0xFFu),
    (uint8_t)(NKN_USB_PID & 0xFFu),
    (uint8_t)((NKN_USB_PID >> 8) & 0xFFu),
    0x00u, 0x01u,                                     /* bcdDevice = 1.00 */
    1u, 2u, 3u,                                       /* iMfg, iProd, iSer */
    1u,                                               /* bNumConfigurations */
};

static const uint8_t g_dev_qual_desc[10] = {
    10u, USB_DESC_DEVICE_QUALIFIER,
    0x00u, 0x02u,
    0x02u, 0x00u, 0x00u,
    64u,
    1u, 0u,
};

static const uint8_t g_cfg_desc_tmpl[67] = {
    /* Configuration Descriptor (9B) */
    9u, USB_DESC_CONFIGURATION,
    67u, 0u,                                          /* wTotalLength = 67 */
    2u,                                               /* bNumInterfaces = 2 */
    1u,                                               /* bConfigurationValue */
    0u,                                               /* iConfiguration */
    0xC0u,                                            /* bmAttributes: self-powered */
    50u,                                              /* bMaxPower: 100 mA */

    /* Interface 0: CDC Control (9B) */
    9u, 0x04u,
    0u, 0u, 1u,                                       /* if=0, alt=0, 1 EP */
    0x02u, 0x02u, 0x01u,                              /* CDC / ACM / AT */
    0u,

    /* CDC Header Functional Descriptor (5B) */
    5u, 0x24u, 0x00u, 0x10u, 0x01u,                   /* CDC 1.10 */

    /* CDC Call Management Functional Descriptor (5B) */
    5u, 0x24u, 0x01u, 0x00u, 0x01u,                   /* data interface = 1 */

    /* CDC ACM Functional Descriptor (4B) */
    4u, 0x24u, 0x02u, 0x02u,                          /* supports line coding + control state */

    /* CDC Union Functional Descriptor (5B) */
    5u, 0x24u, 0x06u, 0x00u, 0x01u,                   /* master=0, slave=1 */

    /* Endpoint 0x83 Interrupt-IN (7B) */
    7u, 0x05u,
    NKN_USB_EP_INTR_IN, 0x03u,                        /* Interrupt */
    16u, 0u,                                          /* wMaxPacketSize = 16 */
    8u,                                               /* bInterval */

    /* Interface 1: CDC Data (9B) */
    9u, 0x04u,
    1u, 0u, 2u,                                       /* if=1, alt=0, 2 EPs */
    0x0Au, 0x00u, 0x00u,                              /* CDC Data */
    0u,

    /* Endpoint 0x81 Bulk-IN (7B) — offset 53..59, wMaxPacketSize at 57..58 */
    7u, 0x05u,
    NKN_USB_EP_BULK_IN, 0x02u,
    0x00u, 0x02u,                                     /* 512B (HS) */
    0u,

    /* Endpoint 0x02 Bulk-OUT (7B) — offset 60..66, wMaxPacketSize at 64..65 */
    7u, 0x05u,
    NKN_USB_EP_BULK_OUT, 0x02u,
    0x00u, 0x02u,                                     /* 512B (HS) */
    0u,
};

/* --- Cache Coherency & Low-Level DWC3 Helpers --- */

static uint64_t arch_sctlr_cur(void) {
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

static void dwc3_dma_sync(uint64_t addr, size_t len) {
    if ((arch_sctlr_cur() & (1ULL << 2)) != 0ULL) {
        uint64_t start = addr & ~63ULL;
        uint64_t end = (addr + (uint64_t)len + 63ULL) & ~63ULL;
        for (uint64_t p = start; p < end; p += 64ULL) {
            __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
        }
    }
    dsb_sy();
}

static inline uint32_t dwc3_rd(uint64_t off) {
    return mmio_read32(g_usb.base + off);
}

static inline void dwc3_wr(uint64_t off, uint32_t val) {
    mmio_write32(g_usb.base + off, val);
}

static bool dwc3_valid_snpsid(uint32_t id) {
    uint32_t hi = (id >> 16) & 0xFFFFu;
    /* Standard Synopsys core IDs: "U3" (0x5533), "31" (0x3331), "32" (0x3332) */
    return (hi == 0x5533u || hi == 0x3331u || hi == 0x3332u);
}

static int dwc3_depcmd(uint32_t ep, uint32_t cmd,
                       uint32_t par0, uint32_t par1, uint32_t par2,
                       uint32_t *out_cmd_reg) {
    /*
     * SC2007 silicon quirk (verified in Z8 v3.12 sec2 0x40c6ff04..0x40c70064):
     * temporarily clear GUSB2PHYCFG0.{SUSPHY,ENBLSLPM} around every DEPCMD,
     * and wake USB link from L1/U1/U2 before DEPCMD_STARTTRANSFER when running.
     */
    uint32_t saved_phy2 = dwc3_rd(DWC3_GUSB2PHYCFG0);
    if ((saved_phy2 & GUSB2PHYCFG_DEPCMD_CLR) != 0u) {
        dwc3_wr(DWC3_GUSB2PHYCFG0, saved_phy2 & ~GUSB2PHYCFG_DEPCMD_CLR);
    }

    if ((cmd & 0x0Fu) == DEPCMD_STARTTRANSFER) {
        uint32_t dctl = dwc3_rd(DWC3_DCTL);
        uint32_t lnkst = (dwc3_rd(DWC3_DSTS) >> 18) & 0x0Fu;
        if ((dctl & DCTL_RUN_STOP) != 0u && (lnkst == 1u || lnkst == 2u || lnkst == 3u)) {
            dwc3_wr(DWC3_DCTL, (dctl & 0xDFFF1E1Eu) | 0x00000100u);
        }
    }

    dwc3_wr(DWC3_DEPCMDPAR2(ep), par2);
    dwc3_wr(DWC3_DEPCMDPAR1(ep), par1);
    dwc3_wr(DWC3_DEPCMDPAR0(ep), par0);
    dwc3_wr(DWC3_DEPCMD(ep), cmd | DEPCMD_CMDACT);

    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 10ULL; /* 100 ms */
    uint32_t spins = 0u;
    int rc = NKNS_ERR_IO;
    for (;;) {
        uint32_t v = dwc3_rd(DWC3_DEPCMD(ep));
        if ((v & DEPCMD_CMDACT) == 0u) {
            if (out_cmd_reg) {
                *out_cmd_reg = v;
            }
            rc = (((v >> 12) & 0xFu) == 0u) ? NKNS_OK : NKNS_ERR_IO;
            break;
        }
        if ((arch_cntpct() - start) > limit || ++spins > 50000u) {
            break;
        }
        delay_us(2);
    }

    if ((saved_phy2 & GUSB2PHYCFG_DEPCMD_CLR) != 0u) {
        dwc3_wr(DWC3_GUSB2PHYCFG0, saved_phy2);
    }
    return rc;
}

static int dwc3_config_ep(uint32_t phys_ep, uint32_t ep_type,
                          uint32_t mps, uint32_t tx_fifo, uint32_t action) {
    uint32_t par0 = action
                  | (ep_type << DEPCFG_EPTYPE_SHIFT)
                  | ((mps & 0x7FFu) << DEPCFG_MPS_SHIFT)
                  | ((tx_fifo & 0x1Fu) << DEPCFG_FIFONUM_SHIFT);
    uint32_t par1 = DEPCFG_XFER_CMPL_EN
                  | ((phys_ep & 0x1Fu) << DEPCFG_EPNUM_SHIFT);
    if (phys_ep <= PHYS_EP0_IN) {
        par1 |= DEPCFG_XFER_NRDY_EN;
    } else if (ep_type == DEPCFG_EPTYPE_INTR) {
        par1 |= (7u << 16); /* bInterval_m1 = 7 (matches descriptor bInterval=8) */
    }

    int rc = dwc3_depcmd(phys_ep, DEPCMD_SETEPCONFIG, par0, par1, 0u, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }
    if (action == DEPCFG_ACTION_INIT) {
        rc = dwc3_depcmd(phys_ep, DEPCMD_SETTRANSFRES, 1u, 1u, 1u, NULL);
    }
    return rc;
}

static int dwc3_submit_trb(uint32_t phys_ep, uint64_t trb_addr,
                           uint64_t buf_addr, uint32_t len, uint32_t trb_ctrl,
                           uint8_t *out_rsc) {
    volatile dwc3_trb_t *trb = (volatile dwc3_trb_t *)trb_addr;
    trb->bpl  = (uint32_t)(buf_addr & 0xFFFFFFFFu);
    trb->bph  = (uint32_t)(buf_addr >> 32);
    trb->size = len & 0x00FFFFFFu;
    trb->ctrl = trb_ctrl | TRB_CTRL_HWO;
    dwc3_dma_sync(trb_addr, sizeof(dwc3_trb_t));
    if (len > 0u) {
        dwc3_dma_sync(buf_addr, len);
    }

    uint32_t cmd_reg = 0;
    int rc = dwc3_depcmd(phys_ep, DEPCMD_STARTTRANSFER,
                         (uint32_t)(trb_addr >> 32),
                         (uint32_t)(trb_addr & 0xFFFFFFFFu),
                         0u, &cmd_reg);
    if (rc == NKNS_OK && out_rsc) {
        *out_rsc = (uint8_t)((cmd_reg >> DEPCMD_PARAM_SHIFT) & DEPCMD_RSCIDX_MASK);
    }
    return rc;
}

static void dwc3_end_xfer(uint32_t phys_ep, uint8_t rsc) {
    if (rsc == 0u) {
        return;
    }
    uint32_t cmd = DEPCMD_ENDTRANSFER | DEPCMD_HIPRI_FORCERM
                 | ((uint32_t)(rsc & DEPCMD_RSCIDX_MASK) << DEPCMD_PARAM_SHIFT);
    (void)dwc3_depcmd(phys_ep, cmd, 0u, 0u, 0u, NULL);
    /* Synopsys DWC3 §8.2.5: wait >=100 us after ENDTRANSFER (CmdIOC=0) before CLEARSTALL/START. */
    delay_us(1000);
}

/* --- EP0 & Bulk Queue Helpers --- */

static void dwc3_arm_ep0_setup(void) {
    if (g_usb.ep0_setup_armed) {
        return;
    }
    g_usb.ep0_state = EP0_ST_SETUP;
    g_usb.ep0_expect_line_coding = false;
    uint8_t rsc = 0u;
    if (dwc3_submit_trb(PHYS_EP0_OUT,
                        g_usb.dma_base + DMA_OFF_EP0_TRB,
                        g_usb.dma_base + DMA_OFF_EP0_SETUP,
                        8u,
                        TRB_CTL_CTRL_SETUP | TRB_CTRL_LST | TRB_CTRL_IOC,
                        &rsc) == NKNS_OK) {
        g_usb.ep0_setup_armed = true;
        g_usb.ep0_rsc = rsc;
        g_usb.ep0_active_phys = PHYS_EP0_OUT;
    }
}

static void dwc3_ep0_stall(void) {
    g_usb.ep0_setup_armed = false;
    g_usb.ep0_rsc = 0u;
    (void)dwc3_depcmd(PHYS_EP0_OUT, DEPCMD_SETSTALL, 0u, 0u, 0u, NULL);
    dwc3_arm_ep0_setup();
}

static void dwc3_ep0_start_status(bool dir_in, bool three_stage) {
    uint32_t ep = dir_in ? PHYS_EP0_IN : PHYS_EP0_OUT;
    uint32_t ctl = three_stage ? TRB_CTL_CTRL_STATUS3 : TRB_CTL_CTRL_STATUS2;
    g_usb.ep0_state = dir_in ? EP0_ST_STATUS_IN : EP0_ST_STATUS_OUT;
    uint8_t rsc = 0u;
    (void)dwc3_submit_trb(ep,
                          g_usb.dma_base + DMA_OFF_EP0_TRB,
                          g_usb.dma_base + DMA_OFF_EP0_DATA,
                          0u,
                          ctl | TRB_CTRL_LST | TRB_CTRL_IOC,
                          &rsc);
    g_usb.ep0_rsc = rsc;
    g_usb.ep0_active_phys = (uint8_t)ep;
}

static void dwc3_ep0_send_data(const uint8_t *src, uint32_t len, uint16_t wlen) {
    if (len > (uint32_t)wlen) {
        len = (uint32_t)wlen;
    }
    if (len > 512u) {
        len = 512u;
    }
    uint8_t *dma_data = (uint8_t *)(g_usb.dma_base + DMA_OFF_EP0_DATA);
    if (len > 0u && src) {
        kmemcpy(dma_data, src, len);
    }
    g_usb.ep0_data_len = len;
    g_usb.ep0_state = EP0_ST_DATA_IN;
    uint8_t rsc = 0u;
    (void)dwc3_submit_trb(PHYS_EP0_IN,
                          g_usb.dma_base + DMA_OFF_EP0_TRB,
                          g_usb.dma_base + DMA_OFF_EP0_DATA,
                          len,
                          TRB_CTL_CTRL_DATA | TRB_CTRL_LST | TRB_CTRL_IOC,
                          &rsc);
    g_usb.ep0_rsc = rsc;
    g_usb.ep0_active_phys = PHYS_EP0_IN;
}

static void dwc3_ep0_recv_data(uint32_t len) {
    if (len > 512u) {
        len = 512u;
    }
    /*
     * Synopsys DWC3 hardware requirement (§8.2.3.3): OUT transfer TRB length
     * MUST be an integer multiple of EP0 MaxPacketSize (64 B). Submitting 7 B
     * for CDC SET_LINE_CODING causes DWC3 to hang macOS TIOCSETA/open().
     */
    uint32_t trb_len = (len + 63u) & ~63u;
    if (trb_len == 0u) {
        trb_len = 64u;
    }
    g_usb.ep0_data_len = len;
    g_usb.ep0_state = EP0_ST_DATA_OUT;
    uint8_t rsc = 0u;
    (void)dwc3_submit_trb(PHYS_EP0_OUT,
                          g_usb.dma_base + DMA_OFF_EP0_TRB,
                          g_usb.dma_base + DMA_OFF_EP0_DATA,
                          trb_len,
                          TRB_CTL_CTRL_DATA | TRB_CTRL_LST | TRB_CTRL_IOC | TRB_CTRL_ISP_IMI,
                          &rsc);
    g_usb.ep0_rsc = rsc;
    g_usb.ep0_active_phys = PHYS_EP0_OUT;
}

static void dwc3_arm_bulk_out(void) {
    if (!g_usb.configured || g_usb.bulk_out_armed) {
        return;
    }
    uint32_t mps = g_usb.bulk_mps ? (uint32_t)g_usb.bulk_mps : 512u;
    if (dwc3_submit_trb(PHYS_EP_BULK_OUT,
                        g_usb.dma_base + DMA_OFF_BULK_OUT_TRB,
                        g_usb.dma_base + DMA_OFF_BULK_OUT_BUF,
                        mps,
                        TRB_CTL_NORMAL | TRB_CTRL_LST | TRB_CTRL_IOC | TRB_CTRL_ISP_IMI,
                        &g_usb.bulk_out_rsc) == NKNS_OK) {
        g_usb.bulk_out_armed = true;
    }
}

static void dwc3_disable_data_eps(void) {
    if (g_usb.bulk_out_armed) {
        dwc3_end_xfer(PHYS_EP_BULK_OUT, g_usb.bulk_out_rsc);
        g_usb.bulk_out_armed = false;
        g_usb.bulk_out_rsc = 0u;
    }
    if (g_usb.bulk_in_busy) {
        dwc3_end_xfer(PHYS_EP_BULK_IN, g_usb.bulk_in_rsc);
        g_usb.bulk_in_busy = false;
        g_usb.bulk_in_rsc = 0u;
    }
    dwc3_wr(DWC3_DALEPENA, (1u << PHYS_EP0_OUT) | (1u << PHYS_EP0_IN));
    g_usb.configured = false;
    g_usb.config_val = 0u;
}

static int dwc3_enable_data_eps(void) {
    uint32_t mps = g_usb.bulk_mps ? (uint32_t)g_usb.bulk_mps : 512u;

    /* DEPSTARTCFG with XferRscIdx = 2 before configuring non-EP0 endpoints */
    int rc = dwc3_depcmd(PHYS_EP0_OUT,
                         DEPCMD_STARTCFG | (2u << DEPCMD_PARAM_SHIFT),
                         0u, 0u, 0u, NULL);
    if (rc != NKNS_OK) return rc;

    rc = dwc3_config_ep(PHYS_EP_BULK_IN, DEPCFG_EPTYPE_BULK, mps, 1u, DEPCFG_ACTION_INIT);
    if (rc != NKNS_OK) return rc;
    rc = dwc3_config_ep(PHYS_EP_BULK_OUT, DEPCFG_EPTYPE_BULK, mps, 0u, DEPCFG_ACTION_INIT);
    if (rc != NKNS_OK) return rc;
    rc = dwc3_config_ep(PHYS_EP_INTR_IN, DEPCFG_EPTYPE_INTR, 16u, 2u, DEPCFG_ACTION_INIT);
    if (rc != NKNS_OK) return rc;

    dwc3_wr(DWC3_DALEPENA,
            (1u << PHYS_EP0_OUT) | (1u << PHYS_EP0_IN) |
            (1u << PHYS_EP_BULK_IN) | (1u << PHYS_EP_BULK_OUT) |
            (1u << PHYS_EP_INTR_IN));

    g_usb.configured = true;
    g_usb.config_val = 1u;
    g_usb.bulk_out_armed = false;
    g_usb.bulk_in_busy = false;
    dwc3_arm_bulk_out();
    return NKNS_OK;
}

static uint32_t build_string_desc(uint8_t idx, uint8_t *out, uint32_t cap) {
    if (cap < 4u) return 0u;
    if (idx == 0u) {
        out[0] = 4u;
        out[1] = USB_DESC_STRING;
        out[2] = 0x09u; /* en-US (0x0409) */
        out[3] = 0x04u;
        return 4u;
    }
    const char *s = NULL;
    if (idx == 1u) {
        s = "nknopen";
    } else if (idx == 2u) {
        s = "nknopen SAPP";
    } else if (idx == 3u) {
        s = "NKNBOOT-" NKN_MODEL_NAME;
    } else {
        return 0u;
    }

    size_t slen = kstrlen(s);
    uint32_t total = (uint32_t)(2u + slen * 2u);
    if (total > cap || total > 254u) {
        return 0u;
    }
    out[0] = (uint8_t)total;
    out[1] = USB_DESC_STRING;
    for (size_t i = 0; i < slen; i++) {
        out[2u + i * 2u]     = (uint8_t)s[i];
        out[2u + i * 2u + 1] = 0u;
    }
    return total;
}

static void dwc3_handle_setup(void) {
    uint64_t setup_addr = g_usb.dma_base + DMA_OFF_EP0_SETUP;
    dwc3_dma_sync(setup_addr, 8u);
    kmemcpy(g_usb.ep0_setup_pkt, (const void *)setup_addr, 8u);

    uint8_t  bmReqType = g_usb.ep0_setup_pkt[0];
    uint8_t  bRequest  = g_usb.ep0_setup_pkt[1];
    uint16_t wValue    = rd_le16(g_usb.ep0_setup_pkt + 2);
    uint16_t wIndex    = rd_le16(g_usb.ep0_setup_pkt + 4);
    uint16_t wLength   = rd_le16(g_usb.ep0_setup_pkt + 6);
    uint8_t  req_type  = bmReqType & 0x60u;

    /* Standard USB Device/Interface/Endpoint Requests */
    if (req_type == 0x00u) {
        switch (bRequest) {
        case USB_REQ_GET_STATUS: {
            uint8_t st[2] = { 0u, 0u };
            if ((bmReqType & 0x1Fu) == 0u) {
                st[0] = 0x01u; /* Self-powered */
            }
            dwc3_ep0_send_data(st, 2u, wLength);
            return;
        }
        case USB_REQ_CLEAR_FEATURE:
        case USB_REQ_SET_FEATURE: {
            if ((bmReqType & 0x1Fu) == 0x02u && wValue == 0u) {
                uint32_t ep_num = (uint32_t)(wIndex & 0x0Fu);
                uint32_t dir_in = (wIndex & 0x80u) ? 1u : 0u;
                uint32_t phys = (ep_num << 1) | dir_in;
                if (phys == PHYS_EP_BULK_IN || phys == PHYS_EP_BULK_OUT || phys == PHYS_EP_INTR_IN) {
                    if (bRequest == USB_REQ_CLEAR_FEATURE) {
                        if (phys == PHYS_EP_BULK_OUT && g_usb.bulk_out_armed) {
                            dwc3_end_xfer(PHYS_EP_BULK_OUT, g_usb.bulk_out_rsc);
                            g_usb.bulk_out_armed = false;
                            g_usb.bulk_out_rsc = 0u;
                        } else if (phys == PHYS_EP_BULK_IN && g_usb.bulk_in_busy) {
                            dwc3_end_xfer(PHYS_EP_BULK_IN, g_usb.bulk_in_rsc);
                            g_usb.bulk_in_busy = false;
                            g_usb.bulk_in_rsc = 0u;
                        }
                    }
                    (void)dwc3_depcmd(phys,
                                      (bRequest == USB_REQ_SET_FEATURE) ? DEPCMD_SETSTALL : DEPCMD_CLEARSTALL,
                                      0u, 0u, 0u, NULL);
                    if (bRequest == USB_REQ_CLEAR_FEATURE && phys == PHYS_EP_BULK_OUT && g_usb.configured) {
                        dwc3_arm_bulk_out();
                    }
                }
            }
            /* Wait for DWC3 XferNotReady(CONTROL_STATUS) before issuing STATUS2 TRB. */
            g_usb.ep0_state = EP0_ST_WAIT_STATUS2_IN;
            return;
        }
        case USB_REQ_SET_ADDRESS: {
            uint32_t dcfg = dwc3_rd(DWC3_DCFG);
            dcfg = (dcfg & ~DCFG_DEVADDR_MASK) | (((uint32_t)wValue & 0x7Fu) << DCFG_DEVADDR_SHIFT);
            dwc3_wr(DWC3_DCFG, dcfg);
            g_usb.ep0_state = EP0_ST_WAIT_STATUS2_IN;
            return;
        }
        case USB_REQ_GET_DESCRIPTOR: {
            uint8_t dtype = (uint8_t)(wValue >> 8);
            uint8_t didx  = (uint8_t)(wValue & 0xFFu);
            if (dtype == USB_DESC_DEVICE) {
                dwc3_ep0_send_data(g_dev_desc, sizeof(g_dev_desc), wLength);
                return;
            }
            if (dtype == USB_DESC_CONFIGURATION || dtype == USB_DESC_OTHER_SPEED_CFG) {
                uint8_t cfg[sizeof(g_cfg_desc_tmpl)];
                kmemcpy(cfg, g_cfg_desc_tmpl, sizeof(cfg));
                uint16_t mps = g_usb.bulk_mps ? g_usb.bulk_mps : 512u;
                if (dtype == USB_DESC_OTHER_SPEED_CFG) {
                    cfg[1] = USB_DESC_OTHER_SPEED_CFG;
                    mps = (mps == 512u) ? 64u : 512u;
                }
                wr_le16(cfg + 57, mps); /* EP 0x81 Bulk-IN wMaxPacketSize */
                wr_le16(cfg + 64, mps); /* EP 0x02 Bulk-OUT wMaxPacketSize */
                dwc3_ep0_send_data(cfg, sizeof(cfg), wLength);
                return;
            }
            if (dtype == USB_DESC_DEVICE_QUALIFIER) {
                dwc3_ep0_send_data(g_dev_qual_desc, sizeof(g_dev_qual_desc), wLength);
                return;
            }
            if (dtype == USB_DESC_STRING) {
                uint8_t sbuf[128];
                uint32_t slen = build_string_desc(didx, sbuf, sizeof(sbuf));
                if (slen > 0u) {
                    dwc3_ep0_send_data(sbuf, slen, wLength);
                    return;
                }
            }
            dwc3_ep0_stall();
            return;
        }
        case USB_REQ_GET_CONFIGURATION: {
            uint8_t c = g_usb.config_val;
            dwc3_ep0_send_data(&c, 1u, wLength);
            return;
        }
        case USB_REQ_SET_CONFIGURATION: {
            uint8_t cfgv = (uint8_t)(wValue & 0xFFu);
            if (cfgv == 0u) {
                dwc3_disable_data_eps();
                g_usb.ep0_state = EP0_ST_WAIT_STATUS2_IN;
                return;
            }
            if (cfgv == 1u) {
                if (g_usb.configured) {
                    dwc3_disable_data_eps();
                }
                if (dwc3_enable_data_eps() == NKNS_OK) {
                    g_usb.ep0_state = EP0_ST_WAIT_STATUS2_IN;
                    return;
                }
            }
            dwc3_ep0_stall();
            return;
        }
        case USB_REQ_GET_INTERFACE: {
            uint8_t alt = 0u;
            dwc3_ep0_send_data(&alt, 1u, wLength);
            return;
        }
        case USB_REQ_SET_INTERFACE: {
            if ((wValue & 0xFFu) == 0u) {
                if (g_usb.configured) {
                    if ((wIndex & 0xFFu) == 1u) {
                        if (g_usb.bulk_out_armed) {
                            dwc3_end_xfer(PHYS_EP_BULK_OUT, g_usb.bulk_out_rsc);
                            g_usb.bulk_out_armed = false;
                            g_usb.bulk_out_rsc = 0u;
                        }
                        if (g_usb.bulk_in_busy) {
                            dwc3_end_xfer(PHYS_EP_BULK_IN, g_usb.bulk_in_rsc);
                            g_usb.bulk_in_busy = false;
                            g_usb.bulk_in_rsc = 0u;
                        }
                        (void)dwc3_depcmd(PHYS_EP_BULK_IN, DEPCMD_CLEARSTALL, 0u, 0u, 0u, NULL);
                        (void)dwc3_depcmd(PHYS_EP_BULK_OUT, DEPCMD_CLEARSTALL, 0u, 0u, 0u, NULL);
                        dwc3_arm_bulk_out();
                    } else if ((wIndex & 0xFFu) == 0u) {
                        (void)dwc3_depcmd(PHYS_EP_INTR_IN, DEPCMD_CLEARSTALL, 0u, 0u, 0u, NULL);
                    }
                }
                g_usb.ep0_state = EP0_ST_WAIT_STATUS2_IN;
                return;
            }
            dwc3_ep0_stall();
            return;
        }
        default:
            dwc3_ep0_stall();
            return;
        }
    }

    /* CDC-ACM Class-Specific Requests (bmRequestType type == 0x20) */
    if (req_type == 0x20u) {
        switch (bRequest) {
        case CDC_REQ_SET_LINE_CODING:
            if (wLength == 7u) {
                g_usb.ep0_expect_line_coding = true;
                dwc3_ep0_recv_data(7u);
                return;
            }
            dwc3_ep0_stall();
            return;
        case CDC_REQ_GET_LINE_CODING:
            dwc3_ep0_send_data(g_usb.line_coding, 7u, wLength);
            return;
        case CDC_REQ_SET_CONTROL_LINE_STATE:
            g_usb.ctrl_line_state = (uint8_t)(wValue & 0x03u); /* bit0=DTR, bit1=RTS */
            g_usb.ep0_state = EP0_ST_WAIT_STATUS2_IN;
            return;
        case CDC_REQ_SEND_BREAK:
            g_usb.ep0_state = EP0_ST_WAIT_STATUS2_IN;
            return;
        default:
            dwc3_ep0_stall();
            return;
        }
    }

    dwc3_ep0_stall();
}

static void dwc3_handle_ep0_event(uint32_t phys_ep, uint32_t evt_type, uint32_t evt_status) {
    g_usb.host_events++;
    if (evt_type == EVT_EP_XFERCOMPLETE) {
        g_usb.ep0_rsc = 0u;
        if (g_usb.ep0_state == EP0_ST_SETUP && phys_ep == PHYS_EP0_OUT) {
            g_usb.ep0_setup_armed = false;
            dwc3_handle_setup();
        } else if (g_usb.ep0_state == EP0_ST_DATA_IN && phys_ep == PHYS_EP0_IN) {
            g_usb.ep0_state = EP0_ST_WAIT_STATUS3_OUT;
        } else if (g_usb.ep0_state == EP0_ST_DATA_OUT && phys_ep == PHYS_EP0_OUT) {
            if (g_usb.ep0_expect_line_coding) {
                uint64_t data_addr = g_usb.dma_base + DMA_OFF_EP0_DATA;
                dwc3_dma_sync(data_addr, 64u);
                kmemcpy(g_usb.line_coding, (const void *)data_addr, 7u);
                g_usb.ep0_expect_line_coding = false;
            }
            g_usb.ep0_state = EP0_ST_WAIT_STATUS3_IN;
        } else if ((g_usb.ep0_state == EP0_ST_STATUS_IN && phys_ep == PHYS_EP0_IN) ||
                   (g_usb.ep0_state == EP0_ST_STATUS_OUT && phys_ep == PHYS_EP0_OUT)) {
            dwc3_arm_ep0_setup();
        }
        return;
    }

    if (evt_type == EVT_EP_XFERNOTREADY && (evt_status & 0x03u) == DEPEVT_STATUS_CONTROL_STATUS) {
        if (g_usb.ep0_state == EP0_ST_WAIT_STATUS2_IN && phys_ep == PHYS_EP0_IN) {
            dwc3_ep0_start_status(true, false);
        } else if (g_usb.ep0_state == EP0_ST_WAIT_STATUS3_IN && phys_ep == PHYS_EP0_IN) {
            dwc3_ep0_start_status(true, true);
        } else if (g_usb.ep0_state == EP0_ST_WAIT_STATUS3_OUT && phys_ep == PHYS_EP0_OUT) {
            dwc3_ep0_start_status(false, true);
        }
    }
}

static void dwc3_handle_bulk_out_done(void) {
    uint64_t trb_addr = g_usb.dma_base + DMA_OFF_BULK_OUT_TRB;
    uint64_t buf_addr = g_usb.dma_base + DMA_OFF_BULK_OUT_BUF;
    dwc3_dma_sync(trb_addr, sizeof(dwc3_trb_t));
    volatile dwc3_trb_t *trb = (volatile dwc3_trb_t *)trb_addr;

    uint32_t mps = g_usb.bulk_mps ? (uint32_t)g_usb.bulk_mps : 512u;
    uint32_t rem = trb->size & 0x00FFFFFFu;
    uint32_t got = (rem <= mps) ? (mps - rem) : 0u;

    g_usb.bulk_out_armed = false;
    g_usb.bulk_out_rsc = 0u;

    if (got > 0u) {
        dwc3_dma_sync(buf_addr, got);
        const uint8_t *src = (const uint8_t *)buf_addr;
        for (uint32_t i = 0; i < got; i++) {
            uint32_t next_head = (g_usb.rx_head + 1u) & CDC_RX_RING_MASK;
            if (next_head == g_usb.rx_tail) {
                break; /* ring full */
            }
            g_usb.rx_ring[g_usb.rx_head] = src[i];
            g_usb.rx_head = next_head;
        }
    }

    /* Immediately re-arm Bulk-OUT if ring has room for at least one packet. */
    uint32_t used = (g_usb.rx_head - g_usb.rx_tail) & CDC_RX_RING_MASK;
    if ((CDC_RX_RING_SIZE - 1u - used) >= mps) {
        dwc3_arm_bulk_out();
    }
}

static void dwc3_handle_device_event(uint32_t evt_type) {
    if (evt_type == EVT_DEV_USBRST) {
        g_usb.host_events++;
        /* Clear PHY suspend bits during USB reset (sec2 0x40c6e0a8). */
        dwc3_wr(DWC3_GUSB2PHYCFG0, dwc3_rd(DWC3_GUSB2PHYCFG0) & ~GUSB2PHYCFG_SUSPHY);
        dwc3_wr(DWC3_GUSB3PIPECTL0, dwc3_rd(DWC3_GUSB3PIPECTL0) & ~GUSB3PIPECTL_SUSPHY);

        dwc3_disable_data_eps();
        uint32_t dcfg = dwc3_rd(DWC3_DCFG);
        dwc3_wr(DWC3_DCFG, dcfg & ~DCFG_DEVADDR_MASK);
        g_usb.ctrl_line_state = 0u;
        g_usb.rx_head = 0u;
        g_usb.rx_tail = 0u;

        /* Cancel non-SETUP in-flight EP0 transfer; never double-arm SETUP TRB! */
        if (g_usb.ep0_state != EP0_ST_SETUP) {
            if (g_usb.ep0_rsc != 0u) {
                dwc3_end_xfer(g_usb.ep0_active_phys, g_usb.ep0_rsc);
                g_usb.ep0_rsc = 0u;
            }
            g_usb.ep0_setup_armed = false;
        }
        dwc3_arm_ep0_setup();
    } else if (evt_type == EVT_DEV_CONNECTDONE) {
        g_usb.host_events++;
        uint32_t dsts = dwc3_rd(DWC3_DSTS);
        g_usb.speed = (uint8_t)(dsts & DSTS_CONNECTSPD_MASK);
        uint32_t ep0_mps = 64u;
        if (g_usb.speed == DCFG_SPEED_SS) {
            ep0_mps = 512u;
            g_usb.bulk_mps = 512u;
        } else if (g_usb.speed == DCFG_SPEED_HS) {
            ep0_mps = 64u;
            g_usb.bulk_mps = 512u;
        } else {
            ep0_mps = 64u;
            g_usb.bulk_mps = 64u;
        }
        (void)dwc3_config_ep(PHYS_EP0_OUT, DEPCFG_EPTYPE_CTRL, ep0_mps, 0u, DEPCFG_ACTION_MODIFY);
        (void)dwc3_config_ep(PHYS_EP0_IN,  DEPCFG_EPTYPE_CTRL, ep0_mps, 0u, DEPCFG_ACTION_MODIFY);
        /* Suspend unused PHY matching sec2 0x40c6e310 (USB3 PHY off when HS/FS). */
        if (g_usb.speed == DCFG_SPEED_SS) {
            dwc3_wr(DWC3_GUSB2PHYCFG0, dwc3_rd(DWC3_GUSB2PHYCFG0) | GUSB2PHYCFG_SUSPHY);
        } else {
            dwc3_wr(DWC3_GUSB3PIPECTL0, dwc3_rd(DWC3_GUSB3PIPECTL0) | GUSB3PIPECTL_SUSPHY);
        }
    } else if (evt_type == EVT_DEV_DISCONN) {
        dwc3_disable_data_eps();
        g_usb.ctrl_line_state = 0u;
    }
}

/*
 * SC2007 cold-boot USB0 platform bring-up verified from Nikon Z8 v3.12 sec2
 * (0x40c6cc78, 0x40c6c864, 0x40c70f88, 0x40c70fec, 0x40c710c4, 0x40c711cc)
 * and xhci_plat_hcd.ko (sym.xhci_sc2007_init_quirk):
 *   1. CRG USB0 clock pulse/enable (0x0D15_20AC: clk_id 0x2a stop->enable 0x2000)
 *   2. EXS USB0/bus bridge registers EXS[4..7] (0x17A0_0010..001C, sec2 0x40c6cc78)
 *   3. EXS USB0 reset assert -> Device IOCNT (0x00120030) -> reset release (0xE -> 0xF) -> IOCNT |= 3
 *   4. Type-C Assist (TCA 0x17A4_0000): Device GCFG, VBUS_CTRL=0x35, orientation TCPC
 *   5. USB0_SUBSYS PHY un-isolate (0x17A2_0010 &= ~0x3C000)
 * Note: Never probes unclocked USB1_PHY (0x17A6_0000) when bringing up USB0.
 * Every MMIO block is probe_read32-guarded so QEMU stubs incur zero faults or delays.
 */
static void sc2007_usb0_platform_init(void) {
    uint32_t v = 0u;
    fault_info_t fi;

    /* 1. Enable CRG USB0 clock (clk_id 0x2a: WE=bit13, GATE=bit12=0 -> 0x2000).
     * Note: On real Z 8 silicon, 0x0D15_20AC reads back 0x00000000 while
     * 0x0D15_20A0 (SC2007_CRG_CLK_SDHCI) reads non-zero (e.g. 0x00040005). */
    if (probe_read32(SC2007_CRG_CLK_SDHCI, &v, &fi) == 0 && v != 0u) {
        g_usb.crg_live = true;
    }
    if (probe_read32(SC2007_CRG_CLK_USB, &v, &fi) == 0) {
        if (v != 0u) {
            g_usb.crg_live = true;
        }
        mmio_write32(SC2007_CRG_CLK_USB, 0x00003000u);
        delay_us(20);
        mmio_write32(SC2007_CRG_CLK_USB, 0x00002000u);
        delay_us(100);
        if (mmio_read32(SC2007_CRG_CLK_USB) != 0u) {
            g_usb.crg_live = true;
        }
    }

    /* 2. EXS USB0 bus-bridge enable (EXS[4..7], sec2 0x40c6cc78). */
    if (probe_read32(SC2007_EXS_BASE + 0x10ULL, &v, &fi) == 0) {
        mmio_write32(SC2007_EXS_BASE + 0x10ULL, v | 0x00000001u);
        uint32_t e5 = mmio_read32(SC2007_EXS_BASE + 0x14ULL);
        mmio_write32(SC2007_EXS_BASE + 0x14ULL, (e5 & 0xFFFFFCFFu) | 0x01000000u);
        uint32_t e6 = mmio_read32(SC2007_EXS_BASE + 0x18ULL);
        mmio_write32(SC2007_EXS_BASE + 0x18ULL, e6 | 0x00000001u);
        uint32_t e7 = mmio_read32(SC2007_EXS_BASE + 0x1CULL);
        mmio_write32(SC2007_EXS_BASE + 0x1CULL, (e7 & 0xFFFFFCFFu) | 0x01000000u);
    }

    /* 3. Assert USB0 EXS resets (0x40c70f88), then Device IOCNT & reset release (0x40c70fec). */
    if (probe_read32(SC2007_EXS_USB0_RST, &v, &fi) == 0 &&
        probe_read32(SC2007_EXS_USB0_IOCNT, &v, &fi) == 0) {
        mmio_write32(SC2007_EXS_USB0_RST, mmio_read32(SC2007_EXS_USB0_RST) & ~0x0000000Fu);
        delay_us(100);
        mmio_write32(SC2007_EXS_USB0_IOCNT, 0x00120030u);
        mmio_write32(SC2007_EXS_USB0_RST, mmio_read32(SC2007_EXS_USB0_RST) | 0x0000000Eu);
        mmio_write32(SC2007_EXS_USB0_RST, mmio_read32(SC2007_EXS_USB0_RST) | 0x00000001u);
        mmio_write32(SC2007_EXS_USB0_IOCNT, mmio_read32(SC2007_EXS_USB0_IOCNT) | 0x00000003u);
    }

    /* 4. Type-C Assist (TCA, 0x17A4_0000) Device mode, VBUS=0x35, and orientation sense. */
    uint32_t orient = 0u;
    if (probe_read32(SC2007_USB0_MUX_GPIO, &v, &fi) == 0) {
        if (probe_read32(SC2007_USB0_MUX_DDR, &v, &fi) == 0) {
            mmio_write32(SC2007_USB0_MUX_DDR, 0x00800000u);  /* bit 7 = input */
        }
        if (probe_read32(SC2007_USB0_MUX_EPCR, &v, &fi) == 0) {
            mmio_write32(SC2007_USB0_MUX_EPCR, 0x00800000u); /* bit 7 = GPIO */
        }
        uint32_t mux = mmio_read32(SC2007_USB0_MUX_GPIO);
        orient = ((mux & (1u << 7)) == 0u) ? 1u : 0u;
        g_usb.usb0_orient = (uint8_t)orient;
    }

    if (probe_read32(SC2007_USB0_TCA_BASE + TCA_GCFG, &v, &fi) == 0) {
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_GCFG, v | 0x00000010u);
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_CLK_RST, 0x00016E36u);
        uint32_t tca_live = mmio_read32(SC2007_USB0_TCA_BASE + TCA_CLK_RST);
        g_usb.tca_live = (tca_live != 0u);

        uint32_t gcfg = mmio_read32(SC2007_USB0_TCA_BASE + TCA_GCFG);
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_GCFG, (gcfg & ~0x00000002u) | 0x00000011u);
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_VBUS_CTRL, 0x00000035u);
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_INTR_STS, 0x0000FFFFu);
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_INTR_EN,
                     mmio_read32(SC2007_USB0_TCA_BASE + TCA_INTR_EN) | 0x00000003u);

        if (tca_live != 0u) {
            delay_us(10000); /* 10 ms per sec2 0x40c7113c */
        }
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_INTR_STS,
                     mmio_read32(SC2007_USB0_TCA_BASE + TCA_INTR_STS) | 0x00000003u);
        uint32_t tcpc = mmio_read32(SC2007_USB0_TCA_BASE + TCA_TCPC);
        uint32_t tcpc_val = orient ? 0x15u : 0x11u;
        mmio_write32(SC2007_USB0_TCA_BASE + TCA_TCPC, (tcpc & ~0x0000001Fu) | tcpc_val);

        if (tca_live != 0u) {
            uint64_t t0 = arch_cntpct();
            uint64_t tlim = arch_cntfrq(); /* 1000 ms */
            uint32_t spins = 0u;
            while ((arch_cntpct() - t0) < tlim && ++spins < 10000u) {
                uint32_t sts = mmio_read32(SC2007_USB0_TCA_BASE + TCA_INTR_STS);
                if (sts != 0u) {
                    mmio_write32(SC2007_USB0_TCA_BASE + TCA_INTR_STS, sts);
                    break;
                }
                delay_us(100);
            }
            mmio_write32(SC2007_USB0_TCA_BASE + TCA_INTR_EN, 0u);
        }
    }

    /* 5. Un-isolate USB0 PHY in USB0_SUBSYS (sec2 0x40c711cc). */
    if (probe_read32(SC2007_USB0_SUBSYS + USB_SUBSYS_ISOLATION, &v, &fi) == 0) {
        mmio_write32(SC2007_USB0_SUBSYS + USB_SUBSYS_ISOLATION, v & ~USB_SUBSYS_ISO_MASK);
    }
}

static void sc2007_usb1_platform_init(void) {
    uint32_t v = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_CRG_CLK_SDHCI, &v, &fi) == 0 && v != 0u) {
        g_usb.crg_live = true;
    }
    if (probe_read32(SC2007_CRG_CLK_USB, &v, &fi) == 0) {
        if (v != 0u) {
            g_usb.crg_live = true;
        }
        mmio_write32(SC2007_CRG_CLK_USB, 0x00008000u); /* clk_id 0x2b = USB1 */
        delay_us(100);
        if (mmio_read32(SC2007_CRG_CLK_USB) != 0u) {
            g_usb.crg_live = true;
        }
    }
    if (probe_read32(SC2007_EXS_USB1_RST, &v, &fi) == 0 &&
        probe_read32(SC2007_EXS_USB1_IOCNT, &v, &fi) == 0) {
        mmio_write32(SC2007_EXS_USB1_IOCNT, 0x00120030u);
        mmio_write32(SC2007_EXS_USB1_RST, 0x00000006u);
        mmio_write32(SC2007_EXS_USB1_RST, 0x00000007u);
        mmio_write32(SC2007_EXS_USB1_IOCNT, 0x03120033u);
    }
    if (probe_read32(SC2007_USB1_PHY_BASE + USB_SUBSYS_ISOLATION, &v, &fi) == 0) {
        mmio_write32(SC2007_USB1_PHY_BASE + USB_SUBSYS_ISOLATION, v & ~USB_SUBSYS_ISO_MASK);
    }
}

/* --- Public API --- */

static bool dwc3_probe_base(uint64_t base, uint32_t *out_id, uint32_t *out_fault) {
    uint32_t id = 0;
    fault_info_t fi;
    if (probe_read32(base + DWC3_GSNPSID, &id, &fi) != 0) {
        if (out_id)    *out_id = 0u;
        if (out_fault) *out_fault = 1u;
        return false;
    }
    if (out_id)    *out_id = id;
    if (out_fault) *out_fault = 0u;
    return dwc3_valid_snpsid(id);
}

int usb_dwc3_init(void) {
    kmemset(&g_usb, 0, sizeof(g_usb));
    /* Default CDC-ACM line coding: 115200 baud, 1 stop bit, no parity, 8 data bits */
    wr_le32(g_usb.line_coding + 0, 115200u);
    g_usb.line_coding[4] = 0u;
    g_usb.line_coding[5] = 0u;
    g_usb.line_coding[6] = 8u;
    g_usb.bulk_mps = 512u;

    /* Bring up primary SC2007 USB clock/EXS/TCA/PHY wrapper before probing GSNPSID. */
    uint64_t primary = SC2007_USB_PRIMARY_BASE;
    uint64_t secondary = (primary == SC2007_USB0_DWC3_BASE)
                         ? SC2007_USB1_DWC3_BASE
                         : SC2007_USB0_DWC3_BASE;

    if (primary == SC2007_USB0_DWC3_BASE) {
        sc2007_usb0_platform_init();
    } else {
        sc2007_usb1_platform_init();
    }

    uint32_t id = 0u, trapped = 0u;
    if (dwc3_probe_base(primary, &id, &trapped)) {
        g_usb.base = primary;
        g_usb.snpsid = id;
        g_usb.present = true;
    } else {
        g_usb.base = primary;
        g_usb.snpsid = id;
        g_usb.fault_trapped = trapped;
        uint32_t id2 = 0u, trapped2 = 0u;
        if (secondary == SC2007_USB1_DWC3_BASE) {
            sc2007_usb1_platform_init();
        } else {
            sc2007_usb0_platform_init();
        }
        if (dwc3_probe_base(secondary, &id2, &trapped2)) {
            g_usb.base = secondary;
            g_usb.snpsid = id2;
            g_usb.fault_trapped = 0u;
            g_usb.present = true;
        } else {
            g_usb.init_fail_code = 3u;
            return NKNS_ERR_NOT_READY;
        }
    }

    /* --- Valid Synopsys DWC3 Core Found: SC2007 Device-Mode Init (sec2 0x40c71208 -> 0x40c708b4) --- */

    /* 1. Core soft reset pulse (2 ms assert, 2 ms settle) per sec2 & xhci_plat_hcd. */
    dwc3_wr(DWC3_GCTL, dwc3_rd(DWC3_GCTL) | GCTL_CORESOFTRESET);
    delay_us(2000);
    dwc3_wr(DWC3_GCTL, dwc3_rd(DWC3_GCTL) & ~GCTL_CORESOFTRESET);
    delay_us(2000);

    /* 2. Device controller soft reset (DCTL.CSFTRST, clears RUN_STOP). */
    dwc3_wr(DWC3_DCTL, (dwc3_rd(DWC3_DCTL) & 0x1FFF1E00u) | DCTL_CSFTRST);
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq(); /* 1000 ms */
    uint32_t rst_spins = 0u;
    while ((dwc3_rd(DWC3_DCTL) & DCTL_CSFTRST) != 0u) {
        if ((arch_cntpct() - start) > limit || ++rst_spins > 1000u) {
            g_usb.present = false;
            g_usb.init_fail_code = 4u;
            return NKNS_ERR_IO;
        }
        delay_us(1000);
    }

    /* 3. Program SC2007 GUCTL refclk/PHY timing constant (sec2 0x40c70b44 & Linux). */
    dwc3_wr(DWC3_GUCTL, 0x0A414802u);

    /* 4. Configure Event Buffer 0 in identity-mapped 36-bit DRAM (4 KiB ring).
     * Fault-probe SC2007_USB_DMA_BASE first with fallback to low DDR4 bank 0x08_0130_0000
     * so lower-RAM EXPEED 7 bodies (e.g. ZR @ 0x800200000) never Data Abort. */
    uint32_t dma_probe = 0u;
    fault_info_t dma_fi;
    if (probe_read32(SC2007_USB_DMA_BASE, &dma_probe, &dma_fi) == 0) {
        g_usb.dma_base = SC2007_USB_DMA_BASE;
    } else if (probe_read32(0x0801300000ULL, &dma_probe, &dma_fi) == 0) {
        g_usb.dma_base = 0x0801300000ULL;
    } else {
        g_usb.present = false;
        g_usb.init_fail_code = 5u;
        return NKNS_ERR_FAULT;
    }
    uint64_t evt_addr = g_usb.dma_base + DMA_OFF_EVT_RING;
    kmemset((void *)evt_addr, 0, DWC3_EVT_BUF_BYTES);
    dwc3_dma_sync(evt_addr, DWC3_EVT_BUF_BYTES);
    dwc3_wr(DWC3_GEVNTADRLO(0), (uint32_t)(evt_addr & 0xFFFFFFFFu));
    dwc3_wr(DWC3_GEVNTADRHI(0), (uint32_t)(evt_addr >> 32));
    dwc3_wr(DWC3_GEVNTSIZ(0), 0x80000000u | DWC3_EVT_BUF_BYTES);
    dwc3_wr(DWC3_GEVNTCOUNT(0), dwc3_rd(DWC3_GEVNTCOUNT(0)) & 0x7FFF0000u);
    g_usb.evt_idx = 0u;

    /* 5. Configure GCTL (PWRDNSCALE=0x618, PRTCAPDIR=Device) & GUCTL1 (sec2 0x40c70924). */
    dwc3_wr(DWC3_GCTL, (dwc3_rd(DWC3_GCTL) & 0x00060DC7u) | 0x30C02000u);
    dwc3_wr(DWC3_GUCTL1, dwc3_rd(DWC3_GUCTL1) & 0xFEFF87FFu);

    /* 6. Disable PHY suspend during configuration. */
    dwc3_wr(DWC3_GUSB2PHYCFG0, dwc3_rd(DWC3_GUSB2PHYCFG0) & ~GUSB2PHYCFG_SUSPHY);
    dwc3_wr(DWC3_GUSB3PIPECTL0, dwc3_rd(DWC3_GUSB3PIPECTL0) & ~GUSB3PIPECTL_SUSPHY);

    /* 7. Configure DCFG: NUMP=15, USB 2.0 High-Speed (DEVSPD=0), clear DEVADDR & LPMCAP. */
    uint32_t dcfg = (dwc3_rd(DWC3_DCFG) & 0xFFC1FFFFu) | 0x001E0000u;
    dcfg = (dcfg & 0xFFBFFC00u) | DCFG_SPEED_HS;
    dwc3_wr(DWC3_DCFG, dcfg);

    /* 8. Enable USB Reset, Connect Done, Disconnect, and Link State events. */
    dwc3_wr(DWC3_DEVTEN,
            DEVTEN_DISCONNEVTEN | DEVTEN_USBRSTEN | DEVTEN_CONNECTDONEEVTEN | DEVTEN_ULSTCNGEN);

    /* 9. Initialize EP0-OUT (0) and EP0-IN (1) via DEPSTARTCFG + DEPCFG + DEPXFERCFG. */
    if (dwc3_depcmd(PHYS_EP0_OUT, DEPCMD_STARTCFG, 0u, 0u, 0u, NULL) != NKNS_OK ||
        dwc3_config_ep(PHYS_EP0_OUT, DEPCFG_EPTYPE_CTRL, 64u, 0u, DEPCFG_ACTION_INIT) != NKNS_OK ||
        dwc3_config_ep(PHYS_EP0_IN,  DEPCFG_EPTYPE_CTRL, 64u, 0u, DEPCFG_ACTION_INIT) != NKNS_OK) {
        g_usb.present = false;
        g_usb.init_fail_code = 5u;
        return NKNS_ERR_IO;
    }

    /* 10. Arm initial EP0 Setup TRB, enable EP0 in DALEPENA, and assert DCTL.RUN_STOP. */
    g_usb.ep0_setup_armed = false;
    dwc3_arm_ep0_setup();
    dwc3_wr(DWC3_DALEPENA, (1u << PHYS_EP0_OUT) | (1u << PHYS_EP0_IN));
    dwc3_wr(DWC3_DCTL, (dwc3_rd(DWC3_DCTL) & 0x5FFF1FFEu) | DCTL_RUN_STOP);
    return NKNS_OK;
}

bool usb_dwc3_present(void) {
    return g_usb.present;
}

void usb_dwc3_stop(void) {
    if (!g_usb.present || g_usb.base == 0ULL) {
        return;
    }
    uint32_t dctl = 0u;
    fault_info_t fi;
    if (probe_read32(g_usb.base + DWC3_DCTL, &dctl, &fi) == 0) {
        /* Clear DCTL.RUN_STOP (bit 31) cleanly so host sees soft detach. */
        dwc3_wr(DWC3_DCTL, dctl & 0x5FFF1FFEu);
        uint64_t t0 = arch_cntpct();
        uint64_t limit = (arch_cntfrq() / 1000ULL) * 20ULL; /* 20 ms bounded halt wait */
        while ((dwc3_rd(DWC3_DSTS) & DSTS_DEVCTRLHLT) == 0u) {
            if ((arch_cntpct() - t0) >= limit) {
                break;
            }
            __asm__ volatile("yield");
        }
    }
    g_usb.configured = false;
    g_usb.present = false;
    dsb_sy();
}

void usb_dwc3_get_status(usb_dwc3_status_t *out) {
    if (!out) return;
    out->base_addr       = g_usb.base;
    out->snpsid          = g_usb.snpsid;
    out->fault_trapped   = g_usb.fault_trapped;
    out->present         = g_usb.present ? 1u : 0u;
    out->configured      = g_usb.configured ? 1u : 0u;
    out->speed           = g_usb.speed;
    out->ctrl_line_state = g_usb.ctrl_line_state;
    out->crg_live        = g_usb.crg_live ? 1u : 0u;
    out->init_fail_code  = g_usb.init_fail_code;
}

void usb_cdc_poll(void) {
    if (!g_usb.present) {
        return;
    }

    /* Track Type-C cable plug/flip orientation live before host configures USB. */
    if (!g_usb.configured && g_usb.tca_live && g_usb.base == SC2007_USB0_DWC3_BASE) {
        uint8_t cur_orient = ((mmio_read32(SC2007_USB0_MUX_GPIO) & (1u << 7)) == 0u) ? 1u : 0u;
        if (cur_orient != g_usb.usb0_orient) {
            g_usb.usb0_orient = cur_orient;
            uint32_t tcpc = mmio_read32(SC2007_USB0_TCA_BASE + TCA_TCPC);
            mmio_write32(SC2007_USB0_TCA_BASE + TCA_TCPC, (tcpc & ~0x0000001Fu) | (cur_orient ? 0x15u : 0x11u));
        }
    }

    uint32_t count = dwc3_rd(DWC3_GEVNTCOUNT(0)) & DWC3_GEVNTCOUNT_MASK;
    if (count == 0u) {
        /* Re-arm Bulk-OUT if RX ring was drained since last packet. */
        if (g_usb.configured && !g_usb.bulk_out_armed) {
            uint32_t mps = g_usb.bulk_mps ? (uint32_t)g_usb.bulk_mps : 512u;
            uint32_t used = (g_usb.rx_head - g_usb.rx_tail) & CDC_RX_RING_MASK;
            if ((CDC_RX_RING_SIZE - 1u - used) >= mps) {
                dwc3_arm_bulk_out();
            }
        }
        return;
    }

    uint64_t evt_base = g_usb.dma_base + DMA_OFF_EVT_RING;
    dwc3_dma_sync(evt_base, DWC3_EVT_BUF_BYTES);
    const uint32_t *ring = (const uint32_t *)evt_base;

    uint32_t words = count / 4u;
    for (uint32_t i = 0; i < words; i++) {
        uint32_t evt = ring[g_usb.evt_idx];
        g_usb.evt_idx = (g_usb.evt_idx + 1u) % DWC3_EVT_BUF_WORDS;

        /* Acknowledge 4 bytes consumed from hardware event counter. */
        dwc3_wr(DWC3_GEVNTCOUNT(0), 4u);
        g_usb.bus_events++;

        if ((evt & 1u) != 0u) {
            /* Device-specific event (non-endpoint) */
            if (((evt >> 1) & 0x7Fu) == 0u) {
                uint32_t dev_evt = (evt >> 8) & 0x0Fu;
                dwc3_handle_device_event(dev_evt);
            }
        } else {
            /* Endpoint-specific event */
            uint32_t phys_ep    = (evt >> 1) & 0x1Fu;
            uint32_t ep_evt     = (evt >> 6) & 0x0Fu;
            uint32_t evt_status = (evt >> 12) & 0x0Fu;
            if (phys_ep == PHYS_EP0_OUT || phys_ep == PHYS_EP0_IN) {
                dwc3_handle_ep0_event(phys_ep, ep_evt, evt_status);
            } else if (phys_ep == PHYS_EP_BULK_OUT && ep_evt == EVT_EP_XFERCOMPLETE) {
                dwc3_handle_bulk_out_done();
            } else if (phys_ep == PHYS_EP_BULK_IN && ep_evt == EVT_EP_XFERCOMPLETE) {
                g_usb.bulk_in_busy = false;
                g_usb.bulk_in_rsc = 0u;
            }
        }
    }
}

bool usb_cdc_saw_host(void) {
    /* Only count real host activity (USBRST / CONNECTDONE / EP0), ignoring
     * spurious ULSTCHNG/DISCONN events on an unplugged or power-only USB-C port
     * so offline NKNBKP.TXT auto-backup is never suppressed. */
    return g_usb.present && g_usb.host_events > 0u;
}

bool usb_cdc_is_ready(void) {
    return g_usb.present && g_usb.configured;
}

bool usb_cdc_host_dtr(void) {
    return g_usb.present && g_usb.configured && ((g_usb.ctrl_line_state & 0x01u) != 0u);
}

uint32_t usb_cdc_rx_available(void) {
    if (!g_usb.present || !g_usb.configured) {
        return 0u;
    }
    return (g_usb.rx_head - g_usb.rx_tail) & CDC_RX_RING_MASK;
}

int usb_cdc_read_byte(uint8_t *out) {
    if (!g_usb.present) {
        return -1;
    }
    usb_cdc_poll();
    if (!g_usb.configured) {
        return -1;
    }
    if (g_usb.rx_head == g_usb.rx_tail) {
        return 0;
    }
    if (out) {
        *out = g_usb.rx_ring[g_usb.rx_tail];
    }
    g_usb.rx_tail = (g_usb.rx_tail + 1u) & CDC_RX_RING_MASK;

    if (!g_usb.bulk_out_armed) {
        uint32_t mps = g_usb.bulk_mps ? (uint32_t)g_usb.bulk_mps : 512u;
        uint32_t used = (g_usb.rx_head - g_usb.rx_tail) & CDC_RX_RING_MASK;
        if ((CDC_RX_RING_SIZE - 1u - used) >= mps) {
            dwc3_arm_bulk_out();
        }
    }
    return 1;
}

int usb_cdc_read_exact(uint8_t *dst, size_t len) {
    if (!dst && len > 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    size_t got = 0u;
    while (got < len) {
        if (!g_usb.present) {
            return NKNS_ERR_NOT_READY;
        }
        uint32_t avail = (g_usb.rx_head - g_usb.rx_tail) & CDC_RX_RING_MASK;
        if (avail == 0u) {
            usb_cdc_poll();
            if (power_poll_switch_off()) {
                return NKNS_ERR_NOT_READY;
            }
            if (!g_usb.configured) {
                return NKNS_ERR_NOT_READY;
            }
            avail = (g_usb.rx_head - g_usb.rx_tail) & CDC_RX_RING_MASK;
            if (avail == 0u) {
                __asm__ volatile("yield");
                continue;
            }
        }
        size_t take = len - got;
        if (take > (size_t)avail) {
            take = (size_t)avail;
        }
        uint32_t tail = g_usb.rx_tail;
        size_t contig = (size_t)(CDC_RX_RING_SIZE - tail);
        if (contig > take) {
            contig = take;
        }
        kmemcpy(dst + got, g_usb.rx_ring + tail, contig);
        if (take > contig) {
            kmemcpy(dst + got + contig, g_usb.rx_ring, take - contig);
        }
        g_usb.rx_tail = (tail + (uint32_t)take) & CDC_RX_RING_MASK;
        got += take;
        if (!g_usb.bulk_out_armed) {
            uint32_t mps = g_usb.bulk_mps ? (uint32_t)g_usb.bulk_mps : 512u;
            uint32_t used = (g_usb.rx_head - g_usb.rx_tail) & CDC_RX_RING_MASK;
            if ((CDC_RX_RING_SIZE - 1u - used) >= mps) {
                dwc3_arm_bulk_out();
            }
        }
    }
    return NKNS_OK;
}

int usb_cdc_write_bytes(const uint8_t *data, size_t len) {
    if (!usb_cdc_is_ready()) {
        return NKNS_ERR_NOT_READY;
    }
    if (!data && len > 0u) {
        return NKNS_ERR_BAD_ARG;
    }

    uint32_t mps = g_usb.bulk_mps ? (uint32_t)g_usb.bulk_mps : 512u;
    size_t max_trb = (size_t)USB_BULK_IN_MAX;
    uint64_t tx_buf_addr = g_usb.dma_base + DMA_OFF_BULK_IN_BUF;
    uint8_t *tx_buf = (uint8_t *)tx_buf_addr;
    size_t off = 0u;

    while (off < len) {
        /* Wait for any prior Bulk-IN transfer to finish. */
        uint64_t start = arch_cntpct();
        uint64_t limit = arch_cntfrq() * 4ULL; /* 4 s per transfer */
        while (g_usb.bulk_in_busy) {
            usb_cdc_poll();
            if (!g_usb.configured) {
                return NKNS_ERR_NOT_READY;
            }
            if ((arch_cntpct() - start) > limit) {
                return NKNS_ERR_IO;
            }
            __asm__ volatile("yield");
        }

        size_t chunk = len - off;
        if (chunk > max_trb) {
            chunk = max_trb;
        }
        kmemcpy(tx_buf, data + off, chunk);
        g_usb.bulk_in_busy = true;
        int rc = dwc3_submit_trb(PHYS_EP_BULK_IN,
                                 g_usb.dma_base + DMA_OFF_BULK_IN_TRB,
                                 tx_buf_addr,
                                 (uint32_t)chunk,
                                 TRB_CTL_NORMAL | TRB_CTRL_LST | TRB_CTRL_IOC,
                                 &g_usb.bulk_in_rsc);
        if (rc != NKNS_OK) {
            g_usb.bulk_in_busy = false;
            return rc;
        }
        off += chunk;
    }

    /* Wait for final Bulk-IN transfer completion before returning. */
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() * 4ULL;
    while (g_usb.bulk_in_busy) {
        usb_cdc_poll();
        if (!g_usb.configured) {
            return NKNS_ERR_NOT_READY;
        }
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
        __asm__ volatile("yield");
    }

    /* Send ZLP if total length was an exact non-zero multiple of wMaxPacketSize. */
    if (len > 0u && (len % (size_t)mps) == 0u) {
        g_usb.bulk_in_busy = true;
        int rc = dwc3_submit_trb(PHYS_EP_BULK_IN,
                                 g_usb.dma_base + DMA_OFF_BULK_IN_TRB,
                                 tx_buf_addr,
                                 0u,
                                 TRB_CTL_NORMAL | TRB_CTRL_LST | TRB_CTRL_IOC,
                                 &g_usb.bulk_in_rsc);
        if (rc != NKNS_OK) {
            g_usb.bulk_in_busy = false;
            return rc;
        }
        start = arch_cntpct();
        while (g_usb.bulk_in_busy) {
            usb_cdc_poll();
            if (!g_usb.configured) {
                return NKNS_ERR_NOT_READY;
            }
            if ((arch_cntpct() - start) > limit) {
                return NKNS_ERR_IO;
            }
            __asm__ volatile("yield");
        }
    }

    return NKNS_OK;
}
