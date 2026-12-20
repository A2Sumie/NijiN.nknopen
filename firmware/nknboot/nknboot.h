/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * nknboot: Clean-room bare-metal AArch64 EL3 SAPP recovery & service payload.
 * Common freestanding types, SC2007 memory map, barriers, and utilities.
 */

#ifndef NKNBOOT_H
#define NKNBOOT_H

typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;
typedef signed char        int8_t;
typedef signed short       int16_t;
typedef signed int         int32_t;
typedef signed long long   int64_t;
typedef unsigned long      size_t;

#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L
typedef _Bool              bool;
#define true  1
#define false 0
#endif
#define NULL  ((void *)0)

/* Target identity (defaults to Nikon Z8; overridden per model by build.py) */
#ifndef NKN_MODEL_NAME
#define NKN_MODEL_NAME         "Z8"
#endif
#ifndef NKN_MODEL_DISC
#define NKN_MODEL_DISC         0x02u
#endif
#ifndef NKN_QUAL_LEVEL
#define NKN_QUAL_LEVEL         1u /* 0=sim, 1=qemu, 2=hw */
#endif
#ifndef NKN_BUILD_TAG
#define NKN_BUILD_TAG          "nknboot-z8-v1-qemu"
#endif
#ifndef NKN_READONLY_NOR
#define NKN_READONLY_NOR       0
#endif
#ifndef NKN_HEADLESS_LED_ONLY
#define NKN_HEADLESS_LED_ONLY  0
#endif

/* SC2007 Physical Memory Map (per SAPP_RECOVERY_SPEC.md, Z8 DTS & sec2/OCSRAM RE) */
#define SC2007_CNTCR_ADDR      0x0D140000ULL /* ARM Generic Timer System Counter CNTCR */
#define SC2007_CNTFID0_ADDR    0x0D140020ULL /* ARM Generic Timer Base Frequency CNTFID0 */
#define SC2007_LED_GPIO_ADDR   0x0D151024ULL
#define SC2007_LED_DDR_ADDR    0x0D151124ULL
#define SC2007_LED_EPCR_ADDR   0x0D151224ULL
#define SC2007_LED_ON_VAL      0x40004000u
#define SC2007_LED_OFF_VAL     0x40000000u
#define SC2007_EXS_BASE        0x17A00000ULL /* EXS control / bus-bridge aperture */
#define SC2007_USB0_MUX_GPIO   0x0D151058ULL /* bit 7 = Type-C orientation sense */
#define SC2007_USB0_MUX_DDR    0x0D151158ULL
#define SC2007_USB0_MUX_EPCR   0x0D151258ULL
#define SC2007_CRG_CLK_SDHCI   0x0D1520A0ULL /* SDHCI/UHS2 clocks (cid 0..3, 6..7) */
#define SC2007_CRG_CLK_UART0   0x0D1520A4ULL /* write 0x2000 = enable UART0 clk */
#define SC2007_CRG_CLK_USB     0x0D1520ACULL /* clk_id 0x2a: 0x2000=USB0 ON, 0x8000=USB1 ON */

#define SC2007_SNOR_CTRL_BASE  0x0E007000ULL
#define SC2007_UART0_BASE      0x0F000000ULL
#define SC2007_EXS_NF_BASE     0x17800000ULL
#define SC2007_SDHCI_BASE      0x17820000ULL
#define SC2007_USB0_DWC3_BASE  0x17880000ULL /* Type-C USB3 DWC3/xHCI (64 KiB) */
#define SC2007_USB1_DWC3_BASE  0x17980000ULL /* Secondary USB3 DWC3/xHCI (Z9 primary) */
#define SC2007_EXS_TOP_BASE    0x17A00000ULL
#define SC2007_EXS_RST_ADDR    0x17A00300ULL
#define SC2007_EXS_CTRL_ADDR   0x17A0032CULL
#define SC2007_EXS_USB0_RST    0x17A00500ULL /* USB0 reset control (mask 0xF) */
#define SC2007_EXS_USB0_IOCNT  0x17A00504ULL /* USB0 I/O control (mask 0x120033) */
#define SC2007_EXS_USB1_RST    0x17A00600ULL /* USB1 reset control (mask 0x7) */
#define SC2007_EXS_USB1_IOCNT  0x17A00604ULL /* USB1 I/O control (mask 0x3120033) */
#define SC2007_USB0_SUBSYS     0x17A20000ULL /* USB0 subsystem wrapper (128 KiB) */
#define SC2007_USB0_TCA_BASE   0x17A40000ULL /* USB0 Type-C Assist (128 KiB) */
#define SC2007_USB1_PHY_BASE   0x17A60000ULL /* USB1 PHY wrapper (4 KiB) */

#ifndef SC2007_USB_PRIMARY_BASE
#define SC2007_USB_PRIMARY_BASE SC2007_USB0_DWC3_BASE
#endif
#ifndef SC2007_CFE_PORT_MASK
#define SC2007_CFE_PORT_MASK    (1u << 2) /* Bitmask of SC2007 PCIe CFexpress ports (default Port 2 PCIE10) */
#endif

#define SC2007_SNOR_WIN_BASE   0x40000000ULL
#define SC2007_SNOR_WIN_SIZE   0x08000000u /* 128 MiB */
#ifndef SC2007_SNOR_UNIT_SIZE
#define SC2007_SNOR_UNIT_SIZE  0x00010000u /* 64 KiB (128 KiB on Z9/Z6III/ZR) */
#endif
#ifndef SC2007_SNOR_UNITS
#define SC2007_SNOR_UNITS      2048u
#endif
#ifndef SC2007_SNOR_BOOT_UNITS
#define SC2007_SNOR_BOOT_UNITS 22u         /* 0x000000..0x15FFFF */
#endif
#define SC2007_SNOR_BOOT_END   0x00160000u
#define SC2007_SNOR_EG_START   0x00160000u
#ifndef SC2007_SNOR_EG_END
#define SC2007_SNOR_EG_END     0x05980000u /* 0x06400000 on ZR */
#endif
#define SC2007_SNOR_EG_SIZE    (SC2007_SNOR_EG_END - SC2007_SNOR_EG_START)
#ifndef SC2007_SNOR_TAIL_UNIT
#define SC2007_SNOR_TAIL_UNIT  1432u       /* calibration tail start unit */
#endif
#define SC2007_SNOR_TAIL_SIZE  (SC2007_SNOR_WIN_SIZE - SC2007_SNOR_EG_END)

#ifndef SC2007_SAPP_LOAD_ADDR
#define SC2007_SAPP_LOAD_ADDR  0x840200000ULL
#endif
#define SC2007_DRAM_BASE       0x0A00000000ULL
#define SC2007_NAND_DMA_BUF    0x0A01000000ULL /* 64 KiB scratch DMA page buffer */
#define SC2007_NAND_L2P_BUF    0x0A01100000ULL /* 256 KiB ANAND L2P cache */
#define SC2007_REC_UNIT_BUF    0x0A01200000ULL /* 128 KiB recovery staging unit */
#define SC2007_USB_DMA_BASE    0x0A01300000ULL /* 64 KiB DWC3 event ring & TRB/DMA pool */

/* NKNS v1 Status Codes */
enum nkns_status {
    NKNS_OK              = 0,
    NKNS_ERR_BAD_ARG     = 1,
    NKNS_ERR_UNSUPPORTED = 2,
    NKNS_ERR_DANGER      = 3,
    NKNS_ERR_CRC         = 4,
    NKNS_ERR_IO          = 5,
    NKNS_ERR_VERIFY      = 6,
    NKNS_ERR_NOT_READY   = 7,
    NKNS_ERR_FAULT       = 8,
    NKNS_ERR_BAD_IMAGE   = 9,
};

/* Exception fault capture structure for probe_read32 */
typedef struct {
    uint64_t esr;
    uint64_t far;
    uint64_t elr;
    uint32_t trapped;
    uint32_t reserved;
} fault_info_t;

/* Barriers & MMIO helpers */
static inline void dmb_sy(void) { __asm__ volatile("dmb sy" ::: "memory"); }
static inline void dsb_sy(void) { __asm__ volatile("dsb sy" ::: "memory"); }
static inline void isb(void)    { __asm__ volatile("isb"    ::: "memory"); }

static inline uint8_t mmio_read8(uint64_t addr) {
    uint8_t v = *(volatile uint8_t *)addr;
    dmb_sy();
    return v;
}

static inline uint16_t mmio_read16(uint64_t addr) {
    uint16_t v = *(volatile uint16_t *)addr;
    dmb_sy();
    return v;
}

static inline uint32_t mmio_read32(uint64_t addr) {
    uint32_t v = *(volatile uint32_t *)addr;
    dmb_sy();
    return v;
}

static inline void mmio_write8(uint64_t addr, uint8_t v) {
    dmb_sy();
    *(volatile uint8_t *)addr = v;
    dmb_sy();
}

static inline void mmio_write16(uint64_t addr, uint16_t v) {
    dmb_sy();
    *(volatile uint16_t *)addr = v;
    dmb_sy();
}

static inline void mmio_write32(uint64_t addr, uint32_t v) {
    dmb_sy();
    *(volatile uint32_t *)addr = v;
    dmb_sy();
}

/* Generic Timer helpers */
static inline uint64_t arch_cntfrq(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v ? v : 24000000ULL;
}

static inline uint64_t arch_cntpct(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(v));
    return v;
}

static inline uint32_t arch_current_el(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(v));
    return (uint32_t)((v >> 2) & 3u);
}

static inline void delay_us(uint64_t us) {
    uint64_t freq = arch_cntfrq();
    uint64_t ticks = (freq / 1000000ULL) * us;
    if (ticks == 0 && us > 0) {
        ticks = 1;
    }
    uint64_t start = arch_cntpct();
    /* Bounded spin cap protects against frozen counter in exotic setups. */
    uint64_t spins = 0;
    while ((arch_cntpct() - start) < ticks) {
        __asm__ volatile("yield");
        if (++spins > 50000000ULL) {
            break;
        }
    }
}

/* Endian helpers */
static inline uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline uint16_t rd_be16(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

/* Freestanding memory/string helpers (defined in uart.c) */
void *kmemcpy(void *dst, const void *src, size_t n);
void *kmemset(void *dst, int c, size_t n);
int   kmemcmp(const void *a, const void *b, size_t n);
size_t kstrlen(const char *s);
int   kstrcmp(const char *a, const char *b);
int   kstrncmp(const char *a, const char *b, size_t n);

/* Fault-guarded 32-bit read/write implemented in start.S */
int probe_read32(uint64_t addr, uint32_t *out_val, fault_info_t *out_fault);
int probe_write32(uint64_t addr, uint32_t val, fault_info_t *out_fault);

/* UART0 logging & raw byte-stream I/O (uart.c) */
void    uart_init(void);
void    uart_putc(char c);
void    uart_puts(const char *s);
void    uart_puthex8(uint8_t v);
void    uart_puthex32(uint32_t v);
void    uart_puthex64(uint64_t v);
void    uart_putdec(uint64_t v);
void    uart_putbytes_hex(const uint8_t *buf, size_t len);
void    uart_rx_enable(void);
bool    uart_rx_ready(void);
int     uart_getc_nonblock(uint8_t *out);
uint8_t uart_getc(void);
int     uart_read_exact(uint8_t *dst, size_t len);
int     uart_write_bytes(const uint8_t *src, size_t len);

/* ARM64 QEMU semihosting console byte stream (opt-in via NKNLIVE.TXT only) */
uint8_t semihost_getc(void);
void    semihost_putc(uint8_t b);
int     semihost_read_exact(uint8_t *dst, size_t len);
int     semihost_write_bytes(const uint8_t *src, size_t len);

/* Timer & LED helpers (led.c) */
void timer_init(void);
void led_init(void);
void led_set(bool on);
void led_blink(uint32_t count, uint32_t on_us, uint32_t off_us);

/* Unhandled exception diagnostic called from start.S */
void nknboot_panic_exception(uint64_t esr, uint64_t far, uint64_t elr, uint64_t kind);

/* Main C entry point */
void nknboot_main(void);

#endif /* NKNBOOT_H */
