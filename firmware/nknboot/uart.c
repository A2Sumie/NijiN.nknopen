/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 UART0 (0x0F00_0000) driver and freestanding string/memory helpers.
 */

#include "nknboot.h"

#define UART0_CTRL_OFF   0x01ULL
#define UART0_STATUS_OFF 0x03ULL
#define UART0_DATA_OFF   0x04ULL

#define UART0_CTRL_TX_EN 0x01u
#define UART0_CTRL_RX_EN 0x02u

#define UART0_TX_EMPTY   0x02u
#define UART0_RX_READY   0x04u
#define UART0_ERR_MASK   0x38u /* overrun | frame | parity */
#define UART0_ERR_CLR    0x80u

static bool g_uart_disabled;

void uart_init(void) {
    g_uart_disabled = false;
    uint32_t tmp = 0;
    fault_info_t fi;
    if (probe_read32(SC2007_CRG_CLK_UART0, &tmp, &fi) == 0 && tmp != 0u) {
        /* Enable UART0 clock on real SC2007 silicon if CRG is live. */
        mmio_write32(SC2007_CRG_CLK_UART0, 0x00002000u);
    }
    if (probe_read32(SC2007_UART0_BASE, &tmp, &fi) != 0) {
        g_uart_disabled = true;
    }
}

void uart_putc(char c) {
    if (g_uart_disabled) {
        return;
    }
    uint32_t spins = 0;
    while ((mmio_read8(SC2007_UART0_BASE + UART0_STATUS_OFF) & UART0_TX_EMPTY) == 0u) {
        if (++spins > 20000u) {
            /* UART0 unclocked or disabled on this hardware: avoid multi-second boot stalls. */
            g_uart_disabled = true;
            return;
        }
    }
    mmio_write8(SC2007_UART0_BASE + UART0_DATA_OFF, (uint8_t)c);
}

void uart_rx_enable(void) {
    uint8_t ctrl = mmio_read8(SC2007_UART0_BASE + UART0_CTRL_OFF);
    ctrl |= (uint8_t)(UART0_CTRL_TX_EN | UART0_CTRL_RX_EN);
    mmio_write8(SC2007_UART0_BASE + UART0_CTRL_OFF, ctrl);
    mmio_write8(SC2007_UART0_BASE + UART0_STATUS_OFF, UART0_ERR_CLR);
}

bool uart_rx_ready(void) {
    uint8_t st = mmio_read8(SC2007_UART0_BASE + UART0_STATUS_OFF);
    if ((st & UART0_ERR_MASK) != 0u) {
        mmio_write8(SC2007_UART0_BASE + UART0_STATUS_OFF, UART0_ERR_CLR);
        st = mmio_read8(SC2007_UART0_BASE + UART0_STATUS_OFF);
    }
    return (st & UART0_RX_READY) != 0u;
}

int uart_getc_nonblock(uint8_t *out) {
    if (!uart_rx_ready()) {
        return 0;
    }
    uint8_t b = mmio_read8(SC2007_UART0_BASE + UART0_DATA_OFF);
    if (out) {
        *out = b;
    }
    return 1;
}

uint8_t uart_getc(void) {
    while (!uart_rx_ready()) {
        __asm__ volatile("yield");
    }
    return mmio_read8(SC2007_UART0_BASE + UART0_DATA_OFF);
}

int uart_read_exact(uint8_t *dst, size_t len) {
    if (!dst && len > 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    for (size_t i = 0; i < len; i++) {
        dst[i] = uart_getc();
    }
    return NKNS_OK;
}

int uart_write_bytes(const uint8_t *src, size_t len) {
    if (!src && len > 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    for (size_t i = 0; i < len; i++) {
        uart_putc((char)src[i]);
    }
    return NKNS_OK;
}

/*
 * ARM64 Semihosting Console byte-stream primitives (QEMU live chardev bridge).
 * Uses ARM semihosting SYS_READC (0x07) and SYS_WRITEC (0x03) over HLT #0xF000,
 * which route directly to QEMU's `-semihosting-config chardev=<id>` socket.
 * Invoked ONLY when explicitly selected via NKNLIVE.TXT (`TRANSPORT=SEMIHOST`).
 */
uint8_t semihost_getc(void) {
    register uint64_t r0 __asm__("x0") = 0x07ULL; /* SYS_READC */
    register uint64_t r1 __asm__("x1") = 0ULL;
    __asm__ volatile("hlt #0xF000" : "+r"(r0) : "r"(r1) : "memory");
    return (uint8_t)(r0 & 0xFFu);
}

void semihost_putc(uint8_t b) {
    volatile uint8_t ch = b;
    register uint64_t r0 __asm__("x0") = 0x03ULL; /* SYS_WRITEC */
    register uint64_t r1 __asm__("x1") = (uint64_t)&ch;
    __asm__ volatile("hlt #0xF000" : "+r"(r0) : "r"(r1) : "memory");
}

int semihost_read_exact(uint8_t *dst, size_t len) {
    if (!dst && len > 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    for (size_t i = 0; i < len; i++) {
        dst[i] = semihost_getc();
    }
    return NKNS_OK;
}

int semihost_write_bytes(const uint8_t *src, size_t len) {
    if (!src && len > 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    for (size_t i = 0; i < len; i++) {
        semihost_putc(src[i]);
    }
    return NKNS_OK;
}

void uart_puts(const char *s) {
    while (*s) {
        uart_putc(*s++);
    }
}

static char hex_nibble(uint8_t v) {
    v &= 0x0Fu;
    return (v < 10u) ? (char)('0' + (int)v) : (char)('a' + (int)(v - 10u));
}

void uart_puthex8(uint8_t v) {
    uart_putc(hex_nibble((uint8_t)(v >> 4)));
    uart_putc(hex_nibble(v));
}

void uart_puthex32(uint32_t v) {
    for (int i = 28; i >= 0; i -= 4) {
        uart_putc(hex_nibble((uint8_t)(v >> i)));
    }
}

void uart_puthex64(uint64_t v) {
    uart_puthex32((uint32_t)(v >> 32));
    uart_puthex32((uint32_t)(v & 0xFFFFFFFFu));
}

void uart_putdec(uint64_t v) {
    char buf[24];
    int n = 0;
    if (v == 0) {
        uart_putc('0');
        return;
    }
    while (v > 0 && n < (int)sizeof(buf)) {
        buf[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0) {
        uart_putc(buf[--n]);
    }
}

void uart_putbytes_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uart_puthex8(buf[i]);
    }
}

void nknboot_panic_exception(uint64_t esr, uint64_t far, uint64_t elr, uint64_t kind) {
    uart_puts("NKNBOOT:PANIC kind=");
    uart_putdec(kind);
    uart_puts(" esr=0x");
    uart_puthex64(esr);
    uart_puts(" far=0x");
    uart_puthex64(far);
    uart_puts(" elr=0x");
    uart_puthex64(elr);
    uart_puts("\n");
    /* Visible rapid LED burst so unhandled exceptions are distinguishable on real hardware. */
    led_blink(6u, 60000u, 60000u);
}

void *kmemcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (n >= 16u && ((((uint64_t)d) ^ ((uint64_t)s)) & 7ULL) == 0ULL) {
        while (n > 0u && (((uint64_t)d) & 7ULL) != 0ULL) {
            *d++ = *s++;
            n--;
        }
        uint64_t *d64 = (uint64_t *)d;
        const uint64_t *s64 = (const uint64_t *)s;
        while (n >= 32u) {
            d64[0] = s64[0];
            d64[1] = s64[1];
            d64[2] = s64[2];
            d64[3] = s64[3];
            d64 += 4;
            s64 += 4;
            n -= 32u;
        }
        while (n >= 8u) {
            *d64++ = *s64++;
            n -= 8u;
        }
        d = (uint8_t *)d64;
        s = (const uint8_t *)s64;
    } else if (n >= 8u && ((((uint64_t)d) ^ ((uint64_t)s)) & 3ULL) == 0ULL) {
        while (n > 0u && (((uint64_t)d) & 3ULL) != 0ULL) {
            *d++ = *s++;
            n--;
        }
        uint32_t *d32 = (uint32_t *)d;
        const uint32_t *s32 = (const uint32_t *)s;
        while (n >= 4u) {
            *d32++ = *s32++;
            n -= 4u;
        }
        d = (uint8_t *)d32;
        s = (const uint8_t *)s32;
    }
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *kmemset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    if (n >= 16u) {
        while (n > 0u && (((uint64_t)d) & 7ULL) != 0ULL) {
            *d++ = v;
            n--;
        }
        uint64_t v64 = (uint64_t)v * 0x0101010101010101ULL;
        uint64_t *d64 = (uint64_t *)d;
        while (n >= 32u) {
            d64[0] = v64;
            d64[1] = v64;
            d64[2] = v64;
            d64[3] = v64;
            d64 += 4;
            n -= 32u;
        }
        while (n >= 8u) {
            *d64++ = v64;
            n -= 8u;
        }
        d = (uint8_t *)d64;
    }
    while (n--) {
        *d++ = v;
    }
    return dst;
}

int kmemcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

size_t kstrlen(const char *s) {
    size_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

int kstrcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int kstrncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
        }
    }
    return 0;
}

/* Provide compiler-emitted freestanding aliases for -O2 codegen. */
void *memcpy(void *dst, const void *src, size_t n) { return kmemcpy(dst, src, n); }
void *memset(void *dst, int c, size_t n)           { return kmemset(dst, c, n); }
int   memcmp(const void *a, const void *b, size_t n) { return kmemcmp(a, b, n); }
