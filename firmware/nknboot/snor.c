/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 Cadence OSPI SNOR controller (0x0E00_7000) & XIP DAC window (0x4000_0000).
 * Enforces Z8 danger-unit policy:
 *   - units 0..21     (0x000000..0x15FFFF): BootFW — NEVER writable/erasable
 *   - units 22..1431  (0x160000..0x597FFFF): EG — writable with live CRC check
 *   - units 1432..2047(0x5980000..0x7FFFFFF): Calibration tail — blocked unless
 *     SNOR_FLAG_ALLOW_TAIL_DANGER and live CRC-32 match.
 */

#include "snor.h"
#include "crypto.h"
#include "usb_dwc3.h"

/* Cadence OSPI register offsets from SC2007_SNOR_CTRL_BASE */
#define OSPI_REG_CFG        0x00ULL
#define OSPI_REG_DAC_ADDR   0x1CULL
#define OSPI_REG_DEV_INSTR  0x38ULL
#define OSPI_REG_RD_CAP     0x44ULL
#define OSPI_REG_REMAP      0x58ULL
#define OSPI_REG_IND_WR     0x70ULL
#define OSPI_REG_IND_ADDR   0x78ULL
#define OSPI_REG_IND_BYTES  0x7CULL
#define OSPI_REG_SRAM_PART  0x80ULL
#define OSPI_REG_STIG_CMD   0x90ULL
#define OSPI_REG_STIG_ADDR  0x94ULL
#define OSPI_REG_STIG_RESP  0xA0ULL

/* STIG opcodes (bit 0 = execute) */
#define STIG_CMD_WEL          0x06000001u
#define STIG_CMD_WRDI         0x04000001u
#define STIG_CMD_CLFSR        0x50000001u
#define STIG_CMD_RDSR         0x05930401u
#define STIG_CMD_RDFSR        0x70930401u
#define STIG_CMD_ERASE_4K     0x210B0001u
#define STIG_CMD_ERASE_SECTOR 0xDC0B0001u /* 64 KiB or 128 KiB per hardware strap */
#define STIG_CMD_RDID_9F_SDR  0x9FB00001u /* 0x9F 4-byte read, 0 dummy */
#define STIG_CMD_RDID_9F_DDR  0x9FB00401u /* 0x9F 4-byte read, 8 dummy (Octal-DDR) */
#define STIG_CMD_RDID_9E_SDR  0x9EB00001u /* 0x9E 4-byte read fallback */

static uint32_t g_snor_erases;
static uint32_t g_snor_programs;
static uint32_t g_snor_unit_size = SC2007_SNOR_UNIT_SIZE;
static uint32_t g_snor_detected_size = SC2007_SNOR_WIN_SIZE;
static uint32_t g_snor_jedec_id;
static uint8_t  g_snor_jedec_op;
static uint32_t g_snor_alias_mib;

/* BootFW Octal-DDR PHY-tuned XIP snapshot (restored after indirect page writes). */
static bool     g_snor_saved_valid;
static bool     g_snor_has_idle_bit;
static uint32_t g_snor_saved_cfg;
static uint32_t g_snor_saved_instr;
static uint32_t g_snor_saved_rdcap;
static uint32_t g_snor_saved_remap;
static uint32_t g_snor_saved_sram;

static void snor_wait_ospi_idle(void) {
    if (!g_snor_has_idle_bit) {
        return;
    }
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 10ULL; /* 100 ms */
    while ((mmio_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_CFG) & (1u << 31)) == 0u) {
        delay_us(2);
        if ((arch_cntpct() - start) > limit) {
            break;
        }
    }
}

static int snor_wait_stig_idle(void) {
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 2ULL; /* 500 ms */
    while (mmio_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_STIG_CMD) & 2u) {
        delay_us(2);
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }
    return NKNS_OK;
}

static int snor_stig_exec(uint32_t cmd, uint32_t *resp_out) {
    int rc = snor_wait_stig_idle();
    if (rc != NKNS_OK) {
        return rc;
    }
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_STIG_CMD, cmd);
    rc = snor_wait_stig_idle();
    if (rc != NKNS_OK) {
        return rc;
    }
    if (resp_out) {
        *resp_out = mmio_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_STIG_RESP);
    }
    return NKNS_OK;
}

static int snor_wait_flash_ready(uint32_t timeout_ms) {
    uint64_t start = arch_cntpct();
    uint64_t limit = (arch_cntfrq() / 1000ULL) * (uint64_t)timeout_ms;
    for (;;) {
        uint32_t sr = 0;
        int rc = snor_stig_exec(STIG_CMD_RDSR, &sr);
        if (rc != NKNS_OK) {
            return rc;
        }
        if ((sr & 1u) == 0u) {
            return NKNS_OK;
        }
        delay_us(50);
        if ((arch_cntpct() - start) > limit) {
            return NKNS_ERR_IO;
        }
    }
}

static void snor_apply_program_cfg(void) {
    snor_wait_ospi_idle();
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_CFG,       0x010000C9u);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_DEV_INSTR, 0x0C010005u);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_RD_CAP,    4u);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_REMAP,     0u);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_SRAM_PART, 6u);
}

static void snor_restore_xip_cfg(void) {
    if (!g_snor_saved_valid || g_snor_saved_cfg == 0u) {
        return;
    }
    snor_wait_ospi_idle();
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_CFG,       g_snor_saved_cfg);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_DEV_INSTR, g_snor_saved_instr);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_RD_CAP,    g_snor_saved_rdcap);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_REMAP,     g_snor_saved_remap);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_SRAM_PART, g_snor_saved_sram);
    (void)snor_stig_exec(STIG_CMD_WRDI, NULL);
    dsb_sy();
    isb();
}

static uint32_t snor_decode_jedec_capacity(uint32_t jedec) {
    uint32_t mfr = jedec & 0xFFu;
    uint32_t cap = (jedec >> 16) & 0xFFu;
    if (mfr == 0x00u || mfr == 0xFFu) {
        return 0u;
    }
    if (cap >= 0x18u && cap <= 0x1Cu) {
        return (1u << cap); /* 16 MiB .. 256 MiB */
    }
    /* Micron / Macronix extended density codes (0x20=64MiB, 0x21=128MiB, 0x22=256MiB) */
    if ((mfr == 0x20u || mfr == 0x2Cu) && cap >= 0x20u && cap <= 0x22u) {
        return 0x04000000u << (cap - 0x20u);
    }
    return 0u;
}

static bool snor_sample_triplet(uint32_t base_off, uint32_t out[3]) {
    fault_info_t fi;
    if (probe_read32(SC2007_SNOR_WIN_BASE + (uint64_t)base_off, &out[0], &fi) != 0 ||
        probe_read32(SC2007_SNOR_WIN_BASE + (uint64_t)base_off + 0x100ULL, &out[1], &fi) != 0 ||
        probe_read32(SC2007_SNOR_WIN_BASE + (uint64_t)base_off + 0x200ULL, &out[2], &fi) != 0) {
        return false;
    }
    return true;
}

static bool snor_triplet_aliases(const uint32_t a[3], const uint32_t b[3]) {
    bool all0 = (a[0] == 0u && a[1] == 0u && a[2] == 0u);
    bool allf = (a[0] == 0xFFFFFFFFu && a[1] == 0xFFFFFFFFu && a[2] == 0xFFFFFFFFu);
    return !all0 && !allf && a[0] == b[0] && a[1] == b[1] && a[2] == b[2];
}

static bool snor_jedec_plausible(uint32_t raw) {
    uint32_t id24 = raw & 0x00FFFFFFu;
    uint8_t mfr = (uint8_t)(id24 & 0xFFu);
    return id24 != 0u && id24 != 0x00FFFFFFu && mfr != 0x00u && mfr != 0xFFu;
}

static void snor_probe_capacity(void) {
    g_snor_jedec_id = 0u;
    g_snor_jedec_op = 0u;
    g_snor_alias_mib = 0u;
    g_snor_detected_size = SC2007_SNOR_WIN_SIZE;

    /* Non-destructive STIG JEDEC RDID probe (0x9F SDR/DDR -> 0x9E fallback). */
    if (g_snor_saved_valid && g_snor_saved_cfg != 0u) {
        static const struct { uint32_t cmd; uint8_t op; } tries[3] = {
            { STIG_CMD_RDID_9F_DDR, 0x9Fu },
            { STIG_CMD_RDID_9F_SDR, 0x9Fu },
            { STIG_CMD_RDID_9E_SDR, 0x9Eu },
        };
        for (uint32_t i = 0u; i < 3u; i++) {
            uint32_t resp = 0u;
            if (snor_stig_exec(tries[i].cmd, &resp) == NKNS_OK && snor_jedec_plausible(resp)) {
                g_snor_jedec_id = resp & 0x00FFFFFFu;
                g_snor_jedec_op = tries[i].op;
                break;
            }
        }
    }

    uint32_t det = snor_decode_jedec_capacity(g_snor_jedec_id);
    if (det == 0u) {
        det = SC2007_SNOR_WIN_SIZE;
    }

    /* Fault-guarded DAC alias-wraparound & aperture boundary check. */
    uint32_t s0[3], s64[3], s128[3];
    if (snor_sample_triplet(0u, s0)) {
        if (!snor_sample_triplet(0x04000000u, s64) || snor_triplet_aliases(s0, s64)) {
            if (det > 0x04000000u) {
                det = 0x04000000u;
            }
            g_snor_alias_mib = 64u;
        } else if (det > SC2007_SNOR_WIN_SIZE) {
            uint32_t tail = 0u;
            fault_info_t fi;
            if (!snor_sample_triplet(0x08000000u, s128) ||
                probe_read32(SC2007_SNOR_WIN_BASE + 0x0FFFFFC0ULL, &tail, &fi) != 0 ||
                snor_triplet_aliases(s0, s128)) {
                det = SC2007_SNOR_WIN_SIZE;
                g_snor_alias_mib = 128u;
            }
        }
    }

    if (det > SC2007_SNOR_MAX_SIZE) {
        det = SC2007_SNOR_MAX_SIZE;
    }
    g_snor_detected_size = det;
}

void snor_init(void) {
    crc32_init_table();
    g_snor_erases = 0;
    g_snor_programs = 0;
    g_snor_saved_valid = false;
    g_snor_has_idle_bit = false;
    g_snor_unit_size = SC2007_SNOR_UNIT_SIZE;

    /*
     * Probe BootFW hardware sector-size strap on GPIO 0x0D151058 bit 9
     * (BootFW SerialNorDriver.c: (((*(u32*)0x0D151058) << 7) & 0x10000) + 0x10000):
     *   bit 9 == 0 -> 64 KiB sector (0x10000)
     *   bit 9 == 1 -> 128 KiB sector (0x20000, e.g. Micron MT35XU01G)
     * Prevents 0xDC0B0001 sector erases from wiping adjacent 64 KiB halves on
     * 128 KiB strapped bodies while keeping 64 KiB targets unchanged.
     */
    fault_info_t fi;
    uint32_t gpio58 = 0u;
    if (probe_read32(SC2007_USB0_MUX_GPIO, &gpio58, &fi) == 0) {
        uint32_t strap_sz = (((gpio58 << 7) & 0x10000u) + 0x10000u);
        if (strap_sz > g_snor_unit_size) {
            g_snor_unit_size = strap_sz;
        }
    }

    /*
     * Preserve BootFW's active Octal-DDR PHY-tuned XIP configuration
     * (e.g. +0x00 = 0x030000C9, +0x58 = 2). Never overwrite OSPI_REG_CFG
     * during read-only init; only switch temporarily around indirect writes.
     */
    if (probe_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_CFG, &g_snor_saved_cfg, &fi) == 0) {
        g_snor_has_idle_bit = ((g_snor_saved_cfg & (1u << 31)) != 0u);
        (void)probe_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_DEV_INSTR, &g_snor_saved_instr, &fi);
        (void)probe_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_RD_CAP,    &g_snor_saved_rdcap, &fi);
        (void)probe_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_REMAP,     &g_snor_saved_remap, &fi);
        (void)probe_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_SRAM_PART, &g_snor_saved_sram,  &fi);
        g_snor_saved_valid = true;
    }

    snor_probe_capacity();
}

uint32_t snor_unit_size(void) {
    return g_snor_unit_size ? g_snor_unit_size : SC2007_SNOR_UNIT_SIZE;
}

uint32_t snor_detected_size(void) {
    return g_snor_detected_size ? g_snor_detected_size : SC2007_SNOR_WIN_SIZE;
}

uint32_t snor_jedec_id(void) {
    return g_snor_jedec_id;
}

uint8_t snor_jedec_opcode(void) {
    return g_snor_jedec_op;
}

uint32_t snor_alias_mib(void) {
    return g_snor_alias_mib;
}

static int snor_check_range(uint32_t off, uint32_t len) {
    uint32_t lim = snor_detected_size();
    if (lim > SC2007_SNOR_MAX_SIZE) {
        lim = SC2007_SNOR_MAX_SIZE;
    }
    if (off > lim || len > lim - off) {
        return NKNS_ERR_BAD_ARG;
    }
    return NKNS_OK;
}

static int snor_check_write_range(uint32_t off, uint32_t len, uint32_t flags) {
#if NKN_READONLY_NOR
    (void)off;
    (void)len;
    (void)flags;
    return NKNS_ERR_DANGER;
#else
    if (len == 0u || off > SC2007_SNOR_WIN_SIZE || len > SC2007_SNOR_WIN_SIZE - off) {
        return NKNS_ERR_BAD_ARG;
    }
    /* BootFW [0x000000..0x15FFFF] is NEVER writable/erasable. */
    if (off < SC2007_SNOR_BOOT_END) {
        return NKNS_ERR_DANGER;
    }
    /* Calibration tail [SC2007_SNOR_EG_END..end) requires explicit tail danger opt-in. */
    if (off + len > SC2007_SNOR_EG_END && !(flags & SNOR_FLAG_ALLOW_TAIL_DANGER)) {
        return NKNS_ERR_DANGER;
    }
    return NKNS_OK;
#endif
}

/*
 * Read from SC2007 Cadence OSPI XIP window (0x4000_0000..0x47FF_FFFF) using
 * strictly 32-bit aligned word loads. On real Z8 silicon, BootFW leaves OSPI
 * in Octal-DDR (DTR) XIP mode (+0x00 = 0x830000C9) where 8-bit ldrb accesses
 * raise a hardware Data Abort, while 32-bit ldr w accesses succeed cleanly.
 */
static uint8_t g_snor_chunk[4096];

int snor_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if ((!dst && len > 0u) || snor_check_range(off, len) != NKNS_OK) {
        return NKNS_ERR_BAD_ARG;
    }
    if (len == 0u) {
        return NKNS_OK;
    }

    dsb_sy();

    /* Fault-guard the initial aligned word so unmapped/disabled XIP never panics. */
    uint32_t first_off = off & ~3u;
    uint32_t word = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_SNOR_WIN_BASE + (uint64_t)first_off, &word, &fi) != 0) {
        return NKNS_ERR_FAULT;
    }

    uint32_t pos = off;
    uint32_t rem = len;
    uint8_t *out = dst;

    /* Unaligned head bytes from the already-probed word. */
    if ((pos & 3u) != 0u) {
        uint32_t skip = pos & 3u;
        uint32_t take = 4u - skip;
        if (take > rem) {
            take = rem;
        }
        uint8_t tmp[4];
        wr_le32(tmp, word);
        for (uint32_t i = 0; i < take; i++) {
            *out++ = tmp[skip + i];
        }
        pos += take;
        rem -= take;
    }

    /* Aligned 32-bit interior XIP word loads (paired into 64-bit/32-bit DDR4 stores). */
    const volatile uint32_t *src32 =
        (const volatile uint32_t *)(SC2007_SNOR_WIN_BASE + (uint64_t)pos);
    if ((((uint64_t)out) & 7ULL) == 0ULL && rem >= 8u) {
        uint64_t *dst64 = (uint64_t *)out;
        while (rem >= 32u) {
            uint32_t w0 = src32[0], w1 = src32[1];
            uint32_t w2 = src32[2], w3 = src32[3];
            uint32_t w4 = src32[4], w5 = src32[5];
            uint32_t w6 = src32[6], w7 = src32[7];
            dst64[0] = (uint64_t)w0 | ((uint64_t)w1 << 32);
            dst64[1] = (uint64_t)w2 | ((uint64_t)w3 << 32);
            dst64[2] = (uint64_t)w4 | ((uint64_t)w5 << 32);
            dst64[3] = (uint64_t)w6 | ((uint64_t)w7 << 32);
            src32 += 8;
            dst64 += 4;
            pos += 32u;
            rem -= 32u;
        }
        while (rem >= 8u) {
            uint32_t w0 = src32[0], w1 = src32[1];
            *dst64++ = (uint64_t)w0 | ((uint64_t)w1 << 32);
            src32 += 2;
            pos += 8u;
            rem -= 8u;
        }
        out = (uint8_t *)dst64;
    } else if ((((uint64_t)out) & 3ULL) == 0ULL && rem >= 4u) {
        uint32_t *dst32 = (uint32_t *)out;
        while (rem >= 4u) {
            *dst32++ = *src32++;
            pos += 4u;
            rem -= 4u;
        }
        out = (uint8_t *)dst32;
    }
    while (rem >= 4u) {
        uint32_t w = *src32++;
        wr_le32(out, w);
        out += 4u;
        pos += 4u;
        rem -= 4u;
    }

    /* Trailing tail bytes (< 4B) via one final aligned 32-bit load. */
    if (rem > 0u) {
        uint32_t w = *src32;
        uint8_t tmp[4];
        wr_le32(tmp, w);
        for (uint32_t i = 0; i < rem; i++) {
            *out++ = tmp[i];
        }
    }

    return NKNS_OK;
}

int snor_crc32(uint32_t off, uint32_t len, uint32_t *out_crc) {
    if (!out_crc || snor_check_range(off, len) != NKNS_OK) {
        return NKNS_ERR_BAD_ARG;
    }
    if (len == 0u) {
        *out_crc = 0u;
        return NKNS_OK;
    }
#if defined(__aarch64__) && defined(__ELF__)
    if ((off & 3u) == 0u && (len & 3u) == 0u && crc32_hw_supported()) {
        dsb_sy();
        uint32_t first_word = 0u;
        fault_info_t fi;
        if (probe_read32(SC2007_SNOR_WIN_BASE + (uint64_t)off, &first_word, &fi) != 0) {
            return NKNS_ERR_FAULT;
        }
        uint32_t c = 0xFFFFFFFFu;
        const volatile uint32_t *src32 =
            (const volatile uint32_t *)(SC2007_SNOR_WIN_BASE + (uint64_t)off);
        uint32_t done = 0u;
        while (done < len) {
            uint32_t batch = len - done;
            if (batch > 0x40000u) {
                batch = 0x40000u; /* 256 KiB between USB polls */
            }
            uint32_t words = batch >> 2;
            while (words >= 4u) {
                uint32_t w0 = src32[0];
                uint32_t w1 = src32[1];
                uint32_t w2 = src32[2];
                uint32_t w3 = src32[3];
                __asm__(".arch_extension crc\n"
                        "crc32w %w0, %w0, %w1\n"
                        "crc32w %w0, %w0, %w2\n"
                        "crc32w %w0, %w0, %w3\n"
                        "crc32w %w0, %w0, %w4"
                        : "+r"(c)
                        : "r"(w0), "r"(w1), "r"(w2), "r"(w3));
                src32 += 4;
                words -= 4u;
            }
            while (words > 0u) {
                uint32_t w = *src32++;
                __asm__(".arch_extension crc\ncrc32w %w0, %w0, %w1" : "+r"(c) : "r"(w));
                words--;
            }
            done += batch;
            if (usb_dwc3_present()) {
                usb_cdc_poll();
            }
        }
        *out_crc = c ^ 0xFFFFFFFFu;
        return NKNS_OK;
    }
#endif
    uint32_t crc = 0u;
    uint32_t done = 0u;
    while (done < len) {
        uint32_t chunk = len - done;
        if (chunk > sizeof(g_snor_chunk)) {
            chunk = (uint32_t)sizeof(g_snor_chunk);
        }
        int rc = snor_read(off + done, g_snor_chunk, chunk);
        if (rc != NKNS_OK) {
            return rc;
        }
        crc = crc32_update(crc, g_snor_chunk, chunk);
        done += chunk;
        if ((done & 0x3FFFFu) == 0u && usb_dwc3_present()) {
            usb_cdc_poll();
        }
    }
    *out_crc = crc;
    return NKNS_OK;
}

int snor_hash(uint32_t off, uint32_t len, uint32_t *out_crc, uint8_t out_sha256[32]) {
    if (snor_check_range(off, len) != NKNS_OK) {
        return NKNS_ERR_BAD_ARG;
    }
    uint32_t crc = 0u;
    sha256_ctx_t sha;
    if (out_sha256) {
        sha256_init(&sha);
    }
    uint32_t done = 0u;
    while (done < len) {
        uint32_t chunk = len - done;
        if (chunk > sizeof(g_snor_chunk)) {
            chunk = (uint32_t)sizeof(g_snor_chunk);
        }
        int rc = snor_read(off + done, g_snor_chunk, chunk);
        if (rc != NKNS_OK) {
            return rc;
        }
        if (out_crc) {
            crc = crc32_update(crc, g_snor_chunk, chunk);
        }
        if (out_sha256) {
            sha256_update(&sha, g_snor_chunk, chunk);
        }
        done += chunk;
        if ((done & 0x3FFFFu) == 0u && usb_dwc3_present()) {
            usb_cdc_poll();
        }
    }
    if (out_crc) {
        *out_crc = crc;
    }
    if (out_sha256) {
        sha256_final(&sha, out_sha256);
    }
    return NKNS_OK;
}

static int snor_erase_region_stig(uint32_t off, uint32_t len, uint32_t stig_cmd,
                                  uint32_t expected_crc32, uint32_t flags) {
    int rc = snor_check_write_range(off, len, flags);
    if (rc != NKNS_OK) {
        return rc;
    }
    if ((off & (len - 1u)) != 0u) {
        return NKNS_ERR_BAD_ARG;
    }

    /* Live CRC-32 match required for tail danger and whenever requested. */
    if ((flags & SNOR_FLAG_CHECK_CRC) || (off + len > SC2007_SNOR_EG_END)) {
        uint32_t live_crc = 0;
        rc = snor_crc32(off, len, &live_crc);
        if (rc != NKNS_OK) {
            return rc;
        }
        if (live_crc != expected_crc32) {
            return NKNS_ERR_CRC;
        }
    }

    rc = snor_wait_flash_ready(1000);
    if (rc != NKNS_OK) {
        return rc;
    }

    rc = snor_stig_exec(STIG_CMD_CLFSR, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }

    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_STIG_ADDR, off);

    rc = snor_stig_exec(STIG_CMD_WEL, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }

    rc = snor_stig_exec(stig_cmd, NULL);
    if (rc != NKNS_OK) {
        (void)snor_stig_exec(STIG_CMD_WRDI, NULL);
        return rc;
    }

    rc = snor_wait_flash_ready(5000);
    if (rc != NKNS_OK) {
        (void)snor_stig_exec(STIG_CMD_WRDI, NULL);
        return rc;
    }

    uint32_t fsr = 0;
    rc = snor_stig_exec(STIG_CMD_RDFSR, &fsr);
    (void)snor_stig_exec(STIG_CMD_WRDI, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }
    if ((fsr & 0x80u) == 0u || (fsr & 0x20u) != 0u) {
        return NKNS_ERR_IO;
    }

    dsb_sy();
    isb();

    /* Verify entire erased region reads back all-0xFF via 32-bit XIP loads. */
    const volatile uint32_t *words =
        (const volatile uint32_t *)(SC2007_SNOR_WIN_BASE + (uint64_t)off);
    for (uint32_t i = 0; i < len / 4u; i++) {
        if (words[i] != 0xFFFFFFFFu) {
            return NKNS_ERR_VERIFY;
        }
    }

    g_snor_erases++;
    return NKNS_OK;
}

int snor_erase_unit_64k(uint32_t unit, uint32_t expected_crc32, uint32_t flags) {
    uint32_t unit_sz = snor_unit_size();
    uint32_t total_units = SC2007_SNOR_WIN_SIZE / unit_sz;
    if (unit >= total_units) {
        return NKNS_ERR_BAD_ARG;
    }
    return snor_erase_region_stig(unit * unit_sz, unit_sz, STIG_CMD_ERASE_SECTOR,
                                  expected_crc32, flags);
}

int snor_erase_subsector_4k(uint32_t off, uint32_t expected_crc32, uint32_t flags) {
    if ((off & 0xFFFu) != 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    return snor_erase_region_stig(off, 4096u, STIG_CMD_ERASE_4K,
                                  expected_crc32, flags);
}

int snor_program_page(uint32_t off, const uint8_t *data, uint32_t len, uint32_t flags) {
    if (!data || len == 0u || len > 256u || (len & 3u) != 0u || (off & 3u) != 0u) {
        return NKNS_ERR_BAD_ARG;
    }
    if (((off & 255u) + len) > 256u) {
        return NKNS_ERR_BAD_ARG;
    }

    int rc = snor_check_write_range(off, len, flags);
    if (rc != NKNS_OK) {
        return rc;
    }

    rc = snor_wait_flash_ready(1000);
    if (rc != NKNS_OK) {
        return rc;
    }

    /* Match BootFW SerialNorDriver.c (0x08203b28): issue WEL before indirect write cfg. */
    rc = snor_stig_exec(STIG_CMD_WEL, NULL);
    if (rc != NKNS_OK) {
        return rc;
    }

    snor_apply_program_cfg();

    /* Clear completion flag, configure target offset/length, trigger write. */
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_IND_WR, 0x20u);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_DAC_ADDR, off);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_IND_ADDR, off);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_IND_BYTES, len);
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_IND_WR, 0x01u);

    /* Stream 32-bit little-endian words sequentially to DAC window. */
    for (uint32_t i = 0; i < len; i += 4u) {
        uint32_t word = rd_le32(data + i);
        mmio_write32(SC2007_SNOR_WIN_BASE + (uint64_t)off + (uint64_t)i, word);
    }

    /* Poll indirect write completion (bit 5 = 0x20). */
    uint64_t start = arch_cntpct();
    uint64_t limit = arch_cntfrq() / 2ULL; /* 500 ms */
    while ((mmio_read32(SC2007_SNOR_CTRL_BASE + OSPI_REG_IND_WR) & 0x20u) == 0u) {
        delay_us(50);
        if ((arch_cntpct() - start) > limit) {
            snor_restore_xip_cfg();
            return NKNS_ERR_IO;
        }
    }
    mmio_write32(SC2007_SNOR_CTRL_BASE + OSPI_REG_IND_WR, 0x20u);

    rc = snor_wait_flash_ready(1000);
    snor_restore_xip_cfg();
    if (rc != NKNS_OK) {
        return rc;
    }

    dsb_sy();
    isb();

    /* Mandatory byte-for-byte readback verification using 32-bit word XIP reads. */
    uint8_t rb[256];
    if (snor_read(off, rb, len) != NKNS_OK || kmemcmp(rb, data, len) != 0) {
        return NKNS_ERR_VERIFY;
    }

    g_snor_programs++;
    return NKNS_OK;
}

uint32_t snor_stat_erases(void)   { return g_snor_erases; }
uint32_t snor_stat_programs(void) { return g_snor_programs; }
