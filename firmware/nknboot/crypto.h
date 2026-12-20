/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Pure freestanding IEEE 802.3 CRC-32, CRC-16-XMODEM, and FIPS 180-4 SHA-256.
 */

#ifndef NKNBOOT_CRYPTO_H
#define NKNBOOT_CRYPTO_H

#include "nknboot.h"

/* IEEE 802.3 CRC-32 */
void     crc32_init_table(void);
bool     crc32_hw_supported(void);
uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len);
uint32_t crc32_calc(const uint8_t *data, size_t len);

/* CRC-16-XMODEM (poly 0x1021, init 0x0000, big-endian) */
uint16_t crc16_xmodem_update(uint16_t crc, const uint8_t *data, size_t len);

/* SHA-256 */
typedef struct {
    uint32_t state[8];
    uint64_t total_bits;
    uint8_t  buf[64];
    size_t   buf_len;
} sha256_ctx_t;

void sha256_init(sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]);
void sha256_calc(const uint8_t *data, size_t len, uint8_t out[32]);

#endif /* NKNBOOT_CRYPTO_H */
