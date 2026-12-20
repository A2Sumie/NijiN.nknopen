/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 Cadence OSPI SNOR controller (0x0E00_7000) & XIP DAC window (0x4000_0000).
 */

#ifndef NKNBOOT_SNOR_H
#define NKNBOOT_SNOR_H

#include "nknboot.h"

#define SNOR_FLAG_ALLOW_TAIL_DANGER (1u << 0)
#define SNOR_FLAG_CHECK_CRC         (1u << 1)
#define SC2007_SNOR_MAX_SIZE        0x10000000u /* 256 MiB max safe DAC aperture */

void     snor_init(void);
uint32_t snor_unit_size(void);
uint32_t snor_detected_size(void);
uint32_t snor_jedec_id(void);
uint8_t  snor_jedec_opcode(void);
uint32_t snor_alias_mib(void);
int      snor_read(uint32_t off, uint8_t *dst, uint32_t len);
int      snor_crc32(uint32_t off, uint32_t len, uint32_t *out_crc);
int      snor_hash(uint32_t off, uint32_t len, uint32_t *out_crc, uint8_t out_sha256[32]);
int      snor_erase_unit_64k(uint32_t unit, uint32_t expected_crc32, uint32_t flags);
int      snor_erase_subsector_4k(uint32_t off, uint32_t expected_crc32, uint32_t flags);
int      snor_program_page(uint32_t off, const uint8_t *data, uint32_t len, uint32_t flags);

uint32_t snor_stat_erases(void);
uint32_t snor_stat_programs(void);

#endif /* NKNBOOT_SNOR_H */
