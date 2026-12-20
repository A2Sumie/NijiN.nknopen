/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Clean-room streaming official legacy Nikon .bin firmware package inspector,
 * external key.json / NKNKEY.BIN loader, 3-table XOR stream decryptor, and
 * full two-level CRC-16-XMODEM verifier for nknboot EL3.
 *
 * Zero Nikon firmware bytes and zero key tables are embedded in this binary.
 */

#ifndef NKNBOOT_FW_PKG_H
#define NKNBOOT_FW_PKG_H

#include "nknboot.h"
#include "sdhci_fat32.h"

#define FW_PKG_KIND_RAW    0u
#define FW_PKG_KIND_LEGACY 1u /* 32 ASCII spaces at offset 0x20 (Z 8 / Z 9 / EXPEED 6) */
#define FW_PKG_KIND_NEWER  2u /* 32 ASCII spaces at offset 0x260 (unsupported newer scheme) */

#define FW_PKG_HEADER_SIZE 0x20u
#define FW_PKG_SPACE_LEN   0x20u
#define FW_PKG_TRAILER_LEN 16u
#define FW_PKG_MAX_MODS    64u

typedef struct {
    uint8_t t1[256];
    uint8_t t2[256];
    uint8_t t3[256];
    bool    loaded;
    char    source[24];
} fw_pkg_key_t;

typedef struct {
    bool     has_key;
    char     key_name[24];
    uint32_t pkg_count;        /* number of legacy official .bin packages in card root */
    bool     matches_model;    /* true if pkg_name matches this model's official root filename */
    char     pkg_name[64];     /* first detected legacy official .bin filename */
    uint32_t pkg_size;
    bool     saw_newer;        /* true if an unsupported 0x260-scheme package was seen */
    char     newer_name[64];
} fw_pkg_card_probe_t;

typedef struct {
    char     pkg_name[64];
    char     eg_name[20];
    char     li_name[20];
    uint32_t module_count;
    uint32_t eg_body_off;      /* body-relative offset (file offset = 0x20 + eg_body_off) */
    uint32_t eg_mod_len;       /* total module bytes including 2B BE CRC-16 trailer */
    uint32_t eg_flash_len;     /* eg_mod_len - 2 (exact bytes to program to NOR EG) */
    uint16_t eg_crc16;
    uint16_t pkg_crc16;
    bool     has_li;
    bool     li_nisi_ok;
    uint8_t  eg_sha256[32];    /* SHA-256 of decrypted eg payload (eg_flash_len bytes) */
    uint8_t  raw_sha256[32];   /* SHA-256 of raw encrypted .bin file */
} fw_pkg_plan_t;

/* Classify the first 0x280 bytes of an opened file (or buffer). */
uint32_t fw_pkg_detect_header(const uint8_t *buf, uint32_t len);

/* Load external key tables from /key.json, /KEY.JSN, or /NKNKEY.BIN on card. */
int fw_pkg_load_key_from_card(fw_pkg_key_t *out);

/* Read-only scan of card root for key file + legacy official Nikon .bin package(s). */
void fw_pkg_scan_card(fw_pkg_card_probe_t *out);

/* In-place stateless XOR decryption for body bytes [body_off .. body_off + len). */
void fw_pkg_decrypt_body_range(const fw_pkg_key_t *key, uint32_t body_off,
                               uint8_t *buf, uint32_t len);

/*
 * Full streaming Pass-1 verification of an official legacy Nikon .bin file:
 *   - Validates outer container layout, directory extents, zero reserved bytes
 *   - Verifies target model EG module prefix safety (e.g. eg2070 on Z8, eg1990 on Z9)
 *   - Streams and decrypts the entire file with zero large RAM buffer, checking:
 *       * raw file SHA-256 (optional check against expected_raw_sha256)
 *       * EVERY module's CRC-16-XMODEM trailer
 *       * outer package CRC-16-XMODEM + 14 trailing zero bytes
 *       * EG AArch64 first-instruction sanity & non-NISI check
 *       * companion LI NISI header sanity (if present)
 * Returns NKNS_OK with populated *out_plan, or error code + UART diagnostic.
 */
int fw_pkg_verify_file(const char *pkg_name,
                       const fw_pkg_key_t *key,
                       const uint8_t *expected_raw_sha256,
                       fw_pkg_plan_t *out_plan,
                       const char **out_reason);

#endif /* NKNBOOT_FW_PKG_H */
