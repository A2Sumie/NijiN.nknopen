/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Card-target NAND/NOR full backup engine:
 *   - Online NKNS v1 command CARD_BACKUP (0x0042)
 *   - Zero-USB autonomous boot trigger NKNBKP.TXT -> writes non-overwriting
 *     0:/NKNDUMP/DUMPxxxx/ folders + INDEX.LOG + multi-copy NAND support.
 *   - MULTI=1 by default (keeps NKNBKP.TXT intact unless ONCE=1 / AUTO_RENAME=1).
 */

#ifndef NKNBOOT_BACKUP_CARD_H
#define NKNBOOT_BACKUP_CARD_H

#include "nknboot.h"

#define CARD_BKP_NAND_PHYS    0x01u
#define CARD_BKP_NAND_LOGICAL 0x02u
#define CARD_BKP_NOR          0x04u
#define CARD_BKP_ALL          (CARD_BKP_NAND_PHYS | CARD_BKP_NAND_LOGICAL | CARD_BKP_NOR)
#define CARD_BKP_MAX_COPIES   8u

typedef struct {
    uint32_t status;
    uint32_t scope_done;
    uint32_t nor_bytes;
    uint32_t nor_crc32;
    uint32_t nand_phys_pages;
    uint32_t nand_phys_crc32;
    uint32_t nand_log_pages;
    uint32_t nand_log_crc32;
    uint32_t boot_crc32;
    uint32_t tail_crc32;
    uint32_t dump_slot;
    uint32_t nand_copies_done;
    uint32_t nand_all_match;
} card_backup_result_t;

typedef void (*card_backup_progress_fn)(const char *stage, uint32_t cur, uint32_t total, void *ctx);

void card_backup_set_progress_cb(card_backup_progress_fn cb, void *ctx);

int card_backup_execute_ex(uint32_t scope_mask,
                           uint32_t max_nor_bytes,
                           uint32_t max_nand_pages,
                           uint32_t nand_copies,
                           const char *req_model,
                           card_backup_result_t *out);

int card_backup_execute(uint32_t scope_mask,
                        uint32_t max_nor_bytes,
                        uint32_t max_nand_pages,
                        card_backup_result_t *out);

int card_backup_run_from_card(card_backup_result_t *out);

#endif /* NKNBOOT_BACKUP_CARD_H */
