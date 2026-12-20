/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * SC2007 EXS_NF NAND controller (0x1780_0000) and read-only ANAND FTL mount.
 */

#ifndef NKNBOOT_NAND_H
#define NKNBOOT_NAND_H

#include "nknboot.h"

#define NAND_MAIN_SIZE       2048u
#define NAND_OOB_SIZE        64u
#define NAND_PAGE_SIZE       (NAND_MAIN_SIZE + NAND_OOB_SIZE)
#define NAND_MAX_MAIN_SIZE   4096u
#define NAND_MAX_OOB_SIZE    256u
#define NAND_MAX_PAGE_SIZE   (NAND_MAX_MAIN_SIZE + NAND_MAX_OOB_SIZE)
#define NAND_PPB             64u
#define NAND_TOTAL_BLOCKS    1024u
#define NAND_MAX_BLOCKS      16384u
#define NAND_TOTAL_PAGES     (NAND_TOTAL_BLOCKS * NAND_PPB)
#define NAND_ANAND_L2P_PAGES 108u
#define NAND_ANAND_MAX_L2P_P 512u
#define NAND_ANAND_MAX_LPNS  (NAND_ANAND_MAX_L2P_P * 512u)

typedef struct {
    uint32_t mounted;
    uint32_t total_blocks;
    uint32_t logical_pages;
    uint32_t mapped_pages;
    uint64_t sb_seq;
    uint32_t root_block;
    uint8_t  nisi_magic[4];
} nand_info_t;

typedef struct {
    uint32_t ctrl_ver;
    uint32_t ctrl_feat;
    uint32_t dev_params0;
    uint32_t dev_params1;
    uint32_t dev_geom;
    uint32_t dev_areas;
    uint32_t dev_feat;
    uint32_t dev_blks;
    uint32_t dev_rev;
    uint8_t  mfr_id;
    uint8_t  dev_id;
    uint8_t  onfi;
    uint8_t  luns;
    uint32_t page_bytes;
    uint32_t spare_bytes;
    uint32_t meta_bytes;
    uint32_t ppb;
    uint32_t total_blocks;
} nand_hw_diag_t;

typedef struct {
    uint32_t status;
    uint32_t pages_written;
    uint32_t blocks_erased;
    uint32_t bad_blocks_factory;
    uint32_t bad_blocks_runtime;
    uint32_t root_block;
    uint32_t sb_block;
    uint32_t nisi_crc32;
} nand_restore_result_t;

typedef void (*nand_progress_fn)(const char *stage, uint32_t cur, uint32_t total, void *ctx);

int  nand_init_and_mount(void);
int  nand_device_reset(void);
bool nand_block_is_good(uint32_t blk);
int  nand_erase_block(uint32_t blk);
int  nand_program_page(uint32_t phys_page, const uint8_t *main_in, const uint8_t oob24[24]);
int  nand_mark_block_bad(uint32_t blk);
bool nand_probe_nisi_file(uint32_t dir_clus, const char *filename, uint32_t *out_pages);
int  nand_restore_nisi_from_file(uint32_t dir_clus,
                                 const char *filename,
                                 nand_progress_fn prog_cb,
                                 void *prog_ctx,
                                 nand_restore_result_t *out);
int  nand_read_phys(uint32_t phys_page, uint8_t *main_out, uint8_t *oob_out);
int  nand_read_phys_ex(uint32_t phys_page,
                       uint8_t *main_out, uint32_t main_cap,
                       uint8_t *oob_out, uint32_t oob_cap);
int  nand_read_logical(uint32_t lpn, uint8_t *main_out);
void nand_get_info(nand_info_t *out);
void nand_get_hw_diag(uint32_t *geom, uint32_t *blks, uint32_t *feat);
void nand_get_full_diag(nand_hw_diag_t *out);
uint32_t nand_page_size(void);
uint32_t nand_oob_size(void);
uint32_t nand_ppb(void);
uint32_t nand_total_blocks(void);
bool nand_hw_is_ready(void);
bool nand_is_ready(void);
bool nand_is_real_silicon(void);
uint64_t nand_dma_buf_addr(void);
uint32_t nand_last_err_stage(void);
uint32_t nand_last_nf_status(void);

#endif /* NKNBOOT_NAND_H */
