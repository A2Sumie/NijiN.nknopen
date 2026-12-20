/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Unified card storage stack:
 *   - SC2007 CFexpress Type B PCIe/NVMe (Port 2 PCIE10 / Port 0 PCIE00)
 *   - SC2007 SDHCI v3 PIO fallback (0x1782_0000)
 *   - MBR / superfloppy FAT32 and exFAT full read/write/create/rename engine
 */

#ifndef NKNBOOT_SDHCI_FAT32_H
#define NKNBOOT_SDHCI_FAT32_H

#include "nknboot.h"

#define CARD_FS_NONE          0u
#define CARD_FS_FAT32         1u
#define CARD_FS_EXFAT         2u

#define CARD_BACKEND_NONE     0u
#define CARD_BACKEND_SDHCI    1u
#define CARD_BACKEND_NVME_CFE 2u

typedef struct {
    uint32_t ready;
    uint32_t sdhc;
    uint32_t part_lba;
    uint32_t part_sectors;
    uint8_t  fs_type;
    uint8_t  sec_per_clus;     /* clamped to 255 for legacy reporting; use sec_per_clus_u32 internally */
    uint8_t  num_fats;
    uint8_t  bus_width;
    uint16_t rsvd_sec_cnt;
    uint16_t fsinfo_sec;
    uint32_t fat_start_lba;
    uint32_t data_start_lba;
    uint32_t root_clus;
    uint32_t fat_sz_32;
    uint32_t total_clusters;
    uint8_t  backend;
    uint8_t  cfe_port;
    uint16_t reserved_pad;
    uint32_t sec_per_clus_u32;
    uint64_t part_lba64;
    uint64_t part_sectors64;
    uint64_t fat_start_lba64;
    uint64_t data_start_lba64;
    uint32_t exfat_bitmap_clus;
    uint32_t exfat_active_fat;
    uint64_t exfat_bitmap_len;
} card_info_t;

typedef struct {
    uint32_t first_clus;
    uint32_t cur_clus;
    uint32_t file_size;
    uint32_t pos;
    uint32_t clus_sec_idx;
    uint32_t sec_off;
    uint8_t  sec_buf[512];
    bool     sec_valid;
    bool     no_fat_chain;
} fat32_file_t;

typedef struct {
    uint64_t dir_lba;
    uint32_t dir_idx;
    uint32_t first_clus;
    uint32_t cur_clus;
    uint32_t clus_sec_idx;
    uint32_t sec_off;
    uint32_t bytes_written;
    uint8_t  sec_buf[512];
    bool     open;
    uint64_t exfat_slot_lba[3];
    uint32_t exfat_slot_idx[3];
    uint8_t  exfat_entries[96];
} fat32_write_file_t;

int  card_init_and_mount(void);
void card_shutdown(void);
bool card_is_ready(void);
void card_get_info(card_info_t *out);
int  sdhci_read_sector(uint32_t lba, uint8_t out[512]);
int  sdhci_write_sector(uint32_t lba, const uint8_t in[512]);
int  sdhci_write_sectors(uint32_t lba, const uint8_t *in, uint32_t count);

typedef struct {
    char     name[64];
    char     short83[16];
    uint32_t first_clus;
    uint32_t file_size;
    bool     no_fat_chain;
    bool     is_dir;
} fat32_root_entry_t;

typedef bool (*fat32_enum_cb_t)(const fat32_root_entry_t *ent, void *ctx);

uint32_t fat32_root_cluster(void);
int  fat32_enum_dir(uint32_t dir_clus, bool include_dirs, fat32_enum_cb_t cb, void *ctx);
int  fat32_enum_root(fat32_enum_cb_t cb, void *ctx);
int  fat32_find_subdir(uint32_t parent_clus, const char *name, uint32_t *out_clus);
int  fat32_mkdir_in(uint32_t parent_clus, const char *name83, uint32_t *out_clus);
int  fat32_open_entry(const fat32_root_entry_t *ent, fat32_file_t *out);
int  fat32_open_in_dir(uint32_t dir_clus, const char *name, fat32_file_t *out);
int  fat32_open_root(const char *name, fat32_file_t *out);
int  fat32_seek(fat32_file_t *f, uint32_t pos);
int  fat32_read(fat32_file_t *f, void *buf, uint32_t len, uint32_t *out_read);

int  fat32_create_in_dir(uint32_t dir_clus, const char *name83, fat32_write_file_t *out);
int  fat32_create_root(const char *name83, fat32_write_file_t *out);
int  fat32_write(fat32_write_file_t *f, const void *buf, uint32_t len);
int  fat32_close(fat32_write_file_t *f);
int  fat32_rename_root(const char *old_name83, const char *new_name83);
int  fat32_free_bytes(uint64_t *out_free);

#endif /* NKNBOOT_SDHCI_FAT32_H */
