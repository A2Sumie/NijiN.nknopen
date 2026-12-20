/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Finger-friendly full-screen bare-metal touch recovery UI for Nikon Z 8
 * (SC2007 DISP 1024x682 + I2C0 0x55 capacitive touch + EX2070 keypad fallback).
 *
 * Design principles:
 *   - No top header bar or status pill strip; entire screen is large touch tiles.
 *   - Never displays unreadable or unverified battery telemetry; displays compact
 *     SOC + pack badge (EN-EL15c / 3P) only when live EX2070 SPI fuel-gauge
 *     telemetry (body[0x15]/body[0x14]) is verified, and shows a red <25% low-battery
 *     warning on destructive Patch / Restore confirmation modals.
 *   - Backup-presence gate: when no full NOR backup exists on card, patch-only
 *     operations (Upgrade ml_stub / Uninstall Patch) are greyed out until either
 *     a backup exists or the explicit RED "Allow No-Backup Ops" bar is toggled.
 *   - Full-screen confirmation modal with giant CANCEL / CONFIRM buttons.
 *   - Touch stays 100% live concurrently with USB CDC-ACM service.
 */

#ifndef NKNBOOT_CAMERA_UI_H
#define NKNBOOT_CAMERA_UI_H

#include "nknboot.h"
#include "keypad.h"
#include "fw_pkg.h"
#include "recovery.h"

#define CAMERA_UI_MENU_COUNT     7u
#define CAMERA_UI_HOME_NOBKP_IDX 7u /* D-pad focus index for RED Allow No-Backup bar */
#define CAMERA_UI_ADV_MAX_SRCS   12u

typedef enum {
    UI_SCREEN_HOME        = 0,
    UI_SCREEN_ADV_RESTORE = 1,
    UI_SCREEN_CONFIRM     = 2,
} camera_ui_screen_t;

typedef enum {
    UI_CONFIRM_NEUTRAL = 0,
    UI_CONFIRM_WARN    = 1,
    UI_CONFIRM_DANGER  = 2,
} camera_ui_confirm_tone_t;

typedef enum {
    UI_MENU_BACKUP_PATCH    = 0, /* Backup and Patch */
    UI_MENU_UPGRADE_STUB    = 1, /* Patch ml_stub */
    UI_MENU_UNINSTALL_PATCH = 2, /* Revert Patch */
    UI_MENU_BACKUP_ONLY     = 3, /* Backup Only */
    UI_MENU_RESTORE_BIN     = 4, /* Firmware Restore */
    UI_MENU_ADV_RESTORE     = 5, /* Advanced Restore */
    UI_MENU_EXIT_REBOOT     = 6, /* Exit SAPP */
} camera_ui_item_t;

typedef enum {
    UI_ACTION_NONE      = 0,
    UI_ACTION_RUN_ITEM  = 1,
    UI_ACTION_REFRESH   = 2,
    UI_ACTION_POWER_OFF = 3,
} camera_ui_action_t;

typedef enum {
    UI_EXEC_CONTINUE  = 0,
    UI_EXEC_ENTER_USB = 1,
    UI_EXEC_POWER_OFF = 2,
} camera_ui_exec_t;

typedef enum {
    UI_LOG_INFO = 0,
    UI_LOG_OK   = 1,
    UI_LOG_WARN = 2,
    UI_LOG_ERR  = 3,
} camera_ui_log_level_t;

typedef struct {
    char     label[28];
    uint32_t dir_clus;
    uint32_t slot_num;
    bool     has_nor;
    bool     nor_is_full;
    char     nor_file[32];
    bool     has_nand;
    char     nand_file[32];
    uint32_t nand_pages;
    bool     has_nand_phy_only;
    uint32_t nand_phy_size;
    bool     has_bkp_log;
    bool     is_complete_backup;
} camera_ui_adv_src_t;

typedef struct {
    uint32_t screen;
    uint32_t prev_screen;
    uint32_t selected; /* 0..7 tiles, or 8=RED Allow No-Backup bar when !has_valid_backup */
    bool     dirty;

    /* Two-step touch interaction: first tap selects, second tap enters/activates */
    bool     home_touch_armed;
    bool     confirm_touch_armed;
    bool     adv_touch_armed;
    uint32_t adv_touch_target; /* 0=prev, 1=src, 2=next, 3=nor, 4=nand, 5=start, 6=back */

    /* Backup-presence safety gate & explicit red override */
    bool     has_valid_backup;
    bool     allow_no_backup;

    /* Full-screen confirmation modal state */
    bool     confirm_from_adv;
    uint32_t confirm_item;
    uint32_t confirm_focus; /* 0=Cancel, 1=Proceed (default 1 for 2x OK) */
    uint8_t  confirm_tone;  /* camera_ui_confirm_tone_t */
    uint8_t  confirm_line_tone[4]; /* 0=white, 1=sub, 2=amber, 3=red */
    char     confirm_title[48];
    char     confirm_line1[76];
    char     confirm_line2[76];
    char     confirm_line3[76];
    char     confirm_line4[76];

    /* Advanced Restore sub-screen state */
    uint32_t adv_focus; /* 0=Source, 1=NOR, 2=NAND, 3=Start, 4=Back */
    uint32_t adv_src_count;
    uint32_t adv_src_idx;
    bool     adv_sel_nor;
    bool     adv_sel_nand;
    camera_ui_adv_src_t adv_sources[CAMERA_UI_ADV_MAX_SRCS];

    /* Known-only hardware telemetry (no unreadable battery fields displayed) */
    bool     boot_crc_valid;
    uint32_t boot_crc32;
    uint32_t tail_crc32;
    uint8_t  stub_state; /* recovery_stub_state_t */
    recovery_fw_compat_t fw_compat;
    bool     card_ready;
    uint8_t  card_backend;
    uint8_t  card_fs;
    bool     nand_ready;
    uint32_t nand_blocks;
    uint32_t nand_mapped;
    char     nand_magic[5];
    bool     usb_present;
    bool     usb_configured;
    bool     usb_saw_host;
    bool     battery_known;
    bool     battery_soc_from_fg;
    bool     battery_dual_soc;
    uint8_t  battery_pct;
    uint8_t  battery_type;
    uint8_t  battery_soh_pct;
    uint8_t  battery_err;
    uint8_t  external_power;
    uint8_t  pd_charging;
    int8_t   battery_temp_c;
    uint16_t battery_mv;
    bool     has_nknrec;
    bool     has_ml_stub;
    bool     has_eg_stock;
    uint32_t dump_count;
    fw_pkg_card_probe_t pkg_probe;

    /* Bottom status & progress strip */
    char     progress_label[84];
    uint32_t progress_cur;
    uint32_t progress_total;
    uint8_t  progress_tone;
} camera_ui_t;

void camera_ui_init(camera_ui_t *ui);
void camera_ui_refresh_telemetry(camera_ui_t *ui);
void camera_ui_scan_adv_sources(camera_ui_t *ui);
void camera_ui_compute_boot_crc(camera_ui_t *ui);
void camera_ui_log(camera_ui_t *ui, camera_ui_log_level_t level, const char *msg);
void camera_ui_set_progress(camera_ui_t *ui, const char *label,
                            uint32_t cur, uint32_t total,
                            camera_ui_log_level_t tone);
void camera_ui_render(camera_ui_t *ui);
camera_ui_action_t camera_ui_handle_input(camera_ui_t *ui, const keypad_state_t *ks);
camera_ui_exec_t   camera_ui_execute_item(camera_ui_t *ui, camera_ui_item_t item);
camera_ui_exec_t   camera_ui_execute_current(camera_ui_t *ui);
camera_ui_exec_t   camera_ui_run_loop(camera_ui_t *ui, uint32_t max_idle_ms);

#endif /* NKNBOOT_CAMERA_UI_H */
