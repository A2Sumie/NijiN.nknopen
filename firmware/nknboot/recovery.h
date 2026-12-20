/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Offline card-only autonomous unbrick engine (NKNREC.TXT contract).
 */

#ifndef NKNBOOT_RECOVERY_H
#define NKNBOOT_RECOVERY_H

#include "nknboot.h"

typedef struct {
    uint32_t status;
    uint32_t units_written;
    uint32_t bytes_written;
    uint32_t boot_crc_before;
    uint32_t boot_crc_after;
    uint32_t tail_crc_before;
    uint32_t tail_crc_after;
    uint8_t  eg_sha256[32];
    bool     attempted;
    bool     from_official_pkg;
    char     pkg_name[64];
    char     eg_name[20];
} recovery_result_t;

typedef enum {
    RECOVERY_STUB_UNKNOWN     = 0,
    RECOVERY_STUB_STOCK       = 1,
    RECOVERY_STUB_PATCHED     = 2,
    RECOVERY_STUB_UNSUPPORTED = 3,
} recovery_stub_state_t;

typedef enum {
    STUB_DESC_MISSING        = 0, /* No ML_STUB.TXT on card root */
    STUB_DESC_OK             = 1, /* Valid ML_STUB.TXT + ML_STUB.BIN CRC + matches model/FW/NOR sig */
    STUB_DESC_BAD_FORMAT     = 2, /* Malformed ML_STUB.TXT or unsafe offsets */
    STUB_DESC_BIN_MISMATCH   = 3, /* ML_STUB.BIN missing, bad size, or CRC-32 mismatch */
    STUB_DESC_MODEL_MISMATCH = 4, /* MODEL != this camera */
    STUB_DESC_FW_MISMATCH    = 5, /* FW_VER != live camera firmware version */
    STUB_DESC_SIG_MISMATCH   = 6, /* Hook / guard / canary bytes in live NOR do not match */
    STUB_DESC_UNKNOWN_FW     = 7, /* Live camera firmware version could not be identified */
} stub_desc_status_t;

typedef struct {
    bool     valid;
    bool     from_card;
    char     model[16];
    char     fw_ver[20];     /* e.g. "Ver.03.12.00" */
    char     fw_short[16];   /* e.g. "3.12" */
    char     stub_file[32];  /* e.g. "ML_STUB.BIN" */
    uint32_t stub_size;
    uint32_t stub_crc32;
    uint32_t cave_off;       /* 4 KiB aligned inside EG */
    uint32_t canary_off;     /* 4 KiB aligned inside EG (8 KiB all-zero block) */
    uint32_t hook_off;       /* 4 B aligned inside EG */
    uint32_t hook_stock;
    uint32_t hook_patch;
    uint32_t guard_prev;     /* optional (0 = unchecked); expected [hook_off - 4] */
    uint32_t guard_next;     /* optional (0 = unchecked); expected [hook_off + 4] */
} stub_desc_t;

typedef enum {
    STUB_BIN_ERR_NONE       = 0,
    STUB_BIN_ERR_MISSING    = 1, /* STUB_FILE not found on card root */
    STUB_BIN_ERR_SIZE       = 2, /* STUB_FILE size != manifest STUB_SIZE */
    STUB_BIN_ERR_READ       = 3, /* Card read error */
    STUB_BIN_ERR_ENTRY_INSN = 4, /* First word is not an allocated AArch64 instruction */
    STUB_BIN_ERR_CRC32      = 5, /* IEEE CRC-32 != manifest STUB_CRC32 */
} stub_bin_err_t;

typedef struct {
    bool        fw_known;
    char        fw_ver[20];
    char        fw_short[16];
    uint8_t     stub_state;       /* recovery_stub_state_t */
    uint8_t     desc_status;      /* stub_desc_status_t */
    uint8_t     bin_err;          /* stub_bin_err_t (granular ML_STUB.BIN failure reason) */
    bool        bin_found;        /* true when STUB_FILE exists on card root */
    bool        bin_size_ok;      /* true when STUB_FILE size == manifest STUB_SIZE */
    bool        bin_crc_ok;       /* true when STUB_FILE IEEE CRC-32 == manifest STUB_CRC32 */
    uint32_t    bin_size_actual;  /* actual STUB_FILE byte size on card */
    uint32_t    bin_crc32_actual; /* actual STUB_FILE IEEE CRC-32 on card */
    bool        can_patch;        /* true ONLY when card ML_STUB.TXT + BIN match live camera FW & NOR sig */
    bool        can_revert;       /* true ONLY when live camera is confirmed PATCHED */
    stub_desc_t card_desc;        /* parsed card ML_STUB.TXT metadata (even on mismatch, for UI message) */
    stub_desc_t active_desc;      /* descriptor used for install or revert */
} recovery_fw_compat_t;

typedef void (*recovery_progress_fn)(const char *stage, uint32_t cur, uint32_t total, void *ctx);

void recovery_set_progress_cb(recovery_progress_fn cb, void *ctx);
bool recovery_detect_fw_version(char fw_ver_out[20], char fw_short_out[16]);
void recovery_probe_fw_compat(recovery_fw_compat_t *out);
void recovery_log_preflight(const recovery_fw_compat_t *compat);
recovery_stub_state_t recovery_probe_stub_state(void);

int recovery_run_from_card(recovery_result_t *out);
int recovery_flash_official_pkg(const char *pkg_name_or_null,
                                const uint8_t *expected_raw_sha256,
                                recovery_result_t *out);
int recovery_install_stub_from_card(const char *stub_name,
                                    const uint8_t *opt_sha256,
                                    recovery_result_t *out);
int recovery_uninstall_stub(recovery_result_t *out);
int recovery_flash_eg_from_dir(uint32_t dir_clus,
                               const char *filename,
                               const uint8_t *opt_sha256,
                               bool skip_unchanged,
                               recovery_result_t *out);

#endif /* NKNBOOT_RECOVERY_H */
