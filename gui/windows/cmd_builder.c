/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * cmd_builder.c — Pure C11 CLI argument builder, Windows command-line quoting,
 * UTF-8 pipe stream normalizer, and safety gates for the native Win32 GUI.
 *
 * Independent open-source project; not affiliated with Nikon.
 */
#include "cmd_builder.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const NknCalArea NKN_CAL_AREAS[NKN_CAL_AREA_COUNT] = {
    {"ICU_PROCESS_INFO", "Process_Information.bin", "0x20000"},
    {"ICU_SZ_INFO",      "SZ_Info.bin",             "0x3cc000"},
    {"ICU_ADJUST_INFO",  "Adjust_Info.bin",         "0x5ed80"},
    {"ICU_MODEL_INFO",   "Model_Information.bin",   "0x13400"},
    {"ICU_MAKER_OPTION", "Maker_Option.bin",        "0x45a"}
};

const char *const NKN_MODELS[NKN_MODEL_COUNT] = {
    "Z8", "Z9", "Z6III", "Zf", "Z5II", "Z50II", "ZR"
};

const char *const NKN_TRANSPORTS[NKN_TRANSPORT_COUNT] = {
    "wpd", "ptpip", "sim"
};

const NknResetMenuKind NKN_RESET_KINDS[NKN_RESET_KIND_COUNT] = {
    {"ShootingMenu",      "0xd045", "ShootingMenu (0xd045)"},
    {"CustomSettings",    "0xd20e", "CustomSettings (0xd20e)"},
    {"WhiteBalance",      "0xd15d", "WhiteBalance (0xd15d)"},
    {"MovieShootingMenu", "0xd015", "MovieShootingMenu (0xd015)"},
    {"MovieWhiteBalance", "0xd235", "MovieWhiteBalance (0xd235)"},
    {"Z8NvramMask",       "0xf031", "Z8 NVRAM Mask (0x94fd / 0xf031)"}
};

const char *const NKN_CAM_MEDIAS[NKN_CAM_MEDIA_COUNT] = {
    "card", "sdram"
};

const char *const NKN_CAM_VRS[NKN_CAM_VR_COUNT] = {
    "off", "normal", "sport"
};

const char *const NKN_CAM_AF_MODES[NKN_CAM_AF_MODE_COUNT] = {
    "af-s", "af-c", "mf"
};

const char *const NKN_CAM_DRIVES[NKN_CAM_DRIVE_COUNT] = {
    "S", "CL", "CH", "C15", "C30", "C60", "C120"
};

const char *const NKN_CAM_BURST_DRIVES[NKN_CAM_BURST_DRIVE_COUNT] = {
    "CL", "CH", "C15", "C30", "C60", "C120"
};

const unsigned int NKN_CAM_BURST_DURS_MS[NKN_CAM_BURST_DUR_COUNT] = {
    500u, 1000u, 2000u, 3000u, 5000u
};

const char *const NKN_PUBLIC_REGIONS[NKN_PUBLIC_REGION_COUNT] = {
    "JP", "CN"
};

const char *const NKN_PTP_BKP_SCOPES[NKN_PTP_BKP_SCOPE_COUNT] = {
    "full-ram", "bss", "core"
};

const char *const NKN_CARD_BKP_SCOPES[NKN_CARD_BKP_SCOPE_COUNT] = {
    "nand", "nand_phys", "nand_logical", "nor", "all"
};

const char *const NKN_BOOT_ORDERS[NKN_BOOT_ORDER_COUNT] = {
    "sd-first", "cfe-first", "sd-only", "cfe-only"
};

const char *const NKN_LENS_DIRS[NKN_LENS_DIR_COUNT] = {
    "near", "far"
};

static int is_empty_str(const char *s) {
    if (!s) {
        return 1;
    }
    while (*s) {
        if (!isspace((unsigned char)*s)) {
            return 0;
        }
        s++;
    }
    return 1;
}

static NknBuildError copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (!dst || dst_cap == 0 || !src) {
        return NKN_ERR_INVALID_ARG;
    }
    n = strlen(src);
    if (n + 1 > dst_cap) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(dst, src, n + 1);
    return NKN_OK;
}

static NknBuildError cmd_push_arg(NknCommand *cmd, const char *arg) {
    if (!cmd || !arg) {
        return NKN_ERR_INVALID_ARG;
    }
    if (cmd->argc >= NKN_MAX_ARGS) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    NknBuildError err = copy_str(cmd->argv[cmd->argc], NKN_MAX_ARG_LEN, arg);
    if (err != NKN_OK) {
        return err;
    }
    cmd->argc++;
    return NKN_OK;
}

static void batch_init(NknCommandBatch *batch) {
    memset(batch, 0, sizeof(*batch));
}

static NknCommand *batch_next(NknCommandBatch *batch, const char *label, int is_dangerous) {
    if (!batch || batch->count >= NKN_MAX_BATCH) {
        return NULL;
    }
    NknCommand *c = &batch->steps[batch->count++];
    memset(c, 0, sizeof(*c));
    if (label) {
        size_t n = strlen(label);
        if (n >= sizeof(c->label)) {
            n = sizeof(c->label) - 1;
        }
        memcpy(c->label, label, n);
        c->label[n] = '\0';
    }
    c->is_dangerous = is_dangerous ? 1 : 0;
    return c;
}

static NknBuildError validate_batch(const NknCommandBatch *batch) {
    if (!batch || batch->count == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < batch->count; i++) {
        NknBuildError err = nkn_validate_command_safe(&batch->steps[i]);
        if (err != NKN_OK) {
            return err;
        }
    }
    return NKN_OK;
}

static int parse_u32_hex_or_dec(const char *s, unsigned int *out_val) {
    char *end = NULL;
    unsigned long v;
    if (!s || !*s || !out_val) {
        return 0;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        v = strtoul(s + 2, &end, 16);
    } else {
        v = strtoul(s, &end, 0);
    }
    if (!end || (*end != '\0' && *end != ',')) {
        return 0;
    }
    *out_val = (unsigned int)v;
    return 1;
}

static int str_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return 0;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

int nkn_confirm_yes_match(const char *input) {
    const char *start;
    const char *end;
    if (!input) {
        return 0;
    }
    start = input;
    while (*start && isspace((unsigned char)*start)) {
        start++;
    }
    end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1])) {
        end--;
    }
    return (end - start == 3) && (memcmp(start, "YES", 3) == 0);
}

int nkn_is_valid_transport(const char *transport) {
    if (!transport) {
        return 0;
    }
    for (size_t i = 0; i < NKN_TRANSPORT_COUNT; i++) {
        if (strcmp(transport, NKN_TRANSPORTS[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int nkn_is_valid_model(const char *model) {
    if (!model) {
        return 0;
    }
    for (size_t i = 0; i < NKN_MODEL_COUNT; i++) {
        if (str_ieq(model, NKN_MODELS[i])) {
            return 1;
        }
    }
    return 0;
}

int nkn_is_valid_lang(const char *lang) {
    size_t len = 0;
    if (!lang || !*lang) {
        return 0;
    }
    for (const char *p = lang; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '-' || c == '_')) {
            return 0;
        }
        len++;
        if (len > 32) {
            return 0;
        }
    }
    return 1;
}

NknBuildError nkn_batch_apply_lang(NknCommandBatch *batch, const char *lang) {
    if (!batch || batch->count == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    if (is_empty_str(lang)) {
        return NKN_OK;
    }
    if (!nkn_is_valid_lang(lang)) {
        return NKN_ERR_INVALID_ARG;
    }
    for (size_t s = 0; s < batch->count; s++) {
        NknCommand *c = &batch->steps[s];
        if (c->argc < 2) {
            return NKN_ERR_INVALID_ARG;
        }
        if (c->argc + 2 > NKN_MAX_ARGS) {
            return NKN_ERR_BUFFER_TOO_SMALL;
        }
        for (size_t i = c->argc; i > 1; i--) {
            memcpy(c->argv[i + 1], c->argv[i - 1], NKN_MAX_ARG_LEN);
        }
        if (copy_str(c->argv[1], NKN_MAX_ARG_LEN, "--lang") != NKN_OK) {
            return NKN_ERR_BUFFER_TOO_SMALL;
        }
        if (copy_str(c->argv[2], NKN_MAX_ARG_LEN, lang) != NKN_OK) {
            return NKN_ERR_BUFFER_TOO_SMALL;
        }
        c->argc += 2;
    }
    return validate_batch(batch);
}

static const char *canonical_from_list(const char *val,
                                       const char *const *list,
                                       size_t count) {
    if (!val) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        if (str_ieq(val, list[i])) {
            return list[i];
        }
    }
    return NULL;
}

int nkn_is_valid_cam_media(const char *media) {
    return canonical_from_list(media, NKN_CAM_MEDIAS, NKN_CAM_MEDIA_COUNT) != NULL;
}

int nkn_is_valid_cam_vr(const char *vr) {
    return canonical_from_list(vr, NKN_CAM_VRS, NKN_CAM_VR_COUNT) != NULL;
}

int nkn_is_valid_cam_af_mode(const char *af_mode) {
    return canonical_from_list(af_mode, NKN_CAM_AF_MODES, NKN_CAM_AF_MODE_COUNT) != NULL;
}

int nkn_is_valid_cam_drive(const char *drive) {
    return canonical_from_list(drive, NKN_CAM_DRIVES, NKN_CAM_DRIVE_COUNT) != NULL;
}

int nkn_is_valid_cam_burst_drive(const char *drive) {
    return canonical_from_list(drive, NKN_CAM_BURST_DRIVES, NKN_CAM_BURST_DRIVE_COUNT) != NULL;
}

int nkn_is_valid_public_region(const char *dest) {
    return canonical_from_list(dest, NKN_PUBLIC_REGIONS, NKN_PUBLIC_REGION_COUNT) != NULL;
}

int nkn_is_valid_ptp_backup_scope(const char *scope) {
    return canonical_from_list(scope, NKN_PTP_BKP_SCOPES, NKN_PTP_BKP_SCOPE_COUNT) != NULL;
}

int nkn_is_valid_card_backup_scope(const char *scope) {
    return canonical_from_list(scope, NKN_CARD_BKP_SCOPES, NKN_CARD_BKP_SCOPE_COUNT) != NULL;
}

static const char *canonical_model_name(const char *model) {
    return canonical_from_list(model, NKN_MODELS, NKN_MODEL_COUNT);
}

int nkn_is_disallowed_raw_pair(unsigned int opcode, unsigned int subcode) {
    if (opcode == 0xfd80u || opcode == 0xfdc1u) {
        return 1;
    }
    if (opcode == 0x94fdu && (subcode == 0xf04du || subcode == 0xf04bu)) {
        return 1;
    }
    if (opcode == 0x94feu && (subcode == 0xf004u || subcode == 0xf047u)) {
        return 1;
    }
    return 0;
}

static int is_allowlisted_gui_raw(unsigned int opcode, unsigned int subcode) {
    if (nkn_is_disallowed_raw_pair(opcode, subcode)) {
        return 0;
    }
    if (opcode == 0x94ffu && subcode == 0xf04cu) {
        return 1;
    }
    if (opcode == 0x90c2u && (subcode == 0u || subcode == 1u)) {
        return 1;
    }
    if (opcode == 0x1016u &&
        (subcode == 0x5011u || subcode == 0xd045u || subcode == 0xd20eu ||
         subcode == 0xd15du || subcode == 0xd015u || subcode == 0xd235u)) {
        return 1;
    }
    if (opcode == 0x94fdu && subcode == 0xf031u) {
        return 1;
    }
    return 0;
}

NknBuildError nkn_validate_command_safe(const NknCommand *cmd) {
    size_t idx = 1;
    const char *subcmd;
    if (!cmd || cmd->argc < 2) {
        return NKN_ERR_INVALID_ARG;
    }
    /* Skip global flags before subcommand. */
    while (idx < cmd->argc && cmd->argv[idx][0] == '-') {
        const char *fl = cmd->argv[idx];
        if (strcmp(fl, "--yes") == 0 || strcmp(fl, "--no-maint") == 0 ||
            strcmp(fl, "--cloud") == 0) {
            idx++;
        } else if (strcmp(fl, "--transport") == 0 || strcmp(fl, "--ptpip-addr") == 0 ||
                   strcmp(fl, "--log") == 0 || strcmp(fl, "--replay-log") == 0 ||
                   strcmp(fl, "--lang") == 0) {
            idx += 2;
        } else {
            idx++;
        }
    }
    if (idx >= cmd->argc) {
        return NKN_ERR_INVALID_ARG;
    }
    subcmd = cmd->argv[idx];
    if (strcmp(subcmd, "selftest") == 0 || strcmp(subcmd, "probe") == 0 ||
        strcmp(subcmd, "sapp") == 0) {
        return NKN_OK;
    }
    if (strcmp(subcmd, "z8") == 0) {
        if (idx + 2 < cmd->argc && strcmp(cmd->argv[idx + 1], "cam") == 0) {
            const char *cam_sub = cmd->argv[idx + 2];
            if (strcmp(cam_sub, "status") == 0 || strcmp(cam_sub, "af") == 0 ||
                strcmp(cam_sub, "shoot") == 0 || strcmp(cam_sub, "burst") == 0 ||
                strcmp(cam_sub, "set") == 0 || strcmp(cam_sub, "liveview") == 0) {
                return NKN_OK;
            }
        }
        if (idx + 2 < cmd->argc && strcmp(cmd->argv[idx + 1], "mod") == 0) {
            const char *mod_sub = cmd->argv[idx + 2];
            if (strcmp(mod_sub, "inspect") == 0 || strcmp(mod_sub, "stage") == 0) {
                return NKN_OK;
            }
        }
        if (idx + 2 < cmd->argc && strcmp(cmd->argv[idx + 1], "usb-prio") == 0) {
            const char *prio_sub = cmd->argv[idx + 2];
            if (strcmp(prio_sub, "status") == 0 || strcmp(prio_sub, "transfer") == 0 ||
                strcmp(prio_sub, "shooting") == 0 || strcmp(prio_sub, "hold-maint") == 0) {
                return NKN_OK;
            }
            return NKN_ERR_RESTRICTED_OPCODE;
        }
        if (idx + 1 < cmd->argc &&
            (strcmp(cmd->argv[idx + 1], "card-stage") == 0 ||
             strcmp(cmd->argv[idx + 1], "card-prep") == 0 ||
             strcmp(cmd->argv[idx + 1], "card-verify") == 0 ||
             strcmp(cmd->argv[idx + 1], "inspect-bin") == 0 ||
             strcmp(cmd->argv[idx + 1], "patch-bin") == 0)) {
            return NKN_OK;
        }
        if (idx + 2 < cmd->argc && strcmp(cmd->argv[idx + 1], "lens") == 0) {
            const char *lens_sub = cmd->argv[idx + 2];
            if (strcmp(lens_sub, "info") == 0 || strcmp(lens_sub, "telemetry") == 0 ||
                strcmp(lens_sub, "snapshot") == 0 || strcmp(lens_sub, "watch") == 0 ||
                strcmp(lens_sub, "pdaf") == 0 || strcmp(lens_sub, "optical") == 0 ||
                strcmp(lens_sub, "adapter") == 0 || strcmp(lens_sub, "mount-log") == 0 ||
                strcmp(lens_sub, "trace") == 0 || strcmp(lens_sub, "servo-read") == 0 ||
                strcmp(lens_sub, "selftest") == 0) {
                return NKN_OK;
            }
            if (strcmp(lens_sub, "servo-step") == 0 || strcmp(lens_sub, "servo-sweep") == 0) {
                int has_dry = 0;
                int has_optin = 0;
                for (size_t j = idx + 3; j < cmd->argc; j++) {
                    if (strcmp(cmd->argv[j], "--dry-run") == 0) has_dry = 1;
                    if (strcmp(cmd->argv[j], "--i-know-what-im-doing") == 0) has_optin = 1;
                }
                return (has_dry || has_optin) ? NKN_OK : NKN_ERR_RESTRICTED_OPCODE;
            }
        }
        if (idx + 1 < cmd->argc && strcmp(cmd->argv[idx + 1], "region-read") == 0) {
            return NKN_OK;
        }
        if (idx + 1 < cmd->argc && strcmp(cmd->argv[idx + 1], "region-set") == 0) {
            int found_dest = 0;
            for (size_t j = idx + 2; j < cmd->argc; j++) {
                if (strcmp(cmd->argv[j], "--dest") == 0 && j + 1 < cmd->argc) {
                    if (!nkn_is_valid_public_region(cmd->argv[j + 1])) {
                        return NKN_ERR_RESTRICTED_OPCODE;
                    }
                    found_dest = 1;
                    j++;
                }
            }
            return found_dest ? NKN_OK : NKN_ERR_RESTRICTED_OPCODE;
        }
        return NKN_ERR_RESTRICTED_OPCODE;
    }
    if (strcmp(subcmd, "mem") == 0) {
        if (idx + 1 < cmd->argc &&
            (strcmp(cmd->argv[idx + 1], "read") == 0 ||
             strcmp(cmd->argv[idx + 1], "areas") == 0 ||
             strcmp(cmd->argv[idx + 1], "backup-all") == 0)) {
            return NKN_OK;
        }
        return NKN_ERR_RESTRICTED_OPCODE;
    }
    if (strcmp(subcmd, "raw") == 0) {
        unsigned int opcode = 0;
        unsigned int subcode = 0;
        int has_opcode = 0;
        int has_params = 0;
        for (size_t j = idx + 1; j < cmd->argc; j++) {
            if (strcmp(cmd->argv[j], "--opcode") == 0 && j + 1 < cmd->argc) {
                has_opcode = parse_u32_hex_or_dec(cmd->argv[j + 1], &opcode);
                j++;
            } else if (strcmp(cmd->argv[j], "--params") == 0 && j + 1 < cmd->argc) {
                has_params = parse_u32_hex_or_dec(cmd->argv[j + 1], &subcode);
                j++;
            }
        }
        if (!has_opcode || !has_params) {
            return NKN_ERR_RESTRICTED_OPCODE;
        }
        if (!is_allowlisted_gui_raw(opcode, subcode)) {
            return NKN_ERR_RESTRICTED_OPCODE;
        }
        return NKN_OK;
    }
    return NKN_ERR_RESTRICTED_OPCODE;
}

NknBuildError nkn_parse_bin_arg(int argc, const char *const *argv,
                                char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    out_buf[0] = '\0';
    if (!argv || argc <= 1) {
        return NKN_OK;
    }
    for (int i = 1; i < argc; i++) {
        if (!argv[i]) {
            continue;
        }
        if (strcmp(argv[i], "--bin") == 0) {
            if (i + 1 >= argc || is_empty_str(argv[i + 1])) {
                return NKN_ERR_INVALID_ARG;
            }
            return copy_str(out_buf, out_cap, argv[i + 1]);
        }
        if (strncmp(argv[i], "--bin=", 6) == 0) {
            if (is_empty_str(argv[i] + 6)) {
                return NKN_ERR_INVALID_ARG;
            }
            return copy_str(out_buf, out_cap, argv[i] + 6);
        }
    }
    return NKN_OK;
}

static NknBuildError join_sibling_path(const char *self_exe_path,
                                       const char *filename,
                                       char *out_buf, size_t out_cap) {
    const char *last_sep = NULL;
    char sep = '\\';
    if (!out_buf || out_cap == 0 || !filename) {
        return NKN_ERR_INVALID_ARG;
    }
    if (is_empty_str(self_exe_path)) {
        return copy_str(out_buf, out_cap, filename);
    }
    for (const char *p = self_exe_path; *p; p++) {
        if (*p == '\\' || *p == '/') {
            last_sep = p;
            sep = *p;
        }
    }
    if (!last_sep) {
        return copy_str(out_buf, out_cap, filename);
    }
    size_t dir_len = (size_t)(last_sep - self_exe_path);
    size_t file_len = strlen(filename);
    if (dir_len + 1 + file_len + 1 > out_cap) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_buf, self_exe_path, dir_len);
    out_buf[dir_len] = sep;
    memcpy(out_buf + dir_len + 1, filename, file_len + 1);
    return NKN_OK;
}

NknBuildError nkn_resolve_cli_path(const char *cli_override,
                                   const char *env_bin,
                                   const char *self_exe_path,
                                   char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!is_empty_str(cli_override)) {
        return copy_str(out_buf, out_cap, cli_override);
    }
    if (!is_empty_str(env_bin)) {
        return copy_str(out_buf, out_cap, env_bin);
    }
    return join_sibling_path(self_exe_path, "nknopen.exe", out_buf, out_cap);
}

NknBuildError nkn_resolve_default_sapp_payload(const char *self_exe_path,
                                               char *out_buf, size_t out_cap) {
    return join_sibling_path(self_exe_path, "nknboot-z8-SAPPLED.BIN", out_buf, out_cap);
}

NknBuildError nkn_resolve_default_nknmod(const char *self_exe_path,
                                         char *out_buf, size_t out_cap) {
    return join_sibling_path(self_exe_path, "nknmod\\NKNMOD.BIN", out_buf, out_cap);
}

NknBuildError nkn_resolve_default_ml_stub(const char *self_exe_path,
                                          char *out_buf, size_t out_cap) {
    return join_sibling_path(self_exe_path, "nknmod\\ml_stub.bin", out_buf, out_cap);
}

NknBuildError nkn_resolve_default_ml_stub_manifest(const char *self_exe_path,
                                                   char *out_buf, size_t out_cap) {
    return join_sibling_path(self_exe_path, "nknmod\\ml_stub.txt", out_buf, out_cap);
}

NknBuildError nkn_resolve_default_nknmod_dir(const char *self_exe_path,
                                             char *out_buf, size_t out_cap) {
    return join_sibling_path(self_exe_path, "nknmod", out_buf, out_cap);
}

static NknBuildError append_char(char *buf, size_t cap, size_t *pos, char ch) {
    if (*pos + 1 >= cap) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    buf[(*pos)++] = ch;
    buf[*pos] = '\0';
    return NKN_OK;
}

NknBuildError nkn_quote_win_arg(const char *arg, char *out_buf, size_t out_cap) {
    size_t pos = 0;
    int needs_quotes = 0;
    if (!arg || !out_buf || out_cap == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    out_buf[0] = '\0';
    if (arg[0] == '\0') {
        return copy_str(out_buf, out_cap, "\"\"");
    }
    for (const char *p = arg; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\v' || *p == '"') {
            needs_quotes = 1;
            break;
        }
    }
    if (!needs_quotes) {
        return copy_str(out_buf, out_cap, arg);
    }
    if (append_char(out_buf, out_cap, &pos, '"') != NKN_OK) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    for (const char *p = arg; *p; ) {
        size_t bs = 0;
        while (*p == '\\') {
            bs++;
            p++;
        }
        if (*p == '\0') {
            for (size_t i = 0; i < bs * 2; i++) {
                if (append_char(out_buf, out_cap, &pos, '\\') != NKN_OK) {
                    return NKN_ERR_BUFFER_TOO_SMALL;
                }
            }
            break;
        } else if (*p == '"') {
            for (size_t i = 0; i < bs * 2 + 1; i++) {
                if (append_char(out_buf, out_cap, &pos, '\\') != NKN_OK) {
                    return NKN_ERR_BUFFER_TOO_SMALL;
                }
            }
            if (append_char(out_buf, out_cap, &pos, '"') != NKN_OK) {
                return NKN_ERR_BUFFER_TOO_SMALL;
            }
            p++;
        } else {
            for (size_t i = 0; i < bs; i++) {
                if (append_char(out_buf, out_cap, &pos, '\\') != NKN_OK) {
                    return NKN_ERR_BUFFER_TOO_SMALL;
                }
            }
            if (append_char(out_buf, out_cap, &pos, *p) != NKN_OK) {
                return NKN_ERR_BUFFER_TOO_SMALL;
            }
            p++;
        }
    }
    if (append_char(out_buf, out_cap, &pos, '"') != NKN_OK) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    return NKN_OK;
}

NknBuildError nkn_format_win_cmdline(const NknCommand *cmd,
                                     char *out_buf, size_t out_cap) {
    size_t pos = 0;
    char quoted[NKN_MAX_ARG_LEN * 2 + 4];
    if (!cmd || cmd->argc == 0 || !out_buf || out_cap == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    out_buf[0] = '\0';
    for (size_t i = 0; i < cmd->argc; i++) {
        NknBuildError err = nkn_quote_win_arg(cmd->argv[i], quoted, sizeof(quoted));
        if (err != NKN_OK) {
            return err;
        }
        size_t qlen = strlen(quoted);
        if (i > 0) {
            if (pos + 1 >= out_cap) {
                return NKN_ERR_BUFFER_TOO_SMALL;
            }
            out_buf[pos++] = ' ';
        }
        if (pos + qlen + 1 > out_cap) {
            return NKN_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_buf + pos, quoted, qlen);
        pos += qlen;
        out_buf[pos] = '\0';
    }
    return NKN_OK;
}

NknBuildError nkn_encode_ptp_datetime_hex(int year, int mon, int day,
                                          int hour, int min, int sec,
                                          char *out_hex, size_t out_cap) {
    char stamp[24];
    static const char HEX[] = "0123456789abcdef";
    size_t pos = 0;
    if (!out_hex || out_cap < 67) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    if (year < 1970 || year > 2099 || mon < 1 || mon > 12 || day < 1 || day > 31 ||
        hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
        return NKN_ERR_INVALID_ARG;
    }
    int n = snprintf(stamp, sizeof(stamp), "%04d%02d%02dT%02d%02d%02d",
                     year, mon, day, hour, min, sec);
    if (n != 15) {
        return NKN_ERR_INVALID_ARG;
    }
    /* Byte 0: character count including trailing NUL = 16 (0x10). */
    out_hex[pos++] = '1';
    out_hex[pos++] = '0';
    for (int i = 0; i < 15; i++) {
        unsigned char c = (unsigned char)stamp[i];
        out_hex[pos++] = HEX[(c >> 4) & 0x0f];
        out_hex[pos++] = HEX[c & 0x0f];
        out_hex[pos++] = '0';
        out_hex[pos++] = '0';
    }
    /* Trailing UTF-16LE NUL terminator (0x0000). */
    out_hex[pos++] = '0';
    out_hex[pos++] = '0';
    out_hex[pos++] = '0';
    out_hex[pos++] = '0';
    out_hex[pos] = '\0';
    return NKN_OK;
}

void nkn_utf8_stream_init(NknUtf8StreamState *st) {
    if (!st) {
        return;
    }
    memset(st, 0, sizeof(*st));
}

static size_t utf8_expected_len(unsigned char lead) {
    if (lead < 0x80u) {
        return 1;
    }
    if ((lead & 0xe0u) == 0xc0u) {
        return (lead >= 0xc2u) ? 2 : 0;
    }
    if ((lead & 0xf0u) == 0xe0u) {
        return 3;
    }
    if ((lead & 0xf8u) == 0xf0u) {
        return (lead <= 0xf4u) ? 4 : 0;
    }
    return 0;
}

static int utf8_valid_seq(const unsigned char *seq, size_t len) {
    if (len == 1) {
        return seq[0] < 0x80u;
    }
    for (size_t i = 1; i < len; i++) {
        if ((seq[i] & 0xc0u) != 0x80u) {
            return 0;
        }
    }
    if (len == 2) {
        return seq[0] >= 0xc2u;
    }
    if (len == 3) {
        if (seq[0] == 0xe0u && seq[1] < 0xa0u) return 0;
        if (seq[0] == 0xedu && seq[1] >= 0xa0u) return 0;
        return 1;
    }
    if (len == 4) {
        if (seq[0] == 0xf0u && seq[1] < 0x90u) return 0;
        if (seq[0] == 0xf4u && seq[1] > 0x8fu) return 0;
        return 1;
    }
    return 0;
}

static void emit_out_bytes(char *out, size_t out_cap, size_t *pos,
                           const void *data, size_t len) {
    if (*pos + len + 1 > out_cap) {
        return;
    }
    memcpy(out + *pos, data, len);
    *pos += len;
    out[*pos] = '\0';
}

size_t nkn_utf8_stream_feed(NknUtf8StreamState *st,
                            const unsigned char *in, size_t in_len,
                            char *out, size_t out_cap) {
    size_t pos = 0;
    size_t i = 0;
    if (!st || !out || out_cap == 0) {
        return 0;
    }
    out[0] = '\0';
    if (!in || in_len == 0) {
        return 0;
    }

    while (i < in_len) {
        if (st->pending_len > 0) {
            size_t need = utf8_expected_len(st->pending[0]);
            if (need < 2 || need > 4) {
                emit_out_bytes(out, out_cap, &pos, "?", 1);
                st->pending_len = 0;
                continue;
            }
            while (st->pending_len < need && i < in_len) {
                unsigned char b = in[i];
                if ((b & 0xc0u) != 0x80u) {
                    /* Broken continuation: flush pending as '?' and reprocess b. */
                    emit_out_bytes(out, out_cap, &pos, "?", 1);
                    st->pending_len = 0;
                    break;
                }
                st->pending[st->pending_len++] = b;
                i++;
            }
            if (st->pending_len == need) {
                if (utf8_valid_seq(st->pending, need)) {
                    emit_out_bytes(out, out_cap, &pos, st->pending, need);
                } else {
                    emit_out_bytes(out, out_cap, &pos, "?", 1);
                }
                st->pending_len = 0;
                st->prev_was_cr = 0;
            }
            continue;
        }

        unsigned char b = in[i];
        if (b < 0x80u) {
            i++;
            if (b == '\r') {
                emit_out_bytes(out, out_cap, &pos, "\r\n", 2);
                st->prev_was_cr = 1;
            } else if (b == '\n') {
                if (!st->prev_was_cr) {
                    emit_out_bytes(out, out_cap, &pos, "\r\n", 2);
                }
                st->prev_was_cr = 0;
            } else if (b == '\0') {
                st->prev_was_cr = 0;
            } else {
                emit_out_bytes(out, out_cap, &pos, &b, 1);
                st->prev_was_cr = 0;
            }
        } else {
            size_t need = utf8_expected_len(b);
            st->prev_was_cr = 0;
            if (need == 0) {
                emit_out_bytes(out, out_cap, &pos, "?", 1);
                i++;
            } else if (i + need <= in_len) {
                if (utf8_valid_seq(in + i, need)) {
                    emit_out_bytes(out, out_cap, &pos, in + i, need);
                    i += need;
                } else {
                    emit_out_bytes(out, out_cap, &pos, "?", 1);
                    i++;
                }
            } else {
                size_t rem = in_len - i;
                memcpy(st->pending, in + i, rem);
                st->pending_len = rem;
                i = in_len;
            }
        }
    }
    out[pos] = '\0';
    return pos;
}

size_t nkn_utf8_stream_flush(NknUtf8StreamState *st, char *out, size_t out_cap) {
    size_t pos = 0;
    if (!st || !out || out_cap == 0) {
        return 0;
    }
    out[0] = '\0';
    if (st->pending_len > 0) {
        emit_out_bytes(out, out_cap, &pos, "?", 1);
        st->pending_len = 0;
    }
    st->prev_was_cr = 0;
    return pos;
}

size_t nkn_extract_com_ports(const char *output,
                             char out_ports[][32], size_t max_ports) {
    size_t count = 0;
    if (!output || !out_ports || max_ports == 0) {
        return 0;
    }
    for (const char *p = output; *p && count < max_ports; p++) {
        if ((p[0] == 'C' || p[0] == 'c') &&
            (p[1] == 'O' || p[1] == 'o') &&
            (p[2] == 'M' || p[2] == 'm') &&
            isdigit((unsigned char)p[3])) {
            /* Must be preceded by start-of-string or non-alphanumeric (or '\'). */
            if (p > output && isalnum((unsigned char)p[-1])) {
                continue;
            }
            const char *q = p + 3;
            while (isdigit((unsigned char)*q)) {
                q++;
            }
            if (isalnum((unsigned char)*q)) {
                continue;
            }
            size_t len = (size_t)(q - p);
            if (len >= 32) {
                continue;
            }
            char cand[32];
            cand[0] = 'C';
            cand[1] = 'O';
            cand[2] = 'M';
            memcpy(cand + 3, p + 3, len - 3);
            cand[len] = '\0';

            int dup = 0;
            for (size_t k = 0; k < count; k++) {
                if (strcmp(out_ports[k], cand) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                memcpy(out_ports[count], cand, len + 1);
                count++;
            }
        }
    }
    return count;
}

size_t nkn_extract_disk_paths(const char *output,
                              char out_paths[][128], size_t max_paths) {
    size_t count = 0;
    static const char PREFIX[] = "\\\\.\\PhysicalDrive";
    const size_t plen = sizeof(PREFIX) - 1;
    if (!output || !out_paths || max_paths == 0) {
        return 0;
    }
    for (const char *p = output; *p && count < max_paths; p++) {
        if (strncmp(p, PREFIX, plen) == 0 && isdigit((unsigned char)p[plen])) {
            const char *q = p + plen;
            while (isdigit((unsigned char)*q)) {
                q++;
            }
            size_t len = (size_t)(q - p);
            if (len >= 128) {
                continue;
            }
            char cand[128];
            memcpy(cand, p, len);
            cand[len] = '\0';
            int dup = 0;
            for (size_t k = 0; k < count; k++) {
                if (strcmp(out_paths[k], cand) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                memcpy(out_paths[count], cand, len + 1);
                count++;
            }
            p = q - 1;
        }
    }
    return count;
}

int nkn_extract_mount_root(const char *output, char *out_mount, size_t out_cap) {
    const char *p;
    if (!output || !out_mount || out_cap < 4) {
        return 0;
    }
    out_mount[0] = '\0';
    p = strstr(output, "mounts=");
    while (p) {
        p += 7;
        while (*p == ' ' || *p == '\t') p++;
        int quoted = 0;
        if (*p == '"') {
            quoted = 1;
            p++;
        }
        if (isalpha((unsigned char)p[0]) && p[1] == ':') {
            size_t len = 0;
            const char *q = p;
            while (*q) {
                if (quoted) {
                    if (*q == '"') {
                        break;
                    }
                    if (*q == '\\' && q[1] == '\\') {
                        q++;
                    }
                } else {
                    if (isspace((unsigned char)*q) || *q == ',' || *q == '"') {
                        break;
                    }
                }
                if (len + 2 >= out_cap) {
                    len = 0;
                    break;
                }
                out_mount[len++] = *q++;
            }
            if (len >= 2) {
                if (out_mount[len - 1] != '\\' && out_mount[len - 1] != '/') {
                    out_mount[len++] = '\\';
                }
                out_mount[len] = '\0';
                return 1;
            }
        }
        p = strstr(p, "mounts=");
    }
    return 0;
}

static NknBuildError push_ptp_prefix(NknCommand *cmd,
                                     const char *bin,
                                     const char *transport,
                                     const char *ptpip_addr,
                                     int pass_yes) {
    NknBuildError err;
    if (is_empty_str(bin) || !nkn_is_valid_transport(transport)) {
        return NKN_ERR_INVALID_ARG;
    }
    if ((err = cmd_push_arg(cmd, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(cmd, "--transport")) != NKN_OK) return err;
    if ((err = cmd_push_arg(cmd, transport)) != NKN_OK) return err;
    if (strcmp(transport, "ptpip") == 0 && !is_empty_str(ptpip_addr)) {
        if ((err = cmd_push_arg(cmd, "--ptpip-addr")) != NKN_OK) return err;
        if ((err = cmd_push_arg(cmd, ptpip_addr)) != NKN_OK) return err;
    }
    if (pass_yes) {
        if ((err = cmd_push_arg(cmd, "--yes")) != NKN_OK) return err;
    }
    return NKN_OK;
}

static NknBuildError join_dir_and_file(const char *dir, const char *file,
                                       char *out_buf, size_t out_cap) {
    size_t dlen;
    size_t flen;
    char sep = '\\';
    int has_trail = 0;
    if (is_empty_str(dir) || is_empty_str(file) || !out_buf || out_cap == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    dlen = strlen(dir);
    flen = strlen(file);
    if (strchr(dir, '/') && !strchr(dir, '\\')) {
        sep = '/';
    }
    if (dir[dlen - 1] == '\\' || dir[dlen - 1] == '/') {
        has_trail = 1;
    }
    if (dlen + (has_trail ? 0u : 1u) + flen + 1 > out_cap) {
        return NKN_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_buf, dir, dlen);
    size_t pos = dlen;
    if (!has_trail) {
        out_buf[pos++] = sep;
    }
    memcpy(out_buf + pos, file, flen + 1);
    return NKN_OK;
}

/* ==================== Tab 1: PTP Service ==================== */

NknBuildError nkn_build_ptp_probe_devices(const char *bin,
                                          const char *transport,
                                          const char *ptpip_addr,
                                          NknCommandBatch *out) {
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "PTP Detect Devices", 0);
    NknBuildError err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0);
    if (err != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "probe")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "devices")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_ptp_probe_summary(const char *bin,
                                          const char *transport,
                                          const char *ptpip_addr,
                                          NknCommandBatch *out) {
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "PTP Device Summary", 0);
    NknBuildError err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0);
    if (err != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "probe")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "summary")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_ptp_backup_5areas(const char *bin,
                                          const char *transport,
                                          const char *ptpip_addr,
                                          const char *out_dir,
                                          NknCommandBatch *out) {
    if (!out || is_empty_str(out_dir)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    for (size_t i = 0; i < NKN_CAL_AREA_COUNT; i++) {
        char label[128];
        char out_path[NKN_MAX_ARG_LEN];
        snprintf(label, sizeof(label), "Backup %s -> %s",
                 NKN_CAL_AREAS[i].area_name, NKN_CAL_AREAS[i].file_name);
        NknBuildError err = join_dir_and_file(out_dir, NKN_CAL_AREAS[i].file_name,
                                              out_path, sizeof(out_path));
        if (err != NKN_OK) return err;

        NknCommand *c = batch_next(out, label, 0);
        if (!c) return NKN_ERR_BUFFER_TOO_SMALL;
        if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "mem")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "read")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--area")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, NKN_CAL_AREAS[i].area_name)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--addr")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "0x0")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--size")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, NKN_CAL_AREAS[i].size_hex)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--out")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, out_path)) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_ptp_backup_full(const char *bin,
                                        const char *transport,
                                        const char *ptpip_addr,
                                        const char *scope,
                                        const char *out_dir,
                                        NknCommandBatch *out) {
    NknBuildError err;
    const char *canon_scope = canonical_from_list(scope, NKN_PTP_BKP_SCOPES, NKN_PTP_BKP_SCOPE_COUNT);
    if (!out || !canon_scope || is_empty_str(out_dir)) {
        return NKN_ERR_INVALID_ARG;
    }
    char label[128];
    snprintf(label, sizeof(label), "Full PTP Backup (%s, mem backup-all)", canon_scope);
    batch_init(out);
    NknCommand *c = batch_next(out, label, 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "mem")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "backup-all")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--scope")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_scope)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--out-dir")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, out_dir)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_ptp_read_errlog(const char *bin,
                                        const char *transport,
                                        const char *ptpip_addr,
                                        NknCommandBatch *out) {
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Read-Only Error Log (0x94ff/0xf04c)", 0);
    /* Read-only 0x94ff/0xf04c 60B; raw CLI requires --yes non-interactively. */
    NknBuildError err = push_ptp_prefix(c, bin, transport, ptpip_addr, 1);
    if (err != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "raw")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--opcode")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "0x94ff")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--params")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "0xf04c,0,0x3c,0,0")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_ptp_time_sync(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      int year, int mon, int day,
                                      int hour, int min, int sec,
                                      const char *confirm_text,
                                      NknCommandBatch *out) {
    char dt_hex[80];
    NknBuildError err;
    if (!out) return NKN_ERR_INVALID_ARG;
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    err = nkn_encode_ptp_datetime_hex(year, mon, day, hour, min, sec,
                                      dt_hex, sizeof(dt_hex));
    if (err != NKN_OK) return err;

    batch_init(out);

    /* Step 1: Enter host camera-control mode 0x90c2(1). */
    NknCommand *c1 = batch_next(out, "Time Sync 1/3: Enter Host Mode (0x90c2=1)", 1);
    if ((err = push_ptp_prefix(c1, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, "raw")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, "--opcode")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, "0x90c2")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, "--params")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, "1")) != NKN_OK) return err;

    /* Step 2: SetDevicePropValue 0x1016 / 0x5011 UTF-16LE PTP DateTime. */
    NknCommand *c2 = batch_next(out, "Time Sync 2/3: Set DateTime (0x1016/0x5011)", 1);
    if ((err = push_ptp_prefix(c2, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c2, "raw")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c2, "--opcode")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c2, "0x1016")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c2, "--params")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c2, "0x5011")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c2, "--data")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c2, dt_hex)) != NKN_OK) return err;

    /* Step 3: Exit host camera-control mode 0x90c2(0). */
    NknCommand *c3 = batch_next(out, "Time Sync 3/3: Exit Host Mode (0x90c2=0)", 1);
    if ((err = push_ptp_prefix(c3, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, "raw")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, "--opcode")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, "0x90c2")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, "--params")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, "0")) != NKN_OK) return err;

    return validate_batch(out);
}

NknBuildError nkn_build_ptp_menu_reset(const char *bin,
                                       const char *transport,
                                       const char *ptpip_addr,
                                       const char *kind_name,
                                       unsigned int z8_mask,
                                       const char *confirm_text,
                                       NknCommandBatch *out) {
    const NknResetMenuKind *found = NULL;
    NknBuildError err;
    if (!out || is_empty_str(kind_name)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    for (size_t i = 0; i < NKN_RESET_KIND_COUNT; i++) {
        if (strcmp(kind_name, NKN_RESET_KINDS[i].kind) == 0) {
            found = &NKN_RESET_KINDS[i];
            break;
        }
    }
    if (!found) {
        return NKN_ERR_INVALID_ARG;
    }

    batch_init(out);
    if (strcmp(found->kind, "Z8NvramMask") == 0) {
        char params[64];
        if (z8_mask == 0u || z8_mask > 0x3fffu) {
            return NKN_ERR_INVALID_ARG;
        }
        snprintf(params, sizeof(params), "0xf031,0x%04x,0,0,0", z8_mask);
        NknCommand *c = batch_next(out, "Z8 NVRAM Selective Reset (0x94fd/0xf031)", 1);
        if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "raw")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--opcode")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "0x94fd")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--params")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, params)) != NKN_OK) return err;
    } else {
        char label[128];
        snprintf(label, sizeof(label), "Menu Reset %s (%s)", found->kind, found->prop_hex);
        NknCommand *c = batch_next(out, label, 1);
        if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "raw")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--opcode")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "0x1016")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--params")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, found->prop_hex)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--data")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "01")) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_region_read(const char *bin,
                                       const char *transport,
                                       const char *ptpip_addr,
                                       NknCommandBatch *out) {
    NknBuildError err;
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Read Z8 Region (z8 region-read)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "region-read")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_z8_region_set(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      const char *dest,
                                      int match_wireless,
                                      const char *confirm_text,
                                      NknCommandBatch *out) {
    NknBuildError err;
    const char *canon_dest = canonical_from_list(dest, NKN_PUBLIC_REGIONS, NKN_PUBLIC_REGION_COUNT);
    if (!out || !canon_dest) return NKN_ERR_INVALID_ARG;
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    char label[128];
    snprintf(label, sizeof(label), "Switch Z8 Region -> %s (z8 region-set)", canon_dest);
    batch_init(out);
    NknCommand *c = batch_next(out, label, 1);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "region-set")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--dest")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_dest)) != NKN_OK) return err;
    if (match_wireless) {
        if ((err = cmd_push_arg(c, "--match-wireless")) != NKN_OK) return err;
    }
    return validate_batch(out);
}

/* ==================== Tab 2: Card Prep ==================== */

NknBuildError nkn_build_card_disks(const char *bin, NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin)) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "List Removable Disks (sapp disks)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "disks")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_inspect(const char *bin,
                                     const char *disk_path,
                                     NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(disk_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Inspect Card (sapp card-inspect)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-inspect")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, disk_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_mbr(const char *bin,
                                 const char *disk_path,
                                 const char *confirm_text,
                                 NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(disk_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Fix MBR (sapp card-mbr)", 1);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--yes")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-mbr")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, disk_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_format(const char *bin,
                                    const char *disk_path,
                                    const char *label,
                                    const char *confirm_text,
                                    NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(disk_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Format MBR+FAT32 (sapp card-format)", 1);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--yes")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-format")) != NKN_OK) return err;
    if (!is_empty_str(label)) {
        if (strlen(label) > 11) {
            return NKN_ERR_INVALID_ARG;
        }
        if ((err = cmd_push_arg(c, "--label")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, label)) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, disk_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_stage(const char *bin,
                                   const char *mount_dir,
                                   const char *payload_path,
                                   NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir) || is_empty_str(payload_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Stage SAPP Payload (sapp card-stage)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-stage")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, mount_dir)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, payload_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_prep_offline(const char *bin,
                                          const char *mount_dir,
                                          const char *model,
                                          const char *eg_path,
                                          NknCommandBatch *out) {
    NknBuildError err;
    const char *canon = canonical_model_name(model);
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir) || !canon || is_empty_str(eg_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Prepare Offline Recovery Card (card-prep-offline)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-prep-offline")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, mount_dir)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, eg_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_verify(const char *bin,
                                    const char *mount_dir,
                                    NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Verify Card (sapp card-verify)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-verify")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, mount_dir)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_prep_backup(const char *bin,
                                         const char *mount_dir,
                                         const char *scope,
                                         const char *model,
                                         NknCommandBatch *out) {
    NknBuildError err;
    const char *canon_scope = canonical_from_list(scope, NKN_CARD_BKP_SCOPES, NKN_CARD_BKP_SCOPE_COUNT);
    const char *canon_model = NULL;
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir) || !canon_scope) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!is_empty_str(model) && !str_ieq(model, "AUTO")) {
        if (str_ieq(model, "ANY")) {
            canon_model = "ANY";
        } else {
            canon_model = canonical_model_name(model);
            if (!canon_model) {
                return NKN_ERR_INVALID_ARG;
            }
        }
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Write NKNBKP.TXT (sapp card-prep-backup)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-prep-backup")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--scope")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_scope)) != NKN_OK) return err;
    if (canon_model) {
        if ((err = cmd_push_arg(c, "--model")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, canon_model)) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, mount_dir)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_oneclick(const char *bin,
                                      const char *mount_dir,
                                      const char *model,
                                      const char *eg_path,
                                      const char *backup_scope,
                                      NknCommandBatch *out) {
    NknBuildError err;
    const char *canon_model = canonical_model_name(model);
    const char *canon_scope = NULL;
    char builtin_spec[64];
    int has_eg = !is_empty_str(eg_path);
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir) || !canon_model) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!has_eg) {
        if (is_empty_str(backup_scope)) {
            canon_scope = "nand";
        } else {
            canon_scope = canonical_from_list(backup_scope, NKN_CARD_BKP_SCOPES, NKN_CARD_BKP_SCOPE_COUNT);
            if (!canon_scope) {
                return NKN_ERR_INVALID_ARG;
            }
        }
    }

    snprintf(builtin_spec, sizeof(builtin_spec), "builtin:%s", canon_model);
    batch_init(out);

    /* Step 1/3: Stage built-in SAPP payload for selected model. */
    NknCommand *c1 = batch_next(out, "One-Click 1/3: Stage SAPP (sapp card-stage)", 0);
    if ((err = cmd_push_arg(c1, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, "card-stage")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, mount_dir)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c1, builtin_spec)) != NKN_OK) return err;

    /* Step 2/3: Offline EG recovery card (if EG supplied) OR zero-USB auto-backup trigger. */
    if (has_eg) {
        NknCommand *c2 = batch_next(out, "One-Click 2/3: Prep Offline EG (sapp card-prep-offline)", 0);
        if ((err = cmd_push_arg(c2, bin)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, "sapp")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, "card-prep-offline")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, mount_dir)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, canon_model)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, eg_path)) != NKN_OK) return err;
    } else {
        NknCommand *c2 = batch_next(out, "One-Click 2/3: Write NKNBKP.TXT (sapp card-prep-backup)", 0);
        if ((err = cmd_push_arg(c2, bin)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, "sapp")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, "card-prep-backup")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, "--scope")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, canon_scope)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, "--model")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, canon_model)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c2, mount_dir)) != NKN_OK) return err;
    }

    /* Step 3/3: Verify staged card contents & bootability. */
    NknCommand *c3 = batch_next(out, "One-Click 3/3: Verify Card (sapp card-verify)", 0);
    if ((err = cmd_push_arg(c3, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, "card-verify")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c3, mount_dir)) != NKN_OK) return err;

    return validate_batch(out);
}

NknBuildError nkn_build_card_stage_nknmod(const char *bin,
                                          const char *mount_dir,
                                          const char *mod_path,
                                          NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir) || is_empty_str(mod_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Stage Z8 NKNMOD.BIN (z8 mod stage)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "mod")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "stage")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--card")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, mount_dir)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, mod_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_z8_card_stage(const char *bin,
                                      const char *mount_dir,
                                      const char *dist_dir,
                                      const char *boot_order,
                                      int include_stub,
                                      NknCommandBatch *out) {
    NknBuildError err;
    const char *canon_order = NULL;
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!is_empty_str(boot_order)) {
        canon_order = canonical_from_list(boot_order, NKN_BOOT_ORDERS, NKN_BOOT_ORDER_COUNT);
        if (!canon_order) return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Stage Z8 Wave-4 Suite (z8 card-stage)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-stage")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--card")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, mount_dir)) != NKN_OK) return err;
    if (!is_empty_str(dist_dir)) {
        if ((err = cmd_push_arg(c, "--dist")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, dist_dir)) != NKN_OK) return err;
    }
    if (canon_order) {
        if ((err = cmd_push_arg(c, "--boot-order")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, canon_order)) != NKN_OK) return err;
    }
    if (include_stub) {
        if ((err = cmd_push_arg(c, "--include-stub")) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_card_verify(const char *bin,
                                       const char *mount_dir,
                                       NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(mount_dir)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Audit Z8 Wave-4 Card (z8 card-verify)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-verify")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, mount_dir)) != NKN_OK) return err;
    return validate_batch(out);
}

/* ==================== Tab 3: SAPP Full Backup ==================== */

NknBuildError nkn_build_sapp_ports(const char *bin, NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin)) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Scan Serial Ports (sapp ports)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "ports")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_sapp_models(const char *bin, NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin)) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "EXPEED 7 Model Map (sapp models)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "models")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_sapp_probe(const char *bin,
                                   const char *port,
                                   NknCommandBatch *out) {
    static const char *const SUBS[4] = {"hello", "status", "nand-info", "card-info"};
    static const char *const LABELS[4] = {
        "SAPP Probe 1/4: HELLO",
        "SAPP Probe 2/4: STATUS",
        "SAPP Probe 3/4: NAND-INFO",
        "SAPP Probe 4/4: CARD-INFO"
    };
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(port)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    for (size_t i = 0; i < 4; i++) {
        NknCommand *c = batch_next(out, LABELS[i], 0);
        if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, "--port")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, port)) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, SUBS[i])) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_sapp_backup(const char *bin,
                                    const char *port,
                                    const char *out_dir,
                                    int skip_nor,
                                    int skip_nand_phys,
                                    int skip_nand_logical,
                                    NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(port) || is_empty_str(out_dir)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (skip_nor && skip_nand_phys && skip_nand_logical) {
        return NKN_ERR_NO_BACKUP_TARGETS;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "SAPP Full Backup (sapp backup)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--port")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, port)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "backup")) != NKN_OK) return err;
    if (skip_nor) {
        if ((err = cmd_push_arg(c, "--skip-nor")) != NKN_OK) return err;
    }
    if (skip_nand_phys) {
        if ((err = cmd_push_arg(c, "--skip-nand-phys")) != NKN_OK) return err;
    }
    if (skip_nand_logical) {
        if ((err = cmd_push_arg(c, "--skip-nand-logical")) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, out_dir)) != NKN_OK) return err;
    return validate_batch(out);
}

/* ==================== Tab 4: EG Recovery & Validators ==================== */

NknBuildError nkn_build_verify_sapp(const char *bin,
                                    const char *sapp_path,
                                    NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(sapp_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Verify SAPP Image (verify-sapp)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "verify-sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, sapp_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_verify_eg(const char *bin,
                                  const char *model,
                                  const char *eg_path,
                                  NknCommandBatch *out) {
    NknBuildError err;
    const char *canon = canonical_model_name(model);
    if (!out || is_empty_str(bin) || !canon || is_empty_str(eg_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Verify EG Image (verify-eg)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "verify-eg")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, eg_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_verify_li(const char *bin,
                                  const char *li_path,
                                  NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(li_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Verify LI Image (verify-li)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "verify-li")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, li_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_fw_unpack(const char *bin,
                                  const char *pkg_path,
                                  const char *out_dir,
                                  int extract_grid,
                                  NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(pkg_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Unpack FW / Lens MLZ (sapp fw-unpack)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "fw-unpack")) != NKN_OK) return err;
    if (!is_empty_str(out_dir)) {
        if ((err = cmd_push_arg(c, "--out-dir")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, out_dir)) != NKN_OK) return err;
    }
    if (extract_grid) {
        if ((err = cmd_push_arg(c, "--grid")) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, pkg_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_flash_eg(const char *bin,
                                 const char *port,
                                 const char *model,
                                 const char *eg_path,
                                 const char *confirm_text,
                                 NknCommandBatch *out) {
    NknBuildError err;
    const char *canon = canonical_model_name(model);
    if (!out || is_empty_str(bin) || is_empty_str(port) || !canon || is_empty_str(eg_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Online Flash EG Firmware (sapp flash-eg)", 1);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--yes")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--port")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, port)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--model")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "flash-eg")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, eg_path)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_card_recover(const char *bin,
                                     const char *port,
                                     const char *confirm_text,
                                     NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(port)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Trigger Card Recovery (sapp card-recover)", 1);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--yes")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "sapp")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--port")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, port)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "card-recover")) != NKN_OK) return err;
    return validate_batch(out);
}

/* ==================== Tab 5: Live Camera (z8 cam) ==================== */

NknBuildError nkn_build_z8_cam_status(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      NknCommandBatch *out) {
    NknBuildError err;
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Live Camera Status (z8 cam status)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "cam")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "status")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_z8_cam_af(const char *bin,
                                  const char *transport,
                                  const char *ptpip_addr,
                                  NknCommandBatch *out) {
    NknBuildError err;
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Live Camera AF Drive (z8 cam af --drive)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "cam")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "af")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--drive")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_z8_cam_shoot(const char *bin,
                                     const char *transport,
                                     const char *ptpip_addr,
                                     const char *media,
                                     int with_af,
                                     NknCommandBatch *out) {
    NknBuildError err;
    const char *canon_media = canonical_from_list(media, NKN_CAM_MEDIAS, NKN_CAM_MEDIA_COUNT);
    if (!out || !canon_media) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Live Camera Single Shot (z8 cam shoot)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "cam")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "shoot")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--media")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_media)) != NKN_OK) return err;
    if (with_af) {
        if ((err = cmd_push_arg(c, "--af")) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_cam_burst(const char *bin,
                                     const char *transport,
                                     const char *ptpip_addr,
                                     const char *drive,
                                     unsigned int duration_ms,
                                     const char *media,
                                     NknCommandBatch *out) {
    NknBuildError err;
    char dur_str[32];
    const char *canon_drive = canonical_from_list(drive, NKN_CAM_BURST_DRIVES, NKN_CAM_BURST_DRIVE_COUNT);
    const char *canon_media = canonical_from_list(media, NKN_CAM_MEDIAS, NKN_CAM_MEDIA_COUNT);
    if (!out || !canon_drive || !canon_media || duration_ms < 100u || duration_ms > 30000u) {
        return NKN_ERR_INVALID_ARG;
    }
    snprintf(dur_str, sizeof(dur_str), "%u", duration_ms);
    batch_init(out);
    NknCommand *c = batch_next(out, "Live Camera Continuous Burst (z8 cam burst)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 1)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "cam")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "burst")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--drive")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_drive)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--duration-ms")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, dur_str)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--media")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_media)) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_z8_cam_set_vr(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      const char *vr,
                                      const char *af_mode,
                                      const char *drive,
                                      NknCommandBatch *out) {
    NknBuildError err;
    const char *canon_vr = NULL;
    const char *canon_af = NULL;
    const char *canon_drive = NULL;
    if (!out) return NKN_ERR_INVALID_ARG;
    if (!is_empty_str(vr)) {
        canon_vr = canonical_from_list(vr, NKN_CAM_VRS, NKN_CAM_VR_COUNT);
        if (!canon_vr) return NKN_ERR_INVALID_ARG;
    }
    if (!is_empty_str(af_mode)) {
        canon_af = canonical_from_list(af_mode, NKN_CAM_AF_MODES, NKN_CAM_AF_MODE_COUNT);
        if (!canon_af) return NKN_ERR_INVALID_ARG;
    }
    if (!is_empty_str(drive)) {
        canon_drive = canonical_from_list(drive, NKN_CAM_DRIVES, NKN_CAM_DRIVE_COUNT);
        if (!canon_drive) return NKN_ERR_INVALID_ARG;
    }
    if (!canon_vr && !canon_af && !canon_drive) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Live Camera Apply VR/AF/Drive (z8 cam set)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "cam")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "set")) != NKN_OK) return err;
    if (canon_vr) {
        if ((err = cmd_push_arg(c, "--vr")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, canon_vr)) != NKN_OK) return err;
    }
    if (canon_af) {
        if ((err = cmd_push_arg(c, "--af-mode")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, canon_af)) != NKN_OK) return err;
    }
    if (canon_drive) {
        if ((err = cmd_push_arg(c, "--drive")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, canon_drive)) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_cam_liveview(const char *bin,
                                        const char *transport,
                                        const char *ptpip_addr,
                                        const char *frame_path,
                                        NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(frame_path)) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Live Camera Grab LiveView Frame (z8 cam liveview)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "cam")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "liveview")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--frame")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, frame_path)) != NKN_OK) return err;
    return validate_batch(out);
}

/* ==================== Tab 6: ml_stub Firmware .bin Patcher ==================== */

NknBuildError nkn_build_z8_inspect_bin(const char *bin,
                                       const char *in_path,
                                       const char *stub_path,
                                       const char *manifest_path,
                                       NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(in_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Inspect Z8 Official .bin (z8 inspect-bin)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "inspect-bin")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--in")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, in_path)) != NKN_OK) return err;
    if (!is_empty_str(stub_path)) {
        if ((err = cmd_push_arg(c, "--stub")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, stub_path)) != NKN_OK) return err;
    }
    if (!is_empty_str(manifest_path)) {
        if ((err = cmd_push_arg(c, "--manifest")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, manifest_path)) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_patch_bin(const char *bin,
                                     const char *in_path,
                                     const char *stub_path,
                                     const char *manifest_path,
                                     const char *out_path,
                                     const char *version,
                                     const char *tag,
                                     int keep_version,
                                     int upgrade,
                                     NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(in_path) || is_empty_str(out_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (strcmp(in_path, out_path) == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    if (is_empty_str(stub_path) && is_empty_str(manifest_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!keep_version && is_empty_str(version)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Patch & Verify Z8 .bin (z8 patch-bin)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "patch-bin")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--in")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, in_path)) != NKN_OK) return err;
    if (!is_empty_str(stub_path)) {
        if ((err = cmd_push_arg(c, "--stub")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, stub_path)) != NKN_OK) return err;
    }
    if (!is_empty_str(manifest_path)) {
        if ((err = cmd_push_arg(c, "--manifest")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, manifest_path)) != NKN_OK) return err;
    }
    if (upgrade) {
        if ((err = cmd_push_arg(c, "--upgrade")) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, "--out")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, out_path)) != NKN_OK) return err;
    if (keep_version) {
        if ((err = cmd_push_arg(c, "--keep-version")) != NKN_OK) return err;
    } else {
        if ((err = cmd_push_arg(c, "--version")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, version)) != NKN_OK) return err;
    }
    if (!is_empty_str(tag)) {
        if ((err = cmd_push_arg(c, "--tag")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, tag)) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_verify_bin(const char *bin,
                                      const char *baseline_in,
                                      const char *verify_path,
                                      const char *stub_path,
                                      const char *manifest_path,
                                      NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(verify_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Verify Patched Z8 .bin (z8 patch-bin --verify)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "patch-bin")) != NKN_OK) return err;
    if (!is_empty_str(baseline_in)) {
        if ((err = cmd_push_arg(c, "--in")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, baseline_in)) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, "--verify")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, verify_path)) != NKN_OK) return err;
    if (!is_empty_str(stub_path)) {
        if ((err = cmd_push_arg(c, "--stub")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, stub_path)) != NKN_OK) return err;
    }
    if (!is_empty_str(manifest_path)) {
        if ((err = cmd_push_arg(c, "--manifest")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, manifest_path)) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_revert_bin(const char *bin,
                                      const char *in_path,
                                      const char *out_path,
                                      const char *version,
                                      const char *tag,
                                      int keep_version,
                                      const char *confirm_text,
                                      NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin) || is_empty_str(in_path) || is_empty_str(out_path)) {
        return NKN_ERR_INVALID_ARG;
    }
    if (strcmp(in_path, out_path) == 0) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!nkn_confirm_yes_match(confirm_text)) {
        return NKN_ERR_CONFIRM_REQUIRED;
    }
    batch_init(out);
    NknCommand *c = batch_next(out, "Revert Z8 .bin to Stock (z8 patch-bin --revert)", 1);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "patch-bin")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--in")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, in_path)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--revert")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--out")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, out_path)) != NKN_OK) return err;
    if (keep_version) {
        if ((err = cmd_push_arg(c, "--keep-version")) != NKN_OK) return err;
    } else if (!is_empty_str(version)) {
        if ((err = cmd_push_arg(c, "--version")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, version)) != NKN_OK) return err;
    }
    if (!is_empty_str(tag)) {
        if ((err = cmd_push_arg(c, "--tag")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, tag)) != NKN_OK) return err;
    }
    return validate_batch(out);
}

/* ==================== Tab 7: Lens & E->Z Adapter Debug (Gate 6G-3) ==================== */

NknBuildError nkn_build_z8_lens_readonly(const char *bin,
                                         const char *transport,
                                         const char *ptpip_addr,
                                         const char *dump_dir,
                                         const char *subcmd,
                                         const char *extra_flag,
                                         NknCommandBatch *out) {
    NknBuildError err;
    char lbl[128];
    if (!out || is_empty_str(bin) || is_empty_str(subcmd)) {
        return NKN_ERR_INVALID_ARG;
    }
    snprintf(lbl, sizeof(lbl), "Lens Debug (z8 lens %.48s)", subcmd);
    batch_init(out);
    NknCommand *c = batch_next(out, lbl, 0);
    if (!is_empty_str(dump_dir)) {
        if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    } else {
        if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "lens")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, subcmd)) != NKN_OK) return err;
    if (!is_empty_str(dump_dir)) {
        if ((err = cmd_push_arg(c, "--dump-dir")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, dump_dir)) != NKN_OK) return err;
    }
    if (!is_empty_str(extra_flag)) {
        if ((err = cmd_push_arg(c, extra_flag)) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_lens_servo_step(const char *bin,
                                           const char *transport,
                                           const char *ptpip_addr,
                                           const char *dump_dir,
                                           const char *dir,
                                           unsigned int step,
                                           int dry_run,
                                           int dev_opt_in,
                                           const char *confirm_text,
                                           NknCommandBatch *out) {
    NknBuildError err;
    char step_str[32];
    const char *canon_dir = canonical_from_list(dir, NKN_LENS_DIRS, NKN_LENS_DIR_COUNT);
    if (!out || is_empty_str(bin) || !canon_dir || step == 0u || step > 2000u) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!dry_run) {
        if (!dev_opt_in || !is_empty_str(dump_dir)) {
            return NKN_ERR_RESTRICTED_OPCODE;
        }
        if (!nkn_confirm_yes_match(confirm_text)) {
            return NKN_ERR_CONFIRM_REQUIRED;
        }
    }
    snprintf(step_str, sizeof(step_str), "%u", step);
    batch_init(out);
    NknCommand *c = batch_next(out, dry_run ? "Lens Servo Step DRY-RUN" : "Lens Servo Step LIVE (Gate 6G-3)", !dry_run);
    if (!is_empty_str(dump_dir)) {
        if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    } else {
        if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, !dry_run)) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "lens")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "servo-step")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--dir")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_dir)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--step")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, step_str)) != NKN_OK) return err;
    if (!is_empty_str(dump_dir)) {
        if ((err = cmd_push_arg(c, "--dump-dir")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, dump_dir)) != NKN_OK) return err;
    }
    if (dry_run) {
        if ((err = cmd_push_arg(c, "--dry-run")) != NKN_OK) return err;
    } else {
        if ((err = cmd_push_arg(c, "--i-know-what-im-doing")) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_z8_lens_servo_sweep(const char *bin,
                                            const char *transport,
                                            const char *ptpip_addr,
                                            const char *dump_dir,
                                            const char *dir,
                                            unsigned int step,
                                            unsigned int steps_count,
                                            int bidirectional,
                                            int dry_run,
                                            int dev_opt_in,
                                            const char *confirm_text,
                                            NknCommandBatch *out) {
    NknBuildError err;
    char step_str[32], cnt_str[32];
    const char *canon_dir = canonical_from_list(dir, NKN_LENS_DIRS, NKN_LENS_DIR_COUNT);
    if (!out || is_empty_str(bin) || !canon_dir || step == 0u || step > 2000u ||
        steps_count == 0u || steps_count > 50u) {
        return NKN_ERR_INVALID_ARG;
    }
    if (!dry_run) {
        if (!dev_opt_in || !is_empty_str(dump_dir)) {
            return NKN_ERR_RESTRICTED_OPCODE;
        }
        if (!nkn_confirm_yes_match(confirm_text)) {
            return NKN_ERR_CONFIRM_REQUIRED;
        }
    }
    snprintf(step_str, sizeof(step_str), "%u", step);
    snprintf(cnt_str, sizeof(cnt_str), "%u", steps_count);
    batch_init(out);
    NknCommand *c = batch_next(out, dry_run ? "Lens Servo Sweep DRY-RUN" : "Lens Servo Sweep LIVE (Gate 6G-3)", !dry_run);
    if (!is_empty_str(dump_dir)) {
        if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    } else {
        if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, !dry_run)) != NKN_OK) return err;
    }
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "lens")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "servo-sweep")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--dir")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, canon_dir)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--step")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, step_str)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--steps-count")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, cnt_str)) != NKN_OK) return err;
    if (bidirectional) {
        if ((err = cmd_push_arg(c, "--bidirectional")) != NKN_OK) return err;
    }
    if (!is_empty_str(dump_dir)) {
        if ((err = cmd_push_arg(c, "--dump-dir")) != NKN_OK) return err;
        if ((err = cmd_push_arg(c, dump_dir)) != NKN_OK) return err;
    }
    if (dry_run) {
        if ((err = cmd_push_arg(c, "--dry-run")) != NKN_OK) return err;
    } else {
        if ((err = cmd_push_arg(c, "--i-know-what-im-doing")) != NKN_OK) return err;
    }
    return validate_batch(out);
}

NknBuildError nkn_build_selftest(const char *bin, NknCommandBatch *out) {
    NknBuildError err;
    if (!out || is_empty_str(bin)) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Run Regression Selftest (selftest)", 0);
    if ((err = cmd_push_arg(c, bin)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "selftest")) != NKN_OK) return err;
    return validate_batch(out);
}

/* ==================== Z8 Cool-Idle USB Transfer-Priority & Thermal ==================== */

NknBuildError nkn_build_z8_usb_prio_status(const char *bin,
                                           const char *transport,
                                           const char *ptpip_addr,
                                           NknCommandBatch *out) {
    NknBuildError err;
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Z8 USB Cooling / 4-Zone Temp Status (z8 usb-prio status)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "usb-prio")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "status")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--json")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_z8_usb_prio_transfer(const char *bin,
                                             const char *transport,
                                             const char *ptpip_addr,
                                             NknCommandBatch *out) {
    NknBuildError err;
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Enter Cool Transfer Priority (z8 usb-prio transfer)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "usb-prio")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "transfer")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--json")) != NKN_OK) return err;
    return validate_batch(out);
}

NknBuildError nkn_build_z8_usb_prio_shooting(const char *bin,
                                             const char *transport,
                                             const char *ptpip_addr,
                                             NknCommandBatch *out) {
    NknBuildError err;
    if (!out) return NKN_ERR_INVALID_ARG;
    batch_init(out);
    NknCommand *c = batch_next(out, "Wake Shooting Mode (z8 usb-prio shooting)", 0);
    if ((err = push_ptp_prefix(c, bin, transport, ptpip_addr, 0)) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "z8")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "usb-prio")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "shooting")) != NKN_OK) return err;
    if ((err = cmd_push_arg(c, "--json")) != NKN_OK) return err;
    return validate_batch(out);
}

/* Minimal, bounds-checked JSON object span extractor for z8 usb-prio --json. */

static const char *json_skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
    }
    return p;
}

static const char *json_skip_string(const char *p, const char *end) {
    if (p >= end || *p != '"') return p;
    p++;
    while (p < end) {
        if (*p == '\\') {
            p += (p + 1 < end) ? 2 : 1;
            continue;
        }
        if (*p == '"') {
            return p + 1;
        }
        p++;
    }
    return end;
}

static const char *json_find_balanced_brace(const char *open_brace, const char *limit) {
    int depth = 0;
    const char *p = open_brace;
    if (!p || p >= limit || *p != '{') return NULL;
    while (p < limit) {
        if (*p == '"') {
            p = json_skip_string(p, limit);
            continue;
        }
        if (*p == '{') {
            depth++;
        } else if (*p == '}') {
            depth--;
            if (depth == 0) return p + 1;
        }
        p++;
    }
    return NULL;
}

static const char *json_find_value_in_object(const char *obj_start, const char *obj_end,
                                             const char *key) {
    size_t key_len = strlen(key);
    int depth = 0;
    const char *p = obj_start;
    if (!obj_start || !obj_end || obj_start >= obj_end || *obj_start != '{') {
        return NULL;
    }
    while (p < obj_end) {
        if (*p == '"') {
            const char *s_start = p + 1;
            const char *s_end = json_skip_string(p, obj_end);
            if (depth == 1 && s_end > s_start && s_end[-1] == '"') {
                size_t slen = (size_t)((s_end - 1) - s_start);
                const char *after = json_skip_ws(s_end, obj_end);
                if (after < obj_end && *after == ':') {
                    if (slen == key_len && memcmp(s_start, key, key_len) == 0) {
                        return json_skip_ws(after + 1, obj_end);
                    }
                }
            }
            p = s_end;
            continue;
        }
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
            if (depth <= 0) break;
        }
        p++;
    }
    return NULL;
}

static int json_get_string(const char *s, const char *e, const char *key,
                           char *out, size_t cap) {
    const char *v = json_find_value_in_object(s, e, key);
    if (!v || v >= e || *v != '"' || !out || cap == 0) return 0;
    v++;
    size_t pos = 0;
    while (v < e && *v != '"') {
        if (*v == '\\' && v + 1 < e) {
            v++;
        }
        if (pos + 1 < cap) {
            out[pos++] = *v;
        }
        v++;
    }
    out[pos] = '\0';
    return (v < e && *v == '"') ? 1 : 0;
}

static int json_get_bool(const char *s, const char *e, const char *key, int *out) {
    const char *v = json_find_value_in_object(s, e, key);
    if (!v || !out) return 0;
    if (v + 4 <= e && memcmp(v, "true", 4) == 0) {
        *out = 1;
        return 1;
    }
    if (v + 5 <= e && memcmp(v, "false", 5) == 0) {
        *out = 0;
        return 1;
    }
    return 0;
}

static int json_get_double(const char *s, const char *e, const char *key, double *out) {
    const char *v = json_find_value_in_object(s, e, key);
    char numbuf[64];
    char *endp = NULL;
    size_t n = 0;
    if (!v || v >= e || !out) return 0;
    while (v + n < e && n + 1 < sizeof(numbuf)) {
        char ch = v[n];
        if ((ch >= '0' && ch <= '9') || ch == '-' || ch == '+' ||
            ch == '.' || ch == 'e' || ch == 'E') {
            numbuf[n++] = ch;
        } else {
            break;
        }
    }
    if (n == 0) return 0;
    numbuf[n] = '\0';
    double val = strtod(numbuf, &endp);
    if (!endp || endp == numbuf) return 0;
    *out = val;
    return 1;
}

static int json_get_int(const char *s, const char *e, const char *key, int *out) {
    double d = 0.0;
    if (!json_get_double(s, e, key, &d)) return 0;
    *out = (int)d;
    return 1;
}

static int json_get_object(const char *s, const char *e, const char *key,
                           const char **sub_s, const char **sub_e) {
    const char *v = json_find_value_in_object(s, e, key);
    if (!v || v >= e || *v != '{') return 0;
    const char *end = json_find_balanced_brace(v, e);
    if (!end) return 0;
    *sub_s = v;
    *sub_e = end;
    return 1;
}

int nkn_parse_usb_prio_json(const char *output, NknUsbPrioTelemetry *out) {
    if (!output || !out) return 0;
    memset(out, 0, sizeof(*out));
    copy_str(out->mode, sizeof(out->mode), "unknown");
    copy_str(out->thermal_source, sizeof(out->thermal_source), "none");

    size_t len = strlen(output);
    const char *limit = output + len;
    const char *scan = output;
    const char *root_s = NULL;
    const char *root_e = NULL;

    while (scan < limit) {
        const char *brace = strchr(scan, '{');
        if (!brace) break;
        const char *end = json_find_balanced_brace(brace, limit);
        if (!end) break;
        if (json_find_value_in_object(brace, end, "mode") ||
            json_find_value_in_object(brace, end, "thermal") ||
            json_find_value_in_object(brace, end, "after") ||
            json_find_value_in_object(brace, end, "before")) {
            root_s = brace;
            root_e = end;
            break;
        }
        scan = brace + 1;
    }
    if (!root_s || !root_e) return 0;

    const char *st_s = root_s;
    const char *st_e = root_e;
    const char *sub_s = NULL;
    const char *sub_e = NULL;
    if (json_get_object(root_s, root_e, "after", &sub_s, &sub_e)) {
        st_s = sub_s;
        st_e = sub_e;
    } else if (json_get_object(root_s, root_e, "before", &sub_s, &sub_e)) {
        st_s = sub_s;
        st_e = sub_e;
    }

    int has_mode = json_get_string(st_s, st_e, "mode", out->mode, sizeof(out->mode));
    const char *th_s = NULL;
    const char *th_e = NULL;
    int has_th = json_get_object(st_s, st_e, "thermal", &th_s, &th_e);
    if (!has_mode && !has_th) {
        return 0;
    }

    json_get_bool(st_s, st_e, "sensor_active", &out->sensor_active);
    json_get_bool(st_s, st_e, "native_ptp", &out->native_ptp);
    json_get_int(st_s, st_e, "sys_mode", &out->sys_mode);
    json_get_int(st_s, st_e, "app_substate", &out->app_substate);

    if (has_th) {
        json_get_bool(th_s, th_e, "valid", &out->thermal_valid);
        json_get_string(th_s, th_e, "source", out->thermal_source, sizeof(out->thermal_source));
        json_get_double(th_s, th_e, "main_c", &out->main_c);
        json_get_double(th_s, th_e, "cmos_c", &out->cmos_c);
        json_get_double(th_s, th_e, "wifi_c", &out->wifi_c);
        json_get_double(th_s, th_e, "cfx_c", &out->cfx_c);
        json_get_double(th_s, th_e, "max_c", &out->max_c);
        json_get_int(th_s, th_e, "body_still_warn", &out->body_still_warn);
        json_get_int(th_s, th_e, "body_video_warn", &out->body_video_warn);
        json_get_int(th_s, th_e, "cfx_std_warn", &out->cfx_std_warn);
        json_get_int(th_s, th_e, "cfx_vid_warn", &out->cfx_vid_warn);
        json_get_bool(th_s, th_e, "hot_card_icon", &out->hot_card_icon);
        json_get_bool(th_s, th_e, "battery_valid", &out->battery_valid);
        json_get_int(th_s, th_e, "battery_pct", &out->battery_pct);
        json_get_int(th_s, th_e, "battery_mv", &out->battery_mv);
        json_get_bool(th_s, th_e, "pd_active", &out->pd_active);
        json_get_int(th_s, th_e, "pd_mv", &out->pd_mv);
        json_get_int(th_s, th_e, "pd_ma", &out->pd_ma);
    }

    int mw = out->body_still_warn;
    if (out->body_video_warn > mw) mw = out->body_video_warn;
    if (out->cfx_std_warn > mw) mw = out->cfx_std_warn;
    if (out->cfx_vid_warn > mw) mw = out->cfx_vid_warn;
    out->max_warn_level = mw;

    if (!out->thermal_valid) {
        out->severity = 0;
    } else if (mw >= 1 || out->hot_card_icon || out->max_c >= 58.0 || out->cmos_c >= 58.0) {
        out->severity = 3;
    } else if (out->max_c >= 50.0 || out->cmos_c >= 50.0) {
        out->severity = 2;
    } else {
        out->severity = 1;
    }
    out->parsed = 1;
    return 1;
}

void nkn_format_usb_prio_temps(const NknUsbPrioTelemetry *t,
                               char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    if (!t || !t->parsed || !t->thermal_valid) {
        snprintf(out_buf, out_cap, "CMOS: --.- C | Main: --.- C | CFX: --.- C | Max: --.- C");
        return;
    }
    char batt[64] = "";
    if (t->battery_valid) {
        if (t->pd_active && t->pd_mv > 0) {
            snprintf(batt, sizeof(batt), " | Batt: %d%% PD %.1fV", t->battery_pct, (double)t->pd_mv / 1000.0);
        } else if (t->pd_active) {
            snprintf(batt, sizeof(batt), " | Batt: %d%% PD", t->battery_pct);
        } else {
            snprintf(batt, sizeof(batt), " | Batt: %d%%", t->battery_pct);
        }
    }
    snprintf(out_buf, out_cap,
             "CMOS: %.2f C | Main: %.2f C | CFX: %.2f C | Max: %.2f C | WiFi: %.1f C%s [%s]",
             t->cmos_c, t->main_c, t->cfx_c, t->max_c, t->wifi_c, batt, t->thermal_source);
}
