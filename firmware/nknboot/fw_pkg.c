/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Clean-room streaming official legacy Nikon .bin firmware package parser,
 * external key.json / NKNKEY.BIN loader, 3-table XOR stream decryptor, and
 * full two-level CRC-16-XMODEM verifier for bare-metal AArch64 EL3 nknboot.
 *
 * Zero Nikon firmware bytes and zero key tables exist in this file.
 */

#include "fw_pkg.h"
#include "crypto.h"

#ifndef NKN_MODEL_EG_PREFIX
#define NKN_MODEL_EG_PREFIX ""
#endif

/* Static scratch buffer in BSS for key.json loading (keeps EL3 stack tiny). */
static char g_key_json_buf[32768];

typedef struct {
    char     name[20];
    uint32_t start;
    uint32_t length;
} fw_mod_desc_t;

static fw_mod_desc_t g_mod_table[FW_PKG_MAX_MODS];

static inline uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24)
         | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)
         | (uint32_t)p[3];
}

static char c_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool has_prefix_icase(const char *s, const char *pfx) {
    while (*pfx) {
        if (c_lower(*s) != c_lower(*pfx)) {
            return false;
        }
        s++;
        pfx++;
    }
    return true;
}

static bool is_all_spaces(const uint8_t *buf, uint32_t len) {
    for (uint32_t i = 0u; i < len; i++) {
        if (buf[i] != 0x20u) {
            return false;
        }
    }
    return true;
}

static bool is_all_zero(const uint8_t *buf, uint32_t len) {
    for (uint32_t i = 0u; i < len; i++) {
        if (buf[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool valid_eg_first_insn_pkg(uint32_t insn) {
    if (insn == 0x00000000u || insn == 0xFFFFFFFFu) {
        return false;
    }
    uint32_t op0 = (insn >> 25) & 0x0Fu;
    if (op0 == 0u || op0 == 1u || op0 == 3u) {
        return false;
    }
    return true;
}

uint32_t fw_pkg_detect_header(const uint8_t *buf, uint32_t len) {
    if (len >= FW_PKG_HEADER_SIZE + FW_PKG_SPACE_LEN &&
        is_all_spaces(buf + FW_PKG_HEADER_SIZE, FW_PKG_SPACE_LEN)) {
        return FW_PKG_KIND_LEGACY;
    }
    if (len >= 0x260u + FW_PKG_SPACE_LEN &&
        is_all_spaces(buf + 0x260u, FW_PKG_SPACE_LEN)) {
        return FW_PKG_KIND_NEWER;
    }
    return FW_PKG_KIND_RAW;
}

void fw_pkg_decrypt_body_range(const fw_pkg_key_t *key, uint32_t body_off,
                               uint8_t *buf, uint32_t len) {
    if (!key || !key->loaded || !buf || len == 0u) {
        return;
    }
    uint32_t start = 0u;
    if (body_off < FW_PKG_SPACE_LEN) {
        uint32_t skip = FW_PKG_SPACE_LEN - body_off;
        if (skip >= len) {
            return;
        }
        start = skip;
    }

    uint32_t i = start;
    while (i < len) {
        uint32_t off = body_off + i;
        uint32_t sec_idx = off >> 8;
        uint8_t k23 = (uint8_t)(key->t2[sec_idx & 0xFFu] ^ key->t3[(sec_idx >> 8) & 0xFFu]);
        uint32_t rem_in_sec = 256u - (off & 0xFFu);
        uint32_t chunk = len - i;
        if (chunk > rem_in_sec) {
            chunk = rem_in_sec;
        }
        uint32_t lo = off & 0xFFu;
        for (uint32_t k = 0u; k < chunk; k++) {
            buf[i + k] = (uint8_t)(buf[i + k] ^ key->t1[lo + k] ^ k23);
        }
        i += chunk;
    }
}

/* ========================================================================= */
/* Minimal JSON & NKNKEY.BIN External Key Loader                             */
/* ========================================================================= */

static bool json_find_hex_value(const char *json, size_t len, size_t start_pos,
                                const char *key_name, uint8_t *dst, size_t dst_bytes) {
    size_t klen = kstrlen(key_name);
    size_t need_hex = dst_bytes * 2u;
    for (size_t i = start_pos; i + klen + 3u < len; i++) {
        if (json[i] != '"') {
            continue;
        }
        if (kstrncmp(json + i + 1u, key_name, klen) != 0 || json[i + 1u + klen] != '"') {
            continue;
        }
        size_t p = i + klen + 2u;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) {
            p++;
        }
        if (p >= len || json[p] != ':') {
            continue;
        }
        p++;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) {
            p++;
        }
        if (p >= len || json[p] != '"') {
            continue;
        }
        p++;
        if (p + need_hex >= len || json[p + need_hex] != '"') {
            continue;
        }
        bool ok = true;
        for (size_t b = 0u; b < dst_bytes; b++) {
            int hi = hex_nibble(json[p + b * 2u]);
            int lo = hex_nibble(json[p + b * 2u + 1u]);
            if (hi < 0 || lo < 0) {
                ok = false;
                break;
            }
            dst[b] = (uint8_t)((hi << 4) | lo);
        }
        if (ok) {
            return true;
        }
    }
    return false;
}

static size_t json_find_object_pos(const char *json, size_t len, const char *key_name) {
    size_t klen = kstrlen(key_name);
    for (size_t i = 0u; i + klen + 3u < len; i++) {
        if (json[i] == '"' &&
            kstrncmp(json + i + 1u, key_name, klen) == 0 &&
            json[i + 1u + klen] == '"') {
            size_t p = i + klen + 2u;
            while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) {
                p++;
            }
            if (p < len && json[p] == ':') {
                return p + 1u;
            }
        }
    }
    return len;
}

static int parse_key_json(const char *text, size_t len, const char *src_name, fw_pkg_key_t *out) {
    fw_pkg_key_t tmp;
    kmemset(&tmp, 0, sizeof(tmp));

    if (!json_find_hex_value(text, len, 0u, "T1", tmp.t1, 256u) ||
        !json_find_hex_value(text, len, 0u, "T2", tmp.t2, 256u) ||
        !json_find_hex_value(text, len, 0u, "T3", tmp.t3, 256u)) {
        return NKNS_ERR_BAD_IMAGE;
    }

    /* Validate SHA-256 self_check entries whenever present in key.json. */
    size_t sc_pos = json_find_object_pos(text, len, "self_check");
    if (sc_pos < len) {
        uint8_t want1[32], want2[32], want3[32];
        uint8_t got[32];
        if (!json_find_hex_value(text, len, sc_pos, "T1", want1, 32u) ||
            !json_find_hex_value(text, len, sc_pos, "T2", want2, 32u) ||
            !json_find_hex_value(text, len, sc_pos, "T3", want3, 32u)) {
            return NKNS_ERR_BAD_IMAGE;
        }
        sha256_calc(tmp.t1, 256u, got);
        if (kmemcmp(got, want1, 32u) != 0) return NKNS_ERR_CRC;
        sha256_calc(tmp.t2, 256u, got);
        if (kmemcmp(got, want2, 32u) != 0) return NKNS_ERR_CRC;
        sha256_calc(tmp.t3, 256u, got);
        if (kmemcmp(got, want3, 32u) != 0) return NKNS_ERR_CRC;
    }

    tmp.loaded = true;
    size_t sn = kstrlen(src_name);
    if (sn >= sizeof(tmp.source)) {
        sn = sizeof(tmp.source) - 1u;
    }
    kmemcpy(tmp.source, src_name, sn);
    tmp.source[sn] = '\0';
    *out = tmp;
    return NKNS_OK;
}

static int load_key_json_file(const char *fname, fw_pkg_key_t *out) {
    fat32_file_t f;
    if (fat32_open_root(fname, &f) != NKNS_OK) {
        return NKNS_ERR_NOT_READY;
    }
    if (f.file_size < 1500u || f.file_size >= sizeof(g_key_json_buf)) {
        return NKNS_ERR_BAD_IMAGE;
    }
    uint32_t got = 0u;
    if (fat32_read(&f, g_key_json_buf, f.file_size, &got) != NKNS_OK || got != f.file_size) {
        return NKNS_ERR_IO;
    }
    g_key_json_buf[got] = '\0';
    return parse_key_json(g_key_json_buf, got, fname, out);
}

static int load_key_bin_file(const char *fname, fw_pkg_key_t *out) {
    /* Optional compact binary key container: "NKNK" + u32 ver(1) + 768B + u32 crc32 = 780B */
    fat32_file_t f;
    if (fat32_open_root(fname, &f) != NKNS_OK) {
        return NKNS_ERR_NOT_READY;
    }
    if (f.file_size != 780u) {
        return NKNS_ERR_BAD_IMAGE;
    }
    uint8_t buf[780];
    uint32_t got = 0u;
    if (fat32_read(&f, buf, 780u, &got) != NKNS_OK || got != 780u) {
        return NKNS_ERR_IO;
    }
    if (kmemcmp(buf, "NKNK", 4u) != 0 || rd_le32(buf + 4u) != 1u) {
        return NKNS_ERR_BAD_IMAGE;
    }
    uint32_t calc = crc32_calc(buf, 776u);
    if (calc != rd_le32(buf + 776u)) {
        return NKNS_ERR_CRC;
    }
    kmemset(out, 0, sizeof(*out));
    kmemcpy(out->t1, buf + 8u, 256u);
    kmemcpy(out->t2, buf + 264u, 256u);
    kmemcpy(out->t3, buf + 520u, 256u);
    out->loaded = true;
    kmemcpy(out->source, "NKNKEY.BIN", 11u);
    return NKNS_OK;
}

int fw_pkg_load_key_from_card(fw_pkg_key_t *out) {
    if (!out || !card_is_ready()) {
        return NKNS_ERR_NOT_READY;
    }
    kmemset(out, 0, sizeof(*out));

    int rc = load_key_json_file("key.json", out);
    if (rc == NKNS_OK) return NKNS_OK;
    if (rc == NKNS_ERR_CRC || rc == NKNS_ERR_BAD_IMAGE) return rc;

    rc = load_key_json_file("KEY.JSN", out);
    if (rc == NKNS_OK) return NKNS_OK;
    if (rc == NKNS_ERR_CRC || rc == NKNS_ERR_BAD_IMAGE) return rc;

    return load_key_bin_file("NKNKEY.BIN", out);
}

/* ========================================================================= */
/* Read-Only Card Root Scanner for Official Legacy .bin Packages             */
/* ========================================================================= */

static bool is_4digits_dot_bin(const char *s) {
    if (!s) return false;
    for (uint32_t i = 0u; i < 4u; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return has_prefix_icase(s + 4u, ".bin") && s[8] == '\0';
}

static bool match_official_prefix_4d_bin(const char *name, const char *pfx) {
    size_t pl = kstrlen(pfx);
    if (!has_prefix_icase(name, pfx)) {
        return false;
    }
    return is_4digits_dot_bin(name + pl);
}

static bool is_official_fw_name_for_disc(const char *name, uint32_t disc) {
    if (!name || !name[0]) return false;
    switch (disc) {
    case 0x01u: /* Z 9 */
        return match_official_prefix_4d_bin(name, "Z_9_")
            || match_official_prefix_4d_bin(name, "Z9_");
    case 0x02u: /* Z 8 */
        return match_official_prefix_4d_bin(name, "Z_8_");
    case 0x03u: /* Z f */
        return match_official_prefix_4d_bin(name, "Z_f_")
            || match_official_prefix_4d_bin(name, "Zf_");
    case 0x04u: /* Z6III */
        return match_official_prefix_4d_bin(name, "Z6III_")
            || match_official_prefix_4d_bin(name, "Z_6III_")
            || match_official_prefix_4d_bin(name, "Z6_3_");
    case 0x05u: /* Z50II */
        return match_official_prefix_4d_bin(name, "Z50II_")
            || match_official_prefix_4d_bin(name, "Z_50II_")
            || match_official_prefix_4d_bin(name, "Z50_2_");
    case 0x06u: /* ZR */
        return match_official_prefix_4d_bin(name, "Z_R_")
            || match_official_prefix_4d_bin(name, "ZR_");
    case 0x07u: /* Z5II */
        return match_official_prefix_4d_bin(name, "Z5II_")
            || match_official_prefix_4d_bin(name, "Z_5II_")
            || match_official_prefix_4d_bin(name, "Z5_2_");
    default:
        return false;
    }
}

static bool is_any_official_nikon_fw_name(const char *name) {
    for (uint32_t disc = 1u; disc <= 7u; disc++) {
        if (is_official_fw_name_for_disc(name, disc)) {
            return true;
        }
    }
    return false;
}

static bool scan_card_cb(const fat32_root_entry_t *ent, void *ctx) {
    fw_pkg_card_probe_t *pr = (fw_pkg_card_probe_t *)ctx;
    if (ent->is_dir) {
        return true;
    }
    const char *fname = ent->name[0] ? ent->name : ent->short83;
    if (!is_any_official_nikon_fw_name(fname)) {
        return true;
    }
    if (ent->file_size < 4096u || ent->file_size > 256u * 1024u * 1024u) {
        return true;
    }

    fat32_file_t f;
    if (fat32_open_entry(ent, &f) != NKNS_OK) {
        return true;
    }
    uint8_t hdr[0x280];
    uint32_t got = 0u;
    if (fat32_read(&f, hdr, sizeof(hdr), &got) != NKNS_OK || got < 0x40u) {
        return true;
    }
    uint32_t kind = fw_pkg_detect_header(hdr, got);
    bool model_match = is_official_fw_name_for_disc(fname, NKN_MODEL_DISC);
    if (kind == FW_PKG_KIND_LEGACY) {
        if (pr->pkg_count == 0u || (model_match && !pr->matches_model)) {
            size_t n = kstrlen(fname);
            if (n >= sizeof(pr->pkg_name)) n = sizeof(pr->pkg_name) - 1u;
            kmemcpy(pr->pkg_name, fname, n);
            pr->pkg_name[n] = '\0';
            pr->pkg_size = ent->file_size;
            pr->matches_model = model_match;
        }
        pr->pkg_count++;
    } else if (kind == FW_PKG_KIND_NEWER && !pr->saw_newer) {
        pr->saw_newer = true;
        size_t n = kstrlen(fname);
        if (n >= sizeof(pr->newer_name)) n = sizeof(pr->newer_name) - 1u;
        kmemcpy(pr->newer_name, fname, n);
        pr->newer_name[n] = '\0';
    }
    return true;
}

void fw_pkg_scan_card(fw_pkg_card_probe_t *out) {
    if (!out) {
        return;
    }
    kmemset(out, 0, sizeof(*out));
    if (!card_is_ready()) {
        return;
    }

    fw_pkg_key_t key;
    if (fw_pkg_load_key_from_card(&key) == NKNS_OK) {
        out->has_key = true;
        size_t n = kstrlen(key.source);
        if (n >= sizeof(out->key_name)) n = sizeof(out->key_name) - 1u;
        kmemcpy(out->key_name, key.source, n);
        out->key_name[n] = '\0';
    }

    (void)fat32_enum_root(scan_card_cb, out);
}

/* ========================================================================= */
/* Module Name & Model-Safety Validation                                     */
/* ========================================================================= */

static bool parse_mod_name(const uint8_t raw[16], char out[20]) {
    uint32_t end = 16u;
    while (end > 0u && raw[end - 1u] == 0u) {
        end--;
    }
    if (end < 3u) {
        return false;
    }
    for (uint32_t i = 0u; i < end; i++) {
        uint8_t b = raw[i];
        bool ok = (b >= '0' && b <= '9')
               || (b >= 'A' && b <= 'Z')
               || (b >= 'a' && b <= 'z')
               || b == '_'
               || (i > 0u && b == '.');
        if (!ok) {
            return false;
        }
        out[i] = (char)b;
    }
    out[end] = '\0';
    return true;
}

static bool is_digit(char c) {
    return c >= '0' && c <= '9';
}

/*
 * Cross-model safety check: when NKN_MODEL_EG_PREFIX is verified (e.g. "eg2070"
 * on Z 8, "eg1990" on Z 9), reject any EG module carrying a different 4-digit
 * Nikon product ID so a Z 9 package can never be flashed onto a Z 8 (or vice versa).
 */
static bool check_eg_model_prefix(const char *eg_name) {
    const char *want = NKN_MODEL_EG_PREFIX;
    if (!want || !want[0]) {
        return true;
    }
    if (has_prefix_icase(eg_name, want)) {
        return true;
    }
    /* Reject mismatching egNNNN product code (and any non-matching eg on known body). */
    if (kstrlen(eg_name) >= 6u &&
        c_lower(eg_name[0]) == 'e' && c_lower(eg_name[1]) == 'g' &&
        is_digit(eg_name[2]) && is_digit(eg_name[3]) &&
        is_digit(eg_name[4]) && is_digit(eg_name[5])) {
        return false;
    }
    return false;
}

/* ========================================================================= */
/* Streaming Pass-1 Full Container + Two-Level CRC-16 Verification           */
/* ========================================================================= */

int fw_pkg_verify_file(const char *pkg_name,
                       const fw_pkg_key_t *key,
                       const uint8_t *expected_raw_sha256,
                       fw_pkg_plan_t *out_plan,
                       const char **out_reason) {
    if (out_reason) *out_reason = "bad_arg";
    if (!pkg_name || !key || !key->loaded || !out_plan) {
        return NKNS_ERR_BAD_ARG;
    }
    kmemset(out_plan, 0, sizeof(*out_plan));

    fat32_file_t f;
    if (fat32_open_root(pkg_name, &f) != NKNS_OK) {
        if (out_reason) *out_reason = "pkg_not_found";
        return NKNS_ERR_NOT_READY;
    }

    uint32_t fsize = f.file_size;
    if (fsize <= FW_PKG_HEADER_SIZE + FW_PKG_SPACE_LEN + 16u + 32u + FW_PKG_TRAILER_LEN) {
        if (out_reason) *out_reason = "pkg_too_short";
        return NKNS_ERR_BAD_IMAGE;
    }
    uint32_t body_len = fsize - FW_PKG_HEADER_SIZE;
    uint32_t payload_end = body_len - FW_PKG_TRAILER_LEN;

    /* Read initial 4 KiB to inspect outer space label & encrypted module directory. */
    uint8_t head_raw[4096];
    uint32_t head_want = (fsize < sizeof(head_raw)) ? fsize : (uint32_t)sizeof(head_raw);
    uint32_t head_got = 0u;
    if (fat32_read(&f, head_raw, head_want, &head_got) != NKNS_OK || head_got != head_want) {
        if (out_reason) *out_reason = "pkg_read_failed";
        return NKNS_ERR_IO;
    }

    uint32_t kind = fw_pkg_detect_header(head_raw, head_got);
    if (kind == FW_PKG_KIND_NEWER) {
        if (out_reason) *out_reason = "newer_pkg_scheme_unsupported";
        return NKNS_ERR_BAD_IMAGE;
    }
    if (kind != FW_PKG_KIND_LEGACY) {
        if (out_reason) *out_reason = "not_legacy_pkg";
        return NKNS_ERR_BAD_IMAGE;
    }

    /* Decrypt directory prefix on a working copy (preserve head_raw if needed). */
    uint8_t dir_buf[2200];
    uint32_t dir_avail = head_got - FW_PKG_HEADER_SIZE;
    if (dir_avail > sizeof(dir_buf)) {
        dir_avail = (uint32_t)sizeof(dir_buf);
    }
    kmemcpy(dir_buf, head_raw + FW_PKG_HEADER_SIZE, dir_avail);
    fw_pkg_decrypt_body_range(key, 0u, dir_buf, dir_avail);

    uint32_t count = rd_be32(dir_buf + 0x20u);
    uint32_t dir_size = rd_be32(dir_buf + 0x24u);
    if (count == 0u || count > FW_PKG_MAX_MODS) {
        if (out_reason) *out_reason = "pkg_bad_dir_count";
        return NKNS_ERR_BAD_IMAGE;
    }
    uint32_t want_dir = 48u + 32u * count;
    if (dir_size != want_dir || dir_size > dir_avail || !is_all_zero(dir_buf + 0x28u, 8u)) {
        if (out_reason) *out_reason = "pkg_bad_dir_header";
        return NKNS_ERR_BAD_IMAGE;
    }
    if (dir_size + 2u * count > payload_end) {
        if (out_reason) *out_reason = "pkg_dir_overflow";
        return NKNS_ERR_BAD_IMAGE;
    }

    int32_t eg_idx = -1;
    int32_t li_idx = -1;
    uint32_t expect_off = dir_size;
    for (uint32_t i = 0u; i < count; i++) {
        const uint8_t *ent = dir_buf + 0x30u + i * 32u;
        if (!parse_mod_name(ent, g_mod_table[i].name)) {
            if (out_reason) *out_reason = "pkg_bad_mod_name";
            return NKNS_ERR_BAD_IMAGE;
        }
        uint32_t st = rd_be32(ent + 16u);
        uint32_t ln = rd_be32(ent + 20u);
        if (!is_all_zero(ent + 24u, 8u) || st != expect_off || ln < 2u || st + ln > payload_end) {
            if (out_reason) *out_reason = "pkg_bad_mod_extent";
            return NKNS_ERR_BAD_IMAGE;
        }
        g_mod_table[i].start = st;
        g_mod_table[i].length = ln;
        expect_off = st + ln;

        if (has_prefix_icase(g_mod_table[i].name, "eg")) {
            if (eg_idx < 0 || ln > g_mod_table[eg_idx].length) {
                eg_idx = (int32_t)i;
            }
        } else if (has_prefix_icase(g_mod_table[i].name, "li")) {
            if (li_idx < 0 || ln > g_mod_table[li_idx].length) {
                li_idx = (int32_t)i;
            }
        }
    }
    if (expect_off != payload_end) {
        if (out_reason) *out_reason = "pkg_tail_gap";
        return NKNS_ERR_BAD_IMAGE;
    }
    if (eg_idx < 0) {
        if (out_reason) *out_reason = "pkg_no_eg_module";
        return NKNS_ERR_BAD_IMAGE;
    }

    const fw_mod_desc_t *eg_mod = &g_mod_table[eg_idx];
    if (!check_eg_model_prefix(eg_mod->name)) {
        if (out_reason) *out_reason = "pkg_model_mismatch";
        return NKNS_ERR_BAD_IMAGE;
    }
    if (eg_mod->length < 6u || (eg_mod->length - 2u) > SC2007_SNOR_EG_SIZE) {
        if (out_reason) *out_reason = "pkg_eg_size_invalid";
        return NKNS_ERR_BAD_IMAGE;
    }

    /* Stream the entire file from offset 0: hash raw SHA-256 + verify every module & outer CRC-16. */
    if (fat32_seek(&f, 0u) != NKNS_OK) {
        if (out_reason) *out_reason = "pkg_seek_failed";
        return NKNS_ERR_IO;
    }

    sha256_ctx_t raw_sha;
    sha256_ctx_t eg_sha;
    sha256_init(&raw_sha);
    sha256_init(&eg_sha);

    uint16_t pkg_crc = 0u;
    uint8_t  pkg_trailer[FW_PKG_TRAILER_LEN];
    kmemset(pkg_trailer, 0, sizeof(pkg_trailer));

    uint32_t cur_mod = 0u;
    uint16_t mod_crc = 0u;
    uint8_t  mod_tail2[2] = { 0u, 0u };
    uint16_t saved_eg_crc = 0u;

    uint8_t  eg_head4[4] = { 0u, 0u, 0u, 0u };
    uint32_t eg_head_got = 0u;
    uint8_t  eg_sapp_sig[22];
    uint32_t eg_sapp_got = 0u;
    kmemset(eg_sapp_sig, 0, sizeof(eg_sapp_sig));
    uint8_t  li_head4[4] = { 0u, 0u, 0u, 0u };
    uint32_t li_head_got = 0u;

    uint8_t chunk[4096];
    uint32_t file_pos = 0u;

    while (file_pos < fsize) {
        uint32_t want = fsize - file_pos;
        if (want > sizeof(chunk)) {
            want = sizeof(chunk);
        }
        uint32_t got = 0u;
        if (fat32_read(&f, chunk, want, &got) != NKNS_OK || got == 0u) {
            if (out_reason) *out_reason = "pkg_stream_read_failed";
            return NKNS_ERR_IO;
        }

        sha256_update(&raw_sha, chunk, got);

        /* Determine overlap with container body [0x20 .. fsize). */
        uint32_t c_start = 0u;
        if (file_pos < FW_PKG_HEADER_SIZE) {
            uint32_t skip = FW_PKG_HEADER_SIZE - file_pos;
            if (skip >= got) {
                file_pos += got;
                continue;
            }
            c_start = skip;
        }
        uint32_t b_off = (file_pos + c_start) - FW_PKG_HEADER_SIZE;
        uint32_t b_len = got - c_start;
        uint8_t *bp = chunk + c_start;

        fw_pkg_decrypt_body_range(key, b_off, bp, b_len);

        /* Feed outer package CRC-16 over [0 .. payload_end) and capture 16B trailer. */
        if (b_off < payload_end) {
            uint32_t p_take = payload_end - b_off;
            if (p_take > b_len) p_take = b_len;
            pkg_crc = crc16_xmodem_update(pkg_crc, bp, p_take);
        }
        if (b_off + b_len > payload_end) {
            uint32_t t_src = (b_off < payload_end) ? (payload_end - b_off) : 0u;
            uint32_t t_dst = (b_off > payload_end) ? (b_off - payload_end) : 0u;
            uint32_t t_len = b_len - t_src;
            if (t_dst + t_len > FW_PKG_TRAILER_LEN) {
                t_len = FW_PKG_TRAILER_LEN - t_dst;
            }
            kmemcpy(pkg_trailer + t_dst, bp + t_src, t_len);
        }

        /* Feed per-module CRC-16, EG payload SHA-256, and EG/LI head captures. */
        uint32_t pos = b_off;
        uint32_t end = b_off + b_len;
        while (cur_mod < count && pos < end) {
            const fw_mod_desc_t *m = &g_mod_table[cur_mod];
            uint32_t m_start = m->start;
            uint32_t m_end = m->start + m->length;
            uint32_t m_pay_end = m_end - 2u;

            if (pos < m_start) {
                pos = (end < m_start) ? end : m_start;
                continue;
            }
            uint32_t seg_end = (end < m_end) ? end : m_end;
            uint32_t seg_len = seg_end - pos;
            const uint8_t *sp = bp + (pos - b_off);

            /* Capture first 4 bytes and SAPP header offset [0x1510..0x1525] of EG for sanity checks. */
            if ((int32_t)cur_mod == eg_idx && eg_head_got < 4u && pos < m_start + 4u) {
                for (uint32_t k = 0u; k < seg_len && (pos + k) < m_start + 4u; k++) {
                    eg_head4[(pos + k) - m_start] = sp[k];
                    eg_head_got++;
                }
            }
            if ((int32_t)cur_mod == eg_idx && eg_sapp_got < sizeof(eg_sapp_sig)) {
                uint32_t sig_s = m_start + 0x1510u;
                uint32_t sig_e = m_start + 0x1526u;
                if (pos < sig_e && seg_end > sig_s) {
                    uint32_t lo = (pos > sig_s) ? pos : sig_s;
                    uint32_t hi = (seg_end < sig_e) ? seg_end : sig_e;
                    for (uint32_t a = lo; a < hi; a++) {
                        eg_sapp_sig[a - sig_s] = sp[a - pos];
                        eg_sapp_got++;
                    }
                }
            }
            if ((int32_t)cur_mod == li_idx && li_head_got < 4u && pos < m_start + 4u) {
                for (uint32_t k = 0u; k < seg_len && (pos + k) < m_start + 4u; k++) {
                    li_head4[(pos + k) - m_start] = sp[k];
                    li_head_got++;
                }
            }

            /* Module payload bytes [m_start .. m_pay_end) */
            if (pos < m_pay_end) {
                uint32_t p_take = m_pay_end - pos;
                if (p_take > seg_len) p_take = seg_len;
                mod_crc = crc16_xmodem_update(mod_crc, sp, p_take);
                if ((int32_t)cur_mod == eg_idx) {
                    sha256_update(&eg_sha, sp, p_take);
                }
            }

            /* Module 2-byte big-endian CRC-16 trailer [m_pay_end .. m_end) */
            if (seg_end > m_pay_end) {
                for (uint32_t k = 0u; k < seg_len; k++) {
                    uint32_t a = pos + k;
                    if (a >= m_pay_end && a < m_end) {
                        mod_tail2[a - m_pay_end] = sp[k];
                    }
                }
            }

            pos = seg_end;
            if (pos == m_end) {
                uint16_t stored = rd_be16(mod_tail2);
                if (mod_crc != stored) {
                    if (out_reason) *out_reason = "pkg_crc_mismatch";
                    return NKNS_ERR_CRC;
                }
                if ((int32_t)cur_mod == eg_idx) {
                    saved_eg_crc = stored;
                }
                cur_mod++;
                mod_crc = 0u;
                mod_tail2[0] = 0u;
                mod_tail2[1] = 0u;
            }
        }

        file_pos += got;
    }

    sha256_final(&raw_sha, out_plan->raw_sha256);
    sha256_final(&eg_sha, out_plan->eg_sha256);

    if (expected_raw_sha256 != NULL &&
        kmemcmp(out_plan->raw_sha256, expected_raw_sha256, 32u) != 0) {
        if (out_reason) *out_reason = "sha256_mismatch";
        return NKNS_ERR_CRC;
    }

    if (!is_all_zero(pkg_trailer + 2u, FW_PKG_TRAILER_LEN - 2u)) {
        if (out_reason) *out_reason = "pkg_bad_trailer_pad";
        return NKNS_ERR_BAD_IMAGE;
    }
    uint16_t stored_pkg_crc = rd_be16(pkg_trailer);
    if (pkg_crc != stored_pkg_crc) {
        if (out_reason) *out_reason = "pkg_crc_mismatch";
        return NKNS_ERR_CRC;
    }

    if (eg_head_got < 4u || kmemcmp(eg_head4, "NISI", 4u) == 0) {
        if (out_reason) *out_reason = "pkg_eg_is_nisi";
        return NKNS_ERR_BAD_IMAGE;
    }
    if (!valid_eg_first_insn_pkg(rd_le32(eg_head4))) {
        if (out_reason) *out_reason = "invalid_aarch64_entry";
        return NKNS_ERR_BAD_IMAGE;
    }
    if (eg_sapp_got == sizeof(eg_sapp_sig) &&
        rd_le32(eg_head4) == 0x14000580u &&
        kmemcmp(eg_sapp_sig, "SAPP", 4u) == 0 &&
        eg_sapp_sig[0x14u] == 0x04u) {
        if (out_reason) *out_reason = "pkg_eg_is_sapp";
        return NKNS_ERR_BAD_IMAGE;
    }

    size_t pn = kstrlen(pkg_name);
    if (pn >= sizeof(out_plan->pkg_name)) pn = sizeof(out_plan->pkg_name) - 1u;
    kmemcpy(out_plan->pkg_name, pkg_name, pn);
    out_plan->pkg_name[pn] = '\0';

    size_t en = kstrlen(eg_mod->name);
    if (en >= sizeof(out_plan->eg_name)) en = sizeof(out_plan->eg_name) - 1u;
    kmemcpy(out_plan->eg_name, eg_mod->name, en);
    out_plan->eg_name[en] = '\0';

    out_plan->module_count = count;
    out_plan->eg_body_off  = eg_mod->start;
    out_plan->eg_mod_len   = eg_mod->length;
    out_plan->eg_flash_len = eg_mod->length - 2u;
    out_plan->eg_crc16     = saved_eg_crc;
    out_plan->pkg_crc16    = stored_pkg_crc;
    if (li_idx >= 0) {
        out_plan->has_li = true;
        out_plan->li_nisi_ok = (li_head_got == 4u && kmemcmp(li_head4, "NISI", 4u) == 0);
        size_t ln = kstrlen(g_mod_table[li_idx].name);
        if (ln >= sizeof(out_plan->li_name)) ln = sizeof(out_plan->li_name) - 1u;
        kmemcpy(out_plan->li_name, g_mod_table[li_idx].name, ln);
        out_plan->li_name[ln] = '\0';
    }

    if (out_reason) *out_reason = "ok";
    return NKNS_OK;
}
