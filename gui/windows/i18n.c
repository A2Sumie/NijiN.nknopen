/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * i18n.c — Zero-dependency flat UTF-8 JSON parser and runtime translation table
 * for the native Win32 nknopen GUI.
 *
 * Supports standard JSON string escapes including \uXXXX and UTF-16 surrogate
 * pairs, UTF-8 BOM stripping, and arbitrary flat {"key": "value"} pairs.
 *
 * Independent open-source project; not affiliated with Nikon.
 */
#include "i18n.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void nkn_i18n_init(NknI18nTable *tbl) {
    if (!tbl) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    strcpy(tbl->lang, "en");
}

void nkn_i18n_clear(NknI18nTable *tbl) {
    if (!tbl) {
        return;
    }
    for (size_t i = 0; i < tbl->count; i++) {
        free(tbl->entries[i].key);
        free(tbl->entries[i].val);
    }
    tbl->count = 0;
}

void nkn_i18n_free(NknI18nTable *tbl) {
    if (!tbl) {
        return;
    }
    nkn_i18n_clear(tbl);
    free(tbl->entries);
    tbl->entries = NULL;
    tbl->cap = 0;
    strcpy(tbl->lang, "en");
}

static int table_put(NknI18nTable *tbl, char *key_owned, char *val_owned) {
    for (size_t i = 0; i < tbl->count; i++) {
        if (strcmp(tbl->entries[i].key, key_owned) == 0) {
            free(key_owned);
            free(tbl->entries[i].val);
            tbl->entries[i].val = val_owned;
            return 0;
        }
    }
    if (tbl->count >= tbl->cap) {
        size_t new_cap = tbl->cap == 0 ? 64 : tbl->cap * 2;
        NknI18nEntry *next = (NknI18nEntry *)realloc(tbl->entries, new_cap * sizeof(NknI18nEntry));
        if (!next) {
            free(key_owned);
            free(val_owned);
            return -1;
        }
        tbl->entries = next;
        tbl->cap = new_cap;
    }
    tbl->entries[tbl->count].key = key_owned;
    tbl->entries[tbl->count].val = val_owned;
    tbl->count++;
    return 0;
}

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
} JsonCursor;

static void skip_ws(JsonCursor *c) {
    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->src[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            c->pos++;
        } else {
            break;
        }
    }
}

static int hex_val(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static int parse_hex4(JsonCursor *c, unsigned int *out_u16) {
    unsigned int v = 0;
    if (c->pos + 4 > c->len) {
        return -1;
    }
    for (int i = 0; i < 4; i++) {
        int d = hex_val(c->src[c->pos++]);
        if (d < 0) {
            return -1;
        }
        v = (v << 4) | (unsigned int)d;
    }
    *out_u16 = v;
    return 0;
}

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} StrBuf;

static int sb_reserve(StrBuf *sb, size_t extra) {
    if (sb->len + extra + 1 <= sb->cap) {
        return 0;
    }
    size_t next_cap = sb->cap == 0 ? 64 : sb->cap * 2;
    while (next_cap < sb->len + extra + 1) {
        next_cap *= 2;
    }
    char *p = (char *)realloc(sb->buf, next_cap);
    if (!p) {
        return -1;
    }
    sb->buf = p;
    sb->cap = next_cap;
    return 0;
}

static int sb_push_byte(StrBuf *sb, unsigned char b) {
    if (sb_reserve(sb, 1) != 0) return -1;
    sb->buf[sb->len++] = (char)b;
    sb->buf[sb->len] = '\0';
    return 0;
}

static int sb_push_utf8(StrBuf *sb, unsigned int cp) {
    if (cp <= 0x7fu) {
        return sb_push_byte(sb, (unsigned char)cp);
    }
    if (cp <= 0x7ffu) {
        if (sb_push_byte(sb, (unsigned char)(0xc0u | (cp >> 6))) != 0) return -1;
        return sb_push_byte(sb, (unsigned char)(0x80u | (cp & 0x3fu)));
    }
    if (cp <= 0xffffu) {
        if (sb_push_byte(sb, (unsigned char)(0xe0u | (cp >> 12))) != 0) return -1;
        if (sb_push_byte(sb, (unsigned char)(0x80u | ((cp >> 6) & 0x3fu))) != 0) return -1;
        return sb_push_byte(sb, (unsigned char)(0x80u | (cp & 0x3fu)));
    }
    if (cp <= 0x10ffffu) {
        if (sb_push_byte(sb, (unsigned char)(0xf0u | (cp >> 18))) != 0) return -1;
        if (sb_push_byte(sb, (unsigned char)(0x80u | ((cp >> 12) & 0x3fu))) != 0) return -1;
        if (sb_push_byte(sb, (unsigned char)(0x80u | ((cp >> 6) & 0x3fu))) != 0) return -1;
        return sb_push_byte(sb, (unsigned char)(0x80u | (cp & 0x3fu)));
    }
    return sb_push_byte(sb, '?');
}

static char *parse_json_string(JsonCursor *c) {
    StrBuf sb = {NULL, 0, 0};
    skip_ws(c);
    if (c->pos >= c->len || c->src[c->pos] != '"') {
        return NULL;
    }
    c->pos++; /* consume '"' */
    if (sb_reserve(&sb, 16) != 0) {
        return NULL;
    }
    sb.buf[0] = '\0';

    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->src[c->pos++];
        if (ch == '"') {
            return sb.buf;
        }
        if (ch == '\\') {
            if (c->pos >= c->len) {
                free(sb.buf);
                return NULL;
            }
            char esc = c->src[c->pos++];
            switch (esc) {
            case '"':  if (sb_push_byte(&sb, '"') != 0)  goto fail; break;
            case '\\': if (sb_push_byte(&sb, '\\') != 0) goto fail; break;
            case '/':  if (sb_push_byte(&sb, '/') != 0)  goto fail; break;
            case 'b':  if (sb_push_byte(&sb, '\b') != 0) goto fail; break;
            case 'f':  if (sb_push_byte(&sb, '\f') != 0) goto fail; break;
            case 'n':  if (sb_push_byte(&sb, '\n') != 0) goto fail; break;
            case 'r':  if (sb_push_byte(&sb, '\r') != 0) goto fail; break;
            case 't':  if (sb_push_byte(&sb, '\t') != 0) goto fail; break;
            case 'u': {
                unsigned int u1 = 0;
                if (parse_hex4(c, &u1) != 0) goto fail;
                unsigned int cp = u1;
                if (u1 >= 0xd800u && u1 <= 0xdbffu) {
                    if (c->pos + 6 <= c->len && c->src[c->pos] == '\\' && c->src[c->pos + 1] == 'u') {
                        unsigned int u2 = 0;
                        c->pos += 2;
                        if (parse_hex4(c, &u2) != 0) goto fail;
                        if (u2 >= 0xdc00u && u2 <= 0xdfffu) {
                            cp = 0x10000u + (((u1 - 0xd800u) << 10) | (u2 - 0xdc00u));
                        } else {
                            goto fail;
                        }
                    } else {
                        goto fail;
                    }
                }
                if (sb_push_utf8(&sb, cp) != 0) goto fail;
                break;
            }
            default:
                goto fail;
            }
        } else if (ch < 0x20u) {
            goto fail;
        } else {
            if (sb_push_byte(&sb, ch) != 0) goto fail;
        }
    }

fail:
    free(sb.buf);
    return NULL;
}

int nkn_i18n_parse_json(NknI18nTable *tbl, const char *json, size_t len) {
    JsonCursor c;
    if (!tbl || !json) {
        return -1;
    }
    nkn_i18n_clear(tbl);

    /* Strip optional UTF-8 BOM. */
    if (len >= 3 && (unsigned char)json[0] == 0xefu &&
        (unsigned char)json[1] == 0xbbu && (unsigned char)json[2] == 0xbfu) {
        json += 3;
        len -= 3;
    }

    c.src = json;
    c.len = len;
    c.pos = 0;

    skip_ws(&c);
    if (c.pos >= c.len || c.src[c.pos] != '{') {
        return -1;
    }
    c.pos++;

    skip_ws(&c);
    if (c.pos < c.len && c.src[c.pos] == '}') {
        c.pos++;
        skip_ws(&c);
        return (c.pos == c.len) ? 0 : -1;
    }

    for (;;) {
        char *key = parse_json_string(&c);
        if (!key) {
            nkn_i18n_clear(tbl);
            return -1;
        }
        skip_ws(&c);
        if (c.pos >= c.len || c.src[c.pos] != ':') {
            free(key);
            nkn_i18n_clear(tbl);
            return -1;
        }
        c.pos++;
        char *val = parse_json_string(&c);
        if (!val) {
            free(key);
            nkn_i18n_clear(tbl);
            return -1;
        }
        if (table_put(tbl, key, val) != 0) {
            nkn_i18n_clear(tbl);
            return -1;
        }
        skip_ws(&c);
        if (c.pos >= c.len) {
            nkn_i18n_clear(tbl);
            return -1;
        }
        if (c.src[c.pos] == ',') {
            c.pos++;
            continue;
        }
        if (c.src[c.pos] == '}') {
            c.pos++;
            skip_ws(&c);
            if (c.pos != c.len) {
                nkn_i18n_clear(tbl);
                return -1;
            }
            return 0;
        }
        nkn_i18n_clear(tbl);
        return -1;
    }
}

int nkn_i18n_load_file(NknI18nTable *tbl, const char *path, const char *lang) {
    FILE *fp;
    long sz;
    char *buf;
    size_t nread;
    int rc;
    if (!tbl || !path || !*path) {
        return -1;
    }
    fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    sz = ftell(fp);
    if (sz < 0 || sz > (2 * 1024 * 1024)) {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return -1;
    }
    nread = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[nread] = '\0';

    rc = nkn_i18n_parse_json(tbl, buf, nread);
    free(buf);
    if (rc == 0 && lang && *lang) {
        size_t l = strlen(lang);
        if (l >= sizeof(tbl->lang)) l = sizeof(tbl->lang) - 1;
        memcpy(tbl->lang, lang, l);
        tbl->lang[l] = '\0';
    }
    return rc;
}

const char *nkn_i18n_get(const NknI18nTable *tbl, const char *key,
                         const char *fallback_en) {
    if (tbl && key) {
        for (size_t i = 0; i < tbl->count; i++) {
            if (strcmp(tbl->entries[i].key, key) == 0 && tbl->entries[i].val[0] != '\0') {
                return tbl->entries[i].val;
            }
        }
    }
    return fallback_en ? fallback_en : (key ? key : "");
}

void nkn_i18n_format3(const char *tmpl,
                      const char *k1, const char *v1,
                      const char *k2, const char *v2,
                      const char *k3, const char *v3,
                      char *out, size_t out_cap) {
    const char *keys[3] = {k1, k2, k3};
    const char *vals[3] = {v1, v2, v3};
    size_t pos = 0;
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!tmpl) return;

    for (const char *p = tmpl; *p && pos + 1 < out_cap; ) {
        int matched = 0;
        if (*p == '{') {
            for (int i = 0; i < 3; i++) {
                if (!keys[i] || !*keys[i]) continue;
                size_t klen = strlen(keys[i]);
                if (strncmp(p + 1, keys[i], klen) == 0 && p[1 + klen] == '}') {
                    const char *rep = vals[i] ? vals[i] : "";
                    size_t rlen = strlen(rep);
                    if (pos + rlen >= out_cap) {
                        rlen = out_cap - 1 - pos;
                    }
                    memcpy(out + pos, rep, rlen);
                    pos += rlen;
                    p += 2 + klen;
                    matched = 1;
                    break;
                }
            }
        }
        if (!matched) {
            out[pos++] = *p++;
        }
    }
    out[pos] = '\0';
}

static const char *find_last_sep(const char *s, size_t len) {
    const char *last = NULL;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '\\' || s[i] == '/') {
            last = s + i;
        }
    }
    return last;
}

size_t nkn_i18n_locale_dirs(const char *env_dir, const char *self_exe_path,
                            char out_dirs[][512], size_t max_dirs) {
    size_t count = 0;
    if (!out_dirs || max_dirs == 0) {
        return 0;
    }
    if (env_dir && *env_dir && count < max_dirs) {
        snprintf(out_dirs[count++], 512, "%s", env_dir);
    }
    if (self_exe_path && *self_exe_path) {
        size_t slen = strlen(self_exe_path);
        const char *sep = find_last_sep(self_exe_path, slen);
        if (sep) {
            char sc = *sep;
            size_t dir_len = (size_t)(sep - self_exe_path);
            if (count < max_dirs && dir_len + 9 < 512) {
                memcpy(out_dirs[count], self_exe_path, dir_len);
                snprintf(out_dirs[count] + dir_len, 512 - dir_len, "%clocales", sc);
                count++;
            }
            const char *psep = find_last_sep(self_exe_path, dir_len);
            if (psep && count < max_dirs) {
                size_t pdir_len = (size_t)(psep - self_exe_path);
                if (pdir_len + 9 < 512) {
                    memcpy(out_dirs[count], self_exe_path, pdir_len);
                    snprintf(out_dirs[count] + pdir_len, 512 - pdir_len, "%clocales", sc);
                    count++;
                }
            }
        }
    }
    return count;
}

int nkn_i18n_join_locale_file(const char *dir, const char *lang,
                              char *out_path, size_t out_cap) {
    size_t dlen;
    char sep = '\\';
    int trail = 0;
    if (!dir || !*dir || !lang || !*lang || !out_path || out_cap == 0) {
        return -1;
    }
    dlen = strlen(dir);
    if (strchr(dir, '/') && !strchr(dir, '\\')) {
        sep = '/';
    }
    if (dir[dlen - 1] == '\\' || dir[dlen - 1] == '/') {
        trail = 1;
    }
    int n = trail
        ? snprintf(out_path, out_cap, "%s%s.json", dir, lang)
        : snprintf(out_path, out_cap, "%s%c%s.json", dir, sep, lang);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}
