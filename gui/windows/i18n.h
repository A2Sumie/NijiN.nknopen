/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * i18n.h — Lightweight zero-dependency flat UTF-8 JSON locale loader for the
 * native Win32 nknopen GUI. Native English is the built-in default; external
 * locales/<lang>.json files override UI labels dynamically at runtime.
 *
 * Independent open-source project; not affiliated with Nikon.
 */
#ifndef NKNOPEN_WIN_I18N_H
#define NKNOPEN_WIN_I18N_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *key;
    char *val;
} NknI18nEntry;

typedef struct {
    NknI18nEntry *entries;
    size_t count;
    size_t cap;
    char lang[32];
} NknI18nTable;

void nkn_i18n_init(NknI18nTable *tbl);
void nkn_i18n_free(NknI18nTable *tbl);
void nkn_i18n_clear(NknI18nTable *tbl);

/* Parses a flat UTF-8 JSON object {"k": "v", ...} into tbl (replaces prior entries).
   Returns 0 on success, non-zero on syntax error (tbl remains valid/empty). */
int nkn_i18n_parse_json(NknI18nTable *tbl, const char *json, size_t len);

/* Loads a flat UTF-8 JSON file from disk into tbl. Returns 0 on success. */
int nkn_i18n_load_file(NknI18nTable *tbl, const char *path, const char *lang);

/* Lookup key; returns fallback_en if key is absent or empty. */
const char *nkn_i18n_get(const NknI18nTable *tbl, const char *key,
                         const char *fallback_en);

/* Replaces up to 3 "{key}" placeholders in tmpl with corresponding values. */
void nkn_i18n_format3(const char *tmpl,
                      const char *k1, const char *v1,
                      const char *k2, const char *v2,
                      const char *k3, const char *v3,
                      char *out, size_t out_cap);

/* Builds candidate locales directory paths from env_dir or self_exe_path:
   idx 0: env_dir (if non-empty)
   idx 1: <exe_dir>/locales
   idx 2: <exe_dir>/../locales
   Returns number of candidate directories written (up to max_dirs). */
size_t nkn_i18n_locale_dirs(const char *env_dir, const char *self_exe_path,
                            char out_dirs[][512], size_t max_dirs);

/* Joins <dir>/<lang>.json using platform-consistent separator. Returns 0 on success. */
int nkn_i18n_join_locale_file(const char *dir, const char *lang,
                              char *out_path, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* NKNOPEN_WIN_I18N_H */
