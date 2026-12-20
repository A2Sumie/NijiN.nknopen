/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * main.c — Native Win32 Unicode desktop GUI for nknopen.
 *
 * Links strictly against standard Windows system DLLs (kernel32, user32,
 * gdi32, comctl32, comdlg32, shell32, advapi32 + system CRT). Zero external
 * runtime DLLs, zero WebView2/Qt/GTK/.NET dependencies, zero color emojis.
 *
 * Defaults to native English UI strings and loads flat UTF-8 JSON locale files
 * from locales/<lang>.json beside the executable (or NKNOPEN_LOCALES_DIR),
 * forwarding --lang <code> to nknopen.exe.
 *
 * Independent open-source project; not affiliated with Nikon.
 */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_IE
#define _WIN32_IE 0x0600
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cmd_builder.h"
#include "i18n.h"

#ifndef EM_SETCUEBANNER
#define EM_SETCUEBANNER 0x1501
#endif

#define WM_APP_LOG_APPEND (WM_APP + 10)
#define WM_APP_RUN_DONE   (WM_APP + 11)

#define MAX_LOCALE_CODES  24
#define LOG_MAX_CHARS     524288
#define LOG_TRIM_CHARS    131072
#define NKN_TAB_COUNT     7

typedef enum {
    POST_ACTION_NONE = 0,
    POST_ACTION_PARSE_DISKS = 1,
    POST_ACTION_PARSE_PORTS = 2,
    POST_ACTION_PARSE_USB_PRIO = 3
} PostRunAction;

/* Control IDs */
enum {
    /* Top bar */
    IDC_BRAND_MARK = 1000,
    IDC_LBL_CLI = 1001,
    IDC_EDT_CLI,
    IDC_BTN_CLI_BROWSE,
    IDC_BTN_SELFTEST,
    IDC_LBL_LANG,
    IDC_CMB_LANG,
    IDC_LBL_STATUS,

    /* Tab control */
    IDC_TAB_MAIN = 1100,

    /* Shared bottom log controls */
    IDC_LBL_LOG = 1200,
    IDC_BTN_STOP,
    IDC_BTN_COPY_LOG,
    IDC_BTN_CLEAR_LOG,
    IDC_EDT_LOG,

    /* Tab 0: PTP Service */
    IDC_T0_LBL_TRANSPORT = 2000,
    IDC_T0_CMB_TRANSPORT,
    IDC_T0_LBL_PTPIP,
    IDC_T0_EDT_PTPIP,
    IDC_T0_BTN_DEVICES,
    IDC_T0_BTN_SUMMARY,
    IDC_T0_SEP1,

    IDC_T0_LBL_CAL_DIR,
    IDC_T0_EDT_CAL_DIR,
    IDC_T0_BTN_CAL_BROWSE,
    IDC_T0_BTN_CAL_BACKUP,
    IDC_T0_CMB_FULL_SCOPE,
    IDC_T0_BTN_FULL_BACKUP,
    IDC_T0_BTN_CAL_OPEN,
    IDC_T0_SEP2,

    IDC_T0_BTN_ERRLOG,
    IDC_T0_BTN_TIMESYNC,
    IDC_T0_LBL_REGION,
    IDC_T0_BTN_REGION_READ,
    IDC_T0_CMB_REGION,
    IDC_T0_CHK_REGION_WIFI,
    IDC_T0_BTN_REGION_SET,
    IDC_T0_LBL_RESET,
    IDC_T0_CMB_RESET,
    IDC_T0_EDT_Z8MASK,
    IDC_T0_BTN_RESET,
    IDC_T0_SEP3,
    IDC_T0_LBL_USBPRIO,
    IDC_T0_BTN_USBPRIO_STATUS,
    IDC_T0_BTN_USBPRIO_TRANSFER,
    IDC_T0_BTN_USBPRIO_SHOOTING,
    IDC_T0_LBL_USBPRIO_MODE,
    IDC_T0_LBL_USBPRIO_WARN,
    IDC_T0_LBL_THERMAL_CAP,
    IDC_T0_LBL_THERMAL_VAL,

    /* Tab 1: Card Prep */
    IDC_T1_LBL_DISK = 2100,
    IDC_T1_CMB_DISK,
    IDC_T1_BTN_LIST_DISKS,
    IDC_T1_BTN_PICK_IMG,
    IDC_T1_LBL_LABEL,
    IDC_T1_EDT_LABEL,
    IDC_T1_BTN_INSPECT,
    IDC_T1_BTN_MBR,
    IDC_T1_BTN_FORMAT,
    IDC_T1_SEP1,

    IDC_T1_LBL_MOUNT,
    IDC_T1_EDT_MOUNT,
    IDC_T1_BTN_MOUNT_BROWSE,
    IDC_T1_BTN_VERIFY_CARD,
    IDC_T1_BTN_ONECLICK,
    IDC_T1_LBL_PAYLOAD,
    IDC_T1_EDT_PAYLOAD,
    IDC_T1_BTN_PAYLOAD_BROWSE,
    IDC_T1_BTN_STAGE,
    IDC_T1_SEP2,

    IDC_T1_LBL_MODEL,
    IDC_T1_CMB_MODEL,
    IDC_T1_LBL_EG,
    IDC_T1_EDT_EG,
    IDC_T1_BTN_EG_BROWSE,
    IDC_T1_BTN_PREP_OFFLINE,
    IDC_T1_LBL_AUTO_BKP,
    IDC_T1_CMB_AUTO_BKP_SCOPE,
    IDC_T1_BTN_WRITE_NKNBKP,
    IDC_T1_LBL_NKNMOD,
    IDC_T1_EDT_NKNMOD,
    IDC_T1_BTN_NKNMOD_BROWSE,
    IDC_T1_BTN_STAGE_NKNMOD,
    IDC_T1_LBL_WAVE4,
    IDC_T1_CMB_BOOT_ORDER,
    IDC_T1_CHK_INCLUDE_STUB,
    IDC_T1_BTN_STAGE_WAVE4,
    IDC_T1_BTN_AUDIT_Z8_CARD,

    /* Tab 2: SAPP Full Backup */
    IDC_T2_LBL_PORT = 2200,
    IDC_T2_CMB_PORT,
    IDC_T2_BTN_SCAN_PORTS,
    IDC_T2_BTN_PROBE,
    IDC_T2_SEP1,

    IDC_T2_LBL_DIR,
    IDC_T2_EDT_DIR,
    IDC_T2_BTN_DIR_BROWSE,
    IDC_T2_BTN_DIR_OPEN,
    IDC_T2_CHK_SKIP_NOR,
    IDC_T2_CHK_SKIP_PHYS,
    IDC_T2_CHK_SKIP_LOG,
    IDC_T2_BTN_BACKUP,

    /* Tab 3: EG Rescue & Verify */
    IDC_T3_LBL_SAPP = 2300,
    IDC_T3_EDT_SAPP,
    IDC_T3_BTN_SAPP_BROWSE,
    IDC_T3_BTN_VERIFY_SAPP,

    IDC_T3_LBL_MODEL,
    IDC_T3_CMB_MODEL,
    IDC_T3_LBL_EG,
    IDC_T3_EDT_EG,
    IDC_T3_BTN_EG_BROWSE,
    IDC_T3_BTN_VERIFY_EG,

    IDC_T3_LBL_LI,
    IDC_T3_EDT_LI,
    IDC_T3_BTN_LI_BROWSE,
    IDC_T3_BTN_VERIFY_LI,
    IDC_T3_SEP1,

    IDC_T3_LBL_PORT,
    IDC_T3_EDT_PORT,
    IDC_T3_BTN_FLASH_EG,
    IDC_T3_BTN_CARD_RECOVER,
    IDC_T3_SEP2,
    IDC_T3_LBL_FW_PKG,
    IDC_T3_EDT_FW_PKG,
    IDC_T3_BTN_FW_BROWSE,
    IDC_T3_CHK_LENS_GRID,
    IDC_T3_BTN_FW_UNPACK,
    IDC_T3_LBL_UNPACK_OUT,
    IDC_T3_EDT_UNPACK_OUT,
    IDC_T3_BTN_UNPACK_OUT_BROWSE,
    IDC_T3_BTN_UNPACK_OUT_OPEN,

    /* Tab 4: Live Camera (z8 cam) */
    IDC_T4_LBL_TRANSPORT = 2400,
    IDC_T4_CMB_TRANSPORT,
    IDC_T4_LBL_PTPIP,
    IDC_T4_EDT_PTPIP,
    IDC_T4_BTN_STATUS,
    IDC_T4_BTN_AF,
    IDC_T4_SEP1,

    IDC_T4_LBL_VR,
    IDC_T4_CMB_VR,
    IDC_T4_LBL_AF_MODE,
    IDC_T4_CMB_AF_MODE,
    IDC_T4_LBL_DRIVE,
    IDC_T4_CMB_DRIVE,
    IDC_T4_BTN_APPLY,
    IDC_T4_SEP2,

    IDC_T4_LBL_MEDIA,
    IDC_T4_CMB_MEDIA,
    IDC_T4_CHK_AF,
    IDC_T4_BTN_SHOOT,
    IDC_T4_LBL_BURST,
    IDC_T4_CMB_BURST_DRIVE,
    IDC_T4_CMB_BURST_DUR,
    IDC_T4_BTN_BURST,
    IDC_T4_SEP3,

    IDC_T4_LBL_LV,
    IDC_T4_EDT_LV_PATH,
    IDC_T4_BTN_LV_BROWSE,
    IDC_T4_BTN_LV_GRAB,
    IDC_T4_BTN_LV_OPEN,

    /* Tab 5: FW Patcher (ml_stub official Z8 v3.12 .bin) */
    IDC_T5_LBL_IN = 2500,
    IDC_T5_EDT_IN,
    IDC_T5_BTN_IN_BROWSE,
    IDC_T5_BTN_INSPECT,
    IDC_T5_LBL_STUB,
    IDC_T5_EDT_STUB,
    IDC_T5_BTN_STUB_BROWSE,
    IDC_T5_LBL_MANIFEST,
    IDC_T5_EDT_MANIFEST,
    IDC_T5_BTN_MANIFEST_BROWSE,
    IDC_T5_LBL_OUT,
    IDC_T5_EDT_OUT,
    IDC_T5_BTN_OUT_BROWSE,
    IDC_T5_LBL_VER,
    IDC_T5_EDT_VER,
    IDC_T5_LBL_TAG,
    IDC_T5_EDT_TAG,
    IDC_T5_CHK_KEEP_VER,
    IDC_T5_CHK_UPGRADE,
    IDC_T5_SEP1,
    IDC_T5_BTN_PATCH,
    IDC_T5_BTN_VERIFY,
    IDC_T5_BTN_REVERT,
    IDC_T5_LBL_NOTICE,

    /* Tab 6: Lens Debug & Guarded AF-Servo Bench (Gate 6G-3) */
    IDC_T6_LBL_TRANSPORT = 2600,
    IDC_T6_CMB_TRANSPORT,
    IDC_T6_LBL_PTPIP,
    IDC_T6_EDT_PTPIP,
    IDC_T6_LBL_DUMP,
    IDC_T6_EDT_DUMP,
    IDC_T6_BTN_DUMP_BROWSE,
    IDC_T6_BTN_DUMP_CLEAR,
    IDC_T6_SEP1,
    IDC_T6_BTN_INFO,
    IDC_T6_BTN_TELEMETRY,
    IDC_T6_BTN_PDAF,
    IDC_T6_BTN_OPTICAL,
    IDC_T6_BTN_ADAPTER,
    IDC_T6_BTN_MOUNT_LOG,
    IDC_T6_BTN_SERVO_READ,
    IDC_T6_SEP2,
    IDC_T6_CHK_DEV_UNLOCK,
    IDC_T6_LBL_SERVO_WARN,
    IDC_T6_LBL_DIR,
    IDC_T6_CMB_DIR,
    IDC_T6_LBL_STEP,
    IDC_T6_EDT_STEP,
    IDC_T6_LBL_COUNT,
    IDC_T6_EDT_COUNT,
    IDC_T6_CHK_BIDIR,
    IDC_T6_CHK_DRYRUN,
    IDC_T6_BTN_SERVO_STEP,
    IDC_T6_BTN_SERVO_SWEEP,

    /* Confirm modal controls */
    IDC_DLG_TXT_INFO = 3000,
    IDC_DLG_EDT_CMD,
    IDC_DLG_LBL_PROMPT,
    IDC_DLG_EDT_YES,
    IDC_DLG_BTN_OK,
    IDC_DLG_BTN_CANCEL
};

typedef struct {
    NknCommandBatch batch;
    PostRunAction post_action;
} WorkerJob;

typedef struct {
    HINSTANCE hInst;
    HWND hMain;
    HWND hTab;
    HWND hPanels[NKN_TAB_COUNT];
    int activeTab;
    UINT dpi;
    HFONT hUiFont;
    HFONT hMonoFont;
    HBRUSH hPanelBrush;

    char selfExeUtf8[1024];
    char lang[32];
    char locales[MAX_LOCALE_CODES][32];
    size_t localeCount;
    NknI18nTable i18n;

    CRITICAL_SECTION csProc;
    HANDLE hWorkerThread;
    HANDLE hCurrentProc;
    int running;
    int cancelRequested;
    PostRunAction currentPostAction;
    NknUsbPrioTelemetry lastUsbPrio;
} AppState;

static AppState g_app;

static int sx(int px) {
    return MulDiv(px, (int)g_app.dpi, 96);
}

static void utf8_to_wide_buf(const char *u8, wchar_t *wbuf, int wcap) {
    if (!wbuf || wcap <= 0) return;
    wbuf[0] = L'\0';
    if (!u8 || !*u8) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, u8, -1, wbuf, wcap);
    if (n <= 0) wbuf[0] = L'\0';
}

static wchar_t *utf8_to_wide_alloc(const char *u8) {
    if (!u8) return NULL;
    int n = MultiByteToWideChar(CP_UTF8, 0, u8, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, u8, -1, w, n);
    return w;
}

static void wide_to_utf8_buf(const wchar_t *w, char *u8, size_t u8cap) {
    if (!u8 || u8cap == 0) return;
    u8[0] = '\0';
    if (!w || !*w) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, u8, (int)u8cap, NULL, NULL);
    if (n <= 0) u8[0] = '\0';
}

static const char *tr(const char *key, const char *fallback_en) {
    return nkn_i18n_get(&g_app.i18n, key, fallback_en);
}

static void set_text_u8(HWND h, const char *u8) {
    if (!h) return;
    wchar_t *w = utf8_to_wide_alloc(u8 ? u8 : "");
    if (w) {
        SetWindowTextW(h, w);
        free(w);
    }
}

static void set_ctrl_tr(HWND parent, int id, const char *key, const char *fallback_en) {
    HWND h = GetDlgItem(parent, id);
    if (h) set_text_u8(h, tr(key, fallback_en));
}

static void set_cue_u8(HWND h, const char *u8) {
    if (!h || !u8) return;
    wchar_t *w = utf8_to_wide_alloc(u8);
    if (w) {
        SendMessageW(h, EM_SETCUEBANNER, FALSE, (LPARAM)w);
        free(w);
    }
}

static void get_ctrl_u8(HWND parent, int id, char *out, size_t out_cap) {
    wchar_t wbuf[2048];
    HWND h = GetDlgItem(parent, id);
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!h) return;
    GetWindowTextW(h, wbuf, (int)(sizeof(wbuf) / sizeof(wbuf[0])));
    wide_to_utf8_buf(wbuf, out, out_cap);
}

static void set_ctrl_u8(HWND parent, int id, const char *u8) {
    HWND h = GetDlgItem(parent, id);
    if (h) set_text_u8(h, u8);
}

static int file_exists_u8(const char *path_u8) {
    wchar_t wpath[1024];
    DWORD attr;
    if (!path_u8 || !*path_u8) return 0;
    utf8_to_wide_buf(path_u8, wpath, 1024);
    attr = GetFileAttributesW(wpath);
    return (attr != INVALID_FILE_ATTRIBUTES) && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static void log_append_wide(const wchar_t *text) {
    HWND hLog = GetDlgItem(g_app.hMain, IDC_EDT_LOG);
    if (!hLog || !text || !*text) return;

    int curLen = GetWindowTextLengthW(hLog);
    if (curLen > LOG_MAX_CHARS) {
        SendMessageW(hLog, EM_SETSEL, 0, LOG_TRIM_CHARS);
        SendMessageW(hLog, EM_REPLACESEL, FALSE, (LPARAM)L"[... log trimmed ...]\r\n");
        curLen = GetWindowTextLengthW(hLog);
    }
    SendMessageW(hLog, EM_SETSEL, (WPARAM)curLen, (LPARAM)curLen);
    SendMessageW(hLog, EM_REPLACESEL, FALSE, (LPARAM)text);
    SendMessageW(hLog, EM_SCROLLCARET, 0, 0);
}

static void log_append_u8(const char *u8) {
    wchar_t *w = utf8_to_wide_alloc(u8);
    if (w) {
        log_append_wide(w);
        free(w);
    }
}

static void post_log_u8(const char *u8) {
    wchar_t *w = utf8_to_wide_alloc(u8);
    if (!w) return;
    if (!PostMessageW(g_app.hMain, WM_APP_LOG_APPEND, 0, (LPARAM)w)) {
        free(w);
    }
}

static void show_error_box(const char *msg_u8) {
    wchar_t wtitle[128];
    wchar_t wmsg[1024];
    utf8_to_wide_buf(tr("gui.dialog.error_title", "Error"), wtitle, 128);
    utf8_to_wide_buf(msg_u8, wmsg, 1024);
    MessageBoxW(g_app.hMain, wmsg, wtitle, MB_OK | MB_ICONWARNING);
}

static void update_status_label(void) {
    if (g_app.running) {
        set_ctrl_tr(g_app.hMain, IDC_LBL_STATUS, "gui.toolbar.status_running", "Running");
    } else {
        set_ctrl_tr(g_app.hMain, IDC_LBL_STATUS, "gui.toolbar.status_idle", "Idle");
    }
    EnableWindow(GetDlgItem(g_app.hMain, IDC_BTN_STOP), g_app.running ? TRUE : FALSE);
}

/* ==================== Locale Discovery & Live Update ==================== */

static void add_locale_code(const char *code) {
    if (!nkn_is_valid_lang(code) || g_app.localeCount >= MAX_LOCALE_CODES) return;
    for (size_t i = 0; i < g_app.localeCount; i++) {
        if (strcmp(g_app.locales[i], code) == 0) return;
    }
    snprintf(g_app.locales[g_app.localeCount++], 32, "%s", code);
}

static void scan_available_locales(void) {
    char env_loc[512] = {0};
    char dirs[4][512];
    wchar_t wenv[512];
    g_app.localeCount = 0;
    add_locale_code("en");

    if (GetEnvironmentVariableW(L"NKNOPEN_LOCALES_DIR", wenv, 512) > 0) {
        wide_to_utf8_buf(wenv, env_loc, sizeof(env_loc));
    }
    size_t nd = nkn_i18n_locale_dirs(env_loc, g_app.selfExeUtf8, dirs, 4);
    for (size_t i = 0; i < nd; i++) {
        char pattern[540];
        wchar_t wpat[540];
        WIN32_FIND_DATAW fd;
        HANDLE hf;
        snprintf(pattern, sizeof(pattern), "%.511s\\*.json", dirs[i]);
        utf8_to_wide_buf(pattern, wpat, 540);
        hf = FindFirstFileW(wpat, &fd);
        if (hf == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                char fname[128];
                wide_to_utf8_buf(fd.cFileName, fname, sizeof(fname));
                size_t fl = strlen(fname);
                if (fl > 5 && strcmp(fname + fl - 5, ".json") == 0) {
                    fname[fl - 5] = '\0';
                    add_locale_code(fname);
                }
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    add_locale_code("zh-CN");
}

static int load_locale_by_code(const char *code) {
    char env_loc[512] = {0};
    char dirs[4][512];
    char fpath[600];
    wchar_t wenv[512];

    if (!nkn_is_valid_lang(code)) code = "en";
    snprintf(g_app.lang, sizeof(g_app.lang), "%s", code);
    nkn_i18n_clear(&g_app.i18n);
    snprintf(g_app.i18n.lang, sizeof(g_app.i18n.lang), "%s", code);

    if (GetEnvironmentVariableW(L"NKNOPEN_LOCALES_DIR", wenv, 512) > 0) {
        wide_to_utf8_buf(wenv, env_loc, sizeof(env_loc));
    }
    size_t nd = nkn_i18n_locale_dirs(env_loc, g_app.selfExeUtf8, dirs, 4);
    for (size_t i = 0; i < nd; i++) {
        if (nkn_i18n_join_locale_file(dirs[i], code, fpath, sizeof(fpath)) == 0) {
            if (file_exists_u8(fpath) && nkn_i18n_load_file(&g_app.i18n, fpath, code) == 0) {
                return 0;
            }
        }
    }
    return -1;
}

static void refresh_reset_combo_labels(void) {
    static const char *const RESET_KEYS[NKN_RESET_KIND_COUNT] = {
        "gui.ptp.reset_shooting",
        "gui.ptp.reset_custom",
        "gui.ptp.reset_wb",
        "gui.ptp.reset_movie_shooting",
        "gui.ptp.reset_movie_wb",
        "gui.ptp.reset_z8_nvram"
    };
    HWND hCmb = GetDlgItem(g_app.hPanels[0], IDC_T0_CMB_RESET);
    if (!hCmb) return;
    LRESULT cur = SendMessageW(hCmb, CB_GETCURSEL, 0, 0);
    if (cur < 0 || cur >= NKN_RESET_KIND_COUNT) cur = 0;
    SendMessageW(hCmb, CB_RESETCONTENT, 0, 0);
    for (size_t i = 0; i < NKN_RESET_KIND_COUNT; i++) {
        wchar_t wtxt[256];
        utf8_to_wide_buf(tr(RESET_KEYS[i], NKN_RESET_KINDS[i].display_label), wtxt, 256);
        SendMessageW(hCmb, CB_ADDSTRING, 0, (LPARAM)wtxt);
    }
    SendMessageW(hCmb, CB_SETCURSEL, (WPARAM)cur, 0);
}

static void refresh_ptp_full_scope_combo_labels(void) {
    static const char *const SCOPE_KEYS[NKN_PTP_BKP_SCOPE_COUNT] = {
        "gui.ptp.scope_full_ram",
        "gui.ptp.scope_bss",
        "gui.ptp.scope_core"
    };
    static const char *const SCOPE_DEFAULTS[NKN_PTP_BKP_SCOPE_COUNT] = {
        "Cal + Full RAM (~260 MiB)",
        "Cal + BSS (~47 MiB)",
        "Cal + Core (~15 MiB)"
    };
    HWND hCmb = GetDlgItem(g_app.hPanels[0], IDC_T0_CMB_FULL_SCOPE);
    if (!hCmb) return;
    LRESULT cur = SendMessageW(hCmb, CB_GETCURSEL, 0, 0);
    if (cur < 0 || cur >= NKN_PTP_BKP_SCOPE_COUNT) cur = 0;
    SendMessageW(hCmb, CB_RESETCONTENT, 0, 0);
    for (size_t i = 0; i < NKN_PTP_BKP_SCOPE_COUNT; i++) {
        wchar_t wtxt[256];
        utf8_to_wide_buf(tr(SCOPE_KEYS[i], SCOPE_DEFAULTS[i]), wtxt, 256);
        SendMessageW(hCmb, CB_ADDSTRING, 0, (LPARAM)wtxt);
    }
    SendMessageW(hCmb, CB_SETCURSEL, (WPARAM)cur, 0);
}

static void refresh_card_bkp_scope_combo_labels(void) {
    static const char *const SCOPE_KEYS[NKN_CARD_BKP_SCOPE_COUNT] = {
        "gui.card.scope_nand",
        "gui.card.scope_nand_phys",
        "gui.card.scope_nand_log",
        "gui.card.scope_nor",
        "gui.card.scope_all"
    };
    static const char *const SCOPE_DEFAULTS[NKN_CARD_BKP_SCOPE_COUNT] = {
        "NAND (Phys+Log)",
        "NAND Phys Only",
        "NAND Log Only",
        "NOR Only",
        "ALL (NAND+NOR)"
    };
    HWND hCmb = GetDlgItem(g_app.hPanels[1], IDC_T1_CMB_AUTO_BKP_SCOPE);
    if (!hCmb) return;
    LRESULT cur = SendMessageW(hCmb, CB_GETCURSEL, 0, 0);
    if (cur < 0 || cur >= NKN_CARD_BKP_SCOPE_COUNT) cur = 0;
    SendMessageW(hCmb, CB_RESETCONTENT, 0, 0);
    for (size_t i = 0; i < NKN_CARD_BKP_SCOPE_COUNT; i++) {
        wchar_t wtxt[256];
        utf8_to_wide_buf(tr(SCOPE_KEYS[i], SCOPE_DEFAULTS[i]), wtxt, 256);
        SendMessageW(hCmb, CB_ADDSTRING, 0, (LPARAM)wtxt);
    }
    SendMessageW(hCmb, CB_SETCURSEL, (WPARAM)cur, 0);
}

/* ==================== NijiN Brand Square Mark (Native Win32 GDI) ==================== */

static int nijin_round_pt(double svg_coord, int size4) {
    double v = (38.4 + 0.85 * svg_coord) * (double)size4 / 512.0;
    return (int)(v >= 0.0 ? (v + 0.5) : (v - 0.5));
}

static void nijin_draw_4layers_gdi(HDC hdc, int size4, DWORD penW, const COLORREF cols[4]) {
    POINT p1[3] = {
        { nijin_round_pt(56.0, size4),  nijin_round_pt(472.0, size4) },
        { nijin_round_pt(56.0, size4),  nijin_round_pt(56.0, size4)  },
        { nijin_round_pt(472.0, size4), nijin_round_pt(56.0, size4)  }
    };
    POINT p2[3] = {
        { nijin_round_pt(132.0, size4),     nijin_round_pt(472.0, size4)     },
        { nijin_round_pt(178.48777, size4), nijin_round_pt(178.48777, size4) },
        { nijin_round_pt(472.0, size4),     nijin_round_pt(132.0, size4)     }
    };
    POINT p3[3] = {
        { nijin_round_pt(214.0, size4),      nijin_round_pt(472.0, size4)      },
        { nijin_round_pt(268.521815, size4), nijin_round_pt(268.521815, size4) },
        { nijin_round_pt(472.0, size4),      nijin_round_pt(214.0, size4)      }
    };
    /* Exact 90-deg cubic Bezier for quarter-circle R=176 centered at (472,472): k*R = 97.202116. */
    POINT p4[4] = {
        { nijin_round_pt(296.0, size4),      nijin_round_pt(472.0, size4)      },
        { nijin_round_pt(296.0, size4),      nijin_round_pt(374.797884, size4) },
        { nijin_round_pt(374.797884, size4), nijin_round_pt(296.0, size4)      },
        { nijin_round_pt(472.0, size4),      nijin_round_pt(296.0, size4)      }
    };

    for (int layer = 0; layer < 4; layer++) {
        LOGBRUSH lb;
        lb.lbStyle = BS_SOLID;
        lb.lbColor = cols[layer];
        lb.lbHatch = 0;
        HPEN hPen = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_SQUARE | PS_JOIN_MITER,
                                 penW, &lb, 0, NULL);
        if (!hPen) continue;
        HGDIOBJ hOld = SelectObject(hdc, hPen);
        if (layer == 0) Polyline(hdc, p1, 3);
        else if (layer == 1) Polyline(hdc, p2, 3);
        else if (layer == 2) Polyline(hdc, p3, 3);
        else PolyBezier(hdc, p4, 4);
        SelectObject(hdc, hOld);
        DeleteObject(hPen);
    }
}

static void paint_nijin_brand_mark(HDC hdc, const RECT *rc) {
    static const COLORREF BASE_COLS[4] = {
        RGB(0x68, 0xBE, 0x8D),
        RGB(0xDE, 0x6F, 0xA1),
        RGB(0x03, 0xA9, 0xF4),
        RGB(0xFF, 0xF7, 0x00)
    };
    static const COLORREF ACCENT_COLS[4] = {
        RGB(0xE6, 0x46, 0x46),
        RGB(0x74, 0x7A, 0x82),
        RGB(0x24, 0x3A, 0x5E),
        RGB(0xF0, 0xB6, 0xDE)
    };

    int w = rc->right - rc->left;
    int h = rc->bottom - rc->top;
    int size = (w < h) ? w : h;
    if (size <= 0) return;

    FillRect(hdc, rc, (HBRUSH)(COLOR_BTNFACE + 1));

    int ox = rc->left + (w - size) / 2;
    int oy = rc->top + (h - size) / 2;
    int s4 = size * 4;

    BITMAPINFO bmi4;
    memset(&bmi4, 0, sizeof(bmi4));
    bmi4.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi4.bmiHeader.biWidth = s4;
    bmi4.bmiHeader.biHeight = s4;
    bmi4.bmiHeader.biPlanes = 1;
    bmi4.bmiHeader.biBitCount = 32;
    bmi4.bmiHeader.biCompression = BI_RGB;

    void *bits4 = NULL;
    HDC memDC = CreateCompatibleDC(hdc);
    if (!memDC) return;
    HBITMAP hBmp4 = CreateDIBSection(memDC, &bmi4, DIB_RGB_COLORS, &bits4, NULL, 0);
    if (!hBmp4 || !bits4) {
        if (hBmp4) DeleteObject(hBmp4);
        DeleteDC(memDC);
        return;
    }

    HGDIOBJ hOldBmp = SelectObject(memDC, hBmp4);
    RECT rc4 = {0, 0, s4, s4};
    FillRect(memDC, &rc4, (HBRUSH)(COLOR_BTNFACE + 1));

    int saved = SaveDC(memDC);
    SetMiterLimit(memDC, 4.0f, NULL);

    int q0 = nijin_round_pt(0.0, s4);
    int q1 = nijin_round_pt(472.0, s4);
    IntersectClipRect(memDC, q0, q0, q1, q1);

    DWORD penW = (DWORD)(32.0 * 0.85 * (double)s4 / 512.0 + 0.5);
    if (penW < 1) penW = 1;

    nijin_draw_4layers_gdi(memDC, s4, penW, BASE_COLS);

    POINT bandPts[4] = {
        { nijin_round_pt(477.709153, s4),  nijin_round_pt(457.053242, s4) },
        { nijin_round_pt(-316.337352, s4), nijin_round_pt(153.754466, s4) },
        { nijin_round_pt(-327.755659, s4), nijin_round_pt(183.647981, s4) },
        { nijin_round_pt(466.290847, s4),  nijin_round_pt(486.946758, s4) }
    };
    HRGN hBand = CreatePolygonRgn(bandPts, 4, WINDING);
    if (hBand) {
        ExtSelectClipRgn(memDC, hBand, RGN_AND);
        DeleteObject(hBand);
        nijin_draw_4layers_gdi(memDC, s4, penW, ACCENT_COLS);
    }

    RestoreDC(memDC, saved);
    GdiFlush();

    unsigned char *dstBits = (unsigned char *)malloc((size_t)size * (size_t)size * 4u);
    if (dstBits) {
        const unsigned char *src = (const unsigned char *)bits4;
        size_t stride4 = (size_t)s4 * 4u;
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                unsigned int sumB = 0, sumG = 0, sumR = 0;
                for (int dy = 0; dy < 4; dy++) {
                    const unsigned char *row = src + ((size_t)(y * 4 + dy) * stride4) + (size_t)(x * 4) * 4u;
                    for (int dx = 0; dx < 4; dx++) {
                        sumB += row[dx * 4 + 0];
                        sumG += row[dx * 4 + 1];
                        sumR += row[dx * 4 + 2];
                    }
                }
                unsigned char *outp = dstBits + ((size_t)y * (size_t)size + (size_t)x) * 4u;
                outp[0] = (unsigned char)((sumB + 8u) >> 4);
                outp[1] = (unsigned char)((sumG + 8u) >> 4);
                outp[2] = (unsigned char)((sumR + 8u) >> 4);
                outp[3] = 0;
            }
        }
        BITMAPINFO bmi1;
        memset(&bmi1, 0, sizeof(bmi1));
        bmi1.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi1.bmiHeader.biWidth = size;
        bmi1.bmiHeader.biHeight = size;
        bmi1.bmiHeader.biPlanes = 1;
        bmi1.bmiHeader.biBitCount = 32;
        bmi1.bmiHeader.biCompression = BI_RGB;
        SetDIBitsToDevice(hdc, ox, oy, (DWORD)size, (DWORD)size,
                          0, 0, 0, (UINT)size, dstBits, &bmi1, DIB_RGB_COLORS);
        free(dstBits);
    }

    SelectObject(memDC, hOldBmp);
    DeleteObject(hBmp4);
    DeleteDC(memDC);
}

static void update_tab0_usb_prio_ui(void) {
    HWND p0 = g_app.hPanels[0];
    if (!p0) return;
    const NknUsbPrioTelemetry *t = &g_app.lastUsbPrio;
    char modeBuf[64];
    char warnBuf[64];
    char tempBuf[256];

    if (!t->parsed) {
        snprintf(modeBuf, sizeof(modeBuf), "%s", tr("gui.usbprio.mode_unknown", "MODE: --"));
        snprintf(warnBuf, sizeof(warnBuf), "%s", tr("gui.usbprio.warn_unknown", "TEMP: --"));
        snprintf(tempBuf, sizeof(tempBuf), "CMOS: --.- C | Main: --.- C | CFX: --.- C | Max: --.- C");
    } else {
        if (strcmp(t->mode, "transfer") == 0) {
            snprintf(modeBuf, sizeof(modeBuf), "%s", tr("gui.usbprio.mode_transfer", "TRANSFER (COOL)"));
        } else if (strcmp(t->mode, "sensor-off") == 0) {
            snprintf(modeBuf, sizeof(modeBuf), "%s", tr("gui.usbprio.mode_sensor_off", "SENSOR OFF"));
        } else if (strcmp(t->mode, "shooting") == 0) {
            snprintf(modeBuf, sizeof(modeBuf), "%s", tr("gui.usbprio.mode_shooting", "SHOOTING"));
        } else {
            snprintf(modeBuf, sizeof(modeBuf), "%s", tr("gui.usbprio.mode_unknown", "MODE: --"));
        }

        if (!t->thermal_valid) {
            snprintf(warnBuf, sizeof(warnBuf), "%s", tr("gui.usbprio.warn_unknown", "TEMP: --"));
        } else if (t->max_warn_level >= 1) {
            snprintf(warnBuf, sizeof(warnBuf), "%s L%d", tr("gui.usbprio.warn_hot", "OVERHEAT WARN"), t->max_warn_level);
        } else if (t->hot_card_icon) {
            snprintf(warnBuf, sizeof(warnBuf), "%s", tr("gui.usbprio.warn_hot_card", "HOT CARD"));
        } else if (t->severity == 3) {
            snprintf(warnBuf, sizeof(warnBuf), "%s %.1fC", tr("gui.usbprio.warn_hot", "OVERHEAT WARN"), t->max_c);
        } else if (t->severity == 2) {
            snprintf(warnBuf, sizeof(warnBuf), "%s %.1fC", tr("gui.usbprio.warn_warm", "WARM"), t->max_c);
        } else {
            snprintf(warnBuf, sizeof(warnBuf), "%s %.1fC", tr("gui.usbprio.warn_ok", "NORMAL"), t->max_c);
        }
        nkn_format_usb_prio_temps(t, tempBuf, sizeof(tempBuf));
    }

    set_ctrl_u8(p0, IDC_T0_LBL_USBPRIO_MODE, modeBuf);
    set_ctrl_u8(p0, IDC_T0_LBL_USBPRIO_WARN, warnBuf);
    set_ctrl_u8(p0, IDC_T0_LBL_THERMAL_VAL, tempBuf);
    InvalidateRect(GetDlgItem(p0, IDC_T0_LBL_USBPRIO_MODE), NULL, TRUE);
    InvalidateRect(GetDlgItem(p0, IDC_T0_LBL_USBPRIO_WARN), NULL, TRUE);
}

static void apply_locale_to_ui(void) {
    set_text_u8(g_app.hMain, tr("gui.app.title", "nknopen"));

    /* Top bar */
    set_text_u8(GetDlgItem(g_app.hMain, IDC_LBL_CLI), "CLI:");
    set_ctrl_tr(g_app.hMain, IDC_BTN_CLI_BROWSE, "gui.card.btn_browse", "Browse...");
    set_ctrl_tr(g_app.hMain, IDC_BTN_SELFTEST, "gui.toolbar.selftest", "Self-Test");
    set_ctrl_tr(g_app.hMain, IDC_LBL_LANG, "gui.toolbar.language", "Language:");
    update_status_label();

    /* 7 tabs */
    static const char *const TAB_KEYS[NKN_TAB_COUNT] = {
        "gui.tab.ptp", "gui.tab.card", "gui.tab.backup", "gui.tab.rescue",
        "gui.tab.cam", "gui.tab.patchbin", "gui.tab.lens"
    };
    static const char *const TAB_DEFAULTS[NKN_TAB_COUNT] = {
        "PTP", "Card Prep", "SAPP Backup", "EG Rescue",
        "Live Camera", "FW Patcher", "Lens Debug"
    };
    for (int i = 0; i < NKN_TAB_COUNT; i++) {
        wchar_t wtxt[128];
        TCITEMW ti;
        utf8_to_wide_buf(tr(TAB_KEYS[i], TAB_DEFAULTS[i]), wtxt, 128);
        memset(&ti, 0, sizeof(ti));
        ti.mask = TCIF_TEXT;
        ti.pszText = wtxt;
        SendMessageW(g_app.hTab, TCM_SETITEMW, (WPARAM)i, (LPARAM)&ti);
    }

    /* Log bar */
    set_ctrl_tr(g_app.hMain, IDC_LBL_LOG, "gui.log.title", "Output");
    set_ctrl_tr(g_app.hMain, IDC_BTN_STOP, "gui.log.stop", "Stop");
    set_ctrl_tr(g_app.hMain, IDC_BTN_COPY_LOG, "gui.log.copy", "Copy");
    set_ctrl_tr(g_app.hMain, IDC_BTN_CLEAR_LOG, "gui.log.clear", "Clear");

    /* Tab 0: PTP Service */
    HWND p0 = g_app.hPanels[0];
    set_ctrl_tr(p0, IDC_T0_LBL_TRANSPORT, "gui.ptp.lbl_transport", "Transport");
    set_ctrl_tr(p0, IDC_T0_LBL_PTPIP, "gui.ptp.lbl_ptpip_addr", "PTP/IP");
    set_ctrl_tr(p0, IDC_T0_BTN_DEVICES, "gui.ptp.btn_detect", "Detect");
    set_ctrl_tr(p0, IDC_T0_BTN_SUMMARY, "gui.ptp.btn_summary", "Summary");

    set_ctrl_tr(p0, IDC_T0_LBL_CAL_DIR, "gui.ptp.lbl_cal_dir", "Backup Folder");
    set_ctrl_tr(p0, IDC_T0_BTN_CAL_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p0, IDC_T0_BTN_CAL_BACKUP, "gui.ptp.btn_backup_cal", "Backup Cal");
    set_ctrl_tr(p0, IDC_T0_BTN_FULL_BACKUP, "gui.ptp.btn_backup_full", "Full Backup (Cal+Mem)");
    set_ctrl_tr(p0, IDC_T0_BTN_CAL_OPEN, "gui.backup.btn_open_explorer", "Open Folder");
    refresh_ptp_full_scope_combo_labels();

    set_ctrl_tr(p0, IDC_T0_BTN_ERRLOG, "gui.ptp.btn_error_log", "Error Log");
    set_ctrl_tr(p0, IDC_T0_BTN_TIMESYNC, "gui.ptp.btn_time_sync", "Sync Time");
    set_ctrl_tr(p0, IDC_T0_LBL_REGION, "gui.z8.lbl_region", "Region");
    set_ctrl_tr(p0, IDC_T0_BTN_REGION_READ, "gui.z8.btn_region_read", "Read Region");
    set_ctrl_tr(p0, IDC_T0_CHK_REGION_WIFI, "gui.z8.chk_match_wireless", "Match Radio");
    set_ctrl_tr(p0, IDC_T0_BTN_REGION_SET, "gui.z8.btn_region_set", "Set Region (0xF004)");
    set_ctrl_tr(p0, IDC_T0_LBL_RESET, "gui.ptp.lbl_reset_kind", "Reset");
    set_ctrl_tr(p0, IDC_T0_BTN_RESET, "gui.ptp.btn_menu_reset", "Reset Menu");
    refresh_reset_combo_labels();
    set_ctrl_tr(p0, IDC_T0_LBL_USBPRIO, "gui.usbprio.lbl_section", "USB Cooling");
    set_ctrl_tr(p0, IDC_T0_BTN_USBPRIO_STATUS, "gui.usbprio.btn_status", "Refresh Temp/Status");
    set_ctrl_tr(p0, IDC_T0_BTN_USBPRIO_TRANSFER, "gui.usbprio.btn_transfer", "Enter Cool Transfer");
    set_ctrl_tr(p0, IDC_T0_BTN_USBPRIO_SHOOTING, "gui.usbprio.btn_shooting", "Wake Shooting Mode");
    set_ctrl_tr(p0, IDC_T0_LBL_THERMAL_CAP, "gui.usbprio.lbl_thermal_bar", "4-Zone Temp");
    update_tab0_usb_prio_ui();

    /* Tab 1: Card Prep */
    HWND p1 = g_app.hPanels[1];
    set_ctrl_tr(p1, IDC_T1_LBL_DISK, "gui.card.lbl_disk", "Disk / Image");
    set_ctrl_tr(p1, IDC_T1_BTN_LIST_DISKS, "gui.card.btn_refresh", "Refresh");
    set_ctrl_tr(p1, IDC_T1_BTN_PICK_IMG, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p1, IDC_T1_LBL_LABEL, "gui.card.lbl_volume_label", "Label");
    set_ctrl_tr(p1, IDC_T1_BTN_INSPECT, "gui.card.btn_inspect", "Inspect");
    set_ctrl_tr(p1, IDC_T1_BTN_MBR, "gui.card.btn_fix_mbr", "Fix MBR");
    set_ctrl_tr(p1, IDC_T1_BTN_FORMAT, "gui.card.btn_format", "Format MBR+FAT32");

    set_ctrl_tr(p1, IDC_T1_LBL_MOUNT, "gui.card.lbl_mount", "Card Root");
    set_ctrl_tr(p1, IDC_T1_BTN_MOUNT_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p1, IDC_T1_BTN_VERIFY_CARD, "gui.card.btn_verify_card", "Verify Card");
    set_ctrl_tr(p1, IDC_T1_BTN_ONECLICK, "gui.card.btn_oneclick_card", "One-Click Rescue");
    set_ctrl_tr(p1, IDC_T1_LBL_PAYLOAD, "gui.card.lbl_payload", "SAPP Payload");
    set_ctrl_tr(p1, IDC_T1_BTN_PAYLOAD_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p1, IDC_T1_BTN_STAGE, "gui.card.btn_stage", "Stage SAPP");

    set_ctrl_tr(p1, IDC_T1_LBL_MODEL, "gui.card.lbl_model", "Model");
    set_ctrl_tr(p1, IDC_T1_LBL_EG, "gui.card.lbl_eg_file", "EG Image");
    set_ctrl_tr(p1, IDC_T1_BTN_EG_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p1, IDC_T1_BTN_PREP_OFFLINE, "gui.card.btn_prep_offline", "Prep Offline Card");
    set_ctrl_tr(p1, IDC_T1_LBL_AUTO_BKP, "gui.card.lbl_auto_bkp", "Auto Backup");
    set_ctrl_tr(p1, IDC_T1_BTN_WRITE_NKNBKP, "gui.card.btn_write_nknbkp", "Write NKNBKP.TXT");
    set_ctrl_tr(p1, IDC_T1_LBL_NKNMOD, "gui.card.lbl_nknmod", "Z8 Mod");
    set_ctrl_tr(p1, IDC_T1_BTN_NKNMOD_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p1, IDC_T1_BTN_STAGE_NKNMOD, "gui.card.btn_stage_mod", "Stage NKNMOD");
    set_ctrl_tr(p1, IDC_T1_LBL_WAVE4, "gui.card.lbl_wave4", "Wave-4");
    set_ctrl_tr(p1, IDC_T1_CHK_INCLUDE_STUB, "gui.card.chk_include_stub", "Include ML_STUB");
    set_ctrl_tr(p1, IDC_T1_BTN_STAGE_WAVE4, "gui.card.btn_stage_wave4", "Stage Wave-4");
    set_ctrl_tr(p1, IDC_T1_BTN_AUDIT_Z8_CARD, "gui.card.btn_audit_z8_card", "Audit Z8 Card");
    refresh_card_bkp_scope_combo_labels();

    /* Tab 2: SAPP Backup */
    HWND p2 = g_app.hPanels[2];
    set_ctrl_tr(p2, IDC_T2_LBL_PORT, "gui.backup.lbl_port", "Port");
    set_ctrl_tr(p2, IDC_T2_BTN_SCAN_PORTS, "gui.backup.btn_scan_ports", "Scan Ports");
    set_ctrl_tr(p2, IDC_T2_BTN_PROBE, "gui.backup.btn_probe", "Probe");

    set_ctrl_tr(p2, IDC_T2_LBL_DIR, "gui.backup.lbl_outdir", "Output Dir");
    set_ctrl_tr(p2, IDC_T2_BTN_DIR_BROWSE, "gui.backup.btn_browse", "Browse");
    set_ctrl_tr(p2, IDC_T2_BTN_DIR_OPEN, "gui.backup.btn_open_explorer", "Open Folder");
    set_ctrl_tr(p2, IDC_T2_CHK_SKIP_NOR, "gui.backup.chk_skip_nor", "Skip NOR");
    set_ctrl_tr(p2, IDC_T2_CHK_SKIP_PHYS, "gui.backup.chk_skip_nand_phys", "Skip Phys NAND");
    set_ctrl_tr(p2, IDC_T2_CHK_SKIP_LOG, "gui.backup.chk_skip_nand_log", "Skip Log NAND");
    set_ctrl_tr(p2, IDC_T2_BTN_BACKUP, "gui.backup.btn_backup_all", "Full Backup");

    /* Tab 3: EG Rescue & Verify */
    HWND p3 = g_app.hPanels[3];
    set_ctrl_tr(p3, IDC_T3_LBL_SAPP, "gui.rescue.lbl_sapp_file", "SAPP File");
    set_ctrl_tr(p3, IDC_T3_BTN_SAPP_BROWSE, "gui.rescue.btn_browse", "Browse");
    set_ctrl_tr(p3, IDC_T3_BTN_VERIFY_SAPP, "gui.rescue.btn_verify_sapp", "Verify SAPP");

    set_ctrl_tr(p3, IDC_T3_LBL_MODEL, "gui.rescue.lbl_model", "Model");
    set_ctrl_tr(p3, IDC_T3_LBL_EG, "gui.rescue.lbl_eg_file", "EG File");
    set_ctrl_tr(p3, IDC_T3_BTN_EG_BROWSE, "gui.rescue.btn_browse", "Browse");
    set_ctrl_tr(p3, IDC_T3_BTN_VERIFY_EG, "gui.rescue.btn_verify_eg", "Verify EG");

    set_ctrl_tr(p3, IDC_T3_LBL_LI, "gui.rescue.lbl_li_file", "LI File");
    set_ctrl_tr(p3, IDC_T3_BTN_LI_BROWSE, "gui.rescue.btn_browse", "Browse");
    set_ctrl_tr(p3, IDC_T3_BTN_VERIFY_LI, "gui.rescue.btn_verify_li", "Verify LI");

    set_ctrl_tr(p3, IDC_T3_LBL_PORT, "gui.rescue.lbl_port", "Port");
    set_ctrl_tr(p3, IDC_T3_BTN_FLASH_EG, "gui.rescue.btn_flash_eg", "Flash EG");
    set_ctrl_tr(p3, IDC_T3_BTN_CARD_RECOVER, "gui.rescue.btn_card_recover", "Card Recover");
    set_ctrl_tr(p3, IDC_T3_LBL_FW_PKG, "gui.rescue.lbl_fw_pkg", "FW / MLZ");
    set_ctrl_tr(p3, IDC_T3_BTN_FW_BROWSE, "gui.rescue.btn_browse", "Browse");
    set_ctrl_tr(p3, IDC_T3_CHK_LENS_GRID, "gui.rescue.chk_lens_grid", "262B Grid");
    set_ctrl_tr(p3, IDC_T3_BTN_FW_UNPACK, "gui.rescue.btn_unpack_fw", "Unpack FW / MLZ");
    set_ctrl_tr(p3, IDC_T3_LBL_UNPACK_OUT, "gui.rescue.lbl_unpack_out", "Out Dir");
    set_ctrl_tr(p3, IDC_T3_BTN_UNPACK_OUT_BROWSE, "gui.rescue.btn_browse", "Browse");
    set_ctrl_tr(p3, IDC_T3_BTN_UNPACK_OUT_OPEN, "gui.backup.btn_open_explorer", "Open Folder");

    /* Tab 4: Live Camera (z8 cam) */
    HWND p4 = g_app.hPanels[4];
    set_ctrl_tr(p4, IDC_T4_LBL_TRANSPORT, "gui.ptp.lbl_transport", "Transport");
    set_ctrl_tr(p4, IDC_T4_LBL_PTPIP, "gui.ptp.lbl_ptpip_addr", "PTP/IP");
    set_ctrl_tr(p4, IDC_T4_BTN_STATUS, "gui.cam.btn_refresh", "Refresh Status");
    set_ctrl_tr(p4, IDC_T4_BTN_AF, "gui.cam.btn_af_drive", "AF Drive");

    set_ctrl_tr(p4, IDC_T4_LBL_VR, "gui.cam.lbl_vr", "IBIS / VR");
    set_ctrl_tr(p4, IDC_T4_LBL_AF_MODE, "gui.cam.lbl_af_mode", "AF Mode");
    set_ctrl_tr(p4, IDC_T4_LBL_DRIVE, "gui.cam.lbl_drive", "Drive");
    set_ctrl_tr(p4, IDC_T4_BTN_APPLY, "gui.cam.btn_apply", "Apply");

    set_ctrl_tr(p4, IDC_T4_LBL_MEDIA, "gui.cam.lbl_media", "Media");
    set_ctrl_tr(p4, IDC_T4_CHK_AF, "gui.cam.chk_af_before_shot", "AF");
    set_ctrl_tr(p4, IDC_T4_BTN_SHOOT, "gui.cam.btn_shoot", "Single Shot");
    set_ctrl_tr(p4, IDC_T4_LBL_BURST, "gui.cam.lbl_burst", "Burst");
    set_ctrl_tr(p4, IDC_T4_BTN_BURST, "gui.cam.btn_burst", "Continuous Burst");

    set_ctrl_tr(p4, IDC_T4_LBL_LV, "gui.cam.sec_liveview", "LiveView");
    set_ctrl_tr(p4, IDC_T4_BTN_LV_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p4, IDC_T4_BTN_LV_GRAB, "gui.cam.btn_lv_grab", "Grab Frame");
    set_ctrl_tr(p4, IDC_T4_BTN_LV_OPEN, "gui.backup.btn_open_explorer", "Open Folder");

    /* Tab 5: FW Patcher */
    HWND p5 = g_app.hPanels[5];
    set_ctrl_tr(p5, IDC_T5_LBL_IN, "gui.patchbin.lbl_in", "Official .bin");
    set_ctrl_tr(p5, IDC_T5_BTN_IN_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p5, IDC_T5_BTN_INSPECT, "gui.patchbin.btn_inspect", "Inspect .bin");
    set_ctrl_tr(p5, IDC_T5_LBL_STUB, "gui.patchbin.lbl_stub", "ml_stub.bin");
    set_ctrl_tr(p5, IDC_T5_BTN_STUB_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p5, IDC_T5_LBL_MANIFEST, "gui.patchbin.lbl_manifest", "Manifest");
    set_ctrl_tr(p5, IDC_T5_BTN_MANIFEST_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p5, IDC_T5_LBL_OUT, "gui.patchbin.lbl_out", "Output .bin");
    set_ctrl_tr(p5, IDC_T5_BTN_OUT_BROWSE, "gui.patchbin.btn_save_as", "Save As...");
    set_ctrl_tr(p5, IDC_T5_LBL_VER, "gui.patchbin.lbl_version", "Version");
    set_ctrl_tr(p5, IDC_T5_LBL_TAG, "gui.patchbin.lbl_tag", "Tag");
    set_ctrl_tr(p5, IDC_T5_CHK_KEEP_VER, "gui.patchbin.chk_keep_version", "Keep Version");
    set_ctrl_tr(p5, IDC_T5_CHK_UPGRADE, "gui.patchbin.chk_upgrade", "Upgrade Stub");
    set_ctrl_tr(p5, IDC_T5_BTN_PATCH, "gui.patchbin.btn_patch", "Patch & Verify");
    set_ctrl_tr(p5, IDC_T5_BTN_VERIFY, "gui.patchbin.btn_verify", "Verify Patched");
    set_ctrl_tr(p5, IDC_T5_BTN_REVERT, "gui.patchbin.btn_revert", "Revert Stock");
    set_ctrl_tr(p5, IDC_T5_LBL_NOTICE, "gui.patchbin.safety_notice",
                "Zero-key offline Z 8 v3.12 SHA-256 whitelist patcher (Cave #0 + 1-word hook only; zero Nikon bytes).");

    /* Tab 6: Lens Debug */
    HWND p6 = g_app.hPanels[6];
    set_ctrl_tr(p6, IDC_T6_LBL_TRANSPORT, "gui.ptp.lbl_transport", "Transport");
    set_ctrl_tr(p6, IDC_T6_LBL_PTPIP, "gui.ptp.lbl_ptpip_addr", "PTP/IP");
    set_ctrl_tr(p6, IDC_T6_LBL_DUMP, "gui.lens.lbl_dump_dir", "Dump Dir");
    set_ctrl_tr(p6, IDC_T6_BTN_DUMP_BROWSE, "gui.card.btn_browse", "Browse");
    set_ctrl_tr(p6, IDC_T6_BTN_DUMP_CLEAR, "gui.lens.btn_live_usb", "Live USB");
    set_ctrl_tr(p6, IDC_T6_BTN_INFO, "gui.lens.btn_info", "Lens Info");
    set_ctrl_tr(p6, IDC_T6_BTN_TELEMETRY, "gui.lens.btn_telemetry", "Telemetry");
    set_ctrl_tr(p6, IDC_T6_BTN_PDAF, "gui.lens.btn_pdaf", "PDAF Map");
    set_ctrl_tr(p6, IDC_T6_BTN_OPTICAL, "gui.lens.btn_optical", "Optical");
    set_ctrl_tr(p6, IDC_T6_BTN_ADAPTER, "gui.lens.btn_adapter", "Adapter");
    set_ctrl_tr(p6, IDC_T6_BTN_MOUNT_LOG, "gui.lens.btn_mount_log", "Mount Log");
    set_ctrl_tr(p6, IDC_T6_BTN_SERVO_READ, "gui.lens.btn_servo_read", "Servo Read");
    set_ctrl_tr(p6, IDC_T6_CHK_DEV_UNLOCK, "gui.lens.chk_dev_unlock",
                "Unlock Developer AF-Servo Bench (--i-know-what-im-doing)");
    set_ctrl_tr(p6, IDC_T6_LBL_SERVO_WARN, "gui.lens.servo_warning",
                "Gate 6G-3: Host developer bench tool ONLY (NEVER in camera NKNMOD.BIN). Live step/sweep requires unlock + YES.");
    set_ctrl_tr(p6, IDC_T6_LBL_DIR, "gui.lens.lbl_dir", "Dir");
    set_ctrl_tr(p6, IDC_T6_LBL_STEP, "gui.lens.lbl_step", "Step");
    set_ctrl_tr(p6, IDC_T6_LBL_COUNT, "gui.lens.lbl_count", "Count");
    set_ctrl_tr(p6, IDC_T6_CHK_BIDIR, "gui.lens.chk_bidir", "Bidirectional");
    set_ctrl_tr(p6, IDC_T6_CHK_DRYRUN, "gui.lens.chk_dry_run", "Dry-Run");
    set_ctrl_tr(p6, IDC_T6_BTN_SERVO_STEP, "gui.lens.btn_servo_step", "Servo Step");
    set_ctrl_tr(p6, IDC_T6_BTN_SERVO_SWEEP, "gui.lens.btn_servo_sweep", "Servo Sweep");

    /* Update "(Keep)" entry (index 0) in VR / AF Mode / Drive combos preserving selection. */
    {
        static const int KEEP_IDS[3] = { IDC_T4_CMB_VR, IDC_T4_CMB_AF_MODE, IDC_T4_CMB_DRIVE };
        wchar_t wkeep[64];
        utf8_to_wide_buf(tr("gui.cam.keep_option", "(Keep)"), wkeep, 64);
        for (int k = 0; k < 3; k++) {
            HWND hCmb = GetDlgItem(p4, KEEP_IDS[k]);
            if (!hCmb) continue;
            LRESULT sel = SendMessageW(hCmb, CB_GETCURSEL, 0, 0);
            if (SendMessageW(hCmb, CB_GETCOUNT, 0, 0) > 0) {
                SendMessageW(hCmb, CB_DELETESTRING, 0, 0);
                SendMessageW(hCmb, CB_INSERTSTRING, 0, (LPARAM)wkeep);
                if (sel >= 0) SendMessageW(hCmb, CB_SETCURSEL, (WPARAM)sel, 0);
            }
        }
    }

    InvalidateRect(g_app.hMain, NULL, TRUE);
}

/* ==================== File & Folder Pickers ==================== */

static int browse_open_file(HWND owner, const wchar_t *filter, char *out_u8, size_t out_cap) {
    wchar_t wfile[1024] = {0};
    wchar_t wtitle[128];
    OPENFILENAMEW ofn;
    utf8_to_wide_buf(tr("gui.dialog.choose_file", "Select File"), wtitle, 128);
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = wfile;
    ofn.nMaxFile = 1024;
    ofn.lpstrTitle = wtitle;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if (GetOpenFileNameW(&ofn)) {
        wide_to_utf8_buf(wfile, out_u8, out_cap);
        return 1;
    }
    return 0;
}

static int browse_save_file(HWND owner, const wchar_t *filter, const wchar_t *def_ext,
                            char *out_u8, size_t out_cap) {
    wchar_t wfile[1024] = {0};
    wchar_t wtitle[128];
    OPENFILENAMEW ofn;
    utf8_to_wide_buf(tr("gui.dialog.choose_file", "Select File"), wtitle, 128);
    if (out_u8 && out_u8[0]) {
        utf8_to_wide_buf(out_u8, wfile, 1024);
    }
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = wfile;
    ofn.nMaxFile = 1024;
    ofn.lpstrTitle = wtitle;
    ofn.lpstrDefExt = def_ext;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if (GetSaveFileNameW(&ofn)) {
        wide_to_utf8_buf(wfile, out_u8, out_cap);
        return 1;
    }
    return 0;
}

static int browse_folder(HWND owner, char *out_u8, size_t out_cap) {
    BROWSEINFOW bi;
    PIDLIST_ABSOLUTE pidl;
    wchar_t wpath[MAX_PATH] = {0};
    wchar_t wtitle[128];
    utf8_to_wide_buf(tr("gui.dialog.choose_folder", "Select Folder"), wtitle, 128);
    memset(&bi, 0, sizeof(bi));
    bi.hwndOwner = owner;
    bi.lpszTitle = wtitle;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_EDITBOX;
    pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return 0;
    int ok = 0;
    if (SHGetPathFromIDListW(pidl, wpath)) {
        wide_to_utf8_buf(wpath, out_u8, out_cap);
        ok = 1;
    }
    ILFree(pidl);
    return ok;
}

static void open_folder_in_explorer(const char *dir_u8) {
    wchar_t wdir[1024];
    if (!dir_u8 || !*dir_u8) {
        show_error_box("Select a folder first.");
        return;
    }
    utf8_to_wide_buf(dir_u8, wdir, 1024);
    ShellExecuteW(g_app.hMain, L"explore", wdir, NULL, NULL, SW_SHOWNORMAL);
}

/* ==================== Typed YES Confirmation Modal ==================== */

typedef struct {
    const char *summary_u8;
    const char *cmd_preview_u8;
    char typed_u8[64];
    int accepted;
    int done;
} ConfirmModalData;

static LRESULT CALLBACK ConfirmDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    ConfirmModalData *data = (ConfirmModalData *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    switch (msg) {
    case WM_CREATE: {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lParam;
        data = (ConfirmModalData *)cs->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)data);

        HWND hInfo = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                     sx(16), sx(12), sx(516), sx(58), hwnd,
                                     (HMENU)(INT_PTR)IDC_DLG_TXT_INFO, g_app.hInst, NULL);
        HWND hCmd = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                    WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                                    sx(16), sx(76), sx(516), sx(50), hwnd,
                                    (HMENU)(INT_PTR)IDC_DLG_EDT_CMD, g_app.hInst, NULL);
        HWND hPrompt = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                       sx(16), sx(136), sx(516), sx(22), hwnd,
                                       (HMENU)(INT_PTR)IDC_DLG_LBL_PROMPT, g_app.hInst, NULL);
        HWND hInput = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                      sx(16), sx(162), sx(260), sx(26), hwnd,
                                      (HMENU)(INT_PTR)IDC_DLG_EDT_YES, g_app.hInst, NULL);
        HWND hOk = CreateWindowExW(0, L"BUTTON", L"",
                                   WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                   sx(300), sx(160), sx(114), sx(30), hwnd,
                                   (HMENU)(INT_PTR)IDC_DLG_BTN_OK, g_app.hInst, NULL);
        HWND hCancel = CreateWindowExW(0, L"BUTTON", L"",
                                       WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                       sx(424), sx(160), sx(108), sx(30), hwnd,
                                       (HMENU)(INT_PTR)IDC_DLG_BTN_CANCEL, g_app.hInst, NULL);

        SendMessageW(hInfo, WM_SETFONT, (WPARAM)g_app.hUiFont, TRUE);
        SendMessageW(hCmd, WM_SETFONT, (WPARAM)g_app.hMonoFont, TRUE);
        SendMessageW(hPrompt, WM_SETFONT, (WPARAM)g_app.hUiFont, TRUE);
        SendMessageW(hInput, WM_SETFONT, (WPARAM)g_app.hUiFont, TRUE);
        SendMessageW(hOk, WM_SETFONT, (WPARAM)g_app.hUiFont, TRUE);
        SendMessageW(hCancel, WM_SETFONT, (WPARAM)g_app.hUiFont, TRUE);

        set_text_u8(hInfo, data->summary_u8);
        set_text_u8(hCmd, data->cmd_preview_u8);
        set_text_u8(hPrompt, tr("gui.dialog.confirm_prompt",
                                "Type exact uppercase YES to authorize this operation:"));
        set_cue_u8(hInput, tr("gui.dialog.confirm_placeholder", "YES"));
        set_text_u8(hOk, tr("gui.dialog.ok", "Confirm"));
        set_text_u8(hCancel, tr("gui.dialog.cancel", "Cancel"));
        EnableWindow(hOk, FALSE);
        SetFocus(hInput);
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == IDC_DLG_EDT_YES && code == EN_CHANGE && data) {
            char typed[64];
            get_ctrl_u8(hwnd, IDC_DLG_EDT_YES, typed, sizeof(typed));
            EnableWindow(GetDlgItem(hwnd, IDC_DLG_BTN_OK),
                         nkn_confirm_yes_match(typed) ? TRUE : FALSE);
            return 0;
        }
        if ((id == IDC_DLG_BTN_OK || id == IDOK) && data) {
            char typed[64];
            get_ctrl_u8(hwnd, IDC_DLG_EDT_YES, typed, sizeof(typed));
            if (nkn_confirm_yes_match(typed)) {
                snprintf(data->typed_u8, sizeof(data->typed_u8), "%s", typed);
                data->accepted = 1;
                data->done = 1;
                DestroyWindow(hwnd);
            }
            return 0;
        }
        if ((id == IDC_DLG_BTN_CANCEL || id == IDCANCEL) && data) {
            data->accepted = 0;
            data->done = 1;
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    }

    case WM_CLOSE:
        if (data) {
            data->accepted = 0;
            data->done = 1;
        }
        DestroyWindow(hwnd);
        return 0;

    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static int show_yes_confirm_dialog(const char *summary_u8,
                                   const char *cmd_preview_u8,
                                   char *out_confirm, size_t out_cap) {
    ConfirmModalData data;
    RECT rcParent;
    int dlgW = sx(560);
    int dlgH = sx(242);
    int x = CW_USEDEFAULT, y = CW_USEDEFAULT;
    wchar_t wtitle[128];

    if (out_confirm && out_cap > 0) out_confirm[0] = '\0';
    memset(&data, 0, sizeof(data));
    data.summary_u8 = summary_u8 ? summary_u8 : "";
    data.cmd_preview_u8 = cmd_preview_u8 ? cmd_preview_u8 : "";

    if (GetWindowRect(g_app.hMain, &rcParent)) {
        x = rcParent.left + ((rcParent.right - rcParent.left) - dlgW) / 2;
        y = rcParent.top + ((rcParent.bottom - rcParent.top) - dlgH) / 2;
        if (x < 20) x = 20;
        if (y < 20) y = 20;
    }

    utf8_to_wide_buf(tr("gui.dialog.confirm_title", "Confirm Dangerous Operation"), wtitle, 128);
    HWND hDlg = CreateWindowExW(WS_EX_DLGMODALFRAME,
                                L"NknYesConfirmDlgClass", wtitle,
                                WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                                x, y, dlgW, dlgH, g_app.hMain, NULL, g_app.hInst, &data);
    if (!hDlg) return 0;

    EnableWindow(g_app.hMain, FALSE);
    MSG msg;
    while (!data.done && GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(hDlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(g_app.hMain, TRUE);
    SetForegroundWindow(g_app.hMain);

    if (data.accepted && out_confirm && out_cap > 0) {
        snprintf(out_confirm, out_cap, "%s", data.typed_u8);
        return 1;
    }
    return 0;
}

/* ==================== Async Worker Thread ==================== */

static DWORD WINAPI WorkerThreadProc(LPVOID param) {
    WorkerJob *job = (WorkerJob *)param;
    DWORD finalCode = 0;
    char *captureBuf = NULL;
    size_t captureLen = 0;
    size_t captureCap = 0;

    if (job->post_action != POST_ACTION_NONE) {
        captureCap = 65536;
        captureBuf = (char *)malloc(captureCap);
        if (captureBuf) captureBuf[0] = '\0';
    }

    for (size_t s = 0; s < job->batch.count; s++) {
        const NknCommand *step = &job->batch.steps[s];
        char cmdline_u8[NKN_MAX_CMDLINE];
        char header[NKN_MAX_CMDLINE + 192];
        wchar_t *cmdline_w = NULL;

        EnterCriticalSection(&g_app.csProc);
        int cancelled = g_app.cancelRequested;
        LeaveCriticalSection(&g_app.csProc);
        if (cancelled) {
            finalCode = 130;
            break;
        }

        if (nkn_format_win_cmdline(step, cmdline_u8, sizeof(cmdline_u8)) != NKN_OK) {
            post_log_u8("[ERR] Command formatting failed.\r\n");
            finalCode = 2;
            break;
        }

        snprintf(header, sizeof(header),
                 "[%u/%u] %.127s\r\n> %.8191s\r\n",
                 (unsigned)(s + 1), (unsigned)job->batch.count,
                 step->label, cmdline_u8);
        post_log_u8(header);

        cmdline_w = utf8_to_wide_alloc(cmdline_u8);
        if (!cmdline_w) {
            post_log_u8("[ERR] Out of memory.\r\n");
            finalCode = 1;
            break;
        }

        SECURITY_ATTRIBUTES sa;
        memset(&sa, 0, sizeof(sa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;

        HANDLE hReadPipe = NULL, hWritePipe = NULL;
        if (!CreatePipe(&hReadPipe, &hWritePipe, &sa, 0)) {
            free(cmdline_w);
            post_log_u8("[ERR] CreatePipe failed.\r\n");
            finalCode = 1;
            break;
        }
        SetHandleInformation(hReadPipe, HANDLE_FLAG_INHERIT, 0);

        HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  &sa, OPEN_EXISTING, 0, NULL);

        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        si.hStdOutput = hWritePipe;
        si.hStdError = hWritePipe;
        si.hStdInput = (hNul != INVALID_HANDLE_VALUE) ? hNul : GetStdHandle(STD_INPUT_HANDLE);

        BOOL ok = CreateProcessW(NULL, cmdline_w, NULL, NULL, TRUE,
                                 CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        DWORD createErr = GetLastError();
        free(cmdline_w);

        CloseHandle(hWritePipe);
        if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);

        if (!ok) {
            CloseHandle(hReadPipe);
            char emsg[256];
            snprintf(emsg, sizeof(emsg),
                     "[ERR] CreateProcessW failed (error %lu). Check nknopen.exe path.\r\n",
                     (unsigned long)createErr);
            post_log_u8(emsg);
            finalCode = createErr ? createErr : 1;
            break;
        }

        EnterCriticalSection(&g_app.csProc);
        g_app.hCurrentProc = pi.hProcess;
        if (g_app.cancelRequested) TerminateProcess(pi.hProcess, 130);
        LeaveCriticalSection(&g_app.csProc);

        NknUtf8StreamState u8st;
        nkn_utf8_stream_init(&u8st);
        unsigned char rawBuf[4096];
        char normBuf[8200];
        DWORD nRead = 0;

        while (ReadFile(hReadPipe, rawBuf, sizeof(rawBuf), &nRead, NULL) && nRead > 0) {
            if (captureBuf && captureLen + nRead + 1 < captureCap) {
                memcpy(captureBuf + captureLen, rawBuf, nRead);
                captureLen += nRead;
                captureBuf[captureLen] = '\0';
            }
            size_t outLen = nkn_utf8_stream_feed(&u8st, rawBuf, (size_t)nRead,
                                                 normBuf, sizeof(normBuf));
            if (outLen > 0) post_log_u8(normBuf);
        }
        if (nkn_utf8_stream_flush(&u8st, normBuf, sizeof(normBuf)) > 0) {
            post_log_u8(normBuf);
        }

        CloseHandle(hReadPipe);
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD exitCode = 1;
        GetExitCodeProcess(pi.hProcess, &exitCode);

        EnterCriticalSection(&g_app.csProc);
        g_app.hCurrentProc = NULL;
        cancelled = g_app.cancelRequested;
        LeaveCriticalSection(&g_app.csProc);

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        finalCode = exitCode;
        if (cancelled) {
            post_log_u8("[STOPPED]\r\n\r\n");
            break;
        }
        if (exitCode != 0) {
            char foot[64];
            snprintf(foot, sizeof(foot), "[EXIT %lu]\r\n\r\n", (unsigned long)exitCode);
            post_log_u8(foot);
            break;
        }
        post_log_u8("[OK]\r\n\r\n");
    }

    free(job);
    if (!PostMessageW(g_app.hMain, WM_APP_RUN_DONE, (WPARAM)finalCode, (LPARAM)captureBuf)) {
        free(captureBuf);
    }
    return 0;
}

static void start_batch(const NknCommandBatch *batch_in, PostRunAction post_action) {
    if (g_app.running) {
        show_error_box("A command is already running.");
        return;
    }

    WorkerJob *job = (WorkerJob *)calloc(1, sizeof(WorkerJob));
    if (!job) return;
    job->batch = *batch_in;
    job->post_action = post_action;

    if (nkn_batch_apply_lang(&job->batch, g_app.lang) != NKN_OK) {
        free(job);
        show_error_box("Failed to build CLI arguments.");
        return;
    }

    EnterCriticalSection(&g_app.csProc);
    g_app.cancelRequested = 0;
    g_app.hCurrentProc = NULL;
    LeaveCriticalSection(&g_app.csProc);

    g_app.running = 1;
    g_app.currentPostAction = post_action;
    update_status_label();

    HANDLE hThread = CreateThread(NULL, 0, WorkerThreadProc, job, 0, NULL);
    if (!hThread) {
        free(job);
        g_app.running = 0;
        update_status_label();
        show_error_box("CreateThread failed.");
        return;
    }
    g_app.hWorkerThread = hThread;
}

static void stop_current_job(void) {
    EnterCriticalSection(&g_app.csProc);
    g_app.cancelRequested = 1;
    if (g_app.hCurrentProc) TerminateProcess(g_app.hCurrentProc, 130);
    LeaveCriticalSection(&g_app.csProc);
}

static void get_cli_path(char *out, size_t cap) {
    get_ctrl_u8(g_app.hMain, IDC_EDT_CLI, out, cap);
}

static void add_unique_combo_item(HWND hCombo, const char *text_u8) {
    wchar_t wtxt[256];
    utf8_to_wide_buf(text_u8, wtxt, 256);
    if (SendMessageW(hCombo, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)wtxt) == CB_ERR) {
        SendMessageW(hCombo, CB_ADDSTRING, 0, (LPARAM)wtxt);
    }
}

static void sync_port_t2_to_t3(void) {
    char port[128];
    get_ctrl_u8(g_app.hPanels[2], IDC_T2_CMB_PORT, port, sizeof(port));
    set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_PORT, port);
}

/* ==================== Action Handlers ==================== */

static void handle_action(int id) {
    char bin[1024];
    NknCommandBatch batch;
    NknBuildError err;

    get_cli_path(bin, sizeof(bin));

    switch (id) {
    case IDC_BTN_CLI_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"Executable (*.exe)\0*.exe\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hMain, IDC_EDT_CLI, picked);
        }
        return;
    }
    case IDC_BTN_SELFTEST:
        if (nkn_build_selftest(bin, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;

    case IDC_BTN_STOP:
        stop_current_job();
        return;

    case IDC_BTN_CLEAR_LOG:
        SetWindowTextW(GetDlgItem(g_app.hMain, IDC_EDT_LOG), L"");
        return;

    case IDC_BTN_COPY_LOG: {
        HWND hLog = GetDlgItem(g_app.hMain, IDC_EDT_LOG);
        int len = GetWindowTextLengthW(hLog);
        if (len <= 0) return;
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, ((size_t)len + 1) * sizeof(wchar_t));
        if (!hMem) return;
        wchar_t *dst = (wchar_t *)GlobalLock(hMem);
        if (dst) {
            GetWindowTextW(hLog, dst, len + 1);
            GlobalUnlock(hMem);
            if (OpenClipboard(g_app.hMain)) {
                EmptyClipboard();
                SetClipboardData(CF_UNICODETEXT, hMem);
                CloseClipboard();
                hMem = NULL;
            }
        }
        if (hMem) GlobalFree(hMem);
        return;
    }

    /* -------- Tab 0: PTP Service -------- */
    case IDC_T0_BTN_DEVICES:
    case IDC_T0_BTN_SUMMARY:
    case IDC_T0_BTN_ERRLOG: {
        char trans[32], addr[128];
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        if (id == IDC_T0_BTN_DEVICES) {
            err = nkn_build_ptp_probe_devices(bin, trans, addr, &batch);
        } else if (id == IDC_T0_BTN_SUMMARY) {
            err = nkn_build_ptp_probe_summary(bin, trans, addr, &batch);
        } else {
            err = nkn_build_ptp_read_errlog(bin, trans, addr, &batch);
        }
        if (err == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        else show_error_box("Check transport and nknopen.exe path.");
        return;
    }

    case IDC_T0_BTN_CAL_BROWSE: {
        char dir[1024];
        if (browse_folder(g_app.hMain, dir, sizeof(dir))) {
            set_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_CAL_DIR, dir);
        }
        return;
    }
    case IDC_T0_BTN_CAL_OPEN: {
        char dir[1024];
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_CAL_DIR, dir, sizeof(dir));
        open_folder_in_explorer(dir);
        return;
    }
    case IDC_T0_BTN_CAL_BACKUP: {
        char trans[32], addr[128], dir[1024];
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_CAL_DIR, dir, sizeof(dir));
        if (nkn_build_ptp_backup_5areas(bin, trans, addr, dir, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Select an output directory first.");
        }
        return;
    }

    case IDC_T0_BTN_FULL_BACKUP: {
        char trans[32], addr[128], dir[1024];
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_CAL_DIR, dir, sizeof(dir));
        LRESULT sel = SendMessageW(GetDlgItem(g_app.hPanels[0], IDC_T0_CMB_FULL_SCOPE), CB_GETCURSEL, 0, 0);
        const char *scope = (sel >= 0 && sel < NKN_PTP_BKP_SCOPE_COUNT) ? NKN_PTP_BKP_SCOPES[sel] : "full-ram";
        if (nkn_build_ptp_backup_full(bin, trans, addr, scope, dir, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Select an output directory first.");
        }
        return;
    }

    case IDC_T0_BTN_TIMESYNC: {
        char trans[32], addr[128], confirm[64], summary[512], preview[NKN_MAX_CMDLINE];
        SYSTEMTIME st;
        NknCommandBatch previewBatch;
        GetLocalTime(&st);
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        if (nkn_build_ptp_time_sync(bin, trans, addr,
                                    st.wYear, st.wMonth, st.wDay,
                                    st.wHour, st.wMinute, st.wSecond,
                                    "YES", &previewBatch) != NKN_OK) {
            show_error_box("Check transport and nknopen.exe path.");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[1], preview, sizeof(preview));
        snprintf(summary, sizeof(summary), "%s\r\n%04u-%02u-%02u %02u:%02u:%02u (%s)",
                 tr("gui.dialog.warn_time_sync",
                    "Write current host date/time to the camera via 0x90c2 + 0x1016/0x5011."),
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, trans);
        if (!show_yes_confirm_dialog(summary, preview, confirm, sizeof(confirm))) return;
        if (nkn_build_ptp_time_sync(bin, trans, addr,
                                    st.wYear, st.wMonth, st.wDay,
                                    st.wHour, st.wMinute, st.wSecond,
                                    confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    case IDC_T0_BTN_REGION_READ: {
        char trans[32], addr[128];
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        if (nkn_build_z8_region_read(bin, trans, addr, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Check transport and nknopen.exe path.");
        }
        return;
    }

    case IDC_T0_BTN_REGION_SET: {
        char trans[32], addr[128], confirm[64], summary[512], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        LRESULT sel = SendMessageW(GetDlgItem(g_app.hPanels[0], IDC_T0_CMB_REGION), CB_GETCURSEL, 0, 0);
        const char *dest = (sel >= 0 && sel < NKN_PUBLIC_REGION_COUNT) ? NKN_PUBLIC_REGIONS[sel] : "JP";
        int matchWifi = (IsDlgButtonChecked(g_app.hPanels[0], IDC_T0_CHK_REGION_WIFI) == BST_CHECKED) ? 1 : 0;
        if (nkn_build_z8_region_set(bin, trans, addr, dest, matchWifi, "YES", &previewBatch) != NKN_OK) {
            show_error_box("Only JP or CN region switch is allowed in public build.");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        nkn_i18n_format3(
            tr("gui.dialog.warn_region_set",
               "Switch camera destination region to {dest} (JP <-> CN only; writes RID 0x4C and resets user settings) over {transport}."),
            "dest", dest, "transport", trans, NULL, NULL, summary, sizeof(summary));
        if (!show_yes_confirm_dialog(summary, preview, confirm, sizeof(confirm))) return;
        if (nkn_build_z8_region_set(bin, trans, addr, dest, matchWifi, confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    case IDC_T0_BTN_RESET: {
        char trans[32], addr[128], maskStr[64], confirm[64], summary[512], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        LRESULT sel = SendMessageW(GetDlgItem(g_app.hPanels[0], IDC_T0_CMB_RESET), CB_GETCURSEL, 0, 0);
        if (sel < 0 || sel >= NKN_RESET_KIND_COUNT) sel = 0;
        const char *kind = NKN_RESET_KINDS[sel].kind;
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_Z8MASK, maskStr, sizeof(maskStr));
        unsigned int mask = (unsigned int)strtoul(maskStr, NULL, 0);

        if (nkn_build_ptp_menu_reset(bin, trans, addr, kind, mask, "YES", &previewBatch) != NKN_OK) {
            show_error_box("Invalid reset parameters (Z8 mask: 0x0001..0x3fff).");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        nkn_i18n_format3(
            tr("gui.dialog.warn_menu_reset",
               "Execute camera reset ({reset}) over {transport}."),
            "reset", NKN_RESET_KINDS[sel].display_label,
            "transport", trans, NULL, NULL, summary, sizeof(summary));
        if (!show_yes_confirm_dialog(summary, preview, confirm, sizeof(confirm))) return;
        if (nkn_build_ptp_menu_reset(bin, trans, addr, kind, mask, confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    case IDC_T0_BTN_USBPRIO_STATUS:
    case IDC_T0_BTN_USBPRIO_TRANSFER:
    case IDC_T0_BTN_USBPRIO_SHOOTING: {
        char trans[32], addr[128];
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[0], IDC_T0_EDT_PTPIP, addr, sizeof(addr));
        if (id == IDC_T0_BTN_USBPRIO_STATUS) {
            err = nkn_build_z8_usb_prio_status(bin, trans, addr, &batch);
        } else if (id == IDC_T0_BTN_USBPRIO_TRANSFER) {
            err = nkn_build_z8_usb_prio_transfer(bin, trans, addr, &batch);
        } else {
            err = nkn_build_z8_usb_prio_shooting(bin, trans, addr, &batch);
        }
        if (err == NKN_OK) start_batch(&batch, POST_ACTION_PARSE_USB_PRIO);
        else show_error_box("Check transport and nknopen.exe path.");
        return;
    }

    /* -------- Tab 1: Card Prep -------- */
    case IDC_T1_BTN_LIST_DISKS:
        if (nkn_build_card_disks(bin, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_PARSE_DISKS);
        }
        return;

    case IDC_T1_BTN_PICK_IMG: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"Disk Images (*.img;*.bin)\0*.img;*.bin\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_DISK, picked);
        }
        return;
    }

    case IDC_T1_BTN_INSPECT: {
        char disk[1024];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_DISK, disk, sizeof(disk));
        if (nkn_build_card_inspect(bin, disk, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Enter or pick a disk/image path first.");
        }
        return;
    }

    case IDC_T1_BTN_MBR: {
        char disk[1024], confirm[64], summary[1280], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_DISK, disk, sizeof(disk));
        if (nkn_build_card_mbr(bin, disk, "YES", &previewBatch) != NKN_OK) {
            show_error_box("Enter or pick a disk/image path first.");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        nkn_i18n_format3(
            tr("gui.dialog.warn_card_mbr",
               "Fix MBR (convert GPT/Hybrid to MBR or repair boot flag) on {target}."),
            "target", disk, NULL, NULL, NULL, NULL, summary, sizeof(summary));
        if (!show_yes_confirm_dialog(summary, preview, confirm, sizeof(confirm))) return;
        if (nkn_build_card_mbr(bin, disk, confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    case IDC_T1_BTN_FORMAT: {
        char disk[1024], label[64], confirm[64], summary[1280], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_DISK, disk, sizeof(disk));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_LABEL, label, sizeof(label));
        if (nkn_build_card_format(bin, disk, label, "YES", &previewBatch) != NKN_OK) {
            show_error_box("Check disk path and FAT32 volume label (max 11 chars).");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        nkn_i18n_format3(
            tr("gui.dialog.warn_card_format",
               "DESTRUCTIVE: Erase and format MBR + FAT32 (label={label}) on {target}."),
            "target", disk,
            "label", label[0] ? label : "NKNREC",
            NULL, NULL, summary, sizeof(summary));
        if (!show_yes_confirm_dialog(summary, preview, confirm, sizeof(confirm))) return;
        if (nkn_build_card_format(bin, disk, label, confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    case IDC_T1_BTN_MOUNT_BROWSE: {
        char dir[1024];
        if (browse_folder(g_app.hMain, dir, sizeof(dir))) {
            set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, dir);
        }
        return;
    }
    case IDC_T1_BTN_PAYLOAD_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"SAPP Payload (*.BIN;*.bin)\0*.BIN;*.bin\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_PAYLOAD, picked);
        }
        return;
    }
    case IDC_T1_BTN_STAGE: {
        char mount[1024], payload[1024], model[32];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_PAYLOAD, payload, sizeof(payload));
        if (payload[0] == '\0') {
            get_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_MODEL, model, sizeof(model));
            snprintf(payload, sizeof(payload), "builtin:%s", model[0] ? model : "Z8");
            set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_PAYLOAD, payload);
        }
        if (nkn_build_card_stage(bin, mount, payload, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide Card Root (e.g. E:\\).");
        }
        return;
    }

    case IDC_T1_BTN_EG_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"EG Firmware (*.bin;*.BIN)\0*.bin;*.BIN\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_EG, picked);
        }
        return;
    }
    case IDC_T1_BTN_PREP_OFFLINE: {
        char mount[1024], model[32], eg[1024];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_MODEL, model, sizeof(model));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_EG, eg, sizeof(eg));
        if (nkn_build_card_prep_offline(bin, mount, model, eg, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide Card Root, Model, and EG file.");
        }
        return;
    }

    case IDC_T1_BTN_VERIFY_CARD: {
        char mount[1024];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        if (nkn_build_card_verify(bin, mount, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide Card Root (e.g. E:\\).");
        }
        return;
    }

    case IDC_T1_BTN_WRITE_NKNBKP: {
        char mount[1024], model[32];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_MODEL, model, sizeof(model));
        LRESULT sel = SendMessageW(GetDlgItem(g_app.hPanels[1], IDC_T1_CMB_AUTO_BKP_SCOPE), CB_GETCURSEL, 0, 0);
        const char *scope = (sel >= 0 && sel < NKN_CARD_BKP_SCOPE_COUNT) ? NKN_CARD_BKP_SCOPES[sel] : "nand";
        if (nkn_build_card_prep_backup(bin, mount, scope, model, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide Card Root (e.g. E:\\).");
        }
        return;
    }

    case IDC_T1_BTN_NKNMOD_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"NKNMOD Module (*.BIN;*.bin)\0*.BIN;*.bin\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_NKNMOD, picked);
        }
        return;
    }

    case IDC_T1_BTN_STAGE_NKNMOD: {
        char mount[1024], modPath[1024];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_NKNMOD, modPath, sizeof(modPath));
        if (nkn_build_card_stage_nknmod(bin, mount, modPath, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide both Card Root (e.g. E:\\) and NKNMOD.BIN file.");
        }
        return;
    }

    case IDC_T1_BTN_STAGE_WAVE4: {
        char mount[1024], distDir[1024];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        distDir[0] = '\0';
        nkn_resolve_default_nknmod_dir(g_app.selfExeUtf8, distDir, sizeof(distDir));
        LRESULT boSel = SendMessageW(GetDlgItem(g_app.hPanels[1], IDC_T1_CMB_BOOT_ORDER), CB_GETCURSEL, 0, 0);
        const char *order = (boSel >= 0 && boSel < NKN_BOOT_ORDER_COUNT) ? NKN_BOOT_ORDERS[boSel] : "sd-first";
        int incStub = (IsDlgButtonChecked(g_app.hPanels[1], IDC_T1_CHK_INCLUDE_STUB) == BST_CHECKED) ? 1 : 0;
        if (nkn_build_z8_card_stage(bin, mount, distDir, order, incStub, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide Card Root (e.g. E:\\).");
        }
        return;
    }

    case IDC_T1_BTN_AUDIT_Z8_CARD: {
        char mount[1024];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        if (nkn_build_z8_card_verify(bin, mount, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide Card Root (e.g. E:\\).");
        }
        return;
    }

    case IDC_T1_BTN_ONECLICK: {
        char mount[1024], model[32], eg[1024];
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount, sizeof(mount));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_MODEL, model, sizeof(model));
        get_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_EG, eg, sizeof(eg));
        LRESULT sel = SendMessageW(GetDlgItem(g_app.hPanels[1], IDC_T1_CMB_AUTO_BKP_SCOPE), CB_GETCURSEL, 0, 0);
        const char *scope = (sel >= 0 && sel < NKN_CARD_BKP_SCOPE_COUNT) ? NKN_CARD_BKP_SCOPES[sel] : "nand";
        if (nkn_build_card_oneclick(bin, mount, model, eg, scope, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Provide Card Root (e.g. E:\\) and Model.");
        }
        return;
    }

    /* -------- Tab 2: SAPP Backup -------- */
    case IDC_T2_BTN_SCAN_PORTS:
        if (nkn_build_sapp_ports(bin, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_PARSE_PORTS);
        }
        return;

    case IDC_T2_BTN_PROBE: {
        char port[128];
        get_ctrl_u8(g_app.hPanels[2], IDC_T2_CMB_PORT, port, sizeof(port));
        sync_port_t2_to_t3();
        if (nkn_build_sapp_probe(bin, port, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Specify a SAPP port (e.g. COM3 or sim:Z8).");
        }
        return;
    }

    case IDC_T2_BTN_DIR_BROWSE: {
        char dir[1024];
        if (browse_folder(g_app.hMain, dir, sizeof(dir))) {
            set_ctrl_u8(g_app.hPanels[2], IDC_T2_EDT_DIR, dir);
        }
        return;
    }
    case IDC_T2_BTN_DIR_OPEN: {
        char dir[1024];
        get_ctrl_u8(g_app.hPanels[2], IDC_T2_EDT_DIR, dir, sizeof(dir));
        open_folder_in_explorer(dir);
        return;
    }
    case IDC_T2_BTN_BACKUP: {
        char port[128], dir[1024];
        int skipNor = (IsDlgButtonChecked(g_app.hPanels[2], IDC_T2_CHK_SKIP_NOR) == BST_CHECKED);
        int skipPhys = (IsDlgButtonChecked(g_app.hPanels[2], IDC_T2_CHK_SKIP_PHYS) == BST_CHECKED);
        int skipLog = (IsDlgButtonChecked(g_app.hPanels[2], IDC_T2_CHK_SKIP_LOG) == BST_CHECKED);
        get_ctrl_u8(g_app.hPanels[2], IDC_T2_CMB_PORT, port, sizeof(port));
        get_ctrl_u8(g_app.hPanels[2], IDC_T2_EDT_DIR, dir, sizeof(dir));
        err = nkn_build_sapp_backup(bin, port, dir, skipNor, skipPhys, skipLog, &batch);
        if (err == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        else if (err == NKN_ERR_NO_BACKUP_TARGETS) show_error_box("At least one backup target must remain enabled.");
        else show_error_box("Provide both SAPP port and backup directory.");
        return;
    }

    /* -------- Tab 3: EG Rescue & Verify -------- */
    case IDC_T3_BTN_SAPP_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"SAPP Image (*.BIN;*.bin)\0*.BIN;*.bin\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_SAPP, picked);
        }
        return;
    }
    case IDC_T3_BTN_VERIFY_SAPP: {
        char path[1024], model[32];
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_SAPP, path, sizeof(path));
        if (path[0] == '\0') {
            get_ctrl_u8(g_app.hPanels[3], IDC_T3_CMB_MODEL, model, sizeof(model));
            snprintf(path, sizeof(path), "builtin:%s", model[0] ? model : "Z8");
            set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_SAPP, path);
        }
        if (nkn_build_verify_sapp(bin, path, &batch) == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        else show_error_box("Select a SAPP model or file first.");
        return;
    }

    case IDC_T3_BTN_EG_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"EG Firmware (*.bin;*.BIN)\0*.bin;*.BIN\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_EG, picked);
        }
        return;
    }
    case IDC_T3_BTN_VERIFY_EG: {
        char model[32], path[1024];
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_CMB_MODEL, model, sizeof(model));
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_EG, path, sizeof(path));
        if (nkn_build_verify_eg(bin, model, path, &batch) == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        else show_error_box("Select a model and EG file first.");
        return;
    }

    case IDC_T3_BTN_LI_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"LI Image (*.bin;*.BIN)\0*.bin;*.BIN\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_LI, picked);
        }
        return;
    }
    case IDC_T3_BTN_VERIFY_LI: {
        char path[1024];
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_LI, path, sizeof(path));
        if (nkn_build_verify_li(bin, path, &batch) == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        else show_error_box("Select an LI file first.");
        return;
    }

    case IDC_T3_BTN_FLASH_EG: {
        char port[128], model[32], eg[1024], confirm[64], summary[1536], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_PORT, port, sizeof(port));
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_CMB_MODEL, model, sizeof(model));
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_EG, eg, sizeof(eg));
        if (nkn_build_flash_eg(bin, port, model, eg, "YES", &previewBatch) != NKN_OK) {
            show_error_box("Provide Port, Model, and EG file.");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        nkn_i18n_format3(
            tr("gui.dialog.warn_flash_eg",
               "Flash unpacked EG to {model} writable NOR (0x160000+) via {port}. BootFW and tail remain hard-locked and CRC-verified. IMPORTANT: SAPP cannot read battery or charge via USB-C PD - ensure >=50% battery and never pull power."),
            "model", model, "port", port, NULL, NULL, summary, sizeof(summary));
        if (!show_yes_confirm_dialog(summary, preview, confirm, sizeof(confirm))) return;
        if (nkn_build_flash_eg(bin, port, model, eg, confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    case IDC_T3_BTN_CARD_RECOVER: {
        char port[128], confirm[64], summary[512], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_PORT, port, sizeof(port));
        if (nkn_build_card_recover(bin, port, "YES", &previewBatch) != NKN_OK) {
            show_error_box("Specify a Port first.");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        nkn_i18n_format3(
            tr("gui.dialog.warn_card_recover",
               "Run target-side NKNREC.TXT recovery via {port}. IMPORTANT: SAPP cannot read battery or charge via USB-C PD - ensure >=50% battery and never pull card/battery."),
            "port", port, NULL, NULL, NULL, NULL, summary, sizeof(summary));
        if (!show_yes_confirm_dialog(summary, preview, confirm, sizeof(confirm))) return;
        if (nkn_build_card_recover(bin, port, confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    case IDC_T3_BTN_FW_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"Nikon FW / Lens MLZ (*.bin;*.BIN)\0*.bin;*.BIN\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_FW_PKG, picked);
        }
        return;
    }
    case IDC_T3_BTN_UNPACK_OUT_BROWSE: {
        char dir[1024];
        if (browse_folder(g_app.hMain, dir, sizeof(dir))) {
            set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_UNPACK_OUT, dir);
        }
        return;
    }
    case IDC_T3_BTN_UNPACK_OUT_OPEN: {
        char dir[1024];
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_UNPACK_OUT, dir, sizeof(dir));
        open_folder_in_explorer(dir);
        return;
    }
    case IDC_T3_BTN_FW_UNPACK: {
        char pkg[1024], outDir[1024];
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_FW_PKG, pkg, sizeof(pkg));
        get_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_UNPACK_OUT, outDir, sizeof(outDir));
        int grid = (SendMessageW(GetDlgItem(g_app.hPanels[3], IDC_T3_CHK_LENS_GRID), BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0;
        if (nkn_build_fw_unpack(bin, pkg, outDir, grid, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Select a Nikon firmware or lens MLZ/LENSFF .bin file first.");
        }
        return;
    }

    /* -------- Tab 4: Live Camera (z8 cam) -------- */
    case IDC_T4_BTN_STATUS:
    case IDC_T4_BTN_AF: {
        char trans[32], addr[128];
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_PTPIP, addr, sizeof(addr));
        if (id == IDC_T4_BTN_STATUS) {
            err = nkn_build_z8_cam_status(bin, trans, addr, &batch);
        } else {
            err = nkn_build_z8_cam_af(bin, trans, addr, &batch);
        }
        if (err == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        else show_error_box("Check transport and nknopen.exe path.");
        return;
    }

    case IDC_T4_BTN_APPLY: {
        char trans[32], addr[128];
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_PTPIP, addr, sizeof(addr));
        LRESULT vrSel = SendMessageW(GetDlgItem(g_app.hPanels[4], IDC_T4_CMB_VR), CB_GETCURSEL, 0, 0);
        LRESULT afSel = SendMessageW(GetDlgItem(g_app.hPanels[4], IDC_T4_CMB_AF_MODE), CB_GETCURSEL, 0, 0);
        LRESULT drSel = SendMessageW(GetDlgItem(g_app.hPanels[4], IDC_T4_CMB_DRIVE), CB_GETCURSEL, 0, 0);
        const char *vrVal = (vrSel >= 1 && vrSel <= NKN_CAM_VR_COUNT) ? NKN_CAM_VRS[vrSel - 1] : NULL;
        const char *afVal = (afSel >= 1 && afSel <= NKN_CAM_AF_MODE_COUNT) ? NKN_CAM_AF_MODES[afSel - 1] : NULL;
        const char *drVal = (drSel >= 1 && drSel <= NKN_CAM_DRIVE_COUNT) ? NKN_CAM_DRIVES[drSel - 1] : NULL;
        err = nkn_build_z8_cam_set_vr(bin, trans, addr, vrVal, afVal, drVal, &batch);
        if (err == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        else show_error_box(tr("gui.cam.msg_no_settings", "Select at least one setting to apply."));
        return;
    }

    case IDC_T4_BTN_SHOOT: {
        char trans[32], addr[128];
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_PTPIP, addr, sizeof(addr));
        LRESULT mSel = SendMessageW(GetDlgItem(g_app.hPanels[4], IDC_T4_CMB_MEDIA), CB_GETCURSEL, 0, 0);
        const char *media = (mSel >= 0 && mSel < NKN_CAM_MEDIA_COUNT) ? NKN_CAM_MEDIAS[mSel] : "card";
        int withAf = (IsDlgButtonChecked(g_app.hPanels[4], IDC_T4_CHK_AF) == BST_CHECKED) ? 1 : 0;
        if (nkn_build_z8_cam_shoot(bin, trans, addr, media, withAf, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Check transport and nknopen.exe path.");
        }
        return;
    }

    case IDC_T4_BTN_BURST: {
        char trans[32], addr[128];
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_PTPIP, addr, sizeof(addr));
        LRESULT mSel = SendMessageW(GetDlgItem(g_app.hPanels[4], IDC_T4_CMB_MEDIA), CB_GETCURSEL, 0, 0);
        LRESULT dSel = SendMessageW(GetDlgItem(g_app.hPanels[4], IDC_T4_CMB_BURST_DRIVE), CB_GETCURSEL, 0, 0);
        LRESULT tSel = SendMessageW(GetDlgItem(g_app.hPanels[4], IDC_T4_CMB_BURST_DUR), CB_GETCURSEL, 0, 0);
        const char *media = (mSel >= 0 && mSel < NKN_CAM_MEDIA_COUNT) ? NKN_CAM_MEDIAS[mSel] : "card";
        const char *drive = (dSel >= 0 && dSel < NKN_CAM_BURST_DRIVE_COUNT) ? NKN_CAM_BURST_DRIVES[dSel] : "CH";
        unsigned int durMs = (tSel >= 0 && tSel < NKN_CAM_BURST_DUR_COUNT) ? NKN_CAM_BURST_DURS_MS[tSel] : 1000u;
        if (nkn_build_z8_cam_burst(bin, trans, addr, drive, durMs, media, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box(tr("gui.cam.msg_bad_duration", "Burst duration must be between 100 and 30000 ms."));
        }
        return;
    }

    case IDC_T4_BTN_LV_BROWSE: {
        char picked[1024];
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_LV_PATH, picked, sizeof(picked));
        if (browse_save_file(g_app.hMain,
                             L"JPEG Image (*.jpg)\0*.jpg\0All Files (*.*)\0*.*\0",
                             L"jpg", picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_LV_PATH, picked);
        }
        return;
    }

    case IDC_T4_BTN_LV_GRAB: {
        char trans[32], addr[128], framePath[1024];
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_PTPIP, addr, sizeof(addr));
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_LV_PATH, framePath, sizeof(framePath));
        if (nkn_build_z8_cam_liveview(bin, trans, addr, framePath, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Specify a LiveView output .jpg path first.");
        }
        return;
    }

    case IDC_T4_BTN_LV_OPEN: {
        char framePath[1024];
        get_ctrl_u8(g_app.hPanels[4], IDC_T4_EDT_LV_PATH, framePath, sizeof(framePath));
        if (file_exists_u8(framePath)) {
            wchar_t wpath[1024];
            utf8_to_wide_buf(framePath, wpath, 1024);
            ShellExecuteW(g_app.hMain, L"open", wpath, NULL, NULL, SW_SHOWNORMAL);
        } else {
            char *lastSep = strrchr(framePath, '\\');
            if (!lastSep) lastSep = strrchr(framePath, '/');
            if (lastSep) {
                *lastSep = '\0';
                open_folder_in_explorer(framePath);
            } else {
                show_error_box("Grab a LiveView frame first.");
            }
        }
        return;
    }

    /* -------- Tab 5: FW Patcher (ml_stub official Z8 v3.12 .bin) -------- */
    case IDC_T5_BTN_IN_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"Nikon Z8 Firmware (*.bin;*.BIN)\0*.bin;*.BIN\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_IN, picked);
        }
        return;
    }
    case IDC_T5_BTN_STUB_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"ml_stub Binary (*.bin;*.BIN)\0*.bin;*.BIN\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_STUB, picked);
        }
        return;
    }
    case IDC_T5_BTN_MANIFEST_BROWSE: {
        char picked[1024];
        if (browse_open_file(g_app.hMain,
                             L"ml_stub Manifest (*.txt;*.TXT)\0*.txt;*.TXT\0All Files (*.*)\0*.*\0",
                             picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_MANIFEST, picked);
        }
        return;
    }
    case IDC_T5_BTN_OUT_BROWSE: {
        char picked[1024];
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_OUT, picked, sizeof(picked));
        if (browse_save_file(g_app.hMain,
                             L"Patched Firmware (*.bin)\0*.bin\0All Files (*.*)\0*.*\0",
                             L"bin", picked, sizeof(picked))) {
            set_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_OUT, picked);
        }
        return;
    }
    case IDC_T5_BTN_INSPECT: {
        char inP[1024], stubP[1024], manP[1024];
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_IN, inP, sizeof(inP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_STUB, stubP, sizeof(stubP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_MANIFEST, manP, sizeof(manP));
        if (nkn_build_z8_inspect_bin(bin, inP, stubP, manP, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Select official Z_8_0312.bin first.");
        }
        return;
    }
    case IDC_T5_BTN_PATCH: {
        char inP[1024], stubP[1024], manP[1024], outP[1024], ver[32], tag[16];
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_IN, inP, sizeof(inP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_STUB, stubP, sizeof(stubP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_MANIFEST, manP, sizeof(manP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_OUT, outP, sizeof(outP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_VER, ver, sizeof(ver));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_TAG, tag, sizeof(tag));
        int keepV = (IsDlgButtonChecked(g_app.hPanels[5], IDC_T5_CHK_KEEP_VER) == BST_CHECKED) ? 1 : 0;
        int upg = (IsDlgButtonChecked(g_app.hPanels[5], IDC_T5_CHK_UPGRADE) == BST_CHECKED) ? 1 : 0;
        if (nkn_build_z8_patch_bin(bin, inP, stubP, manP, outP, ver, tag, keepV, upg, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Specify distinct Official .bin, Output .bin, ml_stub.bin/ml_stub.txt, and target Version.");
        }
        return;
    }
    case IDC_T5_BTN_VERIFY: {
        char inP[1024], stubP[1024], manP[1024], outP[1024];
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_IN, inP, sizeof(inP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_STUB, stubP, sizeof(stubP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_MANIFEST, manP, sizeof(manP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_OUT, outP, sizeof(outP));
        if (nkn_build_z8_verify_bin(bin, inP, outP, stubP, manP, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Specify Output/Patched .bin path to verify.");
        }
        return;
    }
    case IDC_T5_BTN_REVERT: {
        char inP[1024], outP[1024], ver[32], tag[16], confirm[64], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_IN, inP, sizeof(inP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_OUT, outP, sizeof(outP));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_VER, ver, sizeof(ver));
        get_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_TAG, tag, sizeof(tag));
        int keepV = (IsDlgButtonChecked(g_app.hPanels[5], IDC_T5_CHK_KEEP_VER) == BST_CHECKED) ? 1 : 0;
        const char *effTag = tag[0] ? tag : "s0";
        if (nkn_build_z8_revert_bin(bin, inP, outP, ver, effTag, keepV, "YES", &previewBatch) != NKN_OK) {
            show_error_box("Specify distinct Input .bin and Output stock-revert .bin paths.");
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        if (!show_yes_confirm_dialog("Generate 100% stock Z 8 v3.12 revert package (restores stock hook and zeroes Cave #0).",
                                     preview, confirm, sizeof(confirm))) return;
        if (nkn_build_z8_revert_bin(bin, inP, outP, ver, effTag, keepV, confirm, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        }
        return;
    }

    /* -------- Tab 6: Lens Debug & Guarded AF-Servo Bench (Gate 6G-3) -------- */
    case IDC_T6_BTN_DUMP_BROWSE: {
        char dir[1024];
        if (browse_folder(g_app.hMain, dir, sizeof(dir))) {
            set_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_DUMP, dir);
        }
        return;
    }
    case IDC_T6_BTN_DUMP_CLEAR:
        set_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_DUMP, "");
        return;

    case IDC_T6_BTN_INFO:
    case IDC_T6_BTN_TELEMETRY:
    case IDC_T6_BTN_PDAF:
    case IDC_T6_BTN_OPTICAL:
    case IDC_T6_BTN_ADAPTER:
    case IDC_T6_BTN_MOUNT_LOG:
    case IDC_T6_BTN_SERVO_READ: {
        char trans[32], addr[128], dumpDir[1024];
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_PTPIP, addr, sizeof(addr));
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_DUMP, dumpDir, sizeof(dumpDir));
        const char *sub = "info";
        const char *extra = "";
        if (id == IDC_T6_BTN_TELEMETRY) { sub = "telemetry"; extra = "--no-heatmap"; }
        else if (id == IDC_T6_BTN_PDAF) { sub = "pdaf"; }
        else if (id == IDC_T6_BTN_OPTICAL) { sub = "optical"; extra = "--bayer"; }
        else if (id == IDC_T6_BTN_ADAPTER) { sub = "adapter"; extra = "--check-s4"; }
        else if (id == IDC_T6_BTN_MOUNT_LOG) { sub = "mount-log"; }
        else if (id == IDC_T6_BTN_SERVO_READ) { sub = "servo-read"; extra = "--all"; }
        if (nkn_build_z8_lens_readonly(bin, trans, addr, dumpDir, sub, extra, &batch) == NKN_OK) {
            start_batch(&batch, POST_ACTION_NONE);
        } else {
            show_error_box("Check transport or dump directory.");
        }
        return;
    }

    case IDC_T6_BTN_SERVO_STEP:
    case IDC_T6_BTN_SERVO_SWEEP: {
        char trans[32], addr[128], dumpDir[1024], stepStr[32], cntStr[32], confirm[64], preview[NKN_MAX_CMDLINE];
        NknCommandBatch previewBatch;
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_CMB_TRANSPORT, trans, sizeof(trans));
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_PTPIP, addr, sizeof(addr));
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_DUMP, dumpDir, sizeof(dumpDir));
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_STEP, stepStr, sizeof(stepStr));
        get_ctrl_u8(g_app.hPanels[6], IDC_T6_EDT_COUNT, cntStr, sizeof(cntStr));
        LRESULT dirSel = SendMessageW(GetDlgItem(g_app.hPanels[6], IDC_T6_CMB_DIR), CB_GETCURSEL, 0, 0);
        const char *dir = (dirSel >= 0 && dirSel < NKN_LENS_DIR_COUNT) ? NKN_LENS_DIRS[dirSel] : "near";
        unsigned int step = (unsigned int)strtoul(stepStr, NULL, 10);
        unsigned int cnt = (unsigned int)strtoul(cntStr, NULL, 10);
        int bidir = (IsDlgButtonChecked(g_app.hPanels[6], IDC_T6_CHK_BIDIR) == BST_CHECKED) ? 1 : 0;
        int dryRun = (IsDlgButtonChecked(g_app.hPanels[6], IDC_T6_CHK_DRYRUN) == BST_CHECKED) ? 1 : 0;
        int unlocked = (IsDlgButtonChecked(g_app.hPanels[6], IDC_T6_CHK_DEV_UNLOCK) == BST_CHECKED) ? 1 : 0;

        if (id == IDC_T6_BTN_SERVO_STEP) {
            err = nkn_build_z8_lens_servo_step(bin, trans, addr, dumpDir, dir, step, dryRun, unlocked, "YES", &previewBatch);
        } else {
            err = nkn_build_z8_lens_servo_sweep(bin, trans, addr, dumpDir, dir, step, cnt, bidir, dryRun, unlocked, "YES", &previewBatch);
        }
        if (err != NKN_OK) {
            show_error_box("Check Step (1..2000), Count (1..50), and Gate 6G-3 Developer Unlock (live USB only; Dump Dir requires Dry-Run).");
            return;
        }
        if (dryRun) {
            start_batch(&previewBatch, POST_ACTION_NONE);
            return;
        }
        nkn_format_win_cmdline(&previewBatch.steps[0], preview, sizeof(preview));
        if (!show_yes_confirm_dialog("Gate 6G-3 Developer Bench Actuation: Drive focus motor via stock PTP 0x9204 MfDrive (zero SNOR/flash writes).",
                                     preview, confirm, sizeof(confirm))) return;
        if (id == IDC_T6_BTN_SERVO_STEP) {
            err = nkn_build_z8_lens_servo_step(bin, trans, addr, dumpDir, dir, step, 0, unlocked, confirm, &batch);
        } else {
            err = nkn_build_z8_lens_servo_sweep(bin, trans, addr, dumpDir, dir, step, cnt, bidir, 0, unlocked, confirm, &batch);
        }
        if (err == NKN_OK) start_batch(&batch, POST_ACTION_NONE);
        return;
    }

    default:
        break;
    }
}

/* ==================== UI Creation & Compact Layout ==================== */

static HWND mk_ctrl(HWND parent, DWORD exStyle, const wchar_t *cls, DWORD style,
                    int x, int y, int w, int h, int id) {
    HWND ctrl = CreateWindowExW(exStyle, cls, L"", WS_CHILD | WS_VISIBLE | style,
                                sx(x), sx(y), sx(w), sx(h),
                                parent, (HMENU)(INT_PTR)id, g_app.hInst, NULL);
    if (ctrl && g_app.hUiFont) {
        SendMessageW(ctrl, WM_SETFONT, (WPARAM)g_app.hUiFont, FALSE);
    }
    return ctrl;
}

static void mk_divider(HWND parent, int y, int id) {
    mk_ctrl(parent, 0, L"STATIC", SS_ETCHEDHORZ, 12, y, 896, 2, id);
}

static void populate_models_combo(HWND hCombo) {
    for (size_t i = 0; i < NKN_MODEL_COUNT; i++) {
        add_unique_combo_item(hCombo, NKN_MODELS[i]);
    }
    SendMessageW(hCombo, CB_SETCURSEL, 0, 0);
}

static void build_tab0_ptp(HWND p) {
    /* Row 1: Transport + PTP/IP + Detect + Summary */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 16, 76, 20, IDC_T0_LBL_TRANSPORT);
    HWND hTr = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                       94, 12, 92, 120, IDC_T0_CMB_TRANSPORT);
    for (size_t i = 0; i < NKN_TRANSPORT_COUNT; i++) {
        add_unique_combo_item(hTr, NKN_TRANSPORTS[i]);
    }
    SendMessageW(hTr, CB_SETCURSEL, 0, 0);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 198, 16, 72, 20, IDC_T0_LBL_PTPIP);
    HWND hAddr = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         274, 12, 174, 24, IDC_T0_EDT_PTPIP);
    set_cue_u8(hAddr, "192.168.1.1:15740");
    EnableWindow(hAddr, FALSE);

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 462, 10, 152, 26, IDC_T0_BTN_DEVICES);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 622, 10, 160, 26, IDC_T0_BTN_SUMMARY);

    mk_divider(p, 44, IDC_T0_SEP1);

    /* Row 2a: Backup Folder + Browse + Open Folder */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 56, 76, 20, IDC_T0_LBL_CAL_DIR);
    HWND hCalDir = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                           94, 52, 578, 24, IDC_T0_EDT_CAL_DIR);
    set_cue_u8(hCalDir, "C:\\nknopen-cal-backup");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 680, 51, 86, 26, IDC_T0_BTN_CAL_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 774, 51, 124, 26, IDC_T0_BTN_CAL_OPEN);

    /* Row 2b: Backup Cal + Full Backup (Cal+Mem) scope & button */
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 94, 84, 146, 26, IDC_T0_BTN_CAL_BACKUP);
    mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
            250, 85, 232, 140, IDC_T0_CMB_FULL_SCOPE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 490, 84, 224, 26, IDC_T0_BTN_FULL_BACKUP);

    mk_divider(p, 120, IDC_T0_SEP2);

    /* Row 3 & 4: Error Log, Sync Time, JP/CN Region Switch, Menu Reset */
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 14, 130, 208, 26, IDC_T0_BTN_ERRLOG);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 230, 130, 168, 26, IDC_T0_BTN_TIMESYNC);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 410, 134, 54, 20, IDC_T0_LBL_REGION);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 468, 130, 100, 26, IDC_T0_BTN_REGION_READ);
    HWND hReg = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                        576, 131, 56, 100, IDC_T0_CMB_REGION);
    for (size_t i = 0; i < NKN_PUBLIC_REGION_COUNT; i++) {
        add_unique_combo_item(hReg, NKN_PUBLIC_REGIONS[i]);
    }
    SendMessageW(hReg, CB_SETCURSEL, 0, 0); /* JP */
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 640, 131, 106, 24, IDC_T0_CHK_REGION_WIFI);
    CheckDlgButton(p, IDC_T0_CHK_REGION_WIFI, BST_CHECKED);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 752, 130, 146, 26, IDC_T0_BTN_REGION_SET);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 170, 76, 20, IDC_T0_LBL_RESET);
    mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
            94, 166, 300, 160, IDC_T0_CMB_RESET);
    HWND hMask = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         404, 166, 86, 24, IDC_T0_EDT_Z8MASK);
    SetWindowTextW(hMask, L"0x0001");
    set_cue_u8(hMask, "0x0001");
    EnableWindow(hMask, FALSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 500, 165, 164, 26, IDC_T0_BTN_RESET);

    mk_divider(p, 200, IDC_T0_SEP3);

    /* Row 5 & 6: Z8 Cool-Idle USB Transfer-Priority & Live 4-Zone Thermal Readout */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 214, 76, 20, IDC_T0_LBL_USBPRIO);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 94, 210, 154, 26, IDC_T0_BTN_USBPRIO_STATUS);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 256, 210, 166, 26, IDC_T0_BTN_USBPRIO_TRANSFER);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 430, 210, 160, 26, IDC_T0_BTN_USBPRIO_SHOOTING);
    mk_ctrl(p, 0, L"STATIC", SS_CENTER | SS_CENTERIMAGE | WS_BORDER, 598, 211, 148, 24, IDC_T0_LBL_USBPRIO_MODE);
    mk_ctrl(p, 0, L"STATIC", SS_CENTER | SS_CENTERIMAGE | WS_BORDER, 752, 211, 146, 24, IDC_T0_LBL_USBPRIO_WARN);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 248, 76, 20, IDC_T0_LBL_THERMAL_CAP);
    HWND hTherm = mk_ctrl(p, 0, L"STATIC", SS_LEFT | SS_CENTERIMAGE | WS_BORDER,
                          94, 245, 804, 24, IDC_T0_LBL_THERMAL_VAL);
    if (hTherm && g_app.hMonoFont) {
        SendMessageW(hTherm, WM_SETFONT, (WPARAM)g_app.hMonoFont, FALSE);
    }
}

static void build_tab1_card(HWND p) {
    /* Row 1 & 2: Removable disks + Inspect / Fix MBR / Format */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 14, 92, 20, IDC_T1_LBL_DISK);
    HWND hDisk = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_VSCROLL | WS_TABSTOP,
                         110, 10, 466, 160, IDC_T1_CMB_DISK);
    add_unique_combo_item(hDisk, "\\\\.\\PhysicalDrive1");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 584, 9, 186, 26, IDC_T1_BTN_LIST_DISKS);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 778, 9, 120, 26, IDC_T1_BTN_PICK_IMG);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 46, 92, 20, IDC_T1_LBL_LABEL);
    HWND hLbl = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        110, 42, 104, 24, IDC_T1_EDT_LABEL);
    SetWindowTextW(hLbl, L"NKNREC");
    set_cue_u8(hLbl, "NKNREC");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 222, 41, 136, 26, IDC_T1_BTN_INSPECT);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 366, 41, 150, 26, IDC_T1_BTN_MBR);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 524, 41, 200, 26, IDC_T1_BTN_FORMAT);

    mk_divider(p, 74, IDC_T1_SEP1);

    /* Row 3: Card Root + Browse + Verify Card + One-Click Rescue */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 86, 92, 20, IDC_T1_LBL_MOUNT);
    HWND hMount = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                          110, 82, 150, 24, IDC_T1_EDT_MOUNT);
    SetWindowTextW(hMount, L"E:\\");
    set_cue_u8(hMount, "E:\\");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 268, 81, 82, 26, IDC_T1_BTN_MOUNT_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 358, 81, 140, 26, IDC_T1_BTN_VERIFY_CARD);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 506, 81, 196, 26, IDC_T1_BTN_ONECLICK);

    /* Row 4: Model + SAPP Payload + Stage SAPP */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 118, 48, 20, IDC_T1_LBL_MODEL);
    HWND hMod = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                        66, 114, 78, 160, IDC_T1_CMB_MODEL);
    populate_models_combo(hMod);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 152, 118, 86, 20, IDC_T1_LBL_PAYLOAD);
    HWND hPay = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        242, 114, 368, 24, IDC_T1_EDT_PAYLOAD);
    set_cue_u8(hPay, "builtin:Z8");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 618, 113, 82, 26, IDC_T1_BTN_PAYLOAD_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 708, 113, 190, 26, IDC_T1_BTN_STAGE);

    mk_divider(p, 146, IDC_T1_SEP2);

    /* Row 5: Offline Recovery Card (accepts unpacked EG or official Z_8_*.bin directly) */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 158, 92, 20, IDC_T1_LBL_EG);
    HWND hEg = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                       110, 154, 500, 24, IDC_T1_EDT_EG);
    set_cue_u8(hEg, "eg_stock.bin / Z_8_0312.bin");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 618, 153, 82, 26, IDC_T1_BTN_EG_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 708, 153, 190, 26, IDC_T1_BTN_PREP_OFFLINE);

    /* Row 6: Auto Backup (NKNBKP.TXT) */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 190, 92, 20, IDC_T1_LBL_AUTO_BKP);
    mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
            110, 186, 240, 160, IDC_T1_CMB_AUTO_BKP_SCOPE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 358, 185, 186, 26, IDC_T1_BTN_WRITE_NKNBKP);

    /* Row 7: Z 8 External Module (NKNMOD.BIN) Staging */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 222, 92, 20, IDC_T1_LBL_NKNMOD);
    HWND hNknMod = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                           110, 218, 500, 24, IDC_T1_EDT_NKNMOD);
    set_cue_u8(hNknMod, "nknmod\\NKNMOD.BIN");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 618, 217, 82, 26, IDC_T1_BTN_NKNMOD_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 708, 217, 190, 26, IDC_T1_BTN_STAGE_NKNMOD);

    /* Row 8: Wave-4 Suite (SUBJEYE.NKX + NKNEXT + Slot-5 Lockout Audit) */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 254, 92, 20, IDC_T1_LBL_WAVE4);
    HWND hBootOrd = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                            110, 250, 118, 140, IDC_T1_CMB_BOOT_ORDER);
    for (size_t i = 0; i < NKN_BOOT_ORDER_COUNT; i++) {
        add_unique_combo_item(hBootOrd, NKN_BOOT_ORDERS[i]);
    }
    SendMessageW(hBootOrd, CB_SETCURSEL, 0, 0);
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 236, 251, 152, 24, IDC_T1_CHK_INCLUDE_STUB);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 396, 249, 174, 26, IDC_T1_BTN_STAGE_WAVE4);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 578, 249, 174, 26, IDC_T1_BTN_AUDIT_Z8_CARD);
}

static void build_tab2_backup(HWND p) {
    /* Row 1: Serial Port + Scan + Connect & Probe */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 20, 92, 20, IDC_T2_LBL_PORT);
    HWND hPort = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_VSCROLL | WS_TABSTOP,
                         110, 16, 210, 180, IDC_T2_CMB_PORT);
    static const char *const DEF_PORTS[] = {
        "sim", "sim:Z8", "sim:Z9", "sim:Z6III", "sim:Zf",
        "sim:Z5II", "sim:Z50II", "sim:ZR", "auto", "COM3", "COM4", "COM5"
    };
    for (size_t i = 0; i < sizeof(DEF_PORTS) / sizeof(DEF_PORTS[0]); i++) {
        add_unique_combo_item(hPort, DEF_PORTS[i]);
    }
    SendMessageW(hPort, CB_SETCURSEL, 1, 0);

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 330, 14, 172, 28, IDC_T2_BTN_SCAN_PORTS);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 512, 14, 204, 28, IDC_T2_BTN_PROBE);

    mk_divider(p, 56, IDC_T2_SEP1);

    /* Row 2..4: Backup dir + skip checkboxes + Full Backup CTA */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 74, 92, 20, IDC_T2_LBL_DIR);
    HWND hDir = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        110, 70, 564, 24, IDC_T2_EDT_DIR);
    set_cue_u8(hDir, "C:\\nknopen-sapp-backup");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 682, 68, 92, 28, IDC_T2_BTN_DIR_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 782, 68, 126, 28, IDC_T2_BTN_DIR_OPEN);

    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 110, 108, 150, 24, IDC_T2_CHK_SKIP_NOR);
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 270, 108, 210, 24, IDC_T2_CHK_SKIP_PHYS);
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 490, 108, 220, 24, IDC_T2_CHK_SKIP_LOG);

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 110, 146, 280, 30, IDC_T2_BTN_BACKUP);
}

static void build_tab3_rescue(HWND p) {
    /* Row 1: Verify SAPP */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 18, 92, 20, IDC_T3_LBL_SAPP);
    HWND hSapp = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         110, 14, 520, 24, IDC_T3_EDT_SAPP);
    set_cue_u8(hSapp, "SAPPLED.BIN");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 638, 12, 86, 28, IDC_T3_BTN_SAPP_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 732, 12, 176, 28, IDC_T3_BTN_VERIFY_SAPP);

    /* Row 2: Verify EG */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 54, 54, 20, IDC_T3_LBL_MODEL);
    HWND hMod = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                        70, 50, 86, 160, IDC_T3_CMB_MODEL);
    populate_models_combo(hMod);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 166, 54, 84, 20, IDC_T3_LBL_EG);
    HWND hEg = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                       254, 50, 376, 24, IDC_T3_EDT_EG);
    set_cue_u8(hEg, "eg_stock.bin / Z_8_0312.bin");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 638, 48, 86, 28, IDC_T3_BTN_EG_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 732, 48, 176, 28, IDC_T3_BTN_VERIFY_EG);

    /* Row 3: Verify LI */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 90, 92, 20, IDC_T3_LBL_LI);
    HWND hLi = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                       110, 86, 520, 24, IDC_T3_EDT_LI);
    set_cue_u8(hLi, "li_nisi.bin / Z_8_0312.bin");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 638, 84, 86, 28, IDC_T3_BTN_LI_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 732, 84, 176, 28, IDC_T3_BTN_VERIFY_LI);

    mk_divider(p, 126, IDC_T3_SEP1);

    /* Row 4: Online flash-eg & card-recover (port synced with Tab 2) */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 146, 92, 20, IDC_T3_LBL_PORT);
    HWND hPort = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         110, 142, 180, 24, IDC_T3_EDT_PORT);
    SetWindowTextW(hPort, L"sim:Z8");
    set_cue_u8(hPort, "COM3 or sim:Z8");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 304, 140, 204, 30, IDC_T3_BTN_FLASH_EG);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 518, 140, 232, 30, IDC_T3_BTN_CARD_RECOVER);

    mk_divider(p, 178, IDC_T3_SEP2);

    /* Row 5: Offline FW / Lens MLZ & NikonF Unpacker */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 192, 92, 20, IDC_T3_LBL_FW_PKG);
    HWND hFwPkg = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                          110, 188, 396, 24, IDC_T3_EDT_FW_PKG);
    set_cue_u8(hFwPkg, "MLZ*.bin / fw*.bin / Z_8_0312.bin");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 514, 187, 82, 26, IDC_T3_BTN_FW_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 604, 189, 118, 22, IDC_T3_CHK_LENS_GRID);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 728, 187, 180, 26, IDC_T3_BTN_FW_UNPACK);

    /* Row 6: Unpack Output Directory */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 224, 92, 20, IDC_T3_LBL_UNPACK_OUT);
    HWND hUnpOut = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                           110, 220, 520, 24, IDC_T3_EDT_UNPACK_OUT);
    set_cue_u8(hUnpOut, "C:\\nknopen-unpacked");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 638, 219, 86, 26, IDC_T3_BTN_UNPACK_OUT_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 732, 219, 176, 26, IDC_T3_BTN_UNPACK_OUT_OPEN);
}

static void build_tab4_livecam(HWND p) {
    /* Row 1: Transport (default wpd) + PTP/IP + Refresh Status + AF Drive */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 16, 68, 20, IDC_T4_LBL_TRANSPORT);
    HWND hTr = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                       86, 12, 82, 120, IDC_T4_CMB_TRANSPORT);
    for (size_t i = 0; i < NKN_TRANSPORT_COUNT; i++) {
        add_unique_combo_item(hTr, NKN_TRANSPORTS[i]);
    }
    SendMessageW(hTr, CB_SETCURSEL, 0, 0); /* wpd */

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 178, 16, 52, 20, IDC_T4_LBL_PTPIP);
    HWND hAddr = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         234, 12, 166, 24, IDC_T4_EDT_PTPIP);
    set_cue_u8(hAddr, "192.168.1.1:15740");
    EnableWindow(hAddr, FALSE);

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 412, 10, 148, 28, IDC_T4_BTN_STATUS);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 570, 10, 132, 28, IDC_T4_BTN_AF);

    mk_divider(p, 46, IDC_T4_SEP1);

    /* Row 2: VR (Off/Normal/Sport) + AF Mode (AF-S/AF-C/MF) + Drive + Apply */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 62, 68, 20, IDC_T4_LBL_VR);
    HWND hVr = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                       86, 58, 104, 140, IDC_T4_CMB_VR);
    add_unique_combo_item(hVr, "(Keep)");
    for (size_t i = 0; i < NKN_CAM_VR_COUNT; i++) {
        add_unique_combo_item(hVr, NKN_CAM_VRS[i]);
    }
    SendMessageW(hVr, CB_SETCURSEL, 2, 0); /* normal */

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 200, 62, 68, 20, IDC_T4_LBL_AF_MODE);
    HWND hAf = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                       272, 58, 96, 140, IDC_T4_CMB_AF_MODE);
    add_unique_combo_item(hAf, "(Keep)");
    for (size_t i = 0; i < NKN_CAM_AF_MODE_COUNT; i++) {
        add_unique_combo_item(hAf, NKN_CAM_AF_MODES[i]);
    }
    SendMessageW(hAf, CB_SETCURSEL, 2, 0); /* af-c */

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 378, 62, 56, 20, IDC_T4_LBL_DRIVE);
    HWND hDr = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                       438, 58, 96, 180, IDC_T4_CMB_DRIVE);
    add_unique_combo_item(hDr, "(Keep)");
    for (size_t i = 0; i < NKN_CAM_DRIVE_COUNT; i++) {
        add_unique_combo_item(hDr, NKN_CAM_DRIVES[i]);
    }
    SendMessageW(hDr, CB_SETCURSEL, 0, 0); /* (Keep) */

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 548, 56, 136, 28, IDC_T4_BTN_APPLY);

    mk_divider(p, 94, IDC_T4_SEP2);

    /* Row 3: Media + AF checkbox + Single Shot + Burst Drive/Duration + Continuous Burst */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 110, 56, 20, IDC_T4_LBL_MEDIA);
    HWND hMed = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                        74, 106, 82, 100, IDC_T4_CMB_MEDIA);
    for (size_t i = 0; i < NKN_CAM_MEDIA_COUNT; i++) {
        add_unique_combo_item(hMed, NKN_CAM_MEDIAS[i]);
    }
    SendMessageW(hMed, CB_SETCURSEL, 0, 0); /* card */

    HWND hChkAf = mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP,
                          164, 108, 60, 24, IDC_T4_CHK_AF);
    CheckDlgButton(p, IDC_T4_CHK_AF, BST_CHECKED);
    (void)hChkAf;

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 228, 104, 126, 28, IDC_T4_BTN_SHOOT);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 366, 110, 48, 20, IDC_T4_LBL_BURST);
    HWND hBDr = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                        418, 106, 76, 160, IDC_T4_CMB_BURST_DRIVE);
    for (size_t i = 0; i < NKN_CAM_BURST_DRIVE_COUNT; i++) {
        add_unique_combo_item(hBDr, NKN_CAM_BURST_DRIVES[i]);
    }
    SendMessageW(hBDr, CB_SETCURSEL, 1, 0); /* CH */

    HWND hBDur = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                         502, 106, 92, 160, IDC_T4_CMB_BURST_DUR);
    for (size_t i = 0; i < NKN_CAM_BURST_DUR_COUNT; i++) {
        char durLbl[32];
        snprintf(durLbl, sizeof(durLbl), "%u ms", NKN_CAM_BURST_DURS_MS[i]);
        add_unique_combo_item(hBDur, durLbl);
    }
    SendMessageW(hBDur, CB_SETCURSEL, 1, 0); /* 1000 ms */

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 604, 104, 164, 28, IDC_T4_BTN_BURST);

    mk_divider(p, 142, IDC_T4_SEP3);

    /* Row 4: Grab LiveView Frame (.jpg) + Browse + Grab Frame + Open */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 158, 68, 20, IDC_T4_LBL_LV);
    HWND hLv = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                       86, 154, 476, 24, IDC_T4_EDT_LV_PATH);
    set_cue_u8(hLv, "C:\\Temp\\nknopen_liveview.jpg");
    {
        wchar_t wtmp[MAX_PATH] = {0};
        char tmpU8[512] = {0};
        char defLv[600] = {0};
        DWORD n = GetTempPathW(MAX_PATH, wtmp);
        if (n > 0 && n < MAX_PATH) {
            wide_to_utf8_buf(wtmp, tmpU8, sizeof(tmpU8));
            size_t tl = strlen(tmpU8);
            if (tl > 0 && (tmpU8[tl - 1] == '\\' || tmpU8[tl - 1] == '/')) {
                snprintf(defLv, sizeof(defLv), "%snknopen_liveview.jpg", tmpU8);
            } else {
                snprintf(defLv, sizeof(defLv), "%s\\nknopen_liveview.jpg", tmpU8);
            }
            set_text_u8(hLv, defLv);
        } else {
            set_text_u8(hLv, "nknopen_liveview.jpg");
        }
    }
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 570, 152, 82, 28, IDC_T4_BTN_LV_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 660, 152, 120, 28, IDC_T4_BTN_LV_GRAB);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 788, 152, 120, 28, IDC_T4_BTN_LV_OPEN);
}

static void build_tab5_patchbin(HWND p) {
    /* Row 1: Official Z_8_0312.bin + Browse + Inspect */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 16, 94, 20, IDC_T5_LBL_IN);
    HWND hIn = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                       112, 12, 514, 24, IDC_T5_EDT_IN);
    set_cue_u8(hIn, "Z_8_0312.bin");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 634, 11, 86, 26, IDC_T5_BTN_IN_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 728, 11, 174, 26, IDC_T5_BTN_INSPECT);

    /* Row 2: ml_stub.bin */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 48, 94, 20, IDC_T5_LBL_STUB);
    HWND hStub = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         112, 44, 514, 24, IDC_T5_EDT_STUB);
    set_cue_u8(hStub, "nknmod\\ml_stub.bin");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 634, 43, 86, 26, IDC_T5_BTN_STUB_BROWSE);

    /* Row 3: ml_stub.txt manifest */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 80, 94, 20, IDC_T5_LBL_MANIFEST);
    HWND hMan = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        112, 76, 514, 24, IDC_T5_EDT_MANIFEST);
    set_cue_u8(hMan, "nknmod\\ml_stub.txt");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 634, 75, 86, 26, IDC_T5_BTN_MANIFEST_BROWSE);

    /* Row 4: Output .bin */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 112, 94, 20, IDC_T5_LBL_OUT);
    HWND hOut = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        112, 108, 514, 24, IDC_T5_EDT_OUT);
    set_cue_u8(hOut, "Z_8_0313.bin");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 634, 107, 110, 26, IDC_T5_BTN_OUT_BROWSE);

    /* Row 5: Version / Tag / Keep / Upgrade */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 146, 94, 20, IDC_T5_LBL_VER);
    HWND hVer = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        112, 142, 74, 24, IDC_T5_EDT_VER);
    SetWindowTextW(hVer, L"03.13");
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 198, 146, 36, 20, IDC_T5_LBL_TAG);
    HWND hTag = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        238, 142, 54, 24, IDC_T5_EDT_TAG);
    SetWindowTextW(hTag, L"m0");
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 308, 143, 150, 24, IDC_T5_CHK_KEEP_VER);
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 468, 143, 190, 24, IDC_T5_CHK_UPGRADE);

    mk_divider(p, 176, IDC_T5_SEP1);

    /* Row 6: Actions */
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 112, 186, 178, 28, IDC_T5_BTN_PATCH);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 300, 186, 178, 28, IDC_T5_BTN_VERIFY);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 488, 186, 178, 28, IDC_T5_BTN_REVERT);

    /* Row 7: Safety Notice */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 224, 888, 46, IDC_T5_LBL_NOTICE);
}

static void update_tab6_servo_gate(HWND p6) {
    int unlocked = (IsDlgButtonChecked(p6, IDC_T6_CHK_DEV_UNLOCK) == BST_CHECKED) ? 1 : 0;
    int dry = (IsDlgButtonChecked(p6, IDC_T6_CHK_DRYRUN) == BST_CHECKED) ? 1 : 0;
    BOOL en = (unlocked || dry) ? TRUE : FALSE;
    EnableWindow(GetDlgItem(p6, IDC_T6_CMB_DIR), en);
    EnableWindow(GetDlgItem(p6, IDC_T6_EDT_STEP), en);
    EnableWindow(GetDlgItem(p6, IDC_T6_EDT_COUNT), en);
    EnableWindow(GetDlgItem(p6, IDC_T6_CHK_BIDIR), en);
    EnableWindow(GetDlgItem(p6, IDC_T6_BTN_SERVO_STEP), en);
    EnableWindow(GetDlgItem(p6, IDC_T6_BTN_SERVO_SWEEP), en);
}

static void build_tab6_lens(HWND p) {
    /* Row 1: Transport + PTP/IP + optional Dump Dir */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 16, 64, 20, IDC_T6_LBL_TRANSPORT);
    HWND hTr = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                       82, 12, 76, 120, IDC_T6_CMB_TRANSPORT);
    for (size_t i = 0; i < NKN_TRANSPORT_COUNT; i++) {
        add_unique_combo_item(hTr, NKN_TRANSPORTS[i]);
    }
    SendMessageW(hTr, CB_SETCURSEL, 0, 0);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 166, 16, 48, 20, IDC_T6_LBL_PTPIP);
    HWND hAddr = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         218, 12, 136, 24, IDC_T6_EDT_PTPIP);
    set_cue_u8(hAddr, "192.168.1.1:15740");
    EnableWindow(hAddr, FALSE);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 364, 16, 62, 20, IDC_T6_LBL_DUMP);
    HWND hDump = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         430, 12, 276, 24, IDC_T6_EDT_DUMP);
    set_cue_u8(hDump, "(live USB) or offline Z8 dump dir");
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 714, 11, 86, 26, IDC_T6_BTN_DUMP_BROWSE);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 808, 11, 94, 26, IDC_T6_BTN_DUMP_CLEAR);

    mk_divider(p, 46, IDC_T6_SEP1);

    /* Row 2: Read-Only Telemetry Suite */
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 14, 56, 118, 28, IDC_T6_BTN_INFO);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 140, 56, 122, 28, IDC_T6_BTN_TELEMETRY);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 270, 56, 118, 28, IDC_T6_BTN_PDAF);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 396, 56, 116, 28, IDC_T6_BTN_OPTICAL);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 520, 56, 118, 28, IDC_T6_BTN_ADAPTER);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 646, 56, 122, 28, IDC_T6_BTN_MOUNT_LOG);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 776, 56, 126, 28, IDC_T6_BTN_SERVO_READ);

    mk_divider(p, 96, IDC_T6_SEP2);

    /* Row 3 & 4: Gate 6G-3 Developer Unlock + Safety Warning */
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 14, 106, 560, 24, IDC_T6_CHK_DEV_UNLOCK);
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 134, 888, 40, IDC_T6_LBL_SERVO_WARN);

    /* Row 5: Guarded AF-Servo Bench Controls (default disabled until unlocked or dry-run) */
    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 14, 186, 32, 20, IDC_T6_LBL_DIR);
    HWND hDir = mk_ctrl(p, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                        50, 182, 74, 100, IDC_T6_CMB_DIR);
    for (size_t i = 0; i < NKN_LENS_DIR_COUNT; i++) {
        add_unique_combo_item(hDir, NKN_LENS_DIRS[i]);
    }
    SendMessageW(hDir, CB_SETCURSEL, 0, 0);

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 134, 186, 36, 20, IDC_T6_LBL_STEP);
    HWND hStep = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                         174, 182, 58, 24, IDC_T6_EDT_STEP);
    SetWindowTextW(hStep, L"50");

    mk_ctrl(p, 0, L"STATIC", SS_LEFT, 242, 186, 44, 20, IDC_T6_LBL_COUNT);
    HWND hCnt = mk_ctrl(p, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP,
                        290, 182, 48, 24, IDC_T6_EDT_COUNT);
    SetWindowTextW(hCnt, L"5");

    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 348, 183, 120, 24, IDC_T6_CHK_BIDIR);
    CheckDlgButton(p, IDC_T6_CHK_BIDIR, BST_CHECKED);
    mk_ctrl(p, 0, L"BUTTON", BS_AUTOCHECKBOX | WS_TABSTOP, 474, 183, 104, 24, IDC_T6_CHK_DRYRUN);

    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 586, 180, 148, 28, IDC_T6_BTN_SERVO_STEP);
    mk_ctrl(p, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 744, 180, 158, 28, IDC_T6_BTN_SERVO_SWEEP);

    update_tab6_servo_gate(p);
}

static void layout_main_window(int cw, int ch) {
    int margin = sx(12);
    int topY = sx(10);
    int rowH = sx(26);
    int brandSz = sx(26);

    int statusW = sx(74);
    int langCmbW = sx(88);
    int langLblW = sx(68);
    int selfBtnW = sx(94);
    int brwBtnW = sx(78);
    int cliLblW = sx(30);

    int rightX = cw - margin;
    int statusX = rightX - statusW;
    int langCmbX = statusX - sx(8) - langCmbW;
    int langLblX = langCmbX - sx(4) - langLblW;
    int selfBtnX = langLblX - sx(10) - selfBtnW;
    int brwBtnX = selfBtnX - sx(6) - brwBtnW;
    int cliLblX = margin + brandSz + sx(8);
    int cliEdtX = cliLblX + cliLblW + sx(4);
    int cliEdtW = brwBtnX - sx(6) - cliEdtX;
    if (cliEdtW < sx(120)) cliEdtW = sx(120);

    MoveWindow(GetDlgItem(g_app.hMain, IDC_BRAND_MARK), margin, topY, brandSz, brandSz, TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_LBL_CLI), cliLblX, topY + sx(4), cliLblW, sx(20), TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_EDT_CLI), cliEdtX, topY, cliEdtW, rowH, TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_BTN_CLI_BROWSE), brwBtnX, topY, brwBtnW, rowH, TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_BTN_SELFTEST), selfBtnX, topY, selfBtnW, rowH, TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_LBL_LANG), langLblX, topY + sx(4), langLblW, sx(20), TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_CMB_LANG), langCmbX, topY, langCmbW, sx(180), TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_LBL_STATUS), statusX, topY + sx(4), statusW, sx(20), TRUE);

    int tabY = sx(44);
    int tabH = sx(320);
    int tabW = cw - 2 * margin;
    MoveWindow(g_app.hTab, margin, tabY, tabW, tabH, TRUE);

    RECT rcTab = {margin, tabY, margin + tabW, tabY + tabH};
    TabCtrl_AdjustRect(g_app.hTab, FALSE, &rcTab);
    for (int i = 0; i < NKN_TAB_COUNT; i++) {
        if (g_app.hPanels[i]) {
            MoveWindow(g_app.hPanels[i],
                       rcTab.left, rcTab.top,
                       rcTab.right - rcTab.left,
                       rcTab.bottom - rcTab.top, TRUE);
        }
    }

    int logBarY = tabY + tabH + sx(8);
    int logBtnW = sx(94);
    int clearX = cw - margin - logBtnW;
    int copyX = clearX - sx(6) - logBtnW;
    int stopX = copyX - sx(6) - logBtnW;

    MoveWindow(GetDlgItem(g_app.hMain, IDC_LBL_LOG), margin, logBarY + sx(4), sx(220), sx(20), TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_BTN_STOP), stopX, logBarY, logBtnW, rowH, TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_BTN_COPY_LOG), copyX, logBarY, logBtnW, rowH, TRUE);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_BTN_CLEAR_LOG), clearX, logBarY, logBtnW, rowH, TRUE);

    int logY = logBarY + rowH + sx(6);
    int logH = ch - logY - margin;
    if (logH < sx(100)) logH = sx(100);
    MoveWindow(GetDlgItem(g_app.hMain, IDC_EDT_LOG), margin, logY, cw - 2 * margin, logH, TRUE);
}

static LRESULT CALLBACK TabPanelProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN: {
        HDC hdc = (HDC)wParam;
        HWND hCtl = (HWND)lParam;
        int cid = hCtl ? GetDlgCtrlID(hCtl) : 0;
        SetBkMode(hdc, TRANSPARENT);
        if (msg == WM_CTLCOLORSTATIC && g_app.lastUsbPrio.parsed) {
            if (cid == IDC_T0_LBL_USBPRIO_MODE) {
                if (strcmp(g_app.lastUsbPrio.mode, "transfer") == 0) {
                    SetTextColor(hdc, RGB(0x0F, 0x7A, 0x3A));
                } else if (strcmp(g_app.lastUsbPrio.mode, "sensor-off") == 0) {
                    SetTextColor(hdc, RGB(0x16, 0x5B, 0xA8));
                } else if (strcmp(g_app.lastUsbPrio.mode, "shooting") == 0) {
                    SetTextColor(hdc, RGB(0xB8, 0x5C, 0x00));
                }
            } else if (cid == IDC_T0_LBL_USBPRIO_WARN) {
                if (g_app.lastUsbPrio.severity == 3) {
                    SetTextColor(hdc, RGB(0xC6, 0x1F, 0x1F));
                } else if (g_app.lastUsbPrio.severity == 2) {
                    SetTextColor(hdc, RGB(0xB8, 0x5C, 0x00));
                } else if (g_app.lastUsbPrio.severity == 1) {
                    SetTextColor(hdc, RGB(0x0F, 0x7A, 0x3A));
                }
            }
        }
        return (LRESULT)g_app.hPanelBrush;
    }
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == IDC_T0_CMB_TRANSPORT && code == CBN_SELCHANGE) {
            LRESULT sel = SendMessageW((HWND)lParam, CB_GETCURSEL, 0, 0);
            int isPtpip = (sel >= 0 && sel < NKN_TRANSPORT_COUNT &&
                           strcmp(NKN_TRANSPORTS[sel], "ptpip") == 0);
            EnableWindow(GetDlgItem(hwnd, IDC_T0_EDT_PTPIP), isPtpip ? TRUE : FALSE);
            return 0;
        }
        if (id == IDC_T4_CMB_TRANSPORT && code == CBN_SELCHANGE) {
            LRESULT sel = SendMessageW((HWND)lParam, CB_GETCURSEL, 0, 0);
            int isPtpip = (sel >= 0 && sel < NKN_TRANSPORT_COUNT &&
                           strcmp(NKN_TRANSPORTS[sel], "ptpip") == 0);
            EnableWindow(GetDlgItem(hwnd, IDC_T4_EDT_PTPIP), isPtpip ? TRUE : FALSE);
            return 0;
        }
        if (id == IDC_T6_CMB_TRANSPORT && code == CBN_SELCHANGE) {
            LRESULT sel = SendMessageW((HWND)lParam, CB_GETCURSEL, 0, 0);
            int isPtpip = (sel >= 0 && sel < NKN_TRANSPORT_COUNT &&
                           strcmp(NKN_TRANSPORTS[sel], "ptpip") == 0);
            EnableWindow(GetDlgItem(hwnd, IDC_T6_EDT_PTPIP), isPtpip ? TRUE : FALSE);
            return 0;
        }
        if (id == IDC_T5_CHK_KEEP_VER && code == BN_CLICKED) {
            int keepV = (IsDlgButtonChecked(hwnd, IDC_T5_CHK_KEEP_VER) == BST_CHECKED) ? 1 : 0;
            EnableWindow(GetDlgItem(hwnd, IDC_T5_EDT_VER), keepV ? FALSE : TRUE);
            return 0;
        }
        if ((id == IDC_T6_CHK_DEV_UNLOCK || id == IDC_T6_CHK_DRYRUN) && code == BN_CLICKED) {
            update_tab6_servo_gate(hwnd);
            return 0;
        }
        if (id == IDC_T0_CMB_RESET && code == CBN_SELCHANGE) {
            LRESULT sel = SendMessageW((HWND)lParam, CB_GETCURSEL, 0, 0);
            int isZ8 = (sel >= 0 && sel < NKN_RESET_KIND_COUNT &&
                        strcmp(NKN_RESET_KINDS[sel].kind, "Z8NvramMask") == 0);
            EnableWindow(GetDlgItem(hwnd, IDC_T0_EDT_Z8MASK), isZ8 ? TRUE : FALSE);
            return 0;
        }
        if (id == IDC_T1_CMB_MODEL && code == CBN_SELCHANGE) {
            char model[32], cur[1024], builtinSpec[64];
            get_ctrl_u8(hwnd, IDC_T1_CMB_MODEL, model, sizeof(model));
            get_ctrl_u8(hwnd, IDC_T1_EDT_PAYLOAD, cur, sizeof(cur));
            if (cur[0] == '\0' || strncmp(cur, "builtin:", 8) == 0 || strstr(cur, "SAPPLED.BIN") != NULL) {
                snprintf(builtinSpec, sizeof(builtinSpec), "builtin:%s", model[0] ? model : "Z8");
                set_ctrl_u8(hwnd, IDC_T1_EDT_PAYLOAD, builtinSpec);
            }
            return 0;
        }
        if (id == IDC_T3_CMB_MODEL && code == CBN_SELCHANGE) {
            char model[32], cur[1024], builtinSpec[64];
            get_ctrl_u8(hwnd, IDC_T3_CMB_MODEL, model, sizeof(model));
            get_ctrl_u8(hwnd, IDC_T3_EDT_SAPP, cur, sizeof(cur));
            if (cur[0] == '\0' || strncmp(cur, "builtin:", 8) == 0 || strstr(cur, "SAPPLED.BIN") != NULL) {
                snprintf(builtinSpec, sizeof(builtinSpec), "builtin:%s", model[0] ? model : "Z8");
                set_ctrl_u8(hwnd, IDC_T3_EDT_SAPP, builtinSpec);
            }
            return 0;
        }
        if (id == IDC_T2_CMB_PORT && (code == CBN_SELCHANGE || code == CBN_EDITCHANGE)) {
            sync_port_t2_to_t3();
            return 0;
        }
        return SendMessageW(g_app.hMain, WM_COMMAND, wParam, lParam);
    }
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void init_fonts(void) {
    HDC hdc = GetDC(NULL);
    g_app.dpi = hdc ? (UINT)GetDeviceCaps(hdc, LOGPIXELSY) : 96;
    if (g_app.dpi < 96) g_app.dpi = 96;
    if (hdc) ReleaseDC(NULL, hdc);

    NONCLIENTMETRICSW ncm;
    memset(&ncm, 0, sizeof(ncm));
    ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        g_app.hUiFont = CreateFontIndirectW(&ncm.lfMessageFont);
    }
    if (!g_app.hUiFont) {
        g_app.hUiFont = CreateFontW(-sx(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                    DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                    CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    }
    g_app.hMonoFont = CreateFontW(-sx(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    g_app.hPanelBrush = GetSysColorBrush(COLOR_WINDOW);
}

static void resolve_initial_paths(void) {
    wchar_t wself[1024] = {0};
    wchar_t wenvBin[1024] = {0};
    char envBin[1024] = {0};
    char cliOverride[1024] = {0};
    char resolvedCli[1024] = {0};
    char defaultSapp[1024] = {0};
    char defaultMod[1024] = {0};

    GetModuleFileNameW(NULL, wself, 1024);
    wide_to_utf8_buf(wself, g_app.selfExeUtf8, sizeof(g_app.selfExeUtf8));

    if (GetEnvironmentVariableW(L"NKNOPEN_BIN", wenvBin, 1024) > 0) {
        wide_to_utf8_buf(wenvBin, envBin, sizeof(envBin));
    }

    int argcW = 0;
    LPWSTR *argvW = CommandLineToArgvW(GetCommandLineW(), &argcW);
    if (argvW && argcW > 1) {
        const char **argvU8 = (const char **)calloc((size_t)argcW, sizeof(char *));
        if (argvU8) {
            for (int i = 0; i < argcW; i++) {
                char *s = (char *)malloc(1024);
                if (s) {
                    wide_to_utf8_buf(argvW[i], s, 1024);
                    argvU8[i] = s;
                }
            }
            nkn_parse_bin_arg(argcW, argvU8, cliOverride, sizeof(cliOverride));
            for (int i = 1; i < argcW; i++) {
                if (argvU8[i] && strcmp(argvU8[i], "--lang") == 0 && i + 1 < argcW && argvU8[i + 1]) {
                    if (nkn_is_valid_lang(argvU8[i + 1])) {
                        snprintf(g_app.lang, sizeof(g_app.lang), "%s", argvU8[i + 1]);
                    }
                } else if (argvU8[i] && strncmp(argvU8[i], "--lang=", 7) == 0) {
                    if (nkn_is_valid_lang(argvU8[i] + 7)) {
                        snprintf(g_app.lang, sizeof(g_app.lang), "%s", argvU8[i] + 7);
                    }
                }
            }
            for (int i = 0; i < argcW; i++) free((void *)argvU8[i]);
            free((void *)argvU8);
        }
        LocalFree(argvW);
    }

    if (g_app.lang[0] == '\0') {
        wchar_t wenvLang[64] = {0};
        if (GetEnvironmentVariableW(L"NKNOPEN_LANG", wenvLang, 64) > 0) {
            char envLang[64];
            wide_to_utf8_buf(wenvLang, envLang, sizeof(envLang));
            if (nkn_is_valid_lang(envLang)) {
                snprintf(g_app.lang, sizeof(g_app.lang), "%s", envLang);
            }
        }
    }
    if (g_app.lang[0] == '\0') strcpy(g_app.lang, "en");

    nkn_resolve_cli_path(cliOverride, envBin, g_app.selfExeUtf8,
                         resolvedCli, sizeof(resolvedCli));
    set_ctrl_u8(g_app.hMain, IDC_EDT_CLI, resolvedCli);

    if (nkn_resolve_default_sapp_payload(g_app.selfExeUtf8, defaultSapp, sizeof(defaultSapp)) == NKN_OK &&
        file_exists_u8(defaultSapp)) {
        set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_PAYLOAD, defaultSapp);
        set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_SAPP, defaultSapp);
    } else {
        set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_PAYLOAD, "builtin:Z8");
        set_ctrl_u8(g_app.hPanels[3], IDC_T3_EDT_SAPP, "builtin:Z8");
    }

    if (nkn_resolve_default_nknmod(g_app.selfExeUtf8, defaultMod, sizeof(defaultMod)) == NKN_OK &&
        file_exists_u8(defaultMod)) {
        set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_NKNMOD, defaultMod);
    }

    {
        char defaultStub[1024] = {0};
        char defaultMan[1024] = {0};
        if (nkn_resolve_default_ml_stub(g_app.selfExeUtf8, defaultStub, sizeof(defaultStub)) == NKN_OK &&
            file_exists_u8(defaultStub)) {
            set_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_STUB, defaultStub);
        }
        if (nkn_resolve_default_ml_stub_manifest(g_app.selfExeUtf8, defaultMan, sizeof(defaultMan)) == NKN_OK &&
            file_exists_u8(defaultMan)) {
            set_ctrl_u8(g_app.hPanels[5], IDC_T5_EDT_MANIFEST, defaultMan);
        }
    }
}

static LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_app.hMain = hwnd;

        mk_ctrl(hwnd, 0, L"STATIC", SS_OWNERDRAW, 12, 10, 26, 26, IDC_BRAND_MARK);
        mk_ctrl(hwnd, 0, L"STATIC", SS_LEFT, 46, 14, 30, 20, IDC_LBL_CLI);
        mk_ctrl(hwnd, WS_EX_CLIENTEDGE, L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP, 80, 10, 366, 26, IDC_EDT_CLI);
        mk_ctrl(hwnd, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 452, 10, 78, 26, IDC_BTN_CLI_BROWSE);
        mk_ctrl(hwnd, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 536, 10, 94, 26, IDC_BTN_SELFTEST);
        mk_ctrl(hwnd, 0, L"STATIC", SS_RIGHT, 640, 14, 68, 20, IDC_LBL_LANG);
        HWND hLang = mk_ctrl(hwnd, 0, L"COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                             712, 10, 88, 180, IDC_CMB_LANG);
        mk_ctrl(hwnd, 0, L"STATIC", SS_RIGHT, 808, 14, 74, 20, IDC_LBL_STATUS);

        g_app.hTab = CreateWindowExW(0, WC_TABCONTROLW, L"",
                                     WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP,
                                     sx(12), sx(44), sx(936), sx(292),
                                     hwnd, (HMENU)(INT_PTR)IDC_TAB_MAIN, g_app.hInst, NULL);
        SendMessageW(g_app.hTab, WM_SETFONT, (WPARAM)g_app.hUiFont, FALSE);

        for (int i = 0; i < NKN_TAB_COUNT; i++) {
            TCITEMW ti;
            memset(&ti, 0, sizeof(ti));
            ti.mask = TCIF_TEXT;
            ti.pszText = L"Tab";
            SendMessageW(g_app.hTab, TCM_INSERTITEMW, (WPARAM)i, (LPARAM)&ti);

            g_app.hPanels[i] = CreateWindowExW(0, L"NknTabPanelClass", L"",
                                               WS_CHILD | (i == 0 ? WS_VISIBLE : 0),
                                               0, 0, sx(928), sx(216),
                                               hwnd, NULL, g_app.hInst, NULL);
        }

        build_tab0_ptp(g_app.hPanels[0]);
        build_tab1_card(g_app.hPanels[1]);
        build_tab2_backup(g_app.hPanels[2]);
        build_tab3_rescue(g_app.hPanels[3]);
        build_tab4_livecam(g_app.hPanels[4]);
        build_tab5_patchbin(g_app.hPanels[5]);
        build_tab6_lens(g_app.hPanels[6]);

        mk_ctrl(hwnd, 0, L"STATIC", SS_LEFT, 12, 304, 220, 20, IDC_LBL_LOG);
        mk_ctrl(hwnd, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 650, 300, 94, 26, IDC_BTN_STOP);
        mk_ctrl(hwnd, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 750, 300, 94, 26, IDC_BTN_COPY_LOG);
        mk_ctrl(hwnd, 0, L"BUTTON", BS_PUSHBUTTON | WS_TABSTOP, 850, 300, 94, 26, IDC_BTN_CLEAR_LOG);

        HWND hLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                    WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
                                    ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                                    sx(12), sx(332), sx(936), sx(300),
                                    hwnd, (HMENU)(INT_PTR)IDC_EDT_LOG, g_app.hInst, NULL);
        SendMessageW(hLog, WM_SETFONT, (WPARAM)g_app.hMonoFont, FALSE);
        SendMessageW(hLog, EM_SETLIMITTEXT, (WPARAM)0x7FFFFFFE, 0);

        resolve_initial_paths();
        scan_available_locales();
        int selLang = 0;
        for (size_t i = 0; i < g_app.localeCount; i++) {
            add_unique_combo_item(hLang, g_app.locales[i]);
            if (strcmp(g_app.locales[i], g_app.lang) == 0) selLang = (int)i;
        }
        SendMessageW(hLang, CB_SETCURSEL, (WPARAM)selLang, 0);
        load_locale_by_code(g_app.lang);
        apply_locale_to_ui();

        RECT rc;
        GetClientRect(hwnd, &rc);
        layout_main_window(rc.right - rc.left, rc.bottom - rc.top);

        char cli[1024], banner[1280];
        get_cli_path(cli, sizeof(cli));
        snprintf(banner, sizeof(banner), "CLI: %.1023s%s\r\n",
                 cli, file_exists_u8(cli) ? "" : " (not found)");
        log_append_u8(banner);
        return 0;
    }

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mmi = (MINMAXINFO *)lParam;
        mmi->ptMinTrackSize.x = sx(948);
        mmi->ptMinTrackSize.y = sx(580);
        return 0;
    }

    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *dis = (DRAWITEMSTRUCT *)lParam;
        if (dis && dis->CtlID == IDC_BRAND_MARK) {
            paint_nijin_brand_mark(dis->hDC, &dis->rcItem);
            return TRUE;
        }
        break;
    }

    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) {
            layout_main_window(LOWORD(lParam), HIWORD(lParam));
        }
        return 0;

    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lParam;
        if (nm && nm->idFrom == IDC_TAB_MAIN && nm->code == TCN_SELCHANGE) {
            int sel = TabCtrl_GetCurSel(g_app.hTab);
            if (sel >= 0 && sel < NKN_TAB_COUNT) {
                for (int i = 0; i < NKN_TAB_COUNT; i++) {
                    ShowWindow(g_app.hPanels[i], (i == sel) ? SW_SHOW : SW_HIDE);
                }
                g_app.activeTab = sel;
                if (sel == 3) sync_port_t2_to_t3();
            }
            return 0;
        }
        break;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == IDC_CMB_LANG && code == CBN_SELCHANGE) {
            char chosen[32];
            get_ctrl_u8(hwnd, IDC_CMB_LANG, chosen, sizeof(chosen));
            if (nkn_is_valid_lang(chosen)) {
                load_locale_by_code(chosen);
                apply_locale_to_ui();
            }
            return 0;
        }
        if (code == BN_CLICKED) {
            handle_action(id);
            return 0;
        }
        break;
    }

    case WM_APP_LOG_APPEND: {
        wchar_t *wtext = (wchar_t *)lParam;
        if (wtext) {
            log_append_wide(wtext);
            free(wtext);
        }
        return 0;
    }

    case WM_APP_RUN_DONE: {
        char *captured = (char *)lParam;
        if (g_app.hWorkerThread) {
            WaitForSingleObject(g_app.hWorkerThread, 1000);
            CloseHandle(g_app.hWorkerThread);
            g_app.hWorkerThread = NULL;
        }
        g_app.running = 0;
        update_status_label();

        if (captured) {
            if (g_app.currentPostAction == POST_ACTION_PARSE_DISKS) {
                char disks[16][128];
                char mount[128];
                size_t nd = nkn_extract_disk_paths(captured, disks, 16);
                HWND hCmb = GetDlgItem(g_app.hPanels[1], IDC_T1_CMB_DISK);
                for (size_t i = 0; i < nd; i++) add_unique_combo_item(hCmb, disks[i]);
                if (nd > 0) set_ctrl_u8(g_app.hPanels[1], IDC_T1_CMB_DISK, disks[0]);
                if (nkn_extract_mount_root(captured, mount, sizeof(mount))) {
                    set_ctrl_u8(g_app.hPanels[1], IDC_T1_EDT_MOUNT, mount);
                }
            } else if (g_app.currentPostAction == POST_ACTION_PARSE_PORTS) {
                char ports[16][32];
                size_t np = nkn_extract_com_ports(captured, ports, 16);
                HWND hCmb = GetDlgItem(g_app.hPanels[2], IDC_T2_CMB_PORT);
                for (size_t i = 0; i < np; i++) add_unique_combo_item(hCmb, ports[i]);
                if (np > 0) {
                    set_ctrl_u8(g_app.hPanels[2], IDC_T2_CMB_PORT, ports[0]);
                    sync_port_t2_to_t3();
                }
            } else if (g_app.currentPostAction == POST_ACTION_PARSE_USB_PRIO) {
                NknUsbPrioTelemetry parsed;
                if (nkn_parse_usb_prio_json(captured, &parsed)) {
                    g_app.lastUsbPrio = parsed;
                    update_tab0_usb_prio_ui();
                }
            }
            free(captured);
        }
        g_app.currentPostAction = POST_ACTION_NONE;
        return 0;
    }

    case WM_CLOSE:
        if (g_app.running) {
            stop_current_job();
            if (g_app.hWorkerThread) {
                WaitForSingleObject(g_app.hWorkerThread, 2000);
                CloseHandle(g_app.hWorkerThread);
                g_app.hWorkerThread = NULL;
            }
        }
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;

    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                    LPWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;

    memset(&g_app, 0, sizeof(g_app));
    g_app.hInst = hInstance;
    nkn_i18n_init(&g_app.i18n);
    InitializeCriticalSection(&g_app.csProc);

    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_TAB_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    init_fonts();

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"NknOpenWin32MainClass";
    if (!RegisterClassExW(&wc)) return 1;

    WNDCLASSEXW wp;
    memset(&wp, 0, sizeof(wp));
    wp.cbSize = sizeof(wp);
    wp.lpfnWndProc = TabPanelProc;
    wp.hInstance = hInstance;
    wp.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wp.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wp.lpszClassName = L"NknTabPanelClass";
    if (!RegisterClassExW(&wp)) return 1;

    WNDCLASSEXW wd;
    memset(&wd, 0, sizeof(wd));
    wd.cbSize = sizeof(wd);
    wd.lpfnWndProc = ConfirmDlgProc;
    wd.hInstance = hInstance;
    wd.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wd.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wd.lpszClassName = L"NknYesConfirmDlgClass";
    if (!RegisterClassExW(&wd)) return 1;

    int winW = sx(964);
    int winH = sx(680);
    int scrW = GetSystemMetrics(SM_CXSCREEN);
    int scrH = GetSystemMetrics(SM_CYSCREEN);
    int posX = (scrW > winW) ? (scrW - winW) / 2 : 20;
    int posY = (scrH > winH) ? (scrH - winH) / 2 : 20;

    HWND hMain = CreateWindowExW(0, L"NknOpenWin32MainClass",
                                 L"nknopen",
                                 WS_OVERLAPPEDWINDOW,
                                 posX, posY, winW, winH,
                                 NULL, NULL, hInstance, NULL);
    if (!hMain) return 1;

    ShowWindow(hMain, nCmdShow);
    UpdateWindow(hMain);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (g_app.hUiFont) DeleteObject(g_app.hUiFont);
    if (g_app.hMonoFont) DeleteObject(g_app.hMonoFont);
    nkn_i18n_free(&g_app.i18n);
    DeleteCriticalSection(&g_app.csProc);
    return (int)msg.wParam;
}
