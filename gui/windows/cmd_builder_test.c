/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * cmd_builder_test.c — Host-runnable C11 unit tests for cmd_builder.{h,c}.
 * Verifies Windows command-line quoting, binary discovery, UTF-8 streaming
 * normalization, YES confirmation gating, argument assembly across all 4 tabs,
 * and opcode safety guards.
 *
 * Independent open-source project; not affiliated with Nikon.
 */
#include "cmd_builder.h"
#include "i18n.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define ASSERT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define ASSERT_EQ_INT(got, want, msg) do { \
    int _g = (int)(got); \
    int _w = (int)(want); \
    if (_g == _w) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got=%d want=%d)\n", __FILE__, __LINE__, (msg), _g, _w); \
    } \
} while (0)

#define ASSERT_EQ_STR(got, want, msg) do { \
    const char *_g = (got); \
    const char *_w = (want); \
    if (_g && _w && strcmp(_g, _w) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n  got : [%s]\n  want: [%s]\n", \
                __FILE__, __LINE__, (msg), _g ? _g : "(null)", _w ? _w : "(null)"); \
    } \
} while (0)

static void test_quoting(void) {
    char buf[1024];

    ASSERT_EQ_INT(nkn_quote_win_arg("simple", buf, sizeof(buf)), NKN_OK, "quote simple ok");
    ASSERT_EQ_STR(buf, "simple", "simple untouched");

    ASSERT_EQ_INT(nkn_quote_win_arg("", buf, sizeof(buf)), NKN_OK, "quote empty ok");
    ASSERT_EQ_STR(buf, "\"\"", "empty quoted");

    ASSERT_EQ_INT(nkn_quote_win_arg("C:\\Program Files\\nknopen\\nknopen.exe", buf, sizeof(buf)), NKN_OK, "quote space path");
    ASSERT_EQ_STR(buf, "\"C:\\Program Files\\nknopen\\nknopen.exe\"", "space path wrapped");

    ASSERT_EQ_INT(nkn_quote_win_arg("C:\\My Backup\\", buf, sizeof(buf)), NKN_OK, "quote trailing backslash");
    ASSERT_EQ_STR(buf, "\"C:\\My Backup\\\\\"", "trailing backslash doubled");

    ASSERT_EQ_INT(nkn_quote_win_arg("E:\\", buf, sizeof(buf)), NKN_OK, "quote drive root no space");
    ASSERT_EQ_STR(buf, "E:\\", "drive root without space kept verbatim");

    ASSERT_EQ_INT(nkn_quote_win_arg("\\\\.\\PhysicalDrive2", buf, sizeof(buf)), NKN_OK, "quote physical drive");
    ASSERT_EQ_STR(buf, "\\\\.\\PhysicalDrive2", "physical drive verbatim");

    ASSERT_EQ_INT(nkn_quote_win_arg("a\"b\\c\\\"d", buf, sizeof(buf)), NKN_OK, "quote embedded quotes");
    ASSERT_EQ_STR(buf, "\"a\\\"b\\c\\\\\\\"d\"", "embedded quotes and preceding backslashes escaped");
}

static void test_discovery(void) {
    char buf[512];
    const char *argv1[] = {"nknopen-gui.exe", "--bin", "D:\\tools\\nknopen.exe"};
    const char *argv2[] = {"nknopen-gui.exe", "--bin=D:\\alt\\nknopen.exe"};
    const char *argv3[] = {"nknopen-gui.exe"};

    ASSERT_EQ_INT(nkn_parse_bin_arg(3, argv1, buf, sizeof(buf)), NKN_OK, "parse --bin space");
    ASSERT_EQ_STR(buf, "D:\\tools\\nknopen.exe", "parsed --bin value");

    ASSERT_EQ_INT(nkn_parse_bin_arg(2, argv2, buf, sizeof(buf)), NKN_OK, "parse --bin=");
    ASSERT_EQ_STR(buf, "D:\\alt\\nknopen.exe", "parsed --bin= value");

    ASSERT_EQ_INT(nkn_parse_bin_arg(1, argv3, buf, sizeof(buf)), NKN_OK, "parse no --bin");
    ASSERT_EQ_STR(buf, "", "empty when absent");

    ASSERT_EQ_INT(nkn_resolve_cli_path("C:\\override\\nknopen.exe", "C:\\env\\nknopen.exe",
                                       "C:\\app\\nknopen-gui.exe", buf, sizeof(buf)), NKN_OK, "resolve override");
    ASSERT_EQ_STR(buf, "C:\\override\\nknopen.exe", "override wins over env and sibling");

    ASSERT_EQ_INT(nkn_resolve_cli_path("", "C:\\env\\nknopen.exe",
                                       "C:\\app\\nknopen-gui.exe", buf, sizeof(buf)), NKN_OK, "resolve env");
    ASSERT_EQ_STR(buf, "C:\\env\\nknopen.exe", "env wins over sibling");

    ASSERT_EQ_INT(nkn_resolve_cli_path(NULL, NULL,
                                       "C:\\Users\\demo\\nknopen-gui.exe", buf, sizeof(buf)), NKN_OK, "resolve sibling");
    ASSERT_EQ_STR(buf, "C:\\Users\\demo\\nknopen.exe", "sibling nknopen.exe resolved");

    ASSERT_EQ_INT(nkn_resolve_default_sapp_payload("C:\\Users\\demo\\nknopen-gui.exe", buf, sizeof(buf)),
                  NKN_OK, "resolve sibling SAPP payload");
    ASSERT_EQ_STR(buf, "C:\\Users\\demo\\nknboot-z8-SAPPLED.BIN", "sibling SAPP payload path");

    ASSERT_EQ_INT(nkn_resolve_default_nknmod("C:\\Users\\demo\\nknopen-gui.exe", buf, sizeof(buf)),
                  NKN_OK, "resolve sibling NKNMOD payload");
    ASSERT_EQ_STR(buf, "C:\\Users\\demo\\nknmod\\NKNMOD.BIN", "sibling NKNMOD payload path");

    ASSERT_EQ_INT(nkn_resolve_default_ml_stub("C:\\Users\\demo\\nknopen-gui.exe", buf, sizeof(buf)),
                  NKN_OK, "resolve sibling ml_stub.bin");
    ASSERT_EQ_STR(buf, "C:\\Users\\demo\\nknmod\\ml_stub.bin", "sibling ml_stub.bin path");

    ASSERT_EQ_INT(nkn_resolve_default_ml_stub_manifest("C:\\Users\\demo\\nknopen-gui.exe", buf, sizeof(buf)),
                  NKN_OK, "resolve sibling ml_stub.txt");
    ASSERT_EQ_STR(buf, "C:\\Users\\demo\\nknmod\\ml_stub.txt", "sibling ml_stub.txt path");
}

static void test_confirm_gate(void) {
    ASSERT_EQ_INT(nkn_confirm_yes_match("YES"), 1, "exact YES accepted");
    ASSERT_EQ_INT(nkn_confirm_yes_match("  YES\r\n"), 1, "trimmed YES accepted");
    ASSERT_EQ_INT(nkn_confirm_yes_match("yes"), 0, "lowercase yes rejected");
    ASSERT_EQ_INT(nkn_confirm_yes_match("Yes"), 0, "mixed Yes rejected");
    ASSERT_EQ_INT(nkn_confirm_yes_match("Y"), 0, "Y rejected");
    ASSERT_EQ_INT(nkn_confirm_yes_match("YES!"), 0, "YES! rejected");
    ASSERT_EQ_INT(nkn_confirm_yes_match(""), 0, "empty rejected");
    ASSERT_EQ_INT(nkn_confirm_yes_match(NULL), 0, "NULL rejected");
}

static void test_utf8_stream_and_parsers(void) {
    NknUtf8StreamState st;
    char out[256];
    /* Split 3-byte Chinese UTF-8 char '备' (0xE5 0xA4 0x87) across two reads + \n -> \r\n. */
    const unsigned char chunk1[] = {'O', 'K', '\n', 0xE5, 0xA4};
    const unsigned char chunk2[] = {0x87, '\r', '\n', 'X', '\r', 'Y'};
    size_t n1, n2;

    nkn_utf8_stream_init(&st);
    n1 = nkn_utf8_stream_feed(&st, chunk1, sizeof(chunk1), out, sizeof(out));
    ASSERT_EQ_INT((int)n1, 4, "chunk1 holds split 3-byte UTF-8");
    ASSERT_EQ_STR(out, "OK\r\n", "chunk1 normalizes LF to CRLF");

    n2 = nkn_utf8_stream_feed(&st, chunk2, sizeof(chunk2), out, sizeof(out));
    ASSERT_TRUE(n2 > 0, "chunk2 emits reassembled UTF-8");
    ASSERT_EQ_STR(out, "\xE5\xA4\x87\r\nX\r\nY", "reassembled CJK + CRLF dedup + CR normalization");

    /* Invalid trailing byte flushed cleanly as '?'. */
    const unsigned char bad[] = {0xE5};
    nkn_utf8_stream_init(&st);
    n1 = nkn_utf8_stream_feed(&st, bad, sizeof(bad), out, sizeof(out));
    ASSERT_EQ_INT((int)n1, 0, "incomplete held");
    n2 = nkn_utf8_stream_flush(&st, out, sizeof(out));
    ASSERT_EQ_INT((int)n2, 1, "flushed invalid as ?");
    ASSERT_EQ_STR(out, "?", "flush emits ?");

    /* Extract COM ports and PhysicalDrive paths. */
    char ports[8][32];
    size_t pc = nkn_extract_com_ports(
        "Found 2 ports:\n  0) COM3 (USB Serial)\n  1) \\\\.\\COM12\n  dup COM3\n  not ACOM9\n",
        ports, 8);
    ASSERT_EQ_INT((int)pc, 2, "extracted 2 unique COM ports");
    ASSERT_EQ_STR(ports[0], "COM3", "first COM port");
    ASSERT_EQ_STR(ports[1], "COM12", "second COM port");

    char disks[8][128];
    char mount[64];
    const char *disk_sample =
        "Found 2 removable disk(s):\n"
        "  0) \\\\.\\PhysicalDrive1  [64.0 GiB, 512B/sec, USB, MBR]\n"
        "     block=\\\\.\\PhysicalDrive1  mounts=E:\\  labels=NKNREC\n"
        "  1) \\\\.\\PhysicalDrive2  [128.0 GiB, 512B/sec, USB, GPT]\n";
    size_t dc = nkn_extract_disk_paths(disk_sample, disks, 8);
    ASSERT_EQ_INT((int)dc, 2, "extracted 2 PhysicalDrive paths");
    ASSERT_EQ_STR(disks[0], "\\\\.\\PhysicalDrive1", "first disk path");
    ASSERT_EQ_STR(disks[1], "\\\\.\\PhysicalDrive2", "second disk path");
    ASSERT_EQ_INT(nkn_extract_mount_root(disk_sample, mount, sizeof(mount)), 1, "extracted Windows mount root");
    ASSERT_EQ_STR(mount, "E:\\", "mount root is E:\\");

    ASSERT_EQ_INT(nkn_extract_mount_root("  block=\\\\.\\PhysicalDrive1  mounts=\"F:\\\"  labels=\"NIKON Z 8\"",
                                         mount, sizeof(mount)), 1, "extracted quoted Windows mount root");
    ASSERT_EQ_STR(mount, "F:\\", "quoted mount root stripped to F:\\");

    ASSERT_EQ_INT(nkn_extract_mount_root("  block=\\\\.\\PhysicalDrive1  mounts=\"G:\\\\\"  labels=EXFAT",
                                         mount, sizeof(mount)), 1, "extracted Go-quoted Windows mount root");
    ASSERT_EQ_STR(mount, "G:\\", "Go-quoted mount root unescaped to G:\\");

    ASSERT_EQ_INT(nkn_extract_mount_root("  block=\\\\.\\PhysicalDrive1  mounts=(none)\n  block=\\\\.\\PhysicalDrive2  mounts=\"C:\\\\Nikon Card\\\\\"  labels=CFE",
                                         mount, sizeof(mount)), 1, "extracted quoted Windows mount path with spaces");
    ASSERT_EQ_STR(mount, "C:\\Nikon Card\\", "quoted mount path preserves spaces and unescapes backslashes");
}

static void test_tab1_ptp(void) {
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];
    char dthex[80];

    ASSERT_EQ_INT(nkn_encode_ptp_datetime_hex(2026, 11, 22, 13, 45, 0, dthex, sizeof(dthex)),
                  NKN_OK, "encode PTP DateTime hex");
    ASSERT_EQ_INT((int)strlen(dthex), 66, "PTP DateTime hex is 33 bytes (66 hex chars)");
    ASSERT_EQ_STR(dthex,
                  "103200300032003600310031003200320054003100330034003500300030000000",
                  "exact UTF-16LE PTP DateTime bytes");

    ASSERT_EQ_INT(nkn_build_ptp_probe_devices("C:\\App Dir\\nknopen.exe", "wpd", "", &b),
                  NKN_OK, "tab1 probe devices wpd");
    ASSERT_EQ_INT((int)b.count, 1, "1 step");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format cmdline");
    ASSERT_EQ_STR(cmdline, "\"C:\\App Dir\\nknopen.exe\" --transport wpd probe devices", "probe devices cmdline");

    ASSERT_EQ_INT(nkn_build_ptp_probe_summary("nknopen.exe", "ptpip", "192.168.1.1:15740", &b),
                  NKN_OK, "tab1 probe summary ptpip");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format ptpip summary");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport ptpip --ptpip-addr 192.168.1.1:15740 probe summary",
                  "ptpip summary cmdline");

    ASSERT_EQ_INT(nkn_build_ptp_backup_5areas("nknopen.exe", "sim", "", "C:\\My Cal\\", &b),
                  NKN_OK, "tab1 backup 5 areas");
    ASSERT_EQ_INT((int)b.count, 5, "5 calibration area steps");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[1], cmdline, sizeof(cmdline)), NKN_OK, "format SZ_Info step");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe --transport sim mem read --area ICU_SZ_INFO --addr 0x0 --size 0x3cc000 --out \"C:\\My Cal\\SZ_Info.bin\"",
                  "SZ_Info backup cmdline");

    /* One-click full PTP backup (Calibration + Memory). */
    ASSERT_EQ_INT(nkn_is_valid_ptp_backup_scope("full-ram"), 1, "valid ptp scope full-ram");
    ASSERT_EQ_INT(nkn_is_valid_ptp_backup_scope("BSS"), 1, "valid ptp scope BSS case-insensitive");
    ASSERT_EQ_INT(nkn_is_valid_ptp_backup_scope("core"), 1, "valid ptp scope core");
    ASSERT_EQ_INT(nkn_is_valid_ptp_backup_scope("invalid"), 0, "reject invalid ptp scope");

    ASSERT_EQ_INT(nkn_build_ptp_backup_full("nknopen.exe", "wpd", "", "bad", "C:\\Out", &b),
                  NKN_ERR_INVALID_ARG, "ptp backup-all rejects bad scope");
    ASSERT_EQ_INT(nkn_build_ptp_backup_full("nknopen.exe", "wpd", "", "full-ram", "", &b),
                  NKN_ERR_INVALID_ARG, "ptp backup-all rejects empty dir");
    ASSERT_EQ_INT(nkn_build_ptp_backup_full("nknopen.exe", "wpd", "", "full-ram", "C:\\My Cal", &b),
                  NKN_OK, "ptp backup-all wpd full-ram");
    ASSERT_EQ_INT((int)b.count, 1, "ptp backup-all 1 step");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "zh-CN"), NKN_OK, "ptp backup-all apply --lang");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format ptp backup-all");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe --lang zh-CN --transport wpd mem backup-all --scope full-ram --out-dir \"C:\\My Cal\"",
                  "ptp backup-all wpd cmdline");

    ASSERT_EQ_INT(nkn_build_ptp_backup_full("nknopen.exe", "ptpip", "192.168.1.1:15740", "core", "D:\\z8_full", &b),
                  NKN_OK, "ptp backup-all ptpip core");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format ptp backup-all ptpip");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe --transport ptpip --ptpip-addr 192.168.1.1:15740 mem backup-all --scope core --out-dir D:\\z8_full",
                  "ptp backup-all ptpip cmdline");

    ASSERT_EQ_INT(nkn_build_ptp_read_errlog("nknopen.exe", "wpd", "", &b), NKN_OK, "tab1 read-only errlog");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format errlog");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe --transport wpd --yes raw --opcode 0x94ff --params 0xf04c,0,0x3c,0,0",
                  "read-only errlog cmdline");

    /* Time Sync requires YES confirmation. */
    ASSERT_EQ_INT(nkn_build_ptp_time_sync("nknopen.exe", "sim", "", 2026, 12, 9, 10, 20, 30, "yes", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "time sync rejects lowercase yes");
    ASSERT_EQ_INT(nkn_build_ptp_time_sync("nknopen.exe", "sim", "", 2026, 12, 9, 10, 20, 30, "YES", &b),
                  NKN_OK, "time sync accepts YES");
    ASSERT_EQ_INT((int)b.count, 3, "time sync builds 3 steps");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "time sync step 1");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport sim --yes raw --opcode 0x90c2 --params 1", "enter host mode");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[2], cmdline, sizeof(cmdline)), NKN_OK, "time sync step 3");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport sim --yes raw --opcode 0x90c2 --params 0", "exit host mode");

    /* Menu Reset requires YES confirmation. */
    ASSERT_EQ_INT(nkn_build_ptp_menu_reset("nknopen.exe", "wpd", "", "CustomSettings", 0, "", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "menu reset rejects empty confirm");
    ASSERT_EQ_INT(nkn_build_ptp_menu_reset("nknopen.exe", "wpd", "", "CustomSettings", 0, "YES", &b),
                  NKN_OK, "menu reset CustomSettings");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format menu reset");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd --yes raw --opcode 0x1016 --params 0xd20e --data 01",
                  "CustomSettings cmdline");

    ASSERT_EQ_INT(nkn_build_ptp_menu_reset("nknopen.exe", "wpd", "", "Z8NvramMask", 0x4000, "YES", &b),
                  NKN_ERR_INVALID_ARG, "Z8 mask rejects >0x3fff");
    ASSERT_EQ_INT(nkn_build_ptp_menu_reset("nknopen.exe", "wpd", "", "Z8NvramMask", 0x0001, "YES", &b),
                  NKN_OK, "Z8 mask accepts 0x0001");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format Z8 reset");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd --yes raw --opcode 0x94fd --params 0xf031,0x0001,0,0,0",
                  "Z8 0xf031 cmdline");

    /* Public Z8 region switch (JP <-> CN only, YES required). */
    ASSERT_EQ_INT(nkn_is_valid_public_region("JP"), 1, "valid public region JP");
    ASSERT_EQ_INT(nkn_is_valid_public_region("cn"), 1, "valid public region cn");
    ASSERT_EQ_INT(nkn_is_valid_public_region("US"), 0, "reject non-public region US");
    ASSERT_EQ_INT(nkn_is_valid_public_region("EU"), 0, "reject non-public region EU");

    ASSERT_EQ_INT(nkn_build_z8_region_read("nknopen.exe", "wpd", "", &b), NKN_OK, "z8 region-read wpd");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format region-read");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd z8 region-read", "z8 region-read cmdline");

    ASSERT_EQ_INT(nkn_build_z8_region_set("nknopen.exe", "wpd", "", "US", 1, "YES", &b),
                  NKN_ERR_INVALID_ARG, "region-set rejects US in public build");
    ASSERT_EQ_INT(nkn_build_z8_region_set("nknopen.exe", "wpd", "", "CN", 1, "yes", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "region-set requires exact YES");
    ASSERT_EQ_INT(nkn_build_z8_region_set("nknopen.exe", "wpd", "", "cn", 1, "YES", &b),
                  NKN_OK, "region-set CN + match-wireless");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format region-set CN");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd --yes z8 region-set --dest CN --match-wireless",
                  "z8 region-set CN match-wireless cmdline");

    ASSERT_EQ_INT(nkn_build_z8_region_set("nknopen.exe", "sim", "", "JP", 0, "YES", &b),
                  NKN_OK, "region-set JP preserve wireless");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "zh-CN"), NKN_OK, "region-set apply --lang zh-CN");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format region-set JP");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang zh-CN --transport sim --yes z8 region-set --dest JP",
                  "z8 region-set JP with --lang cmdline");
}

static void test_tab2_card_prep(void) {
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];

    ASSERT_EQ_INT(nkn_build_card_disks("nknopen.exe", &b), NKN_OK, "card disks");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card disks");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp disks", "sapp disks cmdline");

    ASSERT_EQ_INT(nkn_build_card_inspect("nknopen.exe", "\\\\.\\PhysicalDrive2", &b), NKN_OK, "card inspect");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card inspect");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-inspect \\\\.\\PhysicalDrive2", "card-inspect cmdline");

    ASSERT_EQ_INT(nkn_build_card_mbr("nknopen.exe", "\\\\.\\PhysicalDrive2", "NO", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "card-mbr requires YES");
    ASSERT_EQ_INT(nkn_build_card_mbr("nknopen.exe", "\\\\.\\PhysicalDrive2", "YES", &b),
                  NKN_OK, "card-mbr accepts YES");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-mbr");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --yes sapp card-mbr \\\\.\\PhysicalDrive2", "card-mbr cmdline");

    ASSERT_EQ_INT(nkn_build_card_format("nknopen.exe", "\\\\.\\PhysicalDrive2", "NKNREC", "", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "card-format requires YES");
    ASSERT_EQ_INT(nkn_build_card_format("nknopen.exe", "\\\\.\\PhysicalDrive2", "NKNREC", "YES", &b),
                  NKN_OK, "card-format accepts YES");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-format");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --yes sapp card-format --label NKNREC \\\\.\\PhysicalDrive2",
                  "card-format cmdline");

    ASSERT_EQ_INT(nkn_build_card_stage("nknopen.exe", "E:\\", "C:\\nkn\\nknboot-z8-SAPPLED.BIN", &b),
                  NKN_OK, "card-stage");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-stage");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-stage E:\\ C:\\nkn\\nknboot-z8-SAPPLED.BIN",
                  "card-stage cmdline");

    ASSERT_EQ_INT(nkn_build_card_prep_offline("nknopen.exe", "E:\\", "ZR", "C:\\fw\\EG_ZR.bin", &b),
                  NKN_OK, "card-prep-offline ZR");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format offline prep");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-prep-offline E:\\ ZR C:\\fw\\EG_ZR.bin",
                  "card-prep-offline cmdline");

    /* Card Verify */
    ASSERT_EQ_INT(nkn_build_card_verify("nknopen.exe", "", &b), NKN_ERR_INVALID_ARG, "card-verify rejects empty mount");
    ASSERT_EQ_INT(nkn_build_card_verify("nknopen.exe", "E:\\", &b), NKN_OK, "card-verify ok");
    ASSERT_EQ_INT((int)b.count, 1, "card-verify 1 step");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-verify");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-verify E:\\", "card-verify cmdline");

    /* Card Auto-Backup (NKNBKP.TXT) */
    ASSERT_EQ_INT(nkn_is_valid_card_backup_scope("nand"), 1, "valid card scope nand");
    ASSERT_EQ_INT(nkn_is_valid_card_backup_scope("nand_phys"), 1, "valid card scope nand_phys");
    ASSERT_EQ_INT(nkn_is_valid_card_backup_scope("nand_logical"), 1, "valid card scope nand_logical");
    ASSERT_EQ_INT(nkn_is_valid_card_backup_scope("nor"), 1, "valid card scope nor");
    ASSERT_EQ_INT(nkn_is_valid_card_backup_scope("all"), 1, "valid card scope all");
    ASSERT_EQ_INT(nkn_is_valid_card_backup_scope("bad"), 0, "reject invalid card scope");

    ASSERT_EQ_INT(nkn_build_card_prep_backup("nknopen.exe", "E:\\", "bad", "Z8", &b),
                  NKN_ERR_INVALID_ARG, "card-prep-backup rejects bad scope");
    ASSERT_EQ_INT(nkn_build_card_prep_backup("nknopen.exe", "E:\\", "nand", "Z99", &b),
                  NKN_ERR_INVALID_ARG, "card-prep-backup rejects bad model");
    ASSERT_EQ_INT(nkn_build_card_prep_backup("nknopen.exe", "E:\\", "nand_phys", "z8", &b),
                  NKN_OK, "card-prep-backup Z8 nand_phys");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-prep-backup");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-prep-backup --scope nand_phys --model Z8 E:\\",
                  "card-prep-backup cmdline");

    ASSERT_EQ_INT(nkn_build_card_prep_backup("nknopen.exe", "F:\\", "all", "", &b),
                  NKN_OK, "card-prep-backup without model");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-prep-backup no model");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-prep-backup --scope all F:\\",
                  "card-prep-backup no-model cmdline");

    /* One-Click Rescue Card (3-step batch: stage + offline/auto-backup + verify) */
    ASSERT_EQ_INT(nkn_build_card_oneclick("nknopen.exe", "", "Z8", "", "nand", &b),
                  NKN_ERR_INVALID_ARG, "oneclick rejects empty mount");
    ASSERT_EQ_INT(nkn_build_card_oneclick("nknopen.exe", "E:\\", "BAD", "", "nand", &b),
                  NKN_ERR_INVALID_ARG, "oneclick rejects bad model");
    ASSERT_EQ_INT(nkn_build_card_oneclick("nknopen.exe", "E:\\", "Z8", "", "badscope", &b),
                  NKN_ERR_INVALID_ARG, "oneclick rejects bad scope when EG empty");

    /* Branch A: EG supplied (official Z_8_0312.bin path with space) */
    ASSERT_EQ_INT(nkn_build_card_oneclick("nknopen.exe", "E:\\", "z8", "C:\\Nikon FW\\Z_8_0312.bin", NULL, &b),
                  NKN_OK, "oneclick with EG");
    ASSERT_EQ_INT((int)b.count, 3, "oneclick EG has 3 steps");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "en"), NKN_OK, "oneclick EG apply --lang");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "oneclick EG step 1");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang en sapp card-stage E:\\ builtin:Z8", "oneclick EG step 1 cmdline");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[1], cmdline, sizeof(cmdline)), NKN_OK, "oneclick EG step 2");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang en sapp card-prep-offline E:\\ Z8 \"C:\\Nikon FW\\Z_8_0312.bin\"",
                  "oneclick EG step 2 cmdline");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[2], cmdline, sizeof(cmdline)), NKN_OK, "oneclick EG step 3");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang en sapp card-verify E:\\", "oneclick EG step 3 cmdline");

    /* Branch B: EG empty -> writes NKNBKP.TXT auto-backup trigger */
    ASSERT_EQ_INT(nkn_build_card_oneclick("nknopen.exe", "E:\\", "Z6III", "", "nand_logical", &b),
                  NKN_OK, "oneclick auto-backup");
    ASSERT_EQ_INT((int)b.count, 3, "oneclick backup has 3 steps");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "oneclick backup step 1");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-stage E:\\ builtin:Z6III", "oneclick backup step 1 cmdline");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[1], cmdline, sizeof(cmdline)), NKN_OK, "oneclick backup step 2");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-prep-backup --scope nand_logical --model Z6III E:\\",
                  "oneclick backup step 2 cmdline");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[2], cmdline, sizeof(cmdline)), NKN_OK, "oneclick backup step 3");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp card-verify E:\\", "oneclick backup step 3 cmdline");

    /* Stage Z8 NKNMOD.BIN */
    ASSERT_EQ_INT(nkn_build_card_stage_nknmod("nknopen.exe", "", "C:\\nknmod\\NKNMOD.BIN", &b),
                  NKN_ERR_INVALID_ARG, "stage-nknmod rejects empty mount");
    ASSERT_EQ_INT(nkn_build_card_stage_nknmod("nknopen.exe", "E:\\", "", &b),
                  NKN_ERR_INVALID_ARG, "stage-nknmod rejects empty mod path");
    ASSERT_EQ_INT(nkn_build_card_stage_nknmod("nknopen.exe", "E:\\", "C:\\My Dist\\nknmod\\NKNMOD.BIN", &b),
                  NKN_OK, "stage-nknmod valid");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "zh-CN"), NKN_OK, "stage-nknmod apply --lang");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format stage-nknmod");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang zh-CN z8 mod stage --card E:\\ \"C:\\My Dist\\nknmod\\NKNMOD.BIN\"",
                  "stage-nknmod cmdline");
}

static void test_tab3_sapp_backup(void) {
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];

    ASSERT_EQ_INT(nkn_build_sapp_ports("nknopen.exe", &b), NKN_OK, "sapp ports");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format sapp ports");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp ports", "sapp ports cmdline");

    ASSERT_EQ_INT(nkn_build_sapp_probe("nknopen.exe", "sim:Z8", &b), NKN_OK, "sapp probe");
    ASSERT_EQ_INT((int)b.count, 4, "probe has 4 steps");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format hello");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp --port sim:Z8 hello", "hello cmdline");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[1], cmdline, sizeof(cmdline)), NKN_OK, "format status");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp --port sim:Z8 status", "status cmdline");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[2], cmdline, sizeof(cmdline)), NKN_OK, "format nand-info");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp --port sim:Z8 nand-info", "nand-info cmdline");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[3], cmdline, sizeof(cmdline)), NKN_OK, "format card-info");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp --port sim:Z8 card-info", "card-info cmdline");

    ASSERT_EQ_INT(nkn_build_sapp_backup("nknopen.exe", "COM5", "D:\\Z8 Backup", 1, 1, 1, &b),
                  NKN_ERR_NO_BACKUP_TARGETS, "backup rejects all 3 skipped");
    ASSERT_EQ_INT(nkn_build_sapp_backup("nknopen.exe", "COM5", "D:\\Z8 Backup", 0, 1, 0, &b),
                  NKN_OK, "backup with skip-nand-phys");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format backup");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp --port COM5 backup --skip-nand-phys \"D:\\Z8 Backup\"",
                  "backup cmdline");
}

static void test_tab4_eg_recovery(void) {
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];

    ASSERT_EQ_INT(nkn_build_verify_sapp("nknopen.exe", "C:\\fw\\SAPPLED.BIN", &b), NKN_OK, "verify-sapp");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format verify-sapp");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp verify-sapp C:\\fw\\SAPPLED.BIN", "verify-sapp cmdline");

    ASSERT_EQ_INT(nkn_build_verify_eg("nknopen.exe", "Z6III", "C:\\fw\\EG.bin", &b), NKN_OK, "verify-eg");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format verify-eg");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp verify-eg Z6III C:\\fw\\EG.bin", "verify-eg cmdline");

    ASSERT_EQ_INT(nkn_build_verify_li("nknopen.exe", "C:\\fw\\LI.bin", &b), NKN_OK, "verify-li");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format verify-li");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp verify-li C:\\fw\\LI.bin", "verify-li cmdline");

    ASSERT_EQ_INT(nkn_build_fw_unpack("nknopen.exe", "", "C:\\out", 0, &b),
                  NKN_ERR_INVALID_ARG, "fw-unpack rejects empty pkg");
    ASSERT_EQ_INT(nkn_build_fw_unpack("nknopen.exe", "C:\\Lens FW\\MLZ400.bin", "", 0, &b),
                  NKN_OK, "fw-unpack inspect only");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format fw-unpack inspect");
    ASSERT_EQ_STR(cmdline, "nknopen.exe sapp fw-unpack \"C:\\Lens FW\\MLZ400.bin\"", "fw-unpack inspect cmdline");

    ASSERT_EQ_INT(nkn_build_fw_unpack("nknopen.exe", "C:\\Lens FW\\MLZ400.bin", "C:\\My Out", 1, &b),
                  NKN_OK, "fw-unpack with out-dir and grid");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "zh-CN"), NKN_OK, "fw-unpack apply --lang");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format fw-unpack full");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang zh-CN sapp fw-unpack --out-dir \"C:\\My Out\" --grid \"C:\\Lens FW\\MLZ400.bin\"",
                  "fw-unpack full cmdline");

    ASSERT_EQ_INT(nkn_build_flash_eg("nknopen.exe", "COM4", "Z8", "C:\\fw\\EG.bin", "nope", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "flash-eg requires YES");
    ASSERT_EQ_INT(nkn_build_flash_eg("nknopen.exe", "COM4", "Z8", "C:\\fw\\EG.bin", "YES", &b),
                  NKN_OK, "flash-eg accepts YES");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format flash-eg");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --yes sapp --port COM4 --model Z8 flash-eg C:\\fw\\EG.bin",
                  "flash-eg cmdline");

    ASSERT_EQ_INT(nkn_build_card_recover("nknopen.exe", "COM4", "", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "card-recover requires YES");
    ASSERT_EQ_INT(nkn_build_card_recover("nknopen.exe", "COM4", "YES", &b),
                  NKN_OK, "card-recover accepts YES");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-recover");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --yes sapp --port COM4 card-recover",
                  "card-recover cmdline");
}

static void test_opcode_guards(void) {
    /* Non-public raw opcodes / subcodes must be blocked by validator. */
    ASSERT_EQ_INT(nkn_is_disallowed_raw_pair(0xfd80u, 0u), 1, "block 0xfd80");
    ASSERT_EQ_INT(nkn_is_disallowed_raw_pair(0xfdc1u, 0u), 1, "block 0xfdc1");
    ASSERT_EQ_INT(nkn_is_disallowed_raw_pair(0x94fdu, 0xf04du), 1, "block 0x94fd/0xf04d");
    ASSERT_EQ_INT(nkn_is_disallowed_raw_pair(0x94fdu, 0xf04bu), 1, "block 0x94fd/0xf04b");
    ASSERT_EQ_INT(nkn_is_disallowed_raw_pair(0x94feu, 0xf004u), 1, "block 0x94fe/0xf004");
    ASSERT_EQ_INT(nkn_is_disallowed_raw_pair(0x94feu, 0xf047u), 1, "block 0x94fe/0xf047");

    NknCommand bad;
    memset(&bad, 0, sizeof(bad));
    strcpy(bad.argv[0], "nknopen.exe");
    strcpy(bad.argv[1], "raw");
    strcpy(bad.argv[2], "--opcode");
    strcpy(bad.argv[3], "0xfd80");
    strcpy(bad.argv[4], "--params");
    strcpy(bad.argv[5], "0,0,0");
    bad.argc = 6;
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject raw 0xfd80");

    strcpy(bad.argv[3], "0x94fd");
    strcpy(bad.argv[5], "0xf04d,0,0,0,0");
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject raw 0x94fd/0xf04d");

    strcpy(bad.argv[3], "0x94fe");
    strcpy(bad.argv[5], "0xf004,0,0,0,0");
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject raw 0x94fe/0xf004");

    strcpy(bad.argv[1], "mem");
    strcpy(bad.argv[2], "write");
    bad.argc = 3;
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject mem write");

    /* Non-allowlisted z8 subcommands must be rejected while z8 cam public subcommands pass. */
    strcpy(bad.argv[1], "z8");
    strcpy(bad.argv[2], "raw-pull");
    bad.argc = 3;
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject non-cam z8 subcmd");

    strcpy(bad.argv[1], "z8");
    strcpy(bad.argv[2], "cam");
    strcpy(bad.argv[3], "unknown");
    bad.argc = 4;
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject unknown z8 cam subcmd");

    strcpy(bad.argv[1], "z8");
    strcpy(bad.argv[2], "region-set");
    strcpy(bad.argv[3], "--dest");
    strcpy(bad.argv[4], "US");
    bad.argc = 5;
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject z8 region-set --dest US");

    bad.argc = 3;
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject z8 region-set without --dest");
}

static void test_tab5_live_camera(void) {
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];

    /* Option validators */
    ASSERT_EQ_INT(nkn_is_valid_cam_media("card"), 1, "valid media card");
    ASSERT_EQ_INT(nkn_is_valid_cam_media("SDRAM"), 1, "valid media SDRAM case-insensitive");
    ASSERT_EQ_INT(nkn_is_valid_cam_media("tape"), 0, "invalid media rejected");
    ASSERT_EQ_INT(nkn_is_valid_cam_vr("off"), 1, "valid vr off");
    ASSERT_EQ_INT(nkn_is_valid_cam_vr("Normal"), 1, "valid vr normal");
    ASSERT_EQ_INT(nkn_is_valid_cam_vr("sport"), 1, "valid vr sport");
    ASSERT_EQ_INT(nkn_is_valid_cam_vr("turbo"), 0, "invalid vr rejected");
    ASSERT_EQ_INT(nkn_is_valid_cam_af_mode("af-s"), 1, "valid af-s");
    ASSERT_EQ_INT(nkn_is_valid_cam_af_mode("AF-C"), 1, "valid af-c");
    ASSERT_EQ_INT(nkn_is_valid_cam_af_mode("mf"), 1, "valid mf");
    ASSERT_EQ_INT(nkn_is_valid_cam_af_mode("af-x"), 0, "invalid af mode rejected");
    ASSERT_EQ_INT(nkn_is_valid_cam_drive("S"), 1, "valid drive S");
    ASSERT_EQ_INT(nkn_is_valid_cam_drive("C120"), 1, "valid drive C120");
    ASSERT_EQ_INT(nkn_is_valid_cam_burst_drive("S"), 0, "burst rejects single-shot S");
    ASSERT_EQ_INT(nkn_is_valid_cam_burst_drive("C60"), 1, "burst accepts C60");

    /* Status & AF Drive */
    ASSERT_EQ_INT(nkn_build_z8_cam_status("nknopen.exe", "wpd", "", &b), NKN_OK, "z8 cam status wpd");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format status");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd z8 cam status", "z8 cam status cmdline");

    ASSERT_EQ_INT(nkn_build_z8_cam_af("nknopen.exe", "ptpip", "192.168.1.1:15740", &b), NKN_OK, "z8 cam af ptpip");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format af");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport ptpip --ptpip-addr 192.168.1.1:15740 z8 cam af --drive",
                  "z8 cam af ptpip cmdline");

    /* Single Shot */
    ASSERT_EQ_INT(nkn_build_z8_cam_shoot("nknopen.exe", "wpd", "", "bad", 1, &b), NKN_ERR_INVALID_ARG, "shoot rejects bad media");
    ASSERT_EQ_INT(nkn_build_z8_cam_shoot("nknopen.exe", "wpd", "", "card", 1, &b), NKN_OK, "shoot card + af");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format shoot card+af");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd --yes z8 cam shoot --media card --af", "shoot card+af cmdline");

    ASSERT_EQ_INT(nkn_build_z8_cam_shoot("nknopen.exe", "sim", "", "SDRAM", 0, &b), NKN_OK, "shoot sdram no-af");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format shoot sdram");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport sim --yes z8 cam shoot --media sdram", "shoot sdram cmdline");

    /* Continuous Burst */
    ASSERT_EQ_INT(nkn_build_z8_cam_burst("nknopen.exe", "wpd", "", "S", 1000, "card", &b),
                  NKN_ERR_INVALID_ARG, "burst rejects drive S");
    ASSERT_EQ_INT(nkn_build_z8_cam_burst("nknopen.exe", "wpd", "", "CH", 50, "card", &b),
                  NKN_ERR_INVALID_ARG, "burst rejects <100ms");
    ASSERT_EQ_INT(nkn_build_z8_cam_burst("nknopen.exe", "wpd", "", "CH", 30001, "card", &b),
                  NKN_ERR_INVALID_ARG, "burst rejects >30000ms");
    ASSERT_EQ_INT(nkn_build_z8_cam_burst("nknopen.exe", "wpd", "", "C30", 2000, "card", &b),
                  NKN_OK, "burst C30 2000ms card");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format burst");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd --yes z8 cam burst --drive C30 --duration-ms 2000 --media card",
                  "burst cmdline");

    /* VR / AF Mode / Drive Set */
    ASSERT_EQ_INT(nkn_build_z8_cam_set_vr("nknopen.exe", "wpd", "", NULL, "", NULL, &b),
                  NKN_ERR_INVALID_ARG, "set rejects all empty");
    ASSERT_EQ_INT(nkn_build_z8_cam_set_vr("nknopen.exe", "wpd", "", "invalid", "af-c", "CH", &b),
                  NKN_ERR_INVALID_ARG, "set rejects invalid vr");
    ASSERT_EQ_INT(nkn_build_z8_cam_set_vr("nknopen.exe", "wpd", "", "sport", "AF-C", "C120", &b),
                  NKN_OK, "set vr+af+drive");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format set all");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd z8 cam set --vr sport --af-mode af-c --drive C120",
                  "set vr+af+drive cmdline");

    ASSERT_EQ_INT(nkn_build_z8_cam_set_vr("nknopen.exe", "wpd", "", "normal", NULL, NULL, &b),
                  NKN_OK, "set vr only");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format set vr only");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd z8 cam set --vr normal", "set vr only cmdline");

    /* LiveView Frame Grab + --lang injection */
    ASSERT_EQ_INT(nkn_build_z8_cam_liveview("nknopen.exe", "wpd", "", "", &b),
                  NKN_ERR_INVALID_ARG, "liveview rejects empty path");
    ASSERT_EQ_INT(nkn_build_z8_cam_liveview("nknopen.exe", "wpd", "", "C:\\My Frames\\lv.jpg", &b),
                  NKN_OK, "liveview with space path");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "zh-CN"), NKN_OK, "liveview apply --lang zh-CN");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format liveview");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang zh-CN --transport wpd z8 cam liveview --frame \"C:\\My Frames\\lv.jpg\"",
                  "liveview cmdline with quoting and --lang");
}

static void test_wave4_patchbin_and_lens(void) {
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];

    /* Wave-4 card-stage & card-verify */
    ASSERT_EQ_INT(nkn_build_z8_card_stage("nknopen.exe", "E:\\", "C:\\nkn\\nknmod", "bad-order", 0, &b),
                  NKN_ERR_INVALID_ARG, "z8 card-stage rejects bad boot-order");
    ASSERT_EQ_INT(nkn_build_z8_card_stage("nknopen.exe", "E:\\", "C:\\My Dist\\nknmod", "sd-first", 1, &b),
                  NKN_OK, "z8 card-stage Wave-4 valid");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format z8 card-stage");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe z8 card-stage --card E:\\ --dist \"C:\\My Dist\\nknmod\" --boot-order sd-first --include-stub",
                  "z8 card-stage cmdline");

    ASSERT_EQ_INT(nkn_build_z8_card_verify("nknopen.exe", "E:\\", &b), NKN_OK, "z8 card-verify valid");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format z8 card-verify");
    ASSERT_EQ_STR(cmdline, "nknopen.exe z8 card-verify E:\\", "z8 card-verify cmdline");

    /* Tab 6: ml_stub official .bin patcher */
    ASSERT_EQ_INT(nkn_build_z8_inspect_bin("nknopen.exe", "C:\\FW\\Z_8_0312.bin", "C:\\nkn\\ml_stub.bin", "C:\\nkn\\ml_stub.txt", &b),
                  NKN_OK, "z8 inspect-bin");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format inspect-bin");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe z8 inspect-bin --in C:\\FW\\Z_8_0312.bin --stub C:\\nkn\\ml_stub.bin --manifest C:\\nkn\\ml_stub.txt",
                  "z8 inspect-bin cmdline");

    ASSERT_EQ_INT(nkn_build_z8_patch_bin("nknopen.exe", "C:\\FW\\Z_8_0312.bin", "C:\\nkn\\ml_stub.bin", "", "C:\\FW\\Z_8_0312.bin", "03.13", "m0", 0, 0, &b),
                  NKN_ERR_INVALID_ARG, "z8 patch-bin refuses overwriting input file");
    ASSERT_EQ_INT(nkn_build_z8_patch_bin("nknopen.exe", "C:\\FW\\Z_8_0312.bin", "", "", "C:\\FW\\Z_8_0313.bin", "03.13", "m0", 0, 0, &b),
                  NKN_ERR_INVALID_ARG, "z8 patch-bin requires stub or manifest");
    ASSERT_EQ_INT(nkn_build_z8_patch_bin("nknopen.exe", "C:\\FW\\Z_8_0312.bin", "C:\\nkn\\ml_stub.bin", "C:\\nkn\\ml_stub.txt", "C:\\FW\\Z_8_0313.bin", "03.13", "m0", 0, 0, &b),
                  NKN_OK, "z8 patch-bin valid");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format patch-bin");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe z8 patch-bin --in C:\\FW\\Z_8_0312.bin --stub C:\\nkn\\ml_stub.bin --manifest C:\\nkn\\ml_stub.txt --out C:\\FW\\Z_8_0313.bin --version 03.13 --tag m0",
                  "z8 patch-bin cmdline");

    ASSERT_EQ_INT(nkn_build_z8_verify_bin("nknopen.exe", "C:\\FW\\Z_8_0312.bin", "C:\\FW\\Z_8_0313.bin", "", "C:\\nkn\\ml_stub.txt", &b),
                  NKN_OK, "z8 verify-bin valid");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format verify-bin");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe z8 patch-bin --in C:\\FW\\Z_8_0312.bin --verify C:\\FW\\Z_8_0313.bin --manifest C:\\nkn\\ml_stub.txt",
                  "z8 verify-bin cmdline");

    ASSERT_EQ_INT(nkn_build_z8_revert_bin("nknopen.exe", "C:\\FW\\Z_8_0313.bin", "C:\\FW\\Z_8_0314.bin", "03.14", "s0", 0, "no", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "z8 revert-bin requires YES");
    ASSERT_EQ_INT(nkn_build_z8_revert_bin("nknopen.exe", "C:\\FW\\Z_8_0313.bin", "C:\\FW\\Z_8_0314.bin", "03.14", "s0", 0, "YES", &b),
                  NKN_OK, "z8 revert-bin accepts YES");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format revert-bin");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe z8 patch-bin --in C:\\FW\\Z_8_0313.bin --revert --out C:\\FW\\Z_8_0314.bin --version 03.14 --tag s0",
                  "z8 revert-bin cmdline");

    /* Tab 7: Lens Debug & Gate 6G-3 AF-Servo Bench */
    ASSERT_EQ_INT(nkn_build_z8_lens_readonly("nknopen.exe", "wpd", "", "", "telemetry", "--no-heatmap", &b),
                  NKN_OK, "z8 lens telemetry wpd");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format lens telemetry");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd z8 lens telemetry --no-heatmap", "lens telemetry wpd cmdline");

    ASSERT_EQ_INT(nkn_build_z8_lens_readonly("nknopen.exe", "wpd", "", "D:\\z8dump", "adapter", "--check-s4", &b),
                  NKN_OK, "z8 lens adapter dump-dir");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format lens adapter dump");
    ASSERT_EQ_STR(cmdline, "nknopen.exe z8 lens adapter --dump-dir D:\\z8dump --check-s4", "lens adapter dump cmdline");

    ASSERT_EQ_INT(nkn_build_z8_lens_readonly("nknopen.exe", "wpd", "", "", "servo-lab", "", &b),
                  NKN_ERR_RESTRICTED_OPCODE, "z8 lens rejects non-allowlisted subcmd in readonly builder");

    /* Gate 6G-3: live servo-step & servo-sweep MUST refuse unless dev_opt_in && YES */
    ASSERT_EQ_INT(nkn_build_z8_lens_servo_step("nknopen.exe", "wpd", "", "", "near", 50, 0, 0, "YES", &b),
                  NKN_ERR_RESTRICTED_OPCODE, "servo-step refuses live without dev_opt_in");
    ASSERT_EQ_INT(nkn_build_z8_lens_servo_step("nknopen.exe", "wpd", "", "", "near", 50, 0, 1, "yes", &b),
                  NKN_ERR_CONFIRM_REQUIRED, "servo-step refuses live without uppercase YES");
    ASSERT_EQ_INT(nkn_build_z8_lens_servo_step("nknopen.exe", "wpd", "", "D:\\dump", "near", 50, 1, 0, "", &b),
                  NKN_OK, "servo-step allows dry-run read-only");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format servo-step dry-run");
    ASSERT_EQ_STR(cmdline, "nknopen.exe z8 lens servo-step --dir near --step 50 --dump-dir D:\\dump --dry-run",
                  "servo-step dry-run cmdline");
    ASSERT_EQ_INT(nkn_build_z8_lens_servo_step("nknopen.exe", "wpd", "", "", "near", 50, 0, 1, "YES", &b),
                  NKN_OK, "servo-step live with dev_opt_in + YES");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format servo-step live");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd --yes z8 lens servo-step --dir near --step 50 --i-know-what-im-doing",
                  "servo-step live cmdline");

    ASSERT_EQ_INT(nkn_build_z8_lens_servo_sweep("nknopen.exe", "wpd", "", "", "far", 40, 5, 1, 0, 0, "YES", &b),
                  NKN_ERR_RESTRICTED_OPCODE, "servo-sweep refuses live without dev_opt_in");
    ASSERT_EQ_INT(nkn_build_z8_lens_servo_sweep("nknopen.exe", "wpd", "", "", "far", 40, 5, 1, 0, 1, "YES", &b),
                  NKN_OK, "servo-sweep live with dev_opt_in + YES");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format servo-sweep live");
    ASSERT_EQ_STR(cmdline,
                  "nknopen.exe --transport wpd --yes z8 lens servo-sweep --dir far --step 40 --steps-count 5 --bidirectional --i-know-what-im-doing",
                  "servo-sweep live cmdline");
}

static void test_usb_prio_cooling_and_thermal(void) {
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];
    char temps[256];
    NknUsbPrioTelemetry t;

    ASSERT_EQ_INT(nkn_build_z8_usb_prio_status("nknopen.exe", "wpd", "", &b), NKN_OK, "build z8 usb-prio status");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format usb-prio status");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd z8 usb-prio status --json", "usb-prio status cmdline");

    ASSERT_EQ_INT(nkn_build_z8_usb_prio_transfer("nknopen.exe", "ptpip", "192.168.1.1:15740", &b), NKN_OK, "build z8 usb-prio transfer");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "zh-CN"), NKN_OK, "apply --lang zh-CN to usb-prio transfer");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format usb-prio transfer");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang zh-CN --transport ptpip --ptpip-addr 192.168.1.1:15740 z8 usb-prio transfer --json", "usb-prio transfer cmdline");

    ASSERT_EQ_INT(nkn_build_z8_usb_prio_shooting("nknopen.exe", "wpd", "", &b), NKN_OK, "build z8 usb-prio shooting");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format usb-prio shooting");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --transport wpd z8 usb-prio shooting --json", "usb-prio shooting cmdline");

    /* Safety allowlist rejects unknown usb-prio subcommand */
    NknCommand bad;
    memset(&bad, 0, sizeof(bad));
    strcpy(bad.argv[0], "nknopen.exe");
    strcpy(bad.argv[1], "z8");
    strcpy(bad.argv[2], "usb-prio");
    strcpy(bad.argv[3], "bogus");
    bad.argc = 4;
    ASSERT_EQ_INT(nkn_validate_command_safe(&bad), NKN_ERR_RESTRICTED_OPCODE, "reject unknown z8 usb-prio subcmd");

    /* Parse direct status --json */
    const char *status_json =
        "{\"captured_at\":\"2026-12-19T15:40:00Z\",\"mode\":\"transfer\",\"sensor_active\":false,"
        "\"native_ptp\":true,\"sys_mode\":1,\"app_substate\":5,"
        "\"thermal\":{\"valid\":true,\"source\":\"nknprobe-ram\",\"main_c\":38.5,\"cmos_c\":39.69,"
        "\"wifi_c\":36.2,\"cfx_c\":37.4,\"max_c\":39.69,\"body_still_warn\":0,\"body_video_warn\":0,"
        "\"cfx_std_warn\":0,\"cfx_vid_warn\":0,\"hot_card_icon\":false,"
        "\"battery_valid\":true,\"battery_pct\":73,\"battery_mv\":7980,\"pd_active\":true,\"pd_mv\":9000,\"pd_ma\":1200}}";
    ASSERT_EQ_INT(nkn_parse_usb_prio_json(status_json, &t), 1, "parse direct usb-prio status json");
    ASSERT_EQ_STR(t.mode, "transfer", "status mode transfer");
    ASSERT_EQ_INT(t.thermal_valid, 1, "status thermal valid");
    ASSERT_EQ_INT(t.severity, 1, "status severity normal");
    ASSERT_EQ_INT(t.battery_pct, 73, "status battery pct");
    ASSERT_EQ_INT(t.pd_active, 1, "status pd active");
    nkn_format_usb_prio_temps(&t, temps, sizeof(temps));
    ASSERT_TRUE(strstr(temps, "CMOS: 39.69 C") != NULL && strstr(temps, "CFX: 37.40 C") != NULL && strstr(temps, "73% PD 9.0V") != NULL,
                "formatted 4-zone temp string");

    /* Parse wrapped transfer --json (uses after) */
    const char *transfer_json =
        "{\"target_mode\":\"transfer\",\"already_in_mode\":false,\"method\":\"native-app-0x00200019\","
        "\"before\":{\"mode\":\"shooting\",\"sensor_active\":true,\"thermal\":{\"valid\":true,\"source\":\"nknprobe-ram\",\"cmos_c\":52.0,\"main_c\":48.0,\"cfx_c\":46.0,\"wifi_c\":43.0,\"max_c\":52.0}},"
        "\"after\":{\"mode\":\"transfer\",\"sensor_active\":false,\"sys_mode\":1,\"app_substate\":5,"
        "\"thermal\":{\"valid\":true,\"source\":\"nknprobe-ram\",\"cmos_c\":47.5,\"main_c\":45.1,\"cfx_c\":44.2,\"wifi_c\":41.0,\"max_c\":47.5}}}";
    ASSERT_EQ_INT(nkn_parse_usb_prio_json(transfer_json, &t), 1, "parse wrapped transfer result json");
    ASSERT_EQ_STR(t.mode, "transfer", "wrapped transfer after mode");
    ASSERT_EQ_INT(t.severity, 1, "wrapped transfer severity normal");

    /* Parse wrapped shooting refusal (after is null -> falls back to before with overheat warning) */
    const char *refused_json =
        "{\"target_mode\":\"shooting\",\"before\":{\"mode\":\"transfer\",\"sensor_active\":false,"
        "\"thermal\":{\"valid\":true,\"source\":\"nknprobe-ram\",\"main_c\":56.0,\"cmos_c\":63.2,"
        "\"wifi_c\":49.0,\"cfx_c\":59.1,\"max_c\":63.2,\"body_still_warn\":1,\"hot_card_icon\":true}},\"after\":null}\n"
        "z8 usb-prio shooting failed: thermal ceiling exceeded";
    ASSERT_EQ_INT(nkn_parse_usb_prio_json(refused_json, &t), 1, "parse shooting refusal json");
    ASSERT_EQ_STR(t.mode, "transfer", "refused shooting keeps transfer mode from before");
    ASSERT_EQ_INT(t.max_warn_level, 1, "refused shooting warn level 1");
    ASSERT_EQ_INT(t.hot_card_icon, 1, "refused shooting hot card icon");
    ASSERT_EQ_INT(t.severity, 3, "refused shooting severity warn");

    ASSERT_EQ_INT(nkn_parse_usb_prio_json("plain text no json", &t), 0, "reject non-json usb-prio output");
}

static void test_i18n_and_lang(void) {
    NknI18nTable tbl;
    NknCommandBatch b;
    char cmdline[NKN_MAX_CMDLINE];
    char dirs[4][512];
    char fpath[512];

    nkn_i18n_init(&tbl);
    ASSERT_EQ_STR(nkn_i18n_get(&tbl, "gui.tab.ptp", "PTP Service (WPD / PTP-IP)"),
                  "PTP Service (WPD / PTP-IP)", "default fallback English before load");

    const char *sample_json =
        "\xEF\xBB\xBF{\n"
        "  \"gui.tab.ptp\": \"PTP \\u670D\\u52A1 (WPD / PTP-IP)\",\n"
        "  \"gui.tab.card\": \"\\u4E00\\u952E\\u5236\\u5361\",\n"
        "  \"gui.quote\": \"say \\\"YES\\\"\\\\now\\nline2\"\n"
        "}\n";
    ASSERT_EQ_INT(nkn_i18n_parse_json(&tbl, sample_json, strlen(sample_json)), 0, "parse flat JSON with BOM and unicode escapes");
    ASSERT_EQ_STR(nkn_i18n_get(&tbl, "gui.tab.ptp", "fallback"),
                  "PTP \xE6\x9C\x8D\xE5\x8A\xA1 (WPD / PTP-IP)", "decoded CJK unicode escape");
    ASSERT_EQ_STR(nkn_i18n_get(&tbl, "gui.quote", "fallback"),
                  "say \"YES\"\\now\nline2", "decoded JSON string escapes");
    ASSERT_EQ_STR(nkn_i18n_get(&tbl, "gui.missing", "English Default"),
                  "English Default", "missing key returns English fallback");

    /* Malformed JSON fails safely and keeps fallback working. */
    ASSERT_TRUE(nkn_i18n_parse_json(&tbl, "{\"bad\": 123}", 12) != 0, "reject non-string JSON value");
    ASSERT_EQ_STR(nkn_i18n_get(&tbl, "gui.tab.ptp", "PTP Service"), "PTP Service", "fallback restored on bad JSON");

    /* Locale directory resolution. */
    size_t nd = nkn_i18n_locale_dirs("D:\\custom_loc", "C:\\app\\dist\\nknopen-gui.exe", dirs, 4);
    ASSERT_EQ_INT((int)nd, 3, "3 candidate locale dirs");
    ASSERT_EQ_STR(dirs[0], "D:\\custom_loc", "env locale dir first");
    ASSERT_EQ_STR(dirs[1], "C:\\app\\dist\\locales", "sibling locales dir second");
    ASSERT_EQ_STR(dirs[2], "C:\\app\\locales", "parent locales dir third");

    ASSERT_EQ_INT(nkn_i18n_join_locale_file(dirs[1], "zh-CN", fpath, sizeof(fpath)), 0, "join locale file");
    ASSERT_EQ_STR(fpath, "C:\\app\\dist\\locales\\zh-CN.json", "joined zh-CN.json path");

    char fmt_out[256];
    nkn_i18n_format3("Format {target} (label={label}) via {port}",
                     "target", "\\\\.\\PhysicalDrive2",
                     "label", "NKNREC",
                     "port", "COM4", fmt_out, sizeof(fmt_out));
    ASSERT_EQ_STR(fmt_out, "Format \\\\.\\PhysicalDrive2 (label=NKNREC) via COM4", "placeholder format3");

    /* If repository locales/en.json and locales/zh-CN.json exist, verify real files parse cleanly. */
    FILE *fp_en = fopen("locales/en.json", "rb");
    if (fp_en) {
        fclose(fp_en);
        ASSERT_EQ_INT(nkn_i18n_load_file(&tbl, "locales/en.json", "en"), 0, "load real locales/en.json");
        ASSERT_TRUE(tbl.count > 50, "real en.json loaded >50 keys");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.ptp", ""), "") != 0, "real en.json has gui.tab.ptp");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.card", ""), "") != 0, "real en.json has gui.tab.card");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.backup", ""), "") != 0, "real en.json has gui.tab.backup");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.rescue", ""), "") != 0, "real en.json has gui.tab.rescue");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.cam", ""), "") != 0, "real en.json has gui.tab.cam");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.z8.lbl_region", ""), "") != 0, "real en.json has gui.z8.lbl_region");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.z8.btn_region_read", ""), "") != 0, "real en.json has gui.z8.btn_region_read");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.z8.btn_region_set", ""), "") != 0, "real en.json has gui.z8.btn_region_set");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.z8.chk_match_wireless", ""), "") != 0, "real en.json has gui.z8.chk_match_wireless");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.usbprio.btn_status", ""), "") != 0, "real en.json has gui.usbprio.btn_status");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.usbprio.btn_transfer", ""), "") != 0, "real en.json has gui.usbprio.btn_transfer");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.usbprio.btn_shooting", ""), "") != 0, "real en.json has gui.usbprio.btn_shooting");
    }
    FILE *fp_zh = fopen("locales/zh-CN.json", "rb");
    if (fp_zh) {
        fclose(fp_zh);
        ASSERT_EQ_INT(nkn_i18n_load_file(&tbl, "locales/zh-CN.json", "zh-CN"), 0, "load real locales/zh-CN.json");
        ASSERT_TRUE(tbl.count > 50, "real zh-CN.json loaded >50 keys");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.ptp", ""), "") != 0, "real zh-CN.json has gui.tab.ptp");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.card", ""), "") != 0, "real zh-CN.json has gui.tab.card");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.tab.cam", ""), "") != 0, "real zh-CN.json has gui.tab.cam");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.z8.chk_match_wireless", ""), "") != 0, "real zh-CN.json has gui.z8.chk_match_wireless");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.usbprio.btn_status", ""), "") != 0, "real zh-CN.json has gui.usbprio.btn_status");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.usbprio.btn_transfer", ""), "") != 0, "real zh-CN.json has gui.usbprio.btn_transfer");
        ASSERT_TRUE(strcmp(nkn_i18n_get(&tbl, "gui.usbprio.btn_shooting", ""), "") != 0, "real zh-CN.json has gui.usbprio.btn_shooting");
    }

    nkn_i18n_free(&tbl);

    /* --lang global flag injection across batches. */
    ASSERT_EQ_INT(nkn_is_valid_lang("en"), 1, "valid lang en");
    ASSERT_EQ_INT(nkn_is_valid_lang("zh-CN"), 1, "valid lang zh-CN");
    ASSERT_EQ_INT(nkn_is_valid_lang("bad lang!"), 0, "reject invalid lang");

    ASSERT_EQ_INT(nkn_build_ptp_probe_devices("nknopen.exe", "wpd", "", &b), NKN_OK, "build probe devices");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "zh-CN"), NKN_OK, "apply --lang zh-CN");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format with --lang");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang zh-CN --transport wpd probe devices", "cmdline with --lang before transport");

    ASSERT_EQ_INT(nkn_build_card_format("nknopen.exe", "\\\\.\\PhysicalDrive2", "NKNREC", "YES", &b), NKN_OK, "build card-format");
    ASSERT_EQ_INT(nkn_batch_apply_lang(&b, "en"), NKN_OK, "apply --lang en");
    ASSERT_EQ_INT(nkn_format_win_cmdline(&b.steps[0], cmdline, sizeof(cmdline)), NKN_OK, "format card-format with --lang");
    ASSERT_EQ_STR(cmdline, "nknopen.exe --lang en --yes sapp card-format --label NKNREC \\\\.\\PhysicalDrive2",
                  "card-format cmdline with --lang en");
}

int main(void) {
    test_quoting();
    test_discovery();
    test_confirm_gate();
    test_utf8_stream_and_parsers();
    test_tab1_ptp();
    test_tab2_card_prep();
    test_tab3_sapp_backup();
    test_tab4_eg_recovery();
    test_tab5_live_camera();
    test_wave4_patchbin_and_lens();
    test_usb_prio_cooling_and_thermal();
    test_opcode_guards();
    test_i18n_and_lang();

    printf("cmd_builder_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
