/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * cmd_builder.h — Pure C11 CLI command builder, Windows command-line quoting,
 * binary discovery, UTF-8 stream normalization, and confirmation gate for the
 * native Win32 nknopen desktop GUI.
 *
 * Independent open-source project; not affiliated with Nikon.
 * Zero platform-specific dependencies so host unit tests compile natively on
 * macOS/Linux (clang/gcc) as well as Windows (MinGW/MSVC).
 */
#ifndef NKNOPEN_WIN_CMD_BUILDER_H
#define NKNOPEN_WIN_CMD_BUILDER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NKN_MAX_ARGS        32
#define NKN_MAX_ARG_LEN     1024
#define NKN_MAX_CMDLINE     8192
#define NKN_MAX_BATCH       8
#define NKN_CAL_AREA_COUNT  5
#define NKN_MODEL_COUNT           7
#define NKN_TRANSPORT_COUNT       3
#define NKN_RESET_KIND_COUNT      6
#define NKN_CAM_MEDIA_COUNT       2
#define NKN_CAM_VR_COUNT          3
#define NKN_CAM_AF_MODE_COUNT     3
#define NKN_CAM_DRIVE_COUNT       7
#define NKN_CAM_BURST_DRIVE_COUNT 6
#define NKN_CAM_BURST_DUR_COUNT   5
#define NKN_PUBLIC_REGION_COUNT   2
#define NKN_PTP_BKP_SCOPE_COUNT   3
#define NKN_CARD_BKP_SCOPE_COUNT  5
#define NKN_BOOT_ORDER_COUNT      4
#define NKN_LENS_DIR_COUNT        2

typedef enum {
    NKN_OK = 0,
    NKN_ERR_INVALID_ARG = 1,
    NKN_ERR_CONFIRM_REQUIRED = 2,
    NKN_ERR_RESTRICTED_OPCODE = 3,
    NKN_ERR_BUFFER_TOO_SMALL = 4,
    NKN_ERR_NO_BACKUP_TARGETS = 5
} NknBuildError;

typedef struct {
    char argv[NKN_MAX_ARGS][NKN_MAX_ARG_LEN];
    size_t argc;
    char label[128];
    int is_dangerous;
} NknCommand;

typedef struct {
    NknCommand steps[NKN_MAX_BATCH];
    size_t count;
} NknCommandBatch;

typedef struct {
    const char *area_name;
    const char *file_name;
    const char *size_hex;
} NknCalArea;

typedef struct {
    const char *kind;
    const char *prop_hex;
    const char *display_label;
} NknResetMenuKind;

typedef struct {
    unsigned char pending[4];
    size_t pending_len;
    int prev_was_cr;
} NknUtf8StreamState;

/* Parsed telemetry from `nknopen z8 usb-prio {status|transfer|shooting} --json`. */
typedef struct {
    int parsed;
    char mode[24];            /* "transfer", "sensor-off", "shooting", "unknown" */
    char thermal_source[24];  /* "nknprobe-ram", "ptp-0xf271", "none" */
    int sensor_active;
    int native_ptp;
    int sys_mode;
    int app_substate;
    int thermal_valid;
    double main_c;
    double cmos_c;
    double wifi_c;
    double cfx_c;
    double max_c;
    int body_still_warn;
    int body_video_warn;
    int cfx_std_warn;
    int cfx_vid_warn;
    int hot_card_icon;
    int max_warn_level;
    int severity;             /* 0=unknown, 1=normal, 2=warm (>=50C), 3=warn (L1+/hot/58C+) */
    int battery_valid;
    int battery_pct;
    int battery_mv;
    int pd_active;
    int pd_mv;
    int pd_ma;
} NknUsbPrioTelemetry;

extern const NknCalArea NKN_CAL_AREAS[NKN_CAL_AREA_COUNT];
extern const char *const NKN_MODELS[NKN_MODEL_COUNT];
extern const char *const NKN_TRANSPORTS[NKN_TRANSPORT_COUNT];
extern const NknResetMenuKind NKN_RESET_KINDS[NKN_RESET_KIND_COUNT];
extern const char *const NKN_CAM_MEDIAS[NKN_CAM_MEDIA_COUNT];
extern const char *const NKN_CAM_VRS[NKN_CAM_VR_COUNT];
extern const char *const NKN_CAM_AF_MODES[NKN_CAM_AF_MODE_COUNT];
extern const char *const NKN_CAM_DRIVES[NKN_CAM_DRIVE_COUNT];
extern const char *const NKN_CAM_BURST_DRIVES[NKN_CAM_BURST_DRIVE_COUNT];
extern const unsigned int NKN_CAM_BURST_DURS_MS[NKN_CAM_BURST_DUR_COUNT];
extern const char *const NKN_PUBLIC_REGIONS[NKN_PUBLIC_REGION_COUNT];
extern const char *const NKN_PTP_BKP_SCOPES[NKN_PTP_BKP_SCOPE_COUNT];
extern const char *const NKN_CARD_BKP_SCOPES[NKN_CARD_BKP_SCOPE_COUNT];
extern const char *const NKN_BOOT_ORDERS[NKN_BOOT_ORDER_COUNT];
extern const char *const NKN_LENS_DIRS[NKN_LENS_DIR_COUNT];

/* Confirmation gate: returns 1 strictly when trimmed input equals "YES". */
int nkn_confirm_yes_match(const char *input);

/* Validation helpers. */
int nkn_is_valid_transport(const char *transport);
int nkn_is_valid_model(const char *model);
int nkn_is_valid_lang(const char *lang);
int nkn_is_valid_cam_media(const char *media);
int nkn_is_valid_cam_vr(const char *vr);
int nkn_is_valid_cam_af_mode(const char *af_mode);
int nkn_is_valid_cam_drive(const char *drive);
int nkn_is_valid_cam_burst_drive(const char *drive);
int nkn_is_valid_public_region(const char *dest);
int nkn_is_valid_ptp_backup_scope(const char *scope);
int nkn_is_valid_card_backup_scope(const char *scope);
int nkn_is_disallowed_raw_pair(unsigned int opcode, unsigned int subcode);
NknBuildError nkn_validate_command_safe(const NknCommand *cmd);

/* Injects --lang <code> as a global flag immediately after argv[0] on every step. */
NknBuildError nkn_batch_apply_lang(NknCommandBatch *batch, const char *lang);

/* Binary and sibling asset discovery. */
NknBuildError nkn_parse_bin_arg(int argc, const char *const *argv,
                                char *out_buf, size_t out_cap);
NknBuildError nkn_resolve_cli_path(const char *cli_override,
                                   const char *env_bin,
                                   const char *self_exe_path,
                                   char *out_buf, size_t out_cap);
NknBuildError nkn_resolve_default_sapp_payload(const char *self_exe_path,
                                               char *out_buf, size_t out_cap);
NknBuildError nkn_resolve_default_nknmod(const char *self_exe_path,
                                         char *out_buf, size_t out_cap);
NknBuildError nkn_resolve_default_ml_stub(const char *self_exe_path,
                                          char *out_buf, size_t out_cap);
NknBuildError nkn_resolve_default_ml_stub_manifest(const char *self_exe_path,
                                                   char *out_buf, size_t out_cap);
NknBuildError nkn_resolve_default_nknmod_dir(const char *self_exe_path,
                                             char *out_buf, size_t out_cap);

/* Windows CreateProcessW / CommandLineToArgvW argument quoting. */
NknBuildError nkn_quote_win_arg(const char *arg, char *out_buf, size_t out_cap);
NknBuildError nkn_format_win_cmdline(const NknCommand *cmd,
                                     char *out_buf, size_t out_cap);

/* PTP DateTime UTF-16LE PTP-String hex encoder (33 bytes -> 66 hex chars). */
NknBuildError nkn_encode_ptp_datetime_hex(int year, int mon, int day,
                                          int hour, int min, int sec,
                                          char *out_hex, size_t out_cap);

/* UTF-8 pipe stream normalizer (\n and \r -> \r\n, safe split multibyte). */
void nkn_utf8_stream_init(NknUtf8StreamState *st);
size_t nkn_utf8_stream_feed(NknUtf8StreamState *st,
                            const unsigned char *in, size_t in_len,
                            char *out, size_t out_cap);
size_t nkn_utf8_stream_flush(NknUtf8StreamState *st, char *out, size_t out_cap);

/* Output parsers for auto-populating COM port and removable disk dropdowns. */
size_t nkn_extract_com_ports(const char *output,
                             char out_ports[][32], size_t max_ports);
size_t nkn_extract_disk_paths(const char *output,
                              char out_paths[][128], size_t max_paths);
int nkn_extract_mount_root(const char *output, char *out_mount, size_t out_cap);
int nkn_parse_usb_prio_json(const char *output, NknUsbPrioTelemetry *out);
void nkn_format_usb_prio_temps(const NknUsbPrioTelemetry *t,
                               char *out_buf, size_t out_cap);

/* Tab 1: PTP Service (WPD / PTP-IP / sim). */
NknBuildError nkn_build_ptp_probe_devices(const char *bin,
                                          const char *transport,
                                          const char *ptpip_addr,
                                          NknCommandBatch *out);
NknBuildError nkn_build_ptp_probe_summary(const char *bin,
                                          const char *transport,
                                          const char *ptpip_addr,
                                          NknCommandBatch *out);
NknBuildError nkn_build_ptp_backup_5areas(const char *bin,
                                          const char *transport,
                                          const char *ptpip_addr,
                                          const char *out_dir,
                                          NknCommandBatch *out);
NknBuildError nkn_build_ptp_backup_full(const char *bin,
                                        const char *transport,
                                        const char *ptpip_addr,
                                        const char *scope,
                                        const char *out_dir,
                                        NknCommandBatch *out);
NknBuildError nkn_build_ptp_read_errlog(const char *bin,
                                        const char *transport,
                                        const char *ptpip_addr,
                                        NknCommandBatch *out);
NknBuildError nkn_build_ptp_time_sync(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      int year, int mon, int day,
                                      int hour, int min, int sec,
                                      const char *confirm_text,
                                      NknCommandBatch *out);
NknBuildError nkn_build_ptp_menu_reset(const char *bin,
                                       const char *transport,
                                       const char *ptpip_addr,
                                       const char *kind_name,
                                       unsigned int z8_mask,
                                       const char *confirm_text,
                                       NknCommandBatch *out);
NknBuildError nkn_build_z8_region_read(const char *bin,
                                       const char *transport,
                                       const char *ptpip_addr,
                                       NknCommandBatch *out);
NknBuildError nkn_build_z8_region_set(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      const char *dest,
                                      int match_wireless,
                                      const char *confirm_text,
                                      NknCommandBatch *out);
NknBuildError nkn_build_z8_usb_prio_status(const char *bin,
                                           const char *transport,
                                           const char *ptpip_addr,
                                           NknCommandBatch *out);
NknBuildError nkn_build_z8_usb_prio_transfer(const char *bin,
                                             const char *transport,
                                             const char *ptpip_addr,
                                             NknCommandBatch *out);
NknBuildError nkn_build_z8_usb_prio_shooting(const char *bin,
                                             const char *transport,
                                             const char *ptpip_addr,
                                             NknCommandBatch *out);

/* Tab 2: Card Prep. */
NknBuildError nkn_build_card_disks(const char *bin, NknCommandBatch *out);
NknBuildError nkn_build_card_inspect(const char *bin,
                                     const char *disk_path,
                                     NknCommandBatch *out);
NknBuildError nkn_build_card_mbr(const char *bin,
                                 const char *disk_path,
                                 const char *confirm_text,
                                 NknCommandBatch *out);
NknBuildError nkn_build_card_format(const char *bin,
                                    const char *disk_path,
                                    const char *label,
                                    const char *confirm_text,
                                    NknCommandBatch *out);
NknBuildError nkn_build_card_stage(const char *bin,
                                   const char *mount_dir,
                                   const char *payload_path,
                                   NknCommandBatch *out);
NknBuildError nkn_build_card_prep_offline(const char *bin,
                                          const char *mount_dir,
                                          const char *model,
                                          const char *eg_path,
                                          NknCommandBatch *out);
NknBuildError nkn_build_card_verify(const char *bin,
                                    const char *mount_dir,
                                    NknCommandBatch *out);
NknBuildError nkn_build_card_prep_backup(const char *bin,
                                         const char *mount_dir,
                                         const char *scope,
                                         const char *model,
                                         NknCommandBatch *out);
NknBuildError nkn_build_card_oneclick(const char *bin,
                                      const char *mount_dir,
                                      const char *model,
                                      const char *eg_path,
                                      const char *backup_scope,
                                      NknCommandBatch *out);
NknBuildError nkn_build_card_stage_nknmod(const char *bin,
                                          const char *mount_dir,
                                          const char *mod_path,
                                          NknCommandBatch *out);
NknBuildError nkn_build_z8_card_stage(const char *bin,
                                      const char *mount_dir,
                                      const char *dist_dir,
                                      const char *boot_order,
                                      int include_stub,
                                      NknCommandBatch *out);
NknBuildError nkn_build_z8_card_verify(const char *bin,
                                       const char *mount_dir,
                                       NknCommandBatch *out);

/* Tab 3: SAPP Full Backup. */
NknBuildError nkn_build_sapp_ports(const char *bin, NknCommandBatch *out);
NknBuildError nkn_build_sapp_models(const char *bin, NknCommandBatch *out);
NknBuildError nkn_build_sapp_probe(const char *bin,
                                   const char *port,
                                   NknCommandBatch *out);
NknBuildError nkn_build_sapp_backup(const char *bin,
                                    const char *port,
                                    const char *out_dir,
                                    int skip_nor,
                                    int skip_nand_phys,
                                    int skip_nand_logical,
                                    NknCommandBatch *out);

/* Tab 4: EG Recovery & Validators. */
NknBuildError nkn_build_verify_sapp(const char *bin,
                                    const char *sapp_path,
                                    NknCommandBatch *out);
NknBuildError nkn_build_verify_eg(const char *bin,
                                  const char *model,
                                  const char *eg_path,
                                  NknCommandBatch *out);
NknBuildError nkn_build_verify_li(const char *bin,
                                  const char *li_path,
                                  NknCommandBatch *out);
NknBuildError nkn_build_fw_unpack(const char *bin,
                                  const char *pkg_path,
                                  const char *out_dir,
                                  int extract_grid,
                                  NknCommandBatch *out);
NknBuildError nkn_build_flash_eg(const char *bin,
                                 const char *port,
                                 const char *model,
                                 const char *eg_path,
                                 const char *confirm_text,
                                 NknCommandBatch *out);
NknBuildError nkn_build_card_recover(const char *bin,
                                     const char *port,
                                     const char *confirm_text,
                                     NknCommandBatch *out);

/* Tab 5: Live Camera (Nikon Z 8 v3.12 USB PTP via z8 cam). */
NknBuildError nkn_build_z8_cam_status(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      NknCommandBatch *out);
NknBuildError nkn_build_z8_cam_af(const char *bin,
                                  const char *transport,
                                  const char *ptpip_addr,
                                  NknCommandBatch *out);
NknBuildError nkn_build_z8_cam_shoot(const char *bin,
                                     const char *transport,
                                     const char *ptpip_addr,
                                     const char *media,
                                     int with_af,
                                     NknCommandBatch *out);
NknBuildError nkn_build_z8_cam_burst(const char *bin,
                                     const char *transport,
                                     const char *ptpip_addr,
                                     const char *drive,
                                     unsigned int duration_ms,
                                     const char *media,
                                     NknCommandBatch *out);
NknBuildError nkn_build_z8_cam_set_vr(const char *bin,
                                      const char *transport,
                                      const char *ptpip_addr,
                                      const char *vr,
                                      const char *af_mode,
                                      const char *drive,
                                      NknCommandBatch *out);
NknBuildError nkn_build_z8_cam_liveview(const char *bin,
                                        const char *transport,
                                        const char *ptpip_addr,
                                        const char *frame_path,
                                        NknCommandBatch *out);

/* Tab 6: ml_stub Official Z8 v3.12 Firmware .bin Patcher. */
NknBuildError nkn_build_z8_inspect_bin(const char *bin,
                                       const char *in_path,
                                       const char *stub_path,
                                       const char *manifest_path,
                                       NknCommandBatch *out);
NknBuildError nkn_build_z8_patch_bin(const char *bin,
                                     const char *in_path,
                                     const char *stub_path,
                                     const char *manifest_path,
                                     const char *out_path,
                                     const char *version,
                                     const char *tag,
                                     int keep_version,
                                     int upgrade,
                                     NknCommandBatch *out);
NknBuildError nkn_build_z8_verify_bin(const char *bin,
                                      const char *baseline_in,
                                      const char *verify_path,
                                      const char *stub_path,
                                      const char *manifest_path,
                                      NknCommandBatch *out);
NknBuildError nkn_build_z8_revert_bin(const char *bin,
                                      const char *in_path,
                                      const char *out_path,
                                      const char *version,
                                      const char *tag,
                                      int keep_version,
                                      const char *confirm_text,
                                      NknCommandBatch *out);

/* Tab 7: Lens & E->Z Adapter Developer Debug & Guarded AF-Servo Bench (Gate 6G-3). */
NknBuildError nkn_build_z8_lens_readonly(const char *bin,
                                         const char *transport,
                                         const char *ptpip_addr,
                                         const char *dump_dir,
                                         const char *subcmd,
                                         const char *extra_flag,
                                         NknCommandBatch *out);
NknBuildError nkn_build_z8_lens_servo_step(const char *bin,
                                           const char *transport,
                                           const char *ptpip_addr,
                                           const char *dump_dir,
                                           const char *dir,
                                           unsigned int step,
                                           int dry_run,
                                           int dev_opt_in,
                                           const char *confirm_text,
                                           NknCommandBatch *out);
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
                                            NknCommandBatch *out);

/* Utility: selftest command builder. */
NknBuildError nkn_build_selftest(const char *bin, NknCommandBatch *out);

#ifdef __cplusplus
}
#endif

#endif /* NKNOPEN_WIN_CMD_BUILDER_H */
