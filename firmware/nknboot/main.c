/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * nknboot EL3 main orchestration:
 *   1. Banner, LED heartbeat, & Z 8 SAPP PG12 power-hold detection
 *   2. Fault-safe SC2007 DWC3 USB CDC-ACM early probe & gadget init
 *   3. Fault-safe SC2007 DISP framebuffer + EX2070 keypad/power-switch probe
 *   4. SC2007 SNOR init & BootFW/tail baseline report
 *   5. SC2007 EXS_NF NAND & ANAND FTL mount + NISI probe
 *   6. SC2007 CFexpress NVMe / SDHCI PIO & FAT32/exFAT mount
 *   7. On-camera bare-metal recovery UI render & optional interactive loop
 *   8. Offline card-only autonomous backup (NKNBKP.TXT) & unbrick (NKNREC.TXT)
 *   9. Optional in-guest NKNS v1 protocol self-test (NKNTEST.TXT opt-in)
 *  10. Live streaming NKNS v1 service loop & clean hardware power-off/reboot
 */

#include "nknboot.h"
#include "crypto.h"
#include "snor.h"
#include "nand.h"
#include "sdhci_fat32.h"
#include "usb_dwc3.h"
#include "display.h"
#include "keypad.h"
#include "power.h"
#include "camera_ui.h"
#include "recovery.h"
#include "backup_card.h"
#include "nkns_proto.h"

#ifndef NKN_USB_ONLY
#define NKN_USB_ONLY 0
#endif

typedef enum {
    LIVE_NONE = 0,
    LIVE_AUTO,
    LIVE_USB,
    LIVE_UART,
    LIVE_SEMIHOST,
} live_mode_t;

#if !NKN_HEADLESS_LED_ONLY
static camera_ui_t g_ui;
#endif

#if NKN_HEADLESS_LED_ONLY
static size_t inst_append_str(char *buf, size_t pos, size_t cap, const char *s) {
    while (s && *s && pos + 1u < cap) {
        buf[pos++] = *s++;
    }
    buf[pos] = '\0';
    return pos;
}

static size_t inst_append_u64(char *buf, size_t pos, size_t cap, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (v > 0ULL && n < (int)sizeof(tmp)) {
            tmp[n++] = (char)('0' + (v % 10ULL));
            v /= 10ULL;
        }
    }
    while (n > 0 && pos + 1u < cap) {
        buf[pos++] = tmp[--n];
    }
    buf[pos] = '\0';
    return pos;
}

static size_t inst_append_hex32(char *buf, size_t pos, size_t cap, uint32_t v) {
    static const char hx[] = "0123456789abcdef";
    for (int sh = 28; sh >= 0 && pos + 1u < cap; sh -= 4) {
        buf[pos++] = hx[(v >> sh) & 0xFu];
    }
    buf[pos] = '\0';
    return pos;
}

static void write_headless_install_log(const char *status_label,
                                       int brc,
                                       const card_backup_result_t *bres,
                                       int rrc,
                                       const recovery_result_t *rres,
                                       bool auto_parked) {
    char log[1024];
    size_t p = 0u;
    log[0] = '\0';
    p = inst_append_str(log, p, sizeof(log), "NKNINST=1\nMODEL=" NKN_MODEL_NAME "\nBUILD_TAG=" NKN_BUILD_TAG "\nSTATUS=");
    p = inst_append_str(log, p, sizeof(log), status_label);
    p = inst_append_str(log, p, sizeof(log), "\nBACKUP_RC=");
    p = inst_append_u64(log, p, sizeof(log), (uint64_t)brc);
    p = inst_append_str(log, p, sizeof(log), " DUMP_SLOT=");
    p = inst_append_u64(log, p, sizeof(log), bres ? bres->dump_slot : 0u);
    p = inst_append_str(log, p, sizeof(log), " SCOPE_DONE=0x");
    p = inst_append_hex32(log, p, sizeof(log), bres ? bres->scope_done : 0u);
    p = inst_append_str(log, p, sizeof(log), "\nNOR_BYTES=");
    p = inst_append_u64(log, p, sizeof(log), bres ? bres->nor_bytes : 0u);
    p = inst_append_str(log, p, sizeof(log), " NAND_PHYS_PAGES=");
    p = inst_append_u64(log, p, sizeof(log), bres ? bres->nand_phys_pages : 0u);
    p = inst_append_str(log, p, sizeof(log), " NAND_LOG_PAGES=");
    p = inst_append_u64(log, p, sizeof(log), bres ? bres->nand_log_pages : 0u);
    p = inst_append_str(log, p, sizeof(log), "\nPATCH_ATTEMPTED=");
    p = inst_append_u64(log, p, sizeof(log), (rres && rres->attempted) ? 1u : 0u);
    p = inst_append_str(log, p, sizeof(log), " PATCH_RC=");
    p = inst_append_u64(log, p, sizeof(log), (uint64_t)rrc);
    p = inst_append_str(log, p, sizeof(log), " UNITS_WRITTEN=");
    p = inst_append_u64(log, p, sizeof(log), rres ? rres->units_written : 0u);
    p = inst_append_str(log, p, sizeof(log), "\nBOOT_CRC32=0x");
    p = inst_append_hex32(log, p, sizeof(log), (rres && rres->attempted) ? rres->boot_crc_after : (bres ? bres->boot_crc32 : 0u));
    p = inst_append_str(log, p, sizeof(log), " TAIL_CRC32=0x");
    p = inst_append_hex32(log, p, sizeof(log), (rres && rres->attempted) ? rres->tail_crc_after : (bres ? bres->tail_crc32 : 0u));
    p = inst_append_str(log, p, sizeof(log), "\nSAPP_AUTO_PARKED=");
    p = inst_append_u64(log, p, sizeof(log), auto_parked ? 1u : 0u);
    p = inst_append_str(log, p, sizeof(log), "\n");

    fat32_write_file_t wf;
    if (fat32_create_root("NKNINST.LOG", &wf) == NKNS_OK) {
        (void)fat32_write(&wf, log, (uint32_t)p);
        (void)fat32_close(&wf);
    }
}

static void led_signal_error_bursts(uint32_t count, uint32_t on_us, uint32_t off_us) {
    for (uint32_t b = 0u; b < 3u; b++) {
        led_blink(count, on_us, off_us);
        delay_us(500000u);
    }
}
#endif

typedef struct {
    bool did_bkp;
    bool rec_attempted;
    bool did_work;
    bool all_ok;
    int  brc;
    int  rrc;
} offline_pipeline_res_t;

static void run_offline_card_pipeline(offline_pipeline_res_t *out) {
    offline_pipeline_res_t pr;
    kmemset(&pr, 0, sizeof(pr));
    pr.all_ok = true;

    card_backup_result_t bres;
    kmemset(&bres, 0, sizeof(bres));
    recovery_result_t rres;
    kmemset(&rres, 0, sizeof(rres));

    fat32_file_t probe_f;
    bool has_bkp_file = (fat32_open_root("NKNBKP.TXT", &probe_f) == NKNS_OK);
    bool has_rec_file = (fat32_open_root("NKNREC.TXT", &probe_f) == NKNS_OK);

    pr.brc = card_backup_run_from_card(&bres);
    pr.did_bkp = (pr.brc == NKNS_OK && bres.scope_done != 0u);

    /* Mandatory backup-before-patch safety gate: NEVER touch SNOR if backup failed. */
    if (pr.brc != NKNS_OK) {
        pr.did_work = true;
        pr.all_ok = false;
        uart_puts("NKNREC:ABORT reason=backup_failed rc=");
        uart_putdec((uint64_t)pr.brc);
        uart_puts("\n");
#if NKN_HEADLESS_LED_ONLY
        write_headless_install_log("ERR_BACKUP_ABORTED_PATCH", pr.brc, &bres, NKNS_OK, &rres, false);
        led_signal_error_bursts(6u, 90000u, 90000u);
#endif
        if (out) *out = pr;
        return;
    }

#if NKN_HEADLESS_LED_ONLY
    if (pr.did_bkp && has_rec_file) {
        /* Brief dark gap then solid LED ON while patching SNOR. */
        led_set(false);
        delay_us(350000u);
        led_set(true);
    } else if (!has_bkp_file && has_rec_file) {
        led_set(true);
    }
#else
    (void)has_bkp_file;
    (void)has_rec_file;
#endif

    pr.rrc = recovery_run_from_card(&rres);
    pr.rec_attempted = rres.attempted;
    pr.did_work = pr.did_bkp || pr.rec_attempted;

    if (pr.rec_attempted && pr.rrc != NKNS_OK) {
        pr.all_ok = false;
#if NKN_HEADLESS_LED_ONLY
        led_set(false);
        write_headless_install_log("ERR_PATCH_FAILED", pr.brc, &bres, pr.rrc, &rres, false);
        led_signal_error_bursts(4u, 140000u, 140000u);
#endif
        if (out) *out = pr;
        return;
    }

#if NKN_HEADLESS_LED_ONLY
    if (pr.did_work) {
        bool parked = (fat32_rename_root("SAPPLED.BIN", "SAPPLED.DON") == NKNS_OK);
        if (parked) {
            uart_puts("NKNBOOT:AUTO_PARK SAPPLED.BIN -> SAPPLED.DON\n");
        }
        write_headless_install_log("OK", pr.brc, &bres, pr.rrc, &rres, parked);
        led_set(false);
        delay_us(250000u);
        /* Unambiguous completion cadence: 3 crisp slow blinks. */
        led_blink(3u, 300000u, 300000u);
    }
#endif

    if (out) *out = pr;
}

static int usb_io_read(void *ctx, uint8_t *dst, size_t len) {
    (void)ctx;
    return usb_cdc_read_exact(dst, len);
}

static int usb_io_write(void *ctx, const uint8_t *src, size_t len) {
    (void)ctx;
    return usb_cdc_write_bytes(src, len);
}

static int uart_io_read(void *ctx, uint8_t *dst, size_t len) {
    (void)ctx;
    return uart_read_exact(dst, len);
}

static int uart_io_write(void *ctx, const uint8_t *src, size_t len) {
    (void)ctx;
    return uart_write_bytes(src, len);
}

static int semi_io_read(void *ctx, uint8_t *dst, size_t len) {
    (void)ctx;
    return semihost_read_exact(dst, len);
}

static int semi_io_write(void *ctx, const uint8_t *src, size_t len) {
    (void)ctx;
    return semihost_write_bytes(src, len);
}

static bool contains_token_icase(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = kstrlen(needle);
    if (nlen == 0u || hlen < nlen) {
        return false;
    }
    for (size_t i = 0; i + nlen <= hlen; i++) {
        bool match = true;
        for (size_t j = 0; j < nlen; j++) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'a' && a <= 'z') a = (char)(a - 'a' + 'A');
            if (b >= 'a' && b <= 'z') b = (char)(b - 'a' + 'A');
            if (a != b) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

static live_mode_t detect_live_mode_from_card(void) {
    if (!card_is_ready()) {
        return LIVE_NONE;
    }
    fat32_file_t live_file;
    if (fat32_open_root("NKNLIVE.TXT", &live_file) != NKNS_OK) {
        return LIVE_NONE;
    }
    char buf[256];
    kmemset(buf, 0, sizeof(buf));
    uint32_t want = live_file.file_size;
    if (want > sizeof(buf) - 1u) {
        want = (uint32_t)(sizeof(buf) - 1u);
    }
    uint32_t got = 0u;
    if (want > 0u) {
        (void)fat32_read(&live_file, buf, want, &got);
    }
    if (contains_token_icase(buf, got, "SEMIHOST")) {
        return LIVE_SEMIHOST;
    }
    if (contains_token_icase(buf, got, "UART")) {
        return LIVE_UART;
    }
    if (contains_token_icase(buf, got, "USB")) {
        return LIVE_USB;
    }
    return LIVE_AUTO;
}

static void init_display_and_keypad(void) {
    power_init();

#if NKN_HEADLESS_LED_ONLY
    uart_puts("NKNBOOT:HEADLESS_LED_ONLY=1\n");
    return;
#else
    int drc = display_init();
    if (drc == NKNS_OK) {
        display_info_t di;
        display_get_info(&di);
        uart_puts("NKNBOOT:DISP ready ");
        uart_putdec(di.width);
        uart_putc('x');
        uart_putdec(di.height);
        uart_puts(" color=0x");
        uart_puthex64(di.color_phys);
        uart_puts("\n");
    } else {
        uart_puts("NKNBOOT:DISP unavailable rc=");
        uart_putdec((uint64_t)drc);
        uart_puts("\n");
    }

    int krc = keypad_init();
    if (krc == NKNS_OK) {
        keypad_state_t ks;
        keypad_peek(&ks);
        uart_puts("NKNBOOT:KEYPAD ready rx=");
        uart_putdec(ks.packets_rx);
        uart_puts(" touch=");
        uart_putdec(ks.touch_mode ? 1u : 0u);
        uart_puts(" pwr_known=");
        uart_putdec(ks.power_switch_known ? 1u : 0u);
        uart_puts("\n");
    } else {
        uart_puts("NKNBOOT:KEYPAD unavailable rc=");
        uart_putdec((uint64_t)krc);
        uart_puts("\n");
    }
#endif
}

static void run_live_usb_service(void) {
    nkns_transport_t io;
    io.ctx = NULL;
    io.read_exact = usb_io_read;
    io.write_all = usb_io_write;

    uart_puts("NKNBOOT:LIVE transport=usb_cdc\n");

    uint64_t freq = arch_cntfrq();
    uint64_t hb_period = freq + (freq / 5ULL); /* 1.2 s heartbeat while awaiting host */
    uint64_t hb_on = freq / 12ULL;             /* ~83 ms pulse */

    bool offline_card_checked = (NKN_USB_ONLY != 0);
    bool offline_card_done = false;
    bool offline_card_err = false;
    uint64_t wait_enter = arch_cntpct();
    uint64_t offline_delay = freq * 2ULL; /* 2.0 s quiet window before offline card trigger */

#if !NKN_HEADLESS_LED_ONLY
    /* Bring up NAND & Card early while keeping USB polling alive so Touch UI
     * immediately knows backup presence (has_valid_backup) & patch state even
     * when a USB-C cable is already plugged in at boot. */
    if (display_is_ready()) {
        camera_ui_init(&g_ui);
        camera_ui_render(&g_ui);
        if (!nand_is_ready()) {
            (void)nand_init_and_mount();
            usb_cdc_poll();
        }
        if (!card_is_ready()) {
            (void)card_init_and_mount();
            usb_cdc_poll();
        }
        camera_ui_refresh_telemetry(&g_ui);
        recovery_log_preflight(&g_ui.fw_compat);
        camera_ui_render(&g_ui);
    }
#endif

    /*
     * Unified non-blocking real-hardware USB CDC-ACM + Touch UI service loop:
     *   - Touch screen & keypad ALWAYS remain live even while USB is connected!
     *   - Whenever a USB host sends an NKNS v1 frame (usb_cdc_rx_available() > 0),
     *     dispatch that single frame atomically and immediately resume touch polling.
     *   - Slow heartbeat LED while awaiting USB host; solid LED ON while configured.
     *   - If no USB host appears within 2 s, run one-shot offline card trigger
     *     (NKNBKP.TXT / NKNREC.TXT), flushing cleanly on completion.
     */
    uint64_t phase_start = arch_cntpct();
    bool led_state = false;
    bool prev_usb_ready = false;
    uint64_t last_ui_poll = arch_cntpct();

    for (;;) {
        usb_cdc_poll();

        if (power_poll_switch_off()) {
            power_shutdown_clean(POWER_REASON_SWITCH_OFF, false);
            return;
        }

        bool usb_ready = usb_cdc_is_ready();
        if (usb_ready != prev_usb_ready) {
            prev_usb_ready = usb_ready;
            if (usb_ready) {
                nkns_serve_reset();
                led_set(true);
                led_state = true;
            } else {
                led_set(false);
                led_state = false;
                phase_start = arch_cntpct();
            }
#if !NKN_HEADLESS_LED_ONLY
            if (display_is_ready()) {
                camera_ui_refresh_telemetry(&g_ui);
                camera_ui_set_progress(&g_ui,
                                       usb_ready ? "USB connected (touchscreen active)"
                                                 : "USB disconnected",
                                       0u, 100u,
                                       usb_ready ? UI_LOG_OK : UI_LOG_INFO);
            }
#endif
        }

        /* 1. Service pending USB NKNS v1 frame without blocking touch UI. */
        if (usb_ready && usb_cdc_rx_available() > 0u) {
            int rc = nkns_process_one_frame(&io);
            if (power_poll_switch_off()) {
                power_shutdown_clean(POWER_REASON_SWITCH_OFF, false);
                return;
            }
            if (nkns_reboot_requested()) {
                uart_puts("NKNBOOT:REBOOT requested\n");
                power_shutdown_clean(POWER_REASON_HOST_REBOOT, false);
                return;
            }
            if (nkns_exit_requested()) {
                uart_puts("NKNBOOT:LIVE_EXIT rc=0\n");
                if (power_hw_pin_ok()) {
                    power_shutdown_clean(POWER_REASON_HOST_EXIT, false);
                }
                return;
            }
#if !NKN_HEADLESS_LED_ONLY
            if (rc == NKNS_OK && display_is_ready()) {
                camera_ui_refresh_telemetry(&g_ui);
                g_ui.dirty = true;
            }
#else
            (void)rc;
#endif
        }

        /* 2. ALWAYS poll touchscreen / keypad — works identically with or without USB! */
#if !NKN_HEADLESS_LED_ONLY
        if (keypad_is_ready()) {
            keypad_state_t ks;
            keypad_poll(&ks);
            camera_ui_action_t act = camera_ui_handle_input(&g_ui, &ks);
            if (act == UI_ACTION_POWER_OFF) {
                power_shutdown_clean(POWER_REASON_SWITCH_OFF, false);
                return;
            } else if (act == UI_ACTION_REFRESH) {
                if (!card_is_ready()) {
                    (void)card_init_and_mount();
                }
                if (!nand_is_ready()) {
                    (void)nand_init_and_mount();
                }
                camera_ui_refresh_telemetry(&g_ui);
            } else if (act == UI_ACTION_RUN_ITEM) {
                camera_ui_exec_t ex = camera_ui_execute_current(&g_ui);
                if (ex == UI_EXEC_POWER_OFF) {
                    power_shutdown_clean(POWER_REASON_UI_MENU, false);
                    return;
                }
            }
            if (g_ui.dirty && display_is_ready()) {
                camera_ui_render(&g_ui);
            }
        }
        if ((arch_cntpct() - last_ui_poll) >= (freq / 2ULL)) {
            last_ui_poll = arch_cntpct();
            if (display_is_ready() && g_ui.usb_saw_host != usb_cdc_saw_host()) {
                camera_ui_refresh_telemetry(&g_ui);
                camera_ui_render(&g_ui);
            }
        }
#else
        (void)last_ui_poll;
#endif

        /* 3. One-shot offline headless card trigger (NKNBKP.TXT / NKNREC.TXT) if no USB host. */
        if (!usb_ready && !offline_card_checked && !usb_cdc_saw_host() &&
            (arch_cntpct() - wait_enter) >= offline_delay) {
            offline_card_checked = true;
#if !NKN_HEADLESS_LED_ONLY
            if (!nand_is_ready()) {
                (void)nand_init_and_mount();
            }
#endif
            if (card_is_ready() || card_init_and_mount() == NKNS_OK) {
                offline_pipeline_res_t pr;
                run_offline_card_pipeline(&pr);

                if (pr.did_work) {
                    if (pr.all_ok && power_hw_pin_ok()) {
#if !NKN_HEADLESS_LED_ONLY
                        if (pr.rec_attempted && !pr.did_bkp && pr.all_ok) {
                            led_blink(3u, 220000u, 220000u);
                        }
#endif
                        power_shutdown_clean(POWER_REASON_CARD_DONE, false);
                        return;
                    }
                    card_shutdown();
                    offline_card_done = true;
                    offline_card_err = !pr.all_ok;
                    uart_puts(pr.all_ok
                                  ? "NKNBOOT:CARD_DONE_IDLE safe_power_off=1\n"
                                  : "NKNBOOT:CARD_ERR_HALT safe_power_off=1\n");
                }
            }
#if !NKN_HEADLESS_LED_ONLY
            if (display_is_ready()) {
                camera_ui_refresh_telemetry(&g_ui);
                camera_ui_render(&g_ui);
            }
#endif
        }

        /* 4. Status LED heartbeat when not USB-configured. */
        if (!usb_ready) {
            uint64_t dt = arch_cntpct() - phase_start;
            if (dt >= hb_period) {
                phase_start = arch_cntpct();
                dt = 0u;
            }
            bool want_on = false;
            if (usb_cdc_saw_host()) {
                want_on = (dt < hb_on) || (dt >= (hb_on * 2ULL) && dt < (hb_on * 3ULL));
            } else if (offline_card_done && offline_card_err) {
#if NKN_HEADLESS_LED_ONLY
                want_on = false;
#else
                want_on = ((dt / hb_on) < 10ULL) && (((dt / hb_on) & 1ULL) == 0ULL);
#endif
            } else if (offline_card_done) {
                want_on = (dt < hb_on) ||
                          (dt >= (hb_on * 2ULL) && dt < (hb_on * 3ULL)) ||
                          (dt >= (hb_on * 4ULL) && dt < (hb_on * 5ULL));
            } else {
                want_on = (dt < hb_on);
            }
            if (want_on != led_state) {
                led_set(want_on);
                led_state = want_on;
            }
        }
        __asm__ volatile("yield");
    }
}

static void run_live_service(live_mode_t mode) {
    nkns_transport_t io;
    const char *label = "none";

    if (mode == LIVE_SEMIHOST) {
        io.ctx = NULL;
        io.read_exact = semi_io_read;
        io.write_all = semi_io_write;
        label = "semihost";
    } else if (mode == LIVE_USB || (mode == LIVE_AUTO && usb_dwc3_present())) {
        if (!usb_dwc3_present()) {
            uart_puts("NKNBOOT:LIVE skip reason=usb_not_present\n");
            return;
        }
        run_live_usb_service();
        return;
    } else if (mode == LIVE_UART || mode == LIVE_AUTO) {
        uart_rx_enable();
        io.ctx = NULL;
        io.read_exact = uart_io_read;
        io.write_all = uart_io_write;
        label = "uart0";
    } else {
        return;
    }

    uart_puts("NKNBOOT:LIVE transport=");
    uart_puts(label);
    uart_puts("\n");

    int rc = nkns_serve_loop(&io);
    if (nkns_reboot_requested()) {
        uart_puts("NKNBOOT:REBOOT requested\n");
        power_shutdown_clean(POWER_REASON_HOST_REBOOT, false);
    } else {
        uart_puts("NKNBOOT:LIVE_EXIT rc=");
        uart_putdec((uint64_t)rc);
        uart_puts("\n");
        if (rc == NKNS_OK && power_hw_pin_ok()) {
            power_shutdown_clean(POWER_REASON_HOST_EXIT, false);
        }
    }
}

void nknboot_main(void) {
    /* Configure LED, restart SC2007 ARM Generic Timer (0x0D14_0000), & probe UART0. */
    led_init();
    timer_init();
    uart_init();

    /*
     * Clean 300 ms dark gap separating BootFW's card-read solid LED from nknboot,
     * followed by Stage-1 single crisp blink (150 ms ON / 250 ms OFF).
     */
    led_set(false);
    delay_us(300000u);
    led_blink(1u, 150000u, 250000u);

    uint32_t el = arch_current_el();
    uart_puts("NKNBOOT:START model=" NKN_MODEL_NAME " tag=" NKN_BUILD_TAG " el=");
    uart_putdec(el);
    uart_puts(" cntfrq=");
    uart_putdec(arch_cntfrq());
    uart_puts("\n");

    /* Snapshot BootFW's active OSPI Octal-DDR XIP config (zero writes). */
    snor_init();

    /*
     * Bring up SC2007 USB0 DWC3 CDC-ACM early so real hardware enumerates
     * immediately without being blocked by NOR CRC or NAND/SD probes.
     */
    int urc = usb_dwc3_init();
    usb_dwc3_status_t ust;
    usb_dwc3_get_status(&ust);
    if (urc == NKNS_OK) {
        uart_puts("NKNBOOT:USB dwc3 ready base=0x");
        uart_puthex64(ust.base_addr);
        uart_puts(" snpsid=0x");
        uart_puthex32(ust.snpsid);
        uart_puts("\n");
        /* Stage-2 visible double-blink: DWC3 core + TCA + PHY ready & D+ attached. */
        for (int b = 0; b < 2; b++) {
            led_set(true);
            uint64_t t0 = arch_cntpct();
            uint64_t d = arch_cntfrq() / 10ULL; /* 100 ms */
            uint32_t sp = 0u;
            while ((arch_cntpct() - t0) < d && ++sp < 2000000u) {
                usb_cdc_poll();
                __asm__ volatile("yield");
            }
            led_set(false);
            t0 = arch_cntpct();
            sp = 0u;
            while ((arch_cntpct() - t0) < d && ++sp < 2000000u) {
                usb_cdc_poll();
                __asm__ volatile("yield");
            }
        }
    } else {
        uart_puts("NKNBOOT:USB dwc3 unavailable base=0x");
        uart_puthex64(ust.base_addr);
        uart_puts(" snpsid=0x");
        uart_puthex32(ust.snpsid);
        uart_puts(" fault=");
        uart_putdec(ust.fault_trapped);
        uart_puts("\n");
        /* On real SC2007 hardware, blink exact failure code (3=SNPSID, 4=CSFTRST, 5=DEPCMD). */
        if (ust.crg_live != 0u && ust.init_fail_code >= 3u) {
            led_blink((uint32_t)ust.init_fail_code, 120000u, 120000u);
        }
    }

    /* Probe fault-safe Z 8 display, Sub-MCU keypad, and PG12 power-hold state. */
    init_display_and_keypad();

    /*
     * On real EXPEED 7 hardware where USB0 DWC3 initialized cleanly, enter the
     * continuous live USB CDC-ACM + on-camera UI service loop immediately.
     */
    if (usb_dwc3_present()) {
        run_live_usb_service();
        usb_dwc3_stop();
        card_shutdown();
        display_shutdown();
        uart_puts("NKNBOOT:DONE erases=");
        uart_putdec(snor_stat_erases());
        uart_puts(" programs=");
        uart_putdec(snor_stat_programs());
        uart_puts("\n");
        return;
    }

    /* Compute BootFW/tail baseline CRC-32 (QEMU / offline card-only path). */
    uint32_t boot_crc = 0;
    uint32_t tail_crc = 0;
    snor_crc32(0u, SC2007_SNOR_BOOT_END, &boot_crc);
    snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &tail_crc);
    uart_puts("NKNBOOT:SNOR ready boot_crc=0x");
    uart_puthex32(boot_crc);
    uart_puts(" tail_crc=0x");
    uart_puthex32(tail_crc);
    uart_puts("\n");

    /* Initialize EXS_NF NAND & mount read-only ANAND FTL (fault-safe). */
    int nrc = nand_init_and_mount();
    if (usb_dwc3_present()) {
        usb_cdc_poll();
    }
    if (nrc == NKNS_OK) {
        nand_info_t ni;
        nand_get_info(&ni);
        uart_puts("NKNBOOT:NAND mounted blocks=");
        uart_putdec(ni.total_blocks);
        uart_puts(" root_blk=");
        uart_putdec(ni.root_block);
        uart_puts(" lpages=");
        uart_putdec(ni.logical_pages);
        uart_puts(" mapped=");
        uart_putdec(ni.mapped_pages);
        uart_puts(" sb_seq=");
        uart_putdec(ni.sb_seq);
        uart_puts(" lpn0=");
        for (int i = 0; i < 4; i++) {
            char c = (char)ni.nisi_magic[i];
            uart_putc((c >= 0x20 && c <= 0x7E) ? c : '.');
        }
        uart_puts("\n");
    } else {
        uart_puts("NKNBOOT:NAND unavailable rc=");
        uart_putdec((uint64_t)nrc);
        uart_puts("\n");
    }

    /* Initialize CFexpress NVMe / SDHCI PIO & mount FAT32/exFAT card (fault-safe). */
    int crc = card_init_and_mount();
    if (usb_dwc3_present()) {
        usb_cdc_poll();
    }
    if (crc == NKNS_OK) {
        card_info_t ci;
        card_get_info(&ci);
        uart_puts("NKNBOOT:CARD mounted backend=");
        uart_puts(ci.backend == CARD_BACKEND_NVME_CFE ? "CFE_NVME" : "SDHCI");
        uart_puts(" fs=");
        uart_puts(ci.fs_type == CARD_FS_EXFAT ? "EXFAT" : "FAT32");
        uart_puts(" sdhc=");
        uart_putdec(ci.sdhc);
        uart_puts(" part_lba=");
        uart_putdec(ci.part_lba);
        uart_puts(" part_secs=");
        uart_putdec(ci.part_sectors);
        uart_puts(" spc=");
        uart_putdec(ci.sec_per_clus_u32);
        uart_puts("\n");
    } else {
        uart_puts("NKNBOOT:CARD unavailable rc=");
        uart_putdec((uint64_t)crc);
        uart_puts("\n");
    }

    /* Render initial on-camera dashboard frame if SC2007 DISP is active. */
#if !NKN_HEADLESS_LED_ONLY
    if (display_is_ready()) {
        camera_ui_init(&g_ui);
        g_ui.boot_crc_valid = true;
        g_ui.boot_crc32 = boot_crc;
        g_ui.tail_crc32 = tail_crc;
        recovery_log_preflight(&g_ui.fw_compat);
        camera_ui_render(&g_ui);
        uart_puts("NKNBOOT:UI rendered\n");
    }
#endif

    /* Offline zero-USB autonomous backup (NKNBKP.TXT) strictly BEFORE recovery (NKNREC.TXT). */
    offline_pipeline_res_t pr;
    run_offline_card_pipeline(&pr);

    if (pr.did_work && pr.all_ok && power_hw_pin_ok()) {
#if !NKN_HEADLESS_LED_ONLY
        if (pr.rec_attempted && !pr.did_bkp && pr.all_ok) {
            led_blink(3u, 220000u, 220000u);
        }
#endif
        power_shutdown_clean(POWER_REASON_CARD_DONE, false);
    }

    /* Optional in-guest NKNS v1 protocol & fault-trap self-test when NKNTEST.TXT exists. */
    fat32_file_t test_marker;
    if (card_is_ready() && fat32_open_root("NKNTEST.TXT", &test_marker) == NKNS_OK) {
        nkns_run_selftest();
    }

#if !NKN_HEADLESS_LED_ONLY
    /* Optional interactive on-camera UI session when NKNUI.TXT opts in (QEMU / bench test). */
    fat32_file_t ui_marker;
    if (card_is_ready() && display_is_ready() &&
        fat32_open_root("NKNUI.TXT", &ui_marker) == NKNS_OK) {
        uart_puts("NKNBOOT:UI interactive_enter\n");
        camera_ui_exec_t uex = camera_ui_run_loop(&g_ui, 0u);
        uart_puts("NKNBOOT:UI interactive_exit code=");
        uart_putdec((uint64_t)uex);
        uart_puts("\n");
        if (uex == UI_EXEC_POWER_OFF) {
            power_reason_t why = keypad_power_switch_is_off()
                                     ? POWER_REASON_SWITCH_OFF
                                     : POWER_REASON_UI_MENU;
            power_shutdown_clean(why, false);
        }
    }
#endif

    /*
     * Enter live streaming NKNS v1 service loop:
     *   - On QEMU (usb_dwc3_present() == false), enter live loop only when
     *     NKNLIVE.TXT opts in, keeping autonomous batch tests non-blocking.
     */
    live_mode_t live_mode = detect_live_mode_from_card();
    if (live_mode != LIVE_NONE) {
        run_live_service(live_mode);
    }

    card_shutdown();
    uart_puts("NKNBOOT:DONE erases=");
    uart_putdec(snor_stat_erases());
    uart_puts(" programs=");
    uart_putdec(snor_stat_programs());
    uart_puts("\n");
}
