/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Nikon Z 8 physical buttons, D-pad, command dials, and power-switch polling
 * HAL via SC2007 SPI0/SPI1 <-> EX2070 Sub-MCU (and optional direct GPIOs).
 *
 * Strictly fault-guarded via probe_read32() and gated behind
 * NKN_MODEL_DISC == 0x02u so non-Z8 targets never fault.
 */

#ifndef NKNBOOT_KEYPAD_H
#define NKNBOOT_KEYPAD_H

#include "nknboot.h"

/* Logical button bitmask */
#define KEY_NONE         0u
#define KEY_UP           (1u << 0)
#define KEY_DOWN         (1u << 1)
#define KEY_LEFT         (1u << 2)
#define KEY_RIGHT        (1u << 3)
#define KEY_OK           (1u << 4)
#define KEY_CENTER       (1u << 5)  /* Sub-selector joystick push */
#define KEY_MENU         (1u << 6)
#define KEY_DISP         (1u << 7)
#define KEY_PLAY         (1u << 8)
#define KEY_DELETE       (1u << 9)
#define KEY_I_MENU       (1u << 10)
#define KEY_ISO          (1u << 11)
#define KEY_AF_ON        (1u << 12)
#define KEY_FN1          (1u << 13)
#define KEY_FN2          (1u << 14)
#define KEY_MODE         (1u << 15)
#define KEY_MOVIE        (1u << 16)
#define KEY_SHUTTER_HALF (1u << 17)
#define KEY_SHUTTER_FULL (1u << 18)

/* Convenience masks for UI navigation */
#define KEY_CONFIRM_MASK (KEY_OK | KEY_CENTER)
#define KEY_BACK_MASK    (KEY_MENU | KEY_LEFT)

/* Verified Nikon Z 8 EX2070 SPI msg_id=4 battery pack type IDs (body[0x25]) */
#define KEYPAD_BATT_TYPE_UNKNOWN   0x00u
#define KEYPAD_BATT_TYPE_EN_EL15B  0x03u /* EN-EL15b (and 15b-emulating 3P packs) */
#define KEYPAD_BATT_TYPE_3P_OR_15B KEYPAD_BATT_TYPE_EN_EL15B
#define KEYPAD_BATT_TYPE_EN_EL15C  0x04u /* Genuine Nikon EN-EL15c */
#define KEYPAD_BATT_LOW_PCT_THRESH 25u   /* Red low-battery warning threshold (< 25%) */

typedef struct {
    uint32_t held;               /* Currently held buttons */
    uint32_t pressed;            /* Rising-edge buttons since last keypad_poll() */
    uint32_t released;           /* Falling-edge buttons since last keypad_poll() */
    int32_t  main_dial;          /* Main command dial detent delta since last poll */
    int32_t  sub_dial;           /* Sub-command dial detent delta since last poll */
    bool     ready;              /* Sub-MCU or Rear LCD capacitive touch active */
    bool     shutter_gpio_mode;  /* Legacy flag (always false on Z 8 SAPP; kept for ABI) */
    bool     touch_mode;         /* True when Z 8 I2C0 0x55 capacitive touchscreen is active */
    bool     touch_down;         /* True while finger is touching Rear LCD */
    bool     touch_tapped;       /* Rising-edge tap event consumed by keypad_poll() */
    uint16_t touch_x;            /* Native 0..1023 Rear LCD X coordinate */
    uint16_t touch_y;            /* Native 0..681 Rear LCD Y coordinate */
    bool     power_switch_known; /* True once at least one switch snapshot arrived */
    bool     power_switch_on;    /* Physical power switch state (true=ON, false=OFF) */
    bool     battery_known;      /* True once a battery report arrived */
    bool     battery_dual_soc;   /* True when EX2070 advertises dual SoC (body[0x27] != 0) */
    bool     battery_soc_from_fg;/* True when battery_pct came from fuel-gauge SPI byte */
    bool     battery_temp_valid; /* True when pack temperature byte (body[0x24]) was present */
    uint8_t  battery_pct;        /* Authoritative SoC 0..100 (body[0x15] / body[0x14] / LUT) */
    uint8_t  battery_soc_ch1;    /* Raw SPI fine SoC channel 1 (body[0x14]) */
    uint8_t  battery_soc_ch2;    /* Raw SPI fine SoC channel 2 (body[0x15]) */
    uint8_t  battery_type;       /* Pack type enum (body[0x25]: 0x03=15b/3P, 0x04=15c) */
    uint8_t  battery_soh_pct;    /* SOH / cap ratio % (body[0x12]; may exceed 100, e.g. 104) */
    uint8_t  battery_age;        /* Battery age 0..4 (body[0x10]) */
    uint8_t  battery_level;      /* Discrete level 0..5 (body[0x0D] or body[0x0C]) */
    uint8_t  external_power;     /* External DC / dummy-battery flag (body[0x06]) */
    uint8_t  pd_charging;        /* USB-PD charging active flag (body[0x16]) */
    uint8_t  battery_err;        /* Body comm/auth error code (body[0x0A], 0=OK) */
    int8_t   battery_temp_c;     /* Pack temperature in degC (body[0x24]) */
    uint16_t battery_mv;         /* Pack voltage in millivolts (body[0x18..0x19]) */
    uint32_t battery_shots;      /* Shots since last full charge (body[0x1C..0x1F]) */
    uint32_t packets_rx;         /* Valid Sub-MCU packets decoded */
    uint32_t switch_reports;     /* Family-2 switch snapshots decoded */
    uint32_t fault_trapped;      /* Non-zero if MMIO probe trapped */
} keypad_state_t;

/* Decode EX2070 SPI msg_id=4 battery body (body[0] == 3) into keypad_state_t. */
bool keypad_decode_battery_body(const uint8_t *body, uint16_t plen, keypad_state_t *out);

/* Compact UI pack label ("EN-EL15c" for 0x04, "3P" for 0x03, NULL when unknown). */
const char *keypad_battery_pack_label(uint8_t battery_type);

/* Initialize SC2007 SPI0/SPI1 <-> EX2070 Sub-MCU link (fault-safe). */
int  keypad_init(void);
bool keypad_is_ready(void);

/* Poll Sub-MCU RX packets & GPIOs, returning edge events and dial deltas. */
void keypad_poll(keypad_state_t *out);

/* Read current state without consuming pending edges or dial deltas. */
void keypad_peek(keypad_state_t *out);

/* True ONLY when power_switch_known && !power_switch_on. */
bool keypad_power_switch_is_off(void);

/* Low-level EX2070 256-byte SPI0 frame TX (shared by power.c for verified commands). */
int  keypad_send_submcu_frame(uint8_t msg_id, uint8_t prio,
                              const uint8_t *payload, uint16_t payload_len);

/* Deterministic input injection hooks (for in-guest / QEMU self-testing). */
void keypad_inject_state(uint32_t held_mask, int32_t main_dial_delta,
                         bool power_switch_known, bool power_switch_on);
void keypad_inject_touch(uint16_t x, uint16_t y, bool down);
bool keypad_inject_battery_body(const uint8_t *body, uint16_t plen);

#endif /* NKNBOOT_KEYPAD_H */
