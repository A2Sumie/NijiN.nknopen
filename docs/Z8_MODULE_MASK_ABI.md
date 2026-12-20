# Nikon Z 8 v3.12 NKNMOD Module Enable/Disable Bitmask ABI (`NKX2_TAG_MOD_MASK = 0x001C`)

> **Status**: Frozen v1 ABI Contract (Clean-Room Apache-2.0)  
> **Scope**: Shared contract between `firmware/nknmod/` (`mod_cfg.{h,c}`, OSD/runtime module gating) and host tooling (`internal/z8/nknc_v2.go`, `internal/z8/card_stage.go`, `cmd/nknopen/`).  
> **Non-Goal**: **Zero bundled presets.** Every bit represents one independent, granular optional feature module. Users compose their own exact subset via on-camera System settings or `nknopen z8 profile modules` / `nknopen z8 card stage --disable ...`.

---

## 1. Wire Format (`NKX2_TAG_MOD_MASK = 0x001C`)

`NKX2_TAG_MOD_MASK` is carried inside the optional `"NKX2"` v1 TLV trailer appended to `NKNMOD.CFG` or any `\NKNMOD\PROF\*.CFG` (`\NKNCFG\*.CFG`) profile file.

| Field | Offset | Type | Description |
|---|---:|---|---|
| `tag` | `+0x00` | `u16` LE | **`0x001C`** (`NKX2_TAG_MOD_MASK`; `0x001A` is `NKX2_TAG_UIPREFS`, `0x001B` is `NKX2_TAG_PB_QUICK`) |
| `len` | `+0x02` | `u16` LE | **`8`** (`0x0008` bytes exact) |
| `mask_lo` | `+0x04` | `u32` LE | Enable bitmask for bits `0..31` (`1 = enabled`, `0 = disabled`) |
| `mask_hi` | `+0x08` | `u32` LE | Enable bitmask for bits `32..63` (`1 = enabled`, `0 = disabled`, reserved for future modules) |

### Semantic & Backward-Compatibility Rules

1. **Bit polarity**: `1 = module enabled`, `0 = module disabled`.
2. **Absent TLV default**: When tag `0x001C` is absent from an `NKNC` / `NKX2` file (including legacy 64-byte `NKNC` v1 files), the effective mask is **`0xFFFFFFFF_FFFFFFFF`** (`mask_lo = 0xFFFFFFFF`, `mask_hi = 0xFFFFFFFF`) — all optional modules enabled.
3. **Omission on encode**: When `mask_lo == 0xFFFFFFFF && mask_hi == 0xFFFFFFFF`, encoders **MUST omit** tag `0x001C` so default configurations remain 100% byte-identical to 64-byte legacy `NKNC` v1 files when no other `NKX2` tags are active.
4. **Malformed length handling**: If a reader encounters tag `0x001C` with `len != 8`, it MUST ignore the tag and keep the safe default `0xFFFFFFFF_FFFFFFFF` (never failing `NKNC` v1 body parsing).
5. **Reserved bits (`22..63`)**:
   - Individual `--disable <slug,...>` / `--enable <slug,...>` operations clear/set **only** the named bits, leaving all unspecified and reserved bits untouched.
   - Bulk `--disable-all` sets `mask = 0x00000000_00000000` (disabling every optional module while keeping Core always protected).
   - Bulk `--enable-all` sets `mask = 0xFFFFFFFF_FFFFFFFF` (re-enabling all modules and omitting TLV `0x001C`).
   - Host & firmware decoders preserve all 64 bits verbatim across read/write round-trips.
6. **Snapshot CRC-32 (`mod_cfg_snapshot_crc32`)**: When `mask != 0xFFFFFFFF_FFFFFFFF`, firmware and host snapshot fingerprint calculations append the 8-byte LE `(mask_lo, mask_hi)` payload after existing optional extension fields so Quick Profile dirty-state detection tracks module mask changes while keeping all-enabled default CRCs 100% unchanged.

---

## 2. Permanently Protected Core (Never Maskable)

The following subsystems have **no** bit in `NKX2_TAG_MOD_MASK` and **cannot** be disabled by any mask value (including `0x00000000_00000000`):

- **`DISP+i` OSD Entry & Layer-1 Renderer**: Trigger detection, overlay drawing, and button navigation.
- **`System` Tab & Safety Controls**: Language, Config Profiles, Module Enable/Disable manager, Boot Media Order, Switch `NKNMOD.BIN` copy, Restore Defaults, **Disable Mods (Stock Mode / Disarm)**, and **Safe Exit**.
- **Shutdown & Rollback Watchdogs**: `MAIN_ON -> 0` and `bs_state == 3` (`BootShutDown`) clock-gated `DISP1` guard and 100% byte-exact `.text`/`.data` rollback.
- **Hardware Safety Gates**: Permanent **IPU Slot-5 (`5 / 760 / 0x02F8 / 0x0A010EC000` AE/AWB/ADL) lockout**, Gate `6G-3` (zero AF motor servo writes), zero SNOR/NAND writes from runtime modules, and cold-boot `MENU` stock bypass.

---

## 3. Canonical Granular Module Bit Table (`22` Defined Bits: `0..21`)

Never renumber or reuse assigned bit indices; append future modules strictly starting at bit `22`.

| Bit | Bitmask (`u64`) | C Constant (`mod_cfg.h`) | CLI Slug | Aliases | Group | Covered Modules, Hooks & Menu Controls |
|---:|---|---|---|---|---|---|
| `0` | `0x00000000_00000001` | `NKN_MOD_BIT_STILL_RAW_PRE` | `still-raw-pre` | `raw-pre`, `raw_pre` | `still` | RAW Pre-Release Capture (`5..16 fr` ring buffer, `still.raw_pre`) |
| `1` | `0x00000000_00000002` | `NKN_MOD_BIT_STILL_CH_SPEED` | `still-ch-speed` | `ch-speed`, `ch_speed` | `still` | Continuous High (`CH`) custom FPS / burst cadence override (`mod_burst_speed`) |
| `2` | `0x00000000_00000004` | `NKN_MOD_BIT_STILL_FORMATS` | `still-formats` | `formats`, `nef-heraw-heif` | `still` | NEF Preview Quality/Size, HE-RAW Target/BPP, 10-bit SDR HEIF (`still.nef_prev_*`, `still.heraw_*`, `still.sdr_heif`) |
| `3` | `0x00000000_00000008` | `NKN_MOD_BIT_STILL_WAV` | `still-wav` | `wav`, `shutter-wav` | `still` | Custom Shutter Sound `.WAV` playback & scope (`still.shutter_wav*`, `\NKNMOD\SND\`) |
| `4` | `0x00000000_00000010` | `NKN_MOD_BIT_VIDEO_OPENGATE` | `video-opengate` | `opengate`, `nraw` | `video` | 3:2 Open Gate (`8K/5K/4K`), Anamorphic Desqueeze, N-RAW / ProRes / H.265 bitrate & Custom Cinema FPS (`video.opengate`, `video.desqueeze`, `video.nraw_*`, `video.prores_qual`, `video.h265_br`) |
| `5` | `0x00000000_00000020` | `NKN_MOD_BIT_VIDEO_LOG_PORTRAIT` | `video-log` | `vlog`, `log-portrait` | `video` | Custom Video Log curves (`.ZLG`, built-in + `\NKNMOD\LOG\`) & Portrait Auto-Rotate (`video.log_curve`, `video.portrait_rot`) |
| `6` | `0x00000000_00000040` | `NKN_MOD_BIT_VIDEO_CINEMA_MON` | `cinema-mon` | `cinema`, `shutter-angle` | `video` | Cinema Shutter Angle, LiveView Exposure/Gain Boost & Scope/Waveform monitoring (`NKX2_TAG_CINEMA_MON`, `NKNSCOP.NKX`) |
| `7` | `0x00000000_00000080` | `NKN_MOD_BIT_VIDEO_GYRO` | `gyro` | `gyro-log`, `gcsv` | `video` | Passive 0-IBIS-Hook Gyroflow `.GCSV` / `.BIM` motion logger (`video.gyro_log`, `video.gyro_frame`) |
| `8` | `0x00000000_00000100` | `NKN_MOD_BIT_FOCUS_MF_HUD` | `focus-mf-hud` | `mf-hud`, `peaking`, `lens-hud` | `focus` | MF Focus Guide, Subject Detect overlay, PDAF Box Dots, Focal/Mag Lens HUD, LV Sharpen, Focus Peaking Edge, LV Status HUD (`focus.guide*`, `focus.pdaf_dots`, `focus.lens_hud*`, `focus.mag_thresh`, `focus.lv_sharpen`, `focus.edge_overlay`, `focus.lv_status_hud`) |
| `9` | `0x00000000_00000200` | `NKN_MOD_BIT_FOCUS_EXT_AI` | `ext-ai` | `ai`, `dual-npu`, `af-model` | `focus` | External AF Bus (`0x410EDD44`), Dual-NPU M0 (`0x17`) + Slot-8 (`FULLDET.NKX`, `SUBJEYE.NKX`, `POSESKEL.NKX`, `NPUCSTM.NKX`), Route-1 Drop-In AF Models (`focus.af_model`, `focus.ext_af`), `0x40FEA7B4` `|Gx|` Body Assist |
| `10` | `0x00000000_00000400` | `NKN_MOD_BIT_FOCUS_FACE_PRIO` | `face-prio` | `faceprio`, `faces` | `focus` | Registered Face Priority AF (`FACEPRIO.NKX`, `\NKNMOD\FACE\FACES.DB`) |
| `11` | `0x00000000_00000800` | `NKN_MOD_BIT_FOCUS_PUS` | `pus` | `focus-pus`, `obstruction` | `focus` | Scoped Foreground Obstruction / PUS Countermeasure (`NKX2_TAG_PUS_CFG`, mesh fence / dirty glass / bars) |
| `12` | `0x00000000_00001000` | `NKN_MOD_BIT_FOCUS_TOOLS` | `focus-tools` | `focus-shift`, `focus-pull` | `focus` | Focus Shift Turbo (`NKX2_TAG_FOCUS_SHIFT`), Focus Limiter, Trap Focus, A-B Focus Pull (`focus.focus_shift`, `focus.focus_limiter`, `focus.trap_focus`, `focus.focus_pull`) |
| `13` | `0x00000000_00002000` | `NKN_MOD_BIT_EXPOSURE_ETTR` | `exposure-ettr` | `ettr`, `auto-ettr` | `exposure` | Auto-ETTR / ETTL RAW Exposure, Highlight Ceiling, Lock Shift, Auto-ISO Min Shutter (`exposure.auto_ettr`, `exposure.hi_ceil`, `exposure.lock_shift`, `exposure.auto_mintv`) |
| `14` | `0x00000000_00004000` | `NKN_MOD_BIT_EXPOSURE_FLASH` | `exposure-flash` | `flash`, `fec` | `exposure` | Flash Mode override, Flash Exposure Comp (`FEC`), Flash Comp Scope (`exposure.flash_*`) |
| `15` | `0x00000000_00008000` | `NKN_MOD_BIT_FILM_LUT` | `film-lut` | `lut`, `luts` | `lut` | Hardware 3D Picture Control Film & Signature LUTs (`.ZLT`, `\NKNMOD\LUT\`, `lut.*`) |
| `16` | `0x00000000_00010000` | `NKN_MOD_BIT_SENSOR_DX_CMOS` | `sensor-cmos` | `sensor`, `dx-unlock`, `cmos` | `sensor` | DX Lens Full-Frame Unlock, Dual-Gain HCG ISO, Black-Level Hole Fix, Dual-Gain Alt Shoot, Readout Speed Trim, ADC Ramp Sync, Sensor Link Guard (`sensor.*`) |
| `17` | `0x00000000_00020000` | `NKN_MOD_BIT_PB_WORKBENCH` | `pb-workbench` | `workbench`, `burst-merge`, `cevabrst` | `playback` | Playback Computational Burst-Merge (`CEVABRST.NKX` 8 modes) & Playback Workbench / `.ZLT` Preview / Split-Wipe (`mod_pb_workbench`, `mod_ui_pb_render`) |
| `18` | `0x00000000_00040000` | `NKN_MOD_BIT_PB_BKT_CLOVER` | `pb-bkt-clover` | `clover`, `bkt-hijack`, `live-synth` | `playback` | Playback Clover Quick-Launch (`BKT` key shortcut in Playback) & Shooting BKT Merge / Live Synth hijack (`NKX2_TAG_PB_QUICK = 0x001B`, `still.live_synth`, `still.pb_bkt_shortcut`, `still.shoot_bkt_merge`) |
| `19` | `0x00000000_00080000` | `NKN_MOD_BIT_USB_IO` | `usb-io` | `usb`, `usb-ssd`, `uvc` | `usb` | USB-C SSD direct recording (`mod_usb_rec`), UVC video output, USB data mode/speed/PTP debug & USB-ACM console (`debug.usb_mode`, `debug.usb_speed`, `debug.ptp_access`, `debug.usb_acm`) |
| `20` | `0x00000000_00100000` | `NKN_MOD_BIT_NATIVE_UI_TOUCH` | `native-ui-touch` | `native-ui`, `h-menu`, `i-badge`, `touch` | `ui` | Native `fn-h` Menu integration, `i`-Menu Live Badges, Native Picture Control/Log Menu Labels (`lut.native_ui`, `system.native_fnh`, `system.imenu_badges`), Continuous-Only Touch Sliders (`mod_touch`) |
| `21` | `0x00000000_00200000` | `NKN_MOD_BIT_DEBUG_TOOLS` | `debug-tools` | `debug`, `tools-tab` | `debug` | Debug/Tools OSD Tab (`debug.save_log`, `debug.dump_mem`, `debug.cmos_probe`, `debug.meta_rec`; Disarm & Safe Exit remain permanently accessible) |

Defined mask constant: `NKN_MOD_MASK_DEFINED = 0x00000000_003FFFFFULL` (`22` bits).

---

## 4. Firmware Enforcement Contract (`firmware/nknmod/`)

When a module bit `k` is `0` (disabled):

1. **Zero-Footprint Runtime Gating**:
   - At boot (after loading `NKNMOD.CFG`), do **not** arm hooks, allocate scratch, auto-load `.NKX` extensions (`ext-ai`, `face-prio`, `pb-workbench`, `cinema-mon`), or run background pollers belonging to disabled bit `k`.
   - When bit `k` transitions `1 -> 0` live in the OSD `System -> Modules` screen, immediately disarm/revert that module's hooks cleanly back to stock bytes (or flush/close its active state cleanly).
   - When bit `k` transitions `0 -> 1` live, arm/re-enable that module cleanly on demand.
2. **UI Surface Filtering**:
   - Hide rows owned by disabled bit `k` from their tab and from My Menu / Recent / `fn-h` / `i`-Menu badges.
   - If every module bit backing a tab is `0` (e.g. `exposure-ettr` + `exposure-flash` both disabled -> Exposure tab empty; `debug-tools` disabled -> Debug tab hidden), omit that empty tab from tab cycling while keeping **System** always accessible.
   - Never hide or disable `Disarm (Stock Mode)`, `Safe Exit`, or `System -> Modules` regardless of `debug-tools` or any other bit.
3. **NKNEXT Extension Binding**:
   - `pb-workbench == 0` skips auto-loading `CEVABRST.NKX`.
   - `ext-ai == 0` skips auto-loading `FULLDET.NKX`, `SUBJEYE.NKX`, `POSESKEL.NKX`, `NPUCSTM.NKX`, and keeps `0x410EDD44` + `0x40FEA7B4` disarmed.
   - `face-prio == 0` skips auto-loading `FACEPRIO.NKX`.
   - `cinema-mon == 0` skips auto-loading `NKNSCOP.NKX`.

---

## 5. C Header Reference Macros (`mod_cfg.h`)

```c
#ifndef NKX2_TAG_MOD_MASK
#define NKX2_TAG_MOD_MASK                0x001Cu /* 8 B LE: u32 mask_lo, u32 mask_hi (1=en, 0=dis) */
#endif

#define NKN_MOD_MASK_TLV_SIZE            8u
#define NKN_MOD_MASK_DEFAULT             0xFFFFFFFFFFFFFFFFULL
#define NKN_MOD_MASK_DEFINED             0x00000000003FFFFFULL

#define NKN_MOD_BIT_STILL_RAW_PRE        (1ULL << 0)
#define NKN_MOD_BIT_STILL_CH_SPEED       (1ULL << 1)
#define NKN_MOD_BIT_STILL_FORMATS        (1ULL << 2)
#define NKN_MOD_BIT_STILL_WAV            (1ULL << 3)
#define NKN_MOD_BIT_VIDEO_OPENGATE       (1ULL << 4)
#define NKN_MOD_BIT_VIDEO_LOG_PORTRAIT   (1ULL << 5)
#define NKN_MOD_BIT_VIDEO_CINEMA_MON     (1ULL << 6)
#define NKN_MOD_BIT_VIDEO_GYRO           (1ULL << 7)
#define NKN_MOD_BIT_FOCUS_MF_HUD         (1ULL << 8)
#define NKN_MOD_BIT_FOCUS_EXT_AI         (1ULL << 9)
#define NKN_MOD_BIT_FOCUS_FACE_PRIO      (1ULL << 10)
#define NKN_MOD_BIT_FOCUS_PUS            (1ULL << 11)
#define NKN_MOD_BIT_FOCUS_TOOLS          (1ULL << 12)
#define NKN_MOD_BIT_EXPOSURE_ETTR        (1ULL << 13)
#define NKN_MOD_BIT_EXPOSURE_FLASH       (1ULL << 14)
#define NKN_MOD_BIT_FILM_LUT             (1ULL << 15)
#define NKN_MOD_BIT_SENSOR_DX_CMOS       (1ULL << 16)
#define NKN_MOD_BIT_PB_WORKBENCH         (1ULL << 17)
#define NKN_MOD_BIT_PB_BKT_CLOVER        (1ULL << 18)
#define NKN_MOD_BIT_USB_IO               (1ULL << 19)
#define NKN_MOD_BIT_NATIVE_UI_TOUCH      (1ULL << 20)
#define NKN_MOD_BIT_DEBUG_TOOLS          (1ULL << 21)
```

---

## 6. Host CLI Usage (`nknopen`)

```bash
# List all 22 granular module bits and their current enable/disable status
nknopen z8 profile modules --in NKNMOD.CFG --list
nknopen z8 profile modules --list                      # Catalog with default all-enabled view

# Disable specific modules (creates a new default NKNC+NKX2 config if --in is omitted and --out is set)
nknopen z8 profile modules --in NKNMOD.CFG --disable debug-tools,usb-io,pb-bkt-clover --out NKNMOD.CFG

# Start from minimal core-only and enable only selected modules
nknopen z8 profile modules --in NKNMOD.CFG --disable-all --enable video-opengate,video-log,gyro --out VIDEO.CFG

# Re-enable everything (omits 0x001C TLV cleanly -> 64 B legacy compatible when no other NKX2 tags exist)
nknopen z8 profile modules --in NKNMOD.CFG --enable-all --out NKNMOD.CFG

# Stage a card directly with disabled modules written into \NKNMOD\NKNMOD.CFG
nknopen z8 card stage --card /Volumes/Z8_SD --disable debug-tools,usb-io,sensor-cmos
```
