# Nikon Z 8 Unified Card Parent-Folder Layout Specification (`NKNMOD\`)

This specification defines the unified single-parent-folder memory card layout (`A:\NKNMOD\` / `B:\NKNMOD\`) for `ml_stub`, `NKNMOD`, `NKNPROBE`, `NKNACM`, `.NKX` extensions, host CLI/GUI stagers, and verification harnesses on Nikon Z 8 (`v3.12` / EX2070 / SC2007). All NKNMOD binaries, overlays, configs, logs, presets, extensions, AI models, face galleries, IMU sidecars, jobs, and memory dumps live inside one card-root directory (`NKNMOD\`) while preserving full backward-compatible read and boot fallback for legacy card-root files.

Hard invariants governing implementation:

| Invariant | Target Bound |
| :--- | :--- |
| Card root hygiene | Staging and on-camera runtime writes create zero NKNMOD files or extra directories at `A:\` or `B:\`. |
| Cave #0 bootloader ceiling | `ml_stub.bin` stays `<= 4,096 B` with `0` B `.data`/`.bss` and `fs_open_attempts == 0` on MENU bypass or `MAIN_ON == 0` wakes. |
| Overlay size ceiling | `NKNPROBE.BIN` stays `<= 88%` of its 64 KiB budget (`<= 57,671 B` payload). |
| Binary ABI preservation | Frozen structures (`nknmod_ctx_t` 144 B, `nknboot_cfg_t` 64 B, `nknmod_boot_info_t` 64 B, `nkn_ext_host_t` 368 B, `nknext_ai_host_t` 128 B, `nkn_ext_stage_file_req_t` 64 B) stay byte-exact. |
| Slot-5 lockout | IPU Slot 5 (`760` / `0x02F8` AE/AWB/ADL) remains unconditionally blocked across both `NKNMOD\NKNMDL\` and legacy `NKNMDL\` paths. |

## 1. Canonical Card Root & `NKNMOD\` Directory Layout

### 1.1 Card Root (`A:\` CFexpress / `B:\` SD)

A daily NKNMOD shooting card contains only stock Nikon directories plus one NKNMOD parent directory:

```text
<CARD_ROOT>\
├── DCIM\                 # Stock Nikon photos & videos (never modified by NKNMOD staging)
├── NIKON\                # Stock Nikon camera data (never modified by NKNMOD staging)
└── NKNMOD\               # Single parent directory for all NKNMOD assets & runtime files
```

Dedicated SAPP recovery or bootloader-install cards (not required for daily NKNMOD shooting once `ml_stub` is installed in SNOR Cave #0) additionally carry ROM-mandated and `nknboot`-owned root files:

| Root Entry (SAPP Card Only) | Owner | Why Root Is Required |
| :--- | :--- | :--- |
| `SAPPLED.BIN` (`SAPPLED*.BIN`) | EXPEED 7 BootROM / BootFW | Hardcoded BootFW scan inspects card root only (`0x40000000`–`0x4015FFFF`). |
| `ML_STUB.BIN`, `ML_STUB.TXT` | `nknboot` (`recovery.c`, `camera_ui.c`) | Read via `fat32_open_root()` during one-time Cave #0 install/upgrade (`--include-stub` opt-in only). |
| `NKNREC.TXT` / `.DON`, `NKNBKP.TXT` / `.DON`, `NKNLIVE.TXT`, `NKNUI.TXT`, `NKNTEST.TXT`, `NKNINST.LOG` | `nknboot` (`main.c`, `backup_card.c`, `recovery.c`) | Offline recovery/backup triggers read from card root by certified `SAPPLED.BIN` (`v261219C`). |
| `EG_STOCK.BIN`, `NKNKEY.BIN` / `key.json`, `Z_8_*.bin`, `NKNDUMP\` | `nknboot` (`fw_pkg.c`, `backup_card.c`) | Offline SAPP flash packages and SAPP-created NOR/NAND rescue backups. |

On standard NKNMOD shooting cards (`z8 card-stage` without `--include-stub`), none of those SAPP files are written, leaving `DCIM\`, `NIKON\`, and `NKNMOD\` as the only root entries.

### 1.2 Unified `NKNMOD\` Hierarchy (FAT32 8.3-Friendly)

Every NKNMOD runtime binary, configuration store, user preset, extension, model, sidecar, and diagnostic artifact resides inside `<DRV>:\NKNMOD\`:

```text
<CARD_ROOT>\NKNMOD\
├── NKNMOD.BIN            # Primary NKNMOD v2 runtime ("NKNM" v1, Cave #2 0x412A4000)
├── NKNPROBE.BIN          # On-demand CMOS/MMIO/PTP/OTA overlay (0x40B00000)
├── NKNACM.BIN            # On-demand USB CDC-ACM debug console overlay (0x40B10000)
├── NKNBOOT.CFG           # Optional 64 B "NKNB" v1 boot-order & custom-path config
├── NKNMOD.CFG            # Persistent "NKNC" v1 + "NKX2" TLV user settings
├── NKNSTAR.CFG           # Persistent "NKST" v1 Log & LUT favorite star overrides
├── NKNMOD.LOG            # Human-readable diagnostic log (on-camera Log Dump)
├── NKNDIAG.BIN           # 128 KiB "NKDL" persistent binary event ring dump
├── NKNJOB.BIN            # Optional NKNPROBE "NKNJ" v1 untethered batch job input
├── NKNRES.BIN            # NKNPROBE "NKNR" v1 untethered batch job result
├── <ALT>.BIN             # Optional alternate NKNMOD builds for Multi-Copy Switcher (e.g. DEV.BIN)
├── NKNEXT\               # CRC-verified .NKX extensions (CEVABRST, NPUCSTM, NKNSCOP, POSESKEL, FACEPRIO, SUBJEYE)
├── NKNMDL\               # Slot-8 & Route-1 AI models (SLOT8_*.BIN, *.ZMD, unpacked EYE32_V2_1\ folders)
├── LUT\                  # 1,024 B "ZLT1" v1 hardware Film LUTs (*.ZLT)
├── LOG\                  # 2,048 B "NZLG" v1 hardware Cinema Video Log curves (*.ZLG)
├── PROF\                 # Quick & custom config profiles (P1..P6.CFG, <NAME>.CFG)
├── GYRO\                 # Gyroflow .GCSV v1.3 & CevaBurst .BIM ("CBIM" v1) IMU sidecars
├── FACE\                 # Registered Face Priority gallery (FACES.DB, "NFDB" v1 6,464 B)
├── SND\                  # Custom electronic shutter PCM .WAV sounds
├── BURST\                # Playback CevaBurst staged jobs (CEVABRST.JOB) & workbench scratch
└── DUMP\                 # NKNMOD & NKNPROBE live memory dumps (DUMP0001\.., LIVE_CTX.BIN, fulldump)
```

All directory names inside `NKNMOD\` use uppercase ASCII names of at most 8 characters (`NKNEXT`, `NKNMDL`, `LUT`, `LOG`, `PROF`, `GYRO`, `FACE`, `SND`, `BURST`, `DUMP`). Short 8.3 names fit inside single FAT32/exFAT directory entries without LFN fragmentation.

## 2. Exhaustive Legacy-to-Unified Path Migration Matrix

Every card-root file and directory audited across `firmware/nknmod/`, `cmd/nknopen/`, `internal/`, `scripts/`, and GUIs maps as follows:

| # | Legacy Root Path | Canonical Unified Path | Read Precedence (Per Drive) | Write Target | Max Path / Buffer | Primary Firmware & Host Owners |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `X:\NKNMOD.BIN` | `X:\NKNMOD\NKNMOD.BIN` | `NKNMOD\NKNMOD.BIN` -> `NKNMOD.BIN` | `NKNMOD\NKNMOD.BIN` | 20 B / `[32]`–`[48]` | `ml_stub.c`, `nknmod_main.c` (tramp), `ovl_fault_spi8.c`, `mod_boot_mgr.c`, `card_stage.go`, `nknmod.go`, `stage_z8_card.py` |
| 2 | `X:\NKNMOD*.BIN` | `X:\NKNMOD\*.BIN` | `NKNMOD\NKNMOD.BIN` -> `NKNMOD\*.BIN` -> root `NKNMOD*.BIN` | User-placed / OTA | 31 B / `[64]` | `mod_boot_mgr.c` (excludes `NKNPROBE/NKNACM/NKNDIAG/NKNJOB/NKNRES`) |
| 3 | `X:\NKNPROBE.BIN` | `X:\NKNMOD\NKNPROBE.BIN` | `NKNMOD\NKNPROBE.BIN` -> `NKNPROBE.BIN` | `NKNMOD\NKNPROBE.BIN` (`.NEW`/`.BAK` in `NKNMOD\`) | 22 B / `[32]` | `mod_overlay.c`, `ovl_fault_spi8.c`, `ovl_dbg.c` (`k_deny`), `card_stage.go`, `nknmod.go`, `stage_z8_card.py` |
| 4 | `X:\NKNACM.BIN` | `X:\NKNMOD\NKNACM.BIN` | `NKNMOD\NKNACM.BIN` -> `NKNACM.BIN` | `NKNMOD\NKNACM.BIN` (`.NEW`/`.BAK` in `NKNMOD\`) | 20 B / `[32]` | `mod_overlay.c`, `ovl_fault_spi8.c`, `ovl_dbg.c` (`k_deny`), `card_stage.go`, `nknmod.go`, `stage_z8_card.py` |
| 5 | `X:\NKNBOOT.CFG` | `X:\NKNMOD\NKNBOOT.CFG` | `NKNMOD\NKNBOOT.CFG` -> `NKNBOOT.CFG` | `NKNMOD\NKNBOOT.CFG` | 21 B / `[32]` | `ml_stub.c`, `mod_cfg.c`, `mod_boot_mgr.c`, `card_stage.go`, `stage_z8_card.py` |
| 6 | `X:\NKNMOD.CFG` | `X:\NKNMOD\NKNMOD.CFG` | `NKNMOD\NKNMOD.CFG` -> `NKNMOD.CFG` | `NKNMOD\NKNMOD.CFG` | 20 B / `[32]` | `mod_cfg.c`, `nknmod_main.c`, `card_stage.go`, `stage_z8_card.py` |
| 7 | `X:\NKNSTAR.CFG` | `X:\NKNMOD\NKNSTAR.CFG` | `NKNMOD\NKNSTAR.CFG` -> `NKNSTAR.CFG` | `NKNMOD\NKNSTAR.CFG` | 21 B / `[32]` | `mod_cfg.c` (`mod_star_load`, `mod_star_save`) |
| 8 | `X:\NKNMOD.LOG` | `X:\NKNMOD\NKNMOD.LOG` | Write-only on camera | `NKNMOD\NKNMOD.LOG` | 20 B / `[32]` | `nknmod_main.c` (`action_dump_log`) |
| 9 | `X:\NKNDIAG.BIN` | `X:\NKNMOD\NKNDIAG.BIN` | Write-only on camera | `NKNMOD\NKNDIAG.BIN` | 21 B / `[32]` | `nknmod_main.c` (`action_dump_log`, `write_nkdl_bin_to_path`) |
| 10 | `X:\NKNJOB.BIN` | `X:\NKNMOD\NKNJOB.BIN` | `NKNMOD\NKNJOB.BIN` -> `NKNJOB.BIN` | Host-staged | 20 B / `[32]` | `ovl_job.c` (`job_load_card`), `cmos_job.go` |
| 11 | `X:\NKNRES.BIN` | `X:\NKNMOD\NKNRES.BIN` | Host readback | `NKNMOD\NKNRES.BIN` | 20 B / `[32]` | `ovl_job.c` (`job_write_card`), `cmos_job.go` |
| 12 | `X:\NKNEXT\*.NKX` | `X:\NKNMOD\NKNEXT\*.NKX` | `NKNMOD\NKNEXT\` -> `NKNEXT\` | `NKNMOD\NKNEXT\` | 32 B / `[48]` | `mod_ext_loader.c`, `mod_playback_menu.c`, `card_stage.go`, `stage_z8_card.py` |
| 13 | `X:\NKNEXT\CEVABRST.JOB` | `X:\NKNMOD\BURST\CEVABRST.JOB` | `NKNMOD\BURST\` -> `NKNMOD\NKNEXT\` -> `NKNEXT\` | `NKNMOD\BURST\CEVABRST.JOB` | 28 B / `[48]` | `mod_playback_menu.c`, `mod_playback_menu.h` |
| 14 | `X:\NKNMDL\*` | `X:\NKNMOD\NKNMDL\*` | `NKNMOD\NKNMDL\` -> `NKNMDL\` | `NKNMOD\NKNMDL\` | 47 B / `[64]` | `mod_af_model.c`, `mod_npu_dropin.c`, `mod_ext_host_bridge.c`, `ext_{pose_skel,face_prio,subjeye,npu_custom}.{h,c}`, `z8_dropin_compiler.py`, `card_stage.go`, `stage_z8_card.py` |
| 15 | `X:\NKNMDL\FACES.DB` | `X:\NKNMOD\FACE\FACES.DB` | `NKNMOD\FACE\FACES.DB` -> `NKNMOD\NKNMDL\FACES.DB` -> `NKNMDL\FACES.DB` | `NKNMOD\FACE\FACES.DB` | 23 B / `[32]` | `ext_face_prio.{h,c}`, `card_stage.go`, `faces_db.go`, `enroll_face_db.py` |
| 16 | `X:\NKNLUT\*.ZLT` | `X:\NKNMOD\LUT\*.ZLT` | `NKNMOD\LUT\` -> `NKNMOD\NKNLUT\` -> `NKNLUT\` | `NKNMOD\LUT\` | 29 B / `[48]` | `mod_lut.c`, `lut.go`, `z8_lut.go`, `card_stage.go`, `stage_z8_card.py` |
| 17 | `X:\NKNLOG\*.ZLG` | `X:\NKNMOD\LOG\*.ZLG` | `NKNMOD\LOG\` -> `NKNMOD\NKNLOG\` -> `NKNLOG\` | `NKNMOD\LOG\` | 29 B / `[48]` | `mod_video_log.c`, `card_stage.go`, `stage_z8_card.py` |
| 18 | `X:\NKNCFG\*.CFG` | `X:\NKNMOD\PROF\*.CFG` | `NKNMOD\PROF\` -> `NKNMOD\NKNCFG\` -> `NKNCFG\` | `NKNMOD\PROF\` | 30 B / `[48]` | `mod_cfg.c` (`mod_prof_*`), `card_stage.go`, `stage_z8_card.py` |
| 19 | `X:\NKNSND\*.WAV` | `X:\NKNMOD\SND\*.WAV` | `NKNMOD\SND\` -> `NKNMOD\NKNSND\` -> `NKNSND\` | User-staged in `NKNMOD\SND\` | 29 B / `[48]` | `mod_shutter_wav.c` |
| 20 | `X:\NKNGYRO\*.GCSV`, `*.BIM` | `X:\NKNMOD\GYRO\*.GCSV`, `*.BIM` | `NKNMOD\GYRO\` -> `NKNMOD\NKNGYRO\` -> `NKNGYRO\` | `NKNMOD\GYRO\` | 35 B / `[48]` | `mod_gyro.c`, `mod_pb_workbench.c`, `ext_cevaburst.c`, `card_stage.go` |
| 21 | `X:\NKNDUMP\DUMPxxxx\*` | `X:\NKNMOD\DUMP\DUMPxxxx\*` | Host / `z8 diag decode` | `NKNMOD\DUMP\` | 43 B / `[64]` | `nknmod_main.c` (`alloc_dump_run_dir`), `ovl_dbg.c` (`dbg_open_dump_file`), `fulldump.go` |

Every write path listed above creates `X:\NKNMOD` before creating any nested directory because Nikon's `Z8_312_FS_MKDIR` (`0x402daec4`) is single-level (non-recursive).

## 3. Bootloader (`ml_stub`) Dual-Path Resolution & Cave #0 Budget

### 3.1 Stage 2 (`NKNBOOT.CFG`) Resolution

For each ready drive (`B:` then `A:`), `read_boot_cfg()` reads and CRC-verifies `nknboot_cfg_t` (64 B):

1. Open `<DRV>:\NKNMOD\NKNBOOT.CFG` first.
2. If absent or invalid (bad magic, version, order, or IEEE CRC-32), fall back to legacy `<DRV>:\NKNBOOT.CFG`.
3. Across both mounted drives, higher `seq` wins; on equal `seq`, SD (`B:`) wins. Default without any valid config remains `NKNBOOT_SD_FIRST (0)`.

### 3.2 Stage 3 (`NKNMOD.BIN`) Ordered Candidate List

`ml_stub_main()` expands `cand_path[3]` to `cand_path[5]` (`u8 cand_src[5]`) and preserves configured media-slot precedence while preferring `NKNMOD\` on each card:

1. If `active_cfg.custom_path` passes `valid_custom_path()` and targets an allowed ready drive, enqueue `active_cfg.custom_path` (`NKNMOD_BOOT_SRC_CUSTOM`).
2. For each allowed ready drive in configured boot order (`SD_FIRST`: `B` then `A`; `CFE_FIRST`: `A` then `B`; `SD_ONLY`: `B`; `CFE_ONLY`: `A`):
   - Enqueue `<DRV>:\NKNMOD\NKNMOD.BIN` first (`NKNMOD_BOOT_SRC_SD` or `NKNMOD_BOOT_SRC_CFE`).
   - Enqueue legacy `<DRV>:\NKNMOD.BIN` second (same `boot_src`).

`try_load_candidate()` stops at the first candidate passing magic, VA range, alignment, and IEEE CRC-32 verification, then writes the exact winning path into `nknmod_boot_info_t.loaded_path[48]` (20 chars + NUL = 21 B for `"B:\NKNMOD\NKNMOD.BIN"`) and `diag->slot_char`. Holding MENU at power-on or waking with `MAIN_ON == 0` exits before Stage 1 with `fs_open_attempts == 0`.

### 3.3 Cave #0 Size Budget (`<= 4,096 B`)

| Component | Baseline (`261219C`) | Unified Dual-Path Delta | Projected Size | Budget |
| :--- | ---: | ---: | ---: | ---: |
| `ml_stub.bin` total | `3,592 B` (`87.70%`) | `~+150 B` | `~3,742 B` (`91.36%`) | `4,096 B` |
| `read_boot_cfg` dual-path helper + `":\NKNMOD\NKNBOOT.CFG"` | — | `~+76 B` | — | — |
| Stage 3 `k_new_{a,b}` strings + dual-push loop | — | `~+74 B` | — | — |

Remaining Cave #0 headroom stays above 350 B (below the 95% Gate 5 warning threshold).

## 4. Firmware Modules, Overlays & `.NKX` Extensions

### 4.1 Shared Path Helper (`firmware/nknmod/nkn_card_paths.h`)

A header-only, zero-`.data`/`.bss` utility (`nkn_card_paths.h`) centralizes directory prefixes, non-recursive parent creation, and buffer-safe path assembly:

- `NKN_DIR_ROOT_TAIL` (`":\\NKNMOD"`) and canonical subpaths (`":\\NKNMOD\\NKNEXT"`, `":\\NKNMOD\\NKNMDL"`, `":\\NKNMOD\\LUT"`, `":\\NKNMOD\\LOG"`, `":\\NKNMOD\\PROF"`, `":\\NKNMOD\\GYRO"`, `":\\NKNMOD\\FACE"`, `":\\NKNMOD\\SND"`, `":\\NKNMOD\\BURST"`, `":\\NKNMOD\\DUMP"`).
- `nkn_ensure_nknmod_dir(fs_mkdir, drive, sub_or_null)`: creates `<DRV>:\NKNMOD` first, then `<DRV>:\NKNMOD\<SUB>` when `sub_or_null` is non-NULL, ignoring `EEXIST` (`0x80000002`).
- Stack usage stays under 64 B per helper call, preserving Gate 3 limits (`<= 256 B` for hooks/callbacks/extensions, `<= 1,536 B` for Task 1).

### 4.2 Module-by-Module Read Fallback & Write Contract

- **`mod_cfg.c`**:
  - `mod_cfg_load` / `mod_star_load`: probes `<pref>:\NKNMOD\<FILE>` -> `<pref>:\<FILE>` -> `<other>:\NKNMOD\<FILE>` -> `<other>:\<FILE>`.
  - `mod_cfg_save` / `mod_star_save`: calls `nkn_ensure_nknmod_dir(drv, NULL)` and writes `<pref>:\NKNMOD\<FILE>`.
  - `mod_boot_cfg_load`: per drive, reads `<drv>:\NKNMOD\NKNBOOT.CFG` before `<drv>:\NKNBOOT.CFG`, then resolves cross-drive `seq` tie-break (`B:` on tie).
  - `mod_boot_cfg_save_all`: calls `nkn_ensure_nknmod_dir(drv, NULL)` and writes `<drv>:\NKNMOD\NKNBOOT.CFG` on every mounted drive.
  - `mod_prof_scan` / `mod_prof_load_file`: scans `<drv>:\NKNMOD\PROF`, `<drv>:\NKNMOD\NKNCFG`, and legacy `<drv>:\NKNCFG` in order, recording per-entry directory source in existing `prof_scan_cand_t._pad[0]` / `nkn_prof_entry_t._pad` with case-insensitive filename deduplication so `NKNMOD\PROF\` shadows legacy entries. `mod_prof_save_file` always writes `<drv>:\NKNMOD\PROF\<fname>`.
- **`mod_boot_mgr.c`**:
  - Scans per drive: `<drv>:\NKNMOD\NKNMOD.BIN` first, then other valid `"NKNM"` (`load_va == NKNMOD_LOAD_VA`) `*.BIN` inside `<drv>:\NKNMOD\` (excluding `NKNPROBE.BIN`, `NKNACM.BIN`, `NKNDIAG.BIN`, `NKNJOB.BIN`, `NKNRES.BIN`), then legacy root `<drv>:\NKNMOD.BIN` and `<drv>:\NKNMOD*.BIN`.
  - `mod_boot_mgr_set_default_copy()` treats `<drv>:\NKNMOD\NKNMOD.BIN` as canonical (clearing `custom_path` and updating `boot_order`). Selecting a legacy root `<drv>:\NKNMOD.BIN` clears `custom_path` only when no `<drv>:\NKNMOD\NKNMOD.BIN` exists on that card; otherwise it writes `"<drv>:\NKNMOD.BIN"` into `custom_path` so the explicit choice boots reliably.
- **`mod_overlay.c` & `nknmod_main.c`**:
  - `mod_overlay_load()` probes `<slot>:\NKNMOD\<OVL>` -> `<slot>:\<OVL>` -> `<other>:\NKNMOD\<OVL>` -> `<other>:\<OVL>`.
  - `nknmod_ota_reload_tramp()` (PIC, zero `.rodata` string literals) checks `NKNMOD_OTA_PATH_VA` first, then constructs `<slot>:\NKNMOD\NKNMOD.BIN` -> `<slot>:\NKNMOD.BIN` -> `<other>:\NKNMOD\NKNMOD.BIN` -> `<other>:\NKNMOD.BIN` inline on the stack.
  - `action_dump_log()` writes `<slot>:\NKNMOD\NKNMOD.LOG` and `<slot>:\NKNMOD\NKNDIAG.BIN`.
  - `alloc_dump_run_dir()` creates `<slot>:\NKNMOD\DUMP\DUMPxxxx\` (`char fpath[64]`) for live memory dumps and forensic bundles.
- **`mod_ext_loader.c`, `mod_af_model.c`, `mod_npu_dropin.c`, `mod_lut.c`, `mod_video_log.c`, `mod_shutter_wav.c`**:
  - Each scanner enumerates its canonical `NKNMOD\<SUB>` folder first, optional `NKNMOD\<LEGACY_SUB>` alias second, and legacy root `\<LEGACY_SUB>` last, deduplicating by canonical key (`ext_id` for `.NKX`, case-insensitive filename/dirname for models/LUTs/Logs/WAVs) while preserving per-entry directory provenance in existing padding bytes (zero struct-size growth).
  - Path buffers expand to `char path[48]` (or `char path[64]` for nested `mod_npu_dropin` `NKNMOD\NKNMDL\<DIR>\<FILE>` paths where `NKN_DROPIN_PATH_CAP` increases to `64`).
- **`mod_gyro.c`, `mod_pb_workbench.c`, `mod_playback_menu.c`, `ext_cevaburst.c`**:
  - `mod_gyro.c` always creates `<drv>:\NKNMOD\GYRO` and writes `<drv>:\NKNMOD\GYRO\<STEM>.GCSV` and `<drv>:\NKNMOD\GYRO\<STEM>.BIM` (max 35 B, fits existing `char out_path[48]`).
  - `mod_pb_workbench.c` and `ext_cevaburst.c` probe `<drv>:\NKNMOD\GYRO\<STEM>.BIM` -> `<drv>:\NKNMOD\NKNGYRO\<STEM>.BIM` -> `<drv>:\NKNGYRO\<STEM>.BIM`.
  - `mod_playback_menu.c` probes `<drv>:\NKNMOD\NKNEXT\CEVABRST.NKX` -> `<drv>:\NKNEXT\CEVABRST.NKX` and writes staged jobs to `<drv>:\NKNMOD\BURST\CEVABRST.JOB`.

### 4.3 `NKNPROBE.BIN` Budget (`<= 88%`) & Safety Denylist

- **`ovl_core.h`**: Expand `ota_path_bin`, `ota_path_new`, `ota_path_bak` from `[20]` to `[32]` (`"A:\NKNMOD\NKNPROBE.BIN"` = 22 chars + NUL = 23 B) and `ovl_dump_job_t.path` from `[40]` to `[48]` (`"A:\NKNMOD\DUMP\F261214\SNORUSR.BIN"` = 34 chars + NUL = 35 B). Total RW state growth is 44 B inside the 28 KiB RW window.
- **`ovl_fault_spi8.c` (USB OTA)**: Calls shared `ovl_mkdir_nknmod(slot_c)` and builds `<slot>:\NKNMOD\<STEM>.{BIN,NEW,BAK}`. Atomic `.NEW` -> `.BAK` -> `.BIN` swap and rollback semantics remain unchanged.
- **`ovl_dbg.c`**:
  - `dbg_open_dump_file()` calls `ovl_mkdir_nknmod(slot_c)` then `ovl_fs_mkdir("<slot>:\NKNMOD\DUMP")` and writes `<slot>:\NKNMOD\DUMP\<clean_name>`.
  - `k_deny[3]` suffix check (`\NKNMOD.BIN`, `\NKNPROBE.BIN`, `\NKNACM.BIN`) already rejects raw `CMD_FS_WRITE` and `CMD_FS_UNLINK` against both `X:\NKNMOD\NKN*.BIN` and legacy `X:\NKN*.BIN`.
- **`ovl_job.c`**: `job_load_card()` checks `<slot>:\NKNMOD\NKNJOB.BIN` -> `<slot>:\NKNJOB.BIN` -> `<other>:\NKNMOD\NKNJOB.BIN` -> `<other>:\NKNJOB.BIN`. `job_write_card()` calls `ovl_mkdir_nknmod(slot_c)` and writes `<slot>:\NKNMOD\NKNRES.BIN`.
- **Size discipline**: Sharing one `ovl_mkdir_nknmod()` helper across `ovl_fault_spi8.c`, `ovl_dbg.c`, and `ovl_job.c` keeps `NKNPROBE.BIN` strictly `<= 57,671 B` (`<= 88.0%`).

### 4.4 Frozen `nkn_ext_stage_file_req_t.path[32]` Compatibility for `.NKX` AI Extensions

`nkn_ext_stage_file_req_t` (`firmware/nknmod/nkn_ext_abi.h`) is frozen at 64 bytes (`< 0x48 B` disjoint from PCNNP v2.1 headers) with `char path[32]` (max 31 ASCII chars + NUL):

- `"B:\NKNMOD\NKNMDL\SLOT8_POSE.BIN"`, `"B:\NKNMOD\NKNMDL\SLOT8_FACE.BIN"`, and `"B:\NKNMOD\NKNMDL\SLOT8_CSTM.BIN"` are 31 chars (fit in `path[32]`).
- `"B:\NKNMOD\NKNMDL\SLOT8_SUBJEYE.BIN"` is 34 chars (3 chars over `path[32]`).

To keep `nkn_ext_stage_file_req_t` byte-exact at 64 B with zero ABI break:

1. **`mod_ext_host_bridge.c` (`bridge_npu_stage_model_file`)** uses an internal `char cand_path[64]` resolver:
   - If `req->path` begins with `<D>:\NKNMDL\`, the host first attempts `<D>:\NKNMOD\NKNMDL\<rest>` (up to 63 chars, covering `"B:\NKNMOD\NKNMDL\SLOT8_SUBJEYE.BIN"`), then falls back to legacy `<D>:\NKNMDL\<rest>`.
   - If `req->path` begins with `<D>:\NKNMOD\NKNMDL\`, the host first attempts `req->path`, then falls back to `<D>:\NKNMDL\<rest>`.
2. **`bridge_fs_open` (read-only `mode == 0`)** similarly falls back cleanly between `<D>:\NKNMOD\<SUB>\...` and `<D>:\<LEGACY_SUB>\...` so pre-compiled v1.1/v2.1 `.NKX` extensions continue working unmodified on unified cards.
3. **`.NKX` extensions (`ext_pose_skel.c`, `ext_face_prio.c`, `ext_subjeye.c`, `ext_npu_custom.c`, `ext_cevaburst.c`)**:
   - Direct `host->fs_open` model loaders explicitly try `<D>:\NKNMOD\NKNMDL\SLOT8_*.BIN` before `<D>:\NKNMDL\SLOT8_*.BIN`.
   - `ext_face_prio.c` reads `FACES.DB` in order `<D>:\NKNMOD\FACE\FACES.DB` -> `<D>:\NKNMOD\NKNMDL\FACES.DB` -> `<D>:\NKNMDL\FACES.DB` (SD `B:` then CF `A:`), and writes exclusively to `<D>:\NKNMOD\FACE\FACES.DB` after calling `host->fs_mkdir("<D>:\NKNMOD")` and `host->fs_mkdir("<D>:\NKNMOD\FACE")`.
   - Every `.NKX` function stays within the `<= 256 B` stack budget and `0 B` `.data`/`.bss` invariant.

## 5. Host CLI, Staging Scripts, GUIs & Release Packaging

### 5.1 Staging Behavior (`internal/z8/card_stage.go` & `scripts/stage_z8_card.py`)

Both Go `nknopen z8 card-stage` (and alias `z8 card-prep`) and Python `scripts/stage_z8_card.py stage`:

1. Pre-validate every file in RAM (magic, headers, CRC-32, HW bounds, duplicate checks, and unconditional Slot-5 lockout) before writing a byte to disk.
2. Create `<card>/NKNMOD/` and its clean subdirectories (`NKNEXT`, `NKNMDL`, `LUT`, `LOG`, `PROF`, `GYRO`, `FACE`, `SND`, `BURST`, `DUMP`).
3. Atomically write and readback-CRC-verify all NKNMOD files under `<card>/NKNMOD/`:
   - `NKNMOD/{NKNMOD,NKNPROBE,NKNACM}.BIN`, optional `NKNMOD/NKNBOOT.CFG`
   - `NKNMOD/NKNEXT/*.NKX`
   - `NKNMOD/NKNMDL/*.ZMD`, `*.BIN`, and unpacked Route-1 model folders (`<DIR>/MANIFEST.BIN` + `WEIGHTS.BIN`, e.g. `EYE32_V2_1\`)
   - `NKNMOD/LUT/*.ZLT`, `NKNMOD/LOG/*.ZLG`, optional `NKNMOD/FACE/FACES.DB`
4. Leave `<card>/` root 100% free of NKNMOD files. Only an explicit `--include-stub` flag (off by default, for SAPP install cards) writes SAPP-owned `ML_STUB.BIN` + `ML_STUB.TXT` at `<card>/` root.

### 5.2 Dual-Layout Verification (`z8 card-verify` & `stage_z8_card.py verify`)

`VerifyCard(cardDir)` and `verify_card(card_dir)` detect card layout automatically and expose `"layout": "unified" | "legacy"` in JSON output:

| Detected Structure | Active Audit Root | Behavior |
| :--- | :--- | :--- |
| `<dir>/NKNMOD/NKNMOD.BIN` present (or `<dir>/NKNMOD/` directory with NKNMOD assets) | `<dir>/NKNMOD/` | `layout="unified"`. Audits canonical (`LUT`, `LOG`, `PROF`, `GYRO`, `FACE`, `SND`, `BURST`, `NKNEXT`, `NKNMDL`) and alias (`NKNLUT`, `NKNLOG`, `NKNCFG`, `NKNGYRO`, `NKNSND`) subfolders. Emits a non-fatal warning listing any stray legacy root NKNMOD files on `<dir>/`. |
| `<dir>/NKNMOD.BIN` at `<dir>/` without `<dir>/NKNMOD/NKNMOD.BIN` | `<dir>/` | `layout="legacy"`. Preserves full compatibility for legacy-layout cards and `z8 card-verify dist/nknmod`. |

Slot-5 hard lockout scans **both** `<dir>/NKNMOD/NKNMDL/` and `<dir>/NKNMDL/` whenever either exists, failing loudly on any Slot-5 artifact regardless of layout.

### 5.3 Companion CLI Commands, `cardprep` & GUIs

| Surface | Target Behavior |
| :--- | :--- |
| `nknopen z8 card-stage` / `z8 card-prep` | Stages full verified suite inside `<mount>/NKNMOD/` (zero root clutter). |
| `nknopen z8 card-verify` | Validates both `unified` (`<mount>/NKNMOD/`) and `legacy` (`<mount>/` or `dist/nknmod/`) trees. |
| `nknopen z8 mod stage --card <mount> <NKNMOD.BIN>` | Stages `NKNMOD.BIN` and sibling `NKNPROBE.BIN` / `NKNACM.BIN` into `<mount>/NKNMOD/`. |
| `nknopen z8 mod push` / `z8 probe push` | Streams OTA via `NKNPROBE` directly into `<slot>:\NKNMOD\{NKNMOD,NKNPROBE,NKNACM}.BIN`. |
| `nknopen z8 ext push <file.nkx>` | Verifies `.NKX` locally, creates `<slot>:\NKNMOD\NKNEXT`, pushes via USB FS bridge (`CMD 32`). |
| `nknopen z8 model push <file|dir>` | Verifies `.ZMD`/`.BIN`/Route-1 folder (Slot-5 locked), creates `<slot>:\NKNMOD\NKNMDL`, pushes via USB FS bridge. |
| `nknopen z8 lut stage --card <mount>` | Stages `USER<slot>.ZLT` into `<mount>/NKNMOD/LUT/USER<slot>.ZLT`. |
| `nknopen sapp card-prep-touch --mod <NKNMOD.BIN>` | Stages ROM/SAPP files at root and `NKNMOD.BIN` inside `<mount>/NKNMOD/NKNMOD.BIN`. |
| `nknopen sapp card-verify <mount>` | Detects `NKNMOD/{NKNMOD,NKNPROBE,NKNACM}.BIN` first, falling back to legacy root binaries; scans both `NKNDUMP/` and `NKNMOD/DUMP/`. |
| `internal/z8/fulldump.go` | Targets and records `<slot>:\NKNMOD\DUMP\<subDir>` matching `ovl_dbg.c`. |
| macOS Swift / Win32 C / Go TUI / WebUSB PWA / `locales/*.json` | Invokes updated `nknopen` CLI commands; updates card-prep hints, `Parsers.swift` category counters (`LUT`/`LOG`/`PROF`/`FACE`/`GYRO`), and `package_z8_release.py` card tree README. |
| On-camera OSD strings (`i18n_strings.py`, `nknmod_main.c`, `nknc_v2.go`) | Displays `\NKNMOD\LUT\`, `\NKNMOD\LOG\`, `\NKNMOD\PROF\`, `\NKNMOD\SND\`, `\NKNMOD\GYRO\`, `\NKNMOD\DUMP\`, `\NKNMOD\NKNEXT\`, `\NKNMOD\NKNMDL\`. |

## 6. Upgrade & Legacy Migration Workflow

1. **Upgrade `ml_stub` in SNOR Cave #0 first**: Older `ml_stub` builds only probe root `X:\NKNMOD.BIN`. Flash the dual-path `ml_stub.bin` (via `z8 patch-bin` or SAPP `Upgrade ml_stub Only`) before removing root `NKNMOD.BIN`. Existing legacy cards continue booting immediately after upgrading `ml_stub`.
2. **Stage or move assets into `NKNMOD\`**: Re-stage onto the card with `nknopen z8 card-stage --card <mount>` (or move existing `NKNMOD.CFG`, `NKNSTAR.CFG`, `NKNBOOT.CFG`, `NKNEXT\`, `NKNMDL\`, `NKNLUT\` -> `LUT\`, `NKNLOG\` -> `LOG\`, `NKNCFG\` -> `PROF\`, `NKNGYRO\` -> `GYRO\`, `NKNSND\` -> `SND\`, `FACES.DB` -> `FACE\FACES.DB` into `<mount>/NKNMOD/`).
3. **Verify before deleting legacy root copies**: Run `nknopen z8 card-verify <mount>`. Once `layout: "unified"` passes with `ok: true`, remove any legacy root duplicates listed in the report warnings so only `DCIM\`, `NIKON\`, and `NKNMOD\` remain on card root.

## 7. Verification Matrix

Phase-B implementation requires passing all of the following gates with zero regressions:

| Verification Gate | Coverage |
| :--- | :--- |
| `scripts/verify_nknmod_card_layout.py` (new) | Unicorn + host tests for: (a) clean `NKNMOD\` card root with zero root clutter across `ml_stub`, `NKNMOD`, `NKNPROBE`, and `.NKX` extensions; (b) legacy-root boot & read fallback; (c) unified-shadows-legacy precedence; (d) write-always-under-`NKNMOD\` (`CFG`, `BOOT`, `STAR`, `PROF`, `LOG`, `DIAG`, `GYRO`, `FACE`, `BURST`, `DUMP`, `OTA`, `RES`); (e) 34-char `SLOT8_SUBJEYE.BIN` streaming via frozen 64 B `nkn_ext_stage_file_req_t`; (f) Slot-5 lockout in both layouts. |
| `scripts/qa_nknmod_gates.py --check-dist` | `ml_stub.bin <= 4,096 B`, `NKNPROBE.BIN <= 88%`, `NKNMOD.BIN`, `NKNACM.BIN`, all 6 `.NKX`, 0 `.data`/`.bss`, 0 FP/SIMD, stack caps, Gate 6A–6G. |
| `firmware/nknmod/verify_nknmod_qemu.py` | Full 5/5 real Z 8 v3.12 QEMU boot, MENU bypass (`fs_opens==0`), `MAIN_ON==0` park, unified `NKNMOD\` boot + LUT/WAV/LOG/CFG/Disarm/Rearm + legacy fallback. |
| `scripts/verify_probe_emu.py` | NKNPROBE OTA under `A:\NKNMOD\`, `A:\NKNMOD\DUMP\`, `A:\NKNMOD\NKNJOB.BIN` fallback & `NKNRES.BIN` write, `k_deny` blocking both unified and legacy binaries. |
| `scripts/verify_ai_ext_v2.py`, `verify_face_prio_unicorn.py`, `verify_npu_custom_unicorn.py`, `verify_nknext_unicorn.py`, `verify_external_af_bus.py` | All 6 `.NKX` extensions, `FACES.DB` in `NKNMOD\FACE\`, Slot-8 streaming via `NKNMOD\NKNMDL\` + legacy fallback, External AF Bus v2.2 parity. |
| `scripts/verify_nknmod_wave3_units.py`, `verify_cfg_profiles_migration_unicorn.py`, `verify_gyro_unicorn.py`, `verify_pb_workbench_unicorn.py`, `verify_cevaburst_imu_unicorn.py`, `verify_wave1_emu.py` | Multi-copy boot manager, profiles, gyro `.GCSV`/`.BIM`, playback CevaBurst jobs, shutter `.WAV`. |
| `scripts/test_stage_z8_card.py` & `z8 card-verify` | Python & Go card staging (zero root clutter), dual-layout `verify` (`unified` + `legacy`), tamper detection, Slot-5 refusal. |
| `go test -count=1 ./...` & `-tags full` + `scripts/redline_scan.py` | Full Go CLI/cardprep/z8 test suite + clean-room redline hygiene. |
