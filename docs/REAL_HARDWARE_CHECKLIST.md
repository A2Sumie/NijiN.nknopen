# EXPEED 7 Real-Hardware Qualification Checklist (`qual_level=2`)

This checklist lists the physical-camera verification items that cannot be replaced by `sim` (`qual_level=0`) or `NijiN.z8-qemu` / Unicorn (`qual_level=1`), assuming the automated offline/QEMU/Unicorn gate suites have already passed:
```bash
python3 scripts/redline_scan.py
python3 scripts/qa_nknmod_gates.py
python3 scripts/verify_sapp_safety_gates.py
python3 scripts/verify_nknmod_wave3_units.py
python3 scripts/verify_npu_custom_unicorn.py
```

## Preconditions (Before Powering On Any Camera)

1. Keep existing golden backups intact and read-only (never write to backup directories).
2. Battery charge `>= 60%` (or verified AC/USB-C PD supply); use a `512 B/sector`, `<= 2 TiB`, MBR Entry 0 (`0x80` bootable) FAT32 card. For CFexpress bodies, use CFexpress 2.0 (PCIe 3.0) media.
3. Verify the prepared card before inserting it:
   ```bash
   nknopen sapp card-inspect <disk>
   nknopen sapp card-verify <mount>
   ```
4. Never flash NOR or trigger `NKNREC.TXT` until a verified full NOR + NAND read-only backup of that specific body is stored off-camera.

---

## 1. Nikon Z 8 (`v3.12`) Qualification

### 1.1 SAPP CFexpress Auto-Backup & Clean Exit

| Step | Procedure | Pass Criterion |
|---|---|---|
| Stage card | Format MBR+FAT32 (`card-format`), stage `nknboot-z8-SAPPLED.BIN` (`card-stage`), write `NKNBKP.TXT` (`card-prep-backup --scope all --model Z8`), run `card-verify`. | `card-verify` reports 0 issues; single `SAPPLED.BIN` at card root. |
| Autonomous backup | Insert CFexpress card, hold `ISO + AF-ON + Shutter full` (~2 s) at power-on. | Camera enters `nknboot`, displays progress, dumps `NOR` + `NAND` to card, and renames `NKNBKP.TXT` -> `NKNBKP.DON`. |
| Power-switch clean exit | Turn power lever OFF (or trigger Exit from camera UI). | `PG12` handshake resets `EX2070` cleanly; camera powers down without battery pull; normal cold boot enters stock Z 8 UI. |
| USB-C off-charging check | With power OFF, plug USB-C PD charger into rear PD port. | Amber charge LED illuminates normally; no spurious wake or battery drain. |
| Touch UI & `"WILL DAMAGE"` safety gates | Boot touchscreen SAPP card (`card-prep-touch`), inspect all 5 menu entries, Firmware Restore whitelist, and confirmation modals (cancel before committing). | Every flash-writing modal displays an explicit `"WILL DAMAGE"` power-loss warning (never `"MAY DAMAGE"`) and `"Proceed"` action; selection markers use `O` / `-` only (zero checkmarks); touch enforces two-step select-then-tap; Firmware Restore lists only official root `Z_8_DDDD.bin` packages (greys out absent/wrong-model files); BootFW (`0x000000..0x15FFFF`, units `0..21`) and calibration tail (`0x05980000..0x07FFFFFF`, units `1432..2047`) remain permanently locked. |

### 1.2 `NKNMOD` Wave-3B (`NKNMOD.BIN` + `NKNEXT` v1.1) Live Shoot & Rollback

> Scope: `dist/nknmod/NKNMOD.BIN` + `dist/nknmod/ml_stub.bin` (`2,884 B`), unified `CEVABRST.NKX` (`29,684 B`, `v1.1.0`), `NPUCSTM.NKX` (`6,296 B`) + `SLOT8_CSTM.BIN` (`5,536 B`), and `nknopen z8 patch-bin` / `firmware/nknmod/patch_z8_bin.py` passed real-silicon binary hardening (`DC CIVAC` `0x4016f3e0`, Cave #1 collision-free diag/bounce `0x0a0fff0000`, `0x0a048225b8` + dual-slot settle loop curing NVMe-before-SDHCI races, inactive-bank ABGR DISP1 CLUT, atomic single-word `B` redirects, `w17` preservation, `Prop_Get != 0`), static gates (`qa_nknmod_gates.py`, `verify_sapp_safety_gates.py`, `redline_scan.py`), host ASan/UBSan (`verify_nknmod_wave3_units.py`), Unicorn E2E (`verify_npu_custom_unicorn.py`, `verify_gyro_unicorn.py`, `verify_native_ui_unicorn.py`, `verify_touch_unicorn.py`), and QEMU `qual_level=1` scenarios plus 4-phase SAPP 8 KiB surgical install/uninstall (`134,217,728 / 134,217,728` bit-exact restore). `nknboot` probes `0x0D151058` bit 9 so 64 KiB vs 128 KiB Z 8 SNOR chips never suffer sector-stride mismatch. Real-camera `qual_level=2` checks below remain pending.

1. **Install `ml_stub` (pick one path) & stage `NKNMOD.BIN`**:
   - **Path A — Official `Z_8_0312.bin` zero-key patcher (standard camera Firmware Version menu)**:
     ```bash
     nknopen z8 patch-bin --in Z_8_0312.bin --stub dist/nknmod/ml_stub.bin --out Z_8_0313.bin --version 03.13
     nknopen z8 patch-bin --in Z_8_0312.bin --verify Z_8_0313.bin --stub dist/nknmod/ml_stub.bin
     ```
     (Equivalent Python CLI: `firmware/nknmod/patch_z8_bin.py`.) Confirm whitelist PASS (all 4 untouched modules + canonical `v3.12` EG SHA-256) and exact diff accounting before copying `Z_8_0313.bin` to card root. Also prepare a stock revert image (`--revert --version 03.14 --tag s0`) for menu-based uninstall verification.
   - **Path B — Surgical 8 KiB SAPP stub install**: USB `nknopen --yes sapp --port <port> install-mod-stub dist/nknmod/ml_stub.bin` or offline card `nknopen sapp card-prep-stub <mount> dist/nknmod/ml_stub.bin` (runs 4 KiB canary self-test at `0x1C0000` before touching `0x196000` + `0xD6AFB8`, auto-disarms `NKNREC.TXT -> NKNREC.DON`).
   - Stage module & verify: `nknopen z8 mod inspect dist/nknmod/NKNMOD.BIN` -> `VALID`, stage to SD (`B:\NKNMOD.BIN`, preferred) or CFexpress (`A:\NKNMOD.BIN`) via `nknopen z8 mod stage --card <mount> dist/nknmod/NKNMOD.BIN`, and run `nknopen sapp card-verify <mount>`.
2. **Stock bypass (hold `MENU` or pull card)**:
   - Hold **`MENU`** while powering ON (with `NKNMOD.BIN` on card): instant 0 ms exit with zero card I/O (`NKNMOD_ST_STOCK_BYPASS`), 100% stock camera.
   - Boot normally with no card / without `NKNMOD.BIN`: quiet background priority-38 exit (`NKNMOD_ST_NO_CARD` / `NKNMOD_ST_NOT_FOUND`), 100% stock camera.
3. **USB-C PD charging intact**: Power OFF and plug in USB-C PD charger; also test USB-C PD power delivery while powered ON.
   - Pass: `MAIN_ON == 0` charging wake parks at priority 38 with zero card I/O even when `NKNMOD.BIN` is on the card; amber charge LED and on-camera PD power behave identically to stock.
4. **SD-First boot, `NKNBOOT.CFG` & Multi-Copy Hot-Switch (`System` tab)**:
   - Place `NKNMOD.BIN` on both SD (`B:`) and CFexpress (`A:`) plus an alternate copy under `B:\NKNMOD\`. Power ON normally and open OSD with `DISP + i`.
   - Pass: Default boot loads `B:\NKNMOD.BIN` first (SD-First) with zero UI popup and zero active patches; OSD opens cleanly in true ABGR colors across all 8 tabs (`Still`, `Video`, `Focus`, `Exposure`, `LUT`, `Sensor`, `Debug`, `System`) using strictly `○` / `-` selection markers (zero checkmarks); changing `Boot Media Order` writes valid 64 B `"NKNB"` `NKNBOOT.CFG` (verifiable via `nknopen z8 bootcfg inspect`); triggering `Switch NKNMOD Copy` verifies full IEEE CRC-32 and hot-switches cleanly to the chosen copy.
5. **EN / 日本語 / 简体中文 i18n & Quick Config Profiles (`System` tab)**:
   - Cycle `Language` across `English`, `日本語`, and `简体中文`, then save/load slots `P1..P6` and a custom `\NKNCFG\*.CFG` profile.
   - Pass: All 8 tabs, row labels, pickers, and bottom help bars render cleanly without clipping or garbled CJK glyphs; saved `.CFG` files validate under `nknopen z8 profile inspect <file.cfg>` (`NKNC` 64 B prefix + `NKX2` TLV trailer + CRC-32), and language/profile changes persist across reboots.
6. **OpenGate 8.3K / 4.1K (`3:2`), N-RAW Custom BPP & 17 Video Log Presets (`Video` tab)**:
   - Test `8.3K` (`8256x5504`, `24/25/30p`) and `4.1K` (`4128x2752`, `24..60p`), anamorphic desqueeze preview (`1.33x` / `1.50x`), and selectable `N-RAW Quality Hijack Slot` + `N-RAW Custom BPP` (`1.00..7.00 BPP`).
   - Test the 17 built-in / `\NKNLOG\*.ZLG` Video Log presets — specifically spot-check `F-Log2 C`, `Nikon N-Log (Clean)`, `Apple Log 2 / AWG`, and `ACEScct / AP1` — with View Assist ON/OFF on LCD, EVF, and HDMI.
   - Pass: OpenGate clips decode at exact `3:2` dimensions; desqueeze affects preview only; only the hijacked N-RAW slot scales bitrate (automatic Pool `0x49` 42-slot `28.88 MiB` upgrade above `2.50 BPP` / `8.3K OG`) while the stock slot stays untouched; recorded MOV/MP4 clips carry matching QuickTime `mdta` tags (`com.apple.proapps.customcolor`) and accurate log curves/View Assist with zero crushed-toe noise amplification.
7. **100% Passive Zero-IBIS-Hook Gyroflow `.GCSV` v1.3 (`Video` tab)**:
   - Set `Gyro Log` (`Video`, `Still+PRE`, `All`) and compare `Body Raw` vs `IBIS-Comp` optical gyro while shooting handheld clips with IBIS ON (`Normal` / `Sport`) and OFF.
   - Pass: IBIS stabilization behaves identically to stock (zero IBIS hooks, zero VR errors or stalls); `X:\NKNGYRO\<STEM>.GCSV` writes cleanly without dropping video frames; `nknopen z8 gyro inspect <file.gcsv>` reports valid `v1.3` header, monotonic timestamps, and exact IMX609 `frame_readout_time`, and Gyroflow loads and stabilizes the paired clip cleanly.
8. **CH 30 fps Override & CH RAW-PRE (`Still` tab)**: Select CH `15 fps` hijacked slot for `30 fps` override and enable CH RAW-PRE (`10 fr`); shoot short bursts.
   - Pass: Actual burst cadence reaches ~30 fps without corrupting stock CH `20 fps` slot; NEF files decode cleanly and pre-release frames are present.
9. **aETTR 0.3% + EXIF `0x9204` (`Exposure` tab)**: Enable default aETTR (`0.3%`, `-0.1 EV` ceiling) in `A` and `M` modes across bright-highlight scenes.
   - Pass: LiveView brightness stays unchanged; ISO never auto-drifts; camera built-in Min Shutter Speed floor is respected; actual capture never underexposes darker than standard metering; recorded NEF/JPEG/HEIF carries exact EXIF Tag `0x9204` (`ExposureBiasValue`).
10. **APS-C / DX Lens No-Force-Crop (`Sensor` tab)**: Mount an F-mount DX lens (via FTZ) and a Z-mount DX CPU lens with `DX Unlock` enabled.
    - Pass: Body stays in FX image area (no forced DX crop) and captures full-frame stills/video cleanly.
11. **NEF Embedded Preview & Still JPEG Compression (`Still` tab)**: Test NEF preview levels (`UL 1:32` / `Eco 1:24` / `Max Q=100`) and Still JPEG quality (`Max Q=100` / `Eco 1:24` / `UL 1:32`) on real shots.
    - Pass: NEF embedded JPEG thumbnail size scales as selected without corrupting RAW payload; Still JPEG quantization tables reflect `Max Q=100` / `Eco` / `UL` cleanly.
12. **51 Film LUT Pack, `.ZLT` Browser & Native UI Runtime Label Override (`LUT` tab)**:
    - Stage curated `.ZLT` files from `dist/film-luts/zlt/` (or `dist/film-luts/z8_nknlut_top16/NKNLUT/`) into `\NKNLUT\` on SD (`B:`) or CFexpress (`A:`), select both color and B&W `.ZLT` stocks, switch hijack Creative PC target (`C-1..C-16`, default `Sepia C-13`), and toggle `Native UI Labels` ON/OFF.
    - Pass: LiveView and stills/video render the active `.ZLT` LUT cleanly on the selected Creative PC slot (B&W stocks yield neutral monochrome); when `Native UI Labels` is ON, Nikon's native Picture Control menu displays the active `.ZLT` name on the hijacked slot and Nikon's Tone Mode menu displays the active Video Log name in place of `N-Log` with **zero flash writes**; toggling OFF (or exiting NKNMOD) restores stock strings atomically.
13. **Playback Extra Menu, Continuous Touch & Unified `CEVABRST.NKX` (`29,684 B`, `v1.1.0`)**:
    - Stage `CEVABRST.NKX` (`29,684 B`, verified with `nknopen z8 ext verify`) to `B:\NKNEXT\CEVABRST.NKX`. Shoot a handheld burst, an AE bracket sequence, and a tripod multi-frame set.
    - Open single-frame Playback and invoke the Playback Extra Menu; drag the `LUT Strength` (`0..100%`) and `EV Comp` (`-3.0..+3.0 EV`) sliders and `Split Wipe` divider on the rear LCD; tap away from sliders and test with eye on EVF; run all 8 unified `CEVABRST.NKX` modes (`Stack 1x`, `SuperRes 2x`, `HDR Fusion`, `Live ND`, `Live Composite` with `LC Thresh`/`Warmup K`, `Lighten`, `Darken`, `Crowd Trim`) with optional `.ZLT` LUT and SnapBridge `Auto-Send`.
    - Pass: Touch responds strictly to continuous slider/wipe drags (`6 px` anti-tap slop, zero button-touch or single-tap hijack, zero wedged strokes, bypassed when eye is on EVF); progressive `DISP1_DIRECT` NV16 preview (`1024x682`) updates cleanly during tripod synthesis; output registers natively into Playback DB (`0x04180002`), PTP `0x4002`, and SnapBridge without reboot; arenas free cleanly on completion or cancel.
14. **Custom NPU Extension `NPUCSTM.NKX` (`6,296 B`) + `SLOT8_CSTM.BIN` (`5,536 B`) & Slot-5 Lockout (`System` / `Focus` tabs)**:
    - Verify artifacts with `nknopen z8 ext verify NPUCSTM.NKX` and `nknopen z8 af-model inspect SLOT8_CSTM.BIN` (also confirm `z8 af-model` rejects any Slot 5 / `760` target). Stage to `B:\NKNEXT\NPUCSTM.NKX` and `B:\NKNMDL\SLOT8_CSTM.BIN`.
    - Load `NPUCSTM.NKX` in LiveView (`sys_mode == 9`), adjust `Inject Mode` (`OSD` / `ADD` / `REP`) and `Conf Thresh` (`20..95%`), then unload or enter standby.
    - Pass: `IPU Slot 8` (`0x0302`) executes per-frame zero-copy `384x256x3` inference without disturbing stock AE/AWB/ADL (Slot 5 `760` permanently untouched); HUD pill updates (`NP:OSD`/`NP:ADD`/`NP:REP`), Layer-1 detection boxes yield cleanly to Nikon menus/S1, and unload/standby runs the 7-phase forced teardown returning `Slot 8`, `SubjectSelectService`, and HUD to stock.
15. **Native MF Distance Bar Overlay, Pure 4-Arrow Focus Guide, Ring/S1 Wake, Zoom Detent, Chipped-Adapter `∞` Resilience & Stock Subject Detection in MF (`Focus` tab)**: Enable `Focus Assist` (`Guide + Native Bar`, `Focus Guide Only`, `Native Bar Only`, `Guide + Vernier`, or `Guide + Multi-Depth`), choose `Guide Scope & Trigger` (`MF Always`, `MF + AF Always`, `MF Ring/S1 Wake`, `MF S1 Wake`, `MF+AF S1 Wake`, `MF Zoom Detent (+/-,f2)`, `MF+AF Zoom Detent`, `MF+AF Zoom Only`), optionally flip `Focus Guide Direction` (`Normal` / `Reversed`), and toggle `MF Subject Detect (Cam Focus Menu)` (`Off` / `On`).
    - Pass: Without half-pressing shutter and with zero AF motor movement in MF (`focus_mode == 0`), turning the focus ring overlays the outlined yellow/green `▼/▲` PDAF target chevron and DOF bracket directly onto Nikon's valid Layer `0x41` MF distance bar (pixel-locked to Nikon's live white fill edge, e.g. `2.0 m` / `80%`, ignoring invalid `--` bars, and falling back to the zero-box ghost rail once the native bar auto-hides); the pure 4-arrow dual-pair Focus Guide floats cleanly above Nikon's own native focus/subject box (zero duplicate MOD box, zero `< >` chevrons) and merges into a green hourglass `⋈` in focus; in `Ring/S1 Wake` and `S1 Wake` modes, focus ring movement or shutter half-press `S1` / `AF-ON` wakes the guide for ~2.5 s with zero motor drive in MF (supporting lenses without electronic focus rings); on chipped manual adapters pinned at infinity (`∞` / degenerate stroke), optical PDAF defocus & the 4-arrow Focus Guide stay 100% live (`stuck_inf` centered defocus bar); in `Zoom Detent` mode, `+`/`-` steps `1x Off <-> 1x Guide (Z 1x FG) <-> 50% <-> 100% <-> 200% <-> 400%` and any stock Nikon `f2` custom `Zoom on/off` button (e.g. photo-mode `REC -> Zoom on/off`) cycles `1x Off -> 1x Guide -> f2 Zoom -> 1x Off` cleanly; enabling `MF Subject Detect` keeps Nikon's OWN camera Subject Detection menu setting active in MF (`H1+H2+H4`, zero motor drive).
    - Dual-QEMU real-lens lab (`qual_level=1`): Also verified with live `NijiN.z8-qemu` (`qemu-system-aarch64`) coupled over `zmount-socket` (`wire-lines=on`) to real decrypted NIKKOR Z `MLZ` RX65N firmware (`qemu-system-rx -M nikkor-rx65n`, verified on `NIKKOR Z 50mm f/1.2 S` and `NIKKOR Z 24-120mm f/4 S`) covering cold enumeration, 3-axis homing, SPI4 Hotline, closed-loop AF-S, physical barrel `A/M` switch (`P00`), and physical Focus Ring (`MTU2`) motor drive + native MF distance bar.
16. **Lens Focal & Magnification HUD (`Focus` tab)**: Enable `Lens Focal & Mag HUD` (`Always On`, `Zoom Only`, `Mag >= Thresh`, `Zoom / Mag`) and cycle `Lens HUD Mag Threshold` (`>= 0.05x .. >= 1.00x`) on a prime, zoom, and macro lens.
    - Pass: Outlined Nikon-style `Region 2` telemetry (`50mm (48mm) 0.12x (1:8)`) sits cleanly in the collision-free top corridor (`x=304..784, y=74..112` on LCD, `x=408..968, y=112..152` on EVF), updates close-focus breathing focal length and magnification smoothly, hides cleanly outside zoom movement in `Zoom Only` mode (immune to focus breathing), and respects the selected magnification threshold.
17. **Clean Power-Off, Auto-Power-Off & Revert-to-Stock Rollback**: With Wave-3B modules active (Native UI labels ON, Gyro Log active, persistent `.NKX` loaded, OSD open), flip power lever OFF. In a second run, let the auto-power-off timer expire, and optionally verify stock revert (`patch-bin --revert` or SAPP uninstall).
    - Pass: Camera shuts down cleanly with zero hang, zero card I/O during shutdown, and zero data abort; subsequent normal power-on (or post-revert boot) boots 100% stock with zero residual patches and clean `NKNMOD.LOG` on card if dumped.

### 1.3 Mobile & Host Transport Regression

- **Android APK (`dist/nknopen-android.apk`)**: Install on Android 8–15 device, connect Z 8 in SAPP mode via USB-C OTG cable, grant USB permission, run `HELLO` / `STATUS` / read-only NOR+NAND backup, and verify `backup_manifest.json` SHA-256 matches on-device readback.
- **WebUSB PWA (`mobile/webusb/`)**: Serve over `localhost` or HTTPS in Android Chrome, connect via USB-C OTG, confirm `HELLO` / `STATUS` / read-only NOR slice hash matches `nknopen` CLI.
- **Windows (`X570` / Win11)**: Run `nknopen.exe` and `nknopen-gui.exe` against Z 8 over USB:
  - WPD PTP `probe devices` + `probe summary` + 5-area calibration backup (`mem read` / `mem backup-all`).
  - SAPP COM-port enumeration (`sapp ports`), `hello`, `status`, and `nor-hash` over USB CDC-ACM serial.

---

## 2. Other 6 EXPEED 7 Models (`Z9`, `Z6III`, `Zf`, `Z5II`, `Z50II`, `ZR`)

All 6 payloads pass static `verify-sapp` (`4096 B` aligned, zero Nikon firmware bytes), but silicon bring-up (`qual_level=2`) must proceed strictly in three gated milestones: **M1 -> M2 -> M3**.

### Model Geometry & Hardware Quirks

| Model | Disc | Load Addr | Boot Card Slot | Entry Chord (hold ~2 s) | NOR Unit / Boot Units / Tail Start | Critical Hardware Note |
|---|---|---|---|---|---|---|
| `Z9` | `0x01` | `0x840200000` | CFexpress slot 1 | `AF-ON + Vertical AF-ON + Shutter full` | `128 KiB` / `0..10` / `716` | **128 KiB NOR erase units**; primary USB-C is **`usb1` (`0x17980000`)**; unlock vertical grip lock before chord |
| `Z6III` | `0x04` | `0x840200000` | CFexpress slot 1 | `ISO + AF-ON + Shutter full` | `128 KiB` / `0..10` / `716` | **128 KiB NOR erase units**; CFexpress 2.0 recommended |
| `Zf` | `0x03` | `0x840200000` | SD slot 1 | `i + Delete + OK` | `64 KiB` / `0..21` / `1432` | SD-only `BootFW` card path (`SDHCI`) |
| `Z5II` | `0x07` | `0x840200000` | **SD slot 2** | `Monitor-mode (M) + AF-ON + Shutter full` | `64 KiB` / `0..21` / `1432` | **Must use SD slot 2** (not slot 1) |
| `Z50II` | `0x05` | `0x840200000` | SD (single) | `Picture Control + AE-AF lock + Shutter full` | `64 KiB` / `0..21` / `1432` | Single SD slot (`SDHCI`) |
| `ZR` | `0x06` | `0x800200000` | CFexpress only | `Fn1 (top) + Front REC + Playback` | `128 KiB` / `0..10` / `800` | **128 KiB NOR erase units**; **low load address `0x800200000`** (`nknboot_zr.ld`), EG window extends to `0x6400000` |

### Staged Bring-Up Gates (Per Body)

1. **M1 — LED Blink & Safe Exit (Zero Flash / Zero Card Write)**
   - Stage ONLY `nknboot-<model>-SAPPLED.BIN` (`SAPPLED.BIN`) on a clean MBR+FAT32 card (no `NKNREC.TXT`, no `NKNBKP.TXT`).
   - Hold the model's entry chord while powering ON (~2 s).
   - Pass: Card-access LED shows `nknboot` heartbeat cadence (no silent hang or instant reboot), display/UART initializes if wired, and turning power OFF exits cleanly back to normal stock boot on next power-on.
2. **M2 — Read-Only Full NOR + NAND Backup (Zero Writes)**
   - Connect USB-C to host (`nknopen sapp ports` -> `nknopen sapp --port <port> hello` -> `status` -> `nand-info`), or stage `NKNBKP.TXT` (`SCOPE=ALL`).
   - Note on `Z9`: verify USB-C CDC-ACM enumerates on `usb1` (`0x17980000`) before attempting host-side transfers.
   - Run `nknopen sapp --port <port> backup <out_dir>` twice (or verify `NOR_HASH` across two reads).
   - Pass: `HELLO` reports expected `disc`, `nor_unit` (`0x20000` on `Z9/Z6III/ZR`, `0x10000` on `Zf/Z5II/Z50II`), `nor_boot_end=0x160000`, and `nor_eg_end`; `nor_full.bin` (128 MiB) matches `NOR_HASH` bit-for-bit across both reads; `nand_logical.bin` starts with ASCII `NISI`; `backup_manifest.json` records valid CRC-32 and SHA-256.
3. **M3 — Recovery Write Verification (Only After M2 Archive Is Locked Off-Camera)**
   - Validate stock unpacked EG image for the exact model (`nknopen sapp verify-eg <model> <eg>`), stage via `card-prep-offline`, and pass `card-verify`.
   - Record pre-flash `boot_crc32` and `tail_crc32` (`nor-verify-boot`).
   - Execute `flash-eg` (or `card-recover`) on test hardware only.
   - Pass: Erase/program uses exact model unit size (`128 KiB` on `Z9/Z6III/ZR`, `64 KiB` on `Zf/Z5II/Z50II`), every page passes readback CRC, `boot_crc32` and `tail_crc32` remain bit-identical before and after write, and removing the card yields a clean cold boot into stock firmware.
