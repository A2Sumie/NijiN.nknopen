# nknopen Native Android Client (Apache-2.0)

Native Android GUI source for `nknopen` (`org.nknopen.android`, `minSdkVersion=26` / `targetSdkVersion=35`), built purely with local JDK 11 and Android SDK build-tools (zero Gradle network fetches, zero third-party JAR/AAR deps, zero binary blobs in `android/`). Implements the `NKNS` v1 service protocol, USB-C CDC-ACM Host transport, EXPEED 7 image validation, full atomic NOR/NAND backup, and protected EG flashing per `docs/SAPP_RECOVERY_SPEC.md`.

## Localization

- Native **English** by default (`res/values/strings.xml`, `res/raw/locale_en.json`).
- Built-in **Simplified Chinese** (`res/values-zh-rCN/strings.xml`, `res/raw/locale_zh_cn.json`) selectable live from the top-bar language dropdown.
- **External drop-in overrides**: place any flat UTF-8 JSON file `<lang>.json` (matching the `locales/en.json` schema) in `/Android/data/org.nknopen.android/files/locales/` to override strings or add new languages without rebuilding the APK.

## Build & Verification

From the repository root:

```bash
bash scripts/build_apk.sh
```

The script:
1. Compiles and runs both `NknsProtocolTest` (8 pure-Java host JVM test suites covering `NKNS` v1 framing, CRC-32 corruption rejection, streaming resync, 7-model `ModelSpec` geometry, `validateEG`/`validateLI`, `NKNREC.TXT`, `backupAll`, BootFW/Tail danger-unit refusal, `MEM_READ` fault traps, and cancellation) and `Z8CamControllerTest` (9 suites covering `z8 cam`, `region`, `usb-prio` cooling/4-zone thermal, read-only `lens`, `inspect-bin`, `card-stage`, and bundled `libnknopen.so` discovery).
2. Compiles resources (`aapt2`), bundles all 10 `nknboot-*-SAPPLED.BIN` payloads and synced `res/raw/locale_{en,zh_cn}.json`, compiles Java sources (`javac`), generates DEX bytecode (`d8`), bundles `dist/nknopen-android-arm64` into `lib/arm64-v8a/libnknopen.so` (page-aligned via `zip -0` + `zipalign -p 4`), and signs (`apksigner`) `dist/nknopen-android.apk`.
3. Verifies APK v2/v3 signatures and manifest badging and checks for zero compiled leftovers in `android/`.

To refresh the bundled ARM64 CLI binary first (including `z8 usb-prio`, `z8 card stage --disable ...` + Route-1 drop-in model folders + all 6 Signature LUTs, `z8 profile modules` for `NKX2_TAG_MOD_MASK 0x001C`, `z8 patch-bin`/`inspect-bin` with default `A2Sumie/NijiN.nknvolatile` remote key resolution / `--volatile-url` / `--offline` / local BYOK fallback, `lens`, and `profile pus`), run:

```bash
bash scripts/build_android.sh
bash scripts/build_apk.sh
```

## Install (Android 8.0 - 15)

- **ADB**: `adb install -r dist/nknopen-android.apk`
- **Sideload**: transfer `dist/nknopen-android.apk` and install via the device file manager.

## USB-C OTG & Backups

- Connect an EXPEED 7 camera running SAPP mode via a USB-C OTG data cable (auto-detects `VID 0x1209 / PID 0x0001` or standard USB CDC-ACM `0x02`), or tap **Mock Z8** for offline virtual-device testing.
- Backups save to `/Android/data/org.nknopen.android/files/Documents/nknopen-backups/<MODEL>-<timestamp>/` (`nor_full.bin`, `nand_phys.bin`, `nand_logical.bin`, `backup_manifest.json`) with optional SAF folder sync and single-file export.
- Offline card packs save `EG_STOCK.BIN` + `NKNREC.TXT` to `.../Documents/nknopen-offline/<MODEL>-OFFLINE-<timestamp>/`.

## Hardware Qualification Boundary

- **`SIM` (`qual_level = 0`)**: deterministic in-app virtual Z8 for protocol testing (zero hardware writes).
- **`QEMU` (`qual_level = 1`)**: verified in local `NijiN.z8-qemu` (EL3 SAPP entry, fault-trapped `MEM_READ`, SNOR BootFW/Tail locks, ANAND FTL logical reads, FAT32 offline recovery, and `NKNS` v1 framing).
- **`HW` (`qual_level = 2`)**: physical silicon requires staged M1 -> M2 -> M3 bring-up; always complete and verify a full NOR + NAND backup before writing to physical hardware.
