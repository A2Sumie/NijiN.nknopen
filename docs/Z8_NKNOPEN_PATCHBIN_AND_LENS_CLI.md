# Nikon Z 8 v3.12 `nknopen` Firmware Patcher & Lens Developer Suite

`nknopen` integrates two native Go toolchains under `nknopen z8`: a clean-room official Nikon Z 8 v3.12 firmware `.bin` inspector and `ml_stub` patcher (`z8 inspect-bin`, `z8 patch-bin`), and a host-side lens, E->Z adapter, optical telemetry, and AF-servo diagnostic suite (`z8 lens`). Both run with zero Python dependencies and zero embedded Nikon binary bytes.

> [!IMPORTANT]
> **Gate 6G-3 Boundary**: Every AF-servo mutation command (`z8 lens servo-lab`, `servo-step`, `servo-sweep`) lives exclusively in this host developer CLI. `NKNMOD.BIN` never alters Nikon's native AF motor servo. All read commands are non-mutating by default, and mutating bench commands require explicit `--i-know-what-im-doing` opt-in (alias `--i-am-developing-lens-firmware`) with volatile DRAM bounds enforcement (`[0x0A00000000, 0x0A40000000)`).

## Quick Start

```bash
# 1. Inspect an official Nikon Z 8 v3.12 package and cross-check ml_stub.txt
nknopen z8 inspect-bin --in Z_8_0312.bin --manifest dist/nknmod/ml_stub.txt

# 2. Patch Z_8_0312.bin with ml_stub.bin (auto-resolved from ml_stub.txt)
nknopen z8 patch-bin --in Z_8_0312.bin --manifest dist/nknmod/ml_stub.txt \
    --out Z_8_0313_nknmod.bin --version 03.13

# 3. Verify the patched package against the untouched official baseline
nknopen z8 patch-bin --verify --in Z_8_0313_nknmod.bin --baseline Z_8_0312.bin \
    --manifest dist/nknmod/ml_stub.txt

# 4. Run offline lens / optical / PDAF / adapter diagnostics against a fulldump
nknopen z8 lens info    --dump-dir /path/to/z8_fulldump
nknopen z8 lens optical --dump-dir /path/to/z8_fulldump --bayer
nknopen z8 lens adapter --dump-dir /path/to/z8_fulldump --check-s4
nknopen z8 lens selftest --dump-dir /path/to/z8_fulldump

# 5. Live USB read-only lens telemetry, 29x17 PDAF heatmap, and 40 Hz trace
nknopen z8 lens telemetry --heatmap
nknopen z8 lens watch --interval 0.25
nknopen z8 lens trace --duration 5 --hz 40 --out trace.json
```

---

## Part 1: `ml_stub` Firmware `.bin` Inspector & Patcher

### Security & Clean-Room Design

`nknopen` ships zero Nikon firmware bytes, zero extracted XOR key tables, and zero authentication key material.

1. **Zero-Key Self-Recovery**: The 256-byte XOR table and outer SHA-1 package MAC key are recovered dynamically from the user's own official Nikon `Z_8_0312.bin` image at runtime (`internal/fwunpack`).
2. **Strict Internal SHA-256 Whitelist**: All four non-EG modules (`sec0`, `sec1`, `sec3`, `sec4`) and the canonicalized `sec2` (`EG`) image (with Cave #0, hook word, and version string masked to official baseline) must match the frozen Z 8 v3.12 SHA-256 whitelist. Unknown, corrupted, or other-camera images are rejected before writing any output.
3. **Byte-for-Byte Parity**: `z8 patch-bin` produces identical output bytes to `firmware/nknmod/patch_z8_bin.py` and passes all 7 end-to-end checks in `scripts/verify_z8_patchbin_e2e.py --require-official` (fresh patch, version-bump upgrade, clean revert to exact official SHA-256, 6/6 tamper rejections, and Unicorn AArch64 boot emulation).

### `nknopen z8 inspect-bin`

Deep-inspects any Z 8 v3.12 package without modifying it. Reports package layout, outer SHA-1 status, recovered XOR key SHA-256, per-module SHA-256 whitelist checks, EG hook state (`OFFICIAL` vs `PATCHED`), guard words around `0x40D6AFB8`, 4 KiB Cave #0 canary check at `0x401C0000`, installed stub size/CRC-32/SHA-256, static ARMv8 `FEAT_CRC32` instruction counts, and optional `ml_stub.txt` parity.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--in <fw.bin>` | positional | Input Nikon Z 8 `.bin` firmware package (official or patched). |
| `--manifest <ml_stub.txt>` | none | Cross-validate `ml_stub.txt` keys, NOR offsets, guard words, and installed stub CRC-32. |
| `--stub <ml_stub.bin>` | none | Compare installed Cave #0 payload against an explicit stub binary. |
| `--key <key.bin>` | auto | Optional external 256-byte XOR key table override. |
| `--json` | `false` | Emit structured `Z8BinInspectReport` JSON to stdout. |

Exit codes: `0` when the package passes whitelist, guard-word, canary, and optional manifest/stub checks, `1` when any integrity check fails, and `2` on usage error.

### `nknopen z8 patch-bin`

Patches, upgrades, reverts, or verifies a Z 8 v3.12 firmware package.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--in <fw.bin>` | required | Source Nikon Z 8 v3.12 `.bin` (official or previously patched). |
| `--out <out.bin>` | required for write | Output firmware `.bin` path (must differ from `--in`). |
| `--stub <ml_stub.bin>` | auto via `--manifest` | Compiled AArch64 Cave #0 bootloader binary (`<= 4096` B, 4-byte aligned). |
| `--manifest <ml_stub.txt>` | none | Validate `ml_stub.txt` metadata and auto-resolve sibling `ml_stub.bin` when `--stub` is omitted. |
| `--version <XX.YY>` | unchanged | Optional firmware version display bump (e.g., `03.13`) so the camera updater accepts an upgrade over `03.12`. |
| `--revert` | `false` | Restore Cave #0 (`0x00`), hook instruction (`BL 0x40D6D22C`), and version string (`03.12`) back to byte-identical official state. |
| `--check` | `false` | Inspect package status without writing an output file. |
| `--verify` | `false` | Verify a patched `.bin` (optionally diffing against `--baseline <official.bin>`). |
| `--baseline <orig.bin>` | none | Official untouched baseline `.bin` for byte-exact diff verification under `--verify`. |
| `--key <key.bin>` | auto | Optional external 256-byte XOR key table override. |
| `--json` | `false` | Emit machine-readable JSON report to stdout. |

### `ml_stub.txt` Manifest Verification

When `--manifest` is supplied, `internal/z8/patchbin.go` parses and enforces all 10 required keys:

- `NKNSTUB=1`, `MODEL=Z8`, `FW_VER=03.12`
- `STUB_SIZE` (`4..4096`, 4-byte aligned, exact byte match with `ml_stub.bin`)
- `STUB_CRC32` (exact IEEE CRC-32 match with `ml_stub.bin`)
- `CAVE_OFF=0x00196000` (NOR offset for VA `0x40196000`, EG-relative `0x036000`)
- `CANARY_OFF=0x001C0000` (NOR offset for VA `0x401C0000`, EG-relative `0x060000`)
- `HOOK_OFF=0x00D6AFB8` (NOR offset for VA `0x40D6AFB8`, EG-relative `0xC0AFB8`)
- `GUARD_PREV=0x941066CC`, `GUARD_NEXT=0xA9417BF3`

---

## Part 2: Lens & E->Z Adapter Developer Suite (`nknopen z8 lens`)

`nknopen z8 lens` mirrors the full reverse-engineered Z 8 v3.12 lens, bus, PDAF, optical ring, Bayer context, and AF-servo tooling in native Go. Every subcommand supports `--json` and offline `--dump-dir <fulldump_dir>` (reading `RAM.BIN`, `S4.BIN`, `S4RO.BIN`, and `SNORUSR.BIN` via `O(1)` `ReadAt` with zero full-file loads into heap).

### Subcommand Reference

| Subcommand | Mode | Primary Function |
| :--- | :--- | :--- |
| `info` | Read-only | Mounted lens & adapter identity (`LensID`, `SubID`, `FWVer`, vendor/model, focal/aperture/focus range, mount mode/class, bus counters). |
| `telemetry` (`snapshot`) | Read-only | Full single-frame dump: identity, bus health, 42-byte hotline decode, AF motor ring, OLS sensitivity `a*x/(b*x+c)`, 29x17 PDAF summary, and `param_main` stock diff. |
| `watch` | Read-only | Live scrolling dashboard (`--interval`, `--count`, `--heatmap`, `--json` NDJSON). |
| `pdaf` | Read-only | 29x17 (493-cell) dual-pixel PDAF grid, 5-class pixel/ugrade breakdown, border rejection ratio, winning cell, and ASCII heatmap (`--no-heatmap`). |
| `optical` | Read-only | Real-time focus/zoom/aperture/distance/exit-pupil/focus-velocity telemetry, 17-point distance LUT, Vignette/CRA/LDC/Lateral-CA correction rings, and optional `--bayer` B01..B12 sensor/ISP register decode. |
| `adapter` | Read-only | E->Z adapter bring-up diagnostics: mount classification, `z_buf11`/`z_buf12` wire-table integrity, hotline checksum/cookie/OIS checks, protocol error counters, and optional `--check-s4` verification of all 19 S4 command handler VAs. |
| `mount-log` | Read-only | Last Z-mount protocol TX/RX buffers (`--tx-bytes`, `--rx-bytes`), bus latency/seq/checksum stats, and 44-category LensService error ring (`--all-cats`). |
| `trace` | Read-only | High-rate telemetry recorder (`--duration`, `--hz`, `--out`, `--summary-only`) and offline trace analyzer (`--analyze-only <trace.json>`, `--settle-tol`, `--min-step`) with Hann-windowed DFT hunting detection, reversal stiction, empirical `um/step` OLS regression, and 8 root-cause E->Z adapter diagnoses. |
| `servo-read` | Read-only | Reads live volatile DRAM `param_main` (832 bytes at `blk + 0x0C04`, `"AF\0\0"` magic at `blk + 0x00`), decodes all 19 verified fields, and diffs against stock SNOR (`0x462F1404`) (`--snor-bin`, `--all`). |
| `servo-lab` | **Dev Write** | Applies temporary volatile DRAM `param_main` overrides (`--lab-apply field=val`), restores from JSON backup (`--restore-stock <backup.json>`), or holds overrides for `--hold <sec>` with automatic SIGINT/SIGTERM/exit restore. Requires `--i-know-what-im-doing`. |
| `servo-step` | **Dev Actuate** | Sends one PTP `0x9204` (`MfDrive`) pulse (`--dir near\|far`, `--step 1..2000`), records pre/post encoder delta, hotline cookie progression, and empirical `um/step` (`--dry-run` is read-only). Requires `--i-know-what-im-doing`. |
| `servo-sweep` | **Dev Actuate** | Automated bidirectional staircase (`far` then `near`, `--step`, `--steps-count 1..50`, `--settle-ms`, `--out`) measuring forward/reverse `um/step`, reversal backlash, and encoder linearity (`--dry-run` is read-only). Requires `--i-know-what-im-doing`. |
| `selftest` | Read-only | Offline self-test verifying optical converters, hotline packet codec, 29x17 PDAF classifier, all 3 synthetic servo trace scenarios, `param_main` codec/bounds, and optional `--dump-dir` ground truth. |

### Transport & Memory Architecture

Live USB operations use `ProbeLensBackend` (`internal/z8/lens_devtools.go`), which reads via native `NKNMOD` PTP opcode `0x94F0` (`ReadMem`) and falls back automatically to the `NKNPROBE` mailbox (`ProbeClient.ReadMem`) when `0x94F0` is absent. Volatile DRAM writes (`servo-lab`) use `0x94F1` (`WriteMem`) with mailbox fallback and enforce four layered guards before any write executes:

1. Explicit CLI opt-in flag (`--i-know-what-im-doing` or `--i-am-developing-lens-firmware`).
2. Strict volatile DRAM address range `[0x0A00000000, 0x0A40000000)` (never touches NOR flash `0x40000000+`, SNOR, or MMIO).
3. Live pointer (`*(u64*)0x0A03751398`) and `"AF\0\0"` block magic check before touching the 832-byte `param_main` region at `blk + 0x0C04`.
4. Mandatory pre-write JSON backup written to disk (`--backup-dir`) plus `defer` and `SIGINT`/`SIGTERM` restore handlers when `--hold` is set.

### Exported Go API (`nknopen/internal/z8`)

GUI tools and downstream Go integrations can call the package directly without shelling out:

- **Patcher (`internal/z8/patchbin.go`)**: `LoadStubManifest`, `ParseStubManifest`, `ValidateStubManifest`, `ResolveStubFromManifest`, `InspectZ8Bin`, `PatchZ8Bin`, `VerifyZ8Bin`, `PrintZ8BinInspectReport`.
- **Lens Telemetry (`internal/z8/lens_devtools.go`)**: `LensMemBackend`, `NewProbeLensBackend`, `OpenDumpLensBackend`, `NewMemoryLensBackend`, `CaptureLensInfo`, `CaptureLensSnapshot`, `CapturePDAFReport`, `CaptureOpticalTelemetry`, `CaptureAdapterDiagnostics`, `CaptureMountLog`, `DecodeHotlinePacket`, `ParsePDAFGrid`, `RenderPDAFASCIIHeatmap`.
- **AF Servo & Trace (`internal/z8/lens_servo.go`)**: `VerifyParamMainTarget`, `DecodeParamMainBytes`, `ReadStockParamMain`, `DiffParamMain`, `ParseLabOverrides`, `SaveServoLabBackup`, `LoadServoLabBackup`, `SampleTraceTick`, `AnalyzeServoTrace`, `PTPFocusDriver`, `RunServoStep`, `RunServoSweep`, `RunLensSelfTest`.

### E->Z Adapter Bring-Up Workflow

1. **Mount & Wire-Table Audit**: Run `nknopen z8 lens adapter --check-s4` to confirm `SubID`, `z_buf11`/`z_buf12` checksums, hotline `0x55` sync + checksum health, and clean S4 handler alignment.
2. **Optical Ring Verification**: Run `nknopen z8 lens optical --bayer` across 3 focal/aperture positions to verify Av192 (`f = 2^(Av192/384)`), `Dist117` focus distance, exit pupil, and Vignette/LDC/Lateral-CA ring updates.
3. **Closed-Loop AF Step & Hunting Characterization**: Record a 5-second AF-C tracking run with `nknopen z8 lens trace --duration 5 --hz 40 --out adapter_trace.json`. Review the 8 automated root-cause diagnoses (bad `um/step` OLS gain, hunting frequency `>= 2 Hz`, reversal stiction, hotline checksum errors, unacknowledged cookies, protocol timeouts, or border PDAF rejection).
4. **Controlled Backlash Bench Measurement**: Run `nknopen z8 lens servo-sweep --step 20 --steps-count 8 --settle-ms 250 --out sweep.json --i-know-what-im-doing` on a tripod to quantify forward/reverse `um/step` symmetry and reversal deadband.
