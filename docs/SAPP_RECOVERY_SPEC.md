# nknopen SAPP Service & Offline Recovery Specification (Clean-Room, Apache-2.0)

> Status: Original `nknopen` specification (Apache-2.0). Hardware register contracts are derived from our own Nikon Z8 `Z_8_0312.bin` reverse engineering and local `NijiN.z8-qemu` SC2007 models (`sc2007_regs.h`, `sc2007_snor.c`, `sc2007_exs_nand.c`, `nikon-z8-lab.c`), combined with public standards (UEFI GPT, MBR, FAT32/exFAT, SDHCI v3, ARMv8-A, IEEE CRC-32, CRC-16-XMODEM, SHA-256, USB CDC-ACM) and Nikon `BootFW` interoperability header facts.

---

## 1. Nikon EXPEED 7 `BootFW` SAPP Card-Boot Interoperability Facts

Nikon EXPEED 7 bodies contain an unprotected service-boot loader in `RID 0x00/0x01` (`BootFW`, NOR `0x000000..0x15ffff`) that executes **before** main RTOS `RID 0x02` (`EG`, `0x160000+`).

### 1.1 Card & Partition Requirements
- **Sector size**: 512 bytes (4K-sector disks rejected).
- **Capacity**: `<= 2 TiB` (MBR 32-bit LBA ceiling; 4 TB disks rejected).
- **Partition table**: **MBR Entry 0** with boot flag `0x80` and partition type FAT32 (`0x0B`/`0x0C`) or exFAT (`0x07`); `BootFW` does **not** parse GPT. For cards that must also boot normal stock firmware cleanly without "damaged card" warnings, GPT primary/backup headers and partition entry arrays must be zeroed when converting GPT -> MBR.
- **Boot file**: Exactly **one** file matching `SAPPLED*.BIN` (case-insensitive, basename `<= 60` ASCII bytes) in the partition-1 root directory. Extra `SAPPLED*.BIN` files must be parked/renamed (e.g. `PARK.BIN`, `PARK1.BIN`) rather than deleted.
- **CFexpress physical note (Z8/Z9/Z6III/ZR)**: Use CFexpress 2.0 (PCIe 3.0) cards `<= 2 TB`; CFexpress 4.0 (PCIe 4.0) cards may fail to train in `BootFW`.

### 1.2 SAPP Binary Header Layout (Nikon `BootFW` Contract)
- Offset `0x0000` (4 B): AArch64 unconditional branch `B +body_offset` (`0x14000000 | (body_offset >> 2)`), where `body_offset == 0x1600`.
- Offset `0x1500` (256 B header):
  - `+0x00` (`u64` LE): Load address (`0x840200000` for Z8/Z9/Z6III/Zf/Z5II/Z50II; `0x800200000` for ZR).
  - `+0x10` (4 B): ASCII magic `"SAPP"`.
  - `+0x24` (`u8`): `0x04`.
  - `+0x25` (`u8`): Model discriminator (`Z9=0x01`, `Z8=0x02`, `Zf=0x03`, `Z6III=0x04`, `Z50II=0x05`, `ZR=0x06`, `Z5II=0x07`).
- Offset `0x1600`: Bare-metal AArch64 EL3 payload entry point (`VMA = load_addr + 0x1600`).
- **Z9 alignment quirk**: Pad total file length to a multiple of `4096` bytes (`Z9 BootFW` size rounding).

### 1.3 EXPEED 7 Model Geometry & Danger-Unit Table

| Model | Disc | Load Addr | Card Slot | Entry Chord (hold ~2s at power-on) | NOR Unit | Total Units | Boot Danger Units (`0x0..0x15ffff`) | Writable EG Window | Calibration Tail Danger Units |
|---|---|---|---|---|---:|---:|---|---|---|
| `Z8` | `0x02` | `0x840200000` | CFexpress (slot 1/B) | `ISO + AF-ON + Shutter full` | 64 KiB (`0x10000`) | 2048 | `0..21` | `22..1431` (`0x160000..0x597ffff`) | `1432..2047` (`0x5980000..0x7ffffff`) |
| `Z9` | `0x01` | `0x840200000` | CFexpress slot 1 | `AF-ON + Vertical AF-ON + Shutter full` (unlock vertical lock) | 128 KiB (`0x20000`) | 1024 | `0..10` | `11..715` (`0x160000..0x597ffff`) | `716..1023` (`0x5980000..0x7ffffff`) |
| `Z6III` | `0x04` | `0x840200000` | CFexpress (slot 1) | `ISO + AF-ON + Shutter full` | 128 KiB (`0x20000`) | 1024 | `0..10` | `11..715` (`0x160000..0x597ffff`) | `716..1023` (`0x5980000..0x7ffffff`) |
| `Zf` | `0x03` | `0x840200000` | SD (slot 1) | `i + Delete + OK` | 64 KiB (`0x10000`) | 2048 | `0..21` | `22..1431` (`0x160000..0x597ffff`) | `1432..2047` (`0x5980000..0x7ffffff`) |
| `Z5II` | `0x07` | `0x840200000` | SD **slot 2** | `Monitor-mode (M) + AF-ON + Shutter full` | 64 KiB (`0x10000`) | 2048 | `0..21` | `22..1431` (`0x160000..0x597ffff`) | `1432..2047` (`0x5980000..0x7ffffff`) |
| `Z50II` | `0x05` | `0x840200000` | SD (single) | `Picture Control + AE-AF lock + Shutter full` | 64 KiB (`0x10000`) | 2048 | `0..21` | `22..1431` (`0x160000..0x597ffff`) | `1432..2047` (`0x5980000..0x7ffffff`) |
| `ZR` | `0x06` | `0x800200000` | CFexpress only | `Fn1 (top) + Front REC + Playback` | 128 KiB (`0x20000`) | 1024 | `0..10` | `11..799` (`0x160000..0x63fffff`) | `800..1023` (`0x6400000..0x7ffffff`) |

Shared NAND geometry across EXPEED 7: 1024 physical blocks x 64 pages/block = 65,536 pages (`2048 B` main + `64 B` OOB, first 24 B ordinary spare).

---

## 2. Unpacked Nikon Firmware Image Validation Contract

Before any NOR or NAND write, host and target validate unpacked images:
- **Reject encrypted/packed update files**: Reject if empty, `>= 128 MiB`, or matching known Nikon encrypted outer containers (e.g. non-AArch64/non-NISI header, or 32B space padding at offset `0x260` of new-E7 608B header).
- **`EG` (Main RTOS for NOR `0x160000+`)**:
  - Must NOT start with `"NISI"`.
  - First 32-bit LE word must be a valid allocated AArch64 instruction (not `0x00000000`, not `0xFFFFFFFF`, and `op0 = (insn >> 25) & 0xF` not in unallocated `{0, 1, 3}`).
  - Optional 2-byte big-endian CRC-16-XMODEM (`poly 0x1021`, `init 0x0000`) member trailer: if `len == payload_len + 2` and CRC-16 matches, strip the 2-byte trailer for flashing; `payload_len` must be `<= eg_window_bytes`.
- **`LI` (Linux `NISI` volume for NAND logical `LPN 0+`)**:
  - Must start with ASCII `"NISI"`.
  - Either `len % 2048 == 0` (raw) or `len % 2048 == 2` (with valid big-endian CRC-16-XMODEM trailer over `len-2`).
  - Logical page count must fit managed logical NAND (`<= 861 * 64 = 55,104` pages).

---

## 3. `NKNS` v1 — Native `nknopen` Framed Service Protocol

A clean, self-contained binary RPC protocol carried over any reliable byte stream (USB CDC-ACM serial port on macOS/Windows/Linux/Android, Unix socket / stdio pipe for QEMU integration testing, or in-memory simulated device).

### 3.1 Frame Format (Little-Endian)
```
Offset  Size  Field
0       4     Magic: "NKNS" (0x4E 0x4B 0x4E 0x53)
4       1     Version: 0x01
5       1     Flags: bit0=RESP (1=camera->host), bit1=ERR, bit2=MORE
6       2     Opcode (u16 LE)
8       4     Seq (u32 LE, echoed in response)
12      4     PayloadLen (u32 LE, 0..65536)
16      N     Payload bytes
16+N    4     CRC32 (IEEE 802.3 CRC-32 over bytes [0 .. 16+N))
```

### 3.2 Error Payload (when `Flags & ERR`)
- `u32 status_code` (LE) + UTF-8 error detail string.
- Status codes: `0=OK`, `1=BAD_ARG`, `2=UNSUPPORTED`, `3=DANGER_BLOCKED`, `4=CRC_MISMATCH`, `5=IO_ERROR`, `6=VERIFY_FAILED`, `7=MEDIA_NOT_READY`, `8=FAULT_TRAPPED`, `9=BAD_IMAGE`.

### 3.3 Opcodes
| Opcode | Name | Request Payload | Response Payload |
|---|---|---|---|
| `0x0001` | `HELLO` | *(empty)* | `u8 model_disc, u8 qual_level (0=sim, 1=qemu, 2=hw), u16 caps_lo, u32 caps_hi, u32 nor_size, u32 nor_unit, u32 nor_boot_end, u32 nor_eg_end, u32 nand_blocks, u32 nand_ppb, char[32] build_tag` |
| `0x0002` | `STATUS` | *(empty)* | `u32 last_err, u32 boot_crc32, u32 nor_erases, u32 nor_programs, u32 card_ready, u32 nand_ready` |
| `0x0010` | `NOR_READ` | `u32 off, u32 len (<=4096)` | `raw bytes[len]` |
| `0x0011` | `NOR_HASH` | `u32 off, u32 len` | `u32 crc32, u8 sha256[32]` |
| `0x0012` | `NOR_ERASE_UNIT` | `u32 unit_idx, u32 live_unit_crc32, u32 flags` (`bit0=ALLOW_TAIL_DANGER`) | `u32 unit_idx, u32 erased_ok (1)` (boot units `0..boot_units-1` ALWAYS refused with `DANGER_BLOCKED`; tail units require `ALLOW_TAIL_DANGER` + matching `live_unit_crc32`; ordinary EG units require matching `live_unit_crc32`) |
| `0x0013` | `NOR_PROGRAM_PAGE` | `u32 off (4B-aligned, <=256B within 256B page), u32 flags, raw data[]` | `u32 off, u32 written_len, u32 readback_crc32` (same danger-unit protection as erase; readback-verifies every page!) |
| `0x0014` | `NOR_VERIFY_BOOT` | *(empty)* | `u32 boot_crc32, u8 boot_sha256[32], u32 tail_crc32` |
| `0x0020` | `NAND_INFO` | *(empty)* | `u32 mounted, u32 total_blocks, u32 logical_pages, u32 mapped_pages, u64 sb_seq, u8 nisi_magic[4]` |
| `0x0021` | `NAND_READ_PHYS` | `u32 phys_page` | `2048 B main + 64 B OOB` |
| `0x0022` | `NAND_READ_LOGICAL` | `u32 lpn` | `2048 B logical main` |
| `0x0030` | `MEM_READ` | `u64 addr (4B-aligned), u32 len (4..1024, 4B-aligned)` | `raw bytes[len]` (or `FAULT_TRAPPED` with `u64 esr, far, elr`) |
| `0x0040` | `CARD_INFO` | *(empty)* | `u32 ready, u32 part_lba, u32 part_sectors, u8 fs_type (0=none, 1=FAT32)` |
| `0x0041` | `CARD_RUN_RECOVERY` | *(empty — runs `NKNREC.TXT` check/flash on card)* | `u32 status, u32 units_written, u32 boot_crc_before, u32 boot_crc_after, u8 eg_sha256[32]` |

---

## 4. Offline Card-Only Autonomous Unbrick Contract (Zero USB Needed)

When `nknboot` starts in EL3, it checks the MBR Entry 0 FAT32 card root for an explicit opt-in file **`NKNREC.TXT`** (ASCII key=value lines, `<= 1024 B`):
```ini
NKNREC=1
MODEL=Z8
ACTION=FLASH_EG
IMAGE=EG_STOCK.BIN
SHA256=<64 lowercase hex chars>
```
Safety invariants:
1. **Fail-safe opt-in**: If `NKNREC.TXT` is missing, malformed, or `ACTION` != `FLASH_EG`, **zero flash writes occur** and the payload logs `NKNREC:NONE` (or reason) and proceeds directly to idle/service mode.
2. **Pre-write verification**:
   - Check `MODEL` matches compiled target (`Z8`).
   - Record pre-write `boot_crc32 = CRC32(NOR[0x000000..0x160000])` and `tail_crc32 = CRC32(NOR[0x5980000..0x8000000])`.
   - Open `IMAGE` from FAT32 root, verify size `> 0` and `<= 0x5820000` (after optional 2B CRC-16-XMODEM trailer check), verify valid AArch64 first word (not `"NISI"`, not `0x0`/`0xFFFFFFFF`), and stream-compute full **SHA-256** of the entire file before touching a single NOR erase unit. Any mismatch aborts with zero writes.
3. **Erase + Program + Readback Verify**:
   - Process 64 KiB units (`0x160000 + u*0x10000`): erase (`0xdc0b0001`), verify blank (`0xFF`), program in 256 B pages, readback-verify every byte against card data.
   - Never touch `0x000000..0x15ffff` or `0x5980000..0x7ffffff`.
4. **Post-write Integrity Sweep**:
   - Recompute `boot_crc32_after` and `tail_crc32_after`. Assert bit-exact match with baseline. Emit structured UART status line `NKNREC:OK units=... boot_crc=... sha256=...` and blink LED success cadence.

---

## 5. SC2007 (Z8) Hardware Register Contract (From Local `NijiN.z8-qemu` & `Z_8_0312.bin`)

### 5.1 Memory Map (`sc2007_regs.h`, `nikon-z8-lab.c`)
- **Payload RAM (SAPP load destination)**: `0x08_4020_0000` (`image_bank_ram[0]`: `0x08_4000_0000..0x08_adf8_da00`, enabled by `image-bank-model=on` in `nikon-z8,profile=full-4core`).
- **Main DRAM (DMA-capable for EXS_NF NAND & SDHCI)**: `0x0a_0000_0000` (1 GiB).
- **SNOR XIP DAC Window (128 MiB)**: `0x4000_0000 .. 0x47FF_FFFF` (`EG` at `0x4016_0000 .. 0x4597_FFFF`).
- **SNOR Controller (Cadence OSPI)**: `0x0E00_7000` (`size 0xB8`).
- **EXS_NF NAND Controller (Cadence NF)**: `0x1780_0000` (`size 0x2100`), with EXS reset `0x17A0_0300` (`= 7`) and EXS control `0x17A0_032C` (`= 1`).
- **SDHCI Controller (SD v3)**: `0x1782_0000` (standard SDHCI MMIO registers, PIO mode supported via Buffer Data Port `+0x20`).
- **UART0 (NKJ UART)**: `0x0F00_0000`: status at `+0x03` (bit 1 = TX empty), TX data byte at `+0x04`.
- **LED GPIO (real Z8 hardware)**: `0x0D15_1024` (ON `0x40004000`, OFF `0x40000000`; safely retained in QEMU syscon when `bootstrap-fixtures=on`).
- **Generic Timer**: `CNTPCT_EL0` / `CNTFRQ_EL0` (`24 MHz` in QEMU).

### 5.2 SNOR Controller (`sc2007_snor.c` Exact Contract)
Base = `0x0E00_7000`:
- **STIG Command (`+0x90`, addr `+0x94`, resp `+0xA0`)**:
  - Wait until `(reg[0x90] & 2) == 0`.
  - Write command with bit 0 set (`| 1`) to `+0x90`, poll until `(reg[0x90] & 2) == 0`:
    - `WEL`: `0x06000001`
    - `WRDI`: `0x04000001`
    - `CLFSR`: `0x50000001`
    - `RDSR`: `0x05930401` → read `+0xA0` (bit 0 = BUSY, bit 1 = WEL)
    - `RDFSR`: `0x70930401` → read `+0xA0` (bit 7 = READY `0x80`, bit 5 = ERROR `0x20`)
    - `ERASE_64K`: write 64 KiB-aligned offset to `+0x94`, issue `WEL`, then issue `0xDC0B0001`, poll `RDSR` until `(resp & 1) == 0` and `RDFSR` bit 7 == 1.
- **256B Page Program (`+0x00, +0x1C, +0x38, +0x44, +0x58, +0x70, +0x78, +0x7C, +0x80`)**:
  - One-time config: `reg[0x00] = 0x010000C9`, `reg[0x38] = 0x0C010005`, `reg[0x44] = 4`, `reg[0x58] = 0`, `reg[0x80] = 6`.
  - Per page (aligned `off`, `len` multiple of 4, `1..256`, within one 256B page):
    1. Clear completion flag: write `0x20` to `+0x70`.
    2. Write `off` to `+0x1C` and `+0x78`; write `len` to `+0x7C`.
    3. Trigger: write `0x01` to `+0x70`.
    4. Write `len/4` little-endian `u32` words sequentially to `0x4000_0000 + off + i*4`.
    5. Poll `reg[0x70]` until `(val & 0x20) != 0` and `RDSR` bit 0 == 0.

### 5.3 EXS_NF NAND & ANAND FTL (`sc2007_exs_nand.c` Exact Contract)
Base = `0x1780_0000`, EXS `0x17A0_032C = 1`, `0x17A0_0300 = 7`:
- Check readiness: `reg[0x118] == 0x200`.
- Physical page read (into DRAM `buf_phys >= 0x0a00000000`):
  - `reg[0x400] = (offset << 16) | sectors` (e.g. `sectors=1`, `offset=0` for 2048B main or `2048+64=2112B` raw page; `sectors=2`, `sector_size=2048`, `last_size=64` for full `2112 B`).
  - `reg[0x404] = (last_size << 16) | sector_size`.
  - `reg[0x04] = first_phys_page`.
  - `reg[0x08] = (u32)(buf_phys & 0xFFFFFFFF)`, `reg[0x0C] = (u32)(buf_phys >> 32)`.
  - `reg[0x00] = 0x40202200 | ((count - 1) & 0xFF)` (read); poll `reg[0x14] & 0x8000` (OK=`0x8000`, ERR=`0xC000`).
- **ANAND FTL Layout**:
  - Superblock at block 0..9 page 0 (OOB `oob[0]==0xFF`, `oob[1]==8`, main `[0..31] == ".__ANAND_DEVICE_DRIVER_SIG_TJ__."`, `u16` at `+0xD0` = root map block, typically `0x000C` -> page `0x300`).
  - Root map block pages `+1..+108` (OOB `oob[1]==4`): 108 pages × 512 `u32` LE physical page numbers mapping `LPN 0 .. 55295` (`0xFFFFFFFF` = unmapped).
  - Logical `LPN 0` holds the `"NISI"` Linux image header.

### 5.4 Qualification Boundary (Honest Disclosure)
- **QEMU-verified (`qual_level = 1`)**: EL3 SAPP entry at `0x840200000`, exception-trapped `MEM_READ`, Cadence OSPI SNOR read/hash/erase/program with boot+tail danger protection, Cadence EXS_NF NAND + ANAND FTL logical reads, SDHCI PIO MBR+FAT32 card reads, `NKNREC.TXT` offline card-only EG recovery, and `NKNS` v1 host↔target RPC.
- **Physical silicon bring-up required before live camera flashing (`qual_level = 2`)**: Cold hardware init of physical CFexpress PCIe/NVMe PHY, physical USB-C DWC3 PHY/VBUS, and physical Octal-DDR NOR VCR0 strap mode on real Z8 silicon must be staged incrementally (M1 LED blink -> M2 read-only NOR dump -> M3 offline recovery/write) on test hardware.
