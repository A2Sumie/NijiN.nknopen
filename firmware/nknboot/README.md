# `nknboot` — Clean-Room Bare-Metal AArch64 EL3 SAPP Recovery & Service Payload

`nknboot` is `nknopen`'s original Apache-2.0 bare-metal AArch64 EL3 payload targeting all 7 Nikon EXPEED 7 (`SC2007`) bodies (`Z8`, `Z9`, `Z6III`, `Zf`, `Z5II`, `Z50II`, `ZR`). It packs into the Nikon `BootFW` `SAPPLED.BIN` container (`B +0x1600` entry at `load_addr`, `SAPP` header at `+0x1500`, ELF payload at `VMA = load_addr + 0x1600`, 4096-byte aligned) and provides:

1. **EL3 Startup & Fault-Trapped Exception Vectors (`start.S`, `nknboot.ld`, `nknboot_zr.ld`)**:
   - Masks `DAIF`, verifies `CurrentEL == EL3`, switches to `SP_EL3`, enables `SCR_EL3.{RW,EA}`, installs a 2 KiB-aligned `VBAR_EL3` vector table, clears `.bss`, and provides `probe_read32()` which traps synchronous external Data Aborts and SError exceptions returning exact `ESR_EL3`/`FAR_EL3`/`ELR_EL3` without hanging.
   - `nknboot.ld` links `Z8`/`Z9`/`Z6III`/`Zf`/`Z5II`/`Z50II` at `0x840201600` (`load_addr = 0x840200000`).
   - `nknboot_zr.ld` links Nikon `ZR` at `0x800201600` (`load_addr = 0x800200000`).
2. **SC2007 Peripheral Drivers (`uart.c`, `led.c`, `snor.c`, `nand.c`, `sdhci_fat32.c`, `usb_dwc3.c`, `crypto.c`)**:
   - **`UART0` (`0x0F00_0000`, `nikon,nkj-uart`)**: TX logging + non-blocking/blocking RX (`uart_rx_enable`, `uart_rx_ready`, `uart_getc`, `uart_read_exact`, `uart_write_bytes`), plus opt-in ARM64 QEMU semihosting console byte-stream bridge (`NKNLIVE.TXT` `TRANSPORT=SEMIHOST` only).
   - **`LED` GPIO (`0x0D15_1024`)**: Blink cadence timed via `CNTPCT_EL0`.
   - **Freestanding Crypto (`crypto.c`)**: IEEE 802.3 CRC-32, CRC-16-XMODEM, and FIPS 180-4 SHA-256 (zero external libraries).
   - **Cadence OSPI SNOR (`0x0E00_7000`, DAC `0x4000_0000..0x47FF_FFFF`)**: Per-model danger-unit enforcement:
     - BootFW (`0x000000..0x15FFFF`, units `0..21` on 64 KiB models, `0..10` on 128 KiB models): **never** erasable or writable.
     - Writable EG window (`0x160000..0x597FFFF`, or `0x160000..0x63FFFFF` on `ZR`): erasable & programmable with mandatory blank-check and byte-for-byte readback verification.
     - Calibration tail (`0x5980000..0x7FFFFFF`, or `0x6400000..0x7FFFFFF` on `ZR`): blocked unless explicit tail-danger flag + live unit CRC-32 match.
   - **Cadence EXS_NF NAND + ANAND FTL (`0x1780_0000`, EXS `0x17A0_032C=1`, `0x17A0_0300=7`)**: Physical page DMA read (`2048 B` main + `64 B` OOB), superblock scan (`".__ANAND_DEVICE_DRIVER_SIG_TJ__."`, OOB type 8), L2P table mount (OOB type 4), and logical `LPN -> phys_page` reads (`"NISI"` volume verification).
   - **SDHCI v3 PIO + MBR Entry 0 FAT32 (`0x1782_0000`)**: Zero-DMA PIO sector reader and streaming read-only FAT32 parser.
   - **Synopsys DWC3 USB Device Controller CDC-ACM (`usb_dwc3.c`)**:
     - Grounded SC2007 USB3 MMIO apertures from EXPEED 7 DTB & QEMU analysis:
       - `usb0` Type-C primary (`Z8`/`Z6III`/`Zf`/`Z5II`/`Z50II`/`ZR`): DWC3 core `0x1788_0000` (`64 KiB`, DWC3 global/device regs at `+0xC100..+0xCFFF`), subsys `0x17A2_0000`, TCA mux `0x17A4_0000`, EXS resets `0x17A0_0500..0504`, orientation GPIO `0x0D15_1058` bit 7.
       - `usb1` non-Type-C primary (`Z9`): DWC3 core `0x1798_0000` (`64 KiB`), PHY6 `0x17A6_0000`, EXS resets `0x17A0_0600..0604`.
     - Fault-safe probe via `probe_read32()` on `GSNPSID` (`+0xC120`): cleanly reports unavailable on QEMU or boards without DWC3 mapped without hanging or panicking.
     - Full clean-room Device-mode init (`DCTL`/`GCTL`/`DCFG`/`DEVTEN`/`GEVNT`/`DEPCMD`/`DALEPENA`), EP0 control state machine (VID `0x1209` PID `0x4E4B` `"nknopen SAPP"` 2-interface CDC-ACM descriptors, `SET_ADDRESS`, `SET_CONFIGURATION`, `SET_LINE_CODING`, `GET_LINE_CODING`, `SET_CONTROL_LINE_STATE` DTR/RTS), and Bulk-IN (`EP 0x81`) / Bulk-OUT (`EP 0x02`) TRB transfers (`usb_cdc_poll`, `usb_cdc_read_byte`, `usb_cdc_write_bytes`, `usb_cdc_is_ready`).
3. **Offline Card-Only Autonomous Unbrick (`recovery.c`)**:
   - Zero USB required. Fail-safe opt-in via root `NKNREC.TXT`, baseline BootFW & calibration-tail CRC-32 capture, full streaming pre-write SHA-256 + unpacked AArch64 / anti-encrypted / anti-NISI validation, optional 2-byte CRC-16-XMODEM member trailer stripping, erase + 256 B program + readback verify, and post-write BootFW/tail/EG integrity sweep.
4. **Live Streaming `NKNS` v1 Service Protocol (`nkns_proto.c`, `main.c`)**:
   - Full binary frame encoder/decoder with magic resync and 15-opcode dispatcher (`HELLO`, `STATUS`, `EXIT_SERVER`, `REBOOT`, `NOR_READ`, `NOR_HASH`, `NOR_ERASE_UNIT`, `NOR_PROGRAM_PAGE`, `NOR_VERIFY_BOOT`, `NAND_INFO`, `NAND_READ_PHYS`, `NAND_READ_LOGICAL`, `MEM_READ` with EL3 fault trap, `CARD_INFO`, `CARD_RUN_RECOVERY`).
   - Enters `nkns_serve_loop()` when USB CDC-ACM is ready OR when `NKNLIVE.TXT` opts in (`TRANSPORT=USB|UART|SEMIHOST|AUTO`); exits non-blockingly when neither is present so autonomous recovery & QEMU batch scenarios complete cleanly.

## Building

All compiled artifacts stay outside tracked source trees (zero binary files inside `firmware/nknboot/`):

```bash
# Single model (default: z8 -> SAPPLED.BIN, nknboot.elf, nknboot.bin)
python3 firmware/nknboot/build.py --model z8 --out-dir /tmp/nknboot-z8
python3 firmware/nknboot/build.py --model zr --out-dir /tmp/nknboot-zr

# All 7 EXPEED 7 models -> nknboot-{z8,z9,z6iii,zf,z5ii,z50ii,zr}-SAPPLED.BIN
python3 firmware/nknboot/build.py --all-models --out-dir dist
```

## Dynamic Verification in `NijiN.z8-qemu`

Builds all 7 EXPEED 7 model SAPP images, validates every image with `nknopen sapp verify-sapp`, synthesizes 128 MiB SNOR + ANAND NISI NAND + MBR/FAT32 SD fixtures, and executes all 4 QEMU scenarios (including Scenario 4 live Go host CLI <-> QEMU EL3 `nknboot` over a Unix socket chardev):

```bash
python3 firmware/nknboot/verify_qemu.py
```

## Qualification Boundary (Honest Hardware Disclosure)

- **`qual_level = 1` (QEMU-verified in `NijiN.z8-qemu`)**:
  - All 7 EXPEED 7 SAPP container builds (`z8`, `z9`, `z6iii`, `zf`, `z5ii`, `z50ii`, `zr` at `0x800200000`) verified via linker assertions and `nknopen sapp verify-sapp`.
  - Z8 EL3 SAPP entry at `0x840200000`, fault-safe DWC3 `GSNPSID` probe (`0x1788C120` cleanly reports unavailable without fault/hang), exception-trapped `MEM_READ` (`0x50000000` -> `FAULT_TRAPPED` with exact `ESR`/`FAR`/`ELR`), Cadence OSPI SNOR read/hash/erase/program with BootFW + tail danger guards, EXS_NF NAND + ANAND FTL logical `"NISI"` reads, SDHCI PIO MBR+FAT32 reads, `NKNREC.TXT` offline card-only EG recovery (with independent QMP `pmemsave` proof), and live host-to-guest Go `nknopen sapp --port unix://...` RPC (`hello`, `status`, `nor-hash`, `nand-info`, `mem-read`, `backup`, `EXIT_SERVER`).
- **`qual_level = 2` (Physical EXPEED 7 silicon — requires staged M1->M2->M3 bring-up)**:
  - Physical SC2007 USB-C DWC3 PHY/VBUS/TCA mux (`0x1788_0000`, `0x17A2_0000`, `0x17A4_0000`, `0x17A0_0500`) and `Z9` `usb1` (`0x1798_0000`, `0x17A6_0000`) CDC-ACM host enumeration & bulk transfers are **not modeled in QEMU** and require real Z8 silicon verification (M1 LED blink + UART0/DWC3 `GSNPSID` probe -> M2 read-only USB CDC-ACM `hello`/`backup` -> M3 offline/online EG write).
  - Physical CFexpress PCIe/NVMe PHY bring-up, physical Octal-DDR NOR VCR0 strap initialization, and 128 KiB NOR erase command behavior on `Z9`/`Z6III`/`ZR` also require `qual_level = 2` hardware bring-up before live flashing.
