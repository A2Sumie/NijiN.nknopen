/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * nknboot AArch64 EL3 linker script for Nikon ZR (EXPEED 7 / SC2007).
 * Linked at VMA = 0x800201600 so SAPP header at 0x800200000 branches
 * directly into _start via B +0x1600 (0x14000580).
 */

ENTRY(_start)

MEMORY {
    /* 0x800200000 + 0x1600 .. 0x800400000 (2 MiB SAPP RAM window minus header) */
    SAPP_RAM (rwx) : ORIGIN = 0x800201600, LENGTH = 0x001FEA00
}

SECTIONS {
    . = ORIGIN(SAPP_RAM);

    .text.boot : {
        KEEP(*(.text.boot))
    } > SAPP_RAM

    . = ALIGN(0x800);
    .text.vectors : {
        KEEP(*(.text.vectors))
    } > SAPP_RAM

    .text : {
        *(.text .text.*)
    } > SAPP_RAM

    . = ALIGN(16);
    .rodata : {
        *(.rodata .rodata.*)
    } > SAPP_RAM

    . = ALIGN(16);
    .data : {
        *(.data .data.*)
    } > SAPP_RAM

    . = ALIGN(16);
    __bss_start = .;
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
    } > SAPP_RAM
    __bss_end = .;

    . = ALIGN(16);
    _stack_bottom = .;
    . += 0x10000; /* 64 KiB EL3 stack */
    . = ALIGN(16);
    _stack_top = .;

    ASSERT(_start == 0x800201600, "_start must be linked at exact ZR SAPP entry 0x800201600")
    ASSERT((vectors_el3 & 0x7FF) == 0, "vectors_el3 must be 0x800-aligned for VBAR_EL3")
    ASSERT(_stack_top <= 0x800400000, "nknboot exceeds 0x800400000 ZR RAM ceiling")

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
