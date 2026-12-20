/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * nknboot AArch64 EL3 startup, VBAR_EL3 vector table, and fault-guarded
 * probe_read32() exception trampoline.
 */

.section .text.boot, "ax"
.global _start
.type _start, %function
_start:
    /* Mask Debug, SError, IRQ, FIQ immediately. */
    msr     daifset, #0xf
    isb

    /* Select SP_ELx (SPSel = 1) and initialize aligned stack pointer. */
    msr     spsel, #1
    isb
    adrp    x0, _stack_top
    add     x0, x0, :lo12:_stack_top
    mov     sp, x0

    /* Dispatch exception level setup (EL3 primary, EL2/EL1 fallback). */
    mrs     x0, CurrentEL
    lsr     x0, x0, #2
    and     x0, x0, #3
    cmp     x0, #3
    b.eq    .Lsetup_el3
    cmp     x0, #2
    b.eq    .Lsetup_el2
    cmp     x0, #1
    b.eq    .Lsetup_el1
    b       .Lhalt

.Lsetup_el3:
    /* Ensure SCR_EL3.RW=1 (AArch64) and SCR_EL3.EA=1 (external aborts to EL3). */
    mrs     x0, scr_el3
    orr     x0, x0, #(1 << 10)
    orr     x0, x0, #(1 << 3)
    msr     scr_el3, x0
    isb
    /* Enable Instruction Cache only (SCTLR_EL3.I, bit 12) for fast CRC/SHA/USB loops;
     * leave D-cache/MMU state untouched for deterministic MMIO & DMA behavior. */
    ic      iallu
    dsb     sy
    isb
    mrs     x0, sctlr_el3
    orr     x0, x0, #(1 << 12)
    msr     sctlr_el3, x0
    isb
    adrp    x0, vectors_el3
    add     x0, x0, :lo12:vectors_el3
    msr     vbar_el3, x0
    isb
    b       .Lzero_bss

.Lsetup_el2:
    b       .Lzero_bss

.Lsetup_el1:
    ic      iallu
    dsb     sy
    isb
    mrs     x0, sctlr_el1
    orr     x0, x0, #(1 << 12)
    msr     sctlr_el1, x0
    isb
    adrp    x0, vectors_el1
    add     x0, x0, :lo12:vectors_el1
    msr     vbar_el1, x0
    isb

.Lzero_bss:
    /* Zero .bss section. */
    adrp    x0, __bss_start
    add     x0, x0, :lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, :lo12:__bss_end
.Lbss_loop:
    cmp     x0, x1
    b.hs    .Lbss_done
    str     xzr, [x0], #8
    b       .Lbss_loop
.Lbss_done:

    /* Enter C payload. */
    bl      nknboot_main

.Lhalt:
    wfi
    b       .Lhalt
.size _start, . - _start

/*
 * EL3 Exception Vector Table (0x800-byte aligned, 16 entries x 0x80 bytes).
 */
.section .text.vectors, "ax"
.balign 0x800
.global vectors_el3
vectors_el3:
    /* Current EL with SP0 */
    .balign 0x80
    b       el3_sync_entry
    .balign 0x80
    b       el3_irq_entry
    .balign 0x80
    b       el3_fiq_entry
    .balign 0x80
    b       el3_serror_entry

    /* Current EL with SPx */
    .balign 0x80
    b       el3_sync_entry
    .balign 0x80
    b       el3_irq_entry
    .balign 0x80
    b       el3_fiq_entry
    .balign 0x80
    b       el3_serror_entry

    /* Lower EL using AArch64 */
    .balign 0x80
    b       el3_unhandled_lower
    .balign 0x80
    b       el3_unhandled_lower
    .balign 0x80
    b       el3_unhandled_lower
    .balign 0x80
    b       el3_unhandled_lower

    /* Lower EL using AArch32 */
    .balign 0x80
    b       el3_unhandled_lower
    .balign 0x80
    b       el3_unhandled_lower
    .balign 0x80
    b       el3_unhandled_lower
    .balign 0x80
    b       el3_unhandled_lower

/*
 * EL1 Exception Vector Table (0x800-byte aligned fallback if BootFW enters SAPP in EL1).
 */
.balign 0x800
.global vectors_el1
vectors_el1:
    .balign 0x80
    b       el1_sync_entry
    .balign 0x80
    b       el1_irq_entry
    .balign 0x80
    b       el1_fiq_entry
    .balign 0x80
    b       el1_serror_entry

    .balign 0x80
    b       el1_sync_entry
    .balign 0x80
    b       el1_irq_entry
    .balign 0x80
    b       el1_fiq_entry
    .balign 0x80
    b       el1_serror_entry

    .balign 0x80
    b       el1_unhandled_lower
    .balign 0x80
    b       el1_unhandled_lower
    .balign 0x80
    b       el1_unhandled_lower
    .balign 0x80
    b       el1_unhandled_lower

    .balign 0x80
    b       el1_unhandled_lower
    .balign 0x80
    b       el1_unhandled_lower
    .balign 0x80
    b       el1_unhandled_lower
    .balign 0x80
    b       el1_unhandled_lower

.section .text, "ax"

el3_sync_entry:
    stp     x9, x10, [sp, #-32]!
    stp     x11, x12, [sp, #16]

    mrs     x9, elr_el3
    adrp    x10, probe_read32_insn
    add     x10, x10, :lo12:probe_read32_insn
    cmp     x9, x10
    b.eq    .Lel3_probe_trapped
    adrp    x10, probe_write32_insn
    add     x10, x10, :lo12:probe_write32_insn
    cmp     x9, x10
    b.ne    .Lsync_unexpected

.Lel3_probe_trapped:
    /* Fault occurred directly on probe_read32/probe_write32's guarded access. */
    adrp    x10, g_probe_fault
    add     x10, x10, :lo12:g_probe_fault
    mrs     x11, esr_el3
    mrs     x12, far_el3
    str     x11, [x10, #0]
    str     x12, [x10, #8]
    str     x9,  [x10, #16]
    mov     w11, #1
    str     w11, [x10, #24]

    /* Redirect return address to fault recovery label inside probe_read32. */
    adrp    x10, probe_read32_fault_resume
    add     x10, x10, :lo12:probe_read32_fault_resume
    msr     elr_el3, x10
    isb

    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    eret

.Lsync_unexpected:
    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    mrs     x0, esr_el3
    mrs     x1, far_el3
    mrs     x2, elr_el3
    mov     x3, #1
    bl      nknboot_panic_exception
    b       .Lhalt

el3_irq_entry:
    mrs     x0, esr_el3
    mrs     x1, far_el3
    mrs     x2, elr_el3
    mov     x3, #2
    bl      nknboot_panic_exception
    b       .Lhalt

el3_fiq_entry:
    mrs     x0, esr_el3
    mrs     x1, far_el3
    mrs     x2, elr_el3
    mov     x3, #3
    bl      nknboot_panic_exception
    b       .Lhalt

el3_serror_entry:
    stp     x9, x10, [sp, #-32]!
    stp     x11, x12, [sp, #16]
    adrp    x10, g_probe_armed
    add     x10, x10, :lo12:g_probe_armed
    ldr     w11, [x10]
    cbz     w11, .Lserror_unexpected

    /* Capture asynchronous external abort if delivered during armed probe. */
    str     wzr, [x10]
    adrp    x10, g_probe_fault
    add     x10, x10, :lo12:g_probe_fault
    mrs     x11, esr_el3
    mrs     x12, far_el3
    mrs     x9,  elr_el3
    str     x11, [x10, #0]
    str     x12, [x10, #8]
    str     x9,  [x10, #16]
    mov     w11, #1
    str     w11, [x10, #24]

    adrp    x10, probe_read32_fault_resume
    add     x10, x10, :lo12:probe_read32_fault_resume
    msr     elr_el3, x10
    isb

    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    eret

.Lserror_unexpected:
    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    mrs     x0, esr_el3
    mrs     x1, far_el3
    mrs     x2, elr_el3
    mov     x3, #4
    bl      nknboot_panic_exception
    b       .Lhalt

el3_unhandled_lower:
    mrs     x0, esr_el3
    mrs     x1, far_el3
    mrs     x2, elr_el3
    mov     x3, #5
    bl      nknboot_panic_exception
    b       .Lhalt

el1_sync_entry:
    stp     x9, x10, [sp, #-32]!
    stp     x11, x12, [sp, #16]

    mrs     x9, elr_el1
    adrp    x10, probe_read32_insn
    add     x10, x10, :lo12:probe_read32_insn
    cmp     x9, x10
    b.eq    .Lel1_probe_trapped
    adrp    x10, probe_write32_insn
    add     x10, x10, :lo12:probe_write32_insn
    cmp     x9, x10
    b.ne    .Lel1_sync_unexpected

.Lel1_probe_trapped:

    adrp    x10, g_probe_fault
    add     x10, x10, :lo12:g_probe_fault
    mrs     x11, esr_el1
    mrs     x12, far_el1
    str     x11, [x10, #0]
    str     x12, [x10, #8]
    str     x9,  [x10, #16]
    mov     w11, #1
    str     w11, [x10, #24]

    adrp    x10, probe_read32_fault_resume
    add     x10, x10, :lo12:probe_read32_fault_resume
    msr     elr_el1, x10
    isb

    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    eret

.Lel1_sync_unexpected:
    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    mrs     x0, esr_el1
    mrs     x1, far_el1
    mrs     x2, elr_el1
    mov     x3, #11
    bl      nknboot_panic_exception
    b       .Lhalt

el1_irq_entry:
    mrs     x0, esr_el1
    mrs     x1, far_el1
    mrs     x2, elr_el1
    mov     x3, #12
    bl      nknboot_panic_exception
    b       .Lhalt

el1_fiq_entry:
    mrs     x0, esr_el1
    mrs     x1, far_el1
    mrs     x2, elr_el1
    mov     x3, #13
    bl      nknboot_panic_exception
    b       .Lhalt

el1_serror_entry:
    stp     x9, x10, [sp, #-32]!
    stp     x11, x12, [sp, #16]
    adrp    x10, g_probe_armed
    add     x10, x10, :lo12:g_probe_armed
    ldr     w11, [x10]
    cbz     w11, .Lel1_serror_unexpected

    str     wzr, [x10]
    adrp    x10, g_probe_fault
    add     x10, x10, :lo12:g_probe_fault
    mrs     x11, esr_el1
    mrs     x12, far_el1
    mrs     x9,  elr_el1
    str     x11, [x10, #0]
    str     x12, [x10, #8]
    str     x9,  [x10, #16]
    mov     w11, #1
    str     w11, [x10, #24]

    adrp    x10, probe_read32_fault_resume
    add     x10, x10, :lo12:probe_read32_fault_resume
    msr     elr_el1, x10
    isb

    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    eret

.Lel1_serror_unexpected:
    ldp     x11, x12, [sp, #16]
    ldp     x9, x10, [sp], #32
    mrs     x0, esr_el1
    mrs     x1, far_el1
    mrs     x2, elr_el1
    mov     x3, #14
    bl      nknboot_panic_exception
    b       .Lhalt

el1_unhandled_lower:
    mrs     x0, esr_el1
    mrs     x1, far_el1
    mrs     x2, elr_el1
    mov     x3, #15
    bl      nknboot_panic_exception
    b       .Lhalt

/*
 * int probe_read32(uint64_t addr, uint32_t *out_val, fault_info_t *out_fault)
 *
 * Returns 0 on success (storing read value to *out_val), or -1 if an EL3
 * synchronous Data Abort or SError was trapped (populating *out_fault).
 */
.global probe_read32
.type probe_read32, %function
probe_read32:
    /* Clear previous fault record and arm SError guard. */
    adrp    x3, g_probe_fault
    add     x3, x3, :lo12:g_probe_fault
    stp     xzr, xzr, [x3, #0]
    stp     xzr, xzr, [x3, #16]

    adrp    x4, g_probe_armed
    add     x4, x4, :lo12:g_probe_armed
    mov     w5, #1
    str     w5, [x4]
    dsb     sy
    isb

    .global probe_read32_insn
probe_read32_insn:
    ldr     w6, [x0]
    dsb     sy
    isb

    /* Disarm guard on clean read. */
    str     wzr, [x4]
    cbz     x1, 1f
    str     w6, [x1]
1:
    cbz     x2, 2f
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
2:
    mov     w0, #0
    ret

    .global probe_read32_fault_resume
probe_read32_fault_resume:
    adrp    x4, g_probe_armed
    add     x4, x4, :lo12:g_probe_armed
    str     wzr, [x4]

    cbz     x2, 3f
    adrp    x3, g_probe_fault
    add     x3, x3, :lo12:g_probe_fault
    ldp     x5, x6, [x3, #0]
    stp     x5, x6, [x2, #0]
    ldp     x5, x6, [x3, #16]
    stp     x5, x6, [x2, #16]
3:
    mov     w0, #-1
    ret
.size probe_read32, . - probe_read32

/*
 * int probe_write32(uint64_t addr, uint32_t val, fault_info_t *out_fault)
 *
 * Returns 0 on success, or -1 if an EL3/EL1 synchronous Data Abort or SError
 * was trapped (populating *out_fault via shared probe_read32_fault_resume).
 */
.global probe_write32
.type probe_write32, %function
probe_write32:
    adrp    x3, g_probe_fault
    add     x3, x3, :lo12:g_probe_fault
    stp     xzr, xzr, [x3, #0]
    stp     xzr, xzr, [x3, #16]

    adrp    x4, g_probe_armed
    add     x4, x4, :lo12:g_probe_armed
    mov     w5, #1
    str     w5, [x4]
    dsb     sy
    isb

    .global probe_write32_insn
probe_write32_insn:
    str     w1, [x0]
    dsb     sy
    isb

    str     wzr, [x4]
    cbz     x2, 1f
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
1:
    mov     w0, #0
    ret
.size probe_write32, . - probe_write32

.section .bss
.balign 8
g_probe_fault:
    .skip 32
.balign 4
g_probe_armed:
    .skip 4
