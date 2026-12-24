// Page tables, vectors and the pieces that C cannot say. RAM starts at 1 GiB.
// TTBR0: the first 2 GiB one to one, and user pages at USER. TTBR1: the direct map at DIRECT, and 4 KiB
// pages at VM_BASE.
.set TABLE, 3
.set DEVICE, 0x60000000000405           // block, attribute 1, Access flag, never executable
.set MEMORY, 0x701                      // block, attribute 0, inner shareable, Access flag

.section .data
.align 12
l0_lo:  .quad l1_lo + TABLE, l1_user + TABLE
        .align 12
l1_lo:  .quad DEVICE, 0x40000000 + MEMORY
        .align 12
l1_user: .quad l2_user + TABLE
        .align 12
l2_user: .quad pt_user + TABLE
        .align 12
l0_hi:  .quad l1_hi + TABLE
        .skip 255 * 8
        .quad l1_vm + TABLE
        .align 12
l1_hi:  .quad 0, 0x40000000 + MEMORY
        .align 12
l1_vm:  .quad l2_vm + TABLE
        .align 12
l2_vm:  .quad pt_vm + TABLE
        .align 12
.globl pt_vm, pt_user
pt_vm:  .skip 4096
pt_user: .skip 4096

.section .bss
.align 12
        .skip 16384
stack_top:

.text
.globl _start
_start:
        ldr     x0, =stack_top
        mov     sp, x0
        mov     x0, #(3 << 20 | 3 << 16)        // floating point and SVE
        msr     cpacr_el1, x0
        ldr     x0, =vectors
        msr     vbar_el1, x0
        mov     x0, #0xff                       // attribute 0: normal memory, 1: device
        msr     mair_el1, x0
        ldr     x0, =l0_lo
        msr     ttbr0_el1, x0
        ldr     x0, =l0_hi
        msr     ttbr1_el1, x0
        // 48-bit addresses, 4 KiB pages, 40-bit physical, write-back tables, top byte ignored
        ldr     x0, =(16 | 16 << 16 | 2 << 30 | 0x3500 | 0x3500 << 16 | 2 << 32 | 3 << 37)
        mrs     x1, id_aa64mmfr1_el1
        and     x1, x1, #15
        cmp     x1, #2
        b.lt    1f
        orr     x0, x0, #(3 << 39)              // the walker sets the Access flag and the dirty state
1:      msr     tcr_el1, x0
        isb
        mrs     x0, sctlr_el1
        mov     x1, #(1 | 1 << 2 | 1 << 12)     // MMU and caches on
        orr     x0, x0, x1
        msr     sctlr_el1, x0
        isb
        bl      main
1:      wfi
        b       1b

.align 11
vectors:
        .skip 0x200                             // from this level, with its own stack: synchronous
        b       on_fault
        .align 7
        b       on_irq
        .align 7
        .skip 0x100
        b       on_svc                          // from user mode: synchronous
        .align 7
        b       .

// Step over the instruction that faulted.
on_fault:
        msr     tpidr_el1, x0
        mrs     x0, elr_el1
        add     x0, x0, #4
        msr     elr_el1, x0
        mrs     x0, tpidr_el1
        eret

.globl on_irq
on_irq:
        stp     x0, x1, [sp, #-16]!
        ldr     x0, =0x08010000                 // acknowledge
        ldr     w1, [x0, #0xc]
        str     w1, [x0, #0x10]
        msr     cntv_ctl_el0, xzr
        ldr     x0, =ticks
        ldr     w1, [x0]
        add     w1, w1, #1
        str     w1, [x0]
        ldp     x0, x1, [sp], #16
        eret

// irq_on(sp): let one timer interrupt arrive with the stack at sp.
.globl irq_on
irq_on:
        mov     x9, sp
        mov     sp, x0
        ldr     x10, =ticks
        ldr     w11, [x10]
        mov     x12, #2000
        msr     cntv_tval_el0, x12
        mov     x12, #1
        msr     cntv_ctl_el0, x12
        isb
        msr     daifclr, #2
1:      ldr     w12, [x10]
        cmp     w11, w12
        b.eq    1b
        msr     daifset, #2
        mov     sp, x9
        ret

// fill(to, value): a store by assembly.
.globl fill
.type fill, %function
fill:   nop
        str     x1, [x0]
        ret
.size fill, . - fill

// user_store(to, value, code): run the store below in user mode, where `code` maps it.
.globl user_store, user_code, w_user
user_store:
        stp     x29, x30, [sp, #-16]!
        msr     elr_el1, x2
        msr     spsr_el1, xzr
        isb
        eret
on_svc:
        ldp     x29, x30, [sp], #16
        ret
.align 12
user_code:
        nop
w_user: str     x1, [x0]
        svc     #0

// Position-independent payload: main() copies it to a data page and runs it through two mappings.
.globl pcrel_code, pcrel_end
pcrel_code:
        str     x0, [x1]
        ret
pcrel_end:
.section .note.GNU-stack, "", %progbits
