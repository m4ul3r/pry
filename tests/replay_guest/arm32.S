// Page tables, vectors and the pieces that C cannot say. RAM starts at 1 GiB. The first 2 GiB are mapped one
// to one, user pages at 0x80000000, RAM again at 0xc0000000, and 4 KiB pages at 0xf0000000.
// With LPAE defined the tables have 64-bit entries, otherwise the old 32-bit ones.
.syntax unified
.arch armv7-a
.arch_extension virt
.fpu neon-vfpv4

.section .data
.globl pt_vm, pt_user
#ifdef LPAE
.set DEVICE, 0x405                      // block, attribute 1, Access flag; bit 54: never executable
.set MEMORY, 0x701                      // block, attribute 0, inner shareable, Access flag
.align 12
tables: .long DEVICE, 1 << 22, 0x40000000 + MEMORY, 0, l2_user + 3, 0, l2_high + 3, 0
.align 12
l2_user: .long pt_user + 3, 0
.align 12
l2_high:
.set at, 0x40000000
.rept 128                               // 2 MiB each
        .long at + MEMORY, 0
        .set at, at + 0x200000
.endr
        .skip 256 * 8
        .long pt_vm + 3, 0
.align 12
pt_vm:  .skip 4096
pt_user: .skip 4096
#else
.set DEVICE, 0xc16                      // section: for everybody, never executable, shared device
.set MEMORY, 0x140e                     // section: for the kernel, write-back
.align 14
tables:
.set at, 0
.rept 1024
        .long at + DEVICE
        .set at, at + 0x100000
.endr
.rept 1024
        .long at + MEMORY
        .set at, at + 0x100000
.endr
        .long pt_user + 1
        .skip 1023 * 4
.set at, 0x40000000
.rept 256
        .long at + MEMORY
        .set at, at + 0x100000
.endr
        .skip 512 * 4
        .long pt_vm + 1
        .skip 255 * 4
.align 12
pt_vm:  .skip 1024
pt_user: .skip 1024
#endif

.section .bss
.align 12
        .skip 16384
stack_top:

.text
.arm
.globl _start
_start:
        ldr     sp, =stack_top
        ldr     r0, =vectors
        mcr     p15, 0, r0, c12, c0, 0
        mov     r0, #0xf00000                   // floating point and vectors
        mcr     p15, 0, r0, c1, c0, 2
        isb
        mov     r0, #0x40000000
        vmsr    fpexc, r0
        mov     r0, #1                          // domain 0: as the tables say
        mcr     p15, 0, r0, c3, c0, 0
        ldr     r0, =tables
        mov     r1, #0
#ifdef LPAE
        mcrr    p15, 0, r0, r1, c2
        mov     r0, #0xff                       // attribute 0: normal memory, 1: device
        mcr     p15, 0, r0, c10, c2, 0
        ldr     r0, =0x80003500                 // 64-bit entries, write-back tables
#else
        mcr     p15, 0, r0, c2, c0, 0
        mov     r0, #0
#endif
        mcr     p15, 0, r0, c2, c0, 2
        mcr     p15, 0, r1, c8, c7, 0
        dsb
        isb
        mrc     p15, 0, r0, c1, c0, 0
        orr     r0, r0, #0x1000
        orr     r0, r0, #5                      // MMU and caches on
        bic     r0, r0, #2                      // no check for alignment
        mcr     p15, 0, r0, c1, c0, 0
        isb
        bl      main
1:      wfi
        b       1b
        .ltorg

.align 5
vectors:
        b       .
        b       .
        b       on_svc
        b       .
        subs    pc, lr, #4                      // data abort: step over the instruction
        b       .
        b       before_irq
        b       .

before_irq:
        sub     lr, lr, #4
.globl on_irq
on_irq: push    {r0, r1, r2, lr}
        ldr     r0, =0x08010000                 // acknowledge
        ldr     r1, [r0, #0xc]
        str     r1, [r0, #0x10]
        mov     r1, #0
        mcr     p15, 0, r1, c14, c3, 1
        ldr     r0, =ticks
        ldr     r1, [r0]
        add     r1, r1, #1
        str     r1, [r0]
        ldm     sp!, {r0, r1, r2, pc}^

// irq_on(sp): let one timer interrupt arrive, whose handler has its stack at sp.
.globl irq_on
irq_on:
        cps     #0x12
        mov     sp, r0
        cps     #0x13
        ldr     r2, =ticks
        ldr     r3, [r2]
        mov     r1, #2000
        mcr     p15, 0, r1, c14, c3, 0
        mov     r1, #1
        mcr     p15, 0, r1, c14, c3, 1
        isb
        cpsie   i
1:      ldr     r1, [r2]
        cmp     r1, r3
        beq     1b
        cpsid   i
        bx      lr

// fill(to, value): a store by assembly that uses lr for data, as memset does. GDB reads the start of a function to
// find the way back, but only up to the first branch. After that only the table knows.
.globl fill, __aeabi_unwind_cpp_pr0
.type fill, %function
fill:
        .fnstart
        cmp     r0, #0
        beq     1f
        push    {r4, lr}
        .save   {r4, lr}
        mov     r4, r1
        mov     lr, r1
        stm     r0, {r4, lr}
        pop     {r4, lr}
1:      bx      lr
        .fnend
.size fill, . - fill
.set __aeabi_unwind_cpp_pr0, 0          // the table names it, nobody calls it

// on_stack(to, value, sp): calls it on another stack, as Linux does for interrupts.
.globl on_stack
.type on_stack, %function
on_stack:
        .fnstart
        push    {fp, lr}
        .save   {fp, lr}
        .setfp  fp, sp
        mov     fp, sp
        mov     sp, r2
        bl      fill
        mov     sp, fp
        pop     {fp, pc}
        .fnend
.size on_stack, . - on_stack

// relay(to, value, fill): main() runs a copy of this in a page of its own, so it has no symbol, like a module.
.globl relay, relay_end
relay:  push    {r4, lr}
        blx     r2
        pop     {r4, pc}
relay_end:

// user_store(to, value, code, mode): run one of the stores below in user mode, where `code` maps them.
.globl user_store
user_store:
        push    {r4-r11, lr}
        msr     spsr_cxsf, r3
        movs    pc, r2
on_svc: pop     {r4-r11, pc}

.align 12
.globl user_code, w_user, w_user_thumb
user_code:
        nop
w_user: str     r1, [r0]
        svc     #0
.thumb
        nop
w_user_thumb:
        str     r1, [r0]
        svc     #0
.arm
.align 2

// Position-independent payload: main() copies it to a data page and runs it through two mappings.
.globl pcrel_code, pcrel_end
pcrel_code:
        str     r0, [r1]
        bx      lr
pcrel_end:

.thumb
.globl thumb_store, w_thumb
.type thumb_store, %function
.thumb_func
thumb_store:                                    // (to, value)
        nop
w_thumb:
        str     r1, [r0]
        bx      lr
.size thumb_store, . - thumb_store

.section .note.GNU-stack, "", %progbits
