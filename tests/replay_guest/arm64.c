/*
 * Ground truth for `pry last-write` on arm64, like guest.c for x86-64: each scene owns its data pages, and
 * the instruction that writes them last carries a `w_<scene>` label. `d_<scene>` marks a decoy.
 *
 * It runs on every CPU model. Scenes that need a feature the CPU lacks are left out, and the console names
 * the features it found.
 */
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define DIRECT 0xffff000000000000ull
#define VM_BASE 0xffff800000000000ull
#define USER 0x8000000000ull
#define PAGE(n) (0x42000000ull + (n) * 0x1000ull) /* physical */
#define D(n) (DIRECT + PAGE(n))
#define V(n) (VM_BASE + (n) * 0x1000ull)
#define U(n) (USER + (n) * 0x1000ull)

/* Page-table entries: valid page, inner shareable. Without AF the walker, or a fault, has to set it. */
#define AF (1ull << 10)
#define KERNEL (0x303 | AF)
#define READ_ONLY (1ull << 7)
#define DBM (1ull << 51) /* with READ_ONLY: writable but clean; the walker makes it writable */
#define ANY (1ull << 6)  /* user mode may use it too */
#define DEVICE (0x60000000000007 | AF)

extern u64 pt_vm[512], pt_user[512];
extern char pcrel_code[], pcrel_end[], user_code[];
void irq_on(u64 sp);
void user_store(u64 to, u64 value, u64 code);
void fill(u64 to, u64 value);
volatile u32 ticks;
u64 loaded_data = 0x4c4f414445444441ull; /* never written by the guest: QEMU's loader put it there */

#define STR_(x) #x
#define LABEL(l) ".globl " STR_(l) "\n" STR_(l) ": "
#define ST(l, insn, a, v) asm volatile(LABEL(l) insn ::"r"((u64)(a)), "r"((u64)(v)) : "memory")
#define STX(l, a, v) ST(l, "str %1, [%0]", a, v)
#define ID(reg, shift) ({ u64 v_; asm("mrs %0, " reg : "=r"(v_)); (u32)(v_ >> (shift)) & 15; })

#define MMIO32(a) (*(volatile u32 *)(a))
#define MMIO64(a) (*(volatile u64 *)(a))

static void puts(const char *s)
{
    for (; *s; s++) {
        MMIO32(0x09000000) = *s;
    }
}

static void map(int n, u64 entry)
{
    pt_vm[n] = entry;
    asm volatile("dsb ish; tlbi vmalle1; dsb ish; isb" ::: "memory");
}

static struct { u32 ctl, len; u64 addr; } __attribute__((packed, aligned(16))) fw;

/* fw_cfg DMA: the device copies "QEMU" (key 0) to guest RAM. */
static void fw_dma(u64 phys)
{
    fw.ctl = __builtin_bswap32(0 << 16 | 8 | 2);
    fw.len = __builtin_bswap32(4);
    fw.addr = __builtin_bswap64(phys);
    asm volatile("dsb sy" ::: "memory");
    MMIO64(0x09020010) = __builtin_bswap64((u64)&fw);
    while (*(volatile u32 *)&fw.ctl) {
    }
}

/* The edu device copies guest RAM to itself and back, 100 ms (virtual) after it is asked to. */
static void edu_dma(u64 mmio, u64 phys, int to_ram)
{
    MMIO64(mmio + 0x80) = to_ram ? 0x40000 : phys;
    MMIO64(mmio + 0x88) = to_ram ? phys : 0x40000;
    MMIO64(mmio + 0x90) = 8;
    MMIO64(mmio + 0x98) = 1 | (to_ram ? 2 : 0);
    while (MMIO64(mmio + 0x98) & 1) { /* sleep on the timer: polling would cost 100 million instructions */
        asm volatile("msr cntv_tval_el0, %0; msr cntv_ctl_el0, %1; isb; wfi" ::"r"(100000ull), "r"(1ull));
        asm volatile("msr cntv_ctl_el0, xzr; isb");
    }
}

int main(void)
{
    u32 lse = ID("id_aa64isar0_el1", 20), sve = ID("id_aa64pfr0_el1", 32), mops = ID("s3_0_c0_c6_2", 16);
    u32 walker = ID("id_aa64mmfr1_el1", 0) >= 2, pan = ID("id_aa64mmfr1_el1", 20);
    u64 q, r;

    puts("lastwrite test guest, arm64");
    puts(lse ? " lse" : ""), puts(sve ? " sve" : ""), puts(mops ? " mops" : "");
    puts(walker ? " hafdbs" : ""), puts(pan ? " pan" : ""), puts("\n");
    if (pan) {
        asm volatile(".arch_extension pan\n msr pan, #1"); /* QEMU then uses another MMU index for the kernel */
    }

    /* 1. two plain stores */
    STX(d_plain, D(1), 0x1111111111111111);
    STX(w_plain, D(1), 0x2222222222222222);

    /* 2. query V(2); the last store goes through the direct map */
    map(2, PAGE(2) | KERNEL);
    STX(d_alias, V(2), 0x3333333333333333);
    STX(w_alias, D(2), 0x4444444444444444);

    /* 3. query V(3); the last store *through V(3)* hit a page that is no longer mapped there */
    STX(w_remap, D(4), 0x5555555555555555);
    map(3, PAGE(3) | KERNEL);
    STX(d_remap, V(3), 0x6666666666666666);
    map(3, PAGE(4) | KERNEL);

    /* 4. the last store writes the value that is already there */
    STX(d_silent, D(5), 0x7777777777777777);
    STX(w_silent, D(5), 0x7777777777777777);

    /* 5. one byte in the middle of a doubleword */
    STX(d_partial, D(6), 0x8888888888888888);
    ST(w_partial, "strb %w1, [%0]", D(6) + 3, 0x99);

    /* 6. a store across two virtually adjacent, physically distant pages; query V(8) + 0 */
    map(7, PAGE(60) | KERNEL);
    map(8, PAGE(8) | KERNEL);
    STX(d_cross, D(8), 0xaaaaaaaaaaaaaaaa);
    STX(w_cross, V(7) + 0xffc, 0xbbbbbbbbcccccccc);

    /* 7. a pair; query its second half */
    asm volatile(LABEL(w_pair) "stp %1, %2, [%0]" ::"r"(D(9)), "r"(1ull), "r"(2ull) : "memory");

    /* 8. vector stores; query bytes that are not at the start */
    asm volatile("dup v0.2d, %1\n" LABEL(w_vector) "str q0, [%0]"
                 ::"r"(D(10) + 4), "r"(0x1234567812345678) : "v0", "memory");
    asm volatile("movi v0.16b, #1; movi v1.16b, #2; movi v2.16b, #3; movi v3.16b, #4\n"
                 LABEL(w_multiple) "st1 {v0.16b-v3.16b}, [%0]" ::"r"(D(11)) : "v0", "v1", "v2", "v3", "memory");
    asm volatile("movi v0.16b, #1; movi v1.16b, #2; movi v2.16b, #3; movi v3.16b, #4\n"
                 LABEL(w_interleaved) "st4 {v0.16b-v3.16b}, [%0]" ::"r"(D(12)) : "v0", "v1", "v2", "v3", "memory");

    /* 9. exclusive stores: one succeeds, one has lost its monitor and stores nothing, and one finds another
     * value, for which QEMU stores the value it found */
    asm volatile("ldxr %0, [%2]\n" LABEL(w_exclusive) "stxr %w1, %3, [%2]"
                 : "=&r"(q), "=&r"(r) : "r"(D(13)), "r"(0x1313131313131313) : "memory");
    STX(w_before_failed_exclusive, D(14), 0x1414141414141414);
    asm volatile("clrex\n" LABEL(d_failed_exclusive) "stxr %w0, %2, [%1]"
                 : "=&r"(r) : "r"(D(14)), "r"(5ull) : "memory");
    asm volatile("ldxr %0, [%2]\n" LABEL(w_exchange) "str %4, [%2]\n" LABEL(d_exchange) "stxr %w1, %3, [%2]"
                 : "=&r"(q), "=&r"(r) : "r"(D(38)), "r"(1ull), "r"(0x3838383838383838) : "memory");

    /* 10. zeroing a block with one instruction: over other bytes, over zeros, and on a fresh page */
    STX(d_zero, D(15) + 0x18, 0xeeeeeeeeeeeeeeee);
    ST(w_zero, "dc zva, %0", D(15) + 0x10, 0);
    STX(d_zero_same, D(16) + 0x18, 0);
    ST(w_zero_same, "dc zva, %0", D(16), 0);
    ST(w_zero_fresh, "dc zva, %0", D(17), 0);
    ST(d_zero_after, "dc zva, %0", D(18), 0);
    STX(w_after_zero, D(18) + 8, 0);

    /* 11. the first push of an interrupt handler. The interrupt itself writes nothing on arm64 */
    MMIO32(0x08000000) = 1;          /* interrupt controller: distributor on, */
    MMIO32(0x08000100) = 1u << 27;   /* the virtual timer's line, */
    MMIO32(0x08010004) = 0xff;       /* any priority, */
    MMIO32(0x08010000) = 1;          /* CPU interface on */
    irq_on(D(19) + 0x800);

    /* 12. device DMA over a different value, then over the same value, then a store of the same bytes */
    STX(d_dma, D(20), 0);
    fw_dma(PAGE(20));
    STX(d_dma_same, D(21), 0x554d4551); /* "QEMU" */
    fw_dma(PAGE(21));
    fw_dma(PAGE(22));
    ST(w_after_dma, "str %w1, [%0]", D(22), 0x554d4551);

    /* 13. DMA from a device timer, outside any instruction */
    for (u32 dev = 0; dev < 32; dev++) {
        u64 config = 0x3f000000 + (dev << 15);

        if (MMIO32(config) == 0x11e81234) {
            MMIO32(config + 0x10) = 0x10000000;
            MMIO32(config + 4) = 6;
            STX(d_edu_src, D(23), 0xeeeeeeeeeeeeeeee);
            edu_dma(0x10000000, PAGE(23), 0);
            STX(d_edu, D(24), 0xeeeeeeeeeeeeeeee);
            edu_dma(0x10000000, PAGE(24), 1);
            puts("edu\n");
        }
    }

    /* 14. self-modifying code: the store hits the block it is running in */
    asm volatile("ldr w9, =0x528008e0 /* mov w0, #0x47 */; adr x10, smc_insn\n"
                 LABEL(w_smc) "str w9, [x10]; dc cvau, x10; dsb ish; ic ivau, x10; dsb ish; isb\n"
                 ".globl smc_insn\nsmc_insn: mov w0, #0x11" ::: "x0", "x9", "x10", "memory");

    /* 15. one code page at two addresses: the store runs at V(26), translated first at V(25) */
    for (int i = 0; i < pcrel_end - pcrel_code; i++) {
        ((volatile u8 *)D(25))[i] = pcrel_code[i];
    }
    map(25, PAGE(25) | KERNEL);
    map(26, (PAGE(25) | KERNEL) & ~(walker ? AF : 0));
    ((void (*)(u64, u64))V(25))(1, D(27));
    ((void (*)(u64, u64))V(26))(2, D(27));

    /* 16. two writers in one 16-byte range */
    STX(w_two_a, D(28), 0x1010101010101010);
    STX(w_two_b, D(28) + 8, 0x2020202020202020);

    /* 17. a store to flash is a command to the flash chip, not a write to memory */
    ST(w_flash, "str %w1, [%0]", 0x100, 0xff);

    /* 18. nothing is mapped at V(30) at the end */
    map(30, PAGE(30) | KERNEL);
    STX(d_unmapped, V(30), 1);
    map(30, 0);

    /* 19. an instruction that faults half-way, on a page that is not mapped: its first stores stay */
    map(33, PAGE(33) | KERNEL);
    map(34, 0);
    STX(d_fault, D(33) + 0xfe8, 0);
    asm volatile(LABEL(w_fault) "st1 {v0.16b-v3.16b}, [%0]" ::"r"(V(33) + 0xfe0) : "memory");

    /* 20. a store by user mode, through its own page */
    for (int i = 0; i < 16; i++) {
        ((volatile u8 *)D(35))[i] = user_code[i];
    }
    pt_user[0] = PAGE(35) | KERNEL | ANY | READ_ONLY;
    pt_user[1] = PAGE(36) | KERNEL | ANY | 3ull << 53;
    asm volatile("dsb ish; isb");
    user_store(U(1), 0x3636363636363636, U(0));

    /* 21. a pointer with a tag in its top byte, which the CPU ignores */
    STX(d_tagged, D(37), 1);
    STX(w_tagged, (D(37) & ~(0xffull << 56)) | 0xf4ull << 56, 0x3737373737373737);

    fill(D(61), 0x6161616161616161);

    if (lse) { /* 22. atomics; a failed compare-and-swap does not write, but QEMU stores the old value again */
        asm volatile(".arch_extension lse");
        STX(d_add, D(40), 0x4000);
        asm volatile(LABEL(w_add) "ldadd %1, %0, [%2]" : "=&r"(q) : "r"(2ull), "r"(D(40)) : "memory");
        asm volatile(LABEL(w_swap) "swp %1, %0, [%2]" : "=&r"(q) : "r"(0x4141ull), "r"(D(41)) : "memory");
        STX(d_cas, D(42), 5);
        q = 5;
        asm volatile(LABEL(w_cas) "cas %0, %1, [%2]" : "+r"(q) : "r"(7ull), "r"(D(42)) : "memory");
        STX(d_failed_cas, D(43), 5);
        q = 6; /* not the 5 in memory */
        asm volatile(LABEL(w_failed_cas) "cas %0, %1, [%2]" : "+r"(q) : "r"(7ull), "r"(D(43)) : "memory");
        asm volatile("mov x2, #0; mov x3, #0; mov x4, #44; mov x5, #45\n"
                     LABEL(w_cas_pair) "casp x2, x3, x4, x5, [%0]" ::"r"(D(44)) : "x2", "x3", "x4", "x5", "memory");
    }
    if (sve) { /* 23. a scalable vector, all of it and with every second byte masked out */
        asm volatile(".arch_extension sve\n mov x9, #1; msr s3_0_c1_c2_0, x9; isb\n" /* 32-byte vectors */
                     "ptrue p0.b; mov z0.b, #0x45\n" LABEL(w_scalable) "st1b {z0.b}, p0, [%0]"
                     ::"r"(D(45)) : "x9", "v0", "memory");
        STX(w_before_masked, D(46), 0x4646464646464646);
        asm volatile("ptrue p0.h; mov z0.b, #0x47\n" LABEL(w_masked) "st1b {z0.b}, p0, [%0]"
                     ::"r"(D(46)) : "v0", "memory");
    }
    if (mops) { /* 24. memset and memcpy as instructions: a prologue, a main part and an epilogue, by page */
        u64 to = D(47) + 0x800, from = D(47) + 0x800, size = 0x2000, tail = 0;

        asm volatile(".arch_extension mops\n" LABEL(w_set_first) "setp [%0]!, %1!, %2\n"
                     LABEL(w_set_main) "setm [%0]!, %1!, %2\n" LABEL(w_set_last) "sete [%0]!, %1!, %2"
                     : "+r"(to), "+r"(size) : "r"(0x48ull) : "memory", "cc");
        to = D(50) + 0x800, size = 0x2000;
        asm volatile(LABEL(w_copy_first) "cpyfp [%0]!, [%1]!, %2!\n" LABEL(w_copy_main) "cpyfm [%0]!, [%1]!, %2!\n"
                     LABEL(w_copy_last) "cpyfe [%0]!, [%1]!, %2!"
                     : "+r"(to), "+r"(from), "+r"(size), "+r"(tail) :: "memory", "cc");
        /* to a place that overlaps the source: from the end down */
        to = D(56) + 0x800, from = D(56) + 0x400, size = 0x2000;
        asm volatile(LABEL(w_move_first) "cpyp [%0]!, [%1]!, %2!\n" LABEL(w_move_main) "cpym [%0]!, [%1]!, %2!\n"
                     LABEL(w_move_last) "cpye [%0]!, [%1]!, %2!" : "+r"(to), "+r"(from), "+r"(size) :: "memory", "cc");
    }
    if (walker) { /* 25. the CPU's page walker sets the Access flag for a load, and the dirty state for a store */
        STX(d_access, &pt_vm[54], (PAGE(54) | KERNEL) & ~AF);
        asm volatile("dsb ish; isb\n" LABEL(w_access) "ldr %0, [%1]" : "=r"(q) : "r"(V(54)));
        STX(d_dirty, &pt_vm[55], PAGE(55) | KERNEL | READ_ONLY | DBM);
        asm volatile("dsb ish; isb");
        STX(w_dirty, V(55), 1);
    }

    puts("done\n");
    asm volatile(LABEL(end_mark) "nop");
    asm volatile("mov w0, #8; movk w0, #0x8400, lsl #16; hvc #0" ::: "x0"); /* power off */
    for (;;) {
        asm volatile("wfi");
    }
}
