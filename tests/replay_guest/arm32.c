/*
 * Ground truth for `pry last-write` on arm32, like guest.c for x86-64: each scene owns its data pages, and
 * the instruction that writes them last carries a `w_<scene>` label. `d_<scene>` marks a decoy.
 */
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define DIRECT 0x80000000u /* from physical to the second mapping of RAM */
#define VM_BASE 0xf0000000u
#define USER 0x80000000u
#define PAGE(n) (0x42000000u + (n) * 0x1000u) /* physical */
#define D(n) (DIRECT + PAGE(n))
#define V(n) (VM_BASE + (n) * 0x1000u)
#define U(n) (USER + (n) * 0x1000u)

#ifdef LPAE
typedef u64 entry_t;
#define KERNEL 0x703 /* page, inner shareable, Access flag */
#define ANY 0x40     /* user mode may use it too */
#else
typedef u32 entry_t;
#define KERNEL 0x5e /* small page, write-back, for the kernel */
#define ANY 0x20
#endif

extern entry_t pt_vm[], pt_user[];
extern char pcrel_code[], pcrel_end[], relay[], relay_end[], user_code[], w_user_thumb[];
void irq_on(u32 sp);
void user_store(u32 to, u32 value, u32 code, u32 mode);
void fill(u32 to, u32 value);
void on_stack(u32 to, u32 value, u32 sp);
void thumb_store(u32 to, u32 value);
volatile u32 ticks;
u32 loaded_data = 0x44414f4c; /* never written by the guest: QEMU's loader put it there */

#define STR_(x) #x
#define LABEL(l) ".globl " STR_(l) "\n" STR_(l) ": "
#define ST(l, insn, a, v) asm volatile(LABEL(l) insn ::"r"((u32)(a)), "r"((u32)(v)) : "memory")
#define STX(l, a, v) ST(l, "str %1, [%0]", a, v)

#define MMIO32(a) (*(volatile u32 *)(a))

static void puts(const char *s)
{
    for (; *s; s++) {
        MMIO32(0x09000000) = *s;
    }
}

static void map(int n, entry_t entry)
{
    pt_vm[n] = entry;
    asm volatile("dsb; mcr p15, 0, %0, c8, c7, 0; dsb; isb" ::"r"(0) : "memory");
}

static struct { u32 ctl, len, high, low; } __attribute__((aligned(16))) fw;

/* fw_cfg DMA: the device copies "QEMU" (key 0) to guest RAM. */
static void fw_dma(u32 phys)
{
    fw.ctl = __builtin_bswap32(0 << 16 | 8 | 2);
    fw.len = __builtin_bswap32(4);
    fw.high = 0;
    fw.low = __builtin_bswap32(phys);
    asm volatile("dsb" ::: "memory");
    MMIO32(0x09020010) = 0;
    MMIO32(0x09020014) = __builtin_bswap32((u32)&fw);
    while (*(volatile u32 *)&fw.ctl) {
    }
}

/* The edu device copies guest RAM to itself and back, 100 ms (virtual) after it is asked to. */
static void edu_dma(u32 mmio, u32 phys, int to_ram)
{
    MMIO32(mmio + 0x80) = to_ram ? 0x40000 : phys;
    MMIO32(mmio + 0x88) = to_ram ? phys : 0x40000;
    MMIO32(mmio + 0x90) = 8;
    MMIO32(mmio + 0x98) = 1 | (to_ram ? 2 : 0);
    while (MMIO32(mmio + 0x98) & 1) { /* sleep on the timer: polling would cost 100 million instructions */
        asm volatile("mcr p15, 0, %0, c14, c3, 0; mcr p15, 0, %1, c14, c3, 1; isb; wfi" ::"r"(100000), "r"(1));
        asm volatile("mcr p15, 0, %0, c14, c3, 1; isb" ::"r"(0));
    }
}

int main(void)
{
    u32 q, r;

    puts("lastwrite test guest, arm32\n");

    /* 1. two plain stores, and one by Thumb code */
    STX(d_plain, D(1), 0x11111111);
    STX(w_plain, D(1), 0x22222222);
    STX(d_thumb, D(2), 0x11111111);
    thumb_store(D(2), 0x22222222);

    /* 2. query V(3); the last store goes through the other mapping */
    map(3, PAGE(3) | KERNEL);
    STX(d_alias, V(3), 0x33333333);
    STX(w_alias, D(3), 0x44444444);

    /* 3. query V(4); the last store *through V(4)* hit a page that is no longer mapped there */
    STX(w_remap, D(5), 0x55555555);
    map(4, PAGE(4) | KERNEL);
    STX(d_remap, V(4), 0x66666666);
    map(4, PAGE(5) | KERNEL);

    /* 4. the last store writes the value that is already there */
    STX(d_silent, D(6), 0x77777777);
    STX(w_silent, D(6), 0x77777777);

    /* 5. one byte in the middle of a word */
    STX(d_partial, D(7), 0x88888888);
    ST(w_partial, "strb %1, [%0]", D(7) + 2, 0x99);

    /* 6. a store across two virtually adjacent, physically distant pages; query V(9) + 0 */
    map(8, PAGE(60) | KERNEL);
    map(9, PAGE(9) | KERNEL);
    STX(d_cross, D(9), 0xaaaaaaaa);
    STX(w_cross, V(8) + 0xffe, 0xbbbbcccc);

    /* 7. several words with one instruction; query a later one */
    asm volatile("mov r2, #1; mov r3, #2\n" LABEL(w_pair) "strd r2, r3, [%0]" ::"r"(D(10)) : "r2", "r3", "memory");
    asm volatile("mov r2, #1; mov r3, #2; mov r4, #3; mov r5, #4\n" LABEL(w_many) "stmia %0, {r2-r5}"
                 ::"r"(D(11)) : "r2", "r3", "r4", "r5", "memory");
    asm volatile("vmov.i8 q0, #0x12\n" LABEL(w_vector) "vst1.8 {q0}, [%0]" ::"r"(D(12) + 4) : "q0", "memory");
    asm volatile("vmov.i8 d0, #1; vmov.i8 d1, #2; vmov.i8 d2, #3; vmov.i8 d3, #4\n"
                 LABEL(w_interleaved) "vst4.8 {d0-d3}, [%0]" ::"r"(D(13)) : "d0", "d1", "d2", "d3", "memory");

    /* 8. exclusive stores: a success, one that has lost its monitor, and one that finds another value, for
     * which QEMU stores the value it found */
    asm volatile("ldrex %0, [%2]\n" LABEL(w_exclusive) "strex %1, %3, [%2]"
                 : "=&r"(q), "=&r"(r) : "r"(D(14)), "r"(0x14141414) : "memory");
    STX(w_before_failed_exclusive, D(15), 0x15151515);
    asm volatile("clrex\n" LABEL(d_failed_exclusive) "strex %0, %2, [%1]" : "=&r"(r) : "r"(D(15)), "r"(5) : "memory");
    asm volatile("mov r4, #1; mov r5, #2; ldrexd r2, r3, [%1]\n" LABEL(w_exclusive_pair) "strexd %0, r4, r5, [%1]"
                 : "=&r"(r) : "r"(D(16)) : "r2", "r3", "r4", "r5", "memory");
    asm volatile("ldrex %0, [%2]\n" LABEL(w_exchange) "str %4, [%2]\n" LABEL(d_exchange) "strex %1, %3, [%2]"
                 : "=&r"(q), "=&r"(r) : "r"(D(17)), "r"(1), "r"(0x17171717) : "memory");

    /* 9. a store whose condition does not hold */
    STX(w_before_conditional, D(18), 0x18181818);
    asm volatile("cmp %0, %0\n" LABEL(d_conditional) "strne %1, [%0]" ::"r"(D(18)), "r"(5) : "cc", "memory");

    /* 10. the first push of an interrupt handler. The interrupt itself writes nothing on arm32 */
    MMIO32(0x08000000) = 1;          /* interrupt controller: distributor on, */
    MMIO32(0x08000100) = 1u << 27;   /* the virtual timer's line, */
    MMIO32(0x08010004) = 0xff;       /* any priority, */
    MMIO32(0x08010000) = 1;          /* CPU interface on */
    irq_on(D(19) + 0x800);

    /* 11. device DMA over a different value, then over the same value, then a store of the same bytes */
    STX(d_dma, D(20), 0);
    fw_dma(PAGE(20));
    STX(d_dma_same, D(21), 0x554d4551); /* "QEMU" */
    fw_dma(PAGE(21));
    fw_dma(PAGE(22));
    STX(w_after_dma, D(22), 0x554d4551);

    /* 12. DMA from a device timer, outside any instruction */
    for (u32 dev = 0; dev < 32; dev++) {
        u32 config = 0x3f000000 + (dev << 15);

        if (MMIO32(config) == 0x11e81234) {
            MMIO32(config + 0x10) = 0x10000000;
            MMIO32(config + 4) = 6;
            asm volatile("mov r2, %1; mov r3, %1\n" LABEL(d_edu_src) "strd r2, r3, [%0]"
                         ::"r"(D(23)), "r"(0xeeeeeeee) : "r2", "r3", "memory");
            edu_dma(0x10000000, PAGE(23), 0);
            STX(d_edu, D(24), 0xeeeeeeee);
            edu_dma(0x10000000, PAGE(24), 1);
            puts("edu\n");
        }
    }

    /* 13. self-modifying code: the store hits the block it is running in */
    asm volatile("ldr r2, =0xe3a00047 /* mov r0, #0x47 */; adr r3, smc_insn\n"
                 LABEL(w_smc) "str r2, [r3]; mcr p15, 0, r3, c7, c11, 1; dsb; mcr p15, 0, r3, c7, c5, 1; dsb; isb\n"
                 ".globl smc_insn\nsmc_insn: mov r0, #0x11" ::: "r0", "r2", "r3", "memory");

    /* 14. one code page at two addresses: the store runs at V(26), translated first at V(25) */
    for (int i = 0; i < pcrel_end - pcrel_code; i++) {
        ((volatile u8 *)D(25))[i] = pcrel_code[i];
    }
    map(25, PAGE(25) | KERNEL);
    map(26, PAGE(25) | KERNEL);
    ((void (*)(u32, u32))V(25))(1, D(27));
    ((void (*)(u32, u32))V(26))(2, D(27));

    /* 15. two writers in one 8-byte range */
    STX(w_two_a, D(28), 0x10101010);
    STX(w_two_b, D(28) + 4, 0x20202020);

    /* 16. a store to flash is a command to the flash chip, not a write to memory */
    STX(w_flash, 0x100, 0xff);

    /* 17. nothing is mapped at V(30) at the end */
    map(30, PAGE(30) | KERNEL);
    STX(d_unmapped, V(30), 1);
    map(30, 0);

    /* 18. an instruction that faults half-way, on a page that is not mapped: its first stores stay */
    map(33, PAGE(33) | KERNEL);
    map(34, 0);
    STX(d_fault, D(33) + 0xff4, 0);
    asm volatile("mov r2, #1; mov r3, #2; mov r4, #3; mov r5, #4; mov r6, #5; mov r7, #6\n"
                 LABEL(w_fault) "stmia %0, {r2-r7}" ::"r"(V(33) + 0xff0) : "r2", "r3", "r4", "r5", "r6", "r7", "memory");

    /* 19. stores by user mode, through its own pages, and one by the kernel with the user's rights */
    for (int i = 0; i < 32; i++) {
        ((volatile u8 *)D(35))[i] = user_code[i];
    }
    pt_user[0] = PAGE(35) | KERNEL | ANY;
    pt_user[1] = PAGE(36) | KERNEL | ANY;
    pt_user[2] = PAGE(37) | KERNEL | ANY;
    asm volatile("dsb; isb");
    user_store(U(1), 0x36363636, U(0), 0x10);
    user_store(U(2), 0x37373737, U(0) + (w_user_thumb - user_code), 0x30);
    ST(w_as_user, "strt %1, [%0]", U(1) + 8, 0x38383838);
    fill(D(61), 0x61616161);
    on_stack(D(58), 0x58585858, 0x40180000); /* below this one, as in Linux: GDB does not follow a stack downwards */
    for (int i = 0; i < relay_end - relay; i++) {
        ((volatile u8 *)D(62))[i] = relay[i];
    }
    map(62, PAGE(62) | KERNEL);
    ((void (*)(u32, u32, u32))V(62))(D(63), 0x63636363, (u32)fill);

    puts("done\n");
    asm volatile(LABEL(end_mark) "nop");
    asm volatile(".arch_extension virt\nldr r0, =0x84000008; hvc #0" ::: "r0"); /* power off */
    for (;;) {
        asm volatile("wfi");
    }
}
