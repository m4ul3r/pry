/*
 * Ground truth for `pry last-write`: each scene owns its data pages, and the instruction that
 * writes them last carries a `w_<scene>` label. `d_<scene>` marks a decoy: an earlier or unrelated
 * store that a careless tool would report. Pages are never touched after their scene.
 */
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define DIRECT 0xffff888000000000ull
#define VM_BASE 0xffffc90000000000ull
#define PAGE(n) (0x2000000ull + (n) * 0x1000ull) /* physical */
#define D(n) (DIRECT + PAGE(n))
#define V(n) (VM_BASE + (n) * 0x1000ull)

extern u64 pt_vm[512];
extern char pcrel_code[], pcrel_end[], on_trap[], on_fault[], on_irq0[];
void trap_on(u64 rsp);
void irq_on(u64 rsp);
void call_on(u64 rsp);
volatile u32 ticks;
u64 loaded_data = 0x4c4f414445444441ull; /* never written by the guest: QEMU's loader put it there */

#define STR_(x) #x
#define LABEL(l) ".globl " STR_(l) "\n" STR_(l) ": "
#define STQ(l, a, v) asm volatile(LABEL(l) "movq %1, (%0)" ::"r"((u64)(a)), "r"((u64)(v)) : "memory")
#define STB(l, a, v) asm volatile(LABEL(l) "movb %1, (%0)" ::"r"((u64)(a)), "q"((u8)(v)) : "memory")

static inline void outb(u16 p, u8 v) { asm volatile("outb %0, %1" ::"a"(v), "Nd"(p)); }
static inline void outw(u16 p, u16 v) { asm volatile("outw %0, %1" ::"a"(v), "Nd"(p)); }
static inline void outl(u16 p, u32 v) { asm volatile("outl %0, %1" ::"a"(v), "Nd"(p)); }
static inline u8 inb(u16 p) { u8 v; asm volatile("inb %1, %0" : "=a"(v) : "Nd"(p)); return v; }
static inline u32 inl(u16 p) { u32 v; asm volatile("inl %1, %0" : "=a"(v) : "Nd"(p)); return v; }

static void puts(const char *s)
{
    for (; *s; s++) {
        while (!(inb(0x3fd) & 0x20)) {
        }
        outb(0x3f8, *s);
    }
}

static void map(int n, u64 phys, u64 flags)
{
    pt_vm[n] = phys | flags;
    asm volatile("invlpg (%0)" ::"r"(V(n)) : "memory");
}

struct gate { u16 lo, sel; u8 ist, type; u16 mid; u32 hi, zero; } __attribute__((packed));
static struct gate idt[256];

static void set_gate(int vec, void *fn)
{
    u64 a = (u64)fn;
    idt[vec] = (struct gate){a, 8, 0, 0x8e, a >> 16, a >> 32, 0};
}

static struct { u32 ctl, len; u64 addr; } __attribute__((packed, aligned(16))) fw;

/* fw_cfg DMA: the device copies "QEMU" (key 0) to guest RAM. */
static void fw_dma(u64 phys)
{
    u64 desc = (u64)&fw;

    fw.ctl = __builtin_bswap32(0 << 16 | 8 | 2);
    fw.len = __builtin_bswap32(4);
    fw.addr = __builtin_bswap64(phys);
    asm volatile("" ::: "memory");
    outl(0x514, __builtin_bswap32(desc >> 32));
    outl(0x518, __builtin_bswap32(desc));
    while (*(volatile u32 *)&fw.ctl) {
    }
}

static u32 pci(u32 dev, u32 reg)
{
    outl(0xcf8, 0x80000000 | dev << 11 | reg);
    return inl(0xcfc);
}

/* The edu device copies guest RAM to itself and back, 100 ms (virtual) after it is asked to. */
static void edu_dma(u64 mmio, u64 phys, int to_ram)
{
    volatile u8 *r = (void *)mmio;

    *(volatile u64 *)(r + 0x80) = to_ram ? 0x40000 : phys;
    *(volatile u64 *)(r + 0x88) = to_ram ? phys : 0x40000;
    *(volatile u64 *)(r + 0x90) = 8;
    *(volatile u64 *)(r + 0x98) = 1 | (to_ram ? 2 : 0);
    outb(0x21, 0xfe); /* sleep on the timer: polling would cost 100 million instructions */
    while (*(volatile u64 *)(r + 0x98) & 1) {
        asm volatile("sti; hlt; cli");
    }
    outb(0x21, 0xff);
}

int main(void)
{
    struct { u16 limit; u64 base; } __attribute__((packed)) idtr = {sizeof(idt) - 1, (u64)idt};
    u64 q, *frame;
    u8 xsave[16] __attribute__((aligned(16)));

    for (int i = 0; i < 32; i++) {
        set_gate(i, on_trap);
    }
    set_gate(14, on_fault);
    set_gate(0x20, on_irq0);
    asm volatile("lidt %0" ::"m"(idtr));
    puts("lastwrite test guest\n");

    /* 1. two plain stores */
    STQ(d_plain, D(1), 0x1111111111111111);
    STQ(w_plain, D(1), 0x2222222222222222);

    /* 2. query V(2); the last store goes through the direct map */
    map(2, PAGE(2), 3);
    STQ(d_alias, V(2), 0x3333333333333333);
    STQ(w_alias, D(2), 0x4444444444444444);

    /* 3. query V(3); the last store *through V(3)* hit a page that is no longer mapped there */
    STQ(w_remap, D(4), 0x5555555555555555);
    map(3, PAGE(3), 3);
    STQ(d_remap, V(3), 0x6666666666666666);
    map(3, PAGE(4), 3);

    /* 4. the last store writes the value that is already there */
    STQ(d_silent, D(5), 0x7777777777777777);
    STQ(w_silent, D(5), 0x7777777777777777);

    /* 5. one byte in the middle of a quadword */
    STQ(d_partial, D(6), 0x8888888888888888);
    STB(w_partial, D(6) + 3, 0x99);

    /* 6. a store across two virtually adjacent, physically distant pages; query V(8) + 0 */
    map(7, PAGE(40), 3);
    map(8, PAGE(8), 3);
    STQ(d_cross, D(8), 0xaaaaaaaaaaaaaaaa);
    STQ(w_cross, V(7) + 0xffc, 0xbbbbbbbbcccccccc);

    /* 7. query one byte out of a rep movsb */
    {
        const char *from = "0123456789abcdefghijklmnopqrstuvwxyz";
        u64 to = D(9), count = 36;

        asm volatile(LABEL(w_rep) "rep movsb" : "+S"(from), "+D"(to), "+c"(count) :: "memory");
    }

    /* 8. 16- and 32-byte vector stores; query bytes that are not at the start */
    asm volatile("movq %1, %%xmm0; punpcklqdq %%xmm0, %%xmm0\n" LABEL(w_sse) "movdqu %%xmm0, (%0)"
                 ::"r"(D(10) + 4), "r"(0x1234567812345678) : "xmm0", "memory");
    asm volatile("movq %1, %%xmm1; vpbroadcastq %%xmm1, %%ymm1\n" LABEL(w_avx) "vmovdqu %%ymm1, (%0)"
                 ::"r"(D(11) + 0x10), "r"(0x8765432187654321) : "xmm1", "memory");

    /* 9. helper-made stores */
    asm volatile(LABEL(w_fxsave) "fxsave (%0)" ::"r"(D(12)) : "memory");
    asm volatile("pcmpeqd %%xmm2, %%xmm2; movdqa %%xmm2, %0; movb $0, %0\nmovdqa %0, %%xmm3\n"
                 LABEL(w_maskmov) "maskmovdqu %%xmm3, %%xmm2" : "+m"(xsave) : "D"(D(13))
                 : "xmm2", "xmm3", "memory");

    /* 10. a compare-exchange that fails still writes; the value does not change */
    STQ(d_cmpxchg, D(14), 5);
    q = 6; /* not the 5 in memory */
    asm volatile(LABEL(w_cmpxchg) "lock cmpxchgq %2, (%1)" : "+a"(q) : "r"(D(14)), "r"(7ull) : "memory");

    /* 11. a call's return address */
    call_on(D(15) + 0x800);

    /* 12. a trap frame identical to what an ordinary store left there */
    frame = (u64 *)(D(16) + 0x800) - 5;
    trap_on(D(16) + 0x800);
    q = frame[1];
    STQ(d_trap, &frame[1], q); /* CS slot, same value */
    trap_on(D(16) + 0x800);

    /* 13. the same with a timer interrupt */
    outb(0x20, 0x11); outb(0x21, 0x20); outb(0x21, 4); outb(0x21, 1); outb(0x21, 0xfe);
    outb(0xa0, 0x11); outb(0xa1, 0x28); outb(0xa1, 2); outb(0xa1, 1); outb(0xa1, 0xff);
    outb(0x43, 0x34); outb(0x40, 0); outb(0x40, 0x40);
    frame = (u64 *)(D(17) + 0x800) - 5;
    irq_on(D(17) + 0x800);
    q = frame[1];
    STQ(d_irq, &frame[1], q);
    irq_on(D(17) + 0x800);
    outb(0x21, 0xff);

    /* 14. query the page-table entry: the CPU's page walker sets Accessed and Dirty */
    STQ(d_pte, &pt_vm[18], PAGE(18) | 3);
    asm volatile("invlpg (%0)" ::"r"(V(18)) : "memory");
    STQ(w_through_pte, V(18), 1);

    /* 15. device DMA over a different value, then over the same value */
    STQ(d_dma, D(19), 0);
    fw_dma(PAGE(19));
    STQ(d_dma_same, D(20), 0x554d4551); /* "QEMU" */
    fw_dma(PAGE(20));

    /* 16. device DMA, then a store of the same bytes: here the store is last */
    fw_dma(PAGE(21));
    asm volatile(LABEL(w_after_dma) "movl %1, (%0)" ::"r"(D(21)), "r"(0x554d4551) : "memory");

    /* 17. DMA from a device timer, outside any instruction */
    for (u32 dev = 0; dev < 32; dev++) {
        if (pci(dev, 0) == 0x11e81234) {
            u32 bar = pci(dev, 0x10) & ~15u;

            outl(0xcf8, 0x80000000 | dev << 11 | 4);
            outw(0xcfc, 6);
            map(100, bar, 0x1b);
            STQ(d_edu_src, D(22), 0xeeeeeeeeeeeeeeee);
            edu_dma(V(100), PAGE(22), 0);
            STQ(d_edu, D(23), 0xeeeeeeeeeeeeeeee);
            edu_dma(V(100), PAGE(23), 1);
            puts("edu\n");
        }
    }

    /* 18. self-modifying code: the store hits the block it is running in */
    asm volatile(LABEL(w_smc) "movb $0x42, smc_imm + 1(%%rip)\n.globl smc_imm\nsmc_imm: mov $0x11, %%al\n"
                 ::: "rax", "memory");

    /* 19. one code page at two addresses: the store runs at V(25), translated first at V(24) */
    for (int i = 0; i < pcrel_end - pcrel_code; i++) {
        ((volatile u8 *)D(24))[i] = pcrel_code[i];
    }
    map(24, PAGE(24), 3);
    map(25, PAGE(24), 3);
    ((void (*)(u64, u64))V(24))(1, D(26));
    ((void (*)(u64, u64))V(25))(2, D(26));

    /* 20. two writers in one 16-byte range */
    STQ(w_two_a, D(27), 0x1010101010101010);
    STQ(w_two_b, D(27) + 8, 0x2020202020202020);

    /* 20b. an I/O instruction that stores to RAM: "QEMU" from the fw_cfg data port */
    outw(0x510, 0);
    {
        u64 to = D(28), count = 4;

        asm volatile(LABEL(w_insb) "rep insb" : "+D"(to), "+c"(count) : "d"(0x511) : "memory");
    }

    /* 21. a store to ROM: it runs, but changes nothing */
    asm volatile(LABEL(w_rom) "movb $0x5a, (%0)" ::"r"(DIRECT + 0xffff0) : "memory");

    /* 22. nothing is mapped at V(30) at the end */
    map(30, PAGE(30), 3);
    STQ(d_unmapped, V(30), 1);
    map(30, 0, 0);

    /* 23. an instruction whose stores no plugin callback reports: vmrun saves host state by physical
     * address, then exits at once because the VMCB is empty */
    {
        u32 low, high;

        asm volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0xc0000080));
        asm volatile("wrmsr" ::"a"(low | 1 << 12), "d"(high), "c"(0xc0000080));
        asm volatile("wrmsr" ::"a"((u32)PAGE(31)), "d"(0), "c"(0xc0010117));
        STQ(d_vmrun_beside, D(31) + 0x5d0, 0x3131313131313131);
        STQ(d_vmrun, D(31) + 0x5d8, 0x3131313131313131);
        asm volatile(LABEL(w_vmrun) "vmrun\n stgi" ::"a"(PAGE(32)) : "memory");
    }

    /* 24. an instruction that faults half-way, on a page that is not mapped: its first stores stay */
    map(33, PAGE(33), 3);
    map(34, 0, 0);
    STQ(d_fault, D(33) + 0xf18, 0);
    asm volatile(LABEL(w_fault) "fxsave (%0)" ::"a"(V(33) + 0xf00) : "memory");

    puts("done\n");
    asm volatile(LABEL(end_mark) "nop");
    outw(0x604, 0x2000);
    for (;;) {
        asm volatile("hlt");
    }
}
