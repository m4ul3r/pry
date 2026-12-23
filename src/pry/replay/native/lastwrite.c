/*
 * lastwrite: QEMU 8.2 TCG plugin that logs every guest store touching a byte range, with the exact
 * instruction count, and reports changes to the range that no guest store explains.
 *
 * Two ways to name the range:
 *   win=OFF:LEN    any physical page, bytes [OFF, OFF+LEN) of the page. For a virtual address whose
 *                  physical page is only known at the end point: every alias shares the page offset.
 *   pa=ADDR:LEN:RAMOFF
 *                  guest-physical bytes, kept at offset RAMOFF of the RAM block named by `ram=`. Also
 *                  compares the bytes with a shadow copy at every translation block, so a change
 *                  without a store (DMA, an interrupt frame, a page-table A/D update) is logged where
 *                  it happened.
 *
 * With `pa=` hostwatch watches the same bytes from outside. `info=` names a file that tells it where to
 * look in this process, and `arm=` is the instruction count from which it must see every write: the
 * plugin has it set its watchpoints there, because stopping the VM for that would change the guest.
 *
 * `end=` is an instruction count. The CPU's state just before it is logged, to compare two replays there.
 *
 * `task=` says where Linux keeps the running task, so that each record names it.
 *
 * What the plugin API cannot give (instruction count, live PC, CR3) is read from QEMU's own
 * structures at offsets passed in `layout=`; the caller keys them by QEMU build id.
 *
 * Copyright (c) 2026 m4ul3r
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <glib.h>
#include <inttypes.h>
#include <linux/seccomp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "qemu-plugin.h"
#include "shared.h"

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

/* Exported by the QEMU executable. */
extern __thread char *current_cpu;
extern __thread char *tcg_ctx;
extern char timers_state[];
extern void cpu_physical_memory_rw(uint64_t addr, void *buf, uint64_t len, bool is_write);
extern void *qemu_get_cpu(int index);
extern void *qemu_ram_block_by_name(const char *name);
extern void *qemu_ram_get_host_addr(void *block);
extern uint64_t qemu_ram_get_used_length(void *block);

#define PAGE 0x1000ull
#define OFFMASK (PAGE - 1)
#define MAX_RANGES 16
#define MAX_PIECE 32
#define CF_USE_ICOUNT 0x2000 /* include/exec/translation-block.h, v8.2.2 */
#define CF_PARALLEL 0x8000

enum { K_STORE = 1, K_UNSEEN = 2, K_UNRESOLVED = 3, K_INITIAL = 4, K_END = 5, K_STATE = 6 };

/* One record per contiguous piece of a store inside one page. Little-endian, 104 bytes. */
struct rec {
    uint64_t icount;  /* instructions counted before the one that wrote */
    uint64_t pc;      /* linear address of that instruction, as executed */
    uint64_t vaddr;   /* first byte of this piece */
    uint64_t paddr;   /* first byte of this piece; ~0 when unresolved */
    uint64_t cr3;
    uint16_t size;    /* bytes in this piece */
    uint16_t store;   /* bytes in the whole store */
    uint8_t kind;
    uint8_t cpl;
    uint8_t io;       /* the store went to a device region */
    uint8_t mmu;      /* QEMU's MMU index: 3 and 4 are the page-table walker, not the instruction */
    uint8_t data[MAX_PIECE]; /* the piece's bytes in RAM right after the store */
    char comm[16];
    int32_t pid;             /* -1: unknown */
    uint32_t uncounted;      /* the instruction raised an exception, so it is not counted itself */
};
_Static_assert(sizeof(struct rec) == 104, "record layout is shared with records.py");

struct insn {
    uint64_t vaddr; /* at translation: only the page offset is trustworthy (CF_PCREL) */
    uint32_t tb_n;
    uint32_t idx;
    bool counted;
};

struct range {
    uint64_t addr; /* page offset (win) or physical address (pa) */
    uint64_t len;
    uint64_t ram_offset; /* pa only, like the rest */
    uint8_t *host;
    uint8_t *shadow;
};

static struct {
    uint64_t budget, extra, decr, qemu_icount, exclusive, cflags, env, eip, cs_base, cr3, hflags;
    uint64_t gen_tb, tb_cflags;
} L;
/* The translation block that runs now, and how many of its instructions have begun, for hostwatch. */
static struct { uint64_t start, count, counted, begun; } now;
static struct call_filter filter; /* from hostwatch */
static uint64_t arm_at = UINT64_MAX, end_at = UINT64_MAX;
static bool track; /* follow every block; the same for replays that are compared, so that their blocks are too */
/* Physical address of the current-task pointer, how to turn a task's address into a physical one, and
 * the offsets of pid and comm. */
static struct { uint64_t current, direct_map, image, pid, comm; } T;
static struct range win[MAX_RANGES], pa[MAX_RANGES];
static int nwin, npa;
static bool pa_ready;
static uint8_t near_off[PAGE]; /* page offsets from which a store of <= MAX_PIECE could touch a range */

static const char *info_path, *ram_name = "pc.ram";
static int log_fd = -1;
static struct rec buf[4096];
static size_t nbuf;
static uint64_t nrec;

static void die(const char *what)
{
    fprintf(stderr, "lastwrite: %s: %s\n", what, strerror(errno));
    _exit(97);
}

static void flush(void)
{
    const char *p = (const char *)buf;
    size_t left = nbuf * sizeof(buf[0]);

    while (left) {
        ssize_t n = write(log_fd, p, left);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            die("write log");
        }
        p += n;
        left -= n;
    }
    nbuf = 0;
}

static struct rec *emit(void)
{
    if (nbuf == G_N_ELEMENTS(buf)) {
        flush();
    }
    nrec++;
    memset(&buf[nbuf], 0, sizeof(buf[0]));
    return &buf[nbuf++];
}

static inline uint64_t rd64(const char *p)
{
    return *(const volatile uint64_t *)p;
}

/*
 * Instructions counted before this one. QEMU deducts a whole TB when it starts, so its counters give
 * the count at the end of the TB. The exception: to replay an instruction that raises an exception, QEMU
 * runs it alone in a TB without CF_USE_ICOUNT, which deducts nothing (cpu_handle_exception).
 */
static inline uint64_t icount_of(const struct insn *in)
{
    const char *cpu = current_cpu;
    uint64_t end = rd64(timers_state + L.qemu_icount) + rd64(cpu + L.budget)
        - rd64(cpu + L.extra) - *(const volatile uint16_t *)(cpu + L.decr);

    return in->counted ? end - in->tb_n + in->idx : end;
}

/* The page of EIP is right anywhere inside a TB; the offset is the instruction's own. This is how
 * QEMU itself recovers the PC of a position-independent TB (x86_restore_state_to_opc). */
static inline uint64_t live_pc(uint64_t vaddr)
{
    const char *env = current_cpu + L.env;
    uint64_t pc = rd64(env + L.eip);

    if (!(*(const uint32_t *)(env + L.hflags) & (1u << 15))) { /* not HF_CS64: add the CS base */
        pc = (uint32_t)(pc + rd64(env + L.cs_base));
    }
    return (pc & ~OFFMASK) | (vaddr & OFFMASK);
}

static void context(struct rec *r)
{
    const char *env = current_cpu + L.env;
    uint64_t task = 0;

    r->cr3 = rd64(env + L.cr3);
    r->cpl = *(const uint32_t *)(env + L.hflags) & 3;
    r->pid = -1;
    if (T.current) {
        cpu_physical_memory_rw(T.current, &task, 8, false);
        if (task >= 0xffffffff80000000ull) {
            task += T.image; /* init_task is part of the kernel image */
        } else if (task >= T.direct_map) {
            task -= T.direct_map;
        } else {
            return; /* before Linux set the pointer up */
        }
        cpu_physical_memory_rw(task + T.pid, &r->pid, 4, false);
        cpu_physical_memory_rw(task + T.comm, r->comm, sizeof(r->comm), false);
    }
}

/* Where hostwatch finds the counters in this process, and where it leaves its filter. */
static void write_info(qemu_plugin_id_t id, unsigned int vcpu)
{
    char tmp[4096];
    FILE *f;

    snprintf(tmp, sizeof(tmp), "%s.tmp", info_path);
    f = fopen(tmp, "we");
    if (!f) {
        die(tmp);
    }
    fprintf(f, "{\"pid\": %d, \"cpu\": %" PRIuPTR ", \"timers\": %" PRIuPTR ", \"block\": %" PRIuPTR
            ", \"filter\": %" PRIuPTR "}\n", getpid(), (uintptr_t)qemu_get_cpu(vcpu),
            (uintptr_t)timers_state, (uintptr_t)&now, (uintptr_t)&filter);
    if (fclose(f) || rename(tmp, info_path)) {
        die(info_path);
    }
}

/* For every thread, and for good. hostwatch is attached by now: without it the filtered calls would fail. */
static void install_filter(void)
{
    struct sock_fprog prog = {filter.len, filter.code};
    long stuck;

    if (!filter.len) {
        errno = ESRCH;
        die("hostwatch is not attached");
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
        die("prepare the system-call filter");
    }
    stuck = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (stuck) {
        errno = stuck > 0 ? EBUSY : errno; /* a thread with a filter of its own */
        die("install the system-call filter");
    }
}

static void map_ranges(void)
{
    /* By RAM block, not through the memory map: the chipset can switch an address between ROM and RAM. */
    void *block = qemu_ram_block_by_name(ram_name);

    for (int i = 0; i < npa; i++) {
        uint64_t len = pa[i].len;
        struct rec *r;

        if (!block || pa[i].ram_offset + len > qemu_ram_get_used_length(block)) {
            errno = EFAULT;
            die("no such guest RAM");
        }
        pa[i].host = (uint8_t *)qemu_ram_get_host_addr(block) + pa[i].ram_offset;
        pa[i].shadow = g_memdup2(pa[i].host, len);
        for (uint64_t o = 0; o < len; o += MAX_PIECE) {
            r = emit();
            r->kind = K_INITIAL;
            r->icount = 0;
            r->paddr = pa[i].addr + o;
            r->size = MIN(len - o, MAX_PIECE);
            memcpy(r->data, pa[i].host + o, r->size);
        }
    }
    pa_ready = true;
    install_filter();
}

/* Bytes that differ from the shadow without a store in between: somebody else wrote them. */
static void check_shadow(struct range *g, uint64_t icount, uint64_t pc)
{
    for (uint64_t o = 0; o < g->len;) {
        uint64_t n = 0;
        struct rec *r;

        if (g->shadow[o] == g->host[o]) {
            o++;
            continue;
        }
        while (o + n < g->len && n < MAX_PIECE && g->shadow[o + n] != g->host[o + n]) {
            n++;
        }
        r = emit();
        r->kind = K_UNSEEN;
        r->icount = icount;
        r->pc = pc;
        r->paddr = g->addr + o;
        r->size = n;
        context(r);
        memcpy(r->data, g->host + o, n);
        memcpy(g->shadow + o, g->host + o, n);
        o += n;
    }
}

/*
 * The CPU at the start of the first block that reaches `end=`, as a hash, so that two replays can be
 * compared there. It leaves out the PC, which env may not have yet (the record's own is right), and the
 * arithmetic flags, which QEMU computes late.
 */
static void put_state(const struct insn *first)
{
    const char *env = current_cpu + L.env;
    uint64_t hash = 0xcbf29ce484222325ull; /* FNV-1a */
    struct rec *r = emit();

    for (uint64_t i = 0; i < ENV_BYTES; i += 8) {
        if (i < L.eip || i >= L.hflags) {
            hash = (hash ^ rd64(env + i)) * 0x100000001b3ull;
        }
    }
    r->kind = K_STATE;
    r->icount = now.start;
    r->pc = live_pc(first->vaddr);
    r->paddr = UINT64_MAX;
    r->size = sizeof(hash);
    memcpy(r->data, &hash, sizeof(hash));
}

static void tb_exec(unsigned int vcpu, void *udata)
{
    const struct insn *first = udata;

    if (G_UNLIKELY(npa && !pa_ready)) {
        map_ranges();
    }
    now.start = icount_of(first);
    now.count = first->tb_n;
    now.counted = first->counted;
    now.begun = 0;
    if (G_UNLIKELY(now.start + now.count > arm_at)) {
        arm_at = UINT64_MAX;
        syscall(ARM_CALL); /* returns when every thread has its watchpoints */
    }
    if (G_UNLIKELY(now.start + now.count >= end_at)) {
        end_at = UINT64_MAX;
        put_state(first);
    }
    for (int i = 0; i < npa; i++) {
        struct range *g = &pa[i];
        bool same = g->len == 8 ? rd64((char *)g->shadow) == rd64((char *)g->host)
                                : !memcmp(g->shadow, g->host, g->len);
        if (G_UNLIKELY(!same)) {
            check_shadow(g, now.start, live_pc(first->vaddr));
        }
    }
}

static bool wanted(uint64_t paddr, uint64_t size)
{
    uint64_t off = paddr & OFFMASK;

    for (int i = 0; i < nwin; i++) {
        if (off < win[i].addr + win[i].len && win[i].addr < off + size) {
            return true;
        }
    }
    for (int i = 0; i < npa; i++) {
        if (paddr < pa[i].addr + pa[i].len && pa[i].addr < paddr + size) {
            return true;
        }
    }
    return false;
}

/* One page's part of a store. */
static void piece(const struct insn *in, qemu_plugin_meminfo_t info, uint64_t vaddr, uint64_t size,
                  uint64_t store)
{
    struct qemu_plugin_hwaddr *hw = qemu_plugin_get_hwaddr(info, vaddr);
    uint64_t paddr = hw ? qemu_plugin_hwaddr_phys_addr(hw) : UINT64_MAX;
    struct rec *r;

    if (hw && !wanted(paddr, size)) {
        return;
    }
    r = emit();
    r->kind = hw ? K_STORE : K_UNRESOLVED;
    r->icount = icount_of(in);
    r->uncounted = !in->counted;
    r->pc = live_pc(in->vaddr);
    r->vaddr = vaddr;
    r->paddr = paddr;
    r->size = size;
    r->store = store;
    r->mmu = info & 15;
    context(r);
    if (!hw) {
        return;
    }
    r->io = qemu_plugin_hwaddr_is_io(hw);
    if (r->io) {
        return;
    }
    cpu_physical_memory_rw(paddr, r->data, size, false);
    for (int i = 0; i < npa; i++) {
        struct range *g = &pa[i];
        uint64_t lo = MAX(paddr, g->addr), hi = MIN(paddr + size, g->addr + g->len);

        if (lo < hi && pa_ready) {
            memcpy(g->shadow + (lo - g->addr), g->host + (lo - g->addr), hi - lo);
        }
    }
}

static void mem_store(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *udata)
{
    uint64_t off = vaddr & OFFMASK, size;

    /* QEMU 8.2 also calls a MEM_W callback for loads: op_rw() tests `cb->rw & (w + 1)` with w = 1. */
    if (G_LIKELY(!near_off[off]) || !qemu_plugin_mem_is_store(info)) {
        return;
    }
    size = 1ull << qemu_plugin_mem_size_shift(info);
    if (off + size <= PAGE) {
        piece(udata, info, vaddr, size, size);
    } else {
        /* The API resolves one page: a store across two needs both. */
        piece(udata, info, vaddr, PAGE - off, size);
        piece(udata, info, vaddr + (PAGE - off), size - (PAGE - off), size);
    }
}

static void tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    struct insn *in = g_new(struct insn, n); /* TBs are never freed under us: kept for the run */
    int *exclusive = (int *)(current_cpu + L.exclusive);
    const char *gen_tb = *(char **)(tcg_ctx + L.gen_tb);
    bool counted = *(const uint32_t *)(gen_tb + L.tb_cflags) & CF_USE_ICOUNT;

    /*
     * QEMU before 9.2 hangs when an instruction with a memory callback runs a helper that misses the
     * TLB and the walker must set an Accessed/Dirty bit: ptw_setl_slow() calls start_exclusive(),
     * which waits for the calling vCPU itself (upstream 7ba055b49b74). A vCPU already marked
     * exclusive returns at once. Without CF_PARALLEL all vCPUs share one thread, so the mark is
     * true, and tb_flush() already treats the vCPU as serial: the mark changes nothing else.
     */
    if (!*exclusive) {
        if (*(uint32_t *)(current_cpu + L.cflags) & CF_PARALLEL) {
            errno = ENOTSUP;
            die("multi-threaded TCG");
        }
        *exclusive = 1;
    }

    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *qi = qemu_plugin_tb_get_insn(tb, i);

        in[i].vaddr = qemu_plugin_insn_vaddr(qi);
        in[i].tb_n = n;
        in[i].idx = i;
        in[i].counted = counted;
        qemu_plugin_register_vcpu_mem_cb(qi, mem_store, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_W,
                                         &in[i]);
        if (track) {
            qemu_plugin_register_vcpu_insn_exec_inline(qi, QEMU_PLUGIN_INLINE_ADD_U64, &now.begun, 1);
        }
    }
    if (track) {
        qemu_plugin_register_vcpu_tb_exec_cb(tb, tb_exec, QEMU_PLUGIN_CB_NO_REGS, in);
    }
}

static void at_exit(qemu_plugin_id_t id, void *udata)
{
    struct rec *r = emit();

    r->kind = K_END;
    r->icount = nrec - 1; /* a log without this record, or with another count, is truncated */
    flush();
    close(log_fd);
}

static void add_range(struct range *set, int *n, const char *spec)
{
    char *end;

    if (*n == MAX_RANGES) {
        errno = E2BIG;
        die("too many ranges");
    }
    set[*n].addr = strtoull(spec, &end, 0);
    set[*n].len = *end == ':' ? strtoull(end + 1, &end, 0) : 0;
    set[*n].ram_offset = *end == ':' ? strtoull(end + 1, NULL, 0) : 0;
    if (!set[*n].len) {
        errno = EINVAL;
        die(spec);
    }
    for (uint64_t o = 0; o < set[*n].len + MAX_PIECE - 1; o++) {
        near_off[(set[*n].addr - (MAX_PIECE - 1) + o) & OFFMASK] = 1;
    }
    (*n)++;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc,
                                           char **argv)
{
    bool have_layout = false;

    for (int i = 0; i < argc; i++) {
        char *val = strchr(argv[i], '=');

        if (!val) {
            fprintf(stderr, "lastwrite: bad argument %s\n", argv[i]);
            return -1;
        }
        *val++ = '\0';
        if (!strcmp(argv[i], "log")) {
            log_fd = open(val, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (log_fd < 0) {
                die(val);
            }
        } else if (!strcmp(argv[i], "win")) {
            add_range(win, &nwin, val);
        } else if (!strcmp(argv[i], "pa")) {
            add_range(pa, &npa, val);
        } else if (!strcmp(argv[i], "task")) {
            if (sscanf(val, "%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64, &T.current,
                       &T.direct_map, &T.image, &T.pid, &T.comm) != 5) {
                errno = EINVAL;
                die(argv[i]);
            }
        } else if (!strcmp(argv[i], "ram")) {
            ram_name = g_strdup(val);
        } else if (!strcmp(argv[i], "info")) {
            info_path = g_strdup(val);
        } else if (!strcmp(argv[i], "arm")) {
            arm_at = strtoull(val, NULL, 0);
        } else if (!strcmp(argv[i], "end")) {
            end_at = strtoull(val, NULL, 0);
        } else if (!strcmp(argv[i], "layout")) {
            have_layout = sscanf(val, "%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64
                                 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64
                                 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64,
                                 &L.budget, &L.extra, &L.decr, &L.qemu_icount, &L.exclusive,
                                 &L.cflags, &L.env, &L.eip, &L.cs_base, &L.cr3, &L.hflags,
                                 &L.gen_tb, &L.tb_cflags) == 13;
        } else {
            fprintf(stderr, "lastwrite: unknown argument %s\n", argv[i]);
            return -1;
        }
    }
    if (strcmp(info->target_name, "x86_64") || !have_layout || log_fd < 0 || !npa != !info_path) {
        fprintf(stderr, "lastwrite: need an x86_64 system target, log= and layout=, and info= with pa=\n");
        return -1;
    }
    track = npa || end_at != UINT64_MAX;
    if (npa) {
        prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY); /* lets hostwatch attach */
        qemu_plugin_register_vcpu_init_cb(id, write_info);
    }
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    return 0;
}
