/*
 * hostwatch PID OUT CPU:TIMERS:BLOCK:FILTER:LAYOUT ADDR:LEN...
 *
 * Reports every write QEMU makes to host addresses that back guest RAM, whoever makes it: translated
 * guest code, a device model, the CPU model pushing an interrupt frame, the page-table walker. It
 * sees writes that do not change the value, which no comparison of the bytes can.
 *
 * Two mechanisms, because debug registers set through ptrace ignore the kernel's own accesses:
 *   - a hardware write watchpoint in every QEMU thread, set when the plugin makes ARM_CALL;
 *   - a seccomp filter that stops QEMU at system calls and costs nothing for the others. It lets a call
 *     pass only if it is known not to write guest RAM (`quiet`), or reads into a buffer elsewhere. All
 *     others are judged here by their arguments. What this program cannot follow is reported as
 *     "opaque": io_uring, Linux AIO, and every call that nobody has thought about.
 *
 * Attach while QEMU is paused before the first instruction. The plugin installs the filter, for good, so
 * hostwatch stays until QEMU exits; if hostwatch ends first, the kernel kills QEMU.
 * QEMU must allow it: the plugin calls prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY).
 *
 * OUT gets one JSON object per line: {"attached": THREADS}, {"armed": THREADS, "data": BYTES}, the writes.
 *
 * Copyright (c) 2026 m4ul3r
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include "shared.h"

#define MAX_THREADS 256
#define MAX_RANGES 16
#define MAX_FRAMES 40
#define MAX_TRANSFER 0x7ffff000u /* the most bytes one read can return */
#define NOT_RUN UINT64_MAX
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define LESS(a, b) ((a) < (b) ? (a) : (b))

struct thread {
    pid_t tid;
    bool armed;   /* has its watchpoints */
    bool in_call; /* in a call that may change a range, so its result matters */
    long nr;
    uint64_t args[6];
    uint64_t reported; /* writes reported when that call began */
};

/* Calls that write no memory, or only a small structure that QEMU keeps for itself. */
static const int quiet[] = {
    SYS_futex, SYS_ppoll, SYS_poll, SYS_write, SYS_writev, SYS_gettimeofday, SYS_clock_gettime,
    SYS_clock_nanosleep, SYS_nanosleep, SYS_pwrite64, SYS_pwritev, SYS_pwritev2, SYS_sendto, SYS_sendmsg,
    SYS_mprotect, SYS_rt_sigprocmask, SYS_rt_sigaction, SYS_rt_sigreturn, SYS_restart_syscall,
    SYS_fdatasync, SYS_fsync, SYS_openat, SYS_close, SYS_fstat, SYS_newfstatat, SYS_lseek, SYS_fcntl,
    SYS_accept4, SYS_getsockname, SYS_getpeername, SYS_shutdown, SYS_eventfd2, SYS_brk,
    SYS_set_robust_list, SYS_rseq, SYS_getpid, SYS_gettid, SYS_tgkill, SYS_sched_yield, SYS_exit,
    SYS_exit_group,
};

static struct { uint64_t addr, len; } range[MAX_RANGES];
static struct { uint64_t addr; unsigned len; } dr[4];
static int nrange, ndr;
static struct thread threads[MAX_THREADS];
static struct thread *holding; /* the thread that asked for watchpoints; it waits until all have them */
static bool armed;
static uint64_t reported;
static pid_t target;
static FILE *out;
static uint64_t cpu, timers, block;
static struct { uint64_t budget, extra, decr, qemu_icount, env, exception; } L;

static void die(const char *what)
{
    fprintf(stderr, "%s: %s\n", what, strerror(errno));
    exit(1);
}

static void refuse(const char *why, const char *what)
{
    fprintf(stderr, "%s%s\n", why, what);
    exit(1);
}

static bool peek(uint64_t addr, void *buf, size_t len)
{
    struct iovec l = {buf, len}, r = {(void *)addr, len};

    return process_vm_readv(target, &l, 1, &r, 1, 0) == (ssize_t)len;
}

static struct thread *lookup(pid_t tid)
{
    struct thread *slot = NULL;

    for (int i = 0; i < MAX_THREADS; i++) {
        if (threads[i].tid == tid) {
            return &threads[i];
        }
        if (!threads[i].tid && !slot) {
            slot = &threads[i];
        }
    }
    if (!slot) {
        errno = ENFILE;
        die("too many threads");
    }
    *slot = (struct thread){.tid = tid};
    return slot;
}

static void arm(struct thread *t)
{
    unsigned long dr7 = 0;

    for (int i = 0; i < ndr; i++) {
        unsigned long len = dr[i].len == 8 ? 2 : dr[i].len - 1;

        dr7 |= 1ul << (2 * i) | (1ul | len << 2) << (16 + 4 * i);
        if (ptrace(PTRACE_POKEUSER, t->tid, offsetof(struct user, u_debugreg[i]), dr[i].addr)) {
            die("set debug address");
        }
    }
    if (ptrace(PTRACE_POKEUSER, t->tid, offsetof(struct user, u_debugreg[7]), dr7)) {
        die("enable watchpoint");
    }
    t->armed = true;
}

static void put_data(void)
{
    fprintf(out, "\"data\":\"");
    for (int i = 0; i < nrange; i++) {
        for (uint64_t o = 0; o < range[i].len; o++) {
            uint8_t b;

            if (!peek(range[i].addr + o, &b, 1)) {
                die("read guest RAM");
            }
            fprintf(out, "%02x", b);
        }
    }
    fprintf(out, "\"");
}

static void put_context(pid_t tid)
{
    uint64_t budget = 0, extra = 0, base = 0;
    struct running_block now = {0};
    struct insn insn = {0};
    uint16_t decr = 0;
    int32_t exception = 0;
    uint8_t env[ENV_BYTES];

    peek(cpu + L.budget, &budget, 8);
    peek(cpu + L.extra, &extra, 8);
    peek(cpu + L.decr, &decr, 2);
    peek(cpu + L.exception, &exception, 4);
    peek(timers + L.qemu_icount, &base, 8);
    peek(block, &now, sizeof(now));
    if (now.begun) { /* the instruction that runs, or ran last */
        peek((uint64_t)&now.insns[now.begun - 1], &insn, sizeof(insn));
    }
    fprintf(out, "\"tid\":%d,\"icount\":%" PRIu64 ",\"exception\":%d,\"block\":[%" PRIu64 ",%" PRIu64
            ",%s,%" PRIu64 "],\"offset\":%u,\"code\":%" PRIu32 ",", tid, base + budget - extra - decr, exception,
            now.start, now.count, now.counted ? "true" : "false", now.begun, (unsigned)(insn.vaddr & 0xfff),
            insn.code);
    put_data();
    fprintf(out, ",\"env\":\"");
    if (peek(cpu + L.env, env, sizeof(env))) {
        for (size_t i = 0; i < sizeof(env); i++) {
            fprintf(out, "%02x", env[i]);
        }
    }
    fprintf(out, "\"");
    reported++;
}

static void on_hit(pid_t tid)
{
    struct user_regs_struct r;
    uint64_t fp, slot[2];

    if (ptrace(PTRACE_GETREGS, tid, 0, &r)) {
        die("read registers");
    }
    fprintf(out, "{\"kind\":\"store\",\"rip\":%llu,", r.rip);
    put_context(tid);
    /* Frame-pointer walk. `top` is the return address if the store is in a leaf such as memcpy. */
    slot[0] = 0;
    peek(r.rsp, slot, 8);
    fprintf(out, ",\"top\":%" PRIu64 ",\"frames\":[", slot[0]);
    fp = r.rbp;
    for (int i = 0; i < MAX_FRAMES && fp > r.rsp - 256 && !(fp & 7) && peek(fp, slot, 16); i++) {
        fprintf(out, "%s%" PRIu64, i ? "," : "", slot[1]);
        if (slot[0] <= fp) {
            break;
        }
        fp = slot[0];
    }
    fprintf(out, "]}\n");
    ptrace(PTRACE_POKEUSER, tid, offsetof(struct user, u_debugreg[6]), 0);
}

static bool overlaps(uint64_t addr, uint64_t len)
{
    for (int i = 0; i < nrange; i++) {
        if (addr < range[i].addr + range[i].len && range[i].addr < addr + len) {
            return true;
        }
    }
    return false;
}

/* Do the first `done` bytes of these buffers, filled in order, touch a range? Yes if they cannot be read. */
static bool iov_overlaps(uint64_t iov, uint64_t n, uint64_t done)
{
    struct iovec v;

    for (uint64_t i = 0; i < n && done; i++) {
        uint64_t size;

        if (!peek(iov + i * sizeof(v), &v, sizeof(v))) {
            return true;
        }
        size = LESS(v.iov_len, done);
        if (overlaps((uint64_t)v.iov_base, size)) {
            return true;
        }
        done -= size;
    }
    return false;
}

enum effect { NONE, FILLS, OPAQUE };

/* What a call does to the ranges. `done` is its result, or NOT_RUN before it runs. */
static enum effect effect_of(long nr, const uint64_t *a, uint64_t done)
{
    struct mmsghdr m;
    uint64_t flags;

    switch (nr) {
    case SYS_read: case SYS_pread64: case SYS_recvfrom:
        return overlaps(a[1], LESS(a[2], done)) ? FILLS : NONE;
    case SYS_getrandom:
        return overlaps(a[0], LESS(a[1], done)) ? FILLS : NONE;
    case SYS_readv: case SYS_preadv: case SYS_preadv2: case SYS_process_vm_readv:
        return iov_overlaps(a[1], a[2], done) ? FILLS : NONE;
    case SYS_recvmsg:
        return !peek(a[1], &m.msg_hdr, sizeof(m.msg_hdr))
            || iov_overlaps((uint64_t)m.msg_hdr.msg_iov, m.msg_hdr.msg_iovlen, done) ? FILLS : NONE;
    case SYS_recvmmsg: /* returns the number of messages */
        for (uint64_t i = 0; i < LESS(a[2], done); i++) {
            if (!peek(a[1] + i * sizeof(m), &m, sizeof(m))
                || iov_overlaps((uint64_t)m.msg_hdr.msg_iov, m.msg_hdr.msg_iovlen,
                                done == NOT_RUN ? NOT_RUN : m.msg_len)) {
                return FILLS;
            }
        }
        return NONE;
    case SYS_madvise:
        if (!overlaps(a[0], a[1])) {
            return NONE;
        }
        if (a[2] == MADV_DONTNEED || a[2] == MADV_REMOVE) {
            return FILLS; /* with zeros: a balloon device does this */
        }
        return a[2] == MADV_FREE || a[2] > MADV_POPULATE_WRITE ? OPAQUE : NONE;
    case SYS_mmap:
        return a[3] & MAP_FIXED && overlaps(a[0], a[1]) ? OPAQUE : NONE;
    case SYS_munmap:
        return overlaps(a[0], a[1]) ? OPAQUE : NONE;
    case SYS_mremap:
        return overlaps(a[0], a[1]) || (a[3] & MREMAP_FIXED && overlaps(a[4], a[2])) ? OPAQUE : NONE;
    case SYS_clone: /* a thread, which is traced like the others, or another process? */
        return a[0] & CLONE_THREAD ? NONE : OPAQUE;
    case SYS_clone3:
        return peek(a[0], &flags, sizeof(flags)) && flags & CLONE_THREAD ? NONE : OPAQUE;
    case SYS_setsockopt: /* other levels can hand memory to the kernel */
        return a[1] == SOL_SOCKET || a[1] == IPPROTO_TCP ? NONE : OPAQUE;
    case SYS_getsockopt:
        return a[1] == SOL_SOCKET ? NONE : OPAQUE;
    case SYS_prctl:
        return a[0] == PR_SET_NAME ? NONE : OPAQUE;
    }
    return OPAQUE;
}

static void put_call(const struct thread *t, const char *kind, long long result)
{
    char link[64], path[512] = "";
    ssize_t n;

    if (t->nr != SYS_madvise && t->nr != SYS_getrandom) { /* the others take a file first */
        snprintf(link, sizeof(link), "/proc/%d/fd/%d", target, (int)t->args[0]);
        n = readlink(link, path, sizeof(path) - 1);
        path[n < 0 ? 0 : n] = '\0';
    }
    for (char *c = path; *c; c++) {
        if (*c == '"' || *c == '\\' || (unsigned char)*c < 0x20) {
            *c = '?';
        }
    }
    /* A watchpoint that hit during the call: the order of the two is not known. */
    fprintf(out, "{\"kind\":\"%s\",\"nr\":%ld,\"ret\":%lld,\"raced\":%s,\"fd\":\"%s\",", kind, t->nr, result,
            reported != t->reported ? "true" : "false", path);
    put_context(t->tid);
    fprintf(out, "}\n");
}

/* The filter stopped a call before it runs. */
static void on_call(struct thread *t)
{
    struct __ptrace_syscall_info si;
    enum effect effect;

    if (ptrace(PTRACE_GET_SYSCALL_INFO, t->tid, sizeof(si), &si) <= 0
        || si.op != PTRACE_SYSCALL_INFO_SECCOMP) {
        die("read a system call");
    }
    t->nr = si.seccomp.nr;
    memcpy(t->args, si.seccomp.args, sizeof(t->args));
    t->reported = reported;
    if (t->nr == ARM_CALL) {
        armed = true;
        holding = t;
        arm(t);
        for (int i = 0; i < MAX_THREADS; i++) {
            if (threads[i].tid && !threads[i].armed) {
                ptrace(PTRACE_INTERRUPT, threads[i].tid, 0, 0);
            }
        }
        return;
    }
    effect = si.arch == AUDIT_ARCH_X86_64 ? effect_of(t->nr, t->args, NOT_RUN) : OPAQUE;
    if (effect == OPAQUE) {
        put_call(t, "opaque", 0);
    }
    t->in_call = effect == FILLS;
}

/* A call that may have filled a range returns. */
static void on_return(struct thread *t)
{
    struct __ptrace_syscall_info si;

    if (ptrace(PTRACE_GET_SYSCALL_INFO, t->tid, sizeof(si), &si) <= 0) {
        die("read a system call's result");
    }
    if (si.op == PTRACE_SYSCALL_INFO_EXIT) {
        if (!si.exit.is_error && effect_of(t->nr, t->args, si.exit.rval) != NONE) {
            put_call(t, "syscall", si.exit.rval);
        }
        t->in_call = false;
    }
}

static void add(struct call_filter *f, unsigned code, uint32_t value, unsigned yes, unsigned no)
{
    if (f->len == COUNT(f->code)) {
        errno = E2BIG;
        die("the filter is too long");
    }
    f->code[f->len++] = (struct sock_filter){code, yes, no, value};
}

/* Pass the quiet calls, and plain reads whose buffer cannot reach a range. Stop at the rest. */
static void build_filter(struct call_filter *f)
{
    enum {
        LOAD = BPF_LD | BPF_W | BPF_ABS, SAME = BPF_JMP | BPF_JEQ | BPF_K, ABOVE = BPF_JMP | BPF_JGT | BPF_K,
        LEAST = BPF_JMP | BPF_JGE | BPF_K, RETURN = BPF_RET | BPF_K,
        BUFFER = offsetof(struct seccomp_data, args[1]), /* little-endian: the low half comes first */
    };
    uint64_t low = UINT64_MAX, high = 0;

    for (int i = 0; i < nrange; i++) {
        low = LESS(low, range[i].addr);
        high = range[i].addr + range[i].len > high ? range[i].addr + range[i].len : high;
    }
    low -= MAX_TRANSFER; /* a buffer below that ends before the first range */

    add(f, LOAD, offsetof(struct seccomp_data, arch), 0, 0);
    add(f, SAME, AUDIT_ARCH_X86_64, 1, 0);
    add(f, RETURN, SECCOMP_RET_TRACE, 0, 0);
    add(f, LOAD, offsetof(struct seccomp_data, nr), 0, 0);
    for (size_t i = 0; i < COUNT(quiet); i++) {
        add(f, SAME, quiet[i], 0, 1);
        add(f, RETURN, SECCOMP_RET_ALLOW, 0, 0);
    }
    add(f, SAME, SYS_read, 3, 0);
    add(f, SAME, SYS_pread64, 2, 0);
    add(f, SAME, SYS_recvfrom, 1, 0);
    add(f, RETURN, SECCOMP_RET_TRACE, 0, 0);
    add(f, LOAD, BUFFER + 4, 0, 0); /* buffer >= high? pass */
    add(f, ABOVE, high >> 32, 8, 0);
    add(f, SAME, high >> 32, 0, 2);
    add(f, LOAD, BUFFER, 0, 0);
    add(f, LEAST, (uint32_t)high, 5, 0);
    add(f, LOAD, BUFFER + 4, 0, 0); /* buffer < low? pass */
    add(f, ABOVE, low >> 32, 4, 0);
    add(f, SAME, low >> 32, 0, 2);
    add(f, LOAD, BUFFER, 0, 0);
    add(f, LEAST, (uint32_t)low, 1, 0);
    add(f, RETURN, SECCOMP_RET_ALLOW, 0, 0);
    add(f, RETURN, SECCOMP_RET_TRACE, 0, 0);
}

/* RAM that is shared or comes from a file can change without QEMU doing anything. */
static void check_mapping(uint64_t addr)
{
    char path[64], line[512], mode[5];
    uint64_t start, end, inode;
    FILE *f;

    snprintf(path, sizeof(path), "/proc/%d/maps", target);
    f = fopen(path, "re");
    if (!f) {
        die(path);
    }
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %4s %*x %*s %" SCNu64, &start, &end, mode, &inode) == 4
            && start <= addr && addr < end) {
            if (mode[3] == 'p' && !inode) {
                fclose(f);
                return;
            }
            break;
        }
    }
    refuse("other processes can write to this guest's RAM: it is shared or comes from a file", "");
}

/* Open files through which the kernel may fill guest RAM later, with no call that shows it. */
static void check_descriptors(void)
{
    static const char *const harmless[] = {
        "anon_inode:[eventfd]", "anon_inode:[eventpoll]", "anon_inode:[signalfd]", "anon_inode:[timerfd]",
        "anon_inode:inotify", "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/ptmx",
        "/dev/net/tun",
    };
    char dir[64], entry[128], path[512];
    struct dirent *e;
    DIR *d;

    snprintf(dir, sizeof(dir), "/proc/%d/fd", target);
    d = opendir(dir);
    if (!d) {
        die(dir);
    }
    while ((e = readdir(d))) {
        struct stat st;
        bool known;
        ssize_t n;

        snprintf(entry, sizeof(entry), "%s/%.20s", dir, e->d_name);
        n = readlink(entry, path, sizeof(path) - 1);
        if (n < 0) {
            continue; /* . and .. */
        }
        path[n] = '\0';
        known = strncmp(path, "anon_inode:", 11) && !stat(entry, &st) && !S_ISCHR(st.st_mode);
        known |= !strncmp(path, "/dev/pts/", 9) || !strncmp(path, "/dev/tty", 8);
        for (size_t i = 0; i < COUNT(harmless); i++) {
            known |= !strcmp(path, harmless[i]);
        }
        if (!known) {
            refuse("QEMU could fill guest RAM unseen through ", path);
        }
    }
    closedir(d);
}

static int seize_all(void)
{
    char path[64];
    int count = 0, fresh;

    snprintf(path, sizeof(path), "/proc/%d/task", target);
    do { /* until a pass finds no thread we do not already hold */
        DIR *d = opendir(path);
        struct dirent *e;

        if (!d) {
            die(path);
        }
        fresh = 0;
        while ((e = readdir(d))) {
            pid_t tid = atoi(e->d_name);
            bool known = false;

            for (int i = 0; i < MAX_THREADS; i++) {
                known |= tid && threads[i].tid == tid;
            }
            if (!tid || known) {
                continue;
            }
            if (ptrace(PTRACE_SEIZE, tid, 0, PTRACE_O_TRACECLONE | PTRACE_O_TRACESYSGOOD
                       | PTRACE_O_TRACESECCOMP | PTRACE_O_EXITKILL)) {
                if (errno == ESRCH) {
                    continue;
                }
                die("attach");
            }
            lookup(tid);
            fresh++;
        }
        closedir(d);
        count += fresh;
    } while (fresh);
    return count;
}

/* Once every thread has its watchpoints, the one that asked for them may go on. */
static void release(void)
{
    int count = 0;

    for (int i = 0; i < MAX_THREADS; i++) {
        if (threads[i].tid && !threads[i].armed) {
            return;
        }
        count += threads[i].tid != 0;
    }
    fprintf(out, "{\"armed\":%d,\"registers\":%d,", count, ndr);
    put_data();
    fprintf(out, "}\n");
    ptrace(PTRACE_CONT, holding->tid, 0, 0);
    holding = NULL;
}

int main(int argc, char **argv)
{
    static struct call_filter filter;
    struct iovec from = {&filter, sizeof(filter)}, to = {NULL, sizeof(filter)};
    uint64_t filter_addr;
    int count;

    if (argc < 5 || sscanf(argv[3], "%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64
                           ":%" SCNx64 ":%" SCNx64 ":%" SCNx64 ":%" SCNx64, &cpu, &timers, &block,
                           &filter_addr, &L.budget, &L.extra, &L.decr, &L.qemu_icount, &L.env,
                           &L.exception) != 10) {
        fprintf(stderr, "usage: hostwatch PID OUT CPU:TIMERS:BLOCK:FILTER:LAYOUT ADDR:LEN...\n");
        return 2;
    }
    target = atoi(argv[1]);
    out = fopen(argv[2], "we");
    if (!out) {
        die(argv[2]);
    }
    setvbuf(out, NULL, _IOLBF, 1 << 16);
    for (int i = 4; i < argc; i++) {
        char *end;
        uint64_t a = strtoull(argv[i], &end, 16), n = *end == ':' ? strtoull(end + 1, NULL, 10) : 0;

        if (!n || nrange == MAX_RANGES) {
            errno = EINVAL;
            die(argv[i]);
        }
        range[nrange].addr = a;
        range[nrange++].len = n;
        while (n) { /* a debug register covers 1, 2, 4 or 8 naturally aligned bytes */
            unsigned len = 8;

            while (len > n || a % len) {
                len /= 2;
            }
            if (ndr == 4) {
                errno = ENOSPC;
                die("range needs more than four debug registers");
            }
            dr[ndr].addr = a;
            dr[ndr++].len = len;
            a += len;
            n -= len;
        }
    }
    for (int i = 0; i < nrange; i++) {
        check_mapping(range[i].addr);
    }
    check_descriptors();
    signal(SIGINT, SIG_IGN); /* Ctrl-C is for pry, which ends QEMU and so this program */

    build_filter(&filter);
    to.iov_base = (void *)filter_addr;
    count = seize_all(); /* first: a filtered call fails in a thread that nobody traces */
    if (process_vm_writev(target, &from, 1, &to, 1, 0) != sizeof(filter)) {
        die("hand over the filter");
    }
    fprintf(out, "{\"attached\":%d}\n", count);

    for (;;) {
        int st, sig, event;
        siginfo_t info;
        struct thread *t;
        pid_t tid = waitpid(-1, &st, __WALL);

        if (tid < 0) {
            if (errno == EINTR) {
                continue;
            }
            break; /* QEMU is gone */
        }
        t = lookup(tid);
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            holding = t == holding ? NULL : holding;
            t->tid = 0;
        } else {
            if (armed && !t->armed) {
                arm(t);
            }
            sig = WSTOPSIG(st);
            event = st >> 16;
            if (event == PTRACE_EVENT_SECCOMP) {
                on_call(t);
                sig = 0;
            } else if (event) { /* our interrupt, or a new thread */
                sig = 0;
            } else if (sig == (SIGTRAP | 0x80)) {
                on_return(t);
                sig = 0;
            } else if (sig == SIGTRAP && !ptrace(PTRACE_GETSIGINFO, tid, 0, &info)
                       && info.si_code == TRAP_HWBKPT) {
                on_hit(tid);
                sig = 0;
            }
            if (t != holding) {
                ptrace(t->in_call ? PTRACE_SYSCALL : PTRACE_CONT, tid, 0, sig);
            }
        }
        if (holding) {
            release();
        }
    }
    return 0;
}
