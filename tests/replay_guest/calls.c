/*
 * calls CASE over|beside
 *
 * Stands in for QEMU and its plugin, to show hostwatch the ways the kernel can fill guest RAM. Prints
 * where hostwatch must look, waits for its filter, installs it, asks for the watchpoints, and then does
 * one thing to a page of "guest RAM": over the watched bytes, or beside them.
 *
 * Copyright (c) 2026 m4ul3r
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/aio_abi.h>
#include <linux/io_uring.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../src/pry/replay/native/shared.h"

#define PAGE 4096
#define WATCHED 0x100 /* 8 bytes there */
#define SIZE 32       /* of a transfer, which starts 16 bytes before them */

static struct call_filter filter;
static char counters[PAGE]; /* where QEMU keeps its instruction count and registers */
static char other[16];
static char *ram, *to; /* two pages; where a transfer goes */
static int file, sock[2], tube[2];

static void need(bool ok, const char *what)
{
    if (!ok) {
        perror(what);
        _exit(2);
    }
}

static struct iovec *split(void) /* the first 16 bytes go elsewhere */
{
    static struct iovec v[2];

    v[0] = (struct iovec){other, sizeof(other)};
    v[1] = (struct iovec){to, SIZE};
    return v;
}

static struct msghdr *message(void)
{
    static struct msghdr m;

    m.msg_iov = split();
    m.msg_iovlen = 2;
    return &m;
}

static void *thread_read(void *unused)
{
    need(pread(file, to, SIZE, 0) == SIZE, "pread");
    return NULL;
}

static void *slow_read(void *unused)
{
    need(read(tube[0], to, SIZE) == SIZE, "read");
    return NULL;
}

static void do_case(const char *name)
{
    char *page = ram + ((to - ram) & -PAGE);
    struct io_uring_params ring = {0};
    struct mmsghdr m[2] = {0};
    aio_context_t aio = 0;
    pthread_t t;
    char data[SIZE + sizeof(other)] = "from a socket";

#define IS(what) (!strcmp(name, what))
    if (IS("read")) {
        need(read(file, to, SIZE) == SIZE, name);
    } else if (IS("readv")) {
        need(readv(file, split(), 2) == SIZE + sizeof(other), name);
    } else if (IS("short readv")) { /* ends in the first buffer */
        lseek(file, -8, SEEK_END);
        need(readv(file, split(), 2) == 8, name);
    } else if (IS("failed read")) {
        need(read(-1, to, SIZE) == -1, name);
    } else if (IS("pread64")) {
        need(pread(file, to, SIZE, 0) == SIZE, name);
    } else if (IS("preadv")) {
        need(preadv(file, split(), 2, 0) == SIZE + sizeof(other), name);
    } else if (IS("preadv2")) {
        need(preadv2(file, split(), 2, 0, RWF_HIPRI) == SIZE + sizeof(other), name);
    } else if (IS("recvfrom")) {
        send(sock[1], data, SIZE, 0);
        need(recv(sock[0], to, SIZE, 0) == SIZE, name);
    } else if (IS("recvmsg")) {
        send(sock[1], data, sizeof(data), 0);
        need(recvmsg(sock[0], message(), 0) == sizeof(data), name);
    } else if (IS("recvmmsg")) { /* the second message is the one */
        struct iovec first = {other, sizeof(other)};

        send(sock[1], data, sizeof(other), 0);
        send(sock[1], data, sizeof(data), 0);
        m[0].msg_hdr = (struct msghdr){.msg_iov = &first, .msg_iovlen = 1};
        m[1].msg_hdr = *message();
        need(recvmmsg(sock[0], m, 2, 0, NULL) == 2, name);
    } else if (IS("getrandom")) {
        need(getrandom(to, SIZE, 0) == SIZE, name);
    } else if (IS("process_vm_readv")) {
        struct iovec from = {data, sizeof(data)};

        need(process_vm_readv(getpid(), split(), 2, &from, 1, 0) == sizeof(data), name);
    } else if (IS("madvise")) { /* how a balloon device takes memory back */
        need(!madvise(page, PAGE, MADV_DONTNEED), name);
    } else if (IS("thread")) {
        need(!pthread_create(&t, NULL, thread_read, NULL) && !pthread_join(t, NULL), name);
    } else if (IS("race")) { /* a store while a call that fills the same bytes is under way */
        need(!pthread_create(&t, NULL, slow_read, NULL), name);
        usleep(200000);
        memset(ram + WATCHED, 1, 8);
        need(write(tube[1], data, SIZE) == SIZE && !pthread_join(t, NULL), name);
    } else if (IS("store")) {
        memset(to, 1, SIZE);
    } else if (IS("nothing")) {
        need(write(tube[1], "x", 1) == 1 && getpid() > 0, name);
    } else if (IS("io_uring")) {
        syscall(SYS_io_uring_setup, 4, &ring);
    } else if (IS("linux aio")) {
        syscall(SYS_io_setup, 4, &aio);
    } else if (IS("ioctl")) {
        ioctl(file, FIOCLEX);
    } else if (IS("mmap")) {
        need(mmap(page, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == page, name);
    } else if (IS("mremap")) {
        need(mremap(page, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, ram + 2 * PAGE) != MAP_FAILED, name);
        need(mmap(page, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == page, name);
    } else if (IS("fork")) {
        pid_t child = fork();

        if (!child) {
            _exit(0);
        }
        need(waitpid(child, NULL, 0) == child, name);
    } else if (IS("unknown call")) {
        syscall(9999);
    } else {
        need(false, "no such case");
    }
}

int main(int argc, char **argv)
{
    char name[] = "/tmp/pry-calls-XXXXXX";
    struct sock_fprog prog;
    int ring = -1;

    ram = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE,
               MAP_ANONYMOUS | (strcmp(argv[1], "shared ram") ? MAP_PRIVATE : MAP_SHARED), -1, 0);
    need(ram != MAP_FAILED, "mmap");
    memset(ram, 0xee, 4 * PAGE);
    to = ram + WATCHED - 16 + (strcmp(argv[2], "beside") ? 0 : PAGE);
    file = mkstemp(name);
    need(file >= 0 && !unlink(name) && write(file, ram + 2 * PAGE, PAGE) == PAGE && !lseek(file, 0, SEEK_SET), "file");
    need(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sock) && !pipe(tube), "pipes");
    if (!strcmp(argv[1], "open ring")) {
        struct io_uring_params p = {0};

        ring = syscall(SYS_io_uring_setup, 4, &p);
        need(ring >= 0, "io_uring_setup");
    } else if (!strcmp(argv[1], "open device")) {
        need(open("/dev/full", O_RDWR) >= 0, "/dev/full");
    }
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);
    printf("{\"pid\":%d,\"counters\":%lu,\"filter\":%lu,\"watched\":%lu}\n", getpid(), (unsigned long)counters,
           (unsigned long)&filter, (unsigned long)(ram + WATCHED));
    fflush(stdout);

    while (!*(volatile uint32_t *)&filter.len) {
        usleep(1000);
    }
    prog = (struct sock_fprog){filter.len, filter.code};
    need(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
         && !syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog), "filter");
    syscall(ARM_CALL);
    do_case(argv[1]);
    _exit(0);
}
