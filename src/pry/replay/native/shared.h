/*
 * What the plugin and hostwatch agree on.
 *
 * Copyright (c) 2026 m4ul3r
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef PRY_SHARED_H
#define PRY_SHARED_H

#include <linux/filter.h>
#include <stdbool.h>
#include <stdint.h>

/* No system call has this number. The plugin makes it when hostwatch must set its watchpoints. */
#define ARM_CALL 0x70727a
/* The start of QEMU's CPU state: all general registers, the PC and the privilege level. */
#define ENV_BYTES 0x1d0

/* hostwatch writes this into the plugin's memory, and the plugin installs it for all of QEMU. */
struct call_filter {
    uint32_t len;
    struct sock_filter code[250];
};

/* One translated instruction. */
struct insn {
    uint64_t vaddr; /* at translation: only the page offset is trustworthy (CF_PCREL) */
    uint32_t tb_n;
    uint32_t idx;
    uint32_t code;  /* its first bytes, little-endian */
    bool counted;
};

/* The translation block that runs now. hostwatch reads it from the plugin's memory. */
struct running_block {
    uint64_t start;   /* instructions counted before it */
    uint64_t count;   /* instructions in it */
    uint64_t counted; /* 0 for one that QEMU does not count, because it raises an exception */
    uint64_t begun;   /* how many of its instructions have begun */
    const struct insn *insns;
};

#endif
