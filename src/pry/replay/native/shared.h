/*
 * What the plugin and hostwatch agree on.
 *
 * Copyright (c) 2026 m4ul3r
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef PRY_SHARED_H
#define PRY_SHARED_H

#include <linux/filter.h>
#include <stdint.h>

/* No system call has this number. The plugin makes it when hostwatch must set its watchpoints. */
#define ARM_CALL 0x70727a
/* QEMU's CPU state up to CR4: all registers but the FPU's. */
#define ENV_BYTES 0x1d0

/* hostwatch writes this into the plugin's memory, and the plugin installs it for all of QEMU. */
struct call_filter {
    uint32_t len;
    struct sock_filter code[250];
};

#endif
