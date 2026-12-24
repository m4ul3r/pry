"""Where QEMU keeps what its plugin API does not expose, by QEMU build id.

The TCG plugin API of QEMU 8.2 has no instruction count, registers or address space, so the plugin
reads them from QEMU's own structures. That is an internal ABI: it changes between builds, and an
unknown build is refused rather than guessed. `python -m pry.replay.layouts QEMU DEBUG_DIR` prints
the entry for a new build from its debug symbols (Ubuntu: qemu-system-x86-dbgsym, qemu-system-arm-dbgsym).
"""
from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass, fields

from .elf import Elf


@dataclass(frozen=True, slots=True)
class Layout:
    # CPUState
    budget: int
    extra: int
    decr: int
    exclusive: int
    cflags: int
    exception: int
    env: int
    # TimersState
    qemu_icount: int
    # TCGContext and TranslationBlock
    gen_tb: int
    tb_cflags: int
    # The guest's CPU state, `env`: what kind of guest it is, how much of it to compare between two
    # replays, and where its registers are.
    guest: str
    state: int
    registers: dict[str, int]

    def plugin_arguments(self) -> list[str]:
        common = ("budget", "extra", "decr", "qemu_icount", "exclusive", "cflags", "env", "gen_tb", "tb_cflags", "state")
        own = {"x86": ("eip", "cs_base", "hflags"), "arm": ("pc", "r15", "aarch64", "pstate", "cpsr", "thumb")}[self.guest]
        return ["layout=" + ":".join(f"{getattr(self, name):x}" for name in common),
                f"{self.guest}=" + ":".join(f"{self.registers[name]:x}" for name in own)]

    def watcher_argument(self, cpu: int, timers: int, block: int, call_filter: int) -> str:
        order = ("budget", "extra", "decr", "qemu_icount", "env", "exception")
        return ":".join(f"{value:x}" for value in (cpu, timers, block, call_filter, *(getattr(self, n) for n in order)))


# Ubuntu 24.04, qemu 1:8.2.2+ds-0ubuntu1.20: the common part is the same in all its binaries.
_UBUNTU_8_2_2 = dict(budget=0xE0, extra=0xE8, decr=0x27B0, exclusive=0xD0, cflags=0x2D0, exception=0x2D8,
                     env=0x27C0, qemu_icount=0x40, gen_tb=0x70, tb_cflags=0x14)

LAYOUTS = {
    # qemu-system-x86_64
    "316bfdddf8b2428604c5bcf1f326125f27348467": Layout(
        **_UBUNTU_8_2_2, guest="x86", state=0x1D0, registers=dict(eip=0x80, hflags=0xB0, cs_base=0xD8)),
    # qemu-system-aarch64
    "0dfe1a50ed06c99e3d42b260cb997bc506d5e2d0": Layout(
        **_UBUNTU_8_2_2, guest="arm", state=0x578, registers=dict(
            r15=0x3C, pc=0x140, pstate=0x148, aarch64=0x14C, thumb=0x14D, cpsr=0x160, xregs=0x40, banked_r13=0x1A8,
            sp_el=0x260, sctlr_el=0x2A8, ttbr0_el=0x310, ttbr1_el=0x330, tcr_el=0x360, hcr_el2=0x3B0, scr_el3=0x3C0,
            features=0x13248, dcz_blocksize=0x13602)),
    # qemu-system-arm
    "a58f64f50c3273797589d64dd16bef2662bdacf2": Layout(
        **_UBUNTU_8_2_2, guest="arm", state=0x570, registers=dict(
            r15=0x3C, pc=0x140, pstate=0x148, aarch64=0x14C, thumb=0x14D, cpsr=0x158, xregs=0x40, banked_r13=0x1A0,
            sp_el=0x258, sctlr_el=0x2A0, ttbr0_el=0x308, ttbr1_el=0x328, tcr_el=0x358, hcr_el2=0x3A8, scr_el3=0x3B8,
            features=0x1188, dcz_blocksize=0x1542)),
}

_FIELDS = {
    "budget": "((CPUState *)0)->icount_budget",
    "extra": "((CPUState *)0)->icount_extra",
    "decr": "((CPUState *)0)->neg.icount_decr",
    "exclusive": "((CPUState *)0)->exclusive_context_count",
    "cflags": "((CPUState *)0)->tcg_cflags",
    "exception": "((CPUState *)0)->exception_index",
    "env": "((struct ArchCPU *)0)->env",
    "qemu_icount": "((TimersState *)0)->qemu_icount",
    "gen_tb": "((TCGContext *)0)->gen_tb",
    "tb_cflags": "((TranslationBlock *)0)->cflags",
}
# By guest: the end of the part to compare, and each register's place, all relative to `env`.
_GUESTS = {
    "x86": ("((CPUX86State *)0)->cr[5]", {
        "eip": "((CPUX86State *)0)->eip",
        "hflags": "((CPUX86State *)0)->hflags",
        "cs_base": "((CPUX86State *)0)->segs[1].base",
    }),
    "arm": ("((CPUARMState *)0)->cp15.tpidrro_el[4]", {
        "r15": "((CPUARMState *)0)->regs[15]",
        "pc": "((CPUARMState *)0)->pc",
        "pstate": "((CPUARMState *)0)->pstate",
        "aarch64": "((CPUARMState *)0)->aarch64",
        "thumb": "((CPUARMState *)0)->thumb",
        "cpsr": "((CPUARMState *)0)->uncached_cpsr",
        "xregs": "((CPUARMState *)0)->xregs",
        "banked_r13": "((CPUARMState *)0)->banked_r13",
        "sp_el": "((CPUARMState *)0)->sp_el",
        "sctlr_el": "((CPUARMState *)0)->cp15.sctlr_el",
        "ttbr0_el": "((CPUARMState *)0)->cp15.ttbr0_el",
        "ttbr1_el": "((CPUARMState *)0)->cp15.ttbr1_el",
        "tcr_el": "((CPUARMState *)0)->cp15.tcr_el",
        "hcr_el2": "((CPUARMState *)0)->cp15.hcr_el2",
        "scr_el3": "((CPUARMState *)0)->cp15.scr_el3",
        "features": "((CPUARMState *)0)->features",
        "dcz_blocksize": "((ARMCPU *)0)->dcz_blocksize - (long)&((ARMCPU *)0)->env",
    }),
}


def from_debug_symbols(qemu: str, debug_dir: str) -> Layout:
    guest = "x86" if "x86" in qemu or "i386" in qemu else "arm"
    end, registers = _GUESTS[guest]
    command = ["gdb", "-nx", "-batch", "-iex", f"set debug-file-directory {debug_dir}", qemu]
    for name, expression in {**_FIELDS, "state": end, **registers}.items():
        command += ["-ex", f"output/x (long)&{expression}", "-ex", f"echo \\ {name}\\n"]
    text = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    found = {name: int(value, 16) for value, name in re.findall(r"^(0x[0-9a-f]+) (\w+)$", text, re.M)}
    common = {field.name: found[field.name] for field in fields(Layout) if field.name in found}
    return Layout(**common, guest=guest, registers={name: found[name] for name in registers})


if __name__ == "__main__":
    print(f'"{Elf(sys.argv[1]).build_id}": {from_debug_symbols(sys.argv[1], sys.argv[2])}')
