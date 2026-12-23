"""Where QEMU keeps what its plugin API does not expose, by QEMU build id.

The TCG plugin API of QEMU 8.2 has no instruction count, registers or address space, so the plugin
reads them from QEMU's own structures. That is an internal ABI: it changes between builds, and an
unknown build is refused rather than guessed. `python -m pry.replay.layouts QEMU DEBUG_DIR` prints
the entry for a new build from its debug symbols (Ubuntu: the qemu-system-x86-dbgsym package).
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
    # CPUX86State
    eip: int
    hflags: int
    cs_base: int
    cr3: int

    def plugin_argument(self) -> str:
        order = ("budget", "extra", "decr", "qemu_icount", "exclusive", "cflags", "env", "eip",
                 "cs_base", "cr3", "hflags", "gen_tb", "tb_cflags")
        return ":".join(f"{getattr(self, name):x}" for name in order)

    def watcher_argument(self, cpu: int, timers: int, block: int, call_filter: int) -> str:
        order = ("budget", "extra", "decr", "qemu_icount", "env", "exception")
        return ":".join(f"{value:x}" for value in (cpu, timers, block, call_filter, *(getattr(self, n) for n in order)))


LAYOUTS = {
    # Ubuntu 24.04, qemu-system-x86 1:8.2.2+ds-0ubuntu1.20, qemu-system-x86_64
    "316bfdddf8b2428604c5bcf1f326125f27348467": Layout(
        budget=0xE0, extra=0xE8, decr=0x27B0, exclusive=0xD0, cflags=0x2D0, exception=0x2D8,
        env=0x27C0, qemu_icount=0x40, gen_tb=0x70, tb_cflags=0x14, eip=0x80, hflags=0xB0, cs_base=0xD8, cr3=0x1C0,
    ),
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
    "eip": "((CPUX86State *)0)->eip",
    "hflags": "((CPUX86State *)0)->hflags",
    "cs_base": "((CPUX86State *)0)->segs[1].base",
    "cr3": "((CPUX86State *)0)->cr[3]",
}


def from_debug_symbols(qemu: str, debug_dir: str) -> Layout:
    command = ["gdb", "-nx", "-batch", "-iex", f"set debug-file-directory {debug_dir}", qemu]
    for name, expression in _FIELDS.items():
        command += ["-ex", f"output/x (long)&{expression}", "-ex", f"echo \\ {name}\\n"]
    text = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    found = {name: int(value, 16) for value, name in re.findall(r"^(0x[0-9a-f]+) (\w+)$", text, re.M)}
    return Layout(**{field.name: found[field.name] for field in fields(Layout)})


if __name__ == "__main__":
    print(f'"{Elf(sys.argv[1]).build_id}": {from_debug_symbols(sys.argv[1], sys.argv[2])}')
