"""The CPU of a stopped x86-64 guest."""
from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING, Any

from .elf import Elf
from .layouts import Layout
from .session import Replay, ReplayError

if TYPE_CHECKING:
    from .symbols import GuestSymbols

_IMAGE = 0xFFFFFFFF80000000  # where Linux maps physical address 0 of its image (__START_KERNEL_map)


class Cpu:
    walker_mmu = (3, 4)  # MMU_NESTED_IDX, MMU_PHYS_IDX: page-table walks, not the instruction's own store
    silent_stores = False

    def __init__(self, replay: Replay, layout: Layout) -> None:
        self._replay = replay
        text = replay.monitor("info registers")
        value = {name: int(number, 16) for name, number in re.findall(r"\b(RIP|EIP|CR3|CR4)\s*=\s*([0-9a-f]+)", text)}
        table = re.search(r"IDT=\s*([0-9a-f]+)", text)
        self.pc = value.get("RIP", value.get("EIP", 0))
        self._cr3, self._cr4 = value["CR3"], value["CR4"]
        self._idt = int(table[1], 16) if table else 0

    @staticmethod
    def at_write(layout: Layout, env: bytes) -> tuple[int, bool]:
        """(linear address of the code, whether it is in user mode) from the CPU state that hostwatch saved."""
        pc, flags, base = (int.from_bytes(env[at:at + size], "little") for at, size in (
            (layout.registers["eip"], 8), (layout.registers["hflags"], 4), (layout.registers["cs_base"], 8)))
        return (pc if flags & 1 << 15 else pc + base), flags & 3 == 3  # outside of 64-bit mode, CS has a base

    @staticmethod
    def code_kind(layout: Layout, env: bytes) -> None:
        """GDB can read all code from the guest, and there is only one kind."""
        return None

    def for_gdb(self) -> dict[str, Any]:
        return {"architecture": "i386:x86-64"}

    def task(self, symbols: GuestSymbols, context: dict[str, Any]) -> dict[str, Any] | None:
        """The task that runs. `context` is what GDB said about this stop."""
        return context["task"]

    def task_argument(self, symbols: GuestSymbols, context: dict[str, Any]) -> str | None:
        """`task=` for the plugin: how to get from a task's address to its place in memory."""
        layout = context["task_layout"]
        if not layout:
            return None
        first, direct_map = layout["init_task"], layout["direct_map"]
        current, image = self.translate(layout["current"]), self.translate(first)
        if current is None or image is None:
            return None
        return ":".join(f"{n % (1 << 64):x}" for n in (
            current, 8, first, image - first, direct_map, -direct_map, layout["pid"], layout["comm"]))

    @staticmethod
    def is_silent(code: int, isa: int) -> bool:
        return False  # the plugin sees the stores of every instruction

    def silent_store(self, code: int, env: bytes) -> None:
        return None

    @staticmethod
    def may_store_old(code: int, isa: int) -> bool:
        return False  # a CPU stores the old value too when `cmpxchg` fails

    @staticmethod
    def entry_windows(vaddr: int) -> list[tuple[int, int]]:
        """(offset in a page, size) of the page-table entry for `vaddr`, whatever its level."""
        return [(8 * (vaddr >> 12 + 9 * level & 511), 8) for level in range(5)]

    def is_private(self, vaddr: int) -> bool:
        """Does `vaddr` mean something else in every process?"""
        return not vaddr >> 63

    @staticmethod
    def lacks_tables(vaddr: int) -> bool:
        """The tables that are loaded always include those of a process, of the last one if none runs."""
        return False

    def canonical(self, vaddr: int) -> int:
        return vaddr

    def space(self, vaddr: int) -> str:
        """The page tables that `vaddr` belongs to."""
        return f"CR3 {self._cr3:#x}"

    def translate(self, vaddr: int) -> int | None:
        """Physical address behind `vaddr` in the address space loaded now."""
        found = re.search(r"gpa: (0x[0-9a-f]+)", self._replay.monitor(f"gva2gpa {vaddr:#x}"))
        return int(found[1], 16) if found else None

    def table_entry(self, vaddr: int) -> tuple[int, int, int]:
        """(level, physical address, size) of the entry that maps `vaddr` now, or that says it is not mapped."""
        table = self._cr3 & 0x000F_FFFF_FFFF_F000
        for level in range(5 if self._cr4 & 1 << 12 else 4, 0, -1):
            slot = table + 8 * (vaddr >> 12 + 9 * (level - 1) & 511)
            entry = int.from_bytes(self._replay.physical(slot, 8), "little")
            if level == 1 or not entry & 1 or level < 4 and entry & 0x80:
                return level, slot, 8
            table = entry & 0x000F_FFFF_FFFF_F000
        raise AssertionError("a page walk ends at level 1")

    def find_kernel(self, elf: Elf, mark: int, expected: bytes) -> int | None:
        """How far the kernel in `elf` was moved, or None. `expected` is what it has at address `mark`."""
        slides = [0]  # then the KASLR offset that the divide-error handler in the IDT gives away
        gate = self._read(self._idt, 16)
        if gate:
            low, _, _, _, middle, high, _ = struct.unpack("<HHBBHII", gate)
            handler = low | middle << 16 | high << 32
            for name in ("asm_exc_divide_error", "divide_error"):
                link = elf.symbol(name)
                if link and (handler - link) % 0x1000 == 0:
                    slides.append(handler - link)
        return next((slide for slide in slides if self._read(mark + slide, len(expected)) == expected), None)

    def _read(self, vaddr: int, size: int) -> bytes | None:
        data = b""
        while len(data) < size:
            here = vaddr + len(data)
            paddr = self.translate(here)
            if paddr is None and here >= _IMAGE:
                paddr = here - _IMAGE  # page-table isolation hides the kernel from user mode
            if paddr is None:
                return None
            try:
                data += self._replay.physical(paddr, min(size - len(data), 0x1000 - (here & 0xFFF)))
            except ReplayError:
                return None
        return data
