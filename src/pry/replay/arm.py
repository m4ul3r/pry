"""The CPU of a stopped ARM guest, 64-bit or 32-bit.

QEMU's monitor shows no system registers for ARM, so they are read from QEMU's own memory, where the plugin
says that the CPU is.
"""
from __future__ import annotations

import dataclasses
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from . import armwalk
from .elf import Elf
from .layouts import Layout
from .linux import Tasks
from .records import A32, A64, T32
from .session import Replay, ReplayError

if TYPE_CHECKING:
    from .symbols import GuestSymbols

PAGE = 0x1000  # the unit in which QEMU carries out the memory instructions, whatever the guest's page size
# enum arm_features in target/arm/cpu.h, v8.2.2
_V7, _NO_MMU, _CORTEX_M, _V8, _AARCH64, _EL2, _EL3 = 5, 7, 9, 26, 27, 30, 31
_USER, _SUPERVISOR, _MONITOR, _HYP = 0x10, 0x13, 0x16, 0x1A  # modes in CPSR
_STAGE_2, _AT_EL2 = 1 | 1 << 12, 1 << 27 | 1 << 34  # HCR_EL2: VM and DC; TGE and E2H
_TABLE = (1 << 48) - 2  # the part of TTBR0 and TTBR1 that is an address
_EPD0, _A1 = 1 << 7, 1 << 22  # TCR: do not walk TTBR0; take the ASID from TTBR1
_SKEW = 0x1E00  # Linux built for 52-bit addresses with 64 KiB pages: into the table on a CPU that has only 48


class Cpu:
    walker_mmu = ()  # QEMU's walker for ARM updates the tables directly, so the plugin never sees it
    silent_stores = True  # some instructions write without a store that the plugin sees: `silent_store`

    def __init__(self, replay: Replay, layout: Layout) -> None:
        self._replay, self._at = replay, layout.registers
        self._env = replay.cpu_address + layout.env
        features = self._u64("features")
        self._stub_is_64bit = bool(features >> _AARCH64 & 1)  # which registers QEMU offers GDB
        self._is_64bit = bool(self._u8("aarch64"))  # what runs now; the kernel below it may be wider
        self._mode = self._u32("cpsr") & 31
        self._level = self._u32("pstate") >> 2 & 3
        self._refuse(features)
        self.pc = self._u64("pc") if self._is_64bit else self._u32("r15")
        self.user = not self._level if self._is_64bit else self._mode == _USER
        self.regime = armwalk.Regime(
            aarch64=self._kernel_is_64bit(features), v8=bool(features >> _V8 & 1), sctlr=self._u64("sctlr_el", 1),
            tcr=self._u64("tcr_el", 1), ttbr0=self._u64("ttbr0_el", 1), ttbr1=self._u64("ttbr1_el", 1))
        if self.regime.sctlr & 1 << 25:
            raise ReplayError("pry last-write does not support a big-endian guest")
        self._zero_block = 4 << self._u8("dcz_blocksize")  # what `dc zva` clears
        self._kernel_start = 0x80000000  # of a 32-bit guest; the lowest that Linux uses, until its symbols say more
        self._image: list[range] = []  # physical addresses of a 64-bit kernel, as far as they stay its own
        self._located = False  # by `find_kernel`
        self._has_copies = False  # Linux keeps a second copy of each page-table entry

    # -- registers ----------------------------------------------------------------------------------

    def _bytes(self, name: str, index: int, size: int) -> int:
        data = self._replay.host_memory(self._env + self._at[name] + index * size, size)
        return int.from_bytes(data, "little")

    def _u64(self, name: str, index: int = 0) -> int:
        return self._bytes(name, index, 8)

    def _u32(self, name: str, index: int = 0) -> int:
        return self._bytes(name, index, 4)

    def _u8(self, name: str) -> int:
        return self._bytes(name, 0, 1)

    def _refuse(self, features: int) -> None:
        """Say what this guest is when the rules here do not fit it."""
        def has(feature: int) -> bool:
            return bool(features >> feature & 1)

        reason = None
        if has(_CORTEX_M):
            reason = "a Cortex-M CPU"
        elif has(_NO_MMU):
            reason = "a CPU without an MMU"
        elif not has(_V7) and not has(_V8):
            reason = "a CPU older than ARMv7"
        elif self._level >= 2 if self._is_64bit else self._mode in (_HYP, _MONITOR):
            reason = f"code at EL{self._level}" if self._is_64bit else "code in hypervisor or monitor mode"
        elif has(_EL3) and not self._u64("scr_el3") & 1:
            reason = "the secure state"
        elif has(_EL2) and self._u64("hcr_el2") & _AT_EL2:
            reason = "a kernel that runs at EL2"
        elif has(_EL2) and self._u64("hcr_el2") & _STAGE_2:
            reason = "a guest that runs under a hypervisor of its own"
        if reason:
            raise ReplayError(f"pry last-write does not support {reason}")

    def _kernel_is_64bit(self, features: int) -> bool:
        if not features >> _AARCH64 & 1:
            return False
        if features >> _EL2 & 1:
            return bool(self._u64("hcr_el2") >> 31 & 1)
        if features >> _EL3 & 1:
            return bool(self._u64("scr_el3") >> 10 & 1)
        return True

    @staticmethod
    def at_write(layout: Layout, env: bytes) -> tuple[int, bool]:
        """(address of the code, whether it is in user mode) from the CPU state that hostwatch saved."""
        def field(name: str, size: int) -> int:
            at = layout.registers[name]
            return int.from_bytes(env[at:at + size], "little")

        if field("aarch64", 1):
            return field("pc", 8), not field("pstate", 4) >> 2 & 3
        return field("r15", 4), field("cpsr", 4) & 31 == _USER

    @staticmethod
    def code_kind(layout: Layout, env: bytes) -> str:
        """What an ELF file marks code of the kind with that ran in this CPU state."""
        at = layout.registers
        return "$x" if env[at["aarch64"]] else "$t" if env[at["thumb"]] else "$a"

    def for_gdb(self) -> dict[str, Any]:
        """What the script in GDB cannot see for itself, or would see wrongly."""
        found: dict[str, Any] = {"architecture": "aarch64" if self._stub_is_64bit else "arm", "user": self.user}
        if self._is_64bit:
            found["kernel_bits"] = 64 - (self.regime.tcr >> 16 & 63)  # width of a kernel address
        elif self._stub_is_64bit:  # a 32-bit program under a 64-bit kernel: the 64-bit registers in GDB are old ones
            names = [*(f"r{index}" for index in range(13)), "sp", "lr", "pc"]
            found |= {"registers": dict(zip(names, self._registers_32bit())), "thumb": bool(self._u8("thumb"))}
        return found

    def _registers_32bit(self) -> list[int]:
        return [self._bytes("r15", index - 15, 4) for index in range(16)]

    # -- Linux --------------------------------------------------------------------------------------

    def _tasks(self, symbols: GuestSymbols, context: dict[str, Any]) -> Tasks | None:
        if "types" not in context or not (self._located or symbols.runs_on(self)):
            return None
        return Tasks(symbols.address, self._virtual, context["types"], 8 if self.regime.aarch64 else 4)

    def task(self, symbols: GuestSymbols, context: dict[str, Any]) -> dict[str, Any] | None:
        """The task that runs. `context` is what GDB said about this stop."""
        tasks, claimed = self._tasks(symbols, context), None
        if tasks is None:
            return None
        if self.regime.aarch64:
            stack = self._u64("xregs", 31) if self._is_64bit and not self.user else self._u64("sp_el", 1)
            if not self.user and armwalk.is_kernel(self.regime, self._u64("sp_el", 0)):
                claimed = self._u64("sp_el", 0)
        else:
            stack = self._registers_32bit()[13] if self._mode == _SUPERVISOR else self._u32("banked_r13", 1)
        return tasks.running(stack, claimed)

    def task_argument(self, symbols: GuestSymbols, context: dict[str, Any]) -> str | None:
        """`task=` for the plugin."""
        tasks = self._tasks(symbols, context)
        return tasks.for_plugin(self.translate) if tasks else None

    # -- instructions -------------------------------------------------------------------------------

    @staticmethod
    def is_silent(code: int, isa: int) -> bool:
        """An instruction that QEMU carries out with memset or memmove on its own memory?"""
        if isa != A64:
            return False
        if code & 0xFFFFFFE0 in (0xD50B7420, 0xD50B7480) or code & 0xFFFFFC00 == 0xD9200000:  # dc zva, dc gzva, stzgm
            return True
        kind = code >> 21  # SET*, SETG*, CPYF* and CPY*: each a prologue, a main part and an epilogue
        return code >> 10 & 3 == 1 and (kind in (0xCE, 0xEE) and code >> 14 & 3 != 3
                                        or kind in (0xC8, 0xCA, 0xCC, 0xE8, 0xEA, 0xEC))

    def silent_store(self, code: int, env: bytes) -> tuple[int, int] | None:
        """(address, size) of what such an instruction is writing: at most a page at a time. QEMU brings the
        registers in `env` up to date before each step. None for other instructions."""
        if not env[self._at["aarch64"]]:
            return None
        start = self._at["xregs"]
        return self._extent(code, lambda n: int.from_bytes(env[start + 8 * n:start + 8 * n + 8], "little"), False)

    def silent_block(self, code: int, registers: dict[str, int | None]) -> tuple[int, int] | None:
        """The same for the whole instruction, from the registers before it."""
        return self._extent(code, lambda n: registers.get("sp" if n == 31 else f"x{n}") or 0, True)

    def _extent(self, code: int, x: Callable[[int], int], whole: bool) -> tuple[int, int] | None:
        if not self.is_silent(code, A64):
            return None
        target, kind = code & 31, code >> 21
        if code & 0xFFFFFFE0 in (0xD50B7420, 0xD50B7480):
            return (0 if target == 31 else x(target)) & -self._zero_block, self._zero_block
        if code & 0xFFFFFC00 == 0xD9200000:
            return x(code >> 5 & 31) & -self._zero_block, self._zero_block
        to, left = x(target), x(code >> 5 & 31)
        copy = kind & 6 != 6
        stage = kind >> 1 & 3 if copy else code >> 14 & 3
        ends = [to, x(code >> 16 & 31)] if copy else [to]  # the target, and the source of a copy
        backwards = False
        if stage == 0:
            if kind & 0x20 and copy:  # CPYP turns round when the target overlaps the rest of the source
                low = (1 << 56) - 1
                backwards = ends[1] & low < to & low < ends[1] + left & low
        elif left >> 63:  # the registers point to the end, and the size counts up to zero
            left = (1 << 64) - left
            ends = [end - left for end in ends]
        elif kind & 0x20 and copy:
            backwards = True
        else:
            return None
        if not left:
            return None
        done, enough = 0, (left, PAGE, 1)[stage]
        while True:  # QEMU stays inside one page of the target and of the source
            rest = left - done
            done += min(rest, *((end + rest - 1) % PAGE + 1 if backwards else PAGE - (end + done) % PAGE for end in ends))
            if not whole or left - done < enough or left >> 32:
                break
        start = ends[0] + left - done if backwards else ends[0]
        return start & (1 << 64) - 1, done

    @staticmethod
    def may_store_old(code: int, isa: int) -> bool:
        """A compare-and-swap or store-exclusive? When it fails, QEMU stores the old value again. A CPU does not."""
        if isa == A64:
            return (code & 0x3FA07C00 == 0x08A07C00 or code & 0xBFA07C00 == 0x08207C00  # cas, casp
                    or code & 0x3FE07C00 == 0x08007C00 or code & 0xBFE00000 == 0x88200000)  # stxr, stxp
        if isa == A32:
            return code & 0x0F900EF0 == 0x01800E90
        first, second = code & 0xFFF0, code >> 20 & 15
        return isa == T32 and (first == 0xE840 or first == 0xE8C0 and second in (4, 5, 7, 12, 13, 14, 15))

    @staticmethod
    def has_failed(code: int, isa: int, before: dict[str, int | None], after: dict[str, int | None]) -> bool | None:
        """Did that instruction fail, judging by the registers around it? None if they do not tell."""
        status = code >> 16 & 31
        if isa in (A32, T32):
            number = code >> 12 & 15 if isa == A32 else code >> 24 & 15 if code & 0xFFF0 == 0xE840 else code >> 16 & 15
            return after["lr" if number == 14 else f"r{number}"] == 1
        if status == 31:
            return None
        if not code & 1 << 23 and (not code & 1 << 21 or code >> 31):  # store-exclusive: a status register
            return after[f"x{status}"] == 1
        pair = not code & 1 << 23
        size = (32 << (code >> 30 & 1)) if pair else 8 << (code >> 30)
        names = [f"x{status}", f"x{status + 1}"] if pair else [f"x{status}"]
        if None in (before.get(name) for name in names) or None in (after.get(name) for name in names):
            return None
        # The register had the expected value and now has the one from memory.
        return any((before[name] ^ after[name]) & (1 << size) - 1 for name in names)  # type: ignore[operator]

    # -- addresses ----------------------------------------------------------------------------------

    @staticmethod
    def entry_windows(vaddr: int) -> None:
        """Page size and table size are only known when the guest has stopped, and a small table can start
        anywhere in a page. So nothing can be said about the entry's place before."""
        return None

    def is_private(self, vaddr: int) -> bool:
        """Does `vaddr` mean something else in every process?"""
        return not vaddr >> 55 & 1 if self.regime.aarch64 else vaddr < self._kernel_start

    def canonical(self, vaddr: int) -> int:
        """Without a tag in the top byte, which the CPU ignores in a pointer."""
        return armwalk.canonical(self.regime, vaddr)

    def space(self, vaddr: int) -> str:
        """The page tables that `vaddr` belongs to."""
        if self.is_private(vaddr) or not self.regime.aarch64 and not self.regime.tcr >> 31 & 1:
            return f"TTBR0 {self.regime.ttbr0:#x}"
        return f"TTBR1 {self.regime.ttbr1:#x}"

    def _ram(self, paddr: int, size: int) -> bytes:
        if self._replay.host_address(paddr) is None:
            raise armwalk.NotRam
        return self._replay.physical(paddr, size)

    def lacks_tables(self, vaddr: int) -> bool:
        """Does `vaddr` belong to a process, while the tables of none are loaded? A table inside the kernel's image,
        whatever its name, is what Linux loads instead."""
        table = self.regime.ttbr0 & _TABLE
        return self.is_private(vaddr) and bool(self.regime.tcr & _EPD0 or any(table in part for part in self._image))

    def find_tables(self, context: dict[str, Any]) -> None:
        """With software PAN the kernel puts the tables of a process away while it works for it. It keeps them in the
        task's `thread_info`. `context` is what GDB said about this stop."""
        task, types = context["task"], context.get("types", {})
        places = types.get("task_struct.thread_info"), types.get("thread_info.ttbr0")
        if task and None not in places:
            kept = int.from_bytes(self._virtual(task["task"] + sum(places), 8) or b"", "little")  # type: ignore[arg-type]
            if kept:
                self.regime = dataclasses.replace(self.regime, ttbr0=kept)

    def _walk(self, vaddr: int) -> armwalk.Walk:
        if self.lacks_tables(vaddr):
            raise ReplayError("no process's page tables are loaded at this point, so user addresses mean nothing here: a "
                              "kernel thread runs, or the kernel has put the tables away while it works (software "
                              "PAN). Choose an end point in user mode")
        try:
            return armwalk.walk(self.regime, vaddr, self._ram)
        except armwalk.Unsupported as exc:
            raise ReplayError(f"pry last-write does not support {exc}") from exc

    def translate(self, vaddr: int) -> int | None:
        """Physical address behind `vaddr`, for the kernel or the process that runs, whoever may use it."""
        found = self._walk(vaddr)
        if found.paddr is None and self._has_copies and found.level == 2 and found.entry is not None:
            # 32-bit Linux clears the entry of a page that was not used lately, to notice when it is used again. What
            # the entry was stands in the kernel's own copy, 2 KiB below.
            copy = self._physical(found.entry - 2048, 4) if found.entry & 2048 else None
            entry = int.from_bytes(copy, "little") if copy else 0
            if entry & 0x801 == 1:  # L_PTE_PRESENT, not L_PTE_NONE
                return entry & 0xFFFFF000 | vaddr & 0xFFF
        return found.paddr

    def table_entry(self, vaddr: int) -> tuple[int, int, int]:
        """(level, physical address, size) of the entry that maps `vaddr` now, or that says it is not mapped."""
        found = self._walk(self.canonical(vaddr))
        if found.entry is None:
            raise ReplayError(f"no page-table entry belongs to {vaddr:#x}: it is not a valid address, or the MMU is off")
        return found.level, found.entry, 8 if self.regime.aarch64 or self.regime.tcr >> 31 & 1 else 4

    # -- the kernel ---------------------------------------------------------------------------------

    def find_kernel(self, elf: Elf, mark: int, expected: bytes) -> int | None:
        """How far the kernel in `elf` was moved, or None. `expected` is what it has at address `mark`."""
        original = self.regime
        tables = [elf.symbol(name) for name in ("swapper_pg_dir", "tramp_pg_dir", "init_pg_dir")]
        for table in tables if original.aarch64 else ():
            for skew in (0, _SKEW):
                if table is None:
                    continue
                # TTBR1 holds one of these tables, which gives away where the image is in memory. This works in
                # user mode too, where page-table isolation leaves only a small table loaded.
                shift = (original.ttbr1 & _TABLE) - skew - table
                if self._physical(mark + shift, len(expected)) != expected:
                    continue
                offset = elf.symbol("kimage_voffset")  # what the kernel itself takes for virtual minus physical
                found = self._physical(offset + shift, 8) if offset is not None else None
                slide = int.from_bytes(found, "little") + shift & (1 << 64) - 1 if found else 0
                self._use_full_tables(elf, shift, skew)
                if self._virtual(mark + slide, len(expected)) == expected:
                    self._located = True
                    return slide
                self.regime, self._image = original, []
        if self._virtual(mark, len(expected)) != expected:
            return None
        if not original.aarch64:
            start = elf.symbol("_text")
            if start is not None:
                self._kernel_start = (start & 0xF0000000) - 0x1000000  # modules come right before the direct map
            linux, long_entries = elf.symbol("init_task") is not None, original.tcr >> 31 & 1
            self._has_copies = linux and not long_entries
            if linux and long_entries and original.tcr & _EPD0:
                # The kernel keeps itself out of user memory by not walking TTBR0, but the table is still there. So do
                # as the kernel does when it needs that memory (`uaccess_enable`).
                self.regime = dataclasses.replace(original, tcr=original.tcr & ~(_EPD0 | _A1 | 7))
        self._located = True
        return 0

    def _use_full_tables(self, elf: Elf, shift: int, skew: int) -> None:
        """For kernel addresses take the kernel's own tables, whichever are loaded."""
        old, full = self.regime, elf.symbol("swapper_pg_dir")
        if full is not None:
            self.regime = dataclasses.replace(old, ttbr1=full + shift + skew)
        borders = [elf.symbol(name) for name in ("_text", "__init_begin", "__init_end", "_end")]
        if None not in borders:  # what lies in the middle is only needed to boot, and then used for anything
            start, freed, kept, end = (border + shift for border in borders)  # type: ignore[operator]
            self._image = [range(start, freed), range(kept, end)]

    def _physical(self, paddr: int, size: int) -> bytes | None:
        try:
            return self._ram(paddr, size) if paddr >= 0 else None
        except (armwalk.NotRam, ReplayError):
            return None

    def _virtual(self, vaddr: int, size: int) -> bytes | None:
        data = b""
        while len(data) < size:
            here = vaddr + len(data)
            paddr = self.translate(here)
            part = None if paddr is None else self._physical(paddr, min(size - len(data), PAGE - here % PAGE))
            if part is None:
                return None
            data += part
        return data
