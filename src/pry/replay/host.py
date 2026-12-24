"""Host side of a replay: watch QEMU's own memory, and name the QEMU code that wrote to it."""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any

from . import native
from .cleanup import Workdir
from .elf import Elf
from .layouts import Layout
from .session import ReplayError

# QEMU functions that say what kind of write this was. The innermost match decides. They are visible without
# QEMU's debug symbols too: every page walk goes through one of the exported ones.
_KINDS = {
    **dict.fromkeys(("do_interrupt_all", "do_interrupt_x86_hardirq", "x86_cpu_do_interrupt",
                     "x86_cpu_exec_interrupt", "do_interrupt64", "do_interrupt_protected"), "interrupt"),
    **dict.fromkeys(("x86_cpu_tlb_fill", "mmu_translate", "get_physical_address",
                     "arm_cpu_tlb_fill", "get_phys_addr", "get_phys_addr_with_space_nogpc"), "page-walk"),
    "do_smm_enter": "smm",
    # The device side of memory accesses. Under an I/O instruction these sit above guest code.
    **dict.fromkeys(("memory_region_dispatch_write", "memory_region_dispatch_read", "address_space_write",
                     "address_space_rw", "address_space_unmap", "dma_blk_cb", "timerlist_run_timers", "aio_bh_poll", "aio_dispatch"), "device"),
}


# System calls that hostwatch reports (x86-64 numbers).
_CALLS = {0: "read", 9: "mmap", 11: "munmap", 16: "ioctl", 17: "pread64", 19: "readv", 25: "mremap",
          28: "madvise", 45: "recvfrom", 47: "recvmsg", 206: "io_setup", 209: "io_submit", 295: "preadv",
          299: "recvmmsg", 310: "process_vm_readv", 318: "getrandom", 327: "preadv2", 425: "io_uring_setup",
          426: "io_uring_enter", 427: "io_uring_register"}


class HostNames:
    """Names for addresses in a live QEMU process."""

    def __init__(self, pid: int) -> None:
        self._maps: list[tuple[int, int, int, bool, str]] = []
        for line in Path(f"/proc/{pid}/maps").read_text(encoding="utf-8").splitlines():
            span, mode, offset, _, _, *path = line.split(maxsplit=5)
            start, end = (int(x, 16) for x in span.split("-"))
            self._maps.append((start, end, int(offset, 16), "x" in mode, path[0] if path else ""))
        self._files: dict[str, Elf | None] = {}

    def _elf(self, path: str) -> Elf | None:
        if path not in self._files:
            self._files[path] = None
            with contextlib.suppress(OSError, ValueError):
                elf = Elf(path)
                build = elf.build_id or ""
                for root in filter(None, (os.environ.get("PRY_DEBUG_DIR"), "/usr/lib/debug")):
                    debug = Path(root) / ".build-id" / build[:2] / f"{build[2:]}.debug"
                    if debug.exists():
                        elf = Elf(debug)
                        break
                self._files[path] = elf
        return self._files[path]

    def is_translated_code(self, addr: int) -> bool:
        """Is `addr` in QEMU's code buffer, which holds translated guest instructions?"""
        return any(start <= addr < end and code and not path.startswith("/usr") and not path.startswith("[")
                   for start, end, _, code, path in self._maps if start <= addr < end)

    def in_library(self, addr: int) -> bool:
        return any(start <= addr < end and ".so" in Path(path).name for start, end, _, _, path in self._maps)

    def name(self, addr: int) -> str:
        for start, end, offset, _, path in self._maps:
            if start <= addr < end:
                if self.is_translated_code(addr):
                    return "guest code"
                base = min((s - o for s, _, o, _, p in self._maps if p == path), default=start - offset)
                elf = self._elf(path) if path.startswith("/") else None
                found = elf.function_at(addr - base) if elf else None
                file = Path(path).name if path else "anonymous memory"
                return f"{found[0]}+{found[1]:#x}" if found else f"{file}+{addr - base:#x}"
        return hex(addr)


@dataclass(frozen=True)
class HostWrite:
    """One write to the watched bytes, seen from outside the guest."""

    raw: dict[str, Any]
    names: HostNames
    before: bytes  # the watched bytes before this write

    @property
    def by_host_kernel(self) -> bool:
        """A system call filled the bytes, beside the running guest."""
        return self.raw["kind"] == "syscall"

    @property
    def icount(self) -> int:
        """Instructions executed when it was made. For a system call: when the block that ran beside it ends."""
        if self.by_host_kernel:
            first, count, _, _ = self.raw["block"]
            return first + count
        return int(self.raw["icount"])

    @property
    def data(self) -> bytes:
        return bytes.fromhex(self.raw["data"])

    @property
    def by_guest_code(self) -> bool:
        return "guest code" in self.calls

    @property
    def between(self) -> bool:
        """Made between two counted instructions: by an interrupt, a device on its own, or an instruction
        that raised an exception, which is alone in a block that is not counted. `icount` is then the
        number of the instruction that follows."""
        return not self.by_guest_code or self.kind != "device" and not self.raw["block"][2]

    @property
    def by_instruction(self) -> bool:
        """Made by a counted instruction, or by QEMU's page walk for it."""
        return not self.between and self.kind != "device"

    @property
    def moment(self) -> tuple[int, int]:
        """(n, 1) is during instruction n, (n, 0) between n - 1 and n."""
        if self.between:
            return self.icount, 0
        first, _, _, begun = self.raw["block"]
        return first + begun - 1, 1

    @property
    def env(self) -> bytes:
        """The start of QEMU's CPU state at that moment."""
        return bytes.fromhex(self.raw["env"])

    @property
    def code(self) -> int:
        """The first four bytes of the guest instruction that ran, or that ran last."""
        return int(self.raw["code"])

    def exact(self, pc: int) -> int:
        """`pc` from the CPU state, which has only the page right while guest code runs, made exact."""
        return pc & ~0xFFF | self.raw["offset"] if self.by_guest_code else pc

    @property
    def functions(self) -> list[str]:
        """`calls` without offsets and compiler suffixes."""
        return [call.split("+")[0].split(".")[0] for call in self.calls]

    @property
    def for_interrupt(self) -> bool:
        """Part of delivering an interrupt or exception, be it a page walk for that."""
        return any(_KINDS.get(function) == "interrupt" for function in self.functions)

    @property
    def for_fetch(self) -> bool:
        """A page walk to get at the next instruction, not at the data of the current one."""
        return self.kind == "page-walk" and not self.for_interrupt and (
            not self.by_guest_code or "helper_lookup_tb_ptr" in self.functions)

    @cached_property
    def calls(self) -> list[str]:
        """The QEMU call chain, innermost first."""
        if self.raw["kind"] != "store":
            name = _CALLS.get(self.raw["nr"], f"system call {self.raw['nr']}")
            return [f"{name} from {self.raw['fd']}" if self.raw["fd"] else name]
        chain = [self.raw["rip"], *self.raw["frames"]]
        first = self.names.name(chain[0])
        if not first.startswith("guest code") and self.raw["top"] not in chain:
            # In a leaf like memcpy the caller is only on top of the stack.
            caller = self.names.name(self.raw["top"])
            if caller == "guest code":
                # QEMU's code for `dc zva` ends with a jump into memset, so its own frame is gone.
                known = not self.raw["frames"] and self.names.in_library(chain[0])
            else:
                known = "+" in caller and not caller.startswith(("anonymous", "0x"))
            if known:
                chain.insert(1, self.raw["top"])
        return [self.names.name(addr) for addr in chain]

    @property
    def kind(self) -> str:
        """`instruction`, `interrupt`, `page-walk`, `smm`, `device`, or `opaque`."""
        if self.raw["kind"] == "opaque":
            return "opaque"
        if self.by_host_kernel:
            return "device"
        for function in self.functions:
            if function in _KINDS:
                return _KINDS[function]
            if function.startswith("guest code"):
                return "instruction"  # QEMU's own store routine, called by the translated instruction
        return "device"


class HostWatch:
    """The host's view of every write to some bytes of guest RAM, from the plugin's `from=` until QEMU exits.

    It attaches to a replay that is still paused before its first instruction."""

    def __init__(self, work: Workdir, layout: Layout, ranges: dict[int, tuple[int, int]]) -> None:
        """`ranges`: physical address -> (address in the QEMU process, size)."""
        info = json.loads((work.path / "info.json").read_text(encoding="utf-8"))
        self.addresses = {paddr: host for paddr, (host, _) in ranges.items()}
        self._pid = info["pid"]
        self._out = work.path / "writes.json"
        self._out.unlink(missing_ok=True)
        self._process = subprocess.Popen(
            [str(native.watcher(work)), str(self._pid), str(self._out),
             layout.watcher_argument(info["cpu"], info["timers"], info["block"], info["filter"]),
             *(f"{host:x}:{size}" for host, size in ranges.values())],
            stderr=subprocess.PIPE, text=True, env=work.environment,
        )
        deadline = time.monotonic() + 60
        while not (self._out.exists() and b"\n" in self._out.read_bytes()):
            if self._process.poll() is not None:
                raise ReplayError(f"cannot watch QEMU's memory: {self.failure()}")
            if time.monotonic() > deadline:
                raise ReplayError("cannot watch QEMU's memory: the watcher did not start")
            time.sleep(0.01)

    @cached_property
    def _names(self) -> HostNames:
        return HostNames(self._pid)

    def _lines(self) -> list[dict[str, Any]]:
        """What the watcher wrote so far. Only complete while the guest is stopped."""
        return [json.loads(line) for line in self._out.read_text(encoding="utf-8").splitlines()]

    @property
    def initial(self) -> bytes:
        """The bytes when the watchpoints were set."""
        for line in self._lines():
            if "armed" in line:
                return bytes.fromhex(line["data"])
        raise ReplayError("the host watchpoints were never set")

    def writes(self) -> list[HostWrite]:
        """Every write since the watchpoints were set, in order."""
        found: list[HostWrite] = []
        data = None
        for line in self._lines():
            if data is not None and line.get("kind") in ("store", "syscall"):
                found.append(HostWrite(line, self._names, data))
            if "armed" in line or data is not None and "data" in line:
                data = bytes.fromhex(line["data"])
        return found

    def unfollowed(self) -> list[str]:
        """System calls since the start that can fill guest RAM in ways nobody here follows."""
        return [_CALLS.get(line["nr"], f"system call {line['nr']}") for line in self._lines()
                if line.get("kind") == "opaque"]

    def failure(self) -> str | None:
        """Why the watcher ended before QEMU did, which also ends QEMU. None if it still runs."""
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._process.wait(1)  # QEMU dies a moment before the watcher has exited
        if self._process.returncode in (None, 0):
            return None
        assert self._process.stderr is not None
        return self._process.stderr.read().strip() or f"the watcher ended with status {self._process.returncode}"
