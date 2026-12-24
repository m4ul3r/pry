"""The guest's own names: a symbol file proven to belong to the guest, and GDB's view of one stop."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..transport import BridgeError
from . import arm, x86
from .cleanup import Workdir
from .elf import Elf
from .session import ReplayError

_GUEST_SCRIPT = Path(__file__).with_name("guest.py")
GDB_SECONDS = 900  # it may have to read hundreds of megabytes of debug information on a busy host

Cpu = arm.Cpu | x86.Cpu


class GuestSymbols:
    """Symbols checked against guest memory. `reason` says why there are none."""

    def __init__(self, elf: Elf | None, slide: int, reason: str | None, mark: tuple[int, bytes] = (0, b"")) -> None:
        self.elf = elf
        self.slide = slide
        self.reason = reason
        self._mark = mark

    @classmethod
    def match(cls, path: Path | None, cpu: Cpu) -> GuestSymbols:
        """Find where the stopped guest runs the kernel in `path`, or give no symbols at all."""
        if path is None:
            return cls(None, 0, "the recording names no vmlinux; pass --symbols")
        try:
            elf = Elf(path)
        except (OSError, ValueError) as exc:
            return cls(None, 0, f"cannot read symbols: {exc}")
        mark = elf.symbol("linux_banner")
        if mark is None:  # not Linux: compare the start of its read-only data
            section = next((s for s in elf.sections if s.name in (".rodata", ".text")), None)
            mark = section.addr if section else None
        expected = elf.read(mark, 128) if mark is not None else None
        if not expected:
            return cls(None, 0, f"{path} has nothing to compare with the guest")
        slide = cpu.find_kernel(elf, mark, expected)
        if slide is None:
            return cls(None, 0, f"{path} is not the kernel running in the guest at the end point")
        return cls(elf, slide, None, (mark, expected))

    def runs_on(self, cpu: Cpu) -> bool:
        """Is this the kernel at another stop too? It may not be there yet."""
        return self.elf is not None and cpu.find_kernel(self.elf, *self._mark) == self.slide

    def address(self, name: str) -> int | None:
        """Where the guest has this symbol."""
        link = self.elf.symbol(name) if self.elf else None
        return None if link is None else link + self.slide

    def name(self, pc: int) -> str | None:
        """`function+offset`, or None when the address is not in this kernel's code."""
        found = self.elf.function_at(pc - self.slide) if self.elf else None
        return f"{found[0]}+{found[1]:#x}" if found else None

    def hint(self, address: int) -> str | None:
        """What to say about an address that the kernel's file has, but that means something else in this guest. That
        need not be a mistake: where arm64 kernels are linked, a kernel that was moved keeps its stacks."""
        start, end = (self.elf.symbol(name) for name in ("_text", "_end")) if self.elf else (None, None)
        if start is None or end is None or not start <= address < end or start <= address - self.slide < end:
            return None
        found = self.elf.symbol_at(address)
        if found is None or found[1] and self.elf.is_code(address):  # nobody asks about the middle of a function
            return None
        return (f"{self.elf.path.name} has {found[0]}+{found[1]:#x} at this address, but this kernel runs {self.slide:#x} "
                f"higher (KASLR). If you mean {found[0]}, ask about {address + self.slide:#x}")

    def ask(self, work: Workdir, *, pcs: list[int] = (), at: int | None = None, at_code: tuple[str, int] | None = None,
            server: Path | None = None, cpu: dict[str, Any] | None = None) -> dict[str, Any]:
        """Source places for `pcs`, and from the stopped QEMU behind `server` the context of its instruction.
        `at` names another instruction to disassemble there, and `at_code` its kind and its bytes when GDB may not be
        able to read it. `cpu` is what `Cpu.for_gdb` says."""
        elf = self.elf
        percpu = next((s for s in elf.sections if s.name == ".data..percpu"), None) if elf else None
        request = {
            "symbols": str(elf.path) if elf else None, "slide": self.slide, "pcs": list(pcs), "at": at, "at_code": at_code,
            "server": str(server) if server else None, "cpu": cpu,
            "code": [(s.addr + self.slide, s.addr + s.size + self.slide)
                     for s in elf.sections if s.addr and s.flags & 4] if elf else [],
            "linux": bool(elf and elf.symbol("init_task")),
            # `symbol-file -o` moved the per-CPU section too; only an in-image one really moves.
            "percpu_bias": self.slide if percpu and not percpu.addr else 0,
            "out": str(work.path / "guest.answer.json"),
        }
        path = work.path / "guest.request.json"
        path.write_text(json.dumps(request), encoding="utf-8")
        on_arm = elf.machine != Elf.X86_64 if elf else cpu is not None and cpu["architecture"] in ("aarch64", "arm")
        gdb = shutil.which("gdb-multiarch" if on_arm else "gdb") or shutil.which("gdb" if on_arm else "gdb-multiarch")
        if not gdb:
            raise BridgeError("GDB is needed to describe the guest")
        Path(request["out"]).unlink(missing_ok=True)
        try:
            done = subprocess.run([gdb, "-nx", "-q", "-batch", "-x", str(_GUEST_SCRIPT)], capture_output=True,
                                  text=True, stdin=subprocess.DEVNULL, timeout=GDB_SECONDS,
                                  env={**work.environment, "PRY_REPLAY_REQUEST": str(path)})
        except subprocess.TimeoutExpired as exc:
            raise ReplayError(f"GDB did not finish describing the guest in {GDB_SECONDS} s") from exc
        try:
            return json.loads(Path(request["out"]).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            if on_arm and "Undefined item" in done.stderr:
                raise BridgeError(f"{gdb} cannot debug ARM; install gdb-multiarch") from exc
            raise ReplayError(f"GDB could not read the guest: {(done.stderr or done.stdout).strip()[-400:]}") from exc
