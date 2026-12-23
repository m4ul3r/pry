"""The guest's own names: a symbol file proven to belong to the guest, and GDB's view of one stop."""
from __future__ import annotations

import json
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

from ..transport import BridgeError
from .cleanup import Workdir
from .elf import Elf
from .session import Replay, ReplayError

_GUEST_SCRIPT = Path(__file__).with_name("guest.py")
_X86_64_IMAGE = 0xFFFFFFFF80000000  # where Linux maps physical address 0 of its image (__START_KERNEL_map)
GDB_SECONDS = 900  # it may have to read hundreds of megabytes of debug information on a busy host


class GuestSymbols:
    """Symbols checked against guest memory. `reason` says why there are none."""

    def __init__(self, elf: Elf | None, slide: int, reason: str | None) -> None:
        self.elf = elf
        self.slide = slide
        self.reason = reason

    @classmethod
    def match(cls, path: Path | None, replay: Replay) -> GuestSymbols:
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
        for slide in cls._slides(elf, replay):
            if cls._read(replay, mark + slide, len(expected)) == expected:
                return cls(elf, slide, None)
        return cls(None, 0, f"{path} is not the kernel running in the guest at the end point")

    @staticmethod
    def _read(replay: Replay, vaddr: int, size: int) -> bytes | None:
        data = b""
        while len(data) < size:
            here = vaddr + len(data)
            paddr = replay.translate(here)
            if paddr is None and here >= _X86_64_IMAGE:
                paddr = here - _X86_64_IMAGE  # page-table isolation hides the kernel from user mode
            if paddr is None:
                return None
            try:
                data += replay.physical(paddr, min(size - len(data), 0x1000 - (here & 0xFFF)))
            except ReplayError:
                return None
        return data

    @classmethod
    def _slides(cls, elf: Elf, replay: Replay) -> list[int]:
        """0, then the KASLR slide that the divide-error handler in the IDT gives away."""
        slides = [0]
        gate = cls._read(replay, replay.registers()["idt"], 16)
        if gate:
            low, _, _, _, middle, high, _ = struct.unpack("<HHBBHII", gate)
            handler = low | middle << 16 | high << 32
            for name in ("asm_exc_divide_error", "divide_error"):
                link = elf.symbol(name)
                if link and (handler - link) % 0x1000 == 0:
                    slides.append(handler - link)
        return slides

    def name(self, pc: int) -> str | None:
        """`function+offset`, or None when the address is not in this kernel's code."""
        found = self.elf.function_at(pc - self.slide) if self.elf else None
        return f"{found[0]}+{found[1]:#x}" if found else None

    def original(self, pc: int, size: int) -> bytes | None:
        return self.elf.read(pc - self.slide, size) if self.elf and self.elf.is_code(pc - self.slide) else None

    def ask(self, work: Workdir, *, pcs: list[int] = (), server: Path | None = None, at: int | None = None) -> dict[str, Any]:
        """Source places for `pcs`, and from the stopped QEMU behind `server` the context of its instruction.
        `at` names another instruction to disassemble there."""
        elf = self.elf
        percpu = next((s for s in elf.sections if s.name == ".data..percpu"), None) if elf else None
        request = {
            "symbols": str(elf.path) if elf else None, "slide": self.slide, "pcs": list(pcs), "at": at,
            "server": str(server) if server else None,
            "code": [(s.addr + self.slide, s.addr + s.size + self.slide)
                     for s in elf.sections if s.addr and s.flags & 4] if elf else [],
            "linux": bool(elf and elf.symbol("init_task")),
            # `symbol-file -o` moved the per-CPU section too; only an in-image one really moves.
            "percpu_bias": self.slide if percpu and not percpu.addr else 0,
            "out": str(work.path / "guest.answer.json"),
        }
        path = work.path / "guest.request.json"
        path.write_text(json.dumps(request), encoding="utf-8")
        gdb = shutil.which("gdb") or shutil.which("gdb-multiarch")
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
            raise ReplayError(f"GDB could not read the guest: {(done.stderr or done.stdout).strip()[-400:]}") from exc
