"""One replay of a recording: start it with `qmu replay`, stop it at exact instruction counts."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..transport import BridgeError
from .cleanup import Workdir

# A loaded host replays slowly, so only a replay that executes nothing at all for this long is stuck.
STALL_SECONDS = 300.0
QUIT_SECONDS = 60.0
RECORDING_VERSION = 1


class ReplayError(BridgeError):
    """The replay cannot support an answer; the message says why."""


@dataclass(frozen=True, slots=True)
class Recording:
    path: Path
    meta: dict[str, Any]

    @classmethod
    def load(cls, path: Path) -> Recording:
        try:
            meta = json.loads((path / "recording.json").read_text(encoding="utf-8"))
            version, state = meta["version"], meta["state"]
        except FileNotFoundError as exc:
            raise BridgeError(f"{path} is not a recording made by `qmu record`: no recording.json") from exc
        except (ValueError, KeyError, TypeError) as exc:
            raise BridgeError(f"{path}/recording.json is not usable: {exc!r}") from exc
        if version != RECORDING_VERSION:
            raise BridgeError(f"{path} has format version {version}; this pry reads version {RECORDING_VERSION}")
        if state == "recording":
            raise BridgeError(f"{path} is still being recorded; finish it first: qmu record stop {path}")
        if state != "complete":
            raise BridgeError(f"{path} cannot be replayed: qmu says that it is {state}")
        return cls(path.resolve(), meta)

    @property
    def argv(self) -> list[str]:
        return list(self.meta["argv"])

    @property
    def final_icount(self) -> int:
        return int(self.meta["final_icount"])

    @property
    def end_icount(self) -> int:
        """The last instruction count every replay reaches.

        A guest that powers off or resets runs on until QEMU's main thread stops it, so the last few
        recorded instructions may or may not run again.
        """
        return int(self.meta["ended"]["icount"])

    @property
    def vmlinux(self) -> Path | None:
        entry = self.meta.get("vmlinux")
        return Path(entry["path"]) if entry else None

    def fingerprint(self, plugin: Path) -> str:
        """Changes when the recording, the QEMU binary or the plugin does. `qmu replay` checks the guest's
        kernel and disks itself, against the hashes in recording.json."""
        digest = hashlib.sha256()
        files = [self.path / name for name in ("recording.json", "rr.bin", "serial.log")]
        for path in (*files, Path(self.argv[0]), plugin):
            part = hashlib.sha256()
            try:
                with path.open("rb") as handle:
                    while chunk := handle.read(1 << 20):
                        part.update(chunk)
            except OSError as exc:
                raise BridgeError(f"cannot read {path}: {exc.strerror}") from exc
            digest.update(part.digest())
        return digest.hexdigest()

    @property
    def console(self) -> bytes:
        return (self.path / "serial.log").read_bytes()


def qmu_binary() -> str:
    found = os.environ.get("PRY_QMU") or shutil.which("qmu")
    if not found:
        raise BridgeError("qmu is needed to replay a recording, but it is not on PATH. Install a version that "
                          "has `qmu record`, or set PRY_QMU to one")
    return found


class Replay:
    """A replay paused at instruction 0. Everything after that goes through its own QMP socket."""

    def __init__(self, recording: Recording, name: str, work: Workdir, plugin: str) -> None:
        self.recording = recording
        self._qmp_path = work.path / "qmp"
        self._events: list[dict[str, Any]] = []
        self._socket: socket.socket | None = None
        self._buffer = b""
        qmu = qmu_binary()
        work.expect_vm(name)
        started = subprocess.run(
            [qmu, "replay", str(recording.path), "--stop-at", "0", "--name", name, "--format", "json",
             "--", "-plugin", plugin, "-qmp", f"unix:{self._qmp_path},server,wait=off"],
            capture_output=True, text=True, env=work.environment,
        )
        try:
            self.info = json.loads(started.stdout)
        except ValueError:
            self.info = {"ok": False, "error": (started.stderr or started.stdout).strip()[-600:]}
        if not self.info.get("ok"):
            error = str(self.info.get("error"))
            if "invalid choice: 'replay'" in error:
                raise BridgeError(f"{qmu} is too old: it cannot replay a recording. Update qmu, or set PRY_QMU to a "
                                  "version that has `qmu record`")
            raise ReplayError(f"qmu will not replay this recording: {error}")
        self.pid = int(self.info["pid"])

    def __enter__(self) -> Replay:
        self._connect()
        return self

    def __exit__(self, failure: type[BaseException] | None, *_: object) -> None:
        if failure is None:  # otherwise the query ends here, and `Workdir` ends QEMU
            self._quit()
        if self._socket is not None:
            self._socket.close()

    def _quit(self) -> None:
        """End QEMU in good order, so that the plugin finishes its log."""
        with contextlib.suppress(ReplayError, OSError):  # it may hang up before it answers
            self.command("quit")
        deadline = time.monotonic() + QUIT_SECONDS
        while self._runs():
            if time.monotonic() > deadline:
                raise ReplayError(f"QEMU did not exit within {QUIT_SECONDS:g} s")
            time.sleep(0.02)

    def _runs(self) -> bool:
        """A process that has exited has no command line, also while nobody has collected its status."""
        try:
            return bool(Path(f"/proc/{self.pid}/cmdline").read_bytes())
        except OSError:
            return False

    def gdb_server(self) -> Path:
        """Open a socket for GDB, now that the guest has stopped. `qmu replay --gdb` would open a port for the
        whole replay, and QEMU stops the VM as soon as anybody connects to that."""
        path = self._qmp_path.with_name("gdb")
        answer = self.monitor(f"gdbserver unix:{path},server=on,wait=off")
        if not path.exists():
            raise ReplayError(f"QEMU opened no socket for GDB: {answer}")
        return path

    def _connect(self) -> None:
        self._socket = socket.socket(socket.AF_UNIX)
        self._socket.settimeout(STALL_SECONDS)
        self._socket.connect(str(self._qmp_path))
        self._receive()
        self.command("qmp_capabilities")

    def _receive(self) -> dict[str, Any]:
        assert self._socket is not None
        while b"\n" not in self._buffer:
            chunk = self._socket.recv(65536)
            if not chunk:
                raise ReplayError(f"QEMU exited during the replay{self._last_words()}")
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        return json.loads(line)

    def _last_words(self) -> str:
        with contextlib.suppress(OSError, TypeError):
            text = Path(self.info["qemu_log"]).read_text(encoding="utf-8", errors="replace").strip()
            if text:
                return f": {text[-400:]}"
        return ""

    def command(self, name: str, **arguments: Any) -> Any:
        assert self._socket is not None
        self._socket.sendall(json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n")
        try:
            while True:
                message = self._receive()
                if "event" in message:
                    self._events.append(message)
                elif "error" in message:
                    raise ReplayError(f"QEMU refused {name}: {message['error'].get('desc')}")
                else:
                    return message["return"]
        except TimeoutError as exc:
            raise ReplayError(f"QEMU stopped answering during {name}") from exc

    def monitor(self, line: str) -> str:
        return self.command("human-monitor-command", **{"command-line": line}).replace("\r", "").strip()

    @property
    def icount(self) -> int:
        return int(self.command("query-replay")["icount"])

    def run_to(self, icount: int) -> None:
        """Execute exactly `icount` instructions and stop there. A replay does this once.

        What ran after a stop would no longer be the guest that was recorded: when the VM stops, QEMU throws
        away the packets it holds for a network card, and it can lose an adjustment of its clock.
        """
        if self.icount:
            raise AssertionError("a replay stops only once")
        if not 0 <= icount <= self.recording.final_icount:
            raise ReplayError(f"cannot stop at instruction {icount}: the recording ends at {self.recording.final_icount}")
        if not icount:
            return
        self.command("replay-break", icount=icount)
        self.command("cont")
        self._wait_for_stop()
        status, reached = self.command("query-status")["status"], self.icount
        if reached != icount:
            raise ReplayError(f"the replay stopped at instruction {reached}, not at {icount} (QEMU is {status}; "
                              f"events: {', '.join(event['event'] for event in self._events)})")

    def _wait_for_stop(self) -> None:
        assert self._socket is not None
        moved, best = time.monotonic(), 0
        self._socket.settimeout(20)
        try:
            # SHUTDOWN is not a stop: the guest runs on for a few instructions after asking for one.
            while not any(e["event"] == "STOP" for e in self._events):
                try:
                    self._events.append(self._receive())
                except TimeoutError:
                    self._socket.settimeout(STALL_SECONDS)
                    count = self.icount
                    self._socket.settimeout(20)
                    if count > best:
                        moved, best = time.monotonic(), count
                    elif time.monotonic() - moved > STALL_SECONDS:
                        raise ReplayError(f"the replay stopped making progress at instruction {count}") from None
        finally:
            self._socket.settimeout(STALL_SECONDS)

    def registers(self) -> dict[str, Any]:
        """`info registers`, and the values of it that the query needs."""
        text = self.monitor("info registers")
        value = {name: int(number, 16) for name, number in
                 re.findall(r"\b(RIP|EIP|RSP|ESP|CR0|CR3|CR4|RFL|EFL)\s*=\s*([0-9a-f]+)", text)}
        table = re.search(r"IDT=\s*([0-9a-f]+)", text)
        base = {name: int(number, 16) for name, number in
                re.findall(r"^(CS|GS)\s*=[0-9a-f]+ ([0-9a-f]+)", text, re.M)}
        level = re.search(r"CPL=(\d)", text)
        return {
            "text": text, "rip": value.get("RIP", value.get("EIP", 0)), "cr3": value["CR3"],
            "cr4": value["CR4"], "idt": int(table[1], 16) if table else 0, "cs_base": base.get("CS", 0),
            "cpl": int(level[1]) if level else 0,
        }

    def physical(self, addr: int, size: int) -> bytes:
        """Guest RAM by physical address; ReplayError when it is not RAM."""
        data = bytearray()
        while len(data) < size:
            count = min(size - len(data), 1024)
            text = self.monitor(f"xp /{count}xb {addr + len(data):#x}")
            chunk = bytes(int(b, 16) for b in re.findall(r"0x([0-9a-f]{2})\b", re.sub(r"^[0-9a-f]+:", "", text, flags=re.M)))
            if len(chunk) != count:
                raise ReplayError(f"physical address {addr:#x} cannot be read: {text[:120]}")
            data += chunk
        return bytes(data)

    def translate(self, vaddr: int) -> int | None:
        """Physical address behind `vaddr` in the address space loaded now."""
        text = self.monitor(f"gva2gpa {vaddr:#x}")
        found = re.search(r"gpa: (0x[0-9a-f]+)", text)
        return int(found[1], 16) if found else None

    def page_table_entry(self, vaddr: int) -> tuple[int, int]:
        """(level, physical address) of the entry that maps `vaddr` now, or that says it is not mapped."""
        registers = self.registers()
        table = registers["cr3"] & 0x000F_FFFF_FFFF_F000
        for level in range(5 if registers["cr4"] & 1 << 12 else 4, 0, -1):
            slot = table + 8 * (vaddr >> 12 + 9 * (level - 1) & 511)
            entry = int.from_bytes(self.physical(slot, 8), "little")
            if level == 1 or not entry & 1 or level < 4 and entry & 0x80:
                return level, slot
            table = entry & 0x000F_FFFF_FFFF_F000
        raise AssertionError("a page walk ends at level 1")

    def ram_block(self, paddr: int) -> tuple[str, int] | None:
        """(RAM block, offset in it) behind a physical address, or None when it is not memory."""
        found = self.host_address(paddr)
        if not found:
            return None
        block, host = found
        return block, host - self.ram_base(block)

    def ram_base(self, block: str) -> int:
        """Address of a RAM block in the QEMU process."""
        base = re.search(rf"^\s*{re.escape(block)}\s.*\s(0x[0-9a-f]+)\s+\w+$", self.monitor("info ramblock"), re.M)
        if not base:
            raise ReplayError(f"QEMU does not list the RAM block {block}")
        return int(base[1], 16)

    def host_address(self, paddr: int) -> tuple[str, int] | None:
        """(RAM block, address in the QEMU process) that backs a physical address now."""
        found = re.search(r"\((.*?)\) is (0x[0-9a-f]+)", self.monitor(f"gpa2hva {paddr:#x}"))
        return (found[1], int(found[2], 16)) if found else None

    def console(self) -> bytes:
        return Path(self.info["serial_log"]).read_bytes()

    def check_console(self, whole: bool = False) -> None:
        """The console so far must be a prefix of the recorded one, or all of it."""
        mine, recorded = self.console(), self.recording.console
        if mine != recorded if whole else not recorded.startswith(mine):
            same = next((i for i, (a, b) in enumerate(zip(mine, recorded)) if a != b), min(len(mine), len(recorded)))
            raise ReplayError(f"the replay differs from the recording: its console diverges at byte {same} "
                              f"({len(mine)} bytes against {len(recorded)})")
