"""Check `pry last-write` against a guest whose last writers are known.

    PRY_QMU=/path/to/qmu uv run python tests/replay_guest/check.py [WORKDIR] [SCENE...]

It builds and records guest.c, asks about every scene, and compares the answer with the label that
the guest puts on the writing instruction. A wrong answer is worse than `unknown`, so both count as
failures, but they are reported apart. pytest asks about a few of the scenes (tests/test_last_write.py).
"""
from __future__ import annotations

import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from pry.replay import lastwrite
from pry.replay.elf import Elf
from pry.replay.layouts import LAYOUTS
from pry.replay.session import qmu_binary
from pry.transport import BridgeError

DIRECT, VM_BASE = 0xFFFF888000000000, 0xFFFFC90000000000


def missing() -> str | None:
    """What a real replay needs and this machine does not have."""
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        return "needs an x86-64 Linux host"
    for tools in (("gcc",), ("objcopy",), ("pkg-config",), ("gdb", "gdb-multiarch"), ("qemu-system-x86_64",)):
        if not any(map(shutil.which, tools)):
            return f"needs {tools[0]}"
    if subprocess.run(["pkg-config", "--exists", "glib-2.0"]).returncode:
        return "needs the glib-2.0 headers"
    if Elf(shutil.which("qemu-system-x86_64")).build_id not in LAYOUTS:
        return "needs a QEMU build that pry.replay.layouts knows"
    try:
        qmu = qmu_binary()
    except BridgeError as exc:
        return str(exc)
    if subprocess.run([qmu, "replay", "--help"], capture_output=True).returncode:
        return f"needs a qmu with `qmu record`; {qmu} has none"
    return None


def page(n: int) -> int:
    return 0x2000000 + n * 0x1000


def direct(n: int) -> int:
    return DIRECT + page(n)


def mapped(n: int) -> int:
    return VM_BASE + n * 0x1000


def record(workdir: Path) -> Path:
    here, target = Path(__file__).parent, workdir / "recording"
    subprocess.run([here / "build.sh", workdir], check=True)
    subprocess.run([qmu_binary(), "record", "start", target, "--name", "pry-replay-check", "--no-replace", "--harness",
                    "--no-reboot", "--no-kvm", "--cpu", "max", "--cpus", "1", "--memory", "128M", "--cmdline", "",
                    "--kernel", workdir / "guest.elf32", "--vmlinux", workdir / "guest.elf", "--", "-device", "edu"],
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run([qmu_binary(), "record", "stop", target, "--wait", "120"], check=True, stdout=subprocess.DEVNULL)
    return target


def scenes(at: Elf) -> dict[str, tuple[int, int, dict, str, int | None]]:
    """name: (address, length, options, writer, address of the writing instruction if it is known)."""
    s = at.symbol
    phys, pte = {"physical": True}, {"pte": True}
    return {
        "plain": (direct(1), 8, {}, "instruction", s("w_plain")),
        "other mapping": (mapped(2), 8, {}, "instruction", s("w_alias")),
        "other mapping, physical": (page(2), 8, phys, "instruction", s("w_alias")),
        "remapped address": (mapped(3), 8, {}, "instruction", s("w_remap")),
        "same value": (direct(5), 8, {}, "instruction", s("w_silent")),
        "one byte of eight": (direct(6), 8, {}, "instruction", s("w_partial")),
        "second page of a store": (mapped(8), 4, {}, "instruction", s("w_cross")),
        "store across two pages": (mapped(7) + 0xFFC, 8, {}, "instruction", s("w_cross")),
        "rep movsb": (direct(9) + 16, 8, {}, "instruction", s("w_rep")),
        "movdqu": (direct(10) + 12, 8, {}, "instruction", s("w_sse")),
        "vmovdqu": (direct(11) + 0x28, 8, {}, "instruction", s("w_avx")),
        "fxsave": (direct(12) + 0x18, 4, {}, "instruction", s("w_fxsave")),
        "maskmovdqu": (direct(13) + 2, 2, {}, "instruction", s("w_maskmov")),
        "maskmovdqu, masked byte": (direct(13), 1, {}, "nothing", None),
        "failed cmpxchg": (direct(14), 8, {}, "instruction", s("w_cmpxchg")),
        "call": (direct(15) + 0x7F8, 8, {}, "instruction", s("w_call")),
        "trap frame, same value": (direct(16) + 0x7E0, 8, {}, "interrupt", None),
        "interrupt frame, same value": (direct(17) + 0x7E0, 8, {}, "interrupt", None),
        "first push of a handler": (direct(17) + 0x7D0, 8, {}, "instruction", s("on_irq0")),
        "page-table entry": (s("pt_vm") + 18 * 8, 8, {}, "page-walk", s("w_through_pte")),
        "page-table entry of an address": (mapped(18), 8, pte, "page-walk", s("w_through_pte")),
        "DMA": (direct(19), 4, {}, "device", None),
        "DMA, same value": (direct(20), 4, {}, "device", None),
        "store after DMA, same value": (direct(21), 4, {}, "instruction", s("w_after_dma")),
        "DMA from a timer, same value": (direct(23), 8, {}, "device", None),
        "self-modifying code": (s("smc_imm") + 1, 1, {}, "instruction", s("w_smc")),
        "code at a second address": (direct(26), 8, {}, "instruction", mapped(25)),
        "page-table entry of code": (mapped(25), 8, pte, "page-walk", mapped(25)),
        "two writers": (direct(27), 16, {}, "instruction", s("w_two_b")),
        "rep insb": (direct(28) + 2, 1, {}, "instruction", s("w_insb")),
        "store the plugin cannot see": (direct(31) + 0x5D8, 8, {}, "instruction", s("w_vmrun")),
        "store that faulted half-way": (direct(33) + 0xF18, 4, {}, "instruction", s("w_fault")),
        "loader data": (s("loaded_data"), 8, {}, "device", None),
        "never written": (direct(39), 8, {}, "nothing", None),
        "store to ROM": (DIRECT + 0xFFFF0, 1, {}, "unknown", None),
        "not mapped": (mapped(30), 8, {}, "unknown", None),
        "device memory": (0xB8000, 8, phys, "unknown", None),
        "no memory": (0x10000000, 8, phys, "unknown", None),
    }


def ask(recording: lastwrite.Recording, scene: tuple[int, int, dict, str, int | None]) -> tuple[str, str]:
    """("ok", "WRONG", or "DECLINED" for an answer that was refused without need; what the tool said)"""
    address, length, options, writer, where = scene
    answer = lastwrite.LastWrite(recording, address, length, **options).run()
    write = answer.get("last_write", {})
    got = write.get("by", "unknown")
    named = write.get("fetched_pc", write.get("pc"))
    right = got == writer and (where is None or named == f"{where:#x}")
    note = answer.get("reason") or " ".join(str(write.get(k)) for k in ("icount", "pc", "function", "before", "after"))
    return "ok" if right else "WRONG" if got != "unknown" else "DECLINED", f"{got}: {note}"


def main() -> int:
    reason = missing()
    if reason:
        print(f"skipped: {reason}")
        return 77  # what test runners take for "skipped"
    arguments = sys.argv[1:]
    workdir = Path(arguments.pop(0)) if arguments else Path(tempfile.mkdtemp(prefix="pry-replay-"))
    recording = lastwrite.load(workdir / "recording" if (workdir / "recording").exists() else record(workdir))
    guest = Elf(workdir / "guest.elf")
    table = scenes(guest)
    # Between two instructions there is room for an interrupt, for a device, and for an instruction that
    # faults, which QEMU does not count. Ask right before, at and after each.
    between = {
        "interrupt": (direct(17) + 0x7E0, 8, guest.symbol("d_irq"), None),
        "device": (direct(23), 8, guest.symbol("d_edu"), None),
        "fault": (direct(33) + 0xF18, 4, guest.symbol("d_fault"), guest.symbol("w_fault")),
    }
    for name, (address, length, decoy, faulting) in between.items():
        write = lastwrite.LastWrite(recording, address, length).run()["last_write"]
        moment = write["icount"] + (not faulting)
        for offset in (-1, 0, 1):
            writer, where = ("instruction", decoy) if offset < 0 else (write["by"], faulting)
            table[f"{name} at end point {offset:+d}"] = (address, length, {"end": moment + offset}, writer, where)

    verdicts = []
    for name in arguments or table:
        start = time.monotonic()
        verdict, note = ask(recording, table[name])
        verdicts.append(verdict)
        print(f"{verdict:8} {name:32} {time.monotonic() - start:5.1f}s  {note}", flush=True)
    wrong, declined = verdicts.count("WRONG"), verdicts.count("DECLINED")
    print(f"{len(verdicts)} questions, {wrong} wrong, {declined} declined without need")
    return 1 if wrong or declined else 0


if __name__ == "__main__":
    sys.exit(main())
