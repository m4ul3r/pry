"""Check `pry last-write` against guests whose last writers are known.

    PRY_QMU=/path/to/qmu uv run python tests/replay_guest/check.py [--guest GUEST] [WORKDIR] [SCENE...]

It builds and records a guest, asks about every scene, and compares the answer with the label that the guest
puts on the writing instruction. A wrong answer is worse than `unknown`, so both count as failures, but they
are reported apart. pytest asks about a few of the scenes (tests/test_last_write.py).
"""
from __future__ import annotations

import argparse
import dataclasses
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pry.replay import lastwrite
from pry.replay.elf import Elf
from pry.replay.layouts import LAYOUTS
from pry.replay.session import qmu_binary
from pry.transport import BridgeError


@dataclasses.dataclass(frozen=True)
class Scene:
    address: int
    length: int
    writer: str  # what `by` must be; "unknown" when pry must decline
    where: int | None = None  # address of the writing instruction, if it is known
    options: dict[str, Any] = dataclasses.field(default_factory=dict)
    failed: int | None = None  # address of a compare-and-swap that failed after it
    change: int | None = None  # address of the instruction that last changed the value
    block: tuple[int, int] | None = None  # address and size of what the instruction wrote at once
    parts: list[tuple[int, int]] | None = None  # for each part of the range: size, address of its last writer; none if
    # pry must say that it does not know
    callers: list[str] | None = None  # the functions in the backtrace, innermost first
    note: str = ""  # why there are no more


PHYSICAL, PTE, HISTORY = {"physical": True}, {"pte": True}, {"history": True}
Scenes = dict[str, Scene]
# Right before, at and after the event: (scene, address of what wrote before it)
Edges = dict[str, tuple[Scene, int | None]]


@dataclasses.dataclass(frozen=True)
class Guest:
    arch: str
    qemu: str
    compiler: str
    kernel: str  # what QEMU loads
    symbols: str
    arguments: list[str]  # for qmu
    extra: list[str]  # for QEMU
    scenes: Callable[[Elf], tuple[Scenes, Edges]]


def x86_64(guest: Elf) -> tuple[Scenes, Edges]:
    s = guest.symbol

    def page(n: int) -> int:
        return 0x2000000 + n * 0x1000

    def direct(n: int) -> int:
        return 0xFFFF888000000000 + page(n)

    def mapped(n: int) -> int:
        return 0xFFFFC90000000000 + n * 0x1000

    scenes = {
        "plain": Scene(direct(1), 8, "instruction", s("w_plain")),
        "other mapping": Scene(mapped(2), 8, "instruction", s("w_alias")),
        "other mapping, physical": Scene(page(2), 8, "instruction", s("w_alias"), PHYSICAL),
        "remapped address": Scene(mapped(3), 8, "instruction", s("w_remap")),
        "same value": Scene(direct(5), 8, "instruction", s("w_silent")),
        "one byte of eight": Scene(direct(6), 8, "instruction", s("w_partial")),
        "second page of a store": Scene(mapped(8), 4, "instruction", s("w_cross")),
        "store across two pages": Scene(mapped(7) + 0xFFC, 8, "instruction", s("w_cross")),
        "rep movsb": Scene(direct(9) + 16, 8, "instruction", s("w_rep")),
        "movdqu": Scene(direct(10) + 12, 8, "instruction", s("w_sse")),
        "vmovdqu": Scene(direct(11) + 0x28, 8, "instruction", s("w_avx")),
        "fxsave": Scene(direct(12) + 0x18, 4, "instruction", s("w_fxsave")),
        "maskmovdqu": Scene(direct(13) + 2, 2, "instruction", s("w_maskmov")),
        "maskmovdqu, masked byte": Scene(direct(13), 1, "nothing"),
        "failed cmpxchg": Scene(direct(14), 8, "instruction", s("w_cmpxchg")),
        "call": Scene(direct(15) + 0x7F8, 8, "instruction", s("w_call")),
        "trap frame, same value": Scene(direct(16) + 0x7E0, 8, "interrupt"),
        "interrupt frame, same value": Scene(direct(17) + 0x7E0, 8, "interrupt"),
        "first push of a handler": Scene(direct(17) + 0x7D0, 8, "instruction", s("on_irq0")),
        "page-table entry": Scene(s("pt_vm") + 18 * 8, 8, "page-walk", s("w_through_pte")),
        "page-table entry of an address": Scene(mapped(18), 8, "page-walk", s("w_through_pte"), PTE),
        "DMA": Scene(direct(19), 4, "device"),
        "DMA, same value": Scene(direct(20), 4, "device"),
        "store after DMA, same value": Scene(direct(21), 4, "instruction", s("w_after_dma")),
        "DMA from a timer, same value": Scene(direct(23), 8, "device"),
        "self-modifying code": Scene(s("smc_imm") + 1, 1, "instruction", s("w_smc")),
        "code at a second address": Scene(direct(26), 8, "instruction", mapped(25)),
        "page-table entry of code": Scene(mapped(25), 8, "page-walk", mapped(25), PTE),
        "two writers": Scene(direct(27), 16, "instruction", s("w_two_b")),
        "rep insb": Scene(direct(28) + 2, 1, "instruction", s("w_insb")),
        "store the plugin cannot see": Scene(direct(31) + 0x5D8, 8, "instruction", s("w_vmrun")),
        "store the plugin cannot see, over others": Scene(direct(31) + 0x5D0, 16, "instruction", s("w_vmrun"), parts=[]),
        "exit code of a virtual machine": Scene(direct(32) + 0x70, 8, "instruction", s("w_vmrun"), parts=[]),
        "store that faulted half-way": Scene(direct(33) + 0xF18, 4, "instruction", s("w_fault")),
        "loader data": Scene(s("loaded_data"), 8, "device"),
        "never written": Scene(direct(39), 8, "nothing"),
        "store to ROM": Scene(0xFFFF888000000000 + 0xFFFF0, 1, "unknown"),
        "not mapped": Scene(mapped(30), 8, "unknown"),
        "device memory": Scene(0xB8000, 8, "unknown", None, PHYSICAL),
        "no memory": Scene(0x10000000, 8, "unknown", None, PHYSICAL),
    }
    return scenes, {
        "interrupt": (scenes["interrupt frame, same value"], s("d_irq")),
        "device": (scenes["DMA from a timer, same value"], s("d_edu")),
        "fault": (scenes["store that faulted half-way"], s("d_fault")),
    }


def arm64(guest: Elf, *features: str) -> tuple[Scenes, Edges]:
    s = guest.symbol

    def page(n: int) -> int:
        return 0x42000000 + n * 0x1000

    def direct(n: int) -> int:
        return 0xFFFF000000000000 + page(n)

    def mapped(n: int) -> int:
        return 0xFFFF800000000000 + n * 0x1000

    def user(n: int) -> int:
        return 0x8000000000 + n * 0x1000

    tag = 0x5A << 56
    scenes = {
        "plain": Scene(direct(1), 8, "instruction", s("w_plain")),
        "other mapping": Scene(mapped(2), 8, "instruction", s("w_alias")),
        "other mapping, physical": Scene(page(2), 8, "instruction", s("w_alias"), PHYSICAL),
        "remapped address": Scene(mapped(3), 8, "instruction", s("w_remap")),
        "same value": Scene(direct(5), 8, "instruction", s("w_silent"), change=s("d_silent")),
        "one byte of eight": Scene(direct(6), 8, "instruction", s("w_partial"),
                                   parts=[(3, s("d_partial")), (1, s("w_partial")), (4, s("d_partial"))]),
        "second page of a store": Scene(mapped(8), 4, "instruction", s("w_cross")),
        "store across two pages": Scene(mapped(7) + 0xFFC, 8, "instruction", s("w_cross")),
        "second half of a pair": Scene(direct(9) + 8, 8, "instruction", s("w_pair")),
        "vector": Scene(direct(10) + 12, 8, "instruction", s("w_vector")),
        "several vectors": Scene(direct(11) + 0x28, 8, "instruction", s("w_multiple")),
        "interleaved vectors": Scene(direct(12) + 0x31, 1, "instruction", s("w_interleaved")),
        "store-exclusive": Scene(direct(13), 8, "instruction", s("w_exclusive")),
        "store-exclusive that lost its monitor": Scene(direct(14), 8, "instruction", s("w_before_failed_exclusive")),
        "store-exclusive that found another value": Scene(direct(38), 8, "instruction", s("w_exchange"), failed=s("d_exchange")),
        "dc zva": Scene(direct(15) + 0x18, 8, "instruction", s("w_zero"), block=(direct(15), 64)),
        "dc zva, same value": Scene(direct(16) + 0x18, 8, "instruction", s("w_zero_same"), block=(direct(16), 64)),
        "dc zva, other mapping": Scene(page(15) + 0x18, 8, "instruction", s("w_zero"), PHYSICAL),
        "dc zva on a fresh page": Scene(direct(17) + 0x20, 32, "instruction", s("w_zero_fresh")),
        "store after dc zva, same value": Scene(direct(18) + 8, 8, "instruction", s("w_after_zero")),
        "dc zva beside a store": Scene(direct(18) + 0x10, 8, "instruction", s("d_zero_after")),
        "dc zva and a store": Scene(direct(18), 24, "instruction", s("w_after_zero"), parts=[
            (8, s("d_zero_after")), (8, s("w_after_zero")), (8, s("d_zero_after"))]),
        "dc zva up to the block's end": Scene(direct(15) + 0x38, 16, "instruction", s("w_zero"), parts=[
            (8, s("w_zero")), (8, 0)]),
        "first push of a handler": Scene(direct(19) + 0x7F0, 8, "instruction", s("on_irq")),
        "DMA": Scene(direct(20), 4, "device"),
        "DMA, same value": Scene(direct(21), 4, "device"),
        "store after DMA, same value": Scene(direct(22), 4, "instruction", s("w_after_dma")),
        "DMA from a timer, same value": Scene(direct(24), 8, "device"),
        "self-modifying code": Scene(s("smc_insn"), 4, "instruction", s("w_smc")),
        "code at a second address": Scene(direct(27), 8, "instruction", mapped(26)),
        "two writers": Scene(direct(28), 16, "instruction", s("w_two_b"), parts=[(8, s("w_two_a")), (8, s("w_two_b"))]),
        "store that faulted half-way": Scene(direct(33) + 0xFE8, 4, "instruction", s("w_fault")),
        "store by user mode": Scene(user(1), 8, "instruction", user(0) + s("w_user") - s("user_code")),
        "store by assembly": Scene(direct(61), 8, "instruction", s("fill") + 4, callers=["fill", "main", "_start"]),
        "store through a tagged pointer": Scene(direct(37), 8, "instruction", s("w_tagged")),
        "question with a tagged pointer": Scene(direct(37) ^ tag, 8, "instruction", s("w_tagged")),
        "question with a tagged user pointer": Scene(user(1) | tag, 8, "instruction", user(0) + s("w_user") - s("user_code")),
        "page-table entry of an address": Scene(mapped(30), 8, "instruction", None, PTE),
        "page-table entry of a block": Scene(direct(1), 8, "nothing", None, PTE),
        "loader data": Scene(s("loaded_data"), 8, "nothing"),
        "never written": Scene(direct(39), 8, "nothing"),
        "store to flash": Scene(0x100, 4, "nothing"),  # a command to the chip: the bytes stay
        "not mapped": Scene(mapped(30), 8, "unknown"),
        "not an address": Scene(0x0010_0000_0000_0000, 8, "unknown"),
        "device memory": Scene(0x09000000, 8, "unknown", None, PHYSICAL),
        "no memory": Scene(0x30000000, 8, "unknown", None, PHYSICAL),
    }
    if "atomics" in features:
        scenes |= {
            "ldadd": Scene(direct(40), 8, "instruction", s("w_add")),
            "swp": Scene(direct(41), 8, "instruction", s("w_swap")),
            "cas": Scene(direct(42), 8, "instruction", s("w_cas")),
            "failed cas": Scene(direct(43), 8, "instruction", s("d_failed_cas"), failed=s("w_failed_cas")),
            "casp": Scene(direct(44) + 8, 8, "instruction", s("w_cas_pair")),
        }
    if "vectors" in features:
        scenes |= {
            "scalable vector": Scene(direct(45) + 0x10, 8, "instruction", s("w_scalable")),
            "scalable vector, masked byte": Scene(direct(46) + 1, 1, "instruction", s("w_before_masked")),
            "scalable vector, byte beside it": Scene(direct(46) + 2, 1, "instruction", s("w_masked")),
            "scalable vector, parts": Scene(direct(46), 8, "instruction", s("w_masked"),
                                            parts=[(1, s("w_masked")), (1, s("w_before_masked"))] * 4),
        }
    if "memory" in features:
        scenes |= {
            "setp": Scene(direct(47) + 0x900, 8, "instruction", s("w_set_first"), block=(direct(47) + 0x800, 0x800)),
            "setm": Scene(direct(48) + 0x10, 8, "instruction", s("w_set_main"), block=(direct(48), 0x1000)),
            "sete": Scene(direct(49) + 0x20, 8, "instruction", s("w_set_last"), block=(direct(49), 0x800)),
            "cpyfp": Scene(direct(50) + 0x900, 8, "instruction", s("w_copy_first"), block=(direct(50) + 0x800, 0x800)),
            "cpyfm": Scene(direct(51) + 8, 8, "instruction", s("w_copy_main"), block=(direct(51), 0x1000)),
            "cpyfe": Scene(direct(52) + 8, 8, "instruction", s("w_copy_last"), block=(direct(52), 0x800)),
            "cpyp, backwards": Scene(direct(58) + 0x500, 8, "instruction", s("w_move_first"), block=(direct(58) + 0x400, 0x400)),
            "cpym, backwards": Scene(direct(57) + 0x500, 8, "instruction", s("w_move_main"), block=(direct(57) + 0x400, 0x1000)),
            "cpye, backwards": Scene(direct(56) + 0x900, 8, "instruction", s("w_move_last"), block=(direct(56) + 0x800, 0xC00)),
            "setp and setm": Scene(direct(47) + 0xFF8, 16, "instruction", None),
            "sete up to its end": Scene(direct(49) + 0x7F8, 16, "instruction", s("w_set_last"), parts=[
                (8, s("w_set_last")), (8, 0)]),
        }
    if "walker" in features:
        scenes |= {
            "Access flag": Scene(s("pt_vm") + 54 * 8, 8, "page-walk", s("w_access")),
            "dirty state": Scene(s("pt_vm") + 55 * 8, 8, "page-walk", s("w_dirty")),
            "dirty state, by address": Scene(mapped(55), 8, "page-walk", s("w_dirty"), PTE),
            "Access flag of code": Scene(mapped(26), 8, "page-walk", mapped(26), PTE),
        }
    edges = {
        "device": (scenes["DMA from a timer, same value"], s("d_edu")),
        "fault": (scenes["store that faulted half-way"], s("d_fault")),
        "dc zva": (scenes["dc zva"], s("d_zero")),
        "store after dc zva": (scenes["store after dc zva, same value"], s("d_zero_after")),
    }
    if "walker" in features:
        edges |= {"Access flag": (scenes["Access flag"], s("d_access")), "dirty state": (scenes["dirty state"], s("d_dirty"))}
    if "memory" in features:
        edges |= {"setm": (scenes["setm"], None)}
    return scenes, edges


def arm32(guest: Elf) -> tuple[Scenes, Edges]:
    s = guest.symbol

    def page(n: int) -> int:
        return 0x42000000 + n * 0x1000

    def direct(n: int) -> int:
        return 0x80000000 + page(n)

    def mapped(n: int) -> int:
        return 0xF0000000 + n * 0x1000

    def user(n: int) -> int:
        return 0x80000000 + n * 0x1000

    scenes = {
        "plain": Scene(direct(1), 4, "instruction", s("w_plain")),
        "Thumb code": Scene(direct(2), 4, "instruction", s("w_thumb")),
        "other mapping": Scene(mapped(3), 4, "instruction", s("w_alias")),
        "other mapping, physical": Scene(page(3), 4, "instruction", s("w_alias"), PHYSICAL),
        "remapped address": Scene(mapped(4), 4, "instruction", s("w_remap")),
        "same value": Scene(direct(6), 4, "instruction", s("w_silent"), change=s("d_silent")),
        "one byte of four": Scene(direct(7), 4, "instruction", s("w_partial"),
                                  parts=[(2, s("d_partial")), (1, s("w_partial")), (1, s("d_partial"))]),
        "second page of a store": Scene(mapped(9), 2, "instruction", s("w_cross")),
        "store across two pages": Scene(mapped(8) + 0xFFE, 4, "instruction", s("w_cross")),
        "second half of a pair": Scene(direct(10) + 4, 4, "instruction", s("w_pair")),
        "one of several words": Scene(direct(11) + 8, 4, "instruction", s("w_many")),
        "vector": Scene(direct(12) + 12, 8, "instruction", s("w_vector")),
        "interleaved vectors": Scene(direct(13) + 0x11, 1, "instruction", s("w_interleaved")),
        "store-exclusive": Scene(direct(14), 4, "instruction", s("w_exclusive")),
        "store-exclusive that lost its monitor": Scene(direct(15), 4, "instruction", s("w_before_failed_exclusive")),
        "store-exclusive of a pair": Scene(direct(16) + 4, 4, "instruction", s("w_exclusive_pair")),
        "store-exclusive that found another value": Scene(direct(17), 4, "instruction", s("w_exchange"), failed=s("d_exchange")),
        "store whose condition does not hold": Scene(direct(18), 4, "instruction", s("w_before_conditional")),
        "first push of a handler": Scene(direct(19) + 0x7F0, 4, "instruction", s("on_irq")),
        "DMA": Scene(direct(20), 4, "device"),
        "DMA, same value": Scene(direct(21), 4, "device"),
        "store after DMA, same value": Scene(direct(22), 4, "instruction", s("w_after_dma")),
        "DMA from a timer, same value": Scene(direct(24), 4, "device"),
        "self-modifying code": Scene(s("smc_insn"), 4, "instruction", s("w_smc")),
        "code at a second address": Scene(direct(27), 4, "instruction", mapped(26)),
        "two writers": Scene(direct(28), 8, "instruction", s("w_two_b"), parts=[(4, s("w_two_a")), (4, s("w_two_b"))]),
        "store that faulted half-way": Scene(direct(33) + 0xFF4, 4, "instruction", s("w_fault")),
        "store by assembly that uses lr for data": Scene(direct(61) + 4, 4, "instruction", s("fill") + 20, callers=["fill", "main", "_start"]),
        "store by assembly on another stack": Scene(direct(58), 4, "instruction", s("fill") + 20,
                                                    callers=["fill", "on_stack", "main", "_start"]),
        "store by assembly that unknown code calls": Scene(direct(63), 4, "instruction", s("fill") + 20, callers=["fill"],
                                                           note=f"{mapped(62) + 8:#x} is not a return address in known code"),
        "store by user mode": Scene(user(1), 4, "instruction", user(0) + s("w_user") - s("user_code")),
        "Thumb store by user mode": Scene(user(2), 4, "instruction", user(0) + s("w_user_thumb") - s("user_code")),
        "store with the rights of user mode": Scene(user(1) + 8, 4, "instruction", s("w_as_user")),
        "page-table entry of an address": Scene(mapped(30), 8, "instruction", None, PTE),
        "page-table entry of a section": Scene(direct(1), 8, "nothing", None, PTE),
        "loader data": Scene(s("loaded_data"), 4, "nothing"),
        "never written": Scene(direct(39), 8, "nothing"),
        "store to flash": Scene(0x100, 4, "nothing"),
        "not mapped": Scene(mapped(30), 4, "unknown"),
        "not an address": Scene(1 << 32, 4, "unknown"),
        "device memory": Scene(0x09000000, 4, "unknown", None, PHYSICAL),
        "no memory": Scene(0x30000000, 4, "unknown", None, PHYSICAL),
    }
    return scenes, {
        "device": (scenes["DMA from a timer, same value"], s("d_edu")),
        "fault": (scenes["store that faulted half-way"], s("d_fault")),
        "failed exchange": (scenes["store-exclusive"], None),
    }


_FOR_X86 = ["--memory", "128M", "--no-kvm", "--cpu", "max"]
_FOR_ARM = ["--memory", "256M"]
_EDU = ["-device", "edu,dma_mask=0xffffffffffffffff"]
GUESTS = {
    "x86_64": Guest("x86_64", "qemu-system-x86_64", "gcc", "guest.elf32", "guest.elf", _FOR_X86, ["-device", "edu"], x86_64),
    "arm64": Guest("aarch64", "qemu-system-aarch64", "aarch64-linux-gnu-gcc", "arm64.elf", "arm64.elf", _FOR_ARM,
                   ["-M", "virt,highmem=off", "-cpu", "cortex-a57", *_EDU], arm64),
    "arm64-max": Guest("aarch64", "qemu-system-aarch64", "aarch64-linux-gnu-gcc", "arm64.elf", "arm64.elf", _FOR_ARM,
                       ["-M", "virt,highmem=off", "-cpu", "max", *_EDU],
                       lambda guest: arm64(guest, "atomics", "vectors", "memory", "walker")),
    # Page tables with 32-bit entries on one, with 64-bit entries on the other, which is the binary for arm64.
    "arm32": Guest("arm", "qemu-system-arm", "arm-linux-gnueabihf-gcc", "arm32.elf", "arm32.elf", _FOR_ARM,
                   ["-M", "virt,highmem=off", "-cpu", "cortex-a15", *_EDU], arm32),
    "arm32-lpae": Guest("aarch64", "qemu-system-aarch64", "arm-linux-gnueabihf-gcc", "arm32.elf", "arm32.elf", _FOR_ARM,
                        ["-M", "virt,highmem=off", "-cpu", "cortex-a7", *_EDU], arm32),
}


def missing(name: str) -> str | None:
    """What a real replay of this guest needs and this machine does not have."""
    guest = GUESTS[name]
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        return "needs an x86-64 Linux host"
    debuggers = ("gdb", "gdb-multiarch") if name == "x86_64" else ("gdb-multiarch",)
    for tools in (("gcc",), (guest.compiler,), ("objcopy",), ("pkg-config",), debuggers, (guest.qemu,)):
        if not any(map(shutil.which, tools)):
            return f"needs {tools[0]}"
    if subprocess.run(["pkg-config", "--exists", "glib-2.0"]).returncode:
        return "needs the glib-2.0 headers"
    if Elf(shutil.which(guest.qemu)).build_id not in LAYOUTS:
        return f"needs a build of {guest.qemu} that pry.replay.layouts knows"
    try:
        qmu = qmu_binary()
    except BridgeError as exc:
        return str(exc)
    if subprocess.run([qmu, "replay", "--help"], capture_output=True).returncode:
        return f"needs a qmu with `qmu record`; {qmu} has none"
    return None


def record(workdir: Path, name: str = "x86_64") -> Path:
    here, target, guest = Path(__file__).parent, workdir / "recording", GUESTS[name]
    subprocess.run([here / "build.sh", workdir, name], check=True)
    subprocess.run([qmu_binary(), "record", "start", target, "--name", f"check-{name}", "--no-replace",
                    "--harness", "--no-reboot", "--arch", guest.arch, "--cpus", "1", "--cmdline", "", *guest.arguments,
                    "--kernel", workdir / guest.kernel, "--vmlinux", workdir / guest.symbols, "--", *guest.extra],
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run([qmu_binary(), "record", "stop", target, "--wait", "120"], check=True, stdout=subprocess.DEVNULL)
    return target


def ask(recording: lastwrite.Recording, scene: Scene) -> tuple[str, str]:
    """("ok", "WRONG", or "DECLINED" for an answer that was refused without need; what the tool said)"""
    answer = lastwrite.LastWrite(recording, scene.address, scene.length, **scene.options).run()
    write = answer.get("last_write", {})
    got = write.get("by", "unknown")
    named = write.get("fetched_pc", write.get("pc"))
    failed = [entry["pc"] for entry in answer.get("failed_exchanges", [])]
    note = answer.get("reason") or " ".join(str(write.get(k)) for k in ("icount", "pc", "function", "before", "after"))
    complaints = [
        got != scene.writer and f"not {scene.writer}",
        scene.where is not None and named != f"{scene.where:#x}" and f"not at {scene.where:#x}",
        scene.where is not None and got == "instruction" and not write["instruction"] and not write.get("context_after")
        and "no instruction",
        failed != ([] if scene.failed is None else [f"{scene.failed:#x}"]) and f"failed swaps: {failed}",
        scene.change is not None and answer["last_change"]["pc"] != f"{scene.change:#x}" and f"last change: {answer['last_change']}",
        scene.block is not None and (write.get("block"), write.get("store_size")) != (f"{scene.block[0]:#x}", scene.block[1])
        and f"block: {write.get('block')}, {write.get('store_size')}",
        scene.parts is not None and [(p["size"], int(p.get("pc", "0"), 16)) for p in answer.get("bytes", [])] != scene.parts
        and f"parts: {answer.get('bytes')}",
        ("bytes_unknown" in answer) != (scene.parts == []) and scene.length > 1 and got == "instruction"
        and f"about the parts it says: {answer.get('bytes_unknown')}",
        scene.callers is not None and [frame["function"] for frame in write["frames"]] != scene.callers
        and f"backtrace: {[(frame['pc'], frame['function']) for frame in write['frames']]}, {write['frames_note']}",
        scene.note not in (write.get("frames_note") or "") and f"the backtrace ends with {write['frames_note']}",
        "history" in answer and _last_line(answer["history"]) not in ((got, write.get("pc")), (got, None))
        and f"the history ends with {answer['history'][-1:]}",
    ] if answer["status"] == "found" or scene.writer != "unknown" else []
    wrong = [complaint for complaint in complaints if complaint]
    verdict = "ok" if not wrong else "WRONG" if got != "unknown" else "DECLINED"
    return verdict, "; ".join([f"{got}: {note}", *wrong])


def _last_line(history: list[dict[str, Any]]) -> tuple[str, str | None]:
    """It must be the last writer. A device and the page walker have no instruction there."""
    return (history[-1]["by"], history[-1].get("pc")) if history else ("nothing", None)


def next_to(recording: lastwrite.Recording, name: str, scene: Scene, before: int | None) -> Scenes:
    """The question right before, at and after the event. Between two instructions there is room for an
    interrupt, for a device, and for an instruction that faults, which QEMU does not count."""
    write = lastwrite.LastWrite(recording, scene.address, scene.length, **scene.options).run()["last_write"]
    moment = write["icount"] + (not write["during_instruction"] and not write.get("uncounted"))
    counted = write["during_instruction"]
    found = {}
    for offset in (-1, 0, 1):
        early = offset < (1 if counted else 0)
        found[f"{name} at end point {offset:+d}"] = Scene(
            scene.address, scene.length, "nothing" if early and before is None else "instruction" if early else scene.writer,
            before if early else scene.where, scene.options | {"end": moment + offset})
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--guest", choices=GUESTS, default="x86_64")
    parser.add_argument("--history", action="store_true", help="ask everything again with the history of the address")
    parser.add_argument("workdir", nargs="?", type=Path)
    parser.add_argument("scenes", nargs="*")
    arguments = parser.parse_args()
    reason = missing(arguments.guest)
    if reason:
        print(f"skipped: {reason}")
        return 77  # what test runners take for "skipped"
    workdir = arguments.workdir or Path(tempfile.mkdtemp(prefix="pry-replay-"))
    recording = lastwrite.load(workdir / "recording" if (workdir / "recording").exists() else record(workdir, arguments.guest))
    guest = GUESTS[arguments.guest]
    table, edges = guest.scenes(Elf(workdir / guest.symbols))
    if not arguments.scenes or any("at end point" in name for name in arguments.scenes):
        for name, (scene, before) in edges.items():
            table |= next_to(recording, name, scene, before)
    if arguments.history:
        table |= {f"{name}, history": dataclasses.replace(scene, options=scene.options | HISTORY)
                  for name, scene in table.items() if scene.writer != "unknown"}

    verdicts = []
    for name in arguments.scenes or table:
        start = time.monotonic()
        verdict, note = ask(recording, table[name])
        verdicts.append(verdict)
        print(f"{verdict:8} {name:40} {time.monotonic() - start:5.1f}s  {note}", flush=True)
    wrong, declined = verdicts.count("WRONG"), verdicts.count("DECLINED")
    print(f"{len(verdicts)} questions, {wrong} wrong, {declined} declined without need")
    return 1 if wrong or declined else 0


if __name__ == "__main__":
    sys.exit(main())
