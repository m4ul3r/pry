"""Compare pry's ARM page walk with QEMU's own on random page tables.

    uv run python tests/replay_guest/armwalk_fuzz.py [ROUNDS] [SEED]

Each round puts random tables, valid and broken, into a QEMU without a kernel, turns the MMU on, and asks both
about random addresses. The CPU is at kernel level without PAN, where every mapped page may be read, so QEMU's
`gva2gpa` and pry must agree on every address.
"""
from __future__ import annotations

import json
import random
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from pry.replay import armwalk

RAM, RAM_SIZE = 0x40000000, 64 << 20
CODE, ARENA, ARENA_SIZE = 0x40800000, 0x41000000, 0x400000  # the device tree is at the start of RAM

# Load the registers from the words after the code, turn the MMU on. Whatever happens then does not matter.
STUB64 = """
    adr x9, values
    ldp x0, x1, [x9]
    ldp x2, x3, [x9, #16]
    msr tcr_el1, x0
    msr ttbr0_el1, x1
    msr ttbr1_el1, x2
    isb
    msr sctlr_el1, x3
    isb
1:  b 1b
    .balign 8
values:
"""
STUB32 = """
    adr r9, values
    ldrd r0, r1, [r9]
    ldrd r2, r3, [r9, #8]
    ldrd r4, r5, [r9, #16]
    ldrd r6, r7, [r9, #24]
    mcr p15, 0, r0, c2, c0, 2
    mvn r8, #0
    mcr p15, 0, r8, c3, c0, 0
    tst r0, #0x80000000
    beq 2f
    mcrr p15, 0, r2, r3, c2
    mcrr p15, 1, r4, r5, c2
    b 3f
2:  mcr p15, 0, r2, c2, c0, 0
    mcr p15, 0, r4, c2, c0, 1
3:  isb
    mcr p15, 0, r6, c1, c0, 0
    isb
1:  b 1b
    .balign 8
values:
"""


def assemble(source: str, prefix: str, work: Path) -> bytes:
    (work / "stub.S").write_text(source)
    subprocess.run([f"{prefix}gcc", "-c", "-o", work / "stub.o", work / "stub.S"], check=True)
    subprocess.run([f"{prefix}objcopy", "-O", "binary", work / "stub.o", work / "stub.bin"], check=True)
    return (work / "stub.bin").read_bytes()


class Machine:
    """A QEMU that has run the stub and is stopped."""

    def __init__(self, qemu: str, cpu: str, work: Path, images: dict[int, bytes]) -> None:
        argv = [qemu, "-M", "virt", "-cpu", cpu, "-m", "64", "-display", "none", "-nic", "none", "-serial", "none",
                "-monitor", "none", "-qmp", f"unix:{work}/qmp,server,wait=off"]
        for number, (address, data) in enumerate(images.items()):
            (work / f"{number}.raw").write_bytes(data)
            argv += ["-device", f"loader,file={work}/{number}.raw,addr={address:#x},force-raw=on"]
        self.process = subprocess.Popen([*argv, "-device", f"loader,addr={CODE:#x},cpu-num=0"])
        for _ in range(500):
            if (work / "qmp").exists():
                break
            time.sleep(0.01)
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(str(work / "qmp"))
        self.file = self.socket.makefile("rw")
        self.file.readline()
        self.command("qmp_capabilities")

    def command(self, name: str, **arguments: str) -> str:
        print(json.dumps({"execute": name, "arguments": arguments}), file=self.file, flush=True)
        while True:
            message = json.loads(self.file.readline())
            if "event" not in message:
                return message["return"]

    def monitor(self, line: str) -> str:
        return self.command("human-monitor-command", **{"command-line": line})

    def translate(self, vaddr: int) -> int | None:
        found = re.search(r"gpa: (0x[0-9a-f]+)", self.monitor(f"gva2gpa {vaddr:#x}"))
        return int(found[1], 16) if found else None

    def close(self) -> None:
        self.command("quit")
        self.process.wait()
        self.socket.close()


def long_tables(page: int, output: int, ds: bool, chance: random.Random) -> bytearray:
    """64-bit descriptors: about half of them point to other tables in the arena."""
    arena = bytearray()
    for _ in range(ARENA_SIZE // 8):
        roll = chance.random()
        if roll < 0.12:
            entry = chance.getrandbits(64) & ~1  # invalid
        elif roll < 0.62:
            entry = ARENA + chance.randrange(ARENA_SIZE >> page) * (1 << page) | 3 | chance.getrandbits(5) << 59
        elif roll < 0.95:
            entry = chance.getrandbits(min(output, 48)) & -(1 << page) | chance.choice((1, 3)) | chance.getrandbits(10) << 2
            entry &= ~(0x300 if ds else 0) if chance.random() < 0.5 else ~0
        else:
            entry = chance.getrandbits(64) | 1
        arena += entry.to_bytes(8, "little")
    return arena


def short_tables(chance: random.Random) -> bytearray:
    arena = bytearray()
    for _ in range(ARENA_SIZE // 4):
        roll = chance.random()
        if roll < 0.12:
            entry = chance.getrandbits(32) & ~3
        elif roll < 0.6:
            entry = ARENA + chance.randrange(ARENA_SIZE >> 10) * 1024 | 1
        else:
            entry = chance.getrandbits(32)
        arena += entry.to_bytes(4, "little")
    return arena


def configurations(chance: random.Random) -> dict[str, tuple[bool, str, armwalk.Regime, bytearray]]:
    def root(align: int) -> int:
        return ARENA + chance.randrange(ARENA_SIZE // align) * align

    found = {}
    for page, tg0, tg1 in ((12, 0, 2), (14, 2, 1), (16, 1, 3)):
        for ds in (False, True) if page != 16 else (False,):
            for cpu in ("max", "cortex-a57") if not ds and page != 14 else ("max",):
                wide = cpu == "max" and (ds or page == 16)
                t0, t1 = (chance.randrange(12 if wide else 16, 40) for _ in range(2))
                size = chance.choice((5, 6)) if cpu == "max" else chance.choice((2, 4))
                output = armwalk._OUTPUT_BITS[size] if ds or page == 16 else min(armwalk._OUTPUT_BITS[size], 48)
                tcr = t0 | tg0 << 14 | t1 << 16 | tg1 << 30 | size << 32 | 3 << 37 | ds << 59
                regime = armwalk.Regime(True, True, 0x30D00801 | 1, tcr, root(64) | 1, root(64) | chance.getrandbits(16) << 48)
                name = f"arm64 {cpu} {1 << page - 10}K T0SZ={t0} T1SZ={t1} {output}-bit{' DS' if ds else ''}"
                found[name] = (True, cpu, regime, long_tables(page, output, ds, chance))
    for cpu in ("cortex-a15", "max"):
        t0, t1 = chance.choice(((0, 0), (1, 1), (2, 0), (0, 2), (2, 1), (3, 3)))
        tcr = 1 << 31 | t0 | t1 << 16
        found[f"arm32 {cpu} LPAE T0SZ={t0} T1SZ={t1}"] = (
            False, cpu, armwalk.Regime(False, cpu == "max", 0xC50079, tcr, root(32), root(32)),
            long_tables(12, 40, False, chance))
        split = chance.choice((0, 1, 2, 7))
        found[f"arm32 {cpu} short N={split}"] = (
            False, cpu, armwalk.Regime(False, cpu == "max", 0xC50079, split, root(128), root(128)), short_tables(chance))
    return found


def compare(name: str, aarch64: bool, cpu: str, regime: armwalk.Regime, arena: bytearray, chance: random.Random,
            count: int) -> tuple[int, int]:
    """(addresses that are mapped, differences)"""
    with tempfile.TemporaryDirectory(prefix="armwalk-") as directory:
        work = Path(directory)
        stub = assemble(STUB64 if aarch64 else STUB32, "aarch64-linux-gnu-" if aarch64 else "arm-linux-gnueabihf-", work)
        values = b"".join(v.to_bytes(8, "little") for v in (regime.tcr, regime.ttbr0, regime.ttbr1, regime.sctlr))
        machine = Machine("qemu-system-aarch64" if aarch64 else "qemu-system-arm", cpu, work,
                          {CODE: stub + values, ARENA: bytes(arena)})
        while not re.search(r"PSTATE=|PSR=", machine.monitor("info registers")):
            time.sleep(0.01)
        time.sleep(0.2)
        machine.command("stop")
        left_ram = False

        def read(address: int, size: int) -> bytes:
            nonlocal left_ram
            offset = address - ARENA
            if 0 <= offset <= len(arena) - size:
                return bytes(arena[offset:offset + size])
            if not RAM <= address < RAM + RAM_SIZE:
                left_ram = True
                raise armwalk.NotRam
            text = machine.monitor(f"xp /{size}xb {address:#x}")
            return bytes(int(b, 16) for b in re.findall(r"0x([0-9a-f]{2})\b", re.sub(r"^[0-9a-f]+:", "", text, flags=re.M)))

        mapped = wrong = 0
        for _ in range(count):
            if aarch64:
                high = chance.random() < 0.5
                size = 64 - armwalk._bits(regime.tcr, 16 if high else 0, 6)
                vaddr = chance.getrandbits(size) | (-1 << size & (1 << 64) - 1 if high else 0)
                if chance.random() < 0.05:
                    vaddr = chance.getrandbits(64)
                if chance.random() < 0.2:
                    vaddr = vaddr & (1 << 56) - 1 | chance.getrandbits(8) << 56
            else:
                vaddr = chance.getrandbits(32)
            left_ram = False
            theirs = machine.translate(vaddr)
            try:
                mine = armwalk.walk(regime, vaddr, read).paddr
            except armwalk.Unsupported:
                continue
            mapped += theirs is not None
            if mine != theirs and not left_ram:  # QEMU may find something like a table in a device
                wrong += 1
                if wrong <= 3:
                    print(f"  {name}: {vaddr:#x} pry {mine if mine is None else hex(mine)}, QEMU "
                          f"{theirs if theirs is None else hex(theirs)}")
        machine.close()
    return mapped, wrong


def main() -> int:
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(1 << 30)
    chance = random.Random(seed)
    total = differences = 0
    for number in range(rounds):
        for name, (aarch64, cpu, regime, arena) in configurations(chance).items():
            mapped, wrong = compare(name, aarch64, cpu, regime, arena, chance, 2000)
            total, differences = total + 2000, differences + wrong
            print(f"{'ok' if not wrong else 'DIFFERENT'} {name}: 2000 addresses, {mapped} mapped, {wrong} differences", flush=True)
    print(f"{total} addresses, {differences} differences (seed {seed})")
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
