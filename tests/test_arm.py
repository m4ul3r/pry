"""The ARM parts of `pry last-write` that need no QEMU: page tables, instructions, the running task, symbols.

`tests/replay_guest/check.py` asks about recorded ARM guests, and `tests/replay_guest/armwalk_fuzz.py` compares the
page walk with QEMU's own."""
from __future__ import annotations

import struct

import pytest

from pry.replay import armwalk, unwind32
from pry.replay.arm import Cpu
from pry.replay.elf import Elf
from pry.replay.layouts import LAYOUTS
from pry.replay.linux import Tasks
from pry.replay.records import A32, A64, T32
from pry.replay.session import ReplayError


class Memory(dict):
    """Page-table entries by physical address."""

    def __init__(self, entries, size=8):
        super().__init__(entries)
        self.size = size

    def __call__(self, paddr, size):
        assert size == self.size
        if not 0x40000000 <= paddr < 0x80000000:
            raise armwalk.NotRam
        return self.get(paddr, 0).to_bytes(size, "little")


def regime(tcr, *, aarch64=True, ttbr0=0x40000000, ttbr1=0x50000000, sctlr=1):
    return armwalk.Regime(aarch64=aarch64, v8=True, sctlr=sctlr, tcr=tcr, ttbr0=ttbr0, ttbr1=ttbr1)


# 48-bit addresses on both sides, 4 KiB pages, 40-bit physical addresses
TCR_4K = 16 | 16 << 16 | 2 << 30 | 2 << 32
KERNEL = 0xFFFF_0000_0000_0000
SMALL = Memory({
    0x50000000: 0x50001003, 0x50001000: 0x50002003, 0x50002000: 0x50003003,
    0x50003000 + 8 * 5: 0x47000703, 0x50003000 + 8 * 6: 0x48000000,  # a page; an entry that is not valid
    0x50002000 + 8: 0x60000701, 0x50001000 + 8: 0x40000701,  # 2 MiB; 1 GiB
    0x50002000 + 8 * 2: 0x1003,  # a table where there is no memory
    0x40000000 + 8: 0x40001003, 0x40001000: 0x40002003, 0x40002000: 0x40003003, 0x40003000: 0x46000003,  # Access flag not set
})


@pytest.mark.parametrize("vaddr, paddr, level", [
    (KERNEL + 0x5123, 0x47000123, 3), (KERNEL + 0x6000, None, 3), (KERNEL + 0x200000 + 0x12345, 0x60012345, 2),
    (KERNEL + (1 << 30) + 0x1234567, 0x41234567, 1), (KERNEL + 0x400000, None, 0), (0x8000000000 + 0x10, 0x46000010, 3),
    (1 << 50, None, 0),  # between the two halves
])
def test_walks_64bit_tables(vaddr, paddr, level):
    found = armwalk.walk(regime(TCR_4K), vaddr, SMALL)
    assert (found.paddr, found.level) == (paddr, level)


@pytest.mark.parametrize("tcr, tables, vaddr, paddr", [
    # 64 KiB pages, 48-bit addresses: 64 entries at the top
    (16 | 1 << 14 | 2 << 30 | 2 << 32 | 16 << 16, {0x40000000 + 8: 0x40010003, 0x40010000: 0x40020003, 0x40020000 + 8 * 2: 0x47000703},
     (1 << 42) + 0x2ABCD, 0x4700ABCD),
    # 16 KiB pages, 47-bit addresses
    (17 | 2 << 14 | 2 << 30 | 2 << 32 | 16 << 16, {0x40000000: 0x40004003, 0x40004000: 0x40008003, 0x40008000 + 8: 0x47004703},
     0x5ABC, 0x47005ABC),
    # 4 KiB pages and 52-bit addresses: one more level, and high address bits where shareability was
    (12 | 12 << 16 | 2 << 30 | 6 << 32 | 1 << 59, {0x40000000 + 8 * 3: 0x40001003, 0x40001000: 0x40002003, 0x40002000: 0x40003003,
                                                  0x40003000: 0x40004003, 0x40004000 + 8 * 7: 0x47000503},
     (3 << 48) + 0x7010, (1 << 50) + 0x47000010),
])
def test_walks_other_page_sizes(tcr, tables, vaddr, paddr):
    assert armwalk.walk(regime(tcr), vaddr, Memory(tables)).paddr == paddr


@pytest.mark.parametrize("vaddr, paddr, level", [
    (0xC0123456, 0x41123456, 1), (0xD0ABCDEF, 0x56ABCDEF, 1), (0xF0001234, 0x47001234, 2), (0xF0012345, 0x47012345, 2),
    (0xF0050000, None, 2), (0xE0000000, None, 1), (1 << 32, None, 0),
])
def test_walks_32bit_tables(vaddr, paddr, level):
    tables = Memory({0x40000000 + 4 * 0xC01: 0x4110140E, 0x40000000 + 4 * 0xD0A: 0x5604140E,  # 1 MiB; 16 MiB
                     0x40000000 + 4 * 0xF00: 0x40008001, 0x40008000 + 4: 0x4700105E,  # a page of 4 KiB
                     **{0x40008000 + 4 * n: 0x4701005D for n in range(0x10, 0x20)}}, size=4)  # and one of 64 KiB
    found = armwalk.walk(regime(0, aarch64=False), vaddr, tables)
    assert (found.paddr, found.level) == (paddr, level)


def test_walks_32bit_addresses_with_64bit_entries():
    # The upper GiB has a table of its own, as in Linux: for so little it starts one level further down.
    tables = Memory({0x50000000 + 8: 0x47200701, 0x40000000 + 8: 0x40001003, 0x40001000: 0x46000701})
    split = regime(1 << 31 | 2 << 16, aarch64=False)
    assert armwalk.walk(split, 0xC0212345, tables).paddr == 0x47212345
    assert armwalk.walk(split, 0x40012345, tables).paddr == 0x46012345


def test_refuses_what_it_does_not_implement():
    with pytest.raises(armwalk.Unsupported, match="TCR_EL1"):
        armwalk.walk(regime(TCR_4K & ~(3 << 30)), KERNEL, SMALL)


def test_a_tag_is_not_part_of_the_address():
    kernel, user = 0xFFFF_0000_1234_5678, 0x0000_FFFF_1234_5678
    for tag in (0x00, 0x5A, 0xF4):
        for address in (kernel, user):
            assert armwalk.canonical(regime(TCR_4K), address & (1 << 56) - 1 | tag << 56) == address


FAILS = [  # as the assembler encodes them
    *((A64, code) for code in (0xC8A17C62, 0x88E1FC62, 0x08A17C62, 0x48227CC4, 0x0862FCC4,  # cas casal casb casp caspal
                               0xC8007C41, 0x8800FC41, 0x08007C41, 0xC8200C41)),  # stxr stlxr stxrb stxp
    *((A32, code) for code in (0xE1820F91, 0x01820F91, 0xE1C20F91, 0xE1A40F92, 0xE1820E91, 0xE1A40E92)),
    *((T32, code) for code in (0x1002E842, 0x1F40E8C2, 0x2370E8C4, 0x1FE0E8C2))]
STORES = [
    *((A64, code) for code in (0xC89FFC41, 0xC89F7C41, 0xF8210062, 0xF8218062, 0xF9000041)),  # stlr stllr ldadd swp str
    *((A32, code) for code in (0xE182FC91, 0xE5821000, 0xE1C420F0)),  # stl str strd
    *((T32, code) for code in (0x1FAFE8C2, 0x2300E9C4))]


def test_knows_the_instructions_that_can_fail_to_store():
    assert [pair for pair in FAILS if not Cpu.may_store_old(pair[1], pair[0])] == []
    assert [pair for pair in STORES if Cpu.may_store_old(pair[1], pair[0])] == []


@pytest.mark.parametrize("isa, code, before, after, failed", [
    (A64, 0xC8A17C62, {"x1": 5}, {"x1": 5}, False), (A64, 0xC8A17C62, {"x1": 6}, {"x1": 5}, True),  # cas x1, x2, [x3]
    (A64, 0x08A17C62, {"x1": 0x1105}, {"x1": 5}, False),  # casb compares one byte
    (A64, 0x48227CC4, {"x2": 1, "x3": 2}, {"x2": 1, "x3": 3}, True),  # casp x2, x3, ...
    (A64, 0xC8A17C62, {}, {"x1": 5}, None),  # an interrupt came between, so the registers before are not known
    (A64, 0xC8007C41, {}, {"x0": 1}, True), (A64, 0xC8007C41, {}, {"x0": 0}, False),  # stxr w0, ...
    (A32, 0xE182EF91, {}, {"lr": 1}, True), (A32, 0xE1820F91, {}, {"r0": 0}, False),  # strex lr, ...; strex r0, ...
    (T32, 0x1002E842, {}, {"r0": 1}, True), (T32, 0x1F40E8C2, {}, {"r0": 1}, True)])
def test_tells_a_failed_exchange_by_the_registers(isa, code, before, after, failed):
    assert Cpu.has_failed(code, isa, before, after) is failed


LAYOUT = LAYOUTS["0dfe1a50ed06c99e3d42b260cb997bc506d5e2d0"]
V7, V8, AARCH64, EL2, EL3 = (1 << bit for bit in (5, 26, 27, 30, 31))
MODERN = V7 | V8 | AARCH64


class Stopped:
    """A replay of which only the CPU's state in QEMU's memory matters."""

    cpu_address = 0x1000

    def __init__(self, **registers):
        self.memory = {}
        for name, value in registers.items():
            size = {"pstate": 4, "cpsr": 4, "aarch64": 1}.get(name, 8)
            at = self.cpu_address + LAYOUT.env + LAYOUT.registers[name] + (size if name.endswith("_el") else 0)  # EL1's
            self.memory |= {at + n: byte for n, byte in enumerate(value.to_bytes(size, "little"))}

    def host_memory(self, address, size):
        return bytes(self.memory.get(address + n, 0) for n in range(size))

    ram = {}  # start of a piece: its bytes

    def host_address(self, paddr):
        return next((start for start, data in self.ram.items() if start <= paddr < start + len(data)), None)

    def physical(self, paddr, size):
        start = self.host_address(paddr)
        return self.ram[start][paddr - start:paddr - start + size]


class Kernel:
    """The symbols of a kernel."""

    def __init__(self, **symbols):
        self.symbol = symbols.get


@pytest.mark.parametrize("reason, state", [
    ("Cortex-M", {"features": V7 | 1 << 9}), ("without an MMU", {"features": V7 | 1 << 7}), ("older than ARMv7", {"features": 1 << 15}),
    ("code at EL2", {"features": MODERN | EL2, "aarch64": 1, "pstate": 9}),
    ("hypervisor or monitor mode", {"features": V7 | EL2, "cpsr": 0x1A}),
    ("secure state", {"features": MODERN | EL3, "aarch64": 1, "pstate": 5}),
    ("runs at EL2", {"features": MODERN | EL2, "aarch64": 1, "hcr_el2": 1 << 27 | 1 << 31 | 1 << 34}),  # its user mode
    ("hypervisor of its own", {"features": MODERN | EL2, "aarch64": 1, "pstate": 5, "hcr_el2": 1 | 1 << 31}),
    ("big-endian", {"features": MODERN, "aarch64": 1, "pstate": 5, "sctlr_el": 1 << 25}),
])
def test_refuses_a_guest_by_its_name(reason, state):
    with pytest.raises(ReplayError, match=reason):
        Cpu(Stopped(**state), LAYOUT)


def test_takes_a_guest_that_only_has_these_levels():
    linux = Cpu(Stopped(features=MODERN | EL2 | EL3, aarch64=1, pstate=5, scr_el3=1 << 10 | 1, hcr_el2=1 << 31, pc=0x1234), LAYOUT)
    assert (linux.pc, linux.user, linux.regime.aarch64) == (0x1234, False, True)


@pytest.mark.parametrize("linux", [True, False])
def test_reads_the_user_table_that_a_32bit_kernel_does_not_walk(linux):
    """CONFIG_CPU_TTBR0_PAN sets EPD0, A1 and T0SZ=7 while the kernel works."""
    stopped = Stopped(features=V7 | 1 << 24, cpsr=0x13, sctlr_el=1, tcr_el=1 << 31 | 1 << 22 | 2 << 16 | 1 << 7 | 7,
                      ttbr0_el=0x1000, ttbr1_el=0x2000)
    block = 1 << 10 | 1
    stopped.ram = {0x1000: struct.pack("<4Q", 0x40000000 | block, 0, 0, 0), 0x2000: struct.pack("<2Q", 0, 0x60000000 | block),
                   0x60000000: b"Linux version"}
    cpu = Cpu(stopped, LAYOUT)
    kernel = Kernel(_text=0xC0208000, **({"init_task": 0xC0300000} if linux else {}))
    assert cpu.find_kernel(kernel, 0xC0200000, b"Linux version") == 0
    if linux:
        assert cpu.translate(0x12345) == 0x40012345
    else:  # what else can it mean that a system does not use the table?
        with pytest.raises(ReplayError, match="no process's page tables are loaded"):
            cpu.translate(0x12345)


@pytest.mark.parametrize("kept, found", [(0x40300000 | 7 << 48, 0x80012345), (0x40201000, None), (0, None)])
def test_finds_the_user_table_that_software_pan_puts_away(kept, found):
    """4 KiB pages, 39-bit addresses. The kernel is at 0x40200000; TTBR0 has its empty page while it works."""
    stopped = Stopped(features=MODERN, aarch64=1, pstate=5, sctlr_el=1, tcr_el=25 << 16 | 2 << 30 | 25, ttbr0_el=0x40201000,
                      ttbr1_el=0x40202000)
    block, image = 1 << 10 | 1, 0x40000000  # 1 GiB each
    stopped.ram = {0x40200000: b"Linux version".ljust(0x1000, b"\0") + bytes(0x1000) + struct.pack("<Q", image | block).ljust(0x1000, b"\0"),
                   0x40300000: struct.pack("<Q", 0x80000000 | block),
                   0x40400000: struct.pack("<3Q", 0, kept, 0)}
    cpu = Cpu(stopped, LAYOUT)
    base = 0xFFFFFF8000000000
    kernel = Kernel(_text=base + 0x200000, __init_begin=base + 0x210000, __init_end=base + 0x310000, _end=base + 0x320000,
                    swapper_pg_dir=base + 0x202000)
    assert cpu.find_kernel(kernel, base + 0x200000, b"Linux version") == 0
    assert cpu.lacks_tables(0x12345) and not cpu.lacks_tables(base)
    cpu.find_tables({"task": {"task": base + 0x400000}, "types": {"task_struct.thread_info": 0, "thread_info.ttbr0": 8}})
    if found:
        assert cpu.translate(0x12345) == found
    else:  # a kernel thread
        with pytest.raises(ReplayError, match="no process's page tables are loaded"):
            cpu.translate(0x12345)


def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


def memory(**pieces):
    """read(address, size) for pieces named by their address."""
    ram = {int(name[1:], 16): data for name, data in pieces.items()}

    def read(addr, size):
        return next((data[addr - start:addr - start + size] for start, data in ram.items() if start <= addr and addr + size <= start + len(data)), None)
    return read


def relative(place, target):
    return target - place & 0x7FFFFFFF


# The kernel's memset, which keeps data in `lr` in its middle part, then arm_copy_from_user, then code without a way back.
INDEX = 0xC1D00000
TABLE = memory(_c1d00000=words(
    relative(INDEX, 0xC131BA68), relative(INDEX + 4, 0xC1D90000), relative(INDEX + 8, 0xC131BDA4), 1,
    relative(INDEX + 16, 0xC131DFE0), 0x80B0B0B0, relative(INDEX + 24, 0xC131E004), 0x808410B0, relative(INDEX + 32, 0xC131E044), 0x80B0B0B0),
    _c1d90000=words(0x81019BB1, 0x0D8481B0),  # sp = r11, pop {r0, r2, r3}, pop {r4, r11, lr}
    _c0001000=words(0x88888888, 0xC0333DC8), _c0002000=words(0, 2, 3, 0x44444444, 0xC0003000, 0xC0555555))


@pytest.mark.parametrize("pc, registers, caller", [
    (0xC131E014, {13: 0xC0001000, 14: 0x5A5A5A5A}, {8: 0x88888888, 13: 0xC0001008, 15: 0xC0333DC8}),  # memset, in the middle
    (0xC131DFE4, {13: 0xC0001000, 14: 0xC0333DC8}, {8: 8, 13: 0xC0001000, 15: 0xC0333DC8}),  # and before it saves anything
    (0xC131BAC0, {11: 0xC0002000, 13: 0xC0001FF0}, {4: 0x44444444, 11: 0xC0003000, 13: 0xC0002018, 15: 0xC0555554}),
    (0xC131BE00, {13: 0xC0001000}, None),  # the tables say that there is no way back
    (0xC0100000, {13: 0xC0001000}, None),  # before the first entry
    (0xC131E014, {13: 0xC0009000}, None),  # the stack cannot be read
])
def test_finds_the_caller_of_assembly_that_uses_lr_for_data(pc, registers, caller):
    before = [registers.get(n, n) for n in range(15)] + [pc]
    found = unwind32.caller(TABLE, (INDEX, INDEX + 40), before)
    assert (found and {n: found[n] for n in caller}) == caller if caller else found is None


@pytest.mark.parametrize("code, addr, thumb, call, target", [
    (0xEB3FA885, 0xC0333DC4, False, True, 0xC131DFE0), (0xEA000050, 0xC0300140, False, False, 0xC0300288),
    (0xEAFFFFE3, 0xC03001B0, False, False, 0xC0300144), (0xFFB1F330, 0xC02085FA, True, True, 0xC0539560),
    (0xBD41F1B2, 0xC020899A, True, False, 0xC03BB420), (0xBAF7F001, 0xC0208422, True, False, 0xC0209A14),
    (0xEB3FA885, 0xC0333DC4, False, False, None), (0xE12FFF33, 0xC0333DC4, False, True, None)])  # not a jump; blx r3
def test_knows_where_32bit_calls_lead(code, addr, thumb, call, target):
    assert unwind32.leads_to(code, addr, thumb, call) == target


class Registers(Cpu):
    """A CPU of which only the general registers matter."""

    def __init__(self):
        self._zero_block = 64


MINUS = 1 << 64


@pytest.mark.parametrize("code, registers, step, whole", [
    (0xD50B7427, {"x7": 0x1057}, (0x1040, 64), (0x1040, 64)),  # dc zva, x7
    # memset(0x1800, 0x2c00 bytes): up to the next page, then whole pages, then the rest
    (0x19C20420, {"x0": 0x1800, "x1": 0x2C00}, (0x1800, 0x800), (0x1800, 0x800)),
    (0x19C24420, {"x0": 0x4400, "x1": MINUS - 0x2400}, (0x2000, 0x1000), (0x2000, 0x2000)),
    (0x19C28420, {"x0": 0x4400, "x1": MINUS - 0x400}, (0x4000, 0x400), (0x4000, 0x400)),
    # memcpy to 0x1800 from 0x9c00: the source is at the end of a page first
    (0x19010440, {"x0": 0x1800, "x1": 0x9C00, "x2": 0x2000}, (0x1800, 0x400), (0x1800, 0x400)),
    (0x19810440, {"x0": 0x3000, "x1": 0xA400, "x2": MINUS - 0x600}, (0x2A00, 0x200), (0x2A00, 0x600)),
    # memmove to 0x1800 from 0x1400, which overlap: from the end down
    (0x1D010440, {"x0": 0x1800, "x1": 0x1400, "x2": 0x1900}, (0x3000, 0x100), (0x3000, 0x100)),
    (0x1D410440, {"x0": 0x1800, "x1": 0x1400, "x2": 0x1800}, (0x2400, 0xC00), (0x2400, 0xC00)),
    (0x1D810440, {"x0": 0x1800, "x1": 0x1400, "x2": 0x800}, (0x1800, 0x800), (0x1800, 0x800)),
    (0x19C28420, {"x0": 0x4400, "x1": 0}, None, None),  # nothing left to do
    (0xF9000041, {}, None, None),  # str
])
def test_knows_what_a_memory_instruction_writes(code, registers, step, whole):
    cpu = Registers()
    assert cpu._extent(code, lambda n: registers.get(f"x{n}", 0), False) == step
    assert cpu.silent_block(code, registers) == whole


NEW = {"task_struct.pid": 0x10, "task_struct.tgid": 0x14, "task_struct.comm": 0x20, "task_struct.mm": 0x30, "task_struct.tasks": 0x40,
       "task_struct.thread_info": 0, "thread_info.task": None, "thread_info.preempt_count": 8, "stack": 0x4000}
OLD = NEW | {"task_struct.thread_info": None, "thread_info.task": 0, "thread_info.preempt_count": 8}
TASK = b"".join([struct.pack("<QQII", 0, 0x10000, 42, 41), bytes(8), b"worker/0:1\0junk1", struct.pack("<Q", 0)])


def tasks(symbols, memory, types):
    def read(addr, size):
        return next((data[addr - start:addr - start + size] for start, data in memory.items() if start <= addr < start + len(data)), None)
    return Tasks(symbols.get, read, types, 8)


def test_finds_the_task_where_each_kernel_keeps_it():
    word = struct.Struct("<Q").pack
    new = tasks({"__entry_task": 0x100, "__per_cpu_offset": 0x500}, {0x500: word(0x1000), 0x1100: word(0x9000), 0x9000: TASK}, NEW)
    expected = {"task": 0x9000, "comm": "worker/0:1", "pid": 42, "tgid": 41, "kernel_thread": True, "running": "hard interrupt"}
    assert new.running(0x20000, None) == expected
    assert new.running(0x20000, 0x9000) == expected  # from SP_EL0
    # Kernels before 4.10 have a structure below the stack that points to the task.
    old = tasks({}, {0x20000: word(0x9000) + struct.pack("<I", 0x100), 0x9000: TASK}, OLD)
    assert old.running(0x23F00, None) == expected | {"running": "soft interrupt"}


def test_says_nothing_about_a_task_it_cannot_read():
    assert tasks({}, {}, NEW).running(0x20000, None) is None
    assert tasks({"__entry_task": 0x100}, {0x100: bytes(8)}, NEW).running(0x20000, None) is None
    # The plugin follows one pointer. A kernel that has the task below each stack has no such pointer.
    assert tasks({"init_task": 0x9000}, {0x9000: TASK + bytes(16)}, OLD).for_plugin(lambda vaddr: vaddr) is None


def elf32(tmp_path, symbols):
    names = b"\0.text\0.symtab\0.strtab\0" + b"".join(name.encode() + b"\0" for name, *_ in symbols)
    table = bytes(16) + b"".join(struct.pack("<IIIBBH", names.index(name.encode() + b"\0"), value, size, kind, 0, 1)
                                 for name, value, size, kind in symbols)
    header = b"\x7fELF\1\1\1".ljust(16, b"\0") + struct.pack(
        "<HHIIIIIHHHHHH", 2, 40, 1, 0, 0, 52 + 64 + len(table) + len(names), 0, 52, 0, 0, 40, 4, 3)
    sections = [(0,) * 10, (1, 1, 6, 0x8000, 52, 64, 0, 0, 4, 0), (7, 2, 0, 0, 116, len(table), 3, 1, 4, 16),
                (15, 3, 0, 0, 116 + len(table), len(names), 0, 0, 1, 0)]
    path = tmp_path / "kernel"
    path.write_bytes(header + bytes(range(64)) + table + names + b"".join(struct.pack("<10I", *section) for section in sections))
    return Elf(path)


def test_names_functions_of_a_32bit_kernel(tmp_path):
    elf = elf32(tmp_path, [("$a", 0x8000, 0, 0), ("arm_code", 0x8000, 16, 2), ("thumb_code", 0x8011, 8, 2), ("$t", 0x8010, 0, 0),
                           ("$d.7", 0x8014, 0, 0)])
    assert elf.function_at(0x8004) == ("arm_code", 4)
    assert elf.function_at(0x8016) == ("thumb_code", 6)
    assert elf.symbol("thumb_code") == 0x8010
    assert elf.function_at(0x8019) is None
    assert elf.read(0x8010, 4) == bytes([16, 17, 18, 19])
