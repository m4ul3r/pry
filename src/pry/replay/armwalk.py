"""ARM page tables, read the way the CPU reads them but without asking who may use a page.

QEMU's own `gva2gpa` translates as a load at the current exception level. It calls a kernel address unmapped
while user code runs, and a user address unmapped in a kernel with PAN.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

Read = Callable[[int, int], bytes]  # (physical address, size); raises NotRam


class NotRam(Exception):
    """There is no memory at a physical address."""


class Unsupported(Exception):
    """A set-up that this walk does not implement; the message names it."""


@dataclass(frozen=True, slots=True)
class Regime:
    """The registers that say where the tables of EL1 and EL0 are."""

    aarch64: bool  # EL1 is 64-bit
    v8: bool  # the CPU is ARMv8 or later
    sctlr: int
    tcr: int
    ttbr0: int
    ttbr1: int


@dataclass(frozen=True, slots=True)
class Walk:
    paddr: int | None  # None: nothing is mapped there
    level: int
    entry: int | None  # physical address of the last entry that was read; None if no table was


def _bits(value: int, low: int, count: int) -> int:
    return value >> low & (1 << count) - 1


def canonical(regime: Regime, vaddr: int) -> int:
    """`vaddr` without a tag in its top byte."""
    if not regime.aarch64:
        return vaddr
    low = vaddr & (1 << 56) - 1
    return low | 0xFF << 56 if vaddr >> 55 & 1 else low


def is_kernel(regime: Regime, vaddr: int) -> bool:
    """Whether `vaddr` belongs to the tables that all processes share."""
    if regime.aarch64:
        return bool(vaddr >> 55 & 1)
    return vaddr >= 0x80000000  # Linux gives user mode 1, 2 or 3 GiB; the lowest split is at 2 GiB for most


def walk(regime: Regime, vaddr: int, read: Read) -> Walk:
    if regime.sctlr & 1 == 0:  # the MMU is off
        paddr = _bits(vaddr, 0, 56) if regime.aarch64 else vaddr
        return Walk(None if paddr >> 52 else paddr, 0, None)
    try:
        if regime.aarch64:
            return _walk_long(vaddr, read, _start_aarch64(regime, vaddr))
        if vaddr >> 32:
            return Walk(None, 0, None)
        if regime.tcr >> 31 & 1:
            return _walk_long(vaddr, read, _start_lpae(regime, vaddr))
        return _walk_short(regime, vaddr, read)
    except NotRam:  # an entry points to a table that cannot be one
        return Walk(None, 0, None)


@dataclass(frozen=True, slots=True)
class _Tables:
    base: int
    page: int  # log2 of the granule
    size: int  # input address bits
    output: int  # output address bits
    field: int  # end of the address field in a descriptor
    lpa2: bool  # TCR.DS: descriptors keep address bits 50 and 51 where shareability was


_OUTPUT_BITS = {0: 32, 1: 36, 2: 40, 3: 42, 4: 44, 5: 48, 6: 52}


def _start_aarch64(regime: Regime, vaddr: int) -> _Tables | None:
    """None when `vaddr` lies between the two halves."""
    tcr, high = regime.tcr, vaddr >> 55 & 1
    page = {1: 14, 2: 12, 3: 16}.get(_bits(tcr, 30, 2)) if high else {0: 12, 1: 16, 2: 14}.get(_bits(tcr, 14, 2))
    output = _OUTPUT_BITS.get(_bits(tcr, 32, 3))
    if page is None or output is None:
        raise Unsupported("a reserved page or address size in TCR_EL1")
    lpa2 = bool(tcr >> 59 & 1) and page != 16
    if page != 16 and not lpa2:
        output = min(output, 48)
    size = 64 - _bits(tcr, 16 if high else 0, 6)
    if not 16 <= size <= (52 if page == 16 or lpa2 else 48):
        raise Unsupported(f"{size}-bit addresses with {1 << page - 10} KiB pages")
    if _bits(vaddr, size, 55 - size) != ((1 << 55 - size) - 1 if high else 0):
        return None
    ttbr = regime.ttbr1 if high else regime.ttbr0
    base = _bits(ttbr, 0, 48)
    if output > 48:
        base = base & ~0x3F | _bits(ttbr, 2, 4) << 48
    return _Tables(base, page, size, output, 50 if lpa2 else 48, lpa2)


def _start_lpae(regime: Regime, vaddr: int) -> _Tables | None:
    low, high = _bits(regime.tcr, 0, 3), _bits(regime.tcr, 16, 3)
    if high:
        upper = vaddr >= (1 << 32) - (1 << 32 - high)
    else:
        upper = vaddr >= 1 << 32 - low
    if not upper and vaddr >> 32 - low:
        return None  # between the two
    base = _bits(regime.ttbr1 if upper else regime.ttbr0, 0, 48)
    # Bits 40 to 47 of an entry must be zero on ARMv8. Older CPUs ignore them.
    return _Tables(base, 12, 32 - (high if upper else low), 40, 48 if regime.v8 else 40, False)


def _walk_long(vaddr: int, read: Read, tables: _Tables | None) -> Walk:
    """64-bit descriptors: AArch64, and AArch32 with LPAE."""
    if tables is None or tables.base >> tables.output:
        return Walk(None, 0, None)
    page, stride = tables.page, tables.page - 3
    level = 4 - (tables.size - 4) // stride
    shift = page + stride * (3 - level)
    index_bits = tables.size - shift
    base = tables.base & ~((1 << index_bits + 3) - 1)
    # The first level at which a block may end the walk. With 64 KiB pages it depends on the CPU model.
    blocks = {12: 0 if tables.lpa2 else 1, 14: 1 if tables.lpa2 else 2, 16: 1}[page]
    while True:
        entry = base + 8 * _bits(vaddr, shift, index_bits)
        descriptor = int.from_bytes(read(entry, 8), "little")
        last = level == 3 or not descriptor & 2
        if not descriptor & 1 or last and (level < blocks or level == 3 and not descriptor & 2):
            return Walk(None, level, entry)
        output = descriptor & (1 << tables.field) - (1 << page)
        if tables.output == 52:
            output |= _bits(descriptor, 8, 2) << 50 if tables.lpa2 else _bits(descriptor, 12, 4) << 48
        elif output >> tables.output:
            return Walk(None, level, entry)  # beyond the configured address size
        if last:
            if page == 16 and level == 1 and tables.output != 52:
                raise Unsupported("a block of 4 TiB in the page tables")
            offset = (1 << shift) - 1
            return Walk(output & ~offset | vaddr & offset, level, entry)
        base, index_bits = output, stride
        level, shift = level + 1, shift - stride


def _walk_short(regime: Regime, vaddr: int, read: Read) -> Walk:
    """32-bit descriptors: two levels, with sections of 1 MiB and pages of 4 KiB."""
    split = _bits(regime.tcr, 0, 3)
    if split and vaddr >> 32 - split:
        base, bits = regime.ttbr1 & ~0x3FFF, 12
    else:
        base, bits = regime.ttbr0 & ~((1 << 14 - split) - 1), 12 - split
    entry = (base & 0xFFFFFFFF) + 4 * _bits(vaddr, 20, bits)
    descriptor = int.from_bytes(read(entry, 4), "little")
    if descriptor & 3 == 0:
        return Walk(None, 1, entry)
    if descriptor & 2:
        if descriptor >> 18 & 1:  # a supersection, 16 MiB
            high = _bits(descriptor, 20, 4) << 32 | _bits(descriptor, 5, 4) << 36
            return Walk(high | descriptor & 0xFF000000 | vaddr & 0xFFFFFF, 1, entry)
        return Walk(descriptor & 0xFFF00000 | vaddr & 0xFFFFF, 1, entry)
    entry = (descriptor & 0xFFFFFC00) + 4 * _bits(vaddr, 12, 8)
    descriptor = int.from_bytes(read(entry, 4), "little")
    if descriptor & 3 == 0:
        return Walk(None, 2, entry)
    if descriptor & 2:
        return Walk(descriptor & 0xFFFFF000 | vaddr & 0xFFF, 2, entry)
    return Walk(descriptor & 0xFFFF0000 | vaddr & 0xFFFF, 2, entry)
