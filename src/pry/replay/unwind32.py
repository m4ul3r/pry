"""Who called this 32-bit ARM code? From the unwind tables that Linux carries for itself.

GDB does not find them, because the kernel's section has another name than usual. It knows its way through compiled
code, but in assembly it guesses: when memcpy, memset or a copy to user space keeps data in `lr`, it takes that for the
return address, and it gets lost where the kernel changes stacks for an interrupt. The tables are described in
"Exception Handling ABI for the Arm Architecture", sections 6, 7 and 10.

`guest.py` loads this file inside GDB, so it must not import the pry package.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator

Read = Callable[[int, int], "bytes | None"]
SP, LR, PC = 13, 14, 15


def _word(read: Read, addr: int) -> int:
    data = read(addr & 0xFFFFFFFF, 4)
    if data is None:
        raise LookupError(f"cannot read {addr:#x}")
    return int.from_bytes(data, "little")


def _relative(place: int, value: int) -> int:
    """An address that a table keeps as 31 bits relative to the place itself."""
    return place + ((value & 0x7FFFFFFF ^ 0x40000000) - 0x40000000) & 0xFFFFFFFF


def _steps(read: Read, table: tuple[int, int], pc: int) -> bytes | None:
    """The bytes that say how to undo what the code around `pc` did to the stack."""
    low, high = table[0], table[1] - 8  # entries of eight bytes, sorted by the address where the code begins
    if low > high or pc < _relative(low, _word(read, low)):
        return None
    while low < high:
        middle = low + (high - low + 8) // 16 * 8
        if _relative(middle, _word(read, middle)) <= pc:
            low = middle
        else:
            high = middle - 8
    place = low + 4
    entry = _word(read, place)
    if entry == 1:  # "cannot unwind"
        return None
    if not entry >> 31:
        place = _relative(place, entry)
        entry = _word(read, place)
    if entry >> 24 == 0x80:
        return entry.to_bytes(4, "big")[1:]
    if entry >> 24 in (0x81, 0x82):
        more = range(place + 4, place + 4 + 4 * (entry >> 16 & 0xFF), 4)
        return entry.to_bytes(4, "big")[2:] + b"".join(_word(read, at).to_bytes(4, "big") for at in more)
    return None


def caller(read: Read, table: tuple[int, int], registers: list[int]) -> list[int] | None:
    """r0 to r15 of the function that called the one with these `registers`, or None if the tables do not say.
    They describe the code between its first and its last change of the stack, so the result needs a check."""
    try:
        steps = _steps(read, table, registers[PC])
        return None if steps is None else _undo(read, iter(steps), list(registers))
    except (LookupError, StopIteration):
        return None


def _undo(read: Read, steps: Iterator[int], r: list[int]) -> list[int] | None:
    def pop(numbers: Iterable[int]) -> None:
        at = r[SP]
        r[SP] = 0
        for number in numbers:
            r[number] = _word(read, at)
            at += 4
        r[SP] = r[SP] or at  # unless it was among them

    r[PC] = 0
    for step in steps:
        if step < 0x40:
            r[SP] += (step << 2) + 4
        elif step < 0x80:
            r[SP] -= (step - 0x40 << 2) + 4
        elif step < 0x90:
            mask = (step & 15) << 8 | next(steps)
            if not mask:
                return None
            pop(4 + n for n in range(12) if mask >> n & 1)
        elif step < 0xA0:
            if step & 15 in (SP, PC):
                return None
            r[SP] = r[step & 15]
        elif step < 0xB0:
            pop([*range(4, 5 + (step & 7)), *([LR] if step & 8 else [])])
        elif step == 0xB0:
            break
        elif step == 0xB1:
            mask = next(steps)
            if not 0 < mask < 16:
                return None
            pop(n for n in range(4) if mask >> n & 1)
        elif step == 0xB2:
            value = shift = 0
            while True:
                part = next(steps)
                value |= (part & 0x7F) << shift
                shift += 7
                if part < 0x80:
                    break
            r[SP] += 0x204 + (value << 2)
        elif step == 0xB3 or 0xB8 <= step < 0xC0:  # floating-point registers, with one word more
            r[SP] += 8 * (((next(steps) & 15) if step == 0xB3 else step & 7) + 1) + 4
        elif step in (0xC8, 0xC9) or 0xD0 <= step < 0xD8:
            r[SP] += 8 * (((next(steps) & 15) if step < 0xD0 else step & 7) + 1)
        else:
            return None
    r[PC] = (r[PC] or r[LR]) & ~1  # without the mark for Thumb code
    return r


def leads_to(code: int, addr: int, thumb: bool, call: bool) -> int | None:
    """Where the `bl` (or with `call` false, the branch) in `code`, at `addr`, goes. None for other instructions."""
    if not thumb:
        kind = code >> 24 & 15
        if code >> 28 == 15 or kind != (11 if call else 10):
            return None
        return addr + 8 + 4 * ((code & 0xFFFFFF ^ 0x800000) - 0x800000) & 0xFFFFFFFF
    first, second = code & 0xFFFF, code >> 16
    if first >> 11 != 0b11110 or second & 0xD000 != (0xD000 if call else 0x9000):
        return None
    sign = first >> 10 & 1
    high, low = (1 ^ (second >> bit & 1) ^ sign for bit in (13, 11))
    offset = sign << 24 | high << 23 | low << 22 | (first & 0x3FF) << 12 | (second & 0x7FF) << 1
    return addr + 4 + ((offset ^ 1 << 24) - (1 << 24)) & 0xFFFFFFFF
