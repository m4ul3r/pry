"""The plugin's log: one 104-byte record per piece of a store that touched the watched bytes."""
from __future__ import annotations

import mmap
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from ..transport import BridgeError

_RECORD = struct.Struct("<QQQQIIHHBBBB32s16siI")  # struct rec in native/lastwrite.c
STORE, UNSEEN, UNRESOLVED, INITIAL, END, STATE = 1, 2, 3, 4, 5, 6
A64, A32, T32 = 1, 2, 3  # `isa`; 0 is x86


@dataclass(frozen=True, slots=True)
class Record:
    icount: int
    pc: int
    vaddr: int
    paddr: int
    code: int  # the instruction's first four bytes
    isa: int
    size: int
    store: int
    kind: int
    user: bool
    io: bool
    mmu: int
    data: bytes
    comm: str
    pid: int
    uncounted: bool  # the instruction raised an exception, so it has no number of its own

    def covers(self, start: int, size: int) -> bool:
        return self.paddr < start + size and start < self.paddr + self.size


def read(path: Path, segments: Iterable[tuple[int, int]]) -> Iterator[Record]:
    """Records that touch the physical `segments`, and those that belong to no address."""
    segments = list(segments)
    if not path.exists() or path.stat().st_size < _RECORD.size:
        raise BridgeError("the plugin wrote no log")
    with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        count, rest = divmod(len(data), _RECORD.size)
        last = _RECORD.unpack_from(data, (count - 1) * _RECORD.size)
        if rest or last[8] != END or last[0] != count - 1:
            raise BridgeError("the plugin's log is incomplete")
        for raw in _RECORD.iter_unpack(data):
            paddr, size, kind = raw[3], raw[6], raw[8]
            if kind == END or kind not in (UNRESOLVED, STATE) and not any(
                paddr < start + length and start < paddr + size for start, length in segments
            ):
                continue
            yield Record(*raw[:9], bool(raw[9]), bool(raw[10]), raw[11], raw[12][:size],
                         raw[13].split(b"\0")[0].decode("latin-1"), raw[14], bool(raw[15]))
