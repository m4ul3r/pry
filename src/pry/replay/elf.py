"""Just enough ELF to name an address and to read a file's own bytes back."""
from __future__ import annotations

import bisect
import mmap
import struct
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

_SHF_EXEC = 4
_SHT_SYMTAB, _SHT_NOTE, _SHT_NOBITS, _SHT_DYNSYM = 2, 7, 8, 11
_STT_FUNC = 2


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    kind: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int

    def holds(self, addr: int) -> bool:
        return bool(self.addr) and self.addr <= addr < self.addr + self.size


class Elf:
    ARM, X86_64, AARCH64 = 40, 62, 183  # `machine`

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        with self.path.open("rb") as handle:
            self._map = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        if self._map[:4] != b"\x7fELF" or self._map[4] not in (1, 2) or self._map[5] != 1:
            raise ValueError(f"{path} is not a little-endian ELF file")
        self._is_64bit = self._map[4] == 2
        self.machine, = struct.unpack_from("<H", self._map, 0x12)
        shoff, = struct.unpack_from("<Q", self._map, 0x28) if self._is_64bit else struct.unpack_from("<I", self._map, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", self._map, 0x3A if self._is_64bit else 0x2E)
        header = struct.Struct("<IIQQQQIIQQ" if self._is_64bit else "<IIIIIIIIII")
        raw = [header.unpack_from(self._map, shoff + i * shentsize) for i in range(shnum)]
        names = raw[shstrndx][4] if raw else 0
        self.sections = [
            Section(self._str(names + n), kind, flags, addr, offset, size, link)
            for n, kind, flags, addr, offset, size, link, *_ in raw
        ]

    def _str(self, offset: int) -> str:
        return self._map[offset:self._map.find(b"\0", offset)].decode("utf-8", "replace")

    @cached_property
    def build_id(self) -> str | None:
        for section in self.sections:
            if section.kind == _SHT_NOTE and section.name == ".note.gnu.build-id":
                return self._map[section.offset + 16:section.offset + section.size].hex()
        return None

    def _entries(self, data: bytes) -> list[tuple[int, int, int, int, int]]:
        """(name, info, section, value, size) of each symbol."""
        if self._is_64bit:
            return [(name, info, index, value, size) for name, info, _, index, value, size in struct.iter_unpack("<IBBHQQ", data)]
        return [(name, info, index, value, size) for name, value, size, info, _, index in struct.iter_unpack("<IIIBBH", data)]

    @cached_property
    def _symbols(self) -> list[tuple[int, int, int, str]]:
        """(address, size, type, name) of the full symbol table, or of the dynamic one."""
        tables = {s.kind: s for s in self.sections if s.kind in (_SHT_SYMTAB, _SHT_DYNSYM)}
        table = tables.get(_SHT_SYMTAB) or tables.get(_SHT_DYNSYM)
        if table is None:
            return []
        strings = self.sections[table.link].offset
        found = []
        for offset, info, index, value, size in self._entries(self._map[table.offset:table.offset + table.size]):
            if index and offset and value:
                name, kind = self._str(strings + offset), info & 15
                if self.machine in (self.ARM, self.AARCH64) and name[:2] in ("$x", "$d", "$a", "$t") and name[2:3] in ("", "."):
                    continue  # marks where code and data begin, and names nothing
                if self.machine == self.ARM and kind == _STT_FUNC:
                    value &= ~1  # set for Thumb code
                found.append((value, size, kind, name))
        return found

    @cached_property
    def _by_name(self) -> dict[str, int]:
        return {name: value for value, _, _, name in self._symbols}

    def symbol(self, name: str) -> int | None:
        return self._by_name.get(name)

    @cached_property
    def _code(self) -> tuple[list[int], list[tuple[int, int, str]]]:
        """Labels in executable sections, each reaching at most to the next one."""
        found: dict[int, tuple[int, int, str]] = {}
        for value, size, kind, name in self._symbols:
            if kind in (0, _STT_FUNC, 10) and self.is_code(value) and not name.startswith((".L", "__pfx_")):
                best = found.get(value)
                if best is None or (kind != 0, size) > (best[0] != 0, best[1]):
                    found[value] = (kind, size, name)
        starts = sorted(found)
        return starts, [found[start] for start in starts]

    def is_code(self, addr: int) -> bool:
        return any(s.flags & _SHF_EXEC and s.holds(addr) for s in self.sections)

    def function_at(self, addr: int) -> tuple[str, int] | None:
        """(name, offset) of the code symbol covering `addr`; None rather than the nearest one."""
        if not self.is_code(addr):
            return None
        starts, entries = self._code
        index = bisect.bisect_right(starts, addr) - 1
        if index < 0:
            return None
        _, size, name = entries[index]
        offset = addr - starts[index]
        return None if size and offset >= size else (name, offset)

    def symbol_at(self, addr: int) -> tuple[str, int] | None:
        """(name, offset) of the code or data symbol covering `addr`."""
        found = max(((value, name) for value, size, _, name in self._symbols if value <= addr < value + max(size, 1)), default=None)
        return found and (found[1], addr - found[0])

    def read(self, addr: int, size: int) -> bytes | None:
        """The file's bytes for a link-time address."""
        for section in self.sections:
            if section.holds(addr) and section.kind != _SHT_NOBITS:
                start = section.offset + addr - section.addr
                return self._map[start:start + min(size, section.addr + section.size - addr)]
        return None
