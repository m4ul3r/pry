"""What last wrote these bytes, before a given point of a recorded run?

Several replays, so that the answer does not rest on the thing that produced it:

1. *Find.* A QEMU plugin logs every store at the address's page offset, which every mapping of the page
   shares. At the end point the address is translated and the bytes are read.
2. *Observe.* The host watches the RAM itself, from the oldest store that still owns a byte to the end
   point. It sees every writer, also those no plugin can see (device DMA, interrupt frames, page-table
   updates), and also when the value stays the same. Up to the end point, the CPU's state and the logged
   stores must equal those of the first replay, and the bytes there must be what the last write left.
3. *Describe.* Stop at the last write that the host saw, for the registers and the backtrace.
4. *Compare.* Once for each recording, QEMU and plugin, a replay runs to the recording's end and must
   match its console and instruction count.

Whatever does not fit together raises `Unknown` with the reason: no answer is better than a wrong one.

Every replay stops once, and nothing runs after that: stopping the VM can change what the guest does later
(see `Replay.run_to`).

"Before instruction N" is everything up to the moment instruction N executes. What a device or an interrupt
writes between N - 1 and N belongs to it, and so does an instruction that raises an exception there: QEMU
does not count that one.
"""
from __future__ import annotations

import json
import platform
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..paths import cache_home
from ..transport import BridgeError
from . import native, records
from .cleanup import Workdir
from .elf import Elf
from .host import HostWatch, HostWrite
from .layouts import LAYOUTS, Layout
from .records import Record
from .session import Recording, Replay, ReplayError, qmu_binary
from .symbols import GuestSymbols

PAGE = 0x1000


class Unknown(ReplayError):
    """The question has no answer that this tool can prove."""


@dataclass(frozen=True, slots=True)
class Segment:
    """Part of the range inside one page."""

    vaddr: int | None
    paddr: int
    size: int
    block: str
    ram_offset: int


@dataclass(slots=True)
class EndPoint:
    """The guest at the end point, as the first replay found it."""

    registers: dict[str, Any]
    state: Record  # the CPU just before the end point
    segments: list[Segment]
    data: bytes
    symbols: GuestSymbols
    task: dict[str, Any] | None
    task_argument: str | None  # tells the plugin where Linux keeps the running task
    level: int | None  # of the page-table entry, when that is what was asked about


@dataclass(slots=True)
class Event:
    """One instruction's stores to the range, or a change that no store explains.

    A string instruction (`rep movs`) counts once for each iteration; they make one event. An instruction
    that raised an exception is not counted: it ran after `icount` instructions, before the next one."""

    icount: int
    last: int
    pc: int
    kind: int
    pieces: list[Record] = field(default_factory=list)

    @property
    def counted(self) -> bool:
        return not self.pieces[0].uncounted

    @property
    def moment(self) -> tuple[int, int]:
        """Like `HostWrite.moment`."""
        return (self.last, 1) if self.counted else (self.icount, 0)

    def key(self) -> tuple[Any, ...]:
        return self.icount, self.last, self.pc, tuple((p.paddr, p.data) for p in self.pieces)


@dataclass(slots=True)
class Observed:
    """What the second replay saw."""

    events: list[Event]  # by the plugin, from the start
    initial: bytes  # at the start
    writes: list[HostWrite]  # by the host, from the oldest store that owns a byte
    data: bytes  # at the end point


def pages(address: int, length: int) -> Iterator[tuple[int, int]]:
    while length:
        size = min(length, PAGE - address % PAGE)
        yield address, size
        address, length = address + size, length - size


def debug_registers(address: int, length: int) -> int:
    """Hardware watchpoints needed: each covers 1, 2, 4 or 8 aligned bytes."""
    count = 0
    while length:
        size = next(s for s in (8, 4, 2, 1) if s <= length and address % s == 0)
        address, length, count = address + size, length - size, count + 1
    return count


class LastWrite:
    def __init__(
        self,
        recording: Recording,
        address: int,
        length: int = 8,
        *,
        physical: bool = False,
        end: int | None = None,
        symbols: Path | None = None,
        history: bool = False,
        pte: bool = False,
        progress: Callable[[str], None] = lambda _: None,
    ) -> None:
        if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
            raise BridgeError("last-write needs an x86-64 Linux host")
        if pte:
            if physical:
                raise BridgeError("a page-table entry is found from a virtual address, not a physical one")
            address, length, self.mapped = 0, 8, address  # the entry's own address is known at the end point
        else:
            self.mapped = None
        if length < 1 or not 0 <= address <= (1 << 64) - length:
            raise BridgeError("the address range is not valid")
        if debug_registers(address, min(length, 64)) > 4:
            raise BridgeError("the range needs more than the four hardware watchpoints there are: use at most "
                              "32 bytes, aligned to 8")
        self.recording = recording
        self.address, self.length, self.physical = address, length, physical
        self.end = recording.end_icount if end is None else end
        if not 1 < self.end <= recording.end_icount:
            raise BridgeError(f"the end point must be between instruction 2 and {recording.end_icount}, the end "
                              "of the recording")
        self.symbol_path = symbols or recording.vmlinux
        self.history = history
        self.progress = progress
        qemu = Path(recording.argv[0])
        build = Elf(qemu).build_id
        if build not in LAYOUTS:
            raise BridgeError(f"{qemu} (build {build}) is not a QEMU build pry knows; see pry.replay.layouts")
        self.layout: Layout = LAYOUTS[build]
        self.work: Workdir
        self.plugin: Path
        self.match_file: Path
        self.replays: list[str] = []
        self.matched: dict[str, Any] = {}

    def run(self) -> dict[str, Any]:
        answer: dict[str, Any] = {
            "recording": str(self.recording.path), "length": self.length, "end_icount": self.end,
            "address": f"{self.address if self.mapped is None else self.mapped:#x}",
            "space": "page-table entry" if self.mapped is not None else "physical" if self.physical else "virtual",
        }
        root = cache_home() / "replay"
        with Workdir(root / uuid.uuid4().hex[:12], qmu_binary()) as self.work:
            self.plugin = native.plugin(self.work)
            self.match_file = root / "matched" / f"{self.recording.fingerprint(self.plugin)}.json"
            try:
                answer |= {"status": "found", **self._answer()}
            except ReplayError as exc:
                answer |= {"status": "unknown", "reason": str(exc)}
        return answer | {"replays": self.replays, "matched_recording": self.matched}

    # -- replays ------------------------------------------------------------------------------------

    @contextmanager
    def _replay(self, purpose: str, *arguments: str) -> Iterator[Replay]:
        number = len(self.replays) + 1
        self.progress(f"replay {number}: {purpose}")
        plugin = ",".join([str(self.plugin), f"log={self.work.path / 'stores.log'}",
                           f"layout={self.layout.plugin_argument()}", *arguments])
        with Replay(self.recording, f"pry-{self.work.path.name}-{number}", self.work, plugin) as replay:
            yield replay
        self.replays.append(purpose)

    def _guest_at(self, point: EndPoint, icount: int, **question: Any) -> dict[str, Any]:
        """What GDB says about the guest at instruction `icount`."""
        with self._replay(f"describe the guest at instruction {icount}") as replay:
            replay.run_to(icount)
            return point.symbols.ask(self.work, server=replay.gdb_server(), **question)

    @contextmanager
    def _watched(self, purpose: str, point: EndPoint, arm: int) -> Iterator[tuple[Replay, HostWatch]]:
        """A replay in which the host sees every write to the range from instruction `arm` on."""
        info = self.work.path / "info.json"
        info.unlink(missing_ok=True)
        block = point.segments[0].block
        arguments = [f"ram={block}", f"info={info}", f"arm={arm}", f"end={self.end}",
                     *([f"task={point.task_argument}"] if point.task_argument else []),
                     *(f"pa={s.paddr:#x}:{s.size}:{s.ram_offset:#x}" for s in point.segments)]
        watch = None
        try:
            with self._replay(purpose, *arguments) as replay:
                base = replay.ram_base(block)
                watch = HostWatch(self.work, self.layout,
                                  {s.paddr: (base + s.ram_offset, s.size) for s in point.segments})
                yield replay, watch
        except ReplayError as exc:
            reason = watch and watch.failure()
            if reason:
                raise ReplayError(f"watching QEMU's memory failed: {reason}") from exc
            raise

    def _compare(self, replay: Replay) -> None:
        """At the recording's end: was this replay the recorded run?"""
        replay.check_console(whole=True)
        self.matched = {"instructions": replay.icount, "console_bytes": len(replay.console()),
                        "compared": datetime.now().astimezone().isoformat(" ", "minutes")}
        self.match_file.parent.mkdir(parents=True, exist_ok=True)
        scratch = self.work.path / "matched.json"
        scratch.write_text(json.dumps(self.matched), encoding="utf-8")
        scratch.replace(self.match_file)

    def _compare_whole(self) -> None:
        """The recording must replay to its end as it was recorded. Idle guest time takes as long as it did, so
        once is enough, until the recording, QEMU or the plugin changes."""
        if self.matched:
            return
        if self.match_file.exists():
            self.matched = json.loads(self.match_file.read_text(encoding="utf-8"))
            return
        with self._replay("compare the whole recording, once for every question about it") as replay:
            replay.run_to(self.recording.end_icount)
            self._compare(replay)

    @staticmethod
    def _bytes(replay: Replay, segments: list[Segment]) -> bytes:
        return b"".join(replay.physical(s.paddr, s.size) for s in segments)

    # -- 1. find ------------------------------------------------------------------------------------

    def _find(self) -> tuple[EndPoint, list[Event]]:
        windows = [f"win={start % PAGE:#x}:{size}" for start, size in pages(self.address, self.length)]
        if self.mapped is not None:  # an entry at any level: its place in the table follows from the address
            windows = [f"win={8 * (self.mapped >> 12 + 9 * level & 511):#x}:8" for level in range(5)]
        with self._replay(f"log the stores before instruction {self.end}", f"end={self.end}", *windows) as replay:
            replay.run_to(self.end)
            if self.end == self.recording.end_icount:
                self._compare(replay)
            else:
                replay.check_console()
            symbols = GuestSymbols.match(self.symbol_path, replay)
            level = None
            if self.mapped is not None:
                level, self.address = replay.page_table_entry(self.mapped)
                self.physical = True
            segments = self._segments(replay)
            task = where = None
            # A user address is only good for one process, so say which. History names the task of each write.
            asked = self.address if self.mapped is None else self.mapped
            if symbols.elf and (self.history or not asked >> 63 and (self.mapped is not None or not self.physical)):
                context = symbols.ask(self.work, server=replay.gdb_server())["context"]
                task, where = context["task"], self._task_argument(replay, context["task_layout"])
            registers, data = replay.registers(), self._bytes(replay, segments)
        events, _, state = self._logged(segments)
        return EndPoint(registers, state, segments, data, symbols, task, where, level), events

    @staticmethod
    def _task_argument(replay: Replay, layout: dict[str, int] | None) -> str | None:
        current = layout and replay.translate(layout["current"])
        first = layout and replay.translate(layout["init_task"])
        if not layout or current is None or first is None:
            return None
        image = (first - layout["init_task"]) % (1 << 64)
        return ":".join(f"{n:x}" for n in (current, layout["direct_map"], image, layout["pid"], layout["comm"]))

    def _segments(self, replay: Replay) -> list[Segment]:
        found = []
        for start, size in pages(self.address, self.length):
            paddr = start if self.physical else replay.translate(start)
            if paddr is None:
                raise Unknown(f"virtual address {start:#x} is not mapped at instruction {self.end} "
                              f"(CR3 {replay.registers()['cr3']:#x})")
            block = replay.ram_block(paddr)
            if block is None:
                raise Unknown(f"physical address {paddr:#x} is not RAM at instruction {self.end}")
            found.append(Segment(None if self.physical else start, paddr, size, *block))
        if len({s.block for s in found}) > 1:
            raise Unknown("the range spans two RAM blocks")
        return found

    def _logged(self, segments: list[Segment]) -> tuple[list[Event], bytes, Record]:
        """What the plugin logged about the range before the end point, oldest first; its first contents; and
        the CPU's state at the start of the block that reached the end point."""
        events: list[Event] = []
        initial, state = b"", None
        for record in records.read(self.work.path / "stores.log", [(s.paddr, s.size) for s in segments]):
            if record.kind == records.INITIAL:
                initial += record.data
            elif record.kind == records.STATE:
                state = record
            elif record.kind != records.UNRESOLVED and not record.io and (
                # At the end point itself only what comes before that instruction: see the module docstring.
                record.icount < self.end or record.icount == self.end and (record.uncounted or record.kind == records.UNSEEN)
            ):
                last = events[-1] if events else None
                if last is None or (last.pc, last.kind, last.counted) != (
                    record.pc, record.kind, not record.uncounted
                ) or not 0 <= record.icount - last.last <= (record.kind == records.STORE and not record.uncounted):
                    last = Event(record.icount, record.icount, record.pc, record.kind)
                    events.append(last)
                last.last = record.icount
                last.pieces.append(record)
        if state is None:
            raise Unknown("the plugin did not see the guest reach the end point")
        return events, initial, state

    # -- 2. observe ---------------------------------------------------------------------------------

    @staticmethod
    def _spots(segments: list[Segment], piece: Record) -> Iterator[tuple[int, int]]:
        """(index in the range, byte) for each byte of the range that a piece covers."""
        base = 0
        for segment in segments:
            for paddr in range(max(piece.paddr, segment.paddr),
                               min(piece.paddr + piece.size, segment.paddr + segment.size)):
                yield base + paddr - segment.paddr, piece.data[paddr - piece.paddr]
            base += segment.size

    def _apply(self, segments: list[Segment], data: bytes, event: Event) -> bytes:
        result = bytearray(data)
        for piece in event.pieces:
            for index, value in self._spots(segments, piece):
                result[index] = value
        return bytes(result)

    def _owners(self, segments: list[Segment], events: list[Event]) -> list[Event | None]:
        """For each byte of the range, the last event that covered it."""
        owners: list[Event | None] = [None] * self.length
        for event in reversed(events):
            for piece in event.pieces:
                for index, _ in self._spots(segments, piece):
                    owners[index] = owners[index] or event
            if None not in owners:
                break
        return owners

    def _observe(self, point: EndPoint, stores: list[Event]) -> Observed:
        owners = self._owners(point.segments, stores)
        arm = 0 if self.history or None in owners else min(
            owner.icount - (not owner.counted) for owner in owners if owner)
        # Stopped at N, the guest may or may not have what a device or an interrupt wrote right before N. One
        # instruction later it has, and what instruction N itself wrote can be told apart.
        stop = min(self.end + 1, self.recording.end_icount)
        with self._watched(f"watch the bytes from instruction {arm} to {self.end}", point, arm) as (replay, watch):
            replay.run_to(stop)
            replay.check_console()
            for segment in point.segments:
                # Without this a watch on the wrong bytes would look like "nobody wrote them".
                if replay.host_address(segment.paddr) != (segment.block, watch.addresses[segment.paddr]):
                    raise Unknown(f"the watched host memory does not back physical address {segment.paddr:#x}")
            writes, unfollowed, data = watch.writes(), watch.unfollowed(), watch.initial
            ram = self._bytes(replay, point.segments)
        events, initial, state = self._logged(point.segments)
        if state != point.state:
            raise Unknown("two replays reached the end point in different states")
        # Right at the end point the first replay may have stopped before or after an instruction that raised
        # an exception. This one ran it, so its log is the one to use from here on.
        first, second = ([event.key() for event in log if event.kind == records.STORE and event.moment < (self.end, 0)]
                         for log in (stores, events))
        if first != second:
            raise Unknown(f"two replays made different stores to these bytes ({len(first)} and {len(second)})")
        if unfollowed:
            raise Unknown(f"QEMU may have filled guest memory in a way that pry does not follow ({unfollowed[0]})")
        if (writes[-1].data if writes else data) != ram:
            raise Unknown("the bytes at the end point are not what the last write left there")
        if any(write.by_host_kernel and write.icount > self.end for write in writes):
            raise Unknown("the host kernel was still filling these bytes when the guest reached the end point")
        writes = [write for write in writes if write.moment < (self.end, 1)]
        data = writes[-1].data if writes else data
        # The first replay may have stopped before, among or after the writes made right at the end point.
        right_there = [write for write in writes if write.moment == (self.end, 0)]
        if point.data not in {data, *(w.before for w in right_there), *(w.data for w in right_there)}:
            raise Unknown("two replays left different bytes at the end point")
        return Observed(events, initial, writes, data)

    # -- 3. describe --------------------------------------------------------------------------------

    def _writer(self, point: EndPoint, observed: Observed, store: Event | None) -> dict[str, Any]:
        """Who made the last write that the host saw? `store` is the last one that the plugin logged."""
        write = observed.writes[-1] if observed.writes else None
        if store and (write is None or write.moment < store.moment):
            raise Unknown(f"the last store to this address (instruction {store.icount}, at {store.pc:#x}) did not "
                          "reach RAM: the memory was write-protected or was not RAM at that point")
        if write is None:
            return {"by": "nothing", "after": observed.data.hex(), "changed": False}
        if write.by_host_kernel:
            if write.raw["raced"]:
                raise Unknown("the guest wrote these bytes while the host kernel was filling them, so nothing "
                              "says which came last")
            # The host kernel filled guest RAM while the guest ran on, so no instruction marks the moment.
            return {"by": "device", "icount": write.icount, "approximate": True, "during_instruction": False,
                    "qemu_calls": write.calls, "before": write.before.hex(), "after": write.data.hex(),
                    "changed": write.before != write.data, "frames": []}
        if store and write.by_instruction and write.moment == store.moment:
            return self._stored(point, observed, store)
        return self._other_writer(point, observed, write)

    def _stored(self, point: EndPoint, observed: Observed, store: Event) -> dict[str, Any]:
        """Describe a write that the plugin logged and the host saw during the same instruction."""
        own = [w for w in observed.writes if w.by_instruction and store.icount <= w.moment[0] <= store.last]
        before, after = own[0].before, own[-1].data
        if self._apply(point.segments, before, store) != after:
            raise Unknown(f"the store at instruction {store.icount} did not leave the bytes that the plugin logged")
        context = self._guest_at(point, store.icount)["context"]
        if context["pc"] != store.pc:
            # An interrupt arrived exactly here, and this is its handler's first instruction. The log ties the
            # store to its PC; the context is from right after it.
            context = self._guest_at(point, store.icount + 1)["context"] | {"after": True}
        pieces = store.pieces
        asked = next((s.vaddr + pieces[0].paddr - s.paddr for s in point.segments
                      if s.vaddr is not None and pieces[0].covers(s.paddr, s.size)), None)
        found = {
            "by": "instruction" if any(w.kind == "instruction" for w in own) else "page-walk",
            "icount": store.icount, "icount_last": store.last, "during_instruction": True,
            **self._describe(point, store.pc, context),
            "address": f"{pieces[0].vaddr:#x}", "physical": f"{pieces[0].paddr:#x}",
            "size": sum(p.size for p in pieces), "store_size": pieces[0].store,
            # Same bytes, another address: a different mapping of the page.
            "other_mapping": asked is not None and asked != pieces[0].vaddr,
            "before": before.hex(), "after": after.hex(), "changed": before != after,
        }
        if context.get("after"):
            found["context_after"] = True
            if found["pc"] != f"{context['pc']:#x}":
                found["instruction"] = found["source"] = None
        return found

    def _other_writer(self, point: EndPoint, observed: Observed, write: HostWrite) -> dict[str, Any]:
        """Describe a write that QEMU made without a store that the plugin logged."""
        count, during = write.moment
        # What falls between two instructions is described one instruction earlier, where a stop is unambiguous.
        icount = count if during else max(count - 1, 0)
        env = bytes.fromhex(write.raw["env"])
        pc, flags, base = (int.from_bytes(env[at:at + size], "little") for at, size in (
            (self.layout.eip, 8), (self.layout.hflags, 4), (self.layout.cs_base, 8)))
        if not flags & 1 << 15:  # not in 64-bit mode
            pc += base
        user = flags & 3 == 3
        name = "user space" if user else point.symbols.name(pc)
        answer = self._guest_at(point, icount, pcs=[pc], at=pc)
        context = answer["context"]
        # One event can take several writes: the halves of a copy, the fields of an interrupt frame.
        before = next(w for w in observed.writes if (w.moment, w.kind) == (write.moment, write.kind)).before
        found: dict[str, Any] = {
            "by": write.kind, "icount": icount, "during_instruction": bool(during), "qemu_calls": write.calls[:12],
            "before": before.hex(), "after": write.data.hex(), "changed": before != write.data,
            **self._describe(point, context["pc"], context),
        }
        if write.between and write.by_guest_code:
            # An instruction that raised an exception, and so has no number of its own.
            found |= {
                "icount": count, "uncounted": True, "pc": f"{pc:#x}", "instruction": context["at"],
                "mode": "user" if user else "kernel", "function": None if user else name,
                "source": answer["places"].get(str(pc), {}).get("source"),
            }
        elif write.for_interrupt:
            found |= {"interrupted_pc": f"{pc:#x}", "interrupted": name}
            if 0 <= write.raw["exception"] < 32:
                found["exception"] = write.raw["exception"]
        elif write.for_fetch:
            found |= {"fetched_pc": f"{pc:#x}", "fetched": name}
        return found

    # -- the answer ---------------------------------------------------------------------------------

    def _describe(self, point: EndPoint, pc: int, context: dict[str, Any]) -> dict[str, Any]:
        places = context["frames"][0] if context["frames"] else {}
        user = context["registers"]["cs"] is not None and context["registers"]["cs"] & 3 == 3
        return {
            "pc": f"{pc:#x}", "function": None if user else point.symbols.name(pc) or context["module"],
            "source": places.get("source"), "mode": "user" if user else "kernel",
            "instruction": context.get("instruction"), "task": context["task"],
            "frames": [{**frame, "pc": f"{frame['pc']:#x}"} for frame in context["frames"]],
            "frames_note": context["frames_note"],
            "registers": {n: None if v is None else f"{v:#x}" for n, v in context["registers"].items()},
        }

    def _place(self, point: EndPoint, places: dict[str, Any], event: Event) -> dict[str, Any]:
        """One line about a logged event."""
        first = event.pieces[0]
        kind = "change without a store" if event.kind == records.UNSEEN else (
            "page-walk" if all(p.by_walker for p in event.pieces) else "instruction")
        user = first.cpl == 3
        task = {"task": f"{first.comm} ({first.pid})"} if first.pid >= 0 else {}
        return {
            "icount": event.icount, "icount_last": event.last, "by": kind, "pc": f"{event.pc:#x}",
            "function": None if user else point.symbols.name(event.pc), "mode": "user" if user else "kernel",
            "source": None if user else places.get(str(event.pc), {}).get("source"),
            "address": f"{first.vaddr:#x}" if event.kind == records.STORE else None,
            "physical": f"{first.paddr:#x}", "size": sum(p.size for p in event.pieces),
            "data": b"".join(p.data for p in event.pieces).hex(), **task,
        }

    def _answer(self) -> dict[str, Any]:
        point, events = self._find()
        end_state = {
            "pc": f"{point.registers['rip']:#x}",
            "function": point.symbols.name(point.registers["rip"]),
            "physical": [f"{s.paddr:#x}" for s in point.segments], "symbols": point.symbols.reason or "match the guest",
        } | ({"task": point.task} if point.task else {}) | ({"level": point.level} if point.level else {})
        observed = self._observe(point, [event for event in events if event.kind == records.STORE])
        stores = [event for event in observed.events if event.kind == records.STORE]
        written = self._writer(point, observed, stores[-1] if stores else None)
        answer = {"end": end_state | {"bytes": observed.data.hex()}, "last_write": written,
                  **self._background(point, observed, written)}
        self._compare_whole()
        return answer

    def _background(self, point: EndPoint, observed: Observed, written: dict[str, Any]) -> dict[str, Any]:
        """Who owns the other bytes, who last changed the value, and on request every write."""
        found: dict[str, Any] = {}
        outsiders = [w for w in observed.writes if w.kind != "instruction"]
        state, changer = observed.initial, None
        for event in observed.events:
            after = self._apply(point.segments, state, event)
            changer, state = (event if after != state else changer), after
        wanted = {event.pc for event in (changer,) if event}
        owners = self._owners(point.segments, [e for e in observed.events if e.kind == records.STORE])
        wanted |= {owner.pc for owner in owners if owner}
        if self.history:
            wanted |= {event.pc for event in observed.events}
        places = point.symbols.ask(self.work, pcs=sorted(wanted))["places"] if wanted and point.symbols.elf else {}
        if not outsiders and len({id(owner) for owner in owners}) > 1:
            runs: list[dict[str, Any]] = []
            for index, owner in enumerate(owners):
                if index and owner is owners[index - 1]:
                    runs[-1]["size"] += 1
                else:
                    runs.append({"offset": index, "size": 1,
                                 **({k: v for k, v in self._place(point, places, owner).items()
                                     if k in ("icount", "icount_last", "pc", "function", "source", "mode")}
                                    if owner else {"by": "nothing"})})
            found["bytes"] = runs
        if written["by"] != "nothing" and not written["changed"]:
            found["last_change"] = self._place(point, places, changer) if changer else None
        if self.history:
            found["history"] = self._history(point, places, observed)
        return found

    def _history(self, point: EndPoint, places: dict[str, Any], observed: Observed) -> list[dict[str, Any]]:
        """Every write: stores from the plugin, everything else from the host watchpoints."""
        lines = [(event.moment, 1, self._place(point, places, event))
                 for event in observed.events if event.kind == records.STORE]
        seen = set()
        for write in observed.writes:
            mark = (write.moment, write.kind, write.data)
            if write.kind != "instruction" and mark not in seen:
                seen.add(mark)
                count, during = write.moment
                lines.append((write.moment, 0, {"icount": count if during else count - 1, "by": write.kind,
                                                "data": write.data.hex(), "qemu_calls": write.calls[:6]}))
        return [line for _, _, line in sorted(lines, key=lambda item: item[:2])]


def load(path: str | Path) -> Recording:
    return Recording.load(Path(path).expanduser())
