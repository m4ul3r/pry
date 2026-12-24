"""Which task Linux runs on a stopped ARM CPU.

On x86-64 `guest.py` asks GDB. That fails on ARM while a program runs: GDB reads memory with the rights of the
code that runs, which may not read the kernel's data. So GDB only says where the fields of the kernel's
structures are (`types`), and the rest is read here.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

Symbol = Callable[[str], int | None]  # address of a kernel symbol, where the guest runs it
Read = Callable[[int, int], bytes | None]
Types = dict[str, int | None]  # offsets such as "task_struct.pid", and "stack", the size of a kernel stack


class Tasks:
    def __init__(self, symbol: Symbol, read: Read, types: Types, pointer: int) -> None:
        self._symbol, self._read, self._types, self._pointer = symbol, read, types, pointer

    def _number(self, addr: int | None, size: int) -> int | None:
        data = None if addr is None else self._read(addr, size)
        return None if data is None else int.from_bytes(data, "little")

    def _percpu(self, name: str) -> int | None:
        """Address of a per-CPU variable of the first CPU, the only one in a recording."""
        addr, offsets = self._symbol(name), self._symbol("__per_cpu_offset")
        if addr is None or offsets is None:
            return addr
        shift = self._number(offsets, self._pointer)
        return None if shift is None else (addr + shift) % (1 << 8 * self._pointer)

    def _stack_size(self) -> int | None:
        for name in ("stack", "task"):  # without its types a kernel still says where the first stack begins and ends
            start, end = self._symbol(f"__start_init_{name}"), self._symbol(f"__end_init_{name}")
            if start is not None and end is not None:
                return end - start
        return self._types["stack"]

    def _info(self, stack: int) -> int | None:
        """`struct thread_info` of a kernel that keeps it below the stack, not in the task."""
        size = self._stack_size()
        return None if size is None or self._types["thread_info.task"] is None else stack & -size

    def running(self, stack: int, claimed: int | None) -> dict[str, Any] | None:
        """The task, and whether an interrupt runs on top of it. `stack` is the kernel's stack pointer, `claimed` what
        the kernel has in SP_EL0: the task, right also in the middle of a task switch, if it is one."""
        entry = self._percpu("__entry_task")
        info = self._info(stack) if entry is None else None
        task = claimed if entry is not None and claimed else self._number(
            entry if entry is not None else None if info is None else info + (self._types["thread_info.task"] or 0), self._pointer)
        if not task:
            return None
        pid, tgid, mm = (self._number(self._field(task, name), size) for name, size in
                         (("pid", 4), ("tgid", 4), ("mm", self._pointer)))
        comm = self._field(task, "comm")
        name = self._read(comm, 16) if comm is not None else None
        if None in (pid, tgid, mm) or name is None:
            return None
        found = {"task": task, "comm": name.split(b"\0")[0].decode("latin-1"), "pid": pid, "tgid": tgid, "kernel_thread": mm == 0}
        if info is None and self._types["task_struct.thread_info"] is not None:
            info = task + self._types["task_struct.thread_info"]
        offset = self._types["thread_info.preempt_count"]
        count = None if info is None or offset is None else self._number(info + offset, 4)
        if count is not None:
            found["running"] = ("nmi" if count & 0xF00000 else "hard interrupt" if count & 0xF0000
                                else "soft interrupt" if count & 0x100 else "task")
        else:  # interrupts have a stack of their own
            start, size = self._number(self._percpu("irq_stack_ptr"), self._pointer), self._stack_size()
            if start and size and start <= stack < start + size:
                found["running"] = "hard or soft interrupt"
        return found

    def _field(self, task: int, name: str) -> int | None:
        offset = self._types[f"task_struct.{name}"]
        return None if offset is None else task + offset

    def for_plugin(self, translate: Callable[[int], int | None]) -> str | None:
        """`task=`: how the plugin finds the running task. None for a kernel that has no pointer to it in one place."""
        current, first = self._percpu("__entry_task"), self._symbol("init_task")
        pid, comm, tasks = (self._types[f"task_struct.{name}"] for name in ("pid", "comm", "tasks"))
        if None in (current, first, pid, comm, tasks):
            return None
        following = self._number(first + tasks, self._pointer)  # list_head.next
        places = [translate(current), translate(first)]
        direct, shift = (1 << 64) - 1, 0  # as long as there is only the first task
        if following and following != first + tasks:
            other = following - tasks
            places.append(translate(other))
            if places[-1] is not None:
                direct, shift = 1 << 8 * self._pointer - 1, places[-1] - other
        if None in places:
            return None
        return ":".join(f"{n % (1 << 64):x}" for n in (
            places[0], self._pointer, first, places[1] - first, direct, shift, pid, comm))
