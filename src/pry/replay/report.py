"""`pry last-write` as text."""
from __future__ import annotations

from typing import Any

_WRITERS = {
    "instruction": "by a guest instruction",
    "interrupt": "by the CPU, saving state for an interrupt or exception",
    "page-walk": "by the CPU's page-table walker (Accessed/Dirty bits)",
    "device": "by a device in QEMU, not by a guest instruction",
    "smm": "by the CPU, entering system management mode",
}


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _hex(data: str) -> str:
    return " ".join(data[i:i + 2] for i in range(0, len(data), 2))


def _where(entry: dict[str, Any]) -> str:
    """`pc  function  source`, as far as they are known."""
    if entry.get("mode") == "user":
        name = "user space"
    else:
        name = entry.get("function") or "outside the kernel image (firmware, early boot, BPF or an unknown module)"
    return "  ".join(filter(None, (entry.get("pc"), name, entry.get("source"))))


def _when(entry: dict[str, Any]) -> str:
    last = entry.get("icount_last", entry["icount"])
    return f"instruction {entry['icount']}" if last == entry["icount"] else f"instructions {entry['icount']} to {last}"


def _task(task: dict[str, Any] | None) -> str | None:
    if not task:
        return None
    text = f"{task['comm']} (pid {task['pid']}{', kernel thread' if task['kernel_thread'] else ''})"
    running = task.get("running")
    return text if running in (None, "task") else f"{text}, but in a {running}: the task was only interrupted"


def _write(answer: dict[str, Any]) -> list[str]:
    write, end = answer["last_write"], answer["end_icount"]
    by = write["by"]
    if by == "nothing":
        return [f"  Nothing wrote these bytes before instruction {end}: they hold what QEMU put there before the "
                "guest started, or zero.", f"  value    {_hex(write['after'])}"]
    lines = [f"  written {_WRITERS[by]}"]
    if by == "instruction" and not write.get("uncounted"):
        lines.append(f"  at       {_when(write)}, {end - write['icount']} before the end point")
    elif write.get("approximate"):
        lines.append(f"  at about instruction {write['icount']}: the host kernel filled guest memory while the guest ran on")
        return lines + [f"  before   {_hex(write['before'])}", f"  after    {_hex(write['after'])}"
                        + ("" if write["changed"] else "  (unchanged)"), f"  in QEMU  {write['qemu_calls'][0]}"]
    elif write.get("uncounted"):
        lines.append(f"  during   an instruction that raised an exception after instruction {write['icount'] - 1}, "
                     f"{end - write['icount']} before the end point (QEMU does not count it)")
    elif write["during_instruction"]:
        lines.append(f"  during   instruction {write['icount']}, {end - write['icount']} before the end point")
    else:
        lines.append(f"  after    instruction {write['icount']}, {end - write['icount']} before the end point")
    if "interrupted_pc" in write:
        vector = f"exception {write['exception']}, " if "exception" in write else ""
        lines.append(f"  cause    {vector}interrupted at {write['interrupted_pc']}  {write['interrupted'] or ''}".rstrip())
    elif "fetched_pc" in write:
        lines.append(f"  cause    fetching the next instruction, at {write['fetched_pc']}  {write['fetched'] or ''}".rstrip())
    lines.append(f"  code     {_where(write)}")
    if write.get("instruction"):
        lines.append(f"           {write['instruction']}")
    if "store_size" in write:
        other = " (another mapping of the same page)" if write["other_mapping"] else ""
        whole = f", part of a store of {write['store_size']}," if write["store_size"] > write["size"] else ""
        block = ""
        if "block" in write:
            whole, block = "", f", part of the block of {_plural(write['store_size'], 'byte')} at {write['block']}"
        lines.append(f"  wrote    {_plural(write['size'], 'byte')}{whole} at {write['address']}{other}, "
                     f"physical {write['physical']}{block}")
    if write.get("failed") or write.get("may_have_failed"):
        lines.append(f"  caution  the compare-and-swap {'failed' if write.get('failed') else 'may have failed'}: QEMU then "
                     "stores the old value again, a CPU stores nothing")
    lines += [f"  before   {_hex(write['before'])}", f"  after    {_hex(write['after'])}"
              + ("" if write["changed"] else "  (unchanged)")]
    task = _task(write.get("task"))
    if task:
        lines.append(f"  task     {task}")
    if "qemu_calls" in write and "block" not in write:
        lines.append("  in QEMU  " + _calls(write["qemu_calls"][:8]))
    if len(write["frames"]) > 1:
        after = (" (just after the write)" if write.get("context_after")
                 else " (one instruction earlier)" if write.get("uncounted") else "")
        lines += ["", f"  backtrace{after}"]
        for index, frame in enumerate(write["frames"]):
            inlined = "  [inlined]" if frame["inlined"] else ""
            lines.append(f"    #{index:<2} {frame['pc']}  {frame['function'] or '?'}  {frame.get('source', '')}".rstrip() + inlined)
        if write["frames_note"]:
            lines.append(f"    {write['frames_note']}")
    return lines


def _calls(names: list[str]) -> str:
    return " < ".join(name.split("+")[0].split(".")[0] for name in names)


def _doubt(entry: dict[str, Any]) -> str:
    return "  [the old value: a compare-and-swap that may have failed]" if "may_have_failed" in entry else ""


def _history(entries: list[dict[str, Any]]) -> list[str]:
    lines = ["", f"history ({_plural(len(entries), 'write')}, oldest first)"]
    for entry in entries:
        if "pc" in entry:
            what = (f"{entry['size']} @ {entry['physical']} = {_hex(entry['data'])}" if "size" in entry
                    else f"some of the range = {_hex(entry['data'])}")
            who = f"  {entry['task']}" if "task" in entry else ""
            note = "  [page walk]" if entry["by"] == "page-walk" else _doubt(entry)
            lines.append(f"  {entry['icount']:>12}  {what}  {_where(entry)}{who}{note}")
        else:
            lines.append(f"  {entry['icount']:>12}  {entry['by']}, range = {_hex(entry['data'])}  {_calls(entry['qemu_calls'])}")
    return lines


def render(answer: dict[str, Any]) -> str:
    what = (f"page-table entry for virtual address {answer['address']}" if answer["space"] == "page-table entry"
            else f"{answer['space']} address {answer['address']}, {_plural(answer['length'], 'byte')}")
    head = f"{what}, before instruction {answer['end_icount']}"
    if "hint" in answer:
        head += f"\n  note: {answer['hint']}"
    if answer["status"] != "found":
        return f"{head}\n  unknown: {answer['reason']}\n"
    lines = [head, *_write(answer)]
    failed = answer.get("failed_exchanges", [])
    if failed:
        lines += ["", "after it only compare-and-swaps that failed: QEMU then stores the old value again, a CPU stores nothing"]
        for entry in reversed(failed):
            lines.append(f"  {_when(entry)}  {_where(entry)}  {entry['instruction'] or ''}".rstrip())
    if "last_change" in answer:
        change = answer["last_change"]
        lines += ["", "the last write did not change the value; the last change was"]
        if change is None:
            lines.append("  none: every write before the end point left the same value")
        elif change["by"] == "change without a store":
            lines.append(f"  made without a store (device, interrupt or page walk), noticed at instruction {change['icount']}")
        elif "qemu_calls" in change:
            when = "during" if change["during_instruction"] else "after"
            lines.append(f"  made {_WRITERS[change['by']]}, {when} instruction {change['icount']}: {_calls(change['qemu_calls'])}")
        else:
            lines.append(f"  {_when(change)}  {_where(change)}")
    if "bytes" in answer:
        lines += ["", "last writer of each byte"]
        for part in answer["bytes"]:
            span = f"+{part['offset']}" if part["size"] == 1 else f"+{part['offset']}..{part['offset'] + part['size'] - 1}"
            owner = "nothing" if part.get("by") == "nothing" else f"{_when(part)}  {_where(part)}{_doubt(part)}"
            lines.append(f"  {span:<8} {owner}")
    elif "bytes_unknown" in answer:
        lines += ["", f"last writer of each byte: not known, because {answer['bytes_unknown']}"]
    if "history" in answer:
        lines += _history(answer["history"])
    end = answer["end"]
    task = f", task {_task(end['task'])}" if end.get("task") else ""
    level = f" (level {end['level']} of the page tables)" if "level" in end else ""
    matched = answer["matched_recording"]
    seen = "no write" if answer["last_write"]["by"] == "nothing" else "this write and no later one"
    seen += " but the failed compare-and-swaps" if failed else ""
    lines += ["", f"end point: {end['pc']}  {end['function'] or ''}".rstrip() + f"{task}; bytes {_hex(end['bytes'])}, "
              f"physical {', '.join(end['physical'])}{level}",
              f"checked: the replays agree, and host watchpoints on the RAM saw {seen}; the whole recording "
              f"replays as it was recorded ({matched['instructions']} instructions, {matched['console_bytes']} "
              f"console bytes, compared {matched['compared']})"]
    if end["symbols"] != "match the guest":
        lines.append(f"no symbols: {end['symbols']}")
    return "\n".join(lines) + "\n"
