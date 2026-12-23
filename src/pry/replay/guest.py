"""Runs inside GDB (`gdb -nx -batch -x guest.py`): what the guest was doing at one stopped instruction.

It only reads, and it disconnects without resuming the guest. The request and the answer are JSON files
named by PRY_REPLAY_REQUEST and by the request's "out". This file must not import the pry package.
"""
import json
import os

import gdb

MASK = (1 << 64) - 1
KERNEL = 1 << 63
REGISTERS = ("rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags cs ss "
             "fs_base gs_base k_gs_base cr0 cr2 cr3 cr4").split()
MAX_FRAMES = 48


def read(addr, size):
    try:
        return gdb.selected_inferior().read_memory(addr, size).tobytes()
    except (gdb.error, OverflowError):
        return None


def number(expression):
    try:
        return int(gdb.parse_and_eval(expression)) & MASK
    except gdb.error:
        return None


def in_code(request, pc):
    return any(start <= pc < end for start, end in request["code"])


def place(request, pc):
    """Source position and innermost (possibly inlined) function of a code address."""
    if not in_code(request, pc):
        return {}
    found = {}
    sal = gdb.find_pc_line(pc)
    if sal.symtab is not None and sal.line:
        found["source"] = "%s:%d" % (sal.symtab.filename, sal.line)
    block = gdb.block_for_pc(pc)
    while block is not None and block.function is None:
        block = block.superblock
    if block is not None:
        found["function"] = block.function.name
    return found


def follows_call(addr):
    """Is the instruction just before `addr` a call, as before every genuine return address?"""
    code = read(addr - 7, 7)
    if code is None:
        return False
    if code[2] == 0xE8:  # call rel32
        return True
    for size in range(2, 8):  # call r/m64: FF /2 in every length its operand allows
        if code[7 - size] == 0xFF and (code[8 - size] >> 3) & 7 == 2:
            return True
    return False


def registers_are_user():
    return (number("$cs") or 0) & 3 == 3


def backtrace(request):
    frames, note = [], None
    frame = gdb.newest_frame()
    while frame is not None and len(frames) < MAX_FRAMES:
        pc = frame.pc() & MASK
        kind = frame.type()
        # Inlined frames share the address of the frame that holds them, and GDB infers tail-call frames
        # from the code. Every other older frame takes `pc` from the stack, so it must follow a call.
        if (frames and not frames[-1]["inlined"] and kind != gdb.TAILCALL_FRAME
                and not (in_code(request, pc) and follows_call(pc))):
            if pc & KERNEL or registers_are_user():
                note = "unwinding stops here: %#x is not a return address in known code" % pc
            break  # otherwise the kernel stack ends here: 0, or an address of user space
        sal = frame.find_sal()
        entry = {"pc": pc, "function": frame.name() if in_code(request, pc) else None,
                 "inlined": kind == gdb.INLINE_FRAME}
        if in_code(request, pc) and sal.symtab is not None and sal.line:
            entry["source"] = "%s:%d" % (sal.symtab.filename, sal.line)
        frames.append(entry)
        if not in_code(request, pc):
            note = "no symbols for this code, so its callers are unknown"
            break
        try:
            frame = frame.older()
        except gdb.error as exc:
            note = str(exc)
            break
    return frames, note


def linux_module(request, pc):
    """`name+offset` when a loaded kernel module holds this address."""
    if not request["linux"] or not pc & KERNEL:
        return None
    try:
        kind = gdb.lookup_type("struct module")
        link = next(field.bitpos // 8 for field in kind.fields() if field.name == "list")
        head = number("(unsigned long)&modules")
        node = number("*(unsigned long *)%#x" % head)
        for _ in range(4096):
            if node in (None, 0, head):
                return None
            module = gdb.Value(node - link).cast(kind.pointer()).dereference()
            text = module["mem"][0] if "mem" in kind else module["core_layout"]
            base = int(text["base"]) & MASK
            if base <= pc < base + int(text["size"]):
                return "%s.ko+%#x" % (module["name"].string("latin-1"), pc - base)
            node = int(module["list"]["next"]) & MASK
    except (gdb.error, StopIteration, TypeError):
        pass
    return None


def linux_task(request):
    """The task Linux had on the CPU, and whether an interrupt was running on top of it."""
    base = next((b for b in (number("$gs_base"), number("$k_gs_base")) if b and b & KERNEL), None)
    if base is None or not request["linux"]:
        return None

    def percpu(name):
        addr = number("(unsigned long)&" + name)
        return None if addr is None else (base + addr - request["percpu_bias"]) & MASK

    hot = percpu("pcpu_hot")
    if hot is not None:
        where = "((struct pcpu_hot *)%#x)->current_task" % hot
        count = number("((struct pcpu_hot *)%#x)->preempt_count" % hot)
    else:
        addr = percpu("current_task")
        if addr is None:
            return None
        where = "*(struct task_struct **)%#x" % addr
        addr = percpu("__preempt_count")
        count = None if addr is None else number("*(int *)%#x" % addr)
    try:
        task = gdb.parse_and_eval(where)
        found = {"task": int(task) & MASK, "comm": task["comm"].string("latin-1"),
                 "pid": int(task["pid"]), "tgid": int(task["tgid"]), "kernel_thread": int(task["mm"]) == 0}
    except (gdb.error, UnicodeError):
        return None
    if count is not None:
        found["running"] = ("nmi" if count & 0xF00000 else "hard interrupt" if count & 0xF0000
                            else "soft interrupt" if count & 0x100 else "task")
    return found


def linux_task_layout(request):
    """Where the running task's pointer, pid and name are, for the plugin."""
    base = next((b for b in (number("$gs_base"), number("$k_gs_base")) if b and b & KERNEL), None)
    if base is None or not request["linux"]:
        return None
    try:
        kind = gdb.lookup_type("struct task_struct")
    except gdb.error:
        return None
    offsets = {field.name: field.bitpos // 8 for field in kind.fields() if field.name in ("pid", "comm")}
    addr = number("(unsigned long)&pcpu_hot.current_task")
    if addr is None:
        addr = number("(unsigned long)&current_task")
    direct_map = number("page_offset_base")
    if addr is None or direct_map is None or len(offsets) != 2:
        return None
    return {"current": (base + addr - request["percpu_bias"]) & MASK, "direct_map": direct_map,
            "init_task": number("(unsigned long)&init_task"), **offsets}


def context(request):
    pc = number("$pc")
    registers = {name: number("$" + name) for name in REGISTERS}
    base = 0
    if (registers["cr0"] or 0) & 1 == 0:  # real mode: GDB's $pc is only the offset
        base = ((registers["cs"] or 0) << 4)
    code = read(base + pc, 16)
    at = None
    if request["at"] is not None:
        try:
            at = " ".join(gdb.selected_inferior().architecture().disassemble(request["at"])[0]["asm"].split())
        except gdb.error:
            pass
    found = {"pc": base + pc, "registers": registers, "code": code.hex() if code else None, "at": at}
    try:
        insn = gdb.selected_inferior().architecture().disassemble(base + pc)[0]
        found["instruction"] = " ".join(insn["asm"].split())
        found["length"] = insn["length"]
    except gdb.error:
        pass
    found["frames"], found["frames_note"] = backtrace(request)
    found["task"] = linux_task(request)
    found["module"] = linux_module(request, base + pc)
    found["task_layout"] = linux_task_layout(request)
    return found


def main():
    with open(os.environ["PRY_REPLAY_REQUEST"], encoding="utf-8") as handle:
        request = json.load(handle)
    for setting in ("pagination off", "confirm off", "disassembly-flavor intel", "max-completions 0",
                    "auto-load off", "debuginfod enabled off", "backtrace past-main on"):
        gdb.execute("set " + setting)
    if request["symbols"]:
        gdb.execute("symbol-file -o %#x %s" % (request["slide"], request["symbols"]), to_string=True)
    answer = {"places": {str(pc): place(request, pc) for pc in request["pcs"]}}
    if request["server"]:
        gdb.execute("set architecture i386:x86-64", to_string=True)
        gdb.execute("target remote " + request["server"], to_string=True)
        answer["context"] = context(request)
        gdb.execute("disconnect", to_string=True)  # closes the connection; QEMU stays stopped
    with open(request["out"], "w", encoding="utf-8") as handle:
        json.dump(answer, handle)


main()
