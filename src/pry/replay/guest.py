"""Runs inside GDB (`gdb -nx -batch -x guest.py`): what the guest was doing at one stopped instruction.

It only reads, and it disconnects without resuming the guest. The request and the answer are JSON files
named by PRY_REPLAY_REQUEST and by the request's "out". This file must not import the pry package.
"""
import json
import os
import re
import struct
import sys
import tempfile

import gdb

MASK = (1 << 64) - 1
MAX_FRAMES = 48
NOBODY = "unwinding stops here: nothing tells who called this assembly"


def read(addr, size):
    try:
        return gdb.selected_inferior().read_memory(addr, size).tobytes()
    except (gdb.error, OverflowError):
        return None


def word(addr, size):
    data = None if addr is None else read(addr, size)
    return None if data is None else int.from_bytes(data, "little")


def number(expression):
    try:
        return int(gdb.parse_and_eval(expression)) & MASK
    except gdb.error:
        return None


def offset_of(kind, name):
    """Where a structure has a field, or None. Also None when the kernel was built without its types."""
    try:
        fields = (gdb.lookup_type(kind) if isinstance(kind, str) else kind).fields()
    except (gdb.error, TypeError):
        return None
    for field in fields:
        inner = 0 if field.name == name else None if field.name else offset_of(field.type, name)  # an unnamed union
        if inner is not None:
            return field.bitpos // 8 + inner
    return None


class X86:
    names = ("rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags cs ss "
             "fs_base gs_base k_gs_base cr0 cr2 cr3 cr4").split()
    pointer = 8
    entry = None
    has_records = False

    def __init__(self, request):
        self.request = request
        gdb.execute("set disassembly-flavor intel")

    def is_kernel(self, addr):
        return bool(addr >> 63)

    def ends_stack(self, pc):
        """What unwinding finds below the oldest frame of a kernel stack: 0, or an address of user space."""
        return not self.is_kernel(pc)

    def registers(self):
        return {name: number("$" + name) for name in self.names}

    def is_user(self):
        return (number("$cs") or 0) & 3 == 3

    def pc(self):
        base = 0
        if (number("$cr0") or 0) & 1 == 0:  # real mode: GDB's $pc is only the offset
            base = ((number("$cs") or 0) << 4)
        return base + number("$pc")

    def follows_call(self, addr):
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

    def percpu(self, *names):
        """Address of the first of these per-CPU variables that the kernel has."""
        base = next((b for b in (number("$gs_base"), number("$k_gs_base")) if b and self.is_kernel(b)), None)
        addr = next((a for a in (number("(unsigned long)&" + name) for name in names) if a is not None), None)
        return None if base is None or addr is None else (base + addr - self.request["percpu_bias"]) & MASK

    def linux(self):
        return {"task": self.task(), "task_layout": self.task_layout()}

    def task(self):
        """The task Linux had on the CPU, and whether an interrupt was running on top of it."""
        address = word(self.percpu("pcpu_hot.current_task", "current_task"), 8)
        if not address:
            return None
        try:
            task = gdb.parse_and_eval("(struct task_struct *)%#x" % address)
            found = {"task": address, "comm": task["comm"].string("latin-1"), "pid": int(task["pid"]),
                     "tgid": int(task["tgid"]), "kernel_thread": int(task["mm"]) == 0}
        except (gdb.error, UnicodeError):
            return None
        count = word(self.percpu("pcpu_hot.preempt_count", "__preempt_count"), 4)
        if count is not None:
            found["running"] = ("nmi" if count & 0xF00000 else "hard interrupt" if count & 0xF0000
                                else "soft interrupt" if count & 0x100 else "task")
        return found

    def task_layout(self):
        """Where the running task's pointer, pid and name are, for the plugin."""
        found = {"current": self.percpu("pcpu_hot.current_task", "current_task"), "direct_map": number("page_offset_base"),
                 "init_task": number("(unsigned long)&init_task"), **{name: offset_of("struct task_struct", name) for name in ("pid", "comm")}}
        return None if None in found.values() else found


class Arm:
    """What 64-bit and 32-bit guests have in common."""

    def __init__(self, request):
        self.cpu = request["cpu"]

    def registers(self):
        """Some CPUs lack some of these."""
        found = {name: number("$" + name) for name in self.names}
        return self.cpu.get("registers") or {name: value for name, value in found.items() if value is not None}

    def is_user(self):
        return self.cpu["user"]

    def pc(self):
        return self.cpu["registers"]["pc"] if "registers" in self.cpu else number("$pc")

    def ends_stack(self, pc):
        """Unwinding ends at the kernel's entry code, so anything else but 0 was not left there by a call."""
        return pc == 0

    def linux(self):
        """Only where things are: while a program runs, GDB cannot read the kernel's data. linux.py can."""
        found = {"%s.%s" % (kind, name): offset_of("struct " + kind, name) for kind, name in (
            ("task_struct", "pid"), ("task_struct", "tgid"), ("task_struct", "comm"), ("task_struct", "mm"),
            ("task_struct", "tasks"), ("task_struct", "thread_info"), ("thread_info", "task"), ("thread_info", "preempt_count"), ("thread_info", "ttbr0"))}
        try:
            found["stack"] = gdb.lookup_type("union thread_union").sizeof
        except gdb.error:
            found["stack"] = None
        return {"types": found}


class Arm64(Arm):
    names = ["x%d" % n for n in range(31)] + "sp pc cpsr TTBR0_EL1 TTBR1_EL1 ESR_EL1 FAR_EL1".split()
    pointer = 8
    entry = r"el[0-3]|vectors|ret_|work_pending|tramp_|__bad_stack|__primary_switched"
    has_records = True

    def is_kernel(self, addr):
        return bool(addr >> 55 & 1)

    def follows_call(self, addr):
        code = word(addr - 4, 4)  # bl; blr, also with pointer authentication
        return code is not None and (code >> 26 == 0x25 or code & 0xFEFFF000 == 0xD63F0000)

    def unsigned(self, addr):
        """Without the signature that pointer authentication puts into a return address."""
        return addr | MASK >> self.cpu["kernel_bits"] << self.cpu["kernel_bits"] if self.is_kernel(addr) else addr

    def beyond(self, request, frame, innermost):
        """(the callers of `frame`, a remark). GDB knows no way out of assembly, such as the switch to the interrupt
        stack, nor out of a module. But the kernel keeps a chain of frame records, each with the place of its
        caller's record and the return address."""
        pc, link, record = (int(frame.read_register(name)) & MASK for name in ("pc", "x30", "x29"))
        inside = linux_module(request, self, pc)
        returns_to = self.unsigned(word(record + 8, 8) or 0)
        found, note = [], None
        # A function that waits for one it called has a record of its own. The one that runs may not, and then the
        # first record is its caller's, which `x30` leads to.
        if inside is None:
            called = self.called(returns_to)
            if called is None or label(called) != label(pc):
                return [], None
        elif innermost and self.unsigned(link) != returns_to:
            link = self.unsigned(link)
            called = self.called(link)
            if linux_module(request, self, link) is None:
                found.append(link)
            elif called is None or linux_module(request, self, called) and called <= pc:
                # Did that call lead here, or did this function make it? If here, no function ends in between.
                if called is not None and not self.returns(called, pc):
                    found.append(link)
                else:
                    note = "#0 has no symbols: if it calls nothing itself, its caller is missing here"
        while record and len(found) < MAX_FRAMES:
            returns_to = word(record + 8, 8)
            if returns_to is None:
                return found, "unwinding stops here: the next frame record would be at %#x" % record
            if not returns_to:
                break
            found.append(self.unsigned(returns_to))
            record = word(record, 8)
        return found, note

    @staticmethod
    def returns(start, end):
        """Is there a `ret`, `retaa` or `retab`? If the code cannot be read, there may be."""
        code = read(start, end - start) if end - start < 0x10000 else None
        return code is None or any(int.from_bytes(code[at:at + 4], "little") in (0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF)
                                   for at in range(0, len(code), 4))

    @staticmethod
    def called(returns_to):
        """Where the `bl` before a return address leads. None for other instructions."""
        code = word(returns_to - 4, 4) or 0
        return (returns_to - 4 + 4 * ((code & 0x3FFFFFF ^ 0x2000000) - 0x2000000)) & MASK if code >> 26 == 0x25 else None


class Arm32(Arm):
    names = ["r%d" % n for n in range(13)] + "sp lr pc cpsr".split()
    pointer = 4
    entry = r"__(irq|fiq|dabt|pabt|und|bad|default)_|vector|(__)?ret_|(slow_|no_)?work_|__sys_trace|local_restart|__mmap_switched"
    has_records = False

    def __init__(self, request):
        super().__init__(request)
        import gdb.unwinder

        self.request, self.solved = request, set()  # places in assembly whose caller the tables name
        gdb.unwinder.register_unwinder(None, Assembly(self), replace=True)

    def thumb(self):
        return bool((number("$cpsr") or 0) >> 5 & 1)

    def is_kernel(self, addr):
        start = number("(unsigned long)&_text")
        return addr >= (0x80000000 if start is None else (start & 0xF0000000) - 0x1000000)

    def follows_call(self, addr):
        code = word(addr - 4, 4)
        if code is None:
            return False
        if self.thumb():
            return code & 0xC000F800 == 0xC000F000 or code >> 16 & 0xFF80 == 0x4780  # bl or blx; blx to a register
        return (code >> 24 & 15 == 11 or code >> 25 == 0x7D or code & 0x0FFFFFF0 == 0x012FFF30  # bl, blx
                or word(addr - 8, 4) == 0xE1A0E00F)  # mov lr, pc

    def caller(self, registers, innermost):
        """The registers of the function that called the assembly with these `registers`, if the call is there."""
        table = number("(unsigned long)&__start_unwind_idx"), number("(unsigned long)&__stop_unwind_idx")
        found = [unwind32().caller(read, table, registers)] if None not in table else []
        if innermost:
            found.append(registers[:15] + [registers[14] & ~1])  # right as long as it has saved nothing
        return next((caller for caller in found if caller and self.is_call_of(registers[15], caller[15])), None)

    def is_call_of(self, pc, returns_to):
        """Did the call before `returns_to` lead to the function around `pc`?"""
        if not self.follows_call(returns_to) or label(returns_to) == label(pc):
            return False
        thumb, start = self.thumb(), pc - offset(pc)
        called = unwind32().leads_to(word(returns_to - 4, 4), returns_to - 4, thumb, True)
        if called is None:  # by an address in a register
            return True
        far = word(called, 4) or 0  # a module reaches the kernel through `ldr pc, [pc, #n]` when it is far away
        if far & (0xF000FFFF if thumb else 0xFFFFF000) == (0xF000F8DF if thumb else 0xE59FF000):
            called = (word(called + (4 if thumb else 8) + (far >> 16 & 0xFFF if thumb else far & 0xFFF), 4) or 0) & ~1
        if called == start:
            return True
        # The function that was called can have ended with a jump to this one.
        code = read(called, 0x1000) or b""
        return any(unwind32().leads_to(int.from_bytes(code[at:at + 4], "little"), called + at, thumb, False) == start
                   and label(called + at) == label(called) for at in range(0, len(code) - 3, 2 if thumb else 4))


class Assembly:
    """An unwinder for GDB: the caller of 32-bit assembly. GDB does not find the kernel's unwind tables, whose section
    has another name than usual, and guesses. It knows better about compiled code."""

    name, enabled = "pry", True

    def __init__(self, guest):
        self.guest = guest

    def __call__(self, frame):
        innermost, names = frame.level() == 0, self.guest.names[:16]
        registers = [int(frame.read_register(name)) & 0xFFFFFFFF for name in names]
        if not innermost:
            registers[15] -= 1  # what follows a call can belong to something else
        pc = registers[15]
        if not in_code(self.guest.request, pc) or not is_assembly(function_at(pc)):
            return None
        caller = self.guest.caller(registers, innermost)
        if caller is None:
            return None
        self.guest.solved.add(pc)
        found = frame.create_unwind_info(Identity(caller[13], pc - offset(pc)))
        for name, value in zip(names, caller):
            found.add_saved_register(name, gdb.Value(value).cast(frame.read_register(name).type))
        found.add_saved_register("cpsr", frame.read_register("cpsr"))
        return found


class Identity:
    """What tells one frame from another."""

    def __init__(self, sp, pc):
        self.sp, self.pc = (gdb.Value(value).cast(gdb.lookup_type("unsigned long")) for value in (sp, pc))


def unwind32():
    """unwind32.py, which is next to this file."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.append(here)
    import unwind32 as found

    return found


def label(addr):
    """The symbol that covers an address, also in assembly."""
    text = gdb.execute("info symbol %#x" % addr, to_string=True)
    return "" if text.startswith("No symbol") else text.split()[0]


def offset(addr):
    """How far an address is into its symbol."""
    words = gdb.execute("info symbol %#x" % addr, to_string=True).split()
    return int(words[2]) if words[1] == "+" else 0


def in_code(request, pc):
    return any(start <= pc < end for start, end in request["code"])


def source(pc):
    sal = gdb.find_pc_line(pc)
    return {"source": "%s:%d" % (sal.symtab.filename, sal.line)} if sal.symtab is not None and sal.line else {}


def function_at(pc):
    """The innermost function around `pc`, possibly inlined."""
    block = gdb.block_for_pc(pc)
    while block is not None and block.function is None:
        block = block.superblock
    return None if block is None else block.function


def is_assembly(function):
    """Newer assemblers describe their functions like a compiler does, and then only the file tells."""
    return function is None or function.symtab.filename.endswith(".S")


def place(request, pc):
    """Source position and innermost function of a code address."""
    if not in_code(request, pc):
        return {}
    function = function_at(pc)
    return source(pc) | ({"function": function.name} if function else {})


def backtrace(request, guest):
    frames = []
    if "registers" in request["cpu"]:  # GDB's own registers belong to other code
        return [{"pc": guest.pc(), "function": None, "inlined": False}], "no symbols for this code, so its callers are unknown"
    frame, note = gdb.newest_frame(), None
    last, guessed = frame, None
    while frame is not None and len(frames) < MAX_FRAMES:
        pc = frame.pc() & MASK
        kind = frame.type()
        known = in_code(request, pc)
        module = None if known or not guest.entry else linux_module(request, guest, pc)
        assembly = guest.entry and known and is_assembly(frame.function())
        # The code that an exception enters has no caller. It can also put its own address where a call would leave
        # the return address.
        entered = assembly and next((name for name in ([label(pc)] if not frames else [label(pc), label(pc - 1)])
                                     if re.match(guest.entry, name)), None)
        # Inlined frames share the address of the frame that holds them, and GDB infers tail-call frames
        # from the code. Every other older frame takes `pc` from the stack, so it must follow a call.
        if frames and not frames[-1]["inlined"] and kind != gdb.TAILCALL_FRAME and not entered:
            if not ((known or module) and guest.follows_call(pc)):
                return frames, stopped(guest, pc)
            if guessed is not None and not guest.is_call_of(guessed, pc):
                return frames, NOBODY
        if entered:  # GDB would name what is before this address, as for a call
            return [*frames, {"pc": pc, "function": entered, "inlined": False, **source(pc)}], None
        sal = frame.find_sal()
        entry = {"pc": pc, "function": frame.name() if known else module, "inlined": kind == gdb.INLINE_FRAME}
        if known and sal.symtab is not None and sal.line:
            entry["source"] = "%s:%d" % (sal.symtab.filename, sal.line)
        frames.append(entry)
        if not known and not (module and guest.has_records):
            return frames, "no symbols for this code, so its callers are unknown"
        last = frame
        if guest.has_records and (module or assembly and len(frames) > 1):  # GDB would guess
            frame, note = None, NOBODY
            break
        inside = pc - (len(frames) > 1)  # what follows a call can belong to something else
        guessed = inside if assembly and not guest.has_records and inside not in guest.solved else None
        try:
            frame = frame.older()
        except gdb.error as exc:
            return frames, str(exc)
    more = "these are the innermost %d frames, there are more" % MAX_FRAMES
    if frame is not None:
        return frames, more if guest.entry else None  # answers about x86-64 have never said so
    callers, remark = guest.beyond(request, last, len(frames) == 1) if guest.has_records else ([], None)
    for pc in callers:
        if len(frames) == MAX_FRAMES:
            return frames, more
        known, call = in_code(request, pc), pc - 1  # what follows a call can belong to something else
        name = label(call) if known else linux_module(request, guest, pc)
        if not (name and guest.follows_call(pc)):
            return frames, stopped(guest, pc)
        frames.append({"pc": pc, "function": name, "inlined": False, **place(request, call)})
        if known and is_assembly(function_at(call)) and re.match(guest.entry, name):
            break
    if callers or remark or not guest.entry:
        return frames, remark
    return frames, note or unfinished(last)


def stopped(guest, pc):
    if guest.is_user() or not guest.ends_stack(pc):
        return "unwinding stops here: %#x is not a return address in known code" % pc
    return None


def unfinished(frame):
    """Why GDB knows no caller, unless that is simply the end of the stack."""
    reason = frame.unwind_stop_reason()
    if reason in (gdb.FRAME_UNWIND_NO_REASON, gdb.FRAME_UNWIND_OUTERMOST, gdb.FRAME_UNWIND_SAME_ID):
        return None
    return "unwinding stops here: " + ("the caller is on another stack, or the stack is damaged"
                                       if reason == gdb.FRAME_UNWIND_INNER_ID else gdb.frame_stop_reason_string(reason))


def linux_module(request, guest, pc):
    """`name+offset` when a loaded kernel module holds this address."""
    if not request["linux"] or not guest.is_kernel(pc):
        return None
    if "modules" not in request:
        request["modules"] = []
        try:
            request["modules"].extend(modules(guest))
        except (gdb.error, StopIteration, TypeError):
            pass
    return next(("%s.ko+%#x" % (name, pc - start) for start, size, name in request["modules"] if start <= pc < start + size), None)


def modules(guest):
    """(start, size, name) of each module that is loaded."""
    kind = gdb.lookup_type("struct module")
    link = next(field.bitpos // 8 for field in kind.fields() if field.name == "list")
    head = number("(unsigned long)&modules")
    node = word(head, guest.pointer)
    for _ in range(4096):
        if node in (None, 0, head):
            return
        module = gdb.Value(node - link).cast(kind.pointer()).dereference()
        if "module_core" in kind:  # before Linux 4.5
            start, size = module["module_core"], module["core_size"]
        else:
            text = module["mem"][0] if "mem" in kind else module["core_layout"]
            start, size = text["base"], text["size"]
        yield int(start) & MASK, int(size), module["name"].string("latin-1")
        node = int(module["list"]["next"]) & MASK


def disassemble(addr):
    try:
        insn = gdb.selected_inferior().architecture().disassemble(addr)[0]
        return " ".join(insn["asm"].split())
    except gdb.error:
        return None


def disassemble_code(addr, code, mark):
    """ARM code that GDB cannot read from the guest, or would take for another kind. It gets a file made for it, with
    the one symbol that says what the code is: `$x` for 64-bit code, `$a` for 32-bit code, `$t` for Thumb."""
    wide = mark == "$x"
    size, word = (8, "Q") if wide else (4, "I")
    names = b"\0.text\0.symtab\0.strtab\0" + mark.encode() + b"\0"
    symbol = struct.pack("<IBBHQQ", 23, 0, 0, 1, addr, 0) if wide else struct.pack("<IIIBBH", 23, addr, 0, 0, 0, 1)
    parts = [code.ljust(16, b"\0"), bytes(len(symbol)) + symbol, names]
    start = 64 if wide else 52
    starts = [start, start + 16, start + 16 + len(parts[1])]
    sections = [(0,) * 10, (1, 1, 6, addr, starts[0], 16, 0, 0, 4, 0), (7, 2, 0, 0, starts[1], len(parts[1]), 3, 2, size, len(symbol)),
                (15, 3, 0, 0, starts[2], len(names), 0, 0, 1, 0)]
    layout = "<II4%sII2%s" % (word, word)
    header = b"\x7fELF" + bytes((2 if wide else 1, 1, 1)).ljust(12, b"\0") + struct.pack(
        "<HHI3%sI6H" % word, 2, 183 if wide else 40, 1, addr, 0, starts[2] + len(names), 0 if wide else 0x5000000,
        start, 0, 0, struct.calcsize(layout), 4, 3)
    with tempfile.NamedTemporaryFile(suffix=".elf") as handle:
        handle.write(header + b"".join(parts) + b"".join(struct.pack(layout, *section) for section in sections))
        handle.flush()
        try:
            gdb.execute("add-inferior", to_string=True)  # the first one keeps the architecture that it had at the target
            gdb.execute("inferior 2", to_string=True)
            gdb.execute("file " + handle.name, to_string=True)
            gdb.execute("set architecture " + ("aarch64" if wide else "arm"), to_string=True)
            return disassemble(addr)
        except gdb.error:
            return None


def context(request, guest):
    pc = guest.pc()
    code = read(pc, 16)
    found = {"pc": pc, "user": guest.is_user(), "registers": guest.registers(), "code": code.hex() if code else None,
             "at": None if request["at"] is None or request["at_code"] else disassemble(request["at"]),
             "instruction": disassemble(pc),
             "task": None, "task_layout": None}
    found["frames"], found["frames_note"] = backtrace(request, guest)
    found["module"] = linux_module(request, guest, pc)
    if request["linux"]:
        found.update(guest.linux())
    return found


def main():
    with open(os.environ["PRY_REPLAY_REQUEST"], encoding="utf-8") as handle:
        request = json.load(handle)
    for setting in ("pagination off", "confirm off", "max-completions 0", "auto-load off", "debuginfod enabled off",
                    "backtrace past-main on"):
        gdb.execute("set " + setting)
    if request["symbols"]:
        gdb.execute("symbol-file -o %#x %s" % (request["slide"], request["symbols"]), to_string=True)
    answer = {"places": {str(pc): place(request, pc) for pc in request["pcs"]}}
    if request["server"]:
        cpu = request["cpu"]
        guest = {"i386:x86-64": X86, "aarch64": Arm64, "arm": Arm32}[cpu["architecture"]](request)
        gdb.execute("set architecture " + cpu["architecture"], to_string=True)
        gdb.execute("target remote " + request["server"], to_string=True)
        answer["context"] = context(request, guest)
        gdb.execute("disconnect", to_string=True)  # closes the connection; QEMU stays stopped
        if request["at_code"]:
            mark, code = request["at_code"]
            answer["context"]["at"] = disassemble_code(request["at"], code.to_bytes(4, "little"), mark)
        if "registers" in cpu:
            code = answer["context"]["code"]
            answer["context"]["instruction"] = code and disassemble_code(
                guest.pc(), bytes.fromhex(code), "$t" if cpu["thumb"] else "$a")
    with open(request["out"], "w", encoding="utf-8") as handle:
        json.dump(answer, handle)


main()
