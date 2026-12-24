# pry

Agent-friendly GDB CLI with an in-process bridge.

pry runs a Python socket server inside GDB and exposes every debugging capability as a clean JSON-over-Unix-socket RPC call. Agents drive GDB by invoking `pry <command>` shell commands — no GDB/MI parsing, no expect scripts, no fragile screen scraping.

## Architecture

```
Agent (Claude Code, OpenAI, etc.)
  │  shell exec
  ▼
pry CLI
  │  JSON over Unix socket
  ▼
GDB bridge plugin (runs inside GDB)
  │  gdb Python API
  ▼
GDB
```

The bridge runs in-process using `gdb.post_event()` for thread-safe access to the full GDB Python API — frames, breakpoints, inferiors, memory, registers, and more. A reader-writer lock allows concurrent inspection commands while serializing mutations.

## Install

Requires Python >= 3.10, [uv](https://docs.astral.sh/uv/), and GDB with Python support.

```bash
uv tool install -e .
```

Then install the GDB plugin:

```bash
pry plugin install
```

This symlinks the bridge into `~/.gdb/pry_agent_bridge/` and prints a Python snippet to add verbatim to your `~/.gdbinit`.

Install the bundled agent skills:

```bash
pry skill install
```

That symlinks the bundled skills into `~/.claude/skills/` and `~/.agents/skills/` by default, creating those directories if needed. If `~/.codex/` exists, it also installs them into `~/.codex/skills/`. Use `--dest <path>` to install only into a custom directory, or `--mode copy` for standalone copies. Restart your agent to pick up a new or renamed skill.

## Quick start

Launch a headless GDB session and start debugging:

```bash
# Start GDB with your binary (headless, bridge auto-starts)
pry launch ./mybinary

# Set a breakpoint and run
pry break set main
pry run

# Inspect state
pry backtrace
pry locals
pry registers
pry print "some_variable"
pry disasm

# Step through code
pry next
pry step
pry continue

# Done
pry kill
```

## Commands

Every command accepts `--format [text|json|ndjson]`, `--out <path>`, and `--instance <pid>`.

### Lifecycle

| Command | Description |
|---------|-------------|
| `pry launch [binary] [-- gdb-args...]` | Spawn headless GDB with bridge (`--instance-id NAME`, `--gdb-binary`) |
| `pry kill` | Terminate GDB session (a running remote target is stopped first, so GDB leaves none of its breakpoints in target memory) |
| `pry logs` | Show a session's captured inferior stdout/stderr and GDB output |
| `pry doctor` | Bridge health check and version info |
| `pry plugin install` | Install GDB bridge plugin |
| `pry skill install` | Install bundled agent skills |

### Targets

| Command | Description |
|---------|-------------|
| `pry load <path>` | Load a binary into GDB |
| `pry attach <pid>` | Attach to a running process |
| `pry connect <host:port>` | Connect to a remote GDB target (QEMU, gdbserver) (`--connect-timeout`) |
| `pry disconnect` | Disconnect from the remote target |
| `pry inferior list` | List inferiors |
| `pry resync` | Re-read the stop state and re-arm breakpoints after the machine changed under GDB: snapshot load, reset, reboot (`--base`, `--symbols`) |

Some `gdbserver` builds ignore the HOST in `127.0.0.1:PORT` and bind all interfaces. Verify the listener with `ss -ltnp`; use stdio or an isolated/verified loopback-only transport rather than assuming HOST restricts access. Once GDB observes transport loss, pry returns an operational error until reconnect instead of reporting successful execution or serving known-stale inspection data.

Idle remote inspection refreshes GDB's register/frame caches to avoid GDB 15's stale-cache abort during lazy unwind-data fetching. Frame selection is preserved, but Python scripts must reacquire `gdb.Frame` objects after another command. Once transport loss is known, raw GDB commands are restricted to target-recovery operations.

A QEMU gdbstub does not tell GDB about a snapshot load or a reset, so GDB keeps a stale stop reason and believes its breakpoints are still in memory. `pry resync` stops a running target (resuming it afterwards), drops the stale state, optionally reloads the symbols at a new KASLR base (`--base`), restores baked traps at breakpoint sites, scans the code of the symbol files it can map onto target memory for stray traps nobody owns (and drops the stub's record behind a trap the target last stopped on), makes GDB insert every breakpoint, and reads each trap back. Its JSON result reports every breakpoint location's `status` (`armed`, `pending`, `unreadable`, `insert-failed`, `not-resident`, `disabled`, `unverified`) and `trap_resident`, the stray traps it found (`stray_traps`) and what it scanned (`scan`), plus a `summary`; the full shape, and what resync does not cover, is documented in `skills/pry/SKILL.md`.

### Execution control

All execution commands block until the inferior stops or exits, returning structured stop info (reason, frame, thread). Use `--timeout N` to auto-interrupt after N seconds. Use `--background` to return immediately while the inferior keeps running.

`pry run` preserves literal argv, including empty and whitespace-containing arguments, by temporarily using a safely quoted `/bin/sh` launch. It restores the debugger's launch settings afterward; `--stdin-file` still delivers raw bytes without shell redirection.

Loading or clearing the executable resets prior exit/background history. Intentional detach/disconnect reports `not-started` with a `detached`/`disconnected` reason; it does not claim that the target process exited.

| Command | Description |
|---------|-------------|
| `pry run [args...]` | Start program (`--timeout`, `--background`); `pry run -- -x ...` for args beginning with `-` |
| `pry continue` | Continue from stop (`--timeout`, `--background`) |
| `pry step [count]` | Source-level step into |
| `pry next [count]` | Source-level step over |
| `pry stepi` | Instruction-level step into |
| `pry nexti` | Instruction-level step over |
| `pry finish` | Run until function returns (`--timeout`, `--background`) |
| `pry until <location>` | Run until location (`--timeout`, `--background`) |
| `pry jump <location>` | Resume execution at a location (GDB `jump`) |
| `pry interrupt` | Interrupt running inferior (always works, even during background exec) |
| `pry status` | Show running/stopped/exited/not-started state; JSON `state` and `status` agree |
| `pry wait` | Wait for running inferior to stop (`--timeout`) |
| `pry threads` | List threads with selected frame info (`--pc`, `--function`) |

When `--timeout` fires, the bridge auto-interrupts the inferior and returns the stop info with `timeout_interrupt: true`. The bridge remains responsive for subsequent commands.

### Breakpoints & watchpoints

| Command | Description |
|---------|-------------|
| `pry break set <loc>` | Set breakpoint (`--condition`, `--temporary`, `--hardware`, `--rebase`, `--image-base`) |
| `pry break list` | List all breakpoints |
| `pry break delete <num>` | Delete breakpoint |
| `pry break enable/disable <num>` | Toggle breakpoint |
| `pry watch set <expr>` | Set watchpoint (`--type write\|read\|access`) |
| `pry watch list/delete/enable/disable` | Manage watchpoints |

On a running all-stop remote target (QEMU gdbstub, gdbserver), breakpoint and watchpoint changes and `pry load` stop the target, apply, and resume it, reporting `run_state`; a target that stopped on its own meanwhile stays stopped. A location GDB gave up inserting is reported `pending` with no address. At a stop on a remote target, a lone `int3` the symbol file does not have at a breakpoint site (baked in by a snapshot) is restored and reported in `baked_traps`, both by the breakpoint ops and before every execution (`continue`, `step`, …) resumes the target, whose result then carries `baked_traps`.

#### PIE/ASLR rebasing

For PIE binaries, use `--rebase MODULE` to set breakpoints by static offset:

```bash
# Binary Ninja says function is at 0x1234 — pry resolves the runtime address automatically
pry break set *0x1234 --rebase myprogram

# If your tool uses a non-zero image base (e.g., Binary Ninja's default 0x400000)
pry break set *0x40656e --rebase myprogram --image-base 0x400000
```

### Memory tracing

| Command | Description |
|---------|-------------|
| `pry trace` | Trace memory accesses within a code range |
| `pry last-write <recording> <addr>` | Find what last wrote an address in a guest recorded with `qmu record` (`--before`, `--phys`, `--pte`, `--history`) |

```bash
pry trace --watch 0x7fffffffd5d4 --range 0x404610-0x405e30
pry trace --watch 0x7fffffffd5d4 --watch-size 4 --range 0x404610-0x405e30 --type access --timeout 60
```

Uses hardware watchpoints while single-stepping instructions inside the range, continuing outside it. Persistent entry breakpoints at every decoded instruction cover arbitrary branch re-entry and concurrent callers returning to the same address. Setup time and breakpoint storage scale with the number of instructions: use tight, stable-code ranges beginning at an instruction boundary. Hits distinguish the accessing `pc`/`asm` from GDB's observed `stop_pc`/`stop_asm`; `--max-hits` stops on the final counted access. Stepping temporarily isolates the source thread and can affect multithreaded timing. Interrupt acknowledgement waits for trace cancellation and internal-breakpoint cleanup; timeouts return partial results. Confirmed exits remain successful; remote loss is an operational error.

### Last write in a recorded guest

```bash
qmu record start DIR --kernel bzImage --vmlinux vmlinux   # ... reproduce the problem, then:
qmu record stop DIR
pry last-write DIR 0xffffffff82a01000 --before 123456789
```

`pry last-write` names what last wrote an address in an x86_64, arm64 or arm32 guest, up to a given instruction of a recorded run: the instruction with its source line, task, registers and backtrace, or the interrupt, page-table walk or device. It replays the recording several times and checks the answer against the guest's RAM, seen from outside. When something does not fit together, the answer is `unknown`, with the reason.

It needs an x86-64 Linux host with, besides GDB (`gdb-multiarch` for ARM guests):

- [qmu](https://github.com/m4ul3r/qmu) with `qmu record`, on `PATH` or named by `$PRY_QMU`
- `gcc`, `pkg-config` and the glib headers (Ubuntu: `libglib2.0-dev`), to build a QEMU plugin and a watcher on first use
- the QEMU of Ubuntu 24.04 (`qemu-system-x86` or `qemu-system-arm` 1:8.2.2+ds-0ubuntu1.20). pry reads QEMU's own structures, so it refuses a build whose layout it does not know. `python -m pry.replay.layouts QEMU DEBUG_DIR` prints the layout of another build from its debug symbols

### Inspection

| Command | Description |
|---------|-------------|
| `pry backtrace` | Stack backtrace (`--full`, `--limit N`) |
| `pry frame info` | Current frame info |
| `pry frame select <level>` | Select stack frame |
| `pry locals` | Local variables |
| `pry args` | Function arguments |
| `pry print <expr>` | Evaluate expression |
| `pry registers` | CPU registers (`--all`); `pry registers read rip rdi` for named registers |
| `pry memory read <addr> <len>` | Read memory (`--display hex\|string\|bytes\|pretty`, `--plain`) |
| `pry memory write <addr> <hex>` | Write memory |
| `pry mappings` | List process memory mappings (structured vmmap) |
| `pry examine <addr>` | Examine memory GDB-style (`x/NFU`) |
| `pry call <expr>` | Call an inferior function and return its value |
| `pry display add/list/remove` | Auto-display expressions on each stop |

### Code & symbols

| Command | Description |
|---------|-------------|
| `pry disasm [location]` | Disassemble (`--count N`) |
| `pry functions` | List functions (`--query`, `--limit`, `--offset`) |
| `pry symbols` | List symbols (`--query`, `--limit`, `--offset`) |
| `pry symbols` | List symbols (`--query`, `--limit`, `--offset`) |
| `pry types show <name>` | Type info (size, fields, declaration) |
| `pry source list [location]` | Source listing (`--count N`) |
| `pry info files` | ELF section info |
| `pry kbase` | Find the runtime kernel `_text` (KASLR), validated against the kernel's symbol file (`--symbols`, default the loaded one), and rebase the loaded vmlinux to it; exits 1 rather than report an unvalidated base |

### Session

| Command | Description |
|---------|-------------|
| `pry load <path>` | Load binary |
| `pry attach <pid>` | Attach to process |
| `pry inferior list` | List inferiors |
| `pry threads` | List threads with frame PCs/functions |

### Escape hatch

```bash
# Run any raw GDB command — works with pwndbg, custom scripts, user-defined commands
pry gdb 'info proc mappings'
pry gdb 'vmmap'          # e.g. a pwndbg command, if pwndbg is loaded

# Run arbitrary Python inside GDB
pry py exec --code 'result["value"] = gdb.parse_and_eval("argc").string()'
pry py exec --script trace.py --timeout 120
```

`pry gdb` forwards a raw command line to GDB, so anything GDB (or a loaded extension like pwndbg) understands is available without a dedicated pry subcommand. `pry py exec` runs arbitrary Python inside GDB with the `gdb` module and a `result` dict in scope. Use `--timeout` to prevent long-running scripts from hanging the bridge.

## Multiple sessions

pry supports multiple concurrent GDB sessions. Each bridge registers itself under `~/.cache/pry/instances/` (override with `$PRY_CACHE_DIR`) as `<gdb-pid>.json` (metadata), `<pid>.sock`, and `<pid>.log`. Stale registrations are purged automatically as instances are discovered.

With a single session, commands auto-connect. With multiple, target one with `--instance`:

```bash
pry launch ./server
pry launch ./client
pry --instance 12345 break set handle_request   # by GDB pid
```

You can also assign a stable name at launch and target it by name — handy when pids change across restarts:

```bash
pry launch ./server --instance-id web
pry --instance web break set handle_request      # by name
```

`--instance` accepts a pid or a name; if a name and a pid are spelled the same, the pid wins.

## Output spilling

When output exceeds 10,000 tokens (measured with the `o200k_base` tokenizer), pry automatically spills under the pry cache (`~/.cache/pry/spills/` by default, or `$PRY_CACHE_DIR/spills`). The artifact envelope goes to stdout; a short warning goes to stderr. It contains the path, byte count, token count, and SHA-256, without an `ok` field on success. Automatic spill files are exclusively created with unique names, so concurrent results remain independently retrievable. Use `--out <path>` to deliberately overwrite a chosen output file.

## Wire protocol

Newline-delimited JSON over a Unix stream socket.

**Request:**
```json
{"id": "uuid", "op": "backtrace", "params": {"full": true}}
```

**Response:**
```json
{"ok": true, "result": [...], "error": null}
```

## Development

```bash
# Install in editable mode
uv tool install -e .

# Build test fixtures
make -C tests/fixtures

# Run tests
pytest
```

## License

pry is MIT licensed (`LICENSE`), except for some C code of `pry last-write`, which is GPL-2.0-or-later (`LICENSES/GPL-2.0-or-later.txt`): in `src/pry/replay/native/`, the QEMU plugin `lastwrite.c`, `hostwatch.c`, `shared.h` and QEMU's own `qemu-plugin.h` (from 8.2.2, unchanged), and `tests/replay_guest/calls.c`. pry only compiles and starts this code: the plugin runs inside QEMU, and `hostwatch` is a program of its own.
