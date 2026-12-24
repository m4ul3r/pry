"""`pry last-write` on real recordings, and what is left of it when it is killed.

Skipped where QEMU, qmu or a compiler is missing. Here are a few questions of each kind;
`tests/replay_guest/check.py` asks about everything in the guests."""
from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pry.replay import lastwrite
from pry.replay.elf import Elf

from .replay_guest import check

KINDS = {
    "x86_64": ["other mapping", "interrupt frame, same value", "page-table entry of an address", "DMA, same value",
               "store that faulted half-way", "store the plugin cannot see, over others", "never written", "not mapped"],
    "arm64": ["dc zva, same value", "dc zva and a store", "store-exclusive that found another value",
              "store by assembly", "question with a tagged user pointer", "page-table entry of an address", "DMA from a timer, same value"],
    "arm64-max": ["setm", "failed cas", "dirty state, by address", "scalable vector, masked byte"],
    "arm32": ["Thumb code", "store-exclusive that found another value", "store that faulted half-way", "store by user mode",
              "store by assembly that uses lr for data", "store by assembly on another stack",
              "store by assembly that unknown code calls"],
    "arm32-lpae": ["remapped address", "page-table entry of an address", "not mapped"],
}

# Part of a query: (what pry has printed by then, a process that runs only in this part of a replay)
PARTS = {
    "first replay": ("replay 1", "qemu-system"),
    "watched replay": ("replay 2", "hostwatch"),
    "GDB": ("replay 3", "guest.py"),
    "whole comparison": ("replay 4", "qemu-system"),
}
PATIENCE = 30  # seconds for things that take one or two when the machine is not busy


class Guest:
    def __init__(self, directory: Path, name: str) -> None:
        self.directory = directory
        self.recording = lastwrite.load(check.record(directory, name))
        self.symbols = Elf(directory / check.GUESTS[name].symbols)
        self.scenes, _ = check.GUESTS[name].scenes(self.symbols)


@pytest.fixture(scope="module")
def cache(tmp_path_factory):
    directory = tmp_path_factory.mktemp("cache")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PRY_CACHE_DIR", str(directory / "pry"))
        patch.setenv("QMU_CACHE_DIR", str(directory / "qmu"))
        patch.setenv("QMU_DAEMON", "off")
        yield directory


@pytest.fixture(scope="module")
def guests(cache, tmp_path_factory):
    """Records a guest when the first test asks for it."""
    made: dict[str, Guest] = {}

    def get(name: str) -> Guest:
        reason = check.missing(name)
        if reason:
            pytest.skip(reason)
        if name not in made:
            made[name] = Guest(tmp_path_factory.mktemp(name), name)
        return made[name]
    return get


@pytest.mark.parametrize("name, scene", [(name, scene) for name, scenes in KINDS.items() for scene in scenes])
def test_names_the_last_writer(guests, name, scene):
    guest = guests(name)
    verdict, answer = check.ask(guest.recording, guest.scenes[scene])
    assert verdict == "ok", answer


@pytest.mark.parametrize("name, scene", [
    ("x86_64", "store the plugin cannot see, over others"), ("x86_64", "exit code of a virtual machine"),
    ("arm64", "dc zva"), ("arm64-max", "setm")])
def test_the_history_has_stores_that_the_plugin_cannot_see(guests, name, scene):
    guest = guests(name)
    asked = dataclasses.replace(guest.scenes[scene], options=check.HISTORY)
    verdict, answer = check.ask(guest.recording, asked)  # which wants the last writer in the last line
    assert verdict == "ok", answer


class Query:
    """A `pry last-write` process of its own, in a process group like the one a shell gives it."""

    def __init__(self, guest: Guest, output: Path) -> None:
        self._errors = output
        # Not up to the end of the recording, so that comparing all of it takes a replay of its own.
        with output.open("w") as errors:
            self.process = subprocess.Popen(
                [sys.executable, "-m", "pry", "last-write", guest.recording.path, f"{guest.scenes['plain'].address:#x}",
                 "--before", str(guest.recording.end_icount - 1000), "--format", "json"],
                stdout=subprocess.PIPE, stderr=errors, text=True, start_new_session=True,
                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))  # ignored in a background job

    @property
    def errors(self) -> str:
        return self._errors.read_text()

    def reach(self, part: str, cache: Path) -> None:
        printed, program = PARTS[part]
        while not (printed in self.errors and any(program in command for command in running(cache).values())):
            assert self.process.poll() is None, f"the query ended before {part}: {self.errors}"
            time.sleep(0.005)


def running(cache: Path) -> dict[int, str]:
    """PID and command line of everything that was started with this cache directory, by whomever."""
    found = {}
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            with contextlib.suppress(OSError):
                if f"PRY_CACHE_DIR={cache / 'pry'}".encode() in (entry / "environ").read_bytes().split(b"\0"):
                    found[int(entry.name)] = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode()
    return found


def assert_nothing_is_left(cache: Path) -> None:
    deadline = time.monotonic() + PATIENCE
    while left := running(cache):
        assert time.monotonic() < deadline, left
        time.sleep(0.05)
    assert [path for path in (cache / "pry" / "replay").iterdir() if re.fullmatch("[0-9a-f]{12}", path.name)] == []
    assert [path for path in (cache / "qmu").rglob("*") if "pry-" in path.name] == []


@pytest.mark.parametrize("name, part, how", [
    *(("x86_64", part, how) for part in PARTS for how in (signal.SIGKILL, signal.SIGINT)),
    ("x86_64", "watched replay", signal.SIGTERM), ("arm64", "GDB", signal.SIGKILL)])
def test_nothing_outlives_a_killed_query(guests, cache, tmp_path, name, part, how):
    guest = guests(name)
    shutil.rmtree(cache / "pry" / "replay" / "matched", ignore_errors=True)
    query = Query(guest, tmp_path / "errors")
    query.reach(part, cache)
    if how == signal.SIGINT:  # Ctrl-C reaches everything in the foreground, and pry gets to say something
        os.killpg(query.process.pid, how)
        assert query.process.wait(PATIENCE) == 130
        assert json.loads(query.errors.splitlines()[-1])["error"].startswith("interrupted")
    else:
        query.process.send_signal(how)
        assert query.process.wait(PATIENCE) == -how
    assert_nothing_is_left(cache)


def test_a_killed_query_does_not_disturb_another(guests, cache, tmp_path):
    guest = guests("x86_64")
    killed, other = (Query(guest, tmp_path / name) for name in ("killed", "other"))
    killed.reach("watched replay", cache)
    killed.process.kill()
    answer = json.loads(other.process.communicate(timeout=120)[0])
    assert (answer["status"], answer["last_write"]["pc"]) == ("found", f"{guest.symbols.symbol('w_plain'):#x}")
    assert_nothing_is_left(cache)


def test_a_replay_listens_on_no_port(guests, cache, tmp_path):
    """QEMU stops the VM when anybody connects to its GDB port, and every debugger tries the same one first."""
    query = Query(guests("x86_64"), tmp_path / "errors")
    query.reach("watched replay", cache)
    [qemu] = [pid for pid, command in running(cache).items() if "qemu-system" in command]
    its_own = {os.readlink(entry) for entry in Path(f"/proc/{qemu}/fd").iterdir()}
    ports = [line.split() for name in ("tcp", "tcp6") for line in Path(f"/proc/net/{name}").read_text().splitlines()[1:]]
    listening = {f"socket:[{port[9]}]" for port in ports if port[3] == "0A"}
    assert not its_own & listening
    query.process.kill()
    assert_nothing_is_left(cache)
