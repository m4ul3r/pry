"""`pry last-write` on a real recording, and what is left of it when it is killed.

Skipped where QEMU, qmu or the compiler is missing. Here is one question of each kind;
`tests/replay_guest/check.py` asks about everything in the guest."""
from __future__ import annotations

import contextlib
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

reason = check.missing()
pytestmark = pytest.mark.skipif(reason is not None, reason=str(reason))

KINDS = ["other mapping", "interrupt frame, same value", "page-table entry of an address", "DMA, same value",
         "store that faulted half-way", "never written", "not mapped"]

# Part of a query: (what pry has printed by then, a process that runs only in this part of a replay)
PARTS = {
    "first replay": ("replay 1", "qemu-system"),
    "watched replay": ("replay 2", "hostwatch"),
    "GDB": ("replay 3", "guest.py"),
    "whole comparison": ("replay 4", "qemu-system"),
}
PATIENCE = 30  # seconds for things that take one or two when the machine is not busy


@pytest.fixture(scope="module")
def guest(tmp_path_factory):
    directory = tmp_path_factory.mktemp("guest")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PRY_CACHE_DIR", str(directory / "pry"))
        patch.setenv("QMU_CACHE_DIR", str(directory / "qmu"))
        patch.setenv("QMU_DAEMON", "off")
        check.record(directory)
        yield directory


@pytest.mark.parametrize("name", KINDS)
def test_names_the_last_writer(guest, name):
    verdict, answer = check.ask(lastwrite.load(guest / "recording"), check.scenes(Elf(guest / "guest.elf"))[name])
    assert verdict == "ok", answer


class Query:
    """A `pry last-write` process of its own, in a process group like the one a shell gives it."""

    def __init__(self, guest: Path, output: Path) -> None:
        self._errors = output
        recording = lastwrite.load(guest / "recording")
        # Not up to the end of the recording, so that comparing all of it takes a replay of its own.
        with output.open("w") as errors:
            self.process = subprocess.Popen(
                [sys.executable, "-m", "pry", "last-write", recording.path, f"{check.direct(1):#x}",
                 "--before", str(recording.end_icount - 1000), "--format", "json"],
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
                if f"PRY_CACHE_DIR={cache}".encode() in (entry / "environ").read_bytes().split(b"\0"):
                    found[int(entry.name)] = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode()
    return found


def assert_nothing_is_left(guest: Path) -> None:
    deadline = time.monotonic() + PATIENCE
    while left := running(guest / "pry"):
        assert time.monotonic() < deadline, left
        time.sleep(0.05)
    assert [path for path in (guest / "pry" / "replay").iterdir() if re.fullmatch("[0-9a-f]{12}", path.name)] == []
    assert [path for path in (guest / "qmu").rglob("*") if "pry-" in path.name] == []


@pytest.mark.parametrize("part, how", [
    *((part, how) for part in PARTS for how in (signal.SIGKILL, signal.SIGINT)), ("watched replay", signal.SIGTERM)])
def test_nothing_outlives_a_killed_query(guest, tmp_path, part, how):
    shutil.rmtree(guest / "pry" / "replay" / "matched", ignore_errors=True)
    query = Query(guest, tmp_path / "errors")
    query.reach(part, guest / "pry")
    if how == signal.SIGINT:  # Ctrl-C reaches everything in the foreground, and pry gets to say something
        os.killpg(query.process.pid, how)
        assert query.process.wait(PATIENCE) == 130
        assert json.loads(query.errors.splitlines()[-1])["error"].startswith("interrupted")
    else:
        query.process.send_signal(how)
        assert query.process.wait(PATIENCE) == -how
    assert_nothing_is_left(guest)


def test_a_killed_query_does_not_disturb_another(guest, tmp_path):
    killed, other = (Query(guest, tmp_path / name) for name in ("killed", "other"))
    killed.reach("watched replay", guest / "pry")
    killed.process.kill()
    answer = json.loads(other.process.communicate(timeout=120)[0])
    assert (answer["status"], answer["last_write"]["pc"]) == ("found", f"{Elf(guest / 'guest.elf').symbol('w_plain'):#x}")
    assert_nothing_is_left(guest)


def test_a_replay_listens_on_no_port(guest, tmp_path):
    """QEMU stops the VM when anybody connects to its GDB port, and every debugger tries the same one first."""
    query = Query(guest, tmp_path / "errors")
    query.reach("watched replay", guest / "pry")
    [qemu] = [pid for pid, command in running(guest / "pry").items() if "qemu-system" in command]
    its_own = {os.readlink(entry) for entry in Path(f"/proc/{qemu}/fd").iterdir()}
    ports = [line.split() for name in ("tcp", "tcp6") for line in Path(f"/proc/net/{name}").read_text().splitlines()[1:]]
    listening = {f"socket:[{port[9]}]" for port in ports if port[3] == "0A"}
    assert not its_own & listening
    query.process.kill()
    assert_nothing_is_left(guest)
