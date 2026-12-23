"""`pry last-write` without QEMU: what the host watcher sees, and what a comparison with a recording is good for.

`tests/replay_guest/check.py` asks real questions about a recorded guest."""
from __future__ import annotations

import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pry.replay import native
from pry.replay.cleanup import Workdir
from pry.replay.session import Recording, Replay, ReplayError
from pry.transport import BridgeError

CALLS = Path(__file__).parent / "replay_guest" / "calls.c"
needs_compiler = pytest.mark.skipif(
    not shutil.which("gcc") or platform.machine() != "x86_64", reason="needs gcc on x86-64")

FILLS = {"read": 0, "readv": 19, "pread64": 17, "preadv": 295, "preadv2": 327, "recvfrom": 45, "recvmsg": 47,
         "recvmmsg": 299, "getrandom": 318, "process_vm_readv": 310, "madvise": 28, "thread": 17}
NOT_FOLLOWED = {"io_uring": 425, "linux aio": 206, "ioctl": 16, "fork": 56, "unknown call": 9999}
REMAPS = {"mmap": 9, "mremap": 25}


@pytest.fixture(scope="module")
def programs(tmp_path_factory):
    cache = tmp_path_factory.mktemp("cache")
    calls = cache / "calls"
    subprocess.run(["gcc", "-Wall", "-pthread", "-o", calls, CALLS], check=True)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PRY_CACHE_DIR", str(cache))
        with Workdir(cache / "work", "qmu") as work:
            return calls, native.watcher(work)


def watch(programs, tmp_path, case, where="over"):
    """(what the watcher reported after it attached, its exit status, its complaint)"""
    calls, watcher = programs
    out = tmp_path / "writes.json"
    with subprocess.Popen([calls, case, where], stdout=subprocess.PIPE, text=True) as qemu:
        info = json.loads(qemu.stdout.readline())
        counters = f"{info['counters']:x}"
        done = subprocess.run(
            [watcher, str(info["pid"]), out, f"{counters}:{counters}:{counters}:{info['filter']:x}:0:0:0:0:0:0",
             f"{info['watched']:x}:8"], capture_output=True, text=True, timeout=60)
        if done.returncode:
            qemu.kill()
        else:
            assert qemu.wait(60) == 0
    lines = [json.loads(line) for line in out.read_text().splitlines()]
    return [line for line in lines if "kind" in line], done.returncode, done.stderr


@needs_compiler
@pytest.mark.parametrize("case", FILLS)
def test_kernel_fills_the_watched_bytes(programs, tmp_path, case):
    lines, status, _ = watch(programs, tmp_path, case)
    assert status == 0
    assert [(line["kind"], line["nr"], line["raced"]) for line in lines] == [("syscall", FILLS[case], False)]


@needs_compiler
@pytest.mark.parametrize("case", [*FILLS, *REMAPS, "store", "nothing"])
def test_the_same_beside_the_watched_bytes_is_not_reported(programs, tmp_path, case):
    assert watch(programs, tmp_path, case, "beside")[:2] == ([], 0)


@needs_compiler
@pytest.mark.parametrize("case", ["short readv", "failed read"])
def test_a_call_that_does_not_get_to_the_watched_bytes_is_not_reported(programs, tmp_path, case):
    assert watch(programs, tmp_path, case)[:2] == ([], 0)


@needs_compiler
@pytest.mark.parametrize("case", [*NOT_FOLLOWED, *REMAPS])
def test_what_the_watcher_cannot_follow_is_opaque(programs, tmp_path, case):
    lines, status, _ = watch(programs, tmp_path, case)
    assert status == 0
    assert ("opaque", (NOT_FOLLOWED | REMAPS)[case]) in [(line["kind"], line["nr"]) for line in lines]


@needs_compiler
def test_a_store_is_seen_even_if_it_changes_nothing(programs, tmp_path):
    lines, _, _ = watch(programs, tmp_path, "store")
    assert {line["kind"] for line in lines} == {"store"}
    assert lines[-1]["data"] == "01" * 8


@needs_compiler
def test_a_store_during_a_read_of_the_same_bytes_is_flagged(programs, tmp_path):
    lines, _, _ = watch(programs, tmp_path, "race")
    assert lines[-1]["kind"] == "syscall" and lines[-1]["raced"]


@needs_compiler
@pytest.mark.parametrize("case, reason", [
    ("shared ram", "other processes can write"), ("open ring", "io_uring"), ("open device", "/dev/full")])
def test_refuses_a_qemu_whose_ram_can_change_unseen(programs, tmp_path, case, reason):
    _, status, complaint = watch(programs, tmp_path, case)
    assert status == 1 and reason in complaint


@pytest.fixture
def recording(tmp_path):
    qemu = tmp_path / "qemu"
    qemu.write_bytes(b"QEMU")
    for name in ("rr.bin", "serial.log"):
        (tmp_path / name).write_bytes(name.encode())
    meta = {"version": 1, "state": "complete", "argv": [str(qemu)], "final_icount": 100_000, "ended": {"icount": 100_000}}
    (tmp_path / "recording.json").write_text(json.dumps(meta))
    (tmp_path / "plugin.so").write_bytes(b"plugin")
    return Recording.load(tmp_path)


@pytest.mark.parametrize("change, complaint", [
    ({"version": 2}, "format version 2"), ({"state": "recording"}, "qmu record stop"), ({"state": "broken"}, "broken")])
def test_an_unfinished_or_unknown_recording_is_refused(recording, change, complaint):
    (recording.path / "recording.json").write_text(json.dumps(recording.meta | change))
    with pytest.raises(BridgeError, match=complaint):
        Recording.load(recording.path)


@pytest.mark.parametrize("changed", ["rr.bin", "serial.log", "recording.json", "qemu", "plugin.so"])
def test_an_earlier_comparison_counts_only_for_the_same_files(recording, changed):
    plugin = recording.path / "plugin.so"
    before = recording.fingerprint(plugin)
    assert recording.fingerprint(plugin) == before
    with (recording.path / changed).open("ab") as handle:
        handle.write(b" ")
    assert recording.fingerprint(plugin) != before


def test_a_recording_without_its_event_log_is_an_error(recording):
    (recording.path / "rr.bin").unlink()
    with pytest.raises(BridgeError, match="rr.bin"):
        recording.fingerprint(recording.path / "plugin.so")


class FakeReplay(Replay):
    icount = 0

    def __init__(self, recording):
        self.recording, self._events = recording, []

    def command(self, name, **arguments):
        if name == "replay-break":
            self.icount = arguments["icount"]
        return {"status": "paused"}

    def _wait_for_stop(self):
        pass


def test_a_replay_stops_only_once(recording):
    """What runs after a stop may be another guest than the recorded one, and nothing would report it."""
    replay = FakeReplay(recording)
    replay.run_to(50_000)
    with pytest.raises(AssertionError):
        replay.run_to(50_001)


@pytest.fixture
def fake_qmu(tmp_path):
    """Writes a `qmu` that does what the given shell commands say, and logs its arguments."""
    def write(*commands):
        qmu = tmp_path / "qmu"
        qmu.write_text("\n".join(["#!/bin/sh", f'echo "$*" >> {tmp_path}/qmu.log', *commands, ""]))
        qmu.chmod(0o755)
        return qmu
    return write


def test_a_qmu_without_replay_is_called_too_old(recording, tmp_path, monkeypatch, fake_qmu):
    # What qmu printed before it had the command.
    refusal = json.dumps({"error": "argument subcommand: invalid choice: 'replay' (choose from launch, run)",
                          "error_type": "UsageError", "hint": "qmu --help", "ok": False})
    qmu = fake_qmu("""[ $1 = prune ] && echo '{"ok": true, "held_back": []}' && exit""",
                   "cat <<'END'", refusal, "END", "exit 2")
    monkeypatch.setenv("PRY_QMU", str(qmu))
    with Workdir(tmp_path / "work", str(qmu)) as work, pytest.raises(BridgeError, match="too old") as caught:
        Replay(recording, "pry-1", work, "plugin.so")
    assert not isinstance(caught.value, ReplayError)  # that would be an "unknown" answer about the guest


@pytest.mark.skipif(platform.system() != "Linux", reason="needs /proc")
def test_what_a_killed_query_started_goes_with_it(tmp_path, fake_qmu):
    """A process in the middle of a query dies without a chance to do anything about it."""
    # Like the real one, it does not touch a VM while its QEMU is still dying.
    qmu = fake_qmu(f"mkdir {tmp_path}/asked && echo '{{\"ok\": false}}' && exit 1",
                   "echo '{\"ok\": true, \"held_back\": []}'")
    query = """
import os, signal, subprocess, sys
from pathlib import Path
from pry.replay.cleanup import Workdir
with Workdir(Path(sys.argv[1]), sys.argv[2]) as work:
    work.expect_vm("pry-1")
    for environment in work.environment, None:  # one that belongs to the query, and a bystander
        print(subprocess.Popen(["sleep", "60"], stdout=subprocess.DEVNULL, env=environment, start_new_session=True).pid)
    sys.stdout.flush()
    os.kill(os.getpid(), signal.SIGKILL)
"""
    work = tmp_path / "work"
    done = subprocess.run([sys.executable, "-c", query, work, qmu], stdout=subprocess.PIPE, text=True)
    mine, bystander = map(int, done.stdout.split())
    try:
        deadline = time.monotonic() + 10
        while work.exists() or not (tmp_path / "qmu.log").exists():
            assert time.monotonic() < deadline
            time.sleep(0.02)
        assert not Path(f"/proc/{mine}").exists() and Path(f"/proc/{bystander}").exists()
        assert (tmp_path / "qmu.log").read_text() == "prune --vm pry-1 --older-than 0 --format json\n" * 2
    finally:
        os.kill(bystander, signal.SIGKILL)
