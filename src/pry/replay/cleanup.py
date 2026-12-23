"""Nothing that a query starts may outlive pry, not even when pry is killed.

A killed pry cannot clean up. So before a query makes anything, it runs this file as a program of its
own, with a pipe on standard input that only pry holds open. When the query ends, or pry does, the pipe
closes. The program then removes what is left: every process that carries the query's mark in its
environment, its VMs' records in qmu, and its directory.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

MARK = "PRY_LAST_WRITE"  # in the environment of everything a query starts: the query's directory
_GIVE_UP_SECONDS = 30.0


class Workdir:
    """A query's own directory. Neither it nor a process started with `environment` outlives the query."""

    def __init__(self, path: Path, qmu: str) -> None:
        self.path = path
        # No daemon: qmu would start one, which serves other commands too and stays when the query ends.
        environment = {**os.environ, "QMU_DAEMON": "off"}
        self.environment = {**environment, MARK: str(path)}  # what a marked process starts inherits the mark
        # A session of its own keeps Ctrl-C, and signals to pry's process group, away from the program.
        self._program = subprocess.Popen(
            [sys.executable, "-I", __file__, str(path), qmu], stdin=subprocess.PIPE, env=environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True, text=True,
        )

    def __enter__(self) -> Workdir:
        self.path.mkdir(parents=True)
        return self

    def __exit__(self, *_: object) -> None:
        _, complaint = self._program.communicate()  # closes the pipe and waits
        if complaint:  # the query's answer still stands
            print(f"pry: cleaning up after the query failed: {complaint.strip().splitlines()[-1]}", file=sys.stderr)

    def expect_vm(self, name: str) -> None:
        """Call this before the VM starts, so that there is no moment at which it is unknown."""
        assert self._program.stdin is not None
        print(name, file=self._program.stdin, flush=True)


def _kill_marked(mark: bytes) -> bool:
    """Kill every process that has the mark. False if there was none."""
    found = False
    for process in Path("/proc").iterdir():
        if process.name.isdigit():
            with contextlib.suppress(OSError):  # it has exited, or belongs to somebody else
                if mark in (process / "environ").read_bytes().split(b"\0"):
                    os.kill(int(process.name), signal.SIGKILL)
                    found = True
    return found


def _remains(qmu: str, vm: str) -> bool:
    """Remove a VM's record and files. True if qmu still holds on to them: it waits until QEMU is dead."""
    # Without the age limit, or qmu keeps the files of a VM that was killed while it started for a day.
    done = subprocess.run([qmu, "prune", "--vm", vm, "--older-than", "0", "--format", "json"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        result = json.loads(done.stdout)
    except ValueError:
        return True
    return not result["ok"] or bool(result["held_back"])


def main(workdir: str, qmu: str) -> None:
    mark = f"{MARK}={workdir}".encode()
    vms: list[str] = []
    for name in sys.stdin:  # until the pipe closes
        # A query's VMs run one after the other, so those before this one have ended.
        vms = [vm for vm in vms if _remains(qmu, vm)] + [name.strip()]
    deadline = time.monotonic() + _GIVE_UP_SECONDS
    try:
        while True:
            busy = _kill_marked(mark)
            if not busy:
                vms = [vm for vm in vms if _remains(qmu, vm)]
                # Look again: a process that is just being started cannot be recognized for a moment.
                busy = _kill_marked(mark) or bool(vms)
            if not busy:
                return
            if time.monotonic() > deadline:
                sys.exit(f"gave up after {_GIVE_UP_SECONDS:g} s; VMs left: {', '.join(vms) or 'none'}")
            time.sleep(0.05)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
