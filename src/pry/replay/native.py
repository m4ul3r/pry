"""Build the QEMU plugin and the host-side watcher once per source version."""
from __future__ import annotations

import hashlib
import shlex
import subprocess
from pathlib import Path

from ..paths import cache_home
from ..transport import BridgeError
from .cleanup import Workdir

_SOURCES = Path(__file__).parent / "native"


def _build(work: Workdir, source: str, output: str, *flags: str) -> Path:
    digest = hashlib.sha256()
    for path in sorted(_SOURCES.iterdir()):
        digest.update(path.read_bytes())
    target = cache_home() / "replay" / digest.hexdigest()[:16] / output
    if target.exists():
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    scratch = work.path / output
    command = ["gcc", "-O2", "-g", "-Wall", "-o", str(scratch), str(_SOURCES / source), *flags]
    try:
        subprocess.run(command, check=True, capture_output=True, text=True, env=work.environment)
    except FileNotFoundError as exc:
        raise BridgeError(f"{exc.filename} is needed to build pry's QEMU plugin") from exc
    except subprocess.CalledProcessError as exc:
        raise BridgeError(f"could not build {source}: {exc.stderr.strip()}") from exc
    scratch.replace(target)
    return target


def plugin(work: Workdir) -> Path:
    try:
        glib = subprocess.run(["pkg-config", "--cflags", "--libs", "glib-2.0"], check=True,
                              capture_output=True, text=True, env=work.environment).stdout
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        raise BridgeError("pkg-config and the glib-2.0 headers are needed to build pry's QEMU plugin "
                          "(Ubuntu: libglib2.0-dev)") from exc
    return _build(work, "lastwrite.c", "lastwrite.so", "-shared", "-fPIC", *shlex.split(glib))


def watcher(work: Workdir) -> Path:
    return _build(work, "hostwatch.c", "hostwatch")
