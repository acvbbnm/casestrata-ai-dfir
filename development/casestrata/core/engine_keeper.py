"""The engine run by the viewer, so that a person never types ``casestrata engine`` (Sprint 2A, 2-1).

A viewer started with ``--engine`` (as the home page starts them) looks at the case's queue every few
seconds. When jobs wait and no engine is heard from (``viewer.App._engine``: ``needed``), it starts one,
``casestrata engine <case> --once``, as a process of its own: the engine reads the evidence apart from the
viewer's memory, where the unlocked approval key is. The engine stops when the queue is empty, and the
viewer starts another when there is work again; after one that ended with an error it waits a minute
before the next (the screen says so meanwhile). An engine somebody started at a terminal is left alone:
it is heard from, so none is needed, and a second one would find the case locked and stop.

The rules folders a person named when the case was made (``app.json``) are given to the engine as
``--rules``. What the engine prints goes to ``engine.log`` in the case folder. When the viewer stops,
the engine it started is stopped too; the job it was doing goes back to the queue (the engine's lock is
let go by the system) and the next engine takes it up.
"""
from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

LOOK_S = 2.0
LOG = "engine.log"
STOP_WAIT = 10.0
RETRY_S = 60.0     # after an engine that ended with an error: no new one before this (no start a second, forever)


class EngineKeeper(threading.Thread):
    """Starts the case's engine when ``needed()`` says jobs wait for one."""

    def __init__(self, case_dir: str | os.PathLike[str], needed: Callable[[], bool],
                 rules: Sequence[str] = (), *, look_s: float = LOOK_S) -> None:
        super().__init__(name="casestrata-engine-keeper", daemon=True)
        self.case_dir = Path(case_dir)
        self.needed = needed
        self.rules = tuple(rules)
        self.look_s = look_s
        self.process: subprocess.Popen | None = None
        self.started = 0                    # engines started, for the screen and the tests
        self.last_exit: int | None = None
        self.retry_s = RETRY_S
        self._ended_at = 0.0
        self._halt = threading.Event()
        self._lock = threading.Lock()

    def command(self) -> list[str]:
        out = [sys.executable, "-m", "casestrata", "engine", str(self.case_dir), "--once"]
        for folder in self.rules:
            out += ["--rules", folder]
        return out

    def running(self) -> bool:
        with self._lock:
            return self.process is not None and self.process.poll() is None

    def state(self) -> dict[str, Any]:
        return {"managed": True, "managed_running": self.running(), "managed_started": self.started,
                "managed_last_exit": self.last_exit}

    def look(self) -> bool:
        """Start an engine when one is needed and the last one this viewer started has ended. True when it
        started one."""
        with self._lock:
            if self.process is not None:
                code = self.process.poll()
                if code is None:
                    return False
                self.last_exit, self.process, self._ended_at = code, None, time.monotonic()
            failed_lately = self.last_exit not in (None, 0) and time.monotonic() - self._ended_at < self.retry_s
        if self._halt.is_set() or failed_lately or not self.needed():
            return False
        options: dict[str, Any] = {"stdin": subprocess.DEVNULL, "close_fds": True}
        if os.name == "nt":
            options["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        with open(self.case_dir / LOG, "ab") as log, self._lock:
            # looked at again with the lock held: a stop (or another look) that came while ``needed`` was asked
            # finds no engine of this look to end, so none is started after it
            if self._halt.is_set() or self.process is not None:
                return False
            # no shell: the case folder and the rules folders are arguments, never a command line
            self.process = subprocess.Popen(self.command(), shell=False, stdout=log, stderr=subprocess.STDOUT,  # noqa: S603
                                            **options)
            self.started += 1
        return True

    def run(self) -> None:
        while not self._halt.wait(self.look_s):
            try:
                self.look()
            except Exception:   # a look that failed (a busy database, a file it could not open): the next one tries
                continue

    def stop(self) -> None:
        """Stop looking, and stop the engine this viewer started: asked to end, then killed when it has not
        ended in ``STOP_WAIT``."""
        self._halt.set()
        with self._lock:
            process = self.process
        if process is not None and process.poll() is None:
            with contextlib.suppress(OSError):
                process.terminate()
            try:
                process.wait(STOP_WAIT)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    process.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(STOP_WAIT)
