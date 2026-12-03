"""The engine's guard for rule evaluation (docs/spec/05_DESIGN_SPEC.md 6.5).

A rule's pattern is run on what an attacker wrote into a log, and a match that does not end cannot be
stopped from inside Python. When records are read this is a worker's risk: the engine ends a worker
that takes too long (``supervisor.Limits``). When the engine matches the stored events again
(``rescan_rules``, ``reinterpret``) it would be the engine's own, and a job that could not even be
cancelled. So the engine does not evaluate there: it asks a process of its own (``core/rules/serve.py``)
and waits ``seconds`` for the answer.

    guard.explain(views) -> for each view what ``Ruleset.explain`` gives, or None

None is an event whose evaluation did not end (or ended the process): the process is ended and
started again, the events asked with it are asked one by one, and the one that does not answer is
given up. ``given_up`` counts them; after ``GIVE_UP_MAX`` the guard raises (``GuardError``): the rules
and the evidence do not go together, and a person has to look.

The process is started when the first view is asked, with the rules the engine runs (it refuses any
others: their hashes are compared), under the same memory limit as a worker, and ends with the engine.
"""
from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from casestrata.core import normalize
from casestrata.core import rules as rule_engine
from casestrata.core.ingest import supervisor
from casestrata.core.rules import serve

SECONDS = 30.0            # for the answer to one batch, and to one event asked alone
START_SECONDS = 300.0     # for the rules to load (thousands of files, with the rules of SigmaHQ)
BATCH = 200               # views asked at once
GIVE_UP_MAX = 50          # events given up before the guard is
MEMORY = 2 * 2**30        # bytes, as a worker's
STDERR_TAIL = 2048
EXIT_WAIT = 10.0

command = serve.command
Hits = tuple[tuple[str, tuple[str, ...]], ...]


class GuardError(Exception):
    """The rules process cannot be had (it refuses the rules, it does not start), or too many
    evaluations did not end."""


class Guard:
    def __init__(self, ruleset: rule_engine.Ruleset, rules_dirs: Sequence[str], normalizer: normalize.Normalizer, *,
                 cwd: str, seconds: float = SECONDS, command: Callable[[], list[str]] = command) -> None:
        self._hello = json.dumps({"norm": normalizer.norm_hash.hex(), "rules": ruleset.sha256.hex(),
                                  "dirs": [os.fspath(d) for d in rules_dirs]}).encode("ascii") + b"\n"
        self._cwd = cwd
        self._seconds = seconds
        self._command = command
        self.process: subprocess.Popen | None = None      # named as ``supervisor._kill`` reads them
        self.job: Any = None
        self._answers: queue.Queue = queue.Queue()
        self._stderr = b""
        self._threads: list[threading.Thread] = []
        self.given_up = 0

    def __enter__(self) -> Guard:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- the process -----------------------------------------------------------------------------

    def _start(self) -> None:
        options: dict[str, Any] = {}
        if os.name == "nt":
            options["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
                                        | supervisor.CREATE_SUSPENDED)
        else:
            options["start_new_session"] = True
        try:
            process = subprocess.Popen(self._command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, cwd=self._cwd, **options)
        except OSError as exc:     # not the case folder failing (E_STORAGE, and the engine stops): this job's alone
            raise GuardError(f"the rules process could not be started: {type(exc).__name__}") from None
        try:
            _, self.job = supervisor._confine(process, MEMORY)
            if os.name == "nt":
                supervisor._resume(process)
        except OSError as exc:
            with contextlib.suppress(OSError):
                process.kill()
            raise GuardError(f"the rules process could not be started: {exc}") from None
        except BaseException:
            with contextlib.suppress(OSError):
                process.kill()
            raise
        self.process = process
        self._answers = queue.Queue()
        self._stderr = b""
        self._threads = [threading.Thread(target=self._read, args=(process, self._answers), daemon=True),
                         threading.Thread(target=self._drain, args=(process,), daemon=True)]
        for thread in self._threads:
            thread.start()
        if not self._send(self._hello) or self._answer(START_SECONDS) != {"ready": True}:
            said = self._stderr.decode("utf-8", "replace").strip()
            self._stop()
            raise GuardError(f"the rules process did not start: {said[-400:] or 'no answer'}")

    @staticmethod
    def _read(process: subprocess.Popen, answers: queue.Queue) -> None:
        with contextlib.suppress(OSError, ValueError):
            for line in process.stdout:      # type: ignore[union-attr]
                answers.put(line)
        answers.put(None)

    def _drain(self, process: subprocess.Popen) -> None:
        with contextlib.suppress(OSError, ValueError):
            for chunk in iter(lambda: process.stderr.read(4096), b""):   # type: ignore[union-attr]
                self._stderr = (self._stderr + chunk)[-STDERR_TAIL:]

    def _stop(self) -> None:
        process, self.process = self.process, None
        if process is None:
            return
        holder = type("Run", (), {"job": self.job, "process": process})
        supervisor._kill(holder)                 # the process and whatever it started
        with contextlib.suppress(subprocess.TimeoutExpired):
            supervisor._gone(process, EXIT_WAIT)
        for thread in self._threads:
            thread.join(EXIT_WAIT)
        if not any(thread.is_alive() for thread in self._threads):
            for pipe in (process.stdin, process.stdout, process.stderr):
                with contextlib.suppress(OSError, ValueError):
                    pipe.close()                 # type: ignore[union-attr]
        if self.job is not None:
            supervisor._kernel32().CloseHandle(self.job)
            self.job = None

    def close(self) -> None:
        self._stop()

    def _send(self, line: bytes) -> bool:
        try:
            self.process.stdin.write(line)       # type: ignore[union-attr]
            self.process.stdin.flush()           # type: ignore[union-attr]
        except (OSError, ValueError):
            return False
        return True

    def _answer(self, seconds: float) -> Any:
        """The next line of the process as JSON; None when none came in time or the process ended."""
        try:
            line = self._answers.get(timeout=seconds)
        except queue.Empty:
            return None
        if line is None:
            return None
        try:
            return json.loads(line)
        except ValueError:
            return None

    # --- asking ----------------------------------------------------------------------------------

    def _ask(self, views: Sequence[Mapping[str, Any]]) -> list[Hits] | None:
        """What the rules find in ``views``; None when no answer came (the process is ended)."""
        if self.process is None:
            self._start()
        # What JSON cannot carry (bytes in a record as its parser read it) is nothing a rule reads either.
        line = json.dumps(list(views), skipkeys=True, default=lambda value: None).encode("ascii") + b"\n"
        answer = self._answer(self._seconds) if self._send(line) else None
        if not isinstance(answer, list) or len(answer) != len(views):
            self._stop()
            return None
        try:
            return [tuple((str(uid), tuple(str(f) for f in fields)) for uid, fields in hits) for hits in answer]
        except (TypeError, ValueError):
            self._stop()
            return None

    def _lost(self) -> None:
        self.given_up += 1
        if self.given_up > GIVE_UP_MAX:
            self._stop()
            raise GuardError(f"more than {GIVE_UP_MAX} events were given up: the rules do not end on this evidence")

    def explain(self, views: Sequence[Mapping[str, Any]]) -> list[Hits | None]:
        out: list[Hits | None] = []
        for start in range(0, len(views), BATCH):
            batch = views[start:start + BATCH]
            answer = self._ask(batch)
            if answer is not None:
                out += answer
                continue
            if len(batch) == 1:
                self._lost()
                out.append(None)
                continue
            for view in batch:                   # one of them does not end: which
                alone = self._ask([view])
                if alone is None:
                    self._lost()
                    out.append(None)
                else:
                    out += alone
        return out


class Guarded:
    """A rule set that asks the guard: what ``Ruleset.explain`` gives for one view, and nothing for
    an event that was given up (the guard counts it)."""

    def __init__(self, guard: Guard, ruleset: rule_engine.Ruleset) -> None:
        self._guard = guard
        self._ruleset = ruleset
        self.sha256 = ruleset.sha256

    def explain(self, view: Mapping[str, Any]) -> Hits:
        if not self._ruleset.candidates(view):   # no rule is for an event of this place: nothing to ask
            return ()
        return self._guard.explain([view])[0] or ()
