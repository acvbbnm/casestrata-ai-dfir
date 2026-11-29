"""One engine per case folder (docs/spec/05_DESIGN_SPEC.md 5.5).

The engine is the only writer of evidence.sqlite, and when it starts it deletes rows that were
never sealed and puts interrupted jobs back in the queue. Two engines in one case would undo each
other's work, so an engine takes this lock before anything else and keeps it until it exits.

The lock is an operating-system lock on the open file ``<case>/engine.lock``:

- The kernel drops it when the process ends, however it ends. Nothing is left to expire, so there
  is no stale-lock cleanup and no heartbeat that a long native call could miss.
- The file's content means nothing and is never written. Who the engine is (pid, start time) is
  shown from the ``engine_state`` table, which is for display only.
- The file is never deleted. Deleting it while an engine holds it would let a second engine lock a
  new file of the same name (POSIX; Windows refuses the delete).

Windows locks a byte range and refuses reads that touch it, also past the end of the file. The
locked byte is therefore far from the start: the empty file stays readable and copyable while an
engine runs. POSIX uses ``flock``, not ``lockf``: a ``lockf`` lock does not conflict inside one
process and is lost when any descriptor of the file is closed.

The descriptor is not inheritable. A worker started with ``subprocess`` never holds the lock, so a
worker that outlives a killed engine does not keep the next engine out. A child made by a bare
``os.fork`` shares the descriptor and would: the engine starts its workers with ``subprocess``.

This keeps two engines apart. It does not stop a program that opens the databases without asking
(threat T3, detected elsewhere).
"""
from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from types import TracebackType

from casestrata.core import connect
from casestrata.core.errors import CaseStrataError

LOCK_NAME = "engine.lock"
_LOCK_OFFSET = 2**40  # Windows only: the locked byte, far past anything a reader of an empty file asks for


class EngineLock:
    """The lock, held. It stays held until ``release()`` or the end of the process."""

    def __init__(self, path: Path, fd: int) -> None:
        self.path = path
        self._fd: int | None = fd

    @property
    def held(self) -> bool:
        return self._fd is not None

    def release(self) -> None:
        """Give the lock up. Calling it again does nothing."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            _unlock(fd)
        finally:
            os.close(fd)

    def __enter__(self) -> EngineLock:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 traceback: TracebackType | None) -> None:
        self.release()


def acquire(case_dir: str | os.PathLike[str]) -> EngineLock | None:
    """Take the engine lock of a case, or return None when an engine already holds it.

    Never waits. "Another engine is running" is an ordinary answer, not an error: the caller exits.
    Raises E_DB_PATH_UNSAFE for a folder that cannot hold a case (file locks on network and synced
    folders are not reliable) or when ``engine.lock`` is not a plain file, and E_NOT_FOUND for a
    folder that is not a case, so that a mistyped path never leaves a lock file in an evidence folder.
    """
    folder = connect.check_case_dir(case_dir)
    if not (folder / "control.sqlite").is_file():
        raise CaseStrataError("E_NOT_FOUND", "사건 폴더가 아닙니다", {"path": str(folder)})
    path = folder / LOCK_NAME
    try:
        plain = stat.S_ISREG(os.lstat(path).st_mode)
    except FileNotFoundError:
        plain = True  # first engine of this case: the file is created below
    if not plain:
        # A link could point at a network share, or at the lock of another case.
        reason = f"{LOCK_NAME} is not a regular file"
        raise CaseStrataError("E_DB_PATH_UNSAFE", reason, {"path": str(path), "reason": reason})
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    try:
        locked = _try_lock(fd)
    except BaseException:
        os.close(fd)
        raise
    if not locked:
        os.close(fd)
        return None
    return EngineLock(path, fd)


def _lock_windows(fd: int) -> bool:
    import msvcrt

    os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
    try:
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EDEADLK):  # how the C runtime reports a lock violation
            return False
        raise
    return True


def _unlock_windows(fd: int) -> None:
    import msvcrt

    os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


def _lock_posix(fd: int) -> bool:
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _unlock_posix(fd: int) -> None:
    import fcntl

    fcntl.flock(fd, fcntl.LOCK_UN)


if os.name == "nt":
    _try_lock, _unlock = _lock_windows, _unlock_windows
else:
    _try_lock, _unlock = _lock_posix, _unlock_posix
