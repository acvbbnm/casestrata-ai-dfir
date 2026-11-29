"""The engine's single-instance lock (docs/spec/05_DESIGN_SPEC.md 5.5).

The other engine is a real process: what is tested is what the operating system does when that
process holds the file, exits, or is killed.
"""
from __future__ import annotations

import errno
import os
import signal
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import lock
from casestrata.core.store import casedir

ROOT = Path(__file__).resolve().parents[1]

# Takes the lock, says whether it got it, then waits until its standard input closes.
ENGINE = """
import sys
from casestrata.core.ingest import lock
held = lock.acquire(sys.argv[1])
print("held" if held else "refused", flush=True)
sys.stdin.read()
"""

# The same, with a worker that outlives it. close_fds=False: the worker gets every handle that can be inherited.
ENGINE_WITH_WORKER = """
import subprocess, sys
from casestrata.core.ingest import lock
held = lock.acquire(sys.argv[1])
worker = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], close_fds=False)
print("held" if held else "refused", worker.pid, flush=True)
sys.stdin.read()
"""


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


@contextmanager
def process(script: str, case: Path):
    """Run the script as another process and yield it with the first line it printed."""
    proc = subprocess.Popen([sys.executable, "-c", script, str(case)], cwd=ROOT, text=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        yield proc, proc.stdout.readline().split()
    finally:
        proc.kill()
        proc.wait(timeout=30)
        proc.stdin.close()
        proc.stdout.close()


def acquire_within(case: Path, seconds: float = 15.0) -> lock.EngineLock | None:
    """The system frees a dead process's lock soon, not at once."""
    deadline = time.monotonic() + seconds
    while True:
        held = lock.acquire(case)
        if held is not None or time.monotonic() > deadline:
            return held
        time.sleep(0.05)


def alive(pid: int) -> bool:
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    import ctypes

    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return False
    try:
        return kernel32.WaitForSingleObject(handle, 0) == 0x102  # WAIT_TIMEOUT: still running
    finally:
        kernel32.CloseHandle(handle)


def refused(call, *args) -> CaseStrataError:
    with pytest.raises(CaseStrataError) as caught:
        call(*args)
    return caught.value


# --- one process -----------------------------------------------------------------------------------

def test_the_first_engine_gets_the_lock_and_the_file_appears(case):
    assert not (case / "engine.lock").exists()  # creating a case does not make it
    held = lock.acquire(case)
    try:
        assert held is not None and held.held
        assert held.path == case / "engine.lock" and held.path.is_file()
    finally:
        held.release()


def test_a_second_attempt_gets_none_and_leaves_the_first_lock_alone(case):
    first = lock.acquire(case)
    try:
        assert lock.acquire(case) is None
        assert lock.acquire(case) is None  # and the failed attempt did not cost the first one its lock
        with process(ENGINE, case) as (_, said):
            assert said == ["refused"]
        assert first.held
    finally:
        first.release()


def test_release_frees_the_lock_and_keeps_the_file(case):
    first = lock.acquire(case)
    first.release()
    assert not first.held and (case / "engine.lock").is_file()
    first.release()  # nothing left to release
    second = lock.acquire(case)
    assert second is not None
    second.release()


def test_leaving_the_with_block_releases_also_after_an_error(case):
    with pytest.raises(RuntimeError), lock.acquire(case) as held:
        assert held.held
        raise RuntimeError("the engine failed")
    assert not held.held
    with lock.acquire(case) as again:
        assert again.held


def test_the_lock_file_stays_readable_and_is_never_written(case):
    (case / "engine.lock").write_bytes(b"left by someone")
    with lock.acquire(case) as held:
        # A backup or an export that copies the case folder reads this file while the engine runs.
        assert held.path.read_bytes() == b"left by someone"
    assert (case / "engine.lock").read_bytes() == b"left by someone"
    (case / "engine.lock").write_bytes(b"")
    with lock.acquire(case) as held:
        assert held.path.read_bytes() == b""


# --- two processes ---------------------------------------------------------------------------------

def test_another_process_holding_the_lock_keeps_this_one_out(case):
    with process(ENGINE, case) as (_, said):
        assert said == ["held"]
        assert lock.acquire(case) is None
        with process(ENGINE, case) as (_, second):
            assert second == ["refused"]
        assert lock.acquire(case) is None  # the refused process came and went; the first still holds it


def test_the_lock_ends_with_the_process_that_held_it(case):
    with process(ENGINE, case) as (engine, said):
        assert said == ["held"]
        engine.stdin.close()  # a normal exit, without calling release()
        engine.wait(timeout=30)
        held = acquire_within(case)
        assert held is not None
        held.release()


def test_a_killed_engine_leaves_no_lock_behind(case):
    with process(ENGINE, case) as (engine, said):
        assert said == ["held"]
        engine.kill()
        engine.wait(timeout=30)
        held = acquire_within(case)
        assert held is not None
        held.release()


def test_a_worker_that_outlives_the_engine_does_not_hold_the_lock(case):
    with process(ENGINE_WITH_WORKER, case) as (engine, said):
        worker_pid = int(said[1])
        try:
            assert said[0] == "held" and lock.acquire(case) is None
            engine.kill()
            engine.wait(timeout=30)
            held = acquire_within(case)
            assert held is not None
            held.release()
            assert alive(worker_pid)  # otherwise this showed nothing about an orphan
        finally:
            os.kill(worker_pid, signal.SIGTERM)


def test_each_case_has_its_own_lock(case, tmp_path):
    other = tmp_path / "other"
    casedir.create(other, "case-0002")
    with lock.acquire(case), lock.acquire(other) as second:
        assert second.held


# --- refusals --------------------------------------------------------------------------------------

def test_a_folder_that_is_not_a_case_gets_no_lock_file(tmp_path):
    missing = tmp_path / "typo"
    error = refused(lock.acquire, missing)
    assert error.code == "E_NOT_FOUND" and error.detail == {"path": str(missing)}
    assert not missing.exists()
    evidence = tmp_path / "original"
    evidence.mkdir()
    (evidence / "Security.evtx").write_bytes(b"ElfFile")
    assert refused(lock.acquire, evidence).code == "E_NOT_FOUND"
    assert [p.name for p in evidence.iterdir()] == ["Security.evtx"]


def test_a_case_on_a_synced_folder_is_refused_before_anything_is_touched(tmp_path):
    synced = tmp_path / "OneDrive" / "case"
    assert refused(lock.acquire, synced).code == "E_DB_PATH_UNSAFE"
    assert not synced.exists()


def test_a_lock_name_that_is_a_folder_is_refused(case):
    (case / "engine.lock").mkdir()
    error = refused(lock.acquire, case)
    assert error.code == "E_DB_PATH_UNSAFE"
    assert error.detail == {"path": str(case / "engine.lock"), "reason": "engine.lock is not a regular file"}


def test_a_lock_name_that_is_a_link_is_refused(case, tmp_path):
    elsewhere = tmp_path / "elsewhere.lock"
    elsewhere.write_bytes(b"")
    try:
        (case / "engine.lock").symlink_to(elsewhere)
    except OSError:
        pytest.skip("this account may not create symbolic links")
    assert refused(lock.acquire, case).code == "E_DB_PATH_UNSAFE"
    dangling = tmp_path / "not-there.lock"
    (case / "engine.lock").unlink()
    (case / "engine.lock").symlink_to(dangling)
    assert refused(lock.acquire, case).code == "E_DB_PATH_UNSAFE"
    assert not dangling.exists()


def test_a_link_is_judged_by_what_it_is_not_by_what_it_points_at(case, monkeypatch):
    """For accounts that cannot make links: the system's answer for a link is put in its place."""
    name = case / "engine.lock"
    name.write_bytes(b"")
    real = os.lstat

    def lstat(path, *args, **kwargs):
        found = real(path, *args, **kwargs)
        if Path(path) == name:
            return os.stat_result((stat.S_IFLNK | 0o777, *found[1:10]))
        return found

    monkeypatch.setattr(os, "lstat", lstat)
    assert refused(lock.acquire, case).code == "E_DB_PATH_UNSAFE"


# --- the descriptor --------------------------------------------------------------------------------

def closed(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError:
        return True
    return False


def test_the_descriptor_is_not_inheritable_and_is_closed_on_release(case, monkeypatch):
    seen = []
    real = lock._try_lock
    monkeypatch.setattr(lock, "_try_lock", lambda fd: seen.append(fd) or real(fd))
    held = lock.acquire(case)
    assert not os.get_inheritable(seen[0])
    held.release()
    assert closed(seen[0])


def test_a_refused_attempt_closes_its_descriptor(case, monkeypatch):
    seen = []
    real = lock._try_lock
    monkeypatch.setattr(lock, "_try_lock", lambda fd: seen.append(fd) or real(fd))
    with lock.acquire(case):
        assert lock.acquire(case) is None
        assert len(seen) == 2 and closed(seen[1]) and not closed(seen[0])


def test_a_failure_that_is_not_a_held_lock_is_not_mistaken_for_one(case, monkeypatch):
    seen = []

    def broken(fd: int) -> bool:
        seen.append(fd)
        raise OSError(errno.EIO, "the disk is going")

    monkeypatch.setattr(lock, "_try_lock", broken)
    with pytest.raises(OSError) as caught:
        lock.acquire(case)
    assert caught.value.errno == errno.EIO and closed(seen[0])


def test_release_closes_the_descriptor_even_when_unlocking_fails(case, monkeypatch):
    seen = []
    real = lock._try_lock
    monkeypatch.setattr(lock, "_try_lock", lambda fd: seen.append(fd) or real(fd))
    held = lock.acquire(case)

    def broken(fd: int) -> None:
        raise OSError(errno.EIO, "the disk is going")

    monkeypatch.setattr(lock, "_unlock", broken)
    with pytest.raises(OSError):
        held.release()
    assert not held.held and closed(seen[0])
    monkeypatch.undo()
    with lock.acquire(case) as again:  # closing the file gave the lock back
        assert again.held


# --- both platform branches, whichever system the tests run on ----------------------------------------

def test_this_system_uses_its_own_branch():
    expected = (lock._lock_windows, lock._unlock_windows) if os.name == "nt" else (lock._lock_posix, lock._unlock_posix)
    assert (lock._try_lock, lock._unlock) == expected


def test_posix_branch_asks_for_an_exclusive_flock_without_waiting(monkeypatch):
    calls = []
    answers = iter([None, BlockingIOError(errno.EAGAIN, "held"), OSError(errno.ENOLCK, "no locks"), None])

    def flock(fd: int, how: int) -> None:
        calls.append((fd, how))
        answer = next(answers)
        if answer is not None:
            raise answer

    monkeypatch.setitem(sys.modules, "fcntl", SimpleNamespace(flock=flock, LOCK_EX=2, LOCK_NB=4, LOCK_UN=8))
    assert lock._lock_posix(7) is True
    assert lock._lock_posix(7) is False
    with pytest.raises(OSError) as caught:
        lock._lock_posix(7)
    assert caught.value.errno == errno.ENOLCK
    lock._unlock_posix(7)
    assert calls == [(7, 6), (7, 6), (7, 6), (7, 8)]


def test_windows_branch_locks_one_far_byte_without_waiting(tmp_path, monkeypatch):
    calls = []
    answers = iter([None, OSError(errno.EACCES, "held"), OSError(errno.EDEADLK, "held"),
                    OSError(errno.EBADF, "bad descriptor"), None])
    fd = os.open(tmp_path / "some.lock", os.O_RDWR | os.O_CREAT)

    def locking(got: int, mode: int, nbytes: int) -> None:
        calls.append((got, mode, nbytes, os.lseek(got, 0, os.SEEK_CUR)))
        answer = next(answers)
        if answer is not None:
            raise answer

    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(locking=locking, LK_NBLCK=2, LK_UNLCK=0))
    try:
        assert lock._lock_windows(fd) is True
        assert lock._lock_windows(fd) is False
        assert lock._lock_windows(fd) is False
        with pytest.raises(OSError) as caught:
            lock._lock_windows(fd)
        assert caught.value.errno == errno.EBADF
        os.lseek(fd, 0, os.SEEK_SET)
        lock._unlock_windows(fd)  # unlocks the byte it locked, wherever the position was left
    finally:
        os.close(fd)
    far = lock._LOCK_OFFSET
    assert far >= 2**32 and calls == [(fd, 2, 1, far)] * 4 + [(fd, 0, 1, far)]
