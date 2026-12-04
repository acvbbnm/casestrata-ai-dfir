"""Reading evidence: once, in order, hashed while it is read (docs/spec/05_DESIGN_SPEC.md 5.3).

A parser never opens the original. The accessor reads the original one time from start to end,
computes SHA-256 over the bytes as they pass and keeps a copy, the spool: in memory up to 64 MiB,
in ``<case folder>/spool/<sha256>`` above that. The parser reads the spool, so the hash in the
ledger is the hash of the bytes that were parsed. Hashing first and parsing in a second read would
leave a window in which the file can change between the two.

- The original is opened for reading only, shared. Nothing is written beside it: an SQLite file
  among the evidence is copied like any other file, never opened as a database in place.
- The name of a spool file is the hash of its content, so a name stored in an archive ("../x")
  never becomes a path on disk. A second live copy of the same content gets ``<sha256>.<n>``.
- Discovery looked at names only, some time ago. Before a file below a folder root is read, it is
  checked again: not a link, a regular file, still inside the root, and the opened file is the one
  that was just looked at.

What stops a read is reported as ``Blocked`` with the reason for the ledger row. A failure to write
the spool (disk full) is not the stream's fault and is raised as the ``OSError`` it is.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import itertools
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterable, Iterator
from typing import BinaryIO

from casestrata.core import connect
from casestrata.core.accessor.discover import DENIED, LINK, SPECIAL, UNREADABLE
from casestrata.core.accessor.roots import Root, extended
from casestrata.core.accessor.source import MEMORY_MAX, SpooledSource
from casestrata.core.errors import CaseStrataError

CHANGED = "source_changed"  # what is at the path now is not what discovery or the check before reading saw
BUDGET = "archive_budget"   # larger than a resource limit allows (design spec 5.4)

CHUNK = 2**20
SPOOL_DIR = "spool"
STAGED_DIR = "staged"       # spool/staged/<the first segment's SHA-256, 12 digits>/: a split image taken out of a ZIP
INSUFFICIENT_DISK = "insufficient_disk_space"   # a split image in a ZIP would not fit on the spool's volume
_STAGED_NAME = re.compile(r"[0-9a-f]{12}")
_STAGED_FILE = re.compile(r"segment-[0-9]{3,6}")   # segment-002 ... segment-1000 and on (``{n:03d}``)


class Blocked(Exception):
    """The stream cannot be read. ``reason`` is the ``state_reason`` of its ``blocked`` ledger row."""

    def __init__(self, reason: str, note: str = "") -> None:
        super().__init__(f"{reason}: {note}" if note else reason)
        self.reason = reason
        self.note = note


def _why(exc: OSError) -> str:
    return DENIED if isinstance(exc, PermissionError) else UNREADABLE


def _is_link(found: os.stat_result) -> bool:
    # A junction is a folder to S_ISDIR and not a link to S_ISLNK.
    return stat.S_ISLNK(found.st_mode) or getattr(found, "st_reparse_tag", 0) == stat.IO_REPARSE_TAG_MOUNT_POINT


def _real(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _read(handle: BinaryIO) -> Iterator[bytes]:
    return iter(lambda: handle.read(CHUNK), b"")


@contextlib.contextmanager
def opened(root: Root, os_path: str, tops: dict[str, str] | None = None) -> Iterator[BinaryIO]:
    """The file at ``os_path`` under ``root``, opened for reading after the checks a read of an original makes:
    below a folder root no link, a regular file, still inside the root, and the file opened the one looked at.
    The spool reads with it, and so does ``core/originals.py`` when it reads an original again (patch 9-1).
    ``tops``: the real places of the roots, kept by the caller between calls. Raises ``Blocked``; the
    ``OSError`` behind one is its ``__cause__``."""
    below = root.kind == "dir"
    try:
        before = os.lstat(os_path) if below else os.stat(os_path)
    except OSError as exc:
        raise Blocked(_why(exc), exc.strerror or type(exc).__name__) from exc
    if below and _is_link(before):
        raise Blocked(LINK)
    if stat.S_ISDIR(before.st_mode):
        raise Blocked(CHANGED, "a folder is at the path")
    if not stat.S_ISREG(before.st_mode):
        raise Blocked(SPECIAL)
    if below and not _inside(root, os_path, {} if tops is None else tops):
        # A folder on the way was replaced by a link since discovery listed it.
        raise Blocked(CHANGED, "the path leads out of the evidence root")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
             | (getattr(os, "O_NOFOLLOW", 0) if below else 0))
    try:
        fd = os.open(os_path, flags)
    except OSError as exc:
        reason = LINK if exc.errno == errno.ELOOP else _why(exc)
        raise Blocked(reason, exc.strerror or type(exc).__name__) from exc
    with open(fd, "rb", buffering=0) as handle:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode):
            raise Blocked(SPECIAL)
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise Blocked(CHANGED, "another file was at the path when it was opened")
        yield handle


def _inside(root: Root, os_path: str, tops: dict[str, str]) -> bool:
    top = tops.get(root.os_path)
    if top is None:
        top = tops[root.os_path] = _real(root.os_path)
    try:
        return os.path.commonpath([_real(os_path), top]) == top
    except ValueError:  # on different drives
        return False


class Spool:
    """The spool folder of one case. ``folder`` and the paths of spool files are in the form the OS
    takes at any length (on Windows ``\\\\?\\``)."""

    def __init__(self, case_dir: str | os.PathLike[str]) -> None:
        """Raises E_NOT_FOUND when ``case_dir`` is not a case folder, and E_DB_PATH_UNSAFE when its
        ``spool`` is not a plain folder: a link there would send copies of evidence somewhere else."""
        case = connect.check_case_dir(case_dir)
        if not (case / "control.sqlite").is_file():
            raise CaseStrataError("E_NOT_FOUND", "사건 폴더가 아닙니다", {"path": str(case)})
        # A spool file is named by 64 hex digits: under a case folder with a long path of its own that
        # passes the 260 characters Windows takes without the \\?\ spelling.
        folder = extended(str(case / SPOOL_DIR))
        with contextlib.suppress(FileExistsError):
            os.mkdir(folder)
        found = os.lstat(folder)
        if not stat.S_ISDIR(found.st_mode) or _is_link(found):
            raise CaseStrataError("E_DB_PATH_UNSAFE", "스풀은 사건 폴더 안의 일반 폴더여야 합니다",
                                  {"path": str(case / SPOOL_DIR), "reason": "spool is not a plain folder"})
        self.folder = folder
        self._tops: dict[str, str] = {}

    def file(self, root: Root, os_path: str) -> SpooledSource:
        """Read the file discovery found at ``os_path`` under ``root``. Raises ``Blocked``.

        A file root is the path the human registered and may itself be reached through a link. Below
        a folder root no link is followed, as in discovery.
        """
        with self.opened(root, os_path) as handle:
            return self.stream(_read(handle))

    def opened(self, root: Root, os_path: str) -> contextlib.AbstractContextManager[BinaryIO]:
        """The file at ``os_path`` under ``root``, opened for reading after the checks ``file`` makes, for
        one who reads it without keeping a copy (``core/sample.py``). Raises ``Blocked``."""
        return opened(root, os_path, self._tops)

    def staged(self, key: str, name: str) -> str:
        """The place of one segment of a split image taken out of a ZIP: ``spool/staged/<key>/<name>``. Both
        are names this code made (12 hex digits of the first segment's hash, ``segment-NNN``), never a
        name from the archive."""
        if not _STAGED_NAME.fullmatch(key) or not _STAGED_FILE.fullmatch(name):
            raise ValueError("not a name of the staging folder")
        folder = os.path.join(self.folder, STAGED_DIR, key)
        os.makedirs(folder, exist_ok=True)
        return os.path.join(folder, name)

    @staticmethod
    def unstage(source: SpooledSource) -> None:
        """Remove a staged segment, and its folder once it is empty."""
        source.discard()
        if source.path is not None:
            with contextlib.suppress(OSError):
                os.rmdir(os.path.dirname(source.path))

    def stream(self, chunks: Iterable[bytes], *, max_bytes: int | None = None,
               into: str | None = None) -> SpooledSource:
        """Hash and keep everything ``chunks`` yields. Raises ``Blocked``.

        An ``OSError`` while reading is the stream's (``av_or_acl``, ``unreadable``); more than
        ``max_bytes`` is ``archive_budget``. Nothing is left in the spool folder when this raises.
        ``into`` (a path from ``staged``): the copy is kept there, on disk whatever its size.
        """
        hasher = hashlib.sha256()
        sha1 = hashlib.sha1(usedforsecurity=False)   # only to be compared with what a collector wrote down
        memory = io.BytesIO()
        size = 0
        part: str | None = None
        out: BinaryIO | None = None
        source = iter(chunks)
        if into is not None:
            # a new file of its own: an earlier engine's copy at the place is replaced, never appended to
            fd, part = tempfile.mkstemp(prefix="part-", dir=os.path.dirname(into))
            out = open(fd, "wb")
        try:
            while True:
                try:
                    chunk = next(source, None)
                except OSError as exc:
                    raise Blocked(_why(exc), exc.strerror or type(exc).__name__) from exc
                if chunk is None:
                    break
                size += len(chunk)
                if max_bytes is not None and size > max_bytes:
                    raise Blocked(BUDGET, f"more than {max_bytes} bytes")
                hasher.update(chunk)
                sha1.update(chunk)
                if out is None and size > MEMORY_MAX:
                    fd, part = tempfile.mkstemp(prefix="part-", dir=self.folder)
                    out = open(fd, "wb")
                    out.write(memory.getbuffer())
                    memory = io.BytesIO()
                (out or memory).write(chunk)
            if out is None:
                return SpooledSource(hasher.digest(), size, memory.getvalue(), sha1=sha1.digest())
            out.close()
            if into is not None:
                os.replace(part, into)
                path = into
            else:
                path = self._keep(part, hasher.hexdigest())
            part = None
            return SpooledSource(hasher.digest(), size, None, path, sha1=sha1.digest())
        finally:
            if out is not None and not out.closed:
                with contextlib.suppress(OSError):
                    out.close()
            if part is not None:
                with contextlib.suppress(OSError):
                    os.unlink(part)

    def _keep(self, part: str, name: str) -> str:
        """Give the finished file its name. Never replaces a file: another stream may be reading it."""
        for copy in itertools.count():
            target = os.path.join(self.folder, name if copy == 0 else f"{name}.{copy}")
            try:
                if os.name == "nt":
                    os.rename(part, target)  # on Windows rename refuses an existing target
                else:
                    os.link(part, target)  # and so does link, where rename would replace it
                    os.unlink(part)
            except FileExistsError:
                continue
            return target
        raise AssertionError("unreachable")

    def free_bytes(self) -> int:
        """Free space on the volume the spool is on."""
        return shutil.disk_usage(self.folder).free

    def purge(self) -> int:
        """Remove the files in the spool folder; returns how many. For an engine that starts: what a
        killed engine left behind belongs to no stream any more.

        Folders are left alone, and so is a file that cannot be removed: on Windows a worker that
        outlived its engine may still have its spool file open, and that must not stop the next engine.
        """
        removed = 0
        # what a killed engine staged of a split image: the folder is this code's, its files are copies
        shutil.rmtree(os.path.join(self.folder, STAGED_DIR), ignore_errors=True)
        with os.scandir(self.folder) as listing:
            for child in listing:
                if child.is_dir(follow_symlinks=False):
                    continue
                try:
                    os.unlink(child.path)
                except OSError:
                    continue
                removed += 1
        return removed
