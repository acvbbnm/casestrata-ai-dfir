"""Discovery pass over a registered root (docs/spec/05_DESIGN_SPEC.md 5.2).

Before anything is parsed, every file under the root gets a row in the stream ledger, in state
``pending``. A query that runs while the ingest is still going can then see that unread streams
exist, and "no such event" is never concluded from evidence that was not read yet.

What discovery cannot read is written down too, as a ``blocked`` row, not skipped:

    link_not_followed   a symbolic link or a junction below the root. Following it could leave the
                        folder the human approved, or loop.
    av_or_acl           the system refused access (permissions, antivirus quarantine)
    unreadable          any other failure to list or to look at an entry
    special_file        a pipe, socket or device; opening one can hang
    lineage_collision   a second name in the same folder that gives the same lineage (two spellings
                        of one name that differ only in Unicode normalization)

Only names and sizes are looked at; no file is opened. The size is what the folder listing says and
is replaced by the number of bytes actually read when the stream is hashed. Guessing the artifact
and the host of a stream needs the parsers' ``sniff`` and comes with them.

Running discovery again adds nothing for a lineage it already recorded the same way, so an engine
that was killed half way simply runs it again. A lineage whose only rows are blocks made here gets
a fresh ``pending`` row once the file can be read; a lineage that had a row before it was blocked
gets that row back, and the old ``blocked`` row stays. A folder that was blocked and can be listed
later keeps its ``blocked`` row next to the rows of the files found in it.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import stat
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Protocol

from casestrata.core import ids
from casestrata.core.accessor.roots import Root
from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError

LINK = "link_not_followed"
DENIED = "av_or_acl"
UNREADABLE = "unreadable"
SPECIAL = "special_file"
COLLISION = "lineage_collision"
NOT_FOUND = "not_found"  # an import ended and did not find it (the engine closes such rows): gone, or not reachable then
# A lineage whose latest row is a block for one of these gets a fresh ``pending`` row when it is
# found readable again. Blocks for another reason (a budget, a changed source) stay the latest row;
# whether to try those again is the engine's decision.
REASONS = (LINK, DENIED, UNREADABLE, SPECIAL, COLLISION, NOT_FOUND)

BATCH = 2000  # ledger rows per transaction


class Entry(Protocol):
    """What the ledger needs to know of something found: a file under a root, or an archive member."""
    lineage: str
    byte_size: int | None
    state: str
    reason: str | None


@dataclass(frozen=True)
class StreamEntry:
    """One thing found under a root: a file to read, or something that could not be read."""
    lineage: str
    os_path: str  # how the accessor opens it; never stored, the lineage is what identifies it
    byte_size: int | None
    state: str = "pending"
    reason: str | None = None


@dataclass(frozen=True)
class Discovered:
    stream_id: int
    entry: Entry
    added: bool  # False: the ledger already had this lineage recorded the same way


def _blocked(lineage: str, os_path: str, reason: str) -> StreamEntry:
    return StreamEntry(lineage, os_path, None, "blocked", reason)


def _why(exc: OSError) -> str:
    return DENIED if isinstance(exc, PermissionError) else UNREADABLE


def _is_link(child: os.DirEntry[str]) -> bool:
    if child.is_symlink():
        return True
    # A junction is a folder to is_dir() and not a symlink to is_symlink().
    return os.name == "nt" and child.stat(follow_symlinks=False).st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT


def _lineage(root: Root, *names: str) -> str:
    # Each name is one path segment as the system returned it. PurePosixPath keeps it whole; the
    # Windows flavour would read "z:s" (a file "z" with a data stream "s") as a drive letter.
    return ids.canonical_lineage(root.label, PurePosixPath(*names))


def _unreachable(root: Root, exc: OSError | None = None) -> CaseStrataError:
    reason = "not a folder or a file" if exc is None else exc.strerror or type(exc).__name__
    return CaseStrataError("E_NOT_FOUND", "증거 루트에 닿을 수 없습니다", {"path": root.path, "reason": reason})


def walk(root: Root) -> Iterator[StreamEntry]:
    """Everything under the root, folder by folder, names in code point order. Reads no file.

    Raises E_NOT_FOUND when the root itself cannot be listed; a folder below it that cannot be
    listed is one ``blocked`` entry.
    """
    top = root.os_path
    if root.kind != "dir":
        try:
            found = os.stat(top)
        except OSError as exc:
            raise _unreachable(root, exc) from exc
        if not stat.S_ISREG(found.st_mode):
            raise _unreachable(root)
        yield StreamEntry(_lineage(root, os.path.basename(root.path)), top, found.st_size)
        return
    folders: list[tuple[tuple[str, ...], str, str | None]] = [((), top, None)]
    while folders:
        parts, folder, lineage = folders.pop()
        try:
            with os.scandir(folder) as listing:
                children = sorted(listing, key=lambda child: child.name)
        except OSError as exc:
            if lineage is None:
                raise _unreachable(root, exc) from exc
            yield _blocked(lineage, folder, _why(exc))
            continue
        seen: set[str] = set()
        below = []
        for child in children:
            lineage = _lineage(root, *parts, child.name)
            if lineage in seen:
                yield _blocked(lineage, child.path, COLLISION)
                continue
            seen.add(lineage)
            try:
                if _is_link(child):
                    yield _blocked(lineage, child.path, LINK)
                elif child.is_dir(follow_symlinks=False):
                    below.append(((*parts, child.name), child.path, lineage))
                elif child.is_file(follow_symlinks=False):
                    yield StreamEntry(lineage, child.path, child.stat(follow_symlinks=False).st_size)
                else:
                    yield _blocked(lineage, child.path, SPECIAL)
            except OSError as exc:
                yield _blocked(lineage, child.path, _why(exc))
        folders.extend(reversed(below))  # the files of a folder first, then its folders in name order


_KNOWN_FILE = ("SELECT stream_id FROM streams WHERE root_id = ? AND lineage = ? AND NOT (state = 'blocked' AND "
               f"state_reason IN ({', '.join('?' * len(REASONS))})) ORDER BY stream_id DESC LIMIT 1")
_KNOWN_BLOCK = ("SELECT stream_id FROM streams WHERE root_id = ? AND lineage = ? AND state = 'blocked' AND "
                "state_reason = ? ORDER BY stream_id DESC LIMIT 1")
_INSERT = ("INSERT INTO streams (root_id, parent_stream_id, lineage, byte_size, origin, state, state_reason, "
           "discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")


def record(conn: sqlite3.Connection, root: Root, entries: Sequence[Entry], *,
           parent_stream_id: int | None = None, origin: str = "original") -> list[Discovered]:
    """Make sure the ledger has a row for each entry, in one transaction. Returns them with their rows.

    ``parent_stream_id`` is the archive the entries are members of; files found under a root have none.
    ``origin`` is ``tool_output`` for what an external tool wrote while the engine ran it (it is
    never an original, not even while it waits to be read). Nested in a write transaction already
    open, it is that one.
    """
    if origin not in ("original", "tool_output"):
        raise ValueError(f"not what a stream is recorded as: {origin!r}")
    # Under a query-export root every stream is a query export (design spec 5.10).
    origin = "query_export" if root.source_class == "query_export" else origin
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    out = []
    with (contextlib.nullcontext(conn) if conn.in_transaction else immediate(conn)):
        for entry in entries:
            if entry.state == "blocked":
                known = conn.execute(_KNOWN_BLOCK, (root.root_id, entry.lineage, entry.reason)).fetchone()
            else:
                known = conn.execute(_KNOWN_FILE, (root.root_id, entry.lineage, *REASONS)).fetchone()
            if known:
                out.append(Discovered(known[0], entry, False))
                continue
            stream_id = conn.execute(_INSERT, (root.root_id, parent_stream_id, entry.lineage, entry.byte_size, origin,
                                               entry.state, entry.reason, now)).lastrowid
            out.append(Discovered(stream_id, entry, True))
    return out


def discover(conn: sqlite3.Connection, root: Root) -> list[Discovered]:
    """Walk the root and make sure the ledger has a row for everything found.

    ``conn`` is the engine's evidence connection. Rows go in ``BATCH`` at a time, so a root with a
    million files does not sit in one transaction. Returns what was found with its ledger row, in
    walk order: the engine needs the path of each stream to read it, and the path is not stored.
    """
    out: list[Discovered] = []
    batch: list[StreamEntry] = []
    for entry in walk(root):
        batch.append(entry)
        if len(batch) >= BATCH:
            out += record(conn, root, batch)
            batch = []
    if batch:
        out += record(conn, root, batch)
    return out
