"""Whether the originals are still what was read (requirement NFR-01; design spec 5.3).

The stream ledger keeps, for every file of a registered root that was read, the SHA-256 of the bytes
it was read as. ``check`` reads each of those files again, once and in order, and compares. Nothing is
written: the originals are opened for reading, and the case is only looked at (the engine is the one
writer of the evidence database, so no warning row is left; the answer is what this returns).

    same        the bytes are what was read
    changed     another content is at the path now (or a folder, or a link below a folder root)
    missing     nothing is at the path
    unreadable  the file cannot be read now
    added       a file under the root that the ledger does not have (it was not there when the root was read)

A member of an archive or of a disk image is covered by its container: the container file is a stream
with a hash of its own. A file that was never read (blocked, or not reached yet) has no hash and is
counted as ``not_read``.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from collections.abc import Callable
from typing import Any

from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.spool import CHUNK
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError

STATES = ("changed", "missing", "unreadable")      # what makes the originals not what was read
SHOWN = 200                                        # of each state, in what ``check`` returns


def _is_link(found: os.stat_result) -> bool:
    return stat.S_ISLNK(found.st_mode) or getattr(found, "st_reparse_tag", 0) == stat.IO_REPARSE_TAG_MOUNT_POINT


def _sha256(root: roots.Root, os_path: str) -> tuple[str, bytes | None, str]:
    """(state, sha256, note) of the file at ``os_path`` now. Below a folder root no link is followed,
    as when the root was read."""
    below = root.kind == "dir"
    try:
        before = os.lstat(os_path) if below else os.stat(os_path)
    except FileNotFoundError:
        return "missing", None, ""
    except OSError as exc:
        return "unreadable", None, exc.strerror or type(exc).__name__
    if below and _is_link(before):
        return "changed", None, "a link is at the path"
    if not stat.S_ISREG(before.st_mode):
        return "changed", None, "not a file any more"
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | (getattr(os, "O_NOFOLLOW", 0) if below else 0)
    digest = hashlib.sha256()
    try:
        fd = os.open(os_path, flags)
        with open(fd, "rb", buffering=0) as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                digest.update(chunk)
    except OSError as exc:
        return "unreadable", None, exc.strerror or type(exc).__name__
    return "same", digest.digest(), ""


def check(evidence: sqlite3.Connection, *, tick: Callable[[str], None] = lambda lineage: None) -> dict[str, Any]:
    """Every original that was read, read again and compared. ``tick`` is called with the lineage of
    each file before it is read (a large collection takes as long as reading it once)."""
    counts = {"same": 0, "changed": 0, "missing": 0, "unreadable": 0, "added": 0, "not_read": 0}
    found: dict[str, list[dict[str, Any]]] = {"changed": [], "missing": [], "unreadable": [], "added": []}

    def note(state: str, root: roots.Root, lineage: str, why: str = "") -> None:
        counts[state] += 1
        if state in found and len(found[state]) < SHOWN:
            found[state].append({"root": root.label, "lineage": lineage, **({"note": why} if why else {})})

    listed = roots.list_roots(evidence)
    for root in listed:
        # A path can have more than one row: a later ingest that finds a link where a file was read gives
        # the lineage a second row with no hash. Every hash a path was read as is kept, so that no row
        # hides another: one row with a hash, and the path was read.
        ledger: dict[str, set[bytes]] = {}
        with reading(evidence):
            for lineage, sha in evidence.execute("SELECT lineage, sha256 FROM streams WHERE root_id = ? AND "
                                                 "parent_stream_id IS NULL", (root.root_id,)):
                ledger.setdefault(lineage, set()).update(() if sha is None else (bytes(sha),))
        try:
            now = {entry.lineage: entry for entry in discover.walk(root)}
        except CaseStrataError as exc:               # the root itself is not there: every file of it is missing
            for lineage, read_as in ledger.items():
                note("missing" if read_as else "not_read", root, lineage, str((exc.detail or {}).get("reason", "")))
            continue
        for lineage, read_as in sorted(ledger.items()):
            if not read_as:
                counts["not_read"] += 1
                continue
            entry = now.get(lineage)
            if entry is None:
                note("missing", root, lineage)
                continue
            tick(lineage)
            state, digest, why = _sha256(root, entry.os_path)
            if state == "same" and len(read_as) > 1:     # whatever is there now, it is not what each read saw
                state, why = "changed", f"the path was read as {len(read_as)} different contents"
            elif state == "same" and digest not in read_as:
                state, why = "changed", "the content is not what was read"
            note(state, root, lineage, why)
        for lineage in sorted(set(now) - set(ledger)):
            if now[lineage].state == "pending":      # a file; what discovery itself would block is not a new original
                note("added", root, lineage)
    return {"roots": len(listed), "counts": counts, **found, "intact": not any(counts[state] for state in STATES)}
