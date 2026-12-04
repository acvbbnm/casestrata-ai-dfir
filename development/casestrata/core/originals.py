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

``added`` and ``not_read`` leave the originals ``intact`` (what was read is what is there), but the folder is not
the one the case holds: ``composition_changed`` says so, and ``verify-originals --strict`` fails on it (patch 9-1).
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from collections.abc import Callable
from typing import Any

from casestrata.core.accessor import discover, roots, spool
from casestrata.core.accessor.discover import DENIED, LINK, SPECIAL, UNREADABLE
from casestrata.core.accessor.spool import CHUNK
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError

STATES = ("changed", "missing", "unreadable")      # what makes the originals not what was read
SHOWN = 200                                        # of each state, in what ``check`` returns


NOTES = {LINK: "a link is at the path", SPECIAL: "not a file any more"}
ROOT_MISSING = ("not_found", "root_missing", "missing")   # reasons that say a root is gone, not unreadable
ROOT_IS_LINK = "root_is_link"


def _is_link(os_path: str) -> bool:
    """Whether the path itself is a symbolic link or a junction (a folder to stat, not a link to S_ISLNK)."""
    try:
        found = os.lstat(os_path)
    except OSError:
        return False
    return stat.S_ISLNK(found.st_mode) or getattr(found, "st_reparse_tag", 0) == stat.IO_REPARSE_TAG_MOUNT_POINT


def _sha256(root: roots.Root, os_path: str, tops: dict[str, str]) -> tuple[str, bytes | None, str]:
    """(state, sha256, note) of the file at ``os_path`` now, opened with the checks the spool read it with
    (``spool.opened``): below a folder root no link, a regular file, still inside the root, and the file opened
    the one looked at (patch 9-1; before, a file put in its place between the look and the open was read)."""
    digest = hashlib.sha256()
    try:
        with spool.opened(root, os_path, tops) as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                digest.update(chunk)
    except spool.Blocked as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return "missing", None, ""
        if exc.reason in (DENIED, UNREADABLE):
            return "unreadable", None, exc.note
        return "changed", None, exc.note or NOTES.get(exc.reason, exc.reason)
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
    tops: dict[str, str] = {}
    # a root that could not be walked, read or not (patch 9-3: an empty root that was taken away counted nothing
    # and came out intact)
    root_errors: list[dict[str, Any]] = []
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
            reason = str((exc.detail or {}).get("reason", "")) or exc.code
            root_state = "missing" if reason in ROOT_MISSING or isinstance(exc.__cause__, FileNotFoundError) \
                else "unreadable"
            root_errors.append({"root": root.label, "state": root_state, "note": reason})
            for lineage, read_as in ledger.items():
                note("missing" if read_as else "not_read", root, lineage, reason)
            if not ledger:                           # nothing was read of it: the root itself is what is gone
                note(root_state, root, ".", f"root_{reason}" if reason else "root_inaccessible")
            continue
        # A root of which no file was read has no hash to say it is the folder the case read. A link put where it
        # was (an empty folder elsewhere behind a junction) would walk as it did: it is said, not taken for it.
        # A root a file of which was read is judged by the hashes, whatever path reaches it (registration lets a
        # root be reached through a link).
        if not any(ledger.values()) and _is_link(root.os_path):
            root_errors.append({"root": root.label, "state": "unreadable", "note": ROOT_IS_LINK})
            note("unreadable", root, ".", ROOT_IS_LINK)
        for lineage, read_as in sorted(ledger.items()):
            if not read_as:
                counts["not_read"] += 1
                continue
            entry = now.get(lineage)
            if entry is None:
                note("missing", root, lineage)
                continue
            tick(lineage)
            state, digest, why = _sha256(root, entry.os_path, tops)
            if state == "same" and len(read_as) > 1:     # whatever is there now, it is not what each read saw
                state, why = "changed", f"the path was read as {len(read_as)} different contents"
            elif state == "same" and digest not in read_as:
                state, why = "changed", "the content is not what was read"
            note(state, root, lineage, why)
        for lineage in sorted(set(now) - set(ledger)):
            if now[lineage].state == "pending":      # a file; what discovery itself would block is not a new original
                note("added", root, lineage)
    return {"roots": len(listed), "counts": counts, **found, "root_errors": root_errors,
            "intact": not any(counts[state] for state in STATES) and not root_errors,
            "composition_changed": bool(counts["added"] or counts["not_read"])}
