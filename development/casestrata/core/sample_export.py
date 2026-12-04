"""A copy of one original file of the case, let out by a person to be opened in IDA Pro or another tool
(Sprint 3, Pillar 2).

The copy is the file the case read, held to its SHA-256 (``sample.read``'s rules), written into a folder a
person names (``sample.destination``: a whole local path with no link, in no evidence root and not in the
case folder) as ``<the first 16 hex digits of its SHA-256>.bin``, a name no program runs by a double click,
beside ``<the same>.meta.json`` (its name in the case, its key, its hash, the approval). On NTFS the copy
also carries the mark of a downloaded file (zone 3), so that Windows warns before running it should it ever
be renamed to a program.

It is let out only with the passphrase: the approval (``ingest_request``, ``sample_export:<stream>``) names
the stream, its hash and the folder it goes to, and is kept with the case (``case_memory`` ``sample_export``).
Nothing is written into that folder before the approval holds (the key is the case's and the digest is that of
what is signed, ``decide.holds``; patch 9: the bytes were written first). Then the copy is made in a new file
of that folder and hashed as it is written; only when it is the file the case read is the approval signed and
the copy given its name; its description is written the same way (a new file, then its name), so that a second
name of another file left at either name is replaced and that file left as it was. Both names are taken inside
the approval's transaction (patch 9-1): the approval and its line in the case's memory are committed only with
both files in place, and a name that cannot be taken (an antivirus holding the file) or a commit that fails
leaves neither the record nor the files. A wrong passphrase, a digest that moved or a file that changed leaves
nothing behind. A mark of a downloaded file that could not be written
is said in the result and the description. Not reachable from the MCP server: an AI never lets a sample out.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from casestrata.core import decide, local_path, sample
from casestrata.core.errors import CaseStrataError

NOTE = "정적 분석용 사본이다. 실행하지 않는다(확장자 .bin)."


def _plain_or_absent(path: Path) -> None:
    """Nothing at ``path``, or a plain file this code may replace. A link, a folder or a device is refused."""
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return
    if local_path.linked(found) or not stat.S_ISREG(found.st_mode):
        raise CaseStrataError("E_INVALID_PARAMS", "그 자리에 일반 파일이 아닌 것이 있습니다",
                              {"setting": "out", "reason": "not_a_plain_file"})


def _replaced(path: Path, data: bytes) -> None:
    """``data`` written into a new file of ``path``'s folder that then takes ``path``'s name. What was at that name
    (a second name of another file, say) is replaced, never written into."""
    fd, part = tempfile.mkstemp(prefix=".casestrata-sample-", suffix=".part", dir=path.parent)
    try:
        with open(fd, "wb") as handle:
            handle.write(data)
        _plain_or_absent(path)                           # looked at again: nothing put there meanwhile
        os.replace(part, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(part)
        raise


def _set_aside(path: Path) -> str | None:
    """What is at ``path`` now (a plain file: a copy let out before, its description), moved to a new name of its
    folder so that it can be put back if the copy now let out does not hold (patch 9-1); None when nothing is there."""
    if not os.path.lexists(path):
        return None
    _plain_or_absent(path)
    fd, moved = tempfile.mkstemp(prefix=".casestrata-sample-", suffix=".old", dir=path.parent)
    os.close(fd)
    try:
        os.replace(path, moved)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(moved)
        raise
    return moved


def _staged(folder: Path, data: bytes) -> str:
    """``data`` in a new file of ``folder``, flushed to the disk, under a name of its own (patch 9-3: the
    description is whole on the disk before anything at the final names is touched)."""
    fd, part = tempfile.mkstemp(prefix=".casestrata-sample-", suffix=".part", dir=folder)
    try:
        with open(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(part)
        raise
    return part


def _holds(path: Path, sha256: str) -> bool:
    """Whether a plain file at ``path`` holds exactly the bytes of ``sha256`` (a copy let out before, whole)."""
    try:
        found = os.lstat(path)
        if local_path.linked(found) or not stat.S_ISREG(found.st_mode):
            return False
        hasher = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(sample.CHUNK), b""):
                hasher.update(chunk)
    except OSError:
        return False
    return hasher.hexdigest() == sha256


RECONCILE = "sample_export_reconcile"     # case_memory: a copy let out before that could not be put back (patch 9-3)


def _mark_of_the_web(path: Path) -> str:
    """The mark of a downloaded file (zone 3) on the copy: ``written``, ``not_windows``, or ``failed: <error>`` (a
    folder on a file system with no alternate streams, an antivirus holding the file): said, never passed over."""
    if os.name != "nt":
        return "not_windows"
    try:
        with open(f"{path}:Zone.Identifier", "w", encoding="ascii") as handle:
            handle.write("[ZoneTransfer]\r\nZoneId=3\r\n")
    except OSError as exc:
        return f"failed: {type(exc).__name__}"
    return "written"


def review(evidence: sqlite3.Connection, analysis: sqlite3.Connection, named: object, folder: object,
           case_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """What a person is shown before letting the copy out: the stream, its hash, the names it is written
    under, the folder they go to, and the digest the approval is signed on. ``case_dir``: when given, a folder
    in an evidence root or the case folder is refused now (``extract`` refuses it in any case)."""
    from casestrata.core import digest
    found = sample.original(evidence, named)
    out = sample.destination(folder, evidence, case_dir) if case_dir is not None else \
        local_path.checked(folder, setting="out", kind="folder")
    target, body = sample.proposal(found, out)
    return {"target_id": target, "proposal": body,
            "view_digest": digest.review(evidence, analysis, "ingest_request", target, "authorize",
                                         proposal=body)["view_digest"]}


def extract(case_dir: str | os.PathLike[str], evidence: sqlite3.Connection, analysis: sqlite3.Connection,
            key: Any, view_digest: Any, named: object, folder: object) -> dict[str, Any]:
    """A copy of the original ``named`` written to ``folder``, with the approval that lets it out."""
    found = sample.original(evidence, named)
    out = sample.destination(folder, evidence, case_dir)
    binary_name, meta_name = sample.file_names(found)
    binary, meta = out / binary_name, out / meta_name
    for path in (binary, meta):
        _plain_or_absent(path)
    target, body = sample.proposal(found, out)
    # nothing goes into the folder before the approval holds: a folder that is watched or synchronised sees no byte
    # of a sample a wrong passphrase or a digest that moved does not let out (patch 9)
    decide.holds(evidence, analysis, key, target_kind="ingest_request", target_id=target, decision="authorize",
                 view_digest=view_digest, proposal=body)
    fd, part = tempfile.mkstemp(prefix=".casestrata-sample-", suffix=".part", dir=out)
    kept: str | None = part
    meta_part: str | None = None
    try:
        hasher = hashlib.sha256()
        size = 0
        with open(fd, "wb") as handle:
            try:
                with sample.opened(case_dir, evidence, found) as source:
                    for chunk in iter(lambda: source.read(sample.CHUNK), b""):
                        hasher.update(chunk)
                        size += len(chunk)
                        handle.write(chunk)
            except OSError as exc:
                raise sample.unreadable(exc) from None
        if hasher.hexdigest() != found.sha256:
            raise sample.changed()
        now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        placed: list[Path] = []
        aside: list[tuple[Path, str]] = []   # what was at the names before (a copy let out before): it comes back
        marked = ""
        rewritten: list[tuple[Path, bytes | None]] = []   # a description replaced in place over the same copy

        def record(approval: Any) -> None:
            # Inside the approval's transaction (patch 9-1): the copy and its description take their names here,
            # and only then is it committed. A name that cannot be taken (an antivirus holding the file, a full
            # disk) rolls the approval and the line of the case's memory back with it: no record of a copy that is
            # not there. A commit that fails after the files are in place takes them away again (below).
            nonlocal kept, marked, meta_part
            analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                             "created_at) VALUES (?, ?, ?, NULL, 'human', ?, ?)",
                             (sample.EXPORTED, approval.approval_uid,
                              json.dumps({"stream": found.stream, "sha256": found.sha256, "size": size,
                                          "file": binary_name, "destination": str(out)}, sort_keys=True),
                              approval.approval_uid, now))
            # The same bytes let out before are at the name (patch 9-3): they stay where they are, untouched, and
            # only the description is replaced, in one rename. Whatever fails then, the two files a person was
            # handed before are as they were, and nothing is set aside.
            reuse = _holds(binary, found.sha256)
            marked = _mark_of_the_web(binary if reuse else Path(part))   # a rename keeps the mark with the file
            description = {"original_name": found.name, "lineage": found.lineage, "stream": found.stream,
                           "sha256": found.sha256, "size": size, "file": binary_name, "destination": str(out),
                           "extracted_at": now, "approval_uid": approval.approval_uid, "mark_of_the_web": marked,
                           "note": NOTE}
            # the description whole on the disk before any name is touched
            meta_part = _staged(out, (json.dumps(description, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
            if reuse:
                _plain_or_absent(meta)
                before = meta.read_bytes() if os.path.lexists(meta) else None
                os.replace(meta_part, meta)
                meta_part = None
                rewritten.append((meta, before))         # a commit that fails puts the old description back
                return
            for path in (binary, meta):                  # a copy let out before keeps its files until this one holds
                moved = _set_aside(path)
                if moved is not None:
                    aside.append((path, moved))
            _plain_or_absent(binary)                     # looked at again: nothing put there meanwhile
            os.replace(part, binary)
            kept = None
            placed.append(binary)
            _plain_or_absent(meta)
            os.replace(meta_part, meta)
            meta_part = None
            placed.append(meta)

        try:
            approval = decide.approve(evidence, analysis, key, target_kind="ingest_request", target_id=target,
                                      decision="authorize", view_digest=view_digest, proposal=body, then=record)
        except BaseException as failed:
            for path in placed:                          # what this call put there, and nothing else
                with contextlib.suppress(OSError):
                    os.remove(path)
            # and what was there before, back at its name. One that cannot be put back is never passed over in
            # silence (patch 9-3): the folder a person was handed is no longer what the ledger says.
            restore_failed: list[dict[str, str]] = []
            for path, moved in reversed(aside):
                try:
                    os.replace(moved, path)
                except OSError as r_exc:
                    restore_failed.append({"target": str(path), "backup": moved, "error": type(r_exc).__name__})
            for path, before in rewritten:
                try:
                    if before is None:
                        os.remove(path)
                    else:
                        _replaced(path, before)
                except OSError as r_exc:
                    restore_failed.append({"target": str(path), "backup": "", "error": type(r_exc).__name__})
            if restore_failed:
                raise _reconcile(analysis, found, out, now, restore_failed) from failed
            raise
        for _, moved in aside:
            with contextlib.suppress(OSError):
                os.remove(moved)
        return {"file": str(binary), "meta": str(meta), "stream": found.stream, "sha256": found.sha256,
                "size": size, "approval_uid": approval.approval_uid, "mark_of_the_web": marked}
    finally:
        for left in (kept, meta_part):
            if left is not None:
                with contextlib.suppress(OSError):
                    os.remove(left)


def _reconcile(analysis: sqlite3.Connection, found: Any, out: Path, now: str,
               restore_failed: list[dict[str, str]]) -> CaseStrataError:
    """A copy let out before that could not be put back at its name: written down in the case's memory in a
    transaction of its own (the approval's was rolled back), and the error that says so."""
    from casestrata.core.connect import immediate
    detail: dict[str, Any] = {"reconcile_required": True, "restore_failed": restore_failed}
    try:
        with immediate(analysis):
            analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                             "created_at) VALUES (?, ?, ?, NULL, 'human', NULL, ?)",
                             (RECONCILE, f"{found.stream}:{now}",
                              json.dumps({"stream": found.stream, "sha256": found.sha256, "destination": str(out),
                                          "restore_failed": restore_failed, "status": "reconcile_required"},
                                         sort_keys=True), now))
    except Exception as exc:                         # the error still goes out, with why it was not written
        detail["reconcile_log_error"] = f"{type(exc).__name__}: {exc}"
    return CaseStrataError("E_STORAGE", "이전 표본 반출 복구에 실패해 인계 폴더와 장부 재조정이 필요합니다", detail)
