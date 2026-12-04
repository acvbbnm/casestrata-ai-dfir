"""One original file of the case, read again to be looked at (Sprint 3, Pillar 2).

The engine read every original once, hashed it and parsed a copy. A file a person or an AI wants to look at
statically (``static_triage``), or a person wants to open in a disassembler (``sample_export``), is read
again here the same way: found by its key in the ledger, at its place under its root (``discover.walk``),
opened after the checks the spool makes (no link below a folder root, a regular file, still inside the
root, the file opened is the one looked at), and its bytes hashed to the end and held against the SHA-256
the ledger keeps. Bytes that are not the ones the case read are refused (``source_changed``), never shown.

Only an original stream that is not a member of an archive or an image can be read again: a member has
no place on disk of its own (the same rule as for an external tool, ``tools.fits``).

    read(case_dir, evidence, stream, limit, max_file_bytes)
                                              the first ``limit`` bytes, after the whole file matched its hash;
                                              a file past ``max_file_bytes`` is refused before it is read through

Nothing here signs or writes: letting a copy out of the case is ``sample_export`` (a person's approval).
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import unquote

from casestrata.core import ids
from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.spool import Blocked, Spool
from casestrata.core.errors import CaseStrataError

CHUNK = 2**20
EXPORTED = "sample_export"        # case_memory: a sample a person let out, by the approval that did


@dataclass(frozen=True)
class Original:
    stream: str                    # st:...
    stream_id: int
    root_id: int
    lineage: str
    name: str                      # the file's name in the case
    sha256: str                    # hex
    size: int | None


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def original(evidence: sqlite3.Connection, named: object) -> Original:
    """The original stream ``named`` (``st:...``) as the ledger has it. Raises when there is none, or when
    it is no original file of its own (a member, a tool's output, one never hashed)."""
    text = named.strip() if isinstance(named, str) else ""
    try:
        cite = ids.parse_cite(text)
    except (CaseStrataError, ValueError):
        cite = None
    if cite is None or cite.kind != "st":
        raise _invalid("스트림은 인용 키(st:...)로 지정합니다", argument="stream")
    row = evidence.execute("SELECT stream_id, root_id, lineage, origin, parent_stream_id, sha256, byte_size "
                           "FROM streams WHERE stream_uid = ?", (cite.uid,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 스트림이 없습니다", {"stream": text[:80]})
    stream_id, root_id, lineage, origin, parent, sha256, size = row
    if origin != "original":
        raise _invalid("원본 스트림만 다시 읽습니다", reason="not_original")
    if parent is not None:
        raise _invalid("아카이브나 디스크 이미지 안의 파일은 디스크에 따로 있지 않아 다시 읽지 못합니다",
                       reason="inside_archive_or_image")
    if sha256 is None:
        raise _invalid("해시가 기록되지 않은 스트림입니다", reason="not_identified")
    name = unquote(lineage.rsplit("!", 1)[-1].rsplit("/", 1)[-1])
    return Original(ids.format_cite("st", cite.uid), stream_id, root_id, lineage, name, bytes(sha256).hex(), size)


@contextlib.contextmanager
def opened(case_dir: str | os.PathLike[str], evidence: sqlite3.Connection, found: Original) -> Iterator[BinaryIO]:
    """The original file of ``found``, opened for reading at its place under its root."""
    root = roots.get_root(evidence, found.root_id)
    try:
        path = next((entry.os_path for entry in discover.walk(root)
                     if entry.lineage == found.lineage and entry.state == "pending"), None)
    except CaseStrataError:
        path = None
    if path is None:
        raise CaseStrataError("E_NOT_FOUND", "원본 파일을 지금은 읽을 수 없습니다", {"reason": "not_at_its_place"})
    try:
        with Spool(case_dir).opened(root, path) as handle:
            yield handle
    except Blocked as exc:
        raise CaseStrataError("E_NOT_FOUND", "원본 파일을 지금은 읽을 수 없습니다", {"reason": exc.reason}) from None


def changed() -> CaseStrataError:
    return _invalid("원본이 적재한 뒤에 바뀌었습니다", reason="source_changed")


def unreadable(exc: OSError) -> CaseStrataError:
    return CaseStrataError("E_NOT_FOUND", "원본 파일을 지금은 읽을 수 없습니다", {"reason": type(exc).__name__})


def too_large(most: int) -> CaseStrataError:
    return _invalid(f"{most // 2**20}MiB를 넘는 원본은 이 방법으로 보지 않습니다(capa·yara 같은 외부 도구로 봅니다)",
                    reason="too_large", max_bytes=most)


def read(case_dir: str | os.PathLike[str], evidence: sqlite3.Connection, named: object, *,
         limit: int, max_file_bytes: int | None = None) -> tuple[Original, bytes]:
    """The first ``limit`` bytes of the original ``named``. The whole file is hashed first: bytes that are not
    the ones the case read are never given. A file larger than ``max_file_bytes`` (by the ledger's size, or by
    what is read of it should it have grown) is refused (``too_large``) without being read to its end."""
    found = original(evidence, named)
    if max_file_bytes is not None and found.size is not None and found.size > max_file_bytes:
        raise too_large(max_file_bytes)
    hasher = hashlib.sha256()
    kept = bytearray()
    total = 0
    try:
        with opened(case_dir, evidence, found) as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                total += len(chunk)
                if max_file_bytes is not None and total > max_file_bytes:
                    raise too_large(max_file_bytes)
                hasher.update(chunk)
                if len(kept) < limit:
                    kept += chunk[:limit - len(kept)]
    except OSError as exc:
        raise unreadable(exc) from None
    if hasher.hexdigest() != found.sha256:
        raise changed()
    return found, bytes(kept)


def file_names(found: Original) -> tuple[str, str]:
    """The names a copy of ``found`` is written under: ``<the first 16 hex digits of its SHA-256>.bin`` and
    ``.meta.json``. Names this code makes, never the file's own."""
    stem = found.sha256[:16]
    return f"{stem}.bin", f"{stem}.meta.json"


def proposal(found: Original, destination: Path) -> tuple[str, dict[str, Any]]:
    """(target_id, proposal) a person signs to let a copy of the original out of the case: the file, its hash, the
    names it is written under and the folder they go to (``destination``'s path, patch 9: a folder that was not
    signed could be another than the one the person meant)."""
    binary, meta = file_names(found)
    return (f"{EXPORTED}:{found.stream}",
            {"kind": EXPORTED, "stream": found.stream, "sha256": found.sha256, "size": found.size,
             "name": found.name[:300], "files": [binary, meta], "destination": str(destination)})


def destination(folder: object, evidence: sqlite3.Connection, case_dir: str | os.PathLike[str]) -> Path:
    """The folder a sample is written to: a whole local path with no link (``local_path.checked``), and in no
    evidence root and not in the case folder."""
    from casestrata.core import local_path
    from casestrata.core.accessor import overlap
    out = local_path.checked(folder, setting="out", kind="folder")
    places = [root.path for root in roots.list_roots(evidence)] + [str(case_dir)]
    for place in places:
        try:
            overlap.check_overlap(place, out)
        except CaseStrataError:
            raise CaseStrataError("E_OUTPUT_UNDER_INPUT", "샘플을 증거 루트나 사건 폴더 안에 쓰지 않습니다",
                                  {"setting": "out", "reason": "under_evidence_root"}) from None
    return out
