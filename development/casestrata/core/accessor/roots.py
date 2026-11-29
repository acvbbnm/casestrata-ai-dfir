"""Registering an evidence root (docs/spec/05_DESIGN_SPEC.md 5.1).

An evidence root is a folder or a file a human pointed at and approved. Nothing outside a
registered root is ever read as evidence, so an AI cannot turn a file it wrote, or a secret on the
PC, into "evidence with a lineage".

- The label, not the path, starts every lineage string (``root:<label>/...``). The same collection
  copied to another PC under the same label gets the same stream identifiers.
- The root and the case folder must not overlap (``overlap.check_overlap``).
- The row carries the approval that allowed it. This module does not verify the approval: the
  engine runs a ``register_root`` job, and a job only leaves the queue with a human's approval.

The engine calls this with its evidence connection. Whether a file root is an archive is decided
when archives are read; here a root is a folder or a file.
"""
from __future__ import annotations

import os
import sqlite3
import stat
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone

from casestrata.core import ids
from casestrata.core.accessor import overlap
from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError

KINDS = ("dir", "file", "archive")
SOURCE_CLASSES = ("collection", "query_export")
LABEL_MAX = 64  # the label is repeated in the lineage of every stream

_COLUMNS = "root_id, label, kind, registered_path, source_class, approval_uid, registered_at"


@dataclass(frozen=True)
class Root:
    root_id: int
    label: str
    kind: str
    path: str  # absolute, as registered
    source_class: str
    approval_uid: str
    registered_at: str

    @property
    def os_path(self) -> str:
        """The path to hand to the operating system when reading the root."""
        return extended(self.path)


def extended(path: str) -> str:
    r"""On Windows, the ``\\?\`` spelling of an absolute path. Elsewhere the path itself.

    Collections are deep: a profile folder copied under a case folder passes 260 characters easily,
    and without the prefix Windows refuses such a path unless long paths are switched on system-wide.
    The prefix also reaches names Windows otherwise rewrites, such as one ending in a dot or a space.
    """
    if os.name != "nt" or path.startswith("\\\\?\\"):
        return path
    if path.startswith("\\\\.\\"):
        return "\\\\?\\" + path[4:]
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def _invalid(message: str, **detail: object) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def _storable(text: str) -> bool:
    """SQLite stores text as UTF-8; a name with bytes that are not text does not encode."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _label(value: object) -> str:
    try:
        ids.canonical_lineage(value, "x")  # the rules of a label live with the lineage format; text only
    except ValueError as exc:
        raise _invalid("이 라벨로는 계보를 시작할 수 없습니다", reason=str(exc)) from exc
    label = unicodedata.normalize("NFC", value)
    if len(label) > LABEL_MAX:
        raise _invalid(f"라벨이 {LABEL_MAX}자보다 깁니다", length=len(label))
    return label


def _row(row: tuple) -> Root:
    return Root(*row)


def register_root(conn: sqlite3.Connection, case_dir: str | os.PathLike[str], path: str | os.PathLike[str],
                  label: str, *, source_class: str, approval_uid: str) -> Root:
    """Record a folder or a file as an evidence root of the case in ``case_dir``.

    Raises E_INVALID_PARAMS for a bad label, class, approval or path, E_NOT_FOUND when the path does
    not exist, and E_OUTPUT_UNDER_INPUT when the root and the case folder overlap.
    """
    label = _label(label)
    if source_class not in SOURCE_CLASSES:
        raise _invalid("모르는 출처 종류입니다", source_class=str(source_class), allowed=list(SOURCE_CLASSES))
    if not isinstance(approval_uid, str) or not approval_uid.strip() or not _storable(approval_uid):
        raise _invalid("증거 루트는 그것을 허락한 승인과 함께 등록합니다")
    try:
        given = os.fspath(path)
    except TypeError as exc:
        raise _invalid("path는 텍스트여야 합니다", found=type(path).__name__) from exc
    if not isinstance(given, str) or not given or not _storable(given):
        raise _invalid("path는 저장할 수 있는 텍스트여야 합니다")
    overlap.check_overlap(given, case_dir)
    absolute = os.path.abspath(given)
    if os.name == "nt" and given.startswith("\\\\?\\"):
        # A path spelled with \\?\ names exactly what it says, also a folder whose name ends in a dot
        # or a space. The overlap check above compared the plain form, which Windows folds: for such a
        # name that is another folder. Registering either one would be wrong (the folded one is not
        # what the human pointed at, the exact one was not checked), so the root is refused. A folder
        # above it whose own path needs no folding can be registered; discovery finds such names below.
        if given[:8].upper() == "\\\\?\\UNC\\":
            absolute = extended(os.path.abspath("\\\\" + given[8:]))
        elif given[4:5].isalpha() and given[5:7] == ":\\":
            absolute = extended(os.path.abspath(given[4:]))
        # Any other form (a volume named by its GUID) has no plain spelling; abspath above folded it in place.
        if absolute.rstrip("\\").casefold() != given.rstrip("\\").casefold():
            raise _invalid("Windows는 이 \\\\?\\ 경로를 정규화하면 다른 경로로 읽으므로(점·공백으로 끝나는 이름, '.', '..', '/') 적힌 그대로 검사할 수 없습니다",
                           path=given, normalized=absolute)
    try:
        mode = os.stat(extended(absolute)).st_mode  # the root itself may be reached through a link
    except OSError as exc:
        raise CaseStrataError("E_NOT_FOUND", "증거 루트에 닿을 수 없습니다",
                              {"path": absolute, "reason": exc.strerror or type(exc).__name__}) from exc
    if stat.S_ISDIR(mode):
        kind = "dir"
    elif stat.S_ISREG(mode):
        kind = "file"
    else:
        raise _invalid("증거 루트는 폴더나 파일입니다", path=absolute)
    registered_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with immediate(conn):
        if conn.execute("SELECT 1 FROM evidence_roots WHERE label = ?", (label,)).fetchone():
            raise _invalid("이 라벨의 증거 루트가 이미 있습니다", label=label)
        root_id = conn.execute(
            "INSERT INTO evidence_roots (label, kind, registered_path, source_class, approval_uid, registered_at) "
            "VALUES (?, ?, ?, ?, ?, ?)", (label, kind, absolute, source_class, approval_uid, registered_at)).lastrowid
    return Root(root_id, label, kind, absolute, source_class, approval_uid, registered_at)


def get_root(conn: sqlite3.Connection, root_id: int) -> Root:
    """The registered root, or E_ROOT_NOT_REGISTERED."""
    row = None
    if isinstance(root_id, int) and not isinstance(root_id, bool) and abs(root_id) < 2**63:
        row = conn.execute(f"SELECT {_COLUMNS} FROM evidence_roots WHERE root_id = ?", (root_id,)).fetchone()
    if row is None:
        raise CaseStrataError("E_ROOT_NOT_REGISTERED", detail={"root_id": str(root_id)[:40]})
    return _row(row)


def list_roots(conn: sqlite3.Connection) -> list[Root]:
    """Every registered root, in the order they were registered."""
    return [_row(row) for row in conn.execute(f"SELECT {_COLUMNS} FROM evidence_roots ORDER BY root_id")]
