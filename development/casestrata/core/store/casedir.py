"""Creating a case folder (docs/spec/05_DESIGN_SPEC.md 3.1).

    <work>/<case>/
      evidence.sqlite  analysis.sqlite  control.sqlite
      spool/           temporary copies during ingest
      exports/         what leaves the case

The three databases share one ``case_uid``. It is random, not derived from a name, a path or a
clock, and it is a material of every stream identifier: the same file in two cases gets two IDs.
"""
from __future__ import annotations

import os
import re
import uuid
from contextlib import closing
from pathlib import Path

from casestrata.core import connect
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import schema

SUBDIRS = ("spool", "exports")
_CASE_UID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def create(case_dir: str | os.PathLike[str], case_uid: str | None = None) -> str:
    """Create the three databases of a new case and return its ``case_uid``.

    Refuses a folder that already holds any of them. If creation fails half way, the files this
    call made are removed, so the folder never looks like a case that opens only partly.
    """
    if case_uid is None:
        case_uid = uuid.uuid4().hex
    elif not (isinstance(case_uid, str) and _CASE_UID_RE.fullmatch(case_uid)):
        raise CaseStrataError("E_INVALID_PARAMS", "case_uid는 영문자·숫자·'.'·'_'·'-' 1~64자입니다")
    folder = connect.check_case_dir(case_dir)
    existing = [name for name in schema.DATABASES if (folder / f"{name}.sqlite").exists()]
    if existing:
        raise CaseStrataError("E_INVALID_PARAMS", "이 폴더에는 이미 사건이 있습니다",
                              {"path": str(folder), "existing": existing})
    folder.mkdir(parents=True, exist_ok=True)
    made: list[Path] = []
    try:
        for name in schema.DATABASES:
            path = folder / f"{name}.sqlite"
            made.append(path)
            with closing(connect.open_admin(folder, name, create=True)) as conn:
                meta = {"case_uid": case_uid} if name in schema.FAMILIES else None
                if name == "evidence":
                    meta["generation"] = "0"
                schema.create(conn, name, meta)
        for sub in SUBDIRS:
            (folder / sub).mkdir(exist_ok=True)
    except BaseException:
        for path in made:
            for leftover in (path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
                leftover.unlink(missing_ok=True)
        raise
    return case_uid
