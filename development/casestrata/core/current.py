"""The case a person is working on, for the AI apps they connected once (Sprint 2A, 2-1).

An AI app (Codex, Claude Desktop) names its MCP server in its own configuration, and each case was a
line to edit there. ``casestrata use <CASE>`` writes the case's folder to ``~/.casestrata/current_case``
and an app configured once with ``casestrata mcp --current`` serves whatever case that file names when
the app starts its server. The file holds the absolute path of the folder and nothing else; it is read
again at every start, and a path that is no case folder any more is an error, never another case.
"""
from __future__ import annotations

import os
from pathlib import Path

from casestrata.core import connect
from casestrata.core.errors import CaseStrataError

FOLDER = ".casestrata"
NAME = "current_case"
MAX_BYTES = 4096


def path() -> Path:
    """Where the current case is written: ``.casestrata/current_case`` in the person's home folder."""
    return Path(os.path.expanduser("~")) / FOLDER / NAME


def _case(folder: str | os.PathLike[str]) -> Path:
    case = connect.check_case_dir(folder)
    if not (case / "evidence.sqlite").is_file() or not (case / "control.sqlite").is_file():
        raise CaseStrataError("E_NOT_FOUND", "사건 폴더가 아닙니다", {"path": str(case)[:300]})
    return case


def _storage(exc: OSError) -> CaseStrataError:
    return CaseStrataError("E_STORAGE", "현재 사건 파일을 읽거나 쓰지 못했습니다",
                           {"file": str(path()), "os_error": exc.strerror or type(exc).__name__})


def write(folder: str | os.PathLike[str]) -> Path:
    """Make ``folder`` the current case; returns its absolute path."""
    if "\x00" in os.fspath(folder):
        raise CaseStrataError("E_INVALID_PARAMS", "사건 폴더 경로에 NUL 문자가 있습니다")
    case = _case(os.path.abspath(folder))
    target = path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(NAME + ".tmp")
        tmp.write_text(str(case), encoding="utf-8")
        os.replace(tmp, target)
    except OSError as exc:
        raise _storage(exc) from None
    return case


def read() -> Path:
    """The current case. E_NOT_FOUND when none was chosen, or the folder named is no case folder now; a file
    that cannot be read (a folder in its place, no permission) is E_STORAGE, never a fault of the program."""
    try:
        with path().open("rb") as handle:
            text = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        raise CaseStrataError("E_NOT_FOUND", "현재 사건이 정해지지 않았습니다. `casestrata use <사건 폴더>`로 정합니다",
                              {"file": str(path())}) from None
    except OSError as exc:
        raise _storage(exc) from None
    if len(text) > MAX_BYTES:
        raise CaseStrataError("E_INVALID_PARAMS", "현재 사건 파일이 너무 깁니다", {"file": str(path())})
    try:
        folder = text.decode("utf-8", "strict").strip()
    except UnicodeDecodeError:
        folder = ""
    if not folder or "\x00" in folder or not os.path.isabs(folder):
        raise CaseStrataError("E_INVALID_PARAMS", "현재 사건 파일에 사건 폴더의 전체 경로가 없습니다", {"file": str(path())})
    try:
        return _case(folder)
    except (OSError, ValueError) as exc:
        raise CaseStrataError("E_INVALID_PARAMS", "현재 사건 파일의 경로를 확인할 수 없습니다",
                              {"file": str(path()), "error": type(exc).__name__}) from None
