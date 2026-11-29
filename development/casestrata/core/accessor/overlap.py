"""Overlap check between an evidence root and the case folder (docs/spec/05_DESIGN_SPEC.md 5.1).

The case folder is where the tool writes: databases, spool, exports. If it lies inside an evidence
root, the tool changes the evidence folder and discovery picks up the tool's own files. If an
evidence root lies inside the case folder, spool cleanup and exports work next to the originals.
Both are refused, and so is the same folder.

Comparing the path strings as typed is not enough. ``C:\\dev`` on the PC this was written on is a
junction, so two spellings that share no prefix can be the same folder. Both paths are resolved
first (junctions, symlinks, ``subst`` drives, 8.3 short names), then compared component by
component, never by string prefix: ``evidence2`` is not inside ``evidence``.

Known limits, both on the side of letting a path through:

- On Windows with long-path support switched off, a junction that sits deeper than 260 characters
  is not followed. Spelling the path with ``\\\\?\\`` does not help: the prefix is dropped before the
  path is resolved.
- A UNC path that leads back to this PC (``\\\\localhost\\C$\\...``) is not recognised as the local
  folder it is. The case folder cannot be given that way (``connect.check_case_dir`` refuses UNC),
  an evidence root can.
"""
from __future__ import annotations

import os

from casestrata.core.errors import CaseStrataError

_VERBATIM = "\\\\?\\"       # \\?\C:\x: the same folder as C:\x, spelled so that Windows does not normalize it
_VERBATIM_UNC = "\\\\?\\UNC\\"
_DEVICE = "\\\\.\\"


def _plain(text: str) -> str:
    """Drop the ``\\\\?\\`` or ``\\\\.\\`` prefix of a Windows drive or UNC path. Other paths come back unchanged.

    ``\\\\.\\C:`` without a separator is the volume device, not a folder. Without the prefix it would
    read as "the working folder on C:", so it keeps the prefix and is refused by ``resolve``.
    """
    if os.name != "nt":
        return text
    if text[:8].upper() == _VERBATIM_UNC:
        return "\\\\" + text[8:]
    if text.startswith((_VERBATIM, _DEVICE)) and text[4:5].isalpha() and text[5:7] in (":\\", ":/"):
        return text[4:]
    return text


def resolve(path: str | os.PathLike[str]) -> str:
    """The absolute path with every link followed, as far as the path exists.

    Raises E_INVALID_PARAMS for a path that cannot be brought into a comparable form, such as a
    Windows device path (``\\\\?\\GLOBALROOT\\...``). Letting it through would mean comparing it
    with nothing.
    """
    given = os.fspath(path)
    if "\0" in given:  # abspath and realpath pass it through on Windows instead of raising
        raise CaseStrataError("E_INVALID_PARAMS", "경로를 풀 수 없습니다",
                              {"path": given, "reason": "embedded null character"})
    try:
        # Windows does not normalize a prefixed path, so a trailing space of a folder name can still
        # be in the text. Drop the prefix and let abspath fold it, as Windows does for the plain path.
        text = os.path.abspath(_plain(os.path.abspath(given)))
        real = _plain(os.path.realpath(text))
    except (OSError, ValueError) as exc:
        raise CaseStrataError("E_INVALID_PARAMS", "경로를 풀 수 없습니다",
                              {"path": given, "reason": str(exc)}) from exc
    if os.name == "nt" and real.startswith((_VERBATIM, _DEVICE)):
        raise CaseStrataError("E_INVALID_PARAMS", "장치 경로는 증거 루트와 비교할 수 없습니다",
                              {"path": given})
    return real


def _relation(real_root: str, real_case: str) -> str | None:
    """How two resolved paths overlap: ``same``, ``case_inside_root``, ``root_inside_case``, or None."""
    a, b = os.path.normcase(real_root), os.path.normcase(real_case)
    try:
        common = os.path.commonpath([a, b])
    except ValueError:  # different drives: nothing in common
        return None
    inside_root = common == os.path.commonpath([a])
    inside_case = common == os.path.commonpath([b])
    if inside_root and inside_case:
        return "same"
    if inside_root:
        return "case_inside_root"
    if inside_case:
        return "root_inside_case"
    return None


def check_overlap(root: str | os.PathLike[str], case_dir: str | os.PathLike[str]) -> None:
    """Raise E_OUTPUT_UNDER_INPUT when the evidence root and the case folder overlap.

    Neither path has to exist: the check runs before a case folder is created. ``root`` may be a
    folder or a single file.
    """
    real_root, real_case = resolve(root), resolve(case_dir)
    found = _relation(real_root, real_case)
    if found is not None:
        raise CaseStrataError("E_OUTPUT_UNDER_INPUT", "사건 폴더와 증거 루트가 겹칩니다",
                              {"root": real_root, "case_dir": real_case, "relation": found})
