"""A path a person gives the engine or a command (Sprint 2B): a program, a folder of YARA rules, the file a
TI request is written to or a TI answer is read from.

Such a path is taken as it is written, and only when it leads where it says on this PC:

    * a whole path (``C:\\...`` or ``/...``), with no ``..`` in it and no NUL
    * no network path (``\\\\server\\share``) and no device path (``\\\\?\\``, ``\\\\.\\``), and on Windows no
      drive letter that is a network drive (``GetDriveTypeW`` says ``DRIVE_REMOTE``): reading one would send
      this PC's credentials out
    * the file or folder itself is no symbolic link, junction or other reparse point: a link there would have
      the engine run, read or write something else than the person named
    * the folders above it are followed to where they really are (``os.path.realpath``): a junction or mount
      such as ``C:\\dev`` on the way is a place on this PC, and the real place is held to the network rules
      above. The path given back is the real one, so what is opened later does not go through the link again

What is inside a folder a person named (the files of a rules folder) is checked where it is read: a link
there is refused. Nothing is looked up on the search path and nothing is made here. ``checked`` says what is
wrong in the error's ``detail`` (``reason``), never the path a person did not mean to show.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path, PurePath

from casestrata.core.errors import CaseStrataError

DRIVE_REMOTE = 4
LINK_HOPS = 31          # links that lead to links, followed at most (as Windows does)
# why a path is refused (``detail["reason"]``)
NOT_WHOLE = "not_absolute"
DOTS = "parent_reference"
NETWORK = "network_path"
LINKED = "link_or_junction"
MISSING = "not_found"
NOT_FILE = "not_a_file"
NOT_FOLDER = "not_a_folder"


def linked(entry: os.stat_result) -> bool:
    """A symbolic link, or on Windows any reparse point (a junction, a mount point), as ``lstat`` sees it."""
    return stat.S_ISLNK(entry.st_mode) or bool(getattr(entry, "st_file_attributes", 0)
                                               & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _drive_type(root: str) -> int:
    import ctypes

    return ctypes.windll.kernel32.GetDriveTypeW(root)


def _refused(setting: str, reason: str) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", "경로는 이 PC의 링크 없는 전체 경로여야 합니다",
                           {"setting": setting, "reason": reason})


def network_reason(text: str) -> str | None:
    """Why the text of a path names somewhere off this PC, by its text alone (nothing is opened)."""
    if len(text) > 1 and text[0] in "\\/" and text[1] in "\\/":
        return NETWORK                             # \\server\share, \\?\..., \\.\...
    if os.name == "nt":
        drive = os.path.splitdrive(text)[0]
        if len(drive) != 2 or _drive_type(drive + "\\") == DRIVE_REMOTE:
            return NETWORK
    return None


def _plain(text: str) -> str:
    """A path written with the long-path prefix as the same path without it (``\\\\?\\C:\\a`` is ``C:\\a``,
    ``\\\\?\\UNC\\s\\x`` is ``\\\\s\\x``), so that it is judged by what it names. Anything else as it is."""
    if text[:8].upper() in ("\\\\?\\UNC\\", "\\??\\UNC\\"):
        return "\\\\" + text[8:]
    if text[:4] in ("\\\\?\\", "\\??\\") and len(text) > 6 and text[5:7] == ":\\":
        return text[4:]
    return text


def _redirects(entry: os.stat_result) -> bool:
    """A reparse point that sends a path elsewhere (a symbolic link, a junction or mount point), as opposed to
    one that only marks a file (a cloud placeholder, a deduplicated file) and is a place of its own."""
    if stat.S_ISLNK(entry.st_mode):
        return True
    tag = getattr(entry, "st_reparse_tag", 0)
    return bool(getattr(entry, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)) and \
        tag in (getattr(stat, "IO_REPARSE_TAG_SYMLINK", -1), getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))


def _links_stay_here(text: str, setting: str, depth: int) -> None:
    """Every link on the way of ``text`` (each folder from the drive on), and every link its target goes
    through, leads to a place on this PC: its target is read (``readlink``, which follows nothing) and held
    to the network rules before the next part is looked at through it. Raises ``CaseStrataError``."""
    if depth > LINK_HOPS:
        raise _refused(setting, LINKED)              # links leading to links without end
    parts = Path(text).parts
    for count in range(1, len(parts) + 1):
        here = str(Path(*parts[:count]))
        try:
            entry = os.lstat(here)                   # the folders before it were looked at already
        except OSError:
            raise _refused(setting, MISSING) from None
        if count == 1 or not _redirects(entry):
            continue
        try:
            target = _plain(os.readlink(here))
        except (OSError, ValueError):
            raise _refused(setting, LINKED) from None
        if not os.path.isabs(target) and not target.startswith(("\\", "/")):
            target = os.path.join(os.path.dirname(here), target)
        why = network_reason(target) if len(target) > 1 and (target[1] == ":" or target[0] in "\\/") \
            else NETWORK
        if why is not None:
            raise _refused(setting, why)
        _links_stay_here(target, setting, depth + 1)


def checked(text: object, *, setting: str, kind: str = "file", exists: bool = True) -> Path:
    """The path ``text`` names, refused unless it is a whole local path with no link on the way.

    ``kind``: ``file``, ``folder`` or ``any``. ``exists=False``: the last part need not be there yet (a file
    about to be written), but its folder must be, and is held to the same rules."""
    if not isinstance(text, str) or not text.strip() or "\x00" in text or len(text) > 4000:
        raise _refused(setting, NOT_WHOLE)
    text = text.strip()
    if not os.path.isabs(text) or (os.name == "nt" and not os.path.splitdrive(text)[0]):
        raise _refused(setting, NOT_WHOLE)
    if ".." in PurePath(text).parts:
        raise _refused(setting, DOTS)
    why = network_reason(text)
    if why is not None:
        raise _refused(setting, why)
    named = Path(text)
    # the folders above: followed to where they really are (an OS mount or a junction such as C:\dev is a
    # place on this PC). Each link on the way has its target read and held to the network rules before
    # anything follows it, so a link to a share is refused without the share being reached.
    _links_stay_here(str(named.parent), setting, 0)
    try:
        above = Path(os.path.realpath(named.parent, strict=True))
    except (OSError, ValueError):
        raise _refused(setting, MISSING) from None
    real_text = _plain(str(above))
    if not os.path.isabs(real_text) or "\x00" in real_text or ".." in Path(real_text).parts:
        raise _refused(setting, NOT_WHOLE)
    why = network_reason(real_text)
    if why is not None:
        raise _refused(setting, why)
    # the last part itself: never a link, a junction or another reparse point
    path = above if named.parent == named else above / named.name
    try:
        entry = os.lstat(path)
    except FileNotFoundError:
        if named.parent != named and not exists:
            return path
        raise _refused(setting, MISSING) from None
    except OSError:
        raise _refused(setting, MISSING) from None
    if named.parent != named and linked(entry):
        raise _refused(setting, LINKED)
    if kind == "file" and not stat.S_ISREG(entry.st_mode):
        raise _refused(setting, NOT_FILE)
    if kind == "folder" and not stat.S_ISDIR(entry.st_mode):
        raise _refused(setting, NOT_FOLDER)
    if not exists and not stat.S_ISREG(entry.st_mode):
        raise _refused(setting, NOT_FILE)
    return path
