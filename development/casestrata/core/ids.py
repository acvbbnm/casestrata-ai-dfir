"""Deterministic identifiers and citation keys (docs/spec/05_DESIGN_SPEC.md 4.1).

An identifier is a hash of where a record sits in the evidence, never of when it
happened or which parser read it. The same evidence loaded from another folder on
another PC gets the same identifiers, so citations survive re-ingest, re-parse and
timezone corrections.

Byte format (frozen, see the golden vectors in tests/test_core_ids.py):
    SHA-256( field(tag) || field(part 1) || ... || field(part n) )
    field(x) = 4-byte big-endian length of x || x
    text is UTF-8, integers are 8-byte big-endian unsigned, digests are raw bytes.
The length prefix keeps ("ab", "c") and ("a", "bc") apart, which a plain join would not.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Iterable
from pathlib import PurePath
from typing import NamedTuple

from casestrata.core.errors import CaseStrataError

STREAM_UID_BYTES = 32
ROW_UID_BYTES = 16
CITE_BYTES = {"st": STREAM_UID_BYTES, "ev": ROW_UID_BYTES, "fs": ROW_UID_BYTES, "usn": ROW_UID_BYTES}

_UINT64_MAX = 2**64 - 1
_CITE_RE = re.compile(r"(st|ev|fs|usn):([0-9a-f]+)")
_DRIVE_RE = re.compile(r"[A-Za-z]:")
# Inside one path segment these would read as structure ("!" member separator, "%" escape lead-in),
# as another platform's separator ("\"), break a one-line display (C0 and C1 controls, the Unicode
# line and paragraph separators) or fail to encode as UTF-8 (lone surrogates).
_ESCAPE_RE = re.compile(r"[%!\\\x00-\x1f\x7f-\x9f  \ud800-\udfff]")
_LABEL_FORBIDDEN_RE = re.compile(r"[/\\!:%\x00-\x1f\x7f-\x9f  \ud800-\udfff]")


class Cite(NamedTuple):
    kind: str
    uid: bytes


def _field(value: str | bytes | int) -> bytes:
    if isinstance(value, bool):
        raise TypeError("bool is not an identifier material")
    if isinstance(value, str):
        data = value.encode("utf-8")
    elif isinstance(value, int):
        if not 0 <= value <= _UINT64_MAX:
            raise ValueError(f"integer material out of range: {value}")
        data = value.to_bytes(8, "big")
    elif isinstance(value, bytes):
        data = value
    else:
        raise TypeError(f"unsupported identifier material: {type(value).__name__}")
    return len(data).to_bytes(4, "big") + data


def _digest(tag: str, *parts: str | bytes | int) -> bytes:
    hasher = hashlib.sha256(_field(tag))
    for part in parts:
        hasher.update(_field(part))
    return hasher.digest()


def _sized(name: str, value: bytes, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size:
        raise ValueError(f"{name} must be {size} bytes")
    return value


def _text(name: str, value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def stream_uid(case_uid: str, lineage: str, sha256: bytes) -> bytes:
    """32 bytes. ``lineage`` must already be canonical (see ``canonical_lineage``)."""
    if not _text("lineage", lineage).startswith("root:"):
        raise ValueError("lineage must be in canonical form (root:<label>/...)")
    return _digest("cs2-stream", _text("case_uid", case_uid), lineage, _sized("sha256", sha256, 32))


def event_uid(stream_uid: bytes, record_ref: str, ts_field: str) -> bytes:
    """16 bytes. One record with several time fields yields one event per field."""
    return _digest("cs2-event", _sized("stream_uid", stream_uid, STREAM_UID_BYTES),
                   _text("record_ref", record_ref), _text("ts_field", ts_field))[:ROW_UID_BYTES]


def fs_uid(stream_uid: bytes, entry: int, sequence: int, ordinal: int) -> bytes:
    """16 bytes. ``ordinal`` separates the names and data streams of one MFT entry."""
    return _digest("cs2-fs", _sized("stream_uid", stream_uid, STREAM_UID_BYTES),
                   entry, sequence, ordinal)[:ROW_UID_BYTES]


def usn_uid(stream_uid: bytes, usn: int) -> bytes:
    """16 bytes. ``usn`` is the record's offset in the journal."""
    return _digest("cs2-usn", _sized("stream_uid", stream_uid, STREAM_UID_BYTES), usn)[:ROW_UID_BYTES]


def format_cite(kind: str, uid: bytes) -> str:
    size = CITE_BYTES.get(kind)
    if size is None:
        raise ValueError(f"unknown cite kind: {kind!r}")
    return f"{kind}:{_sized('uid', uid, size).hex()}"


def parse_cite(text: str) -> Cite:
    """Parse ``ev:<32 hex>`` and its siblings. Input comes from outside, so failure is a catalog error."""
    match = _CITE_RE.fullmatch(text) if isinstance(text, str) else None
    if match is None or len(match[2]) != CITE_BYTES[match[1]] * 2:
        raise CaseStrataError("E_INVALID_PARAMS", "인용 키 형식이 틀렸습니다", {"cite": str(text)[:80]})
    return Cite(match[1], bytes.fromhex(match[2]))


def _escape(match: re.Match[str]) -> str:
    code = ord(match[0])
    return f"%u{code:04X}" if code > 0xFF else f"%{code:02X}"


def _segments(name: str, parts: Iterable[str]) -> list[str]:
    out = []
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError(f"{name} has an empty, '.' or '..' segment")
        out.append(_ESCAPE_RE.sub(_escape, unicodedata.normalize("NFC", part)))
    if not out:
        raise ValueError(f"{name} is empty")
    return out


def canonical_lineage(label: str, rel_path: str | PurePath, members: Iterable[str] = ()) -> str:
    """``root:<label>/<relative POSIX path>`` followed by ``!<member path>`` per container level.

    ``rel_path`` is relative to the registered root. Pass a ``PurePath`` for a path that came from
    the operating system; a string must already use ``/``. Absolute paths and drive letters are
    refused because they would tie the identifier to one PC. NFC, case preserved.
    """
    label = unicodedata.normalize("NFC", _text("label", label))
    if _LABEL_FORBIDDEN_RE.search(label) or label != label.strip() or label in (".", ".."):
        raise ValueError("root label has a separator, control character or surrounding space")
    if isinstance(rel_path, PurePath):
        if rel_path.anchor:
            raise ValueError("rel_path must be relative to the evidence root")
        parts = rel_path.parts
    else:
        if "\\" in _text("rel_path", rel_path):
            raise ValueError("rel_path string must use '/'; pass a PurePath for an OS path")
        if rel_path.startswith("/") or _DRIVE_RE.match(rel_path):
            raise ValueError("rel_path must be relative to the evidence root")
        parts = rel_path.split("/")
    text = f"root:{label}/" + "/".join(_segments("rel_path", parts))
    if isinstance(members, (str, bytes)):  # iterating a string would make every character a member
        raise TypeError("members must be a sequence of member paths, not one string")
    for member in members:
        text = member_lineage(text, member)
    return text


def member_lineage(parent: str, member: str) -> str:
    """The lineage of ``member`` inside the container whose lineage is ``parent``: ``<parent>!<member>``.

    A member name is what the container stores, the same on every PC, and it is only ever handed
    back to the container reader. So it is kept whole: "./x", "../x" and "\\" stay (escaped), unlike
    a relative path, which came from walking a folder and must not contain them.
    """
    if not _text("parent", parent).startswith("root:"):
        raise ValueError("parent must be a lineage in canonical form (root:<label>/...)")
    return parent + "!" + _ESCAPE_RE.sub(_escape, unicodedata.normalize("NFC", _text("member", member)))
