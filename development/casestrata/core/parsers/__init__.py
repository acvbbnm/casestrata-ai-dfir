"""Parser contract (docs/spec/05_DESIGN_SPEC.md 6.1).

A parser turns the bytes of one stream into records and knows nothing else: no database, no
normalizing, no reading of times, no network. It runs in a worker process and gets the spooled copy
of the stream, never the original. Adding a log format is one parser here (none, when an existing
parser already reads the format), a mapping file and a golden test.

What a parser hands out:

    RawRecord    one record: where it is in the source, the fields as read, the bytes to keep
    ParseIssue   something that went wrong or needs saying; the stream goes on

A parser that cannot go on raises. The worker then ends without its closing frame and the engine
treats the stream as failed, so damage a parser can step over should be a ``ParseIssue``.

Modules in this package import nothing of ``store``, ``normalize``, ``timeliner``, the connection
factory, ``sqlite3`` or the network (tests/test_import_boundaries.py, rule 2).
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

HEAD_BYTES = 4096  # how much of the start of a stream ``sniff`` is shown

KINDS = ("extraction", "recovery")  # a record could not be read; a record was put together from damage
SEVERITIES = ("info", "degraded")


@dataclass(frozen=True)
class RawRecord:
    """One record of the source.

    ``record_ref`` is its place in the source and part of the event identifier, so it must be the
    same every time the same bytes are parsed: the byte offset (``off:<n>``) wherever an offset means
    something, a key of the format (``mft:<entry>-<seq>``) where it does not.

    ``fields`` holds what was read, in JSON terms: strings, integers that fit 64 bits, floats, booleans,
    ``None``, lists and dicts with string keys. No bytes and no date objects; a time stays the text or
    number the source has. ``raw`` is the bytes that are kept as the original of this record.
    """
    record_ref: str
    fields: Mapping[str, Any]
    raw: bytes


@dataclass(frozen=True)
class ParseIssue:
    """Something about the stream that is not a record. Issues are counted per (kind, reason), so
    ``reason`` is a short code without positions or values in it; the place goes in ``record_ref``.

    ``lost`` is how many records could not be read here, at least 1 when the number is not known
    (a file that ends in the middle of a record). Any loss makes the stream ``partial``, and a loss
    is always ``degraded``.
    """
    reason: str
    record_ref: str = ""
    kind: Literal["extraction", "recovery"] = "extraction"
    severity: Literal["info", "degraded"] = "degraded"
    lost: int = 0
    sample: str = ""  # a few characters of what was found, for the human


@dataclass(frozen=True)
class ParseContext:
    """What a parser is told about the stream besides its bytes."""
    lineage: str  # root:<label>/<path>!<member>, the canonical form
    name: str     # the file name: the last part of the lineage
    # Files read together with the stream, by the name the parser asked for them (``Parser.companions``):
    # the transaction logs of a hive. Each is a stream of its own as well; here it is only read along.
    companions: Mapping[str, SpooledSource] = field(default_factory=dict)


class Parser(Protocol):
    name: str                 # in ``streams.parser``
    version: str              # in ``streams.parser_version``; change it when the records change
    artifacts: tuple[str, ...]
    origin: Literal["original", "tool_output"]     # reads original logs, or what another tool made of them (5.10)
    fidelity: Literal["structured", "raw_only"]    # fields of a known format, or text kept line by line

    def sniff(self, head: bytes, name: str) -> float:
        """How sure this parser is that the stream is its format, 0.0 to 1.0, from the first
        ``HEAD_BYTES`` bytes and the file name. Runs in the engine, on bytes an attacker may have
        written: no I/O, no work that grows with anything but ``head``."""
        ...

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        """The records of the stream, in the order they are in the source."""
        ...


def companions(parser: Any, name: str) -> dict[str, str]:
    """The files a parser wants read along with the stream called ``name``: its own name for each
    (``LOG1``) -> the file name to look for next to the stream. A parser that wants none has no
    ``companions`` method. Like ``sniff`` it runs in the engine and looks at nothing but the name."""
    ask = getattr(parser, "companions", None)
    return dict(ask(name)) if ask is not None else {}


def path_of(lineage: str) -> str:
    """A lineage as folder-aware parsers and the baseline artifact table see it: backslash and ``!`` as
    ``/``, lower case, the lineage's own ``%XX`` escapes decoded (ids.py writes ``%`` as ``%25``), and
    below a Velociraptor ``uploads/`` folder the ``%XX`` of the upload's name decoded too (Velociraptor
    stores ``C:`` as ``C%3A`` and ``$MFT`` as ``%24MFT``)."""
    import re as _re

    def decoded(text: str) -> str:
        if "%" not in text:
            return text
        return _re.sub(rb"%([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]),
                       text.encode("utf-8")).decode("utf-8", "replace")

    path = decoded(lineage).replace("\\", "/").replace("!", "/")
    at = path.lower().find("/uploads/")
    if at >= 0:
        path = path[:at] + decoded(path[at:])
    return path.lower()

