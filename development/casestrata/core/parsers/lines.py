"""What the parsers of line-based logs share (syslog, auditd, journald, Zeek, Suricata).

A record is a line, as with the generic text parser (``text.py``): ``record_ref`` is its byte offset
(``off:<n>``), ``raw`` its bytes with the line ending, and every byte of the file is in exactly one
record. What differs is ``fields``: a parser reads them from the text of the line. A line it cannot
read is kept all the same, with ``text`` as its only field, and counted (``unparsed_line``, degraded:
what was looked for may be in a line that was not read, so the log unit is not whole for it).
The one exception is a line of the format itself, which describes the lines and is no record of the
log (a Zeek header): the parser says ``SKIP`` and reads what it needs from it.
A line longer than ``LINE_MAX`` is cut as the text parser cuts it and its pieces are kept unread.
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from casestrata.core.parsers import HEAD_BYTES, ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.text import _BOMS, LINE_MAX, _decode, _pieces, encoding_of

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

UNPARSED = "unparsed_line"
SKIP: Any = object()  # what ``line`` gives for a line of the format's own (a Zeek header): no record


def head_lines(head: bytes, count: int = 5) -> list[str]:
    """The first whole lines of ``head`` that are not blank, as UTF-8 text (for ``sniff``)."""
    if encoding_of(head) != "utf-8":
        return []
    text = head.decode("utf-8", "replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    whole = text.split("\n")[:-1] if len(head) >= HEAD_BYTES else text.split("\n")
    return [line.rstrip("\r") for line in whole if line.strip()][:count]


class LineParser:
    """Base of a line-based parser: ``line(text, ctx, state)`` gives the fields of one line, or None."""
    origin = "original"
    fidelity = "structured"

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        """What the parser keeps from line to line (a Zeek header); a new one per stream."""
        return {}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        raise NotImplementedError

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields of a line again, from its bytes (renormalize). None when the line alone does not
        say them (a Zeek TSV line needs its header) or was not read the first time either."""
        text, _ = _decode(raw, "utf-8")
        found = self.line(text.rstrip("\r\n"), ctx, self.start(ctx))
        return None if found is None or found is SKIP else found

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        encoding = encoding_of(src.head(HEAD_BYTES)) or "utf-8"
        bom = _BOMS[encoding]
        state = self.start(ctx)
        inside = False
        with src.open() as handle:
            for offset, piece, cut in _pieces(handle, "\n".encode(encoding), LINE_MAX):
                ref = f"off:{offset}"
                if cut and not inside:
                    yield ParseIssue("long_line", ref, severity="info")
                was_inside, inside = inside, cut
                body = piece[len(bom):] if offset == 0 and piece.startswith(bom) else piece
                text, how = _decode(body, encoding)
                text = text.rstrip("\r\n")
                if not text.replace("\x00", "").strip():
                    continue
                if how:
                    yield ParseIssue(how, ref, severity="info")
                fields = None if (cut or was_inside) else self.line(text, ctx, state)
                if fields is SKIP:
                    continue
                if fields is None:
                    if not state.get("_quiet"):
                        # Kept as text, to be searched and cited, but not read as a record of its kind.
                        # Whether the line is damaged or of a form this parser does not know cannot be
                        # told here, and what was looked for may be in it: degraded, so that the log
                        # unit is not whole and nothing is said to be absent from it. Not counted lost:
                        # the stream was read to its end.
                        yield ParseIssue(UNPARSED, ref, severity="degraded", sample=text[:120])
                    state.pop("_quiet", None)
                    fields = {"text": text}
                yield RawRecord(ref, fields, piece)


def base_name(name: str) -> str:
    """The name of a log without its rotation: auth.log.1 and auth.log.2.gz are auth.log."""
    parts = name.split(".")
    while len(parts) > 1 and (parts[-1].isdigit() or parts[-1] in ("gz", "bz2", "xz", "old")):
        parts.pop()
    return ".".join(parts)
