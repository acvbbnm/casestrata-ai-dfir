"""CSV files, and what the parsers of CSV output share (docs/spec/05_DESIGN_SPEC.md 6.1).

A record is a row: ``record_ref`` is the byte offset where the row starts (``off:<n>``), ``raw`` the
bytes of the row as written (several lines when a quoted field holds line breaks), ``fields`` the
header's names with the row's values. The header row makes no record. A row with more values than
the header keeps the rest under ``_extra``; one with fewer has ``None`` for the names it lacks
(``short_row``, info). Encoding is told as the text parser tells it (UTF-8 with a CP949 fallback per
row, or UTF-16).

``CsvParser`` takes a CSV file no other parser claims (by its name, .csv or .tsv, and by its first
line and most of the lines after it splitting by one delimiter: ``dialect``). Like the text parser it
is ``raw_only``: the fields are kept and searched, and nothing is normalized from them.
"""
from __future__ import annotations

import csv
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from casestrata.core.parsers import HEAD_BYTES, ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.lines import head_lines
from casestrata.core.parsers.text import _BOMS, LINE_MAX, _decode, _pieces, encoding_of

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

csv.field_size_limit(LINE_MAX)
ROW_LINES_MAX = 10_000   # physical lines one row may span before it is taken as unterminated
DELIMITERS = (",", "\t", ";", "|")


def dialect(lines: list[str]) -> str | None:
    """The delimiter of a table that begins with ``lines`` (comma, tab, semicolon, pipe), or None when
    they begin no table: the one the first line, the header, splits by into two names or more, and most
    of the lines after it split by too. A row need not have the header's number of fields: Sysinternals
    Autoruns writes a row for each place it looked at, a field short, before the entries found there,
    and the parser reads a short row and a long one as they are (``short_row``, ``_extra``). Of two
    delimiters that both do, the one more rows have the header's number of fields by."""
    best: tuple[int, int] | None = None
    found = None
    for delimiter in DELIMITERS:
        try:
            counts = [len(row) for row in csv.reader(lines, delimiter=delimiter)]
        except csv.Error:
            continue
        if not counts or counts[0] < 2:
            continue
        rows = counts[1:]
        split = sum(1 for count in rows if count >= 2)
        if rows and 2 * split <= len(rows):
            continue
        score = (sum(1 for count in rows if count == counts[0]), split)
        if best is None or score > best:
            best, found = score, delimiter
    return found


def header_of(head: bytes) -> tuple[list[str], str] | None:
    """The header row of a CSV that starts with ``head``, and its delimiter. In the encoding the file
    is in: Sysinternals' tools (Autoruns) write their tables in UTF-16."""
    encoding = encoding_of(head)
    if encoding in ("utf-16-le", "utf-16-be"):
        head = head[:len(head) - len(head) % 2].decode(encoding, "replace").encode("utf-8")
    lines = head_lines(head)
    delimiter = dialect(lines)
    if delimiter is None:
        return None
    first = next(csv.reader(lines[:1], delimiter=delimiter))
    return [name.strip().lstrip("\ufeff") for name in first], delimiter


def _unique(names: list[str]) -> list[str]:
    """Header names with a name given twice numbered (``a``, ``a_2``): no column's value is lost."""
    seen: dict[str, int] = {}
    out = []
    for name in names:
        n = seen.get(name, 0) + 1
        seen[name] = n
        out.append(name if n == 1 else f"{name}_{n}")
    return out


class CsvReading:
    """Base of the parsers of CSV files. ``row(fields, ctx)`` gives the fields of a record; the
    default keeps the header's names and values as they are."""
    origin = "original"
    fidelity = "structured"

    def row(self, fields: dict[str, Any], ctx: ParseContext) -> dict[str, Any]:
        return fields

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        head = src.head(HEAD_BYTES)
        encoding = encoding_of(head) or "utf-8"
        found = header_of(head if encoding == "utf-8" else head.decode(encoding, "replace").encode("utf-8"))
        delimiter = found[1] if found else ","
        bom = _BOMS[encoding]
        pending: list[tuple[int, bytes]] = []
        notes: list[ParseIssue] = []
        with src.open() as handle:
            # One pass over the file for however many readers: a row that never ends is given up, and
            # the reading goes on after it with a new reader (the old one is inside its open quote).
            pieces = _pieces(handle, "\n".encode(encoding), LINE_MAX)
            overrun = [False]

            def lines() -> Iterator[str]:
                for offset, piece, cut in pieces:
                    if cut:   # a line cut at the limit is two rows of wrong columns: not a row that was read
                        notes.append(ParseIssue("long_line", f"off:{offset}", lost=1))
                    pending.append((offset, piece))
                    body = piece[len(bom):] if offset == 0 and piece.startswith(bom) else piece
                    text, how = _decode(body, encoding)
                    if how:
                        notes.append(ParseIssue(how, f"off:{offset}", severity="info"))
                    yield text
                    if len(pending) >= ROW_LINES_MAX:  # a quote that never closes: these lines are kept as text
                        overrun[0] = True
                        return

            reader = csv.reader(lines(), delimiter=delimiter, strict=True)  # strict: an open quote at the end raises
            header: list[str] | None = None
            while True:
                try:
                    values = next(reader)
                except StopIteration:
                    break
                except csv.Error as exc:  # an unterminated quote: at the end of the file, or over too many lines
                    # The lines are kept as one record of text, to be searched and cited, but not one of
                    # them was read as a row: that is a loss, and the stream is partial for it.
                    yield ParseIssue("bad_row", f"off:{pending[0][0]}" if pending else "", lost=1,
                                     sample=f"{len(pending)} lines kept as text: {exc}"[:200])
                    values = None
                    if overrun[0]:
                        overrun[0] = False
                        reader = csv.reader(lines(), delimiter=delimiter, strict=True)
                yield from notes
                notes.clear()
                taken, pending[:] = list(pending), []
                if not taken:
                    continue
                ref, raw = f"off:{taken[0][0]}", b"".join(piece for _, piece in taken)
                if values is None:
                    yield RawRecord(ref, {"text": raw.decode(encoding, "replace").rstrip("\r\n")}, raw)
                    continue
                if not any(v.strip() for v in values):
                    continue
                if header is None:
                    header = _unique([name.strip().lstrip(chr(0xFEFF)) for name in values])
                    continue
                fields: dict[str, Any] = {}
                for i, name in enumerate(header):
                    fields[name or f"column_{i}"] = values[i] if i < len(values) else None
                if len(values) > len(header):
                    fields["_extra"] = values[len(header):]
                elif len(values) < len(header):
                    yield ParseIssue("short_row", ref, severity="info")
                yield RawRecord(ref, self.row(fields, ctx), raw)
            yield from notes


class CsvParser(CsvReading):
    name = "csv"
    version = "1"
    artifacts = ("csv",)
    fidelity = "raw_only"
    SCORE = 0.2  # above the text parser, below every parser of a known format

    def sniff(self, head: bytes, name: str) -> float:
        if not name.lower().endswith((".csv", ".tsv")):
            return 0.0
        return self.SCORE if header_of(head) is not None else 0.0
