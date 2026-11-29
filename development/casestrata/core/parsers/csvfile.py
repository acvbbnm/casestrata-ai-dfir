"""CSV files, and what the parsers of CSV output share (docs/spec/05_DESIGN_SPEC.md 6.1).

A record is a row: ``record_ref`` is the byte offset where the row starts (``off:<n>``), ``raw`` the
bytes of the row as written (several lines when a quoted field holds line breaks), ``fields`` the
header's names with the row's values. The header row makes no record. A row with more values than
the header keeps the rest under ``_extra``; one with fewer has ``None`` for the names it lacks
(``short_row``, info). Encoding is told as the text parser tells it (UTF-8 with a CP949 fallback per
row, or UTF-16).

``CsvParser`` takes a CSV file no other parser claims (by its name, .csv or .tsv, and by its first
lines splitting into the same number of fields). Like the text parser it is ``raw_only``: the
fields are kept and searched, and nothing is normalized from them.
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


def dialect(lines: list[str]) -> str | None:
    """The delimiter the first lines agree on (comma, tab, semicolon, pipe), or None."""
    if len(lines) < 1:
        return None
    for delimiter in (",", "\t", ";", "|"):
        try:
            counts = [len(row) for row in csv.reader(lines, delimiter=delimiter)]
        except csv.Error:
            continue
        if counts and counts[0] >= 2 and all(c == counts[0] for c in counts[: max(len(counts) - 1, 1)]):
            return delimiter
    return None


def header_of(head: bytes) -> tuple[list[str], str] | None:
    """The header row of a CSV that starts with ``head``, and its delimiter."""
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

        def lines() -> Iterator[str]:
            with src.open() as handle:
                for offset, piece, cut in _pieces(handle, "\n".encode(encoding), LINE_MAX):
                    if cut:
                        notes.append(ParseIssue("long_line", f"off:{offset}", severity="info"))
                    pending.append((offset, piece))
                    if len(pending) > ROW_LINES_MAX:  # a quote that never closes: the row is kept as text
                        raise csv.Error(f"a row of more than {ROW_LINES_MAX} lines")
                    body = piece[len(bom):] if offset == 0 and piece.startswith(bom) else piece
                    text, how = _decode(body, encoding)
                    if how:
                        notes.append(ParseIssue(how, f"off:{offset}", severity="info"))
                    yield text

        reader = csv.reader(lines(), delimiter=delimiter, strict=True)  # strict: an open quote at the end raises
        header: list[str] | None = None
        while True:
            try:
                values = next(reader)
            except StopIteration:
                break
            except csv.Error as exc:  # an unterminated quote at the end of the file
                yield ParseIssue("bad_row", f"off:{pending[0][0]}" if pending else "", sample=str(exc)[:200])
                values = None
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
                header = _unique([name.strip().lstrip("\ufeff") for name in values])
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
