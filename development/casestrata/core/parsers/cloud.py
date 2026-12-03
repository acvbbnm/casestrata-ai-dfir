"""AWS CloudTrail logs, in pure Python (docs/spec/05_DESIGN_SPEC.md 6.1).

A CloudTrail log file is one JSON document, ``{"Records": [event, ...]}``; an export may also hold one
event object per line. A document is read a piece at a time and its events taken one by one, never
whole: a few MiB is what CloudTrail writes, but a merged export (flaws.cloud's, 200 MB a file) holds
far more than a worker's memory would. Each event is a record: ``record_ref`` is ``rec:<n>``, its place in the file,
and the raw record is the event's JSON as it was written (re-serialized; the document gives no
per-event bytes). The fields are the event as it is.

    not_cloudtrail     degraded, lost 1: the document is not JSON (the whole events before where it
                       breaks are still read), or has no Records list
    not_an_event       degraded, lost 1: an item of Records that is not an object
    unparsed_line      degraded: a line of a line-per-event export that is no event; kept as ``text``
    duplicate_event    info: an event that is in the file a second time (the same ``eventID``, the same
                       fields) was passed over; counted, nothing is lost
    duplicate_window   info, once a file: the file holds more events than the IDs remembered
                       (``SEEN_MAX``), so a copy further behind its first than that was not looked for

Copies are told within one file, and within the last ``SEEN_MAX`` events of it (patch 4 states the
policy; docs/PATCHES.md). CloudTrail delivers a copy in the same file or the next few minutes' file, and
a merged export in order of time puts it beside its first: that is what the window is for. An event
that two files of a case both hold (overlapping exports of one trail, the same file collected twice
under two names) is two records, one of each file: a file is evidence as it was collected, and which
file's record is "the" event is not the parser's to say. Whether a case holds such copies is asked of
the store (the events of one ``eventID``); taking them out at ingest would need the IDs of the whole
case kept (a table of (account, ``eventID``)), which is a change of the schema that was not made.
"""
from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.lines import head_lines

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

WHITE = " \t\r\n"   # what may stand between the parts of a JSON document
READ = 2**20         # bytes read at a time: a document of any size is read event by event
SEEN_MAX = 50_000    # the event IDs remembered to tell a copy (some 12 MB)
EVENT_MAX = 64 * 2**20   # one event (or one line) no larger: past it, the rest is not read
HEAD = 64 * 1024     # what is looked at to tell a document from lines (more than sniff's head: leading space)
_DOCUMENT = re.compile(rb'\s*\{\s*"Records"\s*:')


class CloudTrailParser:
    name = "cloudtrail"
    version = "2"       # 2: a copy of an event (the same eventID again) is one issue, not a second event
    artifacts = ("cloudtrail",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if _DOCUMENT.match(head) and (b'"eventSource"' in head or b'"eventVersion"' in head or len(head) < 64):
            return 0.9
        lines = head_lines(head, 2)
        if lines and lines[0].startswith("{") and '"eventSource"' in lines[0] and '"eventName"' in lines[0]:
            return 0.8
        return 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields of a record again: its raw record is their JSON (renormalize)."""
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            head = handle.read(HEAD)
            handle.seek(0)
            yield from _once(_records(handle) if _DOCUMENT.match(head) else self._lines(handle))

    @staticmethod
    def _lines(handle: Any) -> Iterator[RawRecord | ParseIssue]:
        offset = 0
        for piece, skipped in _pieces(handle):
            ref = f"off:{offset}"
            offset += skipped or len(piece)
            if skipped:   # a line too long: passed over, and the next one read
                yield ParseIssue("not_an_event", ref, lost=1, sample=f"a line longer than {EVENT_MAX} bytes")
                continue
            if not piece.strip():
                continue
            try:
                event = orjson.loads(piece)
            except orjson.JSONDecodeError:
                event = None
            if not isinstance(event, dict) or "eventName" not in event:
                # Kept as the line it is, like any line a parser cannot read (6.1)
                yield ParseIssue("unparsed_line", ref, severity="degraded", sample=piece[:120].decode("utf-8", "replace"))
                yield RawRecord(ref, {"text": piece.decode("utf-8", "replace").rstrip("\r\n")}, piece)
                continue
            yield RawRecord(ref, event, piece)


def _once(found: Iterator[RawRecord | ParseIssue]) -> Iterator[RawRecord | ParseIssue]:
    """The records of a file, each event once. CloudTrail delivers at least once: a file can hold an event
    two times, under one ``eventID`` (AWS CloudTrail User Guide, CloudTrail record contents: the ID is what
    a duplicate is told by). A record whose ``eventID`` was given before in this file, with the same
    fields, is passed over and counted (``duplicate_event``); the file itself keeps every byte. The same
    ID on other fields is no copy and is kept.

    The IDs of the last ``SEEN_MAX`` events are remembered, not of a whole file of any size: a copy comes
    close behind its first (in the file of the alpha test, the very next record). A file of more events
    than that says so once, at the record where the first ID was let go (``duplicate_window``): from
    there on a copy further behind its first than ``SEEN_MAX`` events is kept as an event of its own."""
    seen: OrderedDict[str, bytes] = OrderedDict()
    full = False
    for record in found:
        event_id = record.fields.get("eventID") if isinstance(record, RawRecord) else None
        if isinstance(event_id, str) and event_id:
            try:
                mark = hashlib.blake2b(orjson.dumps(record.fields, option=orjson.OPT_SORT_KEYS), digest_size=16).digest()
            except TypeError:           # fields orjson does not write again: told from nothing, kept
                mark = None
            first = seen.get(event_id)
            if mark is not None and first == mark:
                yield ParseIssue("duplicate_event", record.record_ref, severity="info", sample=event_id[:64])
                continue
            if first is None and mark is not None:
                seen[event_id] = mark
                if len(seen) > SEEN_MAX:
                    seen.popitem(last=False)
                    if not full:
                        full = True
                        yield ParseIssue("duplicate_window", record.record_ref, severity="info",
                                         sample=f"copies are told within the last {SEEN_MAX} events")
        yield record


def _pieces(handle: Any) -> Iterator[tuple[bytes, int]]:
    """(line, 0) for the lines of a file as ``bytes.splitlines`` cuts them (a CR alone ends a line too),
    each at most EVENT_MAX bytes; (b"", its size) for a longer one, passed over to its end."""
    while chunk := handle.readline(EVENT_MAX + 1):
        if len(chunk) > EVENT_MAX and not chunk.endswith(b"\n"):
            skipped = len(chunk)
            while rest := handle.readline(READ):
                skipped += len(rest)
                if rest.endswith(b"\n"):
                    break
            yield b"", skipped
            continue
        for line in chunk.splitlines(keepends=True):
            yield line, 0


def _records(handle: Any) -> Iterator[RawRecord | ParseIssue]:
    """The events of a ``{"Records": [...]}`` document, one at a time: the text is decoded as it is read
    and each event parsed as soon as it is whole. A document cut short keeps the whole events before
    the cut, with one issue for the rest; a Records that is not a list is one issue."""
    import codecs
    import json

    def whole(text: str) -> int | float:
        # an integer past 64 bits is a float, as a document read whole with orjson had it: orjson writes
        # only 64-bit integers, and one such event must not take its stream with it
        if len(text) > 4000:   # past what int() reads; a float of it is an infinity
            return float(text)
        value = int(text)
        return value if -2**63 <= value < 2**64 else float(text)

    decoder = json.JSONDecoder(parse_int=whole)
    text_of = codecs.getincrementaldecoder("utf-8")("replace")
    buffer, at, done = "", 0, False

    def more() -> bool:
        nonlocal buffer, at, done
        if done:
            return False
        piece = handle.read(READ)
        done = not piece
        buffer = buffer[at:] + text_of.decode(piece, final=done)
        at = 0
        return True

    while '"Records"' not in buffer and more():
        pass
    start = buffer.find('"Records"')
    at = start + len('"Records"')
    while True:   # past the colon to what Records is
        while at < len(buffer) and buffer[at] in WHITE + ":":
            at += 1
        if at < len(buffer) or not more():
            break
    if start < 0 or at >= len(buffer) or buffer[at] != "[":
        yield ParseIssue("not_cloudtrail", "rec:0", lost=1, sample="no Records list")
        return
    at += 1
    n = 0
    while True:
        while at < len(buffer) and buffer[at] in WHITE + ",":
            at += 1
        if at >= len(buffer):
            if more():
                continue
            yield ParseIssue("not_cloudtrail", f"rec:{n}", lost=1, sample="the document ends before its Records list does")
            return
        if buffer[at] == "]":
            return
        try:
            event, end = decoder.raw_decode(buffer, at)
        except RecursionError:   # nested past what a parser can follow: no event, and nothing after it is
            yield ParseIssue("not_cloudtrail", f"rec:{n}", lost=1, sample="nested too deep")
            return
        except ValueError as exc:
            # Not read to its end yet, or broken: the two look alike (an unterminated string is said at
            # its start), so an event is read on up to its ceiling and no further, never the whole file.
            if len(buffer) - at <= EVENT_MAX and more():
                continue
            yield ParseIssue("not_cloudtrail", f"rec:{n}", lost=1, sample=str(exc)[:200])
            return
        if not done and not isinstance(event, (dict, list, str)) and len(buffer) - end < 64:
            more()   # a bare number near the end of what was read ("1." cut there) may go on in the next piece
            continue
        if isinstance(event, dict):
            try:
                kept = orjson.dumps(event)
            except TypeError as exc:   # a lone surrogate escape (a \ud800 alone): this event only is lost
                yield ParseIssue("not_an_event", f"rec:{n}", lost=1, sample=str(exc)[:120])
            else:
                yield RawRecord(f"rec:{n}", event, kept)
        else:
            yield ParseIssue("not_an_event", f"rec:{n}", lost=1, sample=str(event)[:120])
        n += 1
        at = end
        if at > READ:   # what was given out is dropped
            buffer, at = buffer[at:], 0
