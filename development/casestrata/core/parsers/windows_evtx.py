"""Windows event logs (.evtx), read with the ``evtx`` wheel (docs/spec/05_DESIGN_SPEC.md 6.1).

A record is handed out as the JSON the wheel renders, with the attributes of an element folded into
it so that a mapping names ``Event.System.TimeCreated.SystemTime``:

    {"#attributes": A}                    -> A
    {"#attributes": A, children...}       -> {**A, **children}
    {"#attributes": A, "#text": T} as X   -> X: T, X_attributes: A   (EventID and its Qualifiers)

and the unnamed ``Data`` items of ``EventData`` as ``Data_0``, ``Data_1``, ... (named ones are keys
already). Message strings are not rendered: there are no message DLLs here.

What is kept as the raw record is that JSON (UTF-8): the wheel does not hand out the binary record.
``record_ref`` is ``rec:<EventRecordID>``; a record ID seen before in the stream (a log that wrapped,
a recovered record) gets ``:<n>`` after it, so that no two records share a place.

Damage is said, not stepped around in silence:

    record_unreadable   a record or chunk the wheel could not parse, or a record whose JSON could not be
                        read (lost 1 each, degraded; the latter is kept with its raw text and no fields)
    chunk_checksum      a chunk whose CRC32 does not match (degraded; its records are still read)
    recovered_records   records read back from unallocated chunk space (recovery, info)
    too_deep            a record nested too deep to fold; kept with its raw JSON only (degraded)
"""
from __future__ import annotations

import warnings
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

MAGIC = b"ElfFile\x00"
DEPTH_MAX = 200


def _fold(node: Any, depth: int = 0) -> Any:
    if depth > DEPTH_MAX:
        raise RecursionError("too deep")
    if isinstance(node, list):
        return [_fold(item, depth + 1) for item in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    attrs = node.get("#attributes")
    if isinstance(attrs, dict):
        out.update(attrs)
    for key, value in node.items():
        if key == "#attributes":
            continue
        if isinstance(value, dict) and set(value) == {"#attributes", "#text"}:
            out[key] = _fold(value["#text"], depth + 1)
            out[f"{key}_attributes"] = _fold(value["#attributes"], depth + 1)
        else:
            out[key] = _fold(value, depth + 1)
    return out


def _data_items(event: Any) -> None:
    """Unnamed ``Data`` of EventData as ``Data_<n>``."""
    data = event.get("EventData") if isinstance(event, dict) else None
    if not isinstance(data, dict) or "Data" not in data:
        return
    items = data.pop("Data")
    if isinstance(items, dict) and "#text" in items:
        items = items["#text"]
    for n, item in enumerate(items if isinstance(items, list) else [items]):
        data.setdefault(f"Data_{n}", item)


class EvtxParser:
    name = "evtx"
    version = "1"
    artifacts = ("evtx",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.95 if head.startswith(MAGIC) else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        import evtx  # the wheel; imported here so that sniffing in the engine does not load it

        with src.open() as handle:
            parser = evtx.PyEvtxParser(handle, number_of_threads=1, indent=False, skip_errors=True,
                                       recover_records=True)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", RuntimeWarning)
                for chunk in parser.chunks():
                    if not (chunk.header_checksum_valid and chunk.events_checksum_valid):
                        yield ParseIssue("chunk_checksum", f"chunk:{chunk.number}", "extraction", "degraded")
                # A chunk the wheel cannot read warns here and again when its records are read below:
                # it is counted there, once.
                caught.clear()
            handle.seek(0)
            parser = evtx.PyEvtxParser(handle, number_of_threads=1, indent=False, skip_errors=True,
                                       recover_records=True)
            seen: dict[int, int] = {}
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", RuntimeWarning)
                for record in parser.records_json():
                    yield from self._issues(caught)
                    yield from self._record(record, seen)
                yield from self._issues(caught)

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields of a record again, from the JSON kept as its raw record (renormalize)."""
        try:
            fields = _fold(orjson.loads(raw))
        except (RecursionError, orjson.JSONDecodeError):
            return None
        if isinstance(fields, dict):
            _data_items(fields.get("Event"))
        return fields if isinstance(fields, dict) else None

    @staticmethod
    def _issues(caught: list[warnings.WarningMessage]) -> Iterator[ParseIssue]:
        while caught:
            message = caught.pop(0)
            if issubclass(message.category, RuntimeWarning):
                yield ParseIssue("record_unreadable", "", "extraction", "degraded", lost=1,
                                 sample=str(message.message)[:200])

    @staticmethod
    def _record(record: dict[str, Any], seen: dict[int, int]) -> Iterator[RawRecord | ParseIssue]:
        record_id = record.get("event_record_id")
        text = record.get("data") or ""
        recovered = bool(record.get("recovered"))
        n = seen.get(record_id, 0)
        seen[record_id] = n + 1
        ref = f"rec:{record_id}" if n == 0 else f"rec:{record_id}:{n}"
        if recovered:
            yield ParseIssue("recovered_records", ref, "recovery", "info")
        try:
            fields = _fold(orjson.loads(text))
            _data_items(fields.get("Event") if isinstance(fields, dict) else None)
        # A record whose fields could not be read is kept (its raw text can be searched and cited) but
        # it is no event of its kind: counted lost, so that the stream is partial and nothing is said
        # to be absent from a log one of whose records was not read.
        except RecursionError:
            yield ParseIssue("too_deep", ref, "extraction", "degraded", lost=1)
            fields = {}
        except orjson.JSONDecodeError:
            yield ParseIssue("record_unreadable", ref, "extraction", "degraded", lost=1)
            fields = {}
        if not isinstance(fields, dict):
            fields = {"value": fields}
        if recovered:
            fields["Recovered"] = True
        yield RawRecord(ref, fields, text.encode("utf-8"))
