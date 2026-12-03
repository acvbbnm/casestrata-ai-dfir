"""Tool output and CSV (design spec 5.10, 6.1, Phase B bundle B9): Hayabusa, Plaso and Eric Zimmerman's
tools are read as tool_output, their times are external_tool at best and their log units stay apart
from what was observed; a CSV nobody claims is kept row by row."""
import hashlib
import io

import pytest

from casestrata.core import frames, normalize, worker
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.frames import Request
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry
from casestrata.core.parsers.csvfile import CsvParser, dialect
from casestrata.core.store import casedir
import b9_samples as s


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parsed(parser, data: bytes, name: str) -> list:
    return list(parser.parse(src(data), ParseContext(f"root:x/{name}", name)))


def records(found: list) -> list[RawRecord]:
    return [f for f in found if isinstance(f, RawRecord)]


def issues(found: list) -> list[tuple]:
    return [(i.reason, i.severity, i.lost) for i in found if isinstance(i, ParseIssue)]


@pytest.mark.parametrize(("data", "name", "parser", "origin"), [
    (s.HAYABUSA_CSV, "timeline.csv", "hayabusa_csv", "tool_output"),
    (s.HAYABUSA_JSON, "timeline.jsonl", "hayabusa_json", "tool_output"),
    (s.PLASO_CSV, "supertimeline.csv", "plaso_csv", "tool_output"),
    (s.PLASO_JSON, "supertimeline.jsonl", "plaso_json", "tool_output"),
    (s.EVTXECMD, "20261121_EvtxECmd_Output.csv", "ezt_csv", "tool_output"),
    (s.PECMD, "PECmd_Output.csv", "ezt_csv", "tool_output"),
    (s.SRUM, "SrumECmd_NetworkUsages_Output.csv", "ezt_csv", "tool_output"),
    (s.PLAIN_CSV, "users.csv", "csv", "original"),
    (s.PLAIN_CSV, "users.txt", "text", "original"),  # a CSV is told by its name too
])
def test_each_output_is_claimed_by_its_parser_with_its_origin(data, name, parser, origin):
    found = registry.choose(data[:4096], name).parser
    assert (found.name, found.origin) == (parser, origin)


def test_a_csv_row_is_its_bytes_even_across_lines_and_short_rows_are_said():
    found = parsed(CsvParser(), s.PLAIN_CSV, "users.csv")
    rows = records(found)
    assert [(r.record_ref, r.fields) for r in rows] == [
        ("off:13", {"user": "alice", "ip": "203.0.113.7", "when": "yesterday"}),
        ("off:41", {"user": "bob", "ip": "10.0.0.5", "when": "two\nlines"}),
        ("off:71", {"user": "short", "ip": None, "when": None})]
    assert rows[1].raw == b'bob,"10.0.0.5","two\nlines"\n'
    assert issues(found) == [("short_row", "info", 0)]


def test_a_csv_row_with_more_values_keeps_them_and_a_bom_and_cp949_are_read():
    data = "﻿a,b\n1,2,3\n".encode("utf-8") + "가,나\n".encode("cp949")
    found = parsed(CsvParser(), data, "x.csv")
    assert [r.fields for r in records(found)] == [{"a": "1", "b": "2", "_extra": ["3"]}, {"a": "가", "b": "나"}]
    assert ("decoded_as:cp949", "info", 0) in issues(found)


def test_an_unterminated_quote_at_the_end_is_kept_as_text():
    found = parsed(CsvParser(), b'a,b\n1,"open\n', "x.csv")
    assert [r.fields for r in records(found)] == [{"text": '1,"open'}]
    assert [i[0] for i in issues(found)] == ["bad_row"]


@pytest.mark.parametrize(("lines", "delimiter"), [
    (["a,b,c", "1,2,3"], ","), (["a\tb", "1\t2"], "\t"), (["a;b", "1;2"], ";"), (["one column", "x"], None),
    (["a,b", "1,2,3", "x,y"], ","),          # a row longer than the header is a row (patch 4: it was no table)
    (["a,b", "plain", "text"], None),
])
def test_the_delimiter_is_the_one_the_first_lines_agree_on(lines, delimiter):
    assert dialect(lines) == delimiter


def served(data: bytes, name: str) -> list[RawRecord]:
    parser = registry.choose(data[:4096], name).parser
    out = io.BytesIO()
    worker.serve(Request(parser.name, f"root:x/{name}", hashlib.sha256(data).digest(), len(data), None,
                         origin=parser.origin, artifact=parser.artifacts[0],
                         norm_hash=normalize.default().norm_hash.hex()), src(data), out)
    return [f for f in frames.read(io.BytesIO(out.getvalue())) if isinstance(f, RawRecord)]


@pytest.mark.parametrize(("data", "name", "ts_us"), [
    (s.HAYABUSA_CSV, "h.csv", 1_795_251_601_123_000),   # 18:00:01.123 +09:00
    (s.PLASO_CSV, "p.csv", 1_795_251_601_123_456),
    (s.PLASO_JSON, "p.jsonl", 1_795_251_601_123_456),
    (s.EVTXECMD, "e.csv", 1_795_251_601_123_456),       # no zone written: UTC by the tool's documentation
])
def test_a_tool_output_time_is_external_tool_and_assumed_whatever_it_writes(data, name, ts_us):
    t = served(data, name)[0].norm.times[0]
    assert (t.ts_us, t.tz_basis, t.tz_conf) == (ts_us, "external_tool", "assumed")


def test_hayabusa_json_details_become_text_beside_the_object():
    (record,) = served(s.HAYABUSA_JSON, "h.jsonl")
    assert record.fields["Details"] == {"ScriptBlock": "IEX (New-Object Net.WebClient)"}
    assert record.norm.attrs["message"] == "ScriptBlock: IEX (New-Object Net.WebClient)"


def test_the_engine_keeps_tool_output_in_units_of_its_own(tmp_path):
    from test_core_engine import ingest, query
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "hayabusa.csv").write_bytes(s.HAYABUSA_CSV)
    (tmp_path / "ev" / "EvtxECmd_Output.csv").write_bytes(s.EVTXECMD)
    (tmp_path / "ev" / "notes.csv").write_bytes(s.PLAIN_CSV)
    assert ingest(case, tmp_path / "ev").state == "finished"
    assert sorted(query(case, "SELECT lineage, parser, origin, fidelity, state FROM streams")) == [
        ("root:kape/EvtxECmd_Output.csv", "ezt_csv", "tool_output", "structured", "completed"),
        ("root:kape/hayabusa.csv", "hayabusa_csv", "tool_output", "structured", "completed"),
        ("root:kape/notes.csv", "csv", "original", "raw_only", "completed")]
    units = query(case, "SELECT DISTINCT u.artifact, u.scope, u.coverage_basis FROM log_units u "
                        "JOIN unit_streams us USING (unit_id) ORDER BY u.artifact")
    assert units == [("csv", "live", "observed"), ("ezt", "tool", "none"), ("hayabusa", "tool", "none")]
    bases = query(case, "SELECT DISTINCT e.tz_basis, e.tz_conf FROM events e JOIN streams s USING (stream_id) "
                        "WHERE s.origin = 'tool_output'")
    assert bases == [("external_tool", "assumed")]
