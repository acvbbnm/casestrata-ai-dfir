"""The EVTX parser (design spec 6.1) and what the package's rules make of a real log."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import types
import warnings

import orjson
import pytest

from casestrata.core import normalize, timeliner
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry
from casestrata.core.parsers.windows_evtx import MAGIC, EvtxParser, _fold

CTX = ParseContext("root:kape/Logs/Application.evtx", "Application.evtx")


def source(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


# ---------------------------------------------------------------- choosing and folding

def test_the_evtx_parser_claims_files_that_start_with_its_magic():
    assert EvtxParser().sniff(MAGIC + bytes(100), "x.bin") == 0.95
    assert EvtxParser().sniff(b"ElfChnk\x00", "Security.evtx") == 0.0
    choice = registry.choose(MAGIC + bytes(4088), "Security.evtx")
    assert choice.parser.name == "evtx" and choice.artifact == "evtx"
    assert registry.choose(b"plain text\n", "Security.evtx").parser.name == "text"


def test_attributes_are_folded_into_their_element():
    event = {"Event": {"#attributes": {"xmlns": "x"}, "System": {
        "Provider": {"#attributes": {"Name": "P"}},
        "EventID": {"#attributes": {"Qualifiers": 16384}, "#text": 7036},
        "TimeCreated": {"#attributes": {"SystemTime": "2026-11-21T09:00:01.1234567Z"}},
        "Execution": {"#attributes": {"ProcessID": 4}, "Note": "n"}}, "EventData": {"A": "1", "B": None}}}
    assert _fold(event) == {"Event": {"xmlns": "x", "System": {
        "Provider": {"Name": "P"}, "EventID": 7036, "EventID_attributes": {"Qualifiers": 16384},
        "TimeCreated": {"SystemTime": "2026-11-21T09:00:01.1234567Z"}, "Execution": {"ProcessID": 4, "Note": "n"}},
        "EventData": {"A": "1", "B": None}}}


# ---------------------------------------------------------------- what the parser does with what the wheel gives

class FakeWheel:
    """Stands in for the evtx wheel: records and warnings in the order given."""

    def __init__(self, items, chunks=()):
        self.items, self._chunks = items, chunks

    def module(self):
        wheel = self

        class Parser:
            def __init__(self, handle, **options):
                assert options["skip_errors"] and options["recover_records"]

            def chunks(self):
                yield from wheel._chunks

            def records_json(self):
                for item in wheel.items:
                    if isinstance(item, Warning):
                        warnings.warn(item)
                    else:
                        yield item
        return types.SimpleNamespace(PyEvtxParser=Parser)


def chunk(number, header=True, events=True):
    return types.SimpleNamespace(number=number, header_checksum_valid=header, events_checksum_valid=events)


def record(record_id, recovered=False, data=None):
    data = data if data is not None else orjson.dumps(
        {"Event": {"System": {"EventRecordID": record_id}, "EventData": {"Data": ["a", "b"]}}}).decode()
    return {"event_record_id": record_id, "timestamp": "t", "recovered": recovered, "data": data}


def parsed(monkeypatch, items, chunks=()):
    monkeypatch.setitem(sys.modules, "evtx", FakeWheel(items, chunks).module())
    return list(EvtxParser().parse(source(MAGIC), CTX))


def test_records_get_their_place_and_unnamed_data_their_numbers(monkeypatch):
    found = parsed(monkeypatch, [record(5), record(6)])
    assert [r.record_ref for r in found] == ["rec:5", "rec:6"]
    assert found[0].fields == {"Event": {"System": {"EventRecordID": 5}, "EventData": {"Data_0": "a", "Data_1": "b"}}}
    assert orjson.loads(found[0].raw) == orjson.loads(record(5)["data"])


def test_a_record_id_seen_before_gets_a_place_of_its_own(monkeypatch):
    found = parsed(monkeypatch, [record(5), record(5), record(6), record(5, recovered=True)])
    refs = [r.record_ref for r in found if isinstance(r, RawRecord)]
    assert refs == ["rec:5", "rec:5:1", "rec:6", "rec:5:2"]
    assert found[-1].fields["Recovered"] is True
    assert ParseIssue("recovered_records", "rec:5:2", "recovery", "info") in found


def test_damage_is_said_and_counted(monkeypatch):
    found = parsed(monkeypatch, [record(1), RuntimeWarning("bad record at 0x1200"), record(3),
                                 record(4, data="{not json"), record(5, data="[1, 2]")],
                   chunks=[chunk(0), chunk(1, events=False)])
    issues = [f for f in found if isinstance(f, ParseIssue)]
    assert issues[0] == ParseIssue("chunk_checksum", "chunk:1", "extraction", "degraded")
    assert (issues[1].reason, issues[1].lost, issues[1].sample) == ("record_unreadable", 1, "bad record at 0x1200")
    # a record kept without its fields was not read as an event: it is counted lost too (2026-12-01)
    assert ParseIssue("record_unreadable", "rec:4", "extraction", "degraded", lost=1) in issues
    kept = {r.record_ref: r.fields for r in found if isinstance(r, RawRecord)}
    assert kept["rec:4"] == {} and kept["rec:5"] == {"value": [1, 2]}
    assert sum(i.lost for i in issues) == 2


def test_a_record_nested_too_deep_is_kept_raw(monkeypatch):
    deep = "x"
    for _ in range(230):  # deeper than the parser folds (200), not deeper than orjson writes (254)
        deep = {"a": deep}
    found = parsed(monkeypatch, [record(1, data=orjson.dumps({"Event": deep}).decode())])
    assert ParseIssue("too_deep", "rec:1", "extraction", "degraded", lost=1) in found
    assert found[-1].fields == {} and found[-1].raw


# ---------------------------------------------------------------- a real log

@pytest.fixture(scope="module")
def real_log(tmp_path_factory):
    if os.name != "nt" or shutil.which("wevtutil") is None:
        pytest.skip("needs wevtutil to export a log")
    path = tmp_path_factory.mktemp("evtx") / "Application.evtx"
    done = subprocess.run(["wevtutil", "epl", "Application", str(path), "/q:*[System[(EventRecordID<=50)]]"],
                          capture_output=True, timeout=60)
    if done.returncode != 0 or not path.is_file():
        pytest.skip("the Application log could not be exported")
    return path.read_bytes()


def test_a_real_log_is_read_and_normalized(real_log):
    found = list(EvtxParser().parse(source(real_log), CTX))
    records = [r for r in found if isinstance(r, RawRecord)]
    assert records and len({r.record_ref for r in records}) == len(records)
    rules = normalize.default()
    for r in records:
        n = rules.apply(r.fields, "evtx")
        assert n.channel == "Application" and n.event_code is not None and n.host
        (time,) = n.times
        value = timeliner.resolve(time.raw, fmt=time.format)
        assert (value.tz_basis, value.tz_conf) == ("utc_by_format", "exact")
