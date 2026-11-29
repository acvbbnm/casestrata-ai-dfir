"""What the review at the end of Phase F found, each kept from coming back (the parser, loading and
absence findings have their tests beside the code they are about: test_core_f16_use, test_core_f18_images,
test_core_registry_artifacts, test_core_scope)."""
import pytest

from casestrata.core import normalize
from casestrata.core.analysis import corroboration, triage
from casestrata.core.normalize import artifacts
from casestrata.core.store.query import select_events
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND

NORM = normalize.default()


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def test_an_export_profile_read_at_its_content_hash_is_interpreted():
    entry = next(e for e in artifacts.load().entries if "export:mde_process" in e.readers)
    assert entry.reads("export:mde_process", "3f2a9c1b7d4e5a60")       # the profile's version is its hash
    assert not entry.reads("export:mde_process", None)
    assert not entry.reads("export:other", "3f2a9c1b7d4e5a60")


def test_a_connection_of_the_program_is_more_than_presence(case):
    case.stream([rec("f", at=T0, artifact="prefetch", channel="", lane="process",
                     columns={"event_type": "process_executed", "process_name": "evil.exe"})], artifact="prefetch")
    case.stream([rec("n", at=T0 + MINUTE, channel="Microsoft-Windows-Sysmon/Operational", lane="network",
                     columns={"event_code": "3", "event_type": "network_connect", "process_name": "evil.exe"})])
    with reader(case) as conn:
        cite = next(r["cite"] for r in select_events(conn, {"artifacts": ["prefetch"]}).rows)
        found = corroboration.corroborate(conn, cite)
    assert "presence_only" not in {n["code"] for n in found.notes}


def test_a_pinned_sample_does_not_make_a_count_a_finding_the_analyst_checked(case):
    case.stream([rec(f"p{i}", at=T0 + i * SECOND, artifact="prefetch", channel="", lane="process", summary="ran",
                     columns={"event_type": "process_executed", "process_name": f"tool{i}.exe"}) for i in range(40)],
                artifact="prefetch")
    with reader(case) as conn:
        cites = [r["cite"] for r in select_events(conn, {"artifacts": ["prefetch"]}).rows]
        found = triage.brief(conn, pins=cites[:1])
    summaries = [f for f in found.items if f.kind.startswith("summary:")]
    assert summaries and all(f.tier != "analyst_verified" for f in summaries)


def test_a_zero_chromium_or_filetime_time_is_no_time_and_no_error():
    record = {"kind": "download", "url": "https://x.example/a.exe", "target": "C:\\a.exe", "start_time": 13300000000000000,
              "end_time": 0, "browser": "chrome", "user": "bob"}
    found = NORM.apply(record, "browser")
    assert [(t.field, t.raw) for t in found.times] == [("start_time", 13300000000000000)]   # end_time 0: none
