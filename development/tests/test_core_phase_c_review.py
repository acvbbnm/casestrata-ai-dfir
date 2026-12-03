"""What the Phase C review found, each kept from coming back (the Phase C review)."""
import io
import json
from contextlib import closing, contextmanager

import pytest

from casestrata.core import connect, coverage, expect, frames
from casestrata.core.analysis import lateral, triage
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import candidates, writer
from casestrata.core.mcp_server import Server
from casestrata.core.query import Filter, Position, decode_cursor, encode_cursor
from casestrata.core.query import search as search_mod
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

HOUR = 3600 * SECOND
MINUTE = 60 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


# --- absence and the query layer ------------------------------------------------------------------

def test_two_regions_that_each_cover_half_the_window_cover_none_of_it(case):
    def trail(region, start, hours):
        return [rec(f"{region}{i}", host="123456789012", artifact="cloudtrail", channel=region, lane="cloud",
                    at=start + i * HOUR // 2, columns={"event_code": "DescribeInstances"}) for i in range(hours * 2 + 1)]
    case.stream(trail("us-east-1", T0, 1), artifact="cloudtrail")
    case.stream(trail("us-west-2", T0 + 4 * HOUR, 2), artifact="cloudtrail")
    with reader(case) as conn:
        found = expect.evaluate(conn, "cloudtrail_console_login", {"host": "123456789012", "from_us": T0 + 2 * HOUR,
                                                                    "to_us": T0 + 3 * HOUR})
    assert found.result == "unverifiable"
    assert {(r["code"], r["channel"]) for r in found.reasons} >= {("not_collected", "us-east-1"),
                                                                   ("log_not_retained", "us-west-2")}


def test_a_count_that_did_not_finish_is_never_absent(case, monkeypatch):
    case.stream([rec(f"s{i}", at=T0 + i * HOUR // 2, attrs={"record_id": i + 1}) for i in range(13)])
    real = store_query.count_events

    def unfinished(conn, flt=None, *, budget=None):
        found = real(conn, flt, budget=budget)
        return store_query.Count(None, "unknown", False) if found.total == 0 else found
    monkeypatch.setattr(store_query, "count_events", unfinished)
    with reader(case) as conn:
        found = expect.evaluate(conn, "win_logon_success", {"host": "ws01", "from_us": T0 + 2 * HOUR,
                                                             "to_us": T0 + 3 * HOUR, "account": "mallory"})
    assert found.result == "unverifiable" and "scan_incomplete" in {r["code"] for r in found.reasons}


def test_something_unread_of_another_kind_still_makes_the_case_unknown(case):
    case.stream([rec("1")])
    stream_id = case.pending("later.log")
    case.conn.execute("UPDATE streams SET artifact_guess = 'syslog' WHERE stream_id = ?", (stream_id,))
    with reader(case) as conn:
        assert coverage.measure(conn).completeness == "unknown"


def test_a_substring_folds_beyond_ascii_on_both_sides(case):
    case.stream([rec("1", columns={"event_code": "1", "command_line": "echo ÄRGER"})])
    with reader(case) as conn:
        for needle in ("ÄRGER", "ärger"):
            page = store_query.select_events(conn, {"contains": needle})
            assert page.total == 1, needle


def test_a_phrase_in_a_record_that_is_not_utf8_is_kept_and_not_counted_exactly(case):
    record = frames.Record("off:1", {"m": "관리자 로그인"}, "관리자 로그인".encode("cp949") + b"\xff\xfe\xfa",
                           rec("1").norm)
    case.stream([record])
    with reader(case) as conn:
        page = search_mod.search(conn, '"관리자 로그인"')
    assert len(page.rows) == 1 and not page.says_none


def test_a_slow_phrase_count_still_moves_on(case, monkeypatch):
    case.stream([rec(str(i), at=T0 + i * SECOND, fields={"m": "net user x"}) for i in range(1, 8)])
    clock = [0.0]

    def tick():
        clock[0] += 1.0
        return clock[0]

    @contextmanager
    def never(conn, at):
        yield
    monkeypatch.setattr(store_query.time, "monotonic", tick)
    monkeypatch.setattr(store_query, "_deadline", never)
    with reader(case) as conn:
        cursor, last = None, None
        for _ in range(60):
            last = search_mod.search(conn, '"net user"', cursor=cursor, budget=3.0)
            cursor = last.next_cursor
            if cursor is None:
                break
    assert cursor is None and last.total == 7 and last.total_kind == "exact"


def test_a_cursor_keeps_its_finished_count_and_a_forged_count_is_not_believed():
    key = Filter().sha256()
    made = encode_cursor(key, Position("timed", (1, 2), 5, {"timed": [7, 0, True]}))
    assert decode_cursor(made, key).counted == {"timed": [7, 0, True]}
    import base64
    body = json.loads(base64.urlsafe_b64decode(made + "=" * (-len(made) % 4)))
    body["counted"] = {"timed": [0, 99, True]}
    forged = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    assert decode_cursor(forged, key).counted == {}
    body["counted"] = {"timed": "x"}
    broken = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    with pytest.raises(CaseStrataError) as found:
        decode_cursor(broken, key)
    assert found.value.code == "E_CURSOR_INVALID"


def test_an_attrs_value_is_one_text_not_a_list_narrowed_to_its_first():
    for bad in ({"attrs": {"k": ["a", "b"]}}, {"attrs": {"k": []}}, [1], "x"):
        with pytest.raises(CaseStrataError) as found:
            Filter.of(bad)
        assert found.value.code == "E_INVALID_PARAMS"


# --- analyses and candidates ----------------------------------------------------------------------

def test_a_copy_on_the_same_machine_is_not_a_second_family(case):
    case.rules(("r1", "odd process", "high"))
    case.stream([rec("p", at=T0, lane="process", columns={"event_code": "4688"}, rules=("r1",))])
    case.stream([rec("x", at=T0 + MINUTE, artifact="mde", channel="DeviceProcessEvents", lane="process",
                     derived=True, columns={"event_code": "process"}, rules=("r1",))], artifact="mde",
                root=case.export_root)
    with reader(case) as conn:
        found = [f for f in triage.brief(conn).items if f.kind == "detection"]
    assert found and all(f.tier == "signal" for f in found)


def test_two_lost_chunks_of_one_machine_are_two_candidates(case):
    case.stream([rec("1")], lost=1)
    case.stream([rec("2", channel="System", columns={"event_code": "7036"})], lost=1)
    candidates.refresh(case.conn)
    assert case.conn.execute("SELECT count(*) FROM candidates WHERE kind = 'log_gap'").fetchone()[0] == 2


def test_an_accepted_connection_does_not_make_the_remote_address_the_receivers(case):
    # the event type is the normalizer's (evtx/security_4624.yaml): movement reads logons by it
    case.stream([rec("l", host="srv02", at=T0, columns={"event_code": "4624", "event_type": "logon", "outcome": "success",
                                                         "logon_type": 3, "src_ip": "10.0.0.11",
                                                         "target_account": "CORP\\a"}),
                 rec("c", host="srv02", at=T0 + SECOND, channel="Microsoft-Windows-Sysmon/Operational", lane="network",
                     columns={"event_code": "3", "event_type": "network_connect", "src_ip": "10.0.0.11",
                              "dst_ip": "10.0.0.20", "dst_port": 445}, attrs={"initiated": "false"})])
    with reader(case) as conn:
        hops = {(h.method, h.src, h.dst) for h in lateral.lateral_movement(conn).items}
    assert ("network_logon", "10.0.0.11", "srv02") in hops
    assert not any(src == "srv02" for _, src, _ in hops)


def test_the_same_address_alone_is_a_low_or_medium_link(case):
    ip = "93.184.216.34"
    case.stream([rec("v", host="vpn01", at=T0, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": "bob", "src_ip": ip})], artifact="csv")
    case.stream([rec("t", host="123456789012", at=T0 + 100 * SECOND, artifact="cloudtrail", channel="us-east-1",
                     lane="cloud", columns={"event_code": "ConsoleLogin",
                                            "actor_account": "arn:aws:iam::123456789012:user/carol", "src_ip": ip})],
                artifact="cloudtrail")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn).items
    assert [(p.bridge, p.corroborated_identity) for p in found] == [("shared_ip", False)]
    assert found[0].confidence == "medium" and found[0].basis.startswith("shared_ip_only")


# --- the MCP server -------------------------------------------------------------------------------

@pytest.fixture
def server(case):
    case.stream([rec(str(i), at=T0 + i * SECOND, fields={"m": "x" * 3000}) for i in range(3)])
    with closing(Server(case.dir)) as made:
        made.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        yield made


def call(server, name, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}})
    if "error" in reply:
        return reply["error"], True
    return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]


def test_a_wrong_argument_is_an_error_and_the_session_goes_on(case, server):
    for name, arguments in (("query_events", {"filter": [1]}), ("hybrid_pivot", {"window_minutes": "x"}),
                            ("candidates", {"kinds": "abc"}), ("candidates", {"kinds": ["zzz"]}),
                            ("draft_link", {"chain_uid": {}, "from_step": "a", "to_step": "b",
                                            "basis": "temporal_hypothesis", "rationale": "r"})):
        body, error = call(server, name, **arguments)
        assert error and body.get("code") == "E_INVALID_PARAMS", (name, body)
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": [1]}),
             json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                         "params": {"name": "search", "arguments": {"text": "\ud800 x"}}}),
             json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"})]
    out = io.StringIO()
    server.serve(io.StringIO("\n".join(lines) + "\n"), out)
    assert [json.loads(line)["id"] for line in out.getvalue().splitlines()] == [1, 2, 3]


def test_a_row_too_big_for_the_budget_alone_is_cut_not_dropped(case, server):
    case.rules(*[(f"r{'x' * 300}{i}", "t", "low") for i in range(20)])
    case.stream([rec(f"b{i}", at=T0 + (10 + i) * SECOND, rules=tuple(case.rule_ids)) for i in range(3)])
    seen, cursor = [], None
    for _ in range(20):
        page, _ = call(server, "query_events", max_bytes=4096, **({"cursor": cursor} if cursor else {}))
        seen += [r["cite"] for r in page["rows"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(set(seen)) == 6


def test_a_list_result_goes_on_by_offset_until_it_ends(case, server):
    case.stream([rec(f"h{i}", host=f"host{i:02d}", at=T0 + i * SECOND) for i in range(40)])
    offset, seen = 0, 0
    for _ in range(50):
        body, _ = call(server, "group_counts", by=["host"], max_bytes=4096, offset=offset)
        seen += body["items_returned"]
        assert body["items_returned"] >= 1
        if not body["items_more"]:
            break
        assert body["next_offset"] > offset
        offset = body["next_offset"]
    assert seen == body["items_total"]
    for tool in ("case_overview", "coverage_units", "timeline_lanes"):
        body, _ = call(server, tool, **({"max_bytes": 8192} if tool == "timeline_lanes" else {}))
        assert len(json.dumps(body, ensure_ascii=False).encode()) <= 24 * 1024 + 1024, tool


def test_a_raw_record_is_read_to_its_end_by_offset(server):
    page, _ = call(server, "query_events", limit=1)
    cite, text, offset = page["rows"][0]["cite"], "", 0
    for _ in range(20):
        body, _ = call(server, "get_raw", cite=cite, offset=offset, max_bytes=4096)
        text += body["text"]
        if not body["clipped"]:
            break
        offset = body["next_offset"]
    assert len(text.encode()) == body["size"] and "x" * 3000 in text


def test_the_ais_suggestion_is_kept_in_its_own_slot(server, case):
    call(server, "focus_suggest", payload={"screen": "timeline"})
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert an.execute("SELECT slot, payload FROM focus_state").fetchall() == [("ai", '{"screen": "timeline"}')]
    body, error = call(server, "streams")
    assert not error and body["total"] >= 1
