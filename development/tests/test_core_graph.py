"""The relationship graph is derived from the events (Phase E, E11)."""
from contextlib import closing

import pytest

from casestrata.core import connect
from casestrata.core.ingest import graph
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, rec


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([
        rec("a", at=T0, host="WS01", columns={"event_code": "4624", "outcome": "success", "target_account": "Kim",
                                              "src_ip": "203.0.113.7"}),
        rec("b", at=T0 + SECOND, host="WS01", columns={"event_code": "4624", "outcome": "success",
                                                       "target_account": "kim"}),
        rec("c", at=T0 + 2 * SECOND, host="WS01", columns={"event_code": "4625", "outcome": "failure",
                                                           "target_account": "root"}),
        rec("d", at=T0 + 3 * SECOND, host="WEB01", lane="process",
            columns={"event_code": "4688", "event_type": "process_start", "process_name": "xmrig.exe"}),
        rec("e", at=T0 + 4 * SECOND, host="WEB01", lane="network",
            columns={"event_code": "3", "src_ip": "10.0.0.9", "dst_ip": "198.51.100.9"}),
        rec("f", at=T0 + 5 * SECOND, host="WS01", lane="auth",
            columns={"event_code": "4634", "target_account": "lee"}),                 # a logoff
        rec("g", at=T0 + 6 * SECOND, host="WS01", lane="auth",
            columns={"event_code": "4648", "target_account": "admin", "domain": "FS01"}),
    ])
    # a ShimCache entry names a program that was on the machine, not one that ran there: no exec line
    made.stream([rec("s", at=T0 + 3 * SECOND, host="WEB01", lane="process", artifact="registry", channel="",
                     columns={"event_code": "shimcache", "event_type": "file_listed_in_shimcache",
                              "process_name": "mimikatz.exe"})], artifact="registry")
    yield made
    made.close()


def test_every_line_has_its_events_and_a_second_run_gives_the_same_graph(case):
    first = graph.derive(case.conn)
    snapshot = case.conn.execute("select n1.kind||':'||n1.key, n2.kind||':'||n2.key, type, event_count, "
                                 "first_us, last_us from edges e join nodes n1 on n1.node_id = e.src "
                                 "join nodes n2 on n2.node_id = e.dst order by 1, 2, 3").fetchall()
    assert ("account:kim", "host:ws01", "logon", 2, T0, T0 + SECOND) in snapshot
    assert ("ip:203.0.113.7", "host:ws01", "logon_from", 1, T0, T0) in snapshot
    assert ("host:web01", "process:xmrig.exe", "exec", 1, T0 + 3 * SECOND, T0 + 3 * SECOND) in snapshot
    assert not any(row[1] == "process:mimikatz.exe" for row in snapshot)
    assert ("ip:10.0.0.9", "ip:198.51.100.9", "flow", 1, T0 + 4 * SECOND, T0 + 4 * SECOND) in snapshot
    assert not any(row[0] in ("account:root", "account:lee", "account:admin") for row in snapshot)  # not logons here
    assert ("host:ws01", "host:fs01", "explicit_credentials", 1, T0 + 6 * SECOND, T0 + 6 * SECOND) in snapshot
    assert case.conn.execute("select count(*) from edges e where not exists "
                             "(select 1 from edge_events x where x.edge_id = e.edge_id)").fetchone()[0] == 0
    second = graph.derive(case.conn)
    again = case.conn.execute("select n1.kind||':'||n1.key, n2.kind||':'||n2.key, type, event_count, "
                              "first_us, last_us from edges e join nodes n1 on n1.node_id = e.src "
                              "join nodes n2 on n2.node_id = e.dst order by 1, 2, 3").fetchall()
    assert again == snapshot and first["edges"] == second["edges"]
    with closing(connect.open_evidence(case.dir, "viewer")) as ev:
        near = store_query.graph_near(ev, "account", "KIM")["lines"]
    assert near[0]["to"] == "host:WS01" and near[0]["events"] == 2 and near[0]["cite"].startswith("ev:")
