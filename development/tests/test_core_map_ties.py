"""What a kill chain link of the map rests on (patch 9-2-1): the AI's words for it, and the normalized values the
two events hold alike, compared by the machine: the values that name something (an account, an address, a
name, a path, a process ID), each with the fields it is in on each side and how many records of the case hold
it, the rarest first. Nothing is left out for being common: the count and the case's total are said. A count
the map could not finish says so ("at least", or not yet counted), never a guess."""
from contextlib import closing

from casestrata.core import connect, map as map_mod
from casestrata.core.mcp_server import Server
from query_case import SECOND, T0, Case, reader, rec
from test_core_map import call, cites

TENANT = "0873ee4d-d342-44f2-8961-74c442a2fad2"
SESSION = "637a72b7-3f4e-445b-bb2e-4605eb2a141b"


def built(case):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        data = map_mod.build(ev, an)
    return {p["id"]: p.get("claim") or {} for p in data["points"]}


def linked(case, *titles):
    """A chain of the events of these summaries, each linked to the next."""
    found = cites(case)
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        chain = call(server, "draft_chain", name="c")["chain_uid"]
        steps = [call(server, "draft_step", chain_uid=chain, cite=found[t], title=t, stage="execution")["step_uid"]
                 for t in titles]
        for one, two in zip(steps, steps[1:]):
            call(server, "draft_link", chain_uid=chain, from_step=one, to_step=two, basis="direct_reference",
                 rationale=f"{one} 다음")
    return found


def link_from(claim, found, title):
    (link,) = [l for l in claim[found[title]]["links"] if l["way"] == "next"]
    return link["ties"]


def proc(ref, host, columns, fields, at):
    return rec(ref, at=at, host=host, summary=ref, columns=columns, fields={"ref": ref, **fields})


def test_two_processes_are_tied_by_the_pid_on_their_host_and_by_names_anywhere(tmp_path):
    case = Case(tmp_path)
    case.stream([
        proc("parent", "ws01", {"event_code": "1", "pid": 7524, "process_name": "powershell.exe"},
             {"ProcessId": 7524, "Image": "powershell.exe"}, T0),
        # the Security event writes the process ID in hex: the index finds it under either
        proc("child", "ws01", {"event_code": "4688", "parent_pid": 7524, "parent_name": "powershell.exe"},
             {"ProcessId": "0x1d64", "ParentImage": "powershell.exe"}, T0 + SECOND),
        proc("elsewhere", "ws02", {"event_code": "1", "pid": 7524, "process_name": "powershell.exe"},
             {"ProcessId": 7524, "Image": "powershell.exe"}, T0 + 2 * SECOND),
        proc("noise", "ws01", {"event_code": "1", "pid": 100, "process_name": "cmd.exe"},
             {"ProcessId": 100, "Image": "cmd.exe"}, T0 + 3 * SECOND),
    ])
    found = linked(case, "parent", "child", "elsewhere")
    claim = built(case)

    ties = link_from(claim, found, "parent")
    assert ties["compared"] and ties["total"] == 4 and ties["more"] == 0
    shared = {t["value"]: t for t in ties["shared"]}
    # the process ID: one field on each side, counted on the host only (ws02's 7524 is another process)
    assert (shared["7524"]["field"], shared["7524"]["other_field"]) == ("pid", "parent_pid")
    assert (shared["7524"]["records"], shared["7524"]["whole"]) == (2, True)
    # a name ties on any host: three records hold it
    assert (shared["powershell.exe"]["field"], shared["powershell.exe"]["other_field"]) == ("process_name", "parent_name")
    assert shared["powershell.exe"]["records"] == 3
    assert (shared["ws01"]["field"], shared["ws01"]["records"]) == ("host", 3)
    # the rarest first; what kind of event each is (its code) is not a tie
    assert [t["value"] for t in ties["shared"]][0] == "7524" and "1" not in shared

    # two hosts: the same process ID names two processes, and the host is not shared
    ties = link_from(claim, found, "child")
    assert [(t["value"], t["field"], t["other_field"]) for t in ties["shared"]] == [
        ("powershell.exe", "parent_name", "process_name")]
    # the link is on both of its steps, the way it goes said
    assert [l["way"] for l in claim[found["child"]]["links"]] == ["previous", "next"]
    case.close()


def mail(ref, at, attrs, **fields):
    return rec(ref, at=at, host=TENANT, artifact="m365", channel="Exchange", lane="cloud", summary=ref,
               columns={"event_code": "Set", "actor_account": "a.thulile@example.com"}, attrs=attrs,
               fields={"ref": ref, "OrganizationId": TENANT, "UserId": "a.thulile@example.com", **fields})


def mails(case):
    case.stream([
        mail("bind", T0, {"cloud_session": SESSION}, SessionId=SESSION),
        mail("rule", T0 + SECOND, {"cloud_session": SESSION, "rule_from": "Attacker@Gmail.com"},
             SessionId=SESSION, From="Attacker@Gmail.com"),
        mail("bcc", T0 + 2 * SECOND, {"rule_blind_copy_to": "attacker@gmail.com"}, BlindCopyTo="attacker@gmail.com"),
        mail("other", T0 + 3 * SECOND, {}),
    ], artifact="m365")
    return linked(case, "bind", "rule", "bcc")


def test_attrs_tie_whatever_their_case_and_under_two_names(tmp_path):
    case = Case(tmp_path)
    found = mails(case)
    claim = built(case)
    ties = link_from(claim, found, "bind")
    shared = {t["value"]: t for t in ties["shared"]}
    assert (shared[SESSION]["field"], shared[SESSION]["records"], shared[SESSION]["whole"]) == ("cloud_session", 2, True)
    assert shared["a.thulile@example.com"]["records"] == 4 and shared[TENANT]["records"] == 4

    ties = link_from(claim, found, "rule")
    first = ties["shared"][0]
    # the rule's sender and the BCC's address, written in another case: one address, the rarest value
    assert (first["field"], first["other_field"], first["records"]) == ("rule_from", "rule_blind_copy_to", 2)
    assert first["value"] == "Attacker@Gmail.com"           # shown as this side has it
    case.close()


def test_a_count_cut_by_the_cap_says_at_least_and_comes_after_the_whole_ones(tmp_path, monkeypatch):
    monkeypatch.setattr(map_mod, "COUNT_CAP", 1)
    case = Case(tmp_path)
    found = mails(case)
    ties = link_from(built(case), found, "bind")
    by = {t["value"]: t for t in ties["shared"]}
    account = by["a.thulile@example.com"]
    # one candidate looked at, of four: at least the two records of the linked events themselves
    assert (account["whole"], account["records"], account["why"], ties["count_cap"]) == (False, 2, "cap", 1)
    assert by[TENANT]["whole"] is True                       # the host is counted on its own, whole
    ranks = [t["whole"] for t in ties["shared"] if t["records"] is not None]
    assert ranks == sorted(ranks, reverse=True)              # whole ones first
    case.close()


def test_a_map_out_of_time_says_what_it_did_not_count_and_the_next_map_counts_it(tmp_path, monkeypatch):
    case = Case(tmp_path)
    found = mails(case)
    monkeypatch.setattr(map_mod, "COUNT_BUDGET_S", 0.0)
    ties = link_from(built(case), found, "bind")
    assert ties["shared"] and all(t["records"] is None and not t["whole"] for t in ties["shared"])
    monkeypatch.setattr(map_mod, "COUNT_BUDGET_S", 2.0)
    ties = link_from(built(case), found, "bind")
    assert all(t["records"] is not None for t in ties["shared"])
    case.close()


def test_a_citation_that_is_no_event_is_not_compared(tmp_path):
    case = Case(tmp_path)
    case.stream([rec("a", summary="a")])
    (cite,) = cites(case).values()
    with reader(case) as ev:
        assert map_mod.ties(ev, cite, "fs:9:999") == {"compared": False, "why": "not_event"}
    case.close()


def test_the_counts_are_kept_for_one_case_and_counted_again_when_it_grows(tmp_path):
    one, two = Case(tmp_path / "1"), Case(tmp_path / "2")
    for case, extra in ((one, 0), (two, 2)):
        case.stream([mail(f"m{i}", T0 + i * SECOND, {"cloud_session": SESSION}, SessionId=SESSION)
                     for i in range(2 + extra)], artifact="m365")
        linked(case, "m0", "m1")

    def session_count(case):
        (link,) = [l for c in built(case).values() for l in c.get("links", []) if l["way"] == "next"]
        return {t["value"]: t["records"] for t in link["ties"]["shared"]}[SESSION], link["ties"]["total"]

    assert session_count(one) == (2, 2)
    assert session_count(two) == (4, 4)                     # another case: its own counts
    assert session_count(one) == (2, 2)
    one.stream([mail("m9", T0 + 9 * SECOND, {"cloud_session": SESSION}, SessionId=SESSION)], artifact="m365")
    assert session_count(one) == (3, 3)                     # a stream more: counted again
    one.close()
    two.close()


def test_a_value_the_index_does_not_find_is_counted_at_least_in_its_own_records_or_said_uncountable(tmp_path):
    case = Case(tmp_path)
    case.stream([
        # the record writes the address long, the mapping short: the index has none of the short one's words
        proc("in", "ws01", {"event_code": "4624", "src_ip": "2001:db8::1", "process_name": "::"},
             {"IpAddress": "2001:0db8:0000:0000:0000:0000:0000:0001"}, T0),
        proc("out", "ws01", {"event_code": "4625", "src_ip": "2001:db8::1", "process_name": "::"},
             {"IpAddress": "2001:0db8:0000:0000:0000:0000:0000:0001"}, T0 + SECOND),
    ])
    found = linked(case, "in", "out")
    for _ in range(2):                                   # the same on the next map: these are no lack of time
        by = {t["value"]: t for t in link_from(built(case), found, "in")["shared"]}
        assert (by["2001:db8::1"]["records"], by["2001:db8::1"]["whole"], by["2001:db8::1"]["why"]) == (2, False, "index")
        assert (by["::"]["records"], by["::"]["why"]) == (None, "no_terms")
    case.close()


def test_two_values_are_alike_as_they_are_counted_alike(tmp_path):
    case = Case(tmp_path)
    case.stream([
        proc("a", "ws01", {"event_code": "1", "process_name": "PowerShell.EXE", "parent_name": "ÄRGER.exe"},
             {"Image": "PowerShell.EXE", "ParentImage": "ÄRGER.exe"}, T0),
        proc("b", "ws01", {"event_code": "1", "process_name": "powershell.exe", "parent_name": "ärger.exe"},
             {"Image": "powershell.exe", "ParentImage": "ärger.exe"}, T0 + SECOND),
    ])
    found = linked(case, "a", "b")
    by = {t["value"]: t for t in link_from(built(case), found, "a")["shared"]}
    # ASCII letters folded on both sides; other letters as they are, in the tie and in the count alike
    assert (by["PowerShell.EXE"]["records"], by["PowerShell.EXE"]["whole"]) == (2, True)
    assert not any("rger" in v for v in by)
    case.close()


def test_a_reader_that_shows_no_links_does_not_wait_on_the_counting(tmp_path, monkeypatch):
    case = Case(tmp_path)
    found = mails(case)
    monkeypatch.setattr(map_mod.text_search, "records_holding", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        data = map_mod.build(ev, an, compare=False)
        map_mod.record(ev, an)
    (link,) = [l for p in data["points"] if p["id"] == found["bind"] for l in p["claim"]["links"]]
    assert link["ties"] == {"compared": False, "why": "not_asked"}
    case.close()
