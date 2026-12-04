"""Patch 9-3 (C:\\dev\\cases\\apt29-day2\\work\\PATCH_9_3_HANDOVER.md): the nine findings the independent forensic
review left open, each with the counterexamples the handover names."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
import yaml

from casestrata.core import expect, policy
from query_case import SECOND, T0, Case, reader, rec

HOUR = 3600 * SECOND
MINUTE = 60 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def codes(verdict):
    return sorted({r["code"] for r in verdict.reasons})


# --- 1: was the auditing on in the window asked about ------------------------------------------------------------

T = T0 + 2 * HOUR                     # the window is [T, T + 10m]
SHORT = {"host": "ws01", "from_us": T, "to_us": T + 10 * MINUTE}


def logons(start=T0 - 3 * 24 * HOUR, until=T0 + 6 * HOUR, every=HOUR // 2):
    """Security logons every half hour, over the whole stretch the cases below put 4688s and 4719s in."""
    return [rec(f"l{i}", at=start + i * every, attrs={"record_id": i + 1},
                columns={"event_code": "4624", "outcome": "success", "target_account": "alice"})
            for i in range(int((until - start) // every) + 1)]


def process(ref, at, name="svchost.exe", code="4688", rid=10_000):
    return rec(ref, at=at, attrs={"record_id": rid}, columns={"event_code": code, "process_name": name})


def evil(case, window=SHORT):
    with reader(case) as conn:
        return expect.evaluate(conn, "win_process_creation", {**window, "process": "evil.exe"})


def not_logged(verdict):
    (reason,) = [r for r in verdict.reasons if r["code"] == "event_not_logged"]
    return reason


def test_1_a_4688_three_days_before_says_nothing_of_the_window(case):
    case.stream(logons())
    case.stream([process("old", T - 3 * 24 * HOUR + HOUR)])
    found = evil(case)
    assert found.result == "unverifiable" and codes(found) == ["event_not_logged"]
    reason = not_logged(found)
    assert (reason["why"], reason["last_seen_us"], reason["next_seen_us"], reason["max_age_us"]) == (
        "logging_not_confirmed_for_window", T - 3 * 24 * HOUR + HOUR, None, expect.MAX_LOGGING_AGE_US)
    assert reason["audit_policy_changes_seen"] == 0 and found.logging_basis == ()


def test_1_two_hours_on_each_side_is_further_than_the_hour_a_record_stands_for(case):
    case.stream(logons())
    case.stream([process("before", T - 2 * HOUR, rid=10_000), process("after", T + 10 * MINUTE + 2 * HOUR, rid=10_001)])
    found = evil(case)
    assert found.result == "unverifiable" and codes(found) == ["event_not_logged"]
    reason = not_logged(found)
    assert (reason["last_seen_us"], reason["next_seen_us"]) == (T - 2 * HOUR, T + 10 * MINUTE + 2 * HOUR)


def test_1_an_audit_policy_change_between_the_two_sides_breaks_the_bracket(case):
    case.stream(logons())
    case.stream([process("before", T - 10 * MINUTE, rid=10_000), process("change", T - 5 * MINUTE, code="4719", rid=10_001),
                 process("after", T + 20 * MINUTE, rid=10_002)])
    found = evil(case)
    assert found.result == "unverifiable" and "event_not_logged" in codes(found)
    assert not_logged(found)["audit_policy_changes_seen"] == 1


def test_1_close_on_both_sides_with_no_policy_change_is_absent_bracketed(case):
    case.stream(logons())
    case.stream([process("before", T - 10 * MINUTE, rid=10_000), process("after", T + 20 * MINUTE, rid=10_001)])
    found = evil(case)
    assert found.result == "absent" and found.reasons == ()
    (basis,) = found.logging_basis
    assert (basis["proof"], basis["last_seen_us"], basis["next_seen_us"], basis["audit_policy_changes_seen"]) == (
        "bracketed", T - 10 * MINUTE, T + 20 * MINUTE, 0)


def test_1_another_process_in_the_window_is_absent_in_window(case):
    case.stream(logons())
    case.stream([process("svchost", T + 5 * MINUTE)])
    found = evil(case)
    assert found.result == "absent" and found.logging_basis[0]["proof"] == "in_window"


def test_1_a_record_only_after_the_window_is_no_proof(case):
    case.stream(logons())
    case.stream([process("after", T + 20 * MINUTE)])
    found = evil(case)
    assert found.result == "unverifiable" and not_logged(found)["next_seen_us"] == T + 20 * MINUTE


def custom_policy(tmp_path, entry):
    folder = tmp_path / "p"
    shutil.copytree(policy.HERE, folder, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    windows = folder / "expectations" / "windows.yaml"
    windows.write_text(windows.read_text(encoding="utf-8").replace(
        '{same_unit_event_code: "4688", min_count: 1}', entry), encoding="utf-8")
    return policy.load(folder, origin="custom")


@pytest.mark.parametrize("need, result", [(2, "absent"), (3, "unverifiable")])
def test_1_the_bracket_counts_the_two_records_it_rests_on_and_a_policy_may_widen_its_hour(tmp_path, need, result):
    """The bracket is the latest record before the window and the earliest after it: two records, so a template
    that asks for three is not proven by it. The policy's ``max_age_s`` (two hours here) is the reach."""
    custom = custom_policy(tmp_path, f'{{same_unit_event_code: "4688", min_count: {need}, max_age_s: 7200}}')
    made = Case(tmp_path / "c")
    try:
        made.stream(logons())
        made.stream([process("before", T - 90 * MINUTE, rid=10_000), process("after", T + 100 * MINUTE, rid=10_001)])
        with reader(made) as conn:
            found = expect.evaluate(conn, "win_process_creation", {**SHORT, "process": "evil.exe"}, policy=custom)
            builtin = expect.evaluate(conn, "win_process_creation", {**SHORT, "process": "evil.exe"})
        assert found.result == result and builtin.result == "unverifiable"     # the builtin hour is too short
        if result == "absent":
            assert found.logging_basis[0]["proof"] == "bracketed"
            assert found.logging_basis[0]["max_age_us"] == 7200 * 1_000_000
    finally:
        made.close()


@pytest.mark.parametrize("age", [0, -5, "1h", True])
def test_1_a_policy_age_that_is_no_number_of_seconds_is_refused(tmp_path, age):
    folder = tmp_path / "p"
    shutil.copytree(policy.HERE, folder, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    body = {"schema": 1, "templates": [{
        "id": "t", "title": "t", "source": "doc", "unit": {"artifact": "evtx", "channel": "Security"},
        "predicate": {"event_code": ["1"]}, "params": {"host": "host", "window": "time_range"},
        "logged_by_default": False, "logging_evidence": [{"same_unit_event_code": "1", "max_age_s": age}]}]}
    (folder / "expectations" / "zz.yaml").write_text(yaml.safe_dump(body), encoding="utf-8")
    with pytest.raises(policy.PolicyError, match="max_age_s"):
        policy.load(folder)


def test_1_the_quick_filter_stays_conservative_and_leaves_the_window_to_evaluate(case):
    case.stream(logons())
    case.stream([process("old", T - 3 * 24 * HOUR + HOUR)])
    with reader(case) as conn:
        ground = expect.ground(conn, "win_process_creation", "ws01")
    assert "event_not_logged" not in ground.certain        # a 4688 is in the log: a window may be recorded
    assert ground.may_be_absent(T, T + 10 * MINUTE)
    assert evil(case).result == "unverifiable"             # and evaluate says this one was not


# --- 2: an empty root taken away is no intact folder ----------------------------------------------------------------

def check_root(case):
    from casestrata.core import originals
    with reader(case) as evidence:
        return originals.check(evidence)


def verify(case, *more):
    from casestrata.core import cli
    return cli.main(["verify-originals", *more, str(case.dir)])


def test_2_an_empty_root_deleted_fails_with_and_without_strict(case, tmp_path, capsys):
    from casestrata.core.errors import EXIT_INTEGRITY
    (tmp_path / "ev").rmdir()
    found = check_root(case)
    assert found["intact"] is False and found["counts"]["missing"] >= 1
    assert [(e["root"], e["state"]) for e in found["root_errors"]] == [("kape", "missing")]
    assert found["missing"][0]["lineage"] == "." and found["missing"][0]["note"].startswith("root_")
    assert verify(case) == EXIT_INTEGRITY and verify(case, "--strict") == EXIT_INTEGRITY
    assert "증거 루트 실패\tkape\tmissing" in capsys.readouterr().out


def test_2_an_empty_root_with_a_file_in_its_place_fails(case, tmp_path):
    from casestrata.core.errors import EXIT_INTEGRITY
    (tmp_path / "ev").rmdir()
    (tmp_path / "ev").write_bytes(b"not a folder")
    found = check_root(case)
    assert found["intact"] is False and len(found["root_errors"]) == 1
    assert found["root_errors"][0]["state"] in ("unreadable", "missing")
    assert verify(case, "--strict") == EXIT_INTEGRITY


def test_2_an_empty_root_that_cannot_be_listed_fails_as_unreadable(case, tmp_path, monkeypatch):
    from casestrata.core.accessor import discover
    from casestrata.core.errors import EXIT_INTEGRITY
    top = str(tmp_path / "ev")
    real = discover.os.scandir

    def refused(path="."):
        if str(path).rstrip("\\/").endswith(top.rstrip("\\/")[-20:]):
            raise PermissionError(13, "Access is denied")
        return real(path)
    monkeypatch.setattr(discover.os, "scandir", refused)
    found = check_root(case)
    assert found["intact"] is False and found["root_errors"][0]["state"] == "unreadable"
    assert found["counts"]["unreadable"] == 1
    assert verify(case) == EXIT_INTEGRITY


def test_2_an_empty_root_left_as_it_was_is_intact(case):
    from casestrata.core.errors import EXIT_OK
    found = check_root(case)
    assert (found["intact"], found["composition_changed"], found["root_errors"]) == (True, False, [])
    assert verify(case) == EXIT_OK and verify(case, "--strict") == EXIT_OK


# --- 3: a sample let out again never loses the copy a person was handed ----------------------------------------------

SAMPLE = b"MZ" + bytes(range(256)) * 64


@pytest.fixture
def held(tmp_path):
    """An engine case with one original (agent.exe) read, its passphrase key, and an empty folder to let it out to."""
    from contextlib import closing
    from casestrata.core import connect, seal
    from casestrata.core.store import casedir
    from test_core_engine import PASSPHRASE, ingest
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    with closing(connect.open_analysis(folder, "viewer")) as analysis, connect.immediate(analysis):
        seal.create_key(analysis, PASSPHRASE, params={"n": 2 ** 14, "r": 8, "p": 1})
    source = tmp_path / "evidence"
    source.mkdir()
    (source / "agent.exe").write_bytes(SAMPLE)
    ingest(folder, source)
    with closing(connect.open_analysis(folder, "viewer")) as analysis:
        key = seal.open_key(analysis, PASSPHRASE)
    out = tmp_path / "samples"
    out.mkdir()
    from test_core_sprint3_static import cite_of
    return folder, key, cite_of(folder, "agent.exe"), out


def let_out(held):
    from contextlib import closing
    from casestrata.core import connect, sample_export
    folder, key, named, out = held
    with closing(connect.open_evidence(folder, "viewer")) as ev, closing(connect.open_analysis(folder, "viewer")) as an:
        shown = sample_export.review(ev, an, named, str(out))
        return sample_export.extract(folder, ev, an, key, shown["view_digest"], named, str(out))


def files(out):
    return {p.name: p.read_bytes() for p in out.iterdir()}


def leftovers(out):
    return [p.name for p in out.iterdir() if p.name.endswith((".old", ".part"))]


def memory(folder, entry_type):
    from contextlib import closing
    from casestrata.core import connect
    with closing(connect.open_analysis(folder, "viewer")) as an:
        return [r[0] for r in an.execute("SELECT value_json FROM case_memory WHERE entry_type = ? ORDER BY memory_id",
                                         (entry_type,))]


def refuse(monkeypatch, when):
    from casestrata.core import sample_export
    real = sample_export.os.replace

    def replace(src, dst, *args, **kwargs):
        if when(os.fspath(src), os.fspath(dst)):
            raise PermissionError(13, "The process cannot access the file", os.fspath(dst))
        return real(src, dst, *args, **kwargs)
    monkeypatch.setattr(sample_export.os, "replace", replace)


def test_3_a_first_and_a_second_export_leave_two_files_and_nothing_else(held):
    first = let_out(held)
    out = held[3]
    binary = Path(first["file"])
    same = binary.stat().st_ino
    second = let_out(held)
    assert sorted(files(out)) == sorted([binary.name, Path(first["meta"]).name]) and leftovers(out) == []
    assert binary.read_bytes() == SAMPLE and binary.stat().st_ino == same     # the same copy, left where it was
    assert json.loads(Path(second["meta"]).read_text(encoding="utf-8"))["approval_uid"] == second["approval_uid"]
    assert len(memory(held[0], "sample_export")) == 2


def test_3_a_description_that_cannot_be_replaced_leaves_both_files_and_no_old(held, monkeypatch):
    let_out(held)
    out = held[3]
    before = files(out)
    refuse(monkeypatch, lambda src, dst: dst.endswith(".meta.json"))
    with pytest.raises(PermissionError):
        let_out(held)
    assert files(out) == before and leftovers(out) == []
    assert len(memory(held[0], "sample_export")) == 1 and memory(held[0], "sample_export_reconcile") == []


def test_3_a_copy_that_cannot_be_put_back_is_an_error_a_memory_line_and_a_cover_warning(held, monkeypatch):
    from contextlib import closing
    from casestrata.core import connect, docx, report
    from casestrata.core.errors import CaseStrataError
    first = let_out(held)
    out = held[3]
    Path(first["file"]).write_bytes(b"tampered")                 # not the bytes of the case: set aside, not reused
    refuse(monkeypatch, lambda src, dst: dst.endswith(".meta.json") or src.endswith(".old"))
    with pytest.raises(CaseStrataError) as raised:
        let_out(held)
    assert raised.value.code == "E_STORAGE" and raised.value.detail["reconcile_required"] is True
    failed = raised.value.detail["restore_failed"]
    assert sorted(Path(f["target"]).name for f in failed) == sorted([Path(first["file"]).name,
                                                                     Path(first["meta"]).name])
    assert all(Path(f["backup"]).is_file() for f in failed)    # the backups are still there to put back by hand
    (line,) = memory(held[0], "sample_export_reconcile")
    assert json.loads(line)["status"] == "reconcile_required" and len(json.loads(line)["restore_failed"]) == 2
    with closing(connect.open_evidence(held[0], "viewer")) as ev, closing(connect.open_analysis(held[0], "viewer")) as an:
        facts = report.cover_facts(ev, an, [{"id": report.COVER, "body": ""}])
    assert facts["custody"][0]["what"] == "sample_export_reconcile"
    assert "인계 재조정 필요" in docx.custody_text(facts)


# --- 7: a folder shut to the watch is no way around the budget ----------------------------------------------------

def watched(tmp_path, monkeypatch, refusals):
    """``_collected`` over a program that is looked at three times while it runs; the folder ``locked`` it wrote
    cannot be listed ``refusals`` times (or always, None)."""
    from types import SimpleNamespace
    from casestrata.core.ingest import tools
    outdir = tmp_path / "out"
    (outdir / "files" / "locked").mkdir(parents=True)
    real = tools.os.scandir
    count = []

    def scandir(path="."):
        if str(path).rstrip("\\/").endswith("locked") and (refusals is None or len(count) < refusals):
            count.append(path)
            raise PermissionError(13, "Access is denied")
        return real(path)

    def steps(found, steps, argv, work, env, timeout, tick, memory, output, **kw):
        for _ in range(3):
            tick()
        return 0, "ended"
    monkeypatch.setattr(tools.os, "scandir", scandir)
    monkeypatch.setattr(tools, "WATCH_EVERY", 0)
    monkeypatch.setattr(tools, "_steps", steps)
    monkeypatch.setitem(tools.COLLECTORS, "test", lambda tops, output, work, **kw: [("collected", kw["stopped"])])
    adapter = SimpleNamespace(collect="test", folders=("files",), each=False, collect_codes=(0,))
    more: list = []
    code, said = tools._collected(adapter, [], None, tmp_path, {}, 10, lambda: None, 0, tmp_path / "o.jsonl",
                                  outdir, 1 << 30, more)
    return code, said, dict(more)


def test_7_a_folder_that_cannot_be_listed_twice_in_a_row_stops_the_programs(tmp_path, monkeypatch):
    from casestrata.core.ingest import tools
    code, said, more = watched(tmp_path, monkeypatch, None)
    assert code == tools.STOPPED and "output_unlistable" in said
    assert more["collected"] == "output_unlistable"
    assert more["watch_errors"] == [{"path": "files/locked", "why": "unlistable: PermissionError"}]


def test_7_a_folder_shut_once_and_open_again_lets_the_run_end_and_is_said(tmp_path, monkeypatch):
    code, said, more = watched(tmp_path, monkeypatch, 1)
    assert (code, said, more["collected"]) == (0, "ended", None)
    assert more["watch_errors"] == [{"path": "files/locked", "why": "unlistable: PermissionError"}]


# --- 4: what the organisation owns never leaves, and a name asked in DNS alone is held for a person ---------------

def declare(folder, scope):
    """``scope`` declared with the passphrase, as ``casestrata org-scope`` does."""
    from contextlib import closing
    from casestrata.core import connect, digest, enrichment, seal
    from test_core_engine import PASSPHRASE
    with closing(connect.open_evidence(folder, "viewer")) as ev, closing(connect.open_analysis(folder, "viewer")) as an:
        if an.execute("SELECT count(*) FROM seal_keys").fetchone()[0] == 0:
            with connect.immediate(an):
                seal.create_key(an, PASSPHRASE, params={"n": 2 ** 14, "r": 8, "p": 1})
        key = seal.open_key(an, PASSPHRASE)
        target, proposal = enrichment.org_scope_proposal(scope)
        view = digest.review(ev, an, "ingest_request", target, "authorize", proposal=proposal)["view_digest"]
        return enrichment.declare_org_scope(ev, an, key, view, scope)


def planned(case, **options):
    from contextlib import closing
    from casestrata.core import connect, enrichment
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return enrichment.plan(ev, an, **options)


def web(ref, domain=None, ip=None, kind="network_connection", at=T0):
    columns = {"event_code": "3", "event_type": kind}
    if domain:
        columns["domain"] = domain
    if ip:
        columns["dst_ip"] = ip
    return rec(ref, at=at, channel="Microsoft-Windows-Sysmon/Operational", lane="network", columns=columns,
               attrs={"record_id": int.from_bytes(ref.encode(), "big") % 100_000})


def values(items):
    return sorted((i["kind"], i["value"]) for i in items)


def test_4_the_organisations_blocks_and_names_never_leave_drawn_or_named(case):
    from casestrata.core import enrichment
    from casestrata.core.errors import CaseStrataError
    case.stream([web("a", ip="203.0.113.9"), web("b", ip="198.18.0.1"), web("c", domain="vpn.customer-vpn.example"),
                 web("d", ip="185.220.101.4"), web("e", domain="c2.evil-host.net")])
    declared = declare(case.dir, {"domains": ["Customer-VPN.example."], "cidrs": ["203.0.113.7/24", "185.220.101.0/24"]})
    assert (declared["domains"], declared["cidrs"]) == (["customer-vpn.example"], ["185.220.101.0/24", "203.0.113.0/24"])
    drawn = planned(case)
    assert values(drawn["items"]) == [("domain", "c2.evil-host.net")]
    assert drawn["blocked"][enrichment.ORG_SCOPE_IP] == 2 and drawn["blocked"][enrichment.ORG_SCOPE_DOMAIN] == 1
    assert drawn["org_scope"]["blocked"] == 3 and drawn["org_scope"]["approval_uid"] == declared["approval_uid"]
    for named, why in ((("ip", "185.220.101.4"), enrichment.ORG_SCOPE_IP),
                       (("domain", "www.customer-vpn.example"), enrichment.ORG_SCOPE_DOMAIN)):
        with pytest.raises(CaseStrataError) as refused:
            planned(case, only=[{"kind": named[0], "value": named[1]}])
        assert refused.value.detail["reason"] == enrichment.FORBIDDEN
        assert refused.value.detail["refused"][0]["why"] == why
        assert named[1] not in json.dumps(refused.value.detail)      # what must not travel is not said back


@pytest.mark.parametrize("scope", [{"domains": ["intranet"]}, {"cidrs": ["10.0.0.0/33"]}, {"cidrs": ["x"]},
                                   {"tenant_domains": {"not-a-guid": "a.example"}}, {"owner": ["a.example"]}])
def test_4_a_declaration_that_is_not_one_is_refused_whole(scope):
    from casestrata.core import enrichment
    from casestrata.core.errors import CaseStrataError
    with pytest.raises(CaseStrataError) as refused:
        enrichment.org_scope_checked(scope)
    assert refused.value.code == "E_INVALID_PARAMS"


def test_4_a_name_seen_in_dns_questions_alone_is_held_for_review(case):
    from casestrata.core import enrichment
    case.stream([web("q1", domain="intranet-erp.com", kind="dns_query"),
                 web("q2", domain="intranet-erp.com", kind="dns_query"),
                 web("q3", domain="c2.evil-host.net", kind="dns_query"),
                 web("p1", domain="c2.evil-host.net", kind="proxy_request")])
    drawn = planned(case)
    assert values(drawn["items"]) == [("domain", "c2.evil-host.net")]
    assert drawn["items"][0]["source_basis"] == enrichment.OBSERVED
    (held,) = drawn["held_for_review"]
    assert (held["value"], held["events"], held["reason"]) == ("intranet-erp.com", 2, "dns_only_unverified")
    assert held["cites"] and held["cites"][0].startswith("ev:")
    everything = planned(case, include_dns_only=True)          # a person may still send it, asked for by name
    assert values(everything["items"]) == [("domain", "c2.evil-host.net"), ("domain", "intranet-erp.com")]
    assert everything["held_for_review"] == []


def test_4_what_a_person_names_is_looked_up_in_the_case_and_said(case):
    case.stream([web("q1", domain="Intranet-ERP.com", kind="dns_query"), web("p1", domain="c2.evil-host.net"),
                 web("i1", ip="185.220.101.4")])
    named = planned(case, only=[{"kind": "domain", "value": "intranet-erp.com"},
                                {"kind": "domain", "value": "c2.evil-host.net"},
                                {"kind": "domain", "value": "never-seen.net"},
                                {"kind": "ip", "value": "185.220.101.4"},
                                {"kind": "ip", "value": "185.220.101.5"}])
    basis = {i["value"]: (i["source_basis"], i["events"]) for i in named["items"]}
    assert basis == {"intranet-erp.com": ("dns_only", 1), "c2.evil-host.net": ("observed", 1),
                     "never-seen.net": ("not_in_evidence", 0), "185.220.101.4": ("observed", 1),
                     "185.220.101.5": ("not_in_evidence", 0)}
    assert [(w["index"], w["value"], w["why"]) for w in named["warnings"]] == [
        (0, "intranet-erp.com", "dns_only"), (2, "never-seen.net", "not_in_evidence"),
        (4, "185.220.101.5", "not_in_evidence")]


def test_4_a_case_with_no_declaration_reads_as_it_did(case):
    from casestrata.core import enrichment
    case.stream([web("p1", domain="c2.evil-host.net"), web("i1", ip="185.220.101.4")])
    with reader(case) as ev:
        alone = enrichment.plan(ev)                            # no analysis database: as before patch 9-3
    assert values(alone["items"]) == [("domain", "c2.evil-host.net"), ("ip", "185.220.101.4")]
    assert alone["org_scope"] == {"domains": 0, "cidrs": 0, "blocked": 0, "approval_uid": None}
    assert enrichment.load_org_scope(None)["domains"] == []


# --- 8: a tenant is named on a ground, never by two accounts of one domain alone ------------------------------------

TENANT = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


def ual(ref, account, host=TENANT):
    return rec(ref, host=host, channel="UAL", artifact="m365", lane="cloud",
               attrs={"record_id": int.from_bytes(ref.encode(), "big") % 100_000},
               columns={"event_type": "mail_access", "actor_account": account, "outcome": "success"})


def impact(*accounts):
    return [{"kind": "host", "value": TENANT}] + [{"kind": "account", "value": a} for a in accounts]


def test_8_two_guests_of_one_partner_name_no_tenant(case):
    from casestrata.core import report
    # in the tenant's log the partner's people are guests (the UPN the tenant minted for them); the two plain
    # addresses of the impact list act only on another tenant's host
    case.stream([ual("g1", "alice_partner.example#EXT#@victim.onmicrosoft.com"),
                 ual("g2", "bob_partner.example#EXT#@victim.onmicrosoft.com"),
                 ual("g3", "guest@partner.example"),
                 ual("o1", "alice@partner.example", host="1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
                 ual("o2", "bob@partner.example", host="1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")], artifact="m365")
    items = impact("alice@partner.example", "bob@partner.example")
    assert report.tenant_of(items) is None
    with reader(case) as ev:
        assert report.tenant_of(items, evidence=ev) is None
        assert report.tenant_of(impact("guest@partner.example"), evidence=ev) is None


def test_8_a_guests_upn_names_the_tenant_that_minted_it():
    from casestrata.core import report
    assert report.tenant_of(impact("kim_partner.example#EXT#@contoso.onmicrosoft.com")) == "contoso.onmicrosoft.com"


def test_8_a_declared_tenant_domain_is_the_name_whatever_the_accounts(case):
    from casestrata.core import enrichment, report
    declare(case.dir, {"tenant_domains": {"{" + TENANT.upper() + "}": "Victim.co.kr"}})
    from contextlib import closing
    from casestrata.core import connect
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        scope = enrichment.load_org_scope(an)
    assert scope["tenant_domains"] == {TENANT: "victim.co.kr"}
    assert report.tenant_of(impact("alice@partner.example", "bob@partner.example"), org_scope=scope) == "victim.co.kr"


def test_8_two_members_the_case_has_in_the_tenant_name_it(case):
    from casestrata.core import report
    case.stream([ual("m1", "alice@victim.co.kr"), ual("m2", "bob@victim.co.kr")], artifact="m365")
    with reader(case) as ev:
        assert report.tenant_of(impact("alice@victim.co.kr", "bob@victim.co.kr"), evidence=ev) == "victim.co.kr"
        assert report.tenant_of(impact("alice@victim.co.kr"), evidence=ev) == "victim.co.kr"     # members of the case
        assert report.tenant_of(impact("alice@other.co.kr", "bob@other.co.kr"), evidence=ev) is None
    assert report.tenant_of(impact("alice@victim.co.kr", "bob@victim.co.kr")) is None           # without the case


# --- 5: what a line says of how a thing ended, and a mismatch let stand only with a reason ----------------------------

@pytest.fixture
def logon_case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("ok", at=T0, host="ws01", columns={"event_code": "4624", "outcome": "success",
                                                         "target_account": "kim"}),
                 rec("no", at=T0 + MINUTE, host="ws01", columns={"event_code": "4625", "outcome": "failure",
                                                                  "target_account": "kim"})])
    yield made
    made.close()


def cite_by_code(case):
    from casestrata.core.store import query as q
    with reader(case) as ev:
        return {row["event_code"]: row["cite"] for row in q.scan(ev, {}).rows}


def polarity(case, text):
    from casestrata.core import report
    with reader(case) as ev:
        return [c["code"] for c in report.check_citations(ev, [{"id": "3_timeline", "body": text}])]


@pytest.mark.parametrize("line, failed, succeeded", [
    ("로그온에 성공한 것은 아니다 ({})", [], ["polarity_mismatch"]),        # it says it did not succeed
    ("로그온 성공 여부는 미확인이다 ({})", [], []),                        # it says nothing either way
    ("접속이 차단되지 않았다 ({})", ["polarity_mismatch"], []),            # it says it went through
    ("실패가 아닌 차단이었다 ({})", [], ["polarity_mismatch"]),            # it says it was blocked
])
def test_5_a_word_said_not_to_have_happened_says_the_other(logon_case, line, failed, succeeded):
    cites = cite_by_code(logon_case)
    assert polarity(logon_case, line.format(cites["4625"])) == failed
    assert polarity(logon_case, line.format(cites["4624"])) == succeeded


def test_5_a_mismatch_seals_with_a_reason_and_every_rendering_says_it_and_the_facts(logon_case):
    import io
    import zipfile
    from xml.etree import ElementTree
    from casestrata.core import decide, docx, report
    from casestrata.core.errors import CaseStrataError
    from test_core_seal_hardening import key_of, viewer_an
    key = key_of(logon_case)
    ok = cite_by_code(logon_case)["4624"]
    with viewer_an(logon_case) as an, reader(logon_case) as ev:
        report.save_section(an, "kisa", "3_timeline", f"로그온에 성공한 것은 아니다 ({ok}).", origin="human",
                            author="human")
        seen = decide.report_review(ev, an)
        assert [m["code"] for m in seen["unacked"]] == ["polarity_mismatch"]
        with pytest.raises(CaseStrataError) as caught:
            decide.seal_report(ev, an, key, seen["view_digest"])
        assert caught.value.code == "E_CITATION_MISMATCH" and caught.value.detail["count"] == 1
        with pytest.raises(CaseStrataError) as short:                   # a reason of a word or two is none
            decide.seal_report(ev, an, key, seen["view_digest"],
                               ack_checks=[{"section": "3_timeline", "line": 1, "code": "polarity_mismatch",
                                            "reason": "ok"}])
        assert short.value.code == "E_INVALID_PARAMS"
        acks = [{"section": "3_timeline", "line": 1, "code": "polarity_mismatch", "reason": "원문 재확인, 문장 표현 차이"}]
        seen = decide.report_review(ev, an, ack_checks=acks)
        _, sha = decide.seal_report(ev, an, key, seen["view_digest"], ack_checks=acks)
        sealed = report.snapshot(an, sha)
    body = sealed["body"] if "body" in sealed else sealed
    assert body["citation_acks"] == [{"section": "3_timeline", "line": 1, "code": "polarity_mismatch",
                                      "reason": "원문 재확인, 문장 표현 차이"}]
    assert body["cited_facts"][ok]["outcome"] == "success" and body["cited_facts"][ok]["host"] == "ws01"
    fact = docx.cited_fact_text(ok, body["cited_facts"][ok])
    assert "ws01" in fact and "성공(success)" in fact and "2026-11-21" in fact
    word = docx.report(body, {"approval_uid": "apr_1", "seq": 1, "sha256": sha})
    with zipfile.ZipFile(io.BytesIO(word)) as package:
        root = ElementTree.fromstring(package.read("word/document.xml"))
    said = "\n".join(node.text or "" for node in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t"))
    for text in (report.render_markdown(body), report.render_html(body), said):
        assert docx.CITATION_ACKS in text and "원문 재확인, 문장 표현 차이" in text and "성공(success)" in text


def test_5_a_body_sealed_before_lists_its_citations_as_it_did():
    from casestrata.core import docx
    body = {"citations": ["ev:" + "1" * 32]}               # no cited_facts, no citation_acks: sealed before 9-3
    assert docx.cited_lines(body) == ["ev:" + "1" * 32] and docx.ack_rows(body) == []


# --- 6: who took the evidence over, a report sealed for submission, and a receipt kept outside the case ----------------

def test_6_an_old_sample_row_with_no_folder_says_so_and_never_none():
    from casestrata.core import docx
    old = {"what": "sample_export", "at": "2026-12-01T00:00:00Z", "file": "agent.exe", "approval_uid": "apr_9"}
    form3 = docx.custody_text({"form": 3, "custody": [old], "custody_total": 1})
    assert "None" not in form3 and "저장 경로 미기록" in form3 and docx.CUSTODY_UNRECORDED in form3
    form2 = docx.custody_text({"form": 2, "custody": [old], "custody_total": 1})
    assert form2 == "인계 2026-12-01T00:00:00Z 표본 agent.exe → None(승인 apr_9)"       # a sealed body reads as it did


def custody_of(case, key, **entry):
    from casestrata.core import decide, digest, report
    from test_core_seal_hardening import viewer_an
    entry = {"action": "acquired", "target": "kape", "at": "2026-12-04T09:00:00+09:00", "handed_by": "현장 담당 이수",
             "received_by": "분석관 박정", **entry}
    target, proposal = report.custody_proposal(entry)
    with viewer_an(case) as an, reader(case) as ev:
        view = digest.review(ev, an, "ingest_request", target, "authorize", proposal=proposal)["view_digest"]
        return decide.record_custody(ev, an, key, view, entry)


def test_6_a_custody_record_is_on_the_cover_with_who_handed_and_who_received(logon_case):
    from casestrata.core import docx, report
    from casestrata.core.errors import CaseStrataError
    from test_core_seal_hardening import key_of, viewer_an
    key = key_of(logon_case)
    with pytest.raises(CaseStrataError) as zoneless:
        custody_of(logon_case, key, at="2026-12-04T09:00:00")
    assert zoneless.value.code == "E_INVALID_PARAMS"
    done = custody_of(logon_case, key, receipt_ref="REC-7")
    assert done["at"] == "2026-12-04T00:00:00Z" and done["approval_uid"]
    with viewer_an(logon_case) as an, reader(logon_case) as ev:
        facts = report.cover_facts(ev, an, [{"id": report.COVER, "body": ""}])
    said = docx.custody_text(facts)
    assert "인수 2026-12-04T00:00:00Z kape: 인계자 현장 담당 이수, 수령인 분석관 박정, 인수증 REC-7" in said
    assert "도구 등록" in said and docx.CUSTODY_UNRECORDED not in said


NO_TRACE_COVER = "기관명: 가 기관\n신고자: 홍길동\n연락처: 02-000-0000\n사고 인지 일시: 2026-12-04 09:00 KST\n사고 유형: 계정 탈취"


def test_6_a_report_for_submission_seals_only_with_nothing_left_to_confirm(logon_case):
    from casestrata.core import decide, report, sample_export
    from casestrata.core.errors import CaseStrataError
    from test_core_seal_hardening import key_of, viewer_an
    key = key_of(logon_case)
    with viewer_an(logon_case) as an:
        an.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, created_at) "
                   "VALUES (?, ?, '{}', NULL, 'human', NULL, '2026-12-04T00:00:00+00:00')",
                   (sample_export.RECONCILE, "st_1:2026-12-04T00:00:00+00:00"))
        report.save_section(an, "kisa", "3_timeline", "다른 장비에서는 흔적 없음.", origin="human", author="human")

    def gaps():
        with viewer_an(logon_case) as an, reader(logon_case) as ev:
            seen = decide.report_review(ev, an)
            try:
                decide.seal_report(ev, an, key, seen["view_digest"], submission=True)
            except CaseStrataError as refused:
                assert refused.code == "E_INCOMPLETE_SUBMISSION"
                assert refused.detail["missing"] == seen["submission_gaps"]
                return sorted(g["what"] for g in refused.detail["missing"])
            return []
    assert gaps() == ["cover_auto", "negative_claim_without_check", sample_export.RECONCILE]
    with viewer_an(logon_case) as an:
        report.save_section(an, "kisa", report.COVER, NO_TRACE_COVER + "\n담당: (확인 필요)", origin="human",
                            author="human")
    assert gaps() == ["cover_to_confirm", "negative_claim_without_check", sample_export.RECONCILE]
    with viewer_an(logon_case) as an:
        report.save_section(an, "kisa", report.COVER, NO_TRACE_COVER, origin="human", author="human")
        report.save_section(an, "kisa", "3_timeline", "다른 장비는 수집하지 않아 판단하지 않는다.", origin="human",
                            author="human")
    assert gaps() == [sample_export.RECONCILE]
    custody_of(logon_case, key, action="handed_over", target="st_1:2026-12-04T00:00:00+00:00")
    assert gaps() == []                                                  # sealed for submission
    with viewer_an(logon_case) as an, reader(logon_case) as ev:          # and a seal not for submission never asks
        assert decide.report_review(ev, an)["submission_gaps"] == []


def sealed_bare(tmp_path):
    from contextlib import closing
    from casestrata.core import connect, decide
    from test_core_seal_hardening import Bare, approved_root, key_of, viewer_an
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape")
    before = tmp_path / "before"
    before.mkdir()
    for name in ("analysis.sqlite",):
        shutil.copy2(case.dir / name, before / name)
    with viewer_an(case) as an, closing(connect.open_evidence(case.dir, "viewer")) as ev:
        seen = decide.report_review(ev, an)
        decide.seal_report(ev, an, key, seen["view_digest"])
    return case, before


def test_6_a_receipt_finds_a_case_put_back_to_before_the_seal_and_a_receipt_changed(tmp_path):
    from test_core_engine import cli
    case, before = sealed_bare(tmp_path)
    receipt = tmp_path / "receipt.json"
    made = cli("export-receipt", str(case.dir), str(receipt))
    assert made.returncode == 0, made.stderr
    held = cli("verify-seals", str(case.dir), "--receipt", str(receipt))
    assert held.returncode == 0, held.stdout + held.stderr
    assert "receipt\texpected_head_found\tTrue" in held.stdout
    changed = json.loads(receipt.read_text(encoding="utf-8"))
    changed["sealed_at"] = changed["sealed_at"][:-1] + ("1" if changed["sealed_at"][-1] != "1" else "2")
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(changed), encoding="utf-8")
    refused = cli("verify-seals", str(case.dir), "--receipt", str(tampered))
    assert refused.returncode == 3 and "receipt\treceipt_ok\tFalse" in refused.stdout
    for leftover in case.dir.glob("analysis.sqlite-*"):
        leftover.unlink()
    shutil.copy2(before / "analysis.sqlite", case.dir / "analysis.sqlite")          # put back to before the seal
    rolled = cli("verify-seals", str(case.dir), "--receipt", str(receipt))
    assert rolled.returncode == 3, rolled.stdout + rolled.stderr
    assert "receipt\texpected_head_found\tFalse" in rolled.stdout and "put back" in rolled.stderr
    assert cli("verify-seals", str(case.dir)).returncode == 0          # without the receipt nothing shows it


# --- 9: a facet is interpreted for the case only when every host of its domain has it read --------------------------

def facet_of_hosts(monkeypatch, *statuses):
    import sqlite3
    from contextlib import closing
    from types import SimpleNamespace
    from casestrata.core import dfiq
    from casestrata.core import scope as scope_mod
    pack = next(p for p in dfiq.packs() if p.domain == "windows")
    facet = next(f for f in pack.facets if f.artifacts[0] in pack.applies)
    held = SimpleNamespace(hosts=tuple(
        SimpleNamespace(host=f"ws{n:02d}", items=(SimpleNamespace(id=facet.artifacts[0], status=s, streams=1),))
        for n, s in enumerate(statuses, 1)))
    monkeypatch.setattr(scope_mod, "measure", lambda evidence: held)
    monkeypatch.setattr(expect, "collection_requests", lambda evidence, analysis: SimpleNamespace(items=[]))
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE hosts (host_id INTEGER PRIMARY KEY)")
        # host 0, the row of what no host was found for, is there in every case and is not one of its hosts
        conn.executemany("INSERT INTO hosts VALUES (?)", [(n,) for n in range(len(statuses) + 1)])
        found = dfiq.facets(conn, None, domain="windows")
    return next(f for f in found["facets"] if f["facet"] == facet.id), found["note"]


def test_9_one_host_of_three_read_is_partial(monkeypatch):
    found, note = facet_of_hosts(monkeypatch, "interpreted", "not_interpreted", "pending")
    assert found["coverage_hint"] == "partial"
    assert (found["interpreted_hosts"], found["pack_hosts"], found["total_hosts"], found["case_hosts"]) == (1, 3, 3, 3)
    assert "pack_hosts는 해당 팩 증거가 적재된 호스트 수이며 조직 전체 자산대장 수와 다를 수 있다" in note


def test_9_three_hosts_of_three_read_is_interpreted(monkeypatch):
    found, _ = facet_of_hosts(monkeypatch, "interpreted", "interpreted", "interpreted")
    assert found["coverage_hint"] == "interpreted"
    assert (found["interpreted_hosts"], found["pack_hosts"]) == (3, 3)


# --- the review of 9-3: what the first form of each fix left open ---------------------------------------------------

def test_review_a_dns_flow_of_a_capture_and_a_resolved_name_of_tshark_are_held_too(case):
    """A capture's flow to port 53 and tshark's answer are DNS as much as a Sysmon query: a name seen only there
    is held for a person, not sent."""
    from casestrata.core import enrichment
    case.stream([rec("f1", channel="pcap", artifact="pcap", lane="network", summary="flow",
                     columns={"event_code": "flow", "event_type": "network_flow", "domain": "only-asked.example-c2.net",
                              "dst_ip": "192.0.2.53", "dst_port": 53}, attrs={"record_id": 1})], artifact="pcap")
    case.stream([rec("r1", channel="tshark", artifact="tshark", lane="network", summary="answer",
                     columns={"event_code": "dns_response", "event_type": "name_resolved",
                              "domain": "resolved-only.example-c2.net"}, attrs={"record_id": 2})], artifact="tshark")
    with reader(case) as ev:
        drawn = enrichment.plan(ev)
    names = {i["value"] for i in drawn["items"] if i["kind"] == "domain"}
    held = {h["value"] for h in drawn["held_for_review"]}
    assert not names & {"only-asked.example-c2.net", "resolved-only.example-c2.net"}
    assert {"only-asked.example-c2.net", "resolved-only.example-c2.net"} <= held


def test_review_a_scope_declared_again_is_the_one_in_force(case):
    from contextlib import closing
    from casestrata.core import connect, enrichment
    first = declare(case.dir, {"domains": ["a.example"]})
    second = declare(case.dir, {"domains": ["b.example"]})          # once refused: one key for every declaration
    assert first["approval_uid"] != second["approval_uid"]
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        scope = enrichment.load_org_scope(an)
    assert scope["domains"] == ["b.example"] and scope["approval_uid"] == second["approval_uid"]


def test_review_the_same_hand_over_recorded_twice_is_two_records(logon_case):
    from casestrata.core import report
    from test_core_seal_hardening import key_of, viewer_an
    key = key_of(logon_case)
    custody_of(logon_case, key)
    custody_of(logon_case, key)                                     # a second receipt of the same thing
    with viewer_an(logon_case) as an, reader(logon_case) as ev:
        facts = report.cover_facts(ev, an, [{"id": report.COVER, "body": ""}])
    assert [c["what"] for c in facts["custody"]].count(report.CUSTODY) == 2


def test_review_a_reconcile_put_right_is_no_longer_on_the_cover_but_its_record_is(logon_case):
    from casestrata.core import docx, report, sample_export
    from test_core_seal_hardening import key_of, viewer_an
    key = key_of(logon_case)
    left = "st_1:2026-12-04T00:00:00+00:00"
    with viewer_an(logon_case) as an:
        an.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, created_at) "
                   "VALUES (?, ?, '{\"stream\": \"st_1\"}', NULL, 'human', NULL, '2026-12-04T00:00:00+00:00')",
                   (sample_export.RECONCILE, left))

    def cover():
        with viewer_an(logon_case) as an, reader(logon_case) as ev:
            return report.cover_facts(ev, an, [{"id": report.COVER, "body": ""}])
    assert cover()["custody"][0]["what"] == sample_export.RECONCILE
    custody_of(logon_case, key, action="handed_over", target=left)
    facts = cover()
    assert sample_export.RECONCILE not in [c["what"] for c in facts["custody"]]
    assert facts["custody"][0]["what"] == report.CUSTODY and "인계 재조정 필요" not in docx.custody_text(facts)


def bam(ref, at, name, rid):
    return rec(ref, at=at, channel="system", artifact="registry", lane="process", summary="bam",
               columns={"event_code": "bam", "event_type": "process_executed", "process_name": name},
               attrs={"record_id": rid})


def test_review_a_bam_key_a_day_before_the_window_stands_for_it(case):
    """BAM keeps one last-run time a program: a state, not a log turned on or off. The key there at or before the
    window's end is what lets "not found" be said; the hour around a window held to a log is not asked of it."""
    case.stream([bam("a", T0 - 24 * HOUR, "notepad.exe", 1), bam("b", T0 + 48 * HOUR, "calc.exe", 2)],
                artifact="registry")
    with reader(case) as conn:
        found = expect.evaluate(conn, "win_bam_run", {"host": "ws01", "from_us": T0, "to_us": T0 + HOUR,
                                                       "process": "evil.exe"})
    assert "event_not_logged" not in codes(found)
    (basis,) = found.logging_basis
    assert basis["proof"] == "state" and basis["max_age_us"] is None


def test_review_a_bam_key_written_only_after_the_window_is_no_proof(case):
    case.stream([bam("b", T0 + 48 * HOUR, "calc.exe", 2)], artifact="registry")
    with reader(case) as conn:
        found = expect.evaluate(conn, "win_bam_run", {"host": "ws01", "from_us": T0, "to_us": T0 + HOUR,
                                                       "process": "evil.exe"})
    assert "event_not_logged" in codes(found)


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def sysmon(ref, at, code, rid):
    return rec(ref, at=at, channel=SYSMON, lane="process", summary="sysmon", attrs={"record_id": rid},
               columns={"event_code": code, "process_name": "svchost.exe"})


@pytest.mark.parametrize("between, result", [(False, "absent"), (True, "unverifiable")])
def test_review_a_sysmon_configuration_change_between_the_two_sides_breaks_the_bracket(case, between, result):
    # record ids one after another: a jump would be a gap of the log, another reason
    records = [sysmon("before", T - 10 * MINUTE, "1", 1), sysmon("after", T + 20 * MINUTE, "1", 2 + between)]
    if between:
        records.append(sysmon("config", T - 5 * MINUTE, "16", 2))
    case.stream(records)
    with reader(case) as conn:
        found = expect.evaluate(conn, "sysmon_process_create", {**SHORT, "process": "evil.exe"})
    assert found.result == result
    if between:
        reason = not_logged(found)
        assert reason["audit_policy_changes_seen"] == 1 and reason["change_codes"] == ["16"]
    else:
        assert found.logging_basis[0]["proof"] == "bracketed" and found.logging_basis[0]["change_codes"] == ["16"]


@pytest.mark.parametrize("line, failed, succeeded", [
    ("14시 로그온에 성공했다 ({})", ["polarity_mismatch"], []),             # an hour, not "when"
    ("당시 로그온은 성공했다 ({})", ["polarity_mismatch"], []),             # "at the time"
    ("의심 계정의 로그온이 성공했다 ({})", ["polarity_mismatch"], []),       # a suspect account, not "suspected"
    ("C2 서버 접속 시 인증에 성공했다 ({})", ["polarity_mismatch"], []),     # "when" before what it says happened
    ("오후 2시 5분에 로그온이 실패했다 ({})", [], ["polarity_mismatch"]),
    ("로그온 실패 시 계정이 잠긴다 ({})", [], []),                          # a condition, not what happened
    ("실패한다면 계정이 잠긴다 ({})", [], []),
])
def test_review_hours_and_suspects_are_said_and_conditions_are_not(logon_case, line, failed, succeeded):
    cites = cite_by_code(logon_case)
    assert polarity(logon_case, line.format(cites["4625"])) == failed
    assert polarity(logon_case, line.format(cites["4624"])) == succeeded


def test_review_a_cited_time_says_what_it_rests_on():
    from casestrata.core import docx
    at = 1_764_000_000_000_000
    assumed = docx.cited_time_text({"ts_us": at, "ts_unc_us": 2_000_000, "time_kind": "last_seen",
                                    "tz_conf": "assumed", "tz_basis": "host_default"})
    assert "UTC ±2초" in assumed and "마지막 시각" in assumed and "시간대 추정, 근거 host_default" in assumed
    naive = docx.cited_time_text({"ts_us": None, "ts_naive_us": at})
    assert "시간대 미상, 현지 시각" in naive and "None" not in naive and "미상(" not in naive.split("(")[0]
    plain = docx.cited_time_text({"ts_us": at})
    assert plain.endswith(" UTC") and "(" not in plain                 # an event's own time in UTC says no more


def test_review_an_empty_root_with_a_junction_in_its_place_fails(case, tmp_path):
    import subprocess
    from casestrata.core.errors import EXIT_INTEGRITY, EXIT_OK
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "ev").rmdir()
    try:
        os.symlink(elsewhere, tmp_path / "ev", target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("no symbolic link here")
        subprocess.run(["cmd", "/c", "mklink", "/J", str(tmp_path / "ev"), str(elsewhere)], check=True,
                       capture_output=True)
    found = check_root(case)
    assert found["intact"] is False
    assert found["root_errors"] == [{"root": "kape", "state": "unreadable", "note": "root_is_link"}]
    assert verify(case) == EXIT_INTEGRITY and verify(case, "--strict") == EXIT_INTEGRITY
    os.rmdir(tmp_path / "ev") if os.name == "nt" else os.unlink(tmp_path / "ev")
    (tmp_path / "ev").mkdir()
    assert verify(case, "--strict") == EXIT_OK                         # the folder itself again


# --- the re-review of 9-3 (patch 9-3-1) ------------------------------------------------------------------------------

@pytest.mark.parametrize("line, failed, succeeded", [
    # asking whether, with the knowing denied: says nothing (it was read flipped, and blocked the seal)
    ("로그온에 성공했는지 확인되지 않았다 ({})", [], []),
    ("로그온에 성공했는지 확인할 수 없었다 ({})", [], []),
    ("로그온이 실패했는지 확인되지 않았다 ({})", [], []),
    ("로그온에 실패했을지 모른다 ({})", [], []),
    # "-지 않", "-지 못" are still the word's own negation
    ("로그온에 성공하지 않았다 ({})", [], ["polarity_mismatch"]),
    ("로그온에 성공하지는 못했다 ({})", [], ["polarity_mismatch"]),
    # conditions, "…으면" and "경우" followed by a particle or a comma
    ("로그온에 실패했으면 계정이 잠겼을 것이다 ({})", [], []),
    ("로그온이 차단된 경우에는 경고가 남는다 ({})", [], []),
    ("로그온이 차단된 경우, 경고가 남는다 ({})", [], []),
    # "경우" counted is no condition
    ("로그온에 성공한 경우가 세 번 있었다 ({})", ["polarity_mismatch"], []),
])
def test_rereview_asking_whether_says_nothing_and_a_condition_is_seen_in_its_forms(logon_case, line, failed,
                                                                                 succeeded):
    cites = cite_by_code(logon_case)
    assert polarity(logon_case, line.format(cites["4625"])) == failed
    assert polarity(logon_case, line.format(cites["4624"])) == succeeded


def seals_of(case):
    from test_core_seal_hardening import viewer_an
    with viewer_an(case) as an:
        return an.execute("SELECT count(*) FROM approvals WHERE target_kind = 'report' AND decision = 'seal'"
                          ).fetchone()[0]


def test_rereview_a_receipt_place_taken_refuses_before_the_seal_and_a_failed_seal_leaves_no_file(tmp_path):
    from test_core_engine import cli
    from test_core_seal_hardening import PASS, Bare, approved_root, key_of
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape")
    taken = tmp_path / "taken.json"
    taken.write_text("someone's file", encoding="utf-8")
    refused = cli("seal", str(case.dir), "--receipt-out", str(taken), passphrase=PASS)
    assert refused.returncode == 2 and "exists" in refused.stdout + refused.stderr
    assert seals_of(case) == 0 and taken.read_text(encoding="utf-8") == "someone's file"
    fresh = tmp_path / "receipt.json"
    wrong = cli("seal", str(case.dir), "--receipt-out", str(fresh), passphrase="not the passphrase")
    assert wrong.returncode != 0 and not fresh.exists() and seals_of(case) == 0
    made = cli("seal", str(case.dir), "--receipt-out", str(fresh), passphrase=PASS)
    assert made.returncode == 0, made.stdout + made.stderr
    approval, sha = made.stdout.split()
    assert seals_of(case) == 1 and json.loads(fresh.read_text(encoding="utf-8"))["snapshot_sha256"] == sha


def test_rereview_a_powershell_window_says_no_change_was_looked_for(case):
    """Script block logging keeps no record of being switched, and 4719 is in Security only: the bracket rests on
    the two records alone, and the basis says no change was counted."""
    case.stream([rec("before", at=T - 10 * MINUTE, channel="Microsoft-Windows-PowerShell/Operational", lane="process",
                     columns={"event_code": "4104"}, attrs={"record_id": 1}),
                 rec("after", at=T + 20 * MINUTE, channel="Microsoft-Windows-PowerShell/Operational", lane="process",
                     columns={"event_code": "4104"}, attrs={"record_id": 2})])
    with reader(case) as conn:
        found = expect.evaluate(conn, "ps_script_block", SHORT)
    (basis,) = found.logging_basis
    assert basis["proof"] == "bracketed" and basis["assumes"] == "recording_unchanged"
    assert "change_codes" not in basis and "audit_policy_changes_seen" not in basis
    with reader(case) as conn:                                    # Security still counts 4719
        security = expect.evaluate(conn, "win_process_creation", {**SHORT, "process": "evil.exe"})
    assert all(b.get("change_codes") == ["4719"] for b in security.logging_basis)
