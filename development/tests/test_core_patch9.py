"""Patch 9: what an independent forensic review of v2-core found, each held by a test written before it was mended.

    1  a record whose time is uncertain (an hour, a wall clock told twice) and whose possible times meet the window
       was passed over: the largest uncertainty was looked for among the records already in the window, so the
       window was never widened for it, and the result was ``absent`` with no reason
    2  a run in Docker named the image by its tag again after the image's ID was written down: a tag moved meanwhile
       gives output of another image under the ID written
    3  a folder or a file the engine could not look at among what a program wrote was passed over in silence; the
       work folder of a run with a path past 260 characters was not removed
    4  a subkey list of a hive that did not read on the way to a key was taken for no such key
    5  a sample was written into the folder a person named before the approval was checked; the folder was not in
       what the person signed; the mark of a downloaded file that could not be written was not said
    6  a TI service address mapped to any HTTPS host got the real key; a single guest account named a tenant
    7  ``absent`` that rests on 4688 seen once says what it rests on
    8  the TI export dialog says a person decides what is confidential
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pytest

from casestrata import ti_bridge
from casestrata.core import accuracy, connect, control, docx, expect, frames, report, sample_export, seal, timeliner
from casestrata.core.accessor.spool import SPOOL_DIR
from casestrata.core.accuracy import HOUR, SECOND, T0, WINDOW, Builder, security
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import engine, tools
from casestrata.core.parsers import ParseIssue, windows_registry
from casestrata.core.parsers.registry_artifacts import SCOPES
from test_core_engine import PASSPHRASE, case, query  # noqa: F401  (case is a fixture)
from test_core_sprint3_static import analysis_rows, cite_of, evidence  # noqa: F401  (evidence is a fixture)

HERE = Path(__file__).parent
ROOT = HERE.parent
FAKE_7Z = HERE / "fake_7z.py"
FAKE_DOCKER = HERE / "fake_docker.py"
windows = pytest.mark.skipif(os.name != "nt", reason="the stand-ins are .cmd files, and the 260-character limit is Windows'")


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


# --- 1 and 7: absence -----------------------------------------------------------------------------------------------

def _record(ref: str, at: int, code: str, *, unc: int = 0, conf: str = "exact", basis: str = "utc_by_format",
            channel: str = "Security", artifact: str = "evtx", lane: str = "auth", record_id: int | None = None,
            **columns) -> frames.Record:
    attrs = {"record_id": record_id} if record_id is not None else {}
    time = frames.EventTime("time", "event", at, None, unc, str(at), basis, conf)
    norm = frames.Norm(artifact, "ws01", channel, lane, {"event_code": code, **columns}, attrs, code, (time,))
    fields = {"ref": ref, "code": code, **{k: str(v) for k, v in columns.items()}}
    return frames.Record(f"off:{ref}", fields, json.dumps(fields).encode(), norm)


def _judge(tmp_path: Path, records: list[frames.Record], template: str, params: dict, artifact: str = "evtx"):
    built = Builder(tmp_path)
    try:
        built.stream(records, artifact=artifact)
    finally:
        built.conn.close()
    with closing(connect.open_evidence(built.dir, "viewer")) as conn:
        return expect.evaluate(conn, template, params)


def _overlap(verdict) -> list[dict]:
    return [r for r in verdict.reasons if r["code"] == "ambiguous_time" and r.get("why") == "time_uncertainty_overlap"]


def test_a_logon_half_an_hour_before_the_window_with_an_hour_of_uncertainty_is_no_absence(tmp_path):
    """Astra (a): the Security log whole, mallory's 4624 30 minutes before the window, an hour either way."""
    logs = security()
    at = WINDOW["from_us"] - 30 * 60 * SECOND
    index = next(i for i, r in enumerate(logs) if r.norm.times[0].ts_us == at)
    logs[index] = _record("m", at, "4624", unc=HOUR, conf="assumed", basis="host_config", record_id=index + 1,
                          target_account="mallory", outcome="success")
    verdict = _judge(tmp_path, logs, "win_logon_success", {**WINDOW, "account": "mallory"})
    assert verdict.result == "unverifiable"
    found, = _overlap(verdict)
    assert found["near_window"] == 1 and found["unc_us"] == HOUR
    assert verdict.widened[0] <= at + HOUR - expect.policy_mod.builtin().clock_skew_us


def test_an_exact_logon_half_an_hour_before_the_window_still_leaves_absent(tmp_path):
    logs = security()
    at = WINDOW["from_us"] - 30 * 60 * SECOND
    index = next(i for i, r in enumerate(logs) if r.norm.times[0].ts_us == at)
    logs[index] = _record("m", at, "4624", record_id=index + 1, target_account="mallory", outcome="success")
    verdict = _judge(tmp_path, logs, "win_logon_success", {**WINDOW, "account": "mallory"})
    assert (verdict.result, verdict.reasons) == ("absent", ())


def _utc(*parts: int) -> int:
    return (int(datetime(*parts, tzinfo=timezone.utc).timestamp())) * SECOND


def test_an_ssh_logon_on_the_night_new_york_falls_back_is_no_absence(tmp_path):
    """Astra (b): 01:30 in New York on 2026-11-01 is 05:30 or 06:30 UTC; asked of 06:15 to 06:45 UTC."""
    told = timeliner.resolve("2026-11-01 01:30:00",
                             timeliner.TimeContext(tz_name="America/New_York", tz_basis="host_config"))
    assert (told.ts_us, told.ts_unc_us, told.tz_conf) == (_utc(2026, 11, 1, 5, 30), HOUR, "assumed")
    syslog = dict(channel="auth.log", artifact="syslog", lane="auth")
    logs = [_record("a", _utc(2026, 11, 1, 4, 0), "ssh_accepted", target_account="alice", **syslog),
            _record("m", told.ts_us, "ssh_accepted", unc=told.ts_unc_us, conf=told.tz_conf, basis=told.tz_basis,
                    target_account="mallory", **syslog),
            _record("b", _utc(2026, 11, 1, 8, 0), "ssh_accepted", target_account="alice", **syslog)]
    window = {"host": "ws01", "from_us": _utc(2026, 11, 1, 6, 15), "to_us": _utc(2026, 11, 1, 6, 45)}
    verdict = _judge(tmp_path, logs, "linux_ssh_login", {**window, "account": "mallory"}, artifact="syslog")
    assert verdict.result == "unverifiable"
    assert _overlap(verdict)


def test_absence_that_rests_on_4688_seen_once_says_what_it_rests_on(tmp_path):
    case_of = next(c for c in accuracy.CASES if c.name == "audit_on_absent")
    built = Builder(tmp_path)
    try:
        case_of.build(built)
    finally:
        built.conn.close()
    with closing(connect.open_evidence(built.dir, "viewer")) as conn:
        verdict = expect.evaluate(conn, case_of.template, case_of.params)
    assert verdict.result == "absent"                           # the bench's answer is kept
    basis, = verdict.logging_basis
    seen = T0 + 2 * 3600 * SECOND + 600 * SECOND                 # patch 9-3: a 4688 in the window, not before it
    assert basis == {"event_code": "4688", "min_count": 1, "proof": "in_window", "last_seen_us": seen,
                     "next_seen_us": None, "max_age_us": expect.MAX_LOGGING_AGE_US, "before_window_us": 0,
                     "assumes": "audit_policy_unchanged", "audit_policy_changes_seen": 0,
                     "change_codes": ["4719"]}               # the review of 9-3: what a change is, said


def test_the_accuracy_bench_still_passes(tmp_path):
    assert accuracy.run(tmp_path).passed


# --- 2: Docker ------------------------------------------------------------------------------------------------------

@windows
def test_every_run_in_docker_names_the_image_by_the_id_written_down(tmp_path):
    sys.path.insert(0, str(HERE))
    from fake_docker import IMAGE_ID
    seen = tmp_path / "docker_seen.json"
    client = tmp_path / "docker.cmd"
    client.write_text(f'@"{sys.executable}" -I "{FAKE_DOCKER}" "{seen}" "{FAKE_7Z}" %*\r\n', encoding="ascii")
    work = tmp_path / "work"
    work.mkdir()
    copy = work / "input.7z"
    copy.write_bytes(b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(64))
    environ = {k: v for k, v in os.environ.items() if not k.startswith("CASESTRATA_")}
    environ.update({"CASESTRATA_TOOL_DOCKER": str(client), "CASESTRATA_TOOL_7Z_IMAGE": "7z:1"})
    ran = tools.run(tools.adapter("7z"), copy, work, environ=environ, sandbox=tools.DOCKER)
    calls = [c for c in json.loads(seen.read_text(encoding="utf-8")) if c[0] == "run"]
    images = [c[c.index("--entrypoint") + 2] for c in calls]
    assert len(images) >= 2 and set(images) == {IMAGE_ID}          # the version run and the run itself
    assert ran.tool_sha256 ==bytes.fromhex(IMAGE_ID[len("sha256:"):])


# --- 3: what a program wrote that could not be looked at ------------------------------------------------------------

def _seven_folder(tmp_path: Path) -> tuple[Path, Path]:
    work = tmp_path / "work"
    top = work / "extracted"
    (top / "docs").mkdir(parents=True)
    (top / "docs" / "report.txt").write_bytes(b"in a folder\n")
    (top / "b.txt").write_bytes(b"beside it\n")
    (top / "c.txt").write_bytes(b"read\n")
    return work, top


def _refusing(monkeypatch, name: str, function: str) -> None:
    real = getattr(os, function)

    def refused(path, *args, **kwargs):
        if os.fspath(path).rstrip("\\/").endswith(name):
            raise PermissionError(13, "Access is denied", os.fspath(path))
        return real(path, *args, **kwargs)
    monkeypatch.setattr(tools.os, function, refused)


def test_a_folder_that_cannot_be_listed_is_said_and_counted(tmp_path, monkeypatch):
    work, top = _seven_folder(tmp_path)
    _refusing(monkeypatch, "docs", "scandir")
    output = work / "7z_manifest.jsonl"
    more = dict(tools._members([top], output, work, budget=2**30, code=0, said="", stopped=None))
    lines = _lines(output)
    assert {"kind": "refused", "tool": "7z", "name": "docs", "reason": "unlistable: PermissionError"} in lines
    assert {line["name"] for line in lines if line["kind"] == "object"} == {"b.txt", "c.txt"}
    assert (more["members"]["kept"], more["members"]["refused"]) == (2, 1)


def test_a_file_that_cannot_be_looked_at_is_said_and_counted(tmp_path, monkeypatch):
    work, top = _seven_folder(tmp_path)
    _refusing(monkeypatch, "b.txt", "lstat")
    output = work / "7z_manifest.jsonl"
    more = dict(tools._members([top], output, work, budget=2**30, code=0, said="", stopped=None))
    assert {"kind": "refused", "tool": "7z", "name": "b.txt", "reason": "unreadable: PermissionError"} in _lines(output)
    assert (more["members"]["kept"], more["members"]["refused"]) == (2, 1)


def test_a_mail_folder_that_cannot_be_listed_is_said(tmp_path, monkeypatch):
    work = tmp_path / "work"
    top = work / "mail"
    (top / "Inbox").mkdir(parents=True)
    (top / "Inbox" / "mbox").write_bytes(b"From a@b Mon Jan  1 00:00:00 2024\n\nhi\n")
    _refusing(monkeypatch, "Inbox", "scandir")
    output = work / "readpst.mbox"
    more = dict(tools._mailboxes([top], output, work, budget=2**30, code=0, said="", stopped=None))
    assert {"name": "Inbox", "taken": False, "reason": "unlistable: PermissionError"} in more["mailboxes"]["folders"]


def test_a_top_folder_that_cannot_be_listed_is_said(tmp_path, monkeypatch):
    work, top = _seven_folder(tmp_path)
    _refusing(monkeypatch, "extracted", "scandir")
    output = work / "7z_manifest.jsonl"
    more = dict(tools._members([top], output, work, budget=2**30, code=0, said="", stopped=None))
    assert _lines(output) == [{"kind": "refused", "tool": "7z", "name": ".", "reason": "unlistable: PermissionError"}]
    assert (more["members"]["kept"], more["members"]["refused"]) == (0, 1)


@windows
def test_a_tree_past_260_characters_is_removed_whole(tmp_path):
    work = tmp_path / ("w" * 60)
    deep = "\\\\?\\" + os.path.abspath(str(work / ("d" * 150) / ("e" * 100)))
    os.makedirs(deep)
    with open(deep + "\\" + "n" * 120 + ".txt", "wb") as handle:
        handle.write(b"x")
    assert tools.remove_tree(work) is True
    assert not os.path.exists("\\\\?\\" + os.path.abspath(str(work)))


@pytest.fixture
def boxed(case, tmp_path, monkeypatch):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "box.7z").write_bytes(b"7z\xbc\xaf\x27\x1c\x00\x04" + os.urandom(512))
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "register_root", {"path": str(folder), "label": "kape", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert engine.Engine(case, workers=2).run(once=True)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert engine.Engine(case, workers=2).run(once=True)
    seen = tmp_path / "7z_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_7Z", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_7Z_ARGS", json.dumps(
        ["-I", str(FAKE_7Z), str(seen), "x", "-y", "-bd", "-p", "-o{outdir}/extracted", "{input}"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    seen.with_name("7z_mode.txt").write_text("long", encoding="utf-8")
    return seen


@windows
def test_the_work_folder_of_a_run_whose_member_is_past_260_characters_is_removed(case, boxed, capsys):
    from casestrata.core import cli, ids
    sys.path.insert(0, str(HERE))
    from fake_7z import LONG_FOLDER, LONG_NAME
    (uid,), = query(case, "SELECT stream_uid FROM streams WHERE lineage LIKE '%/box.7z' AND origin = 'original'")
    assert cli.main(["tool", str(case), "7z", ids.format_cite("st", bytes(uid))]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    engine.Engine(case, workers=2).run(once=True)
    with closing(connect.open_control(case)) as conn:
        done = control.get(conn, job_uid)
    assert done.state == "finished", done.error_detail
    paths = {path for (path,) in query(case, "SELECT file_path FROM events WHERE artifact = 'archive_manifest'")}
    assert f"{LONG_FOLDER}/{LONG_NAME}" in paths
    spool = Path(case) / SPOOL_DIR
    assert [p.name for p in spool.iterdir() if p.name.startswith(engine.TOOL_WORK)] == []


# --- 4: a hive -------------------------------------------------------------------------------------------------------

class _Unlisted:
    """A key whose subkey list does not read (a damaged index)."""
    subkey_count = 3
    values_count = 0
    name = ""

    def iter_subkeys(self):
        raise ValueError("bad subkey index")


def test_a_subkey_list_that_does_not_read_on_the_way_to_a_key_is_said():
    kind = next(k for k in SCOPES if k != "system")
    hive = type("Hive", (), {"root": _Unlisted()})()
    issues = [i for i in windows_registry._walk(hive, kind) if isinstance(i, ParseIssue)]
    unread = [i for i in issues if i.reason == "subkeys_unreadable"]
    assert len(unread) == 1 and unread[0].lost == 3 and unread[0].severity == "degraded"
    assert "bad subkey index" in unread[0].sample


# --- 5: a sample let out --------------------------------------------------------------------------------------------

def _key(case):
    with closing(connect.open_analysis(case, "viewer")) as an:
        return seal.open_key(an, PASSPHRASE)


def test_the_folder_a_sample_goes_to_is_what_the_person_signs(case, evidence, tmp_path):
    named = cite_of(case, "agent.exe")
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    key = _key(case)
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        shown = sample_export.review(ev, an, named, str(first))
        assert shown["proposal"]["destination"] == os.path.realpath(first)
        with pytest.raises(CaseStrataError) as caught:
            sample_export.extract(case, ev, an, key, shown["view_digest"], named, str(second))
    assert caught.value.code == "E_DIGEST_MISMATCH"
    assert list(second.iterdir()) == [] and list(first.iterdir()) == []
    assert analysis_rows(case, "SELECT count(*) FROM approvals WHERE target_id LIKE 'sample_export:%'") == [(0,)]


def test_nothing_is_written_to_the_folder_before_the_approval_holds(case, evidence, tmp_path, monkeypatch):
    named = cite_of(case, "agent.exe")
    out = tmp_path / "samples"
    out.mkdir()
    made: list[str] = []
    real = tempfile.mkstemp

    def mkstemp(*args, **kwargs):
        made.append(str(kwargs.get("dir")))
        return real(*args, **kwargs)
    monkeypatch.setattr(sample_export.tempfile, "mkstemp", mkstemp)
    key = _key(case)
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        with pytest.raises(CaseStrataError) as caught:
            sample_export.extract(case, ev, an, key, '"' + "0" * 64 + '"', named, str(out))
    assert caught.value.code == "E_DIGEST_MISMATCH"
    assert made == [] and list(out.iterdir()) == []


def test_a_mark_of_a_download_that_could_not_be_written_is_said(case, evidence, tmp_path, monkeypatch):
    named = cite_of(case, "agent.exe")
    out = tmp_path / "samples"
    out.mkdir()

    def refused(path, *args, **kwargs):
        if str(path).endswith(":Zone.Identifier"):
            raise PermissionError(13, "Access is denied", str(path))
        return open(path, *args, **kwargs)
    monkeypatch.setattr(sample_export, "open", refused, raising=False)
    monkeypatch.setattr(sample_export.os, "name", "nt")
    key = _key(case)
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        shown = sample_export.review(ev, an, named, str(out))
        done = sample_export.extract(case, ev, an, key, shown["view_digest"], named, str(out))
    assert done["mark_of_the_web"] == "failed: PermissionError"
    meta = json.loads(Path(done["meta"]).read_text(encoding="utf-8"))
    assert meta["mark_of_the_web"] == "failed: PermissionError" and meta["destination"] == os.path.realpath(out)


# --- 6: the TI bridge and a tenant's name ---------------------------------------------------------------------------

def _bases(tmp_path: Path, mapping: dict) -> str:
    path = tmp_path / "bases.json"
    path.write_text(json.dumps(mapping), encoding="utf-8")
    return str(path)


def test_a_service_address_on_another_host_gets_no_key_unless_a_person_says_so(tmp_path):
    path = _bases(tmp_path, {"virustotal": "https://ti.example.net/vt"})
    with pytest.raises(CaseStrataError) as caught:
        ti_bridge._base_urls(path)
    assert caught.value.detail["reason"] == "custom_host" and caught.value.detail["provider"] == "virustotal"
    assert ti_bridge._base_urls(path, allow_custom_host=True)["virustotal"] == "https://ti.example.net/vt"
    for here in ("http://127.0.0.1:8080/vt", "https://localhost:8443/vt", "https://www.virustotal.com/api/v3"):
        assert ti_bridge._base_urls(_bases(tmp_path, {"virustotal": here}))["virustotal"] == here


def test_the_bridge_refuses_another_host_from_its_command_line(tmp_path, capsys):
    from test_ti_bridge import PUBLIC, request_file
    request = request_file(tmp_path, PUBLIC)
    path =_bases(tmp_path, {"otx": "https://ti.example.net/otx"})
    assert ti_bridge.main([str(request), "--dry-run", "--base-url-map", path], environ={}) == 2
    assert "custom_host" in capsys.readouterr().err
    assert "--allow-custom-host" in ti_bridge._parser().format_help()


GUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


def test_a_single_guest_account_does_not_name_the_tenant():
    host = {"kind": "host", "value": GUID}
    assert report.tenant_of([host, {"kind": "account", "value": "guest@partner.example"}]) is None
    # an attacker's own tenant signs in with an account of its *.onmicrosoft.com domain: one such account is no
    # ground that the domain is the victim tenant's
    assert report.tenant_of([host, {"kind": "account", "value": "evil@attacker.onmicrosoft.com"}]) is None
    assert report.tenant_of([host, {"kind": "account", "value": "guest@partner.onmicrosoft.com"}]) is None
    # a guest's UPN is minted by the tenant that invited it, under that tenant's own *.onmicrosoft.com domain
    assert report.tenant_of([host, {"kind": "account", "value": "kim_partner.example#EXT#@contoso.onmicrosoft.com"}]) \
        == "contoso.onmicrosoft.com"
    assert report.tenant_of([host, {"kind": "account", "value": "kim_partner.example#EXT#@contoso.com"}]) is None
    # patch 9-3: two accounts of one domain, without the case to say they are the tenant's members, name nothing
    assert report.tenant_of([host, {"kind": "account", "value": "admin@contoso.onmicrosoft.com"},
                             {"kind": "account", "value": "ops@contoso.onmicrosoft.com"}]) is None
    assert report.tenant_of([host, {"kind": "account", "value": "kim@contoso.com"},
                             {"kind": "account", "value": "lee@contoso.com"}]) is None
    # what a snapshot sealed before holds is what it shows
    assert docx.impact_value({"kind": "host", "value": GUID, "display": f"{GUID} (partner.example)"}) \
        == f"{GUID} (partner.example)"


# --- 8: the TI export dialog ----------------------------------------------------------------------------------------

def test_the_ti_export_dialog_says_a_person_decides_what_is_confidential():
    text = (ROOT / "casestrata" / "core" / "static" / "js" / "screens" / "tools.js").read_text(encoding="utf-8")
    dialog = text[text.index("async function tiExportDialog"):text.index("async function tiImportDialog")]
    assert "형식상 외부 지표입니다. 조직 기밀 해당 여부는 사람이 최종 확인 후 승인하세요." in dialog
    assert "4등급 지표" not in dialog
