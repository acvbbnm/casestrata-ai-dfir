"""Sprint 2A, the cases of a workspace folder and a case read with no terminal open.

- ``casestrata app <folder>``: the home page lists the cases of the folder, makes one (its folder, its
  databases, ``app.json`` with the original folder) and opens its viewer (``launch.ensure``, stubbed here).
- A viewer started with ``--engine`` runs the case's engine itself: a root registered with ``ingest`` is
  read with no ``casestrata engine`` typed anywhere.
- ``casestrata use <case>`` and ``casestrata mcp --current``.
"""
from __future__ import annotations

import http.client
import json
import time
import urllib.parse
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import cli, connect, current, launch, viewer, workspace
from casestrata.core.store import casedir

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


def call(port, method, path, *, body=None, token=None, match=None, host=None, origin=True):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    headers = {"Host": host or f"127.0.0.1:{port}"}
    if origin and method != "GET":
        headers["Origin"] = f"http://127.0.0.1:{port}"
    if token:
        headers["X-CS-Unlock"] = token
    if match:
        headers["If-Match"] = f'"{match}"'
    data = json.dumps(body).encode() if body is not None else None
    conn.request(method, path, body=data, headers=headers)
    reply = conn.getresponse()
    raw = reply.read()
    conn.close()
    kind = reply.getheader("Content-Type", "")
    return reply.status, (json.loads(raw) if raw and kind.startswith("application/json") else raw)


# --- the home page of a workspace ------------------------------------------------------------------

@pytest.fixture
def home(tmp_path, monkeypatch):
    opened: list[tuple[Path, dict]] = []

    def ensure(case_dir, **kw):
        opened.append((Path(case_dir), kw))
        return "http://127.0.0.1:1/"
    monkeypatch.setattr(launch, "ensure", ensure)
    folder = tmp_path / "ws"
    folder.mkdir()
    (tmp_path / "original").mkdir()
    (tmp_path / "rules").mkdir()
    server = workspace.serve(folder)
    yield server.server_address[1], folder, tmp_path, opened
    server.shutdown()
    server.server_close()


def test_the_home_page_makes_a_case_lists_it_and_opens_its_viewer_with_the_engine(home):
    port, folder, base, opened = home
    status, page = call(port, "GET", "/")
    assert status == 200 and b"home.js" in page
    assert call(port, "GET", "/api/workspace")[1] == {"folder": str(folder.resolve()), "cases": []}
    status, made = call(port, "POST", "/api/cases", body={"name": "사건 01", "original": str(base / "original"),
                                                          "rules": [str(base / "rules")]})
    assert status == 200 and made["name"] == "사건 01" and made["url"] == "http://127.0.0.1:1/"
    case = folder / "사건 01"
    assert (case / "evidence.sqlite").is_file() and (case / "control.sqlite").is_file()
    assert workspace.read_app(case) == {"original": str(base / "original"), "rules": [str(base / "rules")]}
    assert opened[-1] == (case.resolve(), {"browser": False, "engine": True})
    listed = call(port, "GET", "/api/workspace")[1]["cases"]
    assert [c["name"] for c in listed] == ["사건 01"] and listed[0]["roots"] == 0
    assert listed[0]["app"]["original"] == str(base / "original")
    status, again = call(port, "POST", "/api/cases/open", body={"name": "사건 01"})
    assert status == 200 and again["url"] == "http://127.0.0.1:1/" and len(opened) == 2


def test_what_the_home_page_refuses(home):
    port, folder, base, opened = home
    original = str(base / "original")
    for name in ("CON", "../up", "a/b", "", "x" * 80):
        status, body = call(port, "POST", "/api/cases", body={"name": name, "original": original})
        assert (status, body["code"]) == (400, "E_INVALID_PARAMS"), name
    status, body = call(port, "POST", "/api/cases", body={"name": "s", "original": "\\\\host\\share\\ev"})
    assert (status, body["code"]) == (400, "E_INVALID_PARAMS") and body["detail"]["field"] == "원본 폴더"
    status, body = call(port, "POST", "/api/cases", body={"name": "s", "original": str(base / "missing")})
    assert body["code"] == "E_INVALID_PARAMS"
    # the original folder holds the workspace: the case would be under the evidence
    status, body = call(port, "POST", "/api/cases", body={"name": "s", "original": str(base)})
    assert body["code"] == "E_OUTPUT_UNDER_INPUT" and not (folder / "s").exists()
    assert call(port, "POST", "/api/cases", body={"name": "s", "original": original})[0] == 200
    status, body = call(port, "POST", "/api/cases", body={"name": "s", "original": original})
    assert body["code"] == "E_INVALID_PARAMS"
    status, body = call(port, "POST", "/api/cases/open", body={"name": "없음"})
    assert (status, body["code"]) == (404, "E_NOT_FOUND")
    assert len(opened) == 1


def test_another_host_or_page_is_turned_away(home):
    port, *_ = home
    status, body = call(port, "GET", "/api/workspace", host="evil.example")
    assert (status, body["code"]) == (403, "E_ORIGIN_REJECTED")
    status, body = call(port, "POST", "/api/cases", body={"name": "s"}, origin=False)
    assert (status, body["code"]) == (403, "E_ORIGIN_REJECTED")
    status, body = call(port, "POST", "/api/cases/open", body=["not", "an", "object"])
    assert (status, body["code"]) == (400, "E_INVALID_PARAMS")


def test_app_json_that_cannot_be_read_is_nothing(tmp_path):
    assert workspace.read_app(tmp_path) == {}
    (tmp_path / "app.json").write_text("[1, 2]", encoding="utf-8")
    assert workspace.read_app(tmp_path) == {}
    (tmp_path / "app.json").write_text(json.dumps({"original": "C:\\ev", "rules": ["a", 3]}), encoding="utf-8")
    assert workspace.read_app(tmp_path) == {"original": "C:\\ev"}


# --- a viewer that runs the engine itself ----------------------------------------------------------

def test_a_case_made_on_the_home_page_is_read_with_no_engine_typed(tmp_path, monkeypatch):
    """Home page → the original folder the person gave → the viewer proposes it (``/api/app``, what
    ``common.appProposal`` asks for) → signed with ``ingest`` → the viewer's engine reads it."""
    folder = tmp_path / "ws"
    folder.mkdir()
    evidence = tmp_path / "ev"
    evidence.mkdir()
    (evidence / "notes.log").write_text("2026-12-03 10:00:00 one\n2026-12-03 10:00:01 two\n", encoding="utf-8")
    monkeypatch.setattr(launch, "ensure", lambda case_dir, **kw: "http://127.0.0.1:1/")
    workspace.Workspace(folder).create("case", str(evidence))
    case = folder / "case"
    server = viewer.serve(case, kdf_params=FAST, engine=True)
    port = server.server_address[1]
    try:
        server.app.keeper.look_s = 0.2
        app = call(port, "GET", "/api/app")[1]
        assert (app["app"], app["roots"]) == ({"original": str(evidence), "rules": []}, 0)
        token = call(port, "POST", "/api/setup", body={"passphrase": PASS})[1]["token"]
        proposal = {"path": app["app"]["original"], "label": "ev", "source_class": "collection", "ingest": True}
        view = call(port, "GET", "/api/review/evidence_root/ev?decision=authorize&proposal="
                    + urllib.parse.quote(json.dumps(proposal)))[1]
        status, body = call(port, "POST", "/api/roots", token=token, match=view["view_digest"],
                            body={"path": str(evidence), "label": "ev", "ingest": True, "passphrase": PASS})
        assert status == 200, body
        deadline = time.monotonic() + 180
        sealed = 0
        while time.monotonic() < deadline:
            with closing(connect.open_evidence(case, "viewer")) as ev:
                sealed = ev.execute("SELECT count(*) FROM streams WHERE sealed = 1").fetchone()[0]
            if sealed:
                break
            time.sleep(0.5)
        log = (case / "engine.log").read_text("utf-8", "replace") if (case / "engine.log").exists() else ""
        assert sealed >= 1, log[-2000:]
        assert server.app.keeper.started >= 1
        engine = call(port, "GET", "/api/overview")[1]["engine"]
        assert engine["managed"] is True
    finally:
        server.app.keeper.stop()
        server.shutdown()
        server.server_close()


def test_an_engine_that_failed_is_not_started_again_at_once(tmp_path, monkeypatch):
    from casestrata.core import engine_keeper
    keeper = engine_keeper.EngineKeeper(tmp_path, lambda: True)
    monkeypatch.setattr(keeper, "command", lambda: [__import__("sys").executable, "-c", "raise SystemExit(5)"])
    assert keeper.look() is True
    keeper.process.wait(30)
    assert keeper.look() is False and keeper.last_exit == 5          # within the minute: not again
    keeper.retry_s = 0
    assert keeper.look() is True
    keeper.process.wait(30)
    keeper.stop()


# --- the current case ------------------------------------------------------------------------------

@pytest.fixture
def at_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    case = tmp_path / "case"
    casedir.create(case)
    return home, case


def test_use_names_the_current_case_and_mcp_current_serves_it(at_home, monkeypatch, capsys):
    home, case = at_home
    assert current.path() == home / ".casestrata" / "current_case"
    assert cli.main(["mcp", "--current"]) != 0
    assert "E_NOT_FOUND" in capsys.readouterr().err
    assert cli.main(["use", str(case)]) == 0
    assert capsys.readouterr().out.strip() == str(case.resolve())
    assert current.read() == case.resolve()
    assert cli.main(["use"]) == 0 and capsys.readouterr().out.strip() == str(case.resolve())
    given: list[list[str]] = []
    from casestrata.core import mcp_server
    monkeypatch.setattr(mcp_server, "main", lambda argv: given.append(argv) or 0)
    assert cli.main(["mcp", "--current", "--http", "--port", "0"]) == 0
    assert given[-1] == [str(case.resolve()), "--http", "--port", "0"]
    assert cli.main(["mcp", str(case), "--current"]) != 0
    assert "E_INVALID_PARAMS" in capsys.readouterr().err
    assert cli.main(["mcp", str(case), "--isolation", "mcp_only_no_web_search"]) == 0
    assert given[-1] == [str(case), "--isolation", "mcp_only_no_web_search"]


def test_a_current_case_that_is_gone_or_was_never_a_case_is_an_error(at_home, tmp_path):
    from casestrata.core.errors import CaseStrataError
    _, case = at_home
    with pytest.raises(CaseStrataError) as caught:
        current.write(tmp_path)                                     # not a case folder
    assert caught.value.code == "E_NOT_FOUND"
    current.write(case)
    for name in ("evidence.sqlite", "control.sqlite"):
        (case / name).rename(case / (name + ".gone"))
    with pytest.raises(CaseStrataError) as caught:
        current.read()
    assert caught.value.code == "E_NOT_FOUND"
    current.path().write_text("relative\\path", encoding="utf-8")
    with pytest.raises(CaseStrataError) as caught:
        current.read()
    assert caught.value.code == "E_INVALID_PARAMS"
