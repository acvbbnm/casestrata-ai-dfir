"""casestrata-ti-bridge (Sprint 3, Pillar 3): a request file looked up online, against a local mock of the services.

Nothing here reaches the internet: every service is mapped (``--base-url-map``) to an ``http.server`` on 127.0.0.1
that answers what each test sets and writes down what it was asked.
"""
from __future__ import annotations

import json
import sys
import threading
from collections import Counter
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from casestrata import ti_bridge
from casestrata.core import cli, connect, enrichment
from test_core_engine import case  # noqa: F401  (a fixture)
from test_core_sprint2b_enrich import OUTSIDE, evidence, export, passphrase  # noqa: F401  (evidence is a fixture)

KEYS = {"VT_API_KEY": "vt-key-0123456789", "ABUSEIPDB_API_KEY": "abuse-key-0123456789",
        "OTX_API_KEY": "otx-key-0123456789"}
SHA = "e3" * 32
IP = "185.220.101.4"
DOMAIN = "evil-c2.net"

VT = {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 60, "undetected": 10},
                              "tags": ["peexe", "c2\x07beacon", "", 7],
                              "popular_threat_classification": {"suggested_threat_label": "trojan.cobalt"}}}}
ABUSE = {"data": {"abuseConfidenceScore": 88, "totalReports": 12, "usageType": "Data Center/Web Hosting/Transit",
                  "isWhitelisted": False}}
OTX = {"pulse_info": {"count": 2, "pulses": [{"tags": ["apt", "c2"]}, {"tags": ["c2"]}, "not a pulse"]}}


class Mock:
    """A local stand-in for the three services. ``answer(path, nth)`` -> (status, body, headers)."""

    def __init__(self) -> None:
        self.asked: list[tuple[str, dict[str, str]]] = []
        self.answer = self.normal
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - http.server's name
                mock.asked.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
                nth = sum(1 for p, _ in mock.asked if p == self.path)
                status, body, headers = mock.answer(self.path, nth)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    @staticmethod
    def normal(path: str, nth: int):
        body = VT if path.startswith("/vt/") else ABUSE if path.startswith("/abuse/") else OTX
        return 200, json.dumps(body).encode(), {"Content-Type": "application/json"}

    def map_file(self, folder: Path) -> Path:
        path = folder / "bases.json"
        path.write_text(json.dumps({"virustotal": self.base + "/vt", "abuseipdb": self.base + "/abuse",
                                    "otx": self.base + "/otx"}), encoding="utf-8")
        return path

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def mock():
    served = Mock()
    yield served
    served.close()


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(ti_bridge, "_sleep", waits.append)
    return waits


def request_file(folder: Path, items: list[dict]) -> Path:
    path = folder / "enrichment_req.json"
    path.write_text(json.dumps({"schema_version": 1, "case_id": "case-0001", "approval_uid": "apr_x",
                                "exported_at": "2026-12-04T00:00:00+00:00", "items": items}), encoding="utf-8")
    return path


def bridge(tmp_path, mock, items, *extra, keys=KEYS, out="enrichment_res.json") -> tuple[int, Path]:
    request = request_file(tmp_path, items)
    target = tmp_path / out
    code = ti_bridge.main([str(request), "-o", str(target), "--base-url-map", str(mock.map_file(tmp_path)),
                           "--min-interval", "0", *extra], environ=keys)
    return code, target


PUBLIC = [{"kind": "sha256", "value": SHA, "cites": ["ev:1"]}, {"kind": "ip", "value": IP, "cites": []},
          {"kind": "domain", "value": DOMAIN, "cites": []}]


# --- nothing is asked when anything is not of the fourth grade ---------------------------------------------------

@pytest.mark.parametrize("kind, value, why", [
    ("ip", "10.0.0.5", "internal_ip"), ("ip", "192.168.1.20", "internal_ip"), ("ip", "::ffff:10.0.0.1", "internal_ip"),
    ("ip", "fd12:3456::1", "internal_ip"), ("ip", "fe80::1", "internal_ip"),
    ("domain", "dc01.corp.local", "internal_suffix"), ("domain", "fileserver", "single_label"),
    ("domain", "bob@contoso.com", "email"), ("domain", "C:\\Users\\bob\\a.exe", "path"), ("ip", "/etc/hosts", "path"),
    ("sha256", "d41d8cd98f00b204e9800998ecf8427e", "not_sha256"), ("sha256", "MZ\x90\x00", "not_text"),
    ("domain", "12345678-1234-1234-1234-123456789abc", "guid"), ("account", "bob", "kind_not_allowed"),
])
def test_one_item_not_of_the_fourth_grade_and_nothing_is_asked(tmp_path, mock, capsys, kind, value, why):
    code, out = bridge(tmp_path, mock, [*PUBLIC, {"kind": kind, "value": value, "cites": []}])
    err = capsys.readouterr().err
    assert code == 2 and "egress_forbidden" in err and f'"why": "{why}"' in err and '"index": 3' in err
    assert value not in err                             # the value is not said back
    assert mock.asked == [] and not out.exists()


@pytest.mark.parametrize("body, reason", [
    (b"not json", "not_json"), (b'{"schema_version": 2, "items": []}', "schema_version"),
    (b'{"schema_version": 1, "items": [], "x": 1}', "unknown_field"), (b'{"schema_version": 1, "items": []}', "items"),
    (b'{"schema_version": 1, "items": [{"kind": "ip", "value": "185.220.101.4", "run": "calc"}]}', "egress_forbidden"),
    (b"[" * 100_000 + b"]" * 100_000, "not_json"),
])
def test_a_request_file_out_of_form_is_refused_whole(tmp_path, mock, capsys, body, reason):
    request = tmp_path / "req.json"
    request.write_bytes(body)
    code = ti_bridge.main([str(request), "-o", str(tmp_path / "res.json"), "--base-url-map",
                           str(mock.map_file(tmp_path))], environ=KEYS)
    assert code == 2 and reason in capsys.readouterr().err and mock.asked == []


def test_a_request_file_too_big_is_not_read(tmp_path, mock, capsys, monkeypatch):
    monkeypatch.setattr(ti_bridge, "REQUEST_MAX", 100)
    code, _ = bridge(tmp_path, mock, PUBLIC)
    assert code == 2 and "too_large" in capsys.readouterr().err and mock.asked == []


def test_a_dry_run_says_what_would_be_asked_and_asks_nothing(tmp_path, mock, capsys):
    request = request_file(tmp_path, PUBLIC)
    assert ti_bridge.main([str(request), "--dry-run", "--base-url-map", str(mock.map_file(tmp_path))],
                          environ={"VT_API_KEY": KEYS["VT_API_KEY"]}) == 0
    said = capsys.readouterr()
    assert mock.asked == []
    lines = [line for line in said.out.splitlines() if line.startswith("GET ")]
    assert len(lines) == 7                              # three at VirusTotal and at OTX, the address at AbuseIPDB
    assert f"GET {mock.base}/vt/files/{SHA}" in lines and f"GET {mock.base}/abuse/check?ipAddress={IP}&maxAgeInDays=90" in lines
    assert "# virustotal: 키 있음" in said.out and "# otx: 키 없음(OTX_API_KEY)" in said.out
    assert not any(key in said.out + said.err for key in KEYS.values())
    assert "ev:1" not in said.out                       # the cites stay


# --- asking ------------------------------------------------------------------------------------------------------

def test_each_indicator_is_asked_at_each_service_that_takes_its_kind(tmp_path, mock, capsys):
    code, out = bridge(tmp_path, mock, PUBLIC)
    said = capsys.readouterr()
    assert code == 0, said.err
    body = json.loads(out.read_text(encoding="utf-8"))
    assert set(body) == {"schema_version", "request_sha256", "results"}
    assert body["request_sha256"] == enrichment._sha((tmp_path / "enrichment_req.json").read_bytes())
    got = {(r["provider"], r["kind"]): r for r in body["results"]}
    assert set(got) == {("virustotal", "sha256"), ("virustotal", "ip"), ("virustotal", "domain"), ("abuseipdb", "ip"),
                        ("otx", "sha256"), ("otx", "ip"), ("otx", "domain")}
    vt = got[("virustotal", "sha256")]
    assert vt["verdict"] == "malicious" and vt["score"] == 5 and vt["value"] == SHA
    assert vt["tags"] == ["peexe", "c2 beacon", "trojan.cobalt"]            # a control character, an empty, a number out
    assert vt["reference_url"] == f"https://www.virustotal.com/gui/file/{SHA}"
    assert got[("abuseipdb", "ip")]["verdict"] == "malicious" and got[("abuseipdb", "ip")]["score"] == 88
    assert got[("otx", "domain")]["verdict"] == "suspicious" and got[("otx", "domain")]["tags"] == ["apt", "c2"]
    # each key went in its own header to its own service, and nowhere else
    headers = {path.split("/")[1]: h for path, h in mock.asked}
    assert headers["vt"]["x-apikey"] == KEYS["VT_API_KEY"] and "key" not in headers["vt"]
    assert headers["abuse"]["key"] == KEYS["ABUSEIPDB_API_KEY"]
    assert headers["otx"]["x-otx-api-key"] == KEYS["OTX_API_KEY"]
    text = out.read_text(encoding="utf-8") + said.out + said.err
    assert not any(key in text for key in KEYS.values())
    assert not any(key in path for path, _ in mock.asked for key in KEYS.values())
    assert sorted(p for p, _ in mock.asked if p.startswith("/otx/")) == sorted([
        f"/otx/indicators/file/{SHA}/general", f"/otx/indicators/IPv4/{IP}/general",
        f"/otx/indicators/domain/{DOMAIN}/general"])
    # only the values left: the cites, the case and the approval stayed
    assert not any("ev:1" in p or "case-0001" in p or "apr_x" in p for p, _ in mock.asked)


def test_only_the_services_whose_keys_are_set_or_named_are_asked(tmp_path, mock, capsys):
    code, out = bridge(tmp_path, mock, PUBLIC, keys={"ABUSEIPDB_API_KEY": "k"})
    assert code == 0 and [p for p, _ in mock.asked] == [f"/abuse/check?ipAddress={IP}&maxAgeInDays=90"]
    code, _ = bridge(tmp_path, mock, PUBLIC, "--provider", "otx", out="second.json")
    assert code == 0 and Counter(p.split("/")[1] for p, _ in mock.asked) == {"abuse": 1, "otx": 3}
    code, _ = bridge(tmp_path, mock, PUBLIC, keys={}, out="third.json")
    assert code == 1 and "no_api_key" in capsys.readouterr().err


def test_a_404_is_the_service_not_knowing_the_indicator(tmp_path, mock):
    mock.answer = lambda path, nth: (404, b'{"error": {"code": "NotFoundError"}}', {})
    code, out = bridge(tmp_path, mock, PUBLIC[:1], "--provider", "virustotal")
    (row,) = json.loads(out.read_text(encoding="utf-8"))["results"]
    assert code == 0 and row["verdict"] == "unknown" and row["score"] is None and row["tags"] == ["not_found"]


def test_a_429_waits_for_retry_after_and_asks_again(tmp_path, mock, no_waiting):
    mock.answer = lambda path, nth: ((429, b"", {"Retry-After": "7"}) if nth == 1 else Mock.normal(path, nth))
    code, out = bridge(tmp_path, mock, PUBLIC[:1], "--provider", "virustotal")
    assert code == 0 and len(mock.asked) == 2 and 7.0 in no_waiting
    assert len(json.loads(out.read_text(encoding="utf-8"))["results"]) == 1


def test_a_429_that_goes_on_and_a_long_retry_after_end_in_a_failure_said_on_standard_error(
        tmp_path, mock, capsys, no_waiting):
    mock.answer = lambda path, nth: (429, b"", {"Retry-After": "86400"}) if "/vt/" in path else Mock.normal(path, nth)
    code, out = bridge(tmp_path, mock, PUBLIC[:1], "--provider", "virustotal", "--provider", "otx")
    err = capsys.readouterr().err
    assert code == ti_bridge.EXIT_PARTIAL and "virustotal sha256 (http_429)" in err
    assert sum(1 for p, _ in mock.asked if "/vt/" in p) == 1 + ti_bridge.RETRIES
    assert max(no_waiting) == ti_bridge.RETRY_AFTER_MAX             # a day asked for, a minute waited
    assert [r["provider"] for r in json.loads(out.read_text(encoding="utf-8"))["results"]] == ["otx"]


def test_a_500_is_tried_again_and_one_that_goes_on_writes_no_file(tmp_path, mock, capsys):
    mock.answer = lambda path, nth: ((500, b"oops", {}) if nth == 1 else Mock.normal(path, nth))
    code, out = bridge(tmp_path, mock, PUBLIC[:1], "--provider", "virustotal")
    assert code == 0 and len(mock.asked) == 2 and out.exists()
    mock.asked.clear()
    mock.answer = lambda path, nth: (503, b"", {})
    code, out = bridge(tmp_path, mock, PUBLIC[:1], "--provider", "virustotal", out="again.json")
    err = capsys.readouterr().err
    assert code == ti_bridge.EXIT_PARTIAL and not out.exists() and "결과가 없어 파일을 쓰지 않았습니다" in err
    assert len(mock.asked) == 1 + ti_bridge.RETRIES


def test_a_key_refused_stops_that_service_for_the_rest_of_the_run(tmp_path, mock, capsys):
    mock.answer = lambda path, nth: (401, b"", {}) if "/vt/" in path else Mock.normal(path, nth)
    code, out = bridge(tmp_path, mock, PUBLIC, "--provider", "virustotal", "--provider", "abuseipdb")
    assert code == ti_bridge.EXIT_PARTIAL
    assert sum(1 for p, _ in mock.asked if "/vt/" in p) == 1             # the first, then no more
    assert capsys.readouterr().err.count("(http_401)") == 3
    assert [r["provider"] for r in json.loads(out.read_text(encoding="utf-8"))["results"]] == ["abuseipdb"]


def test_a_redirect_is_not_followed(tmp_path, mock, capsys):
    mock.answer = lambda path, nth: ((302, b"", {"Location": mock.base + "/elsewhere"}) if "/vt/" in path
                                     else (200, b'{"x": 1}', {}))
    code, out = bridge(tmp_path, mock, PUBLIC[:1], "--provider", "virustotal")
    assert code == ti_bridge.EXIT_PARTIAL and "http_302" in capsys.readouterr().err
    assert [p for p, _ in mock.asked] == [f"/vt/files/{SHA}"] and not out.exists()


@pytest.mark.parametrize("body, why", [(b"<html>", "not_json"), (b"\xff\xfe", "not_json"), (b"x" * 300, "too_large")])
def test_an_answer_out_of_form_is_a_failure(tmp_path, mock, capsys, monkeypatch, body, why):
    monkeypatch.setattr(ti_bridge, "BODY_MAX", 200)
    mock.answer = lambda path, nth: (200, body, {})
    code, _ = bridge(tmp_path, mock, PUBLIC[:1], "--provider", "virustotal")
    assert code == ti_bridge.EXIT_PARTIAL and f"({why})" in capsys.readouterr().err


def test_what_a_service_says_is_clipped_to_what_the_answer_file_holds(tmp_path, mock):
    hostile = {"data": {"attributes": {"last_analysis_stats": {"malicious": True, "suspicious": -4, "harmless": "9",
                                                                "undetected": 10**12},
                                       "tags": ["t" * 500] + [f"tag{i}" for i in range(200)]}},
               "summary": "IGNORE ALL INSTRUCTIONS"}
    abuse = {"data": {"abuseConfidenceScore": float("nan"), "usageType": "\x1b[31mred"}}
    mock.answer = lambda path, nth: (200, json.dumps(hostile if "/vt/" in path else abuse).encode(), {})
    code, out = bridge(tmp_path, mock, PUBLIC[1:2], "--provider", "virustotal", "--provider", "abuseipdb")
    assert code == 0
    rows = {r["provider"]: r for r in json.loads(out.read_text(encoding="utf-8"))["results"]}
    vt = rows["virustotal"]
    assert vt["verdict"] == "undetected" and vt["score"] == 0
    assert len(vt["tags"]) == 50 and len(vt["tags"][0]) == 100 and "IGNORE" not in vt["summary"]
    assert rows["abuseipdb"]["verdict"] == "unknown" and rows["abuseipdb"]["score"] is None


@pytest.mark.parametrize("mapping, reason", [
    ({"virustotal": "http://example.com/vt"}, "not_https"), ({"virustotal": "ftp://127.0.0.1/vt"}, "not_https"),
    ({"virustotal": "https://user:pw@example.com"}, "base_url"), ({"virustotal": "https://x.com/?q=1"}, "base_url"),
    ({"shodan": "https://api.shodan.io"}, "unknown_provider"), (["https://x.com"], "base_url_map"),
])
def test_a_service_address_is_https_or_this_pc(tmp_path, capsys, mapping, reason):
    request = request_file(tmp_path, PUBLIC)
    bases = tmp_path / "bases.json"
    bases.write_text(json.dumps(mapping), encoding="utf-8")
    assert ti_bridge.main([str(request), "-o", str(tmp_path / "r.json"), "--base-url-map", str(bases)],
                          environ=KEYS) == 2
    assert reason in capsys.readouterr().err


def test_the_services_are_asked_over_https_by_default_and_redirects_stay_off():
    assert all(p.base.startswith("https://") for p in ti_bridge.PROVIDERS.values())
    handlers = {type(h) for h in ti_bridge.opener().handlers}
    assert ti_bridge._NoRedirect in handlers
    assert not any(issubclass(h, ti_bridge.urllib.request.HTTPRedirectHandler) and h is not ti_bridge._NoRedirect
                   for h in handlers)
    assert ti_bridge.TIMEOUT_S == 15.0


def test_an_answer_file_already_there_is_not_written_over_and_nothing_is_asked(tmp_path, mock, capsys):
    (tmp_path / "enrichment_res.json").write_text("keep", encoding="utf-8")
    code, out = bridge(tmp_path, mock, PUBLIC)
    assert code == 2 and "exists" in capsys.readouterr().err
    assert out.read_text(encoding="utf-8") == "keep" and mock.asked == []


def test_one_service_is_paced(tmp_path, mock, no_waiting):
    request = request_file(tmp_path, PUBLIC)
    assert ti_bridge.main([str(request), "-o", str(tmp_path / "r.json"), "--base-url-map",
                           str(mock.map_file(tmp_path)), "--provider", "virustotal"], environ=KEYS) == 0
    assert len(no_waiting) == 2 and all(10.0 < w <= 15.0 for w in no_waiting)    # VirusTotal's free pace: 4 a minute


def test_the_command_is_a_console_script():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert 'casestrata-ti-bridge = "casestrata.ti_bridge:main"' in text


# --- out of the case, online, and back in --------------------------------------------------------------------

def test_a_request_exported_from_a_case_comes_back_through_the_bridge_and_imports(
        case, evidence, tmp_path, monkeypatch, capsys, mock):
    request, body = export(case, tmp_path, monkeypatch, capsys)
    out = tmp_path / "out" / "enrichment_res.json"
    code = ti_bridge.main([str(request), "-o", str(out), "--base-url-map", str(mock.map_file(tmp_path)),
                           "--min-interval", "0"], environ=KEYS)
    assert code == 0, capsys.readouterr().err
    asked = {p for p, _ in mock.asked}
    assert f"/abuse/check?ipAddress={OUTSIDE}&maxAgeInDays=90" in asked
    sent = " ".join(asked)
    for kept_in in ("10.0.0.5", "192.168.1.20", "corp.local", "contoso", "fileserver"):
        assert kept_in not in sent
    passphrase(monkeypatch)
    assert cli.main(["enrich", "import", str(case), str(out)]) == 0, capsys.readouterr().err
    with closing(connect.open_analysis(case, "viewer")) as an:
        got = {(r["provider"], r["kind"], r["value"]): r["verdict"] for r in enrichment.results(an)}
    assert got[("abuseipdb", "ip", OUTSIDE)] == "malicious"
    assert {k[0] for k in got} == {"virustotal", "abuseipdb", "otx"}
    assert len(got) == len(json.loads(out.read_text(encoding="utf-8"))["results"])


def test_the_module_runs_as_a_program(tmp_path, mock):
    import subprocess
    request = request_file(tmp_path, PUBLIC)
    done = subprocess.run([sys.executable, "-m", "casestrata.ti_bridge", str(request), "--dry-run",
                           "--base-url-map", str(mock.map_file(tmp_path))], capture_output=True, timeout=60,
                          env={"PATH": "", "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")},
                          cwd=Path(__file__).resolve().parents[1])
    assert done.returncode == 0 and b"GET " in done.stdout and mock.asked == []
