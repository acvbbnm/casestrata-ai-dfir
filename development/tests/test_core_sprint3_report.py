"""The KISA report of Sprint 3 (Pillar 4): the cover filled from the case when nobody wrote it, and the appendix
of static findings, both in the body only when they apply, so that a report sealed before reads byte for byte
as it did.
"""
from __future__ import annotations

import io
import subprocess
import sys
import types
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, decide, docx, report, seal, static_findings
from test_core_engine import PASSPHRASE, case  # noqa: F401  (case is a fixture)
from test_core_sprint3_static import cite_of, evidence  # noqa: F401  (evidence is a fixture)

ROOT = Path(__file__).resolve().parents[1]
BASE = "5639cfc"            # the commit before Sprint 3: its renderer is the one a sealed report was read with


def opened(case):
    return closing(connect.open_evidence(case, "viewer")), closing(connect.open_analysis(case, "viewer"))


def built(case) -> dict:
    a, b = opened(case)
    with a as ev, b as an:
        return report.build(ev, an)


def write_cover(case, text: str, origin: str = "human") -> None:
    with closing(connect.open_analysis(case, "mcp" if origin == "ai" else "viewer")) as an:
        report.save_section(an, "kisa", "cover", text, origin=origin, author=origin)


def find(case, **more) -> str:
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "mcp")) as an:
        return static_findings.record(ev, an, analyzer=more.pop("analyzer", "static_triage"),
                                      summary=more.pop("summary", "packed loader, C2 by HTTPS"),
                                      stream_uid=cite_of(case, "agent.exe"), **more)


def docx_text(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return z.read("word/document.xml").decode("utf-8")


# --- the cover ------------------------------------------------------------------------------------------------

def test_a_cover_nobody_wrote_is_filled_from_the_case(case, evidence):
    body = built(case)
    cover = body["cover"]
    assert cover["case_id"] == "case-0001" and cover["case_folder"] == Path(case).name
    assert cover["original_streams"] == 2                       # agent.exe and run.ps1, read
    assert cover["analysis_utc"].endswith(" UTC") and cover["analysis_utc"][:4].isdigit()
    md = report.render_markdown(body)
    # patch 9-1: the five fields of a KISA notification only a person knows (기관명 ... 사고 유형)
    assert docx.COVER_NOTE in md and md.count("| (확인 필요) |") == 5 and "| 봉인 번호 | 봉인 전 |" in md
    assert "| 적재한 원본 스트림 | 2개 |" in md and "case-0001" in md
    assert "| 봉인 번호 | 7 |" in report.render_markdown(body, {"seq": 7})
    page = report.render_html(body, {"seq": 7})
    assert "<td>봉인 번호</td><td>7</td>" in page and page.count("<td>(확인 필요)</td>") == 5
    word = docx_text(docx.report(body, {"seq": 7, "approval_uid": "apr_x", "sha256": "ab" * 32}))
    assert "(확인 필요)" in word and "적재한 원본 스트림" in word


def test_the_cover_is_the_same_for_the_same_case_so_a_seal_can_rest_on_it(case, evidence):
    assert built(case) == built(case)


@pytest.mark.parametrize("origin", ["human", "ai"])
def test_a_cover_someone_wrote_is_never_written_over(case, evidence, origin):
    write_cover(case, "사고 유형: 랜섬웨어\n기관: (주)예시", origin)
    body = built(case)
    assert "cover" not in body
    md = report.render_markdown(body, {"seq": 3})
    assert "사고 유형: 랜섬웨어" in md and "(확인 필요)" not in md and docx.COVER_NOTE not in md


def test_a_template_with_no_cover_has_none_filled(case, evidence):
    a, b = opened(case)
    with a as ev, b as an:
        sections = [s for s in report.build(ev, an)["sections"] if s["id"] != "cover"]
        assert report.cover_facts(ev, an, sections) is None


# --- the static findings ----------------------------------------------------------------------------------------

def test_a_case_with_no_static_finding_has_no_appendix(case, evidence):
    body = built(case)
    assert "static_findings" not in body
    assert docx.STATIC not in report.render_markdown(body) and docx.STATIC not in report.render_html(body)


def test_static_findings_are_an_appendix_of_text(case, evidence):
    find(case, summary="<script>alert(1)</script> | row\nbreak", c2_indicators=["hxxps://c2.example/a"],
         techniques=["T1059.001", "T1027"], severity="high", functions=["sub_401000"])
    find(case, analyzer="capa", summary="x" * 1500)
    body = built(case)
    rows = body["static_findings"]
    assert [r["analyzer"] for r in rows] == ["static_triage", "capa"]
    assert set(rows[0]) == {"analyzer", "target_name", "sha256", "severity", "summary", "c2_indicators", "techniques",
                            "origin"}                       # the functions and the cites stay on the screen
    assert len(rows[1]["summary"]) == static_findings.REPORT_SUMMARY
    md = report.render_markdown(body)
    assert f"## {docx.STATIC}" in md and "\\| row break" in md and "T1059.001, T1027" in md
    assert "| static_triage | agent.exe |" in md and "| AI |" in md
    page = report.render_html(body)
    assert "<script>" not in page and "&lt;script&gt;" in page
    word = docx_text(docx.report(body, {"seq": 1, "approval_uid": "a", "sha256": "ab" * 32}))
    assert docx.STATIC in word and "&lt;script&gt;" in word


# --- a report sealed before reads as it did ----------------------------------------------------------------------

def _base(path: str) -> str:
    done = subprocess.run(["git", "show", f"{BASE}:{path}"], cwd=ROOT, capture_output=True)
    if done.returncode != 0:
        pytest.skip(f"기준 커밋 {BASE}을 읽을 수 없다(얕은 클론 등)")
    return done.stdout.decode("utf-8")


@pytest.fixture
def renderers_before(monkeypatch):
    """report.py and docx.py as they were at ``BASE``, loaded beside the current ones."""
    import casestrata.core as package
    loaded = {}
    for name in ("docx", "report"):
        module = types.ModuleType(f"casestrata_base_{name}")
        module.__file__ = str(ROOT / "casestrata" / "core" / f"{name}.py")
        monkeypatch.setitem(sys.modules, module.__name__, module)
        if name == "report":            # the old report reads the old docx
            monkeypatch.setattr(package, "docx", loaded["docx"])
        exec(compile(_base(f"casestrata/core/{name}.py"), module.__file__, "exec"), module.__dict__)
        loaded[name] = module
    monkeypatch.setattr(package, "docx", docx)
    return loaded


def test_a_body_sealed_before_renders_byte_for_byte_as_the_renderer_before_did(case, evidence, renderers_before):
    find(case)
    body = built(case)
    before = {k: v for k, v in body.items() if k not in ("cover", "static_findings")}   # the body of then
    old = renderers_before
    stamp = {"seq": 4, "approval_uid": "apr_x", "sha256": "cd" * 32}
    assert report.render_markdown(before) == old["report"].render_markdown(before)
    assert report.render_markdown(before, stamp) == old["report"].render_markdown(before)
    assert report.render_html(before, stamp) == old["report"].render_html(before)
    assert docx_text(docx.report(before, stamp)) == docx_text(old["docx"].report(before, stamp))
    assert "(확인 필요)" not in report.render_markdown(before, stamp)


def test_a_snapshot_sealed_before_a_finding_stays_as_it_was(case, evidence):
    write_cover(case, "기관: (주)예시")
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        key = seal.open_key(an, PASSPHRASE)
        _approval, sha = decide.seal_report(ev, an, key, decide.report_preview(ev, an)["view_digest"])
        sealed = report.snapshot(an, sha)
        sealed_md, sealed_page = report.render_markdown(sealed), report.render_html(sealed)
    find(case)
    with closing(connect.open_analysis(case, "viewer")) as an:
        again = report.snapshot(an, sha)
    assert again == sealed and "static_findings" not in again and "cover" not in again
    assert report.render_markdown(again, {"seq": 9}) == sealed_md and report.render_html(again) == sealed_page
    assert "static_findings" in built(case)


def test_the_screen_gives_the_seal_number_to_a_cover_it_filled(case, evidence):
    from casestrata.core import viewer
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        key = seal.open_key(an, PASSPHRASE)
        approval, sha = decide.seal_report(ev, an, key, decide.report_preview(ev, an)["view_digest"])
    served = viewer.App(case)

    class Q:
        def __init__(self, fmt):
            self.fmt = fmt

        def text(self, name, default=None):
            return self.fmt if name == "format" else default

    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        page = served.snapshot_page(ev, an, Q("html"), sha)
        md = served.snapshot_page(ev, an, Q("md"), sha)
        word = served.snapshot_page(ev, an, Q("docx"), sha)
    assert f"<td>봉인 번호</td><td>{approval.seq}</td>" in page.data.decode()
    assert f"| 봉인 번호 | {approval.seq} |" in md.data.decode()
    assert f"봉인 번호 {approval.seq}" in docx_text(word.data)
