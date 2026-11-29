"""Build the CaseStrata deliverable set (docs/deliverables): twelve planning and design documents as PDF.

Sources of truth
  docs/deliverables/NN_*.md                  the documents (Korean, written by hand)
  casestrata/core/store/schema/*.sql         the schema (ERD figures and the table definition come from it)
  docs/deliverables/captures/*.png           screens captured from the real-data run (alpha-ctf)

Generated
  docs/deliverables/diagrams/*.svg           figures, wireframes and crow's-foot ERDs
  docs/deliverables/08_TABLE_DEFINITION.md   the table definition, one table per schema table
  docs/deliverables/CaseStrata_NN_*.pdf one PDF per document, printed by headless Chrome or Edge

Usage
  py -3.13 scripts/build_deliverables.py             figures, generated documents and PDFs
  py -3.13 scripts/build_deliverables.py --no-pdf    figures and generated documents only
  py -3.13 scripts/build_deliverables.py --only 06   one document
  py -3.13 scripts/build_deliverables.py --check     fail if a generated file differs or a column has no Korean name
"""
from __future__ import annotations

import argparse
import html
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import build_spec_docs as spec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from casestrata.core import connect  # noqa: E402  (the factory: a script opens no database itself)
from casestrata.core.store import casedir  # noqa: E402
import deliverable_figures as figs
import deliverable_wireframes as wires
from deliverable_names import COLUMN_KO, TABLE_KO

ROOT = spec.ROOT
OUT = ROOT / "docs" / "deliverables"
DIAGRAMS = OUT / "diagrams"
SCHEMA = spec.SCHEMA
DATE = "2026-11-28"
FTS_SHADOW = ("_data", "_idx", "_docsize", "_config", "_content")


@dataclass(frozen=True)
class Doc:
    code: str
    source: str
    pdf: str
    title: str
    subtitle: str


DOCS = (
    Doc("DOC-01", "01_PROPOSAL.md", "CaseStrata_01_서비스기획서.pdf", "서비스 기획서", "목적, 사용자, 핵심 가치, 운영 모델, 일정"),
    Doc("DOC-02", "02_REQUIREMENTS.md", "CaseStrata_02_요구사항정의서.pdf", "요구사항 정의서", "기능 요구사항과 비기능 요구사항, 추적 ID"),
    Doc("DOC-03", "03_IA.md", "CaseStrata_03_정보구조도.pdf", "정보구조도 (IA)", "화면 계층, 화면 ID, 접근 조건, 팝업"),
    Doc("DOC-04", "04_USER_FLOW.md", "CaseStrata_04_유저플로우.pdf", "사용자 시나리오와 유저 플로우", "정상 경로와 예외·이탈 경로"),
    Doc("DOC-05", "05_FUNCTION_SPEC.md", "CaseStrata_05_기능명세서.pdf", "기능명세서", "기능 ID, 사전 조건, 입력, 처리, 출력, 오류"),
    Doc("DOC-06", "06_SCREEN_DESIGN.md", "CaseStrata_06_화면설계서.pdf", "화면설계서", "와이어프레임, 번호별 설명, 실제 화면"),
    Doc("DOC-07", "07_ERD.md", "CaseStrata_07_ERD.pdf", "ERD (개체-관계 다이어그램)", "사건 폴더의 세 DB, 표 65개, 관계"),
    Doc("DOC-08", "08_TABLE_DEFINITION.md", "CaseStrata_08_테이블정의서.pdf", "테이블 정의서", "컬럼, 타입, 키, Null, 기본값, 코드값"),
    Doc("DOC-09", "09_API_SPEC.md", "CaseStrata_09_API명세서.pdf", "API 명세서", "HTTP, MCP, CLI 인터페이스와 에러 코드"),
    Doc("DOC-10", "10_ARCHITECTURE.md", "CaseStrata_10_시스템아키텍처.pdf", "시스템 아키텍처 구성도", "프로세스, 저장소, 권한, 배치"),
    Doc("DOC-11", "11_TEST_CASES.md", "CaseStrata_11_테스트케이스_QA.pdf", "테스트 케이스와 QA 시트", "자동 테스트와 실데이터(alpha-ctf) 검증 결과"),
    Doc("DOC-12", "12_OPERATIONS_MANUAL.md", "CaseStrata_12_운영매뉴얼.pdf", "운영 매뉴얼", "설치, 사건 운영, AI 연결, 백업·반출, 장애 대응"),
)

# ---------------------------------------------------------------------------------------------
# the schema, read by SQLite itself
# ---------------------------------------------------------------------------------------------


@dataclass
class Col:
    name: str
    type: str
    notnull: bool
    default: str | None
    pk: bool
    fk: str = ""            # referenced table(column)
    unique: bool = False
    check: str = ""


@dataclass
class Tab:
    db: str
    name: str
    cols: list[Col]
    virtual: bool
    table_checks: list[str]
    unique_sets: list[list[str]]


def _checks(sql: str) -> tuple[dict[str, str], list[str]]:
    """CHECK constraints of a CREATE TABLE: those written on one column, and those of the table."""
    body = sql[sql.index("(") + 1: sql.rindex(")")]
    per_col, table = {}, []
    for item in spec._split_top_level(re.sub(r"--[^\n]*", "", body)):
        words = item.split()
        found = []
        for m in re.finditer(r"CHECK\s*\(", item):
            depth, i = 1, m.end()
            while depth and i < len(item):
                depth += {"(": 1, ")": -1}.get(item[i], 0)
                i += 1
            found.append(" ".join(item[m.end():i - 1].split()))
        if not found:
            continue
        if words[0].upper() in ("CHECK", "CONSTRAINT", "UNIQUE", "PRIMARY", "FOREIGN"):
            table += found
        else:
            per_col[words[0]] = "; ".join(found)
    return per_col, table


OPEN = {"evidence": lambda case: connect.open_evidence(case, "viewer"),
        "analysis": lambda case: connect.open_analysis(case, "viewer"),
        "control": connect.open_control}


def load() -> dict[str, list[Tab]]:
    """The schema as a new case has it (every migration applied), read from a scratch case folder."""
    with tempfile.TemporaryDirectory(prefix="casestrata-schema-") as scratch:
        case = Path(scratch) / "case"
        casedir.create(case, "schema-probe")
        out = {}
        for db in ("evidence", "analysis", "control"):
            conn = OPEN[db](case)
            try:
                out[db] = _tables(conn, db)
            finally:
                conn.close()
        return out


def _tables(conn, db: str) -> list[Tab]:
    tabs = []
    for name, sql in conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                                  "ORDER BY rowid").fetchall():
        if any(name.endswith(s) and name != s.strip("_") for s in FTS_SHADOW) and name.startswith("raw_fts_"):
            continue
        virtual = sql.upper().startswith("CREATE VIRTUAL")
        cols = [Col(r[1], r[2] or ("FTS5" if virtual else ""), bool(r[3]), r[4], bool(r[5]))
                for r in conn.execute(f"PRAGMA table_info({name})")]
        by = {c.name: c for c in cols}
        for r in conn.execute(f"PRAGMA foreign_key_list({name})"):
            if r[3] in by:
                by[r[3]].fk = f"{r[2]}({r[4] or 'rowid'})"
        uniques = []
        for idx in conn.execute(f"PRAGMA index_list({name})").fetchall():
            if idx[2]:
                names = [r[2] for r in conn.execute(f"PRAGMA index_info({idx[1]})")]
                if len(names) == 1 and names[0] in by:
                    by[names[0]].unique = True
                elif names and idx[3] != "pk":
                    uniques.append(names)
        per_col, table_checks = _checks(sql) if not virtual else ({}, [])
        for k, v in per_col.items():
            if k in by:
                by[k].check = v
        tabs.append(Tab(db, name, cols, virtual, table_checks, uniques))
    return tabs


def roles() -> dict[str, str]:
    """The role of each table, from the data model document (03)."""
    text = (spec.SPEC / "03_ERD_DATA_MODEL.md").read_text(encoding="utf-8")
    out = {}
    for m in re.finditer(r"^\| `([a-z_]+)`(?:, `([a-z_]+)`)? \| ([^|]+) \|", text, flags=re.M):
        for name in (m.group(1), m.group(2)):
            if name and name not in out:
                out[name] = m.group(3).strip()
    return out


# ---------------------------------------------------------------------------------------------
# 07 ERD: crow's foot notation
# ---------------------------------------------------------------------------------------------

GROUPS = (
    ("evidence", "erd_evidence_lineage", "증거 DB: 계보와 적재",
     ("evidence_roots", "source_manifests", "imports", "streams", "import_streams", "ingest_warnings")),
    ("evidence", "erd_evidence_coverage", "증거 DB: 호스트와 커버리지",
     ("hosts", "host_aliases", "log_units", "unit_streams", "unit_gaps")),
    ("evidence", "erd_evidence_events", "증거 DB: 이벤트와 원문",
     ("codec_dicts", "records_raw", "events", "raw_fts", "interp_revisions")),
    ("evidence", "erd_evidence_filesystem", "증거 DB: 파일시스템 색인", ("fs_sources", "fs_rows", "usn_rows")),
    ("evidence", "erd_evidence_derived", "증거 DB: 파생(그래프, 탐지, 남은 후보)",
     ("nodes", "edges", "edge_events", "rulesets", "rules", "detections", "candidates", "derive_runs")),
    ("analysis", "erd_analysis_approval", "분석 DB: 승인 체인과 사람 판정",
     ("seal_keys", "approvals", "inv_reviews", "candidate_reviews", "case_memory", "report_snapshots")),
    ("analysis", "erd_analysis_reasoning", "분석 DB: AI 추론 원장과 탐색",
     ("agent_sessions", "inv_hypotheses", "inv_expectations", "inv_expectation_runs", "inv_decisions", "inv_gaps",
      "inv_checks", "inv_citations", "tool_runs", "focus_state", "explore_steps", "review_notes")),
    ("analysis", "erd_analysis_board", "분석 DB: 수사 보드와 공격자",
     ("causal_chains", "chain_steps", "chain_links", "chain_step_refs", "pins", "annotations", "saved_searches",
      "candidate_proposals", "actors", "actor_members")),
    ("analysis", "erd_analysis_report", "분석 DB: 보고서, 커버리지, 정적 분석",
     ("report_sections", "static_findings", "coverage_matrix", "audit_reports")),
    ("control", "erd_control", "제어 DB: 작업 큐와 엔진 상태", ("engine_state", "jobs", "job_events", "inflight_streams")),
)
BOX_W, GUT, HEAD, ROW, PAD, MAXROWS = 230, 46, 26, 15, 16, 14


def _shown(t: Tab) -> list[Col]:
    key = [c for c in t.cols if c.pk or c.fk or c.name.endswith("_uid")]
    rest = [c for c in t.cols if c not in key]
    return (key + rest)[:MAXROWS] if len(t.cols) > MAXROWS + 1 else key + rest


def erd_crowfoot(tabs: dict[str, Tab], names: tuple[str, ...], caption: str) -> str:
    group = [tabs[n] for n in names]
    inside = set(names)
    ref = lambda c: c.fk.split("(")[0] if c.fk else ""   # noqa: E731
    level: dict[str, int] = {}

    def depth(name: str, seen: frozenset = frozenset()) -> int:
        if name not in level:
            parents = [ref(c) for c in tabs[name].cols if ref(c) in inside and ref(c) != name and ref(c) not in seen]
            level[name] = 1 + max((depth(p, seen | {name}) for p in parents), default=-1)
        return level[name]

    for t in group:
        depth(t.name)
    n_cols = max(2, min(4, max(level.values()) + 1, len(group)))
    if len(group) >= 6:
        n_cols = max(n_cols, 3)
    heights = [0] * n_cols
    pos: dict[str, tuple[float, float, float]] = {}
    for t in sorted(group, key=lambda t: (level[t.name], -len(t.cols))):
        col = min(level[t.name], n_cols - 1)
        if not any(ref(c) in inside for c in t.cols) and not any(ref(c) == t.name for o in group for c in o.cols):
            col = min(range(n_cols), key=lambda i: heights[i])
        h = HEAD + ROW * (len(_shown(t)) + (1 if len(_shown(t)) < len(t.cols) else 0)) + 8
        pos[t.name] = (PAD + col * (BOX_W + GUT), PAD + heights[col], h)
        heights[col] += h + 22
    width = PAD * 2 + n_cols * BOX_W + (n_cols - 1) * GUT
    height = PAD + max(heights) + 4
    g = figs.Svg(width, height, caption)
    lines = []
    lane: dict[float, int] = {}
    for t in group:
        x, y, h = pos[t.name]
        g.rect(x, y, BOX_W, h, fill=figs.WHITE, stroke=spec.LINE_STRONG, rx=4)
        g.rect(x, y, BOX_W, HEAD, fill=spec.SUBTLE, stroke=spec.LINE_STRONG, rx=4)
        g.text(x + 8, y + 17, t.name + (" (FTS5)" if t.virtual else ""), "t")
        g.text(x + BOX_W - 8, y + 17, TABLE_KO.get(t.name, ""), "m", "end")
        shown = _shown(t)
        for i, c in enumerate(shown):
            ry = y + HEAD + 12 + i * ROW
            mark = "PK" if c.pk else ("FK" if c.fk else ("UK" if c.unique else ""))
            if mark:
                g.text(x + 8, ry, mark, "m")
            g.text(x + 30, ry, c.name, "c")
            note = f"→ {ref(c)}" if c.fk else (c.type or "").lower()
            g.text(x + BOX_W - 8, ry, note, "la" if c.fk else "m", "end")
            parent = ref(c)
            if parent in pos and parent != t.name and pos[parent][0] + BOX_W + GUT == x:   # adjacent columns only
                px, py, _ = pos[parent]
                key = x
                lane[key] = lane.get(key, 0) + 1
                mid = x - 10 - (lane[key] - 1) * 6
                ty = py + HEAD + 10
                lines.append((x, ry - 3, mid, ty, px + BOX_W, c))
        if len(shown) < len(t.cols):
            g.text(x + 30, y + HEAD + 12 + len(shown) * ROW, f"외 {len(t.cols) - len(shown)}개 열", "m")
    for x, ry, mid, ty, pr, c in lines:
        g.add(f'<path d="M{x - 12} {ry} H{mid} V{ty} H{pr + 12}" fill="none" stroke="{spec.MUTED}" stroke-width="0.9"/>')
        # parent end: exactly one
        for dx in (5, 9):
            g.line(pr + dx, ty - 5, pr + dx, ty + 5, spec.INK2, width=1)
        g.line(pr, ty, pr + 12, ty, spec.MUTED, width=0.9)
        if c.unique or c.pk:      # one to one
            for dx in (5, 9):
                g.line(x - dx, ry - 5, x - dx, ry + 5, spec.INK2, width=1)
            g.line(x - 12, ry, x, ry, spec.MUTED, width=0.9)
        else:                     # one to many: the crow's foot, and a bar or a ring for mandatory or optional
            g.add(f'<path d="M{x - 10} {ry} L{x} {ry - 5} M{x - 10} {ry} L{x} {ry} M{x - 10} {ry} L{x} {ry + 5}" '
                  f'stroke="{spec.INK2}" stroke-width="1" fill="none"/>')
            if c.notnull:
                g.line(x - 14, ry - 5, x - 14, ry + 5, spec.INK2, width=1)
            else:
                g.add(f'<circle cx="{x - 16}" cy="{ry}" r="3" fill="#ffffff" stroke="{spec.INK2}"/>')
    return g.render()


def erd_figures(schema: dict[str, list[Tab]]) -> dict[str, str]:
    out = {}
    for db, name, caption, names in GROUPS:
        tabs = {t.name: t for t in schema[db]}
        out[f"{name}.svg"] = erd_crowfoot(tabs, names, caption)
    return out


# ---------------------------------------------------------------------------------------------
# 08 table definition (generated Markdown)
# ---------------------------------------------------------------------------------------------

DB_TITLE = {"evidence": ("evidence.sqlite (증거 DB)", "쓰는 주체: 엔진만. 뷰어와 MCP는 읽기 전용으로 연다."),
            "analysis": ("analysis.sqlite (분석 DB)", "쓰는 주체: 뷰어(사람 판정)와 MCP(AI 표만). 엔진은 읽기만 한다."),
            "control": ("control.sqlite (제어 DB)", "쓰는 주체: 뷰어·MCP·CLI(작업 요청), 엔진(상태 전이).")}


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def table_definition(schema: dict[str, list[Tab]]) -> str:
    role = roles()
    n = sum(len(v) for v in schema.values())
    out = ["# 테이블 정의서", "",
           "| 항목 | 내용 |", "|---|---|",
           "| 문서 ID | DOC-08 |", f"| 작성일 | {DATE} |",
           "| 원본 | `casestrata/core/store/schema/*.sql` (SQLite가 실행한 결과를 `PRAGMA table_info`·`foreign_key_list`·`index_list`로 읽어 만든다) |",
           "| 생성 | `scripts/build_deliverables.py` (손으로 고치지 않는다) |",
           "| 관련 문서 | DOC-07 ERD, DOC-05 기능명세서 |", "",
           "## 1. 읽는 법", "",
           "- 표마다 물리명(SQL 이름), 논리명, 역할을 적고, 컬럼을 정의 순서대로 나열한다.",
           "- 키: `PK` 기본 키, `FK` 외래 키(참조 표와 열), `UK` 한 열짜리 유일 제약. 여러 열의 유일 제약은 표 아래 \"표 제약\"에 적는다.",
           "- Null: `N`은 NOT NULL(값 필수), `Y`는 Null 허용. 기본값은 SQL 그대로다.",
           "- 제약·코드값: 컬럼에 걸린 CHECK를 SQL 그대로 옮긴다. `IN (...)` 목록이 그 컬럼의 코드값이다.",
           "- 시각 컬럼 `*_us`는 1970-01-01 UTC부터의 마이크로초다. `*_at`은 ISO 8601 문자열이다.",
           "- 추가 전용 표(승인, 검사 결과, 의견 등)의 수정·삭제 금지와 봉인 뒤 변경 금지는 트리거로 강제한다. 트리거 목록은 설계 명세 부록(`docs/spec/05a_SCHEMA_DDL.md`)에 있다.",
           "", f"사건 폴더 하나에 DB 3개, 표 {n}개가 있다(FTS5 내부 표 4개는 셈에서 뺀다).", ""]
    sec = 2
    for db in ("evidence", "analysis", "control"):
        title, who = DB_TITLE[db]
        out += [f"## {sec}. {title}", "", f"{who} 표 {len(schema[db])}개.", ""]
        sec += 1
        for t in schema[db]:
            out += [f"### `{t.name}` {TABLE_KO.get(t.name, '')}", ""]
            if t.name in role:
                out += [f"역할: {role[t.name]}", ""]
            out += ["| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |", "|---|---|---|---|---|---|---|---|"]
            for i, c in enumerate(t.cols, 1):
                keys = " ".join(k for k, on in (("PK", c.pk), ("FK", bool(c.fk)), ("UK", c.unique)) if on)
                if c.fk:
                    keys += f" → `{c.fk}`"
                null = "N" if c.notnull or c.pk else "Y"
                default = f"`{c.default}`" if c.default is not None else ""
                check = f"`{_cell(c.check)}`" if c.check else ""
                out.append(f"| {i} | `{c.name}` | {COLUMN_KO.get(c.name, '')} | {c.type or ''} | {keys} | {null} | {default} | {check} |")
            extra = [f"UNIQUE ({', '.join(u)})" for u in t.unique_sets] + [f"CHECK ({x})" for x in t.table_checks]
            if extra:
                out += ["", "표 제약:", ""] + [f"- `{_cell(x)}`" for x in extra]
            out.append("")
    return "\n".join(out) + "\n"


def missing_names(schema: dict[str, list[Tab]]) -> list[str]:
    missing = [f"table {t.name}" for v in schema.values() for t in v if t.name not in TABLE_KO]
    missing += sorted({f"column {c.name}" for v in schema.values() for t in v for c in t.cols if c.name not in COLUMN_KO})
    return missing


# ---------------------------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------------------------

EXTRA_CSS = f"""
img.capture {{ width: 100%; height: auto; display: block; border: 1px solid {spec.LINE_STRONG}; border-radius: 4px; }}
.cover .docid {{ font-family: {spec.MONO}; font-size: 9pt; color: {spec.MUTED}; margin-top: 4mm; }}
table td:first-child code {{ white-space: nowrap; }}
td.id {{ white-space: nowrap; }}
table.coldef {{ table-layout: fixed; }}
table.coldef th:nth-child(1) {{ width: 4%; }} table.coldef th:nth-child(2) {{ width: 18%; }}
table.coldef th:nth-child(3) {{ width: 13%; }} table.coldef th:nth-child(4) {{ width: 9%; }}
table.coldef th:nth-child(5) {{ width: 16%; }} table.coldef th:nth-child(6) {{ width: 5%; }}
table.coldef th:nth-child(7) {{ width: 9%; }} table.coldef th:nth-child(8) {{ width: 26%; }}
table.coldef td code {{ white-space: normal; overflow-wrap: anywhere; }}
"""


def page_html(doc: Doc) -> str:
    body, toc = spec.md_to_html((OUT / doc.source).read_text(encoding="utf-8"), OUT)
    # an ID in a cell (RT-01, REQ-001, FUNC-010, SCR-01, D-04 ...) stays on one line
    body = re.sub(r"<td>((?:RT|AT|REQ|FUNC|SCR|POP|UF|DOC|D)-[0-9]+(?:~[0-9]+)?)</td>", r'<td class="id">\1</td>', body)
    # column definitions get fixed widths, so every table of the table definition reads the same
    body = body.replace('<table class="wide"><thead><tr><th>#</th><th>컬럼(물리)</th>',
                        '<table class="wide coldef"><thead><tr><th>#</th><th>컬럼(물리)</th>')
    items = "".join(f"<li>{spec._inline(t)}</li>" for _, t in toc)
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"/><title>CaseStrata {html.escape(doc.title)}</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/gh/orioncactus/pretendard@v1.3.9/dist/web/static/pretendard.min.css"/>
<style>{spec.css(doc.title)}{EXTRA_CSS}</style></head><body>
<section class="cover"><div class="product">CaseStrata</div><h1>{html.escape(doc.title)}</h1>
<div class="subtitle">{html.escape(doc.subtitle)}</div><div class="docid">{doc.code}</div><div class="rule"></div>
<dl><dt>문서 ID</dt><dd>{doc.code}</dd><dt>작성일</dt><dd>{DATE}</dd><dt>원본</dt><dd>docs/deliverables/{doc.source}</dd>
<dt>생성</dt><dd>scripts/build_deliverables.py</dd></dl></section>
<section class="toc"><h2>목차</h2><ol>{items}</ol></section>
{body}
</body></html>"""


def render_pdf(doc: Doc, work: Path) -> Path:
    page = page_html(doc)
    issues = spec.preflight(page)
    if issues:
        raise RuntimeError(f"{doc.pdf}: preflight failed: {', '.join(issues)}")
    src = work / (Path(doc.source).stem + ".html")
    src.write_text(page, encoding="utf-8")
    out = OUT / doc.pdf
    cmd = [str(spec.find_browser()), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
           "--run-all-compositor-stages-before-draw", "--virtual-time-budget=15000",
           f"--user-data-dir={work / 'profile'}", f"--print-to-pdf={out}", src.as_uri()]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    if proc.returncode != 0 or not out.is_file() or out.stat().st_size == 0:
        raise RuntimeError(f"{doc.pdf}: print failed ({proc.returncode}) {proc.stderr[-400:]}")
    return out


def generated() -> dict[Path, str]:
    schema = load()
    files = {DIAGRAMS / k: v for k, v in {**figs.figures(), **wires.figures(), **erd_figures(schema)}.items()}
    files[OUT / "08_TABLE_DEFINITION.md"] = table_definition(schema)
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--no-pdf", action="store_true")
    ap.add_argument("--only", action="append", default=[], help="document number, such as 06 (repeatable)")
    ap.add_argument("--keep-html", type=Path)
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    missing = missing_names(load())
    files = generated()
    if args.check:
        stale = [p for p, text in files.items() if not p.is_file() or p.read_text(encoding="utf-8") != text]
        for p in stale:
            print(f"stale: {p.relative_to(ROOT).as_posix()}")
        for m in missing:
            print(f"no Korean name: {m}")
        return 1 if stale or missing else 0
    if missing:
        print("no Korean name: " + ", ".join(missing))
        return 1
    DIAGRAMS.mkdir(parents=True, exist_ok=True)
    for p, text in files.items():
        p.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(files)} generated files")
    if args.no_pdf:
        return 0
    docs = [d for d in DOCS if not args.only or d.source[:2] in args.only]
    with tempfile.TemporaryDirectory() as tmp:
        work = args.keep_html or Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        for doc in docs:
            if not (OUT / doc.source).is_file():
                print(f"skip (no source yet): {doc.source}")
                continue
            out = render_pdf(doc, work)
            print(f"{out.relative_to(ROOT).as_posix()}  {out.stat().st_size:,} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
