"""Build the CaseStrata specification set from its sources.

Sources of truth
  docs/spec/*.md                          the documents
  casestrata/core/store/schema/*.sql      the schema (executed by tests/test_core_schema.py)

Generated
  docs/spec/05a_SCHEMA_DDL.md             DDL appendix, copied verbatim from the .sql files
  docs/spec/diagrams/*.svg                ERD figures drawn from the parsed DDL, plus two structure figures
  docs/spec/CaseStrata_*.pdf              one PDF per document, printed by headless Chrome or Edge

Usage
  py -3.13 scripts/build_spec_docs.py            regenerate appendix, figures and PDFs
  py -3.13 scripts/build_spec_docs.py --no-pdf   appendix and figures only
  py -3.13 scripts/build_spec_docs.py --check    fail if the appendix or a figure differs from what would be generated
"""
from __future__ import annotations

import argparse
import base64
import html
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "docs" / "spec"
DIAGRAMS = SPEC / "diagrams"
SCHEMA = ROOT / "casestrata" / "core" / "store" / "schema"
DATE = "2026-11-27"

INK, INK2, MUTED = "#14181f", "#334155", "#526074"
LINE, LINE_STRONG, SUBTLE = "#e2e7ef", "#c5cedc", "#f1f4f8"
ACCENT, CRITICAL = "#1d4ed8", "#8b1d1d"
SANS = 'Pretendard, "Pretendard Variable", system-ui, -apple-system, sans-serif'
MONO = '"JetBrains Mono", "Cascadia Mono", Consolas, monospace'


@dataclass(frozen=True)
class Doc:
    pdf: str
    title: str
    subtitle: str
    sources: tuple[str, ...]


DOCS = (
    Doc("CaseStrata_명세_요구사항정의서.pdf", "요구사항 정의서", "기능 요구사항(FR)과 비기능 요구사항(NFR)",
        ("02_SRS_FR_NFR.md",)),
    Doc("CaseStrata_명세_데이터모델_ERD.pdf", "데이터 모델과 ERD", "사건 폴더의 세 데이터베이스, 표 61개",
        ("03_ERD_DATA_MODEL.md", "05a_SCHEMA_DDL.md")),
    Doc("CaseStrata_명세_아키텍처_API.pdf", "아키텍처와 인터페이스 명세", "프로세스, 모듈 계약, HTTP·MCP·CLI 경계",
        ("04_ARCHITECTURE_API_FUNCTIONS.md",)),
    Doc("CaseStrata_명세_설계명세서.pdf", "설계 명세서", "바닥 코어: 적재, 정규화, 저장, 조회, 판정, 승인",
        ("05_DESIGN_SPEC.md",)),
)

# ---------------------------------------------------------------------------
# DDL parsing
# ---------------------------------------------------------------------------


@dataclass
class Column:
    name: str
    type: str = ""
    pk: bool = False
    ref: str = ""  # referenced table


@dataclass
class Table:
    name: str
    columns: list[Column] = field(default_factory=list)
    virtual: bool = False


def _split_top_level(body: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    return [p for p in parts if p]


def parse_ddl(sql: str) -> dict[str, Table]:
    sql = re.sub(r"--[^\n]*", "", sql)
    tables: dict[str, Table] = {}
    for m in re.finditer(r"CREATE TABLE (\w+)\s*\((.*?)\n\)[^;]*;", sql, flags=re.S):
        table = Table(m.group(1))
        for item in _split_top_level(m.group(2)):
            head = item.split(None, 1)[0].upper()
            if head in ("CHECK", "UNIQUE", "FOREIGN", "CONSTRAINT"):
                continue
            if head == "PRIMARY":
                keys = re.search(r"\((.*?)\)", item).group(1).replace(" ", "").split(",")
                for col in table.columns:
                    col.pk = col.pk or col.name in keys
                continue
            words = item.split()
            col = Column(words[0], words[1] if len(words) > 1 else "")
            col.pk = "PRIMARY KEY" in item.upper()
            ref = re.search(r"REFERENCES (\w+)", item)
            col.ref = ref.group(1) if ref else ""
            table.columns.append(col)
        tables[table.name] = table
    for m in re.finditer(r"CREATE VIRTUAL TABLE (\w+) USING (\w+)\(\s*(\w+)", sql):
        tables[m.group(1)] = Table(m.group(1), [Column(m.group(3), m.group(2).upper())], virtual=True)
    return tables


def load_schema() -> dict[str, dict[str, Table]]:
    return {name: parse_ddl((SCHEMA / f"{name}.sql").read_text(encoding="utf-8"))
            for name in ("evidence", "analysis", "control")}


# ---------------------------------------------------------------------------
# ERD figures (drawn from the parsed DDL)
# ---------------------------------------------------------------------------

ERD_GROUPS = (
    ("evidence", "erd_evidence_lineage", "증거 DB: 계보와 적재",
     ("evidence_roots", "source_manifests", "imports", "streams", "import_streams", "ingest_warnings", "meta")),
    ("evidence", "erd_evidence_coverage", "증거 DB: 호스트와 커버리지",
     ("hosts", "host_aliases", "log_units", "unit_streams", "unit_gaps")),
    ("evidence", "erd_evidence_events", "증거 DB: 이벤트와 원문",
     ("codec_dicts", "records_raw", "events", "raw_fts", "interp_revisions")),
    ("evidence", "erd_evidence_filesystem", "증거 DB: 파일시스템 색인",
     ("fs_sources", "fs_rows", "usn_rows")),
    ("evidence", "erd_evidence_derived", "증거 DB: 파생(그래프, 탐지, 남은 후보)",
     ("nodes", "edges", "edge_events", "rulesets", "rules", "detections", "candidates", "derive_runs")),
    ("analysis", "erd_analysis_approval", "분석 DB: 승인 체인과 사람 판정",
     ("seal_keys", "approvals", "inv_reviews", "candidate_reviews", "case_memory", "report_snapshots")),
    ("analysis", "erd_analysis_reasoning", "분석 DB: AI 추론 원장",
     ("agent_sessions", "inv_hypotheses", "inv_expectations", "inv_expectation_runs", "inv_decisions", "inv_gaps",
      "inv_checks", "inv_citations", "tool_runs", "focus_state", "explore_steps", "review_notes")),
    ("analysis", "erd_analysis_board", "분석 DB: 수사 보드",
     ("causal_chains", "chain_steps", "chain_links", "chain_step_refs", "pins", "annotations", "saved_searches",
      "candidate_proposals", "actors", "actor_members")),
    ("analysis", "erd_analysis_report", "분석 DB: 보고서, 커버리지, 정적 분석",
     ("report_sections", "static_findings", "coverage_matrix", "audit_reports", "meta")),
    ("control", "erd_control", "제어 DB: 작업 큐와 엔진 상태",
     ("engine_state", "jobs", "job_events", "inflight_streams")),
)

BOX_W, GUTTER, HEAD_H, ROW_H, MAX_ROWS, PAD = 222, 24, 24, 15, 13, 14
SVG_STYLE = f"""
  .t {{ font-family: {SANS}; font-size: 11.5px; font-weight: 600; fill: {INK}; }}
  .c {{ font-family: {MONO}; font-size: 9.6px; fill: {INK2}; }}
  .k {{ font-family: {MONO}; font-size: 9.6px; font-weight: 700; fill: {INK}; }}
  .y {{ font-family: {MONO}; font-size: 8.6px; fill: {MUTED}; }}
  .f {{ font-family: {MONO}; font-size: 8.6px; fill: {ACCENT}; }}
  .n {{ font-family: {SANS}; font-size: 9.4px; fill: {MUTED}; }}
  .h {{ font-family: {SANS}; font-size: 10.5px; font-weight: 600; fill: {INK}; }}
  .a {{ font-family: {SANS}; font-size: 10.5px; font-weight: 600; fill: {ACCENT}; }}
  .r {{ font-family: {SANS}; font-size: 10.5px; font-weight: 600; fill: {CRITICAL}; }}
"""


def _rows(table: Table) -> list[tuple[str, str, str]]:
    """Rows shown in a box: keys and references first, then the rest up to MAX_ROWS."""
    key = [c for c in table.columns if c.pk or c.ref or c.name.endswith("_uid")]
    rest = [c for c in table.columns if c not in key]
    shown = (key + rest)[:MAX_ROWS] if len(table.columns) > MAX_ROWS + 1 else key + rest
    rows = []
    for c in shown:
        mark = "PK" if c.pk else ("FK" if c.ref else "")
        note = f"-> {c.ref}" if c.ref else c.type.lower()
        rows.append((mark, c.name, note))
    hidden = len(table.columns) - len(shown)
    if hidden:
        rows.append(("", f"외 {hidden}개 열", ""))
    return rows


def erd_svg(tables: dict[str, Table], names: tuple[str, ...], caption: str) -> str:
    group = [tables[n] for n in names]
    inside = set(names)
    level: dict[str, int] = {}

    def depth(name: str, seen: frozenset = frozenset()) -> int:
        if name in level:
            return level[name]
        parents = [c.ref for c in tables[name].columns if c.ref in inside and c.ref != name and c.ref not in seen]
        level[name] = 1 + max((depth(p, seen | {name}) for p in parents), default=-1)
        return level[name]

    for t in group:
        depth(t.name)
    # A table related to another one in the group sits in the column of its level, so a parent is
    # one column to the left of its children. Unrelated tables then fill the shortest columns.
    related = {t.name for t in group if level[t.name] > 0}
    related |= {c.ref for t in group for c in t.columns if c.ref in inside and c.ref != t.name}
    n_cols = min(4, max(level.values()) + 1) if related else min(4, len(group))
    n_cols = max(n_cols, min(3, len(group)))
    heights = [0] * n_cols
    pos: dict[str, tuple[int, int, int]] = {}
    for t in sorted(group, key=lambda t: t.name not in related):  # stable: related tables first
        if t.name in related:
            col = min(level[t.name], n_cols - 1)
        else:
            col = min(range(n_cols), key=lambda i: heights[i])
        h = HEAD_H + ROW_H * len(_rows(t)) + 8
        pos[t.name] = (PAD + col * (BOX_W + GUTTER), PAD + heights[col], h)
        heights[col] += h + 18
    width = PAD * 2 + n_cols * BOX_W + (n_cols - 1) * GUTTER
    height = PAD + max(heights) + 2
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
           f'aria-label="{html.escape(caption)}">', f"<style>{SVG_STYLE}</style>"]
    lines, boxes, lane = [], [], {}
    for t in group:
        x, y, h = pos[t.name]
        stroke = LINE_STRONG
        boxes.append(f'<rect x="{x}" y="{y}" width="{BOX_W}" height="{h}" rx="5" fill="#ffffff" stroke="{stroke}"/>')
        boxes.append(f'<path d="M{x} {y + HEAD_H} H{x + BOX_W}" stroke="{LINE}"/>')
        label = t.name + (" (FTS5)" if t.virtual else "")
        boxes.append(f'<text x="{x + 10}" y="{y + 16}" class="t">{label}</text>')
        for i, (mark, name, note) in enumerate(_rows(t)):
            ry = y + HEAD_H + 13 + i * ROW_H
            if mark:
                boxes.append(f'<text x="{x + 10}" y="{ry}" class="y">{mark}</text>')
            cls = "k" if mark == "PK" else ("n" if name.startswith("외 ") else "c")
            boxes.append(f'<text x="{x + 30}" y="{ry}" class="{cls}">{html.escape(name)}</text>')
            if note:
                ncls = "f" if note.startswith("->") else "y"
                boxes.append(f'<text x="{x + BOX_W - 8}" y="{ry}" text-anchor="end" class="{ncls}">'
                             f'{html.escape(note)}</text>')
            ref = note[3:] if note.startswith("-> ") else ""
            if ref in pos and ref != t.name and pos[ref][0] + BOX_W + GUTTER == x:
                # One lane per parent in the gutter: lines to the same parent merge into a bus.
                px, py, _ = pos[ref]
                if (x, ref) not in lane:
                    lane[(x, ref)] = len([k for k in lane if k[0] == x])
                mid = x - 6 - lane[(x, ref)] * 5
                ty = py + HEAD_H + 10
                lines.append(f'<path d="M{x} {ry - 3} H{mid} V{ty} H{px + BOX_W}" fill="none" stroke="{MUTED}" '
                             f'stroke-width="0.9"/><circle cx="{px + BOX_W}" cy="{ty}" r="2.1" fill="{MUTED}"/>')
    out += lines + boxes + ["</svg>"]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Structure figures (hand-placed)
# ---------------------------------------------------------------------------


def _box(x: int, y: int, w: int, h: int, title: str, lines: tuple[str, ...] = (), cls: str = "h",
         stroke: str = LINE_STRONG, fill: str = "#ffffff") -> str:
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}"/>',
           f'<text x="{x + 10}" y="{y + 17}" class="{cls}">{html.escape(title)}</text>']
    out += [f'<text x="{x + 10}" y="{y + 32 + i * 13}" class="n">{html.escape(s)}</text>' for i, s in enumerate(lines)]
    return "".join(out)


def _arrow(d: str, label: str = "", lx: int = 0, ly: int = 0, color: str = MUTED, dashed: bool = False) -> str:
    dash = ' stroke-dasharray="4 3"' if dashed else ""
    marker = "arr-a" if color == ACCENT else ("arr-r" if color == CRITICAL else "arr")
    text = f'<text x="{lx}" y="{ly}" class="n" text-anchor="middle">{html.escape(label)}</text>' if label else ""
    return f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.1"{dash} marker-end="url(#{marker})"/>{text}'


def _defs() -> str:
    def marker(mid: str, color: str) -> str:
        return (f'<marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" '
                f'orient="auto"><path d="M0 1 L10 5 L0 9 z" fill="{color}"/></marker>')
    return f"<defs>{marker('arr', MUTED)}{marker('arr-a', ACCENT)}{marker('arr-r', CRITICAL)}</defs>"


def svg_processes() -> str:
    p = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 430" role="img" '
         f'aria-label="프로세스와 데이터베이스 접근 권한">', f"<style>{SVG_STYLE}</style>", _defs()]
    p.append(_box(14, 14, 200, 76, "분석가 (브라우저, 데스크톱 앱)", ("판정, 채택, 봉인, 루트 등록", "승인 암호구는 사람만 안다"), "r", CRITICAL))
    p.append(_box(380, 14, 200, 76, "AI 에이전트", ("Claude Code, Codex 등", "MCP 도구만 호출한다"), "a", ACCENT))
    p.append(_box(746, 14, 200, 76, "증거 루트 (원본)", ("수집본, 내보내기 파일", "읽기만 한다"), "h"))
    p.append(_box(14, 150, 200, 92, "뷰어  casestrata viewer", ("사람 전용 HTTP API", "잠금 해제 동안 봉인 키를 메모리에", "Host, Origin 검사"), "r", CRITICAL))
    p.append(_box(380, 150, 200, 92, "MCP  casestrata mcp", ("stdio 또는 --http, 별도 프로세스", "승인, 루트 등록 도구 없음", "응답 바이트 예산"), "a", ACCENT))
    p.append(_box(746, 150, 200, 92, "엔진  casestrata engine", ("감독자 + 단일 writer", "engine.lock으로 단일성", "스트림마다 워커를 띄운다"), "h"))
    p.append(_box(746, 280, 200, 60, "파서 워커 (서브프로세스)", ("DB 접근 없음", "레코드 프레임만 엔진에 보낸다"), "h", LINE_STRONG, SUBTLE))
    p.append(_box(14, 330, 240, 84, "analysis.sqlite", ("가설, 인용, 보드, 보고서", "승인 체인(HMAC), 공유 시야", "synchronous=FULL"), "h", LINE_STRONG, SUBTLE))
    p.append(_box(300, 330, 240, 84, "evidence.sqlite", ("계보, 이벤트, 원문, 전문 색인", "파일시스템 색인, 파생 그래프", "쓰기는 엔진만"), "h", LINE_STRONG, SUBTLE))
    p.append(_box(586, 362, 140, 52, "control.sqlite", ("작업 큐, 엔진 상태",), "h", LINE_STRONG, SUBTLE))
    p.append(_arrow("M114 90 V150", "HTTP 127.0.0.1", 166, 124, CRITICAL))
    p.append(_arrow("M480 90 V150", "MCP", 500, 124, ACCENT))
    p.append(_arrow("M846 90 V150", "순차 1회 읽기, 스풀", 896, 124))
    p.append(_arrow("M846 242 V280", "", 0, 0))
    p.append(_arrow("M100 242 V330", "읽기·쓰기", 66, 290, CRITICAL))
    p.append(_arrow("M170 242 V296 H380 V330", "읽기 전용", 276, 290, MUTED, True))
    p.append(_arrow("M430 242 V268 H210 V330", "AI 표만 쓰기", 318, 262, ACCENT))
    p.append(_arrow("M500 242 V330", "읽기 전용", 532, 290, MUTED, True))
    p.append(_arrow("M746 190 H660 V352 H540", "유일한 writer", 703, 183))
    p.append(_arrow("M746 226 H700 V362", "", 0, 0))
    p.append(_arrow("M560 242 V388 H586", "요청 삽입", 600, 304, ACCENT, True))
    p.append("</svg>")
    return "\n".join(p) + "\n"


def svg_ingest() -> str:
    steps = (
        ("1. 루트 등록", ("사람만, 승인 체인 기록", "경로 겹침 검사")),
        ("2. 발견", ("전 스트림을 pending으로", "분류와 호스트 추정")),
        ("3. 스풀", ("읽으면서 SHA-256", "파서는 스풀만 읽는다")),
        ("4. 워커", ("파서, 정규화, 시각 해석", "규칙 평가, 자원 한도")),
        ("5. writer", ("5,000건 배치 커밋", "봉인 전에는 안 보인다")),
        ("6. 봉인", ("상태 확정, 로그 단위와 공백", "generation 증가")),
    )
    p = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 170" role="img" aria-label="적재 파이프라인">',
         f"<style>{SVG_STYLE}</style>", _defs()]
    for i, (title, lines) in enumerate(steps):
        x = 12 + i * 158
        cls, stroke = ("r", CRITICAL) if i == 0 else ("h", LINE_STRONG)
        p.append(_box(x, 16, 146, 64, title, lines, cls, stroke))
        if i:
            p.append(_arrow(f"M{x - 12} 48 H{x}"))
    p.append(_box(12, 106, 462, 50, "실패해도 원장에 남는다", ("failed, blocked, unsupported, parser_missing, cancelled: 행은 없고 상태와 사유가 남는다",), "h", LINE_STRONG, SUBTLE))
    p.append(_box(486, 106, 462, 50, "죽으면 그 스트림만 정리한다", ("워커가 죽으면 1회 재시도 뒤 failed(poison). 엔진이 죽으면 재기동 때 봉인 안 된 행을 지운다",), "h", LINE_STRONG, SUBTLE))
    p.append("</svg>")
    return "\n".join(p) + "\n"


def figures() -> dict[str, str]:
    schema = load_schema()
    out = {f"{name}.svg": erd_svg(schema[db], tables, caption) for db, name, caption, tables in ERD_GROUPS}
    out["arch_processes.svg"] = svg_processes()
    out["flow_ingest.svg"] = svg_ingest()
    return out


# ---------------------------------------------------------------------------
# DDL appendix
# ---------------------------------------------------------------------------

APPENDIX_PARTS = (
    ("evidence", "A.1 `evidence.sqlite`", "쓰기: 엔진만. 뷰어와 MCP는 `mode=ro`로 연다. 표 28개(FTS5 가상 표 포함)."),
    ("analysis", "A.2 `analysis.sqlite`", "쓰기: 뷰어(사람)와 MCP(AI). 엔진은 읽기만 한다. 표 29개."),
    ("control", "A.3 `control.sqlite`", "작업 큐와 엔진 상태. 진실의 기준은 사건 DB이고 이 파일은 대기열이다. 표 4개."),
)


def appendix_md() -> str:
    out = ["# 부록 A. 스키마 DDL\n\n",
           "- 이 문서는 `scripts/build_spec_docs.py`가 `casestrata/core/store/schema/*.sql`에서 만든다. 손으로 고치지 않는다.\n",
           "- 같은 SQL을 `tests/test_core_schema.py`가 실행해 가드 동작을 확인한다(설계 명세 7.5).\n",
           "- 연결 설정(`journal_mode`, `foreign_keys`, `recursive_triggers`, `synchronous`, `cache_size`)은 DDL이 아니라 연결 팩토리가 건다(설계 명세 3.3).\n",
           "- 이 DDL의 가드는 `foreign_keys=ON`과 `recursive_triggers=ON`인 연결에서 성립한다. 뒤의 설정이 없으면 `INSERT OR REPLACE`가 삭제 금지 트리거를 건너뛴다.\n"]
    for name, title, note in APPENDIX_PARTS:
        sql = (SCHEMA / f"{name}.sql").read_text(encoding="utf-8").rstrip() + "\n"
        out.append(f"\n## {title}\n\n{note}\n\n```sql\n{sql}```\n")
    return "".join(out)


# ---------------------------------------------------------------------------
# Markdown subset to HTML
# ---------------------------------------------------------------------------


def _inline(text: str) -> str:
    stash: list[str] = []

    def keep(m: re.Match) -> str:
        stash.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00{len(stash) - 1}\x00"

    text = re.sub(r"`([^`]+)`", keep, text)
    text = html.escape(text, quote=False)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<span class="ref">\1</span>', text)
    return re.sub(r"\x00(\d+)\x00", lambda m: stash[int(m.group(1))], text)


def _cells(row: str) -> list[str]:
    cells, cur, in_code = [], [], False
    for ch in row.strip().strip("|") + "|":
        if ch == "`":
            in_code = not in_code
        if ch == "|" and not in_code:
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    return cells


def _list(lines: list[str]) -> str:
    """Nested bullet and numbered lists; nesting by two or more spaces of indentation."""
    out, stack = [], []
    for line in lines:
        m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", line)
        if not m:  # continuation of the previous item
            out.append(" " + _inline(line.strip()))
            continue
        indent, tag = len(m.group(1)), "ul" if m.group(2) in "-*" else "ol"
        while stack and stack[-1][0] > indent:
            out.append(f"</li></{stack.pop()[1]}>")
        if stack and stack[-1][0] == indent:
            out.append("</li>")
        else:
            stack.append((indent, tag))
            out.append(f"<{tag}>")
        out.append("<li>" + _inline(m.group(3)))
    while stack:
        out.append(f"</li></{stack.pop()[1]}>")
    return "".join(out)


def md_to_html(text: str, base: Path) -> tuple[str, list[tuple[str, str]]]:
    """Convert the Markdown subset the spec uses. Returns the HTML and the list of (anchor, h2 title)."""
    lines = text.splitlines()
    out, toc, i, first_h1 = [], [], 0, True
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.strip().startswith("<!--"):
            i += 1
        elif line.startswith("```"):
            lang, body = line[3:].strip(), []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                body.append(lines[i])
                i += 1
            i += 1
            out.append(f'<pre class="code {lang}"><code>{html.escape(chr(10).join(body))}</code></pre>')
        elif re.match(r"^#{1,4} ", line):
            n = len(line.split(" ", 1)[0])
            title = line[n + 1:].strip()
            if n == 1 and first_h1:
                first_h1 = False  # the cover carries the document title
            elif n == 2 or n == 1:
                anchor = f"s{len(toc) + 1}"
                toc.append((anchor, title))
                out.append(f'<h2 id="{anchor}">{_inline(title)}</h2>')
            else:
                out.append(f"<h{n}>{_inline(title)}</h{n}>")
            i += 1
        elif re.match(r"^-{3,}\s*$", line):
            i += 1
        elif line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|\s*$", lines[i + 1]):
            head, rows = _cells(line), []
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(_cells(lines[i]))
                i += 1
            cls = "wide" if len(head) >= 5 else ""
            thead = "".join(f"<th>{_inline(c)}</th>" for c in head)
            tbody = "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>" for r in rows)
            out.append(f'<table class="{cls}"><thead><tr>{thead}</tr></thead><tbody>{tbody}</tbody></table>')
        elif re.match(r"^!\[([^\]]*)\]\(([^)]+)\)\s*$", line):
            alt, src = re.match(r"^!\[([^\]]*)\]\(([^)]+)\)", line).groups()
            if src.lower().endswith(".png"):  # a screen capture: embedded, so the PDF needs no other file
                data = base64.b64encode((base / src).read_bytes()).decode("ascii")
                pic = f'<img class="capture" alt="{html.escape(alt)}" src="data:image/png;base64,{data}"/>'
            else:
                pic = (base / src).read_text(encoding="utf-8")
            out.append(f'<figure>{pic}<figcaption>{_inline(alt)}</figcaption></figure>')
            i += 1
        elif line.startswith(">"):
            body = []
            while i < len(lines) and lines[i].startswith(">"):
                body.append(lines[i].lstrip("> ").rstrip())
                i += 1
            out.append("<blockquote>" + "<br/>".join(_inline(b) for b in body) + "</blockquote>")
        elif re.match(r"^\s*([-*]|\d+\.)\s+", line):
            block = []
            while i < len(lines) and lines[i].strip() and (
                    re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]) or lines[i].startswith("  ")):
                block.append(lines[i])
                i += 1
            out.append(_list(block))
        else:
            block = []
            while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,4} |```|\||>|\s*([-*]|\d+\.)\s+|!\[|-{3,}\s*$)", lines[i]):
                block.append(lines[i].strip())
                i += 1
            if not block:  # a table row or image line no branch above accepted: keep it as text, never stall
                block.append(lines[i].strip())
                i += 1
            out.append("<p>" + _inline(" ".join(block)) + "</p>")
    return "\n".join(out), toc


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

def css(title: str) -> str:
    return f"""
@page {{ size: A4; margin: 19mm 16mm 18mm 16mm;
  @bottom-left {{ content: "CaseStrata  {title}"; font-family: {SANS}; font-size: 7.6pt; color: {MUTED}; }}
  @bottom-right {{ content: counter(page); font-family: {MONO}; font-size: 7.6pt; color: {MUTED}; }} }}
@page :first {{ margin: 0; @bottom-left {{ content: none; }} @bottom-right {{ content: none; }} }}
* {{ box-sizing: border-box; }}
html {{ font-family: {SANS}; color: {INK}; font-size: 9.4pt; line-height: 1.62; word-break: keep-all;
  overflow-wrap: break-word; font-variant-numeric: tabular-nums; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
body {{ margin: 0; }}
.cover {{ height: 297mm; padding: 62mm 22mm 24mm 24mm; display: flex; flex-direction: column; page-break-after: always; }}
.cover .product {{ font-size: 10.5pt; font-weight: 600; color: {ACCENT}; letter-spacing: 0.02em; }}
.cover h1 {{ font-size: 30pt; line-height: 1.25; font-weight: 700; margin: 9mm 0 4mm; letter-spacing: -0.01em; }}
.cover .subtitle {{ font-size: 12pt; color: {INK2}; max-width: 120mm; }}
.cover .rule {{ width: 22mm; height: 2px; background: {ACCENT}; margin: 12mm 0 0; }}
.cover dl {{ margin-top: auto; display: grid; grid-template-columns: 26mm 1fr; row-gap: 2.2mm; font-size: 9pt; }}
.cover dt {{ color: {MUTED}; }} .cover dd {{ margin: 0; color: {INK2}; }}
.toc {{ page-break-after: always; }}
.toc h2 {{ border: 0; padding: 0; margin: 0 0 6mm; }}
.toc ol {{ list-style: none; padding: 0; margin: 0; }}
.toc li {{ padding: 2.1mm 0; border-bottom: 1px solid {LINE}; font-size: 10pt; color: {INK2}; }}
h2 {{ font-size: 15pt; line-height: 1.35; font-weight: 700; margin: 11mm 0 4mm; padding-top: 4mm; border-top: 1.5px solid {INK};
  break-after: avoid; }}
h3 {{ font-size: 11.4pt; line-height: 1.4; font-weight: 700; margin: 7mm 0 2.4mm; break-after: avoid; }}
h4 {{ font-size: 10pt; font-weight: 700; margin: 5mm 0 2mm; break-after: avoid; }}
p {{ margin: 0 0 2.6mm; }}
ul, ol {{ margin: 0 0 2.8mm; padding-left: 5mm; }} li {{ margin: 0.9mm 0; }} li > ul, li > ol {{ margin: 0.6mm 0; }}
strong {{ font-weight: 700; }}
.ref {{ color: {ACCENT}; }}
code {{ font-family: {MONO}; font-size: 0.88em; background: {SUBTLE}; padding: 0.2mm 1mm; border-radius: 2px; overflow-wrap: anywhere; }}
pre.code {{ font-family: {MONO}; font-size: 7.5pt; line-height: 1.5; background: {SUBTLE}; border: 1px solid {LINE};
  border-radius: 4px; padding: 3mm 3.4mm; margin: 0 0 3.4mm; white-space: pre-wrap; overflow-wrap: anywhere; }}
pre.code code {{ background: none; padding: 0; font-size: inherit; }}
pre.code.text, pre.code.json, pre.code.yaml {{ break-inside: avoid; }}
table {{ width: 100%; border-collapse: collapse; margin: 0 0 4mm; font-size: 8.5pt; line-height: 1.5; }}
table.wide {{ font-size: 7.9pt; }}
thead {{ display: table-header-group; }}
th {{ text-align: left; font-weight: 600; color: {INK2}; background: {SUBTLE}; border-top: 1px solid {LINE_STRONG};
  border-bottom: 1px solid {LINE_STRONG}; padding: 1.5mm 2mm; }}
td {{ vertical-align: top; border-bottom: 1px solid {LINE}; padding: 1.5mm 2mm; }}
tr {{ break-inside: avoid; }}
td code, th code {{ background: none; padding: 0; color: {INK}; }}
td:first-child code, td:first-child strong {{ white-space: nowrap; overflow-wrap: normal; }}
blockquote {{ margin: 0 0 3mm; padding: 2.4mm 3.4mm; background: {SUBTLE}; border-radius: 4px; color: {INK2}; }}
figure {{ margin: 2mm 0 5mm; break-inside: avoid; }}
figure svg {{ width: 100%; height: auto; display: block; }}
figcaption {{ margin-top: 1.6mm; font-size: 8.2pt; color: {MUTED}; }}
"""

FORBIDDEN = (
    (r"\bInter\b", "Inter font"),
    (r"Noto Sans KR|Malgun Gothic|Apple SD Gothic Neo|Nanum Gothic", "forbidden Korean fallback font"),
    (r"#000000|#000(?![0-9a-fA-F])", "pure black"),
    ("[\u2014\u2013\u2605\uff0b]", "em or en dash, or a decorative symbol"),
)


def preflight(page: str) -> list[str]:
    issues = [msg for pat, msg in FORBIDDEN if re.search(pat, page)]
    issues += [f"missing {need}" for need in ("Pretendard", "word-break: keep-all", "tabular-nums") if need not in page]
    return issues


def page_html(doc: Doc) -> str:
    bodies, toc = [], []
    for src in doc.sources:
        body, part = md_to_html((SPEC / src).read_text(encoding="utf-8"), SPEC)
        offset = len(toc)
        body = re.sub(r'<h2 id="s(\d+)">', lambda m: f'<h2 id="s{int(m.group(1)) + offset}">', body)
        toc += part
        bodies.append(body)
    items = "".join(f"<li>{_inline(t)}</li>" for _, t in toc)
    sources = ", ".join(doc.sources)
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"/><title>CaseStrata {doc.title}</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/gh/orioncactus/pretendard@v1.3.9/dist/web/static/pretendard.min.css"/>
<style>{css(doc.title)}</style></head><body>
<section class="cover"><div class="product">CaseStrata</div><h1>{doc.title}</h1>
<div class="subtitle">{doc.subtitle}</div><div class="rule"></div>
<dl><dt>문서 버전</dt><dd>R2 ({DATE})</dd><dt>원본</dt><dd>docs/spec/{sources}</dd>
<dt>생성</dt><dd>scripts/build_spec_docs.py</dd></dl></section>
<section class="toc"><h2>목차</h2><ol>{items}</ol></section>
{"".join(bodies)}
</body></html>"""


def find_browser() -> Path:
    for candidate in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                      r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                      r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                      r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                      "/usr/bin/chromium", "/usr/bin/google-chrome"):
        if Path(candidate).is_file():
            return Path(candidate)
    raise RuntimeError("Chrome or Edge is needed to print the PDFs")


def render_pdf(doc: Doc, workdir: Path) -> Path:
    page = page_html(doc)
    issues = preflight(page)
    if issues:
        raise RuntimeError(f"{doc.pdf}: preflight failed: {', '.join(issues)}")
    src = workdir / (Path(doc.pdf).stem + ".html")
    src.write_text(page, encoding="utf-8")
    out = SPEC / doc.pdf
    cmd = [str(find_browser()), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
           "--run-all-compositor-stages-before-draw", "--virtual-time-budget=10000",
           f"--user-data-dir={workdir / 'profile'}", f"--print-to-pdf={out}", src.as_uri()]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    if proc.returncode != 0 or not out.is_file() or out.stat().st_size == 0:
        raise RuntimeError(f"{doc.pdf}: print failed ({proc.returncode}) {proc.stderr[-400:]}")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="verify generated files instead of writing them")
    ap.add_argument("--no-pdf", action="store_true", help="skip the PDF step")
    ap.add_argument("--keep-html", type=Path, help="also write the intermediate HTML pages to this folder")
    args = ap.parse_args(argv)

    generated = {SPEC / "05a_SCHEMA_DDL.md": appendix_md()}
    generated.update({DIAGRAMS / name: svg for name, svg in figures().items()})
    if args.check:
        stale = [p for p, text in generated.items() if not p.is_file() or p.read_text(encoding="utf-8") != text]
        for p in stale:
            print(f"stale: {p.relative_to(ROOT).as_posix()}")
        return 1 if stale else 0
    DIAGRAMS.mkdir(parents=True, exist_ok=True)
    for p, text in generated.items():
        p.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(generated)} generated files")
    if args.no_pdf:
        return 0
    if hasattr(sys.stdout, "reconfigure"):  # the PDF names are Korean; a cp949 console would garble them
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with tempfile.TemporaryDirectory() as tmp:
        work = args.keep_html or Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        for doc in DOCS:
            out = render_pdf(doc, work)
            print(f"{out.relative_to(ROOT).as_posix()}  {out.stat().st_size:,} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
