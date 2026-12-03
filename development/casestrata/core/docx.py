"""The report skeleton as a Word file (Phase E, E10b, docs/design/PRODUCT_FLOW_AND_UI.md 2.C).

The real report is finished in Word or Hangul with screenshots; CaseStrata gives the skeleton: the
template's sections, the kill chain of each attacker, the impact, and the evidence list, all from a
sealed snapshot, with the seal's number and hash on the first page. It is written with the standard
library only (a minimal WordprocessingML package), so the hashed lock file and the licence check stay
as they are. Every string from the case is escaped XML text: nothing in the evidence becomes markup.
"""
from __future__ import annotations

import io
import re
import zipfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any
from xml.sax.saxutils import escape

FONT = "맑은 고딕"
UNNAMED_ACTOR = "공격자 미구분"   # an attacker no person adopted: the report does not name it
STAGE_TEXT = {
    "reconnaissance": "정찰", "initial_access": "최초 침투", "execution": "실행", "persistence": "지속",
    "privilege_escalation": "권한 상승", "defense_evasion": "방어 회피", "credential_access": "자격 증명",
    "discovery": "내부 탐색", "lateral_movement": "횡이동", "collection": "수집", "command_and_control": "C2",
    "exfiltration": "유출", "impact": "영향",
}
_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
# What XML 1.0 cannot hold (its Char production): the control characters but tab, line feed and
# carriage return, the surrogates (a lone one comes out of JSON "\ud800" and cannot be written as
# UTF-8 either), U+FFFE and U+FFFF. One of these in a string from the evidence made a file Word
# refuses to open; they become a space.
_NOT_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f" + chr(0xD800) + "-" + chr(0xDFFF) + chr(0xFFFE) + chr(0xFFFF) + "]")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _text(value: Any) -> str:
    return escape(_NOT_XML.sub(" ", str("" if value is None else value)))


def utc_text(us: Any, end: str = "Z", *, missing: str = "시각 미상") -> str:
    """A time in microseconds since 1970 as UTC text (``YYYY-MM-DD HH:MM:SS`` and ``end``).

    Counted from the epoch, not ``datetime.fromtimestamp``: that one fails on Windows for a time
    before 1970 (an unset Windows time reads as 1601) or past what the C library knows. A number no
    calendar holds is shown as the number it is, so that the report still says what the record had."""
    if isinstance(us, bool) or not isinstance(us, int):
        return missing
    try:
        at = _EPOCH + timedelta(microseconds=us)
    except OverflowError:
        return f"{us}µs(달력 밖)"
    return f"{at.year:04d}-{at.month:02d}-{at.day:02d} {at.hour:02d}:{at.minute:02d}:{at.second:02d}{end}"


# The section nobody writes (the gaps, the checks that could not be made, the candidates nobody handled,
# the sources not read to the end). A real case had 11,226 unhandled candidates: listed one by one they
# were the whole report. So a part says how many it has of each kind, lists LISTED of them picked
# across the kinds, and the whole is the ledger (a CSV made of the same sealed body).
LISTED = 20
LEDGER = "ledger"                      # the ledger's name in a file name and a link (ledger-<sha>.csv)
LEDGER_HEAD = ("part", "kind", "id", "what", "reason", "start_utc", "end_utc")
KIND_TEXT = {
    # what a log unit is missing (core/ingest/gaps.py)
    "log_cleared": "로그 삭제", "logging_stopped": "기록 중단", "chunk_lost": "읽지 못한 구간",
    "record_id_jump": "레코드 번호가 빔", "time_jump": "시간 공백", "rotation_missing": "회전 파일 없음",
    # the kinds of a candidate (core/ingest/candidates.py)
    "detection": "규칙 탐지 미연결", "timestomp": "타임스톰핑", "ran_unlogged": "실행 흔적만 있음",
    "log_gap": "로그 공백", "export_only": "내보내기에만 있음",
    # the states of a stream
    "pending": "대기", "running": "읽는 중", "partial": "일부만 읽음", "failed": "실패", "unsupported": "미지원",
    "parser_missing": "파서 없음", "blocked": "막힘", "cancelled": "취소", "rebuilding": "다시 만드는 중",
}
REASON_MAX = 60


def _reason(source: Mapping[str, Any]) -> str:
    """The reason a stream was not read, as a kind to count by: its code, without what follows it."""
    return str(source.get("reason") or "").split(":", 1)[0].strip()[:REASON_MAX]


def _source_kind(source: Mapping[str, Any]) -> str:
    return f"{source.get('state')}: {_reason(source)}" if _reason(source) else str(source.get("state"))


source_kind = _source_kind     # for whoever counts the sources by kind without listing them (report.locked_summary)


# key of the body, its name, the kind a row is counted by
LOCKED_PARTS: tuple[tuple[str, str, Callable[[Mapping[str, Any]], str]], ...] = (
    ("log_gaps", "로그 공백", lambda g: str(g.get("kind"))),
    ("written_gaps", "확인 불가", lambda g: str(g.get("reason"))),
    ("unverifiable_checks", "판정 불가 검사", lambda c: "unverifiable"),
    ("unhandled_candidates", "미처리 후보", lambda c: str(c.get("kind"))),
    ("incomplete_sources", "미완 출처", _source_kind),
)


def kind_text(kind: str) -> str:
    """A kind as a report says it: the word a person reads and the code a tool has, ``막힘 (blocked): why``."""
    code, _, why = kind.partition(": ")
    named = f"{KIND_TEXT[code]} ({code})" if code in KIND_TEXT else code
    return f"{named}: {why}" if why else named


def counted(rows: Sequence[Mapping[str, Any]], kind: Callable[[Mapping[str, Any]], str]) -> list[tuple[str, int]]:
    """(kind, how many) of the rows, the most first."""
    found: dict[str, int] = {}
    for row in rows:
        found[kind(row)] = found.get(kind(row), 0) + 1
    return sorted(found.items(), key=lambda item: (-item[1], item[0]))


def picked(rows: Sequence[Mapping[str, Any]], kind: Callable[[Mapping[str, Any]], str],
           limit: int = LISTED) -> list[Mapping[str, Any]]:
    """Up to ``limit`` of the rows, in turn from each kind (the first of every kind, then the second of
    every kind, ...): the first twenty of a long list are all of one kind and say nothing of the rest."""
    if len(rows) <= limit:
        return list(rows)
    by_kind: dict[str, list[Mapping[str, Any]]] = {}
    for row in rows:
        by_kind.setdefault(kind(row), []).append(row)
    out: list[Mapping[str, Any]] = []
    depth = 0
    while len(out) < limit:
        for group in by_kind.values():
            if depth < len(group) and len(out) < limit:
                out.append(group[depth])
        depth += 1
    return out


def locked_counts(locked: Mapping[str, Any]) -> list[tuple[str, str, int]]:
    """(part, kind, how many) of the locked section: what every rendering says before it lists anything."""
    return [(name, kind_text(kind), n) for key, name, of in LOCKED_PARTS
            for kind, n in counted(locked.get(key) or [], of)]


def _line(key: str, row: Mapping[str, Any], when: Callable[[Any], str]) -> tuple[str, str]:
    if key == "log_gaps":
        return "로그 공백", f"{row['unit']} {row['kind']} {when(row['start_us'])} ~ {when(row['end_us'])}"
    if key == "written_gaps":
        return f"확인 불가({row['reason']})", str(row["description"])
    if key == "unverifiable_checks":
        return "판정 불가 검사", f"{row['expectation']}: {row['description']}"
    if key == "unhandled_candidates":
        return "미처리 후보", f"{row['candidate']} ({row['kind']}): {row['target']}"
    return "미완 출처", f"{row['lineage']} ({row['state']})"


def locked_rows(locked: Mapping[str, Any], when: Callable[[Any], str]) -> list[tuple[str, str]]:
    """(part, what) of the locked section as a report lists it: a part of LISTED rows or fewer whole,
    a longer one as LISTED picked across its kinds and a line that says how many more the ledger has.
    One list for every rendering, so that none of them leaves a part out."""
    out: list[tuple[str, str]] = []
    for key, name, of in LOCKED_PARTS:
        rows = locked.get(key) or []
        out += [_line(key, row, when) for row in picked(rows, of)]
        if len(rows) > LISTED:
            out.append((name, f"그 밖에 {len(rows) - LISTED:,}건은 원장 CSV({LEDGER}-<스냅숏 SHA-256 앞 12자>.csv)에 있다"))
    return out


def locked_total(locked: Mapping[str, Any]) -> int:
    return sum(len(locked.get(key) or []) for key, _, _ in LOCKED_PARTS)


def locked_note(locked: Mapping[str, Any]) -> str:
    """The line over the section's tables: how many rows there are, and where all of them are."""
    return (f"전체 {locked_total(locked):,}건. {LISTED}건이 넘는 구분은 유형별로 고른 {LISTED}건만 싣고, "
            f"전체는 봉인본의 원장 CSV({LEDGER}-<스냅숏 SHA-256 앞 12자>.csv)에 있다.")


# The impact list in a rendering. Whatever nobody handled puts what it names there as "suspected": the
# case of the alpha test had 9,999 file paths of candidates, each a line (1.25 MB of the Markdown). What a
# person adopted ("confirmed") is the report's own and is listed whole; of the rest LISTED are listed, picked
# across their kinds. The whole is the impact CSV of the snapshot, as it always was.
IMPACT = "impact"                      # the impact list's name in a file name and a link (impact-<sha>.csv)


def _suspected(items: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [i for i in items if i.get("grade") != "confirmed"]


def impact_listed(items: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The impact list as a report lists it: every confirmed one, then the suspected (all of LISTED or
    fewer, LISTED of more)."""
    return [i for i in items if i.get("grade") == "confirmed"] + picked(_suspected(items), lambda i: str(i["kind"]))


def impact_counts(items: Sequence[Mapping[str, Any]]) -> list[tuple[str, str, int]]:
    """(grade, kind, how many) of the impact list, the confirmed first."""
    found = counted(items, lambda i: f"{i['grade']}\t{i['kind']}")
    return sorted(((key.split("\t")[0], key.split("\t")[1], n) for key, n in found),
                  key=lambda row: (row[0] != "confirmed", -row[2], row[1]))


def impact_note(items: Sequence[Mapping[str, Any]]) -> str | None:
    """The line over a list that was cut: how many there are and where all of them are. None when the
    list is whole."""
    rest = len(_suspected(items))
    if rest <= LISTED:
        return None
    return (f"전체 {len(items):,}건. 사람이 채택한 근거의 대상(confirmed)은 모두 싣고, 채택하지 않은 초안·후보의 대상"
            f"(suspected) {rest:,}건은 종류별로 고른 {LISTED}건만 싣는다. 전체는 봉인본의 영향 범위 CSV"
            f"({IMPACT}-<스냅숏 SHA-256 앞 12자>.csv)에 있다.")


def locked_ledger(locked: Mapping[str, Any]) -> Iterator[list[Any]]:
    """Every row of the locked section, one line each under LEDGER_HEAD: the whole that the report sums.
    The rows come one at a time: whoever writes them out need not hold a second list of all of them."""
    def utc(us: Any) -> str:
        return utc_text(us, "Z", missing="")

    for g in locked.get("log_gaps") or []:
        yield ["log_gap", g.get("kind"), g.get("unit"), "", "", utc(g.get("start_us")), utc(g.get("end_us"))]
    for g in locked.get("written_gaps") or []:
        yield ["written_gap", g.get("reason"), g.get("hypothesis") or "", g.get("description"), "", "", ""]
    for c in locked.get("unverifiable_checks") or []:
        yield ["unverifiable_check", "unverifiable", c.get("expectation"), c.get("description"),
               "; ".join(str(r) for r in c.get("reasons") or []), "", ""]
    for c in locked.get("unhandled_candidates") or []:
        yield ["unhandled_candidate", c.get("kind"), c.get("candidate"), c.get("target"), "", "", ""]
    for s in locked.get("incomplete_sources") or []:
        yield ["incomplete_source", s.get("state"), s.get("stream") or "", s.get("lineage"), s.get("reason") or "", "", ""]


CITATION_CHECKS = "인용 점검 (기계 대조)"


def citation_rows(checks: Any) -> list[tuple[str, str, str, str]]:
    """(where, kind, what the text says, what the evidence has) of what a machine found of the
    citations in a report's text (``report.check_citations``). One list for every rendering."""
    rows = []
    for check in checks or []:
        if not isinstance(check, Mapping):
            continue
        if check.get("code") == "checks_not_listed":
            rows.append(("-", "checks_not_listed", f"그 밖에 {check.get('count', 0)}건", "-"))
            continue
        rows.append((f"{check.get('section')} {check.get('line')}행", str(check.get("code")),
                     ", ".join(str(v) for v in (check.get("written") or [check.get("cite", "")])),
                     ", ".join(str(v) for v in (check.get("evidence") or ["없음"]))))
    return rows


def _run(text: Any, *, bold: bool = False, size: int | None = None, mono: bool = False) -> str:
    props = [f'<w:rFonts w:ascii="{"Consolas" if mono else FONT}" w:hAnsi="{"Consolas" if mono else FONT}" '
             f'w:eastAsia="{FONT}"/>']
    if bold:
        props.append("<w:b/>")
    if size:
        props.append(f'<w:sz w:val="{size * 2}"/>')
    lines = str("" if text is None else text).split("\n")
    body = '<w:br/>'.join(f'<w:t xml:space="preserve">{_text(line)}</w:t>' for line in lines)
    return f"<w:r><w:rPr>{''.join(props)}</w:rPr>{body}</w:r>"


def para(text: Any = "", *, bold: bool = False, size: int | None = None, mono: bool = False, space: int = 120) -> str:
    return f'<w:p><w:pPr><w:spacing w:after="{space}"/></w:pPr>{_run(text, bold=bold, size=size, mono=mono)}</w:p>'


def heading(text: Any, level: int = 1) -> str:
    return para(text, bold=True, size={1: 18, 2: 14, 3: 12}.get(level, 12), space=160)


def table(header: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    border = ''.join(f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="BFC5CF"/>'
                     for side in ("top", "left", "bottom", "right", "insideH", "insideV"))

    def row(cells: Sequence[Any], bold: bool = False) -> str:
        return "<w:tr>" + "".join(f"<w:tc><w:tcPr><w:tcW w:w=\"0\" w:type=\"auto\"/></w:tcPr>"
                                  f"{para(c, bold=bold, size=9, space=0)}</w:tc>" for c in cells) + "</w:tr>"
    body = [row(header, True)] + [row(r) for r in rows]
    return (f'<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>{border}</w:tblBorders></w:tblPr>'
            f"{''.join(body)}</w:tbl>{para('')}")


def package(blocks: Iterable[str]) -> bytes:
    document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{_W}"><w:body>'
                f"{''.join(blocks)}<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/>"
                f'<w:pgMar w:top="1440" w:right="1200" w:bottom="1440" w:left="1200"/></w:sectPr></w:body></w:document>')
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                   'wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
                   'officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", document)
    return out.getvalue()


def _time(us: Any) -> str:
    return utc_text(us, "Z")


def report(body: Mapping[str, Any], seal: Mapping[str, Any]) -> bytes:
    """The skeleton of a sealed report. ``seal``: the approval (``approval_uid``, ``seq``) and the snapshot hash."""
    record = body.get("record") or {}
    actors = {a["actor_uid"]: a["name"] for a in record.get("actors", [])}
    blocks = [heading(body["template"]["name"], 1),
              para(f"봉인 번호 {seal.get('seq')} · 승인 {seal.get('approval_uid')}", size=9),
              para(f"스냅숏 SHA-256 {seal.get('sha256')}", size=9, mono=True),
              para("이 문서의 결론은 위 봉인의 수사 기록에 근거한다. casestrata verify-seals로 봉인을 확인할 수 있다.",
                   size=9)]
    for section in body["sections"]:
        blocks += [heading(section["title"], 2), para(section["body"] or "(작성 전)")]
    # The section nobody writes (what could not be confirmed, what nobody handled). The Markdown and
    # HTML renderings have it; a Word file without it would read as a report with nothing left open.
    locked = body.get("locked") or {}
    rows = locked_rows(locked, lambda us: utc_text(us, " UTC", missing="-"))
    blocks.append(heading("확인 불가 · 미처리 후보 (자동 고정)", 2))
    if rows:
        blocks.append(para(locked_note(locked), size=9))
        blocks.append(table(("구분", "유형·사유", "건수"), [(a, b, f"{n:,}") for a, b, n in locked_counts(locked)]))
        blocks.append(table(("구분", "내용"), rows))
    else:
        blocks.append(para("없음"))
    checks = citation_rows(body.get("citation_checks"))
    if checks:
        blocks.append(heading(CITATION_CHECKS, 2))
        blocks.append(table(("자리", "종류", "본문", "증거"), checks))
    blocks.append(heading("공격자별 킬체인", 2))
    bands = record.get("bands", [])
    if not bands:
        blocks.append(para("채택한 킬체인 단계가 없다."))
    by_id = {p["id"]: p for p in record.get("points", [])}
    for band in bands:
        blocks.append(heading(actors.get(band["actor"], UNNAMED_ACTOR), 3))
        blocks.append(table(("단계", "내용", "근거"), [
            (STAGE_TEXT.get(s["stage"], "단계 미정"), by_id.get(s["ref"], {}).get("label", ""), s["ref"])
            for s in band["stages"]]))
    blocks.append(heading("영향 범위", 2))
    hit = body.get("impact") or []
    if impact_note(hit):         # a long list: how many of each kind, then those listed (the whole is the CSV)
        blocks.append(para(impact_note(hit), size=9))
        blocks.append(table(("등급", "종류", "건수"), [(a, b, f"{n:,}") for a, b, n in impact_counts(hit)]))
    blocks.append(table(("등급", "종류", "값", "역할"), [(i["grade"], i["kind"], i["value"], ", ".join(i["roles"]))
                                                   for i in impact_listed(hit)]) if hit else para("없음"))
    blocks.append(heading("근거 목록", 2))
    blocks.append(table(("시각(UTC)", "호스트", "인용", "스트림"), [
        (_time(e["ts_us"]), e.get("host") or "", e["cite"], e.get("stream") or "") for e in record.get("evidence", [])])
                  if record.get("evidence") else para("없음"))
    return package(blocks)
