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
CITATION_ACKS = "인용 불일치 검토자 확인"
OUTCOME_TEXT = {"success": "성공(success)", "failure": "실패(failure)"}


TIME_KIND_TEXT = {"created": "생성 시각", "modified": "수정 시각", "accessed": "접근 시각", "changed": "변경 시각",
                  "executed": "실행 시각", "first_seen": "처음 본 시각", "last_seen": "마지막 시각",
                  "collected": "수집 시각", "other": "기타 시각"}
TZ_CONF_TEXT = {"derived": "근거로 계산한 시간대", "assumed": "시간대 추정", "ambiguous": "시간대 미정"}


def cited_time_text(fact: Mapping[str, Any]) -> str:
    """The time of a cited event with what it rests on: a time that is not the event's own (a last-seen time, a
    file's modification) says its kind, one whose zone is not certain says so with its basis, a width is given, and
    a wall clock with no zone known is shown as that, not as "unknown" (the review of patch 9-3)."""
    if fact.get("ts_us") is None and isinstance(fact.get("ts_naive_us"), int):
        said = f"{utc_text(fact['ts_naive_us'], '')}(시간대 미상, 현지 시각)"
    else:
        said = utc_text(fact.get("ts_us"), " UTC")
    unc = fact.get("ts_unc_us")
    if isinstance(unc, int) and not isinstance(unc, bool) and unc > 0:
        said += f" ±{unc / 1_000_000:g}초"
    notes = [TIME_KIND_TEXT[str(fact["time_kind"])]] if str(fact.get("time_kind")) in TIME_KIND_TEXT else []
    if str(fact.get("tz_conf")) in TZ_CONF_TEXT:
        notes.append(f"{TZ_CONF_TEXT[str(fact['tz_conf'])]}, 근거 {fact.get('tz_basis') or '-'}")
    return f"{said} ({'; '.join(notes)})" if notes else said


def cited_fact_text(cite: str, fact: Mapping[str, Any]) -> str:
    """One citation with what the evidence database has of it, fixed with the report (patch 9-3): its time with
    what the time rests on (``cited_time_text``), its machine, its record and how it ended, for a reader to hold
    the text against."""
    record = " ".join(str(v) for v in (fact.get("channel"), fact.get("event_code")) if v) or "-"
    if fact.get("event_type"):
        record += f" ({fact['event_type']})"
    return (f"{cite} | {cited_time_text(fact)} | {fact.get('host') or '-'} | {record} | "
            f"결과: {OUTCOME_TEXT.get(str(fact.get('outcome')), '미기재')}")


def cited_lines(body: Mapping[str, Any]) -> list[str]:
    """The citations of a body as each rendering lists them: with the evidence's facts beside an event's key when
    the body has them (``cited_facts``, a report made since patch 9-3); a snapshot sealed before lists its keys
    as it did."""
    facts = body.get("cited_facts") or {}
    return [cited_fact_text(c, facts[c]) if isinstance(facts.get(c), Mapping) else c for c in body["citations"]]


def ack_rows(body: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """(where, kind, why a person sealed it as it is) of each mismatch of the citations a person checked and let
    stand (``citation_acks``, ``decide.seal_report``)."""
    return [(f"{a.get('section')} {a.get('line')}행", str(a.get("code")), str(a.get("reason")))
            for a in body.get("citation_acks") or () if isinstance(a, Mapping)]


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


# --- what the report adds of the kill chains (2026-12-03, the second alpha test's sealed report) ----------

TIMELINE_SECTION = "3_timeline"
TIMELINE_HEAD = ("시각(UTC)", "호스트/테넌트", "단계", "내용", "근거")
TIMELINE_NOTE = ("이 절은 작성되지 않아 킬체인 단계에서 자동으로 만든 초안이다. 시각은 단계가 인용한 증거의 시각이고, "
                 "'AI 초안'은 사람이 채택하지 않은 단계다.")
CLOUD_IP_NOTE = ("클라우드 사건의 IP에는 Microsoft 365·Azure 서비스가 쓰는 주소가 섞일 수 있다. 목록에서 지우지 않았으니 "
                 "역할(src_ip 등)과 인용한 기록을 보고 차단 대상을 정한다.")


TOOL_RUNS = "외부 도구 실행"
TOOL_RUNS_HEAD = ("도구", "버전", "격리", "입력 스트림", "출력", "종료 코드")
TOOL_RUNS_NOTE = ("사람이 요청한 외부 도구를 증거 사본에 돌린 기록이다. 도구가 쓴 결과는 입력 스트림 아래의 도구 산출물 "
                  "스트림으로 들어가며, '있음'의 근거로만 쓰고 '없음'의 근거로는 쓰지 않는다.")
ISOLATION_TEXT = {"process_only": "프로세스(메모리 제한)", "container_ro_netnone": "컨테이너(읽기 전용, 네트워크 없음)"}


def tool_run_rows(body: Mapping[str, Any]) -> list[tuple[str, str, str, str, str, str]]:
    """The external tool runs of the body (``report.tool_runs``); none for a snapshot sealed before them."""
    rows = []
    for r in body.get("tool_runs") or ():
        rows.append((str(r["tool"]), str(r.get("version") or "-"), ISOLATION_TEXT.get(r.get("sandbox"), "프로세스(메모리 제한)"),
                     str(r.get("input") or "-"), str(r.get("output") or "없음"), str(r.get("exit_code"))))
    return rows


TI = "외부 위협 인텔리전스 조회(참고)"
TI_HEAD = ("종류", "지표", "제공자", "판정", "점수", "조회 시각")
TI_NOTE = ("사람이 승인해 반출한 공개 지표(SHA-256, 공인 IP, 외부 도메인)를 사건 밖에서 조회한 결과를 승인해 들인 것이다. "
           "제공자의 평판이며 증거가 아니다. 판단의 참고로만 쓴다.")
TI_VERDICT = {"malicious": "악성", "suspicious": "의심", "harmless": "정상", "undetected": "탐지 없음", "unknown": "모름"}


def ti_rows(body: Mapping[str, Any]) -> list[tuple[str, str, str, str, str, str]]:
    """The TI answers taken in (``report.build``, ``enrichment.report_rows``); none for a snapshot sealed before."""
    return [(str(r.get("kind")), str(r.get("value")), str(r.get("provider")),
             TI_VERDICT.get(r.get("verdict"), str(r.get("verdict"))), "-" if r.get("score") is None else str(r["score"]),
             str(r.get("queried_at") or "-")) for r in body.get("ti_enrichment") or ()]


def ti_cut(body: Mapping[str, Any]) -> str | None:
    """What a TI table cut at ``ti_rows.REPORT_ROWS`` says under it: how many answers there are and how many are
    left out (patch 9-1). None for a table of every answer, and for a snapshot sealed before, as it read."""
    total, shown = body.get("ti_enrichment_total"), len(body.get("ti_enrichment") or ())
    if not isinstance(total, int) or total <= shown:
        return None
    return f"전체 {total}건 가운데 {shown}건을 실었다. {total - shown}건은 생략했다(악성·의심 판정부터 실었다)."


STATIC = "정적 분석 결과(참고)"
STATIC_HEAD = ("분석기", "대상", "SHA-256", "심각도", "요약", "C2 지표", "기법(ATT&CK)", "작성")
STATIC_NOTE = ("표본을 실행하지 않고 읽은 결과(정적 분석)다. 판독이며 증거가 아니다. 'AI'는 사람이 확인하지 않은 "
               "AI의 판독이다. SHA-256은 앞 16자다.")


def static_rows(body: Mapping[str, Any]) -> list[tuple[str, str, str, str, str, str, str, str]]:
    """The static findings of the body (``report.build``, ``static_findings.report_rows``); none for a snapshot
    sealed before them or a case with none."""
    return [(str(r.get("analyzer")), str(r.get("target_name") or "-"), str(r.get("sha256") or "")[:16],
             str(r.get("severity") or "-"), str(r.get("summary") or ""), ", ".join(map(str, r.get("c2_indicators") or ())) or "-",
             ", ".join(map(str, r.get("techniques") or ())) or "-", "사람" if r.get("origin") == "human" else "AI")
            for r in body.get("static_findings") or ()]


COVER_SECTION = "cover"
COVER_HEAD = ("항목", "내용")
COVER_NOTE = "이 표지는 작성되지 않아 사건 기록으로 채웠다. '(확인 필요)' 칸은 사람이 확인해 채운다."
TO_CONFIRM = "(확인 필요)"


def drafts_cover(section: Mapping[str, Any], body: Mapping[str, Any]) -> bool:
    """The cover left empty in a body that carries the case's facts for it (``report.cover_facts``)."""
    return section.get("id") == COVER_SECTION and not str(section.get("body") or "").strip() and \
        isinstance(body.get("cover"), Mapping)


def cover_rows(body: Mapping[str, Any], seal: Mapping[str, Any] | None = None) -> list[tuple[str, str]]:
    """The cover filled from the case. ``seal``: the approval that sealed this body (its ``seq``), when known."""
    facts = body["cover"]
    case = str(facts.get("case_id") or "-")
    if facts.get("case_folder"):
        case += f" (사건 폴더 {facts['case_folder']})"
    number = (seal or {}).get("seq")
    rows = [("사건", case), ("분석 시각(UTC, 마지막 적재·승인)", str(facts.get("analysis_utc") or "-")),
            ("적재한 원본 스트림", f"{int(facts.get('original_streams') or 0):,}개"),
            ("봉인 번호", str(number) if number is not None else "봉인 전")]
    if facts.get("form") not in (2, 3):  # a body made before patch 9-1: its cover reads as it did
        return rows + [("기관(회사) 및 담당자", TO_CONFIRM), ("신고자 및 연락처", TO_CONFIRM), ("신고 시각", TO_CONFIRM)]
    # the fields of a KISA notification: what only a person knows is left to confirm, what the case has is given
    return rows + [(label, TO_CONFIRM) for label in ("기관명", "신고자", "연락처", "사고 인지 일시", "사고 유형")] + [
        ("영향 시스템 수", f"{int(facts.get('affected_systems') or 0):,}대(영향 목록의 호스트, 확인 필요)"),
        ("증거 인수·인계 이력", custody_text(facts))]


CUSTODY_UNRECORDED = "(실제 인수·수령 확인 미기록, 확인 필요)"
CUSTODY_ACTION = {"acquired": "인수", "handed_over": "인계"}


def custody_text(facts: Mapping[str, Any]) -> str:
    """The custody of the evidence as the case keeps it (``report.cover_facts``), one entry after another.

    A cover of form 3 (patch 9-3) says a root registered by the tool as that (``도구 등록``), not as a taking over,
    a copy let out with no folder recorded as such (it read ``→ None``), each taking or handing over a person
    recorded with who handed it, who received it and the receipt, and that none was recorded when none was. A cover
    of form 2 reads as it did."""
    said = []
    new = facts.get("form") == 3
    for entry in facts.get("custody") or ():
        if entry.get("what") == "evidence_root":
            said.append(f"{'도구 등록' if new else '인수'} {entry.get('at')} 증거 루트 {entry.get('label')}"
                        f"(승인 {entry.get('approval_uid')})")
        elif entry.get("what") == "sample_export" and new and not entry.get("destination"):
            said.append(f"인계 {entry.get('at')} 표본 {entry.get('file')} (저장 경로 미기록, 승인 "
                        f"{entry.get('approval_uid')})")
        elif entry.get("what") == "sample_export":
            said.append(f"인계 {entry.get('at')} 표본 {entry.get('file')} → {entry.get('destination')}"
                        f"(승인 {entry.get('approval_uid')})")
        elif entry.get("what") == "custody_record":
            receipt = f", 인수증 {entry['receipt_ref']}" if entry.get("receipt_ref") else ""
            said.append(f"{CUSTODY_ACTION.get(str(entry.get('action')), entry.get('action'))} {entry.get('at')} "
                        f"{entry.get('target')}: 인계자 {entry.get('handed_by')}, 수령인 {entry.get('received_by')}"
                        f"{receipt}(승인 {entry.get('approval_uid')})")
        elif entry.get("what") == "sample_export_reconcile":
            said.append(f"인계 재조정 필요 {entry.get('at')} 표본 {entry.get('stream')}, 폴더 {entry.get('destination')}"
                        f"(이전 반출본 {int(entry.get('restore_failed') or 0)}개 복구 실패)")
    left = int(facts.get("custody_total") or 0) - len(said)
    if left > 0:
        said.append(f"그 밖에 {left}건")
    if new and not facts.get("custody_records"):
        said.append(CUSTODY_UNRECORDED)
    return "; ".join(said) if said else "사건 기록에 없음(확인 필요)"


def drafts_timeline(section: Mapping[str, Any]) -> bool:
    """The timeline section left empty: the report fills it from the kill chain steps."""
    return section.get("id") == TIMELINE_SECTION and not str(section.get("body") or "").strip()


def timeline_rows(body: Mapping[str, Any]) -> list[tuple[str, str, str, str, str]]:
    """Every kill chain step of the body in time order (``report.kill_chain_steps``); none for a snapshot
    sealed before the body had them."""
    rows = []
    for s in body.get("timeline") or ():
        said = s["title"] if s.get("adopted") else f"{s['title']} (AI 초안)"
        rows.append((_time(s.get("ts_us")), str(s.get("where") or s.get("host") or "-"),
                     STAGE_TEXT.get(s.get("stage"), "단계 미정"), said, s["cite"]))
    return rows


def impact_value(item: Mapping[str, Any]) -> Any:
    """An impact item as the report writes it: a tenant's GUID with its domain beside it."""
    return item.get("display") or item["value"]


GUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)


def cloud_impact(items: Sequence[Mapping[str, Any]], body: Mapping[str, Any] | None = None) -> bool:
    """A list with a tenant among its hosts (a tenant's GUID, named by its domain or not): its IP addresses may
    be the cloud's own. A body made since patch 6-1 says so itself (``cloud_hosts``); a snapshot sealed before
    reads as it did then, the note only beside a tenant named by its domain."""
    if body is not None and "cloud_hosts" in body:
        return bool(body["cloud_hosts"])
    if body is not None:
        return any(i.get("display") for i in items if i.get("kind") == "host")
    return any(i.get("display") or GUID.fullmatch(str(i.get("value") or "")) for i in items
               if i.get("kind") == "host")


def kill_chain_blocks(chains: Sequence[Mapping[str, Any]], actors: Mapping[str, str],
                      record: Mapping[str, Any]) -> list[str]:
    """The adopted steps by attacker, and under each attacker by kill chain: one table a chain, with its
    ATT&CK technique. Two chains of one attacker (an April stretch and a June one) were one table."""
    if not any(c["steps"] for c in chains):
        return [para("채택한 킬체인 단계가 없다.")]
    order = [a["actor_uid"] for a in record.get("actors", [])]
    owners: dict[str | None, dict[str, list[Mapping[str, Any]]]] = {}
    names = {c["chain"]: c["name"] for c in chains}
    for chain in chains:
        for step in chain["steps"]:
            for owner in [a for a in step.get("actors") or () if a in actors] or [None]:
                owners.setdefault(owner, {}).setdefault(chain["chain"], []).append(step)
    blocks = []
    for owner in sorted(owners, key=lambda o: (o is None, order.index(o) if o in order else len(order), o or "")):
        blocks.append(heading(actors.get(owner, UNNAMED_ACTOR) if owner else UNNAMED_ACTOR, 3))
        for chain_uid, steps in owners[owner].items():
            blocks.append(para(f"킬체인: {names[chain_uid]}", bold=True))
            blocks.append(table(("단계", "기법(ATT&CK)", "내용", "근거"), [
                (STAGE_TEXT.get(s.get("stage"), "단계 미정"), s.get("technique") or "-", s["title"], s["cite"])
                for s in steps]))
    return blocks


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
        if drafts_cover(section, body):
            blocks += [heading(section["title"], 2), para(COVER_NOTE, size=9), table(COVER_HEAD, cover_rows(body, seal))]
            continue
        drafted = timeline_rows(body) if drafts_timeline(section) else []
        if drafted:
            blocks += [heading(section["title"], 2), para(TIMELINE_NOTE, size=9), table(TIMELINE_HEAD, drafted)]
            continue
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
    if body.get("cited_facts"):         # a report made since patch 9-3: each event cited, as the evidence has it
        blocks.append(heading("인용", 2))
        blocks += [para(line, size=9) for line in cited_lines(body)]
    checks = citation_rows(body.get("citation_checks"))
    if checks:
        blocks.append(heading(CITATION_CHECKS, 2))
        blocks.append(table(("자리", "종류", "본문", "증거"), checks))
    acks = ack_rows(body)
    if acks:
        blocks.append(heading(CITATION_ACKS, 2))
        blocks.append(table(("자리", "종류", "확인 사유"), acks))
    ran = tool_run_rows(body)
    if ran:
        blocks += [heading(TOOL_RUNS, 2), para(TOOL_RUNS_NOTE, size=9), table(TOOL_RUNS_HEAD, ran)]
    looked = ti_rows(body)
    if looked:
        blocks += [heading(TI, 2), para(TI_NOTE, size=9), table(TI_HEAD, looked)]
        if ti_cut(body):
            blocks.append(para(ti_cut(body), size=9))
    read_statically = static_rows(body)
    if read_statically:
        blocks += [heading(STATIC, 2), para(STATIC_NOTE, size=9), table(STATIC_HEAD, read_statically)]
    blocks.append(heading("공격자별 킬체인", 2))
    if body.get("kill_chains") is not None:
        blocks += kill_chain_blocks(body["kill_chains"], actors, record)
    else:            # a snapshot sealed before the chains were in the body: by attacker, as it was then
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
    blocks.append(table(("등급", "종류", "값", "역할"), [(i["grade"], i["kind"], impact_value(i), ", ".join(i["roles"]))
                                                   for i in impact_listed(hit)]) if hit else para("없음"))
    if cloud_impact(hit, body):
        blocks.append(para(CLOUD_IP_NOTE, size=9))
    blocks.append(heading("근거 목록", 2))
    blocks.append(table(("시각(UTC)", "호스트", "인용", "스트림"), [
        (_time(e["ts_us"]), e.get("host") or "", e["cite"], e.get("stream") or "") for e in record.get("evidence", [])])
                  if record.get("evidence") else para("없음"))
    return package(blocks)
