"""The report skeleton as a Word file (Phase E, E10b, docs/design/PRODUCT_FLOW_AND_UI.md 2.C).

The real report is finished in Word or Hangul with screenshots; CaseStrata gives the skeleton: the
template's sections, the kill chain of each attacker, the impact, and the evidence list, all from a
sealed snapshot, with the seal's number and hash on the first page. It is written with the standard
library only (a minimal WordprocessingML package), so the hashed lock file and the licence check stay
as they are. Every string from the case is escaped XML text: nothing in the evidence becomes markup.
"""
from __future__ import annotations

import io
import zipfile
from collections.abc import Iterable, Mapping, Sequence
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
_CONTROL = {c: " " for c in range(32) if c not in (9, 10, 13)}


def _text(value: Any) -> str:
    return escape(str("" if value is None else value).translate(_CONTROL))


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
    if not isinstance(us, int):
        return "시각 미상"
    from datetime import datetime, timezone
    return datetime.fromtimestamp(us / 1_000_000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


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
    blocks.append(table(("등급", "종류", "값", "역할"), [(i["grade"], i["kind"], i["value"], ", ".join(i["roles"]))
                                                   for i in body.get("impact", [])]) if body.get("impact")
                  else para("없음"))
    blocks.append(heading("근거 목록", 2))
    blocks.append(table(("시각(UTC)", "호스트", "인용", "스트림"), [
        (_time(e["ts_us"]), e.get("host") or "", e["cite"], e.get("stream") or "") for e in record.get("evidence", [])])
                  if record.get("evidence") else para("없음"))
    return package(blocks)
