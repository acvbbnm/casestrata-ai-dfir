"""Figures of the CaseStrata deliverable set (docs/deliverables): plain SVG, drawn from data written here.

Every figure is in Korean, in the palette of the spec documents (neutral ink and lines, one cobalt
accent). Used by scripts/build_deliverables.py; nothing here reads the network.
"""
from __future__ import annotations

import html
from dataclasses import dataclass, field

from build_spec_docs import ACCENT, INK, INK2, LINE, LINE_STRONG, MONO, MUTED, SANS, SUBTLE

E = html.escape
WHITE = "#ffffff"
SOFT_ACCENT = "#e8eefc"

STYLE = f"""<style>
.t {{ font-family: {SANS}; font-size: 12px; font-weight: 700; fill: {INK}; }}
.ta {{ font-family: {SANS}; font-size: 12px; font-weight: 700; fill: {ACCENT}; }}
.tw {{ font-family: {SANS}; font-size: 12px; font-weight: 700; fill: {WHITE}; }}
.s {{ font-family: {SANS}; font-size: 10.5px; fill: {INK2}; }}
.sw {{ font-family: {SANS}; font-size: 10.5px; fill: #dbe3f0; }}
.m {{ font-family: {SANS}; font-size: 9.6px; fill: {MUTED}; }}
.c {{ font-family: {MONO}; font-size: 9.4px; fill: {INK2}; }}
.l {{ font-family: {SANS}; font-size: 9.8px; fill: {INK2}; }}
.la {{ font-family: {SANS}; font-size: 9.8px; font-weight: 600; fill: {ACCENT}; }}
.b {{ font-family: {SANS}; font-size: 9.5px; font-weight: 700; fill: {WHITE}; }}
.wf {{ font-family: {SANS}; font-size: 10px; fill: {INK2}; }}
.wfm {{ font-family: {SANS}; font-size: 9px; fill: {MUTED}; }}
.wft {{ font-family: {SANS}; font-size: 12.5px; font-weight: 700; fill: {INK}; }}
</style>"""


def _marker(mid: str, color: str) -> str:
    return (f'<marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" '
            f'orient="auto-start-reverse"><path d="M0 1 L10 5 L0 9 z" fill="{color}"/></marker>')


@dataclass
class Svg:
    w: int
    h: int
    label: str
    parts: list[str] = field(default_factory=list)

    def add(self, s: str) -> None:
        self.parts.append(s)

    def text(self, x: float, y: float, s: str, cls: str = "s", anchor: str = "start") -> None:
        self.add(f'<text x="{x:.1f}" y="{y:.1f}" class="{cls}" text-anchor="{anchor}">{E(s)}</text>')

    def rect(self, x: float, y: float, w: float, h: float, *, fill: str = WHITE, stroke: str = LINE_STRONG,
             rx: float = 6, dash: bool = False, width: float = 1.0) -> None:
        d = ' stroke-dasharray="4 3"' if dash else ""
        self.add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{rx}" fill="{fill}" '
                 f'stroke="{stroke}" stroke-width="{width}"{d}/>')

    def box(self, x: float, y: float, w: float, h: float, title: str | None = None, lines: tuple[str, ...] = (),
            kind: str = "plain", center: bool = False, line_cls: str | None = None) -> None:
        """kinds: plain, soft, accent, dark, dashed"""
        fill, stroke, tcls, lcls, width = WHITE, LINE_STRONG, "t", "s", 1.0
        if kind == "soft":
            fill = SUBTLE
        elif kind == "accent":
            stroke, tcls, width = ACCENT, "ta", 1.4
        elif kind == "dark":
            fill, stroke, tcls, lcls = INK, INK, "tw", "sw"
        self.rect(x, y, w, h, fill=fill, stroke=stroke, dash=kind == "dashed", width=width)
        lcls = line_cls or lcls
        n = (1 if title else 0) + len(lines)
        top = y + h / 2 - (n - 1) * 7.2 + 4 if center else y + 18
        cx = x + w / 2
        k = 0
        if title:
            self.text(cx if center else x + 10, top, title, tcls, "middle" if center else "start")
            k = 1
        for i, s in enumerate(lines):
            self.text(cx if center else x + 10, top + (k + i) * 14.4, s, lcls, "middle" if center else "start")

    def pill(self, cx: float, cy: float, w: float, h: float, s: str, kind: str = "dark") -> None:
        fill, stroke, cls = (INK, INK, "tw") if kind == "dark" else (WHITE, LINE_STRONG, "t")
        self.add(f'<rect x="{cx - w / 2:.1f}" y="{cy - h / 2:.1f}" width="{w}" height="{h}" rx="{h / 2}" '
                 f'fill="{fill}" stroke="{stroke}"/>')
        self.text(cx, cy + 4, s, cls, "middle")

    def diamond(self, cx: float, cy: float, w: float, h: float, lines: tuple[str, ...]) -> None:
        self.add(f'<path d="M{cx} {cy - h / 2} L{cx + w / 2} {cy} L{cx} {cy + h / 2} L{cx - w / 2} {cy} Z" '
                 f'fill="{SOFT_ACCENT}" stroke="{ACCENT}" stroke-width="1.2"/>')
        top = cy - (len(lines) - 1) * 6.8 + 3.5
        for i, s in enumerate(lines):
            self.text(cx, top + i * 13.6, s, "l", "middle")

    def arrow(self, pts: list[tuple[float, float]], label: str | None = None, at: tuple[float, float] | None = None,
              accent: bool = False, dashed: bool = False, both: bool = False, anchor: str = "middle") -> None:
        color = ACCENT if accent else MUTED
        mid = "fa" if accent else "fm"
        d = "M" + " L".join(f"{x:.1f} {y:.1f}" for x, y in pts)
        dash = ' stroke-dasharray="4 3"' if dashed else ""
        start = f' marker-start="url(#{mid})"' if both else ""
        self.add(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.15"{dash}{start} '
                 f'marker-end="url(#{mid})"/>')
        if label and at:
            self.tag(at[0], at[1], label, accent, anchor)

    def tag(self, x: float, y: float, s: str, accent: bool = False, anchor: str = "middle") -> None:
        w = 6.2 * sum(1.75 if ord(ch) > 0x2000 else 1 for ch in s) + 8
        lx = x - w / 2 if anchor == "middle" else (x if anchor == "start" else x - w)
        self.add(f'<rect x="{lx:.1f}" y="{y - 10:.1f}" width="{w:.1f}" height="14" rx="3" fill="{WHITE}" '
                 f'opacity="0.92"/>')
        self.text(lx + w / 2, y + 0.5, s, "la" if accent else "l", "middle")

    def badge(self, x: float, y: float, n: int | str) -> None:
        self.add(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="8" fill="{INK}"/>')
        self.text(x, y + 3.4, str(n), "b", "middle")

    def line(self, x1: float, y1: float, x2: float, y2: float, color: str = LINE_STRONG, dash: bool = False,
             width: float = 1.0) -> None:
        d = ' stroke-dasharray="4 3"' if dash else ""
        self.add(f'<path d="M{x1:.1f} {y1:.1f} L{x2:.1f} {y2:.1f}" stroke="{color}" stroke-width="{width}"{d} fill="none"/>')

    def render(self) -> str:
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" role="img" '
                f'aria-label="{E(self.label)}">')
        return "\n".join([head, STYLE, f"<defs>{_marker('fm', MUTED)}{_marker('fa', ACCENT)}</defs>",
                          *self.parts, "</svg>"]) + "\n"


# ---------------------------------------------------------------------------------------------
# 01 서비스 개념도
# ---------------------------------------------------------------------------------------------

def concept() -> str:
    g = Svg(960, 400, "서비스 개념도")
    g.box(20, 20, 250, 92, "분석가", ("증거 폴더를 넘기고 AI에게 지시한다", "결론을 채택하고 봉인한다"), "accent")
    g.box(355, 20, 250, 92, "AI 에이전트 (Claude 등)", ("MCP로 CaseStrata를 부른다", "조회·가설·킬체인 초안을 만든다"))
    g.box(690, 20, 250, 92, "증거 폴더 (원본)", ("수집본, 로그, PCAP, 클라우드 감사 로그", "읽기만 한다. 바꾸지 않는다"), "soft")
    g.box(20, 200, 250, 112, "같이 보는 화면 (뷰어)", ("수사 지도와 공격 흐름", "AI가 지나간 길과 근거 원문", "채택·판정·봉인 버튼"), "accent")
    g.box(355, 190, 250, 132, "CaseStrata (분석가 PC 한 대)", ("엔진: 적재·정규화·탐지·그래프", "MCP 서버: AI 도구 50개", "뷰어: 사람 화면(127.0.0.1)",
                                                         "사건 폴더: 증거·분석·제어 DB 3개"), "dark")
    g.box(690, 200, 250, 112, "결과물", ("보고서 뼈대 DOCX, CSV 3종", "봉인 번호와 해시가 찍힌 스냅숏", "사건 패키지 ZIP, 영향 범위 목록"), "soft")
    g.arrow([(270, 52), (355, 52)], "1. 지시", (312, 44), accent=True)
    g.arrow([(480, 112), (480, 190)], "2. 도구 호출", (480, 152))
    g.arrow([(815, 112), (815, 150), (560, 150), (560, 190)], "읽기 전용 적재", (690, 144))
    g.arrow([(355, 256), (270, 256)], "3. 실시간 표시", (312, 248))
    g.arrow([(145, 112), (145, 200)], "4. 확인·채택·봉인", (145, 152), accent=True, both=True)
    g.arrow([(605, 256), (690, 256)], "5. 내보내기", (647, 248))
    g.box(20, 344, 920, 40, None, ("증거 지정(폴더 확인)과 최종 확정(채택·봉인)은 사람이 암호구로 서명한다. AI는 제안과 초안만 쓰고, 모든 주장에 근거 로그를 붙인다.",), "soft")
    return g.render()


# ---------------------------------------------------------------------------------------------
# 02 사용자 유형별 관계도
# ---------------------------------------------------------------------------------------------

def roles() -> str:
    g = Svg(960, 250, "사용자 유형별 관계도")
    cols = (("분석가 (사람)", "accent", ("사건 폴더 생성, 암호구 설정", "증거 폴더 확인(서명)", "채택·판정·후보 처리", "보고서 봉인·반출"),
             ("증거를 직접 바꾸지 않는다",)),
            ("AI 에이전트 (MCP 클라이언트)", "plain", ("조회·검색·교차 확인", "가설·킬체인·공격자 초안", "교차 검토 의견", "증거 폴더 제안"),
             ("판정·채택·봉인 도구가 없다",)),
            ("보고서 수신자 (동료·고객사)", "soft", ("DOCX·CSV·HTML 보고서를 읽는다", "verify-export로 패키지 확인", "봉인 번호로 근거 대조", ""),
             ("CaseStrata에 로그인하지 않는다",)))
    for i, (title, kind, can, cannot) in enumerate(cols):
        x = 20 + i * 316
        g.box(x, 20, 292, 210, title, (), kind)
        g.text(x + 12, 52, "하는 일", "m")
        for k, s in enumerate(can):
            g.text(x + 12, 70 + k * 16, s, "s")
        g.text(x + 12, 152, "하지 않는 일", "m")
        for k, s in enumerate(cannot):
            g.text(x + 12, 170 + k * 16, s, "s")
    g.arrow([(312, 125), (336, 125)], None, accent=True, both=True)
    g.arrow([(628, 125), (652, 125)])
    return g.render()


# ---------------------------------------------------------------------------------------------
# 03 정보구조도 (IA)
# ---------------------------------------------------------------------------------------------

IA = (
    ("수사", (("SCR-01", "수사 지도", ("관측 지점 중심 갈래, 공격 경로", "점 상세 패널, 공격자 패널 → POP-10", "연도·시간대 지정 → POP-08", "지도에 사실로 올리기 → POP-09")),
              ("SCR-12", "공격 흐름", ("장소와 이동, 공격자별 킬체인 카드", "MITRE ATT&CK 전술별 표", "단계 채택 → POP-02")),
              ("SCR-02", "보고서", ("AI 교차 검토 의견(반영·무시·처리 철회)", "KISA 절 편집, 봉인 → POP-07", "DOCX·CSV·HTML 내보내기")))),
    ("검토", (("SCR-03", "추론 검증", ("탭: 추론 트리, 근거 상태표", "판정 → POP-02")),
              ("SCR-04", "남은 후보", ("후보 처리 → POP-02", "통계 이상치 보기")),
              ("SCR-05", "수사 보드", ("탭: 인과 그래프, 핀·킬체인 편집", "채택 → POP-02")))),
    ("수사관 작업", (("SCR-06", "타임라인", ("활동 레인, 이벤트 목록", "이벤트 상세 → POP-04")),
                   ("SCR-07", "원본 검색 · 탐지", ("탭: 원본 전문 검색, Sigma·사본 대조", "검색 저장")),
                   ("SCR-08", "파일시스템 ($MFT · $J)", ("삭제·$SI<$FN·초 미만 0 필터",)),
                   ("SCR-09", "브리프 · 커버리지", ("트리아지, 호스트 간 이동, 신원 매핑", "로그 단위, 추가 수집 요청 목록")))),
    ("관리", (("SCR-10", "AI 관제", ("호출 순서, 도구별 집계", "공유 시야, AI 요청 작업")),
              ("SCR-11", "도구 · 실행 이력", ("증거 루트 등록 → POP-06", "AI 요청 승인 대기, 승인 체인 검증")))),
)


def ia_tree() -> str:
    rows = sum(len(s) for _, s in IA)
    h = 40 + rows * 64 + 70
    g = Svg(960, h, "정보구조도")
    g.box(14, h / 2 - 34, 150, 68, "CaseStrata 뷰어", ("127.0.0.1:<포트>", "공통: 헤더·POP-01·05"), "dark")
    y = 30
    for group, screens in IA:
        gy0 = y
        for code, name, subs in screens:
            g.box(372, y, 190, 54, f"{code}  {name}", (), "accent" if code in ("SCR-01", "SCR-02") else "plain", center=True)
            g.box(592, y, 352, 54, None, subs, "soft", line_cls="l")
            g.line(562, y + 27, 592, y + 27)
            y += 64
        gy = (gy0 + y - 64 + 54) / 2
        g.box(208, gy - 20, 120, 40, group, (), "plain", center=True)
        g.line(164, h / 2, 186, h / 2)
        g.line(186, h / 2, 186, gy)
        g.line(186, gy, 208, gy)
        g.line(328, gy, 350, gy)
        g.line(350, gy0 + 27, 350, y - 64 + 27)
        for k in range(len(screens)):
            g.line(350, gy0 + 27 + k * 64, 372, gy0 + 27 + k * 64)
    g.box(14, y + 10, 930, 44, None, ("POP-01 잠금 해제 · POP-02 판정·채택 · POP-03 점 상세 패널 · POP-04 원본 보기 · POP-05 AI 증거 폴더 확인 · POP-06 증거 루트 등록",
                                      "POP-07 보고서 봉인 · POP-08 호스트 연도·시간대 지정 · POP-09 지도에 사실로 올리기(핀) · POP-10 공격자 이름·색"), "soft", line_cls="l")
    return g.render()


# ---------------------------------------------------------------------------------------------
# 04 유저 플로우
# ---------------------------------------------------------------------------------------------

def flow_main() -> str:
    g = Svg(960, 1060, "주 흐름: 맡기기부터 봉인까지")
    cx, w = 300, 380
    nodes = [
        ("pill", "시작: 분석가가 증거를 수집했다"),
        ("box", "Claude 창에서 지시: \"CaseStrata로 이 폴더 수사해\""),
        ("box", "AI: propose_evidence_root (경로는 글자로만 검사)"),
        ("dia", ("로컬 절대 경로이고", "사건 폴더와 겹치지 않나?")),
        ("box", "화면이 뜨고 AI 증거 폴더 확인 창(POP-05)"),
        ("dia", ("분석가: 이 폴더를", "증거로 쓰나?")),
        ("box", "암호구 서명 → 엔진이 등록하고 읽기 전용으로 적재"),
        ("box", "AI 수사: 조회·가설·사슬 초안 (호출마다 from·because)"),
        ("box", "수사 지도와 공격 흐름이 2초마다 갱신된다(SCR-01, SCR-12)"),
        ("box", "분석가 검토: 지도를 거슬러 원문 확인, Claude 창에서 질의응답"),
        ("dia", ("킬체인이", "완결됐나?")),
        ("box", "점·선·공격자 채택 (POP-02, 서명)"),
        ("box", "AI 교차 검토 의견 (review_note)"),
        ("box", "의견 처리: 반영, 또는 여러 건을 한 번에 무시 (SCR-02)"),
        ("box", "보고서 봉인(암호구 재입력) → DOCX·CSV 내보내기"),
        ("pill", "종료: 봉인 번호와 해시가 찍힌 보고서 뼈대"),
    ]
    ys, y = [], 30
    for kind, text in nodes:
        hh = 64 if kind == "dia" else 34
        ys.append((y, hh))
        if kind == "pill":
            g.pill(cx, y + hh / 2, w, hh, text)
        elif kind == "dia":
            g.diamond(cx, y + hh / 2, 230, hh, text)
        else:
            g.box(cx - w / 2, y, w, hh, None, (text,), "plain", center=True)
        y += hh + 30
    for i in range(len(nodes) - 1):
        y0, h0 = ys[i]
        y1, _ = ys[i + 1]
        lab = "예" if nodes[i][0] == "dia" else None
        g.arrow([(cx, y0 + h0), (cx, y1)], lab, (cx + 14, y0 + h0 + 16) if lab else None, anchor="start")
    sx = 740
    g.h = int(y + 6)

    def side(i: int, title: str, lines: tuple[str, ...], back_to: int, back_label: str, lane: int) -> None:
        y0, h0 = ys[i]
        my = y0 + h0 / 2
        g.box(sx - 150, my - 30, 300, 60, title, lines, "soft")
        g.arrow([(cx + 115, my), (sx - 150, my)], "아니오", (cx + 160, my - 6))
        by, bh = ys[back_to]
        rx = sx + 150 + 18 + lane * 18
        ty = by + bh / 2 + (lane - 1) * 9
        g.arrow([(sx + 150, my), (rx, my), (rx, ty), (cx + w / 2, ty)], None, dashed=True)
        g.tag((cx + w / 2 + rx) / 2, ty - 6, back_label)

    side(3, "AI가 오류 본문을 받는다", ("E_INVALID_PARAMS · E_OUTPUT_UNDER_INPUT", "아무것도 서명되지 않는다"), 1, "다른 경로를 묻는다", 0)
    side(5, "거절: 이유를 적고 서명", ("작업은 cancelled, 루트는 등록 안 됨", "거절 기록이 승인 체인에 남는다"), 1, "다시 지시", 2)
    side(10, "추가 수집", ("어디서 더 수집했는지 맥락과 함께", "새 폴더를 Claude 창에서 넘긴다"), 2, "빈칸부터 다시 탐색", 1)
    return g.render()


def flow_manual() -> str:
    g = Svg(960, 560, "AI 없이 쓰는 흐름")
    cx, w = 280, 400
    steps = [
        ("pill", "시작: 분석가 혼자 수사한다"),
        ("box", "casestrata init (사건 폴더, 승인 암호구 12자 이상)"),
        ("box", "casestrata root add (경로·라벨, 암호구 서명)"),
        ("box", "casestrata engine / ingest (적재)"),
        ("box", "casestrata viewer → 잠금 해제(POP-01)"),
        ("box", "타임라인·검색·파일시스템에서 이벤트를 찾는다"),
        ("box", "지도에 사실로 올리기(POP-09): 사람이 만든 점은 바로 채택"),
        ("box", "수사 보드에서 킬체인 단계·연결 작성 → 보고서 봉인"),
        ("pill", "종료"),
    ]
    y = 24
    ys = []
    for kind, text in steps:
        ys.append(y)
        if kind == "pill":
            g.pill(cx, y + 15, w, 30, text)
        else:
            g.box(cx - w / 2, y, w, 30, None, (text,), center=True)
        y += 58
    for i in range(len(steps) - 1):
        g.arrow([(cx, ys[i] + 30), (cx, ys[i + 1])])
    g.diamond(690, ys[4] + 15, 220, 62, ("암호구가", "틀렸나?"))
    g.arrow([(cx + w / 2, ys[4] + 15), (580, ys[4] + 15)])
    g.box(590, ys[4] + 60, 200, 64, "5번 틀리면 잠금", ("E_UNLOCK_LOCKED", "기다리는 시간이 두 배로"), "soft")
    g.arrow([(690, ys[4] + 46), (690, ys[4] + 60)], "예", (704, ys[4] + 56), anchor="start")
    g.box(590, ys[2] - 6, 340, 60, "AI 없이도 되는 것", ("적재, 검색, 원문 확인, 채택, 봉인, 반출", "AI가 하던 탐색 기록·교차 검토 의견만 없다"), "accent")
    return g.render()


def flow_exceptions() -> str:
    g = Svg(960, 392, "예외 흐름")
    lanes = (
        ("판정 직전에 대상이 바뀜", ("판정 창을 연다", "AI가 같은 가설을 고친다", "분석가가 판정을 누른다", "409 E_DIGEST_MISMATCH", "창을 새 상태로 다시 그린다", "다시 읽고 판정 → 200")),
        ("근거가 낡은 채 봉인", ("보고서 봉인을 누른다", "봉인 전 점검", "stale 판정 발견", "E_SEAL_STALE", "그 항목을 다시 판정한다", "봉인 → 200")),
        ("봉인 뒤 채택 철회", ("보고서를 봉인했다", "체인 단계 채택을 철회한다", "수사 기록 해시가 달라진다", "봉인이 stale로 표시", "verify-seals: stale 1건", "다시 봉인하거나 사유 기록")),
        ("AI 폴더 제안 거부", ("AI가 폴더를 제안한다", "네트워크·장치·상대 경로", "서명 전 E_INVALID_PARAMS", "디스크를 건드리지 않는다", "로컬 경로면 확인 창", "거절하면 cancelled")),
    )
    for i, (title, steps) in enumerate(lanes):
        x = 14 + i * 238
        g.box(x, 14, 222, 32, title, (), "accent", center=True)
        y = 64
        for k, s in enumerate(steps):
            kind = "dark" if k == 3 else ("soft" if k == 5 else "plain")
            g.box(x + 16, y, 190, 34, None, (s,), kind, center=True)
            if k:
                g.arrow([(x + 111, y - 20), (x + 111, y)])
            y += 54
    return g.render()


# ---------------------------------------------------------------------------------------------
# 05 상태 전이도와 시퀀스
# ---------------------------------------------------------------------------------------------

def _state(g: Svg, x: float, y: float, name: str, note: str, kind: str = "plain", w: float = 150) -> tuple[float, float, float]:
    g.box(x, y, w, 46, name, (note,), kind, center=True, line_cls=None if kind == "dark" else "m")
    return x, y, w


def state_job() -> str:
    g = Svg(960, 322, "작업(job) 상태 전이")
    _state(g, 20, 40, "awaiting_human", "AI 요청, 사람 승인 대기", "accent", 170)
    _state(g, 20, 190, "queued", "사람 요청, 또는 승인됨", "plain", 170)
    _state(g, 300, 190, "running", "엔진이 처리 중")
    _state(g, 560, 110, "finished", "결과 요약 저장", "soft")
    _state(g, 560, 190, "failed", "에러 코드 저장", "soft")
    _state(g, 560, 270 - 10, "cancelled", "취소·거절", "soft")
    g.arrow([(105, 86), (105, 190)], "authorize(서명)", (110, 140), accent=True, anchor="start")
    g.arrow([(190, 63), (800, 63), (800, 283), (710, 283)], "reject(이유·서명)", (800, 56), anchor="middle")
    g.arrow([(190, 213), (300, 213)], "엔진이 집어감", (245, 205))
    g.arrow([(450, 205), (520, 205), (520, 133), (560, 133)], "성공", (520, 160))
    g.arrow([(450, 213), (560, 213)], "오류", (505, 207))
    g.arrow([(450, 222), (520, 222), (520, 283), (560, 283)], "취소 요청", (520, 258))
    g.text(840, 110, "끝 상태 셋", "t")
    g.text(840, 128, "finished · failed ·", "m")
    g.text(840, 142, "cancelled", "m")
    g.text(840, 166, "AI 요청은 승인 ID 없이", "m")
    g.text(840, 180, "awaiting_human을", "m")
    g.text(840, 194, "벗어나지 못한다(CHECK)", "m")
    return g.render()


def state_stream() -> str:
    g = Svg(960, 330, "스트림 상태 전이")
    _state(g, 20, 140, "pending", "발견됨, 처리 전", "accent")
    _state(g, 240, 140, "running", "워커가 파싱 중")
    _state(g, 480, 30, "completed", "끝까지 읽음 (보임)", "soft")
    _state(g, 480, 95, "partial", "일부 잃음 (보임)", "soft")
    _state(g, 480, 160, "failed", "포이즌 격리 (행 삭제)", "dark")
    _state(g, 480, 225, "cancelled", "작업 취소")
    _state(g, 240, 260, "unsupported · parser_missing", "파서 없음 (해시만)", "plain", 220)
    _state(g, 720, 225, "blocked", "권한·한도로 못 읽음")
    _state(g, 720, 30, "rebuilding", "재파싱 중")
    g.arrow([(170, 163), (240, 163)])
    for yy in (53, 118, 183, 248):
        g.arrow([(390, 163), (430, 163), (430, yy), (480, yy)])
    g.arrow([(95, 186), (95, 283), (240, 283)])
    g.arrow([(95, 186), (95, 318), (795, 318), (795, 271)])
    g.arrow([(630, 248), (720, 248)], "다시 못 읽음", (675, 242))
    g.arrow([(480, 262), (455, 262), (455, 206), (330, 206), (330, 186)], "같은 루트 재요청", (392, 200), dashed=True)
    g.arrow([(630, 53), (720, 53)], "reparse", (675, 47))
    g.arrow([(630, 118), (690, 118), (690, 70), (720, 70)])
    g.text(720, 120, "같은 내용이 이미 봉인돼 있으면", "m")
    g.text(720, 134, "파싱 없이 바로 completed·partial", "m")
    g.text(720, 160, "failed는 다시 열지 않는다", "m")
    return g.render()


def state_judgment() -> str:
    g = Svg(960, 256, "판정 대상의 상태")
    _state(g, 20, 90, "AI 초안", "origin = ai, 판정 없음", "plain", 170)
    _state(g, 280, 90, "확정", "adopt · accept · apply", "accent", 170)
    _state(g, 540, 20, "철회됨", "revoke(이유·서명)", "soft", 170)
    _state(g, 540, 160, "근거 바뀜 (stale)", "인용·본문·구성원이 달라짐", "dark", 190)
    g.arrow([(190, 113), (280, 113)], "사람이 판정(서명)", (235, 105), accent=True)
    g.arrow([(450, 100), (500, 100), (500, 43), (540, 43)], "철회", (500, 70))
    g.arrow([(450, 126), (500, 126), (500, 183), (540, 183)], "근거 변경", (500, 158))
    g.arrow([(730, 183), (790, 183), (790, 230), (365, 230), (365, 136)], "다시 판정", (580, 224), dashed=True)
    g.arrow([(625, 20), (625, 12), (105, 12), (105, 90)], "다시 판정 대상", (360, 16), dashed=True)
    g.text(800, 60, "사람이 직접 만든 점·핀은", "m")
    g.text(800, 74, "처음부터 확정이다", "m")
    g.text(800, 98, "AI는 확정된 것을", "m")
    g.text(800, 112, "고치거나 지울 수 없다", "m")
    return g.render()


def _lifelines(g: Svg, names: tuple[str, ...], top: float, bottom: float) -> list[float]:
    step = (g.w - 40) / len(names)
    xs = []
    for i, n in enumerate(names):
        x = 20 + step * i + step / 2
        xs.append(x)
        g.box(x - step / 2 + 8, top, step - 16, 32, n, (), "accent" if n.startswith("분석가") else "plain", center=True)
        g.line(x, top + 32, x, bottom, LINE_STRONG, dash=True)
    return xs


def _messages(g: Svg, xs: list[float], msgs: list[tuple[int, int, str, bool]], y0: float, gap: float = 34) -> None:
    y = y0
    for a, b, text, reply in msgs:
        if a == b:
            g.arrow([(xs[a], y), (xs[a] + 40, y), (xs[a] + 40, y + 14), (xs[a] + 2, y + 14)])
            if xs[a] > g.w * 0.6:
                g.tag(xs[a] - 8, y + 9, text, False, "end")
            else:
                g.tag(xs[a] + 46, y + 4, text, False, "start")
            y += gap + 6
            continue
        g.arrow([(xs[a], y), (xs[b], y)], dashed=reply)
        g.tag((xs[a] + xs[b]) / 2, y - 6, text, False)
        y += gap


def seq_folder() -> str:
    names = ("분석가", "뷰어(화면)", "AI 에이전트", "MCP 서버", "제어 DB", "엔진", "분석 DB")
    g = Svg(960, 640, "AI 증거 폴더 제안과 확인 한 번")
    xs = _lifelines(g, names, 14, 626)
    _messages(g, xs, [
        (0, 2, "\"이 폴더 수사해\"", False),
        (2, 3, "propose_evidence_root(경로, 라벨, 맥락)", False),
        (3, 3, "경로를 글자로만 검사", False),
        (3, 4, "register_root 작업 (awaiting_human)", False),
        (3, 2, "job_uid, 상태", True),
        (1, 4, "5초마다 /api/overview, 대기 있으면 /api/mission", False),
        (1, 0, "AI 증거 폴더 확인 창(POP-05)", True),
        (0, 1, "결정 + 암호구", False),
        (1, 6, "승인 행 서명(HMAC, evidence_root)", False),
        (1, 4, "authorize(job, approval_uid)", False),
        (5, 4, "작업 집어감", False),
        (5, 5, "경로 존재·겹침 검사, 루트 등록", False),
        (5, 4, "같은 승인으로 ingest 작업", False),
        (5, 5, "원본 순차 읽기 → 증거 DB", False),
        (1, 0, "지도에 점이 생긴다(/api/changes)", True),
    ], 70)
    return g.render()


def seq_judge() -> str:
    names = ("분석가", "뷰어(화면)", "뷰어 서버", "분석 DB", "증거 DB")
    g = Svg(960, 490, "판정: 본 것과 서명하는 것의 일치")
    xs = _lifelines(g, names, 14, 476)
    _messages(g, xs, [
        (0, 1, "채택 버튼", False),
        (1, 2, "GET /api/review/<종류>/<ID>?decision=", False),
        (2, 3, "대상 본문·인용 읽기", False),
        (2, 4, "인용한 증거의 rev·로그 단위", False),
        (2, 1, "digest_input, view_digest, target_body", True),
        (1, 0, "판정 창(POP-02): 대상·근거·로그 단위", True),
        (0, 1, "결정·이유", False),
        (1, 2, "POST /api/approvals, If-Match: view_digest", False),
        (2, 2, "다이제스트를 지금 상태로 다시 계산", False),
        (2, 3, "같으면: 승인 행 서명·추가(200)", False),
        (2, 1, "다르면: 409 E_DIGEST_MISMATCH, refresh", True),
    ], 70)
    return g.render()


def seq_live() -> str:
    names = ("AI 에이전트", "MCP 서버", "분석 DB", "뷰어 서버", "뷰어(화면)", "분석가")
    g = Svg(960, 470, "AI 수사가 지도에 뜨는 과정")
    xs = _lifelines(g, names, 14, 456)
    _messages(g, xs, [
        (0, 1, "도구 호출 + from(출발 단서) + because(이유)", False),
        (1, 1, "도구 실행(증거 DB 읽기 전용)", False),
        (1, 2, "tool_runs + explore_steps 한 행", False),
        (1, 0, "결과(바이트 예산, untrusted_evidence)", True),
        (4, 3, "2초마다 GET /api/changes", False),
        (3, 2, "변경 토큰 계산", False),
        (3, 4, "토큰이 바뀜", True),
        (4, 3, "GET /api/map", False),
        (4, 5, "새 점·선·킬체인 띠", True),
        (0, 1, "focus_suggest(highlight)", False),
        (1, 2, "focus_state의 AI 칸", False),
    ], 70)
    return g.render()


# ---------------------------------------------------------------------------------------------
# 10 시스템 아키텍처
# ---------------------------------------------------------------------------------------------

def arch_overview() -> str:
    g = Svg(960, 690, "CaseStrata 전체 구조")
    # people and AI
    g.box(20, 16, 300, 112, "분석가가 보는 것", ("수사 지도: AI가 지나간 길, 점·선의 상태", "공격 흐름: 이동, 킬체인 카드, ATT&CK 표", "근거 원문, AI 교차 검토 의견"), "accent")
    g.box(20, 138, 300, 82, "분석가가 하는 일", ("폴더 확인, 채택·판정, 의견 처리", "봉인과 반출(암호구 재입력)"), "accent")
    g.box(640, 16, 300, 112, "AI 에이전트가 하는 일", ("스스로 계획하고 MCP 도구로 탐색", "가설·기대 증거·킬체인 초안", "공격자 구분 제안, 교차 검토 의견"))
    g.box(640, 138, 300, 82, "AI가 내는 것", ("탐색 단계(from·because), 초안", "모든 주장에 인용 키(ev:·fs:·usn:)"))
    g.arrow([(320, 60), (640, 60)], "지시·질문 (Claude 창)", (480, 52), accent=True)
    g.arrow([(640, 96), (320, 96)], "근거 로그가 붙은 답", (480, 88), dashed=True)
    # server
    g.rect(20, 250, 920, 300, fill=SUBTLE, stroke=LINE_STRONG)
    g.text(926, 544, "CaseStrata (분석가 PC 한 대, 외부 네트워크 없음)", "t", "end")
    g.box(40, 286, 250, 96, "뷰어  casestrata viewer", ("사람 화면 12개, HTTP 127.0.0.1", "잠금 해제 중에만 봉인 키 보관", "2초마다 변경 확인"), "accent")
    g.box(335, 286, 270, 96, "MCP 서버  casestrata mcp", ("AI 도구 50개, stdio", "판정·채택·봉인 도구 없음", "응답 바이트 예산, 증거 표지"))
    g.box(650, 286, 270, 96, "엔진  casestrata engine", ("적재·정규화·시각 해석·탐지", "관계 그래프 파생", "증거 DB의 유일한 writer"))
    g.box(40, 432, 250, 100, "analysis.sqlite (분석 DB)", ("가설·인용·킬체인·공격자", "탐색 단계·교차 검토 의견", "승인 체인(HMAC)·보고서 스냅숏"), "plain")
    g.box(335, 432, 270, 100, "control.sqlite (제어 DB)", ("작업 큐: 적재·재해석·파생", "AI 요청은 사람 승인 대기", "엔진 상태"), "plain")
    g.box(650, 432, 270, 100, "evidence.sqlite (증거 DB)", ("스트림 원장·이벤트·원문(압축)", "전문·파일시스템 색인, 관계 그래프", "뷰어·MCP는 읽기만 한다"), "plain")
    g.arrow([(790, 220), (790, 250), (470, 250), (470, 286)], "도구 호출 + from·because", (630, 238))
    g.arrow([(165, 220), (165, 286)], "보고 누른다", (165, 238), accent=True, both=True)
    g.arrow([(95, 382), (95, 432)], "채택·봉인 서명", (95, 410), accent=True)
    g.arrow([(215, 432), (215, 382)], "지도·의견 읽기", (215, 410), dashed=True)
    g.arrow([(360, 382), (360, 407), (265, 407), (265, 432)], "초안·탐색 기록", (318, 401))
    g.arrow([(500, 382), (500, 432)], "폴더 제안·적재 요청", (500, 410))
    g.arrow([(605, 482), (627, 482), (627, 334), (650, 334)], None)
    g.tag(627, 412, "작업")
    g.arrow([(785, 382), (785, 432)], "이벤트·색인·그래프 쓰기", (785, 410))
    # evidence and results
    g.box(650, 578, 290, 96, "증거 폴더 (원본)", ("수집본, EVTX, PCAP, CloudTrail, syslog", "순차 1회 읽기, SHA-256 기록", "원본에 쓰는 일 0건"), "soft")
    g.arrow([(940, 626), (952, 626), (952, 320), (920, 320)], None)
    g.tag(952, 470, "읽기 전용", anchor="end")
    g.box(20, 578, 600, 96, "결과물 (봉인본에서 결정론으로 만든다)", ("보고서 뼈대 DOCX(봉인 번호·해시 첫 쪽), 타임라인·IOC·영향 범위 CSV, KISA HTML", "사건 패키지 ZIP(verify-export로 1바이트 변조도 찾는다), STIX IOC, 추가 수집 요청 목록",
                                                           "Word·한글에서 캡처를 더해 최종 보고서를 완성한다"), "dark")
    g.arrow([(150, 550), (150, 578)], "내보내기", (190, 566))
    return g.render()


def arch_process() -> str:
    g = Svg(960, 400, "프로세스와 DB 권한")
    g.box(20, 20, 200, 64, "브라우저 · 데스크톱 앱", ("사람이 쓰는 화면",), "accent")
    g.box(380, 20, 200, 64, "AI 클라이언트", ("Claude Code · Claude 앱 등",))
    g.box(740, 20, 200, 64, "CLI  casestrata …", ("init · root add · ingest", "verify-seals · export"))
    g.box(20, 140, 200, 70, "뷰어", ("HTTP, Host·Origin 검사", "X-CS-Unlock 헤더 토큰"), "accent")
    g.box(380, 140, 200, 70, "MCP 서버", ("mcp 역할 연결만", "AI 표만 쓰기 가능"))
    g.box(740, 140, 200, 70, "엔진 + 파서 워커", ("engine.lock으로 사건당 하나", "워커는 DB에 접근 못 함"))
    g.box(20, 300, 260, 76, "analysis.sqlite", ("뷰어: 읽기·쓰기(사람 판정)", "MCP: AI 표만 쓰기", "엔진: 읽기만"), "soft")
    g.box(350, 300, 260, 76, "evidence.sqlite", ("엔진: 유일한 writer", "뷰어·MCP: 읽기 전용(mode=ro)"), "soft")
    g.box(680, 300, 260, 76, "control.sqlite", ("뷰어·MCP·CLI: 작업 요청", "엔진: 상태 전이"), "soft")
    g.arrow([(120, 84), (120, 140)], "HTTP", (140, 112), accent=True, anchor="start")
    g.arrow([(480, 84), (480, 140)], "stdio JSON-RPC", (490, 112), anchor="start")
    g.arrow([(840, 84), (840, 140)], "작업 요청", (850, 112), anchor="start")
    g.arrow([(100, 210), (100, 300)], "읽기·쓰기", (110, 256), accent=True, anchor="start")
    g.arrow([(180, 210), (180, 250), (430, 250), (430, 300)], "읽기", (305, 244), dashed=True)
    g.arrow([(440, 210), (440, 240), (230, 240), (230, 300)], None)
    g.tag(330, 234, "AI 표 쓰기")
    g.arrow([(520, 210), (520, 300)], "읽기", (540, 256), dashed=True)
    g.arrow([(560, 210), (560, 270), (720, 270), (720, 300)], "요청", (640, 264))
    g.arrow([(780, 210), (780, 280), (560, 280), (560, 300)], None)
    g.tag(670, 290, "유일한 writer")
    g.arrow([(880, 300), (880, 210)], "작업", (900, 256), anchor="start")
    return g.render()


def arch_deploy() -> str:
    g = Svg(960, 380, "배치 구성")
    g.rect(20, 20, 640, 340, fill=SUBTLE)
    g.text(34, 42, "분석가 워크스테이션 (Windows 11 x64, Python 3.11~3.13)", "t")
    g.box(40, 60, 190, 60, "브라우저 / 데스크톱 앱", ("http://127.0.0.1:<포트>",), "accent")
    g.box(250, 60, 190, 60, "casestrata viewer", ("127.0.0.1에만 묶임",))
    g.box(460, 60, 180, 60, "AI 클라이언트", ("Claude Code 등",))
    g.box(460, 150, 180, 60, "casestrata mcp", ("작업은 제어 DB로 요청",))
    g.box(250, 150, 190, 60, "casestrata engine", ("사건마다 하나",))
    g.box(40, 250, 280, 90, "사건 폴더 (로컬 디스크)", ("evidence · analysis · control .sqlite", "viewer.json, engine.lock", "동기화 폴더·네트워크 경로 거부"), "plain")
    g.box(340, 250, 300, 90, "증거 폴더 (원본, 읽기 전용)", ("사건 폴더와 겹치면 E_OUTPUT_UNDER_INPUT", "AI 제안은 로컬 절대 경로만"), "soft")
    g.arrow([(230, 90), (250, 90)])
    g.arrow([(550, 120), (550, 150)])
    g.arrow([(345, 210), (345, 250)], None)
    g.arrow([(480, 250), (480, 210), (440, 196)], None, dashed=True)
    g.box(700, 40, 240, 110, "AI 모델 API (외부)", ("AI 클라이언트가 직접 연결한다", "MCP 응답(증거 일부)이 모델로 간다", "CaseStrata는 외부에 연결하지 않는다"), "dashed")
    g.arrow([(640, 90), (700, 90)], None, dashed=True)
    g.text(694, 112, "클라이언트의 통신", "m", "end")
    g.box(700, 200, 240, 140, "설치와 반출", ("requirements.lock(해시 고정)", "wheelhouse로 오프라인 설치", "사건 패키지 ZIP: 다른 PC에서", "verify-export로 검증"), "plain")
    return g.render()


def api_flow() -> str:
    g = Svg(960, 330, "인터페이스별 요청과 응답")
    rows = (("HTTP (뷰어)", "브라우저", "GET /api/… ?filter=", "X-CS-Unlock 토큰, If-Match: view_digest", "봉투: rows·total·total_kind·completeness·generation", "에러: {code, message, retryable, detail}"),
            ("MCP (stdio)", "AI 클라이언트", "tools/call {name, arguments, from, because}", "한 줄에 JSON-RPC 하나", "content[0].text = JSON, untrusted_evidence: true", "isError: true + 같은 에러 본문"),
            ("CLI", "분석가 터미널", "casestrata <명령> CASE …", "암호구는 getpass나 표준 입력 첫 줄", "표준 출력: 탭 구분 줄 또는 JSON", "종료 코드 0·1·2·3"))
    for i, (name, client, req, hdr, res, err) in enumerate(rows):
        y = 20 + i * 102
        g.box(20, y, 150, 82, name, (client,), "accent" if i == 0 else "plain")
        g.box(220, y, 330, 82, "요청", (req, hdr))
        g.box(600, y, 340, 82, "응답", (res, err), "soft")
        g.arrow([(170, y + 30), (220, y + 30)])
        g.arrow([(550, y + 30), (600, y + 30)])
        g.arrow([(600, y + 56), (170, y + 56)], None, dashed=True)
    return g.render()


def erd_overview() -> str:
    g = Svg(960, 300, "세 DB와 DB 사이 참조")
    g.box(20, 30, 280, 200, "evidence.sqlite  표 28개", ("계보: evidence_roots·streams·imports", "커버리지: hosts·log_units·unit_gaps", "이벤트: events·records_raw·raw_fts", "파일시스템: fs_rows·usn_rows", "파생: nodes·edges·rules·detections", "candidates·derive_runs"), "soft")
    g.box(340, 30, 280, 200, "analysis.sqlite  표 33개", ("승인: seal_keys·approvals", "추론: inv_hypotheses·inv_citations…", "탐색: tool_runs·explore_steps", "보드: causal_chains·chain_steps·pins", "공격자: actors·actor_members", "검토·보고서: review_notes·report_*"), "accent")
    g.box(660, 30, 280, 200, "control.sqlite  표 4개", ("jobs: 작업 큐", "job_events: 진행 로그", "inflight_streams: 처리 중 스트림", "engine_state: 엔진 정보"), "soft")
    g.arrow([(340, 130), (300, 130)], "인용 문자열(ev: fs: usn:)", (320, 122), dashed=True)
    g.arrow([(660, 130), (620, 130)], "approval_uid", (640, 122), dashed=True)
    g.box(20, 250, 920, 36, None, ("DB 사이에는 FK가 없다. 분석 DB는 증거를 정수 키가 아니라 결정론 인용 키로 가리키고, 제어 DB의 작업은 승인 ID로 사람 서명을 가리킨다.",), "plain")
    return g.render()


# ---------------------------------------------------------------------------------------------
# README 구조도: 누가 누구를 부르고, 무엇이 보이고, 무엇이 남는가
# ---------------------------------------------------------------------------------------------

OV_STYLE = f"""<style>
.ovh {{ font-family: {SANS}; font-size: 22px; font-weight: 800; fill: {INK}; }}
.ovsub {{ font-family: {SANS}; font-size: 12.5px; fill: {MUTED}; }}
.ovn {{ font-family: {SANS}; font-size: 14px; font-weight: 700; fill: {INK}; }}
.ovna {{ font-family: {SANS}; font-size: 14px; font-weight: 700; fill: {ACCENT}; }}
.ovns {{ font-family: {SANS}; font-size: 11px; fill: {MUTED}; }}
.ovp {{ font-family: {SANS}; font-size: 13.5px; font-weight: 700; fill: {INK}; }}
.ovpw {{ font-family: {SANS}; font-size: 13.5px; font-weight: 700; fill: {WHITE}; }}
.ovps {{ font-family: {SANS}; font-size: 11px; fill: {MUTED}; }}
.ovpsw {{ font-family: {SANS}; font-size: 11px; fill: #c9d3e3; }}
.ovt {{ font-family: {SANS}; font-size: 11.6px; fill: {INK2}; }}
.ovtb {{ font-family: {SANS}; font-size: 11.6px; font-weight: 700; fill: {INK}; }}
.ovm {{ font-family: {MONO}; font-size: 10px; fill: {MUTED}; }}
.ovl {{ font-family: {SANS}; font-size: 11px; font-weight: 600; fill: {INK2}; }}
.ovla {{ font-family: {SANS}; font-size: 11px; font-weight: 700; fill: {ACCENT}; }}
.ovnum {{ font-family: {SANS}; font-size: 10px; font-weight: 700; fill: {WHITE}; }}
</style>"""


def _ov_person(g: Svg, cx: float, cy: float, colour: str) -> None:
    g.add(f'<circle cx="{cx}" cy="{cy - 9}" r="7.5" fill="{colour}"/>')
    g.add(f'<path d="M{cx - 14} {cy + 15} Q{cx - 14} {cy + 1} {cx} {cy + 1} Q{cx + 14} {cy + 1} {cx + 14} {cy + 15} Z" '
          f'fill="{colour}"/>')


def _ov_monitor(g: Svg, cx: float, cy: float, colour: str) -> None:
    g.add(f'<rect x="{cx - 17}" y="{cy - 13}" width="34" height="23" rx="3" fill="{WHITE}" stroke="{colour}" stroke-width="2"/>')
    g.add(f'<path d="M{cx - 11} {cy - 5} h13 M{cx - 11} {cy + 1} h20" stroke="{colour}" stroke-width="2" stroke-linecap="round"/>')
    g.add(f'<path d="M{cx} {cy + 10} v5 M{cx - 8} {cy + 15} h16" stroke="{colour}" stroke-width="2" stroke-linecap="round"/>')


def _ov_server(g: Svg, cx: float, cy: float, colour: str) -> None:
    for i in range(3):
        y = cy - 14 + i * 10
        g.add(f'<rect x="{cx - 17}" y="{y}" width="34" height="8" rx="2" fill="{colour}"/>')
        g.add(f'<circle cx="{cx + 11}" cy="{y + 4}" r="1.6" fill="{WHITE}"/>')


def _ov_ai(g: Svg, cx: float, cy: float, colour: str) -> None:
    g.add(f'<rect x="{cx - 13}" y="{cy - 13}" width="26" height="26" rx="5" fill="{WHITE}" stroke="{colour}" stroke-width="2"/>')
    for d in (-5, 5):
        g.add(f'<path d="M{cx + d} {cy - 13} v-4 M{cx + d} {cy + 13} v4 M{cx - 13} {cy + d} h-4 M{cx + 13} {cy + d} h4" '
              f'stroke="{colour}" stroke-width="2" stroke-linecap="round"/>')
    g.add(f'<text x="{cx}" y="{cy + 4}" class="ovtb" text-anchor="middle">AI</text>')


def _ov_folder(g: Svg, x: float, y: float) -> None:
    g.add(f'<path d="M{x} {y + 2} h9 l3 3 h12 v15 h-24 Z" fill="{SUBTLE}" stroke="{MUTED}" stroke-width="1.4" stroke-linejoin="round"/>')


def _ov_db(g: Svg, cx: float, cy: float, colour: str) -> None:
    w, h, e = 22, 26, 4.5
    g.add(f'<path d="M{cx - w / 2} {cy - h / 2} v{h} a{w / 2} {e} 0 0 0 {w} 0 v{-h}" fill="{WHITE}" stroke="{colour}" stroke-width="1.6"/>')
    g.add(f'<ellipse cx="{cx}" cy="{cy - h / 2}" rx="{w / 2}" ry="{e}" fill="{WHITE}" stroke="{colour}" stroke-width="1.6"/>')
    g.add(f'<path d="M{cx - w / 2} {cy - 2} a{w / 2} {e} 0 0 0 {w} 0" fill="none" stroke="{colour}" stroke-width="1.2"/>')


def _ov_steps(g: Svg, x: float, y: float, steps: tuple[tuple[str, ...], ...], gap: float, colour: str) -> float:
    """A numbered column of steps joined by a thin line; returns the y below the last one."""
    g.line(x + 9, y + 9, x + 9, y + 9 + gap * (len(steps) - 1), LINE_STRONG)
    for i, lines in enumerate(steps):
        cy = y + 9 + i * gap
        g.add(f'<circle cx="{x + 9}" cy="{cy}" r="9" fill="{colour}"/>')
        g.text(x + 9, cy + 3.5, str(i + 1), "ovnum", "middle")
        for k, s in enumerate(lines):
            g.text(x + 26, cy + 4 + k * 15, s, "ovt")
    return y + 9 + gap * (len(steps) - 1) + 15 * (len(steps[-1]) - 1) + 18


def overview() -> str:
    H = 936
    g = Svg(1020, H, "CaseStrata 구조: 분석가가 AI에게 맡기고, AI는 MCP로 CaseStrata를 부르고, 둘이 같은 화면을 본다")
    g.add(OV_STYLE)
    g.rect(0, 0, 1020, H, fill=WHITE, stroke=WHITE, rx=0)
    g.text(510, 38, "CaseStrata 구조", "ovh", "middle")
    g.text(510, 60, "분석가가 AI에게 수사를 맡기면, AI는 MCP로 CaseStrata를 부르고 둘은 같은 화면을 본다", "ovsub", "middle")

    # the four parties and what passes between them
    nodes = ((120, 110, "분석가", "사건을 맡은 사람", _ov_person, ACCENT, "accent"),
             (349, 150, "같이 보는 화면", "뷰어 · 127.0.0.1", _ov_monitor, ACCENT, "accent"),
             (628, 190, "CaseStrata", "분석가 PC 한 대", _ov_server, INK, "server"),
             (896, 150, "AI 에이전트", "Claude Code 등", _ov_ai, INK2, "plain"))
    top, h = 112, 100
    for cx, w, title, sub, icon, colour, kind in nodes:
        if kind == "server":
            g.rect(cx - w / 2, top, w, h, fill=SOFT_ACCENT, stroke=ACCENT, width=1.6, rx=8)
        else:
            g.rect(cx - w / 2, top, w, h, fill=WHITE, stroke=ACCENT if kind == "accent" else LINE_STRONG, width=1.2, rx=8)
        icon(g, cx, top + 32, colour)
        g.text(cx, top + 70, title, "ovna" if kind == "accent" else "ovn", "middle")
        g.text(cx, top + 87, sub, "ovns", "middle")

    def num(cx: float, cy: float, n: int) -> None:
        g.add(f'<circle cx="{cx}" cy="{cy}" r="7.5" fill="{INK}"/>')
        g.text(cx, cy + 3.5, str(n), "ovnum", "middle")

    def link(frm: float, to: float, y: float, label: str, accent: bool, n: int | None = None) -> None:
        """An arrow between two parties in the top row, its name above it (upper row) or below it (lower)."""
        g.arrow([(frm, y), (to, y)], None, accent=accent)
        left = min(frm, to)
        ly = y - 8 if y < 160 else y + 17
        tx = left + 6
        if n is not None:
            num(left + 13, ly - 4, n)
            tx = left + 25
        g.text(tx, ly, label, "ovla" if accent else "ovl")

    # (1) the analyst asks the AI in its own window, (2) the AI calls CaseStrata, (3) what the AI recorded is on
    # the screen at once, (4) the analyst reads it there, (5) and signs what is settled; the point the analyst
    # picked goes the same way (shared view), and the AI reads it back with its other results
    link(274, 175, 148, "보인다", True, 4)
    link(175, 274, 178, "고르고 누른다", False)
    link(533, 424, 148, "실시간 표시", True, 3)
    link(424, 533, 178, "승인·판정·봉인", True, 5)
    g.text(430, 210, "고른 점(공유 시야)", "ovl")
    link(723, 821, 148, "고른 점", False)
    g.text(729, 126, "결과·근거 원문,", "ovl")
    link(821, 723, 178, "도구 호출", True, 2)
    g.add(f'<path d="M120 {top} C120 78 896 78 896 {top}" fill="none" stroke="{ACCENT}" stroke-width="1.3" '
          f'marker-start="url(#fa)" marker-end="url(#fa)"/>')
    g.rect(340, 75, 340, 22, fill=WHITE, stroke=WHITE, rx=4)
    num(352, 86, 1)
    g.text(366, 90, "지시·질문  ⇄  근거 로그가 붙은 답 (Claude 창)", "ovla")

    # what each party does, below it
    cols = ((20, 200), (234, 230), (478, 300), (792, 208))
    ptop, pbot = 250, 760
    for cx, *_ in nodes:   # each column is what the party above it does: a plain line, not a flow of data
        g.line(cx, top + h, cx, ptop, LINE_STRONG, width=1.2)

    # 1. the analyst
    x, w = cols[0]
    g.rect(x, ptop, w, pbot - ptop, fill=WHITE, stroke=ACCENT, width=1.2, rx=8)
    g.rect(x, ptop, w, 46, fill=SOFT_ACCENT, stroke=ACCENT, width=1.2, rx=8)
    g.text(x + 12, ptop + 20, "분석가가 하는 일", "ovp")
    g.text(x + 12, ptop + 37, "확정은 사람만 한다", "ovps")
    _ov_steps(g, x + 12, ptop + 62, (("증거 폴더를 넘기고", "AI에게 수사를 맡긴다"), ("AI가 고른 폴더를", "확인한다(암호구 서명)"),
                                    ("AI 수사를 지켜보고", "점을 골라 질문한다"), ("근거 원문을 보고", "점·선을 채택·판정한다"),
                                    ("빈 킬체인 단계는", "더 모아 다시 넘긴다"), ("AI 교차 검토 의견을", "반영하거나 무시한다"),
                                    ("보고서를 봉인하고", "내보낸다")), 62, ACCENT)

    # 2. what is on the screen
    x, w = cols[1]
    g.rect(x, ptop, w, pbot - ptop, fill=WHITE, stroke=ACCENT, width=1.2, rx=8)
    g.rect(x, ptop, w, 46, fill=SOFT_ACCENT, stroke=ACCENT, width=1.2, rx=8)
    g.text(x + 12, ptop + 20, "화면에 보이는 것", "ovp")
    g.text(x + 12, ptop + 37, "수사 지도·공격 흐름은 2초마다 갱신", "ovps")
    mx, my, mw, mh = x + 12, ptop + 58, w - 24, 96
    g.rect(mx, my, mw, mh, fill=SUBTLE, stroke=LINE, rx=6)
    pts = {"a": (0.08, 0.62), "b": (0.24, 0.40), "c": (0.36, 0.62), "h": (0.36, 0.20), "d": (0.52, 0.80), "e": (0.60, 0.62),
           "f": (0.74, 0.40), "x": (0.62, 0.86), "i": (0.90, 0.62)}
    P = {k: (mx + px * mw, my + py * mh) for k, (px, py) in pts.items()}

    def bend(a: str, b: str, colour: str, width: float, dash: str = "") -> None:
        (ax, ay), (bx, by) = P[a], P[b]
        m = (ax + bx) / 2
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        g.add(f'<path d="M{ax:.1f} {ay:.1f} C{m:.1f} {ay:.1f} {m:.1f} {by:.1f} {bx:.1f} {by:.1f}" fill="none" '
              f'stroke="{colour}" stroke-width="{width}"{extra}/>')
    for a, b in (("a", "b"), ("b", "c"), ("c", "h"), ("h", "d"), ("c", "e"), ("e", "f"), ("e", "x"), ("f", "i")):
        bend(a, b, LINE_STRONG, 1)
    bend("f", "b", LINE_STRONG, 1, "4 3")
    for a, b in (("a", "c"), ("c", "e"), ("e", "i")):
        bend(a, b, ACCENT, 3)
    for k, (px, py) in P.items():
        if k == "h":
            g.add(f'<path d="M{px} {py - 6} L{px + 6} {py} L{px} {py + 6} L{px - 6} {py} Z" fill="{WHITE}" stroke="{INK2}" stroke-width="1.3"/>')
        elif k == "x":
            g.add(f'<path d="M{px - 4} {py - 4} L{px + 4} {py + 4} M{px + 4} {py - 4} L{px - 4} {py + 4}" stroke="{MUTED}" stroke-width="1.8"/>')
        else:
            g.add(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="4.5" fill="{ACCENT if k in "acei" else WHITE}" stroke="{ACCENT}" stroke-width="1.3"/>')
    cx0, cy0 = P["c"]
    g.add(f'<circle cx="{cx0:.1f}" cy="{cy0:.1f}" r="9" fill="none" stroke="{INK2}" stroke-dasharray="2 2.5"/>')
    g.text(mx + 6, my + mh - 6, "이른 시각", "ovm")
    g.text(mx + mw - 6, my + mh - 6, "늦은 시각", "ovm", "end")
    y = my + mh + 20
    g.text(x + 12, y, "수사 지도", "ovtb")
    g.text(x + 12, y + 15, "AI가 지나간 길을 시간 순서로,", "ovt")
    g.text(x + 12, y + 30, "굵은 선은 공격 경로", "ovt")
    items = (("공격 흐름", ("장소 사이 이동, 공격자별", "킬체인, ATT&CK 표")),
             ("점 상세", ("AI의 판단과 지나간 길,", "근거 원문")),
             ("보고서", ("AI가 쓴 KISA 절 초안,", "AI 교차 검토 의견")),
             ("수사관 작업 화면", ("타임라인, 원본 검색,", "파일시스템(AI 없이도 쓴다)")))
    y += 52
    for name, lines in items:
        g.text(x + 12, y, name, "ovtb")
        for k, s in enumerate(lines):
            g.text(x + 12, y + 15 + k * 15, s, "ovt")
        y += 60

    # 3. inside CaseStrata: what runs, what is kept, what becomes a graph
    x, w = cols[2]
    g.rect(x, ptop, w, pbot - ptop, fill=WHITE, stroke=LINE_STRONG, width=1.2, rx=8)
    g.rect(x, ptop, w, 46, fill=INK, stroke=INK, width=1.2, rx=8)
    g.text(x + 12, ptop + 20, "CaseStrata 안", "ovpw")
    g.text(x + 12, ptop + 37, "세 프로세스와 사건 폴더의 DB 세 개", "ovpsw")
    chips = (("MCP 서버", "AI 도구 50개"), ("엔진", "적재·탐지·파생"), ("뷰어 서버", "사람 화면"))
    cw = (w - 24 - 16) / 3
    for i, (name, sub) in enumerate(chips):
        bx = x + 12 + i * (cw + 8)
        g.rect(bx, ptop + 58, cw, 44, fill=SUBTLE, stroke=LINE_STRONG, rx=6)
        g.text(bx + cw / 2, ptop + 76, name, "ovtb", "middle")
        g.text(bx + cw / 2, ptop + 93, sub, "ovns", "middle")
    g.text(x + 12, ptop + 126, "기록과 저장", "ovtb")
    _ov_folder(g, x + 14, ptop + 136)
    g.text(x + 46, ptop + 150, "증거 폴더(원본)는 한 번 읽기만 한다(SHA-256)", "ovt")
    dbs = (("증거 DB", "evidence.sqlite", ("엔진만 쓴다. 이벤트·원문(압축)·", "전문 색인·관계 그래프"), INK2),
           ("분석 DB", "analysis.sqlite", ("AI 표는 MCP, 판정은 뷰어가 쓴다.", "탐색 단계·가설·인용·킬체인·", "공격자·승인 체인·보고서"), ACCENT),
           ("제어 DB", "control.sqlite", ("작업 큐(적재·재해석·파생).", "AI가 요청한 작업은 사람 승인 대기"), INK2))
    y = ptop + 184
    for name, file, lines, colour in dbs:
        _ov_db(g, x + 26, y + 10, colour)
        g.text(x + 46, y + 4, name, "ovtb")
        g.text(x + 46 + 52, y + 4, file, "ovm")
        for k, s in enumerate(lines):
            g.text(x + 46, y + 20 + k * 15, s, "ovt")
        y += 26 + 15 * len(lines) + 10
    g.rect(x + 12, pbot - 96, w - 24, 84, fill=SOFT_ACCENT, stroke=SOFT_ACCENT, rx=6)
    g.text(x + 22, pbot - 76, "그래프로 만드는 것", "ovtb")
    g.text(x + 22, pbot - 59, "수사 지도: 분석 DB의 탐색 단계와 가설을", "ovt")
    g.text(x + 22, pbot - 44, "점과 선으로 그린다", "ovt")
    g.text(x + 22, pbot - 26, "관계 그래프: 엔진이 이벤트에서 파생한다", "ovt")

    # 4. the AI
    x, w = cols[3]
    g.rect(x, ptop, w, pbot - ptop, fill=WHITE, stroke=LINE_STRONG, width=1.2, rx=8)
    g.rect(x, ptop, w, 46, fill=SUBTLE, stroke=LINE_STRONG, width=1.2, rx=8)
    g.text(x + 12, ptop + 20, "AI가 하는 일", "ovp")
    g.text(x + 12, ptop + 37, "제안과 초안만 쓴다", "ovps")
    below = _ov_steps(g, x + 12, ptop + 62, (("브리프에서 첫 단서", "(관측 지점)를 고른다"), ("가설을 세우고", "기대 증거를 적는다"),
                                            ("조회·검색·교차 확인", "으로 찾아간다"), ("찾으면 인용 키로 남기고,", "없으면 가설을 접는다"),
                                            ("킬체인 단계·공격자 구분,", "보고서 절 초안을 쓴다"), ("사람의 결론을 다시", "검토해 의견을 낸다")),
                      56, INK2)
    g.rect(x + 12, below, w - 24, pbot - below - 12, fill=SUBTLE, stroke=SUBTLE, rx=6)
    for k, s in enumerate(("수사 도구 44개는 부를 때마다", "출발 단서와 이유를 남기고,", "그것이 수사 지도의 선이 된다.",
                           "판정·채택·봉인 도구는 없다.", "모든 주장에 원본 한 줄을", "가리키는 인용 키(ev:…)를 단다.")):
        g.text(x + 22, below + 19 + k * 14.5 + (5 if k >= 3 else 0), s, "ovt")

    # what comes out: the reports from a sealed snapshot, the package and the request list from the case as it is
    sy = pbot + 28
    g.arrow([(628, pbot), (628, sy)], "내보내기", (668, sy - 12))
    g.rect(20, sy, 980, 90, fill=SUBTLE, stroke=LINE_STRONG, rx=8)
    g.text(34, sy + 26, "결과물", "ovp")
    g.text(34, sy + 43, "보고서 셋은 봉인한", "ovps")
    g.text(34, sy + 58, "기록에서 만든다", "ovps")
    outs = (("보고서 뼈대 DOCX", ("봉인본에서, 첫 쪽에", "봉인 번호와 해시")), ("CSV 세 가지", ("봉인본에서", "타임라인·IOC·영향 범위")),
            ("KISA 보고서 HTML", ("봉인본에서", "절·영향 범위·인용 목록")), ("사건 패키지 ZIP", ("DB 세 개의 사본,", "verify-export로 변조 확인")),
            ("추가 수집 요청 목록", ("지금 DB에서", "로그 공백·못 읽은 스트림")))
    ox = 190
    for name, subs in outs:
        g.rect(ox, sy + 12, 154, 66, fill=WHITE, stroke=LINE_STRONG, rx=6)
        g.text(ox + 10, sy + 32, name, "ovtb")
        for k, s in enumerate(subs):
            g.text(ox + 10, sy + 50 + k * 14, s, "ovns")
        ox += 162
    g.text(510, sy + 116, "CaseStrata는 밖으로 연결하지 않는다. AI 모델과의 통신은 AI 클라이언트가 하고, 증거 원본에는 아무것도 쓰지 않는다.",
           "ovns", "middle")
    return g.render()


def figures() -> dict[str, str]:
    return {"overview.svg": overview(), "concept.svg": concept(), "roles.svg": roles(), "ia_tree.svg": ia_tree(), "flow_main.svg": flow_main(),
            "flow_manual.svg": flow_manual(), "flow_exceptions.svg": flow_exceptions(), "state_job.svg": state_job(),
            "state_stream.svg": state_stream(), "state_judgment.svg": state_judgment(), "seq_folder.svg": seq_folder(),
            "seq_judge.svg": seq_judge(), "seq_live.svg": seq_live(), "arch_overview.svg": arch_overview(),
            "arch_process.svg": arch_process(), "arch_deploy.svg": arch_deploy(), "api_flow.svg": api_flow(),
            "erd_overview.svg": erd_overview()}
