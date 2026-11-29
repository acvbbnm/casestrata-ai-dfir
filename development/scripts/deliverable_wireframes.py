"""Wireframes of the CaseStrata screens (docs/deliverables/06): grayscale layouts with numbered parts.

The numbers match the description tables in 06_SCREEN_DESIGN.md. Layouts follow the real screens
(casestrata/core/static); the captures of the real-data run sit next to them in the document.
"""
from __future__ import annotations

from build_spec_docs import INK, LINE, LINE_STRONG, SUBTLE
from deliverable_figures import WHITE, Svg

GREY = "#d5dbe4"
NAV = (("수사", ("수사 지도", "공격 흐름", "보고서")), ("검토", ("추론 검증", "남은 후보", "수사 보드")),
       ("수사관 작업", ("타임라인", "원본 검색 · 탐지", "파일시스템", "브리프 · 커버리지")), ("관리", ("AI 관제", "도구 · 실행 이력")))
X0, X1, Y0 = 170, 944, 70


class Wf(Svg):
    def chrome(self, active: str, title: str, question: str) -> None:
        self.rect(0, 0, self.w, self.h, fill=WHITE, stroke=LINE_STRONG, rx=0)
        self.rect(0, 0, 150, self.h, fill=SUBTLE, stroke=LINE, rx=0)
        self.text(14, 24, "CaseStrata", "wft")
        self.text(14, 40, "generation · 이벤트 수", "wfm")
        y = 64
        for group, items in NAV:
            self.text(14, y, group, "wfm")
            y += 16
            for item in items:
                if item == active:
                    self.rect(8, y - 12, 134, 18, fill=GREY, stroke=GREY, rx=4)
                self.text(18, y + 1, item, "wf")
                y += 19
            y += 6
        self.rect(10, self.h - 32, 90, 20, fill=WHITE, rx=4)
        self.text(55, self.h - 18, "밝게 / 어둡게", "wfm", "middle")
        self.line(150, 56, self.w, 56, LINE)
        self.text(X0, 26, title, "wft")
        self.text(X0, 44, question, "wfm")
        self.chip(760, 18, "증거 범위 상태")
        self.btn(866, 15, 78, "잠금 해제", primary=True)

    def btn(self, x: float, y: float, w: float, label: str, primary: bool = False) -> None:
        self.rect(x, y, w, 22, fill=INK if primary else WHITE, stroke=INK if primary else LINE_STRONG, rx=4)
        self.text(x + w / 2, y + 15, label, "b" if primary else "wf", "middle")

    def chip(self, x: float, y: float, label: str, w: float | None = None) -> float:
        w = w or 8 + 6.6 * sum(1.7 if ord(c) > 0x2000 else 1 for c in label)
        self.rect(x, y, w, 18, fill=SUBTLE, stroke=LINE_STRONG, rx=9)
        self.text(x + w / 2, y + 12.5, label, "wfm", "middle")
        return w

    def panel(self, x: float, y: float, w: float, h: float, title: str | None = None) -> None:
        self.rect(x, y, w, h, fill=WHITE, stroke=LINE_STRONG)
        if title:
            self.text(x + 10, y + 18, title, "t")

    def bars(self, x: float, y: float, w: float, n: int, gap: float = 13) -> None:
        for i in range(n):
            self.rect(x, y + i * gap, w * (0.95 - 0.13 * (i % 3)), 6, fill=GREY, stroke=GREY, rx=3)

    def table(self, x: float, y: float, w: float, cols: tuple[str, ...], rows: int = 4) -> None:
        self.rect(x, y, w, 18, fill=SUBTLE, stroke=LINE_STRONG, rx=0)
        cw = w / len(cols)
        for i, c in enumerate(cols):
            self.text(x + 6 + i * cw, y + 13, c, "wfm")
        for r in range(rows):
            yy = y + 18 + r * 16
            self.line(x, yy + 16, x + w, yy + 16, LINE)
            for i in range(len(cols)):
                self.rect(x + 6 + i * cw, yy + 6, cw * 0.62, 5, fill=GREY, stroke=GREY, rx=2)

    def tabs(self, x: float, y: float, labels: tuple[str, ...], active: int = 0) -> None:
        xx = x
        for i, s in enumerate(labels):
            w = 14 + 7.2 * sum(1.7 if ord(c) > 0x2000 else 1 for c in s)
            self.text(xx + w / 2, y + 14, s, "t" if i == active else "wf", "middle")
            if i == active:
                self.line(xx, y + 22, xx + w, y + 22, INK, width=2)
            xx += w + 8
        self.line(x, y + 23, X1, y + 23, LINE)

    def field(self, x: float, y: float, w: float, label: str, tall: bool = False) -> None:
        self.text(x, y, label, "wfm")
        self.rect(x, y + 5, w, 36 if tall else 20, fill=WHITE, stroke=LINE_STRONG, rx=3)

    def select(self, x: float, y: float, w: float, label: str, value: str) -> None:
        self.field(x, y, w, label)
        self.text(x + 6, y + 19, value, "wf")
        self.text(x + w - 10, y + 19, "v", "wfm", "middle")

    def dialog(self, x: float, y: float, w: float, h: float, title: str) -> None:
        self.add(f'<rect x="0" y="0" width="{self.w}" height="{self.h}" fill="#14181f" opacity="0.28"/>')
        self.rect(x, y, w, h, fill=WHITE, stroke=INK, rx=8, width=1.4)
        self.text(x + 16, y + 26, title, "wft")

    def minimap(self, x: float, y: float, w: float, h: float) -> None:
        """The investigation map in time order: left is earlier, right later (order, not the gap). A hypothesis
        and a value the AI asked about sit above the record the question started from; what it found follows
        below to the right. A pivot back to an earlier record is dashed; the attack's way is drawn thick."""
        ev = {"e1": (0.06, 0.55), "e2": (0.16, 0.35), "e3": (0.26, 0.55), "e4": (0.36, 0.78), "e5": (0.46, 0.55),
              "e6": (0.56, 0.35), "e7": (0.66, 0.90), "e8": (0.76, 0.55), "e9": (0.88, 0.35)}
        hyp = {"h1": (0.26, 0.15)}
        val = {"v1": (0.56, 0.15)}
        dead = {"x1": (0.66, 0.72)}
        pts = {**ev, **hyp, **val, **dead}
        way = [("e1", "e2"), ("e2", "e3"), ("e3", "h1"), ("h1", "e4"), ("h1", "e5"), ("e5", "e6"), ("e6", "v1"),
               ("v1", "e8"), ("e5", "e7"), ("e7", "x1"), ("e8", "e9")]
        back = [("v1", "e2")]
        attack = [("e1", "e3"), ("e3", "e5"), ("e5", "e8"), ("e8", "e9")]

        def at(name: str) -> tuple[float, float]:
            px, py = pts[name]
            return x + px * w, y + py * h

        def bend(a: str, b: str, colour: str, width: float, dash: str = "") -> None:
            (ax, ay), (bx, by) = at(a), at(b)
            mid = (ax + bx) / 2
            extra = f' stroke-dasharray="{dash}"' if dash else ""
            self.add(f'<path d="M{ax:.1f} {ay:.1f} C{mid:.1f} {ay:.1f} {mid:.1f} {by:.1f} {bx:.1f} {by:.1f}" '
                     f'fill="none" stroke="{colour}" stroke-width="{width}"{extra}/>')
        dx = x + 0.03 * w
        self.add(f'<line x1="{dx:.1f}" y1="{y:.1f}" x2="{dx:.1f}" y2="{y + h:.1f}" stroke="{LINE}" stroke-dasharray="3 6"/>')
        self.text(dx + 4, y - 4, "날짜가 바뀌는 자리", "wfm")
        for a, b in way:
            bend(a, b, LINE_STRONG, 1)
        for a, b in back:
            bend(a, b, LINE_STRONG, 1, "5 4")   # a jump back to an earlier record
        for a, b in attack:
            bend(a, b, INK, 3.2)   # the attack's way
        for name in pts:
            cx, cy = at(name)
            if name in hyp:
                self.add(f'<path d="M{cx} {cy - 7} L{cx + 7} {cy} L{cx} {cy + 7} L{cx - 7} {cy} Z" fill="{WHITE}" stroke="{INK}"/>')
            elif name in dead:
                self.add(f'<path d="M{cx - 5} {cy - 5} L{cx + 5} {cy + 5} M{cx + 5} {cy - 5} L{cx - 5} {cy + 5}" stroke="{LINE_STRONG}" stroke-width="2"/>')
            else:
                fill = INK if name in ("e1", "e3", "e5", "e8", "e9") else WHITE
                self.add(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{4 if name in val else 5}" fill="{fill}" stroke="{INK}"/>')
        rx, ry = at("e3")
        self.add(f'<circle cx="{rx:.1f}" cy="{ry:.1f}" r="11" fill="none" stroke="{INK}" stroke-dasharray="2 3"/>')
        # as on the screen: "관측 지점 ·" before the point's name, to its right (on a backing, over the attack line)
        self.add(f'<rect x="{rx + 13:.1f}" y="{ry - 8:.1f}" width="74" height="15" rx="3" fill="{WHITE}" opacity="0.94"/>')
        self.text(rx + 15, ry + 3.5, "관측 지점 · 단서", "wfm")
        hx, hy = at("h1")
        self.text(hx + 12, hy + 4, "가설(출발한 기록 위)", "wfm")
        vx, vy = at("v1")
        self.text(vx + 10, vy + 4, "값 IP·계정", "wfm")
        self.text(x, y + h + 12, "이른 시각", "wfm")
        self.text(x + w, y + h + 12, "늦은 시각 (간격은 순서만)", "wfm", "end")


def _screen(active: str, title: str, question: str, h: int = 600) -> Wf:
    g = Wf(960, h, f"{title} 와이어프레임")
    g.chrome(active, title, question)
    return g


def wf_common() -> str:
    g = _screen("수사 지도", "화면 이름", "이 화면이 답하는 질문")
    g.panel(X0, Y0 + 10, X1 - X0, 500)
    g.text((X0 + X1) / 2, 330, "화면 본문 (SCR-01 ~ SCR-12)", "wfm", "middle")
    g.badge(8, 14, 1)
    g.badge(8, 64, 2)
    g.badge(X0 - 8, 22, 3)
    g.badge(752, 14, 4)
    g.badge(858, 12, 5)
    g.badge(8, 568, 6)
    g.badge(X0 - 8, Y0 + 18, 7)
    return g.render()


def wf_map() -> str:
    g = _screen("수사 지도", "수사 지도", "AI가 어떻게 수사했고, 침투가 어디까지 밝혀졌는가?")
    g.tabs(X0, 64, ("수사 지도 · AI가 어떻게 수사했나", "공격 흐름 · 공격자가 무엇을 했나"), 0)
    x = X0
    for lab in ("공격자 전체", "공격자 A (채택)", "공격자 B (AI 제안)"):
        x += g.chip(x, 98, lab) + 6
    g.btn(640, 96, 64, "곁가지 접기")
    g.btn(710, 96, 58, "전체 맞춤")
    g.btn(774, 96, 22, "−")
    g.btn(800, 96, 22, "+")
    g.text(828, 110, "실시간 · 시각", "wfm")
    g.panel(X0, 126, 560, 314)
    g.minimap(X0 + 14, 138, 530, 270)
    g.panel(744, 126, 200, 314, "점 상세 (POP-03)")
    g.text(754, 164, "증거 · 상태", "wfm")
    g.bars(754, 174, 170, 6, 14)
    g.text(754, 270, "AI가 지나간 길", "t")
    g.bars(754, 282, 170, 3, 14)
    g.btn(754, 332, 60, "원본 보기")
    g.btn(820, 332, 60, "채택")
    g.btn(754, 358, 120, "지도에 사실로 올리기")
    g.btn(754, 384, 120, "공격 흐름에서 보기")
    g.btn(754, 410, 110, "연도·시간대 지정")
    g.text(X0 + 12, 456, "범례: 사람 채택 · AI 근거 · 가설 · 끊긴 길 · 관측 지점 · 공격 경로 · 거슬러 간 길 · 왼쪽에서 오른쪽으로 시간 순서", "wfm")
    g.panel(X0, 466, X1 - X0, 62, "공격자")
    g.bars(X0 + 10, 494, 420, 2, 16)
    g.btn(560, 488, 70, "공격자 채택")
    g.btn(638, 488, 50, "철회")
    g.btn(696, 488, 92, "이름·색 바꾸기")
    g.panel(X0, 536, X1 - X0, 54, "시간대 미정")
    g.bars(X0 + 10, 562, 300, 2, 12)
    g.btn(812, 558, 120, "연도·시간대 지정")
    for n, (bx, by) in enumerate(((X0 - 8, 70), (X0 - 8, 104), (632, 104), (X0 - 8, 134), (736, 134), (X0 - 8, 456),
                                  (X0 - 8, 474), (X0 - 8, 544)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_flow() -> str:
    g = _screen("공격 흐름", "공격 흐름", "공격자가 어디서 무엇을 했는가?")
    g.tabs(X0, 64, ("수사 지도 · AI가 어떻게 수사했나", "공격 흐름 · 공격자가 무엇을 했나"), 1)
    g.panel(X0, 98, X1 - X0, 120, "어디서 어디로")
    for i, (kind, name) in enumerate((("호스트", "ws01"), ("호스트", "srv02"), ("클라우드", "계정 1234"))):
        bx = X0 + 20 + i * 250
        g.rect(bx, 146, 150, 52, fill=GREY if i == 0 else WHITE, stroke=INK, rx=8)
        g.text(bx + 10, 164, kind, "wfm")
        g.text(bx + 10, 184, name, "t")
        if i:
            px = bx - 100
            g.add(f'<path d="M{px} 172 C{px + 33} 150 {px + 66} 150 {bx} 172" fill="none" stroke="{INK}" stroke-width="2"/>')
            g.text(px + 50, 146, "PsExec 실행" if i == 1 else "탈취한 키 사용", "wfm", "middle")
    g.panel(X0, 228, X1 - X0, 190, "공격자별 킬체인")
    for row, who in enumerate(("공격자 A", "공격자 미구분")):
        y = 262 + row * 80
        g.text(X0 + 10, y - 6, who, "t")
        for k in range(5):
            cx = X0 + 10 + k * 150
            g.rect(cx, y, 140, 64, fill=GREY if (row, k) == (0, 1) else WHITE, stroke=INK, rx=6)
            g.text(cx + 8, y + 14, "시각 · 호스트", "wfm")
            g.text(cx + 8, y + 30, ("최초 침투", "실행", "자격 증명", "횡이동", "유출")[k], "t")
            g.bars(cx + 8, y + 40, 120, 2, 8)
    g.panel(X0, 428, X1 - X0, 150, "MITRE ATT&CK 전술별")
    for k, tactic in enumerate(("정찰", "최초 침투", "실행", "지속", "권한 상승", "방어 회피", "자격 증명", "내부 탐색", "횡이동", "수집", "명령 제어", "유출", "영향")):
        cx = X0 + 10 + k * 59
        g.rect(cx, 458, 57, 22, fill=SUBTLE, stroke=LINE, rx=0)
        g.text(cx + 4, 473, tactic, "wfm")
        g.rect(cx, 480, 57, 86, fill=WHITE, stroke=LINE, rx=0)
        if k in (1, 2, 6, 8, 11):
            g.rect(cx + 4, 486, 49, 18, fill=GREY, stroke=GREY, rx=3)
            g.text(cx + 8, 499, "T1059", "wfm")
    for n, (bx, by) in enumerate(((X0 - 8, 70), (X0 - 8, 104), (X0 - 8, 234), (X0 - 8, 434)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_report() -> str:
    g = _screen("보고서", "보고서", "확정한 수사를 어떤 뼈대로 내보내는가?")
    g.panel(X0, 74, X1 - X0, 170, "AI 교차 검토 의견 열린 수 / 전체")
    g.text(X0 + 10, 110, "분석가의 결론을 AI가 검토한 의견입니다. 타당하면 반영하고, 완결됐다면 나머지는 무시합니다.", "wfm")
    for i, kind in enumerate(("빠진 후보", "약한 연결", "어긋나는 증거", "기타")):
        y = 124 + i * 20
        if i < 2:
            g.rect(X0 + 10, y, 10, 10, fill=WHITE, stroke=INK, rx=2)
        g.chip(X0 + 28, y - 4, kind)
        g.bars(X0 + 120, y + 2, 420 if i >= 2 else 520, 1)
        if i >= 2:
            g.chip(X0 + 560, y - 4, "무시(2건 함께)")
            g.btn(X0 + 660, y - 5, 120, "처리 철회(2건)")
    g.btn(X0 + 10, 210, 110, "고른 의견 반영", primary=True)
    g.btn(X0 + 128, 210, 230, "고른 의견 무시(고르지 않으면 남은 전부)")
    g.btn(X0, 256, 90, "보고서 봉인", primary=True)
    g.btn(X0 + 98, 256, 120, "영향 범위 목록 CSV")
    g.btn(X0 + 226, 256, 50, "JSON")
    for i, sec in enumerate(("표지 · KrCERT 신고 정보", "1. 개요")):
        y = 290 + i * 120
        g.panel(X0, y, X1 - X0, 110, sec)
        g.chip(X0 + 200, y + 6, "비어 있음")
        g.rect(X0 + 10, y + 30, X1 - X0 - 20, 46, fill=WHITE, stroke=LINE_STRONG, rx=3)
        g.btn(X0 + 10, y + 82, 80, "저장(새 버전)", primary=True)
    g.text(X0, 540, "… KISA 절 9개, 자동 고정 절(확인 불가 · 미처리 후보), 봉인 이력과 DOCX · CSV · HTML 링크", "wfm")
    for n, (bx, by) in enumerate(((X0 - 8, 82), (X0 - 8, 130), (X0 - 8, 218), (X0 - 8, 264), (X0 - 8, 298), (X0 - 8, 540),
                                  (X0 + 652, 166)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_reasoning() -> str:
    g = _screen("추론 검증", "추론 검증", "AI의 판단이 맞는가?")
    g.tabs(X0, 70, ("추론 트리", "근거 상태표"))
    g.btn(860, 70, 84, "새 가설", primary=True)
    g.panel(X0, 104, 280, 470, "가설 나무")
    for i in range(7):
        g.rect(X0 + 12 + (i % 3) * 14, 126 + i * 30, 230 - (i % 3) * 14, 22, fill=SUBTLE if i else GREY, stroke=LINE_STRONG, rx=4)
    g.panel(X0 + 296, 104, X1 - X0 - 296, 470, "고른 가설")
    g.chip(X0 + 306, 132, "작성: AI")
    g.chip(X0 + 380, 132, "사람 판정: 없음")
    g.text(X0 + 306, 172, "기대 증거와 검사", "t")
    g.table(X0 + 306, 180, 450, ("기대", "방향", "결과", "근거 단위"), 3)
    g.text(X0 + 306, 270, "근거 n · 반대 n", "t")
    g.table(X0 + 306, 278, 450, ("인용", "입장", "메모"), 3)
    g.text(X0 + 306, 368, "확인 불가", "t")
    g.bars(X0 + 306, 378, 400, 2)
    g.text(X0 + 306, 416, "판단 기록", "t")
    g.bars(X0 + 306, 426, 400, 3)
    g.btn(X0 + 306, 530, 70, "판정", primary=True)
    g.btn(X0 + 382, 530, 80, "판정 철회")
    for n, (bx, by) in enumerate(((X0 - 8, 78), (852, 78), (X0 - 8, 112), (X0 + 288, 140), (X0 + 298, 186), (X0 + 298, 284),
                                  (X0 + 298, 374), (X0 + 298, 538)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_candidates() -> str:
    g = _screen("남은 후보", "남은 후보", "AI나 사람이 보지 않고 넘긴 것이 없는가?")
    g.select(X0, 84, 180, "출처", "전체 출처")
    g.select(X0 + 190, 84, 160, "상태", "모든 상태")
    g.btn(X0 + 360, 89, 110, "통계 이상치 보기")
    g.panel(X0, 124, X1 - X0, 250, "후보 n건")
    g.table(X0 + 10, 148, X1 - X0 - 20, ("종류", "대상", "상태", "사람 처리", ""), 10)
    for i in range(4):
        g.btn(X1 - 80, 168 + i * 16 - 3, 60, "처리")
    g.panel(X0, 386, X1 - X0, 190, "통계 이상치")
    g.table(X0 + 10, 410, X1 - X0 - 20, ("종류", "호스트", "값", "점수", "근거", "정상 예외"), 6)
    for n, (bx, by) in enumerate(((X0 - 8, 92), (X0 + 352, 98), (X0 - 8, 132), (X1 - 88, 168), (X0 - 8, 394)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_board() -> str:
    g = _screen("수사 보드", "수사 보드", "사건의 흐름을 사람이 확정하고 보고서로 남긴다")
    g.tabs(X0, 70, ("인과 그래프", "핀 · 킬체인 편집"))
    g.panel(X0, 104, 520, 470)
    for r in range(3):
        g.text(X0 + 12, 150 + r * 120, f"킬체인 {r + 1}", "wfm")
        for k in range(4 - r):
            x = X0 + 12 + k * 124
            g.rect(x, 158 + r * 120, 104, 40, fill=WHITE, stroke=INK if k < 2 else LINE_STRONG, rx=4, dash=k >= 2)
            g.bars(x + 8, 168 + r * 120, 80, 2, 12)
            if k:
                g.arrow([(x - 20, 178 + r * 120), (x, 178 + r * 120)], dashed=k >= 2)
    g.panel(X0 + 536, 104, X1 - X0 - 536, 220, "인스펙터")
    g.bars(X0 + 546, 136, 200, 6)
    g.btn(X0 + 546, 280, 60, "채택", primary=True)
    g.btn(X0 + 612, 280, 70, "채택 철회")
    g.panel(X0 + 536, 336, X1 - X0 - 536, 238, "편집 탭에서")
    for i, s in enumerate(("새 킬체인", "단계 추가(인용 키·단계·요약)", "인과 연결(근거 등급·이유)", "핀 · 메모 · 태그 · IOC")):
        g.text(X0 + 546, 372 + i * 22, "· " + s, "wf")
    for n, (bx, by) in enumerate(((X0 - 8, 78), (X0 - 8, 112), (X0 + 528, 112), (X0 + 538, 288), (X0 + 528, 344)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_timeline() -> str:
    g = _screen("타임라인", "타임라인", "언제 무엇이 있었는가?")
    g.field(X0, 84, 200, "호스트(쉼표)")
    g.field(X0 + 210, 84, 280, "명령줄·경로·요약에 든 문자열")
    g.btn(X0 + 500, 89, 50, "적용", primary=True)
    g.btn(X0 + 556, 89, 80, "필터 지우기")
    g.panel(X0, 122, X1 - X0, 118, "활동 레인")
    for i in range(4):
        g.text(X0 + 10, 154 + i * 20, ("auth", "process", "network", "file")[i], "wfm")
        for k in range(12):
            hgt = 4 + (k * 7 + i * 3) % 12
            g.rect(X0 + 80 + k * 52, 158 + i * 20 - hgt, 30, hgt, fill=GREY, stroke=GREY, rx=1)
    g.panel(X0, 250, 470, 326, "이벤트")
    g.table(X0 + 10, 274, 450, ("시각", "호스트", "레인", "아티팩트", "요약"), 15)
    g.panel(X0 + 486, 250, X1 - X0 - 486, 326, "이벤트 상세")
    g.bars(X0 + 496, 280, 260, 7)
    g.text(X0 + 496, 390, "교차 근거", "t")
    g.table(X0 + 496, 398, 268, ("인용", "관계"), 3)
    g.text(X0 + 496, 488, "연결 키로 교차 조회", "t")
    g.btn(X0 + 496, 540, 90, "원문 · 핀 · 메모")
    for n, (bx, by) in enumerate(((X0 - 8, 92), (X0 + 492, 98), (X0 - 8, 130), (X0 - 8, 258), (X0 + 478, 258), (X0 + 488, 396)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_search() -> str:
    g = _screen("원본 검색 · 탐지", "원본 검색 · 탐지", "원문에 그 흔적이 있는가?")
    g.tabs(X0, 70, ("원본 전문 검색", "Sigma · 사본 대조"))
    g.field(X0, 112, 380, "검색어")
    g.select(X0 + 390, 112, 130, "방식", "낱말(접두)")
    g.btn(X0 + 530, 117, 60, "검색", primary=True)
    g.btn(X0 + 596, 117, 80, "검색 저장")
    g.rect(X0, 150, X1 - X0, 26, fill=SUBTLE, stroke=LINE_STRONG, rx=4)
    g.text(X0 + 10, 167, "완결성 안내: 적재 중이거나 공백이 있으면 0건은 \"없음\"이 아니다", "wfm")
    g.panel(X0, 186, X1 - X0, 260, "결과")
    g.table(X0 + 10, 208, X1 - X0 - 20, ("시각", "호스트", "아티팩트", "요약", "인용"), 12)
    g.btn(X0, 456, 70, "다음 쪽")
    g.panel(X0, 488, X1 - X0, 88, "Sigma · 사본 대조 탭: 활성 n개 · 건너뜀 m개, 탐지 표, 원본과 사본·내보내기 대조")
    for n, (bx, by) in enumerate(((X0 - 8, 78), (X0 - 8, 120), (X0 + 382, 120), (X0 + 522, 124), (X0 - 8, 160), (X0 - 8, 194), (X0 - 8, 496)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_files() -> str:
    g = _screen("파일시스템", "파일시스템 ($MFT · $J)", "파일이 언제 생기고 지워졌는가?")
    g.field(X0, 84, 220, "파일 이름(쉼표)")
    g.field(X0 + 230, 84, 220, "경로 일부")
    g.select(X0 + 460, 84, 130, "보기", "전체")
    g.btn(X0 + 600, 89, 60, "검색", primary=True)
    g.panel(X0, 124, X1 - X0, 410)
    g.table(X0 + 10, 136, X1 - X0 - 20, ("이름", "경로", "상태", "삭제", "$SI<$FN", "초 미만 0", "크기", "인용"), 22)
    g.btn(X0, 546, 70, "다음 쪽")
    for n, (bx, by) in enumerate(((X0 - 8, 92), (X0 + 452, 92), (X0 - 8, 132), (X0 - 8, 554)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_brief() -> str:
    g = _screen("브리프 · 커버리지", "브리프 · 커버리지", "무엇을 봤고 무엇을 못 봤는가?")
    g.panel(X0, 74, 380, 150, "트리아지 브리프")
    g.table(X0 + 10, 96, 360, ("등급", "수준", "호스트", "대상"), 6)
    g.panel(X0 + 394, 74, X1 - X0 - 394, 150, "호스트 간 이동")
    g.table(X0 + 404, 96, X1 - X0 - 414, ("출발", "도착", "방법", "계정", "건수"), 6)
    g.panel(X0, 234, 380, 120, "신원 매핑(사람 승인)")
    g.field(X0 + 10, 266, 170, "온프레미스 계정")
    g.field(X0 + 190, 266, 170, "클라우드 계정")
    g.btn(X0 + 10, 318, 80, "매핑 승인", primary=True)
    g.panel(X0 + 394, 234, X1 - X0 - 394, 120, "사건 메모리")
    g.table(X0 + 404, 256, X1 - X0 - 414, ("종류", "내용", "작성", "승인"), 4)
    g.panel(X0, 364, X1 - X0, 106, "로그 단위 n개")
    g.table(X0 + 10, 386, X1 - X0 - 20, ("단위", "근거", "완결성", "이유", "범위", "이벤트", "공백"), 4)
    g.panel(X0, 480, X1 - X0, 96, "추가 수집 요청 목록")
    g.table(X0 + 10, 502, X1 - X0 - 120, ("요청", "사유", "조치", "기다리는 가설"), 3)
    g.btn(X1 - 100, 504, 90, "CSV 내보내기")
    for n, (bx, by) in enumerate(((X0 - 8, 82), (X0 + 386, 82), (X0 - 8, 242), (X0 + 386, 242), (X0 - 8, 372), (X0 - 8, 488)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_mission() -> str:
    g = _screen("AI 관제", "AI 관제", "AI가 어떻게 일했는가?")
    x = X0
    for lab in ("호출 n건", "세션 n개", "건수 없음 n건"):
        x += g.chip(x, 74, lab) + 6
    g.btn(X1 - 80, 72, 80, "다시 보기")
    g.panel(X0, 102, 500, 474, "호출 순서")
    g.table(X0 + 10, 124, 480, ("도구", "결과", "인자", "시작"), 24)
    g.panel(X0 + 516, 102, X1 - X0 - 516, 160, "도구별")
    g.table(X0 + 526, 124, X1 - X0 - 536, ("도구", "호출", "0건"), 6)
    g.panel(X0 + 516, 272, X1 - X0 - 516, 120, "공유 시야")
    g.bars(X0 + 526, 302, 220, 5)
    g.panel(X0 + 516, 402, X1 - X0 - 516, 174, "AI가 요청한 작업")
    g.table(X0 + 526, 424, X1 - X0 - 536, ("종류", "상태", "요청"), 6)
    for n, (bx, by) in enumerate(((X0 - 8, 82), (X1 - 88, 82), (X0 - 8, 110), (X0 + 508, 110), (X0 + 508, 280), (X0 + 508, 410)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_tools() -> str:
    g = _screen("도구 · 실행 이력", "도구 · 실행 이력", "무엇을 적재했고 누가 무엇을 승인했는가?")
    g.btn(X0, 72, 110, "증거 루트 등록", primary=True)
    g.panel(X0, 104, X1 - X0, 92, "AI 요청 승인 대기 n")
    g.table(X0 + 10, 126, X1 - X0 - 100, ("종류", "내용", "요청"), 2)
    g.btn(X1 - 80, 128, 60, "검토")
    g.panel(X0, 206, 380, 150, "작업")
    g.table(X0 + 10, 228, 360, ("종류", "상태", "단계", "에러", "승인"), 6)
    g.panel(X0 + 394, 206, X1 - X0 - 394, 150, "스트림 원장 n")
    g.table(X0 + 404, 228, X1 - X0 - 414, ("계보", "상태", "출처", "파서", "레코드"), 6)
    g.panel(X0, 366, X1 - X0, 130, "승인 체인")
    g.btn(X1 - 92, 372, 80, "체인 검증")
    g.table(X0 + 10, 390, X1 - X0 - 20, ("번호", "대상", "결정", "시각", "상태"), 5)
    g.panel(X0, 506, X1 - X0, 70, "정적 분석 · 역분석 결과")
    g.bars(X0 + 10, 534, 400, 2)
    for n, (bx, by) in enumerate(((X0 - 8, 80), (X0 - 8, 112), (X1 - 88, 136), (X0 - 8, 214), (X0 + 386, 214), (X0 - 8, 374), (X1 - 100, 380), (X0 - 8, 514)), 1):
        g.badge(bx, by, n)
    return g.render()


def _popup(title: str, h: int = 470) -> Wf:
    g = Wf(960, h, f"{title} 와이어프레임")
    g.rect(0, 0, 960, h, fill=WHITE, stroke=LINE_STRONG, rx=0)
    g.bars(20, 20, 900, int(h / 16), 15)
    g.dialog(220, 24, 520, h - 48, title)
    return g


def wf_pop_unlock() -> str:
    g = _popup("잠금 해제", 300)
    g.text(236, 76, "판정·채택·보고서 작성은 잠금 해제 뒤에 합니다. 15분 동안 쓰지 않으면 다시 잠깁니다.", "wfm")
    g.field(236, 104, 488, "승인 암호구 (첫 사용이면 \"승인 암호구 정하기\"와 \"한 번 더\")")
    g.text(236, 160, "오류 줄: E_UNLOCK_INVALID · E_UNLOCK_LOCKED(남은 대기 시간)", "wfm")
    g.btn(570, 230, 70, "닫기")
    g.btn(646, 230, 78, "잠금 해제", primary=True)
    for n, (bx, by) in enumerate(((228, 72), (228, 116), (228, 156), (638, 238)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_judge() -> str:
    g = _popup("판정 · 채택", 560)
    g.text(236, 70, "판정할 대상", "t")
    for i, k in enumerate(("대상", "본문(제목·단계·요약 등)", "지금 상태", "인용", "사라진 인용")):
        g.text(236, 92 + i * 18, k, "wfm")
        g.rect(380, 86 + i * 18, 300, 6, fill=GREY, stroke=GREY, rx=3)
    g.text(236, 200, "근거가 속한 로그 단위", "t")
    g.text(246, 220, "· 호스트/아티팩트/채널/범위  [원본 관측]  [스트림 n · 상태]  [경고 n]", "wfm")
    g.select(236, 248, 488, "판정", "채택 / 수용 / 기각 / 근거 더 필요 / 철회")
    g.field(236, 300, 488, "판정 이유 (기각·무관·철회는 필수)", tall=True)
    g.text(236, 366, "409를 받으면 창을 새 상태로 다시 그리고 \"화면을 연 뒤 대상이 바뀌었습니다\"를 보인다", "wfm")
    g.btn(570, 480, 70, "닫기")
    g.btn(646, 480, 78, "판정 기록", primary=True)
    for n, (bx, by) in enumerate(((228, 66), (228, 132), (228, 196), (228, 256), (228, 308), (228, 362), (638, 488)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_raw() -> str:
    g = _popup("원본 보기", 520)
    for i, k in enumerate(("시각", "호스트", "아티팩트", "출처", "원본", "요약", "계정", "주소", "프로세스", "명령줄", "규칙")):
        g.text(236, 70 + i * 17, k, "wfm")
        g.rect(330, 64 + i * 17, 240, 6, fill=GREY, stroke=GREY, rx=3)
    g.text(236, 270, "원문 (offset부터, 더 있으면 다음)", "t")
    g.rect(236, 280, 488, 120, fill=SUBTLE, stroke=LINE_STRONG, rx=3)
    g.bars(246, 292, 460, 7)
    g.btn(236, 440, 140, "지도에 사실로 올리기(핀)")
    g.btn(384, 440, 80, "메모 · IOC")
    g.btn(646, 440, 78, "닫기")
    for n, (bx, by) in enumerate(((228, 66), (228, 276), (228, 448), (376, 448)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_folder() -> str:
    g = _popup("AI가 증거 폴더를 적재하려 합니다", 520)
    for i, k in enumerate(("경로", "라벨", "수집 출처")):
        g.text(236, 72 + i * 18, k, "wfm")
        g.rect(320, 66 + i * 18, 360, 6, fill=GREY, stroke=GREY, rx=3)
    g.text(236, 140, "원본 폴더는 읽기만 합니다. 이 확인은 승인 체인에 서명으로 남습니다.", "wfm")
    g.select(236, 168, 488, "결정", "이 폴더를 증거로 쓴다(등록하고 적재) / 거절")
    g.field(236, 220, 488, "거절 이유 (거절할 때만, 필수)", tall=True)
    g.field(236, 288, 488, "승인 암호구 (첫 사용이면 정하기 12자 이상)")
    g.field(236, 336, 488, "한 번 더 (첫 사용일 때만)")
    g.btn(570, 440, 70, "닫기")
    g.btn(646, 440, 78, "확인", primary=True)
    for n, (bx, by) in enumerate(((228, 68), (228, 136), (228, 176), (228, 228), (228, 296), (228, 344), (638, 448)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_root() -> str:
    g = _popup("증거 루트 등록", 400)
    g.field(236, 76, 488, "경로")
    g.field(236, 124, 230, "라벨")
    g.select(494, 124, 230, "종류", "수집본(원본 로그) / 질의 결과 내보내기")
    g.field(236, 172, 488, "승인 암호구(다시 입력)")
    g.text(236, 226, "등록 요청을 넣으면 엔진이 처리한다. 겹침은 E_OUTPUT_UNDER_INPUT", "wfm")
    g.btn(570, 320, 70, "닫기")
    g.btn(646, 320, 78, "등록", primary=True)
    for n, (bx, by) in enumerate(((228, 84), (228, 132), (486, 132), (228, 180), (638, 328)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_seal() -> str:
    g = _popup("보고서 봉인", 400)
    g.text(236, 72, "지금의 수사 기록(채택한 점·연결·공격자·근거)과 보고서 뼈대를 스냅숏으로 저장하고 서명합니다.", "wfm")
    g.rect(236, 88, 488, 30, fill=SUBTLE, stroke=LINE_STRONG, rx=4)
    g.text(246, 107, "근거가 바뀐(stale) 판정 n건이 있으면 봉인할 수 없다는 안내", "wfm")
    g.text(236, 144, "스냅숏 <sha256>", "c")
    g.text(236, 162, "체인 머리 <seq>:<mac>", "c")
    g.field(236, 190, 488, "승인 암호구(다시 입력)")
    g.btn(570, 320, 70, "닫기")
    g.btn(646, 320, 78, "봉인", primary=True)
    for n, (bx, by) in enumerate(((228, 68), (228, 102), (228, 150), (228, 198), (638, 328)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_tz() -> str:
    g = _popup("호스트 연도·시간대 지정", 420)
    g.text(236, 72, "호스트: <이름> (시간대 미정이거나 연도를 추정한 점)", "wf")
    g.field(236, 100, 488, "시간대(IANA 이름, 예: Asia/Seoul, UTC)")
    g.text(236, 160, "연도 없이 적힌 로그는 연도를 파일 날짜로 추정한다. 알면 가장 이른 줄의 연도를 적는다", "wfm")
    g.field(236, 176, 200, "가장 이른 줄의 연도(선택)")
    g.field(236, 224, 488, "승인 암호구(다시 입력)")
    g.text(236, 280, "엔진이 다시 읽은 뒤 지도에 올라갑니다", "wfm")
    g.btn(570, 340, 70, "닫기")
    g.btn(646, 340, 78, "확인", primary=True)
    for n, (bx, by) in enumerate(((228, 68), (228, 108), (228, 184), (228, 232), (228, 276), (638, 348)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_actor() -> str:
    g = _popup("공격자 이름·색 바꾸기", 340)
    g.text(236, 76, "이름과 색은 화면과 보고서에 쓰는 표시입니다. 바꿔도 채택은 그대로입니다.", "wfm")
    g.field(236, 100, 488, "이름")
    g.select(236, 150, 300, "색", "파랑 · 주황 · 초록 · 자주 · 갈색 · 각 색의 점선")
    g.btn(570, 260, 70, "닫기")
    g.btn(646, 260, 78, "바꾸기", primary=True)
    for n, (bx, by) in enumerate(((228, 72), (228, 108), (228, 158), (638, 268)), 1):
        g.badge(bx, by, n)
    return g.render()


def wf_pop_pin() -> str:
    g = _popup("지도에 사실로 올리기(핀)", 400)
    g.field(236, 76, 488, "제목")
    g.field(236, 124, 230, "태그")
    g.field(236, 172, 488, "메모", tall=True)
    g.text(236, 240, "사람이 올린 점은 처음부터 채택 상태다. 메모·IOC 창: 종류(메모·태그·IOC), IOC 종류(IP·도메인·URL·해시)", "wfm")
    g.btn(570, 320, 70, "닫기")
    g.btn(646, 320, 78, "핀 고정", primary=True)
    for n, (bx, by) in enumerate(((228, 84), (228, 132), (228, 180), (228, 236), (638, 328)), 1):
        g.badge(bx, by, n)
    return g.render()


def figures() -> dict[str, str]:
    return {"wf_common.svg": wf_common(), "wf_map.svg": wf_map(), "wf_flow.svg": wf_flow(), "wf_report.svg": wf_report(), "wf_reasoning.svg": wf_reasoning(),
            "wf_candidates.svg": wf_candidates(), "wf_board.svg": wf_board(), "wf_timeline.svg": wf_timeline(),
            "wf_search.svg": wf_search(), "wf_files.svg": wf_files(), "wf_brief.svg": wf_brief(), "wf_mission.svg": wf_mission(),
            "wf_tools.svg": wf_tools(), "wf_pop_unlock.svg": wf_pop_unlock(), "wf_pop_judge.svg": wf_pop_judge(),
            "wf_pop_raw.svg": wf_pop_raw(), "wf_pop_folder.svg": wf_pop_folder(), "wf_pop_root.svg": wf_pop_root(),
            "wf_pop_seal.svg": wf_pop_seal(), "wf_pop_tz.svg": wf_pop_tz(), "wf_pop_actor.svg": wf_pop_actor(), "wf_pop_pin.svg": wf_pop_pin()}
