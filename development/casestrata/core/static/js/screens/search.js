// 6. 원본 검색 · 탐지: full-text search of the raw records, saved searches, rule detections, log comparison.
import * as api from "../api.js";
import { citeLink, ensureUnlocked, incomplete, pager } from "../common.js";
import { badge, choice, clear, field, h, short, table, tabs, text, time, toast } from "../ui.js";

let tab = "search";
let query = { text: "", mode: "word" };
let cursor = null;
let detected = null;

async function searchTab(root, refresh) {
  const board = await api.get("/api/board");
  const input = text("text", query.text, { placeholder: "검색어" });
  const mode = choice("mode", [["word", "낱말(접두)"], ["phrase", "구문"], ["substring", "부분 문자열"]], query.mode);
  const go = () => { query = { text: input.value, mode: mode.value }; cursor = null; refresh(); };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  const page = query.text ? await api.get("/api/search", { text: query.text, mode: query.mode, cursor, limit: 100 }) : null;
  clear(root,
    h("div", { class: "toolbar" }, h("div", { class: "grow" }, field("검색어", input)), field("방식", mode),
      h("button", { type: "button", onclick: go }, "검색"),
      query.text ? h("button", { type: "button", class: "ghost", onclick: async () => {
        if (!(await ensureUnlocked())) return;
        const name = prompt("저장할 이름");
        if (!name) return;
        await api.post("/api/saved", { name, params: query });
        toast("검색을 저장했습니다");
        refresh();
      } }, "검색 저장") : null),
    board.saved_searches.length ? h("div", { class: "node-actions" }, board.saved_searches.map((s) =>
      h("button", { type: "button", class: "ghost small", onclick: () => { query = s.params; cursor = null; refresh(); } }, s.name))) : null,
    page ? [incomplete(page),
            page.says_none === false && page.rows.length === 0 ? h("p", { class: "notice" }, "0건이지만 '없음'이라고 말할 수 없습니다: 검색 범위가 끝나지 않았거나 확인 못 한 레코드가 있습니다.") : null,
            table([{ title: "시각", render: (r) => h("span", { class: "mono" }, time(r.ts_us)) }, { title: "호스트", key: "host" },
                   { title: "아티팩트", key: "artifact" }, { title: "요약", render: (r) => short(r.summary, 100) },
                   { title: "인용", render: (r) => citeLink(r.cite) }], page.rows),
            pager(page, (next) => { cursor = next; refresh(); })]
         : h("p", { class: "empty" }, "원문 전체에서 찾습니다. 한글은 앞부분 일치, 부분 문자열은 느리지만 빠짐이 없습니다."));
}

// Which rules ran: active and skipped are always shown together, and the skipped with their reasons,
// so that a rule that was not evaluated is not read as a rule that found nothing (design spec 6.5).
function rulesPanel(summary, refresh) {
  if (!summary.ruleset) return h("p", { class: "empty" }, "아직 엔진이 규칙을 읽지 않았습니다.");
  const rescan = h("button", { type: "button", class: "ghost small", onclick: async () => {
    if (!(await ensureUnlocked())) return;
    const asked = await api.post("/api/rules/rescan", {});
    toast(asked.already ? "이미 기다리는 재탐지 작업이 있습니다." : "재탐지 작업을 요청했습니다. 엔진이 돌면 지금 규칙으로 다시 계산합니다.");
    refresh();
  } }, "지금 규칙으로 다시 탐지");
  return h("div", { class: "panel" },
    h("div", { class: "toolbar" },
      h("div", { class: "grow" }, h("strong", {}, `활성 ${summary.active}개, 건너뜀 ${summary.skipped}개`),
        h("span", { class: "mono" }, ` ${short(summary.ruleset.source, 120)}`)), rescan),
    summary.skipped ? h("details", {}, h("summary", {}, "건너뛴 사유"),
      table([{ title: "사유", render: (i) => h("span", { class: "mono" }, i.reason || "사유 없음") },
             { title: "규칙 수", key: "count" }, { title: "예", render: (i) => short(i.example, 60) }], summary.reasons),
      summary.reasons_more ? h("p", { class: "notice" }, `사유 ${summary.reasons_more}가지가 더 있습니다.`) : null) : null);
}

async function detectTab(root, refresh) {
  const { rules, summary } = await api.get("/api/rules");
  const filter = detected ? { rules: [detected] } : { detected: true };
  const page = await api.get("/api/events", { filter, cursor, limit: 100 });
  const counts = await api.get("/api/counts", { filter: { detected: true }, by: "host" });
  // a rule is called by its rule_uid, as the events name the rules that matched them
  const active = Object.values(rules).filter((rule) => rule.state === "active");
  const pick = choice("rule", [["", "모든 탐지"], ...active.map((rule) => [rule.rule_uid, rule.level ? `${rule.title} (${rule.level})` : rule.title])],
                      detected || "");
  pick.addEventListener("change", () => { detected = pick.value || null; cursor = null; refresh(); });
  const contradictions = await api.get("/api/contradictions");
  clear(root,
    rulesPanel(summary, refresh),
    h("div", { class: "toolbar" }, h("div", { class: "grow" }, field("규칙", pick)),
      counts.items.map((c) => badge(`${c.key[0] || "호스트 미상"} ${c.count}`))),
    incomplete(page),
    table([{ title: "시각", render: (r) => h("span", { class: "mono" }, time(r.ts_us)) }, { title: "호스트", key: "host" },
           { title: "규칙", render: (r) => (r.rules || []).map((u) => badge(rules[u] ? short(rules[u].title, 40) : u, "warn")) },
           { title: "요약", render: (r) => short(r.summary, 90) }, { title: "인용", render: (r) => citeLink(r.cite) }],
          page.rows, { empty: "탐지가 없습니다." }),
    pager(page, (next) => { cursor = next; refresh(); }),
    h("div", { class: "panel" }, h("h2", {}, "원본과 사본·내보내기 대조(로그 삭제·복구 모순)"),
      table([{ title: "종류", render: (i) => badge(i.kind || i.code || "") },
             { title: "호스트", key: "host" },
             { title: "내용", render: (i) => short(JSON.stringify(i.detail || {}), 120) },
             { title: "인용", render: (i) => (i.cites || []).slice(0, 3).map((c) => citeLink(c)) }],
            contradictions.items, { empty: "모순 후보가 없습니다." })));
}

export default async function render(root) {
  const refresh = () => render(root);
  const body = h("div", {});
  clear(root, tabs([["search", "원본 전문 검색"], ["detect", "Sigma · 사본 대조"]], tab,
    (id) => { tab = id; cursor = null; refresh(); }), body);
  return tab === "search" ? searchTab(body, refresh) : detectTab(body, refresh);
}
