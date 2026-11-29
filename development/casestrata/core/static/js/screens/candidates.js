// 2. 남은 후보: what nobody looked at yet. Link, unrelated (with a reason), more work, or a normal exception.
import * as api from "../api.js";
import { citeLink, judge, revoke } from "../common.js";
import { badge, choice, clear, field, h, judgment, short, table } from "../ui.js";

const KINDS = [["", "전체 출처"], ["detection", "규칙 탐지 미연결"], ["timestomp", "타임스톰핑"],
               ["ran_unlogged", "실행 흔적만 있음"], ["log_gap", "로그 공백"], ["export_only", "내보내기에만 있음"]];
const STATES = [["", "모든 상태"], ["open", "미처리"], ["proposed", "AI 연결 제안"], ["explained", "설명됨"],
                ["handled", "사람 처리"]];
let kind = "";
let state = "open";
let anomalies = false;

function target(c) {
  return /^(ev|fs|usn):/.test(c.target) ? citeLink(c.target) : h("span", { class: "mono" }, short(c.target, 60));
}

function actions(c, refresh) {
  const live = c.judgment;
  return h("div", { class: "node-actions" },
    h("button", { type: "button", class: "small", onclick: (e) => { e.stopPropagation();
      judge({ kind: "candidate", id: c.candidate_uid, title: "후보 처리", decisions: ["accept", "unrelated", "needs_more"],
              onDone: refresh }); } }, "처리"),
    live ? h("button", { type: "button", class: "ghost small", onclick: (e) => { e.stopPropagation();
      revoke("candidate", c.candidate_uid, live, refresh); } }, "처리 철회") : null);
}

async function exception(row, refresh) {
  const key = `anomaly:${row.kind}:${row.value}`;   // the key the viewer leaves out of /api/anomalies
  const proposal = { value: { kind: row.kind, value: row.value, host: row.host }, cites: row.cites || [] };
  judge({ kind: "allowlist", id: key, title: `정상 예외 등록: ${short(key, 60)}`, decisions: ["accept"], proposal,
          needsReason: ["accept"], onDone: refresh });
}

function anomalyPanel(result, refresh) {
  const items = result.items || [];
  const left = (result.notes || []).find((n) => n.code === "allowlisted");
  return h("div", { class: "panel" }, h("h2", {}, "통계 이상치"),
    h("p", { class: "meta" }, "Sigma 0건인 이상 행위 후보입니다. 근거(점수에 크게 기여한 특징)와 원문을 확인하고, 사건의 정상 동작이면 정상 예외로 등록합니다."),
    left ? h("p", { class: "meta" }, `정상 예외로 빠진 항목 ${left.count}건`) : null,
    table([{ title: "종류", render: (r) => badge(r.kind) }, { title: "호스트", key: "host" },
           { title: "값", render: (r) => h("span", { class: "mono" }, short(r.value, 60)) },
           { title: "점수", render: (r) => String(r.score).slice(0, 5) },
           { title: "근거", render: (r) => short(JSON.stringify(r.features || {}), 90) },
           { title: "인용", render: (r) => (r.cites || []).slice(0, 2).map((c) => citeLink(c)) },
           { title: "", render: (r) => h("button", { type: "button", class: "ghost small",
               onclick: () => exception(r, refresh) }, "정상 예외") }],
          items, { empty: "이상치가 없습니다." }));
}

export default async function render(root) {
  const refresh = () => render(root);
  const found = await api.get("/api/candidates", { kinds: kind, states: state });
  const items = found.items;
  const pickKind = choice("kind", KINDS, kind);
  pickKind.addEventListener("change", () => { kind = pickKind.value; refresh(); });
  const pickState = choice("state", STATES, state);
  pickState.addEventListener("change", () => { state = pickState.value; refresh(); });
  const notes = (found.notes || []).map((n) => h("p", { class: "notice" }, n.detail || n.code));
  clear(root,
    h("div", { class: "toolbar" }, field("출처", pickKind), field("상태", pickState),
      h("button", { type: "button", class: "ghost", onclick: () => { anomalies = !anomalies; refresh(); } },
        anomalies ? "이상치 숨기기" : "통계 이상치 보기")),
    notes,
    h("div", { class: "panel" }, h("h2", {}, `후보 ${items.length}건`),
      table([{ title: "종류", render: (c) => badge(c.kind) }, { title: "대상", render: target },
             { title: "왜", render: (c) => short(JSON.stringify(c.why), 110) },
             { title: "상태", render: (c) => badge(c.state, c.state === "open" ? "warn" : "") },
             { title: "사람 처리", render: (c) => judgment(c.judgment) },
             { title: "AI 제안", render: (c) => (c.proposals || []).slice(-1).map((p) => short(p.proposal, 60)) },
             { title: "", render: (c) => actions(c, refresh) }],
            items, { empty: "남은 후보가 없습니다." })));
  if (anomalies) {
    try { root.append(anomalyPanel(await api.get("/api/anomalies"), refresh)); }
    catch (e) { root.append(h("p", { class: "error" }, e.message)); }
  }
}
