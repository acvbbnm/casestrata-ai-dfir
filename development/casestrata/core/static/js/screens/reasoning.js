// 1. 추론 검증: the hypothesis tree, evidence for and against, checks, gaps, and the person's judgment.
import * as api from "../api.js";
import { citeLink, ensureUnlocked, judge, revoke } from "../common.js";
import { HYPOTHESIS, REASON, coverageReason } from "../labels.js";
import { area, badge, clear, dialog, field, h, judgment, origin, tabs, text, toast } from "../ui.js";

const RESULT = { present: ["있음", "ok"], absent: ["없음(판정)", "accent"], unverifiable: ["판정 불가", "warn"] };
let view = "tree";

function result(latest) {
  if (!latest) return badge("검사 전");
  const [label, kind] = RESULT[latest.result] || [latest.result, ""];
  return badge(label, kind);
}

function reasons(latest) {
  if (!latest || !latest.reasons || !latest.reasons.length) return null;
  return h("ul", { class: "meta" }, latest.reasons.slice(0, 5).map((r) => h("li", {}, coverageReason(r) || JSON.stringify(r))));
}

// The reason an AI gave for the state it proposes. Where it only says the statement again (an AI often
// writes the same sentence in both), it is not printed a second time under it.
const said = (text) => String(text || "").replace(/\s+/g, " ").trim();
function proposedReason(n) {
  const reason = said(n.status_reason);
  if (!reason || reason === said(n.statement) || said(n.statement).includes(reason)) return null;
  return h("p", { class: "meta" }, `제안 이유: ${n.status_reason}`);
}

// A hypothesis is headed by three things: its title, where its judgment stands (the person's, or the AI's
// proposal while no person judged), and how much evidence is for and against. Who wrote it, what the AI
// proposes once a person judged, and its revision are folded under the head.
function node(n, refresh) {
  const supports = n.citations.filter((c) => c.stance === "supports");
  const refutes = n.citations.filter((c) => c.stance === "refutes");
  const state = n.judgment;
  const proposed = HYPOTHESIS[n.proposed_status] || n.proposed_status;
  return h("li", { class: "node" },
    h("div", { class: "node-head" }, h("span", { class: "node-title" }, n.title),
      state ? judgment(state) : badge(`AI 제안: ${proposed} · 사람 판정 전`, "accent"),
      h("span", { class: "node-weigh" }, `근거 ${supports.length} / 반대 ${refutes.length}`)),
    h("p", {}, n.statement),
    proposedReason(n),
    h("details", { class: "node-more" }, h("summary", { class: "meta" }, "세부"),
      h("p", { class: "meta" }, origin(n.origin), ` AI 제안 상태 ${proposed} · `, h("span", { class: "mono" }, `rev ${n.rev}`))),
    n.expectations.length ? h("div", {}, h("h3", {}, "기대 증거와 검사"),
      h("ul", {}, n.expectations.map((e) => h("li", { title: e.template_id ? `템플릿 ${e.template_id}` : null },
        `${e.polarity === "expect_absent" ? "없어야 함" : "있어야 함"} · ${e.description} `, result(e.latest),
        e.template_id ? null : h("span", { class: "badge", title: "템플릿이 없는 검사는 \"없음\"을 판정하지 못합니다" }, "자유 술어"),
        reasons(e.latest))))) : null,
    supports.length || refutes.length ? h("div", {}, h("h3", {}, "인용한 증거"),
      h("div", { class: "node-actions" }, n.citations.map((c) => h("span", {},
        badge(c.stance === "supports" ? "근거" : c.stance === "refutes" ? "반대" : "맥락",
              c.stance === "refutes" ? "bad" : ""), citeLink(c.cite))))) : null,
    n.gaps.length ? h("div", {}, h("h3", {}, "확인 불가"), h("ul", {}, n.gaps.map((g) =>
      h("li", {}, badge(REASON[g.reason] || g.reason, "warn"), " ", g.description)))) : null,
    n.decisions.length ? h("div", {}, h("h3", {}, "판단 기록"), h("ul", {}, n.decisions.map((d) =>
      h("li", {}, `${d.question} → ${d.chosen}: ${d.rationale}`)))) : null,
    h("div", { class: "node-actions" },
      h("button", { type: "button", class: "small", onclick: () => judge({ kind: "hypothesis", id: n.hypothesis_uid,
        title: `가설 판정: ${n.title}`, decisions: ["accept", "reject", "needs_more"], onDone: refresh }) }, "판정"),
      state ? h("button", { type: "button", class: "ghost small",
                            onclick: () => revoke("hypothesis", n.hypothesis_uid, state, refresh) }, "판정 철회") : null,
      h("button", { type: "button", class: "ghost small", onclick: () => newHypothesis(n.hypothesis_uid, refresh) },
        "하위 가설")),
    n.children.length ? h("ul", { class: "tree" }, n.children.map((c) => node(c, refresh))) : null);
}

function flatten(nodes, out = []) {
  for (const n of nodes) { out.push(n); flatten(n.children, out); }
  return out;
}

function ledger(roots) {
  const rows = flatten(roots);
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["가설", "작성", "AI 제안", "사람 판정", "근거", "반대", "판정 불가 검사", "확인 불가"].map((t) => h("th", {}, t)))),
    h("tbody", {}, rows.map((n) => h("tr", {},
      h("td", {}, n.title), h("td", {}, origin(n.origin)), h("td", {}, HYPOTHESIS[n.proposed_status] || n.proposed_status),
      h("td", {}, judgment(n.judgment)),
      h("td", {}, String(n.citations.filter((c) => c.stance === "supports").length)),
      h("td", {}, String(n.citations.filter((c) => c.stance === "refutes").length)),
      h("td", {}, String(n.expectations.filter((e) => e.latest && e.latest.result === "unverifiable").length)),
      h("td", {}, String(n.gaps.length)))))));
}

async function newHypothesis(parent, refresh) {
  if (!(await ensureUnlocked())) return;
  dialog(parent ? "하위 가설" : "새 가설", (body) => {
    const title = text("title", "", { required: true });
    const statement = area("statement", "", { required: true });
    body.append(field("제목", title), field("주장", statement));
    return () => ({ title: title.value, statement: statement.value });
  }, async (v) => {
    await api.post("/api/hypotheses", { ...v, parent_uid: parent || null });
    toast("가설을 적었습니다");
    refresh();
  });
}

export default async function render(root) {
  const data = await api.get("/api/reasoning/tree");
  const refresh = () => render(root);
  const body = view === "tree"
    ? (data.tree.length ? h("ul", { class: "tree" }, data.tree.map((n) => node(n, refresh)))
                        : h("p", { class: "empty" }, "아직 가설이 없습니다. AI가 MCP로 가설을 쓰거나 여기서 직접 적습니다."))
    : ledger(data.tree);
  clear(root,
    h("div", { class: "toolbar" },
      tabs([["tree", "추론 트리"], ["ledger", "근거 상태표"]], view, (id) => { view = id; refresh(); }),
      h("button", { type: "button", class: "ghost", onclick: () => newHypothesis(null, refresh) }, "새 가설")),
    h("p", { class: "meta" }, "AI의 제안 상태는 판정이 아닙니다. 판정은 사람이 잠금 해제 뒤 기록하고, 근거가 바뀌면 stale로 표시됩니다."),
    h("div", { class: "panel" }, body));
}
