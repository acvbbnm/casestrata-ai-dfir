// 보고서 (docs/design/PRODUCT_FLOW_AND_UI.md 2.C): the skeleton of the report, the AI's cross-review of the
// person's conclusions (apply or dismiss, many at a time), the seal, and the DOCX and CSV to finish elsewhere.
import * as api from "../api.js";
import { ensureUnlocked, judge } from "../common.js";
import { count } from "../labels.js";
import { act, badge, clear, dialog, h, short, toast } from "../ui.js";
import { reportTab } from "./board.js";

const KIND_TEXT = { missing_candidate: "빠진 후보", weak_link: "약한 연결", contradiction: "어긋나는 증거", other: "기타" };

async function handle(notes, decision, refresh) {
  if (!(await ensureUnlocked())) return;
  const uids = notes.map((n) => n.note_uid).sort();
  const target = uids.length === 1 ? uids[0] : null;
  const proposal = { notes: uids };
  // the target names the set the way the server does: one note by its ID, several by their hash
  const id = target || `rvn_set_${await hashOf(uids.join(" "))}`;
  const seen = await api.review("review_note", id, decision, proposal);
  const text = decision === "dismiss" ? `의견 ${uids.length}건 무시` : `의견 ${uids.length}건 반영`;
  dialog(text, (body) => {
    body.append(h("p", {}, decision === "dismiss"
      ? "무시한 의견은 지워지지 않고, 누가 언제 몇 건을 무시했는지가 승인 체인에 남습니다."
      : "반영으로 표시합니다. 의견이 가리키는 곳을 지도나 보고서에서 고치세요."),
      h("ul", {}, notes.slice(0, 8).map((n) => h("li", {}, `${KIND_TEXT[n.kind] || n.kind}: ${short(n.body, 80)}`))),
      notes.length > 8 ? h("p", { class: "meta" }, `외 ${notes.length - 8}건`) : null);
    return null;
  }, async () => {
    await api.approve(seen, { kind: "review_note", id, decision, proposal });
    toast(`${text}했습니다`);
    refresh();
  }, { ok: decision === "dismiss" ? "무시" : "반영" });
}

// Taking back how notes were handled revokes that one approval: every note it handled is open again,
// and the revoke stays in the chain with its reason.
function takeBack(handled, refresh) {
  return judge({ kind: "review_note", id: handled.target_id, title: "의견 처리 철회", decisions: ["revoke"],
                 proposal: { revokes: handled.approval_uid }, onDone: refresh,
                 notice: handled.batch > 1 ? `함께 처리한 의견 ${handled.batch}건이 모두 다시 열립니다.` : null });
}

async function hashOf(text) {
  const data = new TextEncoder().encode(text);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
}

export function notesPanel(notes, refresh) {
  const open = notes.filter((n) => !n.handled);
  const picked = new Set();
  // nothing picked, nothing to apply: the button is off until a note is picked (an empty request was refused
  // by the server with an error the person could do nothing with)
  const apply = h("button", { type: "button", class: "small", disabled: true, onclick: act(() => {
    if (!picked.size) { toast("반영할 의견을 먼저 고르세요"); return null; }
    return handle([...picked], "apply", refresh);
  }) }, "고른 의견 반영");
  const pick = (note, on) => {
    if (on) picked.add(note); else picked.delete(note);
    apply.disabled = picked.size === 0;
  };
  const rows = notes.map((n) => {
    const box = n.handled ? null : h("input", { type: "checkbox", "aria-label": "고르기",
                                                onchange: (e) => pick(n, e.target.checked) });
    return h("li", { class: n.handled ? "done" : "" }, box, " ", badge(KIND_TEXT[n.kind] || n.kind, n.kind === "contradiction" ? "warn" : ""),
      " ", n.body, n.target_ref ? h("span", { class: "meta mono" }, ` · ${short(n.target_ref, 40)}`) : null,
      n.handled ? badge(n.handled.decision === "dismiss" ? `무시${n.handled.batch > 1 ? `(${n.handled.batch}건 함께)` : ""}` : "반영",
                        n.handled.decision === "dismiss" ? "" : "ok") : null,
      n.handled ? h("button", { type: "button", class: "ghost small",
        onclick: act(() => takeBack(n.handled, refresh)) }, n.handled.batch > 1 ? `처리 철회(${n.handled.batch}건)` : "처리 철회") : null);
  });
  return h("div", { class: "panel" },
    h("h2", {}, `AI 교차 검토 의견 ${open.length} / ${notes.length}`),
    notes.length ? h("ul", { class: "review-notes" }, rows) : h("p", { class: "empty" },
      "아직 의견이 없습니다. AI 채팅 창에서 \"내 결론을 검토해 줘\"라고 하면 여기 쌓입니다."),
    open.length ? h("div", { class: "node-actions" }, apply,
      h("button", { type: "button", class: "ghost small", onclick: act(() => handle(picked.size ? [...picked] : open, "dismiss", refresh)) },
        "고른 의견 무시(고르지 않으면 남은 전부)")) : null);
}

// What is left before the case is closed, in four numbers: the hypotheses a person judged (accepted or
// rejected, on evidence that has not changed since), the kill chain steps adopted (the flow's state: by the
// board's rule, a step or its chain adopted on evidence that has not changed since), the candidates a person
// handled, and the AI's review notes handled. ``done`` of ``total`` each; the first three open their screen.
export function checklist({ tree = [], steps = [], states = {}, notes = [] }) {
  const all = [];
  const walk = (nodes) => { for (const n of nodes) { all.push(n); walk(n.children || []); } };
  walk(tree);
  const judged = all.filter((n) => n.judgment && !n.judgment.stale && ["accept", "reject"].includes(n.judgment.decision)).length;
  const every = Object.values(states).reduce((sum, n) => sum + Number(n || 0), 0);
  return [
    { title: "가설 판정", done: judged, total: all.length, href: "#reasoning", needed: true },
    { title: "킬체인 채택", done: steps.filter((s) => s.state === "adopted").length, total: steps.length, href: "#flow", needed: true },
    { title: "남은 후보 처리", done: Number(states.handled || 0), total: every, href: "#candidates", needed: false },
    { title: "교차 검토", done: notes.filter((n) => n.handled).length, total: notes.length, needed: false },
  ];
}

// Nothing is left: every number is whole, and there is a hypothesis and a kill chain at all (a case with no
// candidate and no review note has none left; a case with nothing judged is not done).
export const ready = (cells) => cells.every((c) => c.done === c.total && (c.total > 0 || !c.needed));

function checkStrip(cells, toNotes) {
  return h("div", { class: "strip checklist" }, cells.map((c) => {
    const left = c.total - c.done;
    const tone = c.total === 0 ? "" : left === 0 ? " done" : " todo";
    const inside = [h("span", { class: "meta" }, c.title), h("strong", {}, `${count(c.done)} / ${count(c.total)}`),
                    h("span", { class: "check-state" }, c.total === 0 ? "없음" : left === 0 ? "완료" : `남음 ${count(left)}`)];
    return c.href ? h("a", { class: `check-cell${tone}`, href: c.href }, inside)
                  : h("button", { type: "button", class: `check-cell${tone}`, onclick: toNotes }, inside);
  }));
}

export default async function render(root) {
  const refresh = () => render(root);
  const [reviewed, reasoning, flow, candidates] = await Promise.all([api.get("/api/review_notes"), api.get("/api/reasoning/tree"),
    api.get("/api/flow"), api.get("/api/candidates", { limit: 1 })]);
  const notes = reviewed.notes;
  const cells = checklist({ tree: reasoning.tree, steps: flow.steps, states: candidates.counts_by_state || {}, notes });
  const body = h("div", {});
  const review = notesPanel(notes, refresh);
  // the page is prose to be read: it keeps a width of its own on a wide screen
  clear(root, h("div", { class: "read-width" },
    checkStrip(cells, () => review.scrollIntoView({ behavior: "smooth", block: "start" })), review, body));
  await reportTab(body, refresh, { ready: ready(cells) });
}
