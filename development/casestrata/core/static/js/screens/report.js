// 보고서 (docs/design/PRODUCT_FLOW_AND_UI.md 2.C): the skeleton of the report, the AI's cross-review of the
// person's conclusions (apply or dismiss, many at a time), the seal, and the DOCX and CSV to finish elsewhere.
import * as api from "../api.js";
import { ensureUnlocked, judge } from "../common.js";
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

function notesPanel(notes, refresh) {
  const open = notes.filter((n) => !n.handled);
  const picked = new Set();
  const rows = notes.map((n) => {
    const box = n.handled ? null : h("input", { type: "checkbox", "aria-label": "고르기",
                                                onchange: (e) => { if (e.target.checked) picked.add(n); else picked.delete(n); } });
    return h("li", { class: n.handled ? "done" : "" }, box, " ", badge(KIND_TEXT[n.kind] || n.kind, n.kind === "contradiction" ? "warn" : ""),
      " ", n.body, n.target_ref ? h("span", { class: "meta mono" }, ` · ${short(n.target_ref, 40)}`) : null,
      n.handled ? badge(n.handled.decision === "dismiss" ? `무시${n.handled.batch > 1 ? `(${n.handled.batch}건 함께)` : ""}` : "반영",
                        n.handled.decision === "dismiss" ? "" : "ok") : null,
      n.handled ? h("button", { type: "button", class: "ghost small",
        onclick: act(() => takeBack(n.handled, refresh)) }, n.handled.batch > 1 ? `처리 철회(${n.handled.batch}건)` : "처리 철회") : null);
  });
  return h("div", { class: "panel" },
    h("h2", {}, `AI 교차 검토 의견 ${open.length} / ${notes.length}`),
    h("p", { class: "meta" }, "분석가의 결론을 AI가 검토한 의견입니다. 타당하면 반영하고, 보고서에 필요한 만큼 완결됐다면 나머지는 무시해도 됩니다."),
    notes.length ? h("ul", { class: "review-notes" }, rows) : h("p", { class: "empty" },
      "아직 의견이 없습니다. Claude 창에서 \"내 결론을 검토해 줘\"라고 하면 여기 쌓입니다."),
    open.length ? h("div", { class: "node-actions" },
      h("button", { type: "button", class: "small", onclick: act(() => handle([...picked], "apply", refresh)) }, "고른 의견 반영"),
      h("button", { type: "button", class: "ghost small", onclick: act(() => handle(picked.size ? [...picked] : open, "dismiss", refresh)) },
        "고른 의견 무시(고르지 않으면 남은 전부)")) : null);
}

export default async function render(root) {
  const refresh = () => render(root);
  const notes = (await api.get("/api/review_notes")).notes;
  const body = h("div", {});
  clear(root, notesPanel(notes, refresh), body);
  await reportTab(body, refresh);
}
