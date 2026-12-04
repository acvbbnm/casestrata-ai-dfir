// 핀 · 킬체인 편집 (a tab of 공격 흐름, flow.js; the screen 수사 보드 before 2026-12-03): pins, chains, their
// steps and links a person writes or adopts, and the KISA report's sections (report.js). The causal graph the
// screen had drew again what 공격 흐름 draws, and went with the screen.
import * as api from "../api.js";
import { citeLink, ensureUnlocked, judge, revoke } from "../common.js";
import { CANDIDATE_KIND, GAP, REASON, STREAM_STATE, count as amount, countedKind } from "../labels.js";
import { area, badge, choice, clear, dialog, failure, field, h, judgment, loading, origin, short, table, text, toast } from "../ui.js";

const BASIS = [["direct_reference", "직접 참조"], ["cross_artifact_corroboration", "아티팩트 간 교차 확인"],
               ["temporal_hypothesis", "시간 근접(가설)"]];

function adoptButtons(kind, id, state, refresh) {
  return [h("button", { type: "button", class: "small", onclick: () => judge({ kind, id, title: "채택",
            decisions: ["adopt"], onDone: refresh }) }, "채택"),
          state ? h("button", { type: "button", class: "ghost small", onclick: () => revoke(kind, id, state, refresh) },
                    "채택 철회") : null];
}

async function form(title, fields, path, extra, refresh) {
  if (!(await ensureUnlocked())) return;
  dialog(title, (body) => {
    const inputs = fields.map(([name, label, make]) => [name, make || text(name)]);
    fields.forEach(([, label], i) => body.append(field(label, inputs[i][1])));
    return () => Object.fromEntries(inputs.map(([n, el]) => [n, el.value || null]));
  }, async (values) => {
    await api.post(path, { ...extra, ...values });
    toast("저장했습니다");
    refresh();
  });
}

async function edit(kind, uid, fields, current, refresh) {
  if (!(await ensureUnlocked())) return;
  dialog("고치기", (body) => {
    const inputs = fields.map(([name, label]) => [name, name === "note" || name === "summary" || name === "description" ||
      name === "rationale" ? area(name, current[name] || "") : text(name, current[name] || "")]);
    fields.forEach(([, label], i) => body.append(field(label, inputs[i][1])));
    body.append(h("p", { class: "meta" }, "고치면 rev가 올라가고, 이 항목의 기존 채택은 근거가 바뀐 것(stale)이 됩니다."));
    return () => Object.fromEntries(inputs.map(([n, el]) => [n, el.value || null]));
  }, async (values) => {
    await api.put("/api/board/edit", { kind, uid, fields: values });
    toast("고쳤습니다");
    refresh();
  });
}

// What a step's row offers besides its adoption: its words fixed, and a tie to the reasoning (it was the side
// panel of the causal graph).
function stepButtons(step, refresh) {
  return [adoptButtons("chain_step", step.step_uid, step.judgment, refresh),
    h("button", { type: "button", class: "ghost small", onclick: () => edit("chain_step", step.step_uid,
      [["title", "제목"], ["stage", "단계"], ["technique", "ATT&CK 기법 ID(T1059.001, 비우면 없음)"], ["summary", "요약"]], step, refresh) }, "고치기"),
    h("button", { type: "button", class: "ghost small", onclick: () => form("추론 연결", [["target_kind", "종류",
      choice("target_kind", [["hypothesis", "가설"], ["expectation", "기대 증거"], ["decision", "판단"]])],
      ["target_id", "대상 ID"], ["note", "메모"]], "/api/board/refs", { step_uid: step.step_uid }, refresh) }, "추론 연결")];
}

// Which chain the board shows: one of them, or all (null). A case with several chains (a cloud case had one a
// stretch of activity) drew them all one under another, and the one a person was reading scrolled away.
let pickedChain = null;

// The choice of a chain, as buttons: "전체 N" and one a chain. Nothing where there is one chain or none.
export function chainPicker(chains, picked, onPick) {
  if (!chains || chains.length < 2) return null;
  const button = (label, uid) => h("button", { type: "button", class: `ghost small${picked === uid ? " on" : ""}`,
    "aria-pressed": String(picked === uid), onclick: () => onPick(uid) }, label);
  return h("div", { class: "toolbar chain-pick", role: "group", "aria-label": "볼 킬체인" },
    button(`전체 ${chains.length}`, null), chains.map((c) => button(c.name, c.chain_uid)));
}

// The chains the choice leaves. A chain that is gone (deleted, another case) is no choice: all are shown.
function shownChains(chains) {
  if (pickedChain !== null && !chains.some((c) => c.chain_uid === pickedChain)) pickedChain = null;
  return pickedChain === null ? chains : chains.filter((c) => c.chain_uid === pickedChain);
}

function editTab(root, data, refresh) {
  const chains = shownChains(data.chains).map((c) => h("div", { class: "panel" },
    h("div", { class: "node-head" }, h("h2", {}, c.name), origin(c.origin), judgment(c.judgment), badge(`rev ${c.rev}`)),
    c.description ? h("p", {}, c.description) : null,
    h("div", { class: "node-actions" }, adoptButtons("chain", c.chain_uid, c.judgment, refresh),
      h("button", { type: "button", class: "ghost small", onclick: () => edit("chain", c.chain_uid,
        [["name", "이름"], ["description", "설명"]], c, refresh) }, "고치기"),
      h("button", { type: "button", class: "ghost small", onclick: () => form("단계 추가", [["cite", "인용 키(ev:/fs:)"],
        ["title", "제목"], ["stage", "단계(ATT&CK 전술 등)"], ["technique", "ATT&CK 기법 ID(선택, T1059.001)"],
        ["summary", "요약", area("summary")]], "/api/board/steps",
        { chain_uid: c.chain_uid }, refresh) }, "단계 추가"),
      h("button", { type: "button", class: "ghost small", onclick: () => form("인과 연결", [
        ["from_step", "앞 단계", choice("from_step", c.steps.map((s) => [s.step_uid, `${s.position}. ${s.title}`]))],
        ["to_step", "뒤 단계", choice("to_step", c.steps.map((s) => [s.step_uid, `${s.position}. ${s.title}`]))],
        ["basis", "근거 등급", choice("basis", BASIS)], ["rationale", "이유", area("rationale")]], "/api/board/links",
        { chain_uid: c.chain_uid }, refresh) }, "인과 연결")),
    table([{ title: "#", key: "position" }, { title: "단계", render: (s) => s.title }, { title: "전술", key: "stage" },
           { title: "기법", render: (s) => (s.technique ? h("span", { class: "mono" }, s.technique) : "") },
           { title: "인용", render: (s) => citeLink(s.cite) }, { title: "작성", render: (s) => origin(s.origin) },
           { title: "판정", render: (s) => judgment(s.judgment) },
           { title: "추론 연결", render: (s) => ((s.refs || []).length
             ? h("ul", { class: "step-refs" }, s.refs.map((r) => h("li", { class: "mono" }, `${r.target_kind} ${r.target_id}`)))
             : "") },
           { title: "", render: (s) => stepButtons(s, refresh) }], c.steps),
    c.links.length ? table([{ title: "연결", render: (l) => `${short(l.from_step, 12)} → ${short(l.to_step, 12)}` },
                            { title: "근거 등급", key: "basis" }, { title: "이유", key: "rationale" },
                            { title: "판정", render: (l) => judgment(l.judgment) },
                            { title: "", render: (l) => adoptButtons("chain_link", l.link_uid, l.judgment, refresh) }],
                           c.links) : null));
  clear(root,
    h("div", { class: "toolbar" },
      h("button", { type: "button", onclick: () => form("새 킬체인", [["name", "이름"], ["description", "설명", area("description")]],
        "/api/board/chains", {}, refresh) }, "새 킬체인"),
      h("button", { type: "button", class: "ghost", onclick: async () => api.save(await api.get("/api/export/stix")) },
        "STIX 반출(사람이 표시한 IOC)")),
    h("div", { class: "panel" }, h("h2", {}, `핀 ${data.pins.length}`),
      table([{ title: "제목", key: "title" }, { title: "태그", key: "tag" }, { title: "인용", render: (p) => citeLink(p.cite) },
             { title: "작성", render: (p) => origin(p.origin) }, { title: "판정", render: (p) => judgment(p.judgment) },
             { title: "", render: (p) => [adoptButtons("pin", p.pin_uid, p.judgment, refresh),
                 h("button", { type: "button", class: "ghost small", onclick: () => edit("pin", p.pin_uid,
                   [["title", "제목"], ["tag", "태그"], ["note", "메모"]], p, refresh) }, "고치기")] }],
            data.pins, { empty: "핀이 없습니다. 타임라인이나 검색에서 증거를 열어 고정합니다." })),
    h("div", { class: "panel" }, h("h2", {}, `메모 · 태그 · IOC ${data.annotations.length}`),
      table([{ title: "종류", key: "kind" }, { title: "내용", render: (a) => a.comment || a.tag || `${a.ioc_type} ${a.ioc_value}` },
             { title: "인용", render: (a) => citeLink(a.cite) }, { title: "작성", render: (a) => origin(a.origin) },
             { title: "판정", render: (a) => judgment(a.judgment) },
             { title: "", render: (a) => adoptButtons("annotation", a.annotation_uid, a.judgment, refresh) }],
            data.annotations)),
    chainPicker(data.chains, pickedChain, (uid) => { pickedChain = uid; refresh(); }),
    chains);
}

// ``ready``: nothing is left of the report's checklist (report.js). Sealing, and the DOCX of the last seal,
// are the buttons that stand out only then; while things are left they are there but not what is pressed first.
export async function reportTab(root, refresh, { ready = true } = {}) {
  const data = await api.get("/api/report");
  const sealed = (data.snapshots || []).slice(-1)[0];   // the snapshots come oldest first
  const locked = data.locked;
  const sections = data.sections.filter((s) => !s.locked).map((s) => {
    const body = area("body", s.active ? s.active.body : "", { placeholder: s.placeholder || "" });
    return h("div", { class: "panel" },
      h("div", { class: "node-head" }, h("h2", {}, s.title), s.active ? origin(s.active.origin) : badge("비어 있음"),
        s.active ? badge(`버전 ${s.active.version} / ${s.active.versions}`) : null),
      s.description ? h("p", { class: "meta" }, s.description) : null,
      s.pending_ai ? h("p", { class: "notice" }, `사람이 저장한 판 뒤에 AI 초안(버전 ${s.pending_ai.version})이 있습니다. 보고서에는 사람의 판이 들어갑니다. `,
        h("button", { type: "button", class: "ghost small", onclick: () => { body.value = s.pending_ai.body; } }, "AI 초안 불러오기")) : null,
      body,
      h("div", { class: "node-actions" }, h("button", { type: "button", class: "small", onclick: async () => {
        if (!(await ensureUnlocked())) return;
        const saved = await api.post("/api/report/section", { section_id: s.id, body: body.value });
        const found = (saved.citation_checks || []).length;
        toast(found ? `새 버전으로 저장했습니다. 인용 점검 ${found}건을 아래에서 확인하세요.` : "새 버전으로 저장했습니다");
        refresh();
      } }, "저장(새 버전)")));
  });
  // The section comes as counts and twenty rows of each part (a real case had 11,226 candidates here, and a
  // list item for each did not scroll): the whole is the ledger, a file to save.
  const PARTS = [["log_gaps", "로그 공백", (g) => `${g.unit} ${GAP[g.kind] || g.kind}`],
                 ["written_gaps", "확인 불가", (g) => `(${REASON[g.reason] || g.reason}) ${g.description}`],
                 ["unverifiable_checks", "판정 불가 검사", (c) => c.description],
                 ["unhandled_candidates", "미처리 후보", (c) => `${CANDIDATE_KIND[c.kind] || c.kind} ${short(c.target, 50)}`],
                 ["incomplete_sources", "미완 출처", (c) => `${short(c.lineage, 70)} (${STREAM_STATE[c.state] || c.state})`]];
  const totals = locked.totals || Object.fromEntries(PARTS.map(([key]) => [key, (locked[key] || []).length]));
  const count = PARTS.reduce((sum, [key]) => sum + (totals[key] || 0), 0);
  const counts = PARTS.flatMap(([key, name]) => ((locked.by || {})[key] || []).map(([kind, n]) => ({ name, kind, n })));
  const listed = PARTS.flatMap(([key, name, say]) => {
    const rows = locked[key] || [];
    const more = (totals[key] || 0) - rows.length;
    return [...rows.map((row) => h("li", {}, `${name} ${say(row)}`)),
            more > 0 ? h("li", { class: "meta" }, `${name}: 그 밖에 ${amount(more)}건은 원장 CSV에 있습니다`) : null];
  });
  clear(root,
    h("div", { class: "toolbar" },
      h("button", { type: "button", class: ready ? "" : "ghost", onclick: () => sealDialog(refresh) }, "보고서 봉인"),
      sealed ? h("a", { class: `button${ready ? "" : " ghost"}`, href: `/api/report/snapshot/${sealed.sha256}?format=docx` },
        "최근 봉인본 DOCX") : null,
      h("button", { type: "button", class: "ghost", onclick: async () => {
        if (!(await ensureUnlocked())) return;
        api.save(await api.post("/api/export/impact", { format: "csv" }));
      } }, "영향 범위 목록 CSV"),
      h("button", { type: "button", class: "ghost", onclick: async () => {
        if (!(await ensureUnlocked())) return;
        api.save(await api.post("/api/export/impact", { format: "json" }));
      } }, "JSON")),
    sections,
    h("div", { class: "panel" }, h("h2", {}, `확인 불가 · 미처리 후보 (자동 고정, ${amount(count)}건)`),
      h("p", { class: "meta" }, "이 절은 누구도 쓰지 못하고, 봉인할 때 그 시점의 전체가 들어갑니다. 화면과 보고서에는 유형별 건수와 구분마다 고른 20건을 싣고, 전체는 원장 CSV로 받습니다. ",
        count ? h("a", { href: "/api/report/ledger.csv" }, "지금의 전체 원장 CSV") : null),
      counts.length ? table([{ title: "구분", key: "name" }, { title: "유형·사유", render: (c) => countedKind(c.kind) },
                             { title: "건수", render: (c) => amount(c.n) }], counts) : null,
      h("ul", {}, listed)),
    h("div", { class: "panel" }, h("h2", {}, `인용 점검 (기계 대조, ${(data.citation_checks || []).length}건)`),
      h("p", { class: "meta" }, "본문의 인용 키 옆에 적은 호스트, 주소, UTC 시각이 인용한 증거와 다르면 여기에 나옵니다. 맞게 쓴 문장도 나올 수 있으니 한 줄씩 보고 판단합니다. 봉인하면 이 목록이 보고서에 들어갑니다."),
      citationChecks(data.citation_checks)),
    h("div", { class: "panel" }, h("h2", {}, "봉인본"),
      table([{ title: "SHA-256", render: (s) => h("span", { class: "mono" }, short(s.sha256, 24)) },
             { title: "generation", key: "generation" }, { title: "봉인", key: "created_at" },
             { title: "", render: (s) => [h("a", { href: `/api/report/snapshot/${s.sha256}?format=html`, target: "_blank",
                                                  rel: "noopener" }, "HTML(인쇄·PDF)"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=md` }, "Markdown"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=docx` }, "DOCX(뼈대)"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=timeline.csv` }, "타임라인 CSV"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=ioc.csv` }, "IOC CSV"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=impact.csv` }, "영향 범위 CSV"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=ledger.csv` }, "미처리 원장 CSV")] }],
            data.snapshots, { empty: "아직 봉인한 보고서가 없습니다." })));
}

const CHECK_TEXT = { cite_not_found: "없는 증거를 인용", host_mismatch: "호스트가 다름", ip_mismatch: "주소가 다름",
                     time_mismatch: "시각이 다름", polarity_mismatch: "성공·실패가 다름", checks_not_listed: "더 있음" };

// What a machine found of the citations in the report's text. Evidence strings go in as text.
function citationChecks(checks) {
  if (!checks || checks.length === 0) return h("p", { class: "empty" }, "어긋난 인용이 없습니다.");
  return table([{ title: "자리", render: (c) => (c.code === "checks_not_listed" ? "-" : `${c.section} ${c.line}행`) },
                { title: "종류", render: (c) => CHECK_TEXT[c.code] || c.code },
                { title: "본문", render: (c) => (c.code === "checks_not_listed" ? `그 밖에 ${c.count}건`
                                                 : (c.written || [c.cite || ""]).join(", ")) },
                { title: "증거", render: (c) => (c.evidence || []).join(", ") || "-" }], checks);
}

const GAP_TEXT = { cover_auto: "표지가 사건 기록으로만 채워짐(기관명·신고자·연락처·인지 일시·사고 유형 확인 필요)",
                  cover_to_confirm: "직접 쓴 표지에 '(확인 필요)'가 남음",
                  negative_claim_without_check: "흔적 없음을 말하는 절에 부재 판정 근거가 없음",
                  sample_export_reconcile: "복구에 실패한 표본 반출의 인계 재조정이 기록되지 않음" };

// The mismatches of the citations (patch 9-3) seal only when a person lets each stand with a reason: a row of each
// with its reason, sent with the preview (the reasons are in the body, so in its hash) and with the seal.
export function ackRows(unacked) {
  const rows = unacked.filter((c) => c.code !== "checks_not_listed").map((c) => ({
    check: c, reason: text(`ack_${c.section}_${c.line}_${c.code}`, "", { placeholder: "그대로 두는 사유(4자 이상)" }) }));
  const more = unacked.find((c) => c.code === "checks_not_listed");
  const view = h("div", {},
    h("p", { class: "notice" }, `성공·실패, 호스트, 주소, 시각이 증거와 다른 인용 ${rows.length}건은 본문을 고치거나 사유를 적어야 봉인됩니다. 사유는 보고서의 "인용 불일치 검토자 확인" 절에 남습니다.`),
    more ? h("p", { class: "notice" }, `목록 밖의 불일치 ${more.count}건이 더 있어 봉인할 수 없습니다. 본문을 먼저 고치세요.`) : null,
    table([{ title: "자리", render: (r) => `${r.check.section} ${r.check.line}행` },
           { title: "종류", render: (r) => CHECK_TEXT[r.check.code] || r.check.code },
           { title: "본문 / 증거", render: (r) => `${(r.check.written || []).join(", ")} / ${(r.check.evidence || []).join(", ")}` },
           { title: "사유", render: (r) => r.reason }], rows));
  const acks = () => rows.filter((r) => r.reason.value.trim()).map((r) => ({
    section: r.check.section, line: r.check.line, code: r.check.code, reason: r.reason.value.trim() }));
  return { view: rows.length || more ? view : null, acks };
}

async function sealDialog(refresh) {
  if (!(await ensureUnlocked())) return;
  const seen = await api.get("/api/report/preview");
  dialog("보고서 봉인", (body) => {
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    const acked = ackRows(seen.unacked || []);
    const submission = h("input", { type: "checkbox", name: "submission" });
    const gaps = seen.submission_gaps || [];
    body.append(
      h("p", {}, "지금의 수사 기록(채택한 점·연결·공격자·근거)과 보고서 뼈대를 스냅숏으로 저장하고 서명합니다. 그 뒤 채택이 바뀌면 이 봉인은 '근거 바뀜'이 됩니다."),
      seen.stale.length ? h("p", { class: "notice" }, `근거가 바뀐(stale) 판정 ${seen.stale.length}건이 있어 봉인할 수 없습니다. 먼저 다시 판정하세요.`) : null,
      (seen.citation_checks || []).length ? h("div", {},
        h("p", { class: "notice" }, `인용 점검 ${seen.citation_checks.length}건이 있습니다. 없는 증거를 인용한 줄이 있으면 봉인되지 않고, 나머지는 보고서의 "인용 점검" 절에 그대로 들어갑니다.`),
        citationChecks(seen.citation_checks.slice(0, 20))) : null,
      acked.view,
      h("label", {}, submission, " 제출용 봉인(표지와 점검 항목이 모두 확인돼야 봉인됩니다)"),
      gaps.length ? h("ul", { class: "notice" }, gaps.map((g) => h("li", {}, GAP_TEXT[g.what] || g.what))) : null,
      h("p", { class: "digest" }, `스냅숏 ${seen.snapshot_sha256}`), h("p", { class: "digest" }, `체인 머리 ${seen.chain_head.seq}:${seen.chain_head.mac}`),
      field("승인 암호구(다시 입력)", pass));
    return () => ({ passphrase: pass.value, acks: acked.acks(), submission: submission.checked });
  }, async ({ passphrase, acks, submission }) => {
    // the reasons change the body, so its digest: the preview is asked again with them before the seal
    const now = acks.length ? await api.get("/api/report/preview", { ack_checks: JSON.stringify(acks) }) : seen;
    const done = await api.post("/api/report/seal", { passphrase, ack_checks: acks, submission }, now.view_digest);
    toast(`봉인했습니다: ${short(done.snapshot_sha256, 16)}. 봉인 영수증(/api/report/receipt)은 사건 폴더 밖에 보관하세요`);
    refresh();
  }, { ok: "봉인" });
}

// The tab of 공격 흐름 that edits by hand, drawn into ``root`` (flow.js)
export async function editPanel(root) {
  const refresh = () => { editPanel(root).catch(failure); };
  clear(root, loading());
  const data = await api.get("/api/board");
  return editTab(root, data, refresh);
}
