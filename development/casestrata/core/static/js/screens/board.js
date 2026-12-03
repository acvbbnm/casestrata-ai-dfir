// 3. 수사 보드: the causal graph, pins and chains (adopt what the AI drafted), and the KISA report.
import * as api from "../api.js";
import { citeLink, ensureUnlocked, judge, revoke } from "../common.js";
import { CARD, layout } from "../board_layout.js";
import { CANDIDATE_KIND, GAP, REASON, STREAM_STATE, count as amount, countedKind } from "../labels.js";
import { area, badge, choice, clear, dialog, field, h, judgment, loading, origin, short, table, tabs, text, toast } from "../ui.js";

let tab = "graph";
const NS = "http://www.w3.org/2000/svg";
const BASIS = [["direct_reference", "직접 참조"], ["cross_artifact_corroboration", "아티팩트 간 교차 확인"],
               ["temporal_hypothesis", "시간 근접(가설)"]];

function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  for (const c of children) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

// The causal graph: the steps of each chain as cards in rows (board_layout.js), drawn at ``zoom`` of their own
// size. The size is the SVG's width and height, so the picture is as large as it says and its box scrolls: a
// viewBox alone shrank eleven steps into the width of the panel, with text of three pixels.
function graph(chains, onPick, zoom) {
  const box = layout(chains);
  const g = svg("svg", { class: "graph", role: "group", "aria-label": "인과 그래프. 단계는 Tab으로 옮겨 가며 Enter로 엽니다",
                         width: Math.ceil(box.width * zoom), height: Math.ceil(box.height * zoom),
                         viewBox: `0 0 ${box.width} ${box.height}` });
  const marker = svg("marker", { id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7,
                                 orient: "auto-start-reverse" }, svg("path", { d: "M0,0 L10,5 L0,10 z" }));
  g.append(svg("defs", {}, marker));
  for (const { chain, y, boxes, links } of box.chains) {
    g.append(svg("text", { x: CARD.left, y: y + 12, class: "chain-name" },
                 `${chain.name}${chain.judgment && !chain.judgment.stale ? " · 채택" : ""} · ${chain.steps.length}단계`));
    for (const l of links) g.append(svg("path", { d: l.d, "marker-end": "url(#arrow)", class: l.temporal ? "temporal" : "" }));
    for (const { step: s, x, y: top } of boxes) {
      const adopted = (s.judgment && !s.judgment.stale) || (chain.judgment && !chain.judgment.stale);
      const card = svg("g", { tabindex: 0, role: "button", "aria-label": `${s.position}. ${s.title}` },
        svg("title", {}, `${s.position}. ${s.title}`),
        svg("rect", { x, y: top, width: CARD.w, height: CARD.h, rx: 6, class: `box ${adopted ? "adopted" : "draft"}` }),
        svg("text", { x: x + 10, y: top + 24 }, short(`${s.position}. ${s.title}`, 24)),
        svg("text", { x: x + 10, y: top + 45, class: "sub" }, short(s.stage || s.cite, 30)));
      card.addEventListener("click", () => onPick(chain, s));
      card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(chain, s); } });
      g.append(card);
    }
  }
  return { el: g, box };
}

const ZOOMS = { min: 0.4, max: 2, step: 0.2 };
let graphZoom = 1;

// The graph in a box that scrolls, with its size in a person's hands: smaller, larger, its own size, or the
// whole of it in the width of the box.
export function graphView(chains, onPick) {
  const scroll = h("div", { class: "graph-scroll" });
  const shown = h("span", { class: "meta zoom-now", "aria-live": "polite" });
  let width = 1;
  const draw = () => {
    const made = graph(chains, onPick, graphZoom);
    width = made.box.width;
    scroll.replaceChildren(made.el);
    shown.textContent = `${Math.round(graphZoom * 100)}%`;
  };
  const to = (zoom) => { graphZoom = Math.min(ZOOMS.max, Math.max(ZOOMS.min, Math.round(zoom * 100) / 100)); draw(); };
  const tools = h("div", { class: "graph-tools" },
    h("button", { type: "button", class: "ghost small", "aria-label": "축소", onclick: () => to(graphZoom - ZOOMS.step) }, "−"),
    h("button", { type: "button", class: "ghost small", "aria-label": "확대", onclick: () => to(graphZoom + ZOOMS.step) }, "+"),
    h("button", { type: "button", class: "ghost small", onclick: () => to(1) }, "100%"),
    h("button", { type: "button", class: "ghost small", onclick: () => to((scroll.clientWidth - 4) / width) }, "전체 맞춤"),
    shown);
  draw();
  return h("div", { class: "graph-view" }, tools, scroll);
}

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

function inspector(chain, step, refresh) {
  return h("div", { class: "panel" }, h("h2", {}, step.title), h("p", {}, step.summary || ""),
    h("div", { class: "node-actions" }, origin(step.origin), judgment(step.judgment), badge(`rev ${step.rev}`), citeLink(step.cite)),
    h("div", { class: "node-actions" }, adoptButtons("chain_step", step.step_uid, step.judgment, refresh),
      h("button", { type: "button", class: "ghost small", onclick: () => edit("chain_step", step.step_uid,
        [["title", "제목"], ["stage", "단계"], ["technique", "ATT&CK 기법 ID(T1059.001, 비우면 없음)"], ["summary", "요약"]], step, refresh) }, "고치기"),
      h("button", { type: "button", class: "ghost small", onclick: () => form("추론 연결", [["target_kind", "종류",
        choice("target_kind", [["hypothesis", "가설"], ["expectation", "기대 증거"], ["decision", "판단"]])],
        ["target_id", "대상 ID"], ["note", "메모"]], "/api/board/refs", { step_uid: step.step_uid }, refresh) }, "추론 연결")),
    step.refs.length ? h("ul", {}, step.refs.map((r) => h("li", { class: "mono" }, `${r.target_kind} ${r.target_id}`))) : null);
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

async function graphTab(root, data, refresh) {
  const side = h("div", {}, h("div", { class: "panel" }, h("p", { class: "meta" }, "실선 테두리는 사람이 채택한 단계, 점선은 AI 초안입니다.")));
  const shown = shownChains(data.chains);
  clear(root, h("div", { class: "split" },
    h("div", { class: "panel" }, chainPicker(data.chains, pickedChain, (uid) => { pickedChain = uid; refresh(); }),
      data.chains.length ? graphView(shown, (c, s) => clear(side, inspector(c, s, refresh)))
                         : h("p", { class: "empty" }, "킬체인이 없습니다.")),
    side));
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
           { title: "인용", render: (s) => citeLink(s.cite) }, { title: "작성", render: (s) => origin(s.origin) },
           { title: "판정", render: (s) => judgment(s.judgment) },
           { title: "", render: (s) => adoptButtons("chain_step", s.step_uid, s.judgment, refresh) }], c.steps),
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
                     time_mismatch: "시각이 다름", checks_not_listed: "더 있음" };

// What a machine found of the citations in the report's text. Evidence strings go in as text.
function citationChecks(checks) {
  if (!checks || checks.length === 0) return h("p", { class: "empty" }, "어긋난 인용이 없습니다.");
  return table([{ title: "자리", render: (c) => (c.code === "checks_not_listed" ? "-" : `${c.section} ${c.line}행`) },
                { title: "종류", render: (c) => CHECK_TEXT[c.code] || c.code },
                { title: "본문", render: (c) => (c.code === "checks_not_listed" ? `그 밖에 ${c.count}건`
                                                 : (c.written || [c.cite || ""]).join(", ")) },
                { title: "증거", render: (c) => (c.evidence || []).join(", ") || "-" }], checks);
}

async function sealDialog(refresh) {
  if (!(await ensureUnlocked())) return;
  const seen = await api.get("/api/report/preview");
  dialog("보고서 봉인", (body) => {
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    body.append(
      h("p", {}, "지금의 수사 기록(채택한 점·연결·공격자·근거)과 보고서 뼈대를 스냅숏으로 저장하고 서명합니다. 그 뒤 채택이 바뀌면 이 봉인은 '근거 바뀜'이 됩니다."),
      seen.stale.length ? h("p", { class: "notice" }, `근거가 바뀐(stale) 판정 ${seen.stale.length}건이 있어 봉인할 수 없습니다. 먼저 다시 판정하세요.`) : null,
      (seen.citation_checks || []).length ? h("div", {},
        h("p", { class: "notice" }, `인용 점검 ${seen.citation_checks.length}건이 있습니다. 없는 증거를 인용한 줄이 있으면 봉인되지 않고, 나머지는 보고서의 "인용 점검" 절에 그대로 들어갑니다.`),
        citationChecks(seen.citation_checks.slice(0, 20))) : null,
      h("p", { class: "digest" }, `스냅숏 ${seen.snapshot_sha256}`), h("p", { class: "digest" }, `체인 머리 ${seen.chain_head.seq}:${seen.chain_head.mac}`),
      field("승인 암호구(다시 입력)", pass));
    return () => ({ passphrase: pass.value });
  }, async ({ passphrase }) => {
    const done = await api.post("/api/report/seal", { passphrase }, seen.view_digest);
    toast(`봉인했습니다: ${short(done.snapshot_sha256, 16)}`);
    refresh();
  }, { ok: "봉인" });
}

export default async function render(root) {
  const refresh = () => render(root);
  const head = h("div", {}, tabs([["graph", "인과 그래프"], ["edit", "핀 · 킬체인 편집"]], tab,
    (id) => { tab = id; refresh(); }));
  const body = h("div", {}, loading());
  clear(root, head, body);
  const data = await api.get("/api/board");
  if (tab === "graph") return graphTab(body, data, refresh);
  return editTab(body, data, refresh);
}
