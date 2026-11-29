// 3. 수사 보드: the causal graph, pins and chains (adopt what the AI drafted), and the KISA report.
import * as api from "../api.js";
import { citeLink, ensureUnlocked, judge, revoke } from "../common.js";
import { area, badge, choice, clear, dialog, field, h, judgment, origin, short, table, tabs, text, toast } from "../ui.js";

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

function graph(chains, onPick) {
  const W = 220, H = 64, GX = 60, GY = 40;
  const g = svg("svg", { class: "graph", role: "img", "aria-label": "인과 그래프" });
  let y = 20, width = 600;
  const marker = svg("marker", { id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7,
                                 orient: "auto-start-reverse" }, svg("path", { d: "M0,0 L10,5 L0,10 z" }));
  g.append(svg("defs", {}, marker));
  for (const chain of chains) {
    g.append(svg("text", { x: 16, y: y + 12 }, `${chain.name}${chain.judgment && !chain.judgment.stale ? " · 채택" : ""}`));
    y += 22;
    const pos = {};
    chain.steps.forEach((s, i) => {
      const x = 16 + i * (W + GX);
      pos[s.step_uid] = { x, y };
      const adopted = (s.judgment && !s.judgment.stale) || (chain.judgment && !chain.judgment.stale);
      const box = svg("g", { tabindex: 0, role: "button" },
        svg("rect", { x, y, width: W, height: H, rx: 6, class: `box ${adopted ? "adopted" : "draft"}` }),
        svg("text", { x: x + 10, y: y + 22 }, short(`${s.position}. ${s.title}`, 28)),
        svg("text", { x: x + 10, y: y + 42, class: "sub" }, short(s.stage || s.cite, 32)));
      box.addEventListener("click", () => onPick(chain, s));
      g.append(box);
      width = Math.max(width, x + W + 20);
    });
    for (const l of chain.links) {
      const a = pos[l.from_step], b = pos[l.to_step];
      if (!a || !b) continue;
      const d = a.x === b.x ? `M${a.x + W / 2},${a.y + H} v${GY}` :
        `M${a.x + W},${a.y + H / 2} C${a.x + W + GX / 2},${a.y + H / 2} ${b.x - GX / 2},${b.y + H / 2} ${b.x},${b.y + H / 2}`;
      g.append(svg("path", { d, "marker-end": "url(#arrow)", class: l.basis === "temporal_hypothesis" ? "temporal" : "" }));
    }
    y += H + GY;
  }
  g.setAttribute("viewBox", `0 0 ${width} ${Math.max(y, 120)}`);
  return g;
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

async function graphTab(root, data, refresh) {
  const side = h("div", {}, h("div", { class: "panel" }, h("p", { class: "meta" }, "단계를 누르면 상세가 보입니다. 실선 테두리는 사람이 채택한 단계, 점선은 AI 초안입니다.")));
  clear(root, h("div", { class: "split" },
    h("div", { class: "panel" }, data.chains.length ? graph(data.chains, (c, s) => clear(side, inspector(c, s, refresh)))
                                                     : h("p", { class: "empty" }, "킬체인이 없습니다.")),
    side));
}

function editTab(root, data, refresh) {
  const chains = data.chains.map((c) => h("div", { class: "panel" },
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
    chains);
}

export async function reportTab(root, refresh) {
  const data = await api.get("/api/report");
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
        await api.post("/api/report/section", { section_id: s.id, body: body.value });
        toast("새 버전으로 저장했습니다");
        refresh();
      } }, "저장(새 버전)")));
  });
  const count = locked.log_gaps.length + locked.written_gaps.length + locked.unverifiable_checks.length +
    locked.unhandled_candidates.length + locked.incomplete_sources.length;
  clear(root,
    h("div", { class: "toolbar" },
      h("button", { type: "button", onclick: () => sealDialog(refresh) }, "보고서 봉인"),
      h("button", { type: "button", class: "ghost", onclick: async () => {
        if (!(await ensureUnlocked())) return;
        api.save(await api.post("/api/export/impact", { format: "csv" }));
      } }, "영향 범위 목록 CSV"),
      h("button", { type: "button", class: "ghost", onclick: async () => {
        if (!(await ensureUnlocked())) return;
        api.save(await api.post("/api/export/impact", { format: "json" }));
      } }, "JSON")),
    sections,
    h("div", { class: "panel" }, h("h2", {}, `확인 불가 · 미처리 후보 (자동 고정, ${count}건)`),
      h("p", { class: "meta" }, "이 절은 누구도 쓰지 못하고, 봉인할 때 그 시점의 집계가 들어갑니다."),
      h("ul", {}, locked.log_gaps.map((g) => h("li", {}, `로그 공백 ${g.unit} ${g.kind}`)),
        locked.written_gaps.map((g) => h("li", {}, `확인 불가(${g.reason}) ${g.description}`)),
        locked.unverifiable_checks.map((c) => h("li", {}, `판정 불가 검사 ${c.description}`)),
        locked.unhandled_candidates.map((c) => h("li", {}, `미처리 후보 ${c.kind} ${short(c.target, 50)}`)),
        locked.incomplete_sources.map((c) => h("li", {}, `미완 출처 ${short(c.lineage, 70)} (${c.state})`)))),
    h("div", { class: "panel" }, h("h2", {}, "봉인본"),
      table([{ title: "SHA-256", render: (s) => h("span", { class: "mono" }, short(s.sha256, 24)) },
             { title: "generation", key: "generation" }, { title: "봉인", key: "created_at" },
             { title: "", render: (s) => [h("a", { href: `/api/report/snapshot/${s.sha256}?format=html`, target: "_blank",
                                                  rel: "noopener" }, "HTML(인쇄·PDF)"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=md` }, "Markdown"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=docx` }, "DOCX(뼈대)"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=timeline.csv` }, "타임라인 CSV"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=ioc.csv` }, "IOC CSV"), " ",
                                          h("a", { href: `/api/report/snapshot/${s.sha256}?format=impact.csv` }, "영향 범위 CSV")] }],
            data.snapshots, { empty: "아직 봉인한 보고서가 없습니다." })));
}

async function sealDialog(refresh) {
  if (!(await ensureUnlocked())) return;
  const seen = await api.get("/api/report/preview");
  dialog("보고서 봉인", (body) => {
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    body.append(
      h("p", {}, "지금의 수사 기록(채택한 점·연결·공격자·근거)과 보고서 뼈대를 스냅숏으로 저장하고 서명합니다. 그 뒤 채택이 바뀌면 이 봉인은 '근거 바뀜'이 됩니다."),
      seen.stale.length ? h("p", { class: "notice" }, `근거가 바뀐(stale) 판정 ${seen.stale.length}건이 있어 봉인할 수 없습니다. 먼저 다시 판정하세요.`) : null,
      h("p", { class: "digest" }, `스냅숏 ${seen.snapshot_sha256}`), h("p", { class: "digest" }, `체인 머리 ${seen.body.chain_head.seq}:${seen.body.chain_head.mac}`),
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
  const body = h("div", {});
  clear(root, head, body);
  const data = await api.get("/api/board");
  if (tab === "graph") return graphTab(body, data, refresh);
  return editTab(body, data, refresh);
}
