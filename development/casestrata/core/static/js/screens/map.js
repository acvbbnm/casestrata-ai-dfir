// AI MAP (docs/design/PRODUCT_FLOW_AND_UI.md 2.A; second redesign of 2026-11-29, the third alpha test of
// 2026-12-03): how the AI worked, with time running left to right (order, not the gap between times). The lines
// are the way it went, a jump back to an earlier record included; a hypothesis or a value it asked about sits
// above the record the question started from. The attack's way (the kill chain steps in time order) runs
// through it in the accent colour.
//
// The screen is built once (``mount``): the tools, the box of the drawing and the panel stay the elements they
// are. New data fills them again; a click on a point changes that point's mark and the panel, and nothing is
// drawn again, so no control moves under the pointer.
import * as api from "../api.js";
import { chainStepDialog, ensureUnlocked, judge, openEvidence, pinDialog, revoke } from "../common.js";
import { HYPOTHESIS, LINK_BASIS, TACTIC, count, label as named } from "../labels.js";
import { act, badge, choice, clear, dialog, failure, field, h, kv, short, text, time, toast } from "../ui.js";
import { MAP_MIN_HEIGHT, STAR_TEXT, TOP, branchesShown, fitZoom, label, layout, onPath } from "../map_layout.js";
import { shared } from "../selection.js";

const NS = "http://www.w3.org/2000/svg";
const STATE_TEXT = { adopted: "사람 채택", ai: "AI 근거", hypothesis: "가설", closed: "끊긴 길" };
const STATE_TONE = { adopted: "ok", ai: "accent", hypothesis: "", closed: "" };
const KIND_TEXT = { evidence: "증거", entity: "값", hypothesis: "가설", dead_end: "막다른 길" };
const CONF_TEXT = { exact: "정확", derived: "근거로 계산", assumed: "추정", ambiguous: "시간대 미정" };
const POLL_MS = 2000;
const ZOOM_MIN = 0.4;
const FIT_MIN = 0.5;      // the whole map fits the screen down to this; below it the map scrolls
const TEXT_MIN = 0.85;    // labels are drawn at no less than this share of their size, however far it zooms out

// fit: the zoom follows the width of the screen (the first view, and "전체 맞춤") until the person zooms
// branches: true once a person asks for the looks that found nothing (max); a map opens without them (min)
// made: what the drawing and the panel were made of (the data without its token, and what the AI points at)
// room: the width the map spreads along time to (map_layout STRETCH_MAX), the screen's at the zoom of the fit;
// kept when the person zooms, so the map does not shrink back under their hand
const view = { data: null, version: null, made: null, selected: null, actor: null, branches: null, zoom: 1, fit: true,
               box: null, room: 0, highlight: new Set() };
// what is drawn now, to mark a point picked without drawing again: id -> its group; the lines with what they join
const parts = { nodes: new Map(), edges: [] };

const textScale = () => (view.zoom < TEXT_MIN ? TEXT_MIN / view.zoom : 1);
const labelChars = () => (view.zoom < TEXT_MIN ? 14 : 22);
let timer = null;
let host = null;
let els = null;           // the elements of the screen that stay (mount)

function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null && v !== false) el.setAttribute(k, String(v));
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

// five colours; the sixth attacker on reuses them with a dotted pattern (pat-2)
const colorClass = (color) => `actor-${color}${color >= 5 ? " pat-2" : ""}`;

function actorClass(data, uids) {
  if (!uids || !uids.length) return "actor-none";
  const a = data.actors.find((x) => x.actor_uid === uids[0]);
  return a ? colorClass(a.color) : "actor-none";
}

function actorName(data, uid) {
  if (!uid) return "미구분";
  const a = data.actors.find((x) => x.actor_uid === uid);
  return a ? a.name : uid;
}

// The clock of the live view, the same width at any hour (two digits each, twenty-four hours): a time written
// as the browser's locale writes it grew and shrank, and pushed what stood beside it.
export function liveText(now) {
  const two = (n) => String(n).padStart(2, "0");
  return `실시간 · ${two(now.getHours())}:${two(now.getMinutes())}:${two(now.getSeconds())}`;
}

const nearPicked = (l) => Boolean(view.selected) && (l.from === view.selected || l.to === view.selected);

// What a point is on the map, and so how much it stands out: a step of a kill chain (large, filled), what a
// person adopted besides (a pin), or a record or value the AI only looked at (small, hollow, grey). A
// hypothesis is a diamond whatever it is, and a look that found nothing a cross.
export function pointRole(p) {
  if (p.kind === "hypothesis" || p.kind === "dead_end") return p.kind;
  if (onPath(p)) return "path";
  return p.state === "adopted" ? "kept" : "aside";
}
const POINT_R = { path: 8, kept: 6, aside: 4.5 };

function shape(n, data) {
  const p = n.p;
  const role = pointRole(p);
  const cls = `pt st-${p.state} ${actorClass(data, p.actors)} pt-${role}${n.dim ? " dim" : ""}` +
              `${view.selected === p.id ? " sel" : ""}${view.highlight.has(p.id) ? " hl" : ""}`;
  const said = p.repeat_count > 1 ? `, 같은 시도 ${p.repeat_count}회` : "";
  const g = svg("g", { class: cls, transform: `translate(${n.x},${n.y})`, tabindex: 0, role: "button",
                       "aria-label": `${KIND_TEXT[p.kind]} ${p.label} (${STATE_TEXT[p.state]}${said})` });
  if (p.kind === "hypothesis") g.append(svg("polygon", { points: "0,-10 10,0 0,10 -10,0" }));
  else if (p.kind === "dead_end") g.append(svg("path", { d: "M-6,-6 L6,6 M6,-6 L-6,6", class: "x" }));
  else g.append(svg("circle", { r: POINT_R[role] }));
  if (p.star) g.append(svg("circle", { r: 14, class: "star" }));
  // the label to the right, where time goes on; the layout keeps the room it takes in its row free
  g.append(svg("text", { x: 14, y: 4, "text-anchor": "start" },
    p.star ? svg("tspan", { class: "star-label" }, STAR_TEXT) : null, label(p, labelChars())));
  const pick = () => select(p.id);
  g.addEventListener("click", pick);
  g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
  parts.nodes.set(p.id, g);
  return g;
}

function edge(e, data) {
  const { l, a, b } = e;
  const mid = (a.x + b.x) / 2;
  const d = `M${a.x},${a.y} C${mid},${a.y} ${mid},${b.y} ${b.x},${b.y}`;
  // the way the AI went is neutral: no attacker's colour, nor the dotted pattern that stands for one
  const actor = e.tree ? "" : ` ${actorClass(data, b.p.actors.filter((x) => a.p.actors.includes(x)))}`;
  const cls = `ln k-${l.kind} st-${l.state}${actor}` +
              `${l.basis === "temporal_hypothesis" ? " temporal" : ""}${e.dim ? " dim" : ""}` +
              `${e.tree ? "" : " cross"}${!e.tree && nearPicked(l) ? " near" : ""}${e.back ? " back" : ""}`;
  const path = svg("path", { d, class: cls });
  if (l.kind === "chain") path.addEventListener("click", () => selectLine(l));
  path.append(svg("title", {}, [e.back ? "앞선 기록으로 거슬러 감" : null, toolsText(l), l.because, l.basis].filter(Boolean).join(" · ")));
  parts.edges.push({ path, l, tree: e.tree });
  return path;
}

// one curve through the points of a way, each step bent like a line of the map
function curve(points) {
  let d = `M${points[0].x},${points[0].y}`;
  for (let i = 1; i < points.length; i += 1) {
    const a = points[i - 1], b = points[i];
    const mid = (a.x + b.x) / 2;
    d += ` C${mid},${a.y} ${mid},${b.y} ${b.x},${b.y}`;
  }
  return d;
}

function attackPath(w, data) {
  const path = svg("path", { d: curve(w.points), class: `attack st-${w.state} ${actorClass(data, w.actor ? [w.actor] : [])}` +
                                                      `${w.dim ? " dim" : ""}` });
  path.append(svg("title", {}, `공격 경로 · ${actorName(data, w.actor)}${w.state === "adopted" ? "" : " (AI 제안)"}`));
  return path;
}

function drawn(data) {
  const k = textScale();
  if (view.fit && els && els.scroll.clientWidth > 0) view.room = (els.scroll.clientWidth - 4) / view.zoom;
  const box = layout(data, { branches: branchesShown(view.branches), actor: view.actor, k, chars: labelChars(),
                             room: view.room });
  view.box = box;
  parts.nodes = new Map();
  parts.edges = [];
  // a group, not an image: its points are buttons a screen reader reaches with Tab
  const root = svg("svg", { class: "map", width: Math.ceil(box.width * view.zoom), height: Math.ceil(box.height * view.zoom),
                            viewBox: `0 0 ${box.width} ${box.height}`, role: "group",
                            "aria-label": "AI MAP. 왼쪽에서 오른쪽으로 시간 순서, 가설과 값은 출발한 기록 위. 점은 Tab으로 옮겨 가며 Enter로 엽니다" });
  root.style.setProperty("--k", k.toFixed(3));   // through the CSSOM: the page's CSP refuses style attributes
  // where the day changes: the order says nothing of the gap, so a day's start is marked
  // (a mark too close to the two before it is the rule alone; the date is in its tooltip)
  const days = box.days.map((d) => svg("g", { class: "day" },
    svg("title", {}, `${d.day} (UTC)`),
    svg("line", { x1: d.x, x2: d.x, y1: TOP - 16, y2: box.height, class: "day-rule" }),
    d.line === null ? null
      : svg("text", { x: d.x + 4, y: TOP - 30 + d.line * 14 * textScale(), class: "day-label" }, `${d.day} (UTC)`)));
  root.append(svg("g", { class: "days" }, days),
              svg("g", { class: "edges" }, box.edges.map((e) => edge(e, data))),
              svg("g", { class: "attacks" }, box.paths.map((w) => attackPath(w, data))),
              svg("g", { class: "nodes" }, box.nodes.map((n) => shape(n, data))));
  return root;
}

function legend() {
  return h("div", { class: "map-legend" }, Object.entries(STATE_TEXT).map(([k, v]) =>
    h("span", { class: `legend-item st-${k}` }, h("i", { "aria-hidden": "true" }), v)),
    h("span", { class: "legend-item path" }, h("i", { "aria-hidden": "true" }), "킬체인 단계"),
    h("span", { class: "legend-item aside" }, h("i", { "aria-hidden": "true" }), "AI가 살펴본 기록(max)"),
    h("span", { class: "legend-item star" }, h("i", { "aria-hidden": "true" }), "수사 시작점"),
    h("span", { class: "legend-item attack" }, h("i", { "aria-hidden": "true" }), "공격 경로"),
    h("span", { class: "legend-item back" }, h("i", { "aria-hidden": "true" }), "앞선 기록으로 거슬러 간 길"));
}

// --- the tools: built once, their states written into them --------------------------------------------------

function actorChips(data) {
  const chips = [h("button", { type: "button", class: "ghost small actor-pick", "data-actor": "",
                               onclick: () => { view.actor = null; redraw(); } }, "공격자 전체")];
  for (const a of data.actors) {
    chips.push(h("button", { type: "button", class: `ghost small actor-pick actor-chip ${colorClass(a.color)}`, "data-actor": a.actor_uid,
                             onclick: () => { view.actor = view.actor === a.actor_uid ? null : a.actor_uid; redraw(); } },
                 h("i", { "aria-hidden": "true" }), `${a.name}${a.state === "adopted" ? "" : " (AI 제안)"}`));
  }
  return chips;
}

// What the buttons say of the view, written into the buttons that are there (none is made again). The chips
// are made again only when the attackers are not the ones they were: made at every drawing, the chip a person
// pressed was gone and the keyboard's place with it.
function sync() {
  const shown = branchesShown(view.branches);
  els.min.setAttribute("aria-pressed", String(!shown));
  els.max.setAttribute("aria-pressed", String(shown));
  els.fit.setAttribute("aria-pressed", String(view.fit));
  els.fit.classList.toggle("on", view.fit);
  if (!view.data) return;
  const who = JSON.stringify(view.data.actors.map((a) => [a.actor_uid, a.name, a.color, a.state]));
  if (who !== els.who) {
    els.who = who;
    clear(els.actors, actorChips(view.data));
  }
  for (const chip of els.actors.querySelectorAll(".actor-pick")) {
    const on = (chip.getAttribute("data-actor") || null) === (view.actor || null);
    chip.classList.toggle("on", on);
    chip.setAttribute("aria-pressed", String(on));
  }
}

function mount(root) {
  const zoom = (by) => () => { view.fit = false; view.zoom = Math.min(2, Math.max(ZOOM_MIN, view.zoom + by)); redraw(); };
  const branches = (shown) => () => { view.branches = shown; redraw(); };
  const made = {
    actors: h("div", { class: "map-actors" }),
    min: h("button", { type: "button", title: "킬체인 단계, 가설, 채택한 핀만", onclick: branches(false) }, "min"),
    max: h("button", { type: "button", title: "AI가 살펴본 기록, 막다른 길, 접은 가설까지", onclick: branches(true) }, "max"),
    fit: h("button", { type: "button", class: "ghost small", onclick: () => { view.fit = true; redraw(); } }, "전체 맞춤"),
    live: h("span", { class: "live map-live", id: "map-live" }, liveText(new Date())),
    scroll: h("div", { class: "map-scroll" }),
    aside: h("aside", { class: "map-panel", "aria-live": "polite" }),
    empty: h("p", { class: "empty hidden" },
      "아직 지도에 점이 없습니다. AI 채팅 창에서 \"CaseStrata로 이 사건을 수사해\"라고 맡기면 AI가 살펴본 단서와 가설이 여기 자라납니다."),
    below: h("div", { class: "map-below" }),
  };
  made.grid = h("div", { class: "map-grid" }, made.scroll, made.aside);
  clear(root,
    h("div", { class: "map-tools" }, made.actors,
      h("div", { class: "map-view" },
        h("div", { class: "seg", role: "group", "aria-label": "AI 탐색 가지" }, made.min, made.max),
        h("button", { type: "button", class: "ghost small zoom", "aria-label": "축소", onclick: zoom(-0.2) }, "−"),
        h("button", { type: "button", class: "ghost small zoom", "aria-label": "확대", onclick: zoom(0.2) }, "+"),
        made.fit),
      made.live),
    made.grid, made.empty, made.below);
  return made;
}

// The drawing alone, at the view as it is now (min or max, the attacker, the zoom): the tools and the panel stay
function redraw() {
  if (!els || !view.data) return;
  const data = view.data;
  const scroll = els.scroll;
  const keep = [scroll.scrollLeft, scroll.scrollTop];
  scroll.replaceChildren(drawn(data));
  if (view.fit && view.box && scroll.clientWidth > 0) {   // the whole map in the screen while it stays readable
    const tall = Math.max(MAP_MIN_HEIGHT, window.innerHeight - scroll.getBoundingClientRect().top - 24);
    // labels drawn larger when zoomed out take more room, so the layout moves with the zoom: a few rounds settle it
    for (let round = 0; round < 3; round += 1) {
      const zoom = fitZoom(view.box, scroll.clientWidth - 4, tall, FIT_MIN);
      if (Math.abs(zoom - view.zoom) <= 0.005) break;
      view.zoom = zoom;
      scroll.replaceChildren(drawn(data));
    }
  }
  [scroll.scrollLeft, scroll.scrollTop] = keep;
  sync();
}

// --- the panel of a point: what it is in the case first, how the AI came to it below, folded -----------------

function linesOf(data, id) {
  return data.lines.filter((l) => (l.to === id || l.from === id) && l.kind === "explore");
}

// the tools of a way and how many times each: ``search × 6 · query_events``
function toolsText(l) {
  const times = (tool, n) => (n > 1 ? `${tool} × ${n}` : tool);
  if (Array.isArray(l.tools) && l.tools.length) return l.tools.map((t) => times(t.tool, t.count)).join(" · ");
  return l.tool ? times(l.tool, l.count || 1) : "";
}

function itemButtons(it, refresh) {
  const out = [];
  const name = { pin: "핀", chain_step: "체인 단계", hypothesis: "가설", chain_link: "연결", actor: "공격자" }[it.kind] || it.kind;
  if (it.kind === "hypothesis") {
    out.push(h("button", { type: "button", class: "small", onclick: act(() => judge({ kind: it.kind, id: it.id, title: `가설 판정`,
      decisions: ["accept", "reject", "needs_more"], onDone: refresh })) }, `${name} 판정`));
  } else if (it.decision !== "adopt") {
    out.push(h("button", { type: "button", class: "small", onclick: act(() => judge({ kind: it.kind, id: it.id, title: `${name} 채택`,
      decisions: ["adopt"], onDone: refresh })) }, `${name} 채택`));
  }
  if (it.approval_uid) {
    out.push(h("button", { type: "button", class: "ghost small", onclick: act(() => revoke(it.kind, it.id,
      { approval_uid: it.approval_uid }, refresh)) }, "철회"));
  }
  return out;
}

function whenText(t) {
  if (!t) return null;
  if (t.ts_us === null || t.ts_us === undefined) return `시간대 미정${t.no_year ? " · 원본에 연도 없음" : ""}`;
  return `${time(t.ts_us)} (${CONF_TEXT[t.tz_conf] || t.tz_conf}${yearNote(t)})`;
}

// One link of a kill chain step to the step beside it: the step, what the link rests on, what the AI wrote of it,
// and what the two events hold alike, compared by the machine on their normalized values (core/map.py ``ties``),
// the rarest first, each with how many records of the case hold it: a person weighs a value in 2 records of 9,611
// and one in 150,000 for themselves. A link whose events hold nothing alike stands on the AI's words alone, and
// says so; a link not compared says why.
const TIE_FIELD = { host: "호스트" };
function tieField(t) {
  const name = (f) => TIE_FIELD[f] || f;
  return t.field === t.other_field ? name(t.field) : `${name(t.field)} = ${name(t.other_field)}`;
}

// How many records of the case hold a value, and when the count is not whole, why (``why`` from the server).
function tieCount(v, t) {
  if (v.records == null) {
    if (v.why === "no_terms") return "건수를 셀 수 없음(색인에서 찾을 낱말이 없는 값)";
    if (v.why === "error") return "건수를 세다 색인이 거부함(지도를 다시 열면 다시 셉니다)";
    return "건수를 아직 세지 못함(지도를 다시 열면 셉니다)";
  }
  if (v.whole) return `사건 기록 ${count(v.records)}건`;
  if (v.why === "index") return `사건 기록 ${count(v.records)}건 이상(정규화 값이 원본 표기와 달라 색인으로 다 찾지 못함)`;
  return `사건 기록 ${count(v.records)}건 이상(후보 ${count(t.count_cap)}건까지만 셈)`;
}

function notCompared(t) {
  if (t && t.why === "too_many_links") {
    return `지도 하나에서 대조하는 연결은 ${count(t.links_max)}개까지라 이 연결은 대조하지 않았습니다.`;
  }
  if (t && t.why === "not_event") {
    return "두 단계 가운데 이벤트가 아닌 것(파일 시스템 행 등)이 있어 대조하지 않았습니다.";
  }
  return "이 연결의 두 이벤트는 대조하지 않았습니다.";
}

function linkItem(l, data, refresh) {
  const q = data.points.find((x) => x.id === l.other);
  const t = l.ties;
  const alike = t && Array.isArray(t.shared) ? t.shared : [];
  return h("li", {},
    h("p", { class: "link-head" }, l.way === "previous" ? "← 이전 단계 " : "→ 다음 단계 ",
      h("button", { type: "button", class: "ghost small", title: l.other,
        onclick: () => openEvidence(l.other, { onChange: refresh }) }, short(q ? q.label : l.other, 40)),
      h("span", { class: "meta" }, ` ${named(LINK_BASIS, l.basis)}`)),
    l.because ? h("p", { class: "claim-text" }, `AI 설명: ${short(l.because, 400)}`) : null,
    !t || !t.compared ? h("p", { class: "meta" }, notCompared(t))
      : alike.length ? h("div", {},
        h("p", { class: "meta" }, `두 이벤트에 같은 값(정규화 값 기계 대조, 사건 기록 ${count(t.total)}건 가운데 드문 값부터)`),
        h("ul", { class: "ties" }, alike.map((v) => h("li", {},
          h("span", { class: "mono" }, tieField(v)), " ", h("span", { class: "mono strong" }, short(v.value, 80)),
          h("span", { class: "meta" }, ` · ${tieCount(v, t)}`)))),
        t.more ? h("p", { class: "meta" }, `같은 값 ${count(t.more)}개 더`) : null)
      : h("p", { class: "warn-text" }, "두 이벤트에서 같은 값을 찾지 못했습니다. 이 연결은 AI 설명만으로 서 있으니 원본에서 확인하세요."));
}

// What the AI says the point is in the case (``claim``: a kill chain step, a hypothesis or a pin), and what it
// rests on. A point with no claim says why the AI looked at it and why it left it, when it wrote that.
function claimBlock(p, data, refresh) {
  const c = p.claim || {};
  const cited = (c.citations || {});
  const said = c.detail || (c.summary && c.summary !== p.label ? c.summary : null);
  const where = [c.stage ? named(TACTIC, c.stage) : null, c.technique,
                 c.source === "hypothesis" && c.status ? `AI 제안: ${named(HYPOTHESIS, c.status)}` : null].filter(Boolean);
  const links = Array.isArray(c.links) ? c.links : [];
  // a hypothesis's reason; a step's links say their own basis
  const basis = links.length ? [] : [...new Set((c.basis || []).filter(Boolean))].map((b) => named(LINK_BASIS, b));
  const weigh = c.source === "hypothesis" ? `근거 ${cited.supports || 0} / 반대 ${cited.refutes || 0}` : null;
  // the rows the AI's looks from here gave back: how much it read, not what the point rests on
  const looked = c.source !== "hypothesis" && p.evidence_count ? `AI가 이 점에서 조회해 받은 행 ${p.evidence_count}개` : null;
  const cites = (cited.cites || []).filter((cite) => cite !== p.id);
  const why = p.why || {};
  if (!said && !where.length && !basis.length && !links.length && !weigh && !looked && !cites.length && !why.considered
      && !why.closed) return null;
  return h("div", { class: "claim" },
    said || where.length ? h("h4", {}, "AI의 주장") : null,
    said ? h("p", { class: "claim-text" }, said) : null,
    where.length ? h("p", { class: "meta" }, where.join(" · ")) : null,
    basis.length || links.length || weigh || cites.length ? h("h4", {}, "핵심 근거") : null,
    links.length ? h("ul", { class: "claim-links" }, links.map((l) => linkItem(l, data, refresh))) : null,
    basis.length ? h("ul", { class: "claim-basis" }, basis.map((b) => h("li", {}, short(b, 160)))) : null,
    weigh || cites.length ? h("p", { class: "claim-cites" }, weigh ? h("span", {}, weigh) : null,
      cites.map((cite, i) => h("button", { type: "button", class: "ghost small",
        onclick: () => openEvidence(cite, { onChange: refresh }) }, `인용 ${i + 1}`))) : null,
    looked ? h("p", { class: "meta" }, looked) : null,
    why.considered || why.closed ? kv([["왜 살폈나", why.considered], ["왜 접었나", why.closed]]) : null);
}

// How the AI came to the point: its looks from or to it, the same look once with how many times it was made
function trail(p, data, open) {
  const lines = linesOf(data, p.id);
  if (!lines.length) return null;
  const looks = p.kind === "dead_end" && p.repeat_count ? p.repeat_count : lines.reduce((n, l) => n + (l.count || 1), 0);
  const name = (id) => { const q = data.points.find((x) => x.id === id); return short(q ? q.label : id, 30); };
  return h("details", { class: "ai-trail", open: open || null }, h("summary", {}, `AI 탐색 과정 (${looks}회)`),
    h("ol", { class: "steps" }, lines.map((l) => h("li", {},
      h("span", { class: "mono" }, toolsText(l)), " ", l.because || "", l.from === p.id ? ` → ${name(l.to)}` : ` ← ${name(l.from)}`))));
}

// What the relation graph ties a value to, asked for when a person opens it
function nearBlock(p, refresh) {
  const kindOf = p.id.split(":", 1)[0];
  if (!["ip", "account", "host", "process"].includes(kindOf)) return null;
  const body = h("div", {});
  let asked = false;
  const block = h("details", { class: "graph-near" }, h("summary", {}, "관계 그래프에서 이어진 것"), body);
  block.addEventListener("toggle", () => {
    if (asked || !block.open) return;
    asked = true;
    clear(body, h("p", { class: "meta" }, "불러오는 중"));
    api.get("/api/graph/near", { kind: kindOf, value: p.id.slice(kindOf.length + 1), limit: 12 }).then(({ lines, total, truncated }) => {
      clear(body, lines.length ? h("ul", { class: "steps" }, lines.map((l) => h("li", {},
        `${l.type} ${short(l.from, 28)} → ${short(l.to, 28)} · ${l.events}건 `,
        l.cite ? h("button", { type: "button", class: "ghost small", onclick: () => openEvidence(l.cite, { onChange: refresh }) }, "근거") : null)))
        : h("p", { class: "meta" }, "관계 그래프에 이어진 것이 없습니다."));
      // a list cut at the limit says so: twelve lines shown are not all the point is tied to
      if (truncated) body.append(h("p", { class: "meta" }, `이어진 것 ${total}개 가운데 기록이 많은 ${lines.length}개만 보입니다.`));
    }).catch(failure);
  });
  return block;
}

function fillPanel() {
  const aside = els.aside, data = view.data;
  const refresh = () => reload(true);
  const p = data.points.find((x) => x.id === view.selected);
  // what a person opened stays open while the same point is shown (new data fills the panel again). What was
  // asked of the relation graph is kept as the element it is: made again it was closed, and its answer gone
  const still = aside.dataset.point === view.selected;
  const was = still ? aside.querySelector(".ai-trail") : null;
  const open = Boolean(was && was.open);
  const near = still ? aside.querySelector(".graph-near") : null;
  aside.dataset.point = view.selected || "";
  if (!p) {
    clear(aside, h("p", { class: "empty" }, "점을 누르면 AI의 주장과 근거가 열립니다."));
    return;
  }
  const isEvidence = p.kind === "evidence";
  const t = p.time;
  const items = p.items || [];
  const who = p.actors.length ? p.actors.map((u) => actorName(data, u)).join(", ") : null;
  const actions = h("div", { class: "node-actions" });
  for (const it of items) actions.append(...itemButtons(it, refresh));
  // A record kept as it is (a pin) and a record that is a step of the attack are two things a person does:
  // "사실로 올리기" made a pin, and the attack's way on the map did not change under it.
  if (isEvidence && !items.some((it) => it.kind === "chain_step")) {
    actions.append(h("button", { type: "button", class: "small", onclick: act(() => chainStepDialog(p.id, { title: p.label }, refresh)) },
      "공격 경로에 추가"));
  }
  if (isEvidence && !items.length) {
    actions.append(h("button", { type: "button", class: "ghost small", onclick: act(() => pinDialog(p.id, null, refresh)) }, "핀으로 저장"));
  }
  if (t && t.host && t.no_year) {
    actions.append(h("button", { type: "button", class: "small", onclick: act(() => zoneDialog(t.host, { year: true })) }, "연도·시간대 지정"));
  }
  if (items.some((it) => it.kind === "chain_step")) {
    actions.append(h("button", { type: "button", class: "ghost small", onclick: () => { shared.cite = p.id; location.hash = "#flow"; } },
      "공격 흐름에서 보기"));
  }
  if (data.actors.length && !p.id.startsWith("hyp:") && !p.id.startsWith("dead:")) {
    const pick = h("select", { "aria-label": "공격자 고르기" }, data.actors.map((a) => h("option", { value: a.actor_uid }, a.name)));
    actions.append(pick, h("button", { type: "button", class: "ghost small", onclick: act(async () => {
      if (!(await ensureUnlocked())) return;
      await api.post("/api/actors", { actor_uid: pick.value, add: [p.id] });
      toast("공격자에 넣었습니다. 채택한 공격자라면 다시 확인이 필요합니다.");
      refresh();
    }) }, "공격자에 넣기"));
  }
  clear(aside,
    h("div", { class: "panel-head" },
      h("p", { class: "panel-badges" }, badge(KIND_TEXT[p.kind]), badge(STATE_TEXT[p.state], STATE_TONE[p.state]),
        p.star ? badge("수사 시작점", "accent") : null, p.repeat_count > 1 ? badge(`같은 시도 ${p.repeat_count}회`) : null),
      h("h3", {}, p.label),
      h("p", { class: "meta" }, [whenText(t), t ? t.host : null, who].filter(Boolean).join(" · "))),
    claimBlock(p, data, refresh),
    actions,
    h("div", { class: "panel-more" },
      isEvidence && !p.missing ? h("button", { type: "button", class: "ghost small",
        onclick: () => openEvidence(p.id, { onChange: refresh }) }, "원본 보기") : null,
      h("p", { class: "cite wrap" }, p.id),
      trail(p, data, open),
      near || nearBlock(p, refresh)));
}

function selectLine(l) {
  const it = l.item;
  if (!it) return;
  judge({ kind: "chain_link", id: it.id, title: `연결 채택 (${l.basis === "temporal_hypothesis" ? "시간 순서뿐" : l.basis === "direct_reference" ? "직접 연결" : "교차 확인"})`,
          decisions: ["adopt"], onDone: () => reload(true) });
}

// A point picked (or let go, picked again): its mark and the lines beside it change where they are drawn, and the
// panel is filled. The drawing, the tools and the panel stay the same elements.
function select(id) {
  view.selected = view.selected === id ? null : id;
  shared.cite = view.selected;
  const p = view.data && view.data.points.find((x) => x.id === view.selected);
  api.put("/api/focus", { payload: { screen: "map", selected: view.selected, label: p ? p.label : null } }).catch(() => {});
  if (!els || !view.data) return;
  for (const [point, g] of parts.nodes) g.classList.toggle("sel", point === view.selected);
  for (const { path, l, tree } of parts.edges) path.classList.toggle("near", !tree && nearPicked(l));
  fillPanel();
}

function actorsPanel(data, refresh) {
  if (!data.actors.length) return null;
  return h("div", { class: "panel" }, h("h2", {}, "공격자"), h("ul", { class: "actor-list" }, data.actors.map((a) => h("li", {},
    h("span", { class: `actor-chip ${colorClass(a.color)}` }, h("i", { "aria-hidden": "true" }), a.name), " ",
    a.state === "adopted" ? badge(a.stale ? "채택 · 구성원 바뀜" : "채택", a.stale ? "warn" : "ok") : badge("AI 제안", "accent"),
    a.rationale ? h("span", { class: "meta" }, ` ${short(a.rationale, 80)}`) : null, " ",
    itemButtons(a.item, refresh),
    h("button", { type: "button", class: "ghost small", onclick: act(() => labelDialog(a, refresh)) }, "이름·색 바꾸기")))));
}

// The person's name and colour for an attacker. They are labels: the adoption is of the members, so
// renaming does not take it back (digest.py, actor).
const COLOR_TEXT = ["파랑", "주황", "초록", "자주", "갈색"];
async function labelDialog(actor, refresh) {
  if (!(await ensureUnlocked())) return;
  dialog("공격자 이름·색 바꾸기", (body) => {
    const name = text("name", actor.name, { required: true, maxlength: 80 });
    const color = choice("color", Array.from({ length: 10 }, (_, i) => [String(i), `${COLOR_TEXT[i % 5]}${i >= 5 ? " 점선" : ""}`]),
                         String(actor.color));
    body.append(h("p", { class: "meta" }, "이름과 색은 화면과 보고서에 쓰는 표시입니다. 바꿔도 채택은 그대로입니다."),
      field("이름", name), field("색", color));
    setTimeout(() => name.focus(), 0);
    return () => ({ name: name.value.trim(), color: Number(color.value) });
  }, async ({ name, color }) => {
    if (!name) throw new Error("이름을 적으세요");
    await api.put("/api/actors/label", { actor_uid: actor.actor_uid, name, color });
    toast("공격자 이름과 색을 바꿨습니다");
    refresh();
  }, { ok: "바꾸기" });
}

// A host's zone (E9), and for logs written without a year (BSD syslog), the year of their first line:
// without it the year is the file's date, a guess the map keeps saying is a guess.
async function zoneDialog(host, { year: askYear = false } = {}) {
  if (!(await ensureUnlocked())) return;
  dialog(askYear ? `${host}의 연도·시간대 지정` : `${host}의 시간대 지정`, (body) => {
    const zone = text("tz", "Asia/Seoul", { required: true });
    const year = text("year", "", { inputmode: "numeric", pattern: "[0-9]{4}", placeholder: "예: 2005" });
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    body.append(h("p", { class: "meta" }, "이 호스트의 기록을 지정한 시간대로 다시 읽습니다. 원본은 바뀌지 않고, 이 지정은 승인 체인에 남습니다."),
      field("시간대(IANA 이름)", zone),
      h("p", { class: "meta" }, "연도 없이 적힌 로그(syslog의 'Jun 14 15:16:01' 같은 시각)는 연도를 파일 날짜로 추정합니다. " +
        "수집 맥락으로 연도를 알면, 이 호스트의 연도 없는 로그 가운데 가장 이른 줄의 연도를 적으세요. 회전된 로그(auth.log.1 등)도 같은 햇수만큼 함께 옮겨 순서를 지킵니다. 비워 두면 추정 연도로 남습니다."),
      field("가장 이른 줄의 연도(선택)", year), field("승인 암호구(다시 입력)", pass));
    setTimeout(() => (askYear ? year : zone).focus(), 0);
    return () => ({ tz: zone.value.trim(), year: year.value.trim(), passphrase: pass.value });
  }, async ({ tz, year, passphrase }) => {
    if (year && !/^[0-9]{4}$/.test(year)) throw new Error("연도는 네 자리 숫자로 적습니다");
    const given = year ? { year: Number(year) } : {};
    const seen = await api.review("reinterpretation", `tz:${host}`, "authorize", { kind: "user_tz", host, tz, ...given });
    await api.post("/api/host_tz", { host, tz, ...given, passphrase }, seen.view_digest);
    toast("엔진이 다시 읽은 뒤 지도에 올라갑니다");
  });
}

// What the panel says about the year of a time whose record wrote none: the file's date or a person's.
function yearNote(t) {
  if (!t.no_year) return "";
  return t.tz_basis === "user_override" ? " · 원본에 연도 없음, 연도는 사람이 지정" : " · 원본에 연도 없음, 파일 날짜로 추정";
}

function undatedPanel(data) {
  if (!data.undated.length) return null;
  const by = new Map(data.points.map((p) => [p.id, p]));
  const times = data.undated.map((id) => (by.get(id) || {}).time || {});
  const hosts = [...new Set(times.map((t) => t.host).filter(Boolean))];
  // a host whose log wrote no year is asked for the year as well as the zone
  const yearless = new Set(times.filter((t) => t.no_year).map((t) => t.host));
  return h("div", { class: "panel" }, h("h2", {}, `시간대 미정 ${data.undated.length}`),
    h("p", { class: "meta" }, "시간대 근거가 없어 순서를 정할 수 없는 증거입니다. 호스트의 시간대를 지정하면 지도에 올라갑니다. 원본에 연도가 없는 로그는 파일 날짜로 연도를 추정하고 그렇게 표시합니다."),
    hosts.length ? h("div", { class: "node-actions" }, hosts.map((host) => yearless.has(host)
      ? h("button", { type: "button", class: "small", onclick: act(() => zoneDialog(host, { year: true })) }, `${host} 연도·시간대 지정`)
      : h("button", { type: "button", class: "small", onclick: act(() => zoneDialog(host)) }, `${host} 시간대 지정`))) : null,
    h("ul", {}, data.undated.map((id) => h("li", {}, h("button", { type: "button", class: "ghost small", onclick: () => select(id) },
      short((by.get(id) || {}).label || id, 60))))));
}

// New data: the drawing, the panel and what is under the map are filled again, in the elements that are there
function render() {
  if (!els || !view.data) return;
  const data = view.data;
  const refresh = () => reload(true);
  const any = data.points.length > 0;
  els.grid.classList.toggle("hidden", !any);
  els.empty.classList.toggle("hidden", any);
  if (!any) { els.scroll.replaceChildren(); clear(els.below); sync(); return; }
  redraw();
  fillPanel();
  clear(els.below, legend(), actorsPanel(data, refresh), undatedPanel(data));
}

async function reload(force = false) {
  try {
    const [data, focus] = await Promise.all([api.get("/api/map"), api.get("/api/focus")]);
    const ai = (focus.ai && focus.ai.payload) || {};
    view.highlight = new Set(Array.isArray(ai.highlight) ? ai.highlight : []);
    if (!force && data.version === view.version) return;
    view.data = data;
    view.version = data.version;
    // The token moves with more than the map shows: a pick a person makes is written to the server and counted
    // in it, so the poll after every click drew the map and the panel again. They are made again only when what
    // they are made of is not the same.
    const made = JSON.stringify([{ ...data, version: null }, [...view.highlight].sort()]);
    if (made === view.made) return;
    view.made = made;
    render();
  } catch (e) { failure(e); }
}

async function tick() {
  if (location.hash !== "#map" && location.hash !== "") { clearInterval(timer); timer = null; return; }
  if (document.hidden) return;
  try {
    const { version } = await api.get("/api/changes");
    if (els) els.live.textContent = liveText(new Date());
    if (version !== view.version) await reload(true);
  } catch { /* the next tick tries again */ }
}

export default async function map(root) {
  host = root;
  els = mount(host);
  view.version = null;
  view.made = null;              // a screen built anew is filled, whatever was drawn on the one before
  view.selected = shared.cite;   // what is picked (or no longer picked) on the attack flow is so here too
  await reload(true);
  clearInterval(timer);
  timer = setInterval(tick, POLL_MS);
}
