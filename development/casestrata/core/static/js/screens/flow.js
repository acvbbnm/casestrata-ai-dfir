// 공격 흐름 (redesign of 2026-11-29): what the attackers did, apart from how the AI found it. Three views of the
// kill chain steps, picked together: where it happened and how it moved (top), each attacker's steps in time
// order with what was done (middle), and the steps by MITRE ATT&CK tactic and technique (bottom). What is picked
// here is picked on the investigation map too (selection.js). Picking marks what is drawn where it stands: the
// screen is drawn again only for new data, and the places again when the width they have changes.
import * as api from "../api.js";
import { judge, openEvidence } from "../common.js";
import { act, badge, clear, failure, h, short, tabs, time } from "../ui.js";
import { shared } from "../selection.js";
import { editPanel } from "./board.js";

const NS = "http://www.w3.org/2000/svg";
const ZONE_TEXT = { host: "호스트", cloud: "클라우드", network: "네트워크", unknown: "위치 미상" };
const POLL_MS = 2000;
export const BOX_W = 190;
const BOX_H = 64;
const GAP = 120;          // between two boxes at the least
const GAP_MOST = 520;     // and at the most: further apart the two ends of an arrow are not read together
const EDGE = 30;          // left of the first box and right of the last, at the least

const view = { data: null, version: null };
let host = null;
let timer = null;
let watching = null;      // the observer of the width the places have
// what is drawn, each with how it shows the step picked: called on a pick instead of drawing again
const marks = { places: [], rest: [] };

// Where ``count`` boxes stand in a width of ``wide``: spread over it with as much room at the left as at the
// right, the gaps no wider than GAP_MOST; where the width is less than they need (or is not known), at their
// own size, and the box they are in scrolls. Two boxes at the left of a wide screen left two thirds of it empty.
export function spread(count, wide) {
  const least = 2 * EDGE + count * BOX_W + Math.max(0, count - 1) * GAP;
  if (!(wide > least)) return { gap: GAP, left: EDGE, width: least };
  const gap = count > 1 ? Math.min(GAP_MOST, (wide - 2 * EDGE - count * BOX_W) / (count - 1)) : 0;
  return { gap, left: (wide - count * BOX_W - Math.max(0, count - 1) * gap) / 2, width: wide };
}

function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null && v !== false) el.setAttribute(k, String(v));
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

const colorClass = (color) => `actor-${color}${color >= 5 ? " pat-2" : ""}`;
const actorOf = (uid) => (view.data.actors || []).find((a) => a.actor_uid === uid);
const actorName = (uid) => (uid ? (actorOf(uid) || {}).name || uid : "공격자 미구분");
const actorClass = (uid) => (uid && actorOf(uid) ? colorClass(actorOf(uid).color) : "actor-none");
const stepOf = (uid) => view.data.steps.find((s) => s.step === uid);
// The steps picked: every step of the record picked (two steps may stand on one record), or none. The first of
// them was all that was lit where a step is drawn by its own id (the ATT&CK table, the places).
const picked = () => (shared.cite ? view.data.steps.filter((s) => s.cite === shared.cite) : []);
const tacticOf = (stage) => (view.data.matrix.find((m) => m.tactic === stage) || {}).label || "단계 미정";

const lit = (el, on) => { el.classList.toggle("on", Boolean(on)); return el; };

function pick(step) {
  shared.cite = step && shared.cite !== step.cite ? step.cite : null;
  const sel = picked();
  for (const mark of [...marks.places, ...marks.rest]) mark(sel);
  const on = host && host.querySelector(".step-card.on");   // brought into view when picked, not on every redraw
  if (on) on.scrollIntoView({ block: "nearest", inline: "center" });
}

const pressed = (e) => e.key === "Enter" || e.key === " ";

// --- where it happened -------------------------------------------------------------------------------

// The lines of the moves between the boxes at ``at`` (place -> {x, y} of its box). A move to the right arcs
// over the boxes and one to the left under them, so a way there and the way back are two lines; each move
// on a side has an arc of its own height, a line of text above (or below) the one before. Two labels of the
// same two places were written over each other when every arc went over and rose by less than a line.
// null for a move to or from a place that is not drawn.
const ARC = 56;       // the lowest arc: clear of a box it passes (three quarters of it is above the middle of the boxes)
const LANE = 24;      // from one arc to the next of its side: their labels are three quarters of it apart
export function moveLines(moves, at) {
  const lanes = { over: 0, under: 0 };
  return moves.map((m) => {
    const a = at.get(m.from), b = at.get(m.to);
    if (!a || !b) return null;
    const forward = a.x < b.x;
    const side = forward ? "over" : "under";
    const lift = ARC + LANE * lanes[side];
    lanes[side] += 1;
    const x1 = forward ? a.x + BOX_W : a.x, x2 = forward ? b.x : b.x + BOX_W;
    const y1 = a.y + BOX_H / 2, y2 = b.y + BOX_H / 2;
    const up = side === "over" ? -1 : 1;
    return { side, lift, labelX: (x1 + x2) / 2,
             labelY: side === "over" ? Math.min(y1, y2) - lift * 0.75 - 6 : Math.max(y1, y2) + lift * 0.75 + 15,
             d: `M${x1},${y1} C${x1 + (x2 - x1) / 3},${y1 + up * lift} ${x2 - (x2 - x1) / 3},${y2 + up * lift} ${x2},${y2}` };
  });
}

// the room the arcs of a side take beyond the middle of the boxes: the highest arc and its label
const room = (count) => (count ? (ARC + LANE * (count - 1)) * 0.75 + 22 : BOX_H / 2);

// The drawing of the places in a width of ``wide`` (the box it is drawn in; 0 when that is not known)
function placesDrawing(wide) {
  const { zones, moves, steps } = view.data;
  const first = (key) => Math.min(...steps.filter((s) => s.zone === key && s.ts_us !== null).map((s) => s.ts_us), Infinity);
  const ordered = [...zones].sort((a, b) => first(a.key) - first(b.key));
  const order = new Map(ordered.map((z, i) => [z.key, i]));
  const drawn = moves.filter((m) => order.has(m.from) && order.has(m.to));
  const over = drawn.filter((m) => order.get(m.from) < order.get(m.to)).length;
  const top = 12 + Math.max(0, room(over) - BOX_H / 2);
  const { gap, left, width } = spread(ordered.length, wide);
  const at = new Map(ordered.map((z, i) => [z.key, { x: left + i * (BOX_W + gap), y: top }]));
  const lines = moveLines(moves, at);
  const sel = picked();
  const tall = top + BOX_H / 2 + Math.max(room(drawn.length - over), BOX_H / 2) + 12;
  marks.places = [];
  const root = svg("svg", { class: "flow-places", viewBox: `0 0 ${width} ${tall}`, width, height: tall,
                            role: "group", "aria-label": "공격이 일어난 곳과 이동" });
  root.append(svg("defs", {}, svg("marker", { id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7,
                                              markerHeight: 7, orient: "auto-start-reverse" },
                                  svg("path", { d: "M0,0 L10,5 L0,10 z", class: "arrow-head" }))));
  moves.forEach((m, i) => {
    const line = lines[i];
    if (!line) return;
    const first = stepOf(m.steps[0]);
    const g = svg("g", { class: `move st-${m.state}`, tabindex: 0, role: "button",
                         "aria-label": `${m.from} 에서 ${m.to} 로 이동 ${m.steps.length}번` });
    const mark = (now) => lit(g, now.some((s) => m.steps.includes(s.step)));
    mark(sel);
    marks.places.push(mark);
    g.append(svg("path", { d: line.d, "marker-end": "url(#arrow)" }),
             svg("text", { x: line.labelX, y: line.labelY, "text-anchor": "middle", class: "move-label" },
                 `${first ? short(first.title, 26) : ""}${m.steps.length > 1 ? ` 외 ${m.steps.length - 1}` : ""}`));
    g.addEventListener("click", () => pick(first));
    g.addEventListener("keydown", (e) => { if (pressed(e)) { e.preventDefault(); pick(first); } });
    root.append(g);
  });
  for (const z of ordered) {
    const p = at.get(z.key);
    const g = svg("g", { class: `zone z-${z.kind}`, transform: `translate(${p.x},${p.y})` },
      svg("rect", { width: BOX_W, height: BOX_H, rx: 10 }),
      svg("text", { x: 14, y: 24, class: "zone-kind" }, ZONE_TEXT[z.kind] || z.kind),
      svg("text", { x: 14, y: 46, class: "zone-name" }, short(z.label, 22)),
      svg("text", { x: BOX_W - 14, y: 24, "text-anchor": "end", class: "zone-count" }, `단계 ${z.steps}`));
    const mark = (now) => lit(g, now.some((s) => s.zone === z.key));
    mark(sel);
    marks.places.push(mark);
    root.append(g);
  }
  return root;
}

// The panel of the places. It is drawn for the width its box has once it is on the page (``fit``), and again
// when that width changes: a window made wider, the menu folded away.
function places() {
  if (!view.data.zones.length) return null;
  const scroll = h("div", { class: "flow-scroll" });
  let wide = null;
  const fit = () => {
    const now = scroll.clientWidth || 0;
    if (wide !== null && Math.abs(now - wide) < 1) return;
    wide = now;
    scroll.replaceChildren(placesDrawing(now));
  };
  return { panel: h("section", { class: "panel" }, h("h2", {}, "어디서 어디로"), scroll), scroll, fit };
}

// --- what was done, in time order -----------------------------------------------------------------------

function card(step, refresh) {
  const el = h("li", { class: `step-card st-${step.state}`, tabindex: 0, role: "button" },
    h("p", { class: "meta" }, `${time(step.ts_us)} · ${step.host || "호스트 미상"}`),
    h("p", { class: "step-tactic" }, tacticOf(step.stage), step.technique ? h("span", { class: "mono" }, ` ${step.technique}`) : null),
    h("h3", {}, step.title),
    step.summary ? h("p", { class: "step-summary" }, step.summary) : h("p", { class: "meta" }, "행위 요약 없음"),
    h("div", { class: "node-actions" },
      step.state === "adopted" ? badge("사람 채택", "ok") : badge("AI 제안", "accent"),
      h("button", { type: "button", class: "ghost small", onclick: (e) => { e.stopPropagation(); openEvidence(step.cite, { onChange: refresh }); } }, "원본"),
      h("button", { type: "button", class: "ghost small", onclick: (e) => { e.stopPropagation(); shared.cite = step.cite; location.hash = "#map"; } }, "지도에서 보기"),
      step.state === "adopted" ? null : h("button", { type: "button", class: "small", onclick: (e) => {
        e.stopPropagation();   // a click on the card itself picks it; this one adopts
        act(() => judge({ kind: "chain_step", id: step.step, title: "킬체인 단계 채택", decisions: ["adopt"], onDone: refresh }))();
      } }, "채택")));
  el.addEventListener("click", () => pick(step));
  el.addEventListener("keydown", (e) => { if (pressed(e) && e.target === el) { e.preventDefault(); pick(step); } });
  const mark = () => { const on = shared.cite === step.cite; lit(el, on).setAttribute("aria-pressed", String(on)); };
  mark();
  marks.rest.push(mark);
  return el;
}

function tracks(refresh) {
  const { tracks: rows } = view.data;
  if (!rows.length) return null;
  return h("section", { class: "panel" }, h("h2", {}, "공격자별 킬체인"),
    rows.map((t) => h("div", { class: "track" },
      h("h3", { class: "track-name" }, h("span", { class: `actor-chip ${actorClass(t.actor)}` }, h("i", { "aria-hidden": "true" }), actorName(t.actor)),
        t.actor && actorOf(t.actor) ? (actorOf(t.actor).state === "adopted" ? badge("채택", "ok") : badge("AI 제안", "accent")) : null,
        h("span", { class: "meta" }, ` 단계 ${t.steps.length}`)),
      h("ol", { class: "step-row" }, t.steps.map((uid) => card(stepOf(uid), refresh))))));
}

// --- MITRE ATT&CK ---------------------------------------------------------------------------------------

function matrix() {
  const sel = picked();
  // steps whose tactic is not known are a column of their own: an empty tactic then still means no evidence
  const columns = view.data.unstaged.length ? [...view.data.matrix, { tactic: "", id: "", label: "전술 미정",
    techniques: [{ technique: null, steps: view.data.unstaged,
                   state: view.data.unstaged.every((u) => stepOf(u).state === "adopted") ? "adopted" : "ai" }] }]
    : view.data.matrix;
  const used = columns.filter((c) => c.techniques.length);
  if (!used.length) return null;
  return h("section", { class: "panel" }, h("h2", {}, "MITRE ATT&CK 전술별"),
    h("div", { class: "flow-scroll" }, h("table", { class: "attack-matrix" },
      h("thead", {}, h("tr", {}, columns.map((c) => h("th", { class: c.techniques.length ? "" : "empty" }, c.label, h("span", { class: "mono" }, c.id))))),
      h("tbody", {}, h("tr", {}, columns.map((c) => h("td", {}, c.techniques.flatMap((t) => t.steps.map((uid) => {
        const step = stepOf(uid);
        if (!step) return null;
        return techniqueCard(step, t.technique, sel);
      })))))))));
}

// One step of a cell of the table, each a card of its own stacked under the one before: a cell of the same
// technique (or of none) that folded its steps into one card ("외 2") left the others neither seen nor picked.
// It says whether it is pressed, as a card of the tracks does: lit with every step of the record picked.
export function techniqueCard(step, technique, sel = []) {
  const el = h("button", { type: "button", class: `technique st-${step.state}`, onclick: () => pick(step) },
    h("span", { class: "mono" }, step.technique || technique || "기법 미지정"), h("span", {}, ` ${short(step.title, 28)}`));
  const mark = (now) => { const on = now.some((s) => s.step === step.step); lit(el, on).setAttribute("aria-pressed", String(on)); };
  mark(sel);
  marks.rest.push(mark);
  return el;
}

function render() {
  if (!host || !view.data) return;
  const refresh = () => reload(true);
  if (watching) { watching.disconnect(); watching = null; }
  marks.places = [];
  marks.rest = [];
  if (!view.data.steps.length) {
    clear(host, h("p", { class: "empty" },
      "아직 킬체인 단계가 없습니다. AI가 수사하며 킬체인 단계를 만들면 여기에 공격자별 흐름과 ATT&CK 표가 생깁니다."));
    return;
  }
  const where = places();
  clear(host, where ? where.panel : null, tracks(refresh), matrix());
  if (!where) return;
  where.fit();   // on the page now: its width is known
  if (typeof ResizeObserver === "function") {
    watching = new ResizeObserver(() => where.fit());
    watching.observe(where.scroll);
  }
}

async function reload(force = false) {
  try {
    const data = await api.get("/api/flow");
    if (!force && data.version === view.version) return;
    view.data = data;
    view.version = data.version;
    render();
  } catch (e) { failure(e); }
}

async function tick() {
  if (location.hash !== "#flow" || tab !== "flow") {   // the view is gone: its poll and the watch of its width with it
    clearInterval(timer); timer = null;
    if (watching) { watching.disconnect(); watching = null; }
    return;
  }
  if (document.hidden) return;
  try {
    const { version } = await api.get("/api/changes");
    if (version !== view.version) await reload(true);
  } catch { /* the next tick tries again */ }
}

// The two tabs of the screen: the attack's flow, and the pins and kill chains a person writes by hand (the
// screen 수사 보드 was before; its graph drew again what the flow draws).
const TABS = [["flow", "공격 흐름"], ["edit", "핀 · 킬체인 편집"]];
let tab = "flow";
let next = null;          // the tab the next opening of the screen is on, once (openTab)

// The tab the screen opens on next, once (an address of before the two screens were one: main.js, MOVED). The
// screen opened from its menu afterwards is on the flow again: #board once left 공격 흐름 on its edit tab.
export function openTab(id) {
  if (TABS.some(([known]) => known === id)) next = id;
}

// ``again``: drawn again for a tab of its own, not opened
export default async function flow(root, again = false) {
  if (!again) { tab = next || "flow"; next = null; }
  const body = h("div", {});
  clear(root, tabs(TABS, tab, (id) => { tab = id; flow(root, true).catch(failure); }), body);
  clearInterval(timer); timer = null;
  if (watching) { watching.disconnect(); watching = null; }
  if (tab === "edit") {
    host = null;
    await editPanel(body);
    return;
  }
  host = body;
  view.version = null;
  await reload(true);
  if (host !== body) return;       // another tab (or this screen again) was opened while the flow was read
  const on = body.querySelector(".step-card.on");   // picked on the map: brought into view once
  if (on) on.scrollIntoView({ block: "nearest", inline: "center" });
  clearInterval(timer);
  timer = setInterval(tick, POLL_MS);
}
