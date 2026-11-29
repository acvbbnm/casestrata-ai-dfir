// 수사 지도 (docs/design/PRODUCT_FLOW_AND_UI.md 2.A, second redesign of 2026-11-29): how the AI worked, with time
// running left to right (order, not the gap between times). The lines are the way it went, a jump back to an
// earlier record included; a hypothesis or a value it asked about sits above the record the question started
// from. The attack's way (the kill chain steps in time order) runs through it in the accent colour.
import * as api from "../api.js";
import { caseTabs, ensureUnlocked, judge, openEvidence, pinDialog, revoke } from "../common.js";
import { act, badge, choice, clear, dialog, failure, field, h, kv, short, text, time, toast } from "../ui.js";
import { TOP, label, layout } from "../map_layout.js";
import { shared } from "../selection.js";

const NS = "http://www.w3.org/2000/svg";
const STATE_TEXT = { adopted: "사람 채택", ai: "AI 근거", hypothesis: "가설", closed: "끊긴 길" };
const KIND_TEXT = { evidence: "증거", entity: "값", hypothesis: "가설", dead_end: "막다른 길" };
const CONF_TEXT = { exact: "정확", derived: "근거로 계산", assumed: "추정", ambiguous: "시간대 미정" };
const POLL_MS = 2000;
const ZOOM_MIN = 0.4;
const FIT_MIN = 0.5;      // the whole map fits the screen down to this; below it the map scrolls
const TEXT_MIN = 0.85;    // labels are drawn at no less than this share of their size, however far it zooms out

// fit: the zoom follows the width of the screen (the first view, and "전체 맞춤") until the person zooms
const view = { data: null, version: null, selected: null, actor: null, branches: true, zoom: 1, fit: true, box: null,
               highlight: new Set() };

const textScale = () => (view.zoom < TEXT_MIN ? TEXT_MIN / view.zoom : 1);
const labelChars = () => (view.zoom < TEXT_MIN ? 14 : 22);
let timer = null;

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

function shape(n, data) {
  const p = n.p;
  const cls = `pt st-${p.state} ${actorClass(data, p.actors)}${n.dim ? " dim" : ""}${view.selected === p.id ? " sel" : ""}` +
              `${view.highlight.has(p.id) ? " hl" : ""}`;
  const g = svg("g", { class: cls, transform: `translate(${n.x},${n.y})`, tabindex: 0, role: "button",
                       "aria-label": `${KIND_TEXT[p.kind]} ${p.label} (${STATE_TEXT[p.state]})` });
  if (p.kind === "hypothesis") g.append(svg("polygon", { points: "0,-10 10,0 0,10 -10,0" }));
  else if (p.kind === "dead_end") g.append(svg("path", { d: "M-6,-6 L6,6 M6,-6 L-6,6", class: "x" }));
  else g.append(svg("circle", { r: p.kind === "entity" ? 6 : 8 }));
  if (p.star) g.append(svg("circle", { r: 14, class: "star" }));
  // the label to the right, where time goes on; the layout keeps the room it takes in its row free
  g.append(svg("text", { x: 14, y: 4, "text-anchor": "start" },
    p.star ? svg("tspan", { class: "star-label" }, "관측 지점 · ") : null, label(p, labelChars())));
  const pick = () => select(p.id);
  g.addEventListener("click", pick);
  g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
  return g;
}

function edge(e, data) {
  const { l, a, b } = e;
  const near = !e.tree && view.selected && (l.from === view.selected || l.to === view.selected);
  const mid = (a.x + b.x) / 2;
  const d = `M${a.x},${a.y} C${mid},${a.y} ${mid},${b.y} ${b.x},${b.y}`;
  // the way the AI went is neutral: no attacker's colour, nor the dotted pattern that stands for one
  const actor = e.tree ? "" : ` ${actorClass(data, b.p.actors.filter((x) => a.p.actors.includes(x)))}`;
  const cls = `ln k-${l.kind} st-${l.state}${actor}` +
              `${l.basis === "temporal_hypothesis" ? " temporal" : ""}${e.dim ? " dim" : ""}` +
              `${e.tree ? "" : " cross"}${near ? " near" : ""}${e.back ? " back" : ""}`;
  const path = svg("path", { d, class: cls });
  if (l.kind === "chain") path.addEventListener("click", () => selectLine(l));
  path.append(svg("title", {}, [e.back ? "앞선 기록으로 거슬러 감" : null, l.tool, l.because, l.basis].filter(Boolean).join(" · ")));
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
  const box = layout(data, { branches: view.branches, actor: view.actor, k, chars: labelChars() });
  view.box = box;
  // a group, not an image: its points are buttons a screen reader reaches with Tab
  const root = svg("svg", { class: "map", width: Math.ceil(box.width * view.zoom), height: Math.ceil(box.height * view.zoom),
                            viewBox: `0 0 ${box.width} ${box.height}`, role: "group",
                            "aria-label": "AI 수사 지도. 왼쪽에서 오른쪽으로 시간 순서, 가설과 값은 출발한 기록 위. 점은 Tab으로 옮겨 가며 Enter로 엽니다" });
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
    h("span", { class: "legend-item star" }, h("i", { "aria-hidden": "true" }), "관측 지점(여기서 시작)"),
    h("span", { class: "legend-item attack" }, h("i", { "aria-hidden": "true" }), "공격 경로(킬체인 단계를 시간순으로)"),
    h("span", { class: "legend-item back" }, h("i", { "aria-hidden": "true" }), "앞선 기록으로 거슬러 간 길"),
    h("span", { class: "legend-item" }, "왼쪽에서 오른쪽으로 시간 순서(간격은 실제 시간과 비례하지 않음). 가설과 값은 출발한 기록 위"));
}

function toolbar(data, refresh) {
  const chips = [h("button", { type: "button", class: `ghost small${view.actor ? "" : " on"}`,
                               onclick: () => { view.actor = null; refresh(); } }, "공격자 전체")];
  for (const a of data.actors) {
    chips.push(h("button", { type: "button", class: `ghost small actor-chip ${colorClass(a.color)}${view.actor === a.actor_uid ? " on" : ""}`,
                             onclick: () => { view.actor = view.actor === a.actor_uid ? null : a.actor_uid; refresh(); } },
                 h("i", { "aria-hidden": "true" }), `${a.name}${a.state === "adopted" ? "" : " (AI 제안)"}`));
  }
  return h("div", { class: "map-tools" },
    h("div", { class: "map-actors" }, chips),
    h("div", { class: "map-view" },
      h("button", { type: "button", class: "ghost small", onclick: () => { view.branches = !view.branches; refresh(); } },
        view.branches ? "곁가지 접기" : "곁가지 펼치기"),
      h("button", { type: "button", class: `ghost small${view.fit ? " on" : ""}`, "aria-pressed": String(view.fit),
                    onclick: () => { view.fit = true; refresh(); } }, "전체 맞춤"),
      h("button", { type: "button", class: "ghost small", "aria-label": "축소",
                    onclick: () => { view.fit = false; view.zoom = Math.max(ZOOM_MIN, view.zoom - 0.2); refresh(); } }, "−"),
      h("button", { type: "button", class: "ghost small", "aria-label": "확대",
                    onclick: () => { view.fit = false; view.zoom = Math.min(2, view.zoom + 0.2); refresh(); } }, "+"),
      h("span", { class: "live", id: "map-live" }, "실시간")));
}

function linesOf(data, id) {
  return data.lines.filter((l) => (l.to === id || l.from === id) && l.kind === "explore");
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

function panel(data, refresh) {
  const aside = h("aside", { class: "map-panel", "aria-live": "polite" });
  const p = data.points.find((x) => x.id === view.selected);
  if (!p) {
    clear(aside, h("p", { class: "empty" }, "점을 누르면 AI의 판단과 근거가 여기 열립니다."),
      h("p", { class: "meta" }, "점을 고른 채 Claude 창에서 질문하면 AI가 그 점을 압니다."));
    return aside;
  }
  const isEvidence = p.kind === "evidence";
  const t = p.time;
  const items = p.items || [];
  aside.append(
    h("p", { class: "meta" }, `${KIND_TEXT[p.kind]} · ${STATE_TEXT[p.state]}${p.star ? " · 관측 지점" : ""}`),
    h("h3", {}, p.label),
    kv([["시각", t ? (t.ts_us !== null ? `${time(t.ts_us)} (${CONF_TEXT[t.tz_conf] || t.tz_conf}${yearNote(t)})`
                      : `시간대 미정${t.no_year ? " · 원본에 연도 없음" : ""}`) : null],
        ["호스트", t ? t.host : null], ["참조", h("span", { class: "cite" }, p.id)],
        ["공격자", p.actors.length ? p.actors.map((u) => actorName(data, u)).join(", ") : null],
        ["왜 고려했나", p.why.considered], ["왜 접었나", p.why.closed],
        ["근거 건수", p.evidence_count || null]]));
  const steps = linesOf(data, p.id);
  if (steps.length) {
    const name = (id) => { const q = data.points.find((x) => x.id === id); return short(q ? q.label : id, 30); };
    aside.append(h("h3", {}, "AI가 지나간 길"), h("ol", { class: "steps" }, steps.map((l) => h("li", {},
      h("span", { class: "mono" }, l.tool), " ", l.because || "", l.from === p.id ? ` → ${name(l.to)}` : ` ← ${name(l.from)}`))));
  }
  const kindOf = p.id.split(":", 1)[0];
  if (["ip", "account", "host", "process"].includes(kindOf)) {
    const near = h("div", {}, h("p", { class: "meta" }, "이어진 것을 불러오는 중"));
    aside.append(h("h3", {}, "관계 그래프에서 이어진 것"), near);
    api.get("/api/graph/near", { kind: kindOf, value: p.id.slice(kindOf.length + 1), limit: 12 }).then(({ lines }) => {
      clear(near, lines.length ? h("ul", { class: "steps" }, lines.map((l) => h("li", {},
        `${l.type} ${short(l.from, 28)} → ${short(l.to, 28)} · ${l.events}건 `,
        l.cite ? h("button", { type: "button", class: "ghost small", onclick: () => openEvidence(l.cite, { onChange: refresh }) }, "근거") : null)))
        : h("p", { class: "meta" }, "관계 그래프에 이어진 것이 없습니다."));
    }).catch(failure);
  }
  const actions = h("div", { class: "node-actions" });
  if (isEvidence && !p.missing) actions.append(h("button", { type: "button", class: "ghost small", onclick: () => openEvidence(p.id, { onChange: refresh }) }, "원본 보기"));
  if (items.some((it) => it.kind === "chain_step")) {
    actions.append(h("button", { type: "button", class: "ghost small", onclick: () => { shared.cite = p.id; location.hash = "#flow"; } },
      "공격 흐름에서 보기"));
  }
  if (t && t.host && t.no_year) {
    actions.append(h("button", { type: "button", class: "small", onclick: act(() => zoneDialog(t.host, { year: true })) }, "연도·시간대 지정"));
  }
  for (const it of items) actions.append(...itemButtons(it, refresh));
  if (isEvidence && !items.length) {
    actions.append(h("button", { type: "button", class: "small", onclick: act(() => pinDialog(p.id, null, refresh)) }, "사실로 올리기"));
  }
  if (data.actors.length) {
    const pick = h("select", { "aria-label": "공격자 고르기" }, data.actors.map((a) => h("option", { value: a.actor_uid }, a.name)));
    actions.append(pick, h("button", { type: "button", class: "ghost small", onclick: act(async () => {
      if (!(await ensureUnlocked())) return;
      const ref = p.id.startsWith("hyp:") || p.id.startsWith("dead:") ? null : p.id;
      if (!ref) throw new Error("가설과 막다른 길은 공격자에 넣지 않습니다");
      await api.post("/api/actors", { actor_uid: pick.value, add: [ref] });
      toast("공격자에 넣었습니다. 채택한 공격자라면 다시 확인이 필요합니다.");
      refresh();
    }) }, "공격자에 넣기"));
  }
  aside.append(actions);
  return aside;
}

function selectLine(l) {
  const it = l.item;
  if (!it) return;
  judge({ kind: "chain_link", id: it.id, title: `연결 채택 (${l.basis === "temporal_hypothesis" ? "시간 순서뿐" : l.basis === "direct_reference" ? "직접 연결" : "교차 확인"})`,
          decisions: ["adopt"], onDone: () => reload(true) });
}

function select(id) {
  view.selected = view.selected === id ? null : id;
  shared.cite = view.selected;
  const p = view.data && view.data.points.find((x) => x.id === view.selected);
  api.put("/api/focus", { payload: { screen: "map", selected: view.selected, label: p ? p.label : null } }).catch(() => {});
  render();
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

let host = null;

function render() {
  if (!host || !view.data) return;
  const data = view.data;
  const refresh = () => reload(true);
  const scroll = host.querySelector(".map-scroll");
  const keep = scroll ? [scroll.scrollLeft, scroll.scrollTop] : [0, 0];
  if (!data.points.length) {
    clear(host, caseTabs("map"), toolbar(data, render), h("p", { class: "empty" },
      "아직 지도에 점이 없습니다. Claude에게 \"CaseStrata로 이 사건을 수사해\"라고 맡기면 AI가 살펴본 단서와 가설이 여기 자라납니다."));
    return;
  }
  clear(host, caseTabs("map"), toolbar(data, render),
    h("div", { class: "map-grid" }, h("div", { class: "map-scroll" }, drawn(data)), panel(data, refresh)),
    legend(), actorsPanel(data, refresh), undatedPanel(data));
  const next = host.querySelector(".map-scroll");
  if (next && view.fit && view.box) {   // the whole map in the width of the screen, then drawn at that zoom
    const tall = Math.max(360, window.innerHeight - next.getBoundingClientRect().top - 24);
    // labels drawn larger when zoomed out take more room, so the layout moves with the zoom: a few rounds settle it
    for (let round = 0; round < 3; round += 1) {
      const zoom = Math.min(1, Math.max(FIT_MIN, Math.min((next.clientWidth - 4) / view.box.width, tall / view.box.height)));
      if (Math.abs(zoom - view.zoom) <= 0.005) break;
      view.zoom = zoom;
      next.replaceChildren(drawn(data));
    }
  }
  if (next) [next.scrollLeft, next.scrollTop] = keep;
}

async function reload(force = false) {
  try {
    const [data, focus] = await Promise.all([api.get("/api/map"), api.get("/api/focus")]);
    const ai = (focus.ai && focus.ai.payload) || {};
    view.highlight = new Set(Array.isArray(ai.highlight) ? ai.highlight : []);
    if (!force && data.version === view.version) return;
    view.data = data;
    view.version = data.version;
    render();
  } catch (e) { failure(e); }
}

async function tick() {
  if (location.hash !== "#map" && location.hash !== "") { clearInterval(timer); timer = null; return; }
  if (document.hidden) return;
  try {
    const { version } = await api.get("/api/changes");
    const live = document.getElementById("map-live");
    if (live) live.textContent = `실시간 · ${new Date().toLocaleTimeString()}`;
    if (version !== view.version) await reload(true);
  } catch { /* the next tick tries again */ }
}

export default async function map(root) {
  host = root;
  view.version = null;
  view.selected = shared.cite;   // what is picked (or no longer picked) on the attack flow is so here too
  await reload(true);
  clearInterval(timer);
  timer = setInterval(tick, POLL_MS);
}
