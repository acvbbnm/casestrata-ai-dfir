// The third alpha test (2026-12-03), the screens: what a person reads first is the case, a control stays
// where it is, and no screen explains itself. Run by tests/test_core_ux_ui.py:
//   node tests/js/ux_overhaul.test.mjs [name]
import assert from "node:assert/strict";
import fs from "node:fs";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { install, Element } from "./dom_stub.mjs";

install();
const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static");
const load = (name) => import(pathToFileURL(path.join(STATIC, "js", name)).href);
const source = (name) => fs.readFileSync(path.join(STATIC, name), "utf-8");
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

function reply(body) {
  const text = JSON.stringify(body);
  return { ok: true, status: 200, headers: { get: (k) => (k.toLowerCase() === "content-type" ? "application/json" : null) },
           json: async () => JSON.parse(text) };
}
function serve(routes) {
  const asked = [];
  globalThis.fetch = async (url, options = {}) => {
    asked.push(`${options.method || "GET"} ${url}`);
    const [where, query = ""] = String(url).split("?");
    const made = routes[where];
    if (made === undefined) return { ...reply({ code: "E_NOT_FOUND", message: `no ${where}` }), ok: false, status: 404 };
    return reply(typeof made === "function" ? made(new URLSearchParams(query), options) : made);
  };
  return asked;
}
const at = (text) => Date.parse(text) * 1000;

// --- the candidates ------------------------------------------------------------------------------------
const stomp = (why) => ({ candidate_uid: "cand_1", kind: "timestomp", target: "fs:" + "0".repeat(32), state: "open", judgment: null,
                          proposals: [], why: { host: "dc01", path: "FileShare\\Secret\\Beth_Secret.txt", cites: [], ...why } });

test("a time-stomping candidate says which times disagree, and never that a time is before itself", async () => {
  const { whyText } = await load("screens/candidates.js");
  const created = whyText(stomp({ si_created_us: at("2020-09-18T23:33:54Z"), fn_created_us: at("2020-09-19T03:34:56Z"),
                                  usec_zero: true, reason: "usec_zero", reasons: ["usec_zero"], made_near: 7 })).join(" ");
  assert.match(created, /\$SI 생성이 \$FN 생성보다 이릅니다\(2020-09-18 23:33:54Z < 2020-09-19 03:34:56Z\)/);
  assert.match(created, /초 미만이 0/);
  const same = at("2020-09-18T23:33:54Z");
  const modified = whyText(stomp({ si_created_us: same, fn_created_us: same, si_modified_us: at("2020-09-01T00:00:00Z"),
                                   fn_modified_us: at("2020-09-18T23:33:54Z") })).join(" ");
  assert.match(modified, /\$SI 수정이 \$FN 수정보다 이릅니다\(2020-09-01 00:00:00Z < 2020-09-18 23:33:54Z\)/);
  assert.ok(!/생성이 \$FN 생성보다/.test(modified), "the creation is not said to be earlier when it is the same");
  for (const text of [created, modified]) {
    const pair = /\(([^()<]+) < ([^()<]+)\)/.exec(text);
    assert.ok(pair && pair[1] !== pair[2], `a time is not before itself: ${text}`);
  }
  const forward = whyText(stomp({ si_created_us: at("2020-09-20T00:00:00Z"), fn_created_us: at("2020-09-19T00:00:00Z"),
                                  reason: "si_after_fn", reasons: ["si_after_fn"] })).join(" ");
  assert.match(forward, /\$SI 생성이 \$FN 생성보다 늦습니다/);
  assert.ok(!/usec_zero|si_after_fn|made_near/.test(created + forward), "no name of the server's is read");
  // a program at the top of a disk is said to be there, not "in a folder a user writes to"
  const top = whyText(stomp({ path: "drop.exe", si_created_us: at("2020-09-18T23:33:54.5Z"), fn_created_us: at("2020-09-19T03:34:56Z"),
                              reason: "root_exec", reasons: ["root_exec"] })).join(" ");
  assert.match(top, /폴더 없이 디스크 맨 위에 놓인 실행 파일입니다/);
  assert.ok(!/root_exec|사용자가 쓰는 폴더/.test(top), top);
});

test("a listing of candidates that was cut says which were kept, not that the tool gave up", async () => {
  const { noteText } = await load("notes.js");
  const cut = noteText({ code: "timestomp_cut", listed: 10000, total: 23000, stopped_by: "limit" });
  assert.match(cut, /23,000건 가운데 \$SI 생성 시각이 늦은 10,000건/);
  assert.ok(!/건만 보았습니다/.test(cut));
  assert.match(noteText({ code: "timestomp_cut", listed: 0, total: null, stopped_by: "time_budget" }), /시간 안에/);
  // a result whose files' table was read out of time is said to have stopped on its time, not on "a limit"
  assert.match(noteText({ code: "scan_incomplete", stopped_by: "time_budget" }), /\(시간 예산에서 멈춤\)/);
});

function candidatesPage(items) {
  return { items, total: items.length, offset: 0, limit: 100, has_more: false, notes: [],
           counts_by_kind: { timestomp: items.length }, counts_by_state: { open: items.length }, kinds_present: ["timestomp"] };
}

test("the column that says why is named 이유, and the AI's proposals have a column only when there is one", async () => {
  const { default: render } = await load("screens/candidates.js");
  const one = stomp({ si_created_us: 1, fn_created_us: 2 });
  serve({ "/api/candidates": candidatesPage([one]) });
  const root = new Element("div");
  await render(root);
  let heads = root.byTag("th").map((th) => th.textContent);
  assert.ok(heads.includes("이유") && !heads.includes("왜"), heads.join("|"));
  assert.ok(!heads.includes("AI 제안"), "no column of proposals when no row has one");
  serve({ "/api/candidates": candidatesPage([one, { ...one, candidate_uid: "cand_2", proposals: [{ proposal: "킬체인 3단계에 연결" }] }]) });
  await render(root);
  heads = root.byTag("th").map((th) => th.textContent);
  assert.ok(heads.includes("AI 제안") && root.textContent.includes("킬체인 3단계에 연결"));
});

// --- the map ---------------------------------------------------------------------------------------------
function mapData() {
  const ev = (n) => `ev:${String(n).padStart(32, "0")}`;
  const point = (id, kind, label, extra = {}) => ({ id, kind, label, state: "ai", order: null, time: null, star: false, actors: [],
                                                    evidence_count: 0, why: {}, steps: [], ...extra });
  const time = (us) => ({ ts_us: us, tz_conf: "exact", host: "dc01", label: "" });
  return {
    points: [
      point(ev(1), "evidence", "RDP 로그온", { star: true, order: 10, time: time(at("2020-09-19T02:21:00Z")), steps: [1],
        items: [{ kind: "chain_step", id: "stp_1", decision: null, approval_uid: null }],
        claim: { source: "chain_step", summary: "RDP 로그온", detail: "외부 주소에서 Administrator로 들어왔다", technique: "T1021.001",
                 stage: "lateral_movement", basis: ["direct_reference"], citations: { cites: [ev(1)] } } }),
      point(ev(2), "evidence", "coreupdater 서비스 설치", { order: 20, time: time(at("2020-09-19T03:24:00Z")), steps: [2] }),
      point("dead:3", "dead_end", "한 시간 차이를 다른 세션으로 검증", { state: "closed", steps: [3, 4, 5, 6, 7, 8, 9],
        step_ids: [3, 4, 5, 6, 7, 8, 9], repeat_count: 7, tools: [{ tool: "search", count: 6 }, { tool: "query_events", count: 1 }] }),
    ],
    lines: [
      { from: ev(1), to: ev(2), kind: "explore", tool: "get_event", because: "직후 기록", state: "ai", step: 2, count: 2 },
      { from: ev(1), to: "dead:3", kind: "explore", tool: "search", because: "한 시간 차이를 다른 세션으로 검증", state: "closed",
        step: 3, count: 7, tools: [{ tool: "search", count: 6 }, { tool: "query_events", count: 1 }] },
    ],
    actors: [], bands: [], stages: [], undated: [], version: "v1",
  };
}
async function openMap() {
  const data = mapData();
  const asked = serve({ "/api/map": data, "/api/focus": { human: { payload: null }, ai: { payload: null } },
                        "/api/changes": { version: "v1" }, "/api/graph/near": { lines: [], total: 0, truncated: false } });
  globalThis.location.hash = "#map";
  const map = await load("screens/map.js");
  const root = new Element("div");
  await map.default(root);
  return { map, root, data, asked };
}

test("the map opens at min: the way of the case without the looks that found nothing, and min and max both show", async () => {
  const { root } = await openMap();
  const points = () => root.querySelectorAll(".pt");
  // min: the kill chain step alone; the record the AI only looked at and the dead end are max's (patch 5-2)
  assert.equal(points().length, 1, "a dead end and a record off the kill chain are not drawn at min");
  assert.ok(points()[0].classList.contains("pt-path"));
  const toggle = root.querySelector(".seg");
  const [min, max] = toggle.byTag("button");
  assert.deepEqual([min.textContent, max.textContent], ["min", "max"]);
  assert.deepEqual([min.getAttribute("aria-pressed"), max.getAttribute("aria-pressed")], ["true", "false"]);
  await max.click();
  assert.equal(points().length, 3);
  const aside = points().find((g) => g.textContent.includes("coreupdater"));
  assert.ok(aside.classList.contains("pt-aside"), "a record off the kill chain is a small hollow point at max");
  assert.equal(aside.byTag("circle")[0].getAttribute("r"), "4.5");
  assert.equal(points()[0].byTag("circle")[0].getAttribute("r"), "8");
  const cross = points().find((g) => g.textContent.includes("한 시간 차이"));
  assert.ok(cross.textContent.includes("×7"), "seven looks are one cross that says seven");
  const again = root.querySelector(".seg").byTag("button");
  assert.deepEqual(again.map((b) => b.textContent), ["min", "max"]);
  assert.deepEqual(again.map((b) => b.getAttribute("aria-pressed")), ["false", "true"]);
  await again[0].click();                                      // left as it was found for the tests after this
});

test("the tools of the map keep one order, and the clock has a place of its own that does not grow", async () => {
  const { map, root } = await openMap();
  const view = root.querySelector(".map-view");
  const order = view.all().filter((el) => el.tagName === "BUTTON").map((b) => b.getAttribute("aria-label") || b.textContent);
  assert.deepEqual(order, ["min", "max", "축소", "확대", "전체 맞춤"]);
  const live = root.querySelector(".map-live");
  assert.ok(live && !view.all().includes(live), "the clock is no neighbour of the buttons");
  const morning = map.liveText(new Date(2026, 11, 3, 5, 28, 1)), night = map.liveText(new Date(2026, 11, 3, 23, 8, 59));
  assert.equal(morning, "실시간 · 05:28:01");
  assert.equal(morning.length, night.length, "the same width at any hour");
  assert.match(source("app.css"), /\.map-live\s*\{[^}]*width:\s*\d+ch[^}]*text-align:\s*right/);
});

test("a click on a point changes the point and the panel, and draws nothing again", async () => {
  const { root, data, asked } = await openMap();
  await root.querySelector(".seg").byTag("button")[1].click();     // max: both records are drawn
  const drawing = root.querySelector(".map");
  const panel = root.querySelector(".map-panel");
  const toolbar = root.querySelector(".map-tools");
  const first = root.querySelectorAll(".pt")[0];
  const before = asked.length;
  await first.click();
  assert.equal(root.querySelector(".map"), drawing, "the same drawing");
  assert.equal(root.querySelector(".map-panel"), panel, "the same panel");
  assert.equal(root.querySelector(".map-tools"), toolbar, "the same toolbar");
  assert.ok(first.classList.contains("sel"));
  assert.ok(panel.textContent.includes("RDP 로그온"));
  assert.deepEqual(asked.slice(before).filter((a) => !a.startsWith("PUT /api/focus")), [], "nothing is asked of the server to show it");
  await root.querySelectorAll(".pt")[1].click();
  assert.ok(!first.classList.contains("sel") && root.querySelectorAll(".pt")[1].classList.contains("sel"));
  assert.ok(panel.textContent.includes("coreupdater") && !panel.textContent.includes("외부 주소에서"));
  await root.querySelectorAll(".pt")[1].click();               // picked again: let go
  assert.ok(!root.querySelectorAll(".pt").some((g) => g.classList.contains("sel")));
  assert.equal(data.points.length, 3);
  await root.querySelector(".seg").byTag("button")[0].click();     // left at min for the tests after this
});

test("the panel says what the point is in the case first, and how the AI came to it is folded", async () => {
  const { root } = await openMap();
  const panel = root.querySelector(".map-panel");
  await root.querySelectorAll(".pt")[0].click();
  const text = panel.textContent;
  for (const part of ["외부 주소에서 Administrator로 들어왔다", "T1021.001", "체인 단계 채택", "공격 흐름에서 보기", "원본 보기"]) {
    assert.ok(text.includes(part), `the panel says ${part}`);
  }
  const claim = panel.querySelector(".claim");
  const trail = panel.querySelector(".ai-trail");
  assert.ok(claim && trail);
  const order = panel.all();
  assert.ok(order.indexOf(claim) < order.indexOf(panel.querySelector(".node-actions")), "the claim is above the buttons");
  assert.ok(order.indexOf(panel.querySelector(".node-actions")) < order.indexOf(trail), "... and the AI's way below them");
  assert.equal(trail.tagName, "DETAILS");
  assert.ok(!trail.hasAttribute("open"), "folded until a person opens it");
  assert.equal(trail.byTag("summary")[0].textContent, "AI 탐색 과정 (9회)");
  assert.ok(trail.textContent.includes("search × 6") && trail.textContent.includes("get_event × 2"));
  assert.equal(trail.byTag("li").length, 2, "seven looks are one line");
  await root.querySelectorAll(".pt")[0].click();
});

// patch 9-2-1: "핵심 근거" said "이웃 단계와 같은 값으로 직접 이어짐 · 근거 4432건", and nobody could tell why two steps
// were one attack. A link now says what the AI wrote of it and what the two records hold alike, each value with how
// many records of the case hold it, out of how many, so a person weighs it in a case of any size.
test("a chain link says what the AI wrote of it and what the two records hold alike, counted in the case", async () => {
  const data = mapData();
  const other = data.points[1].id;
  const tie = (value, records, field, other_field = field, whole = true, why = null) =>
    ({ value, records, field, other_field, whole, why });
  data.points[0].evidence_count = 4432;
  data.points[0].claim.links = [
    { way: "next", other, basis: "direct_reference", because: "같은 Exchange SessionId", state: "ai",
      ties: { compared: true, shared: [tie("attacker@gmail.com", 2, "rule_from", "rule_blind_copy_to"),
                                       tie("637a72b7-3f4e", 8, "cloud_session"),
                                       tie("2001:db8::1", 2, "src_ip", "src_ip", false, "index"),
                                       tie("Exchange", 50000, "provider", "provider", false, "cap"),
                                       tie("0873ee4d-d342", null, "host", "host", false, "budget"),
                                       tie("::", null, "process_name", "process_name", false, "no_terms")],
              more: 1, total: 9611, count_cap: 50000 } },
    { way: "previous", other, basis: "temporal_hypothesis", because: "시간상 다음", state: "ai",
      ties: { compared: true, shared: [], more: 0, total: 9611, count_cap: 50000 } },
    { way: "previous", other, basis: "temporal_hypothesis", because: null, state: "ai",
      ties: { compared: false, why: "not_event" } },
    { way: "previous", other, basis: "temporal_hypothesis", because: null, state: "ai",
      ties: { compared: false, why: "too_many_links", links_max: 60 } },
    { way: "previous", other, basis: "temporal_hypothesis", because: null, state: "ai",
      ties: { compared: false, why: "not_asked" } },
  ];
  serve({ "/api/map": data, "/api/focus": { human: { payload: null }, ai: { payload: null } },
          "/api/changes": { version: "v1" }, "/api/graph/near": { lines: [], total: 0, truncated: false } });
  globalThis.location.hash = "#map";
  const map = await load("screens/map.js");
  const root = new Element("div");
  await map.default(root);
  await root.querySelectorAll(".pt")[0].click();
  const claim = root.querySelector(".map-panel .claim");
  const [ahead, behind, unread, many, unasked] = claim.querySelector(".claim-links").byTag("li").filter((li) => li.querySelector(".link-head"));
  const said = ahead.textContent;
  for (const part of ["→ 다음 단계", "AI 설명: 같은 Exchange SessionId", "사건 기록 9,611건 가운데 드문 값부터",
                      "rule_from = rule_blind_copy_to", "attacker@gmail.com", "사건 기록 2건", "cloud_session", "사건 기록 8건",
                      "사건 기록 2건 이상(정규화 값이 원본 표기와 달라 색인으로 다 찾지 못함)",
                      "사건 기록 50,000건 이상(후보 50,000건까지만 셈)", "호스트", "건수를 아직 세지 못함(지도를 다시 열면 셉니다)",
                      "건수를 셀 수 없음(색인에서 찾을 낱말이 없는 값)", "같은 값 1개 더"]) {
    assert.ok(said.includes(part), `the link says ${part}: ${said}`);
  }
  assert.ok(said.indexOf("attacker@gmail.com") < said.indexOf("637a72b7"), "the rarest first, as the server ordered them");
  assert.ok(behind.textContent.includes("← 이전 단계") && behind.querySelector(".warn-text")
            && behind.textContent.includes("AI 설명만으로 서 있으니"), "nothing alike: said, not left blank");
  assert.ok(unread.textContent.includes("이벤트가 아닌 것") && !unread.querySelector(".warn-text"));
  assert.ok(many.textContent.includes("60개까지라"));
  assert.ok(unasked.textContent.includes("대조하지 않았습니다") && !unasked.textContent.includes("이벤트가 아닌 것"));
  // the rows the AI read are not what the point rests on: said outside "핵심 근거"
  const looked = claim.byTag("p").find((p) => p.textContent.includes("조회해 받은 행"));
  assert.ok(looked && looked.textContent.includes("4432") && !claim.querySelector(".claim-links").textContent.includes("4432"));
  assert.ok(!claim.querySelector(".claim-basis"), "no list of basis codes stands in for the links");
  await root.querySelectorAll(".pt")[0].click();
});

// A server whose token moves as the real one does: with every pick a person makes (the pick is written to it),
// and with what the AI adds. ``beat`` is the poll the screen set going, run by hand.
async function liveMap() {
  const ip = "ip:10.0.0.5";
  const data = mapData();
  data.points.push({ id: ip, kind: "entity", label: "10.0.0.5", state: "ai", order: null, time: null, star: false, actors: [],
                     evidence_count: 0, why: {}, steps: [10] });
  data.lines.push({ from: data.points[0].id, to: ip, kind: "explore", tool: "pivot", because: "들어온 주소", state: "ai", step: 10, count: 1 });
  const server = { version: 1, data };
  serve({ "/api/map": () => ({ ...server.data, version: `v${server.version}` }),
          "/api/focus": (_query, options) => { if (options.method === "PUT") server.version += 1;
                                               return { human: { payload: null }, ai: { payload: null } }; },
          "/api/changes": () => ({ version: `v${server.version}` }),
          "/api/graph/near": { lines: [{ type: "logon", from: "10.0.0.5", to: "dc01", events: 3, cite: null }], total: 1, truncated: false } });
  globalThis.location.hash = "#map";
  const kept = globalThis.setInterval;
  let beat = null;
  globalThis.setInterval = (fn) => { beat = fn; return 0; };
  const map = await load("screens/map.js");
  const root = new Element("div");
  try { await map.default(root); } finally { globalThis.setInterval = kept; }
  await root.querySelector(".seg").byTag("button")[1].click();              // max: every point is drawn
  const point = () => root.querySelectorAll(".pt").find((g) => g.textContent.includes("10.0.0.5"));
  if (point().classList.contains("sel")) await point().click();             // whatever a test before this left picked
  const close = async () => {                                               // left as it was found
    if (point().classList.contains("sel")) await point().click();
    await root.querySelector(".seg").byTag("button")[0].click();
  };
  return { root, server, ip, point, beat: () => beat(), close };
}
const same = (a, b) => a.length === b.length && a.every((el, i) => el === b[i]);

test("the poll after a person picked a point draws nothing again: the pick moved the server's token, not the map", async () => {
  const { root, point, beat, close } = await liveMap();
  await point().click();
  const drawing = root.querySelector(".map");
  const points = root.querySelectorAll(".pt");
  const head = root.querySelector(".map-panel .panel-head");
  await beat();
  assert.equal(root.querySelector(".map"), drawing, "the same drawing after the poll");
  assert.ok(same(root.querySelectorAll(".pt"), points), "the same points");
  assert.equal(root.querySelector(".map-panel .panel-head"), head, "the panel is not filled again");
  assert.ok(point().classList.contains("sel"));
  await close();
});

test("what a person opened in the panel stays open, with what it holds, when the AI adds to the map", async () => {
  const { root, server, point, beat, close } = await liveMap();
  await point().click();
  const near = root.querySelector(".map-panel .graph-near");
  near.open = true;
  await near.dispatch("toggle");
  await new Promise((done) => setTimeout(done, 0));
  assert.ok(near.textContent.includes("3건"), near.textContent);
  const drawing = root.querySelector(".map");
  const before = root.querySelectorAll(".pt").length;
  const found = { ...server.data.points[1], id: `ev:${"9".padStart(32, "0")}`, label: "새로 찾은 기록", order: 30, steps: [11] };
  server.data = { ...server.data, points: [...server.data.points, found] };
  server.version += 1;
  await beat();
  assert.notEqual(root.querySelector(".map"), drawing, "new data is drawn");
  assert.equal(root.querySelectorAll(".pt").length, before + 1);
  assert.ok(point().classList.contains("sel"), "the point picked is still the one picked");
  assert.equal(root.querySelector(".map-panel .graph-near"), near, "what was asked of the relation graph is not asked again");
  assert.ok(near.open && near.textContent.includes("3건"));
  await close();
});

test("the map says its words as a person chose them, and explains nothing that is seen", async () => {
  const { root } = await openMap();
  const text = root.textContent;
  assert.ok(text.includes("수사 시작점") && text.includes("공격 경로"));
  for (const gone of ["관측 지점", "여기서 시작", "킬체인 단계를 시간순으로", "곁가지", "왼쪽에서 오른쪽이 시간 순서입니다", "AI가 어떻게 수사했나"]) {
    assert.ok(!text.includes(gone), `"${gone}" is not said`);
  }
  assert.equal(root.querySelector(".case-tabs"), null, "the two views are in the menu, once");
  // with no point picked the panel is one line (it was that line and a paragraph on how to read the map)
  assert.equal(root.querySelector(".map-panel").textContent, "점을 누르면 AI의 주장과 근거가 열립니다.");
  assert.deepEqual(root.querySelector(".map-panel").all().map((el) => el.tagName), ["P"]);
  const { STAR_TEXT } = await load("map_layout.js");
  assert.equal(STAR_TEXT, "수사 시작점 · ");
});

// --- the attack flow -------------------------------------------------------------------------------------
test("the places of the attack fill the width there is, and two of them are not a small drawing at the left", async () => {
  const { spread, BOX_W } = await load("screens/flow.js");
  const two = spread(2, 1560);
  assert.equal(two.width, 1560);
  assert.ok(two.gap > 200 && two.gap <= 520, `the two boxes are ${two.gap} apart`);
  assert.ok(Math.abs(two.left - (1560 - (two.left + 2 * BOX_W + two.gap))) <= 1, "as much room at the left as at the right");
  const many = spread(9, 1100);
  assert.ok(many.width > 1100 && many.gap >= 120, "nine places keep their room and scroll");
  assert.equal(spread(1, 1560).left, (1560 - BOX_W) / 2);
  assert.ok(spread(2, 0).width >= 2 * BOX_W + 120, "with no width known it is its own size");
});

function flowData() {
  const step = (n, zone) => ({ step: `stp_${n}`, cite: `ev:${String(n).padStart(32, "0")}`, zone, title: `단계 ${n}`, summary: "",
                               state: "ai", stage: "execution", technique: null, ts_us: n, host: zone });
  const steps = [step(1, "dc01"), step(2, "ws01")];
  return { steps, actors: [], version: "f1", unstaged: [],
           zones: [{ key: "dc01", kind: "host", label: "dc01", steps: 1 }, { key: "ws01", kind: "host", label: "ws01", steps: 1 }],
           moves: [{ from: "dc01", to: "ws01", steps: ["stp_2"], state: "ai" }],
           tracks: [{ actor: null, steps: ["stp_1", "stp_2"] }],
           matrix: [{ tactic: "execution", id: "TA0002", label: "실행", techniques: [{ technique: null, steps: ["stp_1", "stp_2"], state: "ai" }] }] };
}

test("picking a step of the flow marks it where it stands, and the screen is not drawn again", async () => {
  serve({ "/api/flow": flowData(), "/api/changes": { version: "f1" } });
  globalThis.location.hash = "#flow";
  const { shared } = await load("selection.js");
  shared.cite = null;
  const { default: render } = await load("screens/flow.js");
  const root = new Element("div");
  await render(root);
  const cards = root.querySelectorAll(".step-card");
  const drawing = root.querySelector(".flow-places");
  await cards[1].click();
  assert.equal(root.querySelector(".flow-places"), drawing);
  assert.deepEqual(root.querySelectorAll(".step-card"), cards, "the same cards");
  assert.ok(cards[1].classList.contains("on") && !cards[0].classList.contains("on"));
  assert.equal(cards[1].getAttribute("aria-pressed"), "true");
  assert.ok(root.querySelectorAll(".zone").find((z) => z.textContent.includes("ws01")).classList.contains("on"));
  assert.ok(root.querySelector(".move").classList.contains("on"));
  await cards[1].click();
  assert.ok(!cards[1].classList.contains("on") && !root.querySelector(".move").classList.contains("on"));
  const text = root.textContent;
  for (const gone of ["킬체인 단계가 일어난 곳입니다", "카드를 누르면", "AI가 어떻게 수사했나"]) assert.ok(!text.includes(gone), gone);
  assert.equal(root.querySelector(".case-tabs"), null);
});

test("the flow lets go of what it watched when a person leaves it", async () => {
  serve({ "/api/flow": flowData(), "/api/changes": { version: "f1" } });
  globalThis.location.hash = "#flow";
  const watched = [];
  const keptObserver = globalThis.ResizeObserver, keptInterval = globalThis.setInterval;
  globalThis.ResizeObserver = class { constructor() { this.gone = false; watched.push(this); } observe() {} disconnect() { this.gone = true; } };
  let beat = null;
  globalThis.setInterval = (fn) => { beat = fn; return 0; };
  try {
    const { default: render } = await load("screens/flow.js");
    await render(new Element("div"));
    assert.ok(watched.length >= 1 && !watched.at(-1).gone);
    globalThis.location.hash = "#map";
    await beat();                                                   // the poll finds the screen left
    assert.ok(watched.at(-1).gone, "the width of a screen that is gone is watched no more");
  } finally {
    globalThis.ResizeObserver = keptObserver;
    globalThis.setInterval = keptInterval;
  }
});

test("the attackers' chips stay the ones there are while the attackers are the same, and say which is picked", async () => {
  const data = mapData();
  data.actors = [{ actor_uid: "act_1", name: "공격자 A", color: 0, state: "ai" }];
  serve({ "/api/map": data, "/api/focus": { human: { payload: null }, ai: { payload: null } },
          "/api/changes": { version: "v1" }, "/api/graph/near": { lines: [], total: 0, truncated: false } });
  globalThis.location.hash = "#map";
  const map = await load("screens/map.js");
  const root = new Element("div");
  await map.default(root);
  const chips = root.querySelectorAll(".map-actors button");
  assert.equal(chips.length, 2);
  await chips[1].click();                                         // the map is drawn again for that attacker
  assert.ok(same(root.querySelectorAll(".map-actors button"), chips), "the same chips: the focus stays on the one pressed");
  assert.ok(chips[1].classList.contains("on") && !chips[0].classList.contains("on"));
  await root.querySelector(".map-tools").querySelectorAll(".seg")[0].byTag("button")[1].click();   // max
  assert.ok(same(root.querySelectorAll(".map-actors button"), chips));
  await chips[0].click();
  assert.ok(chips[0].classList.contains("on") && !chips[1].classList.contains("on"));
  await root.querySelector(".seg").byTag("button")[0].click();
});

// --- the shell ---------------------------------------------------------------------------------------------
test("the shell names the screens as a person chose, and asks no question under a title", async () => {
  const page = source("index.html");
  const main = source("js/main.js");
  assert.ok(page.includes(">AI MAP<") && page.includes(">원본 조회<") && page.includes(">실행 이력<"));
  for (const gone of ["수사 지도", "수사관 작업", "AI 관제", "도구 · 실행 이력", "screen-question", "id=\"completeness\""]) {
    assert.ok(!page.includes(gone), `the page has no ${gone}`);
  }
  assert.ok(!/question/.test(main) && !/completeness/.test(main), "no question of a screen, no badge of completeness in the bar");
  const groups = page.split('class="nav-group"').slice(1).map((part) => (part.match(/data-screen=/g) || []).length);
  assert.deepEqual(groups, [3, 2, 4, 1]);                         // 수사 보드 is a tab of 공격 흐름 (patch 5-2)
  const { SCREEN } = await load("labels.js");
  assert.equal(SCREEN.map, "AI MAP");
  assert.equal(SCREEN.tools, "실행 이력");
  assert.match(source("app.css"), /html\s*\{[^}]*scrollbar-gutter:\s*stable/);
  assert.ok(!/#screen\s*\{[^}]*max-width:\s*1440px/.test(source("app.css")), "the screen is as wide as the window");
  for (const [name, text] of [["map.js", source("js/screens/map.js")], ["flow.js", source("js/screens/flow.js")]]) {
    assert.ok(!/caseTabs/.test(text), `${name} draws the two views again`);
  }
});

// --- one screen for what was run, and the chunks of the other screens -------------------------------------
test("실행 이력 is one screen of two tabs, and an address of before opens the tab it meant", async () => {
  serve({ "/api/mission": { runs: [], jobs: [], sessions: [], ai_total: 0, ai_zero: 0 },
          "/api/focus": { human: { payload: { screen: "tools" } }, ai: { payload: null } },
          "/api/streams": { rows: [], total: 0, states: {}, parsers: [] }, "/api/findings": { findings: [] },
          "/api/seal/head": { seq: 12, mac: "ab".repeat(32) }, "/api/ingest": { progress: { total: 0 }, engine: {} } });
  globalThis.location.hash = "#tools";
  const { default: render, openTab } = await load("screens/tools.js");
  openTab("calls");
  const root = new Element("div");
  await render(root);
  const tabs = () => root.all().filter((el) => el.getAttribute("role") === "tab");
  assert.deepEqual(tabs().map((t) => t.textContent), ["AI 호출 이력", "적재 · 승인 체인"]);
  assert.equal(tabs()[0].getAttribute("aria-selected"), "true");
  assert.ok(root.textContent.includes("호출 순서") && !root.textContent.includes("스트림 원장"));
  assert.ok(!root.textContent.includes("AI는 보기를 제안만 합니다"), "what is seen is not explained");
  await tabs()[1].click();
  await new Promise((done) => setTimeout(done, 0));
  assert.equal(tabs()[1].getAttribute("aria-selected"), "true");
  assert.ok(root.textContent.includes("스트림 원장") && root.textContent.includes("승인 체인") && !root.textContent.includes("호출 순서"));
  openTab("no such tab");                                                   // an address nobody knows changes nothing
  await render(root);
  assert.equal(tabs()[1].getAttribute("aria-selected"), "true");
  const main = source("js/main.js");
  assert.match(main, /mission:\s*\["tools",\s*"calls"/, "#mission opens the calls of 실행 이력");
  assert.ok(!/screens\/mission\.js/.test(main), "the shell has no screen of its own for it");
});

test("a hypothesis is headed by three things: its title, where its judgment stands, the evidence for and against", async () => {
  const cite = (n, stance) => ({ cite: `ev:${String(n).padStart(32, "0")}`, stance });
  const node = (extra) => ({ hypothesis_uid: "hyp_1", title: "공격자가 DC에 들어왔다", statement: "RDP로 들어온 뒤 서비스를 설치했다.", origin: "ai",
    proposed_status: "supported", status_reason: "", judgment: null, rev: 3, citations: [cite(1, "supports"), cite(2, "supports"), cite(3, "refutes")],
    expectations: [{ polarity: "expect_present", description: "로그온 기록", template_id: "win_logon_success", latest: { result: "present", reasons: [] } },
                   { polarity: "expect_absent", description: "로그 삭제", template_id: null, latest: null }],
    gaps: [], decisions: [], children: [], ...extra });
  serve({ "/api/reasoning/tree": { tree: [node({}), node({ hypothesis_uid: "hyp_2", title: "피싱으로 들어왔다",
    judgment: { decision: "reject", stale: false, approval_uid: "apr_1" }, citations: [] })] } });
  const { default: render } = await load("screens/reasoning.js");
  const root = new Element("div");
  await render(root);
  const heads = root.querySelectorAll(".node-head");
  assert.equal(heads.length, 2);
  assert.deepEqual(heads[0].childNodes.map((c) => c.textContent),
                   ["공격자가 DC에 들어왔다", "AI 제안: 뒷받침됨 · 사람 판정 전", "근거 2 / 반대 1"]);
  assert.deepEqual(heads[1].childNodes.map((c) => c.textContent), ["피싱으로 들어왔다", "기각 · 사람", "근거 0 / 반대 0"]);
  // what the head no longer says is folded under it, not gone
  const more = root.querySelectorAll(".node-more")[0];
  assert.equal(more.tagName, "DETAILS");
  assert.ok(!more.hasAttribute("open") && more.textContent.includes("rev 3") && more.textContent.includes("AI 초안"));
  // the template of a check is what its line says when pointed at; a check with none says so in a word
  const checks = root.querySelectorAll(".node")[0].byTag("li");
  assert.equal(checks[0].getAttribute("title"), "템플릿 win_logon_success");
  assert.ok(!checks[0].textContent.includes("win_logon_success"));
  assert.ok(checks[1].textContent.includes("자유 술어"));
  // the warning of what a proposal is stays
  assert.ok(root.textContent.includes("AI의 제안 상태는 판정이 아닙니다. 판정은 사람이 잠금 해제 뒤 기록하고, 근거가 바뀌면 stale로 표시됩니다."));
});

test("the scope of what was read is three numbers: read, to be careful with, missing", async () => {
  const { scopeCells } = await load("screens/brief.js");
  const cells = scopeCells({ counts: { interpreted: 41, not_interpreted: 3, untyped: 2, no_records: 1, raw_only: 4, pending: 0,
                                       lost: 2, unsupported: 5 }, unclassified: 7,
                             collectors: [{ missing: [{}, {}] }, { missing: [{}] }] });
  assert.deepEqual(cells.map((c) => [c.title, c.count]), [["정상 해석", 41], ["주의", 10], ["누락", 10]]);
  assert.ok(cells[1].parts.includes("해석 안 됨 3") && cells[1].parts.includes("원문만 4") && !cells[1].parts.some((p) => / 0$/.test(p)));
  assert.ok(cells[2].parts.includes("수집 안 됨 3") && cells[2].parts.includes("미지원 5"));
  assert.equal(cells[1].extra, "그 밖에 분류 안 된 파일 7개", "files are not added to a number of artifacts");
  assert.deepEqual(scopeCells({ counts: {}, unclassified: 0, collectors: [] }).map((c) => c.count), [0, 0, 0]);
  const text = source("js/screens/brief.js");
  assert.ok(text.includes("\"없다\"의 근거가 되지 않습니다"), "the caution about saying none stays");
  assert.ok(!/종류 없음 \$\{counts\.untyped/.test(text), "the seven counts in a sentence are gone");
});

test("the report opens on four things left to do, counted from the case", async () => {
  const { checklist, ready } = await load("screens/report.js");
  const hyp = (decision, stale = false, children = []) => ({ judgment: decision ? { decision, stale } : null, children });
  const cells = checklist({
    tree: [hyp("accept", false, [hyp("reject"), hyp(null)]), hyp("needs_more"), hyp("accept", true)],
    steps: [{ state: "adopted" }, { state: "ai" }, { state: "adopted" }],
    states: { open: 270, proposed: 4, explained: 3, handled: 3 },
    notes: [{ handled: { decision: "apply" } }, { handled: null }],
  });
  assert.deepEqual(cells.map((c) => [c.title, c.done, c.total]),
                   [["가설 판정", 2, 5], ["킬체인 채택", 2, 3], ["남은 후보 처리", 3, 280], ["교차 검토", 1, 2]]);
  assert.deepEqual(cells.map((c) => c.href || null), ["#reasoning", "#flow", "#candidates", null]);
  assert.equal(ready(cells), false);
  const done = checklist({ tree: [hyp("accept")], steps: [{ state: "adopted" }], states: { handled: 9 }, notes: [] });
  assert.equal(ready(done), true, "no candidate left and no opinion open: nothing left");
  assert.equal(ready(checklist({ tree: [], steps: [], states: {}, notes: [] })), false, "a case with nothing judged is not done");

  serve({ "/api/review_notes": { notes: [{ note_uid: "rvn_1", kind: "weak_link", body: "연결이 약합니다", handled: null }] },
          "/api/reasoning/tree": { tree: [hyp("accept"), hyp(null)] }, "/api/flow": { steps: [{ state: "adopted" }, { state: "ai" }] },
          "/api/candidates": { items: [], total: 280, counts_by_state: { open: 277, handled: 3 } },
          "/api/report": { locked: { totals: {}, by: {} }, sections: [], citation_checks: [], snapshots: [] } });
  const { default: render } = await load("screens/report.js");
  const root = new Element("div");
  await render(root);
  const list = root.querySelector(".checklist");
  assert.equal(root.all().find((el) => el.classList.contains("checklist") || el.classList.contains("panel")), list, "before everything else");
  const said = list.querySelectorAll(".check-cell").map((c) => c.textContent);
  assert.deepEqual(said, ["가설 판정1 / 2남음 1", "킬체인 채택1 / 2남음 1", "남은 후보 처리3 / 280남음 277", "교차 검토0 / 1남음 1"]);
  assert.deepEqual(list.querySelectorAll(".check-cell").map((c) => c.getAttribute("href")), ["#reasoning", "#flow", "#candidates", null]);
  const seal = root.byTag("button").find((b) => b.textContent === "보고서 봉인");
  assert.ok(seal.classList.contains("ghost"), "sealing is not what is pressed first while things are left");
  assert.ok(!root.textContent.includes("분석가의 결론을 AI가 검토한 의견입니다"));
});

// --- patch 5-2 (the second alpha test, an O365 case) -------------------------------------------------------
test("each step of a cell of the ATT&CK table is a card of its own, and picks that step", async () => {
  serve({ "/api/flow": flowData(), "/api/changes": { version: "f1" } });
  globalThis.location.hash = "#flow";
  const { shared } = await load("selection.js");
  shared.cite = null;
  const { default: render } = await load("screens/flow.js");
  const root = new Element("div");
  await render(root);
  const cards = root.querySelectorAll(".technique");
  assert.deepEqual(cards.map((c) => c.textContent), ["기법 미지정 단계 1", "기법 미지정 단계 2"], "two cards, not one that says 외 1");
  assert.ok(!root.querySelector(".attack-matrix").textContent.includes("외 "));
  await cards[1].click();
  assert.equal(shared.cite, flowData().steps[1].cite, "the second card picks the second step");
  assert.ok(cards[1].classList.contains("on") && !cards[0].classList.contains("on"));
  await cards[1].click();
});

test("공격 흐름 has a tab to edit the pins and kill chains, and #board opens it", async () => {
  serve({ "/api/flow": flowData(), "/api/changes": { version: "f1" },
          "/api/board": { pins: [], annotations: [], saved_searches: [],
                          chains: [{ chain_uid: "chn_1", name: "4월 침입", description: null, rev: 1, origin: "ai", judgment: null,
                                     links: [], steps: [{ step_uid: "stp_1", position: 1, title: "규칙 생성", stage: "collection",
                                                          technique: "T1114.003", cite: "ev:1", origin: "ai", judgment: null, refs: [] }] }] } });
  globalThis.location.hash = "#flow";
  const { default: render, openTab } = await load("screens/flow.js");
  openTab("edit");
  const root = new Element("div");
  await render(root);
  await new Promise((done) => setTimeout(done, 0));
  const tabs = () => root.all().filter((el) => el.getAttribute("role") === "tab");
  assert.deepEqual(tabs().map((t) => t.textContent), ["공격 흐름", "핀 · 킬체인 편집"]);
  assert.equal(tabs()[1].getAttribute("aria-selected"), "true");
  assert.ok(root.textContent.includes("4월 침입") && root.textContent.includes("T1114.003") && root.textContent.includes("새 킬체인"));
  assert.ok(root.byTag("button").some((b) => b.textContent === "고치기"), "a step is edited from its row");
  await tabs()[0].click();
  await new Promise((done) => setTimeout(done, 0));
  assert.ok(root.querySelector(".attack-matrix"), "the first tab is the flow");
  const main = source("js/main.js");
  assert.match(main, /board:\s*\["flow",\s*"edit"/, "#board opens the edit tab of 공격 흐름");
  assert.ok(!source("index.html").includes('data-screen="board"'), "수사 보드 is no menu of its own");
});

// --- patch 6-1 ------------------------------------------------------------------------------------------------
test("공격 흐름 opened again from its menu is on the flow tab, whatever tab #board opened before", async () => {
  serve({ "/api/flow": flowData(), "/api/changes": { version: "f1" },
          "/api/board": { pins: [], annotations: [], saved_searches: [], chains: [] } });
  globalThis.location.hash = "#flow";
  const { default: render, openTab } = await load("screens/flow.js");
  openTab("edit");
  const first = new Element("div");
  await render(first);
  await new Promise((done) => setTimeout(done, 0));
  const tabsOf = (root) => root.all().filter((el) => el.getAttribute("role") === "tab");
  assert.equal(tabsOf(first)[1].getAttribute("aria-selected"), "true", "#board opens the edit tab");
  const again = new Element("div");
  await render(again);                                            // the menu's 공격 흐름, later
  assert.equal(tabsOf(again)[0].getAttribute("aria-selected"), "true");
  assert.ok(again.querySelector(".attack-matrix"), "the flow, not the edit tab left over");
});

test("a card of the ATT&CK table says it is pressed, and every step of the cite picked is lit", async () => {
  const data = flowData();
  data.steps[1].cite = data.steps[0].cite;                         // two steps on one record
  serve({ "/api/flow": data, "/api/changes": { version: "f1" } });
  globalThis.location.hash = "#flow";
  const { shared } = await load("selection.js");
  shared.cite = null;
  const { default: render } = await load("screens/flow.js");
  const root = new Element("div");
  await render(root);
  const cards = root.querySelectorAll(".technique");
  assert.equal(cards[0].getAttribute("aria-pressed"), "false");
  await cards[1].click();
  assert.ok(cards[0].classList.contains("on") && cards[1].classList.contains("on"), "both steps of the record");
  assert.equal(cards[1].getAttribute("aria-pressed"), "true");
  assert.ok(root.querySelectorAll(".zone").every((z) => z.classList.contains("on")), "the places of both steps");
  assert.ok(root.querySelector(".move").classList.contains("on"));
  await cards[1].click();
  assert.equal(cards[1].getAttribute("aria-pressed"), "false");
});

test("min keeps the kill chain, the hypotheses, what a person adopted and the starts next to them", async () => {
  const { pathIds, layout } = await load("map_layout.js");
  const p = (id, extra = {}) => ({ id, kind: "evidence", label: id, state: "ai", order: null, time: null, star: false,
                                   actors: [], steps: [], ...extra });
  const step = [{ kind: "chain_step", id: "stp_1" }];
  const points = [p("a", { items: step }), p("b", { star: true }), p("c"), p("hyp:h", { kind: "hypothesis", state: "hypothesis" }),
                  p("d", { state: "adopted", items: [{ kind: "pin", id: "pin_1" }] }), p("e", { star: true })];
  const lines = [{ from: "b", to: "a", kind: "explore" }, { from: "a", to: "c", kind: "explore" }, { from: "e", to: "c", kind: "explore" }];
  assert.deepEqual([...pathIds(points, lines)].sort(), ["a", "b", "d", "hyp:h"]);
  assert.equal(pathIds([p("x"), p("y", { star: true })], []), null, "nothing of the attack yet: every point stays");
  const shown = layout({ points, lines, bands: [] }, { branches: false }).nodes.map((n) => n.p.id).sort();
  assert.deepEqual(shown, ["a", "b", "d", "hyp:h"]);
  assert.equal(layout({ points, lines, bands: [] }, { branches: true }).nodes.length, 6);
});

test("a record on the map is kept as a pin or put on the attack's way, two buttons", async () => {
  const { root } = await openMap();
  await root.querySelector(".seg").byTag("button")[1].click();
  const record = root.querySelectorAll(".pt").find((g) => g.textContent.includes("coreupdater"));
  await record.click();
  const said = root.querySelector(".map-panel").byTag("button").map((b) => [b.textContent, b.classList.contains("ghost")]);
  assert.ok(said.some(([t, ghost]) => t === "공격 경로에 추가" && !ghost));
  assert.ok(said.some(([t, ghost]) => t === "핀으로 저장" && ghost));
  assert.ok(!said.some(([t]) => t === "사실로 올리기"));
  await record.click();
  await root.querySelector(".seg").byTag("button")[0].click();
  const step = root.querySelectorAll(".pt")[0];
  await step.click();                                              // a step of a chain already: neither
  assert.ok(!root.querySelector(".map-panel").byTag("button").some((b) => b.textContent === "공격 경로에 추가"));
  await step.click();
  const { stepRequests, NEW_CHAIN } = await load("common.js");
  assert.deepEqual(stepRequests("ev:1", { chain: "chn_1", title: "규칙", stage: "collection", technique: "", summary: "" }),
                   { chain: null, step: { chain_uid: "chn_1", cite: "ev:1", title: "규칙", stage: "collection", technique: null, summary: null } });
  const made = stepRequests("ev:1", { chain: NEW_CHAIN, name: "6월 침입", title: "규칙", stage: "", technique: "T1114.003", summary: "" });
  assert.deepEqual(made.chain, { name: "6월 침입" });
  assert.equal(made.step.chain_uid, undefined, "the step waits for the new chain's ID");
  assert.equal(made.step.technique, "T1114.003");
});

const only = process.argv[2];
let failed = 0;
for (const [name, fn] of tests) {
  if (only && !name.includes(only)) continue;
  try { await fn(); console.log(`ok   ${name}`); }
  catch (e) { failed += 1; console.log(`FAIL ${name}\n     ${String(e && e.stack || e).split("\n").slice(0, 6).join("\n     ")}`); }
}
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
