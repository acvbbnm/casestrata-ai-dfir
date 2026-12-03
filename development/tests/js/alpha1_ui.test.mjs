// The first alpha test with a real case (2026-12-01), the viewer's screens: each fault of the report is
// made to happen here first. Run by tests/test_core_alpha1_ui.py:  node tests/js/alpha1_ui.test.mjs [name]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { install, Element } from "./dom_stub.mjs";

const document = install();
const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static/js");
const load = (name) => import(pathToFileURL(path.join(STATIC, name)).href);
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

function reply(body, headers, ok = true, status = 200) {
  const map = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return { ok, status, headers: { get: (k) => map.get(k.toLowerCase()) ?? null },
           json: async () => JSON.parse(body), blob: async () => new Blob([body], { type: headers["Content-Type"] }) };
}

// --- #12: a file the server sends as JSON is a file --------------------------------------------------
test("a JSON file the server sends for saving is saved, not read as an answer", async () => {
  const api = await load("api.js");
  globalThis.fetch = async () => reply('{"items": [1, 2]}', {
    "Content-Type": "application/json; charset=utf-8", "Content-Disposition": "attachment; filename*=UTF-8''impact.json" });
  const got = await api.post("/api/export/impact", { format: "json" });
  assert.ok(got.blob instanceof Blob, "the file is given as a blob");
  assert.equal(got.filename, "impact.json");
  assert.equal(await got.blob.text(), '{"items": [1, 2]}');
  globalThis.fetch = async () => reply('{"items": [1]}', { "Content-Type": "application/json" });
  assert.deepEqual(await api.get("/api/board"), { items: [1] });          // an answer is still an answer
  globalThis.fetch = async () => reply('{"code": "E_NOT_FOUND", "message": "없음"}', {
    "Content-Type": "application/json", "Content-Disposition": "attachment; filename*=UTF-8''x.json" }, false, 404);
  await assert.rejects(api.get("/api/x"), (e) => e.code === "E_NOT_FOUND");  // a refusal is read, whatever its headers
});

test("saving an answer that is no file writes it out as JSON instead of failing", async () => {
  const api = await load("api.js");
  const made = [];
  const real = URL.createObjectURL;
  URL.createObjectURL = (blob) => { made.push(blob); return "blob:x"; };
  const links = [];
  const create = document.createElement;
  document.createElement = (tag) => { const el = create(tag); if (tag === "a") links.push(el); return el; };
  try {
    api.save({ items: [{ host: "citadel-dc01" }] });
    api.save({ blob: new Blob(["a,b\n"]), filename: "impact.csv" });
  } finally { URL.createObjectURL = real; document.createElement = create; }
  assert.equal(made.length, 2);
  assert.ok(made[0] instanceof Blob && made[0].type === "application/json");
  assert.deepEqual(JSON.parse(await made[0].text()), { items: [{ host: "citadel-dc01" }] });
  assert.deepEqual(links.map((a) => a.download), ["download.json", "impact.csv"]);
});

// --- #13: nothing writes "null" into a dialog ------------------------------------------------------
test("a part of a dialog that is not there is not written as the word null", async () => {
  const ui = await load("ui.js");
  ui.dialog("의견 2건 반영", (body) => {
    body.append(ui.h("p", {}, "반영으로 표시합니다."), null, undefined, false, [null, ui.h("p", {}, "둘째")]);
    body.append(null);
    return null;
  }, async () => {});
  const body = document.getElementById("dialog-body");
  assert.equal(body.textContent, "반영으로 표시합니다.둘째");
  assert.equal(body.childNodes.length, 2);
  ui.dialog("다음", (next) => { next.append("글자", 0); return null; }, async () => {});
  assert.equal(body.textContent, "글자0");                                   // text and a number are written
});

// --- #15: a note says what it means, once ----------------------------------------------------------
test("a note is a sentence, not the name the server has for it", async () => {
  const { noteText } = await load("notes.js");
  assert.equal(noteText({ code: "left_for_a_person", count: 12 }), "사람이 아직 처리하지 않은 후보가 12건 있습니다.");
  assert.equal(noteText({ code: "listed_top", listed: 200, found: 10422 }), "10,422건 가운데 앞선 200건만 보입니다.");
  assert.equal(noteText({ code: "listed_top", listed: 20, found: 31, from: "anomaly" }), "이상 징후: 31건 가운데 앞선 20건만 보입니다.");
  assert.equal(noteText({ code: "ranking_only", detail: "점수는 사람이 볼 순서이지 탐지가 아니다" }), "점수는 사람이 볼 순서이지 탐지가 아니다");
  assert.match(noteText({ code: "scan_incomplete", stopped_by: "time", rows_considered: 5, rows_total: 9 }), /끝까지 보지 못했습니다/);
  for (const code of ["left_for_a_person", "listed_top", "scan_incomplete", "some_new_code"]) {
    const said = noteText({ code, count: 1, listed: 1, found: 2 });
    assert.ok(!/[a-z]+_[a-z_]+/.test(said), `${code} is shown as ${said}`);     // no raw key on the screen
  }
});

test("the same note is said once, and more than two fold into one line", async () => {
  const { noteList } = await load("notes.js");
  const twice = noteList([{ code: "ranking_only", detail: "점수는 순서다" }, { code: "ranking_only", detail: "점수는 순서다", from: "anomaly" },
                          { code: "left_for_a_person", count: 3 }]);
  assert.equal(twice.length, 2);
  assert.ok(twice.every((el) => el.tagName === "P" && el.classList.contains("notice")));
  const many = noteList([{ code: "left_for_a_person", count: 3 }, { code: "listed_top", listed: 5, found: 9 },
                         { code: "ranking_only", detail: "점수는 순서다" }, { code: "no_cloud_audit", detail: "클라우드 감사 기록이 없다" },
                         { code: "listed_top", listed: 5, found: 9 }]);
  assert.equal(many.length, 1);
  const [fold] = many;
  assert.equal(fold.tagName, "DETAILS");
  assert.ok(!fold.open, "folded until a person opens it");
  assert.match(fold.byTag("summary")[0].textContent, /안내 4건/);
  assert.equal(fold.byTag("li").length, 4);
  assert.deepEqual(noteList([]), []);
  assert.deepEqual(noteList(undefined), []);
});

// --- #14: nothing picked, nothing sent -------------------------------------------------------------
test("with no note picked the button to apply is off, and picking one turns it on", async () => {
  const report = await load("screens/report.js");
  const notes = [{ note_uid: "rvn_1", kind: "weak_link", body: "연결이 약하다", handled: null },
                 { note_uid: "rvn_2", kind: "other", body: "둘째", handled: null }];
  const panel = report.notesPanel(notes, () => {});
  const apply = panel.byTag("button").find((b) => b.textContent === "고른 의견 반영");
  assert.ok(apply, "the button is there");
  assert.equal(apply.disabled, true);
  const [box] = panel.byTag("input");
  box.checked = true;
  await box.dispatch("change");
  assert.equal(apply.disabled, false);
  box.checked = false;
  await box.dispatch("change");
  assert.equal(apply.disabled, true);
});

// --- #22, #15: the coverage tab says what is left to collect first, in words -----------------------
test("the requests are said in words, and what a triage read left is said with them", async () => {
  const brief = await load("screens/brief.js");
  const panel = brief.requestsPanel([{ code: "memory_not_analyzed", action: "tool", request: "메모리 이미지가 있다", host: "citadel-dc01",
                                       artifact: "memory_images", channel: "", hypotheses: [] }]);
  assert.match(panel.textContent, /추가 수집 요청 목록 1/);
  assert.match(panel.textContent, /메모리 미분석/);
  assert.match(panel.textContent, /외부 도구·파서/);
  assert.ok(!/memory_not_analyzed|>tool</.test(panel.textContent));
  assert.ok(!panel.textContent.includes("memory_images/"), "no slash after a unit without a channel");
  assert.equal(brief.triagePanel([]), null);
  assert.equal(brief.triagePanel(undefined), null);
  const scoped = brief.triagePanel([{ image: "root:szechuan/desktop/DESKTOP.E01", partition: "p3", skipped: 72111, listed: 73958 }]);
  assert.match(scoped.textContent, /72,111/);
  assert.match(scoped.textContent, /1,847/);                               // what was read
  assert.match(scoped.textContent, /--full-disk/);
});

// --- #16: the causal graph is read at its own size -------------------------------------------------
const chainOf = (steps, links) => ({ chain_uid: "c1", name: "침입", judgment: null,
  steps: Array.from({ length: steps }, (_, i) => ({ step_uid: `s${i + 1}`, position: i + 1, title: `단계 ${i + 1}`, stage: "execution", cite: `ev:${i}`, judgment: null })),
  links: links || Array.from({ length: steps - 1 }, (_, i) => ({ from_step: `s${i + 1}`, to_step: `s${i + 2}`, basis: "direct_reference" })) });

test("eleven steps wrap into rows of cards that do not run off to the right", async () => {
  const { layout, CARD, PER_ROW } = await load("board_layout.js");
  const box = layout([chainOf(11)]);
  const [chain] = box.chains;
  assert.equal(chain.boxes.length, 11);
  assert.ok(PER_ROW >= 3 && PER_ROW <= 4);
  const rows = new Map();
  for (const b of chain.boxes) rows.set(b.y, (rows.get(b.y) || 0) + 1);
  assert.deepEqual([...rows.values()], PER_ROW === 3 ? [3, 3, 3, 2] : [4, 4, 3]);
  assert.ok(box.width <= CARD.left * 2 + PER_ROW * (CARD.w + CARD.gx), `width ${box.width}`);
  assert.ok(box.width < 1200, "eleven steps in one row were 3,100 wide");
  for (const a of chain.boxes) for (const b of chain.boxes) {                // no card on another
    if (a === b) continue;
    const apart = a.x + CARD.w <= b.x || b.x + CARD.w <= a.x || a.y + CARD.h <= b.y || b.y + CARD.h <= a.y;
    assert.ok(apart, `${a.step.step_uid} and ${b.step.step_uid} overlap`);
  }
  assert.equal(chain.links.length, 10);
  assert.ok(chain.links.every((l) => typeof l.d === "string" && l.d.startsWith("M")));
  assert.ok(box.height >= rows.size * CARD.h);
  const two = layout([chainOf(2), chainOf(5)]);                              // a second chain starts below the first
  assert.ok(two.chains[1].y > two.chains[0].boxes[0].y + CARD.h);
});

test("the graph is drawn at its own size and a person changes the size", async () => {
  const board = await load("screens/board.js");
  const { layout } = await load("board_layout.js");
  const chains = [chainOf(11)];
  const box = layout(chains);
  const view = board.graphView(chains, () => {});
  const svg = view.byTag("svg")[0];
  assert.equal(Number(svg.getAttribute("width")), Math.ceil(box.width));    // 100%: a card is 220 wide, its text 12px
  assert.equal(Number(svg.getAttribute("height")), Math.ceil(box.height));
  assert.equal(svg.getAttribute("viewBox"), `0 0 ${box.width} ${box.height}`);
  assert.ok(svg.parentNode.classList.contains("graph-scroll"));
  const button = (label) => view.byTag("button").find((b) => b.textContent === label || b.getAttribute("aria-label") === label);
  for (const label of ["축소", "확대", "100%", "전체 맞춤"]) assert.ok(button(label), `no ${label} button`);
  await button("확대").click();
  const bigger = view.byTag("svg")[0];
  assert.ok(Number(bigger.getAttribute("width")) > box.width);
  await button("축소").click(); await button("축소").click();
  assert.ok(Number(view.byTag("svg")[0].getAttribute("width")) < box.width);
  await button("100%").click();
  assert.equal(Number(view.byTag("svg")[0].getAttribute("width")), Math.ceil(box.width));
  const scroll = view.byClass("graph-scroll")[0];
  scroll.clientWidth = Math.round(box.width / 2);
  await button("전체 맞춤").click();
  assert.ok(Number(view.byTag("svg")[0].getAttribute("width")) <= scroll.clientWidth);
  const picked = [];
  const again = board.graphView(chains, (c, s) => picked.push(s.step_uid));
  await again.all().find((el) => el.getAttribute("role") === "button" && el.textContent.includes("단계 7")).click();
  assert.deepEqual(picked, ["s7"]);
});

// --- #16: a map starts with its side branches folded (the third alpha test: whatever its size) ---------
test("a map starts with its side branches folded until a person asks for them", async () => {
  const { branchesShown } = await load("map_layout.js");
  assert.equal(branchesShown(null), false);
  assert.equal(branchesShown(true), true);                                   // what a person chose stays
  assert.equal(branchesShown(false), false);
});

// --- #17: the timeline opens on the days of the case, not on twelve years -----------------------------
const HOUR = 3_600_000_000, DAY = 24 * HOUR;
const at = (text) => Date.parse(text) * 1000;
function caseLanes() {
  const items = [{ key: ["file", at("2008-10-09T03:00:00Z")], count: 1 }];
  for (let year = 2009; year <= 2019; year += 1) items.push({ key: ["file", at(`${year}-03-0${1 + year % 9}T10:00:00Z`)], count: 3 });
  for (let hour = 0; hour < 60; hour += 1) {
    items.push({ key: ["auth", at("2020-09-17T00:00:00Z") + hour * HOUR], count: 40 });
    items.push({ key: ["process", at("2020-09-17T00:00:00Z") + hour * HOUR], count: 60 });
  }
  return items;
}

test("the dense days of a case are found, and what lies outside is counted", async () => {
  const { dense, range } = await load("timeline_focus.js");
  const found = dense(caseLanes());
  assert.equal(found.from_us, at("2020-09-17T00:00:00Z"));
  assert.equal(found.to_us, at("2020-09-19T12:00:00Z"));                    // the end of the last hour that has events
  assert.equal(found.inside, 6000);
  assert.equal(found.total, 6034);
  assert.deepEqual(found.before, { count: 34, from_us: at("2008-10-09T03:00:00Z"), to_us: at("2019-03-04T11:00:00Z") });
  assert.equal(found.after, null);
  assert.deepEqual(range("dense", caseLanes()), { from_us: found.from_us, to_us: found.to_us });
  assert.equal(range("all", caseLanes()), null);
  assert.deepEqual(range("last24", caseLanes()), { from_us: found.to_us - DAY, to_us: found.to_us });
  assert.deepEqual(range("last7", caseLanes()), { from_us: found.to_us - 7 * DAY, to_us: found.to_us });
  assert.deepEqual(range("custom", caseLanes(), { from_us: 5, to_us: 9 }), { from_us: 5, to_us: 9 });
});

test("events spread with no long gap are all dense, and no one cluster of a scattered log is picked", async () => {
  const { dense, range } = await load("timeline_focus.js");
  const even = Array.from({ length: 90 }, (_, day) => ({ key: ["auth", at("2020-01-01T00:00:00Z") + day * DAY], count: 5 }));
  const all = dense(even);
  assert.equal(all.inside, all.total);
  assert.equal(all.before, null);
  assert.equal(all.after, null);
  const scattered = [0, 1, 2, 3].map((n) => ({ key: ["auth", at("2020-01-01T00:00:00Z") + n * 40 * DAY], count: 10 }));
  assert.equal(dense(scattered), null);                                      // no cluster holds most of it: nothing is folded
  assert.equal(range("dense", scattered), null);
  assert.equal(dense([]), null);
  assert.equal(dense([{ key: ["auth", null], count: 9 }]), null);            // events without a time are in no bucket
});

test("the timeline asks for the events of the dense days and says what it folded", async () => {
  const asked = [];
  globalThis.fetch = async (url) => {
    asked.push(decodeURIComponent(String(url)));
    const body = String(url).startsWith("/api/lanes") ? { items: caseLanes() }
      : { rows: [], has_more: false, completeness: "complete", total: 0, total_kind: "exact", scan_complete: true };
    return reply(JSON.stringify(body), { "Content-Type": "application/json" });
  };
  const { default: render } = await load("screens/timeline.js");
  const root = new Element("div");
  await render(root);
  const events = asked.filter((u) => u.startsWith("/api/events")).pop();
  assert.ok(events.includes(`"from_us":${at("2020-09-17T00:00:00Z")}`), events);
  assert.ok(events.includes(`"to_us":${at("2020-09-19T12:00:00Z")}`), events);
  const folded = root.byClass("folded")[0];
  assert.ok(folded, "what was folded is said");
  assert.match(folded.textContent, /2008-10-09/);
  assert.match(folded.textContent, /34건/);
  const all = root.byTag("button").find((b) => b.textContent === "전체 기간 보기");
  assert.ok(all);
  for (const label of ["밀집 구간", "최근 24시간", "최근 7일", "전체"]) {
    assert.ok(root.byTag("button").find((b) => b.textContent === label), `no ${label} preset`);
  }
  assert.ok(root.byTag("input").some((i) => i.getAttribute("name") === "from") && root.byTag("input").some((i) => i.getAttribute("name") === "to"));
  assert.deepEqual(root.byTag("input").filter((i) => i.getAttribute("type") === "checkbox").map((i) => i.value).sort(), ["auth", "file", "process"]);
  asked.length = 0;
  await all.click();
  await new Promise((r) => setTimeout(r, 20));
  const again = asked.filter((u) => u.startsWith("/api/events")).pop();
  assert.ok(again && !again.includes("from_us"), again);
});

// --- #2, #3: an ingest a person can see ------------------------------------------------------------------
test("jobs that wait with no engine are said, with what to run", async () => {
  const { engineNote } = await load("ingest_view.js");
  assert.equal(engineNote({ needed: false, alive: true, queued: 1, running: 0 }), null);
  assert.equal(engineNote(undefined), null);
  const note = engineNote({ needed: true, alive: false, queued: 2, running: 0, age_s: null, command: "casestrata engine C:/cases/x" });
  assert.ok(note.classList.contains("notice"));
  assert.match(note.textContent, /엔진이 실행 중이 아닙니다/);
  assert.match(note.textContent, /2건/);
  assert.ok(note.textContent.includes("casestrata engine C:/cases/x"));
  const died = engineNote({ needed: true, alive: false, queued: 0, running: 1, age_s: 600, command: "casestrata engine x" });
  assert.match(died.textContent, /10분/);                                    // how long it has been silent
});

test("how far the reading has come is a bar with its numbers", async () => {
  const { progressPanel, STATE_TEXT } = await load("ingest_view.js");
  const panel = progressPanel({ total: 2686, done: 2619, waiting: 67, percent: 97.5, events: 397407,
                                by_state: { completed: 1772, partial: 14, unsupported: 897, failed: 6, blocked: 2, pending: 60, running: 7 },
                                reading: ["root:szechuan/dc01/E01-DC01/CDrive.E01!p2/Windows/System32/config/SOFTWARE"] },
                              { alive: true, queued: 0, running: 1 });
  const [bar] = panel.byTag("progress");
  assert.equal(bar.getAttribute("value"), "2619");
  assert.equal(bar.getAttribute("max"), "2686");
  assert.match(panel.textContent, /완료 2,619 \/ 전체 2,686 \(97\.5%\)/);
  assert.match(panel.textContent, /실패 6/);
  assert.match(panel.textContent, /미지원 897/);
  assert.match(panel.textContent, /이벤트 397,407/);
  assert.match(panel.textContent, /SOFTWARE/);                               // what is being read now
  assert.ok(!/unsupported|completed|pending/.test(panel.textContent));
  assert.equal(STATE_TEXT.failed, "실패");
  const idle = progressPanel({ total: 0, done: 0, waiting: 0, percent: 0, events: 0, by_state: {}, reading: [] }, { alive: false, queued: 0, running: 0 });
  assert.match(idle.textContent, /아직 적재한 증거가 없습니다/);
});

test("the ledger is asked for by state and by parser, the failed ones in one click", async () => {
  const { ledgerFilter } = await load("ingest_view.js");
  const asked = [];
  const bar = ledgerFilter({ states: { completed: 1772, failed: 6, unsupported: 897 }, parsers: { evtx: 266, registry: 117 } },
                           { state: "", parser: "" }, (next) => asked.push(next));
  const [state, parser] = bar.byTag("select");
  assert.deepEqual(state.byTag("option").map((o) => o.textContent), ["모든 상태 2,675", "완료 1,772", "실패 6", "미지원 897"]);
  assert.deepEqual(parser.byTag("option").map((o) => o.textContent), ["모든 파서", "evtx 266", "registry 117"]);
  state.value = "failed";
  await state.dispatch("change");
  assert.deepEqual(asked.pop(), { state: "failed", parser: "" });
  const quick = bar.byTag("button").find((b) => b.textContent === "실패 6건만 보기");
  assert.ok(quick, "one click for the failed ones");
  await quick.click();
  assert.deepEqual(asked.pop(), { state: "failed", parser: "" });
  const none = ledgerFilter({ states: { completed: 3 }, parsers: {} }, { state: "", parser: "" }, () => {});
  assert.ok(!none.byTag("button").some((b) => b.textContent.includes("실패")));
});

// --- #19: what is said while waiting, and of a call or a file that gave no count ------------------------
test("a tab says that it is loading until its answer is there", async () => {
  const ui = await load("ui.js");
  const waiting = ui.loading();
  assert.ok(waiting.classList.contains("loading"));
  assert.equal(waiting.getAttribute("role"), "status");
  assert.match(waiting.textContent, /불러오는 중/);
  globalThis.fetch = () => new Promise(() => {});                           // an answer that does not come
  for (const name of ["screens/brief.js", "screens/board.js"]) {
    const { default: render } = await load(name);
    const root = new Element("div");
    render(root);
    await new Promise((r) => setTimeout(r, 5));
    assert.match(root.textContent, /불러오는 중/, `${name} is blank while it waits`);
  }
});

test("a call that counts nothing is done, not a call without a count", async () => {
  const { verdict } = await load("screens/mission.js");
  assert.equal(verdict({ tool_name: "draft_report_section", total: null }).textContent, "완료");
  assert.equal(verdict({ tool_name: "verify_chain", total: undefined }).textContent, "완료");
  assert.equal(verdict({ tool_name: "query_events", total: 0, scan_complete: 1 }).textContent, "0건(전부 훑음)");
  assert.equal(verdict({ tool_name: "query_events", total: 12, total_kind: "exact" }).textContent, "12건");
  assert.equal(verdict({ tool_name: "search", error_code: "E_INVALID_PARAMS" }).textContent, "E_INVALID_PARAMS");
  assert.equal(verdict({ tool_name: "search", total: null, finished_at: null }).textContent, "진행 중");
});

test("a file read to its end that gave no record is said as that", async () => {
  const { streamLabel } = await load("ingest_view.js");
  assert.deepEqual(streamLabel({ state: "completed", records_ok: 0, events_emitted: 0, sealed: true, parser: "ese" }),
                   ["읽음 · 기록 0건", "warn", "끝까지 읽었지만 나온 기록이 없습니다. 비어 있거나, 이 형식에서 읽는 표·기록이 이 파일에 없습니다."]);
  assert.deepEqual(streamLabel({ state: "completed", records_ok: 5, events_emitted: 9, sealed: true }).slice(0, 2), ["완료", "ok"]);
  assert.deepEqual(streamLabel({ state: "failed", state_reason: "time_limit" }).slice(0, 2), ["실패", "bad"]);
  // read by an engine that was stopped by hand: the next ingest reads it, which "취소" would not say
  const stopped = streamLabel({ state: "cancelled", state_reason: "engine_stopped" });
  assert.equal(stopped[0], "멈춤 · 이어서 읽을 것");
  assert.match(stopped[2], /엔진/);
  assert.deepEqual(streamLabel({ state: "cancelled", state_reason: "job_cancelled" }).slice(0, 2), ["취소", ""]);
  // begun, and its file is not there now: no engine reads it on, it takes the file and an ingest asked for again
  const away = streamLabel({ state: "cancelled", state_reason: "not_found" });
  assert.deepEqual(away.slice(0, 2), ["멈춤 · 찾지 못함", "warn"]);
  assert.match(away[2], /적재를 다시 요청/);
  assert.doesNotMatch(away[2], /엔진을 다시 실행하면/);
  assert.deepEqual(streamLabel({ state: "completed", records_ok: 0, events_emitted: 0, sealed: true, parser: "image" }).slice(0, 2), ["완료", "ok"]);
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
