// Patch 9-2, the screens the hold-out run on APT29 Day2 found hard to use: the AI MAP took a corner of the
// screen, and the timeline was hard to follow. Run by tests/test_core_patch9_2_ui.py:
//   node tests/js/patch9_2_ui.test.mjs [name]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { install } from "./dom_stub.mjs";

install();
const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static/js");
const load = (name) => import(pathToFileURL(path.join(STATIC, name)).href);
const tests = [];
const test = (name, fn) => tests.push([name, fn]);
const at = (text) => Date.parse(text) * 1000;

// --- the map -------------------------------------------------------------------------------------------
const point = (id, minute, extra = {}) => ({ id, kind: "evidence", label: `기록 ${id}`, state: "ai", order: null,
                                             time: { ts_us: at(`2020-05-02T07:${String(minute).padStart(2, "0")}:00Z`) },
                                             star: false, actors: [], steps: [], ...extra });
function chain(n) {
  const points = Array.from({ length: n }, (_, i) => point(`p${i}`, i));
  const lines = points.slice(1).map((p, i) => ({ from: points[i].id, to: p.id, kind: "explore", step: i }));
  return { points, lines, bands: [] };
}

test("a map narrower than the screen spreads along time to fill it", async () => {
  const { layout, PAD, STRETCH_MAX } = await load("map_layout.js");
  const data = chain(20);
  const own = layout(data);
  const room = 1600;
  const spread = layout(data, { room });
  assert.ok(own.width < room / 2 + 50, `drawn at its own width it took ${Math.round(own.width)} of ${room}`);
  assert.ok(spread.width <= room + 0.5 && spread.width >= room * 0.95, `spread it is ${Math.round(spread.width)} wide`);
  assert.ok(spread.stretch > 1 && spread.stretch <= STRETCH_MAX);
  const xs = (box) => box.nodes.map((n) => n.x);
  assert.deepEqual(xs(spread), xs(own).map((x) => PAD + (x - PAD) * spread.stretch), "the order and the rows stay");
  assert.deepEqual(spread.nodes.map((n) => n.y), own.nodes.map((n) => n.y));
  assert.deepEqual(spread.days.map((d) => d.x), spread.days.map((d) => PAD + (d.at - PAD) * spread.stretch - 15),
                   "a day's mark stays just before the first point of its day");
  assert.ok(spread.days.every((d) => d.x >= PAD - 15), "and never left of where the first one was");
});

test("a map is never pressed closer than its own width, and spreads at most STRETCH_MAX times", async () => {
  const { layout, STRETCH_MAX } = await load("map_layout.js");
  const big = chain(60);
  assert.equal(layout(big, { room: 300 }).width, layout(big).width, "a room smaller than the map changes nothing");
  assert.equal(layout(big, { room: 300 }).stretch, 1);
  const tiny = layout(chain(3), { room: 5000 });
  assert.equal(tiny.stretch, STRETCH_MAX, "three points do not stand a screen apart");
  assert.equal(layout(chain(8), { room: 0 }).stretch, 1, "no room given: drawn at its own width");
});

test("labels never run into each other however far the map spreads", async () => {
  const { layout, labelWidth, label } = await load("map_layout.js");
  const box = layout(chain(12), { room: 1600 });
  const rows = new Map();
  for (const n of box.nodes) rows.set(n.y, [...(rows.get(n.y) || []), n]);
  for (const nodes of rows.values()) {
    nodes.sort((a, b) => a.x - b.x);
    for (let i = 1; i < nodes.length; i += 1) {
      assert.ok(nodes[i - 1].x + labelWidth(label(nodes[i - 1].p, 22)) <= nodes[i].x + 0.5, "a label runs into the next");
    }
  }
});

test("a map smaller than the screen both ways is drawn larger, up to FIT_MAX", async () => {
  const { fitZoom, FIT_MAX } = await load("map_layout.js");
  assert.equal(fitZoom({ width: 800, height: 300 }, 1000, 620), 1.25);
  assert.equal(fitZoom({ width: 300, height: 200 }, 1000, 620), FIT_MAX, "never larger than FIT_MAX");
  assert.equal(fitZoom({ width: 1000, height: 300 }, 1000, 620), 1, "as wide as the screen: its own size");
  const wide = fitZoom({ width: 6000, height: 900 }, 1000, 620);
  assert.ok(wide < 1 && wide * 900 >= 539, "a wide map still fills the height and scrolls along time");
});

// --- the timeline --------------------------------------------------------------------------------------
const HOUR = 3_600_000_000, MINUTE = 60_000_000, DAY = 24 * HOUR;
// an intrusion of three hours, in the minutes of APT29 Day2
function threeHours() {
  const items = [];
  for (let m = 0; m < 180; m += 10) items.push({ key: ["process", at("2020-05-02T07:50:00Z") + m * MINUTE], count: 5 });
  return items;
}
const hourly = (items) => {
  const out = new Map();
  for (const { key: [lane, t], count } of items) {
    const k = `${lane}|${Math.floor(t / HOUR) * HOUR}`;
    out.set(k, (out.get(k) || 0) + count);
  }
  return [...out].map(([k, count]) => ({ key: [k.split("|")[0], Number(k.split("|")[1])], count }));
};

test("a case is offered only the stretches shorter than it", async () => {
  const { presets, range, WINDOWS } = await load("timeline_focus.js");
  const short = hourly(threeHours());
  assert.deepEqual(presets(short), ["dense", "last1", "all"], "a case of three hours: not 6 hours, 24 hours or 7 days");
  const long = Array.from({ length: 20 * 24 }, (_, n) => ({ key: ["auth", at("2020-05-01T00:00:00Z") + n * HOUR], count: 2 }));
  assert.deepEqual(presets(long), ["dense", "last1", "last6", "last24", "last7", "all"]);
  assert.deepEqual(presets([]), ["dense", "all"]);
  const end = at("2020-05-02T11:00:00Z");
  assert.deepEqual(range("last1", short), { from_us: end - HOUR, to_us: end });
  assert.deepEqual(range("last6", long), { from_us: at("2020-05-21T00:00:00Z") - 6 * HOUR, to_us: at("2020-05-21T00:00:00Z") });
  assert.equal(WINDOWS.last24, DAY);
});

test("the bars of the lanes are as wide as the stretch shown asks", async () => {
  const { bucketFor } = await load("timeline_focus.js");
  const from = at("2020-05-02T07:50:00Z");
  assert.equal(bucketFor({ from_us: from, to_us: from + 20 * MINUTE }), MINUTE, "twenty minutes: bars of a minute");
  assert.equal(bucketFor({ from_us: from, to_us: from + 2 * HOUR }), MINUTE);
  assert.equal(bucketFor({ from_us: from, to_us: from + 3 * HOUR }), 5 * MINUTE);
  assert.equal(bucketFor({ from_us: from, to_us: from + 2 * DAY }), HOUR);
  assert.equal(bucketFor(null), HOUR, "everything there is");
  assert.equal(bucketFor({ from_us: from }), HOUR, "a stretch with no end");
});

test("rows that say the same thing in the same second are one line, and only those", async () => {
  const { folded } = await load("timeline_focus.js");
  const row = (cite, ts, extra = {}) => ({ cite, ts_us: ts, host: "utica", lane: "registry", event_code: "12",
                                          summary: "레지스트리 키 SDelete", ...extra });
  const t = at("2020-05-02T08:11:05Z");
  const rows = [row("a", t), row("b", t + 300_000), row("c", t + 900_000),
                row("d", t + 1_000_000),                                   // the next second
                row("e", t + 1_000_000, { event_code: "13" }),             // another event
                row("f", t + 1_000_000, { host: "newyork", event_code: "13" }),
                row("g", t + 1_000_000, { event_code: "13" })];            // not next to e: kept apart
  assert.deepEqual(folded(rows).map((l) => l.rows.map((r) => r.cite).join("")), ["abc", "d", "e", "f", "g"]);
  assert.deepEqual(folded([row("x", null), row("y", null)]).map((l) => l.rows.length), [1, 1], "no time: never one line");
  assert.deepEqual(folded([]), []);
});

test("a long summary keeps its end, where a key or a path is named", async () => {
  const { middle } = await load("timeline_focus.js");
  const key = "레지스트리 값 설정 HKU\\S-1-5-21-1719095684-3458891352-3955206944-1108_Classes\\Folder\\shell\\open\\command\\(Default)";
  const cut = middle(key, 90);
  assert.equal(cut.length, 90);
  assert.ok(cut.endsWith("\\Folder\\shell\\open\\command\\(Default)"), cut);
  assert.ok(cut.startsWith("레지스트리 값 설정"), cut);
  assert.equal(middle("짧은 요약", 90), "짧은 요약");
  assert.equal(middle(null), "");
});

function timelineRoutes(rows, lanes = hourly(threeHours())) {
  const asked = [];
  globalThis.fetch = async (url) => {
    const said = decodeURIComponent(String(url));
    asked.push(said);
    const [where] = said.split("?");
    let body;
    if (where === "/api/lanes") {
      const bucket = Number(/bucket_us=(\d+)/.exec(said)[1]);
      body = { items: bucket === HOUR ? lanes : threeHours() };
    } else {
      const cursor = /cursor=([^&]+)/.exec(said);
      const n = cursor ? Number(cursor[1]) : 0;
      body = { rows: rows.slice(n * 2, n * 2 + 2), has_more: n * 2 + 2 < rows.length, next_cursor: String(n + 1),
               completeness: "complete", total: rows.length, total_kind: "exact", reasons: [] };
    }
    const text = JSON.stringify(body);
    return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => JSON.parse(text) };
  };
  return asked;
}
const settle = () => new Promise((r) => setTimeout(r, 20));

test("the timeline of a short case draws bars of minutes, times to the millisecond and the time zone in words", async () => {
  const rows = [{ cite: "ev:1", ts_us: at("2020-05-02T07:56:29.116Z"), host: "utica", lane: "file", tz_conf: "assumed",
                  artifact: "evtx", channel: "x", summary: "파일 만든 시각 변경 kxwn.lock", rules: [] }];
  const asked = timelineRoutes(rows);
  const { default: render } = await load("screens/timeline.js");
  const { Element } = await import("./dom_stub.mjs");
  const root = new Element("div");
  await render(root);
  const lanes = asked.filter((u) => u.startsWith("/api/lanes"));
  assert.equal(lanes.length, 2, "asked again for the three hours alone");
  assert.ok(lanes[1].includes(`bucket_us=${5 * MINUTE}`), lanes[1]);
  assert.match(root.textContent, /막대 하나 5분/);
  assert.match(root.textContent, /2020-05-02 07:56:29\.116Z/);
  const from = root.byTag("input").find((i) => i.getAttribute("name") === "from");
  assert.match(from.value, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/, "the start is typed to the second");
  assert.ok(!root.byTag("button").some((b) => b.textContent === "최근 24시간" || b.textContent === "최근 7일"));
  await root.byTag("tr")[1].click();
  await settle();
  assert.match(root.textContent, /시간대 추정/);
  assert.ok(!root.textContent.includes("(assumed)"));
});

test("a page can be gone back to, and the timeline leaps to a time", async () => {
  const rows = Array.from({ length: 5 }, (_, n) => ({ cite: `ev:${n}`, ts_us: at("2020-05-02T08:00:00Z") + n * 1_000_000,
                                                     host: "utica", lane: "process", summary: `명령 ${n}`, rules: [] }));
  const asked = timelineRoutes(rows);
  const { default: render } = await load("screens/timeline.js");
  const { Element } = await import("./dom_stub.mjs");
  const root = new Element("div");
  await render(root);
  const button = (text) => root.byTag("button").find((b) => b.textContent === text);
  assert.ok(!button("이전 쪽"), "nothing before the first page");
  await button("다음 쪽").click(); await settle();
  await button("다음 쪽").click(); await settle();
  assert.match(root.textContent, /3쪽/);
  asked.length = 0;
  await button("이전 쪽").click(); await settle();
  assert.match(root.textContent, /2쪽/);
  assert.ok(asked.some((u) => u.startsWith("/api/events") && u.includes("cursor=1")), asked.join("\n"));
  await button("이전 쪽").click(); await settle();
  assert.ok(!button("이전 쪽") && /1쪽/.test(root.textContent));
  const jump = root.byTag("input").find((i) => i.getAttribute("name") === "jump");
  jump.value = "2020-05-02 08:00:03";
  asked.length = 0;
  await button("이동").click(); await settle();
  const events = asked.filter((u) => u.startsWith("/api/events")).pop();
  assert.ok(events.includes(`"from_us":${at("2020-05-02T08:00:03Z")}`), events);
  assert.ok(!events.includes("cursor="), "a leap starts on the first page of what it shows");
});

test("a time is typed to the second or to the microsecond", async () => {
  const { parse } = await load("screens/timeline.js");
  assert.equal(parse("2020-05-02 07:56:29"), at("2020-05-02T07:56:29Z"));
  assert.equal(parse("2020-05-02T07:56:29.116Z"), at("2020-05-02T07:56:29Z") + 116_000);
  assert.equal(parse("2020-05-02 07:56:29.000125"), at("2020-05-02T07:56:29Z") + 125);
  assert.equal(parse("2020-05-02 07:56"), at("2020-05-02T07:56:00Z"));
  assert.equal(parse("2020-05-02"), at("2020-05-02T00:00:00Z"));
  assert.equal(parse("07:56"), null);
  assert.equal(parse("2020-05-02 7시"), null);
});

const only = process.argv[2];
let failed = 0;
for (const [name, fn] of tests) {
  if (only && !name.includes(only)) continue;
  try { await fn(); console.log(`ok   ${name}`); }
  catch (e) { failed += 1; console.log(`FAIL ${name}\n     ${String(e && e.stack || e).split("\n").slice(0, 6).join("\n     ")}`); }
}
if (failed) { console.log(`${failed} failed`); process.exit(1); }
console.log("all passed");
