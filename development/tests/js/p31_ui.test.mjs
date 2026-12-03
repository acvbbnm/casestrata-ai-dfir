// Patch 3-1, the timeline's presets. Run by tests/test_core_p31_ui.py:
//   node tests/js/p31_ui.test.mjs [name]
//
// "the last 24 hours" and "the last 7 days" were counted back from the end of the dense stretch. A case of
// two waves of the same size has no dense stretch (none holds most of the events), and both presets showed
// everything: they did nothing. A case whose attacker came back two weeks later has one, the first wave, and
// "the last 24 hours" was the last day of the first wave: the return was not in it.
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";

const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static/js");
const load = (name) => import(pathToFileURL(path.join(STATIC, name)).href);
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

const HOUR = 3_600_000_000, DAY = 24 * HOUR;
const at = (text) => Date.parse(text) * 1000;
const wave = (start, hours, count) => Array.from({ length: hours }, (_, hour) => ({ key: ["auth", at(start) + hour * HOUR], count }));

test("two waves of the same size: the last day and the last week are those of the case", async () => {
  const { dense, range } = await load("timeline_focus.js");
  const items = [...wave("2020-01-10T00:00:00Z", 10, 100), ...wave("2020-06-20T00:00:00Z", 10, 100)];
  assert.equal(dense(items), null);                                          // neither holds most of the events
  const end = at("2020-06-20T10:00:00Z");                                    // the end of the last hour that has events
  assert.deepEqual(range("last24", items), { from_us: end - DAY, to_us: end });          // it was null: everything
  assert.deepEqual(range("last7", items), { from_us: end - 7 * DAY, to_us: end });
  assert.equal(range("dense", items), null);                                 // nothing is folded, as before
  assert.equal(range("all", items), null);
});

test("an attacker who came back two weeks later is in the last day of the case", async () => {
  const { dense, range } = await load("timeline_focus.js");
  const first = wave("2020-09-17T00:00:00Z", 60, 100), back = wave("2020-10-03T12:00:00Z", 5, 20);
  const items = [...first, ...back];
  const found = dense(items);
  assert.equal(found.to_us, at("2020-09-19T12:00:00Z"));                     // the dense stretch is the first wave
  assert.deepEqual(found.after, { count: 100, from_us: at("2020-10-03T12:00:00Z"), to_us: at("2020-10-03T17:00:00Z") });
  const end = at("2020-10-03T17:00:00Z");
  assert.deepEqual(range("last24", items), { from_us: end - DAY, to_us: end });          // it ended with the first wave
  assert.deepEqual(range("last7", items), { from_us: end - 7 * DAY, to_us: end });
  assert.deepEqual(range("dense", items), { from_us: found.from_us, to_us: found.to_us });
  // what the preset shows holds the return and none of the first wave
  const shown = range("last24", items);
  const inside = items.filter((item) => item.key[1] >= shown.from_us && item.key[1] < shown.to_us);
  assert.equal(inside.reduce((sum, item) => sum + item.count, 0), 100);
});

test("the last hour is that of any lane, and a case with no time has no last day", async () => {
  const { range } = await load("timeline_focus.js");
  const items = [{ key: ["auth", at("2020-01-01T00:00:00Z")], count: 5 }, { key: ["file", at("2020-01-02T07:00:00Z")], count: 1 },
                 { key: ["process", null], count: 900 }];
  const end = at("2020-01-02T08:00:00Z");
  assert.deepEqual(range("last24", items), { from_us: end - DAY, to_us: end });
  assert.equal(range("last24", []), null);
  assert.equal(range("last7", [{ key: ["auth", null], count: 9 }]), null);
  assert.deepEqual(range("custom", items, { from_us: 5, to_us: 9 }), { from_us: 5, to_us: 9 });
});

test("a corrupt future outlier (2090) does not hijack last24 and last7 presets", async () => {
  const { range, latest } = await load("timeline_focus.js");
  const nowUs = at("2026-12-03T00:00:00Z");
  const items = [
    ...wave("2020-09-17T00:00:00Z", 48, 100),
    { key: ["file", at("2090-11-05T17:00:00Z")], count: 1 },
  ];
  const end = at("2020-09-19T00:00:00Z");
  assert.equal(latest(items, nowUs), end);
  assert.deepEqual(range("last24", items, null, nowUs), { from_us: end - DAY, to_us: end });
  assert.deepEqual(range("last7", items, null, nowUs), { from_us: end - 7 * DAY, to_us: end });
  // When every single event is in the future, fall back rather than returning null
  const futureOnly = [{ key: ["file", at("2090-11-05T17:00:00Z")], count: 1 }];
  assert.equal(latest(futureOnly, nowUs), at("2090-11-05T18:00:00Z"));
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
