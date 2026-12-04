// The second alpha test (2026-12-02), the viewer's screens: five datasets and a browser at 1440x900. Each
// fault of the report is made to happen here first. Run by tests/test_core_alpha2_ui.py:
//   node tests/js/alpha2_ui.test.mjs [name]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { install, Element } from "./dom_stub.mjs";

const document = install();
const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static/js");
const load = (name) => import(pathToFileURL(path.join(STATIC, name)).href);
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

function reply(body, headers = { "Content-Type": "application/json" }, ok = true, status = 200) {
  const map = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return { ok, status, headers: { get: (k) => map.get(k.toLowerCase()) ?? null },
           json: async () => JSON.parse(text), blob: async () => new Blob([text], { type: headers["Content-Type"] }) };
}

// Answers by path: ``routes`` maps a path to a body or to a function of the query. Every URL asked for is kept.
function serve(routes) {
  const asked = [];
  globalThis.fetch = async (url) => {
    asked.push(url);
    const [where, query = ""] = String(url).split("?");
    const made = routes[where];
    if (made === undefined) return reply({ code: "E_NOT_FOUND", message: `no ${where}` }, undefined, false, 404);
    return reply(typeof made === "function" ? made(new URLSearchParams(query)) : made);
  };
  return asked;
}

const raw = /\b[a-z]+_[a-z_]+\b/;                       // a name of the server's, not a word a person reads

// --- A1: the candidates come a page at a time --------------------------------------------------------
function candidate(n, extra = {}) {
  return { candidate_uid: `cand_${n}`, kind: "detection", target: `rule:r${n}@ws01`, state: "open", judgment: null,
           proposals: [], why: { rule_uid: `r${n}`, title: `수상한 서비스 설치 ${n}`, host: "ws01", count: 3, level: "high",
                                 cites: [`ev:${String(n).padStart(32, "0")}`] }, ...extra };
}

function candidatePage(query, all = 10218) {
  const limit = Number(query.get("limit") || 100);
  const offset = Number(query.get("offset") || 0);
  const count = Math.max(0, Math.min(limit, all - offset));
  return { items: Array.from({ length: count }, (_, i) => candidate(offset + i)), total: all, limit, offset,
           has_more: offset + count < all, counts_by_kind: { detection: all - 2, log_gap: 2 },
           counts_by_state: { explained: 1008, open: all }, kinds_present: ["detection", "log_gap"],
           notes: [{ code: "left_for_a_person", count: all }], completeness: "complete", generation: 3 };
}

test("ten thousand candidates are a hundred rows and a way to the next page", async () => {
  const asked = serve({ "/api/candidates": (query) => candidatePage(query) });
  const { default: render } = await load("screens/candidates.js");
  const root = new Element("div");
  await render(root);
  const first = new URLSearchParams(asked[0].split("?")[1]);
  assert.equal(first.get("limit"), "100");
  assert.equal(first.get("states"), "open");
  assert.equal(root.byTag("tr").length, 101, "a hundred rows and the head");
  assert.match(root.textContent, /1–100 \/ 10,218건/);
  const next = root.byTag("button").find((b) => b.textContent === "다음");
  const previous = root.byTag("button").find((b) => b.textContent === "이전");
  assert.ok(next && previous, "there are buttons to the pages before and after");
  assert.ok(previous.disabled, "nothing is before the first page");
  await next.click();
  await new Promise((done) => setTimeout(done, 0));
  const second = new URLSearchParams(asked.at(-1).split("?")[1]);
  assert.equal(second.get("offset"), "100");
  assert.match(root.textContent, /101–200 \/ 10,218건/);
});

test("the kinds are tabs with their counts, and only the kinds the case has", async () => {
  const asked = serve({ "/api/candidates": (query) => candidatePage(query) });
  const { default: render } = await load("screens/candidates.js");
  const root = new Element("div");
  await render(root);
  const tabs = root.byTag("button").filter((b) => b.getAttribute("role") === "tab").map((b) => b.textContent);
  assert.deepEqual(tabs, ["전체 10,218", "규칙 탐지 미연결 10,216", "로그 공백 2"]);   // no 타임스톰핑 where there is no disk
  const gaps = root.byTag("button").find((b) => b.textContent.startsWith("로그 공백"));
  await gaps.click();
  await new Promise((done) => setTimeout(done, 0));
  const last = new URLSearchParams(asked.at(-1).split("?")[1]);
  assert.equal(last.get("kinds"), "log_gap");
  assert.equal(last.get("offset"), null, "a new kind starts at its first page");
});

test("a page past the end (its candidates were handled) becomes the last page there is", async () => {
  let all = 250;
  const asked = serve({ "/api/candidates": (query) => candidatePage(query, all) });
  const { default: render } = await load("screens/candidates.js");
  const root = new Element("div");
  await render(root);
  await root.byTag("button").find((b) => b.textContent.startsWith("전체")).click();     // from the first page
  await new Promise((done) => setTimeout(done, 0));
  for (const _ of [1, 2]) {
    await root.byTag("button").find((b) => b.textContent === "다음").click();
    await new Promise((done) => setTimeout(done, 0));
  }
  assert.match(root.textContent, /201–250 \/ 250건 · 3 \/ 3쪽/);
  all = 200;                                    // the fifty of the last page were handled
  await render(root);
  assert.equal(new URLSearchParams(asked.at(-1).split("?")[1]).get("offset"), "100");
  assert.match(root.textContent, /101–200 \/ 200건 · 2 \/ 2쪽/);
  assert.equal(root.byTag("tr").length, 101);
  all = 0;                                      // and then all of them (the candidates were derived anew)
  await render(root);
  assert.equal(new URLSearchParams(asked.at(-1).split("?")[1]).get("offset"), null, "the first page again");
  assert.match(root.textContent, /0–0 \/ 0건 · 1 \/ 1쪽/);
  assert.equal(root.byTag("button").find((b) => b.textContent === "이전").disabled, true);
  await root.byTag("button").find((b) => b.textContent.startsWith("전체")).click();     // leave the next test at the start
  await new Promise((done) => setTimeout(done, 0));
});

test("what is not handled is counted by the open ones, the other states beside it", async () => {
  serve({ "/api/candidates": (query) => candidatePage(query) });
  const { default: render, standing } = await load("screens/candidates.js");
  assert.equal(standing({ open: 10218, explained: 1008, handled: 3 }),
               "미처리 10,218건 · 설명됨 1,008건(사람 판정 전) · 사람 처리 3건");
  assert.equal(standing({ explained: 4 }), "미처리 0건 · 설명됨 4건(사람 판정 전)");
  const root = new Element("div");
  await render(root);
  assert.match(root.textContent, /미처리 10,218건 · 설명됨 1,008건/);
  assert.doesNotMatch(root.textContent, /사람이 아직 처리하지 않은 후보가/);      // said once, by the open ones
});

test("why a candidate is one is a sentence, with what the server said under it", async () => {
  const { whyText } = await load("screens/candidates.js");
  const cases = [
    [candidate(1), /수상한 서비스 설치 1 · ws01 · 3건/],
    [{ kind: "log_gap", why: { host: "dc01", artifact: "evtx", channel: "security", gap: "log_cleared",
                               start_us: 1795251600000000, end_us: null, cites: [] } }, /evtx\/security · 로그 삭제/],
    [{ kind: "timestomp", why: { host: "dc01", path: "Users\\beth\\Beth_Secret.txt", name: "Beth_Secret.txt",
                                 si_created_us: 1795251600000000, fn_created_us: 1795255200000000, usec_zero: true,
                                 strength: "strong", cites: [] } }, /Beth_Secret\.txt.*\$SI 생성이 \$FN 생성보다 이릅니다/s],
    [{ kind: "ran_unlogged", why: { host: "dc01", process_name: "COREUPDATER.EXE", templates: ["win_process_creation"],
                                    window: [1, 2], cites: [] } }, /COREUPDATER\.EXE.*프로세스 생성 기록이 없습니다/s],
    [{ kind: "export_only", why: { host: "dc01", artifact: "evtx", channel: "security", record_id: 77,
                                   observed_range: [1, 900], cites: [] } }, /레코드 77.*내보내기에만/s],
    [{ kind: "timestomp", why: { code: "timestomp_cut", listed: 10000, total: 23000, cites: [] } }, /23,000건 가운데 \$SI 생성 시각이 늦은 10,000건/],
  ];
  for (const [item, want] of cases) {
    const said = whyText(item).join("\n");
    assert.match(said, want);
    assert.doesNotMatch(said, /[{}"]/, `raw JSON in ${said}`);
    assert.ok(whyText(item).length <= 2, "one or two lines");
  }
});

test("the rows say kinds and states in words, and keep the raw why folded", async () => {
  serve({ "/api/candidates": (query) => ({ ...candidatePage(query, 2),
    items: [candidate(1), candidate(2, { kind: "log_gap", state: "explained",
                                         why: { host: "dc01", artifact: "evtx", channel: "security", gap: "chunk_lost", cites: [] } })] }) });
  const { default: render } = await load("screens/candidates.js");
  const root = new Element("div");
  await render(root);
  const cells = root.byTag("td").map((td) => td.textContent);
  assert.ok(cells.includes("규칙 탐지 미연결") && cells.includes("로그 공백"));
  assert.ok(cells.includes("미처리") && cells.includes("설명됨"));
  for (const badge of root.byClass("badge")) assert.doesNotMatch(badge.textContent, raw, badge.textContent);
  const folded = root.byTag("details");
  assert.equal(folded.length, 2, "the server's own words are a click away");
  assert.match(folded[0].textContent, /rule_uid/);
  assert.ok(!folded[0].open);
});

// --- B4: a brief that takes its time shows that it is being made -------------------------------------
test("what is loading turns, and the brief says that a large case takes a while", async () => {
  const ui = await load("ui.js");
  const waiting = ui.loading();
  assert.equal(waiting.getAttribute("role"), "status");
  const [spinner] = waiting.byClass("spinner");
  assert.ok(spinner, "a spinner beside the words");
  assert.equal(spinner.getAttribute("aria-hidden"), "true");
  assert.equal(waiting.textContent, "불러오는 중");
  globalThis.fetch = () => new Promise(() => {});                           // an answer that does not come
  const { default: render } = await load("screens/brief.js");
  const root = new Element("div");
  render(root);
  await new Promise((done) => setTimeout(done, 0));
  const [shown] = root.byClass("loading");
  assert.ok(shown && shown.byClass("spinner").length === 1);
  assert.match(shown.textContent, /브리프를 불러오는 중.*큰 사건/);
});

test("B4 a brief the time budget cut is shown as kept, with a way to have it worked out again", async () => {
  const cut = { items: [], notes: [], scan: { complete: false, stopped_by: "time_budget" } };
  const whole = { items: [], notes: [], scan: { complete: true, stopped_by: "end" } };
  const asked = serve({ "/api/triage": (query) => query.get("fresh") ? whole : cut,
                        "/api/lateral": { result: { items: [] } }, "/api/memory": { entries: [] } });
  const { default: render } = await load("screens/brief.js");
  const root = new Element("div");
  await render(root);
  assert.ok(!asked.some((url) => url.includes("fresh")), "a look at the brief does not ask for a new one");
  const again = root.byTag("button").find((b) => b.textContent === "다시 계산");
  assert.ok(again, "the brief that was cut by the time can be asked for again");
  assert.match(root.textContent, /시간 예산/);
  await again.click();
  await new Promise((done) => setTimeout(done, 0));
  assert.ok(asked.some((url) => /\/api\/triage\?fresh=1/.test(url)));
  assert.ok(!root.byTag("button").some((b) => b.textContent === "다시 계산"), "a whole brief has nothing to ask again");
  // a brief the row budget cut is the same at every look: nothing to ask again
  serve({ "/api/triage": { items: [], notes: [], scan: { complete: false, stopped_by: "row_budget" } },
          "/api/lateral": { result: { items: [] } }, "/api/memory": { entries: [] } });
  await render(root);
  assert.ok(!root.byTag("button").some((b) => b.textContent === "다시 계산"));
});

// --- B1: the report's locked section is counted, not listed row by row -------------------------------
function lockedBrief() {
  const kinds = ["detection", "timestomp", "ran_unlogged"];
  return { listed: 20,
           totals: { log_gaps: 1, written_gaps: 0, unverifiable_checks: 0, unhandled_candidates: 11226, incomplete_sources: 302 },
           by: { log_gaps: [["log_cleared", 1]], written_gaps: [], unverifiable_checks: [],
                 unhandled_candidates: [["detection", 9000], ["timestomp", 2000], ["ran_unlogged", 226]],
                 incomplete_sources: [["blocked: unknown_filesystem", 300], ["blocked: unsupported_lvm", 1], ["partial", 1]] },
           log_gaps: [{ unit: "ws01/evtx/Security/", kind: "log_cleared", start_us: 1, end_us: 2 }],
           written_gaps: [], unverifiable_checks: [],
           unhandled_candidates: Array.from({ length: 20 }, (_, i) => ({ candidate: `cand_${i}`, kind: kinds[i % 3], target: `rule:r${i}@ws01` })),
           incomplete_sources: Array.from({ length: 20 }, (_, i) => ({ lineage: `root:kape/disk${i}.E01!p2`, state: "blocked", reason: "unknown_filesystem" })) };
}

test("the report counts eleven thousand candidates by kind and lists twenty", async () => {
  serve({ "/api/report": { sections: [], locked: lockedBrief(), snapshots: [{ sha256: "ab".repeat(32), generation: 3, created_at: "2026-12-02" }],
                           citation_checks: [] } });
  const { reportTab } = await load("screens/board.js");
  const root = new Element("div");
  await reportTab(root, () => {});
  assert.match(root.textContent, /자동 고정, 11,529건/);
  assert.ok(root.byTag("li").length <= 45, `the rows listed are few: ${root.byTag("li").length}`);
  const text = root.textContent;
  for (const part of ["규칙 탐지 미연결", "9,000", "타임스톰핑", "2,000", "막힘", "300", "로그 삭제"]) assert.ok(text.includes(part), part);
  assert.match(text, /그 밖에 11,206건/);
  assert.match(text, /그 밖에 282건/);
  const kindCells = root.byTag("td").map((cell) => cell.textContent);
  assert.ok(!kindCells.some((cell) => raw.test(cell) && !cell.includes("(")), "no bare name of the server's in the counts");
  const links = root.byTag("a").map((a) => [a.textContent, a.getAttribute("href")]);
  assert.ok(links.some(([name, href]) => /원장/.test(name) && href === "/api/report/ledger.csv"), "the whole is a file to save");
  assert.ok(links.some(([name, href]) => /원장/.test(name) && href === `/api/report/snapshot/${"ab".repeat(32)}?format=ledger.csv`),
            "... and so is a sealed report's");
});

// --- C: what a browser at 1440x900 showed ------------------------------------------------------------
const { readFileSync, readdirSync } = await import("node:fs");
const CSS = readFileSync(path.resolve(STATIC, "../app.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");   // a comment is no selector
const rule = (selector) => {
  const found = CSS.split("}").find((block) => block.split("{")[0].split(",").some((s) => s.trim() === selector));
  return found ? found.split("{")[1] : "";
};
const sources = (dir = STATIC) => readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
  (entry.isDirectory() ? sources(path.join(dir, entry.name))
    : entry.name.endsWith(".js") ? [[entry.name, readFileSync(path.join(dir, entry.name), "utf8")]] : []));
const tick = () => new Promise((done) => setTimeout(done, 0));

test("C1 a map of three hundred points is drawn at a height a person can read", async () => {
  const { fitZoom, MAP_MIN_HEIGHT } = await load("map_layout.js");
  assert.equal(MAP_MIN_HEIGHT, 540);
  const wide = fitZoom({ width: 6000, height: 900 }, 1000, 620);              // fitted to the width it was 150px high
  assert.ok(wide * 900 >= 540 - 1, `the map is ${Math.round(wide * 900)}px high`);
  assert.ok(wide * 900 <= 620 + 1, "... and no higher than the room there is");
  // patch 9-2: a small map was drawn at its own size, in a corner of the screen; it grows into the room now
  assert.equal(fitZoom({ width: 800, height: 300 }, 1000, 620), 1.25, "a small map grows to the room there is");
  assert.ok(fitZoom({ width: 900, height: 2400 }, 1000, 620) >= 0.5, "never smaller than half its size");
  assert.match(rule(".map-scroll"), /min-height:\s*540px/);
  // (the legend's sentence about the order and the panel's hint were taken out in the third alpha test:
  // tests/js/ux_overhaul.test.mjs holds what the map says now)
  for (const [name, text] of sources()) assert.ok(!/Claude/.test(text), `${name} names one AI product`);
});

test("C3 the file rows say whose disk they are of, and the scope in words", async () => {
  const row = (host, n) => ({ cite: `fs:${String(n).padStart(32, "0")}`, host, path: "Windows\\System32\\coreupdater.exe",
                              name: "coreupdater.exe", in_use: 1, si_lt_fn: 1, usec_zero: 0, si_created_us: 1, si_modified_us: 1,
                              fn_created_us: 1, size: 7168 });
  serve({ "/api/files": { rows: [row("citadel-dc01", 1), row("desktop-sdn1rpt", 2)], total: 2, total_kind: "exact", has_more: false,
                          completeness: "complete", reasons: [] } });
  const { default: render } = await load("screens/files.js");
  const root = new Element("div");
  await render(root);
  assert.ok(root.byTag("th").some((th) => th.textContent === "호스트"));
  const cells = root.byTag("td").map((td) => td.textContent);
  assert.ok(cells.includes("citadel-dc01") && cells.includes("desktop-sdn1rpt"));
  assert.match(root.textContent, /범위 완결/);
  assert.ok(!/범위 complete/.test(root.textContent));
});

test("C4 two moves between the same two places do not write over each other", async () => {
  const { moveLines } = await load("screens/flow.js");
  const at = new Map([["a", { x: 30, y: 100 }], ["b", { x: 340, y: 100 }], ["c", { x: 650, y: 100 }]]);
  const lines = moveLines([{ from: "a", to: "b" }, { from: "b", to: "a" }, { from: "a", to: "b" }, { from: "a", to: "c" },
                           { from: "x", to: "a" }], at);
  assert.equal(lines[4], null, "a move to a place that is not drawn has no line");
  const drawn = lines.filter(Boolean);
  assert.deepEqual(drawn.map((l) => l.side), ["over", "under", "over", "over"]);   // there and back on two sides
  for (const one of drawn) {
    for (const other of drawn) {
      if (one === other || Math.abs(one.labelX - other.labelX) > 150) continue;
      assert.ok(Math.abs(one.labelY - other.labelY) >= 16, `labels ${one.labelY} and ${other.labelY} are a line apart`);
    }
  }
  assert.ok(drawn.every((l) => (l.side === "over" ? l.labelY < 100 : l.labelY > 100 + 64)), "no label on a box");
});

function streamsPage(query) {
  const state = query.get("state") || "";
  const all = [{ stream: "st:1", lineage: "root:dc01/CDrive.E01!p2/Windows/NTDS/ntds.dit", state: "completed", state_reason: null,
                 origin: "original", parser: "ese", records_ok: 0, events_emitted: 0, sealed: true },
               { stream: "st:2", lineage: "root:linux/Webserver.E01!p2", state: "blocked", state_reason: "unknown_filesystem",
                 origin: "original", parser: null, records_ok: null, sealed: false },
               { stream: "st:3", lineage: "root:linux/Webserver.E01!p5", state: "blocked", state_reason: "unsupported_lvm",
                 origin: "original", parser: null, records_ok: null, sealed: false },
               { stream: "st:4", lineage: "root:dc01/bad.evtx", state: "failed", state_reason: "worker_crashed: " + "x".repeat(90),
                 origin: "original", parser: "evtx", records_ok: 0, sealed: false }];
  const rows = all.filter((row) => !state || row.state === state);
  return { rows, total: state ? { failed: 6, blocked: 2 }[state] : 2686, has_more: false,
           states: { completed: 1772, failed: 6, blocked: 2, unsupported: 906 }, parsers: { evtx: 266, ese: 17 } };
}

test("C5 the ledger says why in words, shows a cut cell whole, and its count follows the filter at once", async () => {
  const asked = serve({ "/api/mission": { jobs: [], runs: [], sessions: [] }, "/api/streams": streamsPage, "/api/findings": { findings: [] },
                        "/api/seal/head": { seq: 12, mac: "ab".repeat(32) }, "/api/ingest": { progress: { total: 0 }, engine: {} } });
  globalThis.location.hash = "#tools";
  const { default: render, openTab } = await load("screens/tools.js");
  openTab("chain");                                                         // the ledger is the second tab of 실행 이력
  const root = new Element("div");
  await render(root);
  const text = root.textContent;
  assert.ok(text.includes("알 수 없는 파일시스템") && text.includes("LVM 볼륨"));
  assert.ok(!/unknown_filesystem|unsupported_lvm/.test(text), "no reason is left as the server's code");
  const head = root.byTag("p").find((p) => p.textContent.includes("ab".repeat(32)));
  assert.ok(head.classList.contains("wrap"), "the head of the chain breaks inside its card");
  assert.match(rule(".wrap"), /overflow-wrap:\s*anywhere/);
  const cut = root.all().filter((el) => el.textContent.endsWith("…") && el.childNodes.every((c) => !(c instanceof Element)));
  assert.ok(cut.length >= 2, "there are cells cut short");
  for (const el of cut) assert.ok((el.getAttribute("title") || "").length > el.textContent.length, `${el.textContent} is whole in its title`);
  const none = root.all().find((el) => el.getAttribute("title") && el.getAttribute("title").includes("끝까지 읽었지만"));
  assert.ok(none, "the file read to no record says so in whole");
  const title = () => root.byTag("h2").find((h2) => h2.textContent.startsWith("스트림 원장")).textContent;
  assert.equal(title(), "스트림 원장 2,686");
  const before = asked.length;
  const [state] = root.byClass("ledger-filter")[0].byTag("select");
  state.value = "failed";
  state.dispatch("change");                                                 // not awaited: the count is there at once
  assert.equal(title(), "스트림 원장 6");
  await tick(); await tick();
  assert.deepEqual(asked.slice(before).map((url) => url.split("?")[0]), ["/api/streams"], "only the ledger is asked for again");
  assert.equal(title(), "스트림 원장 6");
  assert.ok(root.textContent.includes("bad.evtx") && !root.textContent.includes("ntds.dit"));
});

test("C6 the brief says how a machine was reached and why something is a finding in words", async () => {
  const cite = `ev:${"0".repeat(32)}`;
  serve({ "/api/triage": { items: [{ tier: "signal", level: "high", host: "ws01", title: "ran_unlogged", families: [], cites: [cite] },
                                   { tier: "signal", level: "medium", host: "ws01", title: "timestomp", families: [], cites: [cite] }],
                           notes: [] },
          "/api/lateral": { result: { items: [
            { src: "10.0.0.5", src_kind: "ip", dst: "dc01", dst_kind: "host", method: "network_logon", account: "kim", basis: "address", count: 3, first_us: 1, cites: [cite] },
            { src: "ws01", src_kind: "host", dst: "dc01", dst_kind: "host", method: "explicit_credentials", account: "kim", basis: "record_host", count: 1, first_us: 1, cites: [] },
            { src: "ws01", src_kind: "host", dst: "dc01", dst_kind: "host", method: "rdp_client", account: "kim", basis: "workstation", count: 1, first_us: 1, cites: [] }] } },
          "/api/memory": { entries: [] } });
  const { default: render, requestsPanel } = await load("screens/brief.js");
  const root = new Element("div");
  await render(root);
  const text = root.textContent;
  for (const word of ["실행 흔적만 있음", "타임스톰핑", "네트워크 로그온", "명시적 자격 증명", "RDP 클라이언트", "기록한 호스트", "워크스테이션 이름"]) assert.ok(text.includes(word), word);
  assert.ok(!/ran_unlogged|network_logon|explicit_credentials|rdp_client|record_host|workstation/.test(text), "no name of the server's is left");
  assert.ok(!root.byTag("td").some((td) => td.textContent === "address"));
  // the same unit asked for twice: the two lines differ by the stretch of time each is about, and by the file
  const line = (from_us, to_us, paths = []) => ({ code: "log_gap", action: "other_source", request: "빈 구간의 기록을 다른 사본에서 찾는다",
    host: "dc01", artifact: "evtx", channel: "Security", from_us, to_us, paths, hypotheses: [] });
  const panel = requestsPanel([line(1600000000000000, 1600003600000000), line(1600100000000000, 1600103600000000),
                               { ...line(null, null, ["root:dc01/CDrive.E01!p2/Windows/NTDS/ntds.dit"]), code: "read_no_records" }]);
  assert.ok(panel.byTag("th").some((th) => th.textContent === "공백 구간"));
  assert.ok(panel.textContent.includes("2020-09-13 12:26:40Z ~ 2020-09-13 13:26:40Z") && panel.textContent.includes("2020-09-14 16:13:20Z"));
  assert.ok(panel.textContent.includes("ntds.dit"), "a request about a file names the file");
});

test("a request with more files than it lists counts all of them and says where the rest is", async () => {
  serve({});
  const { requestsPanel } = await load("screens/brief.js");
  const paths = Array.from({ length: 20 }, (_, n) => `root:kape/C/Windows/gone${String(n).padStart(2, "0")}.evtx`);
  const line = { code: "collected_file_missing", action: "recollect", request: "복사 기록에 있는 파일을 다시 수집한다", host: "ws01",
                 artifact: "collector_log", channel: "", from_us: null, to_us: null, hypotheses: [] };
  const many = requestsPanel([{ ...line, paths, paths_total: 25 }]);
  const cell = many.byTag("span").find((span) => String(span.textContent).startsWith("Windows/gone00.evtx"));
  assert.ok(cell, "the file is named by its folder and its name");
  assert.equal(cell.textContent, "Windows/gone00.evtx 외 24");                       // of all it has, not of those listed
  const title = cell.getAttribute("title");
  assert.ok(title.includes("gone19.evtx") && title.includes("외 5개"), title);
  assert.ok(title.includes("CSV 반출"), "the rest is in the file a person saves");
  assert.ok(!title.includes("적재 원장"), "a file a copy log names is in no ledger");
  // a line that lists all it has says nothing of a rest, and an answer without the count still works
  const all = requestsPanel([{ ...line, paths: paths.slice(0, 2), paths_total: 2 }, { ...line, host: "ws02", paths: paths.slice(0, 1) }]);
  const cells = all.byTag("span").filter((span) => String(span.textContent).startsWith("Windows/gone00.evtx"));
  assert.deepEqual(cells.map((span) => span.textContent), ["Windows/gone00.evtx 외 1", "Windows/gone00.evtx"]);
  assert.ok(cells.every((span) => !String(span.getAttribute("title")).includes("…")));
});

test("C6 a hypothesis says its state in words and its reason once", async () => {
  const node = (extra) => ({ hypothesis_uid: "hyp_1", title: "공격자가 DC에 들어왔다", statement: "RDP로 들어온 뒤 서비스를 설치했다.", origin: "ai",
    proposed_status: "supported", status_reason: "RDP로 들어온 뒤 서비스를 설치했다.", judgment: null, rev: 1, citations: [], expectations: [
      { polarity: "expect_present", description: "로그온 기록", template_id: "win_logon_success", latest: { result: "unverifiable", reasons: [{ code: "not_collected" }] } }],
    gaps: [{ reason: "not_collected", description: "방화벽 로그" }, { reason: "out_of_scope", description: "협력사 서버" }], decisions: [], children: [], ...extra });
  serve({ "/api/reasoning/tree": { tree: [node({}), node({ hypothesis_uid: "hyp_2", proposed_status: "inconclusive", status_reason: "근거가 한쪽뿐이다" })] } });
  const { default: render } = await load("screens/reasoning.js");
  const root = new Element("div");
  await render(root);
  const text = root.textContent;
  assert.ok(text.includes("AI 제안: 뒷받침됨") && text.includes("AI 제안: 결론 못 냄"));
  assert.ok(text.includes("수집 안 됨") && text.includes("범위 밖"));
  assert.ok(!/supported|inconclusive|not_collected|out_of_scope/.test(text), "no name of the server's is left");
  assert.equal(text.split("RDP로 들어온 뒤 서비스를 설치했다.").length - 1, 2, "the reason that only repeats the statement is not printed again");
  assert.ok(text.includes("제안 이유: 근거가 한쪽뿐이다"));
});

test("C6 the timeline says what is incomplete in words and keeps a time on one line", async () => {
  const { incomplete } = await load("common.js");
  const notice = incomplete({ completeness: "incomplete", reasons: ["partial_stream", "gap:chunk_lost", "lost:blocked", "maybe_lost:failed",
                                                                    "unread:pending", "degraded_warning"] });
  for (const word of ["일부만 읽은 파일", "읽지 못한 구간", "막힘", "실패", "대기"]) assert.ok(notice.textContent.includes(word), word);
  assert.ok(!raw.test(notice.textContent) && !/gap:|lost:|unread:|[{[]/.test(notice.textContent), notice.textContent);
  serve({ "/api/lanes": { items: [{ key: ["process", 1600000000000000], count: 3 }] },
          "/api/events": { rows: [{ cite: `ev:${"1".repeat(32)}`, ts_us: 1600000000000000, host: "ws01", lane: "process", summary: "cmd.exe", rules: [] }],
                           total: 1, total_kind: "exact", has_more: false, completeness: "complete", reasons: [] } });
  const { default: render } = await load("screens/timeline.js");
  const root = new Element("div");
  await render(root);
  const when = root.byTag("td")[0].byTag("span")[0];
  assert.ok(when.classList.contains("nowrap"), "the time does not break into three lines");
  assert.match(rule(".nowrap"), /white-space:\s*nowrap/);
  assert.match(root.textContent, /범위 완결/);
});

test("C6 the shared view names the screen, and a case with no call says so", async () => {
  serve({ "/api/mission": { runs: [], jobs: [], sessions: [], ai_total: 0, ai_zero: 0 },
          "/api/focus": { human: { payload: { screen: "tools" } }, ai: { payload: null } } });
  const { default: render } = await load("screens/mission.js");
  const root = new Element("div");
  await render(root);
  assert.ok(root.textContent.includes("사람: 실행 이력 화면"));
  assert.ok(!root.textContent.includes("{\"screen\""), "no raw JSON of the view");
  const tools = root.byClass("panel").find((panel) => panel.byTag("h2")[0].textContent === "도구별");
  assert.match(tools.textContent, /아직 AI가 부른 도구가 없습니다/);
});

test("C7 a case of cloud logs alone says the file screen has nothing, and its link is marked", async () => {
  const { screenAvailable } = await load("common.js");
  const link = new Element("a");
  screenAvailable(link, false, "이 사건에는 디스크·$MFT 증거가 없습니다");
  assert.equal(link.getAttribute("aria-disabled"), "true");
  assert.ok(link.classList.contains("off") && /디스크/.test(link.getAttribute("title")));
  screenAvailable(link, true, "");
  assert.ok(!link.classList.contains("off") && link.getAttribute("aria-disabled") === null && link.getAttribute("title") === null);
  serve({ "/api/files": { rows: [], total: 0, total_kind: "exact", has_more: false, completeness: "complete", reasons: [] },
          "/api/overview": { file_sources: 0 } });
  const { default: render } = await load("screens/files.js");
  const root = new Element("div");
  await render(root);
  assert.match(root.textContent, /이 사건에는 \$MFT·\$J 증거가 없습니다/);
});

test("C7 two kill chains and more can be looked at one at a time", async () => {
  const { chainPicker } = await load("screens/board.js");
  const chains = ["2017 선행 설정", "2019-06 탐색", "2019-08 DeleteTrail"].map((name, n) => ({ chain_uid: `chn_${n}`, name, steps: [] }));
  assert.equal(chainPicker(chains.slice(0, 1), null, () => {}), null, "one chain needs no choice");
  const picked = [];
  const bar = chainPicker(chains, "chn_1", (uid) => picked.push(uid));
  const buttons = bar.byTag("button");
  assert.deepEqual(buttons.map((b) => b.textContent), ["전체 3", "2017 선행 설정", "2019-06 탐색", "2019-08 DeleteTrail"]);
  assert.deepEqual(buttons.map((b) => b.getAttribute("aria-pressed")), ["false", "false", "true", "false"]);
  await buttons[3].click(); await buttons[0].click();
  assert.deepEqual(picked, ["chn_2", null]);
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
