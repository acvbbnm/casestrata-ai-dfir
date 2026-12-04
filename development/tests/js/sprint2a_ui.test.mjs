// Sprint 2A, the screens a person uses without a terminal: the home page of a workspace, the first screen of a
// case made there, the external tools of the 실행 이력 screen, and the AI 수사 drawer. Run by
// tests/test_core_sprint2a_ui.py:  node tests/js/sprint2a_ui.test.mjs [name]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { install } from "./dom_stub.mjs";

install();
const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static/js");
const load = (name) => import(pathToFileURL(path.join(STATIC, name)).href);
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test("a case opened from the home page links back to it and opens on the map", async () => {
  const { caseAddress } = await load("home.js");
  assert.equal(caseAddress("http://127.0.0.1:8765/", "http://127.0.0.1:9000/"),
               "http://127.0.0.1:8765/?home=http%3A%2F%2F127.0.0.1%3A9000%2F#map");
});

test("the case list says what each case holds, and an unreadable one says why", async () => {
  const { caseRows } = await load("home.js");
  const shown = caseRows([
    { name: "case001", app: { original: "C:\\cases\\001\\original" }, roots: 1, events: 12345, viewer: "http://127.0.0.1:8765/" },
    { name: "old", app: {}, error: "E_SCHEMA_TOO_NEW" }]);
  const cells = shown.byTag("td").map((td) => td.textContent);
  assert.ok(cells.includes("case001") && cells.includes("C:\\cases\\001\\original") && cells.includes("12,345"));
  assert.ok(cells.includes("열려 있음") && cells.includes("E_SCHEMA_TOO_NEW"));
  assert.equal(shown.byTag("button").length, 2);
});

test("an evidence folder's name becomes a label a lineage can hold", async () => {
  const { rootLabel } = await load("common.js");
  assert.equal(rootLabel("C:\\cases\\case001\\original\\"), "original");
  assert.equal(rootLabel("D:/증거/KAPE 수집:1"), "KAPE_수집_1");
  assert.equal(rootLabel("C:\\"), "C");                                   // a drive's root: its letter
  assert.equal(rootLabel("\\\\"), "evidence");
  assert.ok(rootLabel(`C:\\${"a".repeat(90)}`).length <= 64);
});

test("a run of an external tool says how it was kept apart from this PC", async () => {
  const { isolationBadge, toolRunsPanel } = await load("screens/tools.js");
  assert.equal(isolationBadge("container_ro_netnone").textContent, "컨테이너 · 네트워크 없음");
  assert.equal(isolationBadge("process_only").textContent, "프로세스");
  assert.equal(isolationBadge(undefined).textContent, "프로세스");          // a run written down before Sprint 2A
  const panel = toolRunsPanel({ sandbox: "invalid", adapters: [], runs: [
    { tool: "tshark", tool_version: "TShark 4.2", sandbox: "container_ro_netnone", input_lineage: "root:net/c.pcap",
      output_state: "completed", output_events: 5, exit_code: 0, started_at: "2026-12-03T09:00:00+00:00" }] }, () => {});
  const text = panel.textContent;
  assert.ok(text.includes("tshark") && text.includes("컨테이너 · 네트워크 없음") && text.includes("completed · 이벤트 5"));
  assert.ok(text.includes("CASESTRATA_TOOL_SANDBOX"), "a misspelt isolation setting is said");
});

test("the AI drawer shows what the agent said as text, with its state and thread", async () => {
  const { logRows, stateLine, ISOLATION_TEXT } = await load("agent_panel.js");
  assert.equal(ISOLATION_TEXT.mcp_only_no_web_search, "웹 검색 차단 · 이 사건의 MCP만");
  const rows = logRows({ log: [{ kind: "tool", text: "casestrata case_overview" },
                               { kind: "message", text: "<img src=x onerror=alert(1)>" }] });
  assert.equal(rows.length, 2);
  assert.equal(rows[0].textContent, "MCP 도구casestrata case_overview");
  assert.equal(rows[1].byTag("img").length, 0, "what the agent prints never becomes markup");
  assert.equal(logRows(null)[0].textContent, "아직 주고받은 말이 없습니다.");
  assert.equal(stateLine({ agent: "codex", state: "running", thread: "0199a1b2-c3d4-e5f6", exit_code: null }),
               "codex · 답하는 중 · 대화 0199a1b2-c3d");
  assert.equal(stateLine({ agent: "codex", state: "failed", thread: null, exit_code: 3 }), "codex · 실패 · 종료 코드 3");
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
