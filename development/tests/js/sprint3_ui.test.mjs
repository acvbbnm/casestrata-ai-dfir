// Sprint 3, what a person sees of it: IDA Pro offered to the AI only where its address was set, the isolation the
// running question has, the sample a person lets out, and the new reason of the collection requests.
// Run by tests/test_core_sprint3_ui.py:  node tests/js/sprint3_ui.test.mjs [name]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { install } from "./dom_stub.mjs";

install();
const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static/js");
const load = (name) => import(pathToFileURL(path.join(STATIC, name)).href);
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test("IDA Pro is offered only where a person set its address", async () => {
  const { idaOffered } = await load("agent_panel.js");
  assert.equal(idaOffered({ ida: { configured: true } }), true);
  assert.equal(idaOffered({ ida: { configured: false } }), false);
  assert.equal(idaOffered({}), false);                   // a server before Sprint 3 says nothing of it
  assert.equal(idaOffered(null), false);
});

test("the badge says the isolation of the question running, else that of a new one", async () => {
  const { isolationOf, ISOLATION_TEXT } = await load("agent_panel.js");
  const idle = { isolation: "mcp_only_no_web_search", run: null };
  assert.equal(isolationOf(idle), "mcp_only_no_web_search");
  const running = { isolation: "mcp_only_no_web_search",
                    run: { state: "running", isolation: "mcp_and_ida_readonly_no_web_search" } };
  assert.equal(isolationOf(running), "mcp_and_ida_readonly_no_web_search");
  assert.ok(ISOLATION_TEXT[isolationOf(running)].includes("IDA Pro(읽기 도구만)"));
  const ended = { isolation: "mcp_only_no_web_search", run: { state: "done", isolation: "mcp_and_ida_readonly_no_web_search" } };
  assert.equal(isolationOf(ended), "mcp_only_no_web_search");
  assert.equal(ISOLATION_TEXT.mcp_only_no_web_search, "웹 검색 차단 · 이 사건의 MCP만");
});

test("a sample a person lets out shows its name, hash, size and the files written, as text", async () => {
  const { sampleSummary } = await load("screens/tools.js");
  const shown = sampleSummary({ kind: "sample_export", stream: "st:" + "ab".repeat(32), sha256: "cd".repeat(32),
    size: 123456, name: "<img src=x onerror=alert(1)>.exe", files: ["cdcdcdcdcdcdcdcd.bin", "cdcdcdcdcdcdcdcd.meta.json"] });
  const text = shown.textContent;
  assert.ok(text.includes("cd".repeat(32)) && text.includes("123,456 바이트"));
  assert.ok(text.includes("cdcdcdcdcdcdcdcd.bin, cdcdcdcdcdcdcdcd.meta.json"));
  assert.ok(text.includes("<img src=x"));
  assert.equal(shown.byTag("img").length, 0);
});

test("the new reason of a collection request has words", async () => {
  const { REASON } = await load("labels.js");
  assert.equal(REASON.mail_pst_not_read, "PST 메일 미해석");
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
