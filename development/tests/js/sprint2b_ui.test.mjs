// Sprint 2B, what a person sees of the blind spots and of the tools the AI proposes: the way a collection request
// can be answered (A local tool, B more taken out of what is here, C collect again), and the tool run a person is
// asked to approve. Run by tests/test_core_sprint2b_ui.py:  node tests/js/sprint2b_ui.test.mjs [name]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { install } from "./dom_stub.mjs";

install();
const STATIC = path.resolve(import.meta.dirname, "../../casestrata/core/static/js");
const load = (name) => import(pathToFileURL(path.join(STATIC, name)).href);
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

const line = { code: "memory_not_analyzed", action: "tool", request: "메모리 이미지가 있다", host: "ws01",
  artifact: "memory_images", channel: "", from_us: null, to_us: null, paths: [], paths_total: 0, hypotheses: [] };

test("a request says how it can be answered, with the tool and its streams", async () => {
  const { requestsPanel, resolutionBadge } = await load("screens/brief.js");
  const a = resolutionBadge({ ...line, resolution_class: "A_local_cli", suggested_tools: ["vol3"],
                              target_streams: ["st:" + "ab".repeat(32)] });
  assert.ok(a.textContent.includes("로컬 도구 실행 가능") && a.textContent.includes("vol3"));
  assert.ok(a.getAttribute("title").includes("st:abab"));
  assert.equal(resolutionBadge({ resolution_class: "B_additional_extract" }).textContent, "추가 추출");
  assert.equal(resolutionBadge({ resolution_class: "C_external_handoff" }).textContent, "외부 수집 필요");
  assert.equal(resolutionBadge({}).textContent, "-");             // a line of a server before Sprint 2B
  const panel = requestsPanel([{ ...line, resolution_class: "A_local_cli", suggested_tools: ["vol3"], target_streams: [] }]);
  assert.ok(panel.byTag("th").map((t) => t.textContent).includes("해결 경로"));
  assert.ok(panel.textContent.includes("로컬 도구 실행 가능"));
});

test("the new reasons have words", async () => {
  const { REASON } = await load("labels.js");
  assert.equal(REASON.pcap_payload_not_read, "패킷 내용 미분석");
  assert.equal(REASON.skipped_os_triage, "트리아지 밖 파일");
  const { ACTION } = await load("screens/brief.js");
  assert.equal(ACTION.extract, "추가 추출");
});

test("a proposed tool run shows the tool, the file, its hash, the AI's reason and the isolation", async () => {
  const { toolRunSummary } = await load("screens/tools.js");
  const shown = toolRunSummary({ tool: "vol3", reason: "<b>메모리 미분석</b>", isolation: "container_ro_netnone",
    stream: { name: "host.mem", lineage: "root:kape/host.mem", sha256_12: "0123456789ab" } });
  const text = shown.textContent;
  assert.ok(text.includes("vol3") && text.includes("host.mem") && text.includes("root:kape/host.mem"));
  assert.ok(text.includes("0123456789ab…") && text.includes("컨테이너 격리"));
  assert.ok(text.includes("<b>메모리 미분석</b>") && shown.byTag("b").length === 0, "the AI's words never become markup");
  const missing = toolRunSummary({ tool: "yara", reason: "", isolation: "process_only", stream: null });
  assert.ok(missing.textContent.includes("원장에서 찾지 못했습니다") && missing.textContent.includes("프로세스 격리"));
});

test("the TI bridge says what would leave and what was kept in", async () => {
  const { tiPlanSummary } = await load("screens/tools.js");
  const shown = tiPlanSummary({ items: [{ kind: "ip", value: "185.220.101.4" }, { kind: "domain", value: "evil-c2.net" }],
    counts: { ip: 1, domain: 1 }, blocked_internal_count: 1234, not_allowed_count: 7, over_cap: 0 });
  const text = shown.textContent;
  assert.ok(text.includes("내보낼 공개 지표 2개") && text.includes("IP 1") && text.includes("도메인 1"));
  assert.ok(text.includes("막은 내부 지표 1,234건") && text.includes("형식이 맞지 않아 뺀 값 7건"));
  assert.ok(!text.includes("한도"));
  const capped = tiPlanSummary({ items: [], counts: {}, blocked_internal_count: 0, not_allowed_count: 0, over_cap: 5 });
  assert.ok(capped.textContent.includes("5개는 이번 요청에서 빠졌습니다"));
});

test("patch 9-3: names held for DNS alone, warnings on what a person named, and the organisation's scope", async () => {
  const { tiPlanSummary } = await load("screens/tools.js");
  const shown = tiPlanSummary({ items: [], counts: {}, blocked_internal_count: 3, not_allowed_count: 0, over_cap: 0,
    held_for_review: [{ kind: "domain", value: "intranet-erp.com", events: 2, reason: "dns_only_unverified" }],
    warnings: [{ index: 0, kind: "domain", value: "never-seen.net", why: "not_in_evidence" }],
    org_scope: { domains: 1, cidrs: 2, blocked: 3, approval_uid: "apr_x" } }).textContent;
  assert.ok(shown.includes("DNS 질의에만 나온 도메인 1개는 보류") && shown.includes("intranet-erp.com"));
  assert.ok(shown.includes("never-seen.net") && shown.includes("사건 증거에 없음"));
  assert.ok(shown.includes("조직 소유 자산 범위(도메인 1개, IP 대역 2개)") && shown.includes("3건은 반출하지 않습니다"));
  const none = tiPlanSummary({ items: [], counts: {}, blocked_internal_count: 0, not_allowed_count: 0, over_cap: 0,
    held_for_review: [], warnings: [], org_scope: { domains: 0, cidrs: 0, blocked: 0, approval_uid: null } }).textContent;
  assert.ok(none.includes("선언되지 않았습니다") && !none.includes("보류"));
});

test("an answer taken in is shown as text: no markup and no link of the provider's", async () => {
  const { tiResultsTable, tiVerdictBadge } = await load("screens/tools.js");
  const shown = tiResultsTable([{ kind: "ip", value: "185.220.101.4", provider: "<i>vt</i>", verdict: "malicious",
    score: 62.5, summary: "<img src=x onerror=alert(1)>", reference_url: "javascript:alert(1)",
    queried_at: "2026-12-03T01:02:03Z" }]);
  const text = shown.textContent;
  assert.ok(text.includes("185.220.101.4") && text.includes("악성") && text.includes("62.5"));
  assert.ok(text.includes("<i>vt</i>") && text.includes("<img src=x"));
  assert.equal(shown.byTag("i").length + shown.byTag("img").length + shown.byTag("a").length, 0);
  assert.equal(tiVerdictBadge("harmless").textContent, "정상");
  assert.equal(tiVerdictBadge("whatever").textContent, "whatever");
  assert.ok(tiResultsTable([]).textContent.includes("가져온 결과가 없습니다"));
});

test("patch 9-3: a mismatch of the citations is listed with a reason to give, and only those given are sent", async () => {
  const { ackRows } = await load("screens/board.js");
  const made = ackRows([
    { section: "3_timeline", line: 1, code: "polarity_mismatch", written: ["성공"], evidence: ["failure"] },
    { section: "3_timeline", line: 4, code: "host_mismatch", written: ["srv02"], evidence: ["ws01"] }]);
  const shown = made.view.textContent;
  assert.ok(shown.includes("인용 2건") && shown.includes("3_timeline 1행") && shown.includes("성공·실패가 다름"));
  assert.ok(shown.includes("srv02 / ws01"));
  const inputs = made.view.byTag("input");
  assert.equal(inputs.length, 2);
  inputs[0].value = "  원문 재확인  ";
  assert.deepEqual(made.acks(), [{ section: "3_timeline", line: 1, code: "polarity_mismatch", reason: "원문 재확인" }]);
  assert.equal(ackRows([]).view, null);
  const more = ackRows([{ section: null, line: 0, code: "checks_not_listed", count: 7 }]).view.textContent;
  assert.ok(more.includes("목록 밖의 불일치 7건"));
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
