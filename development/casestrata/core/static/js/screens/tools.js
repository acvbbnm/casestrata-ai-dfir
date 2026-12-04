// 실행 이력: what was run on the case, in two tabs. What the AI called (mission.js), and what was read and who
// approved what: evidence roots and ingests, the AI's waiting requests, the stream ledger, the approval chain.
import * as api from "../api.js";
import { ensureUnlocked } from "../common.js";
import { JOB_TEXT, ledgerFilter, progressPanel, streamLabel } from "../ingest_view.js";
import { area, badge, choice, clear, clipped, dialog, failure, field, h, short, table, tabs, text, toast } from "../ui.js";
import calls from "./mission.js";

const POLL_MS = 3000;
const TABS = [["calls", "AI 호출 이력"], ["chain", "적재 · 승인 체인"]];
let tab = "calls";
let ledger = { state: "", parser: "" };   // what the stream ledger is narrowed to
let timer = null;

// The tab the screen opens on next (an address of before the two screens were one: main.js, MOVED).
export function openTab(id) {
  if (TABS.some(([known]) => known === id)) tab = id;
}

// How a tool run would be kept apart, as the person reads it (core/ingest/tools.py SANDBOXES)
const ISOLATION_LONG = { process_only: "프로세스 격리(process_only)", container_ro_netnone: "컨테이너 격리(읽기 전용, 네트워크 없음)",
  invalid: "격리 설정 오류(실행되지 않습니다)" };

// A tool run the AI proposed (propose_tool_run): what it is, on which file, why, and how it would run.
export function toolRunSummary(run) {
  const s = run.stream;
  return h("dl", { class: "kv" },
    h("dt", {}, "도구"), h("dd", { class: "mono" }, run.tool),
    h("dt", {}, "대상 파일"), h("dd", {}, s ? s.name : "원장에서 찾지 못했습니다"),
    s ? h("dt", {}, "계보") : null, s ? h("dd", { class: "mono wrap" }, s.lineage) : null,
    s ? h("dt", {}, "SHA-256") : null, s ? h("dd", { class: "mono" }, `${s.sha256_12 || "-"}…`) : null,
    h("dt", {}, "AI 제안 이유"), h("dd", {}, run.reason || "(없음)"),
    h("dt", {}, "격리"), h("dd", {}, ISOLATION_LONG[run.isolation] || run.isolation));
}

async function grantDialog(job, refresh) {
  if (!(await ensureUnlocked())) return;
  const review = await api.get(`/api/review/job/${encodeURIComponent(job.job_uid)}`, { decisions: "authorize,reject" });
  const seen = review.reviews;   // both from one read
  dialog(review.tool_run ? "외부 도구 실행 승인" : "AI 요청 승인", (body) => {
    const decision = choice("decision", [["authorize", "승인"], ["reject", "거절"]]);
    const note = area("note", "", { placeholder: "이유" });
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    body.append(review.tool_run
                  ? h("div", {}, h("p", { class: "meta" }, "승인하면 엔진이 원본의 사본에 이 도구를 돌리고, 결과를 그 파일 아래 스트림으로 적재합니다."),
                      toolRunSummary(review.tool_run))
                  : h("div", {}, h("p", {}, `${job.type} 요청`), h("pre", { class: "raw" }, JSON.stringify(job.params, null, 1))),
                field("결정", decision), field("이유", note), field("승인 암호구(다시 입력)", pass));
    return () => ({ decision: decision.value, note: note.value || null, passphrase: pass.value });
  }, async (v) => {
    await api.post(`/api/jobs/${encodeURIComponent(job.job_uid)}/authorize`, v, seen[v.decision].view_digest);
    toast(v.decision === "authorize" ? "승인했습니다" : "거절했습니다");
    refresh();
  });
}

async function rootDialog(refresh) {
  if (!(await ensureUnlocked())) return;
  dialog("증거 루트 등록", (body) => {
    const path = text("path", "", { required: true, placeholder: "C:\\cases\\사건\\original\\kape" });
    const label = text("label", "", { required: true, placeholder: "kape" });
    const exported = choice("source", [["collection", "수집본(원본 로그)"], ["query_export", "EDR·SIEM에서 내보낸 질의 결과"]]);
    const now = h("input", { type: "checkbox", name: "ingest", checked: true });
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    body.append(h("p", { class: "meta" }, "엔진은 이 폴더를 읽기만 합니다. 사건 폴더와 겹치면 거부됩니다."),
                field("경로", path), field("라벨", label), field("종류", exported),
                h("label", { class: "check" }, now, "등록하고 바로 적재(서명 한 번으로 둘 다)"),
                field("승인 암호구(다시 입력)", pass));
    return () => ({ path: path.value, label: label.value, query_export: exported.value === "query_export",
                    ingest: now.checked, passphrase: pass.value });
  }, async (v) => {
    const proposal = { path: v.path, label: v.label, source_class: v.query_export ? "query_export" : "collection" };
    if (v.ingest) proposal.ingest = true;     // part of what is signed (decide.root_proposal)
    const seen = await api.review("evidence_root", v.label, "authorize", proposal);
    await api.post("/api/roots", v, seen.view_digest);
    toast(v.ingest ? "등록과 적재를 요청했습니다. 엔진이 처리합니다." : "등록 요청을 넣었습니다. 엔진이 처리합니다.");
    refresh();
  }, { ok: "등록" });
}

// How a run of an external tool was kept apart from this PC (tools.py: process_only, container_ro_netnone).
export const ISOLATION = { process_only: ["프로세스", "warn"], container_ro_netnone: ["컨테이너 · 네트워크 없음", "ok"] };

export function isolationBadge(sandbox) {
  const [label, tone] = ISOLATION[sandbox] || ISOLATION.process_only;
  return badge(label, tone);
}

// A person asks for an external tool (a program they named in CASESTRATA_TOOL_<PROGRAM>) to be run on a copy
// of one original stream; its output is ingested under that stream as a tool's output.
async function toolDialog(found, refresh) {
  if (!(await ensureUnlocked())) return;
  dialog("외부 도구 실행", (body) => {
    const tool = choice("tool", found.adapters.map((a) => [a.name,
      `${a.name}${a.programs.every((p) => p.configured) ? "" : " (경로 미설정)"}`]));
    const stream = text("stream", "", { required: true, placeholder: "st:... 또는 root:<라벨>/<경로>" });
    const sandbox = choice("sandbox", [["process_only", "프로세스(메모리 제한)"],
                                       ["docker", "Docker 컨테이너(읽기 전용, 네트워크 없음)"]],
                           found.sandbox === "docker" ? "docker" : "process_only");
    body.append(
      h("p", { class: "meta" }, "도구는 증거 사본에서만 돌고, 결과는 입력 스트림 아래 도구 산출물로 적재됩니다. "
        + "도구 프로그램은 CASESTRATA_TOOL_<이름>에 적은 경로의 것만 씁니다. Docker를 고르면 "
        + "CASESTRATA_TOOL_DOCKER와 CASESTRATA_TOOL_<도구>_IMAGE가 있어야 하며, 없으면 실행하지 않고 실패로 남깁니다."),
      field("도구", tool), field("스트림", stream), field("격리", sandbox));
    return () => ({ tool: tool.value, stream: stream.value.trim(), sandbox: sandbox.value });
  }, async (v) => {
    await api.post("/api/tools/run", v);
    toast("실행을 요청했습니다. 엔진이 처리합니다.");
    refresh();
  }, { ok: "실행 요청" });
}

export function toolRunsPanel(found, refresh) {
  if (!found) {
    return h("div", { class: "panel" }, h("h2", {}, "외부 도구 실행"),
      h("p", { class: "meta" }, "외부 도구 실행 기록을 읽지 못했습니다. 화면을 다시 열어 주세요."));
  }
  const invalid = found.sandbox === "invalid";
  return h("div", { class: "panel" },
    h("h2", {}, "외부 도구 실행", h("button", { type: "button", class: "ghost small", onclick: () => toolDialog(found, refresh) },
                                  "실행 요청")),
    invalid ? h("p", { class: "notice" }, "CASESTRATA_TOOL_SANDBOX 값이 process_only나 docker가 아닙니다. "
      + "격리를 고르지 않은 실행은 실패합니다.") : null,
    table([{ title: "도구", key: "tool" }, { title: "버전", render: (r) => clipped(r.tool_version || "-", 30) },
           { title: "격리", render: (r) => isolationBadge(r.sandbox) },
           { title: "입력", render: (r) => clipped(r.input_lineage, 60, { class: "mono" }) },
           { title: "출력", render: (r) => r.output_state ? `${r.output_state} · 이벤트 ${amount(r.output_events)}` : "없음" },
           { title: "종료 코드", key: "exit_code" }, { title: "시작", render: (r) => r.started_at || "" }],
          found.runs, { empty: "아직 돌린 외부 도구가 없습니다." }));
}

// --- the TI bridge (core/enrichment.py): a request file out, an answer file in, nothing on the network -----------

const TI_KIND = { sha256: "SHA-256", ip: "IP", domain: "도메인" };
const TI_VERDICT = { malicious: ["악성", "bad"], suspicious: ["의심", "warn"], harmless: ["정상", "ok"],
  undetected: ["탐지 없음", ""], unknown: ["모름", ""] };

// What a request would carry out, and what was kept in: the counts a person approves it on.
export function tiPlanSummary(plan) {
  const counts = plan.counts || {};
  const listed = Object.keys(TI_KIND).filter((k) => counts[k]).map((k) => `${TI_KIND[k]} ${amount(counts[k])}`);
  return h("div", {},
    h("p", {}, `내보낼 공개 지표 ${amount(plan.items.length)}개`, listed.length ? ` (${listed.join(" · ")})` : ""),
    h("p", { class: "meta" }, `막은 내부 지표 ${amount(plan.blocked_internal_count)}건(사설 IP, 사건 도메인, 메일 주소, 경로 등). `
      + `형식이 맞지 않아 뺀 값 ${amount(plan.not_allowed_count)}건.`),
    plan.over_cap ? h("p", { class: "notice" }, `한 번에 내보내는 한도를 넘어 ${amount(plan.over_cap)}개는 이번 요청에서 빠졌습니다.`) : null,
    tiOrgScope(plan.org_scope), tiHeld(plan.held_for_review), tiWarnings(plan.warnings));
}

// What a person declared the organisation owns (patch 9-3): its names and blocks never leave.
export function tiOrgScope(scope) {
  if (!scope) return null;
  if (!scope.domains && !scope.cidrs) {
    return h("p", { class: "meta" }, "조직 소유 자산 범위가 선언되지 않았습니다. 고객사 공인 도메인·IP 대역은 "
      + "명령 casestrata org-scope로 선언하면 반출에서 빠집니다.");
  }
  return h("p", { class: "meta" }, `조직 소유 자산 범위(도메인 ${amount(scope.domains)}개, IP 대역 ${amount(scope.cidrs)}개)에 `
    + `든 지표 ${amount(scope.blocked)}건은 반출하지 않습니다.`);
}

// The names the case has in DNS questions alone: asked for, never shown to be reached. Held for a person.
export function tiHeld(held) {
  if (!held || !held.length) return null;
  return h("div", {},
    h("p", { class: "notice" }, `DNS 질의에만 나온 도메인 ${amount(held.length)}개는 보류했습니다(dns_only_unverified). `
      + "고객사 내부 이름일 수 있어 자동 반출에서 뺐습니다."),
    h("pre", { class: "raw" }, held.slice(0, 50).map((i) => `${i.value}\t${amount(i.events)}건`).join("\n")
      + (held.length > 50 ? `\n… 외 ${amount(held.length - 50)}개` : "")));
}

const TI_WARN = { not_in_evidence: "사건 증거에 없음", dns_only: "DNS 질의에만 있음" };

// What a person named that the case does not have, or has in DNS questions alone.
export function tiWarnings(warnings) {
  if (!warnings || !warnings.length) return null;
  return h("div", {},
    h("p", { class: "notice" }, `직접 지정한 지표 ${amount(warnings.length)}개는 확인이 필요합니다.`),
    h("pre", { class: "raw" }, warnings.slice(0, 50).map((w) => `${TI_KIND[w.kind] || w.kind}\t${w.value}\t`
      + `${TI_WARN[w.why] || w.why}`).join("\n")));
}

export function tiVerdictBadge(verdict) {
  const [label, tone] = TI_VERDICT[verdict] || [String(verdict || "-"), ""];
  return badge(label, tone);
}

// The answers taken in. The provider's words are text, and its address is not a link: opening it is a visit
// from this PC, which is the person's to make elsewhere.
export function tiResultsTable(results) {
  return table([{ title: "종류", render: (r) => TI_KIND[r.kind] || r.kind },
                { title: "지표", render: (r) => clipped(r.value, 70, { class: "mono" }) },
                { title: "제공자", render: (r) => clipped(r.provider, 30) },
                { title: "판정", render: (r) => tiVerdictBadge(r.verdict) },
                { title: "점수", render: (r) => (r.score === null || r.score === undefined ? "-" : String(r.score)) },
                { title: "요약", render: (r) => clipped(r.summary || "", 80) },
                { title: "참고 주소", render: (r) => clipped(r.reference_url || "", 50, { class: "mono" }) },
                { title: "조회 시각", render: (r) => r.queried_at || "" }],
               results, { empty: "가져온 결과가 없습니다." });
}

async function tiExportDialog(found, refresh) {
  if (!(await ensureUnlocked())) return;
  dialog("TI 요청 파일 내보내기", (body) => {
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    // the server checks the form of each value (a hash, a public IP, an outside domain), never whether the
    // organization keeps it to itself: that is the person's to judge before approving
    body.append(h("p", { class: "notice" }, "형식상 외부 지표입니다. 조직 기밀 해당 여부는 사람이 최종 확인 후 승인하세요."),
                h("p", { class: "meta" }, "이 PC는 아무 곳에도 접속하지 않습니다. 저장한 파일을 인터넷에 닿는 다른 PC로 옮겨 조회하고, "
                  + "결과 파일을 다시 가져옵니다. 승인하면 아래 목록이 그대로 승인 체인에 남습니다."),
                tiPlanSummary(found.plan),
                h("pre", { class: "raw" }, found.plan.items.slice(0, 200).map((i) => `${i.kind}\t${i.value}`).join("\n")
                  + (found.plan.items.length > 200 ? `\n… 외 ${amount(found.plan.items.length - 200)}개` : "")),
                field("승인 암호구(다시 입력)", pass));
    return () => ({ passphrase: pass.value });
  }, async (v) => {
    api.save(await api.post("/api/enrich/export", v, found.review.view_digest), "enrichment_req.json");
    toast("요청 파일을 저장했습니다");
    refresh();
  }, { ok: "승인하고 저장" });
}

async function tiImportDialog(refresh) {
  if (!(await ensureUnlocked())) return;
  let picked = null;   // the file's text and what the server found of it
  dialog("TI 결과 가져오기", (body) => {
    const file = h("input", { type: "file", name: "response", accept: ".json,application/json" });
    const seen = h("div", {});
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    file.addEventListener("change", async () => {
      picked = null;
      const chosen = file.files && file.files[0];
      if (!chosen) return;
      try {
        const response = await chosen.text();
        const checked = await api.post("/api/enrich/import/check", { response });
        picked = { response, checked };
        const s = checked.summary;
        clear(seen, h("p", {}, `결과 ${amount(s.count)}건 · 제공자 ${s.providers.join(", ")}`),
              h("p", { class: "meta" }, Object.entries(s.counts).map(([k, n]) => `${(TI_VERDICT[k] || [k])[0]} ${n}`).join(" · ")),
              tiResultsTable(checked.results));
      } catch (e) {
        clear(seen, h("p", { class: "notice" }, `가져올 수 없는 파일입니다: ${e.message}`));
      }
    });
    body.append(h("p", { class: "meta" }, "결과는 증거가 아니라 참고로 들어갑니다. 형식과 크기를 검사하고, 반출한 요청의 지표만 받습니다."),
                field("결과 파일(enrichment_res.json)", file), seen, field("승인 암호구(다시 입력)", pass));
    return () => ({ passphrase: pass.value });
  }, async (v) => {
    if (!picked) throw new Error("검사를 통과한 결과 파일을 먼저 고르세요");
    const done = await api.post("/api/enrich/import", { response: picked.response, passphrase: v.passphrase },
                                picked.checked.view_digest);
    toast(`결과 ${amount(done.count)}건을 가져왔습니다`);
    refresh();
  }, { ok: "승인하고 가져오기" });
}

// --- a sample let out for analysis elsewhere (core/sample_export.py): a .bin copy, with the passphrase -------------

// What a person approves before a copy of an original leaves the case: the file, its hash and the names written.
export function sampleSummary(proposal) {
  return h("dl", { class: "kv" },
    h("dt", {}, "원본 이름"), h("dd", {}, clipped(proposal.name || "-", 80)),
    h("dt", {}, "SHA-256"), h("dd", { class: "mono wrap" }, proposal.sha256),
    h("dt", {}, "크기"), h("dd", {}, `${amount(proposal.size)} 바이트`),
    h("dt", {}, "쓸 파일"), h("dd", { class: "mono" }, (proposal.files || []).join(", ")),
    h("dt", {}, "저장할 폴더"), h("dd", { class: "mono wrap" }, proposal.destination || "-"));
}

async function sampleDialog(refresh) {
  if (!(await ensureUnlocked())) return;
  // the review of the stream and folder named last: its view_digest is what the person approves, the folder with it
  let seen = null;
  dialog("표본 반출(.bin)", (body) => {
    const stream = text("stream", "", { required: true, placeholder: "st:..." });
    const out = text("out", "", { required: true, placeholder: "D:\\samples" });
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    const shown = h("div", {});
    const look = async () => {
      seen = null;
      clear(shown);
      if (!stream.value.trim() || !out.value.trim()) return;
      try {
        seen = await api.get("/api/sample", { stream: stream.value.trim(), out: out.value.trim() });
        seen.asked = out.value.trim();
        clear(shown, sampleSummary(seen.proposal));
      } catch (e) {
        clear(shown, h("p", { class: "notice" }, `반출할 수 없습니다: ${e.message}`));
      }
    };
    stream.addEventListener("change", () => look().catch(failure));
    out.addEventListener("change", () => look().catch(failure));
    body.append(h("p", { class: "meta" }, "봉인된 원본 하나를 실행되지 않는 이름(<SHA-256 앞 16자>.bin)으로 복사하고, "
                  + "원래 이름과 해시를 .meta.json에 적습니다. 증거 루트나 사건 폴더 안에는 쓰지 않습니다. "
                  + "파일에는 인터넷에서 받은 파일 표시(Zone.Identifier)가 붙습니다. 실행하지 말고 분석 도구로만 엽니다."),
                field("스트림(원본의 st: 키)", stream), shown, field("저장할 폴더(전체 경로)", out),
                field("승인 암호구(다시 입력)", pass));
    return () => ({ stream: stream.value.trim(), out: out.value.trim(), passphrase: pass.value });
  }, async (v) => {
    if (!seen || seen.proposal.stream !== v.stream || seen.asked !== v.out) {
      seen = await api.get("/api/sample", { stream: v.stream, out: v.out });
      seen.asked = v.out;
    }
    const done = await api.post("/api/sample/extract", v, seen.view_digest);
    toast(`표본을 저장했습니다: ${done.file}`);
    refresh();
  }, { ok: "승인하고 반출" });
}

// Asked for when the person opens it: drawing the indicators reads every event once.
export function tiPanel() {
  const panel = h("div", { class: "panel" });
  const show = async () => {
    const found = await api.get("/api/enrich");
    const again = () => show().catch(failure);
    clear(panel, h("h2", {}, "TI 브리지(4등급 지표)",
                   found.review ? h("button", { type: "button", class: "ghost small", onclick: () => tiExportDialog(found, again) },
                                    "요청 파일 내보내기") : null,
                   h("button", { type: "button", class: "ghost small", onclick: () => tiImportDialog(again) }, "결과 가져오기")),
          tiPlanSummary(found.plan),
          found.exports.length ? h("p", { class: "meta" }, `내보낸 요청 ${found.exports.length}건, 마지막 ${found.exports[0].exported_at}`) : null,
          tiResultsTable(found.results));
  };
  clear(panel, h("h2", {}, "TI 브리지(4등급 지표)"),
    h("p", { class: "meta" }, "SHA-256, 공인 IP, 외부 도메인만 파일로 내보내 다른 PC에서 조회하고, 결과를 참고로 가져옵니다. "
      + "이 PC는 네트워크에 묻지 않습니다."),
    h("button", { type: "button", class: "small", onclick: () => show().catch(failure) }, "반출 목록과 결과 보기"));
  return panel;
}

async function verify(panel) {
  if (!(await ensureUnlocked())) return;
  const found = await api.get("/api/seal/verify");
  const unverifiable = found.unverifiable || [];
  const why = found.rows.some((r) => r.status === "forged") ? "위조된 행 있음"
    : found.unapproved.length ? "승인 없는 루트·선언 있음" : "적어 둔 머리가 체인에 없음";
  const named = (items) => items.map((u) => `${u.label}(${u.kind === "source_manifest" ? "선언" : "루트"}, ${u.reason})`).join(", ");
  clear(panel, h("h2", {}, "승인 체인 검증"),
    h("p", {}, found.intact ? badge("체인 이상 없음", "ok") : badge(why, "bad"), " ",
      h("span", { class: "mono" }, `머리 ${found.head.seq}:${short(found.head.mac, 24)}`)),
    found.unapproved.length
      ? h("p", { class: "notice" }, `승인 체인에 없는 루트·선언 ${found.unapproved.length}건: ${named(found.unapproved)}`) : null,
    unverifiable.length
      ? h("p", { class: "notice" }, `키를 열지 못해 확인하지 못한 루트·선언 ${unverifiable.length}건: ${named(unverifiable)}`) : null,
    table([{ title: "#", key: "seq" }, { title: "대상", render: (r) => `${r.target_kind} ${short(r.target_id, 30)}` },
           { title: "결정", key: "decision" },
           { title: "상태", render: (r) => badge(r.status, r.status === "valid" ? "ok" : r.status === "stale" ? "warn" : "bad") }],
          found.rows));
}

export default async function render(root) {
  const body = h("div", {});
  clearInterval(timer);
  timer = null;
  const shown = tab;
  // the tabs are there before the answer is: a tab that takes a second to fill is still the one picked
  clear(root, tabs(TABS, tab, (id) => { tab = id; render(root).catch(failure); }), body);
  await (shown === "calls" ? calls(body) : chainTab(body));
}

async function chainTab(root) {
  const refresh = () => chainTab(root);
  const [mission, streams, findings, head, ingest, toolRuns] = await Promise.all([api.get("/api/mission", { limit: 1 }),
    api.get("/api/streams", { limit: 200, state: ledger.state, parser: ledger.parser }), api.get("/api/findings"),
    api.get("/api/seal/head"), api.get("/api/ingest"),
    api.get("/api/tool_runs").catch(() => null)]);   // a panel of its own: one that fails leaves the rest shown
  // how far the reading has come: asked again every few seconds while this screen is the one shown
  const progress = h("div", {}, progressPanel(ingest.progress, ingest.engine));
  clearInterval(timer);
  timer = setInterval(async () => {
    if (location.hash !== "#tools" || tab !== "chain") { clearInterval(timer); timer = null; return; }
    if (document.hidden) return;
    try {
      const now = await api.get("/api/ingest");
      clear(progress, progressPanel(now.progress, now.engine));
    } catch { /* the next tick asks again */ }
  }, POLL_MS);
  const waiting = mission.jobs.filter((j) => j.state === "awaiting_human");
  const chain = h("div", { class: "panel" }, h("h2", {}, "승인 체인"),
    h("p", { class: "mono wrap" }, `머리 ${head.seq}:${head.mac}`),   // 64 hex digits: broken inside the card
    h("p", { class: "meta" }, "이 값을 사건 폴더 밖(수첩, 티켓)에 적어 두면, 나중에 끝 행을 잘라 낸 것도 알 수 있습니다."),
    h("button", { type: "button", class: "ghost small", onclick: () => verify(chain) }, "체인 검증"));
  clear(root,
    h("div", { class: "toolbar" }, h("button", { type: "button", onclick: () => rootDialog(refresh) }, "증거 루트 등록")),
    progress,
    waiting.length ? h("div", { class: "panel" }, h("h2", {}, `AI 요청 승인 대기 ${waiting.length}`),
      table([{ title: "종류", render: (j) => (j.params && j.params.tool ? `외부 도구 ${j.params.tool}` : j.type) },
             { title: "내용", render: (j) => (j.params && j.params.tool
               ? clipped(`${j.params.stream || ""} · ${j.params.reason || ""}`, 90)
               : clipped(JSON.stringify(j.params), 90)) },
             { title: "", render: (j) => h("button", { type: "button", class: "small", onclick: () => grantDialog(j, refresh) }, "검토") }],
            waiting)) : null,
    h("div", { class: "split" },
      h("div", { class: "panel" }, h("h2", {}, "작업"),
        table([{ title: "종류", key: "type" }, { title: "요청", render: (j) => j.requested_by === "ai" ? badge("AI", "accent") : badge("사람") },
               { title: "상태", render: (j) => badge(JOB_TEXT[j.state] || j.state, j.state === "failed" ? "bad" : j.state === "finished" ? "ok" : "") },
               { title: "단계", render: (j) => j.stage || "" }, { title: "에러", render: (j) => j.error_code || "" },
               { title: "승인", render: (j) => h("span", { class: "mono" }, short(j.approval_uid || "", 16)) }], mission.jobs)),
      chain),
    ledgerPanel(h("div", { class: "panel" }), streams),
    toolRunsPanel(toolRuns, refresh),
    tiPanel(),
    h("div", { class: "panel" }, h("h2", {}, "정적 분석 · 역분석 결과",
        h("button", { type: "button", class: "ghost small", onclick: () => sampleDialog(refresh).catch(failure) },
          "표본 반출(.bin)")),
      table([{ title: "도구", key: "source_tool" }, { title: "대상", render: (f) => clipped(f.target_name || f.target_path || "", 40) },
             { title: "SHA-256", render: (f) => clipped(f.target_sha256, 20, { class: "mono" }) },
             { title: "요약", render: (f) => clipped(f.summary, 90) }, { title: "작성", key: "origin" }],
            findings.findings, { empty: "없음" })));
}

const amount = (n) => Number(n || 0).toLocaleString("ko-KR");

// The stream ledger. A filter changes this panel alone: its count is said at once from what the last answer
// counted of each state (the whole screen asked five things again and the head said the old number meanwhile),
// and the ledger alone is asked for again.
function ledgerPanel(panel, streams) {
  const head = h("h2", {}, `스트림 원장 ${amount(streams.total ?? streams.rows.length)}`);
  const narrow = async (next) => {
    ledger = next;
    const known = next.state && !next.parser ? (streams.states || {})[next.state] : undefined;
    head.textContent = `스트림 원장 ${known === undefined ? "…" : amount(known)}`;
    ledgerPanel(panel, await api.get("/api/streams", { limit: 200, state: ledger.state, parser: ledger.parser }));
  };
  return clear(panel, head,
    ledgerFilter(streams, ledger, (next) => narrow(next).catch(failure)),
    table([{ title: "계보", render: (s) => clipped(s.lineage, 70, { class: "mono" }) },
           { title: "상태", render: (s) => { const [label, tone] = streamLabel(s); return badge(label, tone); } },
           { title: "사유", render: (s) => clipped(streamLabel(s)[2], 44) },
           { title: "출처", key: "origin" }, { title: "파서", key: "parser" },
           { title: "레코드", render: (s) => `${s.records_ok ?? ""}${s.records_failed ? ` / 실패 ${s.records_failed}` : ""}` }],
          streams.rows, { empty: "이 조건의 스트림이 없습니다." }),
    streams.has_more ? h("p", { class: "meta" }, `앞의 ${streams.rows.length}건만 보입니다. 상태나 파서로 좁혀 보세요.`) : null);
}
