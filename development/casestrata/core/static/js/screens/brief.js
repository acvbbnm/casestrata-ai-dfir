// 8. 브리프 · 커버리지: the case at a glance, hosts and lateral movement, what was and was not collected.
import * as api from "../api.js";
import { citeLink, ensureUnlocked, judge } from "../common.js";
import { CANDIDATE_KIND, COMPLETENESS, LATERAL_BASIS, LATERAL_METHOD, REASON, coverageReason } from "../labels.js";
import { noteList } from "../notes.js";
import { badge, clear, clipped, field, h, loading, short, table, tabs, text, time } from "../ui.js";

const ROUTINE = {
  computer_account: () => "컴퓨터 계정(정상 통신일 수 있음)",
  shared_service: (r) => `호스트 ${r.sources}대가 함께 가는 서비스(정상 통신일 수 있음)`,
};

let tab = "brief";

// The names the server has for things, as a person reads them. A name not listed is shown as it is.
const TIER = { analyst_verified: ["분석가 확인", "ok"], corroborated: ["교차 확인", "ok"], signal: ["단서", "warn"] };
const LEVEL = { critical: "치명", high: "높음", medium: "중간", low: "낮음", informational: "참고" };
export const REQUEST = REASON;      // the reasons of the policy, kept in one place for every screen (labels.js)
const isNumber = (value) => typeof value === "number";
const leaf = (lineage) => String(lineage).split("/").slice(-2).join("/");     // the folder and the name: enough to tell files apart
export const ACTION = { collect: "수집", other_source: "다른 사본 확인", wait_or_recollect: "대기 또는 재수집", tool: "외부 도구·파서",
  not_by_collection: "수집으로 해결 안 됨", interpret: "해석 지정", extract: "추가 추출", none: "다시 검사" };
// How a line can be answered (core/expect.py RESOLUTION): with a tool here, by taking more out of what is here,
// or only by collecting again or asking someone else.
export const RESOLUTION = { A_local_cli: ["로컬 도구 실행 가능", "ok"], B_additional_extract: ["추가 추출", ""],
  C_external_handoff: ["외부 수집 필요", "warn"] };
export function resolutionBadge(r) {
  const [label, tone] = RESOLUTION[r.resolution_class] || [r.resolution_class || "-", ""];
  const tools = (r.suggested_tools || []).join(", ");
  const targets = (r.target_streams || []).length;
  return h("span", { class: "nowrap", title: targets ? `대상 스트림 ${targets}개: ${(r.target_streams || []).join("\n")}` : "" },
    badge(label, tone), tools ? h("span", { class: "meta mono" }, ` ${tools}`) : null);
}

// The server keeps the brief it made, also one that an analysis of it left at its time budget (a row
// budget stops at the same row every time; the time may be there at another look): that one is asked
// for again here, by the person.
async function briefTab(root, refresh, again = false) {
  const [triage, lateral, memory] = await Promise.all([api.get("/api/triage", again ? { fresh: 1 } : undefined),
                                                       api.get("/api/lateral"), api.get("/api/memory")]);
  const onprem = text("onprem", "", { placeholder: "온프레미스 계정(예: CORP\\kim)" });
  const cloud = text("cloud", "", { placeholder: "클라우드 계정(예: kim@corp.example)" });
  const cut = triage.scan && !triage.scan.complete && triage.scan.stopped_by === "time_budget";
  clear(root,
    noteList(triage.notes),
    cut ? h("p", { class: "notice" }, "일부 분석이 시간 예산 안에 끝나지 않았습니다. 이 브리프는 증거가 바뀔 때까지 그대로 보입니다. "
      + "PC가 바쁠 때 만들어진 것이라면 다시 계산해 더 볼 수 있습니다. ",
      h("button", { type: "button", class: "ghost small", onclick: () => {
        clear(root, loading("브리프를 다시 계산하는 중입니다. 큰 사건은 수십 초가 걸립니다."));
        return briefTab(root, refresh, true);
      } }, "다시 계산")) : null,
    h("div", { class: "split" },
      h("div", {},
        h("div", { class: "panel" }, h("h2", {}, "트리아지 브리프"),
          table([{ title: "등급", render: (i) => badge((TIER[i.tier] || [i.tier])[0], (TIER[i.tier] || ["", "warn"])[1]) },
                 { title: "수준", render: (i) => LEVEL[i.level] || i.level }, { title: "호스트", key: "host" },
                 // a finding that is a contradiction is named by its kind (ran_unlogged): said in words
                 // a move a domain makes by itself (patch 9-2) says why it was put below the others
                 { title: "대상", render: (i) => clipped((CANDIDATE_KIND[i.title] || i.title)
                     + (ROUTINE[i.detail?.routine?.why] ? ` · ${ROUTINE[i.detail.routine.why](i.detail.routine)}` : ""), 90) },
                 { title: "근거 계열", render: (i) => (i.families || []).join(", ") },
                 { title: "인용", render: (i) => (i.cites || []).slice(0, 2).map((c) => citeLink(c)) }],
                triage.items, { empty: "브리프 항목이 없습니다." })),
        h("div", { class: "panel" }, h("h2", {}, "호스트 간 이동"),
          table([{ title: "출발", render: (i) => `${i.src}${i.src_kind === "ip" ? " (주소)" : ""}` },
                 { title: "도착", render: (i) => `${i.dst}${i.dst_kind === "ip" ? " (주소)" : ""}` },
                 { title: "방법", render: (i) => LATERAL_METHOD[i.method] || i.method }, { title: "계정", key: "account" },
                 { title: "출발 근거", render: (i) => badge(LATERAL_BASIS[i.basis] || i.basis || "-") }, { title: "건수", key: "count" },
                 { title: "처음", render: (i) => time(i.first_us) },
                 { title: "인용", render: (i) => (i.cites || []).slice(0, 2).map((c) => citeLink(c)) }],
                lateral.result.items, { empty: "호스트 간 이동이 없습니다." }))),
      h("div", {},
        h("div", { class: "panel" }, h("h2", {}, "신원 매핑(사람 승인)"),
          h("p", { class: "meta" }, "동명이인은 매핑을 사람이 승인해야 같은 행위자로 묶입니다."),
          field("온프레미스", onprem), field("클라우드", cloud),
          h("div", { class: "node-actions" }, h("button", { type: "button", class: "small", onclick: () => {
            if (!onprem.value || !cloud.value) return;
            judge({ kind: "reinterpretation", id: `identity:${onprem.value}=${cloud.value}`, title: "신원 매핑 승인",
                    decisions: ["authorize"], needsReason: ["authorize"], reauth: true,
                    proposal: { identity_mapping: { onprem: onprem.value, cloud: cloud.value } }, onDone: refresh });
          } }, "매핑 승인"))),
        h("div", { class: "panel" }, h("h2", {}, "사건 메모리"),
          table([{ title: "종류", key: "entry_type" }, { title: "키", render: (m) => short(m.key_text, 50) },
                 { title: "작성", render: (m) => m.origin }, { title: "승인", render: (m) => m.approved ? badge("승인됨", "ok") : badge("미승인") }],
                memory.entries, { empty: "없음" })))));
}

const SCOPE = { interpreted: ["해석", "ok"], not_interpreted: ["해석 안 됨", "warn"], pending: ["읽는 중", ""],
                untyped: ["종류 없음(검색만)", "warn"], no_records: ["기록 없음", ""],
                lost: ["읽지 못함", "warn"], raw_only: ["원문만", ""], unsupported: ["미지원", ""], missing: ["수집 안 됨", "warn"] };

function scopeBadge(status) {
  const [label, tone] = SCOPE[status] || [status, ""];
  return badge(label, tone);
}

// The scope in three numbers a person holds at once: what was read into records that can be cited, what was
// read but is to be used with care, and what is missing from the reading. What each is made of is said under
// it (only the parts the case has). The numbers are of artifacts (a kind of evidence of a host); the files
// nobody could classify are files, so they are said beside the number and not added into it.
export function scopeCells(found) {
  const counts = found.counts || {};
  const of = (key) => Number(counts[key] || 0);
  const absent = (found.collectors || []).reduce((sum, seen) => sum + (seen.missing || []).length, 0);
  const files = Number(found.unclassified || 0);
  const cell = (title, tone, parts, extra = null) => {
    const some = parts.filter(([, n]) => n > 0);
    return { title, tone, count: some.reduce((sum, [, n]) => sum + n, 0), parts: some.map(([name, n]) => `${name} ${n}`), extra };
  };
  return [
    cell("정상 해석", "ok", [["해석", of("interpreted")]]),
    cell("주의", "warn", [["해석 안 됨", of("not_interpreted")], ["종류 없음(검색만)", of("untyped")], ["기록 없음", of("no_records")],
                          ["원문만", of("raw_only")], ["읽는 중", of("pending")]],
         files ? `그 밖에 분류 안 된 파일 ${files.toLocaleString("ko-KR")}개` : null),
    cell("누락", "bad", [["읽지 못함", of("lost")], ["미지원", of("unsupported")], ["수집 안 됨", absent]]),
  ];
}

function scopePanel(found) {
  const rows = [];
  for (const host of found.hosts) for (const item of host.items) rows.push({ ...item, host: host.host || "(호스트 미상)" });
  const missing = [];
  for (const seen of found.collectors) for (const item of seen.missing) missing.push({ ...item, root: seen.root, collector: seen.title });
  return h("div", { class: "panel" }, h("h2", {}, "해석 범위"),
    h("div", { class: "strip three" }, scopeCells(found).map((c) => h("div", { class: c.count ? `tone-${c.tone}` : "" },
      h("span", { class: "meta" }, c.title), h("strong", {}, c.count.toLocaleString("ko-KR")),
      // the one part of "정상 해석" is the number itself
      c.title === "정상 해석" ? null : h("span", { class: "meta" }, [...c.parts, c.extra].filter(Boolean).join(" · "))))),
    h("p", { class: "meta" }, `"정상 해석"만 증거로 인용할 종류 있는 레코드입니다. 주의와 누락은 "없다"의 근거가 되지 않습니다.`),
    table([{ title: "호스트", key: "host" }, { title: "아티팩트", render: (i) => i.title },
           { title: "상태", render: (i) => scopeBadge(i.status) },
           { title: "파일", render: (i) => (i.untyped ? `${i.streams} (종류 없음 ${i.untyped})` : String(i.streams)) },
           { title: "이유", render: (i) => short(i.reason || "", 80) }], rows, { empty: "수집본이 없습니다." }),
    missing.length ? h("div", {}, h("h3", {}, "수집 도구가 보통 모으는데 없는 것"),
      table([{ title: "루트", key: "root" }, { title: "도구", key: "collector" }, { title: "아티팩트", key: "title" },
             { title: "상태", render: (i) => scopeBadge("missing") }], missing)) : null,
    (found.unclassified_samples || []).length ? h("div", {}, h("h3", {}, "분류 안 된 파일(일부)"),
      h("ul", { class: "mono" }, found.unclassified_samples.map((p) => h("li", {}, p)))) : null);
}

// The images of system disks that were read as a triage collection is: said first, with how to read the rest.
export function triagePanel(images) {
  if (!images || images.length === 0) return null;
  const count = (n) => Number(n || 0).toLocaleString("ko-KR");
  return h("div", { class: "panel" }, h("h2", {}, "트리아지 범위로 읽은 디스크 이미지"),
    h("p", { class: "meta" }, "시스템 디스크 이미지는 트리아지 수집본처럼 읽었습니다(이벤트 로그, 하이브, Prefetch, 사용자 폴더 등). "
      + "읽지 않은 것은 시스템 자체의 파일입니다(컴포넌트 저장소, 앱 패키지, 라이브러리). 그 파일들도 $MFT의 행으로 남아 "
      + "파일시스템 화면에서 이름과 시각을 볼 수 있습니다. 내용까지 읽으려면 ",
      h("span", { class: "mono" }, "casestrata ingest <사건> <루트> --full-disk"), "로 다시 적재합니다."),
    table([{ title: "이미지", render: (t) => h("span", { class: "mono" }, short(t.image, 70)) }, { title: "파티션", key: "partition" },
           { title: "읽은 파일", render: (t) => count(t.listed - t.skipped) },
           { title: "읽지 않은 시스템 파일", render: (t) => count(t.skipped) },
           { title: "전체", render: (t) => count(t.listed) }], images));
}

// What to ask the collectors for, and what to have analysed elsewhere: the first thing of the tab (it is
// what goes into the conclusion and the report).
export function requestsPanel(items) {
  return h("div", { class: "panel" }, h("h2", {}, `추가 수집 요청 목록 ${items.length}`),
    h("div", { class: "node-actions" }, h("button", { type: "button", class: "ghost small", onclick: async () => {
      if (!(await ensureUnlocked())) return;
      api.save(await api.post("/api/export/requests", {}));
    } }, "CSV 반출")),
    // The same unit is asked for once for each stretch of time it lacks, and a file once for each file: the
    // stretch and the file are what tell two lines of the same words apart.
    table([{ title: "요청", render: (r) => clipped(r.request, 90) }, { title: "사유", render: (r) => badge(REQUEST[r.code] || r.code, "warn") },
           { title: "해결 경로", render: resolutionBadge },
           { title: "조치", render: (r) => ACTION[r.action] || r.action }, { title: "호스트", key: "host" },
           { title: "단위", render: (r) => [r.artifact, r.channel].filter(Boolean).join("/") },
           { title: "공백 구간", render: (r) => (isNumber(r.from_us) || isNumber(r.to_us)
               ? h("span", { class: "mono nowrap" }, `${isNumber(r.from_us) ? time(r.from_us) : "처음"} ~ ${isNumber(r.to_us) ? time(r.to_us) : "끝"}`) : "") },
           // a line lists its first files and says how many it has (paths_total): "외 N" counts all of them
           { title: "파일", render: (r) => {
             const paths = r.paths || [], total = Math.max(r.paths_total || 0, paths.length);
             if (!paths.length) return "";
             const more = total > paths.length ? `\n… 외 ${total - paths.length}개 (전체는 CSV 반출에 있습니다)` : "";
             return clipped(`${leaf(paths[0])}${total > 1 ? ` 외 ${total - 1}` : ""}`, 40, { class: "mono", title: paths.join("\n") + more });
           } },
           { title: "기다리는 가설", render: (r) => (r.hypotheses || []).length }],
          items, { empty: "요청할 것이 없습니다." }));
}

async function coverageTab(root) {
  const [units, requests, recheck, matrix, found] = await Promise.all([api.get("/api/coverage/units"), api.get("/api/coverage/requests"),
    api.get("/api/coverage/recheck"), api.get("/api/coverage/matrix"), api.get("/api/coverage/scope")]);
  clear(root,
    requestsPanel(requests.items),
    triagePanel(matrix.triage),
    scopePanel(found),
    h("div", { class: "panel" }, h("h2", {}, `로그 단위 ${units.units.length}`),
      table([{ title: "단위", render: (u) => h("span", { class: "mono" }, `${u.host}/${u.artifact}/${u.channel}`) },
             { title: "근거", render: (u) => badge(u.coverage_basis || u.basis, (u.coverage_basis || u.basis) === "observed" ? "ok" : "warn") },
             { title: "완결성", render: (u) => badge(COMPLETENESS[u.completeness] || u.completeness, u.completeness === "complete" ? "ok" : "warn") },
             { title: "이유", render: (u) => (u.reasons || []).map(coverageReason).join(", ") },
             { title: "범위", render: (u) => `${time(u.first_us)} ~ ${time(u.last_us)}` }, { title: "이벤트", key: "event_count" },
             { title: "공백", render: (u) => (u.gaps || []).join(", ") || "0" }], units.units)),
    h("div", { class: "panel" }, h("h2", {}, "다시 검사할 후보"),
      h("p", { class: "meta" }, "새 증거가 들어온 뒤 결과가 달라질 수 있는 검사입니다. 자동으로 다시 돌리지 않습니다."),
      table([{ title: "기대 증거", render: (r) => h("span", { class: "mono" }, r.expectation_uid) },
             { title: "가설", render: (r) => h("span", { class: "mono" }, r.hypothesis_uid) },
             { title: "지난 결과", key: "last_result" },
             { title: "이유", render: (r) => r.why === "units_changed" ? "근거 단위가 바뀜" : "검사한 적 없음" }],
            recheck.items, { empty: "없음" })),
    areasPanel(matrix.areas), chainsPanel(matrix.chains));
}

const AREA = { adopted: ["채택된 단계 있음", "ok"], draft: ["AI 초안만", ""], unchecked: ["흔적 있음 · 단계 없음", "warn"],
               quiet: ["흔적 없음", ""] };

function areasPanel(found) {
  const counts = found.counts || {};
  return h("div", { class: "panel" }, h("h2", {}, "공격 영역 커버리지"),
    h("p", { class: "meta" }, `채택 ${counts.adopted || 0} · 초안만 ${counts.draft || 0} · 단계 없음 ${counts.unchecked || 0} · `
      + `흔적 없음 ${counts.quiet || 0}. "단계 없음"은 증거에 그 영역의 흔적(탐지, 그런 종류의 이벤트)이 있는데 킬체인 단계가 `
      + `없다는 뜻입니다. "흔적 없음"은 없었다는 뜻이 아닙니다. 수집하지 않았거나 읽는 규칙이 없으면 흔적도 없습니다.`),
    table([{ title: "영역", render: (a) => `${a.label} (${a.id})` },
           { title: "상태", render: (a) => badge((AREA[a.state] || [a.state])[0], (AREA[a.state] || [])[1] || "") },
           { title: "채택 단계", key: "steps_adopted" }, { title: "초안 단계", key: "steps_draft" },
           { title: "탐지", key: "detections" }, { title: "이벤트", key: "events" },
           { title: "흔적", render: (a) => short((a.signs || []).map((s) => `${s.title || s.name} ${s.count}`).join(", ")
               + (a.signs_more ? ` 외 ${a.signs_more}` : ""), 110) }], found.areas));
}

const CHECK = { citation: "인용", time_order: "시간 순서", basis: "근거 등급", log_gap: "로그 공백", reviewed: "가설 판정" };
const RESULT = { pass: ["통과", "ok"], warn: ["확인 필요", "warn"], fail: ["어긋남", "bad"] };

function chainsPanel(chains) {
  const rows = [];
  for (const chain of chains) {
    for (const check of chain.checks) {
      if (!check.items.length) rows.push({ chain: chain.name, check: check.check, result: "pass", detail: "", steps: [] });
      for (const item of check.items) rows.push({ chain: chain.name, check: check.check, ...item });
    }
  }
  return h("div", { class: "panel" }, h("h2", {}, "킬체인 점검"),
    h("p", { class: "meta" }, "킬체인을 지금의 증거에 대고 점검한 결과입니다. 어긋남은 증거가 반대로 말하는 것이고, 확인 필요는 "
      + "확정할 수 없거나 사람이 봐야 하는 것입니다."),
    table([{ title: "킬체인", render: (r) => short(r.chain, 30) }, { title: "점검", render: (r) => CHECK[r.check] || r.check },
           { title: "결과", render: (r) => badge((RESULT[r.result] || [r.result])[0], (RESULT[r.result] || [])[1] || "") },
           { title: "내용", render: (r) => short(r.detail || "", 110) },
           { title: "인용", render: (r) => (r.cites || []).slice(0, 2).map((c) => citeLink(c)) }],
          rows, { empty: "킬체인이 없습니다." }));
}

export default async function render(root) {
  const refresh = () => render(root);
  // the brief of a large case takes ten seconds and more the first time; the server keeps it after that
  const body = h("div", {}, loading(tab === "brief"
    ? "브리프를 불러오는 중입니다. 큰 사건은 처음 한 번 수십 초가 걸리고, 그 뒤에는 증거가 바뀔 때까지 바로 나옵니다."
    : "커버리지를 불러오는 중"));
  clear(root, tabs([["brief", "사건 요약 · 자산"], ["coverage", "커버리지 · 수집 요청"]], tab, (id) => { tab = id; refresh(); }), body);
  return tab === "brief" ? briefTab(body, refresh) : coverageTab(body);
}
