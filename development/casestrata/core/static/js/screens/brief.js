// 8. 브리프 · 커버리지: the case at a glance, hosts and lateral movement, what was and was not collected.
import * as api from "../api.js";
import { citeLink, ensureUnlocked, judge } from "../common.js";
import { badge, clear, field, h, short, table, tabs, text, time } from "../ui.js";

let tab = "brief";

async function briefTab(root, refresh) {
  const [triage, lateral, memory] = await Promise.all([api.get("/api/triage"), api.get("/api/lateral"), api.get("/api/memory")]);
  const onprem = text("onprem", "", { placeholder: "온프레미스 계정(예: CORP\\kim)" });
  const cloud = text("cloud", "", { placeholder: "클라우드 계정(예: kim@corp.example)" });
  clear(root,
    (triage.notes || []).map((n) => h("p", { class: "notice" }, n.detail || n.code)),
    h("div", { class: "split" },
      h("div", {},
        h("div", { class: "panel" }, h("h2", {}, "트리아지 브리프"),
          table([{ title: "등급", render: (i) => badge(i.tier, i.tier === "corroborated" ? "ok" : "warn") },
                 { title: "수준", key: "level" }, { title: "호스트", key: "host" },
                 { title: "대상", render: (i) => short(i.title, 70) },
                 { title: "근거 계열", render: (i) => (i.families || []).join(", ") },
                 { title: "인용", render: (i) => (i.cites || []).slice(0, 2).map((c) => citeLink(c)) }],
                triage.items, { empty: "브리프 항목이 없습니다." })),
        h("div", { class: "panel" }, h("h2", {}, "호스트 간 이동"),
          table([{ title: "출발", render: (i) => `${i.src}${i.src_kind === "ip" ? " (주소)" : ""}` },
                 { title: "도착", render: (i) => `${i.dst}${i.dst_kind === "ip" ? " (주소)" : ""}` },
                 { title: "방법", key: "method" }, { title: "계정", key: "account" },
                 { title: "출발 근거", render: (i) => badge(i.basis || "-") }, { title: "건수", key: "count" },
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
                 { title: "작성", render: (m) => m.origin }, { title: "승인", render: (m) => m.approval_uid ? badge("승인됨", "ok") : badge("미승인") }],
                memory.entries, { empty: "없음" })))));
}

const SCOPE = { interpreted: ["해석", "ok"], not_interpreted: ["해석 안 됨", "warn"], pending: ["읽는 중", ""],
                untyped: ["종류 없음(검색만)", "warn"], no_records: ["기록 없음", ""],
                lost: ["읽지 못함", "warn"], raw_only: ["원문만", ""], unsupported: ["미지원", ""], missing: ["수집 안 됨", "warn"] };

function scopeBadge(status) {
  const [label, tone] = SCOPE[status] || [status, ""];
  return badge(label, tone);
}

function scopePanel(found) {
  const rows = [];
  for (const host of found.hosts) for (const item of host.items) rows.push({ ...item, host: host.host || "(호스트 미상)" });
  const missing = [];
  for (const seen of found.collectors) for (const item of seen.missing) missing.push({ ...item, root: seen.root, collector: seen.title });
  const counts = found.counts || {};
  return h("div", { class: "panel" }, h("h2", {}, "해석 범위"),
    h("p", { class: "meta" }, `해석 ${counts.interpreted || 0} · 해석 안 됨 ${counts.not_interpreted || 0} · `
      + `종류 없음 ${counts.untyped || 0} · 기록 없음 ${counts.no_records || 0} · 원문만 ${counts.raw_only || 0} · `
      + `미지원 ${counts.unsupported || 0} · 분류 안 된 파일 ${found.unclassified}. 해석은 증거로 인용할 종류 있는 레코드가 `
      + `나왔다는 뜻입니다. 해석이 아닌 종류는 "없다"의 근거가 되지 않습니다.`),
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

async function coverageTab(root) {
  const [units, requests, recheck, matrix, found] = await Promise.all([api.get("/api/coverage/units"), api.get("/api/coverage/requests"),
    api.get("/api/coverage/recheck"), api.get("/api/coverage/matrix"), api.get("/api/coverage/scope")]);
  clear(root,
    scopePanel(found),
    h("div", { class: "panel" }, h("h2", {}, `로그 단위 ${units.units.length}`),
      table([{ title: "단위", render: (u) => h("span", { class: "mono" }, `${u.host}/${u.artifact}/${u.channel}`) },
             { title: "근거", render: (u) => badge(u.coverage_basis || u.basis, (u.coverage_basis || u.basis) === "observed" ? "ok" : "warn") },
             { title: "완결성", render: (u) => badge(u.completeness, u.completeness === "complete" ? "ok" : "warn") },
             { title: "이유", render: (u) => (u.reasons || []).join(", ") },
             { title: "범위", render: (u) => `${time(u.first_us)} ~ ${time(u.last_us)}` }, { title: "이벤트", key: "event_count" },
             { title: "공백", render: (u) => (u.gaps || []).join(", ") || "0" }], units.units)),
    h("div", { class: "split" },
      h("div", { class: "panel" }, h("h2", {}, "추가 수집 요청 목록"),
        h("div", { class: "node-actions" }, h("button", { type: "button", class: "ghost small", onclick: async () => {
          if (!(await ensureUnlocked())) return;
          api.save(await api.post("/api/export/requests", {}));
        } }, "CSV 반출")),
        table([{ title: "요청", render: (r) => short(r.request, 90) }, { title: "사유", render: (r) => badge(r.code, "warn") },
               { title: "조치", key: "action" }, { title: "호스트", key: "host" },
               { title: "단위", render: (r) => `${r.artifact}/${r.channel}` }, { title: "기다리는 가설", render: (r) => (r.hypotheses || []).length }],
              requests.items, { empty: "요청할 것이 없습니다." })),
      h("div", { class: "panel" }, h("h2", {}, "다시 검사할 후보"),
        h("p", { class: "meta" }, "새 증거가 들어온 뒤 결과가 달라질 수 있는 검사입니다. 자동으로 다시 돌리지 않습니다."),
        table([{ title: "기대 증거", render: (r) => h("span", { class: "mono" }, r.expectation_uid) },
               { title: "가설", render: (r) => h("span", { class: "mono" }, r.hypothesis_uid) },
               { title: "지난 결과", key: "last_result" },
               { title: "이유", render: (r) => r.why === "units_changed" ? "근거 단위가 바뀜" : "검사한 적 없음" }],
              recheck.items, { empty: "없음" }))),
    h("div", { class: "panel" }, h("h2", {}, "공격 영역 커버리지 · 반증 감사"),
      table([{ title: "영역", key: "domain" }, { title: "상태", render: (d) => badge(d.status) }, { title: "메모", key: "note" }],
            matrix.domains, { empty: "AI가 아직 커버리지를 적지 않았습니다." }),
      table([{ title: "감사", key: "audit_id" }, { title: "판정", key: "verdict" },
             { title: "차단 사유", render: (a) => short(JSON.stringify(a.blockers), 100) }], matrix.audits, { empty: "감사 기록 없음" })));
}

export default async function render(root) {
  const refresh = () => render(root);
  const body = h("div", {});
  clear(root, tabs([["brief", "사건 요약 · 자산"], ["coverage", "커버리지 · 수집 요청"]], tab, (id) => { tab = id; refresh(); }), body);
  return tab === "brief" ? briefTab(body, refresh) : coverageTab(body);
}
