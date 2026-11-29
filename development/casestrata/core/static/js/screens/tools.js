// 9. 도구 · 실행 이력: evidence roots and ingests, the AI's waiting requests, the stream ledger, the approval chain.
import * as api from "../api.js";
import { ensureUnlocked } from "../common.js";
import { area, badge, choice, clear, dialog, field, h, short, table, text, toast } from "../ui.js";

async function grantDialog(job, refresh) {
  if (!(await ensureUnlocked())) return;
  const seen = (await api.get(`/api/review/job/${encodeURIComponent(job.job_uid)}`,
                              { decisions: "authorize,reject" })).reviews;   // both from one read
  dialog("AI 요청 승인", (body) => {
    const decision = choice("decision", [["authorize", "승인"], ["reject", "거절"]]);
    const note = area("note", "", { placeholder: "이유" });
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    body.append(h("p", {}, `${job.type} 요청`), h("pre", { class: "raw" }, JSON.stringify(job.params, null, 1)),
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
    const pass = text("passphrase", "", { type: "password", autocomplete: "current-password", required: true });
    body.append(h("p", { class: "meta" }, "엔진은 이 폴더를 읽기만 합니다. 사건 폴더와 겹치면 거부됩니다."),
                field("경로", path), field("라벨", label), field("종류", exported), field("승인 암호구(다시 입력)", pass));
    return () => ({ path: path.value, label: label.value, query_export: exported.value === "query_export", passphrase: pass.value });
  }, async (v) => {
    const proposal = { path: v.path, label: v.label, source_class: v.query_export ? "query_export" : "collection" };
    const seen = await api.review("evidence_root", v.label, "authorize", proposal);
    await api.post("/api/roots", v, seen.view_digest);
    toast("등록 요청을 넣었습니다. 엔진이 처리합니다.");
    refresh();
  }, { ok: "등록" });
}

async function verify(panel) {
  if (!(await ensureUnlocked())) return;
  const found = await api.get("/api/seal/verify");
  clear(panel, h("h2", {}, "승인 체인 검증"),
    h("p", {}, found.intact ? badge("체인 이상 없음", "ok") : badge("위조된 행 있음", "bad"), " ",
      h("span", { class: "mono" }, `머리 ${found.head.seq}:${short(found.head.mac, 24)}`)),
    found.unapproved.length ? h("p", { class: "notice" }, `승인 체인에 없는 루트·선언 ${found.unapproved.length}건`) : null,
    table([{ title: "#", key: "seq" }, { title: "대상", render: (r) => `${r.target_kind} ${short(r.target_id, 30)}` },
           { title: "결정", key: "decision" },
           { title: "상태", render: (r) => badge(r.status, r.status === "valid" ? "ok" : r.status === "stale" ? "warn" : "bad") }],
          found.rows));
}

export default async function render(root) {
  const refresh = () => render(root);
  const [mission, streams, findings, head] = await Promise.all([api.get("/api/mission", { limit: 1 }),
    api.get("/api/streams", { limit: 200 }), api.get("/api/findings"), api.get("/api/seal/head")]);
  const waiting = mission.jobs.filter((j) => j.state === "awaiting_human");
  const chain = h("div", { class: "panel" }, h("h2", {}, "승인 체인"),
    h("p", { class: "mono" }, `머리 ${head.seq}:${head.mac}`),
    h("p", { class: "meta" }, "이 값을 사건 폴더 밖(수첩, 티켓)에 적어 두면, 나중에 끝 행을 잘라 낸 것도 알 수 있습니다."),
    h("button", { type: "button", class: "ghost small", onclick: () => verify(chain) }, "체인 검증"));
  clear(root,
    h("div", { class: "toolbar" }, h("button", { type: "button", onclick: () => rootDialog(refresh) }, "증거 루트 등록")),
    waiting.length ? h("div", { class: "panel" }, h("h2", {}, `AI 요청 승인 대기 ${waiting.length}`),
      table([{ title: "종류", key: "type" }, { title: "내용", render: (j) => short(JSON.stringify(j.params), 90) },
             { title: "", render: (j) => h("button", { type: "button", class: "small", onclick: () => grantDialog(j, refresh) }, "검토") }],
            waiting)) : null,
    h("div", { class: "split" },
      h("div", { class: "panel" }, h("h2", {}, "작업"),
        table([{ title: "종류", key: "type" }, { title: "요청", render: (j) => j.requested_by === "ai" ? badge("AI", "accent") : badge("사람") },
               { title: "상태", render: (j) => badge(j.state, j.state === "failed" ? "bad" : j.state === "finished" ? "ok" : "") },
               { title: "단계", render: (j) => j.stage || "" }, { title: "에러", render: (j) => j.error_code || "" },
               { title: "승인", render: (j) => h("span", { class: "mono" }, short(j.approval_uid || "", 16)) }], mission.jobs)),
      chain),
    h("div", { class: "panel" }, h("h2", {}, `스트림 원장 ${streams.total ?? streams.rows.length}`),
      table([{ title: "계보", render: (s) => h("span", { class: "mono" }, short(s.lineage, 70)) },
             { title: "상태", render: (s) => badge(s.state, s.state === "completed" ? "ok" : s.state === "partial" ? "warn" : "") },
             { title: "출처", key: "origin" }, { title: "파서", key: "parser" },
             { title: "레코드", render: (s) => `${s.records_ok ?? ""}${s.records_failed ? ` / 실패 ${s.records_failed}` : ""}` }],
            streams.rows)),
    h("div", { class: "panel" }, h("h2", {}, "정적 분석 · 역분석 결과"),
      table([{ title: "도구", key: "source_tool" }, { title: "대상", render: (f) => short(f.target_name || f.target_path || "", 40) },
             { title: "SHA-256", render: (f) => h("span", { class: "mono" }, short(f.target_sha256, 20)) },
             { title: "요약", render: (f) => short(f.summary, 90) }, { title: "작성", key: "origin" }],
            findings.findings, { empty: "없음" })));
}
