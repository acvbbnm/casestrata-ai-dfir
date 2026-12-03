// 2. 남은 후보: what nobody looked at yet. Link, unrelated (with a reason), more work, or a normal exception.
// A case has ten thousand of them: the screen asks for a page (PAGE rows) and says the rest as counts.
import * as api from "../api.js";
import { citeLink, judge, revoke } from "../common.js";
import { CANDIDATE_KIND, CANDIDATE_STATE, GAP, LEVEL, STOMP_REASON, count, label } from "../labels.js";
import { noteList, noteText } from "../notes.js";
import { badge, choice, clear, field, h, judgment, short, table, time } from "../ui.js";

const PAGE = 100;
const STATES = [["", "모든 상태"], ...Object.entries(CANDIDATE_STATE)];
let kind = "";
let state = "open";
let offset = 0;
let anomalies = false;

function target(c) {
  return /^(ev|fs|usn):/.test(c.target) ? citeLink(c.target) : h("span", { class: "mono" }, short(c.target, 60));
}

// A file whose times were set: which two times disagree and which way (a time is never said to be before
// itself: the creation times of a file may be the same while its modification times are not), then the marks
// it has (labels.js, STOMP_REASON) and how few files were made beside it.
const SAID_BY_TIMES = new Set(["si_created_missing", "si_after_fn", "si_before_fn"]);
function stompText(why) {
  const known = (v) => v !== null && v !== undefined;
  const { si_created_us: sc, fn_created_us: fc, si_modified_us: sm, fn_modified_us: fm } = why;
  let times;
  if (!known(sc)) times = `$SI 생성 시각이 지워져 있습니다($FN 생성 ${time(fc)}).`;
  else if (known(fc) && sc < fc) times = `$SI 생성이 $FN 생성보다 이릅니다(${time(sc)} < ${time(fc)}).`;
  else if (known(fc) && sc > fc) times = `$SI 생성이 $FN 생성보다 늦습니다(${time(sc)} > ${time(fc)}).`;
  else if (known(sm) && known(fm) && sm < fm) times = `$SI 수정이 $FN 수정보다 이릅니다(${time(sm)} < ${time(fm)}).`;
  else times = "$SI와 $FN의 시각이 어긋납니다.";
  const codes = why.reasons || (why.reason ? [why.reason] : why.usec_zero ? ["usec_zero"] : []);
  const marks = codes.filter((code) => !SAID_BY_TIMES.has(code)).map((code) => label(STOMP_REASON, code));
  if (known(why.made_near)) marks.push(`앞뒤 1분 사이에 같은 디스크에 만들어진 파일은 ${count(why.made_near)}개입니다`);
  return marks.length ? `${times} ${marks.join(". ")}.` : times;   // one line under the file's name
}

// Why it is a candidate, in one or two lines a person reads. What the server said is kept under it.
export function whyText(c) {
  const why = c.why || {};
  if (why.code) return [noteText(why)];                         // the rest of a listing that was cut
  const host = why.host ? ` · ${why.host}` : "";
  if (c.kind === "detection") {
    return [`${why.title || why.rule_uid || "규칙"}${host} · ${count(why.count)}건`,
            why.level ? `규칙 수준 ${label(LEVEL, why.level)}. 이 탐지를 인용한 가설이나 킬체인 단계가 없습니다.` : null].filter(Boolean);
  }
  if (c.kind === "timestomp") return [`${short(why.path || why.name || "파일", 90)}${host}`, stompText(why)];
  if (c.kind === "ran_unlogged") {
    return [`${why.process_name || "프로그램"}${host}`,
            "Prefetch에는 실행 흔적이 있는데 그 시각의 프로세스 생성 기록이 없습니다."];
  }
  if (c.kind === "log_gap") {
    const span = why.start_us || why.end_us ? `${time(why.start_us)} ~ ${time(why.end_us)}` : "시각 미상";
    return [`${[why.artifact, why.channel].filter(Boolean).join("/") || "로그"} · ${label(GAP, why.gap)}${host}`, span];
  }
  if (c.kind === "export_only") {
    const range = why.observed_range || [];
    return [`${[why.artifact, why.channel].filter(Boolean).join("/")} 레코드 ${why.record_id}${host}`,
            `내보내기에만 있고 원본의 같은 범위(${range[0]}~${range[1]})에는 없습니다.`];
  }
  return [short(Object.entries(why).filter(([k]) => k !== "cites").map(([k, v]) => `${k} ${v}`).join(" · "), 120)];
}

function why(c) {
  return h("div", { class: "why" }, whyText(c).map((line, i) => h("div", { class: i ? "meta" : "" }, line)),
    h("details", {}, h("summary", { class: "meta" }, "원문"),
      h("pre", { class: "mono raw" }, JSON.stringify(c.why, null, 1))));
}

// What is left, by the open ones; the other states beside it (a cited candidate still waits for a person).
export function standing(counts) {
  const of = (code) => counts[code] || 0;
  return [`미처리 ${count(of("open"))}건`,
          of("proposed") ? `AI 연결 제안 ${count(of("proposed"))}건(사람 판정 전)` : null,
          of("explained") ? `설명됨 ${count(of("explained"))}건(사람 판정 전)` : null,
          of("handled") ? `사람 처리 ${count(of("handled"))}건` : null].filter(Boolean).join(" · ");
}

function actions(c, refresh) {
  const live = c.judgment;
  return h("div", { class: "node-actions" },
    h("button", { type: "button", class: "small", onclick: (e) => { e.stopPropagation();
      judge({ kind: "candidate", id: c.candidate_uid, title: "후보 처리", decisions: ["accept", "unrelated", "needs_more"],
              onDone: refresh }); } }, "처리"),
    live ? h("button", { type: "button", class: "ghost small", onclick: (e) => { e.stopPropagation();
      revoke("candidate", c.candidate_uid, live, refresh); } }, "처리 철회") : null);
}

async function exception(row, refresh) {
  const key = `anomaly:${row.kind}:${row.value}`;   // the key the viewer leaves out of /api/anomalies
  const proposal = { value: { kind: row.kind, value: row.value, host: row.host }, cites: row.cites || [] };
  judge({ kind: "allowlist", id: key, title: `정상 예외 등록: ${short(key, 60)}`, decisions: ["accept"], proposal,
          needsReason: ["accept"], onDone: refresh });
}

function anomalyPanel(result, refresh) {
  const items = result.items || [];
  const left = (result.notes || []).find((n) => n.code === "allowlisted");
  return h("div", { class: "panel" }, h("h2", {}, "통계 이상치"),
    h("p", { class: "meta" }, "Sigma 0건인 이상 행위 후보입니다. 근거(점수에 크게 기여한 특징)와 원문을 확인하고, 사건의 정상 동작이면 정상 예외로 등록합니다."),
    left ? h("p", { class: "meta" }, noteText(left)) : null,
    table([{ title: "종류", render: (r) => badge(r.kind) }, { title: "호스트", key: "host" },
           { title: "값", render: (r) => h("span", { class: "mono" }, short(r.value, 60)) },
           { title: "점수", render: (r) => String(r.score).slice(0, 5) },
           { title: "근거", render: (r) => short(JSON.stringify(r.features || {}), 90) },
           { title: "인용", render: (r) => (r.cites || []).slice(0, 2).map((c) => citeLink(c)) },
           { title: "", render: (r) => h("button", { type: "button", class: "ghost small",
               onclick: () => exception(r, refresh) }, "정상 예외") }],
          items, { empty: "이상치가 없습니다." }));
}

// The kinds as tabs with how many each has (among the states chosen): only the kinds this case has at
// all, so a case of cloud logs shows no tab for what only a disk gives.
function kindTabs(found, pick) {
  const counts = found.counts_by_kind || {};
  const present = new Set([...(found.kinds_present || Object.keys(counts)), kind].filter(Boolean));
  const all = Object.values(counts).reduce((a, b) => a + b, 0);
  const names = [["", `전체 ${count(all)}`], ...Object.keys(CANDIDATE_KIND).filter((k) => present.has(k))
    .map((k) => [k, `${CANDIDATE_KIND[k]} ${count(counts[k])}`])];
  return h("div", { class: "tabs", role: "tablist" }, names.map(([id, text]) =>
    h("button", { type: "button", role: "tab", "aria-selected": id === kind ? "true" : "false", onclick: () => pick(id) }, text)));
}

function pages(found, go) {
  const from = found.total ? found.offset + 1 : 0;
  const to = found.offset + found.items.length;
  const page = Math.floor(found.offset / found.limit) + 1;
  const last = Math.max(1, Math.ceil(found.total / found.limit));
  return h("div", { class: "pager" },
    h("span", { class: "meta" }, `${count(from)}–${count(to)} / ${count(found.total)}건 · ${count(page)} / ${count(last)}쪽`),
    h("div", { class: "node-actions" },
      h("button", { type: "button", class: "ghost small", disabled: found.offset <= 0,
                    onclick: () => go(Math.max(0, found.offset - found.limit)) }, "이전"),
      h("button", { type: "button", class: "ghost small", disabled: !found.has_more,
                    onclick: () => go(found.offset + found.limit) }, "다음")));
}

export default async function render(root) {
  const refresh = () => render(root);
  const found = await api.get("/api/candidates", { kinds: kind, states: state, limit: PAGE, offset: offset || undefined });
  if (!found.items.length && offset > 0) {
    // the page is past the end (the last candidates of the last page were handled): the last page there
    // is, which is the first when none are left
    offset = found.total > 0 ? Math.floor((found.total - 1) / PAGE) * PAGE : 0;
    return render(root);
  }
  const items = found.items;
  const pickState = choice("state", STATES, state);
  pickState.addEventListener("change", () => { state = pickState.value; offset = 0; refresh(); });
  // what is left is said once, by the open ones: the note that counts every unhandled one is not repeated
  const notes = noteList((found.notes || []).filter((n) => n.code !== "left_for_a_person"));
  // a column of the AI's proposals only on a page that has one: an empty column took the room of the reasons
  const proposed = items.some((c) => (c.proposals || []).length);
  clear(root,
    h("div", { class: "toolbar" }, field("상태", pickState),
      h("button", { type: "button", class: "ghost", onclick: () => { anomalies = !anomalies; refresh(); } },
        anomalies ? "이상치 숨기기" : "통계 이상치 보기")),
    h("p", { class: "notice" }, standing(found.counts_by_state || {})),
    notes,
    kindTabs(found, (id) => { kind = id; offset = 0; refresh(); }),
    h("div", { class: "panel" }, h("h2", {}, `후보 ${count(found.total)}건`),
      table([{ title: "종류", render: (c) => badge(label(CANDIDATE_KIND, c.kind)) }, { title: "대상", render: target },
             { title: "이유", render: why },
             { title: "상태", render: (c) => badge(label(CANDIDATE_STATE, c.state), c.state === "open" ? "warn" : "") },
             { title: "사람 처리", render: (c) => judgment(c.judgment) },
             proposed ? { title: "AI 제안", render: (c) => (c.proposals || []).slice(-1).map((p) => short(p.proposal, 60)) } : null,
             { title: "", render: (c) => actions(c, refresh) }].filter(Boolean),
            items, { empty: "남은 후보가 없습니다." }),
      pages(found, (next) => { offset = next; refresh(); })));
  if (anomalies) {
    try { root.append(anomalyPanel(await api.get("/api/anomalies"), refresh)); }
    catch (e) { root.append(h("p", { class: "error" }, e.message)); }
  }
}
