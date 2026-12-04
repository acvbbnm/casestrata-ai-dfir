// What a person sees of an ingest: whether an engine is there for the jobs that wait, how far the reading has
// come, and the ledger narrowed to a state or a parser. Elements out; the screens put them where they belong.
import { STREAM_REASON, STREAM_STATE } from "./labels.js";
import { choice, field, h } from "./ui.js";

const count = (n) => Number(n || 0).toLocaleString("ko-KR");

// the states of a stream and of a job, as a person reads them
export const STATE_TEXT = STREAM_STATE;      // one list for every screen (labels.js)
export const JOB_TEXT = { awaiting_human: "승인 대기", queued: "대기", running: "실행 중", finished: "완료", failed: "실패",
                          cancelled: "취소" };
const ORDER = ["completed", "partial", "failed", "unsupported", "parser_missing", "blocked", "cancelled", "running",
               "rebuilding", "pending"];
export const stateKind = (state) => (state === "completed" ? "ok" : state === "failed" ? "bad"
  : state === "partial" || state === "blocked" ? "warn" : "");

// containers are read for what is in them: none of their own records is no finding
const HOLDERS = new Set(["image", "zip", "tar", "gzip", "archive"]);

// How a row of the ledger is named: [label, tone, what it means]. A file read to its end that gave no record
// is said as that (an ntds.dit, a hive of another kind): "completed" alone read as "all of it is in".
export function streamLabel(row) {
  const none = row.state === "completed" && row.sealed && !row.records_ok && !row.events_emitted && !HOLDERS.has(row.parser);
  if (none) {
    return ["읽음 · 기록 0건", "warn", "끝까지 읽었지만 나온 기록이 없습니다. 비어 있거나, 이 형식에서 읽는 표·기록이 이 파일에 없습니다."];
  }
  if (row.state === "cancelled" && row.state_reason === "engine_stopped") {
    return ["멈춤 · 이어서 읽을 것", "", "읽던 중에 엔진이 멈췄습니다. 엔진을 다시 실행하면 이 파일부터 이어서 읽습니다."];
  }
  if (row.state === "cancelled" && row.state_reason === "not_found") {
    return ["멈춤 · 찾지 못함", "warn", "읽기 시작했던 파일을 마지막 적재가 찾지 못했습니다. 파일이 그 자리에 없거나, 디스크 이미지를 전부 읽을 때(--full-disk)만 나오는 파일입니다. 파일이 있는 상태로 적재를 다시 요청하면 읽습니다."];
  }
  return [STATE_TEXT[row.state] || row.state, stateKind(row.state), reasonText(row.state_reason)];
}

// Why a stream was not read, in words: the code's meaning, and after a colon what the reader said of this
// file. A reason with no word of its own is shown as it is.
export function reasonText(reason) {
  if (!reason) return "";
  const [code, ...rest] = String(reason).split(":");
  const named = STREAM_REASON[code.trim()];
  if (!named) return String(reason);
  return rest.length ? `${named}: ${rest.join(":").trim()}` : named;
}

function ago(seconds) {
  if (seconds === null || seconds === undefined) return "기록 없음";
  if (seconds < 90) return `${Math.round(seconds)}초 전`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}분 전`;
  return `${Math.round(seconds / 3600)}시간 전`;
}

// Jobs wait and no engine is there to do them: said, with what to run. null when nothing is the matter.
export function engineNote(engine) {
  if (!engine || !engine.needed) return null;
  const jobs = engine.queued ? `대기 중인 작업 ${count(engine.queued)}건` : `실행 중이던 작업 ${count(engine.running)}건`;
  if (engine.managed) {
    // the viewer runs the engine itself (viewer --engine): it ended with an error and is not started again blindly
    return h("p", { class: "notice engine-note", role: "status" },
      `화면이 띄운 엔진이 오류로 끝났습니다(종료 코드 ${engine.managed_last_exit}). ${jobs}이 남아 있습니다. `,
      "사건 폴더의 ", h("span", { class: "mono" }, "engine.log"), "를 확인한 뒤 터미널에서 ",
      h("span", { class: "mono" }, engine.command), "를 실행하세요.");
  }
  return h("p", { class: "notice engine-note", role: "status" },
    `엔진이 실행 중이 아닙니다. ${jobs}은 엔진이 돌아야 진행됩니다(엔진의 마지막 신호: ${ago(engine.age_s)}). 터미널에서 `,
    h("span", { class: "mono" }, engine.command), "를 실행하세요. 멈춘 작업은 이어서 합니다.");
}

// How far the reading has come: a bar, the streams by how they ended, what is being read now.
export function progressPanel(progress, engine) {
  if (!progress || !progress.total) {
    return h("div", { class: "panel" }, h("h2", {}, "적재 진행"),
      h("p", { class: "empty" }, "아직 적재한 증거가 없습니다. 증거 루트를 등록하면 엔진이 읽기 시작합니다."));
  }
  const by = progress.by_state || {};
  const states = ORDER.filter((s) => by[s]).concat(Object.keys(by).filter((s) => !ORDER.includes(s) && by[s]));
  const working = engine && engine.alive && (engine.running || engine.queued);
  return h("div", { class: "panel ingest-progress" },
    h("h2", {}, "적재 진행", working ? h("span", { class: "badge accent" }, "진행 중") : null),
    h("progress", { value: progress.done, max: progress.total, "aria-label": "읽기를 마친 스트림" }),
    h("p", { class: "progress-line" }, `완료 ${count(progress.done)} / 전체 ${count(progress.total)} (${Number(progress.percent).toFixed(1)}%)`,
      h("span", { class: "meta" }, ` · 이벤트 ${count(progress.events)}`)),
    h("p", { class: "meta" }, states.map((s) => `${STATE_TEXT[s] || s} ${count(by[s])}`).join(" · ")),
    (progress.reading || []).length
      ? h("p", { class: "meta reading" }, "지금 읽는 파일: ",
          progress.reading.map((lineage, i) => [i ? ", " : "", h("span", { class: "mono" }, lineage.split("/").slice(-2).join("/"))]))
      : null);
}

// The ledger narrowed: a state, a parser, and one click for the streams that failed.
export function ledgerFilter(page, now, onChange) {
  const states = page.states || {}, parsers = page.parsers || {};
  const total = Object.values(states).reduce((a, b) => a + b, 0);
  const listed = ORDER.filter((s) => states[s]).concat(Object.keys(states).filter((s) => !ORDER.includes(s) && states[s]));
  const state = choice("state", [["", `모든 상태 ${count(total)}`], ...listed.map((s) => [s, `${STATE_TEXT[s] || s} ${count(states[s])}`])], now.state);
  const parser = choice("parser", [["", "모든 파서"], ...Object.keys(parsers).sort().map((p) => [p, `${p} ${count(parsers[p])}`])], now.parser);
  state.addEventListener("change", () => onChange({ state: state.value, parser: parser.value }));
  parser.addEventListener("change", () => onChange({ state: state.value, parser: parser.value }));
  return h("div", { class: "toolbar ledger-filter" }, field("상태", state), field("파서", parser),
    states.failed && now.state !== "failed" ? h("button", { type: "button", class: "ghost small",
      onclick: () => onChange({ state: "failed", parser: "" }) }, `실패 ${count(states.failed)}건만 보기`) : null,
    now.state || now.parser ? h("button", { type: "button", class: "ghost small", onclick: () => onChange({ state: "", parser: "" }) },
      "필터 지우기") : null);
}
