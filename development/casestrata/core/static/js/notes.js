// What an analysis says beside its results (``notes``): a sentence for each, said once. A note has a code the
// server names it by and sometimes a sentence of its own (``detail``); the code is never what a person reads.
import { h } from "./ui.js";

const count = (n) => Number(n || 0).toLocaleString("ko-KR");
const FROM = { anomaly: "이상 징후", contradictions: "모순 점검", lateral: "호스트 간 이동", hybrid_pivot: "온프레미스·클라우드 연결" };
const STOPPED = { time: "시간 예산", time_budget: "시간 예산", rows: "행 수 한도", budget: "예산" };

// code -> sentence, for the notes that carry numbers and no sentence of their own
const TEXT = {
  left_for_a_person: (n) => `사람이 아직 처리하지 않은 후보가 ${count(n.count)}건 있습니다.`,
  listed_top: (n) => `${count(n.found)}건 가운데 앞선 ${count(n.listed)}건만 보입니다.`,
  anomalies_top: (n) => `이상 징후 ${count(n.found)}건 가운데 점수가 높은 ${count(n.listed)}건만 넣었습니다.`,
  timestomps_top: (n) => `생성 시각을 바꾼 흔적이 있는 파일 ${count(n.found)}건 가운데 대표 ${count(n.listed)}건을 넣었습니다. 전부는 남은 후보 화면에 있습니다.`,
  scan_incomplete: (n) => `증거를 끝까지 보지 못했습니다(${STOPPED[n.stopped_by] || "한도"}에서 멈춤`
    + `${n.rows_total ? `, ${count(n.rows_considered)} / ${count(n.rows_total)}행` : ""}). 결과가 더 있을 수 있습니다.`,
  // which were kept (the newest by $SI creation), or that the table was not read to its end in the time there was
  timestomp_cut: (n) => (n.stopped_by === "time_budget" || n.total === null || n.total === undefined
    ? "생성 시각을 바꾼 흔적이 있는 파일을 정해진 시간 안에 다 가려내지 못했습니다. 타임스톰핑 후보가 더 있을 수 있습니다."
    : `생성 시각을 바꾼 흔적이 있는 파일 ${count(n.total)}건 가운데 $SI 생성 시각이 늦은 ${count(n.listed)}건을 후보로 올렸습니다.`),
  ran_unlogged_cut: (n) => `Prefetch 실행 시각은 앞의 ${count(n.judged)}건만 판정했습니다.`,
  ran_unverifiable: (n) => `실행 기록 ${count(n.runs)}건은 그 시각의 로그가 없어 판정하지 못했습니다.`,
  allowlisted: (n) => `정상 예외로 빠진 항목이 ${count(n.count)}건 있습니다.`,
  files_cut: (n) => `같은 이름의 파일은 앞의 50건만 보았습니다(전체 ${count(n.total)}건).`,
  homonym_unverified: () => "이름이 같은 계정이 있습니다. 신원 매핑을 사람이 승인하기 전에는 같은 사람으로 보지 않습니다.",
  address_shared: () => "여러 호스트가 함께 쓰는 주소가 있어 출발지를 하나로 정하지 못한 이동이 있습니다.",
  source_unnamed: (n) => `출발 호스트를 알 수 없는 이동이 ${count(n.hops)}건 있습니다.`,
};

// The sentence of a note. One the server gave is kept; a code this does not know is said without the code.
export function noteText(note) {
  if (!note) return "";
  const made = TEXT[note.code];
  const said = made ? made(note) : (note.detail || "확인할 안내가 있습니다(자세한 내용은 해당 분석 화면에서 봅니다).");
  return note.from && FROM[note.from] && made ? `${FROM[note.from]}: ${said}` : said;
}

// The notes as elements: each sentence once; up to two as they are, more folded under one line.
export function noteList(notes) {
  const texts = [...new Set((notes || []).map(noteText).filter(Boolean))];
  if (texts.length <= 2) return texts.map((text) => h("p", { class: "notice" }, text));
  return [h("details", { class: "notice notes" },
    h("summary", {}, `안내 ${texts.length}건 · ${texts[0]}`),
    h("ul", {}, texts.map((text) => h("li", {}, text))))];
}
