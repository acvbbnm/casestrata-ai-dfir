// 4. 타임라인: activity lanes over time, the events of a window, one event's detail and cross references.
import * as api from "../api.js";
import { citeLink, incomplete, openEvidence, pager } from "../common.js";
import { dense, range } from "../timeline_focus.js";
import { badge, clear, field, h, kv, short, table, text, time, toast } from "../ui.js";

const HOUR = 3_600_000_000;
const PRESETS = [["dense", "밀집 구간"], ["last24", "최근 24시간"], ["last7", "최근 7일"], ["all", "전체"]];
let filter = {};          // hosts, contains: what the person typed
let period = "dense";     // which stretch of time: a preset, or "custom" with ``custom``
let custom = null;        // {from_us, to_us} a person typed or a bar they clicked
let lanesPicked = null;   // null: every lane
let cursor = null;
let picked = null;

const stamp = (us) => (us === null || us === undefined ? "" : new Date(Math.floor(us / 1000)).toISOString().slice(0, 16).replace("T", " "));
// "2020-09-18 03:20" (UTC) as microseconds; null when it is no time
function parse(value) {
  const found = /^\s*(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}))?\s*$/.exec(value || "");
  if (!found) return null;
  const ms = Date.UTC(Number(found[1]), Number(found[2]) - 1, Number(found[3]), Number(found[4] || 0), Number(found[5] || 0));
  return Number.isNaN(ms) ? null : ms * 1000;
}

// The lanes over ``shown`` ({from_us, to_us}, or null for all there is): one row a lane, at most 120 bars.
function lanes(result, shown, onPick) {
  const rows = new Map();
  let lo = Infinity, hi = -Infinity;
  for (const item of result.items) {
    const [lane, bucket] = item.key;
    if (bucket === null || bucket === undefined) continue;
    if (shown && (bucket < shown.from_us - HOUR || bucket >= shown.to_us)) continue;
    lo = Math.min(lo, bucket); hi = Math.max(hi, bucket);
    if (!rows.has(lane)) rows.set(lane, new Map());
    rows.get(lane).set(bucket, item.count);
  }
  if (!rows.size) return h("p", { class: "empty" }, shown ? "이 구간에 시각이 확정된 이벤트가 없습니다." : "시각이 확정된 이벤트가 없습니다.");
  const span = Math.max(1, Math.round((hi - lo) / HOUR) + 1);
  const cells = Math.min(span, 120);
  const step = Math.ceil(span / cells);
  const out = h("div", { class: "lanes" });
  for (const [lane, counts] of [...rows.entries()].sort()) {
    const bars = h("div", { class: "lane-bars" });
    let max = 1, sum = 0;
    const values = [];
    for (let i = 0; i < cells; i++) {
      let v = 0;
      for (let j = 0; j < step; j++) v += counts.get(lo + (i * step + j) * HOUR) || 0;
      values.push(v); max = Math.max(max, v); sum += v;
    }
    values.forEach((v, i) => {
      const bar = h("span", { title: `${time(lo + i * step * HOUR)} · ${v}건` });
      bar.style.height = `${Math.max(4, (v / max) * 100)}%`;
      if (!v) bar.style.opacity = "0.12";
      bar.addEventListener("click", () => onPick(lane, lo + i * step * HOUR, lo + (i + 1) * step * HOUR));
      bars.append(bar);
    });
    out.append(h("div", { class: "lane" }, h("span", { class: "lane-name" }, lane), bars,
                 h("span", { class: "lane-count" }, String(sum))));
  }
  const width = step === 1 ? "1시간" : step < 24 ? `${step}시간` : `${Math.round(step / 24)}일`;
  return h("div", {}, h("p", { class: "meta" }, `${time(lo)} ~ ${time(hi + HOUR)} · 막대 하나 ${width}`), out);
}

// What the dense stretch left out, said with how to see it.
function foldedLine(found, showAll) {
  if (!found || period !== "dense" || (!found.before && !found.after)) return null;
  const parts = [];
  if (found.before) parts.push(`${time(found.before.from_us).slice(0, 10)} ~ ${time(found.before.to_us).slice(0, 10)}의 이전 시각 ${found.before.count.toLocaleString("ko-KR")}건`);
  if (found.after) parts.push(`${time(found.after.from_us).slice(0, 10)} ~ ${time(found.after.to_us).slice(0, 10)}의 이후 시각 ${found.after.count.toLocaleString("ko-KR")}건`);
  return h("p", { class: "meta folded" }, `사건이 몰린 구간만 보입니다. ${parts.join(", ")}은 접혔습니다`
    + "(프로그램 파일에 적힌 빌드 시각, 설치 때의 기록처럼 사건 구간과 떨어진 시각). ",
    h("button", { type: "button", class: "ghost small", onclick: showAll }, "전체 기간 보기"));
}

function detail(row, refresh) {
  if (!row) return h("div", { class: "panel" }, h("p", { class: "meta" }, "이벤트를 고르면 상세와 교차 근거가 보입니다."));
  const keys = [["account", row.actor_account], ["account", row.target_account], ["ip", row.src_ip], ["ip", row.dst_ip],
                ["process", row.process_name], ["hash", row.file_hash]].filter(([, v]) => v);
  const cross = h("div", {});
  return h("div", { class: "panel" }, h("h2", {}, short(row.summary || row.event_code || row.cite, 80)),
    kv([["시각", `${time(row.ts_us)} (${row.tz_conf})`], ["호스트", row.host], ["레인", row.lane],
        ["아티팩트", `${row.artifact} / ${row.channel}`], ["출처", row.origin], ["규칙", (row.rules || []).join(", ")]]),
    h("div", { class: "node-actions" }, h("button", { type: "button", class: "small", onclick: () => openEvidence(row.cite,
      { onChange: refresh }) }, "원문 · 핀 · 메모"),
      h("button", { type: "button", class: "ghost small", onclick: async () => {
        const c = await api.get(`/api/corroborate/${encodeURIComponent(row.cite)}`);
        clear(cross, h("h3", {}, "교차 근거"), table([{ title: "인용", render: (i) => citeLink(i.cite || i.other || "") },
          { title: "관계", render: (i) => short(i.relation || i.basis || i.kind || "", 40) },
          { title: "아티팩트", render: (i) => i.artifact || "" }], c.items, { empty: "교차 근거가 없습니다." }));
      } }, "교차 근거")),
    keys.length ? h("div", {}, h("h3", {}, "연결 키로 교차 조회"), h("div", { class: "node-actions" }, keys.map(([type, value]) =>
      h("button", { type: "button", class: "ghost small", onclick: async () => {
        const c = await api.get("/api/crossref", { key_type: type, value });
        clear(cross, h("h3", {}, `${type} ${short(value, 40)}`),
          table([{ title: "인용", render: (i) => citeLink(i.cite || "") }, { title: "호스트", key: "host" },
                 { title: "아티팩트", key: "artifact" }, { title: "시각", render: (i) => time(i.ts_us) }],
                c.items, { empty: "다른 출처에 같은 키가 없습니다." }));
      } }, `${type}: ${short(value, 24)}`)))) : null,
    cross);
}

export default async function render(root) {
  const refresh = () => render(root);
  const typed = { hosts: filter.hosts, contains: filter.contains };
  const lanesResult = await api.get("/api/lanes", { filter: typed, bucket_us: HOUR });
  const found = dense(lanesResult.items);
  const shown = range(period, lanesResult.items, custom);
  const asked = { ...typed, lanes: lanesPicked && lanesPicked.length ? lanesPicked : undefined,
                  from_us: shown ? shown.from_us : undefined, to_us: shown ? shown.to_us : undefined };
  const page = await api.get("/api/events", { filter: asked, cursor, limit: 100 });
  const host = text("host", (filter.hosts || []).join(","), { placeholder: "호스트(쉼표)" });
  const contains = text("contains", filter.contains || "", { placeholder: "명령줄·경로·요약에 든 문자열" });
  const from = text("from", stamp(shown && shown.from_us), { placeholder: "2020-09-18 00:00", "aria-label": "시작(UTC)" });
  const to = text("to", stamp(shown && shown.to_us), { placeholder: "2020-09-19 00:00", "aria-label": "종료(UTC)" });
  const go = (change) => { change(); cursor = null; refresh(); };
  const apply = () => go(() => {
    filter = { hosts: host.value ? host.value.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
               contains: contains.value || undefined };
    const a = parse(from.value), b = parse(to.value);
    const was = shown ? [stamp(shown.from_us), stamp(shown.to_us)] : ["", ""];
    if (from.value.trim() !== was[0] || to.value.trim() !== was[1]) {   // the person typed a period of their own
      if ((from.value.trim() && a === null) || (to.value.trim() && b === null)) { toast("기간은 2020-09-18 03:20 꼴의 UTC 시각입니다", true); return; }
      period = a === null && b === null ? "all" : "custom";
      custom = { from_us: a === null ? undefined : a, to_us: b === null ? undefined : b };
    }
  });
  const names = [...new Set(lanesResult.items.map((item) => item.key[0]))].sort();
  const boxes = names.map((name) => h("label", { class: "check" },
    h("input", { type: "checkbox", value: name, checked: !lanesPicked || lanesPicked.includes(name), onchange: (e) => go(() => {
      const on = new Set(lanesPicked || names);
      if (e.target.checked) on.add(name); else on.delete(name);
      lanesPicked = on.size === names.length || on.size === 0 ? null : [...on].sort();
    }) }), name));
  const rows = page.rows;
  const side = h("div", {}, detail(picked && rows.find((r) => r.cite === picked.cite) ? picked : null, refresh));
  clear(root,
    h("div", { class: "toolbar" }, field("호스트", host), h("div", { class: "grow" }, field("문자열", contains)),
      field("시작(UTC)", from), field("종료(UTC)", to),
      h("button", { type: "button", onclick: apply }, "적용"),
      h("button", { type: "button", class: "ghost", onclick: () => go(() => { filter = {}; period = "dense"; custom = null; lanesPicked = null; picked = null; }) },
        "필터 지우기")),
    h("div", { class: "toolbar presets" },
      h("span", { class: "meta" }, "기간"),
      PRESETS.map(([id, label]) => h("button", { type: "button", class: `ghost small${period === id ? " on" : ""}`,
        "aria-pressed": String(period === id), onclick: () => go(() => { period = id; custom = null; }) }, label)),
      period === "custom" ? badge("직접 정한 기간", "accent") : null,
      h("span", { class: "meta lanes-pick" }, "레인"), boxes),
    h("div", { class: "panel" }, h("h2", {}, "활동 레인"),
      foldedLine(found, () => go(() => { period = "all"; custom = null; })),
      lanes(lanesResult, shown, (lane, a, b) => go(() => { lanesPicked = [lane]; period = "custom"; custom = { from_us: a, to_us: b }; }))),
    incomplete(page),
    h("div", { class: "split" },
      h("div", {}, table([{ title: "시각", render: (r) => h("span", { class: "mono nowrap" }, time(r.ts_us)) },
                          { title: "호스트", key: "host" }, { title: "레인", key: "lane" },
                          { title: "요약", render: (r) => short(r.summary || r.event_code, 90) },
                          { title: "탐지", render: (r) => (r.rules && r.rules.length ? badge(`${r.rules.length}`, "warn") : "") }],
                         rows, { onPick: (r) => { picked = r; clear(side, detail(r, refresh)); },
                                 selected: (r) => picked && r.cite === picked.cite, empty: "이 구간에 이벤트가 없습니다." }),
        pager(page, (next) => { cursor = next; refresh(); }),
        page.excluded && page.excluded.no_time ? h("p", { class: "meta" }, `시각을 UTC로 확정할 수 없어 구간에서 빠진 이벤트 ${page.excluded.no_time}건`) : null),
      side));
}
