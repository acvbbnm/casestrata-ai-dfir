// 4. 타임라인: activity lanes over time, the events of a window, one event's detail and cross references.
import * as api from "../api.js";
import { citeLink, incomplete, openEvidence, pager } from "../common.js";
import { badge, clear, field, h, kv, short, table, text, time } from "../ui.js";

const HOUR = 3_600_000_000;
let filter = {};
let cursor = null;
let picked = null;

function lanes(result, onPick) {
  const rows = new Map();
  let lo = Infinity, hi = -Infinity;
  for (const item of result.items) {
    const [lane, bucket] = item.key;
    if (bucket === null || bucket === undefined) continue;
    lo = Math.min(lo, bucket); hi = Math.max(hi, bucket);
    if (!rows.has(lane)) rows.set(lane, new Map());
    rows.get(lane).set(bucket, item.count);
  }
  if (!rows.size) return h("p", { class: "empty" }, "시각이 확정된 이벤트가 없습니다.");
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
  return h("div", {}, h("p", { class: "meta" }, `${time(lo)} ~ ${time(hi + HOUR)} · 막대를 누르면 그 구간의 이벤트를 봅니다`), out);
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
  const lanesResult = await api.get("/api/lanes", { filter: { ...filter, lanes: undefined, from_us: undefined, to_us: undefined },
                                                    bucket_us: HOUR });
  const page = await api.get("/api/events", { filter, cursor, limit: 100 });
  const host = text("host", (filter.hosts || []).join(","), { placeholder: "호스트(쉼표)" });
  const contains = text("contains", filter.contains || "", { placeholder: "명령줄·경로·요약에 든 문자열" });
  const apply = () => {
    filter = { ...filter, hosts: host.value ? host.value.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
               contains: contains.value || undefined };
    cursor = null;
    refresh();
  };
  const rows = page.rows;
  const side = h("div", {}, detail(picked && rows.find((r) => r.cite === picked.cite) ? picked : null, refresh));
  clear(root,
    h("div", { class: "toolbar" }, field("호스트", host), h("div", { class: "grow" }, field("문자열", contains)),
      h("button", { type: "button", onclick: apply }, "적용"),
      h("button", { type: "button", class: "ghost", onclick: () => { filter = {}; cursor = null; picked = null; refresh(); } },
        "필터 지우기"),
      filter.lanes ? badge(`레인 ${filter.lanes.join(",")}`, "accent") : null,
      filter.from_us ? badge(`${time(filter.from_us)} ~ ${time(filter.to_us)}`, "accent") : null),
    h("div", { class: "panel" }, h("h2", {}, "활동 레인"), lanes(lanesResult, (lane, from, to) => {
      filter = { ...filter, lanes: [lane], from_us: from, to_us: to }; cursor = null; refresh();
    })),
    incomplete(page),
    h("div", { class: "split" },
      h("div", {}, table([{ title: "시각", render: (r) => h("span", { class: "mono" }, time(r.ts_us)) },
                          { title: "호스트", key: "host" }, { title: "레인", key: "lane" },
                          { title: "요약", render: (r) => short(r.summary || r.event_code, 90) },
                          { title: "탐지", render: (r) => (r.rules && r.rules.length ? badge(`${r.rules.length}`, "warn") : "") }],
                         rows, { onPick: (r) => { picked = r; clear(side, detail(r, refresh)); },
                                 selected: (r) => picked && r.cite === picked.cite }),
        pager(page, (next) => { cursor = next; refresh(); }),
        page.excluded && page.excluded.no_time ? h("p", { class: "meta" }, `시각을 UTC로 확정할 수 없어 구간에서 빠진 이벤트 ${page.excluded.no_time}건`) : null),
      side));
}
