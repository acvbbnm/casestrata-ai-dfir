// AI 호출 이력 (a tab of 실행 이력, tools.js): what the AI called, in order, with what each call could vouch for;
// what it asked for; where it looks.
import * as api from "../api.js";
import { SCREEN } from "../labels.js";
import { badge, clear, h, short, table } from "../ui.js";

let upto = null;

// What a call could vouch for. A call that counts nothing (a draft, a check, a raw record) is done, not a
// search that found no count.
export function verdict(run) {
  if (run.error_code) return badge(run.error_code, "bad");
  if ((run.total === null || run.total === undefined) && run.finished_at === null) return badge("진행 중");
  if (run.total === 0 && run.scan_complete) return badge("0건(전부 훑음)", "ok");
  if (run.total === 0) return badge("0건(다 못 훑음)", "warn");
  if (run.total_kind === "lower_bound") return badge(`${run.total}건 이상`, "warn");
  return run.total === null || run.total === undefined ? badge("완료") : badge(`${run.total}건`);
}

// What one side of the shared view holds, as a person reads it: the screen by its name in the menu, what is
// picked there, and whatever else it holds as it is (cut short). It was printed as raw JSON.
export function seen(payload) {
  if (!payload || typeof payload !== "object") return "없음";
  const { screen, cite, highlight, ...rest } = payload;
  const parts = [];
  if (screen) parts.push(`${SCREEN[screen] || screen} 화면`);
  if (cite) parts.push(`고른 증거 ${short(cite, 22)}`);
  if (Array.isArray(highlight) && highlight.length) parts.push(`강조한 점 ${highlight.length}개`);
  if (Object.keys(rest).length) parts.push(short(JSON.stringify(rest), 120));
  return parts.join(" · ") || "없음";
}

export default async function render(root) {
  const refresh = () => render(root);
  const data = await api.get("/api/mission", { limit: 1000 });
  const focus = await api.get("/api/focus");
  const runs = data.runs.filter((r) => r.actor === "ai");
  const last = upto === null ? runs.length : Math.min(upto, runs.length);
  const slider = h("input", { type: "range", min: 0, max: runs.length, value: last, "aria-label": "다시 보기" });
  slider.addEventListener("input", () => { upto = Number(slider.value); refresh(); });
  const shown = runs.slice(0, last);
  const tools = new Map();
  for (const r of shown) tools.set(r.tool_name, (tools.get(r.tool_name) || 0) + 1);
  const waiting = data.jobs.filter((j) => j.requested_by === "ai");
  clear(root,
    h("div", { class: "strip" },
      h("div", {}, h("span", { class: "meta" }, "AI 세션"), h("strong", {}, String(data.sessions.length))),
      h("div", {}, h("span", { class: "meta" }, "AI 도구 호출"), h("strong", {}, String(data.ai_total))),
      h("div", {}, h("span", { class: "meta" }, "0건 결과"), h("strong", {}, String(data.ai_zero))),
      h("div", {}, h("span", { class: "meta" }, "AI가 요청한 작업"), h("strong", {}, String(waiting.length)))),
    h("div", { class: "split" },
      h("div", { class: "panel" }, h("h2", {}, "호출 순서"),
        h("div", { class: "toolbar" }, h("span", { class: "meta" }, `다시 보기 ${last} / ${runs.length}` +
          (data.older_before ? ` (최근 ${runs.length}건. 전체 ${data.ai_total}건)` : "")), slider),
        table([{ title: "#", key: "run_id" }, { title: "도구", render: (r) => h("span", { class: "mono" }, r.tool_name) },
               { title: "결과", render: verdict }, { title: "인자", render: (r) => short(JSON.stringify(r.params), 90) },
               { title: "시작", render: (r) => h("span", { class: "mono" }, short(r.started_at, 19)) }],
              shown.slice().reverse(), { empty: "AI가 아직 도구를 부르지 않았습니다." })),
      h("div", {},
        h("div", { class: "panel" }, h("h2", {}, "도구별"),
          tools.size ? h("ul", {}, [...tools.entries()].sort((a, b) => b[1] - a[1])
            .map(([name, n]) => h("li", {}, h("span", { class: "mono" }, name), ` ${n}회`)))
            : h("p", { class: "empty" }, "아직 AI가 부른 도구가 없습니다. AI가 수사를 시작하면 도구마다 몇 번 불렀는지 여기에 나옵니다.")),
        h("div", { class: "panel" }, h("h2", {}, "공유 시야"),
          h("p", {}, `사람: ${seen(focus.human.payload)}`),
          h("p", {}, `AI 제안: ${seen(focus.ai.payload)}`)),
        h("div", { class: "panel" }, h("h2", {}, "AI가 요청한 작업"),
          table([{ title: "종류", key: "type" }, { title: "상태", render: (j) => badge(j.state, j.state === "awaiting_human" ? "warn" : "") },
                 { title: "요청", render: (j) => short(j.created_at, 19) }], waiting, { empty: "없음" })))));
}
