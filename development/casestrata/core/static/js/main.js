// The shell: the nine screens (DESIGN.md 4), the case header, the unlock state, the shared view.
import * as api from "./api.js";
import { rootProposals, unlockDialog } from "./common.js";
import { badge, clear, errorText, failure, h } from "./ui.js";
import map from "./screens/map.js";
import flow from "./screens/flow.js";
import reasoning from "./screens/reasoning.js";
import candidates from "./screens/candidates.js";
import board from "./screens/board.js";
import timeline from "./screens/timeline.js";
import files from "./screens/files.js";
import search from "./screens/search.js";
import mission from "./screens/mission.js";
import brief from "./screens/brief.js";
import tools from "./screens/tools.js";
import reportScreen from "./screens/report.js";

const SCREENS = {
  map: { title: "수사 지도", question: "AI가 어떻게 수사했고, 침투가 어디까지 밝혀졌는가?", render: map },
  flow: { title: "공격 흐름", question: "공격자가 어디서 무엇을 했는가?", render: flow },
  reasoning: { title: "추론 검증", question: "AI의 판단이 맞는가?", render: reasoning },
  candidates: { title: "남은 후보", question: "AI나 사람이 보지 않고 넘긴 것이 없는가?", render: candidates },
  board: { title: "수사 보드", question: "사건의 흐름을 사람이 확정하고 보고서로 남긴다", render: board },
  timeline: { title: "타임라인", question: "언제 무엇이 있었는가?", render: timeline },
  files: { title: "파일시스템 ($MFT · $J)", question: "파일이 언제 생기고 지워졌는가?", render: files },
  search: { title: "원본 검색 · 탐지", question: "원문에 그 흔적이 있는가?", render: search },
  mission: { title: "AI 관제", question: "AI가 어떻게 일했는가?", render: mission },
  brief: { title: "브리프 · 커버리지", question: "무엇을 봤고 무엇을 못 봤는가?", render: brief },
  report: { title: "보고서", question: "확정한 수사를 어떤 뼈대로 내보내는가?", render: reportScreen },
  tools: { title: "도구 · 실행 이력", question: "무엇을 적재했고 누가 무엇을 승인했는가?", render: tools },
};

const THEME_KEY = "casestrata-theme";

function theme() {
  let saved = null;
  try { saved = localStorage.getItem(THEME_KEY); } catch { saved = null; }
  if (saved) document.documentElement.dataset.theme = saved;
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const dark = document.documentElement.dataset.theme === "dark" ||
      (!document.documentElement.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches);
    const next = dark ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem(THEME_KEY, next); } catch { /* a convenience only */ }
  });
}

async function header() {
  try {
    const o = await api.get("/api/overview");
    document.getElementById("case-generation").textContent = `generation ${o.generation} · 이벤트 ${o.events ?? "-"}`;
    const c = document.getElementById("completeness");
    const word = ({ complete: "완결", incomplete: "불완전", unknown: "판단 불가" })[o.completeness] || o.completeness;
    // the completeness is of the original evidence only: units of an export are said beside it
    const out = o.not_counted;
    clear(c, out ? `원본 범위 ${word} · 내보내기 ${out.units}단위 판정 밖${out.incomplete ? `(불완전 ${out.incomplete})` : ""}`
                 : `증거 범위 ${word}`);
    c.className = `badge ${o.completeness === "complete" && !(out && out.incomplete) ? "ok" : "warn"}`;
    const w = document.getElementById("waiting");
    w.textContent = `AI 요청 승인 대기 ${o.awaiting_human}`;
    w.classList.toggle("hidden", !o.awaiting_human);
    if (o.awaiting_human) rootProposals();
  } catch (e) { failure(e); }
}

function sessionButton(open) {
  const b = document.getElementById("unlock-button");
  b.textContent = open ? "잠그기" : "잠금 해제";
  b.className = open ? "ghost" : "";
}

async function show() {
  const id = (location.hash || "#map").slice(1);
  const screen = SCREENS[id] || SCREENS.map;
  for (const a of document.querySelectorAll("#nav a")) {
    a.toggleAttribute("aria-current", a.dataset.screen === id);
    if (a.dataset.screen === id) a.setAttribute("aria-current", "page");
  }
  document.getElementById("screen-title").textContent = screen.title;
  document.getElementById("screen-question").textContent = screen.question;
  const root = document.getElementById("screen");
  clear(root, h("p", { class: "empty" }, "불러오는 중"));
  try {
    await screen.render(root);
  } catch (e) {
    failure(e);
    clear(root, h("p", { class: "error" }, errorText(e)));
  }
  root.focus({ preventScroll: true });
  api.put("/api/focus", { payload: { screen: id } }).catch(() => {});   // the person's slot of the shared view
}

// A click whose work failed (an expired session, a refused write) says so instead of failing silently.
window.addEventListener("unhandledrejection", (event) => { event.preventDefault(); failure(event.reason); });

document.addEventListener("DOMContentLoaded", () => {
  theme();
  api.onSession((open) => { sessionButton(open); });
  document.getElementById("unlock-button").addEventListener("click", async () => {
    if (api.unlocked()) await api.lock(); else await unlockDialog();
  });
  window.addEventListener("hashchange", show);
  header();
  setInterval(header, 5000);
  show();
});

export { badge };
