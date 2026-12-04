// The shell: the nine screens (DESIGN.md 4), the case header, the unlock state, the shared view.
import * as api from "./api.js";
import { appProposal, rootProposals, screenAvailable, unlockDialog } from "./common.js";
import { engineNote } from "./ingest_view.js";
import { agentScreen, mountAgent } from "./agent_panel.js";
import { badge, clear, errorText, failure, h, loading } from "./ui.js";
import map from "./screens/map.js";
import flow, { openTab as openFlowTab } from "./screens/flow.js";
import reasoning from "./screens/reasoning.js";
import candidates from "./screens/candidates.js";
import timeline from "./screens/timeline.js";
import files from "./screens/files.js";
import search from "./screens/search.js";
import brief from "./screens/brief.js";
import tools, { openTab } from "./screens/tools.js";
import reportScreen from "./screens/report.js";
import { SCREEN } from "./labels.js";

// The screens of the menu, by the names the menu gives them (labels.js). A title is all a screen says of itself.
const SCREENS = {
  map: { title: SCREEN.map, render: map },
  flow: { title: SCREEN.flow, render: flow },
  reasoning: { title: SCREEN.reasoning, render: reasoning },
  candidates: { title: SCREEN.candidates, render: candidates },
  timeline: { title: SCREEN.timeline, render: timeline },
  files: { title: "파일시스템 ($MFT · $J)", render: files },
  search: { title: SCREEN.search, render: search },
  brief: { title: SCREEN.brief, render: brief },
  report: { title: SCREEN.report, render: reportScreen },
  tools: { title: SCREEN.tools, render: tools },
};
// An address of a screen that is now a tab of another: a link kept from before still opens what it meant.
// The tab is opened by the screen it is in now.
const MOVED = { mission: ["tools", "calls", openTab], board: ["flow", "edit", openFlowTab] };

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
    // a case of cloud logs alone has no $MFT or $J: the file-system screen's link says so
    const files = [...document.querySelectorAll("#nav a")].find((a) => a.dataset.screen === "files");
    if (files && o.file_sources !== undefined) {
      screenAvailable(files, Number(o.file_sources) > 0, "이 사건에는 디스크·$MFT·$J 증거가 없습니다");
    }
    const w = document.getElementById("waiting");
    w.textContent = `AI 요청 승인 대기 ${o.awaiting_human}`;
    w.classList.toggle("hidden", !o.awaiting_human);
    if (o.awaiting_human) rootProposals();
    appProposal();   // a case made on the home page: its evidence folder, signed once (asked once a page)
    // jobs that wait with no engine to do them: said on every screen, with what to run
    const note = document.getElementById("engine-note");
    const needed = Boolean(o.engine && o.engine.needed);
    if (needed !== !note.classList.contains("hidden") || needed) clear(note, engineNote(o.engine));
    note.classList.toggle("hidden", !needed);
  } catch (e) { failure(e); }
}

// The home page this case was opened from (casestrata app): a page of this PC alone, or none.
export function homeAddress(search) {
  const given = new URLSearchParams(search).get("home");
  return given && /^http:\/\/(127\.0\.0\.1|localhost):\d{1,5}\/$/.test(given) ? given : null;
}

function homeLink() {
  const home = homeAddress(location.search);
  const link = document.getElementById("home-link");
  if (!home || !link) return;
  link.href = home;
  link.classList.remove("hidden");
}

function sessionButton(open) {
  const b = document.getElementById("unlock-button");
  b.textContent = open ? "잠그기" : "잠금 해제";
  b.className = open ? "ghost" : "";
}

async function show() {
  const id = (location.hash || "#map").slice(1);
  if (MOVED[id]) {
    const [to, tab, open] = MOVED[id];
    open(tab);
    location.replace(`#${to}`);   // the address changes, and this runs again for it
    return;
  }
  const screen = SCREENS[id] || SCREENS.map;
  for (const a of document.querySelectorAll("#nav a")) {
    a.toggleAttribute("aria-current", a.dataset.screen === id);
    if (a.dataset.screen === id) a.setAttribute("aria-current", "page");
  }
  document.getElementById("screen-title").textContent = screen.title;
  agentScreen(SCREENS[id] ? id : "map");
  const root = document.getElementById("screen");
  clear(root, loading());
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
  homeLink();
  mountAgent(document.getElementById("agent-drawer"), document.getElementById("agent-toggle"));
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
