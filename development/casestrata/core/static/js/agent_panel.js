// AI 수사: a question to an AI agent the viewer starts for this case (agent_runner.py), cut off from the web and
// given this case's MCP server alone. The drawer sits beside AI MAP and 공격 흐름; what the agent writes reaches
// those screens by their own poll of /api/changes. It is mounted once by the shell (main.js), so a screen drawn
// again does not lose the question being typed or the log.
import * as api from "./api.js";
import { ensureUnlocked } from "./common.js";
import { area, clear, failure, h, toast } from "./ui.js";

const POLL_MS = 1500;
export const ISOLATION_TEXT = { mcp_only_no_web_search: "웹 검색 차단 · 이 사건의 MCP만",
  mcp_and_ida_readonly_no_web_search: "웹 검색 차단 · 이 사건의 MCP와 IDA Pro(읽기 도구만)" };

// The isolation the badge says: the running question's own (IDA Pro let in or not), else what a new one gets.
export function isolationOf(status) {
  const run = status && status.run;
  return (run && run.state === "running" && run.isolation) || (status && status.isolation);
}

// IDA Pro's MCP server is offered only where a person named its address (CASESTRATA_IDA_MCP_URL) before the
// viewer started; ticked, the next question lets the agent use its reading tools (agent_runner.IDA_READONLY_TOOLS).
export function idaOffered(status) {
  return Boolean(status && status.ida && status.ida.configured);
}
export const STATE_TEXT = { running: "답하는 중", done: "끝남", failed: "실패", stopped: "멈춤",
  breached: "격리를 벗어나 끊음" };
export const KIND_TEXT = { message: "AI", tool: "MCP 도구", error: "오류", info: "알림", breach: "격리 위반" };
export const SCREENS = ["map", "flow"];

const els = {};
let timer = null;

// What the agent said, a row a line (text nodes only: what an agent prints is never markup).
export function logRows(run) {
  if (!run || !run.log || !run.log.length) return [h("p", { class: "empty" }, "아직 주고받은 말이 없습니다.")];
  return run.log.map((line) => h("div", { class: `agent-line ${line.kind}` },
    h("span", { class: "agent-kind" }, KIND_TEXT[line.kind] || line.kind), h("span", { class: "agent-text" }, line.text)));
}

export function stateLine(run) {
  if (!run) return "";
  const thread = run.thread ? ` · 대화 ${run.thread.slice(0, 12)}` : "";
  const code = run.exit_code !== null && run.exit_code !== undefined && run.state !== "running" ? ` · 종료 코드 ${run.exit_code}` : "";
  return `${run.agent} · ${STATE_TEXT[run.state] || run.state}${thread}${code}`;
}

function draw(status) {
  const run = status.run;
  const running = Boolean(run && run.state === "running");
  const agents = status.agents.filter((a) => a.configured);
  const isolation = isolationOf(status);
  els.isolation.textContent = ISOLATION_TEXT[isolation] || isolation;
  els.idaRow.classList.toggle("hidden", !idaOffered(status));
  if (!idaOffered(status)) els.ida.checked = false;
  if (!agents.length) {
    els.setup.classList.remove("hidden");
    els.form.classList.add("hidden");
  } else {
    els.setup.classList.add("hidden");
    els.form.classList.remove("hidden");
    const picked = els.agent.value;
    if ([...els.agent.options].map((o) => o.value).join() !== agents.map((a) => a.name).join()) {
      clear(els.agent, agents.map((a) => h("option", { value: a.name }, a.name)));
      if (agents.some((a) => a.name === picked)) els.agent.value = picked;
    }
  }
  els.ask.disabled = running;
  els.stop.disabled = !running;
  els.state.textContent = stateLine(run);
  const atEnd = els.log.scrollHeight - els.log.scrollTop - els.log.clientHeight < 24;
  clear(els.log, logRows(run));
  if (atEnd) els.log.scrollTop = els.log.scrollHeight;
}

async function poll() {
  if (els.drawer.classList.contains("hidden") || document.hidden) return;
  try { draw(await api.get("/api/agent")); } catch { /* the next tick asks again */ }
}

async function ask() {
  const question = els.question.value.trim();
  if (!question) { els.question.focus(); return; }
  if (!(await ensureUnlocked())) return;
  els.ask.disabled = true;
  try {
    await api.post("/api/agent/run", { agent: els.agent.value, question, resume: els.resume.checked,
      allow_ida: els.ida.checked && !els.idaRow.classList.contains("hidden") });
    els.question.value = "";
    await poll();
  } catch (e) {
    failure(e);
    els.ask.disabled = false;
  }
}

async function stop() {
  if (!(await ensureUnlocked())) return;
  try { draw(await api.post("/api/agent/stop", {})); toast("AI 실행을 멈췄습니다"); } catch (e) { failure(e); }
}

export function mountAgent(drawer, toggle) {
  els.drawer = drawer;
  els.toggle = toggle;
  els.isolation = h("span", { class: "badge ok" }, ISOLATION_TEXT.mcp_only_no_web_search);
  els.setup = h("p", { class: "notice hidden" }, "AI 에이전트 프로그램이 설정되지 않았습니다. 화면을 띄우기 전에 ",
    h("span", { class: "mono" }, "CASESTRATA_AGENT_CODEX"), "(codex.cmd의 전체 경로)나 ",
    h("span", { class: "mono" }, "CASESTRATA_AGENT_CLAUDE"), "를 설정합니다. 경로를 찾아 쓰지 않습니다.");
  els.agent = h("select", { name: "agent", "aria-label": "에이전트" });
  els.question = area("question", "", { rows: 3, maxlength: 8000, placeholder: "예: 이 사건의 최초 침투 경로를 찾아 킬체인 초안으로 묶어 줘" });
  els.resume = h("input", { type: "checkbox", name: "resume", checked: true });
  els.ida = h("input", { type: "checkbox", name: "allow_ida" });
  els.idaRow = h("label", { class: "check hidden" }, els.ida, "IDA Pro 함께 쓰기(읽기 도구만, 이 PC의 IDA)");
  els.ask = h("button", { type: "button", onclick: () => ask().catch(failure) }, "묻기");
  els.stop = h("button", { type: "button", class: "ghost", disabled: true, onclick: () => stop().catch(failure) }, "멈추기");
  els.state = h("p", { class: "meta agent-state", role: "status" });
  els.log = h("div", { class: "agent-log", "aria-live": "polite" });
  els.form = h("div", { class: "agent-form hidden" }, els.agent, els.question,
    h("label", { class: "check" }, els.resume, "앞 대화에 이어서 묻기"), els.idaRow,
    h("div", { class: "agent-actions" }, els.stop, els.ask));
  els.question.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); ask().catch(failure); }
  });
  clear(drawer,
    h("div", { class: "agent-head" }, h("h2", {}, "AI 수사"),
      h("button", { type: "button", class: "ghost small", "aria-label": "AI 수사 닫기", onclick: () => setOpen(false) }, "닫기")),
    h("p", {}, els.isolation),
    h("p", { class: "meta" }, "AI는 웹을 검색하지 않고 이 사건의 MCP 도구만 씁니다. 쓴 초안은 지도와 공격 흐름에 바로 나타나며, "
      + "채택은 사람이 합니다."),
    els.setup, els.form, els.state, els.log);
  toggle.addEventListener("click", () => setOpen(drawer.classList.contains("hidden")));
}

function setOpen(open) {
  els.drawer.classList.toggle("hidden", !open);
  els.toggle.setAttribute("aria-expanded", String(open));
  clearInterval(timer);
  timer = null;
  if (!open) return;
  poll();
  timer = setInterval(poll, POLL_MS);
}

// The shell says which screen is shown: the drawer and its button are there on AI MAP and 공격 흐름 alone.
export function agentScreen(id) {
  if (!els.drawer) return;
  const here = SCREENS.includes(id);
  els.toggle.classList.toggle("hidden", !here);
  if (!here && !els.drawer.classList.contains("hidden")) setOpen(false);
}
