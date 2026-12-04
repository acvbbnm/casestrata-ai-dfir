// The home page of a workspace (casestrata app): the cases of the folder, and a new one made there.
// Opening a case starts that case's own viewer (a process of its own) and this window goes to it.
import * as api from "./api.js";
import { badge, clear, dialog, failure, field, h, table, text, toast } from "./ui.js";

const THEME_KEY = "casestrata-theme";
const POLL_MS = 5000;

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

const amount = (n) => Number(n || 0).toLocaleString("ko-KR");

// The viewer of a case, in this window. The address of this page goes with it, so the viewer can link back.
export function caseAddress(url, home) {
  const target = new URL(url);
  target.searchParams.set("home", home);
  target.hash = "#map";
  return target.toString();
}

async function go(name, button) {
  if (button) { button.disabled = true; button.textContent = "여는 중"; }
  try {
    const opened = await api.post("/api/cases/open", { name });
    location.assign(caseAddress(opened.url, location.origin + "/"));
  } catch (e) {
    failure(e);
    if (button) { button.disabled = false; button.textContent = "열기"; }
  }
}

export function caseRows(cases) {
  return table([
    { title: "사건", render: (c) => h("strong", {}, c.name) },
    { title: "원본 폴더", render: (c) => h("span", { class: "mono" }, (c.app && c.app.original) || "-") },
    { title: "증거 루트", render: (c) => (c.error ? badge(c.error, "bad") : amount(c.roots)) },
    { title: "이벤트", render: (c) => (c.error ? "" : amount(c.events)) },
    { title: "화면", render: (c) => (c.viewer ? badge("열려 있음", "ok") : "") },
    { title: "", render: (c) => {
      const b = h("button", { type: "button", class: "small" }, "열기");
      b.addEventListener("click", () => go(c.name, b));
      return b;
    } },
  ], cases, { empty: "이 폴더에 사건이 없습니다. '새 사건 만들기'로 시작합니다." });
}

function newCase() {
  dialog("새 사건 만들기", (body) => {
    const name = text("name", "", { required: true, maxlength: 64, placeholder: "case002-bec" });
    const original = text("original", "", { required: true, placeholder: "D:\\evidence\\case002\\original" });
    const rules = text("rules", "", { placeholder: "C:\\sigma\\rules (없으면 비워 둡니다)" });
    body.append(
      h("p", { class: "meta" }, "사건 폴더는 이 워크스페이스 아래에 만듭니다. 원본 폴더는 읽기만 하고, 사건 화면에서 "
        + "승인 암호구로 한 번 확인하면 등록과 적재가 시작됩니다."),
      field("사건 이름", name), field("원본(증거) 폴더", original), field("Sigma 룰 폴더(선택)", rules));
    setTimeout(() => name.focus(), 0);
    return () => ({ name: name.value.trim(), original: original.value.trim(),
                    rules: rules.value.trim() ? [rules.value.trim()] : [] });
  }, async (v) => {
    const made = await api.post("/api/cases", v);
    toast("사건을 만들었습니다. 사건 화면을 엽니다.");
    location.assign(caseAddress(made.url, location.origin + "/"));
  }, { ok: "만들고 열기" });
}

async function render(root) {
  const found = await api.get("/api/workspace");
  document.getElementById("workspace-folder").textContent = found.folder;
  clear(root, h("div", { class: "panel" }, h("h2", {}, `사건 ${amount(found.cases.length)}`), caseRows(found.cases)));
}

async function start() {
  theme();
  document.getElementById("new-case").addEventListener("click", newCase);
  const root = document.getElementById("cases");
  await render(root).catch(failure);
  setInterval(() => { if (!document.hidden && !document.getElementById("dialog").open) render(root).catch(() => {}); },
              POLL_MS);
}

if (typeof document !== "undefined" && document.getElementById("cases")) start();
