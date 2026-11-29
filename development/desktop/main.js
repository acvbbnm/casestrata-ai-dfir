// CaseStrata desktop app: a window around the viewer of one case folder, for manual analysis.
// The viewer is the same `casestrata viewer` a browser opens; this app only starts it for the chosen
// case, shows its nine screens and saves sealed reports as PDF. The MCP server for the AI is a
// separate process (`casestrata mcp CASE`) and is not started here.
const { app, BrowserWindow, Menu, dialog, shell } = require("electron");
const { spawn, spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const REPO_ROOT = path.resolve(__dirname, "..");
const ICON_PATH = path.join(__dirname, "assets", "icon.png");
const CLI_MODULE = "casestrata.core.cli";
const LOCAL = /^http:\/\/127\.0\.0\.1:\d+\//;

let mainWindow = null;
let viewerProc = null;
let viewerBase = null;
let activeCase = null;
let isQuitting = false;

function configPath() { return path.join(app.getPath("userData"), "config.json"); }
function loadConfig() {
  try { return JSON.parse(fs.readFileSync(configPath(), "utf-8")); } catch (_) { return {}; }
}
function saveConfig(patch) {
  const next = { ...loadConfig(), ...patch };
  fs.mkdirSync(path.dirname(configPath()), { recursive: true });
  fs.writeFileSync(configPath(), JSON.stringify(next, null, 2), "utf-8");
}

function pythonBin() {
  const venv = process.platform === "win32" ? path.join(REPO_ROOT, ".venv", "Scripts", "python.exe")
                                            : path.join(REPO_ROOT, ".venv", "bin", "python");
  if (fs.existsSync(venv)) return venv;
  return process.platform === "win32" ? "python.exe" : "python3";
}

function isCaseFolder(dir) {
  return ["evidence.sqlite", "analysis.sqlite", "control.sqlite"].every((f) => fs.existsSync(path.join(dir, f)));
}

function caseFromArgs(argv) {
  const hit = (argv || []).find((a) => typeof a === "string" && a.startsWith("--case="));
  return hit ? hit.slice("--case=".length) : "";
}

function stopViewer() {
  if (!viewerProc) return;
  const proc = viewerProc;
  viewerProc = null;
  try { proc.kill(); } catch (_) { /* already gone */ }
}

// The viewer prints its address as its first line; that line is the only thing read from it.
function startViewer(caseDir) {
  stopViewer();
  viewerBase = null;
  return new Promise((resolve, reject) => {
    const proc = spawn(pythonBin(), ["-m", CLI_MODULE, "viewer", caseDir, "--port", "0"],
                       { cwd: REPO_ROOT, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    viewerProc = proc;
    let out = "";
    let err = "";
    const timer = setTimeout(() => reject(new Error("뷰어가 20초 안에 뜨지 않았습니다")), 20000);
    proc.stdout.on("data", (buf) => {
      out += buf.toString("utf-8");
      const line = out.split(/\r?\n/)[0];
      if (LOCAL.test(line)) {
        clearTimeout(timer);
        viewerBase = line.trim();
        resolve(viewerBase);
      }
    });
    proc.stderr.on("data", (buf) => { err = (err + buf.toString("utf-8")).slice(-4000); });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      if (!viewerBase) reject(new Error(err || `뷰어가 끝났습니다 (exit ${code})`));
      else if (!isQuitting && proc === viewerProc && mainWindow && !mainWindow.isDestroyed()) {
        dialog.showErrorBox("CaseStrata 뷰어 종료", `뷰어가 예기치 않게 끝났습니다 (exit ${code}).\n\n${err}`);
      }
    });
  });
}

async function openCase(caseDir) {
  if (!caseDir || !mainWindow || mainWindow.isDestroyed()) return;
  await mainWindow.loadFile(path.join(__dirname, "splash.html"));
  try {
    const url = await startViewer(caseDir);
    activeCase = caseDir;
    saveConfig({ caseDir });
    mainWindow.setTitle(`CaseStrata — ${path.basename(caseDir)}`);
    await mainWindow.loadURL(url);
  } catch (e) {
    dialog.showErrorBox("사건을 열지 못했습니다", e.message);
  }
}

async function chooseCase() {
  const res = await dialog.showOpenDialog(mainWindow, { title: "사건 폴더 선택", properties: ["openDirectory"] });
  if (res.canceled || !res.filePaths[0]) return;
  if (!isCaseFolder(res.filePaths[0])) {
    dialog.showErrorBox("사건 폴더가 아닙니다", "evidence.sqlite, analysis.sqlite, control.sqlite가 있는 폴더를 고르세요.");
    return;
  }
  await openCase(res.filePaths[0]);
}

// A new case folder. The approval passphrase is set on the viewer's first screen (never an argument).
async function newCase() {
  const res = await dialog.showSaveDialog(mainWindow, { title: "새 사건 폴더", defaultPath: "case",
                                                        properties: ["createDirectory"] });
  if (res.canceled || !res.filePath) return;
  const made = spawnSync(pythonBin(), ["-m", CLI_MODULE, "init", res.filePath, "--passphrase-later"],
                         { cwd: REPO_ROOT, windowsHide: true, encoding: "utf-8" });
  if (made.status !== 0) {
    dialog.showErrorBox("사건을 만들지 못했습니다", made.stderr || `exit ${made.status}`);
    return;
  }
  await openCase(res.filePath);
}

// A sealed report rendered by the viewer, in its own window, saved as PDF from there.
function openReportWindow(url) {
  const win = new BrowserWindow({
    width: 1000, height: 860, title: "CaseStrata — 봉인한 보고서", icon: fs.existsSync(ICON_PATH) ? ICON_PATH : undefined,
    backgroundColor: "#ffffff", webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  win.setMenu(Menu.buildFromTemplate([{ label: "보고서", submenu: [
    { label: "PDF로 저장…", accelerator: "CmdOrCtrl+S", click: async () => {
        const out = await dialog.showSaveDialog(win, { defaultPath: "report.pdf", filters: [{ name: "PDF", extensions: ["pdf"] }] });
        if (out.canceled || !out.filePath) return;
        fs.writeFileSync(out.filePath, await win.webContents.printToPDF({ printBackground: true, pageSize: "A4" }));
        shell.showItemInFolder(out.filePath);
      } },
    { role: "close", label: "닫기" }] }]));
  win.loadURL(url);
}

function buildMenu() {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: "파일", submenu: [
      { label: "사건 폴더 열기…", accelerator: "CmdOrCtrl+O", click: chooseCase },
      { label: "새 사건 만들기…", accelerator: "CmdOrCtrl+N", click: newCase },
      { label: "사건 폴더 탐색기에서 보기", click: () => activeCase && shell.openPath(activeCase) },
      { type: "separator" },
      { role: "quit", label: "종료" }] },
    { label: "보기", submenu: [
      { role: "reload", label: "새로고침" }, { role: "resetZoom", label: "기본 배율" },
      { role: "zoomIn", label: "확대" }, { role: "zoomOut", label: "축소" }, { type: "separator" },
      { role: "toggleDevTools", label: "개발자 도구" }] },
  ]));
}

async function createMainWindow() {
  const cfg = loadConfig();
  const bounds = cfg.bounds || { width: 1440, height: 920 };
  mainWindow = new BrowserWindow({
    width: bounds.width, height: bounds.height, minWidth: 1080, minHeight: 700, title: "CaseStrata",
    icon: fs.existsSync(ICON_PATH) ? ICON_PATH : undefined, backgroundColor: "#f8f9fb", show: false,
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true, nodeIntegration: false,
                      sandbox: true },
  });
  mainWindow.once("ready-to-show", () => mainWindow.show());
  mainWindow.on("close", () => { if (mainWindow && !mainWindow.isDestroyed()) saveConfig({ bounds: mainWindow.getBounds() }); });
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (viewerBase && url.startsWith(viewerBase) && url.includes("/api/report/snapshot/")) openReportWindow(url);
    return { action: "deny" };   // nothing else opens: the viewer never links outside itself
  });
  mainWindow.webContents.on("will-navigate", (event, url) => {
    if (!viewerBase || !url.startsWith(viewerBase)) event.preventDefault();
  });
  buildMenu();
  await mainWindow.loadFile(path.join(__dirname, "splash.html"));
  const wanted = caseFromArgs(process.argv) || process.env.CASESTRATA_CASE || cfg.caseDir || "";
  if (wanted && isCaseFolder(wanted)) await openCase(wanted);
  else await chooseCase();
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on("second-instance", async (_event, argv) => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
    const wanted = caseFromArgs(argv);
    if (wanted && isCaseFolder(wanted) && path.resolve(wanted) !== (activeCase && path.resolve(activeCase))) {
      await openCase(wanted);
    }
  });
  app.whenReady().then(createMainWindow);
}

app.on("before-quit", () => { isQuitting = true; stopViewer(); });
app.on("window-all-closed", () => { isQuitting = true; stopViewer(); app.quit(); });
