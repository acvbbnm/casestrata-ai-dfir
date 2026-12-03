// The viewer API. The unlock token lives in this module's memory only (no cookie, no localStorage).
let token = null;
const listeners = new Set();

export function onSession(fn) { listeners.add(fn); }
function changed() { listeners.forEach((fn) => fn(token !== null)); }
export function unlocked() { return token !== null; }

export class ApiError extends Error {
  constructor(status, body) {
    super(body && body.message ? body.message : `HTTP ${status}`);
    this.status = status;
    this.code = body && body.code;
    this.detail = (body && body.detail) || {};
  }
}

async function send(method, path, { body, match, params } = {}) {
  let url = path;
  if (params) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null || v === "") continue;
      q.set(k, typeof v === "object" ? JSON.stringify(v) : String(v));
    }
    const text = q.toString();
    if (text) url += (url.includes("?") ? "&" : "?") + text;
  }
  const headers = {};
  if (token) headers["X-CS-Unlock"] = token;
  if (match) headers["If-Match"] = `"${match}"`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const reply = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body),
                                   credentials: "omit", cache: "no-store" });
  const kind = reply.headers.get("Content-Type") || "";
  // A file to save says so (Content-Disposition: attachment), whatever it is made of: a JSON export is a
  // file, not an answer to read. A refusal is always an answer.
  const file = reply.ok && /^\s*attachment/i.test(reply.headers.get("Content-Disposition") || "");
  if (file || !kind.startsWith("application/json")) {
    if (!reply.ok) throw new ApiError(reply.status, null);
    return { blob: await reply.blob(), filename: filename(reply), kind };
  }
  const data = await reply.json();
  if (!reply.ok) {
    if (data && data.code === "E_UNLOCK_REQUIRED") { token = null; changed(); }
    throw new ApiError(reply.status, data);
  }
  return data;
}

function filename(reply) {
  const text = reply.headers.get("Content-Disposition") || "";
  const m = /filename\*=UTF-8''([^;]+)/.exec(text);
  return m ? decodeURIComponent(m[1]) : "download";
}

export const get = (path, params) => send("GET", path, { params });
export const post = (path, body, match) => send("POST", path, { body, match });
export const put = (path, body) => send("PUT", path, { body });

export async function setup(passphrase) { token = (await post("/api/setup", { passphrase })).token; changed(); }
export async function unlock(passphrase) { token = (await post("/api/unlock", { passphrase })).token; changed(); }
export async function lock() { try { await post("/api/lock", {}); } finally { token = null; changed(); } }

// A judgment: the screen draws from the review, and the approval carries its digest (design spec 10.5).
export async function review(kind, id, decision, proposal) {
  return get(`/api/review/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`, { decision, proposal });
}
export async function approve(seen, { kind, id, decision, note, proposal }) {
  return post("/api/approvals", { target_kind: kind, target_id: id, decision, note, proposal }, seen.view_digest);
}

// Save what the server sent as a file. An answer that came as plain JSON (no file) is written out as JSON.
export function save(result, name = "download.json") {
  const file = result && result.blob instanceof Blob;
  const blob = file ? result.blob : new Blob([JSON.stringify(result === undefined ? null : result, null, 2)],
                                             { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = (file && result.filename) || name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
