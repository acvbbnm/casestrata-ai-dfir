// DOM helpers. Evidence strings only ever become text nodes (design spec 10.8): no markup is parsed from strings.
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, String(v));
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function clear(el, ...children) { el.replaceChildren(); append(el, children); return el; }

// An element whose own ``append`` leaves out what is not there, as ``h`` does. The DOM's writes null,
// undefined and false as those words: a dialog built with ``body.append(a, cond ? b : null)`` said "null".
function lenient(el) {
  el.append = (...children) => {
    for (const child of children.flat(Infinity)) {
      if (child === undefined || child === null || child === false) continue;
      Element.prototype.append.call(el, child instanceof Node ? child : document.createTextNode(String(child)));
    }
  };
  return el;
}

export function time(us) {
  if (us === null || us === undefined) return "시각 미상";
  return new Date(Math.floor(us / 1000)).toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

export function short(text, n = 120) {
  if (text === null || text === undefined) return "";
  const s = String(text);
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

// Text cut to ``n`` characters in a cell, whole in its tooltip: a cell that ends in "…" and says no more
// left a person guessing what the rest was.
export function clipped(text, n = 120, attrs = {}) {
  const whole = text === null || text === undefined ? "" : String(text);
  return h("span", { ...attrs, title: attrs.title || (whole.length > n ? whole : undefined) }, short(whole, n));
}

export function badge(text, kind = "") { return h("span", { class: `badge ${kind}` }, text); }

// What a screen or a tab shows until its answer is there: a blank page reads as a broken one.
// It turns (a spinner) so a wait of ten seconds is seen to be work, and says in words what it waits for.
export function loading(text = "불러오는 중") {
  return h("p", { class: "empty loading", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), text);
}

const STATE_TEXT = { accept: "채택", reject: "기각", needs_more: "추가 조사", adopt: "채택", unrelated: "무관",
                     authorize: "승인", seal: "봉인" };
export function judgment(state) {
  if (!state) return badge("사람 판정 없음");
  const text = STATE_TEXT[state.decision] || state.decision;
  if (state.stale) return badge(`${text} · 근거 바뀜(stale)`, "warn");
  return badge(`${text} · 사람`, state.decision === "reject" || state.decision === "unrelated" ? "bad" : "ok");
}

export function origin(value) { return value === "human" ? badge("사람") : badge("AI 초안", "accent"); }

export function completeness(page) {
  if (!page) return null;
  const c = page.completeness;
  const kind = c === "complete" ? "ok" : c === "incomplete" ? "warn" : "";
  const text = { complete: "완결", incomplete: "불완전", unknown: "판단 불가" }[c] || c;
  return badge(`범위 ${text}`, kind);
}

export function total(page) {
  if (!page) return "";
  if (page.total_kind === "exact") return `${page.total}건`;
  if (page.total_kind === "lower_bound") return `${page.total}건 이상`;
  return "건수 미상";
}

export function table(columns, rows, { onPick, selected, empty = "결과 없음" } = {}) {
  if (!rows || rows.length === 0) return h("p", { class: "empty" }, empty);
  const body = rows.map((row) => {
    const tr = h("tr", { class: onPick ? "pick" : "" }, columns.map((c) => h("td", {}, c.render ? c.render(row) : row[c.key])));
    if (selected && selected(row)) tr.classList.add("selected");
    if (onPick) tr.addEventListener("click", () => onPick(row, tr));
    return tr;
  });
  return h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, columns.map((c) => h("th", {}, c.title)))),
                                             h("tbody", {}, body)));
}

export function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}

export function tabs(names, active, onPick) {
  return h("div", { class: "tabs", role: "tablist" }, names.map(([id, label]) =>
    h("button", { type: "button", role: "tab", "aria-selected": id === active ? "true" : "false",
                  onclick: () => onPick(id) }, label)));
}

let toastTimer = null;
export function toast(text, bad = false) {
  const el = document.getElementById("toast");
  el.textContent = text;
  el.className = bad ? "toast bad" : "toast";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
}

// What a refusal says: the server's sentence first, its code after it for whoever reports it.
export function errorText(error) {
  const message = error && error.message ? error.message : String(error);
  return error && error.code ? `${message} (${error.code})` : message;
}

export function failure(error) {
  toast(errorText(error), true);
}

// One dialog for every form. ``build`` fills the body and returns a function that reads the values;
// ``submit`` gets them and may throw an ApiError, shown in the dialog without closing it. ``ok: null`` is a
// dialog only to read: "닫기" alone, no second button that would close it too.
export function dialog(title, build, submit, { ok = "확인" } = {}) {
  const el = document.getElementById("dialog");
  const body = lenient(document.getElementById("dialog-body"));
  const error = document.getElementById("dialog-error");
  document.getElementById("dialog-title").textContent = title;
  const okButton = document.getElementById("dialog-ok");
  okButton.textContent = ok || "";
  okButton.classList.toggle("hidden", !ok);
  error.classList.add("hidden");
  body.replaceChildren();
  const read = build(body);
  const form = document.getElementById("dialog-form");
  form.onsubmit = async (event) => {
    event.preventDefault();
    try {
      await submit(read ? read() : {});
      el.close();
    } catch (e) {
      error.textContent = errorText(e);
      error.classList.remove("hidden");
    }
  };
  document.getElementById("dialog-cancel").onclick = () => el.close();
  el.showModal();
}

export function field(label, input) { return h("label", {}, label, input); }
export function text(name, value = "", attrs = {}) { return h("input", { name, value, ...attrs }); }
export function area(name, value = "", attrs = {}) { const t = h("textarea", { name, ...attrs }); t.value = value; return t; }
export function choice(name, options, value) {
  const s = h("select", { name }, options.map(([v, l]) => h("option", { value: v }, l)));
  if (value !== undefined) s.value = value;
  return s;
}

// A click handler that says when it failed (an expired session, a refused write) instead of failing silently.
export function act(fn) {
  return (...args) => Promise.resolve().then(() => fn(...args)).catch(failure);
}
