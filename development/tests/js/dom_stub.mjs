// A document small enough to run the viewer's modules under node: elements keep their children, their
// attributes and their listeners. What it copies from a browser on purpose: ``append`` writes whatever
// it is given that is no node as text, so ``append(null)`` is the text "null" here as it is there.
export class Node {
  constructor() { this.childNodes = []; this.parentNode = null; }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(value) { this.childNodes = value === "" ? [] : [new Text(String(value))]; }
}

export class Text extends Node {
  constructor(data) { super(); this.data = String(data); }
  get textContent() { return this.data; }
  set textContent(value) { this.data = String(value); }
}

function classes(el) {
  const names = () => new Set(el.className.split(/\s+/).filter(Boolean));
  const put = (set) => { el.className = [...set].join(" "); };
  return {
    add: (...n) => { const s = names(); n.forEach((x) => s.add(x)); put(s); },
    remove: (...n) => { const s = names(); n.forEach((x) => s.delete(x)); put(s); },
    contains: (n) => names().has(n),
    toggle: (n, on) => { const s = names(); const want = on === undefined ? !s.has(n) : on; if (want) s.add(n); else s.delete(n); put(s); return want; },
  };
}

export class Element extends Node {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.attributes = {};
    this.listeners = {};
    this.dataset = {};
    this.className = "";
    this.classList = classes(this);
    this.style = { setProperty(name, value) { this[name] = String(value); } };
    this.value = "";
  }
  append(...nodes) {
    for (const node of nodes) {
      const child = node instanceof Node ? node : new Text(String(node));
      child.parentNode = this;
      this.childNodes.push(child);
    }
  }
  replaceChildren(...nodes) { this.childNodes = []; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.childNodes = this.parentNode.childNodes.filter((c) => c !== this); }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
    if (name === "class") this.className = String(value);   // an SVG element's classes are set as an attribute
    if (name === "value") this.value = String(value);
    if (name === "disabled") this.disabled = true;
    if (name === "open") this.open = true;
  }
  getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; }
  hasAttribute(name) { return name in this.attributes; }
  removeAttribute(name) { delete this.attributes[name]; if (name === "disabled") this.disabled = false; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  dispatch(type, event = {}) {
    const sent = { target: this, preventDefault() {}, stopPropagation() {}, ...event };
    return Promise.all((this.listeners[type] || []).map((fn) => fn(sent)));
  }
  click() { return this.dispatch("click"); }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() {}
  scrollIntoView() {}
  getBoundingClientRect() { return { left: 0, top: 0, width: this.clientWidth || 0, height: this.clientHeight || 0 }; }
  // every element below this one (itself not), in document order
  all() {
    const out = [];
    const walk = (node) => { for (const child of node.childNodes) { if (child instanceof Element) { out.push(child); walk(child); } } };
    walk(this);
    return out;
  }
  // Simple selectors only: a tag, classes, an id (``li.step-card.on``), and those below one another (``#nav a``).
  matches(selector) {
    const [, tag = "", rest = ""] = /^([a-zA-Z0-9]*)(.*)$/.exec(selector);
    if (tag && this.tagName !== tag.toUpperCase()) return false;
    return (rest.match(/[.#][^.#]+/g) || []).every((part) => (part[0] === "."
      ? this.classList.contains(part.slice(1)) : this.attributes.id === part.slice(1)));
  }
  querySelectorAll(selector) {
    const parts = selector.trim().split(/\s+/);
    let found = [this];
    for (const part of parts) found = [...new Set(found.flatMap((el) => el.all().filter((child) => child.matches(part))))];
    return found;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  byTag(tag) { return this.all().filter((el) => el.tagName === tag.toUpperCase()); }
  byClass(name) { return this.all().filter((el) => el.classList.contains(name)); }
  byText(text) { return this.all().filter((el) => el.textContent.includes(text)); }
}

export function install() {
  const byId = new Map();
  const document = {
    body: new Element("body"),
    createElement: (tag) => new Element(tag),
    createElementNS: (_ns, tag) => new Element(tag),
    createTextNode: (text) => new Text(text),
    getElementById: (id) => { if (!byId.has(id)) byId.set(id, new Element("div")); return byId.get(id); },
    addEventListener() {},
  };
  Object.assign(globalThis, { document, Node, Element, Text });
  globalThis.window = globalThis;
  globalThis.location = { hash: "", origin: "http://localhost" };
  return document;
}
