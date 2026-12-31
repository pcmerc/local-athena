// As much of a browser as the web UI's script (internal/server/static/app.js)
// needs to load a dashboard and write its incident report: a page of
// elements that is never drawn, requests that go to the server in this
// process, and one download. Nothing here reads a file, opens a connection
// or runs text as code, and the page it writes is escaped here: text and
// attributes by escText and escAttr, names checked by name.
//
// The value of this file is a function: report.go calls it with what the
// page needs of the outside (host), and gets back a handle on the page.
(function (host) {
  "use strict";
  const g = globalThis;
  const SVG = "http://www.w3.org/2000/svg", HTML = "http://www.w3.org/1999/xhtml";
  const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);
  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "\u00a0": "&nbsp;" };
  const escText = (s) => s.replace(/[&<>\u00a0]/g, (c) => ESC[c]);
  const escAttr = (s) => s.replace(/[&<>"\u00a0]/g, (c) => ESC[c]);
  // name checks an element's or attribute's name, which goes into the page
  // as it is.
  const name = (n) => {
    n = String(n);
    if (!/^[A-Za-z_][A-Za-z0-9_:.-]*$/.test(n)) throw new Error("not a name: " + n);
    return n;
  };

  // ------------------------------------------------------------- tasks
  // Requests' answers and timers, one at a time, each after the promises of
  // the one before (report.go calls step). A timer due far off is one that
  // keeps an open page current: it is never run.
  const SOON = 2000; // ms
  const tasks = [];
  let ids = 0;
  const later = (fn, at = 0) => { tasks.push({ id: ++ids, fn, at }); return ids; };
  let clock = 0;
  function step() {
    if (!tasks.length) return false;
    let k = 0;
    tasks.forEach((t, i) => { if (t.at < tasks[k].at) k = i; });
    const [t] = tasks.splice(k, 1);
    clock = Math.max(clock, t.at);
    t.fn();
    return true;
  }
  g.setTimeout = (fn, ms = 0, ...args) => (ms > SOON ? ++ids : later(() => fn(...args), clock + (+ms || 0)));
  g.clearTimeout = (id) => { const i = tasks.findIndex((t) => t.id === id); if (i >= 0) tasks.splice(i, 1); };
  g.setInterval = () => ++ids;
  g.clearInterval = g.clearTimeout;

  // ------------------------------------------------------------ events
  class EventTarget {
    addEventListener(type, fn) { ((this._on ??= {})[type] ??= []).push(fn); }
    removeEventListener(type, fn) { const l = this._on && this._on[type]; if (l && l.includes(fn)) l.splice(l.indexOf(fn), 1); }
    dispatchEvent(ev) {
      ev.target = this;
      for (let n = this; n && !ev._stop; n = n.parentNode || (n === g.document ? g : null)) {
        for (const fn of [...((n._on && n._on[ev.type]) || [])]) { ev.currentTarget = n; fn.call(n, ev); }
        if (!ev.bubbles) break;
      }
      return !ev.defaultPrevented;
    }
  }
  class Event {
    constructor(type, o = {}) { Object.assign(this, { type, bubbles: false, defaultPrevented: false }, o); }
    preventDefault() { this.defaultPrevented = true; }
    stopPropagation() { this._stop = true; }
    stopImmediatePropagation() { this._stop = true; }
  }

  // ------------------------------------------------------------- nodes
  class Node extends EventTarget {
    constructor() { super(); this.parentNode = null; this.childNodes = []; }
    get parentElement() { return this.parentNode instanceof Element ? this.parentNode : null; }
    get children() { return this.childNodes.filter((n) => n instanceof Element); }
    get firstChild() { return this.childNodes[0] || null; }
    get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
    get isConnected() { return root(this) === g.document; }
    get textContent() { return this.childNodes.map((n) => n.textContent).join(""); }
    set textContent(v) { this.replaceChildren(...(v == null || v === "" ? [] : [String(v)])); }
    _put(i, list) {
      const put = [];
      for (let n of list) {
        if (n instanceof Fragment) { put.push(...n.childNodes); n.childNodes = []; } else put.push(n instanceof Node ? n : new Text(String(n)));
      }
      for (const n of put) {
        if (n.parentNode && n.parentNode.childNodes.includes(n)) {
          const at = n.parentNode.childNodes.indexOf(n);
          n.parentNode.childNodes.splice(at, 1);
          if (n.parentNode === this && at < i) i--;
        }
        n.parentNode = this;
      }
      this.childNodes.splice(i, 0, ...put);
    }
    append(...list) { this._put(this.childNodes.length, list); }
    prepend(...list) { this._put(0, list); }
    appendChild(n) { this.append(n); return n; }
    insertBefore(n, ref) { this._put(ref ? this.childNodes.indexOf(ref) : this.childNodes.length, [n]); return n; }
    replaceChildren(...list) { for (const n of this.childNodes) n.parentNode = null; this.childNodes = []; this.append(...list); }
    remove() { const p = this.parentNode; if (p) { p.childNodes.splice(p.childNodes.indexOf(this), 1); this.parentNode = null; } }
    replaceWith(...list) { const p = this.parentNode; if (p) { const i = p.childNodes.indexOf(this); this.remove(); p._put(i, list); } }
    contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
    querySelectorAll(sel) {
      const id = this.isConnected && under(sel);
      if (id) { const n = g.document.getElementById(id[1]); return !n || !this.contains(n) || n === this ? [] : id[2] ? n.querySelectorAll(id[2]) : [n]; }
      const want = selector(sel), out = [];
      const walk = (n) => { for (const c of n.childNodes) if (c instanceof Element) { if (want(c)) out.push(c); walk(c); } };
      walk(this);
      return out;
    }
    querySelector(sel) {
      const id = this.isConnected && under(sel);
      if (id) { const n = g.document.getElementById(id[1]); return !n || !this.contains(n) || n === this ? null : id[2] ? n.querySelector(id[2]) : n; }
      const want = selector(sel);
      const walk = (n) => {
        for (const c of n.childNodes) if (c instanceof Element) { const hit = want(c) ? c : walk(c); if (hit) return hit; }
        return null;
      };
      return walk(this);
    }
  }
  // under is a selector's leading #id and what follows it, to look there and
  // not through the whole page: ids are the page's own, each on one element.
  const under = (sel) => /^#([\w-]+)(?:\s+([^,]+))?$/.exec(sel);
  const root = (n) => { while (n.parentNode) n = n.parentNode; return n; };
  class Text extends Node {
    constructor(data) { super(); this.data = data; }
    get textContent() { return this.data; }
    set textContent(v) { this.data = String(v); }
    cloneNode() { return new Text(this.data); }
    get outerHTML() { return escText(String(this.data)); }
  }
  class Fragment extends Node {}

  // Where an id was given, so that finding one doesn't walk the page.
  const byId = new Map();
  const kebab = (k) => k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase());
  class Element extends Node {
    constructor(tag, ns = HTML) { super(); this.localName = name(tag); this.namespaceURI = ns; this._attrs = new Map(); }
    get tagName() { return this.namespaceURI === HTML ? this.localName.toUpperCase() : this.localName; }
    get attributes() { return [...this._attrs].map(([name, value]) => ({ name, value })); }
    getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
    hasAttribute(k) { return this._attrs.has(k); }
    setAttribute(k, v) {
      k = name(this.namespaceURI === HTML ? String(k).toLowerCase() : k);
      this._attrs.set(k, String(v));
      if (k === "id") byId.set(String(v), [...(byId.get(String(v)) || []), this]);
    }
    removeAttribute(k) { this._attrs.delete(k); }
    get classList() {
      const list = () => (this.getAttribute("class") || "").split(/\s+/).filter(Boolean), put = (l) => this.setAttribute("class", l.join(" "));
      return {
        contains: (c) => list().includes(c),
        add: (...cs) => put([...new Set([...list(), ...cs])]),
        remove: (...cs) => { if (this.hasAttribute("class")) put(list().filter((c) => !cs.includes(c))); },
        toggle(c, on = !list().includes(c)) { this[on ? "add" : "remove"](c); return !!on; },
      };
    }
    get dataset() {
      const at = (k) => "data-" + kebab(k);
      return new Proxy({}, {
        get: (_, k) => (typeof k === "string" && this.hasAttribute(at(k)) ? this.getAttribute(at(k)) : undefined),
        set: (_, k, v) => { this.setAttribute(at(k), v); return true; },
        has: (_, k) => this.hasAttribute(at(k)),
        deleteProperty: (_, k) => { this.removeAttribute(at(k)); return true; },
      });
    }
    get style() {
      const read = () => new Map((this.getAttribute("style") || "").split(";").map((d) => d.split(/:(.*)/s).slice(0, 2).map((x) => x.trim())).filter((d) => d.length === 2));
      const put = (k, v) => {
        const m = read();
        if (v == null || v === "") m.delete(k); else m.set(k, String(v).replace(/;/g, ""));
        this.setAttribute("style", [...m].map(([n, x]) => `${n}: ${x};`).join(" "));
      };
      return new Proxy({}, {
        get: (_, k) => (k === "setProperty" ? put : k === "removeProperty" ? (n) => put(n, "") : read().get(kebab(String(k))) || ""),
        set: (_, k, v) => { put(kebab(String(k)), v); return true; },
      });
    }
    matches(sel) { return selector(sel)(this); }
    closest(sel) { const want = selector(sel); for (let n = this; n instanceof Element; n = n.parentNode) if (want(n)) return n; return null; }
    cloneNode(deep) {
      const n = new Element(this.localName, this.namespaceURI);
      for (const [k, v] of this._attrs) n.setAttribute(k, v);
      if (deep) n.append(...this.childNodes.map((c) => c.cloneNode(true)));
      return n;
    }
    get outerHTML() {
      const attrs = [...this._attrs].map(([k, v]) => ` ${k}="${escAttr(v)}"`).join("");
      const open = `<${this.localName}${attrs}>`;
      return VOID.has(this.localName) ? open : open + this.childNodes.map((c) => c.outerHTML).join("") + `</${this.localName}>`;
    }
    // Only ever the editor's colours, which no report shows: kept as text.
    set innerHTML(v) { this.textContent = v; }

    // Forms. What a person typed is kept beside the attributes, as browsers
    // do.
    get options() { return this.querySelectorAll("option"); }
    get value() {
      if (this._value !== undefined) return this._value;
      if (this.localName === "select") { const o = this.options.find((x) => x.hasAttribute("selected")) || this.options[0]; return o ? o.value : ""; }
      if (this.localName === "option" && !this.hasAttribute("value")) return this.textContent.trim();
      return this.localName === "textarea" ? this.textContent : this.getAttribute("value") || "";
    }
    set value(v) { this._value = v == null ? "" : String(v); }
    get checked() { return this._checked !== undefined ? this._checked : this.hasAttribute("checked"); }
    set checked(v) { this._checked = !!v; }
    get elements() { return new Proxy({}, { get: (_, k) => this.querySelector(`[name="${String(k)}"]`) }); }

    // Tables.
    get tBodies() { return this.children.filter((n) => n.localName === "tbody"); }
    get tHead() { return this.children.find((n) => n.localName === "thead") || null; }
    get rows() { return this.querySelectorAll("tr"); }
    get cells() { return this.children.filter((n) => n.localName === "td" || n.localName === "th"); }

    // The page is not drawn: every box is as wide as a report's charts are,
    // and at its top left corner.
    get clientWidth() { return host.width; }
    getBoundingClientRect() { return { left: 0, top: 0, right: host.width, bottom: 0, width: host.width, height: 0 }; }
    focus() { g.document.activeElement = this; }
    click() {
      if (this.disabled) return;
      this.dispatchEvent(new Event("click", { bubbles: true }));
      const blob = this.localName === "a" && this.hasAttribute("download") && blobs.get(this.getAttribute("href"));
      if (blob) host.download(this.getAttribute("download"), blob.type, blob.text);
    }
  }
  for (const k of ["clientHeight", "offsetWidth", "offsetHeight", "offsetTop", "offsetLeft", "scrollHeight", "scrollWidth"]) Element.prototype[k] = 0;
  for (const k of ["blur", "select", "scrollIntoView", "setSelectionRange", "showModal", "close", "submit", "reset"]) Element.prototype[k] = function () {};
  // Properties that are an attribute by another name, or by the same.
  for (const [prop, attr] of [["id", "id"], ["className", "class"], ["title", "title"], ["lang", "lang"], ["tabIndex", "tabindex"], ["href", "href"], ["type", "type"]]) {
    Object.defineProperty(Element.prototype, prop, {
      get() { return this.getAttribute(attr) || ""; }, set(v) { this.setAttribute(attr, v); }, configurable: true,
    });
  }

  // selector turns a selector into a test: a list of compounds of a tag, #id,
  // .class, [attribute], :checked and :not(…), each inside the one before.
  const selectors = new Map();
  function selector(text) {
    let fn = selectors.get(text);
    if (fn) return fn;
    const lists = text.split(/,(?![^[(]*[\])])/).map((s) => s.trim().split(/\s+(?![^[]*\])/).map(compound));
    fn = (el) => lists.some((parts) => {
      if (!parts[parts.length - 1](el)) return false;
      let k = parts.length - 2;
      for (let n = el.parentNode; k >= 0 && n instanceof Element; n = n.parentNode) if (parts[k](n)) k--;
      return k < 0;
    });
    selectors.set(text, fn);
    return fn;
  }
  function compound(text) {
    const tests = [];
    let rest = text;
    const eat = (re, make) => { const m = re.exec(rest); if (!m) return false; rest = rest.slice(m[0].length); tests.push(make(...m.slice(1))); return true; };
    while (rest) {
      const ok = eat(/^\*/, () => () => true) ||
        eat(/^([A-Za-z][\w-]*)/, (tag) => (el) => el.localName === tag) ||
        eat(/^#([\w-]+)/, (id) => (el) => el.getAttribute("id") === id) ||
        eat(/^\.([\w-]+)/, (c) => (el) => el.classList.contains(c)) ||
        eat(/^\[([\w-]+)(?:(\^?=)"((?:[^"\\]|\\.)*)")?\]/, (k, op, v) => {
          v = v && v.replace(/\\(.)/g, "$1");
          return (el) => el.hasAttribute(k) && (!op || (op === "=" ? el.getAttribute(k) === v : el.getAttribute(k).startsWith(v)));
        }) ||
        eat(/^:checked/, () => (el) => el.checked) ||
        eat(/^:not\(([^()]+)\)/, (s) => { const not = compound(s); return (el) => !not(el); });
      if (!ok) throw new Error("dom.js has no selector like " + text);
    }
    return (el) => tests.every((t) => t(el));
  }

  // ---------------------------------------------------------- documents
  class Document extends Node {
    constructor() { super(); this.hidden = false; this.activeElement = null; }
    get documentElement() { return this.children[0]; }
    get head() { return this.documentElement.children.find((n) => n.localName === "head"); }
    get body() { return this.documentElement.children.find((n) => n.localName === "body"); }
    get title() { const t = this.querySelector("title"); return t ? t.textContent : ""; }
    set title(v) { this.querySelector("title").textContent = v; }
    createElement(tag) { return new Element(String(tag).toLowerCase()); }
    createElementNS(ns, tag) { return new Element(tag, ns); }
    createTextNode(s) { return new Text(String(s)); }
    createDocumentFragment() { return new Fragment(); }
    createTreeWalker(from) { // SHOW_TEXT, the only kind asked for
      const list = [], walk = (n) => { for (const c of n.childNodes) if (c instanceof Text) list.push(c); else walk(c); };
      walk(from);
      return { nextNode: () => list.shift() || null };
    }
    getElementById(id) { return (byId.get(id) || []).find((n) => n.getAttribute("id") === id && root(n) === this) || null; }
    get styleSheets() { return [{ cssRules: [{ cssText: host.css.replace(/\/\*[\s\S]*?\*\//g, "") }] }]; }
    get implementation() {
      return { createHTMLDocument: (title) => { const d = new Document(); d.append(build(["html", [], [["head", [], [["title", [], [title]]]], ["body", [], []]]])); return d; } };
    }
  }
  // build makes the elements of [tag, attributes, children].
  const build = (t) => {
    if (typeof t === "string") return new Text(t);
    const n = new Element(t[0], t[0] === "svg" || t[3] ? SVG : HTML);
    for (const [k, v] of t[1]) n.setAttribute(k, v);
    n.append(...t[2].map(build));
    return n;
  };

  // ------------------------------------------------------------ window
  Object.assign(g, { window: g, self: g, Event, EventTarget, Node, Element, Text, document: new Document() });
  for (const k of ["addEventListener", "removeEventListener", "dispatchEvent"]) g[k] = EventTarget.prototype[k].bind(g);
  g.document.append(build(JSON.parse(host.page)));
  g.document.activeElement = g.document.body;
  g.NodeFilter = { SHOW_TEXT: 4 };
  g.CSS = { escape: (s) => String(s).replace(/[^A-Za-z0-9_-]/g, "\\$&") };
  g.getComputedStyle = () => ({ getPropertyValue: (k) => (k === "--ts" ? "1" : "") });
  g.ResizeObserver = g.MutationObserver = class { observe() {} disconnect() {} };
  g.navigator = {}; // no clipboard
  g.isSecureContext = false;
  g.alert = g.confirm = g.prompt = () => null;
  g.console = { log() {}, warn() {}, error() {} };
  g.crypto = { getRandomValues: (a) => { host.random(a.length).forEach((v, i) => (a[i] = v)); return a; } };
  const stored = new Map(Object.entries(JSON.parse(host.store)));
  g.localStorage = { getItem: (k) => (stored.has(k) ? stored.get(k) : null), setItem: (k, v) => { stored.set(k, String(v)); }, removeItem: (k) => { stored.delete(k); } };
  g.location = { origin: host.origin, pathname: "/", search: "", hash: "", reload() {} };
  const go = (state, _, url) => { g.history.state = state; const i = String(url).indexOf("#"); g.location.hash = i < 0 ? "" : String(url).slice(i); };
  g.history = { state: null, replaceState: go, pushState: go, back() {} };
  g.URLSearchParams = class {
    constructor(s) {
      const dec = (x) => decodeURIComponent(x.replace(/\+/g, " "));
      this._list = String(s).split("&").filter(Boolean).map((p) => { const i = p.indexOf("="); return i < 0 ? [dec(p), ""] : [dec(p.slice(0, i)), dec(p.slice(i + 1))]; });
    }
    getAll(k) { return this._list.filter((p) => p[0] === k).map((p) => p[1]); }
    get(k) { const v = this.getAll(k); return v.length ? v[0] : null; }
    has(k) { return this.getAll(k).length > 0; }
  };

  // Downloads: the one thing the page hands out.
  const blobs = new Map();
  g.Blob = class { constructor(parts, o = {}) { this.text = parts.join(""); this.type = o.type || ""; } };
  g.URL = { createObjectURL: (b) => { const u = "blob:" + ++ids; blobs.set(u, b); return u; }, revokeObjectURL: (u) => { blobs.delete(u); } };

  // Requests: to the server in this process, by path. An answer comes whole.
  g.AbortController = class { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } };
  g.AbortSignal = { timeout: () => ({ aborted: false }) };
  g.TextDecoder = class { decode(v) { return v === undefined ? "" : v; } };
  const aborted = () => { const e = new Error("aborted"); e.name = "AbortError"; return e; };
  g.fetch = (path, o = {}) => new Promise((resolve, reject) => later(() => {
    if (o.signal && o.signal.aborted) return reject(aborted());
    const r = host.fetch(o.method || "GET", String(path), JSON.stringify(o.headers || {}), o.body || "");
    if (o.signal && o.signal.aborted) return reject(aborted());
    let left = [r.body];
    resolve({
      ok: r.status >= 200 && r.status < 300, status: r.status, statusText: r.statusText,
      headers: { get: () => null }, text: async () => r.body, json: async () => JSON.parse(r.body),
      body: { getReader: () => ({ read: async () => (left.length ? { value: left.shift(), done: false } : { done: true }), cancel: async () => { left = []; } }) },
    });
  }));

  // Numbers and times as an English browser writes them: the interpreter
  // has no locales.
  Number.prototype.toLocaleString = function (_, o = {}) {
    const n = Number(this);
    if (!Number.isFinite(n)) return Number.isNaN(n) ? "NaN" : n < 0 ? "-∞" : "∞";
    const min = o.minimumFractionDigits || 0, max = Math.max(min, o.maximumFractionDigits === undefined ? 3 : o.maximumFractionDigits);
    let [whole, part = ""] = Math.abs(n).toFixed(max).split(".");
    while (part.length > min && part.endsWith("0")) part = part.slice(0, -1);
    return (n < 0 ? "-" : "") + whole.replace(/\B(?=(\d{3})+$)/g, ",") + (part && "." + part);
  };
  Date.prototype.toLocaleString = function () { return this.toISOString().slice(0, 16).replace("T", " ") + " UTC"; };

  const shown = (n) => { for (; n instanceof Element; n = n.parentNode) if (n.classList.contains("hidden")) return false; return true; };
  return {
    step,
    // text is what an element on show says: "" for one that isn't.
    text: (sel) => { const n = g.document.querySelector(sel); return n && shown(n) ? n.textContent : ""; },
    click: (sel) => g.document.querySelector(sel).click(),
  };
})
