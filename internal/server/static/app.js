"use strict";
(async () => {
  // The API token comes in the link local-athena prints and opens
  // (…/#token=…); the page itself never carries it, so nothing that can
  // reach the port can read it from there. It is kept for this origin
  // (other tabs, a reload) and taken out of the address bar at once.
  const TOKEN_KEY = "local-athena.token";
  // tokenFromLink takes the token out of the address bar's #token=…, keeps
  // it for this origin and returns it: "" if there is none, or it isn't one.
  function tokenFromLink() {
    const parts = location.hash.replace(/^#/, "").split("&");
    const i = parts.findIndex((p) => p.startsWith("token="));
    if (i < 0) return "";
    const t = parts.splice(i, 1)[0].slice(6);
    const rest = parts.filter(Boolean).join("&");
    history.replaceState(history.state, "", location.pathname + location.search + (rest ? "#" + rest : ""));
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(t)) return "";
    try { localStorage.setItem(TOKEN_KEY, t); } catch {}
    return t;
  }
  const TOKEN = tokenFromLink() || (() => { try { return localStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; } })();
  // A link with another token opened in this tab (the new link after a
  // restart or a reset, pasted over the old) changes only what follows #,
  // which doesn't load the page again: the page loads again with it.
  window.addEventListener("hashchange", (e) => {
    const t = tokenFromLink();
    if (!t || t === TOKEN) return;
    e.stopImmediatePropagation(); // the old token asks nothing more
    // The link that this page couldn't open, nor keep, without a key.
    if (store.state === "locked" && !location.hash) history.replaceState(null, "", new URL(e.oldURL).hash || location.pathname);
    location.reload();
  });
  // The new link opened in another tab: this one takes it too, if its own
  // token is being refused.
  window.addEventListener("storage", (e) => {
    if (e.key === TOKEN_KEY && e.newValue && e.newValue !== TOKEN && !document.getElementById("token-banner").classList.contains("hidden")) location.reload();
  });
  const $ = (id) => document.getElementById(id);
  // Text from the logs can hold characters that change how the text around
  // them is shown rather than show themselves: bidi overrides that run it
  // backwards ("gpj.exe" for "exe.jpg"), line separators, controls. They
  // are shown as \u escapes instead, so a value reads as what it holds.
  const HIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
  const visible = (s) => (typeof s === "string" ? s.replace(HIDDEN, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")) : s);
  const SVG = "http://www.w3.org/2000/svg";
  const svgEl = (tag, attrs = {}) => {
    const n = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };
  const el = (tag, attrs = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = visible(v);
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, k === "title" ? visible(v) : v);
    }
    for (const k of kids) n.append(typeof k === "string" ? visible(k) : k);
    return n;
  };
  // An icon of the page's sprite (index.html), for a button that also says
  // what it does.
  const icon = (name) => {
    const s = svgEl("svg", { class: "i", "aria-hidden": "true" });
    s.append(svgEl("use", { href: "#i-" + name }));
    return s;
  };
  // A time of the person's own day, not one of the logs (those are in UTC).
  const fmtLocal = (t, year) => new Date(t).toLocaleString(undefined, { ...(year ? { year: "numeric" } : {}), month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const fmtInt = (n) => (typeof n === "number" ? n.toLocaleString() : String(n));
  // ------------------------------------------------- what the page keeps
  // Tabs, the queries run, filters and the like, between visits. With
  // --encrypt-cache the page says data-keep="sealed" (see pagekey.go), and
  // what can have something of the logs in it is encrypted first.
  const SEALED = document.documentElement.dataset.keep === "sealed";
  const KEEP = "local-athena.", KEEP_SEALED = KEEP + "sealed.";
  const store = SEALED ? sealedStore() : {
    state: "plain",
    get(k, d) { try { return JSON.parse(localStorage.getItem(KEEP + k)) ?? d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem(KEEP + k, JSON.stringify(v)); } catch {} },
    async written() {},
  };
  if (SEALED) await store.open(); // nothing waits without

  // sealedStore keeps things encrypted, with AES-GCM and a key that the page
  // has in memory only, from local-athena. They are read once, when the page
  // opens, and written as they change. Its state is
  //   "open";
  //   "locked": no key, as the link or the sign-in isn't taken or
  //     local-athena isn't answering. What is there is left alone, and the
  //     page loads again once that is over;
  //   "memory": the browser has no encryption here (a plain-HTTP address
  //     other than this computer's own), so things last as long as the page.
  function sealedStore() {
    // Settings that say nothing of the logs stay as they are.
    const PLAIN = ["textSize", "view", "redact", "auto-refresh", "deploys", "changes", "health", "replayTool", "theme", "nav", "navSql", "folded"];
    // Where each tab of the browser is, which is that tab's own.
    const areaOf = (k) => (k === "links" ? sessionStorage : localStorage);
    const kept = new Map(), unwritten = new Set(); // JSON, by name
    const enc = new TextEncoder(), dec = new TextDecoder();
    let key = null, writing = null;

    const toText = (b) => {
      let s = "";
      for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
      return btoa(s);
    };
    const toBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    // Each is bound to its name, so that one can't stand in for another.
    const how = (k, iv) => ({ name: "AES-GCM", iv, additionalData: enc.encode(KEEP_SEALED + k) });
    async function seal(k, json) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const body = new Uint8Array(await crypto.subtle.encrypt(how(k, iv), key, enc.encode(json)));
      const all = new Uint8Array(iv.length + body.length);
      all.set(iv);
      all.set(body, iv.length);
      return toText(all);
    }
    // unseal is undefined for what another key made, or was changed.
    async function unseal(k, text) {
      try {
        const all = toBytes(text);
        const json = dec.decode(await crypto.subtle.decrypt(how(k, all.subarray(0, 12)), key, all.subarray(12)));
        JSON.parse(json);
        return json;
      } catch { return undefined; }
    }
    const names = (area, prefix) => {
      try { return Array.from({ length: area.length }, (_, i) => area.key(i)).filter((n) => n && n.startsWith(prefix)); } catch { return []; }
    };
    async function write() {
      while (unwritten.size) {
        const k = unwritten.values().next().value;
        unwritten.delete(k);
        try { areaOf(k).setItem(KEEP_SEALED + k, await seal(k, kept.get(k))); } catch {} // full: the page has it
      }
      writing = null;
    }
    // askKey is undefined when local-athena gives none, and null when the
    // browser can't use one here.
    async function askKey() {
      let raw;
      try {
        const res = await fetch("/api/page-key", { headers: { "X-Local-Athena-Token": TOKEN }, cache: "no-store", signal: AbortSignal.timeout(10000) });
        if (!res.ok) return undefined; // the page's own requests say why
        raw = toBytes((await res.json()).key);
      } catch { return undefined; }
      try { return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]); } catch { return null; } finally { raw.fill(0); }
    }
    // Another tab of the browser changed one.
    window.addEventListener("storage", async (e) => {
      if (!key || !e.key || !e.newValue || !e.key.startsWith(KEEP_SEALED) || e.storageArea !== localStorage) return;
      const k = e.key.slice(KEEP_SEALED.length), json = await unseal(k, e.newValue);
      let now = null;
      try { now = localStorage.getItem(e.key); } catch {}
      if (json !== undefined && now === e.newValue && !unwritten.has(k)) kept.set(k, json);
    });

    // takePlain takes over what a run without --encrypt-cache kept, and
    // deletes it there.
    async function takePlain() {
      const parse = (json) => { try { const v = JSON.parse(json); return Array.isArray(v) ? v : []; } catch { return []; } };
      for (const n of names(localStorage, KEEP)) {
        const k = n.slice(KEEP.length);
        if (n === TOKEN_KEY || n.startsWith(KEEP_SEALED) || PLAIN.includes(k)) continue;
        let was = localStorage.getItem(n);
        try { JSON.parse(was); } catch { was = null; }
        if (was !== null) {
          const mine = kept.get(k);
          // Tabs and queries of both are kept, and otherwise the encrypted.
          if (mine === undefined) kept.set(k, was);
          else if (k === "tabs") {
            const have = parse(mine), sql = new Set(have.map((t) => t.sql));
            kept.set(k, JSON.stringify(have.concat(parse(was).filter((t) => t && t.sql && !t.fromSample && !sql.has(t.sql)))));
          } else if (k === "history") kept.set(k, JSON.stringify(parse(mine).concat(parse(was)).sort((a, b) => b.at - a.at).slice(0, 200)));
          if (key) {
            // There may be no room for both.
            const text = await seal(k, kept.get(k));
            try { localStorage.setItem(KEEP_SEALED + k, text); } catch {
              localStorage.removeItem(n);
              try { localStorage.setItem(KEEP_SEALED + k, text); } catch {}
            }
          }
        }
        localStorage.removeItem(n);
      }
    }

    const s = {
      state: "locked",
      get(k, d) {
        const json = PLAIN.includes(k) ? (() => { try { return localStorage.getItem(KEEP + k); } catch { return null; } })() : kept.get(k);
        try { return JSON.parse(json) ?? d; } catch { return d; }
      },
      set(k, v) {
        const json = JSON.stringify(v);
        if (PLAIN.includes(k)) { try { localStorage.setItem(KEEP + k, json); } catch {} return; }
        kept.set(k, json);
        if (s.state !== "open") return;
        unwritten.add(k);
        writing = writing || write();
      },
      // written waits for what is being written, before the page goes.
      async written() { await writing; },
      async open() {
        const got = await askKey();
        if (got === undefined) return;
        key = got;
        try {
          if (key) {
            for (const area of [localStorage, sessionStorage]) {
              for (const n of names(area, KEEP_SEALED)) {
                const k = n.slice(KEEP_SEALED.length);
                if (areaOf(k) !== area) continue;
                const json = await unseal(k, area.getItem(n));
                if (json !== undefined) kept.set(k, json);
              }
            }
          }
          await takePlain();
        } catch {} // no storage at all
        s.state = key ? "open" : "memory";
      },
      // renew is for once local-athena answers again: its key may have
      // changed meanwhile (cache rekey), and then all is written anew.
      async renew() {
        if (s.state !== "open") return;
        const got = await askKey();
        if (!got) return;
        await writing;
        key = got;
        for (const k of kept.keys()) unwritten.add(k);
        writing = writing || write();
      },
    };
    return s;
  }
  // loadAgain loads the page again, once what it keeps is written.
  async function loadAgain() {
    await store.written();
    location.reload();
  }

  async function api(path, body, signal, method) {
    const opts = { headers: { "X-Local-Athena-Token": TOKEN }, signal };
    if (body !== undefined) {
      opts.method = "POST";
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    if (method) opts.method = method;
    let res;
    try { res = await fetch(path, opts); } catch (e) { throw offline(e, signal); }
    answered(res);
    let data;
    try { data = await res.json(); } catch { data = { error: res.statusText } }
    if (!res.ok) {
      if (data.kind === "token" || data.kind === "sso") tokenBanner(data.error, data.kind);
      const e = new Error(data.error || res.statusText); e.kind = data.kind; throw e;
    }
    return data;
  }
  // tokenBanner says the page's link is missing or wrong, in the server's
  // words: the owner's address and the team address say different things.
  // With single sign-on on the team address (kind "sso"), it offers to
  // sign in: the sign-in comes back to this page with a token of its own.
  function tokenBanner(msg, kind) {
    const b = $("token-banner");
    if (msg) b.textContent = msg.charAt(0).toUpperCase() + msg.slice(1) + ".";
    if (kind === "sso") {
      const a = el("a", { class: "btn small", href: "/sso/login", text: "Sign in" });
      // Without a key the link that was opened can't be kept here for
      // afterwards: local-athena keeps it with the sign-in.
      if (store.state === "locked" && location.hash.length > 1) a.addEventListener("click", signInBack);
      b.append(" ", a);
    }
    b.classList.remove("hidden");
  }

  async function signInBack(e) {
    e.preventDefault();
    try {
      const { url } = await api("/sso/login", { back: location.hash });
      location.assign(url);
    } catch (err) { tokenBanner(err.message.replace(/\.$/, ""), "sso"); }
  }

  // ---------------------------------------------------------- connection
  // When local-athena can't be reached (stopped, restarting, or the network
  // in between is down), a bar says so and keeps trying, further apart each
  // time. Once it answers, the bar says so and the page catches up. If it
  // answers but no longer takes this page's link (it restarted without
  // --keep-token, or the link was reset or revoked), the token banner says
  // which link to open.
  const RETRY_SECONDS = [2, 4, 8, 15, 30];
  const conn = { down: false, back: false, probing: false, tries: 0, at: 0, timer: null, tick: null, hide: null, lastAnswer: Date.now() };
  // offline turns a request that got no answer into an error that says
  // so, and starts the bar; one this page stopped itself is left alone.
  function offline(e, signal) {
    if ((e && e.name === "AbortError") || (signal && signal.aborted)) return e;
    connLost();
    const err = new Error("local-athena isn't answering: it may have stopped or be restarting, or the network is down. This page keeps trying, and catches up once it answers.");
    err.kind = "offline";
    return err;
  }
  // answered: a request got an answer while the bar was up, so the bar
  // checks now rather than at its next try. And if local-athena was started
  // again with --encrypt-cache, a page from before that loads again, to
  // encrypt what it keeps.
  function answered(res) {
    if (!SEALED && res.headers.get("X-Local-Athena-Keep") === "sealed") loadAgain();
    conn.lastAnswer = Date.now();
    if (conn.down && !conn.probing) nextProbe(true);
  }
  // checkConn asks once, on coming back to the tab, so the bar (or the
  // token banner, after a restart with a new link) is up before you act.
  // Without --follow the page asks nothing on its own otherwise.
  function checkConn() {
    if (conn.down || Date.now() - conn.lastAnswer < 20000) return;
    conn.lastAnswer = Date.now(); // one at a time
    api("/api/status").catch(() => {});
  }
  function connLost() {
    if (conn.down) return;
    conn.down = true;
    conn.back = false;
    conn.tries = 0;
    clearTimeout(conn.hide);
    nextProbe(false);
  }
  function nextProbe(now) {
    clearTimeout(conn.timer);
    clearInterval(conn.tick);
    const wait = now ? 0 : RETRY_SECONDS[Math.min(conn.tries, RETRY_SECONDS.length - 1)];
    conn.at = Date.now() + wait * 1000;
    showConn();
    conn.tick = setInterval(showWait, 1000);
    conn.timer = setTimeout(probe, wait * 1000);
  }
  function showConn() {
    const b = $("conn-banner");
    b.classList.toggle("hidden", !conn.down && !conn.back);
    b.classList.toggle("back", conn.back);
    $("conn-text").textContent = conn.back ? "Connected to local-athena again." : conn.probing ? "Trying to reach local-athena…"
      : "Can't reach local-athena: it may have stopped or be restarting, or the network is down.";
    $("conn-retry").classList.toggle("hidden", !conn.down || conn.probing);
    showWait();
  }
  function showWait() {
    const secs = Math.max(0, Math.ceil((conn.at - Date.now()) / 1000));
    $("conn-wait").textContent = conn.down && !conn.probing && secs > 0 ? ` Trying again in ${secs} s.` : "";
  }
  async function probe() {
    clearInterval(conn.tick);
    if (conn.probing || !conn.down) return;
    conn.probing = true;
    showConn();
    let res = null;
    try {
      res = await fetch("/api/status", { headers: { "X-Local-Athena-Token": TOKEN }, cache: "no-store", signal: AbortSignal.timeout(8000) });
    } catch {}
    conn.probing = false;
    if (!res) {
      conn.tries++;
      return nextProbe(false);
    }
    let data = {};
    try { data = await res.json(); } catch {}
    connBack(res.ok ? null : data);
  }
  function connBack(refused) {
    conn.down = false;
    clearTimeout(conn.timer);
    clearInterval(conn.tick);
    if (refused && (refused.kind === "token" || refused.kind === "sso")) {
      conn.back = false;
      showConn();
      tokenBanner(refused.error, refused.kind);
      return;
    }
    conn.back = true;
    showConn();
    conn.hide = setTimeout(() => { conn.back = false; showConn(); }, 3000);
    catchUp();
  }
  // catchUp brings the page up to date after a time it couldn't reach
  // local-athena, which may have restarted in between, on other logs.
  async function catchUp() {
    if (store.state === "locked") return location.reload(); // with what was kept
    try {
      await Promise.all([loadInfo(), loadSchema()]);
    } catch {
      return; // gone again: the bar is back
    }
    if (SEALED) store.renew();
    dataGen = info.stats.generation;
    $("token-banner").classList.add("hidden");
    if ($("error").dataset.startup) {
      $("error").classList.add("hidden");
      delete $("error").dataset.startup;
    }
    dashStale = true;
    traceStale = true;
    digestStale = true;
    if (view === "dashboard" && !dashCtrl) loadDashboard(true);
    else if (view === "map" && !mapCtrl) loadMap(true);
    else if (view === "trace" && traceReq && !traceCtrl) loadTrace();
    else if (view === "digest" && !digestCtrl) loadDigest();
    if (peek && !peek.data && !peek.ctrl) loadPeek();
    schedulePoll();
  }
  $("conn-retry").addEventListener("click", () => { if (conn.down) nextProbe(true); });
  // Back on the network, or back to the tab: try now rather than wait.
  window.addEventListener("online", () => { if (conn.down) nextProbe(true); });
  window.addEventListener("focus", checkConn);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    if (conn.down) { if (!conn.probing) nextProbe(true); } else checkConn();
  });

  // apiStream posts body to path and hands onLine each line of the answer,
  // a JSON object, as it comes. An error reply throws as api's do.
  async function apiStream(path, body, signal, onLine) {
    let res;
    try {
      res = await fetch(path, { method: "POST", signal, body: JSON.stringify(body),
        headers: { "X-Local-Athena-Token": TOKEN, "Content-Type": "application/json" } });
    } catch (e) { throw offline(e, signal); }
    answered(res);
    if (!res.ok) {
      let data;
      try { data = await res.json(); } catch { data = { error: res.statusText } }
      if (data.kind === "token" || data.kind === "sso") tokenBanner(data.error, data.kind);
      const e = new Error(data.error || res.statusText); e.kind = data.kind; throw e;
    }
    const reader = res.body.getReader(), dec = new TextDecoder();
    let buf = "";
    const lines = (last) => {
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        if (line.trim()) onLine(JSON.parse(line));
      }
      if (last && buf.trim()) onLine(JSON.parse(buf));
    };
    try {
      for (;;) {
        let part;
        try { part = await reader.read(); } catch (e) { throw offline(e, signal); }
        const { value, done } = part;
        if (done) break;
        buf += dec.decode(value, { stream: true });
        lines(false);
      }
      buf += dec.decode();
      lines(true);
    } finally {
      reader.cancel().catch(() => {});
    }
  }

  // ----------------------------------------------------------- redaction
  // Redact (in the top bar, and in the Report menus): what leaves this
  // computer (reports, CSV downloads, copied links and curl commands) has
  // labels such as client-7f3a9c21 in place of addresses, the same label
  // for the same address, no query strings or user agents, and paths as
  // patterns ({n}, {uuid}, {person}, {file}.pdf). The server redacts, with a key that stays in its
  // cache folder; the screen shows the logs as they are, but for a digest,
  // which is text to pass on. A copy that can't be redacted is not made.
  let redactOn = false;
  const REDACTED_NOTE = "IP addresses are labels (client-…, target-…, ip-…: the same address, the same label), and so are user names, " +
    "e-mail addresses and AWS account IDs; what looks like a password, key or token in a logged message is hidden, and the rest of the message kept; query strings, user agents and the SQL are left out; paths are patterns ({n}, {uuid}, {token}), the names of uploaded files are {file}, and people's names in a path are {person}.";
  const redactChoices = () => document.querySelectorAll('.report-wrap [data-act="redact"]');
  function showRedact() {
    const ok = !!(info && info.redact);
    $("redact-btn").classList.toggle("hidden", !ok);
    redactChoices().forEach((b) => b.classList.toggle("hidden", !ok));
    setRedact(ok && store.get("redact", false) === true, false);
  }
  function setRedact(on, save = true) {
    const was = redactOn;
    redactOn = !!on && !!(info && info.redact);
    if (save) store.set("redact", redactOn);
    document.body.classList.toggle("redacting", redactOn);
    $("redact-btn").setAttribute("aria-pressed", String(redactOn));
    redactChoices().forEach((b) => b.setAttribute("aria-checked", String(redactOn)));
    if (save && dashData && view === "dashboard") renderCharts();
    if (was !== redactOn) digestRedacted();
  }
  $("redact-btn").addEventListener("click", () => setRedact(!redactOn));
  // redactItems has the server redact items, in order: {col, value} for a
  // column's value, {filter, value} for a filter's, {value} for free text.
  // It throws if it can't.
  async function redactItems(items) {
    if (!items.length) return [];
    const out = await api("/api/redact", { items });
    if (!out || !Array.isArray(out.values) || out.values.length !== items.length || out.values.some((v) => typeof v !== "string")) {
      throw new Error("redaction failed");
    }
    return out.values;
  }
  const cap = (s, n) => [...String(s)].slice(0, n).join("");
  // A dashboard link with its filters and events' labels redacted. A
  // client's, target's or user agent's label opens the same dashboard here,
  // where the key is.
  async function redactedLink(s, marks, layer = null) {
    const keys = LINK_FILTERS.filter((k) => s.filter[k]);
    const vals = await redactItems([...keys.map((k) => ({ filter: k, value: String(s.filter[k]) })), ...marks.map((m) => ({ value: m.label }))]);
    const filter = {};
    keys.forEach((k, i) => (filter[k] = vals[i]));
    return dashLink({ ...s, filter }, marks.map((m, i) => ({ ...m, label: cap(vals[keys.length + i], 200) })), layer);
  }
  // redactAs marks a chart's text as standing for value, of a column like
  // col, cut to max characters: a redacted copy redacts the whole value,
  // not the part that fits, and cuts it again.
  function redactAs(node, col, value, max) {
    node.dataset.redactValue = value;
    if (col) node.dataset.redactCol = col;
    if (max) node.dataset.redactMax = String(max);
  }
  // redactReport redacts a report (reportData's) in place, in one call to
  // the server, so that an address has the same label all through it.
  async function redactReport(r) {
    const items = [], put = [], finish = [];
    // The comparison is the server's, redacted before it puts it in words.
    const cmp = r.compare && { ...r.compare, data: await api("/api/deploy-compare", { ...r.compare.ask, redact: true }) };
    const add = (item, set) => { items.push({ ...item, value: String(item.value) }); put.push(set); };
    const text = (v, set) => { if (v) add({ value: v }, set); };
    if (r.source) add({ col: "source_file", value: r.source }, (v) => (r.source = v));
    const filter = {};
    for (const f of r.filters) add({ filter: f[2], value: f[3] }, (v) => { filter[f[2]] = v; f[1] = filterValue(f[2], v); f[3] = v; });
    const marks = r.linkMarks.map((m) => ({ time: m.time, label: m.label }));
    marks.forEach((m) => text(m.label, (v) => (m.label = cap(v, 200))));
    for (const ev of r.events) {
      const m = ev.mark;
      if (m.deploy) {
        const d = { ...m.deploy, added: [...(m.deploy.added || [])], removed: [...(m.deploy.removed || [])] };
        d.added.forEach((t, i) => add({ col: "target", value: t }, (v) => (d.added[i] = v)));
        d.removed.forEach((t, i) => add({ col: "target", value: t }, (v) => (d.removed[i] = v)));
        finish.push(() => (ev.label = `${m.label} (${deployDetail(d)})`));
      } else if (m.change) {
        const c = { ...m.change };
        if (c.actor) add({ col: "actor", value: c.actor }, (v) => (c.actor = v));
        if (c.target) add({ col: c.on_user ? "actor" : "", value: c.target }, (v) => (c.target = v));
        text(c.account, (v) => (c.account = v));
        finish.push(() => (ev.label = `${m.label} (${changeDetail(c)})`));
      } else if (m.health) {
        const h = { ...m.health };
        add({ col: "target", value: h.target }, (v) => (h.target = v));
        text(h.target_group, (v) => (h.target_group = v));
        finish.push(() => (ev.label = `${healthLabel(h)} (${healthDetail(h)})`));
      } else {
        text(ev.label, (v) => (ev.label = v));
        text(ev.note, (v) => (ev.note = v));
        if (m.source && ev.source) add({ col: "source_file", value: ev.source }, (v) => (ev.source = v));
        else if (m.author) add({ col: "actor", value: m.author }, (v) => (ev.source = "by " + v));
      }
    }
    text(r.peak, (v) => (r.peak = v));
    for (const k of [...r.kpis, ...r.slos]) for (const f of Object.keys(k)) text(k[f], (v) => (k[f] = v));
    for (const p of r.panels) {
      if (p.id === "pinned") {
        text(p.title, (v) => (p.title = v));
        text(p.hint, (v) => (p.hint = v));
      }
      // The estimate's notes name load balancers and distributions.
      if (p.id === "cost") text(p.hint, (v) => (p.hint = v));
      text(p.empty, (v) => (p.empty = v));
      const raw = p.raw.map((row) => [...row]);
      // Where each row names its own filter (What changed, Login abuse, What
      // got through, Groups acting together, an explanation), its value is a client, a path… as that
      // says.
      const fk = p.columns.indexOf("filter_key");
      raw.forEach((row) => p.cols.forEach((c) => {
        const v = row[c.i];
        if (v == null || typeof v === "number" || typeof v === "boolean") return;
        // By the column's own name: c.name is its heading.
        const own = p.columns[c.i] || c.name;
        const col = fk >= 0 && own === "value" ? String(row[fk] || "") : own;
        add({ col, value: typeof v === "object" ? JSON.stringify(v) : v }, (x) => (row[c.i] = x));
      }));
      finish.push(() => { p.raw = raw; p.rows = raw.map((row) => p.cols.map((c) => p.cell(row[c.i], c.i))); });
    }
    for (const root of [r.nodes.kpis, r.nodes.slos, ...r.nodes.charts, ...r.panels.map((p) => p.figure).filter(Boolean)]) scrubNode(root, add);
    if (cmp) text(cmp.name, (v) => (cmp.name = cap(v, 200)));
    const vals = await redactItems(items);
    vals.forEach((v, i) => put[i](v));
    finish.forEach((f) => f());
    if (cmp) r.compare = cmp;
    r.link = location.origin + location.pathname + dashLink({ ...r.linkState, filter }, marks);
    r.redacted = true;
  }
  // scrubNode has every text and tooltip in a copy of the page redacted as
  // free text, or as redactAs said, and drops its data- attributes.
  function scrubNode(root, add) {
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let t = walk.nextNode(); t; t = walk.nextNode()) {
      const node = t;
      if (!node.data.trim()) continue;
      const host = node.parentElement;
      if (host && host.dataset.redactValue != null) {
        const max = +host.dataset.redactMax || 0;
        add({ col: host.dataset.redactCol || "", value: host.dataset.redactValue },
          (v) => (node.data = visible(max && [...v].length > max ? [...v].slice(0, max - 1).join("") + "…" : v)));
      } else {
        add({ value: node.data }, (v) => (node.data = v));
      }
    }
    for (const n of [root, ...root.querySelectorAll("*")]) {
      for (const a of [...n.attributes]) {
        if (a.name.startsWith("data-")) n.removeAttribute(a.name);
        else if (a.name === "title" || a.name === "aria-label" || a.name === "alt") add({ value: a.value }, (v) => n.setAttribute(a.name, v));
      }
    }
  }

  // ---------------------------------------------------------------- info
  let info = null;
  // In team mode a teammate's page knows who they are (info.me) and shows
  // only what their link allows; the server checks every request anyway.
  const can = (right) => !info || !info.me || info.me.can.includes(right);
  // mine: something with this author is the caller's to change: everything
  // is the owner's; a teammate's own things are theirs.
  const mine = (author) => !info || !info.me || author === info.me.name;
  const RIGHTS = { sql: "run their own SQL", notes: "add timeline notes", queries: "save queries for everyone", whois: "look up or report an address (whois, AbuseIPDB)" };
  function showMe() {
    const me = $("me");
    me.classList.toggle("hidden", !info.me);
    $("team-btn").classList.toggle("hidden", !info.team);
    $("reload").classList.toggle("hidden", !!info.me);
    if (info.me) {
      const more = info.me.can.map((r) => RIGHTS[r]).filter(Boolean);
      const what = " You can see the dashboards, boards, traces and saved queries" +
        (more.length ? ", and " + more.join(", ") + "." : ".") + " What you do here is in the access log of whoever runs local-athena.";
      if (info.me.email) {
        const out = el("button", { type: "button", class: "btn ghost tiny", text: "Sign out", title: "End this sign-in; you sign in again to come back" });
        out.addEventListener("click", signOut);
        me.replaceChildren(el("b", { text: info.me.name }), " · signed in ", out);
        me.title = `You are signed in as ${info.me.name} (${info.me.email}), with single sign-on.` + what;
      } else {
        me.replaceChildren(el("b", { text: info.me.name }), " · team link");
        me.title = `You are signed in as ${info.me.name}, by your own team link.` + what;
      }
    }
    const run = $("run");
    if (!can("sql")) {
      run.disabled = true;
      run.title = "Your team link doesn't run SQL of your own; whoever runs local-athena can change that";
      $("download").title = run.title;
      $("status").textContent = "Your team link shows the dashboards, boards, traces and saved queries; running SQL of your own isn't part of it.";
    }
  }
  // signOut ends this sign-in, here and on local-athena, and offers
  // another.
  async function signOut() {
    try { await api("/api/signout", {}); } catch (e) { if (e.kind !== "sso") return alert(e.message); }
    try { localStorage.removeItem(TOKEN_KEY); } catch {}
    tokenBanner("you are signed out", "sso");
    $("me").classList.add("hidden");
  }
  // -------------------------------------------------- the menu on the left
  // The logs loaded, by what they are of. A table that isn't here goes last.
  const LOGS = [
    ["Load balancers", [["alb_logs", "ALB requests"], ["alb_connection_logs", "ALB connections"], ["alb_health_check_logs", "ALB health checks"], ["nlb_logs", "NLB (TLS)"], ["elb_logs", "Classic ELB"],
      ["vpc_lattice_logs", "VPC Lattice"], ["vpc_lattice_resource_logs", "Lattice resources"], ["haproxy_logs", "HAProxy"], ["envoy_logs", "Envoy"], ["traefik_logs", "Traefik"]]],
    ["Web and CDN", [["cloudfront_logs", "CloudFront"], ["cloudfront_realtime_logs", "CloudFront real-time"], ["cloudflare_logs", "Cloudflare"], ["web_logs", "Nginx and Apache"], ["apigw_logs", "API Gateway"], ["s3_access_logs", "S3 access"]]],
    ["Security", [["waf_logs", "AWS WAF"], ["cloudtrail_logs", "CloudTrail"], ["guardduty_findings", "GuardDuty"], ["securityhub_findings", "Security Hub"]]],
    ["Network", [["vpc_flow_logs", "VPC flow logs"], ["tgw_flow_logs", "Transit Gateway"], ["network_firewall_logs", "Network Firewall"], ["resolver_query_logs", "DNS queries"]]],
    ["Applications", [["cloudwatch_logs", "CloudWatch Logs"]]],
  ];
  const LOG_NAMES = Object.fromEntries(LOGS.flatMap(([, list]) => list));
  const logName = (table) => LOG_NAMES[table] || table;
  const logTables = () => (info && info.stats.tables) || [];
  function renderLogs() {
    const tables = logTables(), left = new Set(tables.map((t) => t.table)), box = $("nav-logs");
    box.replaceChildren();
    const group = (name, list) => {
      const here = list.map((x) => tables.find((t) => t.table === x)).filter(Boolean);
      if (!here.length) return;
      box.append(el("h2", { text: name }), ...here.map((t) => {
        left.delete(t.table);
        const b = el("button", { type: "button", class: "log-btn", "data-table": t.table,
          title: `${t.title}\n${t.table}: ${fmtInt(t.rows)} rows from ${fmtInt(t.files)} files${t.dashboard ? "" : "\nThese logs are for SQL"}` },
        el("span", { class: "name", text: logName(t.table) }), el("span", { class: "rows", text: fmtCompact(t.rows) }));
        b.addEventListener("click", () => openLogs(t));
        return b;
      }));
    };
    for (const [name, list] of LOGS) group(name, list.map(([t]) => t));
    group("Other", [...left]);
    renderTitle();
  }
  // openLogs shows a table's dashboard, or its rows when it has none.
  function openLogs(t) {
    drawer(false);
    if (!t.dashboard) { setView("sql"); return previewTable(t.table); }
    if ((dashData && !dash.table ? dashData.table : dash.table) !== t.table) pickTable(t.table);
    setView("dashboard");
  }
  // renderTitle says whose dashboard is on show, on top and on the left.
  function renderTitle() {
    const table = view === "map" && mapData && mapData.note ? mapData.table : dash.table || (onShow() && onShow().table) || "", t = logTables().find((x) => x.table === table);
    $("dash-title").textContent = table ? logName(table) : view === "map" ? "Map" : "Dashboard";
    $("title-pick").title = t ? `${t.title} (${table})` : table;
    for (const b of $("nav-logs").querySelectorAll(".log-btn")) {
      const on = (view === "dashboard" || view === "map") && b.dataset.table === table;
      b.classList.toggle("active", on);
      if (on) b.setAttribute("aria-current", "true"); else b.removeAttribute("aria-current");
    }
  }
  // Folded, the menu is a strip of icons; the SQL view, which has a list of
  // tables of its own, starts with it folded and remembers that apart.
  const navKey = () => (view === "sql" ? "navSql" : "nav");
  const navFolded = () => store.get(navKey(), view === "sql" ? "rail" : "open") === "rail";
  function showNav() {
    const root = document.documentElement, rail = navFolded();
    if (rail) root.dataset.nav = "rail"; else delete root.dataset.nav;
    const b = $("nav-fold"), say = rail ? "Unfold the menu" : "Fold the menu";
    b.setAttribute("aria-expanded", String(!rail));
    b.setAttribute("aria-label", say);
    b.title = say;
  }
  $("nav-fold").addEventListener("click", () => {
    if (document.documentElement.dataset.drawer) return drawer(false, true);
    store.set(navKey(), navFolded() ? "open" : "rail");
    showNav();
  });
  // On a phone it slides in over the page.
  function drawer(open, focusButton) {
    const root = document.documentElement;
    if (!open === !root.dataset.drawer) return;
    if (open) root.dataset.drawer = "open"; else delete root.dataset.drawer;
    $("nav-open").setAttribute("aria-expanded", String(open));
    if (open) (document.querySelector(".view-btn.active") || $("nav-fold")).focus();
    else if (focusButton) $("nav-open").focus();
  }
  $("nav-open").addEventListener("click", () => drawer(true));
  $("nav-shade").addEventListener("click", () => drawer(false, true));
  $("nav").addEventListener("keydown", (e) => {
    if (e.key === "Escape" && document.documentElement.dataset.drawer) { e.preventDefault(); e.stopPropagation(); drawer(false, true); }
  });

  // Light, dark, or as the system is: style.css goes by data-theme, which
  // boot.js sets before the page is first drawn.
  const THEMES = { auto: ["as your system", "for light", "light"], light: ["light", "for dark", "dark"], dark: ["dark", "to follow your system", "auto"] };
  function showTheme(id, save = true) {
    if (!Object.hasOwn(THEMES, id)) id = "auto";
    const [name, does, next] = THEMES[id], b = $("theme-btn");
    if (id === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = id;
    b.replaceChildren(icon(id));
    b.title = `Colors: ${name}. Click ${does}`;
    b.setAttribute("aria-label", b.title);
    b.onclick = () => showTheme(next);
    if (save) store.set("theme", id);
  }
  showTheme(store.get("theme", "auto"), false);

  async function loadInfo() {
    info = await api("/api/info");
    showMe();
    $("source").replaceChildren(el("bdi", { text: info.source }));
    $("source").title = info.source + (info.db_path ? "\ncache: " + info.db_path : "\nno cache (in memory)") + "\nDuckDB " + info.duckdb_version;
    const s = info.stats;
    showFollow({ follow: info.follow, max_time: s.max_time, alerts: info.alerts, alert_history: lastStatus && lastStatus.alert_history });
    showNotifyButton();
    showAsk();
    showRedact();
    if (info.reports) $("report-tab").classList.remove("hidden");
    const stats = $("stats");
    stats.replaceChildren();
    const add = (label, value, cls, title) => stats.append(el("span", { class: cls || "", title: title || "" }, el("b", { text: value }), " " + label));
    const tables = s.tables || [];
    // The lists of formats below match
    // logformat.HTTPLogs (a test checks).
    noDashboard = tables.length > 0 && !tables.some((t) => t.dashboard);
    const db = document.querySelector('.view-btn[data-view="dashboard"]');
    db.disabled = noDashboard;
    db.title = noDashboard ? "The dashboard charts HTTP logs (ALB, Classic ELB, CloudFront, S3 access, Nginx/Apache, API Gateway, VPC Lattice, HAProxy, Envoy, Traefik, Cloudflare), AWS WAF, VPC Flow Logs, Transit Gateway, Network Firewall, Route 53 Resolver, NLB, ALB connection, ALB health check, CloudTrail and CloudWatch logs. These logs are for SQL." : "";
    noTrace = tables.length > 0 && !tables.some((t) => t.traceable);
    const tb = document.querySelector('.view-btn[data-view="trace"]');
    tb.disabled = noTrace;
    tb.title = noTrace ? "Traces follow requests (ALB, Classic ELB, CloudFront, S3 access, Nginx/Apache, API Gateway, VPC Lattice, HAProxy, Envoy, Traefik, Cloudflare and WAF logs) and the CloudWatch Logs lines about them. These logs are for SQL." : "";
    const gb = document.querySelector('.view-btn[data-view="digest"]');
    gb.disabled = noDashboard;
    noMap = tables.length > 0 && !tables.some((t) => t.map);
    const mb = document.querySelector('.view-btn[data-view="map"]');
    mb.disabled = noMap;
    mb.title = noMap ? "None of these logs has addresses of clients to put on a map" : "Where the clients and the attackers are, by country";
    if ((noDashboard && (view === "dashboard" || view === "digest")) || (noTrace && view === "trace") || (noMap && view === "map")) setView(view);
    add("rows", fmtInt(s.rows), "",
      tables.map((t) => `${t.table}: ${fmtInt(t.rows)} rows from ${fmtInt(t.files)} files (${t.title})`).join("\n"));
    add("files", fmtInt(s.files));
    if (s.min_time) add("", fmtWhen(parseTs(s.min_time)) + " → " + fmtWhen(parseTs(s.max_time)) + " UTC", "when-range", `The oldest and the newest log entry: ${s.min_time.slice(0, 16)} and ${s.max_time.slice(0, 16)}, UTC`);
    if (s.unparsed_rows) add("unparsed lines", fmtInt(s.unparsed_rows), "warn");
    if (s.files_unknown) add("files of no known format", fmtInt(s.files_unknown), "warn",
      "Left out: " + (s.unknown || []).join("\n") + (s.files_unknown > (s.unknown || []).length ? "\n…" : "") + "\nStart with --log-format to read them as one kind of log.");
    if (s.files_skipped) add("unreadable files", fmtInt(s.files_skipped), "warn",
      (s.skipped || []).map(f => `${f.path}: ${f.reason}`).join("\n"));
    if (s.hide_problem) add("", "hiding: a problem", "warn", s.hide_problem);
    if (s.downloads_left) add("", "downloads not deleted", "warn", `Files downloaded from S3 or CloudWatch still have what is hidden, and could not be deleted: ${s.downloads_left}. The next refresh or start tries again.`);
    const hp = info.hide_paths;
    if (hp && hp.can_add) {
      stats.append(el("button", { class: "btn ghost tiny", type: "button", id: "hide-btn", text: !hp.active ? "Hide…" : hp.strict ? "Hidden: strict…" : `Hidden: ${plural(hp.count, "pattern", "patterns")}…`,
        title: "What to keep out of sight, such as patient data in paths, messages and names: what is hidden, and hiding more", onclick: () => openHide("") }));
    } else if (hp && hp.active) {
      add("", "some text hidden", "", "The person running local-athena hides some paths or text: they read as {hidden} everywhere here, and their requests still count");
    }
    if (hp && hp.addresses) add("", "addresses hidden", "", "IP addresses read as labels (ip-…), one for each address. " + NO_ADDRESSES);
    if (info.keep_preview) {
      stats.append(el("button", { class: "btn ghost tiny", type: "button", id: "keep-btn", text: "Keep…",
        title: (info.keep ? `This run keeps ${keepWords(info.keep)} (--keep ${keepFlag(info.keep)}). ` : "") +
          "Preview where a --keep would cut these logs, and what it would delete; nothing is deleted",
        onclick: () => openKeep() }));
    }

    renderLogs();

    const samples = $("samples");
    samples.replaceChildren();
    for (const q of info.samples) {
      samples.append(el("button", { class: "item", onclick: () => openSql(q.sql, q.name) },
        el("div", { class: "name", text: q.name }), el("div", { class: "sql", text: q.sql.replace(/\s+/g, " ") })));
    }
    const fns = $("functions");
    fns.replaceChildren();
    if (info.functions.length) {
      fns.append("Athena/Presto functions you can also use: ");
      info.functions.forEach((f, i) => { if (i) fns.append(", "); fns.append(el("code", { text: f })); });
      fns.append(". Everything else is DuckDB SQL.");
    }
    const rt = info.routes;
    if (rt && Array.isArray(rt.functions) && rt.functions.length) {
      const g = el("div", { class: "geo-note" }, "Paths, as the dashboard groups them: ");
      rt.functions.forEach((f, i) => { if (i) g.append(", "); g.append(el("code", { text: f.name + "(path)", title: f.doc })); });
      g.append(rt.count ? ` (by your ${rt.count === 1 ? "route" : fmtInt(rt.count) + " routes"}, then {n} and {uuid}).` : " ({n} and {uuid}; --routes adds your app's routes).");
      fns.append(g);
    }
    const ua = info.user_agents;
    if (ua && Array.isArray(ua.functions) && ua.functions.length) {
      const u = el("div", { class: "geo-note" }, "User agents, read on this machine: ");
      ua.functions.forEach((f, i) => { if (i) u.append(", "); u.append(el("code", { text: f.name + "(user_agent)", title: f.doc })); });
      u.append(` (ua-parser's rules, ${ua.rules}, Apache License 2.0).`);
      fns.append(u);
    }
    const sec = info.security_functions;
    if (Array.isArray(sec) && sec.length) {
      const g = el("div", { class: "geo-note" }, "Secrets and attacks in requests, looked for on this machine: ");
      sec.forEach((f, i) => { if (i) g.append(", "); g.append(el("code", { text: f.name + (f.name === "attack_kinds" ? "(url, user_agent)" : "(url)"), title: f.doc })); });
      g.append(" (they say what kind and where, never the value).");
      fns.append(g);
    }
    const net = info.net_functions;
    if (Array.isArray(net) && net.length) {
      const g = el("div", { class: "geo-note" }, "The network an address is in: ");
      net.forEach((f, i) => { if (i) g.append(", "); g.append(el("code", { text: f.name + (f.name === "ip_in" ? "(ip, network)" : "(ip)"), title: f.doc })); });
      g.append(".");
      fns.append(g);
    }
    const said = info.log_functions;
    if (Array.isArray(said) && said.length) {
      const g = el("div", { class: "geo-note" }, "Whom a line of an application's log is about, and what it says of a login: ");
      said.forEach((f, i) => { if (i) g.append(", "); g.append(el("code", { text: f.name + "(message)", title: f.doc })); });
      g.append(".");
      fns.append(g);
    }
    if (info.ip_ranges) {
      const g = el("div", { class: "geo-note" }, "Crawler, cloud, known-bad and Tor addresses, looked up on this machine: ");
      info.ip_ranges.functions.forEach((f, i) => { if (i) g.append(", "); g.append(el("code", { text: f.name === "fake_bot" ? "fake_bot(ua, ip)" : f.name + "(ip)", title: f.doc })); });
      g.append(` (${info.ip_ranges.lists.map((l) => l.name).join(", ")}).`);
      fns.append(g);
    }
    if (info.geoip) {
      const g = el("div", { class: "geo-note" }, "Client locations, looked up on this machine: ");
      info.geoip.functions.forEach((f, i) => { if (i) g.append(", "); g.append(el("code", { text: f.name + (f.name === "geo_km" ? "(country, country)" : "(ip)"), title: f.doc })); });
      g.append(` (${info.geoip.files.map((f) => f.name).join(", ")}).`);
      if (info.geoip.attribution) g.append(" " + info.geoip.attribution + ".");
      fns.append(g);
    }
  }

  // -------------------------------------------------------------- schema
  let schema = [];
  async function loadSchema() {
    schema = await api("/api/schema");
    renderSchema();
  }
  const previewTable = (name) => openSql(`SELECT *\nFROM ${sqlIdent(name)}\nLIMIT 100;`, name, true);
  function renderSchema() {
    const f = $("schema-filter").value.trim().toLowerCase();
    const box = $("schema");
    box.replaceChildren();
    const open = store.get("open-tables", null);
    schema.forEach((t, i) => {
      const cols = t.columns.filter((c) => !f || c.name.includes(f) || (c.doc || "").toLowerCase().includes(f));
      if (f && !cols.length && !t.name.includes(f)) return;
      const d = el("details", { class: "table-node" });
      d.open = f ? true : open ? open.includes(t.name) : i === 0;
      d.addEventListener("toggle", () => {
        if (f) return;
        const now = new Set(store.get("open-tables", [schema[0] && schema[0].name]));
        d.open ? now.add(t.name) : now.delete(t.name);
        store.set("open-tables", [...now]);
      });
      const preview = el("button", { class: "preview", text: "preview", title: "SELECT * … LIMIT 100",
        onclick: (e) => { e.preventDefault(); previewTable(t.name); } });
      d.append(el("summary", {}, el("span", { text: t.name }), el("span", { class: "kind", text: t.kind }), preview));
      for (const c of cols) {
        d.append(el("div", { class: "col", title: (c.doc ? c.doc + "\n" : "") + "Click to insert",
          onclick: () => insertText(sqlIdent(c.name)) }, el("span", { text: c.name }), el("span", { class: "t", text: c.type })));
      }
      box.append(d);
    });
  }
  $("schema-filter").addEventListener("input", renderSchema);

  // ---------------------------------------------------------------- tabs
  let tabs = store.get("tabs", []);
  let active = store.get("active", 0);
  let nextNum = store.get("next-num", tabs.length + 1);
  // Results stay in memory only; they can be far too big for localStorage.
  const saveTabs = () => { store.set("tabs", tabs.map(({ result, ...t }) => t)); store.set("active", active); store.set("next-num", nextNum); };

  function renderTabs() {
    const box = $("tabs");
    box.querySelectorAll(".tab").forEach((n) => n.remove());
    tabs.forEach((t, i) => {
      const b = el("div", { class: "tab" + (i === active ? " active" : ""), role: "tab", title: t.title,
        onclick: () => switchTab(i) }, el("span", { text: t.title }));
      if (tabs.length > 1) b.append(el("button", { class: "x", text: "×", title: "Close tab",
        onclick: (e) => { e.stopPropagation(); closeTab(i); } }));
      box.insertBefore(b, $("tab-add"));
    });
  }
  function switchTab(i) {
    tabs[active].sql = ed.value;
    active = i;
    setEditor(tabs[i].sql);
    renderTabs();
    saveTabs();
    showResult(tabs[i].result);
  }
  function newTab(sql = "", title) {
    if (tabs.length) tabs[active].sql = ed.value;
    tabs.push({ title: title || `Query ${nextNum++}`, sql });
    active = tabs.length - 1;
    setEditor(sql);
    renderTabs();
    saveTabs();
    showResult(null);
    ed.focus();
  }
  function closeTab(i) {
    tabs.splice(i, 1);
    if (active >= tabs.length) active = tabs.length - 1;
    else if (i < active) active--;
    setEditor(tabs[active].sql);
    renderTabs();
    saveTabs();
    showResult(tabs[active].result);
  }
  $("tab-add").addEventListener("click", () => newTab());

  // Opens sql in the current tab if it is empty or untouched, else a new tab.
  function openSql(sql, title, run) {
    const cur = ed.value.trim();
    if (!cur || (tabs[active] && tabs[active].fromSample && cur === tabs[active].sampleSql)) {
      setEditor(sql);
      tabs[active].title = title;
    } else {
      newTab(sql, title);
    }
    Object.assign(tabs[active], { fromSample: true, sampleSql: sql.trim(), sql, saved: undefined });
    renderTabs();
    saveTabs();
    if (run) runQuery();
    else ed.focus();
  }

  // ----------------------------------------------------------------- ask
  // With --ask, a question in plain English goes to Claude with the tables'
  // column names, types and descriptions (the server builds that, never a
  // row), and the query that comes back goes in the editor. It never runs
  // by itself: the person reads it, then presses Run.
  let askCtrl = null;
  function showAsk() {
    $("ask-form").classList.toggle("hidden", !info.ask);
    if (info.ask) $("ask-q").title = `Sends your question and the tables' column names, types and descriptions to Claude (${info.ask.model}). ` +
      "No log data is sent. The query comes back into the editor, and nothing runs until you press Run.";
  }
  function askNote(text, cls) {
    const n = $("ask-note");
    n.className = "ask-note" + (cls ? " " + cls : "");
    n.setAttribute("role", cls === "err" ? "alert" : "status");
    n.textContent = visible(text);
  }
  // Text as "-- " comment lines: whitespace (newlines too) becomes one
  // space and hidden characters escapes, so no comment ends early.
  function commentLines(text, width = 96) {
    const lines = [];
    let line = "--";
    for (const w of visible(String(text || "")).split(/\s+/).filter(Boolean)) {
      if (line.length > 2 && line.length + 1 + w.length > width) { lines.push(line); line = "--"; }
      line += " " + w;
    }
    if (line !== "--") lines.push(line);
    return lines;
  }
  $("ask-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (askCtrl) { askCtrl.abort(); return; } // the button is Cancel while asking
    const q = $("ask-q").value.trim();
    if (!q) { askNote("Type a question first."); $("ask-q").focus(); return; }
    const ctrl = askCtrl = new AbortController();
    const go = $("ask-go");
    go.textContent = "Cancel";
    askNote("Asking Claude… this can take a minute.", "busy");
    try {
      const a = await api("/api/ask", { question: q, table: dash.table || "" }, ctrl.signal);
      const cost = `${a.model}, ${fmtInt(a.input_tokens)} tokens in, ${fmtInt(a.output_tokens)} out`;
      if (!a.sql) {
        askNote(`No query for that: ${a.explanation || "these tables don't hold it."} (${cost})`, "warn");
        return;
      }
      openSql([...commentLines("Asked Claude: " + q), ...commentLines(a.explanation), a.sql].join("\n") + "\n", "Asked Claude", false);
      if (a.warning) askNote(`Not run. ${a.warning} (${cost})`, "warn");
      else askNote(`Not run yet: read the query, then press Run. (${cost})`);
    } catch (e) {
      if (e.name === "AbortError") askNote("Stopped asking.");
      else askNote(e.message, "err");
    } finally {
      if (askCtrl === ctrl) askCtrl = null;
      go.textContent = "Ask Claude";
    }
  });

  // -------------------------------------------------------------- editor
  const ed = $("sql");
  const hl = $("highlight");
  const gutter = $("gutter");
  const KW = new Set(("select from where group by order having limit offset as and or not in is null like ilike between case when then else end " +
    "join left right inner outer full cross on using with distinct all union intersect except insert into values update set delete create " +
    "table view or replace drop if exists true false asc desc nulls first last filter over partition window rows range cast try_cast interval " +
    "describe show summarize pivot unpivot qualify materialized temp temporary macro copy to explain analyze date timestamp").split(" "));
  const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);
  const TOK = /(--[^\n]*|\/\*[\s\S]*?(?:\*\/|$))|('(?:[^']|'')*'?)|("(?:[^"]|"")*"?)|(\b\d+(?:\.\d+)?(?:e[+-]?\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)(?=(\s*\())?|(\{(?:from|to|filter|table|bucket)\})/gi;
  function highlight(src) {
    let out = "", last = 0, m;
    TOK.lastIndex = 0;
    while ((m = TOK.exec(src))) {
      out += esc(src.slice(last, m.index));
      const t = esc(m[0]);
      if (m[1]) out += `<span class="hl-cmt">${t}</span>`;
      else if (m[2]) out += `<span class="hl-str">${t}</span>`;
      else if (m[3]) out += t;
      else if (m[4]) out += `<span class="hl-num">${t}</span>`;
      else if (m[5] && KW.has(m[5].toLowerCase())) out += `<span class="hl-kw">${t}</span>`;
      else if (m[7]) out += `<span class="hl-fill">${t}</span>`;
      else if (m[5] && m[6] !== undefined) out += `<span class="hl-fn">${t}</span>`;
      else out += t;
      last = TOK.lastIndex;
    }
    return out + esc(src.slice(last)) + "\n";
  }
  function refresh() {
    hl.innerHTML = highlight(ed.value);
    const lines = ed.value.split("\n").length;
    let g = "";
    for (let i = 1; i <= lines; i++) g += i + "\n";
    gutter.textContent = g;
    syncScroll();
  }
  function syncScroll() {
    hl.scrollTop = ed.scrollTop;
    hl.scrollLeft = ed.scrollLeft;
    gutter.scrollTop = ed.scrollTop;
  }
  function setEditor(v) { ed.value = v; refresh(); ed.scrollTop = 0; }
  let saveTimer;
  ed.addEventListener("input", () => {
    refresh();
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => { tabs[active].sql = ed.value; saveTabs(); }, 300);
  });
  ed.addEventListener("scroll", syncScroll);

  function replaceRange(start, end, text, selStart, selEnd) {
    ed.setRangeText(text, start, end, "end");
    if (selStart !== undefined) ed.setSelectionRange(selStart, selEnd);
    ed.dispatchEvent(new Event("input"));
  }
  function insertText(t) {
    const { selectionStart: s, selectionEnd: e } = ed;
    ed.focus();
    replaceRange(s, e, t);
  }
  function selectedLines() {
    const v = ed.value;
    const start = v.lastIndexOf("\n", ed.selectionStart - 1) + 1;
    let end = v.indexOf("\n", ed.selectionEnd - (ed.selectionEnd > ed.selectionStart && v[ed.selectionEnd - 1] === "\n" ? 1 : 0));
    if (end < 0) end = v.length;
    return { start, end, lines: v.slice(start, end).split("\n") };
  }

  // -------------------------------------------------------- suggestions
  // What is being typed, finished: tables after FROM and JOIN, the columns
  // of the tables the statement names (after "a.", only those of a), and
  // functions and SQL's own words. It comes from the list of tables the page
  // has: nothing typed goes anywhere until the query is run.
  const SQL_FUNCTIONS = `count(*): how many rows, or with a column how many have a value
count_if(condition): how many rows it is true for
sum(x): the total
avg(x): the average
min(x): the smallest
max(x): the largest
median(x): the middle value
quantile_cont(x, 0.95): a percentile, here the 95th
approx_quantile(x, 0.95): a percentile, estimated: quicker on many rows
approx_count_distinct(x): about how many different values
arg_max(x, by): x in the row where by is largest
arg_min(x, by): x in the row where by is smallest
any_value(x): one of the values
first(x): the first value
last(x): the last value
mode(x): the most common value
stddev(x): the standard deviation
bool_or(condition): whether it is true in any row
bool_and(condition): whether it is true in every row
string_agg(x, ', '): the values joined as text
list(x): the values as a list
histogram(x): how often each value comes up
date_trunc('hour', time): the start of the hour (minute, day, week, month) it is in
time_bucket(INTERVAL '5 minutes', time): the start of the 5 minutes it is in
date_diff('second', a, b): how long from a to b
date_part('hour', time): a part of it, as a number
strftime(time, '%H:%M'): a time as text
strptime(text, '%Y-%m-%d'): text read as a time
epoch(time): seconds since 1970
to_timestamp(seconds): a time from seconds since 1970
now(): the time now
dayname(time): Monday, Tuesday and so on
hour(time): the hour, 0 to 23
regexp_matches(text, 'pattern'): whether some of it matches
regexp_extract(text, 'pattern', 1): the part that matches the first group
regexp_replace(text, 'pattern', 'new', 'g'): each match replaced
contains(text, 'part'): whether it has the part in it
starts_with(text, 'start'): whether it starts so
ends_with(text, 'end'): whether it ends so
lower(text): in small letters
upper(text): in capitals
trim(text): without the spaces around it
length(text): how many characters
left(text, 10): its first characters
right(text, 10): its last characters
substr(text, 1, 10): some of its characters
replace(text, 'old', 'new'): with each old one replaced
split_part(text, '/', 2): the 2nd piece between slashes
string_split(text, ','): the pieces as a list
concat(a, b): joined as text
concat_ws(' ', a, b): joined as text, with a space between
url_decode(text): %20 and the like read
coalesce(a, b): the first that has a value
nullif(a, b): no value where a is b
greatest(a, b): the larger
least(a, b): the smaller
round(x, 2): rounded to 2 decimals
floor(x): rounded down
ceil(x): rounded up
abs(x): without its sign
row_number() OVER (): the row's number, for a window
rank() OVER (): its place, with ties, for a window
dense_rank() OVER (): its place, no gaps after ties, for a window
lag(x) OVER (): x in the row before, for a window
lead(x) OVER (): x in the row after, for a window
first_value(x) OVER (): x in the window's first row
last_value(x) OVER (): x in the window's last row
unnest(list): a row for each of a list's items
range(1, 10): the numbers from 1 to 9
generate_series(1, 10): the numbers from 1 to 10
list_contains(list, x): whether x is in it
json_extract_string(json, '$.key'): a value in JSON, as text
json_extract(json, '$.key'): a value in JSON
typeof(x): its type
format('{}: {}', a, b): text with values put in`;
  const SQL_TYPES = "VARCHAR BIGINT INTEGER DOUBLE BOOLEAN TIMESTAMP DATE TIME INTERVAL DECIMAL JSON".split(" ");
  // Words that stand where a value does; after any other word of SQL's own a
  // value is still to come.
  const SQL_VALUES = new Set("end null true false asc desc first last all".split(" "));
  // Not column names, though they follow FROM: EXTRACT(hour FROM time).
  const SQL_FROM = new Set(["from", "join", "into", "describe", "summarize"]);
  const SQL_TOK = /--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|'(?:[^']|'')*'?|"(?:[^"]|"")*"?|[A-Za-z_][A-Za-z0-9_$]*|\d[\w.]*|::|\{(?:from|to|filter|table|bucket)\}|\S/g;
  // sqlTokens is src in pieces: { k: "w" (a word), "q" ("quoted"), "s" (text),
  // "c" (a comment), "n" (a number) or the sign itself, t: the piece, lower
  // case for a word, name: what a word or quoted name says, a, b: where }.
  function sqlTokens(src) {
    return [...src.matchAll(SQL_TOK)].map((m) => {
      const t = m[0], c = t[0], a = m.index, b = a + t.length;
      if (t.startsWith("--") || t.startsWith("/*")) return { k: "c", t, a, b };
      if (c === "'") return { k: "s", t, a, b };
      if (c === '"') return { k: "q", t, name: t.slice(1, t.length > 1 && t.endsWith('"') ? -1 : undefined).replace(/""/g, '"'), a, b };
      if (t === "{table}") return { k: "q", t, name: (dashData && dashData.table) || dash.table, a, b }; // the dashboard's
      if (/[A-Za-z_]/.test(c)) return { k: "w", t: t.toLowerCase(), name: t, a, b };
      if (c === "{" && t.length > 1) return { k: "n", t, a, b }; // {from} and the like: a value
      return /\d/.test(c) ? { k: "n", t, a, b } : { k: t, t, a, b };
    });
  }
  const isName = (t) => !!t && (t.k === "q" || t.k === "w" && !KW.has(t.t));
  const sameName = (a, b) => a.toLowerCase() === b.toLowerCase();
  // closeParen is where the parenthesis at i ends, or where the pieces do.
  function closeParen(toks, i) {
    let deep = 0;
    for (; i < toks.length; i++) {
      if (toks[i].k === "(") deep++;
      else if (toks[i].k === ")" && !--deep) return i;
    }
    return toks.length;
  }
  const isQuery = (toks, i) => toks[i].k === "(" && !!toks[i + 1] && ["select", "from", "with"].includes(toks[i + 1].t);
  // sqlScope is what a statement's pieces name: with: [{ name, cols }], what
  // WITH defines, and from: [{ name, alias, cols }], what FROM and JOIN read,
  // each with its columns as far as they can be told.
  function sqlScope(toks, outer = []) {
    const made = [...outer], from = [];
    const colsOf = (name) => {
      const w = made.findLast((x) => sameName(x.name, name));
      if (w) return w.cols;
      const t = schema.find((x) => sameName(x.name, name));
      return t ? t.columns.map((c) => ({ name: c.name, type: c.type, doc: c.doc, of: t.name })) : [];
    };
    for (let i = 0; i < toks.length; i++) {
      // name AS (SELECT …), after WITH or a comma.
      if (isName(toks[i]) && toks[i + 1] && toks[i + 1].t === "as") {
        let j = i + 2;
        while (toks[j] && (toks[j].t === "not" || toks[j].t === "materialized")) j++;
        if (toks[j] && isQuery(toks, j)) {
          const end = closeParen(toks, j);
          made.push({ name: toks[i].name, at: toks[i].a, cols: selected(toks.slice(j + 1, end), made) });
          i = end;
          continue;
        }
      }
      if (isQuery(toks, i)) { i = closeParen(toks, i); continue; } // its own affair
      if (toks[i].t !== "from" && toks[i].t !== "join") continue;
      for (let j = i + 1; toks[j]; j++) {
        const x = { name: "", alias: "", cols: [] };
        if (toks[j].k === "(") {
          const end = closeParen(toks, j);
          x.cols = selected(toks.slice(j + 1, end), made);
          j = end + 1;
        } else if (isName(toks[j])) {
          while (toks[j + 1] && toks[j + 1].k === "." && isName(toks[j + 2])) j += 2;
          x.name = toks[j].name;
          x.cols = colsOf(x.name);
          j = toks[j + 1] && toks[j + 1].k === "(" ? closeParen(toks, j + 1) + 1 : j + 1;
        } else break;
        if (toks[j] && toks[j].t === "as") j++;
        if (isName(toks[j])) x.alias = toks[j++].name;
        if (x.name || x.alias || x.cols.length) from.push(x);
        i = j - 1;
        if (!toks[j] || toks[j].k !== ",") break;
      }
    }
    return { with: made.slice(outer.length), from };
  }
  // scopeAt is that of the query at is in: in one in parentheses, its own,
  // with what WITH defines outside it, and up: what that one reads.
  function scopeAt(toks, at, outer = [], up = []) {
    const scope = sqlScope(toks, outer), made = [...outer, ...scope.with];
    for (let i = 0; i < toks.length; i++) {
      if (!isQuery(toks, i)) continue;
      const end = closeParen(toks, i);
      if (toks[i].b <= at && (!toks[end] || at <= toks[end].a)) return scopeAt(toks.slice(i + 1, end), at, made.filter((w) => !w.at || w.at < at), [...up, ...scope.from]);
      i = end;
    }
    return { with: made, from: scope.from, up };
  }
  // selected is the columns a query in parentheses gives.
  function selected(toks, outer) {
    const s = toks.findIndex((t) => t.t === "select"), scope = sqlScope(toks, outer);
    const all = () => scope.from.flatMap((x) => x.cols);
    if (s < 0) return all(); // FROM alone
    const out = [];
    let deep = 0, item = [];
    const end = () => {
      const last = item[item.length - 1];
      if (last && last.k === "*") {
        const a = item.length === 3 && isName(item[0]) && scope.from.find((x) => sameName(x.alias || x.name, item[0].name));
        out.push(...(a ? a.cols : all()));
      } else if (isName(last)) {
        const was = item.length < 4 && all().find((c) => sameName(c.name, last.name));
        out.push(was && !item.some((t) => t.t === "as") ? was : { name: last.name, type: "", doc: "Named in this query" });
      }
      item = [];
    };
    for (const t of toks.slice(s + 1)) {
      if (t.k === "(") deep++;
      else if (t.k === ")") deep--;
      if (!deep && (t.t === "from" || t.t === "union" || t.t === "where")) break;
      if (!deep && t.k === ",") end();
      else if (t.t !== "distinct" && t.t !== "all") item.push(t);
    }
    end();
    return out;
  }
  // matchName is how well name goes with what was typed, p, 0 the best: as
  // a whole, its start, the start of one of its words, their first letters
  // (tsc: target_status_code), or anywhere in it; -1 for not at all.
  function matchName(name, p) {
    const n = name.toLowerCase();
    if (!p || n === p) return 0;
    if (n.startsWith(p)) return 1;
    if (n.includes("_" + p)) return 2;
    if (p.length > 1 && n.split("_").map((x) => x[0] || "").join("").startsWith(p)) return 2.5;
    return p.length > 1 && n.includes(p) ? 3 : -1;
  }
  let sqlFunctions = null;
  // functionList is those above and the ones local-athena adds.
  function functionList() {
    if (sqlFunctions) return sqlFunctions;
    const out = SQL_FUNCTIONS.split("\n").map((l) => {
      const m = /^(\w+)(\([^)]*\)(?: OVER \(\))?): (.*)$/.exec(l);
      return { name: m[1], args: m[2], doc: m[3] };
    });
    const own = [["routes", "(path)"], ["user_agents", "(user_agent)"], ["ip_ranges", "(ip)"], ["geoip", "(ip)"]].flatMap(([k, args]) => ((info && info[k] && info[k].functions) || []).map((f) => [f, args]));
    for (const f of (info && info.security_functions) || []) own.push([f, "(url)"]);
    for (const f of (info && info.net_functions) || []) own.push([f, "(ip)"]);
    for (const f of (info && info.log_functions) || []) own.push([f, "(message)"]);
    for (const [f, args] of own) {
      const m = f.name === "geo_km" ? ["", "(country, country)"] : /^\w+(\([^)]*\)): /.exec(f.doc || "");
      if (!out.some((x) => x.name === f.name)) out.push({ name: f.name, args: m ? m[1] : args, doc: m ? f.doc.slice(m[0].length) : f.doc || "" });
    }
    for (const name of (info && info.functions) || []) if (!out.some((x) => x.name === name)) out.push({ name, args: "(…)", doc: "As in Athena and Presto" });
    if (info) sqlFunctions = out;
    return out;
  }
  // suggest is what can go at at in src: { from, to, list: [{ name, kind,
  // put, back, side, doc }] }, or null for nothing. asked: Ctrl+Space, which
  // lists everything that fits.
  function suggest(src, at, asked) {
    const every = sqlTokens(src);
    const on = every.find((t) => t.a < at && at <= t.b);
    if (on && (on.k === "c" && (at < on.b || !on.t.endsWith("*/")) || on.k === "s" && (at < on.b || on.t.length < 2 || !on.t.endsWith("'")) || on.k === "n" || on.k === "q")) return null;
    // A { and the start of a placeholder: what the dashboard fills in.
    const open = /\{[a-z]*$/i.exec(src.slice(0, at));
    if (open && !(on && on.k === "n")) {
      const typed = open[0].toLowerCase(), list = PLACEHOLDERS.filter(([p]) => p.startsWith(typed)).map(([p, doc]) => ({ kind: "fill", name: p, put: p, side: "", doc }));
      return list.length ? { from: open.index, to: at + (src[at] === "}" ? 1 : 0), typed, list, called: false } : null;
    }
    const word = on && on.k === "w" ? on : null;
    if (word && at < word.b && !asked) return null;
    if (!word && !asked && !(on && on.k === ".")) return null;
    const p = word ? src.slice(word.a, at) : "", low = p.toLowerCase();
    // The statement the caret is in.
    const toks = every.filter((t) => t.k !== "c");
    const start = toks.findLastIndex((t) => t.k === ";" && t.b <= at) + 1, stop = toks.findIndex((t) => t.k === ";" && t.a >= at);
    const stmt = toks.slice(start, stop < 0 ? undefined : stop);
    const before = stmt.filter((t) => t.b <= (word ? word.a : at)), prev = before[before.length - 1], prev2 = before[before.length - 2];
    const scope = scopeAt(stmt.filter((t) => t !== word), word ? word.a : at);
    const out = [];
    const add = (kind, name, weight, more = {}) => {
      const m = matchName(name, low);
      if (m >= 0) out.push({ kind, name, put: name, side: "", doc: "", rank: m + weight, ...more });
    };
    const column = (c, weight) => add("column", c.name, weight, { put: sqlIdent(c.name), side: c.type || "", doc: [c.of, c.doc].filter(Boolean).join(": ") });
    const table = (weight) => {
      for (const w of scope.with) add("table", w.name, weight, { put: sqlIdent(w.name), side: "WITH", doc: "Defined in this query" });
      for (const t of schema) add("table", t.name, weight + 0.1, { put: sqlIdent(t.name), side: t.kind || "", doc: LOG_NAMES[t.name] || "" });
    };
    const words = (list, weight) => {
      if (low.length < 2 && !asked) return;
      const small = p && p === low;
      let i = 0; // the commonest are first in KW
      for (const w of list) { i++; if (!low || w.startsWith(low)) add("word", w, weight, { put: small ? w : w.toUpperCase(), rank: weight + (w === low ? 0 : 1) + i / 1e3 }); }
    };
    // "a.": only a's columns.
    if (prev && prev.k === ".") {
      const x = isName(prev2) && [...scope.from, ...scope.up].find((f) => sameName(f.alias || f.name, prev2.name) || sameName(f.name, prev2.name));
      if (!x) return null;
      for (const c of x.cols) column(c, 0);
    } else if (prev && (prev.k === "::" || prev.t === "as" && castOpen(before))) {
      for (const t of SQL_TYPES) add("type", t, 0);
    } else if (prev && prev.t === "as") {
      return null; // a new name
    } else if (prev && (SQL_FROM.has(prev.t) && !extracting(before) || prev.k === "," && inFrom(before))) {
      table(0);
    } else if (prev && (isName(prev) || ["s", "n", ")"].includes(prev.k) || SQL_VALUES.has(prev.t) || prev.k === "*" && (!prev2 || prev2.t === "select" || [",", "."].includes(prev2.k)))) {
      words(KW, 0); // after a value comes a word
    } else {
      const first = !prev;
      const names = scope.from.length ? scope.from.flatMap((x) => x.cols) : schema.flatMap((t) => t.columns.map((c) => ({ name: c.name, type: c.type, doc: c.doc, of: t.name })));
      if (!first) {
        // A name several tables have is there once, and says which they are.
        const seen = new Map();
        for (const c of names) { const k = c.name.toLowerCase(), x = seen.get(k); if (x) { if (c.of && !x.of.includes(c.of)) x.of.push(c.of); } else seen.set(k, { ...c, of: c.of ? [c.of] : [] }); }
        for (const c of seen.values()) column({ ...c, of: c.of.length > 3 ? `${c.of.slice(0, 2).join(", ")} and ${c.of.length - 2} more` : c.of.join(", ") }, scope.from.length ? 0 : 0.2);
        stmt.forEach((t, i) => { if (isName(t) && t !== word && i && stmt[i - 1].t === "as" && !seen.has(t.name.toLowerCase())) { seen.set(t.name.toLowerCase(), t); add("column", t.name, 0, { put: sqlIdent(t.name), doc: "Named in this query" }); } });
        for (const c of scope.up.flatMap((x) => x.cols)) if (!seen.has(c.name.toLowerCase())) { seen.set(c.name.toLowerCase(), c); column(c, 0.3); }
        for (const x of [...scope.from, ...scope.up]) if (x.alias || x.name) add("table", x.alias || x.name, 0.6, { put: sqlIdent(x.alias || x.name), side: x.alias ? "alias" : "", doc: x.alias ? x.name : "" });
        if (low.length > 1 || asked) for (const f of functionList()) add("function", f.name, 0.4, { put: f.name + (f.args === "()" || f.args.startsWith("() ") ? f.args : "()"), back: f.args.startsWith("()") ? (f.args === "()" ? 0 : 1) : 1, side: f.args, doc: f.doc });
      }
      words(KW, first ? 0 : 0.5);
    }
    const list = out.sort((a, b) => a.rank - b.rank || a.name.length - b.name.length || (a.name < b.name ? -1 : 1)).slice(0, 80);
    // Done already: there is nothing to finish.
    const called = src[at] === "(";
    if (!list.length || list.length === 1 && list[0].name.toLowerCase() === low && !asked && (called || list[0].kind !== "function")) return null;
    return { from: word ? word.a : at, to: at, typed: low, list, called };
  }
  // castOpen: the pieces end in CAST(x AS; extracting: in EXTRACT(x FROM.
  function opener(toks) {
    let deep = 0;
    for (let i = toks.length - 1; i > 0; i--) {
      if (toks[i].k === ")") deep++;
      else if (toks[i].k === "(" && deep-- === 0) return toks[i - 1].t;
    }
    return "";
  }
  const castOpen = (toks) => ["cast", "try_cast"].includes(opener(toks));
  const extracting = (toks) => ["extract", "trim", "substring", "overlay"].includes(opener(toks));
  // inFrom: the pieces end in FROM a, or FROM a, b x,
  function inFrom(toks) {
    let i = toks.length - 1;
    while (i >= 0 && (isName(toks[i]) || [",", "."].includes(toks[i].k) || toks[i].t === "as")) i--;
    return i >= 0 && toks[i].t === "from";
  }

  const sugBox = $("suggest"), sugList = $("suggest-list");
  let sug = null; // what suggest gave, and at: the one picked
  let sugQuiet = false; // while one is put in
  function closeSuggest() {
    if (!sug) return;
    sug = null;
    sugBox.classList.add("hidden");
    sugList.replaceChildren();
    ed.removeAttribute("aria-activedescendant");
    ed.removeAttribute("aria-controls");
  }
  function openSuggest(asked) {
    const s = ed.selectionStart === ed.selectionEnd ? suggest(ed.value, ed.selectionStart, asked) : null;
    if (!s) return closeSuggest();
    sug = { ...s, at: 0 };
    sugList.replaceChildren(...s.list.map((x, i) => {
      const li = el("div", { class: "sug", role: "option", id: "sug-" + i, "aria-selected": "false" },
        el("span", { class: "sug-kind k-" + x.kind, "aria-hidden": "true", text: { column: "C", table: "T", function: "ƒ", word: "W", type: "T", fill: "{}" }[x.kind] }), el("span", { class: "sug-name", text: x.name }), el("span", { class: "sug-side", text: x.side }));
      li.addEventListener("pointerdown", (e) => e.preventDefault()); // the editor keeps the keys
      li.addEventListener("click", () => { pickSuggest(i); takeSuggest(); });
      return li;
    }));
    sugBox.classList.remove("hidden");
    ed.setAttribute("aria-controls", "suggest-list");
    pickSuggest(0);
    placeSuggest();
  }
  function pickSuggest(i) {
    const old = sugList.children[sug.at], now = sugList.children[i], x = sug.list[i];
    old.setAttribute("aria-selected", "false");
    sug.at = i;
    now.setAttribute("aria-selected", "true");
    now.scrollIntoView({ block: "nearest" });
    ed.setAttribute("aria-activedescendant", now.id);
    const what = { column: "column", table: "table", function: "function", word: "SQL", type: "type", fill: "dashboard" }[x.kind];
    $("suggest-doc").replaceChildren(el("b", { text: what }), x.doc ? " " + x.doc : "");
  }
  // placeSuggest puts the list under the word, or over it where there is no
  // room. Where the word is, the coloured copy under the editor says.
  function placeSuggest(scrolled) {
    if (!sug) return;
    const walk = document.createTreeWalker(hl, NodeFilter.SHOW_TEXT), r = document.createRange();
    let left = sug.from, n;
    while ((n = walk.nextNode()) && left >= n.data.length) left -= n.data.length;
    if (!n) return closeSuggest();
    r.setStart(n, left);
    r.setEnd(n, left + 1);
    const w = r.getBoundingClientRect(), box = ed.getBoundingClientRect();
    // Scrolled away; but what is typed out of sight is scrolled to next.
    if (scrolled && (w.bottom < box.top || w.top > box.bottom || w.left > box.right)) return closeSuggest();
    sugBox.style.left = sugBox.style.top = "0px";
    const o = sugBox.getBoundingClientRect(), under = innerHeight - w.bottom - 8, over = w.top - 8;
    const x = Math.max(8, Math.min(Math.max(w.left, box.left) - 8, innerWidth - o.width - 8)), y = w.bottom > box.bottom ? Math.max(8, box.bottom - 30 - o.height) : o.height <= under || under >= over ? w.bottom + 4 : Math.max(8, w.top - 4 - o.height);
    sugBox.style.left = x - o.left + "px";
    sugBox.style.top = y - o.top + "px";
  }
  function takeSuggest() {
    const { from, to, list, at, called } = sug, x = list[at];
    closeSuggest();
    const put = called && x.kind === "function" ? x.put.replace(/\(.*$/, "") : x.put, back = called ? 0 : x.back || 0;
    sugQuiet = true;
    ed.focus();
    ed.setSelectionRange(from, to);
    // As typing does it, so that Ctrl/⌘+Z takes it back.
    if (!document.execCommand("insertText", false, put)) replaceRange(from, to, put);
    if (back) ed.setSelectionRange(from + put.length - back, from + put.length - back);
    sugQuiet = false;
  }
  ed.addEventListener("input", (e) => {
    if (sugQuiet || e.isComposing || !e.inputType) return; // not typed: put there by the page
    if (e.inputType === "insertText" || e.inputType === "insertCompositionText" || sug && e.inputType.startsWith("delete")) openSuggest(false);
    else closeSuggest();
  });
  ed.addEventListener("scroll", () => placeSuggest(true));
  ed.addEventListener("blur", closeSuggest);
  ed.addEventListener("pointerdown", closeSuggest);
  window.addEventListener("resize", closeSuggest);
  // Keys while the list is open. Enter takes the one picked, but where the
  // word is whole as it is, it starts a new line; Tab always takes it.
  ed.addEventListener("keydown", (e) => {
    if (e.ctrlKey && !e.altKey && !e.metaKey && e.code === "Space") { e.preventDefault(); e.stopImmediatePropagation(); return openSuggest(true); }
    if (!sug || e.isComposing) return;
    const n = sug.list.length;
    if (e.ctrlKey || e.metaKey || e.altKey) { if (!["Control", "Meta", "Alt"].includes(e.key)) closeSuggest(); return; }
    switch (e.key) {
      case "ArrowDown": pickSuggest((sug.at + 1) % n); break;
      case "ArrowUp": pickSuggest((sug.at + n - 1) % n); break;
      case "PageDown": pickSuggest(Math.min(n - 1, sug.at + 8)); break;
      case "PageUp": pickSuggest(Math.max(0, sug.at - 8)); break;
      case "Tab": if (e.shiftKey) return closeSuggest(); takeSuggest(); break;
      case "Enter":
        if (e.shiftKey || !sug.at && sug.typed && sug.list.some((x) => x.name.toLowerCase() === sug.typed)) return closeSuggest();
        takeSuggest();
        break;
      case "Escape": closeSuggest(); break;
      case "ArrowLeft": case "ArrowRight": case "Home": case "End": return closeSuggest();
      default: return;
    }
    e.preventDefault();
    e.stopImmediatePropagation();
  });

  ed.addEventListener("keydown", (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key === "Enter") { e.preventDefault(); runQuery(); return; }
    if (mod && e.key === "/") {
      e.preventDefault();
      const { start, end, lines } = selectedLines();
      const all = lines.every((l) => /^\s*--/.test(l) || !l.trim());
      const out = lines.map((l) => (all ? l.replace(/^(\s*)-- ?/, "$1") : l.trim() ? "-- " + l : l)).join("\n");
      replaceRange(start, end, out, start, start + out.length);
      return;
    }
    if (e.key === "Tab") {
      e.preventDefault();
      const multi = ed.value.slice(ed.selectionStart, ed.selectionEnd).includes("\n");
      if (!multi && !e.shiftKey) { insertText("    "); return; }
      const { start, end, lines } = selectedLines();
      const out = lines.map((l) => (e.shiftKey ? l.replace(/^ {1,4}|^\t/, "") : "    " + l)).join("\n");
      replaceRange(start, end, out, start, start + out.length);
    }
  });

  // ------------------------------------------------------------- queries
  let running = null;
  const newId = () => [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, "0")).join("");

  function querySql() {
    const sel = ed.value.slice(ed.selectionStart, ed.selectionEnd);
    return (sel.trim() ? sel : ed.value).trim();
  }

  // What the server puts the dashboard's range, filters and table in place
  // of, in a query of the editor as in one pinned to the dashboard.
  const PLACEHOLDERS = [["{from}", "Start of the dashboard's range, a TIMESTAMP"], ["{to}", "End of the dashboard's range, a TIMESTAMP"],
    ["{filter}", "The dashboard's filters, as a condition; true when there are none"], ["{table}", "The table the dashboard shows"],
    ["{bucket}", "How long each point of the dashboard's charts is, an INTERVAL"]];
  const hasPlaceholder = (sql) => PLACEHOLDERS.some(([p]) => sql.includes(p));
  // filledIn says what they were for f, with a button for the query as it ran.
  function filledIn(f, title) {
    const has = (p) => f.uses.includes(p), all = [];
    if (has("{table}")) all.push(f.table);
    if (has("{from}") || has("{to}")) all.push(btWhen(parseTs(f.from), parseTs(f.to)));
    if (has("{filter}")) all.push(!f.filters ? "no filters" : f.filters === 1 ? "1 filter" : `${f.filters} filters`);
    if (has("{bucket}")) all.push(fmtSpan(f.bucket_seconds) + " a point");
    return el("span", { class: "filled" }, "from the dashboard: ", el("b", { text: all.join(", ") }), " ",
      el("button", { type: "button", class: "linkish", text: "See it filled in", title: f.sql, onclick: () => newTab(f.sql, (title || "Query") + " (filled in)") }));
  }

  async function runQuery() {
    if (running || !can("sql")) return;
    const sql = querySql();
    if (!sql) return;
    const fill = hasPlaceholder(sql);
    const id = newId();
    const ctrl = new AbortController();
    const tab = tabs[active];
    running = { id, ctrl, tab };
    setBusy(true);
    $("status").textContent = "Running…";
    $("error").classList.add("hidden");
    const started = performance.now();
    const poll = setInterval(async () => {
      try {
        const p = await api("/api/progress?id=" + id);
        if (p.done || !running || running.id !== id) return;
        const bar = $("progress");
        if (p.percent != null && p.percent > 0) { bar.classList.remove("indeterminate"); $("bar").style.width = Math.min(100, p.percent) + "%"; }
        $("status").textContent = `Running… ${(p.elapsed_ms / 1000).toFixed(1)} s` + (p.percent != null && p.percent > 0 ? ` · ${p.percent.toFixed(0)}%` : "");
      } catch {}
    }, 400);
    let result;
    try {
      const r = await api("/api/query", { sql, limit: +$("limit").value, query_id: id, ...(fill ? { dashboard: { table: dash.table, last: dash.last, from: dash.from, to: dash.to, filter: dash.filter } } : {}) }, ctrl.signal);
      result = { ok: true, sql, data: r };
    } catch (e) {
      const cancelled = e.kind === "cancelled" || e.name === "AbortError";
      result = { ok: false, sql, error: cancelled ? "Query cancelled." : e.message + (fill && e.kind === "sql" ? "\n\nThe placeholders in it were filled in from the dashboard, where you pick the log, the time and the filters." : ""), cancelled,
        ms: performance.now() - started };
    } finally {
      clearInterval(poll);
      running = null;
      setBusy(false);
    }
    tab.result = result;
    addHistory(result);
    if (tabs[active] === tab) showResult(result);
  }

  function setBusy(b) {
    $("run").disabled = b || !can("sql");
    $("run").textContent = b ? "Running…" : "Run";
    $("cancel").classList.toggle("hidden", !b);
    const bar = $("progress");
    bar.classList.toggle("hidden", !b);
    bar.classList.add("indeterminate");
    $("bar").style.width = "";
  }

  $("run").addEventListener("click", runQuery);
  $("cancel").addEventListener("click", async () => {
    if (!running) return;
    const r = running;
    try { await api("/api/cancel", { query_id: r.id }); } catch {}
    setTimeout(() => r.ctrl.abort(), 1500); // in case the server is stuck
  });

  // ------------------------------------------------------------- results
  // colName is a column's name as a heading: its SQL name is in the
  // heading's tooltip, for a query of one's own. Names of a person's own
  // query stay as they wrote them.
  const COL_NAMES = {
    client_ip: "Client", clients: "Clients", ua_kind: "Kind", user_agent: "User agent", says_it_is: "Says it is", tls_version: "TLS version",
    dest: "Destination", dests: "Destinations", dest_ip: "Destination", src_ip: "Source", srcport: "Source port", src_port: "Source port", dest_port: "Port", dstport: "Port",
    dest_vpc: "To VPC", source_vpc: "From VPC", sid: "Rule ID", rcode: "Response", app_proto: "App protocol", country_name: "Country", errorcode: "Error code",
    ms: "Average (ms)", avg_ms: "Average (ms)", max_ms: "Slowest (ms)", cold_ms: "Cold start (ms)", avg_cold_ms: "Cold start (ms)", median_s: "Median (s)",
    mb: "MB", mb_in: "MB in", mb_out: "MB out", mb_other_az: "MB to other AZs", gb_seconds: "GB-seconds", memory_mb: "Memory (MB)",
    turned_away: "Turned away", turned_away_at: "Turned away at", in_group: "Rule in group", most_from: "Most from", on_user: "User acted on",
    exploit_known: "Exploit known", has_fix: "Fix available", requests_here: "Requests in these logs", down_at_once: "Down at once", closed_as: "Closed as", closed_note: "Note",
    nomfa_signins: "Sign-ins without MFA", "peak/min": "Peak per min", "every s": "Every (s)", busiest: "Busiest", nxdomain: "NXDOMAIN", servfail: "SERVFAIL",
    // As AWS writes them in the logs themselves.
    requestid: "Request ID", accountid: "Account ID", httpmethod: "Method", srcaddr: "Source", dstaddr: "Destination", eventsource: "Service", eventname: "Event", awsregion: "Region", useragent: "User agent",
    sourceipaddress: "Source", useridentity: "Identity", errormessage: "Error message", target_addr: "Target", proto: "Protocol", conn_trace_id: "Connection ID", httprequest: "Request",
  };
  const COL_WORDS = { ip: "IP", id: "ID", ids: "IDs", tls: "TLS", url: "URL", urls: "URLs", vpc: "VPC", vpcs: "VPCs", dns: "DNS", waf: "WAF", aws: "AWS", arn: "ARN", az: "AZ", nat: "NAT", tgw: "TGW", http: "HTTP",
    lb: "LB", elb: "ELB", s3: "S3", mfa: "MFA", ja3: "JA3", ja4: "JA4", sni: "SNI", asn: "ASN", mb: "MB", gb: "GB", api: "API", iam: "IAM", ec2: "EC2", os: "OS", ua: "user agent", uri: "URI", nlb: "NLB", alb: "ALB", acl: "ACL", mtu: "MTU" };
  function colName(c) {
    if (Object.hasOwn(COL_NAMES, c)) return COL_NAMES[c];
    // A time taken says its unit last: to_target_ms is To target (ms).
    const unit = /^(.+)_(ms|s|mb|gb)$/.exec(c), words = (unit ? unit[1] : c).split(/[_ ]+/).map((w) => (Object.hasOwn(COL_WORDS, w) ? COL_WORDS[w] : w)).join(" ");
    return words.replace(/^[a-z](?!\d)/, (x) => x.toUpperCase()) + (unit ? ` (${{ ms: "ms", s: "s", mb: "MB", gb: "GB" }[unit[2]]})` : "");
  }
  // NONE stands for a value a log line doesn't have; shortTime is a time as
  // the dashboards' lists show it, whose tooltip has all of it.
  const NONE = "–";
  const shortTime = (v) => typeof v === "string" && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?$/.test(v) ? fmtWhen(parseTs(v)) + v.slice(16, 19) : "";
  // colHead is a heading's tooltip and text: more is what else it says.
  const colHead = (c, more = "") => { const name = colName(c), tip = [more, name.toLowerCase() === c.toLowerCase() ? "" : `Column ${c}`].filter(Boolean).join("\n"); return { text: name, ...(tip ? { title: tip } : {}) }; };
  const NUMERIC = /^(TINYINT|SMALLINT|INTEGER|BIGINT|HUGEINT|UTINYINT|USMALLINT|UINTEGER|UBIGINT|UHUGEINT|FLOAT|DOUBLE|DECIMAL.*|REAL)$/i;
  let shown = null; // { data, order }
  const PAGE = 400;

  function showResult(res) {
    const grid = $("grid");
    grid.replaceChildren();
    $("error").classList.add("hidden");
    $("copy").disabled = $("download").disabled = true;
    shown = null;
    setResultMode("table");
    if (!res) { $("status").textContent = "Pick a sample on the left or write a query, then press Run."; return; }
    if (!res.ok) {
      $("status").textContent = res.cancelled ? "" : "Query failed.";
      $("error").textContent = visible(res.error);
      $("error").classList.remove("hidden");
      return;
    }
    const d = res.data;
    const status = $("status");
    status.replaceChildren();
    if (!d.columns.length) { status.append("Done in ", el("b", { text: fmtMs(d.elapsed_ms) }), "."); if (d.filled) status.append(" ", filledIn(d.filled)); return; }
    status.append(el("b", { text: fmtInt(d.rows.length) }), d.rows.length === 1 ? " row" : " rows",
      d.truncated ? ` (first ${fmtInt(d.limit)}; Download CSV gets them all)` : "", " · ", el("b", { text: fmtMs(d.elapsed_ms) }));
    if (d.athena) status.append(" · ", athenaCost(d.athena));
    if (d.filled) status.append(" · ", filledIn(d.filled, tabs[active] && tabs[active].title));
    $("copy").disabled = false;
    $("download").disabled = false;
    shown = { res, order: d.rows.map((_, i) => i), sortCol: -1, sortDir: 0, rendered: 0 };
    const numeric = d.types.map((t) => NUMERIC.test(t));
    shown.numeric = numeric;
    const head = el("tr", {}, el("th", { class: "rn", text: "#" }));
    d.columns.forEach((c, i) => {
      head.append(el("th", { class: numeric[i] ? "n" : "", title: "Click to sort", onclick: () => sortBy(i) },
        c, el("span", { class: "ty", text: d.types[i] })));
    });
    grid.append(el("thead", {}, head), el("tbody"));
    renderMore();
    $("grid-wrap").scrollTop = 0;
    setResultMode((tabs[active] && tabs[active].mode) || "table");
  }

  // Dollars with two significant digits past the cents under $1, as the
  // command line writes them.
  function fmtDollars(d) {
    if (d >= 1 || d === 0) return `$${d.toFixed(2)}`;
    return `$${d.toFixed(Math.max(2, Math.min(8, -Math.floor(Math.log10(d)) + 1)))}`;
  }

  // What the query would cost on Athena, and how that was worked out.
  function athenaCost(c) {
    const cost = c.day_cost > 0 ? c.day_cost : c.cost;
    const lines = [`Athena would read ${fmtBytes(c.bytes)} in ${fmtInt(c.files)} ${c.files === 1 ? "file" : "files"} of ${c.tables.join(", ")}: about ${fmtDollars(c.cost)}.`];
    if (c.day_cost > 0) {
      const days = c.day_from ? (c.day_to !== c.day_from ? `${c.day_from} to ${c.day_to}` : c.day_from) : "none of the days the logs hold";
      lines.push(`Partitioned by day, it reads only the days the query's time filter covers (${days}, ${fmtBytes(c.day_bytes)}): about ${fmtDollars(c.day_cost)}.`);
    } else if (c.per_day > 0 && c.per_day < c.cost) {
      lines.push(`Partitioned by day, each day of logs costs about ${fmtDollars(c.per_day)}; a time filter on the query reads only its days.`);
    }
    if (c.columnar) lines.push("Some files are Parquet, of which Athena reads only the columns named: it costs less than this.");
    lines.push(`At $${c.price} a TB scanned, rounded up to the MB, 10 MB a query at least. Gzip text can't be read in part, so every column counts.`);
    return el("span", { class: "athena", tabindex: "0", title: lines.join("\n") }, "on Athena ≈ ", el("b", { text: fmtDollars(cost) }));
  }

  function fmtMs(ms) { return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(2)} s`; }

  function cellText(v) {
    if (v === null) return null;
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
  }

  function renderMore() {
    if (!shown) return;
    const body = $("grid").tBodies[0];
    const rows = shown.res.data.rows;
    const end = Math.min(shown.order.length, shown.rendered + PAGE);
    const frag = document.createDocumentFragment();
    for (let k = shown.rendered; k < end; k++) {
      const r = rows[shown.order[k]];
      const tr = document.createElement("tr");
      const rn = document.createElement("td");
      rn.className = "rn";
      rn.textContent = k + 1;
      tr.append(rn);
      r.forEach((v, i) => {
        const td = document.createElement("td");
        const t = cellText(v);
        if (t === null) { td.textContent = "NULL"; td.className = "null"; }
        else { td.textContent = visible(t); if (shown.numeric[i]) td.className = "n"; if (t.length > 40) td.title = visible(t.length > 2000 ? t.slice(0, 2000) + "…" : t); }
        tr.append(td);
      });
      frag.append(tr);
    }
    body.append(frag);
    shown.rendered = end;
  }
  $("grid-wrap").addEventListener("scroll", () => {
    const w = $("grid-wrap");
    if (w.scrollTop + w.clientHeight > w.scrollHeight - 600) renderMore();
  });
  $("grid").addEventListener("click", (e) => {
    const td = e.target.closest("td");
    if (td && !td.classList.contains("rn")) td.classList.toggle("expanded");
  });

  function sortBy(i) {
    if (!shown) return;
    const dir = shown.sortCol === i ? (shown.sortDir === 1 ? -1 : shown.sortDir === -1 ? 0 : 1) : 1;
    shown.sortCol = i; shown.sortDir = dir;
    const rows = shown.res.data.rows;
    shown.order = rows.map((_, k) => k);
    if (dir) {
      const num = shown.numeric[i];
      shown.order.sort((a, b) => {
        const x = rows[a][i], y = rows[b][i];
        if (x === null || y === null) return x === y ? 0 : x === null ? 1 : -1; // NULLs last
        const c = num ? Number(x) - Number(y) : String(x).localeCompare(String(y), undefined, { numeric: true });
        return c * dir;
      });
    }
    $("grid").querySelectorAll("th").forEach((th, k) => {
      th.classList.toggle("sorted-asc", k === i + 1 && dir === 1);
      th.classList.toggle("sorted-desc", k === i + 1 && dir === -1);
    });
    $("grid").tBodies[0].replaceChildren();
    shown.rendered = 0;
    renderMore();
    renderResultChart();
  }

  $("copy").addEventListener("click", async () => {
    if (!shown) return;
    const d = shown.res.data;
    const clean = (v) => { const t = cellText(v); return t === null ? "" : formulaSafe(t.replace(/[\t\n\r]/g, " ")); };
    const lines = [d.columns.map(clean).join("\t"), ...shown.order.map((k) => d.rows[k].map(clean).join("\t"))];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      flash($("copy"), "Copied");
    } catch { flash($("copy"), "Copy failed"); }
  });
  // sqlIdent writes a name the way SQL reads it: as it is when plain,
  // otherwise in double quotes.
  const sqlIdent = (n) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(n) ? n : `"${n.replace(/"/g, '""')}"`);
  // formulaSafe keeps a spreadsheet from running a cell as a formula: log
  // fields are anyone's, and =HYPERLINK(...) in a user agent would be
  // live once pasted. Such text gets a ' in front; numbers and a bare -
  // stay as they are. The same rule as the CSV export's.
  function formulaSafe(t) {
    if (!/^[=+\-@\t\r]/.test(t) || t === "-" || /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(t)) return t;
    return "'" + t;
  }
  // flash says text in a button for a moment, then puts back what it had.
  const flashing = new WeakMap();
  function flash(btn, text) {
    const now = flashing.get(btn);
    if (now) clearTimeout(now.timer);
    const kept = now ? now.kept : [...btn.childNodes];
    btn.replaceChildren(text);
    btn.classList.add("said");
    flashing.set(btn, { kept, timer: setTimeout(() => {
      flashing.delete(btn);
      btn.classList.remove("said");
      btn.replaceChildren(...kept);
    }, 1600) });
  }

  $("download").addEventListener("click", () => {
    if (!shown) return;
    const f = $("export-form");
    f.elements.token.value = TOKEN;
    f.elements.sql.value = shown.res.data.filled ? shown.res.data.filled.sql : shown.res.sql;
    const name = (tabs[active].title || "results").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-|-$/g, "") || "results";
    f.elements.filename.value = name + ".csv";
    f.elements.redact.value = redactOn ? "1" : "";
    f.submit();
  });


  // ------------------------------------------------------- result charts
  const TIME_TYPE = /^(DATE|TIMESTAMP.*)$/i;
  const MAX_BARS = 500;
  const PALETTE = 6;
  const resultTime = (v) => {
    let s = String(v);
    if (/^\d{4}-\d\d-\d\d$/.test(s)) s += "T00:00:00Z";
    else {
      s = s.replace(" ", "T");
      if (/[+-]\d\d$/.test(s)) s += ":00";
      else if (!/([zZ]|[+-]\d\d:?\d\d)$/.test(s)) s += "Z";
    }
    return new Date(s);
  };
  const fmtNum = (v) => v == null ? "NULL" : Number.isInteger(v) ? fmtInt(v) : v.toLocaleString(undefined, { maximumFractionDigits: 4 });
  const fmtAxis = (v) => Math.abs(v) >= 1e4 ? fmtCompact(v) : +v.toFixed(4) + "";

  // The chart settings for d: the tab's own if its columns still exist,
  // else a guess (time or first text column on X, number columns on Y).
  function chartConfig(d) {
    const ys = d.columns.filter((_, i) => NUMERIC.test(d.types[i]));
    const c = tabs[active].chart;
    if (c && (c.x === "" || d.columns.includes(c.x)) && c.y.length && c.y.every((y) => ys.includes(y) && y !== c.x)) return c;
    return guessChart(d);
  }
  function guessChart(d) {
    const numeric = d.types.map((t) => NUMERIC.test(t));
    const ys = d.columns.filter((_, i) => numeric[i]);
    // Numbers that label rather than measure: status codes, ids, ports, hours.
    const LABELISH = /(code|^id$|_id$|port|year|month|^day|hour|minute|priority|rank)/i;
    const xi = d.types.findIndex((t) => TIME_TYPE.test(t));
    // Else the text column that tells rows apart best.
    let text = "", most = 0;
    d.columns.forEach((col, i) => {
      if (numeric[i]) return;
      const distinct = new Set(d.rows.map((r) => r[i])).size;
      if (distinct > most) { most = distinct; text = col; }
    });
    const x = xi >= 0 ? d.columns[xi] : text || ys.find((y) => LABELISH.test(y)) || (ys.length > 1 ? ys[0] : "");
    let y = ys.filter((v) => v !== x);
    if (y.some((v) => !LABELISH.test(v))) y = y.filter((v) => !LABELISH.test(v));
    // Only series on a scale like the first one's, so none is flattened.
    const peak = (col) => { const i = d.columns.indexOf(col); return Math.max(...d.rows.map((r) => Math.abs(Number(r[i]) || 0))); };
    const p0 = peak(y[0]) || 1;
    y = y.filter((v, k) => k === 0 || (peak(v) <= p0 * 20 && peak(v) * 20 >= p0)).slice(0, 4);
    return { kind: xi >= 0 ? "line" : "bar", x, y };
  }

  // Shows the results as a table or a chart; save keeps the choice with the tab.
  function setResultMode(mode, save) {
    const chartable = !!(shown && shown.res.data.types.some((t) => NUMERIC.test(t)) && shown.res.data.rows.length);
    if (save && tabs[active]) { tabs[active].mode = mode; saveTabs(); }
    if (mode === "chart" && !chartable) mode = "table";
    document.querySelectorAll("#result-mode button").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
    document.querySelector('#result-mode [data-mode="chart"]').disabled = !chartable;
    $("grid-wrap").classList.toggle("hidden", mode === "chart");
    $("result-chart").classList.toggle("hidden", mode !== "chart");
    if (mode === "chart") renderResultChart();
  }
  $("result-mode").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (b && !b.disabled) setResultMode(b.dataset.mode, true);
  });

  function updateChart(change) {
    const d = shown.res.data;
    tabs[active].chart = { ...chartConfig(d), ...change };
    saveTabs();
    renderResultChart();
  }
  $("rc-kind").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) updateChart({ kind: b.dataset.kind }); });
  $("rc-x").addEventListener("change", (e) => {
    const x = e.target.value, c = chartConfig(shown.res.data);
    let y = c.y.filter((v) => v !== x);
    if (!y.length) y = shown.res.data.columns.filter((col, i) => col !== x && NUMERIC.test(shown.res.data.types[i])).slice(0, 1);
    updateChart({ x, y });
  });

  function renderResultChart() {
    if (!shown || $("result-chart").classList.contains("hidden")) return;
    const d = shown.res.data;
    const c = chartConfig(d);

    document.querySelectorAll("#rc-kind button").forEach((b) => b.classList.toggle("active", b.dataset.kind === c.kind));
    const xs = $("rc-x");
    xs.replaceChildren(el("option", { value: "", text: "(row number)" }), ...d.columns.map((col) => el("option", { value: col, text: col })));
    xs.value = c.x;
    const yBox = $("rc-y");
    yBox.replaceChildren();
    d.columns.forEach((col, i) => {
      if (!NUMERIC.test(d.types[i]) || col === c.x) return;
      const k = c.y.indexOf(col);
      yBox.append(el("button", { class: "ychip" + (k >= 0 ? " on" : ""), title: k >= 0 ? "Hide this series" : "Show this series", onclick: () => {
        const y = k >= 0 ? c.y.filter((v) => v !== col) : [...c.y, col];
        if (y.length) updateChart({ y });
      } }, el("i", { class: k >= 0 ? "pal-" + (k % PALETTE) : "" }), col));
    });

    let order = chartOrder(d, c, shown.order.slice());
    let note = "";
    if (c.kind === "bar" && order.length > MAX_BARS) { note = `First ${fmtInt(MAX_BARS)} of ${fmtInt(order.length)} rows`; order = order.slice(0, MAX_BARS); }
    if (d.truncated) note = (note ? note + " · " : "") + `only the first ${fmtInt(d.limit)} rows were fetched`;
    $("rc-note").textContent = note;
    const plot = $("rc-plot");
    const height = Math.max(180, $("result-chart").clientHeight - plot.offsetTop + $("result-chart").offsetTop - 12);
    drawResult(plot, d, c, order, height);
  }
  // Rows in the order given, or by time when X is a time.
  function chartOrder(d, c, order) {
    const xi = d.columns.indexOf(c.x);
    if (xi < 0 || !TIME_TYPE.test(d.types[xi])) return order;
    return order.filter((k) => d.rows[k][xi] != null).sort((a, b) => resultTime(d.rows[a][xi]) - resultTime(d.rows[b][xi]));
  }
  // Draws rows order of the result d into plot as c says: X a column (or
  // the row number), Y one series per number column.
  function drawResult(plot, d, c, order, height) {
    const xi = d.columns.indexOf(c.x);
    const xTime = xi >= 0 && TIME_TYPE.test(d.types[xi]);
    const times = xTime ? order.map((k) => resultTime(d.rows[k][xi])) : null;
    const dateOnly = xTime && /^DATE$/i.test(d.types[xi]);
    const oneDay = times && times.length && dayStr(times[0]) === dayStr(times[times.length - 1]);
    const label = (i) => {
      if (xi < 0) return String(order[i] + 1);
      if (xTime) return dateOnly ? dayStr(times[i]) : oneDay ? hhmm(times[i]) : fmtWhen(times[i]);
      const v = d.rows[order[i]][xi];
      return v == null ? "NULL" : typeof v === "object" ? JSON.stringify(v) : String(v);
    };
    const fullLabel = (i) => xTime ? (dateOnly ? dayStr(times[i]) + " " + times[i].getUTCFullYear() : String(d.rows[order[i]][xi])) : label(i);
    const series = c.y.map((col, k) => {
      const ci = d.columns.indexOf(col);
      return { label: col, cls: "pal-" + (k % PALETTE), values: order.map((r) => { const v = d.rows[r][ci]; return v == null ? null : Number(v); }) };
    });
    let chart;
    chart = plotChart(plot, {
      n: order.length, series, kind: c.kind, label, height, fmtY: fmtAxis,
      onHover: (i, ev) => {
        chart && chart.showGuide(i);
        if (i < 0) { hideTip(); return; }
        showTip(ev, el("div", { class: "th", text: c.x ? `${c.x}: ${fullLabel(i)}` : `Row ${order[i] + 1}` }),
          ...series.map((s) => tipRow(s.cls, s.label, fmtNum(s.values[i]))));
      },
    });
    return series;
  }
  new ResizeObserver(() => { if (view === "sql") renderResultChart(); }).observe($("results"));

  // ------------------------------------------------------------- history
  function addHistory(r) {
    const h = store.get("history", []);
    h.unshift({ sql: r.sql, at: Date.now(), ok: r.ok, rows: r.ok ? r.data.rows.length : null,
      ms: r.ok ? r.data.elapsed_ms : r.ms, error: r.ok ? null : r.error.split("\n")[0].slice(0, 200) });
    store.set("history", h.slice(0, 200));
    renderHistory();
  }
  function renderHistory() {
    const box = $("history");
    box.replaceChildren();
    const h = store.get("history", []);
    if (!h.length) box.append(el("div", { class: "side-note", text: "Queries you run show up here." }));
    for (const q of h) {
      const when = fmtLocal(q.at);
      const meta = q.ok ? `${when} · ${fmtInt(q.rows)} rows · ${fmtMs(q.ms)}` : `${when} · ${q.error}`;
      box.append(el("button", { class: "item" + (q.ok ? "" : " failed"), title: q.sql, onclick: () => openSql(q.sql, "History") },
        el("div", { class: "sql", text: q.sql.replace(/\s+/g, " ") }), el("div", { class: "meta", text: meta })));
    }
  }
  $("clear-history").addEventListener("click", () => { store.set("history", []); renderHistory(); });
  $("history-note").textContent = store.state === "open" ? "The browser keeps these, your SQL tabs and your filters encrypted: they open only while local-athena runs, with your link or sign-in." :
    store.state === "memory" ? "These, your SQL tabs and your filters last until you close or reload this page: the browser can encrypt what it keeps only at an https:// address or on this computer (localhost)." : "";

  // --------------------------------------------------------------- saved
  // Saved queries are .sql files in a folder on this machine (--queries),
  // or encrypted there; the server checks every name, so this only shows
  // what it says.
  let saved = { enabled: false, queries: [] };
  let savedErr = "";
  const sentence = (m) => m.charAt(0).toUpperCase() + m.slice(1);
  const savedPath = (name) => "/api/queries/" + encodeURIComponent(name);
  async function loadSaved() {
    try {
      saved = await api("/api/queries");
    } catch (e) {
      saved = { enabled: saved.enabled, dir: saved.dir, encrypted: saved.encrypted, queries: [] };
      savedErr = sentence(e.message);
    }
    renderSaved();
  }
  function renderSaved() {
    $("saved-tab").classList.toggle("hidden", !saved.enabled);
    $("save").classList.toggle("hidden", !saved.enabled || !can("queries") || !$("save-form").classList.contains("hidden"));
    const box = $("saved");
    box.replaceChildren();
    if (savedErr) box.append(el("div", { class: "saved-error", role: "alert", text: savedErr }));
    const f = $("saved-filter").value.trim().toLowerCase();
    const qs = saved.queries.filter((q) => !f || q.name.toLowerCase().includes(f) || (q.description || "").toLowerCase().includes(f));
    for (const q of qs) {
      const when = fmtLocal(q.modified, true);
      const by = q.author ? " · by " + q.author : "";
      // A teammate changes only the queries they saved.
      const ours = mine(q.author) && can("queries");
      const item = el("div", { class: "saved-item" },
        el("button", { class: "item", title: `Open ${q.name}\nSaved ${when}${q.author ? " by " + q.author : ""}`, onclick: () => openSaved(q.name) },
          el("div", { class: "name", text: q.name }),
          el("div", { class: "meta", text: (q.description || "Saved " + when) + by })));
      if (ours) item.append(
        el("button", { class: "saved-pin" + (q.panel ? " on" : ""), text: q.panel ? "★" : "☆", "aria-pressed": q.panel ? "true" : "false",
          title: q.panel ? `Pinned to the dashboard (as a ${q.panel}). Click to unpin.` : "Pin to the dashboard: it runs there over the range and filters on show",
          "aria-label": `Pin ${q.name} to the dashboard`, onclick: () => pinSaved(q.name, q.panel ? "" : "table") }),
        el("button", { class: "saved-del", text: "×", title: `Delete ${q.name}`, "aria-label": `Delete ${q.name}`,
          onclick: () => deleteSaved(q.name) }));
      else if (q.panel) item.append(el("span", { class: "saved-pin on", text: "★", title: `Pinned to the dashboard (as a ${q.panel})` }));
      box.append(item);
    }
    const note = $("saved-note");
    note.replaceChildren();
    if (!saved.queries.length && !can("queries")) {
      note.append("Nothing saved yet.");
    } else if (!saved.queries.length) {
      note.append("Nothing saved yet. Write a query and press Save (Ctrl/⌘+S). A ", el("code", { text: "--" }),
        " comment on its first line shows here as what it is for. ☆ pins one to the dashboard.");
    } else if (!qs.length) {
      note.append("No saved query matches.");
    }
    if (saved.locked) note.append(el("div", { class: "saved-dir", text: (saved.locked === 1 ? "1 more can't be read: it is" : `${fmtInt(saved.locked)} more can't be read: they are`) +
      (saved.encrypted ? " encrypted with another key, or damaged." : " encrypted, and local-athena was started without --encrypt-cache.") }));
    if (saved.dir) note.append(el("div", { class: "saved-dir", text: (saved.encrypted ? "Kept encrypted in " : "Kept as .sql files in ") + saved.dir }));
  }
  $("saved-filter").addEventListener("input", renderSaved);
  async function openSaved(name) {
    try {
      const q = await api(savedPath(name));
      savedErr = "";
      openSql(q.sql, q.name);
      tabs[active].saved = q.name;
      saveTabs();
      renderSaved();
    } catch (e) {
      savedErr = sentence(e.message);
      loadSaved();
    }
  }
  async function deleteSaved(name) {
    if (!window.confirm(saved.dir ? `Delete the saved query "${name}"?\n\nThis removes ${saved.encrypted ? "it" : name + ".sql"} from ${saved.dir}.` : `Delete the saved query "${name}" for everyone?`)) return;
    try {
      await api(savedPath(name), undefined, undefined, "DELETE");
      savedErr = "";
      tabs.forEach((t) => { if (t.saved === name) delete t.saved; });
      saveTabs();
    } catch (e) {
      savedErr = sentence(e.message);
    }
    loadSaved();
  }

  // A name to offer: the one the tab was saved as, else the tab's title if it
  // is more than "Query 3", cut down to what a name may hold.
  function suggestName(t) {
    if (t.saved) return t.saved;
    if (/^Query \d+$/.test(t.title) || t.title === "History") return "";
    return t.title.replace(/[^A-Za-z0-9 _.-]+/g, " ").replace(/\s+/g, " ").replace(/^[^A-Za-z0-9]+/, "")
      .slice(0, 64).replace(/[ .]+$/, "");
  }
  function openSaveForm() {
    if (!saved.enabled || view !== "sql" || !can("queries")) return;
    if (!ed.value.trim()) { flash($("save"), "Nothing to save"); return; }
    $("save").classList.add("hidden");
    $("save-form").classList.remove("hidden");
    $("save-err").textContent = "";
    const n = $("save-name");
    n.value = suggestName(tabs[active]);
    n.focus();
    n.select();
  }
  function closeSaveForm() {
    $("save-form").classList.add("hidden");
    $("save").classList.remove("hidden");
    ed.focus();
  }
  $("save").addEventListener("click", openSaveForm);
  $("save-cancel").addEventListener("click", closeSaveForm);
  $("save-name").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.preventDefault(); closeSaveForm(); } });
  $("save-name").addEventListener("input", () => { $("save-err").textContent = ""; });
  $("save-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("save-name").value.trim();
    if (!name) { $("save-err").textContent = "Give it a name."; return; }
    const t = tabs[active];
    const sql = ed.value;
    const put = (replace) => api(savedPath(name), { sql, replace }, undefined, "PUT");
    try {
      let q;
      try {
        // Saving the tab's own query again replaces it without asking.
        q = await put(name === t.saved);
      } catch (err) {
        if (err.kind !== "exists") throw err;
        if (!window.confirm(`A saved query named "${name}" already exists. Replace it?`)) { $("save-name").focus(); return; }
        q = await put(true);
      }
      Object.assign(t, { sql, saved: q.name, title: q.name, fromSample: false });
      savedErr = "";
      renderTabs();
      saveTabs();
      closeSaveForm();
      flash($("save"), "Saved");
      loadSaved();
    } catch (err) {
      $("save-err").textContent = sentence(err.message);
      $("save-name").focus();
    }
  });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "s" && view === "sql") {
      e.preventDefault();
      openSaveForm();
    }
  });

  // ------------------------------------------------------------- sidebar
  document.querySelectorAll(".side-tab").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".side-tab").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".side-pane").forEach((p) => p.classList.toggle("hidden", p.id !== "pane-" + b.dataset.pane));
    if (b.dataset.pane === "saved") loadSaved();
  }));

  $("reload").addEventListener("click", async () => {
    const b = $("reload");
    b.disabled = true;
    const label = b.querySelector(".lbl");
    label.textContent = "Reloading…";
    try {
      const s = await api("/api/reload", {});
      dataGen = s.generation;
      await Promise.all([loadInfo(), loadSchema()]);
      dashStale = true;
      if (view === "dashboard") loadDashboard();
      else if (view === "map") loadMap();
      flash(b, s.files_loaded_now ? `+${fmtInt(s.files_loaded_now)} files` : "No new files");
    } catch (e) {
      alert("Reload failed:\n" + e.message);
    } finally {
      b.disabled = false;
      label.textContent = "Reload logs";
    }
  });

  // ------------------------------------------------------------- follow
  // With --follow the server imports new logs by itself. The page polls
  // /api/status (cheap: it runs no query) to see when, then catches up: the
  // figures at the top, the table list if it changed, and a dashboard whose
  // range ends at the newest log. A fixed range (from … to) is left alone.
  let dataGen = 0, pollTimer = null, polling = false, freshTimer, autoTimer = null, lastDashLoad = 0;
  // Auto-refresh: -1 off, 0 as new logs come in, else at most every so
  // many seconds. It was on or off once, and stored as true or false.
  const AUTO_EVERY = [-1, 0, 30, 60, 300, 900];
  const autoEvery = () => {
    const v = store.get("auto-refresh", 0);
    const n = v === false ? -1 : v === true ? 0 : Number(v);
    return AUTO_EVERY.includes(n) ? n : 0;
  };
  $("dash-auto").value = String(autoEvery());
  $("dash-auto").addEventListener("change", (e) => {
    store.set("auto-refresh", AUTO_EVERY.includes(Number(e.target.value)) ? Number(e.target.value) : 0);
    catchUpDashboard();
  });
  const hms = (d) => hhmm(d) + ":" + pad2(d.getUTCSeconds());
  const fmtEvery = (s) => s < 60 ? `${s} s` : s < 3600 ? `${+(s / 60).toFixed(1)} min` : `${+(s / 3600).toFixed(1)} h`;
  // showFollow updates the Live badge from a status (or info) response.
  function showFollow(st) {
    const f = st.follow;
    $("live").classList.toggle("hidden", !f);
    $("dash-auto-wrap").classList.toggle("hidden", !f);
    if (!f) return;
    const alerts = st.alerts || [], firing = alerts.filter((a) => a.firing);
    // Silenced ones still show, but don't sound: no red badge, no ⚠, no
    // desktop notification.
    const loud = firing.filter((a) => !a.silenced);
    const at = (s) => (s ? hms(parseTs(s)) + " UTC" : "–");
    const lines = [`Following ${info ? info.source : "the logs"}: checking for new logs every ${fmtEvery(f.every_seconds)}.`];
    if (f.checked_at) lines.push(f.error ? `The last check, at ${at(f.checked_at)}, failed: ${f.error}` : `Last checked at ${at(f.checked_at)}.`);
    if (f.next_at) lines.push(`Next check at ${at(f.next_at)}.`);
    if (st.changed_at) lines.push(`New logs last came in at ${at(st.changed_at)}.`);
    if (st.max_time) lines.push(`Newest log entry: ${String(st.max_time).slice(0, 19)} UTC.`);
    if (alerts.length) {
      lines.push("", firing.length ? "Alerts:" : "Alerts (none firing):");
      for (const a of [...firing, ...alerts.filter((x) => !x.firing)]) {
        const how = a.error ? `can't check: ${a.error}` : a.firing ? `FIRING since ${at(a.since)}: ${a.value || "too few to judge now"}` : a.value ? `ok: ${a.value}` : "not enough to judge";
        lines.push(`• ${a.rule} on ${a.table}: ${how}${a.detail ? ` (${a.detail})` : ""}${a.silenced ? ` [${a.silenced}]` : ""}`);
        for (const c of a.causes || []) lines.push("   " + visible(c.replace(/`/g, "")));
      }
    }
    $("live").title = lines.join("\n");
    $("live").classList.toggle("failing", !!f.error);
    $("live").classList.toggle("alerting", loud.length > 0);
    const hush = (st.silences || []).length > 0 || (st.maintenance || []).some((m) => m.active);
    $("live").classList.toggle("silenced", !loud.length && (hush || firing.length > 0));
    $("live-text").replaceChildren(...(loud.length ? [`${loud.length} alert${loud.length > 1 ? "s" : ""}`, el("span", { class: "rule", text: ": " + loud[0].rule })] :
      [firing.length ? `${firing.length} silenced` : f.error ? "Live · check failed" : hush ? "Live · silenced" : "Live"]));
    document.title = (loud.length ? `⚠ ${loud.length} · ` : "") + BASE_TITLE;
    notifyAlerts(loud);
    lastStatus = st;
    $("live").classList.toggle("has-alerts", alerts.length > 0);
    if (!$("alerts-pop").classList.contains("hidden")) renderAlertsPop();
  }
  // What is behind an alert, a line each; the values from the logs, in
  // backticks, as code.
  // The server's sentences quote names from the logs in backticks.
  const quoted = (text) => text.split("`").map((part, i) => (i % 2 ? el("code", { text: part }) : part));
  const causeLines = (causes) => (causes || []).map((c) => el("span", { class: "sub cause" }, ...quoted(c)));
  // The Alerts popover: every rule now, and the alerts so far.
  let lastStatus = null;
  // mapAlert shows what a newcountries alert is about: the map of its log, as
  // far back as the rule looks.
  function mapAlert(a) {
    const m = /\/(\d+)([mh])$/.exec(a.rule);
    $("alerts-pop").classList.add("hidden"); // it would be over the map
    $("live").setAttribute("aria-expanded", "false");
    openLink({ view: "map", layer: "", dash: { ...DASH_DEFAULT, table: a.table, last: m ? m[1] * (m[2] === "h" ? 3600 : 60) : 3600, filter: {} } });
  }
  function renderAlertsPop() {
    const st = lastStatus || {};
    const alerts = st.alerts || [], hist = st.alert_history || [];
    const when = (s) => s ? fmtWhen(parseTs(s)) : "";
    const lasted = (s) => s < 60 ? `${Math.round(s)} s` : fmtSpan(Math.round(s / 60) * 60);
    const now = $("alerts-now");
    const row = (a) => {
      const how = a.error ? `can't check: ${a.error}` : a.firing ? (a.clearing ? `clearing, ${a.value || "too few to judge"}` : `since ${when(a.since)}: ${a.value || "too few to judge now"}`) +
        (a.peak && a.peak !== a.value ? ` · worst ${a.peak}` : "") : a.value ? `ok: ${a.value}` : "not enough requests to judge";
      const li = el("li", { class: (a.firing ? "firing" : "") + (a.silenced ? " silenced" : "") }, el("span", { class: "what" }, `${a.rule} on ${a.table}`,
        el("span", { class: "sub" }, ...quoted(how + (a.detail ? ` (${a.detail})` : ""))), ...causeLines(a.causes),
        a.silenced ? el("span", { class: "sub hush", text: "🔕 " + a.silenced }) : ""));
      // While it is there, told of before or not.
      if (/^unhidden/.test(a.rule) && (a.firing || /^\d/.test(a.detail || "")) && info.hide_paths && info.hide_paths.can_add) li.append(el("button", { class: "btn ghost tiny", type: "button", text: "Hide…",
        title: "Look for it in the logs, and choose what to hide", onclick: () => openHide("") }));
      if (/^cameback/.test(a.rule) && (a.firing || /^\d/.test(a.detail || "")) && can("whois")) li.append(el("button", { class: "btn ghost tiny", type: "button", text: "Reports sent…",
        title: "What each reported address did since, to report or block it", onclick: () => openSent() }));
      if (/^blocklist/.test(a.rule) && (a.firing || /^\d/.test(a.detail || ""))) li.append(el("button", { class: "btn ghost tiny", type: "button", text: "Check the block…",
        title: "Who on the list still gets in, where, and why", onclick: () => openCheck("list") }));
      if (/^(blockedcountries|turnedaway)/.test(a.rule) && (a.firing || /^\d/.test(a.detail || ""))) li.append(el("button", { class: "btn ghost tiny", type: "button", text: "Check the rule…",
        title: a.rule.startsWith("turned") ? "Which users it may have turned away, and when" : "Which countries still get in, where, and why", onclick: () => openCheck("rule") }));
      if (/^watched/.test(a.rule) && canOpened() && (a.firing || /^\d/.test(a.detail || ""))) {
        const told = new Set([...String(a.value || "").matchAll(/\brecord (\d+), /g)].map((m) => Number(m[1]))); // one of several: the list has them all
        li.append(el("button", { class: "btn ghost tiny", type: "button", text: "Who opened it…", title: "Which users and addresses opened a watched record, and when", onclick: () => openOpened("", told.size === 1 ? [...told][0] : 0) }));
      }
      if (/\bnewcountries\b/.test(a.rule) && !noMap && (a.firing || /^\d/.test(a.detail || ""))) li.append(el("button", { class: "btn ghost tiny", type: "button", text: "Map…",
        title: "These countries on the map, over the time the rule looks at", onclick: () => mapAlert(a) }));
      if (isOwner()) li.append(silenceMenu(`Silence ${a.rule} on ${a.table}`, { rule: a.rule, table: a.table }));
      return li;
    };
    // What security turned on and has nothing to say is one row a table.
    const calm = (a) => a.security && !a.firing && !a.error && !a.silenced;
    const open = new Set([...now.querySelectorAll("details[open]")].map((d) => d.dataset.table));
    const rows = [...alerts].sort((a, b) => b.firing - a.firing).filter((a) => !calm(a)).map(row);
    for (const table of new Set(alerts.filter(calm).map((a) => a.table))) {
      const of = alerts.filter((a) => calm(a) && a.table === table);
      if (of.length === 1) { rows.push(row(of[0])); continue; }
      rows.push(el("li", {}, el("details", { class: "what", "data-table": table, ...(open.has(table) ? { open: "" } : {}) }, el("summary", { text: `security on ${table}` },
        el("span", { class: "sub", text: `ok: ${of.length} rules, none firing` })), el("ul", { class: "events-list calm" }, ...of.map(row)))));
    }
    now.replaceChildren(...rows);
    if (!alerts.length) now.append(el("li", { class: "none", text: "No rules: start with --alert." }));
    const list = $("alerts-history");
    list.replaceChildren(...hist.map((h) => el("li", { class: (h.end ? "" : "firing") + (h.silenced ? " silenced" : "") },
      el("time", { datetime: h.start, text: when(h.start) }),
      el("span", { class: "what" }, `${h.rule} on ${h.table}`, el("span", { class: "sub" }, ...quoted(
        `${h.end ? "lasted " + lasted(h.seconds) + ", to " + hhmm(parseTs(h.end)) : "firing for " + lasted(h.seconds)} · started at ${h.value}` +
        (h.peak !== h.value ? `, worst ${h.peak}` : "") + (h.flaps ? ` · cleared and came back ${h.flaps}×` : "") +
        (h.silenced ? ` · not sent: ${h.silenced}` : ""))), ...(h.end ? causeLines(h.causes) : [])))));
    if (!hist.length) list.append(el("li", { class: "none", text: "None since local-athena started." }));
    renderSilences(st, when);
    const q = info && info.alert_quiet_seconds;
    $("alerts-note").textContent = (q ? `An alert is resolved once clear for ${fmtEvery(q)}; back sooner, it is the same alert. ` : "") +
      "Each start and end is also an event on the charts. A silenced alert shows here and on the charts, but isn't sent; " +
      "one still firing when its silence ends is sent then.";
  }
  // Silences: the owner holds back an alert's notifications for a while, one
  // rule on one table or all of them; --maintenance windows do it on a clock.
  const isOwner = () => !!info && !info.me;
  const SILENCE_FOR = [[30, "30 min"], [60, "1 h"], [240, "4 h"], [1440, "1 day"], [10080, "7 days"]];
  function silenceMenu(label, what) {
    const sel = el("select", { class: "silence-sel", "aria-label": label, title: label },
      el("option", { value: "", text: "Silence…" }), ...SILENCE_FOR.map(([m, t]) => el("option", { value: String(m), text: "for " + t })));
    sel.addEventListener("change", async () => {
      const minutes = +sel.value;
      if (!minutes) return;
      sel.disabled = true;
      try {
        await api("/api/silences", { ...what, minutes });
        await refreshStatus();
      } catch (e) {
        silenceError(e);
        sel.value = "";
        sel.disabled = false;
      }
    });
    return sel;
  }
  function silenceError(e) {
    const n = $("alerts-note");
    n.textContent = "Couldn't change the silence: " + e.message;
    n.classList.add("error");
    setTimeout(() => n.classList.remove("error"), 4000);
  }
  async function refreshStatus() {
    showFollow(await api("/api/status"));
  }
  function renderSilences(st, when) {
    const sil = st.silences || [], maint = st.maintenance || [];
    const box = $("alerts-silences");
    const show = sil.length > 0 || maint.length > 0 || (isOwner() && (st.alerts || []).length > 0);
    $("alerts-silences-title").classList.toggle("hidden", !show);
    box.classList.toggle("hidden", !show);
    if (!show) return;
    const items = sil.map((x) => {
      const li = el("li", {}, el("span", { class: "what" }, `${x.rule || "Every rule"} on ${x.table || "every table"}`,
        el("span", { class: "sub", text: `until ${when(x.until)}` + (x.note ? ` · ${x.note}` : "") + (x.by ? ` · by ${x.by}` : "") })));
      if (isOwner()) {
        li.append(el("button", { type: "button", class: "btn ghost tiny", text: "End", title: "End this silence now", onclick: async (ev) => {
          ev.currentTarget.disabled = true;
          try {
            await api("/api/silences/end", { id: x.id });
            await refreshStatus();
          } catch (e) {
            silenceError(e);
          }
        } }));
      }
      return li;
    });
    for (const m of maint) {
      const how = m.active ? `on now: alerts silenced until ${when(m.end)}` : m.start ? `next ${when(m.start)} to ${when(m.end)}` : "over";
      items.push(el("li", { class: m.active ? "silenced" : "" }, el("span", { class: "what" }, `Maintenance ${m.window}`,
        el("span", { class: "sub", text: how }))));
    }
    if (!items.length) items.push(el("li", { class: "none", text: "None." }));
    box.replaceChildren(...items);
    if (isOwner() && (st.alerts || []).length > 1) {
      box.append(el("li", { class: "none" }, el("span", { class: "what" }, "Every alert"),
        silenceMenu("Silence every alert", { rule: "", table: "" })));
    }
  }
  $("live").addEventListener("click", () => {
    const pop = $("alerts-pop");
    if (!$("live").classList.contains("has-alerts")) return;
    const open = pop.classList.toggle("hidden") === false;
    $("live").setAttribute("aria-expanded", String(open));
    if (!open) return;
    renderAlertsPop();
    // On a phone the badge isn't at the edge: keep the list on the screen.
    pop.style.right = "";
    const off = 8 - pop.getBoundingClientRect().left;
    if (off > 0) pop.style.right = `${-off}px`;
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest(".live-wrap") && !$("alerts-pop").classList.contains("hidden")) {
      $("alerts-pop").classList.add("hidden");
      $("live").setAttribute("aria-expanded", "false");
    }
  });
  // Escape closes it, before the dashboard's Escape (Back) sees the key.
  window.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || $("alerts-pop").classList.contains("hidden")) return;
    e.stopPropagation();
    $("alerts-pop").classList.add("hidden");
    $("live").setAttribute("aria-expanded", "false");
    $("live").focus();
  }, true);
  // Desktop notifications, once the person asks for them (browsers allow
  // them on localhost and HTTPS only). Alerts already firing when the page
  // opened are on the badge; only new ones notify.
  const BASE_TITLE = document.title;
  let seenAlerts = null;
  function notifyAlerts(firing) {
    const keys = firing.map((a) => a.rule + "|" + a.table + "|" + a.since);
    const fresh = seenAlerts ? firing.filter((_, i) => !seenAlerts.has(keys[i])) : [];
    seenAlerts = new Set(keys);
    if (!fresh.length || !("Notification" in window) || Notification.permission !== "granted") return;
    for (const a of fresh) {
      try {
        new Notification(`local-athena: ${a.rule} on ${a.table}`, { body: [a.value, a.detail].filter(Boolean).join(" · "), tag: a.rule + "|" + a.table });
      } catch {}
    }
  }
  function showNotifyButton() {
    const can = info && info.follow && (info.alerts || []).length && "Notification" in window && window.isSecureContext && Notification.permission === "default";
    $("notify-btn").classList.toggle("hidden", !can);
  }
  $("notify-btn").addEventListener("click", async () => {
    try { await Notification.requestPermission(); } catch {}
    showNotifyButton();
  });
  function schedulePoll() {
    clearTimeout(pollTimer);
    pollTimer = null;
    // While local-athena can't be reached, the connection bar tries instead.
    if (!info || !info.follow || document.hidden || conn.down) return;
    pollTimer = setTimeout(pollStatus, Math.max(3, Math.min(10, info.follow.every_seconds / 2)) * 1000);
  }
  async function pollStatus() {
    if (polling) return;
    polling = true;
    try {
      const st = await api("/api/status");
      if (st.generation !== dataGen) await dataChanged(st.generation);
      showFollow(st); // after loadInfo, which shows less (no changed_at)
      catchUpDashboard();
      if (view === "report" && !reportReq && !reportLinked && Date.now() - reportsAt > 15e3) loadReports();
    } catch {
      // The server stopped or restarts: keep trying, quietly.
    } finally {
      polling = false;
      schedulePoll();
    }
  }
  // A hidden tab doesn't poll; it catches up when it is shown again.
  document.addEventListener("visibilitychange", () => { if (!document.hidden) pollStatus(); });
  async function dataChanged(gen) {
    const tablesOf = () => (info && info.stats.tables || []).map((t) => t.table).join();
    const before = tablesOf();
    dataGen = gen;
    await loadInfo();
    if (tablesOf() !== before) await loadSchema();
    dashStale = true;
    traceStale = true;
    digestStale = true;
    $("live").classList.add("fresh");
    clearTimeout(freshTimer);
    freshTimer = setTimeout(() => $("live").classList.remove("fresh"), 2500);
  }
  // A range that moves with the newest log: Last 15m … All, or the default.
  const followsNewest = () => dash.last !== 0 || !dash.from;
  // Not while the pointer is reading a chart, a selection is being dragged
  // or a menu or the time picker is open: the next poll tries again.
  const dashBusy = () => !$("dash-tip").classList.contains("hidden") || ["report-menu", "more-menu", "time-pop"].some((id) => !$(id).classList.contains("hidden")) ||
    !!document.querySelector("#dash-charts .selection:not(.hidden)");
  function catchUpDashboard() {
    clearTimeout(autoTimer);
    autoTimer = null;
    const every = autoEvery(), onMap = view === "map";
    if (!(onMap ? mapGen !== dataGen : dashStale && view === "dashboard") || every < 0 || !followsNewest() || (onMap ? mapCtrl : dashCtrl) || dashBusy()) return;
    // At most every so often: wait out the rest of the time since the last
    // load, then look again.
    const wait = every * 1000 - (Date.now() - (onMap ? lastMapLoad : lastDashLoad));
    if (every > 0 && wait > 0) {
      autoTimer = setTimeout(catchUpDashboard, wait + 50);
      return;
    }
    if (onMap) loadMap(true); else loadDashboard(true);
  }

  // ----------------------------------------------------------- dashboard
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const pad2 = (n) => String(n).padStart(2, "0");
  // Times from the server are UTC: RFC 3339, or "YYYY-MM-DD HH:MM:SS".
  const parseTs = (s) => new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : s.replace(" ", "T") + "Z");
  const hhmm = (d) => pad2(d.getUTCHours()) + ":" + pad2(d.getUTCMinutes());
  const dayStr = (d) => MONTHS[d.getUTCMonth()] + " " + d.getUTCDate();
  const fmtWhen = (d, withDate = true) => (withDate ? dayStr(d) + " " : "") + hhmm(d);
  const fmtSpan = (s) => s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${+(s / 3600).toFixed(1)} h` :
    s === 86400 ? "1 day" : `${+(s / 86400).toFixed(1)} days`;
  const fmtBucketShort = (s) => s < 3600 ? `${s / 60} min` : s < 86400 ? `${s / 3600} h` : "day";
  const fmtBucket = (s) => s < 3600 ? `${s / 60}-minute` : s < 86400 ? `${s / 3600}-hour` : "1-day";
  const fmtSec = (v) => v == null ? "–" : v < 1 ? `${Math.round(v * 1000)} ms` : `${v.toFixed(2)} s`;
  const fmtPct = (v) => v == null ? "–" : v === 0 ? "0%" : v < 0.01 ? "<0.01%" : v < 10 ? `${v.toFixed(2)}%` : `${v.toFixed(1)}%`;
  const fmtBytes = (b) => { if (b == null) return "–"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; b = Number(b); while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return `${b < 10 && i ? b.toFixed(1) : Math.round(b)} ${u[i]}`; };
  const fmtCompact = (n) => n >= 1e6 ? `${+(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${+(n / 1e3).toFixed(1)}k` : fmtInt(n);
  const toLocalInput = (d) => d.toISOString().slice(0, 16);

  // Rows of a result as objects keyed by column name.
  const rowsOf = (res) => res.rows.map((r) => Object.fromEntries(res.columns.map((c, i) => [c, r[i]])));
  const num = (v) => (v == null ? null : Number(v));

  // The dashboard's words for the table on show (a load balancer, a bucket, ...).
  const DEFAULT_LABELS = { group: "Load balancer", group_all: "All load balancers", target: "Target", targets: "Targets",
    targets_hint: "", own_5xx: "", latency: "target time", latency_chart: "Target response time" };
  const L = () => (onShow() && onShow().labels) || DEFAULT_LABELS;
  const FILTER_LABELS = { path: "Path", client_ip: "Client", user_agent: "User agent", ua_kind: "Kind of client", status: "Status", country: "Country", asn: "Network", listed: "Listed as", tls: "TLS", source: "Source", latency: "Response time",
    action: "Action", rule: "Rule", label: "Label", host: "Host", dest: "Destination", port: "Port", protocol: "Protocol", interface: "Interface",
    domain: "Domain", rcode: "Response code", qtype: "Record type", listener: "Listener",
    service: "Service", event: "Call", actor: "Who", region: "Region", error: "Error",
    level: "Level", function: "Function", stream: "Log stream", pattern: "Message", request: "Request ID",
    target_group: "Target group", node: "Load balancer node", attachment: "Attachment", vpc: "VPC", tag: "Tag", next_hop: "Next hop", cluster: "Cluster", namespace: "Namespace", pod: "Pod", fingerprint: "TLS fingerprint", resource: "Resource", kind: "Kind", product: "Product" };
  // The sources' short names, as the source filter takes them.
  const sourceNames = () => (info && Array.isArray(info.sources) ? info.sources.map((x) => String(x.name)) : []);
  // What a board calls a filter others use for something else.
  const BOARD_FILTER_LABELS = { vpc: { label: "Pod label" }, "alb-conn": { actor: "Client certificate", port: "Listener port" }, "alb-health": { error: "Reason" }, tgw: { error: "Reason" },
    guardduty: { event: "Finding type", service: "Resource type", level: "Severity", action: "Activity" },
    securityhub: { event: "Finding type", service: "Resource type", level: "Severity", kind: "Kind of finding" } };
  const filterLabel = (k) => k === "group" ? L().group : k === "target" ? L().target : (onShow() && BOARD_FILTER_LABELS[onShow().kind] || {})[k] || FILTER_LABELS[k] || k;
  // A filter's value for people: a response-time range reads as times.
  const filterValue = (k, v) => {
    if (k === "listed") return LISTED_NAMES[String(v).toLowerCase()] || v;
    if (k !== "latency") return v;
    const [a, b] = String(v).split("-"), lo = parseFloat(a), hi = parseFloat(b);
    if (a && b) return `${fmtEdge(lo)} – ${fmtEdge(hi)}`;
    return a ? `${fmtEdge(lo)} and slower` : b ? `under ${fmtEdge(hi)}` : v;
  };
  // deploy: a moment to compare before and after (an ISO time, or ""),
  // over dwin minutes either side (0 for the default).
  // xfrom, xto: the stretch Explain is open for.
  // side: side by side, a second line on the charts: "compare" (the period
  // compared with), "group:<name>" (another load balancer…), or "".
  // showKnown: the suspicious clients panel shows the known-good clients,
  // marked (see allowNote). For this page only: a reload hides them again.
  let showKnown = false;
  const DASH_DEFAULT = { table: "", last: 0, from: "", to: "", filter: {}, compare: "", side: "", deploy: "", dwin: 0, xfrom: "", xto: "" };
  const CMP_WINDOWS = [15, 30, 60, 120, 360, 1440];
  const cleanDeploy = (v) => LINK_TIME.test(v) && linkTime(v) ? new Date(v).toISOString() : "";
  // 0 is the usual half hour; a link or the terminal may give another.
  const cleanDwin = (v) => { const n = Number(v); return Number.isInteger(n) && n >= 5 && n <= 1440 && n !== 30 ? n : 0; };
  // A stretch to explain: two times, the first before the second; or none.
  const cleanStretch = (a, b) => {
    const f = cleanDeploy(String(a || "")), t = cleanDeploy(String(b || ""));
    return f && t && new Date(f) < new Date(t) ? [f, t] : ["", ""];
  };
  // compare: "" (the period just before), "day", "week", or an ISO time.
  const COMPARE_NAMED = ["day", "week"];
  const cleanCompare = (v) => COMPARE_NAMED.includes(v) ? v : LINK_TIME.test(v) && linkTime(v) ? new Date(v).toISOString() : "";
  // side: "compare", or "group:" and a name of plain text.
  const cleanSide = (v) => v === "compare" || /^group:[^\p{Cc}]{1,1000}$/u.test(v) ? v : "";

  const LISTED_NAMES = { tor: "a Tor exit", "known-bad": "on a known-bad list", none: "on no list" };

  // The address bar carries the view, so a reload, a bookmark or a link
  // pasted to someone else opens the same dashboard:
  //   #dashboard&table=alb_logs&from=2026-12-02T14:00Z&to=2026-12-02T15:00Z&status=5xx
  // (with SEALED only the start of it: see links.)
  // Links come from other people, so only known keys are read, and each
  // value is checked; the server checks them again and quotes them in SQL.
  const LINK_FILTERS = ["group", "path", "target", "client_ip", "user_agent", "ua_kind", "status", "country", "asn", "listed", "tls", "source", "latency",
    "action", "rule", "label", "host", "dest", "port", "protocol", "interface", "domain", "rcode", "qtype", "listener",
    "service", "event", "actor", "region", "error", "level", "function", "stream", "pattern", "request", "target_group", "node", "attachment", "vpc", "tag", "next_hop", "cluster", "namespace", "pod", "fingerprint", "resource", "kind", "product"];
  const LINK_MAX = 2000; // characters in one value
  const LINK_TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d{1,9})?)?Z$/;
  const linkEnc = (v) => encodeURIComponent(v).replace(/%(2F|3A|40|2C|7B|7D|3D|3B)/gi, (m) => decodeURIComponent(m));
  const linkTime = (s) => {
    const d = new Date(s);
    return isNaN(d) ? "" : d.toISOString().replace(/(:00)?\.000Z$/, "Z");
  };
  // marks: events to show on the charts, [{time: Date, label}], as
  // mark=<time>~<label> (at most LINK_MARKS of them).
  // layer: a link to the map, by what it shows ("" for the log's first).
  function dashLink(s, marks = [], layer = null) {
    const parts = [layer == null ? "dashboard" : "map"];
    if (s.table) parts.push("table=" + linkEnc(s.table));
    if (s.last) parts.push("last=" + s.last);
    else if (s.from && s.to) parts.push("from=" + linkTime(s.from), "to=" + linkTime(s.to));
    for (const k of LINK_FILTERS) if (s.filter[k]) parts.push(k + "=" + linkEnc(s.filter[k]));
    if (s.compare) parts.push("compare=" + (COMPARE_NAMED.includes(s.compare) ? s.compare : linkTime(s.compare)));
    if (s.side) parts.push("side=" + linkEnc(s.side));
    if (s.deploy) parts.push("deploy=" + linkTime(s.deploy), ...(s.dwin ? ["dwin=" + s.dwin] : []));
    if (s.xfrom && s.xto) parts.push("xfrom=" + linkTime(s.xfrom), "xto=" + linkTime(s.xto));
    if (layer) parts.push("layer=" + layer);
    for (const m of marks.slice(-LINK_MARKS)) parts.push("mark=" + linkEnc(linkTime(m.time) + "~" + m.label));
    return "#" + parts.join("&");
  }
  const LINK_MARKS = 20;
  // What the map shows, by the engine's name for it.
  const cleanLayer = (v) => typeof v === "string" && /^[a-z0-9_]{1,24}$/.test(v) ? v : "";
  // An event's label as one line of plain text, as the server keeps them:
  // no control or bidi characters, at most 200 characters.
  const cleanLabel = (s) => String(s).replace(/[\p{Cc}\p{Zl}\p{Zp}\u200e\u200f\u202a-\u202e\u2066-\u2069\s]+/gu, " ").trim();
  function readMarks(p) {
    const out = [];
    for (const v of p.getAll("mark").slice(0, LINK_MARKS)) {
      const i = v.indexOf("~");
      if (i < 0 || v.length > 400) continue;
      const time = v.slice(0, i), label = cleanLabel(v.slice(i + 1));
      if (!LINK_TIME.test(time) || !linkTime(time) || !label || [...label].length > 200) continue;
      out.push({ time: new Date(time), label, link: true });
    }
    return out;
  }
  // readLink returns { view, dash } for a link's hash, or null if it is not one.
  function readLink(hash) {
    const h = String(hash || "").replace(/^#/, "");
    if (h === "sql") return { view: "sql" };
    let p;
    try { p = new URLSearchParams(h); } catch { return null; }
    const get = (k) => { const v = p.get(k); return v != null && v.length <= LINK_MAX ? v : ""; };
    if (p.has("trace")) return { view: "trace", trace: cleanTrace({ table: get("table"), id: get("id"), time: get("time"), client: get("client") }) };
    if (p.has("client")) return { view: "client", client: cleanClient(get("ip")) };
    if (p.has("user")) return { view: "client", client: cleanUser(get("name")) };
    if (p.has("digest")) return { view: "digest", digest: cleanDigest({ day: get("day"), table: get("table"), tz: cleanZone(get("tz")) || (get("day") ? "UTC" : "") }) };
    if (p.has("report")) return { view: "report", report: cleanReport(get("report")) };
    if (p.has("reports")) return { view: "report", report: "", list: true };
    if (!p.has("dashboard") && !p.has("map")) return null;
    const s = { ...DASH_DEFAULT, filter: {} };
    s.table = get("table");
    const last = get("last");
    if (/^(-1|[1-9]\d{0,8})$/.test(last)) s.last = +last;
    else {
      const from = get("from"), to = get("to");
      if (LINK_TIME.test(from) && LINK_TIME.test(to) && linkTime(from) && linkTime(to) && new Date(from) < new Date(to)) {
        s.from = new Date(from).toISOString();
        s.to = new Date(to).toISOString();
      }
    }
    for (const k of LINK_FILTERS) { const v = get(k); if (v) s.filter[k] = v; }
    s.compare = cleanCompare(get("compare"));
    s.side = cleanSide(get("side"));
    s.deploy = cleanDeploy(get("deploy"));
    s.dwin = s.deploy ? cleanDwin(get("dwin")) : 0;
    [s.xfrom, s.xto] = cleanStretch(get("xfrom"), get("xto"));
    return p.has("map") ? { view: "map", dash: s, layer: cleanLayer(get("layer")) } : { view: "dashboard", dash: s, marks: readMarks(p) };
  }

  // A request to trace: { table, id, time, client }. Links and stored state
  // are untrusted, so only strings of sane length and a well-formed time
  // pass; the server checks them again and quotes them in SQL.
  const TRACE_TIME = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d{1,9})?Z?$/;
  function cleanTrace(o) {
    if (!o || typeof o !== "object") return null;
    const str = (v, max) => (typeof v === "string" && v.length <= max ? v.trim() : "");
    const t = { table: str(o.table, 128), id: str(o.id, 1024), time: str(o.time, 40), client: str(o.client, 256) };
    if (!TRACE_TIME.test(t.time)) t.time = "";
    return (t.id && t.id !== "-") || (t.time && t.client) ? t : null;
  }
  // An address for the client page, as typed or from a link: the server
  // reads it again. A redacted link's label (client-…, ip-…) passes too.
  const cleanClient = (v) => typeof v === "string" && v.trim().length <= 64 && /^[0-9A-Za-z.:[\]%-]+$/.test(v.trim()) ? v.trim() : "";
  const clientLink = (c) => isUser(c) ? "#user&name=" + linkEnc(userOf(c)) : "#client" + (c ? "&ip=" + linkEnc(c) : "");
  // A user of an application has the client page too: as user:NAME where an
  // address is an address. The name is as typed, or a redacted link's label.
  const isUser = (c) => typeof c === "string" && c.startsWith("user:"), userOf = (c) => c.slice(5);
  const cleanUser = (v) => typeof v === "string" && v.trim() && v.trim().length <= 256 && !/[\u0000-\u001f\u007f-\u009f]/.test(v) ? "user:" + v.trim() : "";
  const cleanWho = (v) => isUser(v) ? cleanUser(userOf(v)) : cleanClient(v);
  // Whoever is looked up stays in the browser's storage, but not a name.
  const keepWho = (c) => store.set("client", isUser(c) ? "" : c);
  // The time zone a day is in: the browser's own, or any that a browser
  // knows by the name; "" for one it doesn't.
  function cleanZone(z) {
    if (typeof z !== "string" || z.length > 64 || !/^[A-Za-z][\w+-]*(\/[\w+-]+){0,2}$/.test(z)) return "";
    try { new Intl.DateTimeFormat("en", { timeZone: z }); } catch { return ""; }
    return /^(Etc\/)?(UTC|UCT|GMT|Greenwich|Universal|Zulu|GMT[+-]?0)$/i.test(z) ? "UTC" : z;
  }
  const ownZone = () => {
    try { return cleanZone(Intl.DateTimeFormat().resolvedOptions().timeZone) || "UTC"; } catch { return "UTC"; }
  };
  // A digest to show: { day, table, tz }, "" for the last 24 hours of the
  // logs and for all of them.
  function cleanDigest(o) {
    const day = o && typeof o.day === "string" && /^\d{4}-\d\d-\d\d$/.test(o.day) && !isNaN(Date.parse(o.day)) ? o.day : "";
    return { day, table: o && typeof o.table === "string" && /^\w{1,128}$/.test(o.table) ? o.table : "", tz: (o && cleanZone(o.tz)) || ownZone() };
  }
  // A link's day is the same one for everybody: it names the time zone, or is UTC's.
  const digestLink = (d) => "#digest" + (d.day ? "&day=" + d.day : "") + (d.tz !== (d.day ? "UTC" : ownZone()) ? "&tz=" + linkEnc(d.tz) : "") + (d.table ? "&table=" + linkEnc(d.table) : "");
  // A kept report's name, as the messages of alerts link to it.
  const cleanReport = (v) => typeof v === "string" && /^incident-[A-Za-z0-9][A-Za-z0-9._-]{0,220}\.(html|md)$/.test(v) ? v : "";
  function traceLink(t) {
    const parts = ["trace"];
    if (t) for (const k of ["table", "id", "time", "client"]) if (t[k]) parts.push(k + "=" + linkEnc(k === "time" ? t[k].replace(" ", "T") : t[k]));
    return "#" + parts.join("&");
  }
  // With SEALED the bar has only the view, #dashboard say, as browsers write
  // down each address in their history. The whole link is among links, by a
  // name that the browser's own entry (history.state) has, so that Back and
  // a reload find it; and those are kept as the rest is, encrypted, for this
  // tab of the browser.
  const links = new Map(SEALED ? Object.entries(store.get("links", {})) : []);
  const here = () => (SEALED && history.state && typeof history.state.at === "string" ? history.state.at : "");
  const LINKS_KEPT = 200;
  // showLink puts h in the address bar: as a new entry of the browser's
  // history, which gets state, or else in place of the one there.
  const linkKey = () => "v" + Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
  function showLink(h, state) {
    if (!SEALED) {
      if (state) history.pushState(state, "", h);
      else if (location.hash !== h) history.replaceState(history.state, "", h);
      return;
    }
    if (store.state === "locked") return; // it is all there is of the link
    const m = /^#([a-z]+)/.exec(h), bare = "#" + (m[1] === "report" ? "reports" : m[1]);
    let at = state ? "" : here();
    if (at && links.get(at) === h && location.hash === bare) return;
    at = at || linkKey();
    links.delete(at);
    links.set(at, h);
    while (links.size > LINKS_KEPT) links.delete(links.keys().next().value);
    store.set("links", Object.fromEntries(links));
    if (state) history.pushState({ ...state, at }, "", bare);
    else history.replaceState({ ...history.state, at }, "", bare);
  }
  // go opens a link of the page's own, as clicking it does.
  function go(h) {
    if (!SEALED) { location.hash = h; return; }
    showLink(h, {});
    openLink(readLink(h));
  }

  const startHash = here() ? links.get(here()) || "" : location.hash;
  const startLink = readLink(startHash);
  if (SEALED && startLink) showLink(startHash);
  let traceReq = startLink && startLink.view === "trace" ? startLink.trace : cleanTrace(store.get("trace", null));
  let clientReq = startLink && startLink.view === "client" ? startLink.client : cleanClient(store.get("client", ""));
  let digestReq = startLink && startLink.view === "digest" ? startLink.digest : cleanDigest(store.get("digest", null));
  // The report on show, "" for the list of them. It is kept for as long as
  // signing in may take, which loads the page again without the link; a
  // later visit starts elsewhere.
  let reportReq = (() => {
    if (startLink) return startLink.view === "report" ? startLink.report : "";
    const r = store.get("report", null);
    return r && Date.now() - r.at < 15 * 60e3 && r.at <= Date.now() ? cleanReport(r.name) : "";
  })();
  let reportLinked = !!startLink && startLink.view === "report" && !startLink.list; // a link asked for one, whole or not
  const keepReport = () => store.set("report", reportReq ? { name: reportReq, at: Date.now() } : null);
  const reportOver = !startLink && !reportReq && store.get("report", null) !== null;
  if (reportLinked || startLink && startLink.list) keepReport();

  let dash = startLink && startLink.dash ? startLink.dash : Object.assign({}, DASH_DEFAULT, store.get("dash", {}));
  if (!dash.filter || typeof dash.filter !== "object") dash.filter = {};
  dash.compare = cleanCompare(String(dash.compare || ""));
  dash.deploy = cleanDeploy(String(dash.deploy || ""));
  dash.dwin = dash.deploy ? cleanDwin(dash.dwin) : 0;
  [dash.xfrom, dash.xto] = cleanStretch(dash.xfrom, dash.xto);
  if (dash.filter.elb) { dash.filter.group = dash.filter.elb; delete dash.filter.elb; } // saved by older versions
  if (startLink && startLink.dash) store.set("dash", dash);
  // Events that came in a link and are not saved here: shown on the charts
  // (greyed) and kept in the address bar until saved.
  let linkMarks = startLink && startLink.marks ? startLink.marks : [];
  let noDashboard = false, noMap = false;
  let dashHistory = [];
  let dashData = null;
  // The map has the dashboard's range and filters, and its own answer.
  // mapKeys are what that was asked with, as it was and as it came out;
  // mapPeople is whose addresses it lists, and by what.
  let mapLayer = startLink && startLink.view === "map" ? startLink.layer : cleanLayer(store.get("mapLayer", ""));
  let mapData = null, mapKeys = [], mapPeople = "", mapCtrl = null, mapGen = -1, lastMapLoad = 0;
  const onShow = () => (view === "map" ? mapData : dashData);
  let dashCtrl = null;
  let dashStale = true;
  let hoverI = -1;

  const saveDash = () => { store.set("dash", dash); writeLink(); };
  // writeLink puts the current view in the address bar, without adding to
  // the browser's history (Back in the dashboard steps through that).
  const viewLink = () => view === "sql" ? "#sql" : view === "trace" ? traceLink(traceReq) : view === "client" ? clientLink(clientReq) : view === "digest" ? digestLink(digestReq) :
    view === "report" ? (reportReq || reportLinked ? "#report=" + reportReq : "#reports") : view === "map" ? dashLink(dash, [], mapLayer) : dashLink(dash, linkMarks);
  const writeLink = () => showLink(viewLink());
  // A link pasted into the address bar of an open page.
  window.addEventListener("hashchange", (e) => {
    if (here()) return; // one of the page's own: below
    // As the event has it: the page may have written its own since.
    const link = readLink(new URL(e.newURL).hash);
    if (!link) return writeLink();
    openLink(link);
  });
  // Back and Forward, where the bar doesn't say all.
  window.addEventListener("popstate", () => {
    if (!here()) return syncPeek(); // hashchange does the rest
    const link = readLink(links.get(here()));
    if (link) return openLink(link);
    setView((readLink(location.hash) || { view }).view, true);
    syncPeek();
  });
  function openLink(link) {
    if (link.marks && JSON.stringify(link.marks) !== JSON.stringify(linkMarks)) {
      linkMarks = link.marks;
      if (dashData && view === "dashboard") { renderCharts(); renderEvents(); }
    }
    if (link.view === "map" && link.layer !== mapLayer) { mapLayer = link.layer; store.set("mapLayer", mapLayer); }
    if (link.dash && JSON.stringify(link.dash) !== JSON.stringify(dash) && !noDashboard) setDash(link.dash, link.view);
    if (link.view === "trace" && JSON.stringify(link.trace) !== JSON.stringify(traceReq)) {
      traceReq = link.trace;
      if (traceReq) store.set("trace", traceReq);
      traceStale = true;
    }
    if (link.view === "client" && link.client !== clientReq) {
      clientReq = link.client;
      if (clientReq) keepWho(clientReq);
      clientStale = true;
    }
    if (link.view === "digest" && digestLink(link.digest) !== digestLink(digestReq)) {
      digestReq = link.digest;
      store.set("digest", digestReq);
      digestStale = true;
    }
    if (link.view === "report" && (link.report !== reportReq || !reportReq)) {
      reportReq = link.report;
      reportLinked = !link.list;
      reportStale = true;
      keepReport();
    }
    setView(link.view, true);
    syncPeek();
  }
  // Copy link: the exact time range on show, so the link shows the same
  // minutes later on and to someone with more recent logs.
  $("dash-link").addEventListener("click", async () => {
    const onMap = view === "map", d = (onMap ? mapCtrl : dashCtrl) ? null : onShow();
    const s = d ? { ...(onMap ? mapDash() : dash), table: d.table, last: 0, from: parseTs(d.from).toISOString(), to: parseTs(d.to).toISOString() } : dash;
    const marks = onMap ? [] : d ? currentMarks().filter((m) => !m.detected) : linkMarks, layer = onMap ? mapLayer : null;
    let url;
    try {
      url = location.origin + location.pathname + (redactOn ? await redactedLink(s, marks, layer) : dashLink(s, marks, layer));
    } catch (err) {
      return flash($("dash-link"), "Not redacted: not copied");
    }
    try {
      await navigator.clipboard.writeText(url);
      flash($("dash-link"), "Link copied");
    } catch {
      // No clipboard (a plain-HTTP address other than localhost): show the
      // link selected, to copy by hand.
      window.prompt("Copy this link:", url);
    }
  });

  // -------------------------------------------------------------- events
  // Moments marked on the charts: from --events files, added here (saved by
  // the server, for this source), or brought by a link (greyed, until saved).
  // currentMarks lists those in the range on show, in time order.
  function currentMarks() {
    if (!dashData) return [];
    const from = parseTs(dashData.from), to = parseTs(dashData.to);
    const saved = (dashData.events || []).map((e) => ({ time: parseTs(e.time), label: e.label, id: e.id, source: e.source,
      note: e.note || "", author: e.author || "", edited: e.edited || "" }));
    const key = (m) => m.time.getTime() + "~" + m.label;
    const have = new Set(saved.map(key));
    const fromLink = linkMarks.filter((m) => m.time >= from && m.time < to && !have.has(key(m)));
    // Target changes read from the logs: worked out again wherever the
    // dashboard opens, so links and saved events leave them out.
    const detected = showDeploys ? (dashData.deploys || []).map((d) => ({ time: parseTs(d.time), label: d.label, detected: true, detail: deployDetail(d), deploy: d })) : [];
    // Calls in CloudTrail that changed something (--cloudtrail-marks).
    const changes = showChanges ? (dashData.changes || []).map((c) => ({ time: parseTs(c.time), label: c.label, detected: true, cloudtrail: true, detail: changeDetail(c), change: c })) : [];
    // Targets that failed their health checks, from the health check logs.
    const health = showHealth ? (dashData.health || []).map((h) => ({ time: parseTs(h.time), label: healthLabel(h), detected: true, detail: healthDetail(h), health: h })) : [];
    return [...saved, ...fromLink, ...detected, ...changes, ...health].sort((a, b) => a.time - b.time);
  }
  let showDeploys = store.get("deploys", true) !== false;
  let showChanges = store.get("changes", true) !== false;
  let showHealth = store.get("health", true) !== false;
  const healthLabel = (h) => `${h.target} failed health checks`;
  function healthDetail(h) {
    const secs = (parseTs(h.until) - parseTs(h.time)) / 1000;
    return [h.reason, h.target_group, `${fmtInt(h.failed)} checks${secs >= 60 ? " over " + fmtSpan(secs) : ""}${h.nodes === 1 ? ", from one load balancer node" : ""}`, h.state].filter(Boolean).join(" · ");
  }
  // openChecks shows an outage's target on the health check board.
  const openChecks = (h) => setDash({ ...DASH_DEFAULT, table: h.table, from: dashData.from, to: dashData.to, filter: { target: h.target } });
  // How a mark is drawn: found in the logs, a CloudTrail change, failed
  // health checks, or from a link.
  const markClass = (m) => m.cloudtrail ? " detected infra" : m.health ? " detected health" : m.detected ? " detected" : m.link ? " link" : "";
  const markSource = (m) => m.cloudtrail ? "CloudTrail" : m.health ? "health checks" : "from the logs";
  const changeDetail = (c) => [c.actor && "by " + c.actor, c.target, c.region, c.account && (/^account-/.test(c.account) ? c.account : "account " + c.account)].filter(Boolean).join(" · ");
  function deployDetail(d) {
    const list = (names, n) => names.join(", ") + (n > names.length ? ` and ${n - names.length} more` : "");
    return [d.n_added ? `${L().target}s in: ${list(d.added, d.n_added)}` : "", d.n_removed ? `out: ${list(d.removed, d.n_removed)}` : ""]
      .filter(Boolean).join("; ");
  }
  $("ev-deploys").addEventListener("change", (e) => {
    showDeploys = e.target.checked;
    store.set("deploys", showDeploys);
    renderEvents();
    renderCharts();
  });
  $("ev-changes").addEventListener("change", (e) => {
    showChanges = e.target.checked;
    store.set("changes", showChanges);
    renderEvents();
    renderCharts();
  });
  $("ev-health").addEventListener("change", (e) => {
    showHealth = e.target.checked;
    store.set("health", showHealth);
    renderEvents();
    renderCharts();
  });
  const evBtn = $("dash-events"), evPop = $("events-pop");
  // evEditing is the id of the event the form is changing, or null.
  let evEditing = null;
  const evEditable = () => !!(info && info.events && info.events.editable) && can("notes");
  function renderEvents() {
    const marks = currentMarks();
    evBtn.querySelector(".lbl").textContent = marks.length ? `Events (${marks.length})` : "Events";
    const list = $("events-list");
    list.replaceChildren();
    if (!marks.length) list.append(el("li", { class: "none", text: "None yet." }));
    for (const m of marks) {
      const what = el("span", { class: "what" }, m.label);
      if (m.note) {
        const n = el("span", { class: "note", text: m.note, title: "Click to show it all" });
        n.addEventListener("click", () => n.classList.toggle("open"));
        what.append(n);
      }
      const meta = [m.author && "by " + m.author, m.edited && "edited " + fmtWhen(parseTs(m.edited))].filter(Boolean).join(" · ");
      if (meta) what.append(el("span", { class: "sub", text: meta }));
      const li = el("li", { class: m.id && m.id === evEditing ? "editing" : "" }, el("time", { datetime: m.time.toISOString(), text: fmtWhen(m.time) }), what);
      if (dashData) li.append(el("button", { type: "button", class: "cmp-open", text: "Before/after",
        title: `Compare the ${BOARD_SERIES[dashData.kind] ? BOARD_SERIES[dashData.kind].stackTitle.toLowerCase() : "requests"} before and after this`, onclick: () => { closeEvents(false); openCompare(m.time, m.label); } }));
      if (m.detected) {
        li.classList.add("detected");
        if (m.cloudtrail) li.classList.add("infra");
        if (m.health) {
          li.classList.add("health");
          what.append(el("span", { class: "sub", text: m.detail }));
          li.append(el("button", { type: "button", text: "Checks", title: "Open this target's health checks in this range",
            onclick: () => { closeEvents(false); openChecks(m.health); } }));
        } else li.append(el("span", { class: "src", text: markSource(m), title: m.detail }));
      } else if (m.link) {
        li.append(el("span", { class: "src", text: "from the link" }));
        if (evEditable()) li.append(el("button", { type: "button", text: "Save", title: "Keep this event here",
          onclick: () => saveEvent(m.time, m.label, m).catch((e) => evNote(e.message)) }));
      } else if (m.source) li.append(el("span", { class: "src", text: m.source, title: "From --events " + m.source }));
      else if (m.id && evEditable() && mine(m.author)) li.append(
        el("button", { type: "button", class: "edit", text: m.note ? "Edit" : "Add note", "aria-label": "Edit event: " + m.label,
          title: "Change this event's time, label or note", onclick: () => startEdit(m) }),
        el("button", { type: "button", class: "x", text: "×", "aria-label": "Delete event: " + m.label,
          title: "Delete this event", onclick: () => deleteEvent(m) }));
      list.append(li);
    }
    $("ev-deploys-wrap").classList.toggle("hidden", !dashData || dashData.deploys == null);
    $("ev-deploys").checked = showDeploys;
    $("ev-changes-wrap").classList.toggle("hidden", !dashData || dashData.changes == null);
    $("ev-changes").checked = showChanges;
    $("ev-health-wrap").classList.toggle("hidden", !dashData || dashData.health == null);
    $("ev-health").checked = showHealth;
    const ev = (info && info.events) || {};
    $("events-form").classList.toggle("hidden", !evEditable());
    const note = $("events-note");
    note.classList.toggle("error", !!ev.error);
    note.textContent = ev.error ? ev.error : ev.files && ev.files.length ? `Also read from ${ev.files.join(", ")}.` : "";
  }
  function openEvents(at) {
    if (!dashData) return;
    renderEvents();
    const when = at || parseTs(dashData.to);
    $("ev-time").value = toLocalInput(new Date(Math.floor(when.getTime() / 60000) * 60000));
    evPop.classList.remove("hidden");
    evBtn.setAttribute("aria-expanded", "true");
    (evEditable() ? $("ev-label") : evPop.querySelector("button") || $("more-btn")).focus();
  }
  function startEdit(m) {
    evEditing = m.id;
    $("ev-time").value = toLocalInput(m.time);
    $("ev-label").value = m.label;
    $("ev-note").value = m.note || "";
    $("ev-submit").textContent = "Save changes";
    $("ev-cancel").classList.remove("hidden");
    evNote("", false);
    renderEvents();
    $("ev-note").focus();
  }
  function stopEdit() {
    if (evEditing == null) return;
    evEditing = null;
    $("ev-label").value = $("ev-note").value = "";
    $("ev-submit").textContent = "Add event";
    $("ev-cancel").classList.add("hidden");
    renderEvents();
  }
  $("ev-cancel").addEventListener("click", () => { stopEdit(); $("ev-label").focus(); });
  function closeEvents(focusButton) {
    if (evPop.classList.contains("hidden")) return;
    stopEdit();
    evPop.classList.add("hidden");
    evBtn.setAttribute("aria-expanded", "false");
    if (focusButton) $("more-btn").focus();
  }
  evBtn.addEventListener("click", () => (evPop.classList.contains("hidden") ? openEvents() : closeEvents(false)));
  evPop.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeEvents(true); }
  });
  document.addEventListener("pointerdown", (e) => {
    // A Shift+click on a chart opens it; any other click outside closes it.
    if (!e.target.closest(".events-wrap") && !(e.shiftKey && e.target.closest(".chart-svg"))) closeEvents(false);
  });
  const evNote = (text, error = true) => { $("events-note").classList.toggle("error", error); $("events-note").textContent = text; };
  async function saveEvent(time, label, fromLink, note = "") {
    const ev = await api("/api/events", { action: "add", time: time.toISOString(), label, note });
    if (fromLink) {
      linkMarks = linkMarks.filter((m) => m !== fromLink);
      writeLink();
    }
    if (dashData) {
      const from = parseTs(dashData.from), to = parseTs(dashData.to), t = parseTs(ev.time);
      if (t >= from && t < to) dashData.events = [...(dashData.events || []), ev];
    }
    renderCharts();
    renderEvents();
    return ev;
  }
  async function deleteEvent(m) {
    try {
      await api("/api/events", { action: "delete", id: m.id });
    } catch (e) {
      if (e.kind !== "not_found") return evNote(e.message);
    }
    dashData.events = (dashData.events || []).filter((e) => e.id !== m.id);
    if (evEditing === m.id) stopEdit();
    renderCharts();
    renderEvents();
    (evPop.querySelector(".events-list button") || $("ev-label")).focus();
  }
  // updateEvent saves an edit, and puts the event back where it now is.
  async function updateEvent(id, time, label, note) {
    const ev = await api("/api/events", { action: "edit", id, time: time.toISOString(), label, note });
    const from = parseTs(dashData.from), to = parseTs(dashData.to), t = parseTs(ev.time);
    dashData.events = (dashData.events || []).filter((e) => e.id !== id);
    if (t >= from && t < to) dashData.events.push(ev);
    renderCharts();
    return ev;
  }
  $("events-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const t = $("ev-time").value, label = cleanLabel($("ev-label").value), note = $("ev-note").value;
    if (!t || !label) return;
    const when = new Date(t + (t.length === 16 ? ":00Z" : "Z"));
    try {
      if (evEditing != null) {
        const id = evEditing;
        await updateEvent(id, when, label, note);
        stopEdit();
        if (!currentMarks().some((m) => m.id === id)) evNote("Saved. It is now outside the range on show.", false);
        return;
      }
      await saveEvent(when, label, null, note);
      $("ev-label").value = $("ev-note").value = "";
      if (!currentMarks().some((m) => m.label === label)) evNote("Saved. It is outside the range on show.", false);
    } catch (err) {
      evNote(err.message);
    }
  });

  // ------------------------------------------------------ test an alert
  // Test an alert replays a rule over the logs (POST /api/backtest): when
  // it would have fired and for how long, checked as the live check would
  // have, so a threshold can be tuned before it pages anyone. Each time it
  // fired is shaded on the charts; a click on one zooms to it.
  const btBtn = $("dash-backtest"), btPop = $("bt-pop");
  // btShown: what is shaded on the charts, { table, rule, spans: [{ from, to }] }, or null.
  let btShown = null, btBusy = false;
  const BT_EXAMPLES = ["security", "5xx>2%", "5xx>5%/15m", "p95>800ms/10m", "p99>2s/10m", "requests<100/10m", "4xx>20%", "logins>50/5m", "stale>20m",
    "anomaly", "suspects", "exposed", "attacks", "guessed", "walking", "bulk", "steady", "groups", "smuggling", "mistaken", "rotating", "repeat", "cameback", "blocklist", "blockedcountries", "turnedaway", "watched", "newcountries", "newpaths", "unhidden", "cost>2/h", "availability=99.9%", "latency=p95<500ms"];
  // The logs security has rules for, besides HTTP ones.
  const SECURITY_KINDS = ["", "waf", "vpc", "tgw", "netfw", "resolver", "cloudtrail", "guardduty", "securityhub"];
  // The logs an abuse report is made from, besides HTTP ones: cameback looks
  // for reported addresses in them.
  const REPORT_KINDS = ["waf", "vpc", "tgw", "netfw", "cloudtrail", "guardduty", "securityhub"];
  // The logs that tell who on a block list still gets in, besides HTTP ones.
  const BLOCK_KINDS = ["waf", "vpc", "tgw", "netfw", "nlb", "alb-conn"];
  // Those that tell whom a rule on countries lets in or turns away.
  const RULE_KINDS = ["waf", "nlb", "alb-conn"];
  // allRules are the rules for a kind of log that don't start with it.
  const allRules = (kind) => [...(SECURITY_KINDS.includes(kind) ? ["security"] : []), ...(REPORT_KINDS.includes(kind) ? ["cameback"] : []), ...(BLOCK_KINDS.includes(kind) ? ["blocklist"] : []), ...(RULE_KINDS.includes(kind) ? ["blockedcountries", "turnedaway"] : []), "unhidden"];
  // The rules to suggest on a board: they start with its kind of log.
  const BT_BOARD_EXAMPLES = {
    waf: ["waf blocked>10%", "waf anomaly", "waf rotating", "waf mistaken", "waf newcountries", "waf blocked>500/5m", "waf challenged>50", "cost>2/h", "waf stale>1h"],
    vpc: ["vpc rejected>20%", "vpc anomaly", "vpc rejected>1000/5m", "vpc scans", "vpc scans:inside", "vpc knownbad>0", "cost>2/h", "vpc stale>1h"],
    tgw: ["tgw lost>1%", "tgw anomaly", "tgw blackhole>0", "tgw noroute>10/1h", "tgw scans", "tgw scans:inside", "tgw knownbad>0", "tgw stale>1h", "tgw availability=99.9%"],
    netfw: ["netfw alerts>20", "netfw anomaly", "netfw blocked>0", "netfw scans", "netfw scans:inside", "netfw knownbad>0", "netfw stale>1h"],
    resolver: ["resolver nxdomain>20%", "resolver anomaly", "resolver servfail>5%", "resolver blocked>0", "resolver tunnels", "resolver knownbad>0", "resolver stale>1h", "resolver availability=99.9%"],
    nlb: ["nlb failed>5%", "nlb anomaly", "nlb alerts>20", "nlb connections<10/1h", "nlb newcountries", "cost>2/h", "nlb availability=99.9%"],
    "alb-conn": ["alb-conn failed>5%", "alb-conn anomaly", "alb-conn failed>20", "alb-conn oldtls>0/1h", "alb-conn p95>100ms", "alb-conn availability=99.9%"],
    "alb-health": ["alb-health failed>5%", "alb-health anomaly", "alb-health failed>10", "alb-health timeouts>0", "alb-health p95>1s", "alb-health stale>20m", "alb-health availability=99.9%"],
    cloudtrail: ["cloudtrail findings", "cloudtrail newplaces", "cloudtrail newplaces:countries", "cloudtrail anomaly", "cloudtrail root>0", "cloudtrail denied>20", "cloudtrail signins>5", "cloudtrail changes>100/1h", "cloudtrail stale>2h", "cloudtrail availability=99.9%"],
    guardduty: ["guardduty findings", "guardduty high>0", "guardduty medium>5/24h", "guardduty findings/24h", "guardduty low>50/24h"],
    securityhub: ["securityhub findings", "securityhub sensitive>0/24h", "securityhub threats>0", "securityhub vulnerabilities>20/24h", "securityhub failed>10/24h", "securityhub findings/24h"],
    cloudwatch: ["cloudwatch newerrors", "cloudwatch anomaly", "cloudwatch errors>5%", "cloudwatch errors>20/5m", "cloudwatch timeouts>0", "cloudwatch crashes>0", "cloudwatch guessing", "cloudwatch guessed", "cloudwatch travel", "cloudwatch newlogins", "cloudwatch newlogins:countries", "cloudwatch newlogins:browsers", "cloudwatch manyrecords", "cloudwatch newcountries", "cloudwatch p95>3s", "cost>2/h", "cloudwatch availability=99.9%", "cloudwatch latency=p95<3s"],
  };
  // A rule or an objective can be for what the filters keep to, if they are
  // of these (internal/engine/slopart.go); btPart is that, or "", with what
  // the rule or objective says of it after.
  const SLO_PARTS = ["group", "source", "function", "service", "event", "region", "target_group", "listener", "port", "host", "qtype", "attachment", "vpc", "tag", "cluster", "namespace", "pod", "label", "fingerprint", "resource", "kind", "product"];
  function btPart(kind, what) {
    const f = dash.filter, keys = Object.keys(f);
    // One for HTTP logs is for any of them, and few have fingerprints.
    if (!what || !keys.length || !kind && f.fingerprint || keys.some((k) => !SLO_PARTS.includes(k) && !(k === "path" && !kind) || /["\p{Cc}]/u.test(f[k]))) return "";
    const parts = SLO_PARTS.filter((k) => f[k]).map((k) => k + "=" + (/[\s,]/.test(f[k]) ? `"${f[k]}"` : f[k]));
    return [kind || f.path, ...parts, what].filter(Boolean).join(" ");
  }
  // btParts are the rule and the objective for the filters on show.
  function btParts(kind) {
    const of = kind ? BT_BOARD_EXAMPLES[kind].map((r) => r.slice(kind.length + 1)) : BT_EXAMPLES;
    return [of.find((r) => /^\w+>\d+%$/.test(r)) || of[0], of.find((r) => r.startsWith("availability="))]
      .map((what) => btPart(kind, what)).filter(Boolean);
  }
  const btBoard = () => (dashData && BT_BOARD_EXAMPLES[dashData.kind]) ? dashData.kind : "";
  const btNote = (text, error = true) => { $("bt-note").classList.toggle("error", error); $("bt-note").textContent = text; };
  function btSpans(t0, bucketMs) {
    if (!btShown || !dashData || btShown.table !== dashData.table) return [];
    return btShown.spans.map((s) => ({ a: (s.from.getTime() - t0) / bucketMs, b: (s.to.getTime() - t0) / bucketMs }));
  }
  function btFiring(from, to) {
    if (!btShown || !dashData || btShown.table !== dashData.table) return false;
    return btShown.spans.some((s) => s.from < to && s.to > from);
  }
  function openBT() {
    if (!dashData) return;
    closeEvents(false);
    const dl = $("bt-rules"), seen = new Set();
    dl.replaceChildren();
    const kind = btBoard();
    $("bt-rule").placeholder = kind ? BT_BOARD_EXAMPLES[kind][0] : "5xx>2%";
    $("bt-takes").textContent = kind ? `(as --alert or --slo takes it, starting with ${kind}, or ${allRules(kind).join(" or ")})` : "(as --alert or --slo takes it)";
    const parts = btParts(kind);
    for (const r of [...parts, ...((info && info.rules) || []), ...(kind ? [...BT_BOARD_EXAMPLES[kind], ...allRules(kind)] : BT_EXAMPLES)]) {
      // Only rules that watch these logs: on a board, those of its kind.
      const of = Object.keys(BT_BOARD_EXAMPLES).find((k) => r.startsWith(k + " ")) || "";
      if (seen.has(r) || of !== kind && !(COST_FORMATS.includes(kind) && r.startsWith("cost")) && !allRules(kind).some((x) => r === x || r.startsWith(x + "/"))) continue;
      seen.add(r);
      dl.append(el("option", { value: r }));
    }
    const filters = Object.keys(dash.filter);
    if (!btBusy && !$("bt-results").childElementCount) {
      btNote(!filters.length ? "" : (kind ? "A rule reads all of these logs, not the filters on show." : "A rule reads every request (or its route's), not the filters on show.") +
        (parts.length ? ` For them alone: ${parts.join(", or ")}` : ""), false);
    }
    btPop.classList.remove("hidden");
    btBtn.setAttribute("aria-expanded", "true");
    $("bt-rule").focus();
  }
  function closeBT(focusButton) {
    if (btPop.classList.contains("hidden")) return;
    btPop.classList.add("hidden");
    btBtn.setAttribute("aria-expanded", "false");
    if (focusButton) $("more-btn").focus();
  }
  btBtn.addEventListener("click", () => (btPop.classList.contains("hidden") ? openBT() : closeBT(false)));
  btPop.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeBT(true); }
  });
  document.addEventListener("pointerdown", (e) => { if (!e.target.closest(".bt-wrap")) closeBT(false); });
  const closeMore = menuOn($("more-btn"), $("more-menu"), { opened: () => { closeEvents(false); closeBT(false); } });
  $("more-menu").addEventListener("click", (e) => { if (e.target.closest('[role="menuitem"]')) closeMore(false); });
  $("bt-clear").addEventListener("click", () => {
    btShown = null;
    $("bt-results").replaceChildren();
    $("bt-clear").classList.add("hidden");
    btNote("", false);
    if (dashData && view === "dashboard") renderCharts();
    $("bt-rule").focus();
  });
  $("bt-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const rule = $("bt-rule").value.trim();
    if (btBusy || !dashData || !rule) return;
    const all = btPop.querySelector('input[name="bt-span"]:checked').value === "all";
    const body = { rule, table: dashData.table };
    if (!all) {
      body.from = parseTs(dashData.from).toISOString();
      body.to = parseTs(dashData.to).toISOString();
    }
    const table = dashData.table, submit = $("bt-submit");
    btBusy = true;
    submit.disabled = true;
    submit.textContent = "Testing…";
    btNote("", false);
    try {
      const r = await api("/api/backtest", body);
      renderBT(r, table, rule);
    } catch (err) {
      btNote(err.kind === "busy" ? "Another test is running. Try again once it's done." : err.message);
    } finally {
      btBusy = false;
      submit.disabled = false;
      submit.textContent = "Test";
      // The button had the focus, and lost it while disabled.
      if (!btPop.classList.contains("hidden") && (!document.activeElement || document.activeElement === document.body)) submit.focus();
    }
  });
  // btLen is a length in seconds: 40 s, 12 min, 5.5 h.
  const btLen = (s) => s < 60 ? `${Math.round(s)} s` : fmtSpan(s);
  const btTimes = (n) => n === 1 ? "once" : n === 2 ? "twice" : fmtInt(n) + " times";
  const btEvery = (s) => s === 60 ? "once a minute" : s === 3600 ? "once an hour" : "once every " + btLen(s);
  // btWhen: 14:05 – 14:40 UTC, with the day where they differ from the range's.
  function btWhen(from, to) {
    if (!to) return fmtWhen(from) + " UTC, still firing at the end";
    return dayStr(from) === dayStr(to) ? `${fmtWhen(from)} – ${hhmm(to)} UTC` : `${fmtWhen(from)} – ${fmtWhen(to)} UTC`;
  }
  function renderBT(r, table, rule) {
    const box = $("bt-results");
    box.replaceChildren();
    const res = r.results || [];
    const spans = [];
    for (const b of res) {
      const div = el("div", { class: "bt-res" });
      const head = el("div", { class: "bt-head" }, el("b", { text: b.rule }), b.table !== table ? " on " + b.table : "", ": ");
      div.append(head);
      if (b.error) {
        head.append(el("span", { class: "bt-verdict", text: "can't test: " + b.error }));
        box.append(div);
        continue;
      }
      const from = parseTs(b.from), to = parseTs(b.to), span = (to - from) / 1000;
      const of = ` in ${btLen(span)} of logs`;
      if (!b.fired) {
        div.classList.add("quiet");
        head.append(el("span", { class: "bt-verdict", text: "would not have fired" }), of);
        if (b.worst) head.append(`; at worst ${b.worst} (${fmtWhen(parseTs(b.worst_at))} UTC)`);
      } else {
        div.classList.add("fired");
        head.append(el("span", { class: "bt-verdict", text: "would have fired " + btTimes(b.fired) }), of,
          `, for ${btLen(b.firing_seconds)} in all` + (span > 0 ? ` (${fmtPct(100 * b.firing_seconds / span)} of the time)` : ""));
        if (b.again) head.append(`, and ${btTimes(b.again)} more while firing`);
        const list = el("ul", { class: "events-list" });
        for (const ep of b.episodes || []) {
          const a = parseTs(ep.start), z = ep.end ? parseTs(ep.end) : to;
          spans.push({ from: a, to: z });
          const val = ep.value + (ep.peak && ep.peak !== ep.value ? "; at worst " + ep.peak : "") +
            (ep.flaps ? `; cleared and came back ${btTimes(ep.flaps)}` : "");
          list.append(el("li", {}, el("button", { type: "button", class: "bt-ep", title: "Zoom the dashboard to this",
            onclick: () => {
              // A little either side, to see it start and end.
              const pad = Math.max(10 * 60000, (z - a) / 2);
              zoomTo(new Date(a.getTime() - pad), new Date(z.getTime() + pad));
            } },
          el("time", { datetime: a.toISOString(), text: btWhen(a, ep.end ? z : null) }),
          el("span", { class: "val", text: val }), el("span", { class: "len", text: btLen(ep.seconds) }))));
        }
        div.append(list);
        if (b.more) div.append(el("div", { class: "bt-more", text: `… and ${fmtInt(b.more)} earlier, not listed` }));
      }
      let how = `Checked ${fmtInt(b.checks)} times, ${btEvery(b.every_seconds)}`;
      if (b.unknown && b.checks) how += `; ${fmtPct(100 * b.unknown / b.checks)} of checks couldn't judge: ${b.unknown_why || "too few requests"}`;
      if (b.note) how += "; " + b.note;
      div.append(el("div", { class: "bt-how", text: how + "." }));
      box.append(div);
    }
    if (!res.length) box.append(el("div", { class: "bt-res", text: "Nothing to test." }));
    btShown = spans.length ? { table, rule, spans } : null;
    $("bt-clear").classList.toggle("hidden", !res.length);
    btNote(r.quiet_seconds ? `An alert is resolved once clear for ${btLen(r.quiet_seconds)} (--alert-quiet); back sooner, it is the same alert.` : "", false);
    if (dashData && view === "dashboard") renderCharts();
  }

  // ------------------------------------------------------ incident report
  // Report saves the dashboard as on show, for a postmortem or a ticket:
  // an HTML page (figures, charts, tables) that needs no server, no script
  // and no network, or Markdown to paste. Every value from the logs goes in
  // as text: textContent for the page, backslash escapes for Markdown.
  // reportMenu makes btn open menu, whose items save the report make gives:
  // { name, html(), md() }, redacted if that is on. It says why with a
  // string when there is none to save, and throws if it can't be redacted.
  // menuOn makes btn open menu, moved through with the arrow keys; close
  // closes it. first: the item to start on; opened: called as it opens.
  function menuOn(btn, menu, { first, opened } = {}) {
    const shown = () => [...menu.querySelectorAll('[role^="menuitem"]')].filter((b) => !b.classList.contains("hidden"));
    const open = () => {
      if (opened) opened();
      menu.classList.remove("hidden");
      btn.setAttribute("aria-expanded", "true");
      ((first && first(shown())) || shown()[0]).focus();
    };
    const close = (focusButton) => {
      if (menu.classList.contains("hidden")) return;
      menu.classList.add("hidden");
      btn.setAttribute("aria-expanded", "false");
      if (focusButton) btn.focus();
    };
    btn.addEventListener("click", () => (menu.classList.contains("hidden") ? open() : close(false)));
    btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); open(); }
    });
    menu.addEventListener("keydown", (e) => {
      const items = shown(), i = items.indexOf(document.activeElement);
      let j = -1;
      switch (e.key) {
        case "ArrowDown": j = (i + 1) % items.length; break;
        case "ArrowUp": j = (i - 1 + items.length) % items.length; break;
        case "Home": j = 0; break;
        case "End": j = items.length - 1; break;
        case "Escape": e.preventDefault(); e.stopPropagation(); close(true); return;
        case "Tab": close(false); return;
        default: return;
      }
      e.preventDefault();
      items[j].focus();
    });
    document.addEventListener("pointerdown", (e) => { if (!btn.parentElement.contains(e.target)) close(false); });
    return close;
  }
  function reportMenu(btn, menu, make) {
    const close = menuOn(btn, menu);
    menu.addEventListener("click", async (e) => {
      const b = e.target.closest('[role^="menuitem"]');
      if (!b) return;
      if (b.dataset.act === "redact") return setRedact(!redactOn); // the menu stays open
      close(true);
      let r;
      try {
        r = await make();
      } catch {
        // Nothing unredacted goes out in its place.
        return flash(btn, "Not redacted: not saved");
      }
      if (typeof r === "string") return flash(btn, r);
      if (b.dataset.act === "html") return download(r.name + ".html", "text/html;charset=utf-8", r.html());
      const md = r.md();
      if (b.dataset.act === "md") return download(r.name + ".md", "text/markdown;charset=utf-8", md);
      try {
        await navigator.clipboard.writeText(md);
        flash(btn, "Copied");
      } catch {
        // No clipboard (plain HTTP away from localhost): save it instead.
        download(r.name + ".md", "text/markdown;charset=utf-8", md);
      }
    });
  }
  reportMenu($("dash-report"), $("report-menu"), async () => {
    if (!dashData || dashCtrl || cmpCtrl) return "Still loading";
    const r = reportData(), maps = await mapPanels(dashData);
    // After the explanation on show, before the dashboard's lists.
    r.panels.splice(r.panels.findLastIndex((p) => String(p.id).startsWith("explain")) + 1, 0, ...maps);
    if (redactOn) await redactReport(r);
    // First, before the explanation: what a report on a deploy is about.
    if (r.compare) r.panels.unshift(...comparePanels(r.compare));
    return { name: reportName(r), html: () => reportHTML(r), md: () => reportMarkdown(r) };
  });
  function download(name, type, text) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el("a", { href: url, download: name, class: "hidden" });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  const isoMin = (d) => d.toISOString().slice(0, 16).replace("T", " ");
  const rangeText = (from, to) => `${isoMin(from)} – ${isoDay(from) === isoDay(to) ? isoMin(to).slice(11) : isoMin(to)} UTC`;
  const isoDay = (d) => d.toISOString().slice(0, 10);
  // Panel hints say what to click or drag; a report cannot be clicked.
  const staticHint = (h) => (h || "").replace(/\s*\(pick [^)]*\)/g, "").split(/(?<=\.)\s+/).filter((x) => !/\b(click|drag)\b/i.test(x)).join(" ");

  // reportData is everything both reports show, as plain strings.
  function reportData() {
    const d = dashData;
    const from = parseTs(d.from), to = parseTs(d.to), span = (to - from) / 1000;
    const linkState = { ...dash, table: d.table, last: 0, from: from.toISOString(), to: to.toISOString(), filter: { ...d.filter } };
    const linkMarks = currentMarks().filter((m) => !m.detected);
    const link = location.origin + location.pathname + dashLink(linkState, linkMarks);
    // Copies of the tiles and charts as on show, less the parts that only
    // work with a pointer.
    const charts = [];
    const board = !!d.kind && d.kind !== "http";
    for (const f of $(board ? "board-charts" : "dash-charts").querySelectorAll("figure.chart")) {
      if (f.classList.contains("hidden")) continue;
      const c = f.cloneNode(true);
      c.querySelectorAll(".guide, .selection, .hit").forEach((n) => n.remove());
      charts.push(c);
    }
    const nodes = { kpis: $("dash-kpis").cloneNode(true), slos: $("dash-slos").cloneNode(true), charts };
    const kpis = [...$("dash-kpis").querySelectorAll(".kpi")].map((k) => ({
      label: k.querySelector(".label").textContent, value: k.querySelector(".value").textContent,
      sub: k.querySelector(".sub").textContent, delta: (k.querySelector(".delta") || {}).textContent || "",
    }));
    const slos = [...$("dash-slos").querySelectorAll(".slo")].map((k) => ({
      label: k.querySelector(".label span").textContent, value: k.querySelector(".value").textContent,
      sub: k.querySelector(".sub").textContent, state: (k.querySelector(".slo-state") || {}).textContent || "ok",
      burn: [...k.querySelectorAll(".burn")].map((b) => b.textContent).join(", "),
    }));
    const panels = [];
    // The explanation on show, first: it is what the report is about.
    panels.push(...explainPanels());
    for (const p of board ? BOARD_PANELS[d.kind] : PANELS) {
      const panel = d.panels[p.id], failed = d.panel_errors && d.panel_errors[p.id];
      // An HTTP log's single requests are for the trace view. A board's
      // latest rows are what happened: they go in.
      const single = p.trace && !board;
      if (failed != null && !panel && !single) {
        panels.push({ id: p.id, wide: !!p.wide, title: typeof p.title === "function" ? p.title() : p.title, hint: "",
          empty: "This list failed: " + sentence(failed), cols: [], rows: [], bars: -1, raw: [], sql: "", columns: [], cell: panelCell });
        continue;
      }
      if (!panel || single) continue;
      const res = panel.result;
      const hide = p.rowKey ? res.columns.indexOf(p.rowKey) : -1;
      const left = hiddenCols(p, res), cols = res.columns.map((c, i) => ({ name: colName(c), i, numeric: NUMERIC.test(res.types[i]) })).filter((c) => c.i !== hide && !left.has(res.columns[c.i]));
      const approx = approxCols(panel);
      const cell = (v, i) => (approx[i] && v != null ? "≈ " : "") + (v == null ? NONE : typeof v === "number" ? (Number.isInteger(v) && !isID(res.columns[i]) ? fmtInt(v) : String(v)) : String(v) || "(empty)");
      panels.push({
        id: p.id, wide: !!(p.wide || p.latest || p.trace), title: typeof p.title === "function" ? p.title() : p.title,
        hint: withNote(withNote(staticHint(typeof p.hint === "function" ? p.hint() : p.hint), panel.approx && LIST_APPROX_NOTE), panel.note),
        empty: p.empty ? staticHint(p.empty()) : "Nothing in this range.",
        cols, rows: res.rows.map((r) => cols.map((c) => cell(r[c.i], c.i))),
        bars: res.columns.indexOf(p.bar || "requests"), raw: res.rows, sql: panel.sql, columns: res.columns, cell,
      });
    }
    // What the traffic cost, if the dashboard showed it.
    const cost = costReport(d);
    if (cost) panels.push(cost);
    // Pinned queries, if they ran for this dashboard: as tables, a line's
    // chart above its rows.
    const custom = customData && customData.key === customKey({ table: d.table, from: d.from, to: d.to, filter: d.filter || dash.filter }) ? customData.panels : [];
    const figures = [...$("dash-custom").querySelectorAll(".panel.custom")];
    custom.forEach((p, k) => {
      const res = p.result || { columns: [], types: [], rows: [] };
      const shape = customShape(p);
      const cols = res.columns.map((c, i) => ({ name: c, i, numeric: NUMERIC.test(res.types[i]) }));
      const fig = shape.show === "line" && figures[k] && figures[k].querySelector("figure.chart");
      panels.push({
        id: "pinned", wide: false, title: p.name, hint: [p.description, "Pinned saved query"].filter(Boolean).join(" · "),
        empty: p.error ? "Failed: " + p.error : "Nothing in this range.",
        cols, rows: res.rows.map((r) => cols.map((c) => panelCell(r[c.i]))),
        bars: shape.show === "bar" && shape.chart ? res.columns.indexOf(shape.chart.y[0]) : -1,
        raw: res.rows, sql: p.sql, figure: fig ? fig.cloneNode(true) : null, columns: res.columns, cell: panelCell,
      });
    });
    return {
      compare: cmpData && dash.deploy ? { ask: cmpAsk(), data: cmpData, name: cmpName() } : null,
      table: d.table, source: info ? info.source : "", from, to, span,
      prevFrom: parseTs(d.compare_from), prevTo: parseTs(d.compare_to), compareNote: d.compare_note || "",
      bucket: fmtBucket(d.bucket_seconds),
      // [label, value for people, key, value]
      filters: LINK_FILTERS.filter((k) => d.filter[k]).map((k) => [filterLabel(k), filterValue(k, d.filter[k]), k, d.filter[k]]),
      peak: board ? $("board-peak").textContent : (($("dash-peak").textContent && "Error rate, ") + $("dash-peak").textContent), link, linkState, linkMarks, nodes, kpis, slos, panels, generated: new Date(), approx: !!d.approx,
      events: currentMarks().map((m) => ({ mark: m, when: isoMin(m.time), label: m.detected ? `${m.label} (${m.detail})` : m.label, note: m.note || "",
        source: m.detected ? markSource(m) : m.link ? "from a link" : m.source || (m.author ? "by " + m.author : "") })),
      title: `Incident report: ${d.table}, ${rangeText(from, to)}`,
    };
  }
  // comparePanels are the comparison on show as a report's panels: the
  // verdict with what it goes by, then its lists.
  function comparePanels({ data: d, name }) {
    const rows = cmpRows(d), at = parseTs(d.at);
    const list = (panel, title, hint, bar = "") => {
      const res = panel.result, hide = res.columns.indexOf("filter_key");
      const cols = res.columns.map((c, i) => ({ name: CMP_COLS[c] || colName(c), i, numeric: NUMERIC.test(res.types[i]) })).filter((c) => c.i !== hide);
      const cell = (v) => v == null || v === "" ? "–" : typeof v === "number" && Number.isInteger(v) ? fmtInt(v) : panelCell(v);
      return { id: "compare-list", wide: true, title: "Before and after: " + title.toLowerCase(), hint: staticHint(hint), empty: "Nothing either side.",
        cols, rows: res.rows.map((r) => cols.map((c) => cell(r[c.i]))), bars: res.columns.indexOf(bar), raw: res.rows, sql: panel.sql, columns: res.columns, cell };
    };
    const board = d.kind && d.kind !== "http", lists = board ? (d.lists || []).filter((l) => l.panel.result.rows.length) : [];
    return [{
      id: "compare", wide: true, title: `Before and after ${name ? `“${name}”, ` : ""}${isoMin(at)} UTC`,
      hint: `${fmtSpan(d.window * 60)} either side. ${cmpWhat(d)}`, empty: "", cols: [], rows: [], bars: -1, raw: [], sql: "", columns: [], cell: panelCell,
      verdict: d.headline, findings: d.findings, figHead: ["", ...d.sides.map((s) => s.name)], figRows: rows.map(([label, f]) => [label, ...d.sides.map(f)]),
      figure: el("div", {}, ...cmpSays(d), el("div", { class: "mini-wrap" }, cmpGrid(d.sides, rows))),
    }, ...(d.changed && d.changed.result.rows.length ? [list(d.changed, "What changed most", "The values behind most of the difference.")] : []),
    ...lists.map((l) => list(l.panel, l.title, "The most changed first.", `${d.unit} after`)),
    ...(d.paths ? [list(d.paths, "Paths", CMP_PATHS, "requests_after")] : []),
    ...(d.targets ? [list(d.targets, L().targets, cmpTargets(), "requests_after")] : [])];
  }
  // explainPanels are the explanation on show as a report's panels: the
  // stretch's figures against the rest of the range's and what stands out,
  // then what its few errors have in common, as on the page. None when none
  // is open.
  function explainPanels() {
    const box = $("explain");
    if (!xData || !dash.xfrom || box.classList.contains("hidden")) return [];
    const few = xData.few, health = xData.health, out = [explainPanel(box)];
    if (health) {
      const raw = healthRows(health).map((o) => HEALTH_COLS.map(([k]) => o[k]));
      const cols = HEALTH_COLS.map(([k, n], i) => ({ name: n, i, numeric: ["failed", "bad", "requests"].includes(k) }));
      out.push({
        id: "explain-health", wide: true, title: "Health checks in the stretch explained", hint: health.outages.length ? healthSentence(health) : "", empty: healthSentence(health),
        cols, rows: raw.map((r) => r.map((v) => panelCell(v))), bars: -1, raw, sql: "", columns: HEALTH_COLS.map(([k]) => k), cell: panelCell,
      });
    }
    if (few) {
      const f = few.result || { columns: [], types: [], rows: [] }, hide = f.columns.indexOf("filter_key"), names = fewNames(xData);
      const cols = f.columns.map((c, i) => ({ name: names[c] || colName(c), i, numeric: false })).filter((c) => c.i !== hide);
      out.push({
        id: "explain-few", wide: true, title: fewTitle(xData), hint: fewHint(xData), empty: fewEmpty(xData),
        cols, rows: f.rows.map((r) => cols.map((c) => panelCell(r[c.i]))), bars: -1, raw: f.rows, sql: few.sql || "", columns: f.columns, cell: panelCell,
      });
    }
    return out;
  }
  function explainPanel(box) {
    const d = xData, res = d.result || { columns: [], types: [], rows: [] };
    const hide = res.columns.indexOf("filter_key");
    const names = { before: "Rest of the range", now: "This stretch" };
    const cols = res.columns.map((c, i) => ({ name: names[c] || colName(c), i, numeric: false })).filter((c) => c.i !== hide);
    const grid = box.querySelector(".cmp-grid");
    const figRows = grid ? [...grid.querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((c) => c.textContent)) : [];
    return {
      id: "explain", wide: true, title: box.querySelector("h3").textContent,
      hint: staticHint((box.querySelector(".panel-hint") || {}).textContent || ""),
      empty: !d.selected.requests ? `There are no ${d.unit || "requests"} in this stretch.` :
        `Nothing ${d.few ? "else " : ""}stands out in this stretch against the rest of the range.`,
      cols, rows: res.rows.map((r) => cols.map((c) => panelCell(r[c.i]))), bars: -1, raw: res.rows, sql: d.sql || "",
      columns: res.columns, cell: panelCell, figRows,
      figure: grid ? el("div", { class: "mini-wrap" }, grid.cloneNode(true)) : null,
    };
  }
  const reportName = (r) => ["incident", r.table, r.from.toISOString().slice(0, 16), r.to.toISOString().slice(0, 16)]
    .join("-").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 120);

  // A report's page: the app's own stylesheet, and for the dashboard's the
  // tiles and charts as on show (copies, less the parts that only work with
  // a pointer), and tables.
  // reportPage is a report's page, from its title and what goes in it.
  function reportPage(title, ...content) {
    const doc = document.implementation.createHTMLDocument(title);
    doc.documentElement.lang = "en";
    const ts = document.documentElement.dataset.textSize;
    if (ts) doc.documentElement.dataset.textSize = ts;
    const meta = (attrs) => { const m = doc.createElement("meta"); for (const [k, v] of Object.entries(attrs)) m.setAttribute(k, v); return m; };
    // No script, nothing fetched: the page shows the same anywhere, offline.
    doc.head.prepend(meta({ charset: "utf-8" }),
      meta({ "http-equiv": "Content-Security-Policy", content: "default-src 'none'; style-src 'unsafe-inline'" }),
      meta({ name: "referrer", content: "no-referrer" }),
      meta({ name: "viewport", content: "width=device-width, initial-scale=1" }));
    const css = [];
    for (const sheet of document.styleSheets) {
      try { for (const rule of sheet.cssRules) css.push(rule.cssText); } catch {}
    }
    css.push(REPORT_CSS);

    const body = doc.body;
    body.className = "report";
    body.append(el("h1", { text: title }), ...content);
    // Only a long value breaks inside a word, not an address or a time.
    body.querySelectorAll(".mini td").forEach((n) => { if (/\S{17}/.test(n.textContent)) n.classList.add("long"); });
    // Ids belong to the app's page; in a copy they would only clash. The
    // maps' outlines are the report's own.
    body.querySelectorAll("[id]").forEach((n) => { if (n.id !== REPORT_LAND) n.removeAttribute("id"); });
    // The stylesheet goes in as text: a <style> made here would fall under
    // this page's policy, which allows no inline styles.
    const html = doc.documentElement.outerHTML, end = html.indexOf("</head>");
    return "<!DOCTYPE html>\n" + html.slice(0, end) + "<style>\n" + css.join("\n").replace(/<\/style/gi, "<\\/style") + "\n</style>" + html.slice(end) + "\n";
  }
  // reportSQL is a query under a report's list, folded away; "" for none.
  const reportSQL = (sql) => (sql ? el("details", { class: "report-sql" }, el("summary", { text: "SQL" }), el("pre", { text: sql })) : "");
  function reportHTML(r) {
    const body = el("div");
    const dl = el("dl", { class: "report-meta" });
    const row = (k, ...v) => dl.append(el("dt", { text: k }), el("dd", {}, ...v));
    if (r.source) row("Source", r.source);
    row("Table", r.table);
    row("Time range", `${rangeText(r.from, r.to)} (${fmtSpan(r.span)}, ${r.bucket} buckets)`);
    row("Compared with", rangeText(r.prevFrom, r.prevTo) + (r.compareNote ? ` (${r.compareNote})` : ""));
    row("Filters", ...(r.filters.length ? r.filters.map(([k, v]) => el("span", { class: "chip" },
      el("span", { class: "k", text: k + ":" }), " ", el("span", { class: "v", text: v }))) : ["none"]));
    // _top: opened from the web UI, the report is in a frame.
    row("Dashboard", el("a", { href: r.link, target: "_top", text: "Open in local-athena" }), " (while it runs, with these logs)");
    row("Generated", isoMin(r.generated) + " UTC by local-athena");
    if (r.redacted) row("Redacted", REDACTED_NOTE);
    if (r.approx) row("≈", "Percentiles read from per-minute summaries, within a few percent; the counts are exact");
    body.append(dl);

    if (r.events.length) {
      const tb = el("tbody"), notes = r.events.some((ev) => ev.note);
      for (const ev of r.events) tb.append(el("tr", {}, el("td", { class: "when", text: ev.when + " UTC" }), el("td", { class: "wrap", text: ev.label }),
        ...(notes ? [el("td", { class: "wrap note", text: ev.note })] : []), el("td", { text: ev.source })));
      body.append(el("h2", { text: "Events" }), el("section", { class: "panel" }, el("div", { class: "mini-wrap" },
        el("table", { class: "mini" }, el("thead", {}, el("tr", {}, el("th", { text: "Time" }), el("th", { text: "What happened" }),
          ...(notes ? [el("th", { text: "Note" })] : []), el("th", { text: "Source" }))), tb))));
    }
    body.append(el("h2", { text: "Figures" }), r.nodes.kpis);
    if (r.slos.length) body.append(el("h2", { text: "Objectives" }), r.nodes.slos);
    body.append(el("h2", { text: "Charts" }), el("div", { class: "charts" }, ...r.nodes.charts));

    body.append(el("h2", { text: "Panels" }));
    const grid = el("div", { class: "dash-panels" });
    for (const p of r.panels) {
      const card = el("section", { class: p.wide ? "panel wide" : "panel" }, el("div", { class: "panel-head" }, el("h3", { text: p.title })));
      if (p.hint) card.append(el("div", { class: "panel-hint", text: p.hint }));
      if (p.figure) {
        p.figure.querySelectorAll(".guide, .selection, .hit").forEach((n) => n.remove());
        card.append(p.figure);
      }
      if (!p.rows.length) { if (p.empty) card.append(el("div", { class: "panel-empty", text: p.empty })); }
      else {
        const max = p.bars < 0 ? 0 : Math.max(...p.raw.map((x) => Math.abs(Number(x[p.bars]) || 0)));
        const table = el("table", { class: "mini" },
          el("thead", {}, el("tr", {}, ...p.cols.map((c) => el("th", { class: c.numeric ? "n" : "", text: c.name })))));
        const tb = el("tbody");
        p.rows.forEach((cells, ri) => tb.append(el("tr", {}, ...cells.map((t, ci) => {
          const c = p.cols[ci];
          const td = el("td", { class: (c.numeric ? "n" : p.columns[c.i] === "time" ? "when" : "") + (p.raw[ri][c.i] == null ? " null" : ""), text: t });
          if (c.i === p.bars && max) { td.classList.add("bar-cell"); td.style.setProperty("--w", ((100 * Math.abs(Number(p.raw[ri][c.i]) || 0)) / max).toFixed(1) + "%"); }
          return td;
        }))));
        table.append(tb);
        card.append(el("div", { class: "mini-wrap" }, table));
      }
      // The SQL has the filters' values in it.
      if (!r.redacted) card.append(reportSQL(p.sql));
      grid.append(card);
    }
    body.append(grid);
    return reportPage(r.title, ...body.childNodes);
  }
  const REPORT_CSS = `
html, body.report { height: auto; }
body.report { display: block; overflow: visible; max-width: 1200px; margin: 0 auto; padding: 24px; }
.report h1 { font-size: calc(20px * var(--ts)); margin: 0 0 12px; }
.report h2 { font-size: calc(15px * var(--ts)); margin: 22px 0 8px; }
.report-meta { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0; }
.report-meta dt { color: var(--muted); }
.report-meta dd { margin: 0; overflow-wrap: anywhere; }
.report-meta .chip { margin-right: 6px; }
.report a { color: var(--accent); }
.report .chart-svg { width: 100%; height: auto; }
.report .kpi .sub { white-space: normal; }
.report .mini th { position: static; background: none; }
.report .mini td { white-space: normal; }
.report .mini td.long { overflow-wrap: anywhere; }
.report .mini td.n, .report .mini td.when, .report .mini td.at { white-space: nowrap; }
.report .log-lines td.msg { white-space: pre-wrap; }
.report .log-lines td:nth-child(2) { min-width: calc(11em * var(--ts)); }
.report .curl { margin: 10px 12px 0; }
.report .curl:last-child { margin-bottom: 10px; }
.report-meta + .dash-panels { margin-top: 16px; }
.report .mini td.note { white-space: pre-wrap; min-width: 16em; }
.report .mini tbody tr, .report .world .q { cursor: default; }
.report .world { max-width: 1000px; margin: 0 auto; }
.report .map-legend { padding-bottom: 10px; }
.report .panel:not(.wide) .world .edge { stroke-width: 2.4px; }
.report .panel:not(.wide) .world .line { stroke-width: 1px; }
.report .mini tbody tr:hover td { background: none; }
.report .panel.wide .mini-wrap { max-height: none; }
.report-sql { padding: 0 12px 8px; color: var(--muted); }
.report-sql summary { cursor: pointer; }
.report-sql pre { white-space: pre-wrap; font: calc(11.5px * var(--ts))/1.4 var(--mono); color: var(--text); background: var(--panel-2); padding: 8px; border-radius: 6px; }
@media print {
  body.report { padding: 0; max-width: none; }
  .report .dash-panels { grid-template-columns: 1fr; }
  .report .kpi, .report .chart, .report .map-box { break-inside: avoid; }
  .report .mini td { overflow-wrap: anywhere; }
}`;

  // Markdown escapes, so a value from the logs stays text: the marks that
  // make emphasis, code, links, HTML, entities, math or a table cell's end
  // anywhere in a line. (Line-start marks such as # never come first here.)
  const mdEsc = (s) => visible(String(s)).replace(/[\r\n\t]+/g, " ").replace(/[\\`*_[\]<>|~&$]/g, "\\$&");
  // A line of text on a line of its own: mdEsc's, and a mark that would
  // start a heading, a quote, a list or a rule at its start escaped too
  // (and no indent, which would make it code).
  const mdLine = (s) => mdEsc(String(s).trimStart()).replace(/^([#>+=-])/, "\\$1").replace(/^(\d+)([.)])/, "$1\\$2");
  function mdFence(text, lang = "sql") {
    const run = Math.max(0, ...(String(text).match(/`+/g) || []).map((m) => m.length));
    const f = "`".repeat(Math.max(3, run + 1));
    return `${f}${lang}\n${text}\n${f}`;
  }
  // code marks the columns whose cells are values from the logs: those go
  // in code spans, where a URL or an @name in a user agent is not made a
  // link or a mention once the report is pasted into GitHub or Jira.
  const mdTable = (head, rows, right = [], code = []) => [
    "| " + head.map(mdEsc).join(" | ") + " |",
    "| " + head.map((_, i) => (right[i] ? "---:" : "---")).join(" | ") + " |",
    ...rows.map((r) => "| " + r.map((v, i) => (code[i] ? mdCell(v) : mdEsc(v))).join(" | ") + " |"),
  ].join("\n");
  function reportMarkdown(r) {
    const out = [`# ${mdEsc(r.title)}`, ""];
    if (r.source) out.push(`- **Source:** ${mdEsc(r.source)}`);
    out.push(`- **Table:** ${mdEsc(r.table)}`,
      `- **Time range:** ${mdEsc(`${rangeText(r.from, r.to)} (${fmtSpan(r.span)}, ${r.bucket} buckets)`)}`,
      `- **Compared with:** ${mdEsc(rangeText(r.prevFrom, r.prevTo) + (r.compareNote ? ` (${r.compareNote})` : ""))}`,
      `- **Filters:** ${r.filters.length ? r.filters.map(([k, v]) => `${mdEsc(k)}: \`${mdCode(v)}\``).join(", ") : "none"}`,
      `- **Dashboard:** <${r.link}> (while local\\-athena runs, with these logs)`,
      `- **Generated:** ${mdEsc(isoMin(r.generated) + " UTC by local-athena")}`);
    if (r.redacted) out.push(`- **Redacted:** ${mdEsc(REDACTED_NOTE)}`);
    if (r.approx) out.push("- **≈:** percentiles read from per\\-minute summaries, within a few percent; the counts are exact");
    out.push("");
    if (r.events.length) out.push("## Events", "", mdTable(["Time (UTC)", "What happened", "Source"], r.events.map((e) => [e.when, e.label, e.source])), "");
    // Timeline notes, each as a quote under its event.
    const noted = r.events.filter((e) => e.note);
    if (noted.length) {
      out.push("## Notes", "");
      for (const e of noted) {
        out.push(`**${mdEsc(e.when)} UTC, ${mdEsc(e.label)}**` + (e.source ? ` (${mdEsc(e.source)})` : ""), "");
        out.push(...e.note.split("\n").map((l) => (l.trim() ? "> " + mdLine(l) : ">")), "");
      }
    }
    out.push("## Figures", "", mdTable(["Figure", "Value", "Detail", "Change"], r.kpis.map((k) => [k.label, k.value, k.sub, k.delta])), "");
    if (r.peak) out.push(mdEsc(r.peak.replace(/^./, (c) => c.toUpperCase())), "");
    const maps = r.panels.filter((p) => p.figure && /^map/.test(p.id)).length;
    out.push(`The charts ${maps ? `and the map${maps > 1 ? "s" : ""} ` : ""}are in the HTML report.`, "");
    if (r.slos.length) out.push("## Objectives", "", mdTable(["Objective", "Error budget", "Good", "State", "Burn rate"], r.slos.map((k) => [k.label, k.value, k.sub, k.state, k.burn])), "");
    for (const p of r.panels) {
      out.push(`## ${mdEsc(p.title)}`, "");
      if (p.hint) out.push(mdEsc(p.hint), "");
      if (p.verdict) out.push(`**${mdEsc(p.verdict)}**`, "", ...p.findings.map((f) => "- " + mdQuoted(f)), "");
      if (p.figRows && p.figRows.length) out.push(mdTable(p.figHead || ["", "This stretch", "Rest of the range"], p.figRows, p.figRows[0].map((_, i) => i > 0)), "");
      if (p.rows.length || p.empty) out.push(p.rows.length ? mdTable(p.cols.map((c) => c.name), p.rows, p.cols.map((c) => c.numeric), p.cols.map((c) => !c.numeric)) : `_${mdEsc(p.empty)}_`, "");
      if (!r.redacted && p.sql) out.push("<details><summary>SQL</summary>", "", mdFence(p.sql), "", "</details>", "");
    }
    return out.join("\n");
  }
  // A value in a code span: backticks cannot be escaped there, so they and
  // line breaks become plain quotes and spaces.
  const mdCode = (s) => visible(String(s)).replace(/[\r\n\t]+/g, " ").replace(/`/g, "'");
  // A sentence of the server's, which quotes names from the logs in
  // backticks: those as code spans.
  const mdQuoted = (s) => String(s).split("`").map((part, i) => (i % 2 ? (part.trim() ? "`" + mdCode(part) + "`" : "") : mdEsc(part))).join("");
  // A table cell's code span. A | still ends the cell there unless escaped,
  // and some renderers (marked) read \ and the character after it as a pair
  // first, so a | stays in the cell only with an odd number of backslashes
  // right before it: \| in a value would otherwise end the cell and leave
  // the rest outside the code span, live. A run already odd gets two more
  // (one more is shown); an even one, none included, gets one.
  const mdCell = (s) => {
    const t = mdCode(s).trim();
    if (t === "") return "";
    return "`" + t.replace(/(\\*)\|/g, (_, run) => run + (run.length % 2 ? "\\\\|" : "\\|")) + "`";
  };

  // to: the view that shows it, the dashboard or the map.
  function setDash(next, to = view) {
    dashHistory.push(JSON.parse(JSON.stringify(dash)));
    if (dashHistory.length > 50) dashHistory.shift();
    dash = Object.assign({}, DASH_DEFAULT, next);
    saveDash();
    loadShown(to);
  }
  // reloadShown is for after something they both go by has changed: what the
  // allowlist covers, say.
  function reloadShown() {
    mapGen = -1;
    if (view === "map") { dashStale = true; loadMap(true); } else loadDashboard(true);
  }
  function loadShown(to = view) {
    if (to !== "map") return loadDashboard();
    dashStale = true;
    if (dashCtrl) dashCtrl.abort(); // of another range by now
    loadMap();
  }
  function zoomTo(from, to) {
    setDash({ ...dash, last: 0, from: from.toISOString(), to: to.toISOString() });
  }
  function addFilter(key, value) {
    if (value == null || value === "") return;
    setDash({ ...dash, filter: { ...dash.filter, [key]: String(value) } });
  }
  $("dash-back").addEventListener("click", () => {
    if (!dashHistory.length) return;
    dash = dashHistory.pop();
    saveDash();
    loadShown();
  });
  $("dash-presets").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    closeTime(true);
    setDash({ ...dash, last: +b.dataset.last, from: "", to: "" });
  });
  // whenField makes a date and a time of day of the span with this id, with
  // the value, min and max of a datetime-local input. Those follow the
  // browser's language, which would have AM and PM here next to the 24-hour
  // times of everything else.
  function whenField(id) {
    const box = $(id), name = box.dataset.label, need = box.hasAttribute("data-required") ? { required: "" } : {};
    const day = el("input", { type: "date", "aria-label": name + ", date", ...need });
    const time = el("input", { type: "text", class: "hm", "aria-label": name + ", time (24-hour, HH:MM)", inputmode: "numeric", placeholder: "HH:MM",
      pattern: "([01]?[0-9]|2[0-3]):?[0-5][0-9]", title: "HH:MM, 24-hour", maxlength: "5", autocomplete: "off", spellcheck: "false", ...need });
    const hm = () => { const m = /^([01]?\d|2[0-3]):?([0-5]\d)$/.exec(time.value.trim()); return m ? pad2(m[1]) + ":" + m[2] : ""; };
    box.replaceChildren(day, time);
    Object.defineProperties(box, {
      value: { get: () => (day.value && hm() ? day.value + "T" + hm() : ""), set: (v) => { day.value = String(v || "").slice(0, 10); time.value = String(v || "").slice(11, 16); } },
      min: { set: (v) => { day.min = String(v || "").slice(0, 10); } },
      max: { set: (v) => { day.max = String(v || "").slice(0, 10); } },
      focus: { value: () => time.focus() },
    });
  }
  ["dash-from", "dash-to", "dash-compare-from", "ev-time"].forEach(whenField);
  const timeBtn = $("time-btn"), timePop = $("time-pop");
  function closeTime(focusButton) {
    if (timePop.classList.contains("hidden")) return;
    timePop.classList.add("hidden");
    timeBtn.setAttribute("aria-expanded", "false");
    if (focusButton) timeBtn.focus();
  }
  timeBtn.addEventListener("click", () => {
    if (!timePop.classList.contains("hidden")) return closeTime(false);
    $("time-err").textContent = "";
    timePop.classList.remove("hidden");
    timeBtn.setAttribute("aria-expanded", "true");
    renderDashControls();
    (timePop.querySelector(".presets .active") || timePop.querySelector(".presets button")).focus();
  });
  timePop.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeTime(true); }
  });
  document.addEventListener("pointerdown", (e) => { if (!e.target.closest(".time-wrap")) closeTime(false); });
  $("time-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = $("dash-from").value, t = $("dash-to").value;
    $("time-err").textContent = !f || !t ? "Give both, as a date and HH:MM." : f >= t ? "From has to be before To." : "";
    if (!f || !t || f >= t) return;
    closeTime(true);
    setDash({ ...dash, last: 0, from: f + ":00Z", to: t + ":00Z" });
  });
  for (const [id, key] of [["dash-group", "group"], ["dash-source", "source"]]) {
    $(id).addEventListener("change", (e) => {
      const filter = { ...dash.filter };
      if (e.target.value) filter[key] = e.target.value; else delete filter[key];
      // Side by side with itself is no comparison.
      const side = key === "group" && dash.side === "group:" + e.target.value ? "" : dash.side;
      setDash({ ...dash, filter, side });
    });
  }
  $("dash-side").addEventListener("change", (e) => setDash({ ...dash, side: cleanSide(e.target.value) }));
  // Another table: its columns mean other things, so its filters go (but
  // for the source, which every table has).
  // pickTable shows another log's dashboard, over the same time, from its top.
  function pickTable(table) {
    dropPeek(); // it is about what the other log said
    $("dash-body").scrollTop = 0;
    goneTo = "";
    setDash({ ...DASH_DEFAULT, last: dash.last, from: dash.from, to: dash.to, compare: dash.compare,
      side: dash.side === "compare" ? "compare" : "", filter: dash.filter.source ? { source: dash.filter.source } : {}, table });
  }
  $("dash-table").addEventListener("change", (e) => pickTable(e.target.value));
  $("dash-compare").addEventListener("change", (e) => {
    const v = e.target.value;
    if (v !== "custom") return setDash({ ...dash, compare: v === "previous" ? "" : v });
    // Start from the period shown now, for the person to move.
    const start = onShow() ? parseTs(onShow().compare_from) : new Date(Date.now() - 86400000);
    $("dash-compare-from").classList.remove("hidden");
    setDash({ ...dash, compare: new Date(Math.floor(start / 60000) * 60000).toISOString() });
    $("dash-compare-from").focus();
  });
  $("dash-compare-from").addEventListener("change", (e) => {
    const v = $("dash-compare-from").value;
    if (v) setDash({ ...dash, compare: v + ":00.000Z" });
  });

  // quiet: an auto-refresh, which leaves the status line as it is.
  async function loadDashboard(quiet = false) {
    dashStale = false;
    if (!quiet) goneTo = ""; // another range or log: marked by where the page is
    lastDashLoad = Date.now();
    if (dashCtrl) dashCtrl.abort();
    const ctrl = (dashCtrl = new AbortController());
    $("dash-progress").classList.remove("hidden");
    $("dash-progress").classList.add("indeterminate");
    if (!quiet) $("dash-status").textContent = "Loading…";
    renderDashControls();
    try {
      // The figures and charts come first, then each list as it is done.
      let d = null, done = false;
      await apiStream("/api/dashboard/stream", { table: dash.table, last: dash.last, from: dash.from, to: dash.to, filter: dash.filter, compare: dash.compare, side: dash.side, show_known: showKnown }, ctrl.signal, (m) => {
        if (ctrl !== dashCtrl) return;
        if (m.dashboard) {
          d = dashData = m.dashboard;
          d.pending = d.pending || [];
          d.panel_errors = {};
          $("dash-error").classList.add("hidden");
          renderDashboard();
          arrive();
        } else if (m.panel && d) {
          if (m.error) d.panel_errors[m.panel] = m.error;
          else d.panels[m.panel] = { sql: m.sql, result: m.result, approx: !!m.approx, note: m.note };
          d.pending = d.pending.filter((x) => x !== m.panel);
          renderPanel(m.panel);
          if (m.panel === "allowlisted") renderPanel("suspects");
        } else if (m.done && d) {
          done = true;
          d.elapsed_ms = m.elapsed_ms;
          if (!d.kind || d.kind === "http") renderDashStatus();
        } else if (m.error) {
          const e = new Error(m.error); e.kind = m.kind; throw e;
        }
      });
      if (ctrl !== dashCtrl) return;
      if (!d || !done) throw new Error("The dashboard stopped before it finished loading. Try again.");
      arrive(true);
      // The range as the dashboard settled it, so new logs in between leave
      // the panels on the same minutes as the charts.
      loadCustomPanels({ table: d.table, from: d.from, to: d.to, filter: d.filter || dash.filter });
      loadCost({ table: d.table, from: d.from, to: d.to, filter: d.filter || dash.filter }, d.format);
    } catch (e) {
      if (ctrl !== dashCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      if (dash.table && /cannot chart/.test(e.message)) { // a table from another source
        dash = { ...DASH_DEFAULT, last: dash.last };
        saveDash();
        dashCtrl = null;
        return loadDashboard();
      }
      $("dash-error").textContent = visible(e.message);
      $("dash-error").classList.remove("hidden");
      $("dash-status").textContent = "";
    } finally {
      if (ctrl === dashCtrl) {
        $("dash-progress").classList.add("hidden");
        dashCtrl = null;
      }
    }
  }

  function renderDashControls() {
    $("dash-back").disabled = !dashHistory.length;
    const d = onShow();
    const httpDash = !!dashData && (!dashData.kind || dashData.kind === "http");
    btBtn.classList.toggle("hidden", !httpDash && !btBoard());
    $("dash-replay").classList.toggle("hidden", !httpDash || !can("sql"));
    $("dash-opened").classList.toggle("hidden", !canOpened());
    if (!httpDash && !btBoard()) closeBT(false);
    document.querySelectorAll("#dash-presets button").forEach((b) => {
      const last = +b.dataset.last;
      b.classList.toggle("active", dash.last === last);
    });
    renderTitle();
    if (d) {
      const from = parseTs(d.from), to = parseTs(d.to), days = dayStr(from) !== dayStr(to);
      $("time-what").textContent = dash.last ? (document.querySelector(`#dash-presets [data-last="${dash.last}"]`) || {}).textContent || "Last " + fmtSpan(dash.last) : dash.from ? "Picked range" : "Newest logs";
      $("time-range").textContent = `${fmtWhen(from)} – ${fmtWhen(to, days)} UTC`;
    }
    // Not under the reader's hands: they may be typing there.
    if (d && !$("time-form").contains(document.activeElement)) {
      $("dash-from").value = toLocalInput(parseTs(d.from));
      $("dash-to").value = toLocalInput(parseTs(d.to));
      $("dash-from").min = $("dash-to").min = toLocalInput(parseTs(d.data_from));
      $("dash-from").max = $("dash-to").max = toLocalInput(new Date(parseTs(d.data_to).getTime() + 60000));
    }
    const chips = $("dash-filters");
    chips.replaceChildren();
    for (const [k, v] of Object.entries(dash.filter)) {
      if (k === "group" && d && d.groups.length > 1) continue; // shown by the picker
      if (k === "source" && sourceNames().length > 1) continue; // and so is this
      chips.append(el("span", { class: "chip", title: `${filterLabel(k)}: ${filterValue(k, v)}` },
        el("span", { class: "k", text: filterLabel(k) + ":" }), " ", el("span", { class: "v", text: filterValue(k, v) }),
        el("button", { class: "x", text: "×", title: "Remove this filter", onclick: () => {
          const filter = { ...dash.filter };
          delete filter[k];
          setDash({ ...dash, filter });
        } })));
    }
    const sel = $("dash-group");
    const groups = d ? d.groups.slice() : [];
    if (dash.filter.group && !groups.includes(dash.filter.group)) groups.unshift(dash.filter.group);
    sel.classList.toggle("hidden", groups.length < 2);
    sel.setAttribute("aria-label", L().group);
    sel.replaceChildren(el("option", { value: "", text: L().group_all }), ...groups.map((x) => el("option", { value: x, text: x })));
    sel.value = dash.filter.group || "";
    const ssel = $("dash-source"), sources = sourceNames();
    if (dash.filter.source && !sources.includes(dash.filter.source)) sources.unshift(dash.filter.source);
    ssel.classList.toggle("hidden", sources.length < 2);
    ssel.replaceChildren(el("option", { value: "", text: "All sources" }), ...sources.map((x) => el("option", { value: x, text: x })));
    ssel.value = dash.filter.source || "";
    const tsel = $("dash-table");
    const tables = d ? d.tables : [];
    tsel.classList.toggle("hidden", tables.length < 2);
    tsel.replaceChildren(...tables.map((x) => el("option", { value: x, text: logName(x) })));
    if (d) tsel.value = d.table;
    // What the range is compared with. A day or a week earlier overlaps
    // ranges longer than that, so those are off then.
    const csel = $("dash-compare"), custom = !!dash.compare && !COMPARE_NAMED.includes(dash.compare);
    const span = d ? parseTs(d.to) - parseTs(d.from) : 0;
    for (const o of csel.options) if (o.value === "day" || o.value === "week") o.disabled = span > (o.value === "day" ? 1 : 7) * 86400000;
    csel.value = custom ? "custom" : dash.compare || "previous";
    if (d && d.compare === "previous" && dash.compare) csel.value = "previous"; // fell back: see the note
    $("dash-compare-from").classList.toggle("hidden", !custom || (d && d.compare !== "custom"));
    if (d && d.compare === "custom") $("dash-compare-from").value = toLocalInput(parseTs(d.compare_from));
    csel.title = d ? `Compared with ${fmtWhen(parseTs(d.compare_from))} – ${fmtWhen(parseTs(d.compare_to), true)} UTC` + (d.compare_note ? "\n" + d.compare_note : "") : "";
    // Side by side: the period compared with, or another of the groups.
    // Groups only when there are two: with one, all of them is that one.
    const side = $("dash-side"), others = groups.length < 2 ? [] : groups.filter((x) => x !== (dash.filter.group || ""));
    if (dash.side.startsWith("group:") && !others.includes(dash.side.slice(6))) others.unshift(dash.side.slice(6));
    side.replaceChildren(el("option", { value: "", text: "off" }), el("option", { value: "compare", text: "the period compared with" }),
      ...(others.length ? [el("optgroup", { label: L().group }, ...others.map((x) => el("option", { value: "group:" + x, text: x })))] : []));
    side.value = dash.side;
  }
  // What side by side draws, for legends and tooltips; "" when it's off.
  function sideName(d = dashData) {
    const s = d && d.side;
    if (!s) return "";
    if (s.mode === "group") return s.group;
    return `${fmtWhen(parseTs(s.from))} – ${fmtWhen(parseTs(s.to), dayStr(parseTs(s.from)) !== dayStr(parseTs(s.to)))}`;
  }
  // How the figures name the period they are compared with.
  function compareName(d = dashData, long = false) {
    const c = d ? d.compare : "previous";
    if (c === "day") return long ? `the same ${spanOf(d)} a day earlier` : "vs a day earlier";
    if (c === "week") return long ? `the same ${spanOf(d)} a week earlier` : "vs a week earlier";
    if (c === "custom") return long ? `the ${spanOf(d)} from ${fmtWhen(parseTs(d.compare_from), true)} UTC` : `vs ${fmtWhen(parseTs(d.compare_from), true)}`;
    return long ? `the previous ${spanOf(d)}` : "vs before";
  }

  function renderDashboard() {
    const d = dashData;
    if (!d) return;
    const board = d.kind && d.kind !== "http";
    $("dash-charts").classList.toggle("hidden", board);
    $("board-charts").classList.toggle("hidden", !board);
    if (board) { loadCompare(); loadExplain(); return renderBoard(); }
    renderDashControls();
    $("lat-title").textContent = L().latency_chart;
    const from = parseTs(d.from), to = parseTs(d.to);
    const tot = rowsOf(d.panels.totals.result)[0];
    renderDashStatus();
    renderKpis(tot, (to - from) / 1000);
    renderSlos();
    renderCharts();
    renderPanels();
    renderEvents();
    loadCompare();
    loadExplain();
  }

  // The line above the figures: the range, its buckets and how long it
  // took, or that the lists are still coming.
  function renderDashStatus() {
    const d = dashData, from = parseTs(d.from), to = parseTs(d.to);
    const left = (d.pending || []).length;
    $("dash-status").textContent = `${fmtSpan((to - from) / 1000)} · ${fmtBucket(d.bucket_seconds)} buckets · ` +
      (left ? `charts in ${fmtMs(d.elapsed_ms)}, ${left} ${left === 1 ? "list" : "lists"} to come` : fmtMs(d.elapsed_ms)) +
      (d.compare_note ? " · " + d.compare_note : "") + (d.approx ? " · ≈ percentiles from per-minute summaries" : "");
    $("dash-status").title = d.approx ? APPROX_NOTE : "";
  }

  const rate = (n, of) => (of ? (100 * n) / of : null);
  // kpiKit draws figures into box, each with its change against the period
  // compared with, which had prevTotal rows.
  function kpiKit(box, prevTotal) {
    box.replaceChildren();
    // A change: relative for counts and times, in points for rates. bad: which way is worse.
    const delta = (cur, prev, kind, bad) => {
      if (!prevTotal || cur == null || prev == null) return el("span", { class: "delta muted", text: dashData.compare === "previous" ? "nothing before to compare" : "no logs then to compare" });
      let diff, text;
      if (kind === "pts") { diff = cur - prev; text = `${diff >= 0 ? "+" : "−"}${Math.abs(diff).toFixed(2)} pts`; }
      else { if (!prev) return el("span", { class: "delta muted", text: cur ? "new" : "none " + compareName() }); diff = (cur - prev) / prev; text = `${diff >= 0 ? "+" : "−"}${Math.abs(diff * 100).toFixed(0)}%`; }
      const small = Math.abs(diff) < 0.05; // under 0.05 points, or under 5%
      const cls = small ? "muted" : bad === 0 ? "" : (diff > 0) === (bad > 0) ? "bad" : "good";
      return el("span", { class: "delta " + cls, title: "Compared with " + compareName(dashData, true), text: text + " " + compareName() });
    };
    const tile = (label, value, sub, d, cls = "") => {
      const n = el("div", { class: "kpi " + cls },
        el("div", { class: "label", text: label }), el("div", { class: "value", text: value }),
        el("div", { class: "sub", text: sub }), d);
      box.append(n);
      return n;
    };
    return { delta, tile };
  }
  // Percentiles read from the per-minute summaries (long ranges of big
  // tables) are within a few percent, and say so with a ≈.
  const APPROX_NOTE = "Within a few percent: read from per-minute summaries of the logs, as the range is long. The counts are exact.";
  const approxSec = (v, on) => (on && v != null ? "≈ " : "") + fmtSec(v);
  // A list's percentiles read from hourly summaries: its p50_s, p95_s and
  // p99_s columns, marked ≈.
  const LIST_APPROX_NOTE = "≈ within a few percent: read from hourly summaries of the logs, as the range is long. The counts are exact.";
  // withNote is a hint, as a sentence, and then note, if any.
  const withNote = (hint, note) => !note ? hint || "" : !hint ? note : hint.replace(/([^.!?])$/, "$1.") + " " + note;
  // Port numbers and IDs are names, not amounts: no thousands separators.
  const isID = (col) => /(port|sid|_id)$/.test(col);
  const approxCols = (panel) => panel.result.columns.map((c) => !!panel.approx && /^p\d\d_s$/.test(c));

  function renderKpis(t, seconds) {
    const req = num(t.requests), prevReq = num(t.prev_requests);
    const { delta, tile } = kpiKit($("dash-kpis"), prevReq);
    const r5 = rate(num(t.s5xx), req), r4 = rate(num(t.s4xx), req);
    const p5 = rate(num(t.prev_s5xx), prevReq), p4 = rate(num(t.prev_s4xx), prevReq);
    tile("Requests", fmtCompact(req), `${(req / seconds).toFixed(req / seconds < 10 ? 2 : 0)} per second`, delta(req, prevReq, "rel", 0));
    tile("5xx errors", fmtPct(r5), `${fmtInt(num(t.s5xx))}` + (L().own_5xx ? ` · ${fmtInt(num(t.own_5xx))} ${L().own_5xx}` : " requests"), delta(r5, p5, "pts", 1), r5 >= 1 ? "alert" : "");
    tile("4xx errors", fmtPct(r4), `${fmtInt(num(t.s4xx))} requests`, delta(r4, p4, "pts", 1));
    const ap = !!dashData.approx;
    const pt = [tile("p95 response", approxSec(num(t.p95), ap), `p50 ${approxSec(num(t.p50), ap)} · ${L().latency}`, delta(num(t.p95), num(t.prev_p95), "rel", 1)),
      tile("p99 response", approxSec(num(t.p99), ap), "slowest 1% of requests", delta(num(t.p99), num(t.prev_p99), "rel", 1))];
    if (ap) pt.forEach((n) => { n.title = APPROX_NOTE; });
    tile("Clients", fmtCompact(num(t.clients)), `${fmtBytes(t.sent_bytes)} sent`, delta(num(t.clients), num(t.prev_clients), "rel", 0));
  }

  // Objectives (--slo): the error budget left over each one's own period, up
  // to the newest log entry, whatever range and filters are on show.
  const fmtRate = (r) => r >= 10 ? String(Math.round(r)) : String(+r.toFixed(1));
  const fmtGood = (v) => v >= 99.99 && v < 100 ? (Math.floor(v * 1000) / 1000).toFixed(3) + "%" : v >= 99 ? (Math.floor(v * 100) / 100).toFixed(2) + "%" : v.toFixed(1) + "%";
  const SLO_HELP = {
    ok: "Within budget, and not burning it fast.",
    "slow burn": "Spending the budget 6× faster than lasts the period, over the newest 6 hours and 30 minutes: 5% of a 30-day budget in 6 hours.",
    "fast burn": "Spending the budget 14.4× faster than lasts the period, over the newest hour and 5 minutes: 2% of a 30-day budget in an hour.",
    exhausted: "More bad ones in the period than the objective allows.",
    unknown: "Too few in the period to judge.",
  };
  function renderSlos() {
    const box = $("dash-slos"), list = dashData.slos || [];
    box.classList.toggle("hidden", !list.length);
    box.replaceChildren();
    for (const s of list) {
      const left = s.budget_left, state = s.state;
      const cls = state === "fast burn" || state === "exhausted" ? "bad" : state === "slow burn" || (left != null && left < 25) ? "warn" : state === "unknown" ? "muted" : "good";
      const period = s.period_days === 1 ? "1 day" : `${s.period_days} days`;
      // What is judged: requests, or on a board its connections or Lambda
      // runs. Its name starts with the kind of log, which its board needn't say.
      const unit = s.unit, what = `${unit} ${s.good_is}`;
      const name = s.logs && s.name.startsWith(s.logs + " ") ? s.name.slice(s.logs.length + 1) : s.name;
      const label = el("div", { class: "label" }, el("span", { text: `${name[0].toUpperCase()}${name.slice(1)} · ${period}` }));
      if (state !== "ok") label.append(el("span", { class: "slo-state " + cls, text: state }));
      const fill = el("div", { class: "slo-fill " + cls });
      fill.style.setProperty("--w", Math.max(0, Math.min(100, left || 0)).toFixed(1) + "%");
      const covered = s.covered_seconds || 0;
      const sub = s.good == null ? `No ${unit} in the period` :
        `${fmtGood(s.good)} good of ${fmtCompact(s.requests)} ${unit}` + (covered < s.period_days * 86400 * 0.99 ? ` · ${fmtSpan(covered)} of logs` : "");
      const burns = el("div", { class: "slo-burn" }, el("span", { class: "muted", text: "Burn" }));
      for (const b of s.burn) {
        burns.append(el("span", {
          class: "burn" + (b.rate == null ? " muted" : b.rate >= 6 ? " hot" : b.rate > 1 ? " warm" : ""),
          title: b.rate == null ? `${fmtInt(b.requests)} ${unit} in the newest ${b.window}: too few to judge` :
            `${fmtInt(b.bad)} of ${fmtInt(b.requests)} ${unit} bad in the newest ${b.window} of logs; 1× spends the budget exactly over ${period}`,
          text: `${b.window} ${b.rate == null ? "–" : fmtRate(b.rate) + "×"}`,
        }));
      }
      // An objective for one route, load balancer or function: a click
      // shows only its own.
      const own = { ...(s.filter || {}), ...(s.route ? { path: s.route } : {}) };
      const part = [s.route && `the requests to ${s.route}`, s.for].filter(Boolean).join(", ");
      const show = part && (() => setDash({ ...dash, filter: { ...dash.filter, ...own } }));
      const card = el("div", {
        class: "slo " + cls + (part ? " part" : ""),
        title: `${s.target}% of ${what}, over the ${period} up to the newest log entry, for ${part ? part + " in" : "all of"} ${s.table} (filters don't apply). ` +
          (left == null ? "" : `${fmtInt(s.bad)} bad of ${fmtInt(Math.floor(s.allowed))} allowed. `) + SLO_HELP[state] +
          (part ? " Click to see only these on the dashboard." : ""),
      }, label, el("div", { class: "value", text: left == null ? "–" : left >= 1 ? `${Math.floor(left)}% of budget left` : left > 0 ? "Under 1% of budget left" : "Budget spent" }),
      el("div", { class: "slo-bar" }, fill), el("div", { class: "sub", text: sub }), burns);
      if (show) {
        card.tabIndex = 0;
        card.setAttribute("role", "button");
        card.addEventListener("click", show);
        card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(); } });
      }
      box.append(card);
    }
  }

  // ---- charts
  const STATUS_SERIES = [
    { key: "s2xx", label: "2xx", cls: "c-2xx" }, { key: "s3xx", label: "3xx", cls: "c-3xx" },
    { key: "s4xx", label: "4xx", cls: "c-4xx" }, { key: "s5xx", label: "5xx", cls: "c-5xx" },
  ];
  const ERROR_SERIES = [{ key: "r5", label: "5xx %", cls: "c-5xx" }, { key: "r4", label: "4xx %", cls: "c-4xx" }];
  const LAT_SERIES = [{ key: "p50", label: "p50", cls: "c-p50" }, { key: "p95", label: "p95", cls: "c-p95" }, { key: "p99", label: "p99", cls: "c-p99" }];

  // 5xx by target over time: a row per target (the busiest, and the ones
  // with the most 5xx), a cell per heat bucket, darker the higher its 5xx
  // rate. A cell zooms to that target and time; a name filters by it.
  const HEAT_FULL = 25; // a 5xx rate (%) at or above this is the darkest
  function renderHeat(marks) {
    const fig = $("chart-heat"), plot = fig.querySelector(".plot");
    const p = dashData.panels.target_heat;
    const rows = p ? rowsOf(p.result) : [];
    const tcol = p ? p.result.columns[1] : "";
    const byTarget = new Map();
    for (const r of rows) {
      const k = String(r[tcol]);
      if (!byTarget.has(k)) byTarget.set(k, new Map());
      byTarget.get(k).set(parseTs(r.bucket).getTime(), { n: num(r.requests), e: num(r["5xx"]) });
    }
    fig.classList.toggle("hidden", byTarget.size === 0);
    $("heat-title").textContent = `5xx by ${L().target.toLowerCase()}`;
    plot.replaceChildren();
    if (!byTarget.size) return;
    const targets = [...byTarget.keys()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
    // Cells start where the server buckets from: the range start, down to the minute.
    const from = parseTs(dashData.heat_from || dashData.from).getTime(), to = parseTs(dashData.to).getTime();
    const step = dashData.heat_seconds * 1000, n = Math.max(1, Math.ceil((to - from) / step));
    const ts = parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--ts")) || 1;
    const rowH = Math.round(18 * ts), T = 4, B = Math.round(20 * ts), R = 10;
    // A redacted report shows labels (target-7f3a9c21:8080), longer than most addresses.
    const Lw = Math.min(260, Math.round(8 + 7 * ts * Math.max(...targets.map((t) => Math.min(redactOn ? Math.max(t.length, 21) : t.length, 32)))));
    const W = Math.max(320, plot.clientWidth), H = T + rowH * targets.length + B;
    const cw = (W - Lw - R) / n;
    const svg = svgEl("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "chart-svg heat-svg" });
    let worst = null;
    targets.forEach((tg, ri) => {
      const y = T + ri * rowH;
      const label = svgEl("text", { x: Lw - 6, y: y + rowH * 0.7, "text-anchor": "end", class: "heat-label" });
      label.textContent = visible(tg.length > 32 ? tg.slice(0, 31) + "…" : tg);
      redactAs(label, "target", tg, 32);
      label.addEventListener("click", () => addFilter("target", tg));
      label.append(svgEl("title"));
      label.lastChild.textContent = visible(`${tg}: click to see only this ${L().target.toLowerCase()}`);
      svg.append(label);
      const cells = byTarget.get(tg);
      for (let i = 0; i < n; i++) {
        const t = from + i * step, c = cells.get(t);
        if (!c || !c.n) continue;
        const rate = (100 * c.e) / c.n;
        const rect = svgEl("rect", { x: (Lw + i * cw + 0.5).toFixed(1), y: y + 1, width: Math.max(1, cw - 1).toFixed(1), height: rowH - 2, rx: 2,
          class: "heat-cell" + (c.e ? " bad" : "") });
        if (c.e) rect.setAttribute("fill-opacity", (0.3 + 0.7 * Math.min(1, rate / HEAT_FULL)).toFixed(2));
        if (c.e && (!worst || rate > worst.rate)) worst = { rate, tg, t };
        const end = new Date(Math.min(t + step, to));
        rect.addEventListener("mousemove", (ev) => showTip(ev, el("div", { class: "th", text: `${tg} · ${fmtWhen(new Date(t))} – ${hhmm(end)} UTC` }),
          tipRow("", "Requests", fmtInt(c.n)), tipRow("c-5xx", "5xx", fmtInt(c.e)), tipRow("c-5xx", "5xx rate", fmtPct(rate)),
          el("div", { class: "muted", text: "Click to zoom in on this " + L().target.toLowerCase() + " then" })));
        rect.addEventListener("mouseleave", hideTip);
        rect.addEventListener("click", () => { hideTip(); setDash({ ...dash, last: 0, from: new Date(t).toISOString(), to: end.toISOString(), filter: { ...dash.filter, target: tg } }); });
        svg.append(rect);
      }
    });
    // Events, and the time axis: a few labels.
    for (const m of marks) {
      const x = Lw + ((m.time.getTime() - from) / step) * cw;
      if (x >= Lw && x <= W - R) svg.append(svgEl("line", { x1: x, x2: x, y1: T, y2: T + rowH * targets.length, class: "mark" + markClass(m) }));
    }
    const every = Math.max(1, Math.ceil(n / Math.floor((W - Lw) / (90 * ts))));
    const multiDay = dayStr(new Date(from)) !== dayStr(new Date(to - 1));
    for (let i = 0; i < n; i += every) {
      const t = new Date(from + i * step);
      const tx = svgEl("text", { x: Lw + i * cw, y: H - 6, class: "axis" });
      tx.textContent = dashData.heat_seconds >= 86400 ? dayStr(t) : multiDay ? fmtWhen(t, true) : hhmm(t);
      svg.append(tx);
    }
    plot.append(svg);
    $("heat-note").textContent = worst ? `worst: ${visible(worst.tg)} at ${fmtWhen(new Date(worst.t), true)}, ${fmtPct(worst.rate)} 5xx` : "no 5xx";
  }
  // The latency heatmap's bands, from the edges the server gives: band 0
  // is under the first edge, the last is the last edge and slower.
  const fmtEdge = (v) => v < 1 ? `${+(v * 1000).toPrecision(3)} ms` : `${+v.toPrecision(3)} s`;
  function bandLabel(edges, i) {
    if (i === 0) return `<${fmtEdge(edges[0])}`;
    if (i >= edges.length) return `≥${fmtEdge(edges[edges.length - 1])}`;
    const lo = fmtEdge(edges[i - 1]), hi = fmtEdge(edges[i]);
    return lo.split(" ")[1] === hi.split(" ")[1] ? `${lo.split(" ")[0]}–${hi}` : `${lo}–${hi}`;
  }
  // The response-time filter for a band: lo-hi in seconds, an end left out.
  const bandFilter = (edges, i) => (i === 0 ? "" : String(edges[i - 1])) + "-" + (i >= edges.length ? "" : String(edges[i]));
  // How long requests took, over time: each column is a slice of the range,
  // each row a band of response times, shaded by the share of that slice's
  // requests in it, so two speeds of request or a pile-up at a timeout show
  // up where a p95 line smooths them over.
  function renderLatHeat(marks) {
    const fig = $("chart-latheat"), plot = fig.querySelector(".plot");
    const p = dashData.panels.latency_heat, edges = dashData.latency_edges || [];
    const rows = p ? rowsOf(p.result) : [];
    fig.classList.toggle("hidden", rows.length === 0 || !edges.length);
    plot.replaceChildren();
    $("latheat-note").textContent = "";
    if (!rows.length || !edges.length) return;
    // Cells start where the server buckets from: the range start, down to the minute.
    const from = parseTs(dashData.heat_from || dashData.from).getTime(), to = parseTs(dashData.to).getTime();
    const step = dashData.heat_seconds * 1000, n = Math.max(1, Math.ceil((to - from) / step));
    const cells = new Map(), colTotal = new Map(), bandTotal = new Map();
    let lo = Infinity, hi = -1, all = 0;
    for (const r of rows) {
      const t = parseTs(r.bucket).getTime(), b = num(r.band), c = { n: num(r.requests), e: num(r["5xx"]) };
      cells.set(t + ":" + b, c);
      colTotal.set(t, (colTotal.get(t) || 0) + c.n);
      bandTotal.set(b, (bandTotal.get(b) || 0) + c.n);
      lo = Math.min(lo, b); hi = Math.max(hi, b); all += c.n;
    }
    const bands = [];
    for (let b = hi; b >= lo; b--) bands.push(b); // slowest at the top
    const ts = parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--ts")) || 1;
    const rowH = Math.round(14 * ts), T = 4, B = Math.round(20 * ts), R = 10;
    const Lw = Math.round(14 + 7.2 * ts * Math.max(...bands.map((b) => bandLabel(edges, b).length)));
    const W = Math.max(320, plot.clientWidth), H = T + rowH * bands.length + B;
    const cw = (W - Lw - R) / n;
    const svg = svgEl("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "chart-svg heat-svg" });
    bands.forEach((b, ri) => {
      const y = T + ri * rowH;
      if (ri % (bands.length > 10 ? 2 : 1) === 0 || ri === bands.length - 1) {
        const label = svgEl("text", { x: Lw - 6, y: y + rowH * 0.75, "text-anchor": "end", class: "heat-label band" });
        label.textContent = bandLabel(edges, b);
        svg.append(label);
      }
      for (let i = 0; i < n; i++) {
        const t = from + i * step, c = cells.get(t + ":" + b);
        if (!c || !c.n) continue;
        const share = c.n / (colTotal.get(t) || 1);
        const bad = c.e * 2 >= c.n;
        const rect = svgEl("rect", { x: (Lw + i * cw + 0.5).toFixed(1), y: y + 0.5, width: Math.max(1, cw - 1).toFixed(1), height: rowH - 1, rx: 1.5,
          class: "latheat-cell" + (bad ? " bad" : ""), "fill-opacity": (0.12 + 0.88 * Math.sqrt(share)).toFixed(2) });
        const end = new Date(Math.min(t + step, to));
        rect.addEventListener("mousemove", (ev) => showTip(ev, el("div", { class: "th", text: `${bandLabel(edges, b)} · ${fmtWhen(new Date(t))} – ${hhmm(end)} UTC` }),
          tipRow("", "Requests", fmtInt(c.n)), tipRow("", "Share of the requests then", fmtPct(100 * share)),
          tipRow("c-5xx", "5xx", fmtInt(c.e)),
          el("div", { class: "muted", text: "Click to see only these requests" })));
        rect.addEventListener("mouseleave", hideTip);
        rect.addEventListener("click", () => {
          hideTip();
          setDash({ ...dash, last: 0, from: new Date(t).toISOString(), to: end.toISOString(), filter: { ...dash.filter, latency: bandFilter(edges, b) } });
        });
        svg.append(rect);
      }
    });
    for (const m of marks) {
      const x = Lw + ((m.time.getTime() - from) / step) * cw;
      if (x >= Lw && x <= W - R) svg.append(svgEl("line", { x1: x, x2: x, y1: T, y2: T + rowH * bands.length, class: "mark" + markClass(m) }));
    }
    const every = Math.max(1, Math.ceil(n / Math.floor((W - Lw) / (90 * ts))));
    const multiDay = dayStr(new Date(from)) !== dayStr(new Date(to - 1));
    for (let i = 0; i < n; i += every) {
      const t = new Date(from + i * step);
      const tx = svgEl("text", { x: Lw + i * cw, y: H - 6, class: "axis" });
      tx.textContent = dashData.heat_seconds >= 86400 ? dayStr(t) : multiDay ? fmtWhen(t, true) : hhmm(t);
      svg.append(tx);
    }
    plot.append(svg);
    // The busiest band, and how many took a second or more.
    let top = lo;
    for (const [b, c] of bandTotal) if (c > bandTotal.get(top)) top = b;
    const sec = edges.indexOf(1);
    let slow = 0;
    for (const [b, c] of bandTotal) if (sec >= 0 && b > sec) slow += c;
    $("latheat-note").textContent = `most at ${bandLabel(edges, top)}` + (slow ? ` · ${fmtPct((100 * slow) / all)} took 1 s or more` : "");
  }
  // Where the time goes: the parts of a request's time, as the format names them.
  const phaseSeries = () => (dashData.phases || []).slice(0, 3).map((name, i) => ({ key: "ph" + i, label: name, cls: "c-ph" + i }));
  // Each part's share of all the time in the range: the buckets' averages
  // weighted by their requests.
  function phaseShare(pts) {
    const ser = phaseSeries();
    const tot = ser.map((s) => pts.reduce((a, p) => a + (p[s.key] || 0) * p.requests, 0));
    const all = tot.reduce((a, b) => a + b, 0);
    if (!all) return "";
    const pct = (x) => { const v = (100 * x) / all; return v > 0 && v < 1 ? "<1%" : Math.round(v) + "%"; };
    return "share of the time: " + ser.map((s, i) => `${s.label} ${pct(tot[i])}`).join(" · ");
  }
  function seriesPoints() {
    const base = new Map();
    const bp = dashData.panels.baseline;
    for (const r of bp ? rowsOf(bp.result) : []) {
      base.set(parseTs(r.bucket).getTime(), { days: num(r.days), reqLo: num(r.req_lo), reqMid: num(r.req_mid), reqHi: num(r.req_hi),
        r5Lo: num(r.r5_lo), r5Hi: num(r.r5_hi), p95Lo: num(r.p95_lo), p95Hi: num(r.p95_hi) });
    }
    const side = sideRows((r) => {
      const req = num(r.requests);
      return { requests: req, s5xx: num(r.s5xx), r5: req ? (100 * num(r.s5xx)) / req : null, p95: num(r.p95) };
    });
    return rowsOf(dashData.panels.series.result).map((r) => {
      const req = num(r.requests), t = parseTs(r.bucket);
      const p = { t, requests: req, s2xx: num(r.s2xx), s3xx: num(r.s3xx), s4xx: num(r.s4xx), s5xx: num(r.s5xx),
        own5: num(r.own_5xx), r5: req ? (100 * num(r.s5xx)) / req : null, r4: req ? (100 * num(r.s4xx)) / req : null,
        p50: num(r.p50), p95: num(r.p95), p99: num(r.p99), ph0: num(r.ph0), ph1: num(r.ph1), ph2: num(r.ph2), base: base.get(t.getTime()) || null,
        side: side.get(t.getTime()) || null };
      p.out = outsideNormal(p);
      return p;
    });
  }
  // Side by side's buckets by the time of the range's they are drawn on,
  // each made into a point by pick; empty when it's off.
  function sideRows(pick) {
    const out = new Map(), sp = dashData.side && dashData.panels.side_series;
    for (const r of sp ? rowsOf(sp.result) : []) out.set(parseTs(r.bucket).getTime(), pick(r));
    return out;
  }
  // The values side by side draws on a chart: a dashed line of key.
  const sideLine = (pts, key, cls) => pts.some((p) => p.side) ? [{ cls, values: pts.map((p) => p.side ? p.side[key] : null) }] : [];

  // Where a bucket is outside its normal range: past it by more than chance
  // would put it. With a range from a few days, one more day lands past the
  // highest one time in eight, so a bucket must clear a margin for the noise
  // in its own count: two standard errors for a rate, twice the square root
  // for a count, a quarter for a percentile. The last bucket may be partial,
  // so fewer requests there is not a drop.
  function outsideNormal(p) {
    const b = p.base, out = {};
    if (!b) return out;
    const n = p.requests;
    if (n > Math.max(b.reqHi * 1.1, b.reqHi + 2 * Math.sqrt(b.reqHi)) && n - b.reqHi >= 5) out.requests = "above";
    else if (n < Math.min(b.reqLo / 1.1, b.reqLo - 2 * Math.sqrt(b.reqLo)) && b.reqLo - n >= 5 &&
      p.t.getTime() + dashData.bucket_seconds * 1000 <= parseTs(dashData.data_to).getTime() - 1000) out.requests = "below";
    if (p.r5 != null && b.r5Hi != null && n >= 20 && p.s5xx >= 3) {
      const h = Math.max(b.r5Hi, 0.5) / 100;
      if (p.r5 > 100 * (h + 2 * Math.sqrt((h * (1 - h)) / n))) out.r5 = "above";
    }
    if (p.p95 != null && b.p95Hi != null && n >= 20 && p.p95 > b.p95Hi * 1.25) out.p95 = "above";
    return out;
  }

  // The normal range of one figure, for a chart: lo/hi per bucket, and the
  // buckets outside it with the value to mark.
  function normalBand(pts, lo, hi, key, at) {
    if (!pts.some((p) => p.base)) return null;
    return { lo: pts.map((p) => p.base ? p.base[lo] : null), hi: pts.map((p) => p.base ? p.base[hi] : null),
      out: pts.map((p) => p.out[key] ? { v: p[at], dir: p.out[key] } : null) };
  }

  // A sentence on what was outside the normal range, for "What changed".
  function normalSummary() {
    const bp = dashData.panels.baseline;
    if (!bp) return "";
    const pts = charts.pts || seriesPoints();
    if (!pts.some((p) => p.base)) return " No normal range for the time of day yet: it needs logs from 3 earlier days at these times.";
    const unit = fmtBucketShort(dashData.bucket_seconds), n = pts.filter((p) => p.base).length;
    const count = (k, dir) => pts.filter((p) => p.out[k] === dir).length;
    const parts = [];
    const up = count("requests", "above"), down = count("requests", "below");
    if (up) parts.push(`more requests than usual in ${up}`);
    if (down) parts.push(`fewer requests than usual in ${down}`);
    if (count("r5", "above")) parts.push(`a higher 5xx rate in ${count("r5", "above")}`);
    if (count("p95", "above")) parts.push(`a slower p95 in ${count("p95", "above")}`);
    const days = Math.max(...pts.map((p) => p.base ? p.base.days : 0));
    const vs = `the same time on the previous ${days} days`;
    return parts.length ? ` Against ${vs}: ${parts.join(", ")} of ${n} ${unit} buckets.` : ` Every ${unit} bucket is within ${vs}.`;
  }

  // Round axis bounds and step covering lo..hi (and 0).
  function niceScale(lo, hi) {
    lo = Math.min(0, lo || 0); hi = Math.max(0, hi || 0);
    if (hi === lo) hi = lo + 1;
    const raw = (hi - lo) / 4, mag = 10 ** Math.floor(Math.log10(raw));
    const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw);
    return { min: Math.floor(lo / step) * step, max: Math.ceil(hi / step) * step, step };
  }

  // plotChart draws an SVG chart of n points into plot, shared by the
  // dashboard and query results. series: [{ label, cls, values }].
  // kind: "line", "bar" (grouped) or "stack". label(i): the x label of point i.
  // Callbacks get point indexes: onHover(i, event) (i = -1 on leave),
  // onSelect(a, b, event) after a drag, onClick(i).
  // marks: events to draw, [{pos (in buckets from the left), label, link}];
  // markLabels: write their labels (on one chart of a stack is enough).
  // band: a normal range drawn behind, { lo: [], hi: [], out: [{ v, dir } | null] }.
  // spans: stretches shaded behind, [{ a, b }] in buckets from the left.
  // overlay: dashed lines over the chart, [{ cls, values }] (side by side).
  function plotChart(plot, { n, series, kind = "line", label, fmtY = String, height = 150, onHover, onSelect, onClick, onMark, marks = [], markLabels = false, band = null, spans = [], overlay = [] }) {
    plot.replaceChildren();
    // Room for the axis labels grows with the text size.
    const ts = parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--ts")) || 1;
    const L = Math.round(60 * ts), R = 10, T = 8, B = Math.round(22 * ts);
    const W = Math.max(320, plot.clientWidth), H = height;
    const pw = W - L - R, ph = H - T - B;
    const svg = svgEl("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "chart-svg" });
    let lo = 0, hi = 0;
    for (let i = 0; i < n; i++) {
      if (kind === "stack") hi = Math.max(hi, series.reduce((a, s) => a + (s.values[i] || 0), 0));
      else for (const s of series) { const v = s.values[i]; if (v != null) { hi = Math.max(hi, v); lo = Math.min(lo, v); } }
      if (band && band.hi[i] != null) hi = Math.max(hi, band.hi[i]);
      for (const o of overlay) if (o.values[i] != null) hi = Math.max(hi, o.values[i]);
    }
    const sc = niceScale(lo, hi);
    const y = (v) => T + ph - ((v - sc.min) / (sc.max - sc.min)) * ph;
    const bw = pw / Math.max(n, 1);
    const x = (i) => L + i * bw;
    for (let v = sc.min; v <= sc.max + sc.step / 2; v += sc.step) {
      svg.append(svgEl("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "grid-line" + (Math.abs(v) < sc.step / 1e6 ? " zero" : "") }));
      const t = svgEl("text", { x: L - 6, y: y(v) + 3.5 * ts, class: "axis", "text-anchor": "end" });
      t.textContent = fmtY(Math.abs(v) < sc.step / 1e6 ? 0 : v);
      svg.append(t);
    }
    // X labels: about one per 110px (at default text size), truncated to fit.
    const every = Math.max(1, Math.ceil((110 * ts) / bw));
    const maxChars = Math.max(4, Math.floor((every * bw - 8) / (6.2 * ts)));
    for (let i = 0; i < n; i += every) {
      if (x(i) + bw / 2 > W - R - 34 * ts && i) break; // would run off the right edge
      let s = label(i);
      if (s == null) continue;
      s = String(s);
      if (s.length > maxChars) s = s.slice(0, maxChars - 1) + "…";
      const t = svgEl("text", { x: x(i) + bw / 2, y: H - 6 * ts, class: "axis", "text-anchor": "middle" });
      t.textContent = visible(s);
      svg.append(t);
    }
    const base = y(Math.max(sc.min, 0));
    for (const s of spans) {
      const a = Math.max(0, s.a), b = Math.min(n, s.b);
      if (b > a) svg.append(svgEl("rect", { x: x(a), y: T, width: Math.max(1, (b - a) * bw), height: ph, class: "fired-span" }));
    }
    if (band) {
      // One shape per run of buckets that have a range, stepped like the bars.
      let top = [], bottom = [];
      const flush = () => {
        if (top.length) svg.append(svgEl("path", { d: "M" + top.concat(bottom.reverse()).map(([px, py]) => px.toFixed(1) + " " + py.toFixed(1)).join("L") + "Z", class: "band" }));
        top = []; bottom = [];
      };
      for (let i = 0; i < n; i++) {
        if (band.lo[i] == null || band.hi[i] == null) { flush(); continue; }
        const a = kind === "line" ? x(i) + bw / 2 : x(i), b = kind === "line" ? a : x(i) + bw;
        const yh = y(band.hi[i]), yl = y(band.lo[i]);
        top.push([a, yh]); bottom.push([a, yl]);
        if (b !== a) { top.push([b, yh]); bottom.push([b, yl]); }
      }
      flush();
    }
    if (kind === "stack") {
      const gap = bw > 4 ? Math.min(2, bw * 0.15) : 0;
      for (let i = 0; i < n; i++) {
        let acc = 0;
        for (const s of series) {
          const v = s.values[i] || 0;
          if (v <= 0) continue;
          const y0 = y(acc), y1 = y(acc + v);
          svg.append(svgEl("rect", { x: x(i) + gap / 2, y: y1, width: Math.max(0.6, bw - gap), height: Math.max(0.5, y0 - y1), class: s.cls }));
          acc += v;
        }
      }
    } else if (kind === "bar") {
      const gap = bw > 6 ? Math.min(6, bw * 0.2) : 0;
      const sw = Math.max(0.6, (bw - gap) / series.length);
      for (let i = 0; i < n; i++) {
        series.forEach((s, k) => {
          const v = s.values[i];
          if (v == null) return;
          const yv = y(v);
          svg.append(svgEl("rect", { x: x(i) + gap / 2 + k * sw, y: Math.min(yv, base), width: sw, height: Math.max(0.5, Math.abs(base - yv)), class: s.cls }));
        });
      }
    }
    // A line through the buckets' middles, broken where a value is missing;
    // a value alone is a dot.
    const drawLine = (values, cls) => {
      let d = "", pen = false;
      const lone = [];
      for (let i = 0; i < n; i++) {
        const v = values[i];
        if (v == null) { pen = false; continue; }
        const px = x(i) + bw / 2, py = y(v);
        if (!pen && (i + 1 >= n || values[i + 1] == null)) lone.push([px, py]);
        d += (pen ? "L" : "M") + px.toFixed(1) + " " + py.toFixed(1);
        pen = true;
      }
      if (d) svg.append(svgEl("path", { d, class: "line " + cls }));
      for (const [px, py] of lone) svg.append(svgEl("circle", { cx: px, cy: py, r: 2.2, class: "dot " + cls }));
    };
    if (kind !== "stack" && kind !== "bar") for (const s of series) drawLine(s.values, s.cls);
    for (const o of overlay) drawLine(o.values, "side " + o.cls);
    if (band) {
      for (let i = 0; i < n; i++) {
        const o = band.out[i];
        if (!o || o.v == null) continue;
        const r = Math.max(2.5, Math.min(4, bw / 3));
        svg.append(svgEl("circle", { cx: x(i) + bw / 2, cy: Math.max(T + r, y(o.v) - (kind === "stack" && o.dir === "above" ? r + 1 : 0)), r, class: "out-dot " + o.dir }));
      }
    }
    marks.forEach((m, k) => {
      const mx = L + m.pos * bw, cls = markClass(m);
      svg.append(svgEl("line", { x1: mx, x2: mx, y1: T, y2: T + ph, class: "mark" + cls }),
        svgEl("path", { d: `M${(mx - 4).toFixed(1)} ${T}h8l-4 5z`, class: "mark-flag" + cls }));
      if (!markLabels) return;
      // As much of the label as fits before the next event's line.
      const room = (k + 1 < marks.length ? L + marks[k + 1].pos * bw : W - R) - mx - 8;
      const chars = Math.min(32, Math.floor(room / (6 * ts)));
      if (chars < 4) return;
      const t = svgEl("text", { x: mx + 4, y: T + 14 * ts, class: "mark-label" });
      t.textContent = visible([...m.label].length > chars ? [...m.label].slice(0, chars - 1).join("") + "…" : m.label);
      redactAs(t, "", m.label, chars);
      svg.append(t);
    });
    const guide = svgEl("rect", { class: "guide hidden", y: T, height: ph });
    const sel = svgEl("rect", { class: "selection hidden", y: T, height: ph });
    const hit = svgEl("rect", { x: L, y: T, width: pw, height: ph, class: "hit" + (onSelect || onClick ? " zoomable" : "") });
    svg.append(guide, sel, hit);
    plot.append(svg);
    const chart = {
      showGuide(i) {
        if (i < 0) { guide.classList.add("hidden"); return; }
        guide.setAttribute("x", x(i));
        guide.setAttribute("width", Math.max(1, bw));
        guide.classList.remove("hidden");
      },
      showSelection(a, b) {
        if (a < 0) { sel.classList.add("hidden"); return; }
        sel.setAttribute("x", x(a));
        sel.setAttribute("width", (b - a + 1) * bw);
        sel.classList.remove("hidden");
      },
    };
    const idx = (ev) => {
      const r = svg.getBoundingClientRect();
      return Math.min(n - 1, Math.max(0, Math.floor((ev.clientX - r.left - L) / bw)));
    };
    let dragFrom = -1;
    hit.addEventListener("mousemove", (ev) => {
      const i = idx(ev);
      if (onHover) onHover(i, ev);
      if (dragFrom >= 0 && onSelect) chart.onDrag && chart.onDrag(Math.min(dragFrom, i), Math.max(dragFrom, i));
    });
    hit.addEventListener("mouseleave", () => onHover && onHover(-1));
    if (onSelect || onClick) {
      hit.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        if (ev.shiftKey && onMark) return onMark(idx(ev));
        dragFrom = idx(ev);
        const up = (e2) => {
          document.removeEventListener("mouseup", up);
          const a = Math.min(dragFrom, idx(e2)), b = Math.max(dragFrom, idx(e2));
          dragFrom = -1;
          if (chart.onDrag) chart.onDrag(-1);
          if (b > a && onSelect) onSelect(a, b, e2);
          else if (b === a && onClick) onClick(a);
        };
        document.addEventListener("mouseup", up);
      });
    }
    return chart;
  }

  // Places the shared tooltip near the pointer.
  function showTip(ev, ...rows) {
    const tip = $("dash-tip");
    tip.replaceChildren(...rows);
    tip.classList.remove("hidden");
    const r = tip.getBoundingClientRect();
    let left = ev.clientX + 14, top = ev.clientY + 14;
    if (left + r.width > innerWidth - 8) left = ev.clientX - r.width - 14;
    if (top + r.height > innerHeight - 8) top = innerHeight - r.height - 8;
    tip.style.left = left + "px";
    tip.style.top = top + "px";
  }
  const hideTip = () => $("dash-tip").classList.add("hidden");
  const tipRow = (cls, label, value) => el("div", { class: "tr" }, el("i", { class: cls }), el("span", { text: label }), el("b", { text: value }));

  const charts = [];
  function renderCharts() {
    if (dashData.kind && dashData.kind !== "http") return renderBoardCharts();
    const pts = seriesPoints();
    charts.length = 0;
    const bucketMs = dashData.bucket_seconds * 1000;
    // Events, placed by time: a bucket's start is a whole number.
    const t0 = pts.length ? pts[0].t.getTime() : 0;
    const marks = currentMarks().map((m) => ({ ...m, pos: (m.time.getTime() - t0) / bucketMs }))
      .filter((m) => m.pos >= 0 && m.pos < pts.length);
    const spans = btSpans(t0, bucketMs).filter((s) => s.b > 0 && s.a < pts.length);
    const bands = {
      requests: normalBand(pts, "reqLo", "reqHi", "requests", "requests"),
      errors: normalBand(pts, "r5Lo", "r5Hi", "r5", "r5"),
      latency: normalBand(pts, "p95Lo", "p95Hi", "p95", "p95"),
    };
    // Side by side: its requests, 5xx rate and p95, dashed.
    const overlays = { requests: sideLine(pts, "requests", "c-side"), errors: sideLine(pts, "r5", "c-5xx"), latency: sideLine(pts, "p95", "c-p95") };
    charts.push(drawChart($("chart-requests"), pts, STATUS_SERIES, { stacked: true, fmt: fmtCompact, marks, markLabels: true, band: bands.requests, spans, overlay: overlays.requests }));
    charts.push(drawChart($("chart-errors"), pts, ERROR_SERIES, { fmt: (v) => fmtPct(v), marks, band: bands.errors, spans, overlay: overlays.errors }));
    charts.push(drawChart($("chart-latency"), pts, LAT_SERIES, { fmt: fmtSec, marks, band: bands.latency, spans, overlay: overlays.latency }));
    const phases = phaseSeries();
    $("chart-phases").classList.toggle("hidden", !phases.length);
    if (phases.length) charts.push(drawChart($("chart-phases"), pts, phases, { stacked: true, fmt: fmtSec, marks, spans }));
    $("phase-share").textContent = phases.length ? phaseShare(pts) : "";
    renderHeat(marks);
    renderLatHeat(marks);
    const bandName = { requests: "normal range", errors: "normal 5xx %", latency: "normal p95" };
    for (const [id, series] of [["requests", STATUS_SERIES], ["errors", ERROR_SERIES], ["latency", LAT_SERIES], ["phases", phases]]) {
      const lg = document.querySelector(`.legend[data-for="${id}"]`);
      lg.replaceChildren(...series.map((s) => el("span", { class: "lg" }, el("i", { class: s.cls }), s.label)));
      if (bands[id]) {
        const days = Math.max(...pts.map((p) => p.base ? p.base.days : 0));
        const approx = id === "latency" && dashData.approx_band ? " Its p95 is read from per-minute summaries, within a few percent." : "";
        lg.append(el("span", { class: "lg", title: `The lowest to highest at the same time of day over the previous ${days} days of logs. A dot marks a ${fmtBucketShort(dashData.bucket_seconds)} well outside it.` + approx },
          el("i", { class: "c-band" }), bandName[id]));
      }
      if (overlays[id] && overlays[id].length) lg.append(sideLegend({ requests: "requests", errors: "5xx %", latency: "p95" }[id], overlays[id][0].cls));
      if (id === "latency" && dashData.approx) lg.append(el("span", { class: "lg muted", title: APPROX_NOTE, text: "≈ from per-minute summaries" }));
      if (id === "errors" && spans.length) lg.append(firedLegend());
    }
    let peak = -1;
    pts.forEach((p, i) => { if (p.s5xx > 0 && (peak < 0 || p.r5 > pts[peak].r5)) peak = i; });
    $("dash-peak").textContent = peak < 0 ? "no 5xx errors" :
      `worst ${fmtBucketShort(dashData.bucket_seconds)}: ${fmtPct(pts[peak].r5)} 5xx at ${fmtWhen(pts[peak].t, true)}`;
    charts.pts = pts;
    charts.bucketMs = bucketMs;
  }

  // The legend's entry for the shading of Test an alert.
  const firedLegend = () => el("span", { class: "lg", title: "When the rule tested (Test an alert) would have been firing" },
    el("i", { class: "c-fired" }), "would have fired: " + btShown.rule);

  // The legend's entry for side by side's dashed line of what, in its
  // colour (cls) when it is one series'.
  function sideLegend(what, cls = "") {
    const d = dashData, name = sideName(d);
    const title = d.side.mode === "group" ? `Dashed: ${what} for ${name}, over the same range and filters` :
      `Dashed: ${what} from ${name} UTC (${compareName(d)}), moved onto the same times`;
    return el("span", { class: "lg side-lg", title }, el("i", { class: "side-swatch " + cls }), `${what}: ${d.side.mode === "group" ? name : compareName(d)}`);
  }
  // The tooltip's rows for side by side's bucket.
  function sideTip(p, rows) {
    if (!p.side) return [];
    const d = dashData, at = d.side.mode === "compare" ? new Date(p.t.getTime() - (parseTs(d.from) - parseTs(d.side.from))) : null;
    return [el("div", { class: "tip-sub", text: d.side.mode === "group" ? `Beside: ${sideName(d)}` : `Beside: ${fmtWhen(at)} UTC (${compareName(d)})` }),
      ...rows.map(([label, v]) => tipRow("side-swatch", label, v))];
  }
  function drawChart(fig, pts, series, { stacked = false, fmt, marks, markLabels, band, spans, overlay }) {
    const n = pts.length;
    const multiDay = n && dayStr(pts[0].t) !== dayStr(pts[n - 1].t);
    const chart = plotChart(fig.querySelector(".plot"), {
      n, kind: stacked ? "stack" : "line", fmtY: fmt,
      series: series.map((s) => ({ ...s, values: pts.map((p) => p[s.key]) })),
      label: (i) => dashData.bucket_seconds >= 86400 ? dayStr(pts[i].t) : multiDay ? fmtWhen(pts[i].t, true) : hhmm(pts[i].t),
      onHover: (i, ev) => setHover(i, ev),
      onSelect: (a, b, ev) => {
        const from = pts[a].t, to = new Date(Math.min(pts[b].t.getTime() + charts.bucketMs, parseTs(dashData.to).getTime()));
        // Explain the stretch, or zoom in on it.
        openSelMenu(from, to, ev, a, b);
      },
      onClick: (i) => zoomAround(i),
      onMark: (i) => openEvents(pts[i].t),
      marks, markLabels, band, spans, overlay,
    });
    chart.onDrag = (a, b) => { for (const c of charts) c.showSelection(a, b); };
    return chart;
  }

  // A click on a bucket: the few buckets around it, which the server then
  // draws at a finer resolution.
  function zoomAround(i) {
    const pts = charts.pts, bm = charts.bucketMs;
    if (!pts[i] || bm <= 60000 && pts.length <= 15) return;
    const start = Math.max(pts[0].t.getTime(), pts[i].t.getTime() - 2 * bm);
    const end = Math.min(parseTs(dashData.to).getTime(), pts[i].t.getTime() + 3 * bm);
    zoomTo(new Date(start), new Date(end));
  }

  function setHover(i, ev) {
    hoverI = i;
    for (const c of charts) c.showGuide(i);
    if (i < 0) { hideTip(); return; }
    const p = charts.pts[i];
    const end = new Date(p.t.getTime() + charts.bucketMs);
    if (dashData.kind && dashData.kind !== "http") return boardTip(ev, p, end);
    const fired = btFiring(p.t, end);
    showTip(ev,
      el("div", { class: "th", text: `${fmtWhen(p.t)} – ${hhmm(end)} UTC` }),
      ...(fired ? [el("div", { class: "bt-tip", text: "Would have fired: " + btShown.rule })] : []),
      tipRow("", "Requests", fmtInt(p.requests)),
      ...STATUS_SERIES.filter((s) => p[s.key]).map((s) => tipRow(s.cls, s.label, fmtInt(p[s.key]))),
      ...(p.own5 ? [tipRow("c-5xx", "5xx " + L().own_5xx, fmtInt(p.own5))] : []),
      tipRow("c-5xx", "5xx rate", fmtPct(p.r5)), tipRow("c-4xx", "4xx rate", fmtPct(p.r4)),
      ...LAT_SERIES.map((s) => tipRow(s.cls, s.label, approxSec(p[s.key], dashData.approx))),
      ...(p.base ? [el("div", { class: "tip-sub", text: `Normal at this time (previous ${p.base.days} days)` }),
        tipRow("c-band" + (p.out.requests ? " out" : ""), "Requests", `${fmtInt(p.base.reqLo)} – ${fmtInt(p.base.reqHi)}`),
        ...(p.base.r5Hi != null ? [tipRow("c-band" + (p.out.r5 ? " out" : ""), "5xx rate", `${fmtPct(p.base.r5Lo)} – ${fmtPct(p.base.r5Hi)}`)] : []),
        ...(p.base.p95Hi != null ? [tipRow("c-band" + (p.out.p95 ? " out" : ""), "p95", `${approxSec(p.base.p95Lo, dashData.approx_band)} – ${fmtSec(p.base.p95Hi)}`)] : [])] : []),
      ...phaseSeries().filter((s) => p[s.key] != null).map((s) => tipRow(s.cls, s.label + " (avg)", fmtSec(p[s.key]))),
      ...sideTip(p, p.side ? [["Requests", fmtInt(p.side.requests)], ["5xx rate", fmtPct(p.side.r5)], ["p95", approxSec(p.side.p95, dashData.approx)]] : []),
      ...currentMarks().filter((m) => m.time >= p.t && m.time < end).slice(0, 5)
        .map((m) => el("div", { class: "ev" + markClass(m) }, el("time", { text: hhmm(m.time) }),
          el("span", { text: m.label + (m.detail ? ` (${m.detail.length > 160 ? m.detail.slice(0, 160) + "…" : m.detail})` : "") },
            ...(m.note ? [el("div", { class: "ev-note", text: [...m.note].length > 200 ? [...m.note].slice(0, 199).join("") + "…" : m.note })] : [])))));
  }

  // ---- tables
  // How paths are grouped: by --routes, if given, and else (and for the
  // paths no route matches) numbers and UUIDs as {n} and {uuid}.
  function pathsHint() {
    const r = info && info.routes;
    return r && r.count ? `Paths are grouped by your ${r.count === 1 ? "route" : fmtInt(r.count) + " routes"} (from the ${r.kind}, --routes); in the others, numbers and UUIDs are {n} and {uuid}` :
      "Numbers and UUIDs in paths are grouped as {n} and {uuid}";
  }
  // A limit is worked out from the logs of what an AWS WAF web ACL goes in
  // front of, or of what can limit by itself (openRate).
  const canRate = () => ["alb", "cloudfront", "waf", "web", "haproxy", "envoy", "traefik", "cloudflare"].includes(String(dashData && dashData.format).toLowerCase());
  const CHECK = { text: "Check a block…", title: "Give a block list you have, in AWS, nginx, Cloudflare or elsewhere, or a rule for countries: who still gets through, and who hasn't been seen for a while and can come off", always: true, onclick: () => openCheck() };
  const RATE = { text: "Rate limit…", title: "A limit that normal visitors to a page stay under, worked out from these logs, and the rule for it, for AWS WAF, nginx, HAProxy, Envoy, Traefik or Cloudflare: local-athena changes nothing itself", when: () => canRate(), onclick: () => openRate() };
  // On the fingerprints, one that counts by those.
  const RATE_PRINTS = { ...RATE, onclick: () => openRate(null, "", "fingerprint") };
  // What both dashboards with fingerprints say of them: AWS WAF's and
  // Cloudflare's.
  const PRINTS_HINT = "How each client opens its connections (JA4, or JA3 in older logs): the same for everyone with the same software, and it stays the same when a bot changes address. First those that look like a bot doing so. changes address: blocked or probing at several addresses, and let through from others. claims several browsers: many addresses with a few requests each for one page, that say they are different browsers though one program opened them all. The others are the busiest, mostly people's browsers. Says it is: what its user agents say, which a bot makes up.";
  const PANELS = [
    // Each row says which filter it is (the hidden filter_key column).
    { id: "changes", title: "What changed", rowKey: "filter_key", wide: true,
      hint: () => `Compared with ${compareName(dashData, true)} (pick another next to the time range): error and slow rates that rose above both their own before and everything else's now, and request counts far off the usual. Click a row to filter by it.` + normalSummary(),
      empty: () => num(rowsOf(dashData.panels.totals.result)[0].prev_requests) ?
        `Nothing stands out against ${compareName(dashData, true)}.` + " To look at a spike, drag across it on a chart and pick Explain this: it is compared with the rest of the range." :
        `There are no logs in ${compareName(dashData, true)} to compare this range with.` },
    { id: "app_errors", title: () => `Application errors behind the ${failedName()}`, valueCol: "pattern", wide: true, wrap: "pattern", sub: "warning_before",
      subText: (v) => v === "-" ? "" : "after the warning: " + v, hide: ["found", "time", "client_ip", "trace_id", "request_id", "requestid"],
      hint: () => `The first error the applications logged for each request that failed (${failedName()}), from the CloudWatch Logs lines that name it by one of its IDs. Each request counts once.` +
        appErrorsMore() + " Click an error to see its lines on the CloudWatch board, or Trace for all that was logged about the newest request with it.",
      note: () => appErrorsNote(), open: (res, r) => openAppError(res, r), rowAct: { on: () => true, button: (res, r) => traceButton(res, r) },
      empty: () => `No request failed (${failedName()}) in this range${Object.values(dash.filter).some(Boolean) ? ", with these filters" : ""}.` },
    { id: "errors", title: "Errors by status and reason", key: "status",
      hint: "Click a row to see only that status code" },
    { id: "paths", title: "Paths with the most errors", key: "path", hint: () => pathsHint(),
      action: [RATE, { text: "Suggest routes…", title: "Draft a --routes file from the paths in this range: the IDs, tokens and slugs in them become {name}s", onclick: () => openRouteDraft() }] },
    { id: "targets", title: () => L().targets, key: "target", hint: () => L().targets_hint },
    { id: "slow_paths", title: "Slowest paths", key: "path", hint: () => `${L().latency_chart}, paths with 5+ requests` },
    { id: "time_paths", title: "Where the time goes, by path", key: "path", wide: true,
      hint: () => `The paths that took the most time all told (requests × time): where a slowdown costs most. Then the average milliseconds in each part of a request's time (${(dashData.phases || []).join("; ")}). Click a row to filter by it.` },
    { id: "new_paths", title: "New paths", key: "path", wide: true, group: "answer", hide: ["of_these"],
      groupText: (res, r) => newPathsGroup(res, r), hint: () => newPathsHint(),
      absent: () => dashData.from && dashData.data_from && parseTs(dashData.from) <= parseTs(dashData.data_from) ?
        "There are no logs before this range to compare it with. Pick a range that starts later to see the paths that are new in it." : "",
      empty: () => "Every path in this range had been asked for before it." },
    { id: "clients", title: "Top clients", key: "client_ip" },
    { id: "countries", title: "Countries", key: "country", hint: () => geoHint("Where the clients are, by GeoIP; - is private or unknown") },
    { id: "networks", title: "Networks", key: "asn", hint: () => geoHint("Whose networks the clients are on (autonomous systems)") },
    { id: "listed", title: "Known-bad addresses and Tor exits", key: "listed",
      hint: () => "Clients on a known-bad list (Spamhaus DROP: networks hijacked or run by criminals; abuse.ch Feodo Tracker: botnet control servers; AbuseIPDB, with a key: the addresses people reported most for attacks) and clients that are Tor exits, " +
        `each counted once. A client on a known-bad list is also a suspicious client; a Tor exit isn't, by itself. Click a row to see only them.${listsAge()}` },
    { id: "ua_kinds", title: "Kinds of client", key: "ua_kind", sub: "busiest", tips: () => uaKindDocs(),
      hint: () => `What each client's user agent says it is, read on this machine with ua-parser's rules${uaRules()}, with each kind's busiest software. A client can claim to be anything. Hover a kind for what it covers; click it to see only that kind.` },
    { id: "user_agents", title: "Top user agents", key: "user_agent", wide: true,
      hint: "What each user agent says it is: kind, software and operating system. Click a row to see only that user agent." },
    { id: "suspects", title: "Suspicious clients", key: "client_ip", wide: true, wrap: "why",
      action: [RATE, { text: "Block…", title: "Files to block these clients with AWS WAF, nginx, HAProxy, Envoy, Traefik or Cloudflare, and the evidence: local-athena blocks nobody itself", onclick: () => openBlocklist() }, CHECK,
        { text: "Reports sent", title: "The abuse reports that were sent, and what each address did since", always: true, when: () => can("whois"), onclick: () => openSent() }],
      hint: () => "Clients that probed for secrets or admin pages (/.env, /.git/, /wp-login.php, …), used a scanning tool's user agent, got mostly 4xx answers, sent a burst far above the usual client's, were blocked by the WAF, sent requests that could smuggle another past the load balancer, logged in after many failed logins, opened record after record, took far more than the others" + (dashData.traps ? ", asked for a trap path" : "") + " or kept an even pace for hours (see the lists below)" +
        (listKinds().has("bad") ? ", and clients on a known-bad list" + (hasList("abuseipdb") ? ", such as AbuseIPDB's of the addresses people reported most" : "") : "") + (dashData.guardduty ? ", and addresses GuardDuty or Security Hub names in a finding of the 30 days up to the range's last" : "") + riskHint + ". Click one to filter by it." +
        (dashData.allowlist ? " The requests your allowlist covers (known-good clients) don't count." : ""),
      note: () => allowNote(), mark: (tr, res, r) => { markAbuse(tr, res, r); markKnown(tr, res, r); },
      rowAct: { on: () => canAllow(), button: (res, r) => allowButton(res, r) },
      empty: () => "No client did anything suspicious in this range." },
    { id: "offenders", title: "Repeat offenders", key: "client_ip", wide: true, bar: "days", blank: ["country", "network"],
      hint: () => `Clients seen in this range that were flagged for something serious (a risk of ${RISK.serious} or more) on 2 or more of the ${RISK.back} days up to its last. Days: how many; Highest risk: on the worst of them; What: all they were flagged for. local-athena keeps the record in its cache: who, what for and how many requests, for each day. An address can be somebody else's after a while, so look at Last day before you block one. Click one to see all it did.` + knownOut(),
      empty: () => "Nobody seen in this range was flagged on more than one day." },
    // Each row says which filter it is: a client, a path or a user agent.
    { id: "got_in", title: "What got through", rowKey: "filter_key", wide: true, bar: "answered",
      hint: () => "Of all that scanners and attackers try, what was given something: a login that worked after 10 or more that failed; a file or page only scanners ask for (/.env, /.git/config, /wp-admin, …) answered 2xx" + (L().own_5xx ? ` by a ${L().target.toLowerCase()}` : "") + "; an attack in a URL answered 2xx. Many sites answer any path with their home page: a row whose answers are as long as the home page, or as those to other such paths, says so and comes last. Look at each of the others. Click a row to filter by it." + knownOut(),
      empty: () => "No such file or page was given out, no attack was answered 2xx and no login worked after many failed in this range." },
    { id: "smuggling", title: "Request smuggling", key: "client_ip", wide: true, blank: ["path"], wrap: "reasons",
      hint: () => "Requests the load balancer marked as crafted so that it and the server behind it could disagree on where they end: what is after the end one of them sees is then taken for the next visitor's request. What: smuggling, when the reason is about the request's length (Content-Length, Transfer-Encoding); malformed, for the other severe ones. Passed on: sent to a target. A load balancer in monitor mode passes on all of them, in defensive mode (the default) the ambiguous ones, and in strictest mode none. Reasons: AWS's names for what was wrong. Click one to see all it did." + knownOut(),
      empty: () => "The load balancer marked no request as crafted to confuse a server in this range." },
    { id: "mistaken", title: "Visitors who may be blocked by mistake", key: "client_ip", wide: true, bar: "visitors", blank: ["rule_id"],
      hint: () => "Cloudflare's rules that blocked some requests of visitors who otherwise do what real ones do: they opened several pages in a browser, or are an app that is hardly ever blocked, were let in at least twice as often as blocked, and asked for nothing a scanner or an attacker does. A report somebody uploads can look like an attack to a rule, or be larger than it lets in. Product: what of Cloudflare's the rule belongs to. Of all %: how much of what the rule blocked at those paths was theirs. Client: the one blocked most; click a row to see all it did. If they are real, in Cloudflare add an exception for that path to a managed rule, or make a custom rule's expression narrower. The logs don't hold what was sent, so look before you do. Challenges aren't counted, nor are rate limits: Rate limit…, Check one in place tells of those." + knownOut(),
      empty: () => "No rule blocked anybody who otherwise looks like a real visitor in this range." },
    { id: "fingerprints", title: "TLS fingerprints", key: "fingerprint", wide: true, bar: "requests",
      action: { text: "Cloudflare rule…", title: "A rule of Cloudflare's for the fingerprints that look like a bot: local-athena changes nothing in Cloudflare", onclick: () => openBotRule() },
      hint: () => PRINTS_HINT + " Click one to see only its requests. Cloudflare rule… writes the expression of a custom rule that matches it, for everyone who has it." + knownOut(),
      empty: () => "No request in this range has a TLS fingerprint. Cloudflare has them for sites on its Enterprise plan with Bot Management, and logs them when the Logpush job has the fields JA4 and JA3Hash." },
    { id: "traps", title: "Trap paths", key: "client_ip", wide: true,
      hint: () => "Clients that asked for a path you set with --trap-paths, which nothing links to and no person would open: whoever does is looking around. Each is also a suspicious client from its first request. Answered: how many of the requests were given a 2xx. Click one to see all it did." + knownOut(),
      absent: () => dashData.traps && dashData.traps.hidden ? "Not looked for: " + dashData.traps.hidden + "." : "",
      empty: () => "Nobody asked for a trap path in this range." },
    // Each row says which filter it is: a network, or a user agent.
    { id: "together", title: "Groups acting together", rowKey: "filter_key", wide: true, bar: "times", ip: (res, r) => r[res.columns.indexOf("client_ip")],
      hint: () => "Clients that do together what none of them does enough of to be flagged alone, by the network they are in (a /24, or a /48 of IPv6) or the exact user agent they share: a few failed logins each, a probe or two each, requests that mostly fail, or a share each of many different records. Clients: how many of them; Times: how often between them; Most by one: the busiest one's part; Client: who that is. An office or a mobile carrier can share a network, so look before you block: Block… says who else in it visits you. Click a row to filter by its network or user agent." + knownOut(),
      rowAct: { on: () => true, button: (res, r) => blockNetButton(res, r) },
      empty: () => dash.filter.client_ip || dash.filter.user_agent ? "None among only these clients: a group stands out against the rest, which the filter leaves out." : "No clients in one network, or with one user agent, did together what would be flagged of one." },
    { id: "walks", title: "Record walking", key: "client_ip", wide: true, bar: "records", blank: ["in order %", "busy client"],
      hint: () => "Clients that opened many different records of one kind (30 or more patients, documents or orders, by the number, UUID or ID parameter in the URL): one after the other in number order, or 10 times as many as a busy client, or, of a kind nobody else opened and in no order to tell by, 60 or more. Records: asked for; Opened: answered 2xx; Busy client: how many the client that 9 in 10 others stay under asked for. Click one to see only its requests." +
        (info && info.hide_paths ? " Records in hidden paths are counted by a scrambled code, so nearly right, by the day, and with no order." : "") +
        knownOut(),
      empty: () => "No client opened many different records in this range." },
    { id: "bulk", title: "Bulk downloads", key: "client_ip", wide: true, bar: "mb",
      hint: () => "Clients that took 10 times what a busy client did, or more: 100 MB or more of data, or 100 or more different files and pages (images, scripts and styles left out). Busy client: what the client that 9 in 10 others stay under took. Path: where most of its data came from. Click one to see only its requests." + knownOut(),
      empty: () => "No client took far more than the others in this range." },
    { id: "steady", title: "Slow, steady bots", key: "client_ip", wide: true, bar: "pages",
      hint: () => "Clients that opened one new page or record after another at an even pace for 2 hours or more (60 or more of them): a person's pauses differ widely, a program's hardly do. Every (s): the usual pause in seconds; Vary %: how far half of the pauses are from it. The same address asked for again and again, as a page left open or a monitor does, isn't counted, nor are uploads. Click one to see only its requests." + knownOut(),
      empty: () => "No client kept an even pace for hours in this range." },
    { id: "abroad", title: "Unexpected countries", key: "country", wide: true, ip: (res, r) => r[res.columns.indexOf("client_ip")],
      hint: () => (dashData.countries_served ? `Requests from countries other than those you serve (${dashData.countries_served.served.join(", ")}, set with --countries), by GeoIP. ` : "") +
        "Answered: given a 2xx; Logged in: logins answered 2xx, or sent on (some forms send a wrong password on too); Client: who logged in or sent most. Clients whose country isn't known are left out, and a VPN can be anywhere. Click a row to see only that country." + knownOut(),
      absent: () => dashData.countries_served && dashData.countries_served.missing ? "Not looked for: " + dashData.countries_served.missing + "." : "",
      empty: () => "Every client whose country is known was in one you serve." },
    { id: "attacks", title: "Attack attempts", key: "path", valueCol: "path", wide: true,
      hint: () => "Requests with an attack in the URL or user agent (SQL injection, cross-site scripting, path traversal, Log4Shell, SSRF, …), found by pattern on this machine. A 2xx answer may mean one worked and a 5xx that it broke something: those come first. Click a row to filter by the path most of them went to." +
        (dashData.allowlist && !showKnown ? " The requests your allowlist covers (a pen tester, say) don't count." : ""),
      empty: () => "No request in this range carried an attack the patterns know." },
    // Each row says which filter it is: a client, or a user agent.
    { id: "logins", title: "Login abuse", rowKey: "filter_key", wide: true, action: RATE,
      hint: () => "Failed logins: POSTs to /login, /signin, /session, /oauth/token and the like (and --login-paths) answered 401, 403 or 429. A client that failed 10 times or more, most of the times it tried, is guessing; a user agent that 10 or more clients failed with, 80% of the time or more, is credential stuffing spread over many addresses. A 2xx among them may be a password that was guessed: those come first. Click a row to filter by its client or user agent." + knownOut(),
      empty: () => "Nobody failed to log in often in this range." },
    { id: "url_secrets", title: "Secrets and personal data in URLs", static: true, wide: true,
      hint: "URLs that carry what looks like a password, token, API key, session ID, signed URL, email address or card number. A URL lands in logs, browser history and Referer headers, so these have leaked: move them to a header or the request body, and change any credential. Only what kind and in which parameter is shown, never the value (a path that holds one is shown with it as {secret}).",
      empty: () => "No URL in this range carried a secret or personal data the checks know." },
    { id: "tls", title: "TLS versions and ciphers", key: "tls", wide: true,
      hint: "What clients connected with. TLS 1.0 and 1.1 are old protocols; on TLS 1.2, a cipher without ECDHE has no forward secrecy and one without GCM or ChaCha20 is CBC, which strict policies drop. Click a row to see only that TLS version." },
    { id: "tls_policy", title: "What a stricter TLS policy would turn away", static: true, wide: true,
      hint: "Requests over TLS in this range that each kind of load balancer security policy would refuse, and from how many clients. Before you tighten the policy, look at who they are: below, or filter by a TLS version." },
    { id: "tls_clients", title: "Clients on TLS 1.0 and 1.1", key: "client_ip", wide: true, wrap: "user_agent",
      hint: "The clients a TLS 1.2 minimum would cut off, busiest first. Click a row to see only that client.",
      empty: () => "No client used TLS 1.0 or 1.1 in this range." },
    { id: "requests", title: "Latest requests", trace: true, curl: true,
      hint: "Newest first, with the range and filters above. Click one to trace it through the other logs." },
  ];

  // The risk score's parts, as internal/engine/suspects.go adds them up.
  const RISK = { serious: 30, lesser: 15, got: 20, day: 5, days: 30, back: 30 };
  const riskHint = `. Risk, 0 to 100: ${RISK.serious} for each thing hardly anyone does by accident and ${RISK.lesser} for each that a busy or broken client can do too; ${RISK.got} more when something it tried was answered or a login worked, and ${RISK.day} for each other day it was flagged on in the last ${RISK.back}, up to ${RISK.days}. Days: how many of those 30 it was flagged on, this one too`;
  // riskTag is a score, coloured by how much there is to it.
  const riskTag = (v) => {
    const [cls, word] = v >= 70 ? ["high", "High"] : v >= 40 ? ["mid", "Medium"] : ["low", "Low"];
    return el("span", { class: "risk-tag " + cls, text: String(v), title: `${word}: ${v} of 100` });
  };

  // What the lists above say of known-good clients.
  const knownOut = () => dashData.allowlist && !showKnown ? " The requests your allowlist covers don't count." : "";

  // Application errors: what counts as failed follows the status filter.
  const failedName = () => /^4/.test(dash.filter.status || "") ? "4xx" : "5xx";
  // When there are more failed requests than it looks at (appErrorRequests).
  function appErrorsMore() {
    const t = dashData.panels.totals && rowsOf(dashData.panels.totals.result)[0];
    const n = t ? num(t.s5xx) + (failedName() === "4xx" ? num(t.s4xx) : 0) : 0;
    return n > 5000 ? ` Read from the newest 5,000 of the ${fmtInt(n)}.` : "";
  }
  // When no log line names any of them: what would make one.
  function appErrorsNote() {
    const res = dashData.panels.app_errors && dashData.panels.app_errors.result;
    if (!res || !res.rows.length || res.rows.some((r) => r[res.columns.indexOf("found")] !== "no line")) return null;
    return el("p", { class: "panel-note", role: "note", text: "None of these requests can be followed into the applications' logs. " + logIDHint(dashData.table) });
  }
  // A message opens on the CloudWatch board, over the same range.
  function openAppError(res, r) {
    if (r[res.columns.indexOf("found")] !== "error") return null;
    const table = (dashData.tables || []).find((t) => t.startsWith("cloudwatch_logs"));
    if (!table) return null;
    return { title: "See this error's lines on the CloudWatch board",
      go: () => setDash({ ...DASH_DEFAULT, table, from: dashData.from, to: dashData.to, filter: { pattern: String(r[res.columns.indexOf("pattern")]) } }) };
  }
  // What New paths compares with, and what counts as answered.
  function newPathsHint() {
    const before = dashData.data_from ? (parseTs(dashData.from) - parseTs(dashData.data_from)) / 1000 : 0;
    const days = before >= 1 ? fmtSpan(before) : "";
    const filtered = Object.values(dash.filter || {}).some((v) => v != null && v !== "");
    const by = L().own_5xx ? `, from a ${L().target.toLowerCase()}: an answer ${L().own_5xx} itself, such as its redirect from HTTP to HTTPS, isn't one` : "";
    return `Paths that no log line before this range went to${days ? ` (the ${days} of logs before it` + (filtered ? ", with the same filters)" : ")") : ""}. ` +
      `Answered ones (2xx or 3xx${by}) are a new route from a deploy, or something exposed that shouldn't be, such as a /.env that answered 200: look at those first. ` +
      `The rest are mostly scanners probing. ${pathsHint()}. Click a row to filter by it.`;
  }
  // A group's heading: which group, and how many of it there are.
  function newPathsGroup(res, r) {
    const answered = r[res.columns.indexOf("answer")] === "answered";
    const n = Number(r[res.columns.indexOf("of_these")]) || 0;
    const shown = res.rows.filter((x) => x[res.columns.indexOf("answer")] === r[res.columns.indexOf("answer")]).length;
    const what = answered ? "Answered" : "Not answered";
    return `${what}: ${fmtInt(n)} new ${n === 1 ? "path" : "paths"}` + (n > shown ? `, the ${fmtInt(shown)} asked for most shown` : "");
  }
  const uaRules = () => info && info.user_agents && info.user_agents.rules ? ` (${info.user_agents.rules})` : "";
  // What each kind of client means, for the kinds panel's rows.
  const uaKindDocs = () => Object.fromEntries(((info && info.user_agents && info.user_agents.kinds) || []).map((k) => [k.name, k.doc]));
  const geoHint = (h) => h + (info && info.geoip && info.geoip.attribution ? ". " + info.geoip.attribution : "");
  // The kinds of IP range list loaded: crawler, cloud, bad, tor.
  const listKinds = () => new Set(info && info.ip_ranges && Array.isArray(info.ip_ranges.lists) ? info.ip_ranges.lists.map((l) => l.kind) : []);
  const hasList = (name) => !!(info && info.ip_ranges && Array.isArray(info.ip_ranges.lists) && info.ip_ranges.lists.some((l) => l.name === name));
  // When the known-bad and Tor lists were fetched, the oldest of them: they
  // change by the hour, so an old copy says so.
  const listsAge = () => {
    const lists = info && info.ip_ranges && Array.isArray(info.ip_ranges.lists) ? info.ip_ranges.lists : [];
    const at = lists.filter((l) => l.kind === "bad" || l.kind === "tor").map((l) => ({ group: l.name === "abuseipdb" ? l.name : l.kind === "tor" ? "tor" : "known-bad", t: Date.parse(l.fetched) })).filter((l) => l.t > 0);
    if (!at.length) return "";
    const h = (Date.now() - Math.min(...at.map((l) => l.t))) / 3600e3;
    const old = [...new Set(at.filter((l) => Date.now() - l.t > 24 * 3600e3).map((l) => l.group))].join(" ");
    const age = h < 1 ? "under an hour" : h < 48 ? `${Math.floor(h)} hour${Math.floor(h) === 1 ? "" : "s"}` : `${Math.floor(h / 24)} days`;
    return ` The lists were fetched ${age} ago${old ? `: local-athena ipranges download ${old} fetches them again` : ""}.`;
  };
  // geoText is a client's GeoIP info in a few words.
  const geoText = (g) => !g ? "" : [g.country && (g.country_name ? `${g.country_name} (${g.country})` : g.country),
    g.asn && `AS${g.asn}${g.org ? " " + g.org : ""}`].filter(Boolean).join(" · ") || "location unknown";

  // "30 min", "day", "3 days": the range's length, after "the previous".
  const spanOf = (d = dashData) => fmtSpan((parseTs(d.to) - parseTs(d.from)) / 1000).replace(/^1 day$/, "day");

  // A dashboard's panels go in sections, to jump to and to fold: each is an
  // id, a name and the panels in it, in order. "top" has no heading: it goes
  // on from the figures and charts. A panel in none of them is put in the
  // last, "Other".
  const REQUESTS = ["requests", "Requests", ["requests"]];
  const SECTIONS = {
    http: [["top", "", ["changes", "new_paths"]],
      ["errors", "Errors", ["app_errors", "errors", "paths", "targets"]],
      ["speed", "Speed", ["slow_paths", "time_paths"]],
      ["security", "Security", ["suspects", "offenders", "got_in", "attacks", "logins", "together", "walks", "bulk", "steady", "traps", "smuggling", "mistaken", "fingerprints", "abroad", "listed", "url_secrets"]],
      ["clients", "Clients", ["clients", "ua_kinds", "user_agents", "countries", "networks"]],
      ["tls", "TLS", ["tls", "tls_policy", "tls_clients"]], REQUESTS],
    waf: [["rules", "Rules", ["rules", "count_rules", "mistaken", "labels"]], ["paths", "Paths", ["paths"]], ["clients", "Clients", ["clients", "fingerprints", "countries"]], REQUESTS],
    vpc: [["security", "Security", ["known_bad", "scans", "rejected"]], ["traffic", "Traffic", ["talkers", "ports", "interfaces", "next_hops", "tags", "countries"]],
      ["pods", "Kubernetes", ["namespaces", "pod_labels", "pods"]], ["requests", "Flows", ["requests"]]],
    tgw: [["errors", "Lost packets", ["losses", "lost_dests"]], ["security", "Security", ["known_bad", "scans"]], ["traffic", "Traffic", ["vpcs", "attachments", "talkers", "ports"]], ["requests", "Flows", ["requests"]]],
    netfw: [["alerts", "Alerts", ["signatures"]], ["security", "Security", ["known_bad", "scans"]], ["traffic", "Traffic", ["sources", "dests", "names", "ports", "countries"]], ["requests", "Events", ["requests"]]],
    resolver: [["security", "Security", ["known_bad", "tunneling", "firewall"]], ["errors", "Failing lookups", ["failing", "rcodes"]], ["traffic", "Lookups", ["domains", "clients", "types"]], ["requests", "Latest", ["requests"]]],
    nlb: [["errors", "Errors", ["alerts", "targets"]], ["security", "Security", ["known_bad"]], ["tls", "TLS", ["tls", "tls_policy"]], ["clients", "Clients", ["clients", "names", "listeners", "countries"]], ["requests", "Connections", ["requests"]]],
    "alb-conn": [["errors", "Failures", ["failures"]], ["tls", "TLS", ["tls", "tls_policy", "certs"]], ["clients", "Clients", ["clients", "listeners", "countries"]], ["requests", "Connections", ["requests"]]],
    "alb-health": [["errors", "Outages", ["outages", "failures", "codes"]], ["targets", "Targets", ["targets", "target_groups", "nodes"]], ["requests", "Checks", ["requests"]]],
    cloudtrail: [["security", "Security", ["findings", "new_places", "denied"]], ["changes", "Changes", ["changes"]], ["errors", "Errors", ["errors", "outcomes"]],
      ["calls", "Calls", ["actors", "events", "services", "sources", "regions", "countries"]], ["requests", "Latest", ["requests"]]],
    guardduty: [["findings", "Findings", ["findings", "closed", "types", "levels"]], ["who", "Who and what", ["clients", "resources", "actors", "services", "regions"]], ["requests", "Latest", ["requests"]]],
    securityhub: [["findings", "Findings", ["findings", "closed", "sensitive", "vulns", "types", "kinds", "products", "levels"]], ["who", "Who and what", ["resources", "clients", "services", "regions"]], ["requests", "Latest", ["requests"]]],
    cloudwatch: [["errors", "Errors", ["errors"]], ["security", "Security", ["guessing", "travel", "new_logins", "many_records"]], ["lambda", "Lambda", ["functions", "slowest"]], ["groups", "Log groups", ["log_groups", "levels", "streams"]], ["requests", "Latest", ["requests"]]],
  };
  const folded = new Set([].concat(store.get("folded", [])).filter((x) => typeof x === "string"));
  // secHead is a section's heading, which folds it.
  function secHead(sec, id, name) {
    const b = el("button", { type: "button", class: "sec-fold", title: "Fold or unfold this section" }, icon("down"), name);
    const show = () => { sec.classList.toggle("folded", folded.has(id)); b.setAttribute("aria-expanded", String(!folded.has(id))); };
    b.addEventListener("click", () => {
      if (!folded.delete(id)) folded.add(id);
      store.set("folded", [...folded]);
      show();
      if (id === "pinned" && !folded.has(id)) customDraws.forEach((f) => f());
      markSec();
    });
    sec.unfold = () => { if (folded.has(id)) b.click(); };
    show();
    return el("div", { class: "sec-head" }, el("h2", {}, b), el("span", { class: "sec-note" }));
  }
  const dashSecs = () => [...$("dash-body").children].flatMap((x) => (x.id === "dash-panels" ? [...x.children] : [x])).filter((x) => x.classList.contains("sec"));
  for (const sec of dashSecs()) {
    const id = sec.dataset.sec;
    if (id === "top") sec.append(el("div", { class: "dash-panels list hidden" }), el("div", { class: "none-list hidden" }));
    else sec.prepend(secHead(sec, id, sec.getAttribute("aria-label")));
  }

  let shownPanels = PANELS; // the list renderPanels last drew
  const shownCards = new Map(); // its cards on the page, by panel
  function renderPanels(list = PANELS) {
    shownPanels = list;
    shownCards.clear();
    const box = $("dash-panels"), top = $("dash-body").querySelector('[data-sec="top"]'), left = new Set(list.map((p) => p.id));
    box.replaceChildren();
    for (const x of [top.querySelector(".list"), top.querySelector(".none-list")]) { x.replaceChildren(); x.classList.add("hidden"); }
    const draw = (id, name, ids) => {
      const cards = ids.map((x) => list.find((p) => p.id === x)).filter(Boolean).map((p) => { left.delete(p.id); return panelCard(p); }).filter(Boolean);
      if (!cards.length) return;
      let sec = top;
      if (name) {
        sec = el("section", { class: "sec", "data-sec": id, "aria-label": name });
        sec.append(secHead(sec, id, name), el("div", { class: "dash-panels list" }), el("div", { class: "none-list" }));
        box.append(sec);
      }
      sec.querySelector(".list").append(...cards);
      for (const c of cards) shownCards.set(c.dataset.panel, c);
      arrange(sec);
    };
    for (const [id, name, ids] of SECTIONS[dashData.kind || "http"] || []) draw(id, name, ids);
    if (left.size) draw("other", "Other", [...left]);
    showSecs();
  }
  // arrange puts what a section's panels found nothing of under the others,
  // a line each. A narrow one whose table doesn't fit gets the whole row, and
  // so does the last of an odd run of them.
  function arrange(sec) {
    const list = sec.querySelector(".list"), none = sec.querySelector(".none-list");
    const at = (c) => shownPanels.findIndex((p) => p.id === c.dataset.panel);
    for (const c of [...none.children].filter((c) => !c.classList.contains("none"))) {
      // It has something now: back to its place among the cards.
      const next = [...list.children].find((x) => at(x) > at(c));
      if (next) list.insertBefore(c, next); else list.append(c);
    }
    none.append(...[...list.children].filter((c) => c.classList.contains("none")));
    list.classList.toggle("hidden", !list.children.length);
    none.classList.toggle("hidden", !none.children.length);
    if (sec.dataset.sec !== "top") sec.classList.toggle("hidden", !list.children.length && !none.children.length);
    fit(list);
  }
  // tighten has the tables in box still wider than their cards put long
  // values and headings on a second line.
  function tighten(box) {
    const wraps = [...box.querySelectorAll(".mini-wrap")];
    for (const w of wraps) w.classList.remove("tight");
    for (const w of wraps.filter((w) => w.clientWidth && w.scrollWidth > w.clientWidth + 1)) w.classList.add("tight");
  }
  function fit(list) {
    const narrow = [...list.children].filter((c) => !c.classList.contains("wide"));
    for (const c of narrow) c.classList.remove("fill", "roomy");
    for (const c of narrow.filter((c) => { const w = c.querySelector(".mini-wrap"); return w && w.scrollWidth > w.clientWidth + 1 && w.clientWidth; })) c.classList.add("roomy");
    let run = [];
    const end = () => { if (run.length % 2) run[run.length - 1].classList.add("fill"); run = []; };
    for (const c of list.children) if (c.classList.contains("wide") || c.classList.contains("roomy")) end(); else run.push(c);
    end();
    tighten(list);
  }
  // The other views' tables, as they are filled and as the window changes.
  for (const id of ["trace-body", "client-body", "digest-body", "peek-body", "map-list", "map-where"]) {
    let width = 0;
    const again = () => { width = $(id).clientWidth; if (width) tighten($(id)); };
    new MutationObserver(again).observe($(id), { childList: true });
    new ResizeObserver(() => { if ($(id).clientWidth !== width) again(); }).observe($(id));
  }
  let fitTimer = null, fitWidth = 0;
  new ResizeObserver(() => {
    const width = $("dash-body").clientWidth;
    if (!width || width === fitWidth) return;
    fitWidth = width;
    clearTimeout(fitTimer);
    fitTimer = setTimeout(() => { $("dash-body").querySelectorAll(".list").forEach(fit); [$("dash-cost"), $("dash-custom")].forEach(tighten); markSec(); }, 120);
  }).observe($("dash-body"));
  // renderPanel draws one panel again, as it comes in.
  function renderPanel(id) {
    const p = shownPanels.find((x) => x.id === id);
    const old = shownCards.get(id);
    if (old) {
      const sec = old.closest(".sec"), card = p && panelCard(p);
      if (card && old.classList.contains("arrived")) card.classList.add("arrived");
      if (card) { old.replaceWith(card); shownCards.set(id, card); } else { old.remove(); shownCards.delete(id); }
      arrange(sec);
      // Once for all the panels that come together.
      clearTimeout(secsTimer);
      secsTimer = setTimeout(showSecs, 0);
    }
    if (!(dashData.pending || []).length) renderDashStatus();
  }
  // showSecs lists the sections on show, to jump to.
  let secsTimer = 0;
  function showSecs() {
    const bar = $("dash-secs"), focused = bar.contains(document.activeElement) && document.activeElement.dataset.to;
    const some = (id, sec) => id !== "pinned" && id !== "cost" || !sec.querySelector(".dash-panels").classList.contains("hidden");
    bar.replaceChildren(...dashSecs().filter((sec) => {
      const id = sec.dataset.sec, on = some(id, sec) && (id === "pinned" || id === "cost" || !sec.classList.contains("hidden"));
      if (id === "pinned" || id === "cost") sec.classList.toggle("hidden", !on);
      return on;
    }).map((sec) => {
      const b = el("button", { type: "button", "data-to": sec.dataset.sec, text: sec.getAttribute("aria-label") });
      // Security says how much of what is looked for was found.
      if (sec.dataset.sec === "security") {
        const cards = [...sec.querySelectorAll("[data-panel]")].filter((c) => !c.classList.contains("loading")), hits = cards.filter((c) => c.querySelector("tbody")).length;
        sec.querySelector(".sec-note").textContent = cards.length ? `${hits} of ${cards.length} found something` : "";
        if (hits) b.append(el("span", { class: "n", text: String(hits), title: `${hits} of its lists found something` }));
      }
      b.addEventListener("click", () => goSec(sec));
      return b;
    }));
    if (focused) { const b = bar.querySelector(`[data-to="${focused}"]`); if (b) b.focus(); }
    markSec();
  }
  // goneTo is the section asked for, which stays the marked one where the
  // page ends before it is on top, until somebody scrolls on.
  let goneTo = "";
  for (const type of ["wheel", "touchmove", "pointerdown", "keydown"]) $("dash-body").addEventListener(type, () => { goneTo = ""; }, { passive: true });
  function goSec(sec) {
    if (sec.unfold) sec.unfold();
    goneTo = sec.dataset.sec;
    const body = $("dash-body"), calm = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
    const to = sec.dataset.sec === "top" ? 0 : body.scrollTop + sec.getBoundingClientRect().top - body.getBoundingClientRect().top - 12;
    body.scrollTo({ top: to, behavior: calm ? "auto" : "smooth" });
    markSec();
  }
  // goPanel goes to a panel, of the log shown or of another's (table): as
  // soon as the dashboard has it, and again when what comes in above it is
  // all there, unless somebody has moved on.
  let going = null;
  for (const type of ["wheel", "touchmove", "pointerdown", "keydown"]) document.addEventListener(type, () => { going = null; }, { passive: true, capture: true });
  function goPanel(id, table) {
    if (table && ((dashData && !dash.table ? dashData.table : dash.table) !== table)) pickTable(table);
    setView("dashboard");
    going = { id, table: table || (dashData && dashData.table) };
    if (!dashCtrl) arrive(true);
  }
  function arrive(last) {
    if (!going || view !== "dashboard" || !dashData || going.table && dashData.table !== going.table) return;
    const card = shownCards.get(going.id), first = !going.been;
    going.been = true;
    if (last) going = null;
    if (!card) return;
    landOn(card, first);
  }
  let landTimer = 0;
  // landOn scrolls to a panel or chart, and marks it for a moment.
  function landOn(card, mark) {
    const sec = card.closest(".sec"), body = $("dash-body");
    if (sec.unfold) sec.unfold();
    goneTo = sec.dataset.sec;
    body.scrollTop += card.getBoundingClientRect().top - body.getBoundingClientRect().top - 60;
    markSec();
    card.tabIndex = -1;
    card.focus({ preventScroll: true });
    if (!mark) return;
    clearTimeout(landTimer);
    for (const x of document.querySelectorAll(".arrived")) x.classList.remove("arrived");
    card.classList.add("arrived");
    landTimer = setTimeout(() => card.classList.remove("arrived"), 1800);
  }
  // markSec marks the section being read in that list.
  function markSec() {
    const body = $("dash-body"), secs = dashSecs().filter((x) => !x.classList.contains("hidden")), edge = body.getBoundingClientRect().top + 90;
    let on = secs[0];
    for (const x of secs) if (x.getBoundingClientRect().top <= edge) on = x;
    if (body.scrollTop > 0 && body.scrollTop + body.clientHeight >= body.scrollHeight - 2) on = secs[secs.length - 1];
    on = secs.find((x) => x.dataset.sec === goneTo) || on;
    for (const b of $("dash-secs").children) {
      const here = !!on && b.dataset.to === on.dataset.sec;
      if (here && !b.classList.contains("active") && b.offsetLeft !== undefined) {
        const bar = $("dash-secs"), left = b.offsetLeft - bar.offsetLeft;
        if (left < bar.scrollLeft || left + b.offsetWidth > bar.scrollLeft + bar.clientWidth) bar.scrollLeft = left - 20;
      }
      b.classList.toggle("active", here);
      if (here) b.setAttribute("aria-current", "true"); else b.removeAttribute("aria-current");
    }
  }
  let marking = false;
  $("dash-body").addEventListener("scroll", () => {
    if (marking) return;
    marking = true;
    requestAnimationFrame(() => { marking = false; markSec(); });
  });

  // What a panel shows and how to use it is behind its (i): infoFor gives
  // the button, for its heading, and the text. Those opened stay open as the
  // panel is drawn again. What GeoIP's licence asks for is always there.
  const openHints = new Set();
  function infoFor(id, title, hint) {
    const credit = info && info.geoip && info.geoip.attribution || "", has = credit && hint.includes(credit);
    const text = has ? hint.replace(credit, "").replace(/\.\s*\.?\s*$/, ".").replace(/\.\s+\./, ".").trim() : hint;
    const note = has ? el("div", { class: "panel-credit", text: credit }) : "";
    if (!text) return { button: "", hint: "", credit: note };
    const box = el("div", { class: "panel-hint" + (openHints.has(id) ? "" : " hidden"), text });
    const button = el("button", { type: "button", class: "info-btn", "aria-expanded": String(openHints.has(id)), "aria-label": `About ${title}`, title: text }, icon("info"));
    button.addEventListener("click", () => {
      if (!openHints.delete(id)) openHints.add(id);
      box.classList.toggle("hidden", !openHints.has(id));
      button.setAttribute("aria-expanded", String(openHints.has(id)));
    });
    return { button, hint: box, credit: note };
  }
  // hiddenCols are the columns of res a panel leaves out: those it always
  // hides, and those few logs have (blank) when no row has a value.
  const hiddenCols = (p, res) => new Set([...(p.hide || []),
    ...(p.blank || []).filter((c) => { const i = res.columns.indexOf(c); return res.rows.every((r) => r[i] == null); })]);
  // sqlButton opens a query of the page in the SQL view.
  const sqlButton = (sql, name, title) => el("button", { type: "button", class: "btn ghost small", title, "aria-label": "Open in SQL",
    onclick: () => { setView("sql"); openSql(sql, name, true); } }, icon("code"), "SQL");
  // panelCard is p's card: its rows, why it failed, or that it is on its
  // way. null: the dashboard has no such panel.
  function panelCard(p, data = dashData) {
    const panel = data.panels[p.id];
    const title = typeof p.title === "function" ? p.title() : p.title;
    const about = infoFor(p.id, title, withNote((typeof p.hint === "function" ? p.hint() : p.hint) || "", panel && panel.approx && LIST_APPROX_NOTE) || "");
    const cls = p.trace || p.wide || p.latest ? "panel wide" : "panel";
    const failed = data.panel_errors && data.panel_errors[p.id];
    const head = (...tools) => el("div", { class: "panel-head" }, el("h3", { text: title }), about.button, ...tools);
    if (!panel) {
      if (failed == null && !(data.pending || []).includes(p.id)) {
        // absent: why a panel the engine left out isn't there, if it says.
        const why = p.absent && p.absent();
        return why ? el("section", { class: cls + " none", "data-panel": p.id }, head(el("div", { class: "panel-empty", text: why })), about.hint) : null;
      }
      return el("section", { class: cls + (failed == null ? " loading" : ""), "data-panel": p.id, "aria-busy": failed == null ? "true" : "false" }, head(), about.hint,
        failed == null ? el("div", { class: "panel-empty", text: "Loading…" }) : el("div", { class: "panel-error", role: "alert", text: "This list failed: " + sentence(failed) }));
    }
    const res = panel.result;
    const acts = [p.id === "countries" && !noMap ? MAP_IT : [], p.action || []].flat().filter((a) => (res.rows.length || a.always) && (!a.when || a.when())).map((a) =>
      el("button", { type: "button", class: "btn ghost small", text: a.text, title: a.title, onclick: a.onclick }));
    const tools = el("span", { class: "panel-tools" }, ...acts, sqlButton(panel.sql, title, "Open this panel's query in the SQL editor"));
    const note = p.note && p.note();
    if (!res.rows.length) {
      const counting = /^Not all earlier days/.test(panel.note || "");
      const empty = el("div", { class: "panel-empty", text: counting ? "Nothing in the days counted so far." : p.empty ? p.empty() : "Nothing in this range." });
      // Nothing found, and nothing to do about it: a line will do.
      if (!acts.length && !note && !panel.note) return el("section", { class: cls + " none", "data-panel": p.id }, head(empty, tools), about.hint);
      return el("section", { class: cls, "data-panel": p.id }, head(tools), about.hint, ...(note ? [note] : []),
        ...(panel.note ? [el("div", { class: "panel-note", role: "note", text: panel.note })] : []), empty);
    }
    const card = el("section", { class: cls, "data-panel": p.id }, head(tools), about.hint);
    if (note) card.append(note);
    // What the engine says the list lacks yet.
    if (panel.note) card.append(el("div", { class: "panel-note", role: "note", text: panel.note }));
    const numeric = res.types.map((t) => NUMERIC.test(t));
    const reqCol = res.columns.indexOf(p.bar || "requests");
    const maxReq = Math.max(...res.rows.map((r) => Number(r[reqCol]) || 0));
    // Every panel lists what it filters by first, except one whose rows
    // name their own filter (its value is in "value") and a list of the
    // latest entries, which starts with the time: valueCol names its column.
    const keyIdx = p.rowKey ? res.columns.indexOf(p.rowKey) : -1;
    const keyCol = p.rowKey ? res.columns.indexOf("value") : p.valueCol ? Math.max(0, res.columns.indexOf(p.valueCol)) : 0;
    // sub: a column shown as a second line under the row's value, as
    // subText words it.
    const subIdx = p.sub ? res.columns.indexOf(p.sub) : -1;
    // hide: columns only for the page; group: a column whose value heads
    // each run of rows, as groupText words it.
    const hide = hiddenCols(p, res);
    const groupIdx = p.group ? res.columns.indexOf(p.group) : -1;
    const shown = res.columns.map((c, i) => i !== keyIdx && i !== subIdx && i !== groupIdx && !hide.has(c));
    const approx = approxCols(panel);
    const tips = p.tips ? p.tips() : null;
    const table = el("table", { class: "mini" });
    table.append(el("thead", {}, el("tr", {}, ...res.columns.flatMap((c, i) => shown[i] ? [el("th", { class: numeric[i] ? "n" : "", ...colHead(c, approx[i] ? LIST_APPROX_NOTE : "") })] : []),
      ...(p.curl ? [el("th", { class: "act" })] : []))));
    // rowAct: a button of the panel's own on each row, when on says so.
    const rowActs = !!(p.rowAct && p.rowAct.on());
    if (rowActs) table.tHead.rows[0].append(el("th", { class: "act" }));
    // Hide on each row that is a path.
    const hideCol = canHide() && (p.key === "path" || p.id === "url_secrets") ? res.columns.indexOf("path") : -1;
    if (hideCol >= 0) table.tHead.rows[0].append(el("th", { class: "act" }));
    // Client and Whois buttons on each row that is a client, and User ones.
    const whoisCol = p.users || p.ip || p.key === "client_ip" || (p.rowKey && res.rows.some((r) => String(r[keyIdx]) === "client_ip"));
    if (whoisCol) table.tHead.rows[0].append(el("th", { class: "act" }));
    const body = el("tbody");
    const width = table.tHead.rows[0].cells.length;
    let lastGroup;
    for (const r of res.rows) {
      if (groupIdx >= 0 && r[groupIdx] !== lastGroup) {
        lastGroup = r[groupIdx];
        body.append(el("tr", { class: "group-row" }, el("th", { colspan: String(width), scope: "rowgroup", text: p.groupText ? p.groupText(res, r) : String(lastGroup) })));
      }
      const value = r[keyCol];
      const key = p.rowKey ? String(r[keyIdx]) : p.key;
      const known = !p.rowKey || LINK_FILTERS.includes(key);
      const active = !p.trace && dash.filter[key] === String(value);
      const doc = tips && tips[String(value)] ? `${value}: ${tips[String(value)]}. ` : "";
      const open = p.open && p.open(res, r);
      const tr = p.trace ? el("tr", { title: "Trace this request", onclick: (e) => openTrace(requestOf(res, r), e.currentTarget) }) :
        open ? el("tr", { title: open.title, onclick: open.go }) :
        p.static || p.open || (value == null && !p.rowKey) ? el("tr", { class: "static" }) :
        el("tr", { class: active ? "active" : "", title: doc + (active ? "Already filtered by this" : `Filter by ${filterLabel(key).toLowerCase()} ${value === "" ? "(empty)" : value}`),
          onclick: () => { if (!active && known) addFilter(key, value === "" ? "" : value); } });
      r.forEach((v, i) => {
        if (!shown[i]) return;
        const at = shortTime(v), t = (approx[i] && v != null ? "≈ " : "") + (v == null ? NONE : at || (typeof v === "number" ? (Number.isInteger(v) && !isID(res.columns[i]) ? fmtInt(v) : String(v)) : String(v)));
        const td = el("td", { class: (numeric[i] ? "n" : t.length > 22 ? "long" : "") + (v == null ? " null" : "") + (p.wrap === res.columns[i] ? " wrap" : ""), text: t !== "" ? t : res.columns[i] === "looks_like" ? NONE : "(empty)" });
        if (at) td.title = v + " UTC";
        if (res.columns[i] === "risk" && v != null) td.replaceChildren(riskTag(Number(v)));
        if (p.bad && p.bad(res.columns[i], v)) td.classList.add("bad");
        if (i === reqCol && maxReq) { td.classList.add("bar-cell"); td.style.setProperty("--w", ((100 * Number(v)) / maxReq).toFixed(1) + "%"); }
        if (t.length > 60) td.title = visible(t);
        const sub = i === keyCol && subIdx >= 0 && r[subIdx] != null ? (p.subText ? p.subText(String(r[subIdx])) : String(r[subIdx])) : "";
        if (sub) td.append(el("div", { class: "sub", text: sub }));
        tr.append(td);
      });
      if (p.curl) {
        const b = el("button", { class: "btn ghost tiny", text: "curl", title: "Copy a curl command that sends this request again" });
        b.addEventListener("click", (e) => { e.stopPropagation(); copyCurl(b, requestOf(res, r)); });
        tr.append(el("td", { class: "act" }, b));
      }
      if (rowActs) {
        const b = p.rowAct.button(res, r);
        tr.append(b ? el("td", { class: "act" }, b) : el("td", { class: "act" }));
      }
      if (hideCol >= 0) tr.append(el("td", { class: "act" }, ...(canHideThis(r[hideCol]) ? [hideButton(String(r[hideCol]))] : [])));
      if (whoisCol) {
        // CloudTrail names an AWS service where it made the call: no address.
        const ip = p.ip ? String(p.ip(res, r) || "") : key === "client_ip" && value != null && value !== "" && !/\.amazonaws\.com$|^AWS Internal$/.test(value) ? String(value) : "";
        tr.append(el("td", { class: "act" }, ...(p.users ? p.users(res, r).map((u) => userButton(u)) : []), ...(ip ? [clientButton(ip), ...lookupButtons(ip), ...(p.id === "suspects" || p.report ? reportButtons(ip) : groupNet(p, res, r) ? reportButtons(ip, undefined, undefined, { network: groupNet(p, res, r) }) : [])] : [])));
      }
      if (p.mark) p.mark(tr, res, r);
      body.append(tr);
    }
    table.append(body);
    card.append(el("div", { class: "mini-wrap" }, table));
    if (about.credit) card.append(about.credit);
    return card;
  }


  // ------------------------------------------------------------ explain
  // Dragging across a chart picks a stretch of time, and a small menu asks
  // what to do with it: Explain this compares it with the rest of the
  // range, by the measure What changed uses (so a five-minute spike gets
  // hours of baseline); Zoom in shows only it. dash.xfrom/xto keep the
  // explanation open across filters, reloads and in links.
  let selPick = null; // the stretch the menu is open for
  const selMenu = $("sel-menu");
  const selItems = () => [...selMenu.querySelectorAll('[role="menuitem"]')];
  function openSelMenu(from, to, ev, a, b) {
    selPick = { from, to };
    for (const c of charts) c.showSelection(a, b);
    selMenu.classList.remove("hidden");
    const r = selMenu.getBoundingClientRect();
    let left = ev.clientX + 8, top = ev.clientY + 8;
    if (left + r.width > innerWidth - 8) left = Math.max(8, ev.clientX - r.width - 8);
    if (top + r.height > innerHeight - 8) top = Math.max(8, ev.clientY - r.height - 8);
    selMenu.style.left = left + "px";
    selMenu.style.top = top + "px";
    selItems()[0].focus();
  }
  function closeSelMenu() {
    if (selMenu.classList.contains("hidden")) return;
    selMenu.classList.add("hidden");
    selPick = null;
    for (const c of charts) c.showSelection(-1);
  }
  selMenu.addEventListener("keydown", (e) => {
    const items = selItems(), i = items.indexOf(document.activeElement);
    switch (e.key) {
      case "ArrowDown": case "ArrowRight": e.preventDefault(); items[(i + 1) % items.length].focus(); return;
      case "ArrowUp": case "ArrowLeft": e.preventDefault(); items[(i - 1 + items.length) % items.length].focus(); return;
      case "Escape": e.preventDefault(); e.stopPropagation(); closeSelMenu(); return;
      case "Tab": closeSelMenu(); return;
    }
  });
  document.addEventListener("pointerdown", (e) => { if (!e.target.closest("#sel-menu")) closeSelMenu(); });
  addEventListener("scroll", closeSelMenu, { passive: true });
  selMenu.addEventListener("click", (e) => {
    const b = e.target.closest('[role="menuitem"]');
    if (!b || !selPick) return;
    const { from, to } = selPick;
    closeSelMenu();
    if (b.dataset.act === "zoom") return zoomTo(from, to);
    dash.xfrom = from.toISOString();
    dash.xto = to.toISOString();
    saveDash();
    loadExplain();
    $("explain").scrollIntoView({ block: "nearest", behavior: "smooth" });
  });

  let xCtrl = null, xKey = "", xData = null;
  function closeExplain() {
    if (xCtrl) xCtrl.abort();
    dash.xfrom = dash.xto = "";
    xKey = "";
    xData = null;
    saveDash();
    $("explain").classList.add("hidden");
  }
  // The dashboard's own range, as drawn: the stretch is compared with the
  // rest of it, whatever newer logs came in since.
  const xRange = () => ({ table: dashData.table, last: 0, from: parseTs(dashData.from).toISOString(), to: parseTs(dashData.to).toISOString(), filter: dash.filter });
  async function loadExplain() {
    const box = $("explain");
    if (!dash.xfrom || !dashData) {
      box.classList.add("hidden");
      // One on its way has no stretch to show for any more.
      if (xCtrl) { xCtrl.abort(); xCtrl = null; xKey = ""; }
      return;
    }
    // A range that no longer holds the stretch, or holds only it (zoomed
    // in on it): there is nothing left to explain it against.
    const rf = parseTs(dashData.from).getTime(), rt = parseTs(dashData.to).getTime();
    const xf = new Date(dash.xfrom).getTime(), xt = new Date(dash.xto).getTime();
    if (xt <= rf || xf >= rt || (xf <= rf && xt >= rt)) { closeExplain(); return; }
    box.classList.remove("hidden");
    const req = { ...xRange(), sel_from: dash.xfrom, sel_to: dash.xto };
    const key = JSON.stringify(req);
    if (key === xKey && xData) return renderExplain(xData);
    if (xCtrl) xCtrl.abort();
    const ctrl = xCtrl = new AbortController();
    xKey = key;
    xData = null;
    box.setAttribute("aria-busy", "true");
    box.replaceChildren(xHead(), el("div", { class: "panel-empty", text: "Comparing the stretch with the rest of the range…" }));
    let d;
    try {
      d = await api("/api/explain", req, ctrl.signal);
    } catch (e) {
      if (ctrl !== xCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      xKey = "";
      box.setAttribute("aria-busy", "false");
      box.replaceChildren(xHead(), el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    } finally {
      if (ctrl === xCtrl) xCtrl = null;
    }
    // Another table was picked meanwhile: its dashboard is on its way.
    if (!dash.xfrom) { xKey = ""; return; }
    xData = d;
    renderExplain(d);
  }
  function xHead(d) {
    const from = new Date(dash.xfrom), to = new Date(dash.xto);
    const sameDay = dayStr(from) === dayStr(new Date(to - 1));
    const span = `${fmtWhen(from, true)} – ${sameDay ? hhmm(to) : fmtWhen(to, true)} UTC`;
    return el("div", { class: "panel-head" },
      el("h3", { text: "Explain " + span }),
      el("span", { class: "panel-tools" },
        el("button", { type: "button", class: "btn ghost small", text: "Zoom in", title: "Show only this stretch",
          onclick: () => zoomTo(new Date(dash.xfrom), new Date(dash.xto)) }),
        ...(d && d.sql ? [sqlButton(d.sql, "Explain " + span, "Open this comparison's query in the SQL editor")] : []),
        el("button", { type: "button", class: "dlg-close", text: "×", "aria-label": "Close the explanation", title: "Close", onclick: closeExplain })));
  }
  // What the few errors in a stretch have in common, when it has only a few
  // (d.few): too little for rates to say anything.
  const fewTitle = (d) => d.few.count === 1 ? `The one ${d.few.name}` : `What the ${d.few.count} ${d.few.name} have in common`;
  const fewNames = (d) => ({ what: "What", value: "Value", few: d.few.count === 1 ? "Has it" : "How many", usual: "Usually", before: "In the rest of the range" });
  const fewHint = (d) => (d.few.count === 1 ? `What it was, less what most ${d.unit || "requests"} are` : `What half of them or more share, and by more than chance would have it`) +
    `. Usually: how common that is in the whole range. In the rest of the range: how many of the ${fmtInt(d.few.rest)} there have it.`;
  const fewEmpty = (d) => d.few.count === 1 ? `Nothing sets it apart from most ${d.unit || "requests"}.` : "Nothing in particular: they look unrelated.";
  // explainTable is a list of values an explanation names, whose rows
  // filter by them; show: the columns, [name, heading].
  function explainTable(res, show, right = []) {
    const c = (n) => res.columns.indexOf(n);
    const body = el("tbody");
    for (const row of res.rows) {
      const key = String(row[c("filter_key")]), value = row[c("value")] == null ? "" : String(row[c("value")]);
      const known = LINK_FILTERS.includes(key);
      const active = dash.filter[key] === value;
      body.append(el("tr", { class: active ? "active" : known ? "" : "static",
        title: active ? "Already filtered by this" : known ? `Filter by ${filterLabel(key).toLowerCase()} ${value === "" ? "(empty)" : value}` : "",
        onclick: () => { if (!active && known) addFilter(key, value); } },
        ...show.map(([k]) => {
          const v = row[c(k)], t = v == null ? "–" : typeof v === "number" ? fmtInt(v) : String(v);
          const td = el("td", { class: right.includes(k) ? "n" : "", text: t === "" ? "(empty)" : t });
          if (t.length > 60) td.title = visible(t);
          return td;
        })));
    }
    return el("div", { class: "mini-wrap" }, el("table", { class: "mini" },
      el("thead", {}, el("tr", {}, ...show.map(([k, n]) => el("th", { class: right.includes(k) ? "n" : "", text: n })))), body));
  }
  // How the load balancer's targets did in their health checks in a stretch
  // (d.health): in a sentence, and the outages that went on in it.
  function healthSentence(h) {
    if (!h.failing) return `No target was failing its health checks in this stretch (${fmtInt(h.checked)} ${h.checked === 1 ? "was" : "were"} checked).`;
    const one = h.failing === 1;
    const errs = !h.bad ? "" : h.failing_bad ? `: requests sent to ${one ? "it" : "them"} got ${h.failing_bad === h.bad ? (h.bad === 1 ? "the one" : `all ${fmtInt(h.bad)}`) : `${fmtInt(h.failing_bad)} of the ${fmtInt(h.bad)}`} 5xx` :
      `, but no 5xx was for a request sent to ${one ? "it" : "them"}`;
    const who = h.checked === 1 ? "The one target" : h.failing === h.checked ? `All ${fmtInt(h.checked)} targets` : `${fmtInt(h.failing)} of the ${fmtInt(h.checked)} targets`;
    return `${who} checked in this stretch ${one ? "was" : "were"} failing ${one ? "its" : "their"} health checks${errs}.`;
  }
  const HEALTH_COLS = [["target", "Target"], ["target_group", "Target group"], ["error", "Why"], ["began", "First failed check"], ["until", "Last"], ["failed", "Failed checks"], ["bad", "5xx"], ["requests", "Requests"], ["note", "Since then"]];
  const healthRows = (h) => h.outages.map((o) => ({ ...o, error: o.reason, began: fmtWhen(parseTs(o.time), true), until: fmtWhen(parseTs(o.until), true), note: o.state }));
  function explainHealth(d) {
    const h = d.health, out = [el("div", { class: "panel-head few-head" }, el("h4", { text: "Health checks" })), el("p", { class: h.failing ? "trace-warn" : "panel-hint", role: "note", text: healthSentence(h) })];
    if (!h.outages.length) return out;
    const right = ["failed", "bad", "requests"], body = el("tbody");
    for (const o of healthRows(h)) {
      const active = o.filter && dash.filter.target === o.filter;
      body.append(el("tr", { class: active ? "active" : o.filter ? "" : "static", title: active ? "Already filtered by this" : o.filter ? `Filter by target ${o.filter}` : "",
        onclick: () => { if (o.filter && !active) addFilter("target", o.filter); } },
        ...HEALTH_COLS.map(([k]) => el("td", { class: right.includes(k) ? "n" : "", text: typeof o[k] === "number" ? fmtInt(o[k]) : String(o[k]) })),
        el("td", { class: "act" }, el("button", { type: "button", class: "btn ghost tiny", text: "Checks", title: "Open this target's health checks in this range",
          onclick: (e) => { e.stopPropagation(); openChecks(o); } }))));
    }
    out.push(el("div", { class: "mini-wrap" }, el("table", { class: "mini" },
      el("thead", {}, el("tr", {}, ...HEALTH_COLS.map(([k, n]) => el("th", { class: right.includes(k) ? "n" : "", text: n })), el("th", { class: "act" }))), body)));
    return out;
  }
  function renderExplain(d) {
    const box = $("explain");
    box.setAttribute("aria-busy", "false");
    const s = d.selected, r = d.rest;
    const pct = (v) => fmtPct(v);
    const worse = (a, b, k = 1.5) => a != null && b != null && a > k * b && a - b > 0.1 ? " bad" : "";
    // A board counts flows or requests, and what was turned away.
    const board = d.kind && d.kind !== "http";
    const unit = board ? d.unit : "requests";
    const perMin = ["Per minute", (f) => f.per_min >= 100 ? fmtInt(Math.round(f.per_min)) : f.per_min.toFixed(1), () => ""];
    const rows = board ? [
      [unit[0].toUpperCase() + unit.slice(1), (f) => fmtInt(f.requests), () => ""], perMin,
      [d.bad_name[0].toUpperCase() + d.bad_name.slice(1), (f) => pct(f.bad), (f) => f === s ? worse(s.bad, r.bad) : ""],
    ] : [
      ["Requests", (f) => fmtInt(f.requests), () => ""], perMin,
      ["5xx", (f) => pct(f.r5), (f) => f === s ? worse(s.r5, r.r5) : ""],
      ["4xx", (f) => pct(f.r4), (f) => f === s ? worse(s.r4, r.r4) : ""],
      ["p95 " + L().latency, (f) => fmtSec(f.p95), (f) => f === s ? worse(s.p95, r.p95, 1.3) : ""],
    ];
    const sides = [["This stretch", s], ["Rest of the range", r]];
    const grid = el("table", { class: "mini cmp-grid" },
      el("thead", {}, el("tr", {}, el("th"), ...sides.map(([n]) => el("th", { class: "n", text: n })))),
      el("tbody", {}, ...rows.map(([label, f, cls]) => el("tr", { class: "static" }, el("th", { text: label }),
        ...sides.map(([, x]) => el("td", { class: "n" + cls(x), text: f(x) }))))));
    const rangeSpan = `${fmtWhen(parseTs(d.range_from), true)} – ${fmtWhen(parseTs(d.range_to), true)} UTC`;
    const parts = [xHead(d),
      el("div", { class: "panel-hint", text: board ?
        `Against the rest of the range on show (${rangeSpan}), with the same filters: ${d.bad_name} rates that rose above both their own rate in the rest of the range and everything's in this stretch, and shares of the ${unit} far off the usual. Click a row to filter by it.` :
        `Against the rest of the range on show (${rangeSpan}), with the same filters: error and slow rates that rose above both their own rate in the rest of the range and everything's in this stretch, and shares of the requests far off the usual. Click a row to filter by it.` }),
      el("div", { class: "mini-wrap" }, grid)];
    if (d.health) {
      parts.push(...explainHealth(d));
      // What follows is the rest of the answer, under a heading of its own.
      if (d.result && d.result.rows.length) parts.push(el("div", { class: "panel-head few-head" }, el("h4", { text: "What stands out" })));
    }
    const res = d.result, few = [];
    if (d.few) {
      few.push(el("div", { class: "panel-head few-head" }, el("h4", { text: fewTitle(d) }),
        ...(d.few.sql ? [el("span", { class: "panel-tools" }, sqlButton(d.few.sql, fewTitle(d), "Open this list's query in the SQL editor"))] : [])),
        el("div", { class: "panel-hint", text: fewHint(d) }),
        d.few.result && d.few.result.rows.length ? explainTable(d.few.result, Object.entries(fewNames(d)), ["few", "usual", "before"]) :
          el("div", { class: "panel-empty", text: fewEmpty(d) }));
    }
    if (!res || !res.rows.length) {
      // For a rare event, what it was is the answer.
      parts.push(...few);
      if (!few.length) parts.push(el("div", { class: "panel-empty", text: !s.requests ? `There are no ${unit} in this stretch.` : "Nothing stands out in this stretch against the rest of the range." }));
    } else {
      parts.push(explainTable(res, [["what", "What"], ["value", "Value"], ["change", "Change"], ["before", "Rest of the range"], ["now", "This stretch"], ["impact", "Impact"]], ["before", "now"]), ...few);
    }
    box.replaceChildren(...parts);
  }

  // ------------------------------------------------------- before/after
  // How requests went either side of a deploy or event: before against
  // the targets that started then (or everything after), per path and per
  // target, with a verdict; on a board, its own figures and lists. Opened
  // from the events list; dash.deploy keeps it open across reloads and in
  // links.
  let cmpCtrl = null, cmpKey = "", cmpData = null, cmpLabel = "";
  const cmpAsk = () => ({ table: dashData && dashData.table, filter: dash.filter, at: dash.deploy, window: dash.dwin || undefined });
  const cmpReqKey = () => JSON.stringify(cmpAsk());
  function openCompare(time, label) {
    dash.deploy = new Date(time).toISOString();
    cmpLabel = label || "";
    saveDash();
    loadCompare();
    $("deploy-cmp").scrollIntoView({ block: "nearest", behavior: "smooth" });
  }
  function closeCompare() {
    if (cmpCtrl) cmpCtrl.abort();
    dash.deploy = "";
    dash.dwin = 0;
    cmpKey = "";
    cmpData = null;
    saveDash();
    $("deploy-cmp").classList.add("hidden");
  }
  async function loadCompare() {
    const box = $("deploy-cmp");
    if (!dash.deploy || !dashData) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden");
    const key = cmpReqKey();
    if (key === cmpKey && cmpData) return renderCompare(cmpData);
    if (cmpCtrl) cmpCtrl.abort();
    const ctrl = cmpCtrl = new AbortController();
    cmpKey = key;
    cmpData = null;
    box.replaceChildren(cmpHead(), el("div", { class: "panel-empty", text: "Comparing…" }));
    let d;
    try {
      d = await api("/api/deploy-compare", cmpAsk(), ctrl.signal);
    } catch (e) {
      if (ctrl !== cmpCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      cmpKey = "";
      box.replaceChildren(cmpHead(), el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    } finally {
      if (ctrl === cmpCtrl) cmpCtrl = null;
    }
    cmpData = d;
    renderCompare(d);
  }
  // The moment's name: the label it was opened with, or a mark's then.
  function cmpName() {
    const at = new Date(dash.deploy);
    if (!cmpLabel) {
      const m = currentMarks().find((x) => Math.abs(x.time - at) < 1000);
      if (m) cmpLabel = m.label;
    }
    return cmpLabel;
  }
  function cmpHead() {
    const at = new Date(dash.deploy), name = cmpName();
    const win = el("select", { "aria-label": "Minutes either side", title: "How long before and after to compare" },
      ...[...new Set([...CMP_WINDOWS, dash.dwin || 30])].sort((a, b) => a - b).map((w) => el("option", { value: String(w), text: fmtSpan(w * 60) + " either side" })));
    win.value = String(dash.dwin || 30);
    win.addEventListener("change", () => { dash.dwin = win.value === "30" ? 0 : Number(win.value); saveDash(); loadCompare(); });
    return el("div", { class: "panel-head" },
      el("h3", { text: "Before and after " + (name ? `“${name}”` : "this moment") }),
      el("span", { class: "cmp-at", text: `${fmtWhen(at, true)} UTC` }),
      el("span", { class: "panel-tools" }, win,
        el("button", { type: "button", class: "dlg-close", text: "×", "aria-label": "Close the comparison", title: "Close", onclick: closeCompare })));
  }
  // One column per side, one row per figure; the figure that moved is
  // marked on the side after.
  const cmpGrid = (sides, rows) => el("table", { class: "mini cmp-grid" },
    el("thead", {}, el("tr", {}, el("th"), ...sides.map((s) => el("th", { class: "n", text: s.name })))),
    el("tbody", {}, ...rows.map(([label, f, cls]) => el("tr", { class: "static" }, el("th", { text: label }),
      ...sides.map((s) => el("td", { class: "n" + cls(s), text: f(s) }))))));
  const cmpSpan = (s) => `${hhmm(parseTs(s.from))} – ${hhmm(parseTs(s.to))}`;
  const upper = (s) => s[0].toUpperCase() + s.slice(1);
  // cmpRows are the rows of a comparison's table of figures: what each is,
  // its text for a side, and the class of the side where it moved. More of
  // what a board's own rules turned away is marked as neither good nor bad.
  function cmpRows(d) {
    const sides = d.sides, after = sides.find((s) => s.key === "after"), timed = sides.some((s) => s.p95 != null);
    const mark = (s, ch, bad = true) => s !== after || !ch ? "" : !bad ? " moved" : ch > 0 ? " bad" : " good";
    const time = (p) => (s) => s[p] == null ? "–" : fmtSec(s[p]);
    const times = (what) => [["p50 " + what, time("p50"), () => ""], ["p95 " + what, time("p95"), (s) => mark(s, d.lat_change)], ["p99 " + what, time("p99"), () => ""]];
    const share = (n, of) => of ? `${fmtPct(rate(n, of))} (${fmtInt(n)})` : "–";
    if (!d.kind || d.kind === "http") {
      return [
        ["UTC", cmpSpan, () => ""],
        ["Requests", (s) => fmtInt(s.requests), () => ""],
        ["5xx", (s) => share(s.s5xx, s.requests), (s) => mark(s, d.err_change)],
        ["4xx", (s) => share(s.s4xx, s.requests), () => ""],
        ...times(L().latency),
      ];
    }
    const of = (f, s) => s === after ? f.after : f.before;
    return [
      ["UTC", cmpSpan, () => ""],
      [upper(d.unit), (s) => fmtInt(s.requests), (s) => mark(s, d.count_change, false)],
      ...d.figures.filter((f) => f.before.n || f.after.n).map((f) => [upper(f.name) + (f.of === d.unit ? "" : `, of ${f.of}`),
        (s) => share(of(f, s).n, of(f, s).of), (s) => mark(s, f.change, f.bad)]),
      ...(timed ? times(d.time_name) : []),
    ];
  }
  // cmpSays is the verdict and the sentences behind it.
  const cmpSays = (d) => [el("div", { class: "cmp-verdict " + d.verdict, text: d.headline }),
    el("ul", { class: "cmp-findings" }, ...d.findings.map((f) => el("li", {}, ...(d.kind && d.kind !== "http" ? quoted(f) : [f]))))];
  // cmpWhat is what is compared with what.
  function cmpWhat(d) {
    if (d.kind && d.kind !== "http") return `All ${d.unit} after are compared with all before. Filters apply, other than those on how each turned out.`;
    const tgt = L().target.toLowerCase();
    const list = (names, n) => names.join(", ") + (n > names.length ? ` and ${n - names.length} more` : "");
    return (d.by_target ? `After: the ${fmtInt(d.n_new)} new ${tgt}${d.n_new === 1 ? "" : "s"} that started then (${list(d.new_targets, d.n_new)}).` +
        (d.sides.some((s) => s.key === "others") ? ` The other ${tgt}s after show the old version in the same minutes.` : "") :
      d.targets ? `No new ${tgt}s started then: every request after is compared with every request before.` : "Every request after is compared with every request before.") +
      " Filters other than status and response time apply.";
  }
  const CMP_COLS = { before: "before", now: "after" };
  const CMP_PATHS = "The most extra 5xx first: those past what the rate before would give.";
  const cmpTargets = () => `Each ${L().target.toLowerCase()} either side, the most 5xx after first.`;
  // A board's: its figures either side, what changed most, and its rules,
  // paths or functions.
  function renderBoardCompare(d) {
    // Where more of what is turned away is neither good nor bad, nor is it
    // in a list.
    const neutral = !d.figures.some((f) => f.bad);
    const lists = (d.lists || []).filter((l) => l.panel.result.rows.length);
    const changed = d.changed && d.changed.result.rows.length;
    $("deploy-cmp").replaceChildren(cmpHead(), ...cmpSays(d),
      el("div", { class: "panel-hint", text: cmpWhat(d) }),
      el("div", { class: "mini-wrap" }, cmpGrid(d.sides, cmpRows(d))),
      ...(changed ? [cmpTableHead("What changed most", d.changed.sql, "The values behind most of the difference. Click one to filter by it."),
        explainTable(d.changed.result, [["what", "What"], ["value", "Value"], ["change", "Change"], ["before", "Before"], ["now", "After"], ["impact", "Impact"]], ["before", "now"])] : []),
      el("div", { class: "cmp-tables" }, ...lists.map((l) => cmpTable(l.panel, l.title, "The most changed first. Click one to filter by it.", l.filter, `${d.unit} after`, neutral))));
  }
  const cmpTableHead = (title, sql, hint) => el("div", {}, el("div", { class: "panel-head" }, el("h3", { text: title }),
    el("span", { class: "panel-tools" }, sqlButton(sql, "Before and after: " + title.toLowerCase(), "Open this query in the SQL editor"))),
    el("div", { class: "panel-hint", text: hint }));
  function renderCompare(d) {
    if (d.kind && d.kind !== "http") return renderBoardCompare(d);
    $("deploy-cmp").replaceChildren(cmpHead(), ...cmpSays(d),
      el("div", { class: "panel-hint", text: cmpWhat(d) }),
      el("div", { class: "mini-wrap" }, cmpGrid(d.sides, cmpRows(d))),
      el("div", { class: "cmp-tables" },
        cmpTable(d.paths, "Paths", CMP_PATHS + " Click one to filter by it.", "path", "requests_after"),
        ...(d.targets ? [cmpTable(d.targets, L().targets, cmpTargets() + " Click one to filter by it.", "target", "requests_after")] : [])));
  }
  // neutral: more of what the list counts is neither good nor bad.
  function cmpTable(panel, title, hint, key, bar, neutral) {
    const res = panel.result;
    const card = el("div", { class: "cmp-table" + (res.columns.length > 6 ? " wide" : "") }, cmpTableHead(title, panel.sql, hint));
    if (!res.rows.length) { card.append(el("div", { class: "panel-empty", text: "No requests either side." })); return card; }
    const numeric = res.types.map((t) => NUMERIC.test(t));
    const barCol = res.columns.indexOf(bar), max = Math.max(...res.rows.map((r) => Number(r[barCol]) || 0));
    const changeCol = res.columns.indexOf("change");
    const body = el("tbody");
    for (const r of res.rows) {
      const value = String(r[0]);
      const active = dash.filter[key] === value;
      const tr = el("tr", { class: active ? "active" : "", title: active ? "Already filtered by this" : `Filter by ${filterLabel(key).toLowerCase()} ${value}`,
        onclick: () => { if (!active) addFilter(key, value); } });
      r.forEach((v, i) => {
        const t = v == null ? "–" : typeof v === "number" ? (Number.isInteger(v) ? fmtInt(v) : String(v)) : String(v);
        const ch = i !== changeCol ? "" : neutral ? (/more |fewer /.test(t) ? " moved" : "") : /more |slower|new path/.test(t) ? " bad" : /fewer |faster/.test(t) ? " good" : "";
        const td = el("td", { class: (numeric[i] ? "n" : "") + ch, text: t });
        if (i === barCol && max) { td.classList.add("bar-cell"); td.style.setProperty("--w", ((100 * Number(v)) / max).toFixed(1) + "%"); }
        if (t.length > 60) td.title = visible(t);
        tr.append(td);
      });
      body.append(tr);
    }
    card.append(el("div", { class: "mini-wrap" }, el("table", { class: "mini" },
      el("thead", {}, el("tr", {}, ...res.columns.map((c, i) => el("th", { class: numeric[i] ? "n" : "", ...(CMP_COLS[c] ? { text: CMP_COLS[c], title: "Column " + c } : colHead(c)) })))), body)));
    return card;
  }

  // ------------------------------------------------------------ boards
  // The logs that aren't HTTP requests (AWS WAF, VPC Flow Logs, CloudTrail
  // and the others below): their own figures, charts and panels, on the dashboard's range, filters
  // and events. worst is the series the peak note under the charts names.
  const BOARD_SERIES = {
    waf: {
      stack: [{ key: "allowed", label: "allowed", cls: "c-2xx" }, { key: "counted", label: "matched a COUNT rule", cls: "c-4xx" },
        { key: "challenged", label: "CAPTCHA or challenge", cls: "c-p95" }, { key: "blocked", label: "blocked", cls: "c-5xx" }],
      stackTitle: "Requests", stackSub: "by what the WAF did",
      line: [{ key: "rBlocked", label: "blocked %", cls: "c-5xx" }, { key: "rCounted", label: "COUNT-rule matches %", cls: "c-4xx" }],
      lineTitle: "Block rate", lineFmt: (v) => fmtPct(v),
      worst: "blocked", none: "nothing blocked", most: "most blocked",
    },
    vpc: {
      stack: [{ key: "accepted", label: "accepted", cls: "c-2xx" }, { key: "rejected", label: "rejected", cls: "c-5xx" }],
      stackTitle: "Flows", stackSub: "accepted and rejected",
      line: [{ key: "bytes", label: "bytes accepted", cls: "c-p95" }],
      lineTitle: "Traffic", lineFmt: (v) => fmtBytes(v),
      worst: "rejected", none: "nothing rejected", most: "most rejected",
    },
    tgw: {
      stack: [{ key: "passed", label: "passed on", cls: "c-2xx" }, { key: "lost", label: "lost packets", cls: "c-5xx" }],
      stackTitle: "Flows", stackSub: "as the transit gateway logged them, at each attachment",
      line: [{ key: "bytes_in", label: "bytes in", cls: "c-p50" }, { key: "bytes_out", label: "bytes out", cls: "c-p95" }],
      lineTitle: "Traffic", lineFmt: (v) => fmtBytes(v),
      worst: "lost", none: "no packets lost", most: "most flows that lost packets",
    },
    netfw: {
      stack: [{ key: "flows", label: "flows", cls: "c-2xx" }, { key: "alerted", label: "alerts let through", cls: "c-4xx" },
        { key: "blocked", label: "blocked", cls: "c-5xx" }],
      stackTitle: "Events", stackSub: "flows, and the alerts rules raised",
      line: [{ key: "bytes", label: "bytes in flows", cls: "c-p95" }],
      lineTitle: "Traffic", lineFmt: (v) => fmtBytes(v),
      worst: "blocked", none: "nothing blocked", most: "most blocked",
    },
    resolver: {
      stack: [{ key: "answered", label: "answered", cls: "c-2xx" }, { key: "nxdomain", label: "NXDOMAIN", cls: "c-4xx" },
        { key: "servfail", label: "SERVFAIL", cls: "c-5xx" }, { key: "other", label: "other failures", cls: "c-p99" },
        { key: "blocked", label: "blocked by DNS Firewall", cls: "c-p95" }],
      stackTitle: "Lookups", stackSub: "by the answer they got",
      line: [{ key: "rNx", label: "NXDOMAIN %", cls: "c-4xx" }, { key: "rServ", label: "SERVFAIL %", cls: "c-5xx" }],
      lineTitle: "Failure rate", lineFmt: (v) => fmtPct(v),
      worst: "nxdomain", none: "no NXDOMAIN", most: "most NXDOMAIN",
    },
    nlb: {
      stack: [{ key: "completed", label: "completed", cls: "c-2xx" }, { key: "alerts", label: "TLS alert after the handshake", cls: "c-4xx" },
        { key: "failed", label: "handshake failed", cls: "c-5xx" }],
      stackTitle: "Connections", stackSub: "over TLS, by how they went, when they closed",
      line: [{ key: "p50_handshake_ms", label: "median", cls: "c-p50" }, { key: "p95_handshake_ms", label: "p95", cls: "c-p95" }],
      lineTitle: "TLS handshake time", lineFmt: (v) => v == null ? "–" : `${+Number(v).toFixed(v < 10 ? 1 : 0)} ms`,
      worst: "failed", none: "no handshake failed", most: "most failed",
    },
    "alb-conn": {
      stack: [{ key: "completed", label: "over TLS", cls: "c-2xx" }, { key: "plain", label: "not encrypted", cls: "c-4xx" },
        { key: "failed", label: "failed", cls: "c-5xx" }],
      stackTitle: "Connections", stackSub: "by how they went",
      line: [{ key: "p50_handshake_ms", label: "median", cls: "c-p50" }, { key: "p95_handshake_ms", label: "p95", cls: "c-p95" }],
      lineTitle: "TLS handshake time", lineFmt: (v) => v == null ? "–" : `${+Number(v).toFixed(v < 10 ? 1 : 0)} ms`,
      worst: "failed", none: "no connection failed", most: "most failed",
    },
    "alb-health": {
      stack: [{ key: "passed", label: "passed", cls: "c-2xx" }, { key: "failed", label: "failed", cls: "c-5xx" }],
      stackTitle: "Health checks", stackSub: "by how they went",
      line: [{ key: "targets", label: "targets checked", cls: "c-p50" }, { key: "failed_targets", label: "targets that failed a check", cls: "c-5xx" }],
      lineTitle: "Targets", lineFmt: (v) => v == null ? "–" : fmtCompact(v),
      worst: "failed", none: "no check failed", most: "most failed",
    },
    cloudtrail: {
      stack: [{ key: "reads", label: "reads", cls: "c-2xx" }, { key: "changes", label: "changes", cls: "c-p95" },
        { key: "failed", label: "failed", cls: "c-4xx" }, { key: "denied", label: "denied", cls: "c-5xx" }],
      stackTitle: "Calls", stackSub: "by how they went",
      line: [{ key: "rDenied", label: "denied %", cls: "c-5xx" }, { key: "rFailed", label: "failed %", cls: "c-4xx" }],
      lineTitle: "Denied and failed", lineFmt: (v) => fmtPct(v),
      worst: "denied", none: "nothing denied", most: "most denied",
    },
    guardduty: {
      stack: [{ key: "low", label: "low", cls: "c-2xx" }, { key: "medium", label: "medium", cls: "c-4xx" },
        { key: "high", label: "high", cls: "c-p99" }, { key: "critical", label: "critical", cls: "c-5xx" }],
      stackTitle: "Findings", stackSub: "seen or updated, by severity, closed ones too",
      line: [{ key: "new_findings", label: "new findings", cls: "c-p95" }],
      lineTitle: "New findings", lineFmt: fmtInt,
      worst: "serious", none: "none high or critical", most: "most high or critical",
    },
    securityhub: {
      stack: [{ key: "low", label: "low", cls: "c-2xx" }, { key: "medium", label: "medium", cls: "c-4xx" },
        { key: "high", label: "high", cls: "c-p99" }, { key: "critical", label: "critical", cls: "c-5xx" }],
      stackTitle: "Findings", stackSub: "seen or updated, by severity, closed ones too",
      line: [{ key: "new_findings", label: "new findings", cls: "c-p95" }],
      lineTitle: "New findings", lineFmt: fmtInt,
      worst: "serious", none: "none high or critical", most: "most high or critical",
    },
    cloudwatch: {
      stack: [{ key: "other", label: "other events", cls: "c-2xx" }, { key: "warnings", label: "warnings", cls: "c-4xx" },
        { key: "errors", label: "errors", cls: "c-5xx" }],
      stackTitle: "Events", stackSub: "by how serious they are",
      line: [{ key: "rErrors", label: "errors %", cls: "c-5xx" }, { key: "rWarnings", label: "warnings %", cls: "c-4xx" }],
      lineTitle: "Error rate", lineFmt: (v) => fmtPct(v),
      worst: "errors", none: "no errors", most: "most errors",
    },
  };
  const latestTitle = (what, all) => () => dash.filter.action ? `Latest ${all}` : `Latest ${what}`;
  // allOther: a CloudWatch board's latest events are no errors or warnings,
  // so there are none.
  const allOther = (d) => {
    const p = d && d.panels && d.panels.requests, i = p ? p.result.columns.indexOf("kind") : -1;
    return i >= 0 && p.result.rows.length > 0 && p.result.rows.every((r) => r[i] === "other");
  };
  // Trace, on a CloudWatch board's row that has a request ID or an address.
  const LOG_TRACE = { on: () => true, button: (res, r) => traceButton(res, r) };
  // Close…, on a finding, and Open again, on one that was closed here.
  const FINDING_CLOSE = { on: () => isOwner(), button: (res, r) => closeButton(res, r) };
  const TYPE_CLOSE = { on: () => isOwner(), button: (res, r) => closeAllButton("event", "type", "of this type")(res, r) };
  const RESOURCE_CLOSE = { on: () => isOwner(), button: (res, r) => closeAllButton("resource", "resource", "on this resource")(res, r) };
  const closedFindings = { id: "closed", title: "Closed findings", key: "event", valueCol: "event", wide: true, bar: "none", wrap: "title", hide: ["id"], blank: ["resource", "client_ip", "closed", "closed_note"],
    hint: "Findings of this range that need nothing more, so nothing else here counts them, but for the chart. closed_as: closed here, or what AWS said when it last wrote it. One closed here opens again by itself when it gets more serious, and a threat when it is seen again, unless you chose otherwise.",
    rowAct: { on: () => isOwner(), button: (res, r) => reopenButton(res, r) } };
  // Own servers and known-bad addresses, on the boards of flows. The buttons
  // are for the address on the list, whichever side it is on.
  const ownBad = (one) => ({ id: "known_bad", title: "Known-bad addresses", key: "client_ip", wide: true, bar: "flows", wrap: "list",
    ip: (res, r) => r[res.columns.indexOf(r[res.columns.indexOf("what")] === "it connected in" ? "client_ip" : "dest")],
    hint: () => `Addresses on a known-bad list (Spamhaus DROP, abuse.ch Feodo Tracker, AbuseIPDB with a key) in these logs. First those your side connected out to: a server that does may be controlled from there, even if it was stopped. Then those that connected in and weren't stopped. Which side began is told by the TCP flags, or by the ports where the ${one} has none. client_ip: who began; dest: whom they reached. Click one to see only what its client_ip sent.` + listsAge(),
    empty: () => "No known-bad address was connected to, or let in, in this range." });
  // Who looks for open ports, on the same boards.
  const scans = (stopped) => ({ id: "scans", title: "Port scans and sweeps", key: "client_ip", wide: true, bar: "turned_away", blank: ["side"],
    action: [{ text: "Block…", title: "Files to block those from outside with AWS Network Firewall or a network ACL, and the evidence: local-athena changes nothing in AWS", onclick: () => openBlocklist(true) }, CHECK],
    hint: () => `Addresses whose connections ${stopped} on 20 or more different ports (a port scan) or addresses (a sweep): somebody looking for one that opens. side: whether it is a private address, so one of yours, or outside. Anything open to the internet is scanned all day; a server of yours that scans was often broken into, so those come first. open_ports: how many it did reach. Late answers to your own connections aren't counted. Nor are the web addresses outside that a server of yours isn't let out to. Click one to see only its traffic.` + knownOut(),
    empty: () => "Nobody tried many ports or addresses in this range." });
  const BOARD_PANELS = {
    waf: [
      { id: "rules", title: "Rules that blocked or challenged", key: "rule", wide: true, action: CHECK,
        hint: "The rule that decided each request the WAF didn't allow, with the path it saw most. Click a rule to see only what it matched." },
      { id: "count_rules", title: "What COUNT rules would block", key: "rule", wide: true,
        hint: "Rules in COUNT mode (in the web ACL or a rule group) and the requests they matched. Let through: requests nothing else stopped, which the rule would block if you set it to Block. Click one to see those requests.",
        empty: () => "No request matched a rule in COUNT mode in this range." },
      { id: "mistaken", title: "Visitors who may be blocked by mistake", key: "rule", wide: true, bar: "visitors", blank: ["in_group"], ip: (res, r) => r[res.columns.indexOf("client_ip")],
        hint: "Rules that blocked some requests of visitors who otherwise do what real ones do: they opened several pages in a browser, or are an app that is hardly ever blocked, were let in at least twice as often as blocked, and asked for nothing a scanner or an attacker does. A report somebody uploads can look like an attack to a rule, or be larger than it lets in. Rule in group: the one inside a rule group. Of all %: how much of what the rule blocked at those paths was theirs. Client: the one blocked most. Click a rule to see what it blocked. If they are real, in AWS set that rule to Count, or leave the path out of it with a scope-down statement. The logs don't hold what was sent, so look before you do. Challenges aren't counted, nor are rate limits: Rate limit…, Check one in place tells of those.",
        empty: () => "No rule blocked anybody who otherwise looks like a real visitor in this range." },
      { id: "paths", title: "Paths", key: "path", action: RATE, hint: () => "The paths blocked most. " + pathsHint() },
      { id: "countries", title: "Countries", key: "country", hint: "Where the requests came from, as the WAF saw it" },
      { id: "clients", title: "Top clients", key: "client_ip", wide: true, wrap: "user_agent",
        hint: "The clients blocked most, then the busiest. Click one to see only its requests." },
      { id: "fingerprints", title: "TLS fingerprints", key: "fingerprint", wide: true, bar: "requests",
        action: [RATE_PRINTS, { text: "WAF rule…", title: "An AWS WAF rule for the fingerprints that look like a bot, which only counts at first: local-athena changes nothing in AWS", onclick: () => openBotRule() }],
        hint: PRINTS_HINT + " Click one to see its addresses in Top clients. WAF rule… makes a rule for your web ACL that matches it, for everyone who has it, and only counts at first.",
        empty: () => "No request in this range has a TLS fingerprint. AWS WAF logs it for CloudFront and load balancers." },
      { id: "labels", title: "Labels", key: "label",
        hint: "Labels rules added to requests, such as a managed rule group's findings. Click one to see only those requests.",
        empty: () => "No rule added a label in this range." },
      { id: "requests", title: latestTitle("blocked and challenged requests", "requests"), trace: true, curl: true, wrap: "user_agent",
        hint: "Newest first, with the range and filters above (pick an action to see others). Click one to trace it through the other logs." },
    ],
    vpc: [
      ownBad("flow"), scans("were rejected"),
      { id: "rejected", title: "Sources turned away most", key: "client_ip", wide: true, bar: "flows",
        hint: "The addresses with the most rejected flows, and what they tried: many ports is a port scan, many hosts a sweep. Click one to see only its traffic.",
        empty: () => "No flow was rejected in this range." },
      { id: "ports", title: "Destination ports", key: "port", bar: "flows", hint: "Ports traffic went to, and how much of it was rejected. Click one to see only that port." },
      { id: "interfaces", title: "Network interfaces", key: "interface", bar: "flows", blank: ["type", "tag"] },
      { id: "tags", title: "Traffic by tag", key: "tag", bar: "mb", blank: ["mb_out"],
        hint: "The tags of the instance, Auto Scaling group or interface each flow was logged at, by the values the flow log reads. field: which of them it is; the log doesn't name the tag's key. A flow with several tags is in each one's row. Click one to see only its flows." },
      { id: "next_hops", title: "Where traffic went next", key: "next_hop", bar: "mb", wide: true, blank: ["type", "vpc", "mb_other_az"],
        hint: "What accepted traffic was sent on to: a NAT gateway, a transit gateway, a VPC endpoint, another interface. MB to other AZs: what crossed into another Availability Zone to get there. Most from: the tag (or interface) that sent it most. Click one to see only what went through it, by source and destination in Top talkers." },
      { id: "namespaces", title: "Kubernetes namespaces", key: "namespace", bar: "mb", blank: ["cluster", "mb_out"],
        hint: "Traffic from and to the pods in Amazon EKS, by namespace. A flow is of the pod at the interface it was logged at, so one between two pods is in the rows of both. Click one to see only its pods' flows." },
      { id: "pod_labels", title: "Traffic by pod label", key: "label", bar: "mb", blank: ["mb_out"],
        hint: "The labels of the pod each flow is of, as key=value. A flow is in the row of each label its pod has. Click one to see only its flows." },
      { id: "pods", title: "Kubernetes pods", key: "pod", bar: "mb", wide: true, blank: ["cluster", "label", "mb_out", "mb_other_az"],
        hint: "The pods with the most traffic. MB out: what the pod sent; MB to other AZs: what crossed to or from another Availability Zone. Traffic a node sends on under its own address (by default, what goes outside the VPC) isn't in it, as the log gives it no pod. Click one to see only its flows." },
      { id: "talkers", title: "Top talkers", key: "client_ip", bar: "mb", wide: true, hint: "Accepted traffic by source and destination, most bytes first" },
      { id: "countries", title: "Countries", key: "country", bar: "flows", hint: () => geoHint("Where the sources are, by GeoIP; - is private or unknown") },
      { id: "requests", title: latestTitle("rejected flows", "flows"), key: "client_ip", valueCol: "client_ip", latest: true, blank: ["tag", "pod", "next_hop"],
        hint: "Newest first, with the range and filters above (pick an action to see others). Click a row to see only that source." },
    ],
    tgw: [
      ownBad("flow"), scans("got lost"),
      { id: "losses", title: "Where packets were lost", key: "error", wide: true, bar: "packets_lost",
        hint: "Why, and at which attachment they came in. no route: that attachment's route table has no route to the destination; blackhole route: it has one, to an attachment that is gone or a route set to drop; MTU exceeded: packets larger than the way out takes (1500 bytes for a VPN); TTL expired: often a routing loop. dest, port: where most were going. Click one to see only those flows.",
        empty: () => num(rowsOf(dashData.panels.totals.result)[0].counted) || !num(rowsOf(dashData.panels.totals.result)[0].flows) ? "No packets were lost in this range." : "This flow log doesn't count lost packets: add the packets-lost fields to its format." },
      { id: "lost_dests", title: "Destinations that lost packets", key: "dest", wide: true, bar: "packets_lost",
        hint: "The addresses packets didn't reach, the most lost first. Click one to see only the traffic to it.",
        empty: () => "No packets were lost in this range." },
      { id: "vpcs", title: "Traffic between VPCs", key: "vpc", valueCol: "source_vpc", wide: true, bar: "mb",
        hint: "By the VPC it came from and the one it went to; - is a VPN, a Direct Connect gateway or a peered transit gateway, or a destination with no route. mb counts traffic seen at both attachments once. Click one to see what its source VPC sent and was sent." },
      { id: "attachments", title: "Attachments", key: "attachment", wide: true, bar: "flows",
        hint: "Those whose flows lost packets most first. MB in: into the transit gateway from what is attached; MB out: out of it. Click one to see only its flows." },
      { id: "talkers", title: "Top talkers", key: "client_ip", bar: "mb", wide: true, hint: "By source and destination, most bytes first. Click one to see only what that source sent." },
      { id: "ports", title: "Destination ports", key: "port", bar: "flows", hint: "Click one to see only that port." },
      { id: "requests", title: latestTitle("flows that lost packets", "flows"), key: "client_ip", valueCol: "client_ip", latest: true,
        hint: "Newest first, with the range and filters above (pick an outcome to see the rest). Click a row to see only that source." },
    ],
    netfw: [
      ownBad("event"), scans("were blocked"),
      { id: "signatures", title: "Alerts by signature", key: "rule", wide: true, bar: "alerts",
        hint: "The rules that raised alerts, what they did (blocked, or let through and alerted), and where to most often. Click one to see only its alerts.",
        empty: () => "No rule raised an alert in this range." },
      { id: "sources", title: "Top sources", key: "client_ip", wide: true, bar: "alerts",
        hint: "The addresses blocked most, then with the most alerts, then the most traffic: an instance calling out to somewhere it shouldn't is near the top. Click one to see only its traffic." },
      { id: "dests", title: "Destinations", key: "dest", bar: "alerts", hint: "Where traffic went, with the name it asked for (TLS SNI or HTTP Host)" },
      { id: "names", title: "Server names", key: "host", bar: "events", hint: "The TLS SNI or HTTP Host of the traffic, the alerts first" },
      { id: "ports", title: "Destination ports", key: "port", bar: "events" },
      { id: "countries", title: "Countries", key: "country", bar: "events", hint: () => geoHint("Where the sources are, by GeoIP; - is private or unknown") },
      { id: "requests", title: latestTitle("alerts", "events"), key: "client_ip", valueCol: "client_ip", latest: true,
        hint: "Newest first, with the range and filters above (pick an action to see flows as well). Click a row to see only that source." },
    ],
    resolver: [
      { id: "known_bad", title: "Names at known-bad addresses", key: "domain", wide: true, bar: "queries", wrap: "domain",
        hint: () => "Names your servers looked up that resolved to an address on a known-bad list (Spamhaus DROP, abuse.ch Feodo Tracker, AbuseIPDB with a key): what was asked for them may be under someone else's control. Client: the one that asked most. Click one to see its lookups." + listsAge(),
        empty: () => "No name resolved to a known-bad address in this range." },
      { id: "tunneling", title: "Possible data in DNS (tunneling)", key: "domain", wide: true, bar: "names", wrap: "longest",
        hint: "Zones with many long, random-looking names under them, each asked for once: how data is sent out in DNS lookups, and how some malware finds its servers. bits: how random the names are, per character (about 3 for words, near 4 for hex, more for base32 and base64). Names of cloud providers, and of services that look up a hash or an address, are listed and not flagged. Click one to see only its lookups.",
        empty: () => "No zone has many long, random-looking names under it in this range." },
      { id: "failing", title: "Failing lookups", key: "domain", wide: true, bar: "failed",
        hint: "Zones whose lookups failed most (NXDOMAIN: no such name; SERVFAIL: the zone's servers didn't answer), with the name failing most. Click one to see only its lookups.",
        empty: () => "Every lookup was answered in this range." },
      { id: "domains", title: "Top domains", key: "domain", bar: "queries", hint: "The names looked up most. Clicking one shows it and the names under it." },
      { id: "clients", title: "Top clients", key: "client_ip", wide: true, bar: "queries",
        hint: "The addresses with the most failed or blocked lookups, then the busiest, with the instance where the logs name one. Click one to see only its lookups." },
      { id: "rcodes", title: "Response codes", key: "rcode", bar: "queries" },
      { id: "types", title: "Record types", key: "qtype", bar: "queries", hint: "Many TXT lookups to one zone are another sign of data in DNS" },
      { id: "firewall", title: "DNS Firewall", key: "domain", bar: "queries", wide: true,
        hint: "Lookups a DNS Firewall rule blocked or flagged, by name",
        empty: () => "DNS Firewall blocked or flagged nothing in this range (or it isn't on for this VPC)." },
      { id: "requests", title: latestTitle("failed and blocked lookups", "lookups"), key: "client_ip", valueCol: "client_ip", latest: true,
        hint: "Newest first, with the range and filters above (pick a response code to see others). Click a row to see only that client." },
    ],
    nlb: [
      { id: "alerts", title: "What went wrong", key: "host", valueCol: "host", wide: true, bar: "connections",
        hint: "Connections whose TLS handshake didn't finish, or after which the client sent a TLS alert, by the alert and the server name. unknown_ca, bad_certificate, certificate_expired: the client turned the certificate down; protocol_version, handshake_failure: no TLS version or cipher in common; none: the client stopped (or never connected). Click one to see only that name.",
        empty: () => "Every TLS handshake finished, and no client sent an alert, in this range." },
      { id: "names", title: "Server names (SNI)", key: "host", bar: "connections",
        hint: "The names clients asked for in the handshake (- when they sent none), with how many failed. Click one to see only its connections." },
      { id: "targets", title: "Targets", key: "dest", bar: "connections", wide: true,
        hint: "Where the load balancer sent the connections, and how long they stayed open. Click one to see only its connections." },
      { id: "tls", title: "TLS versions and ciphers", key: "tls", wide: true, bar: "connections",
        hint: "What clients connected with, of the handshakes that finished. TLS 1.0 and 1.1 are old protocols; on TLS 1.2, a cipher without ECDHE has no forward secrecy and one without GCM or ChaCha20 is CBC, which strict policies drop. Click a row to see only that TLS version." },
      { id: "tls_policy", title: "What a stricter TLS policy would turn away", static: true, wide: true,
        hint: "Connections in this range that each kind of listener security policy would refuse, and from how many clients. Before you tighten the policy, look at who they are: filter by a TLS version." },
      { id: "clients", title: "Top clients", key: "client_ip", wide: true, bar: "connections",
        hint: "The clients whose handshakes failed most, then with the most alerts, then the busiest. Click one to see only its connections." },
      { id: "listeners", title: "Listeners", key: "listener", bar: "connections" },
      { id: "countries", title: "Countries", key: "country", bar: "connections", hint: () => geoHint("Where the clients are, by GeoIP; - is private or unknown") },
      { id: "requests", title: latestTitle("failed connections and alerts", "connections"), key: "client_ip", valueCol: "client_ip", latest: true,
        hint: "Newest first, with the range and filters above (pick an outcome to see the rest). Click a row to see only that client." },
    ],
    "alb-conn": [
      { id: "failures", title: "Why connections failed", key: "error", wide: true, bar: "connections",
        hint: "AWS's error for each failed TLS handshake. ClientCertExpired, ClientCertNotYetValid: check the certificate's dates; ClientCertUntrusted: it isn't from an authority in the listener's trust store; ClientCertCrlHit: it was revoked; UnmappedConnectionError: an error AWS has no code for. Click one to see only those connections.",
        empty: () => "No connection failed in this range." },
      { id: "certs", title: "Client certificates", key: "actor", valueCol: "certificate", wide: true, bar: "connections",
        hint: "The certificates clients showed on listeners with mutual TLS, those that got in first, and the soonest to run out at the top. Expires is the newest seen, so a renewed one shows its new date. Click one to see only its connections.",
        empty: () => "No client showed a certificate in this range: they are only asked for one on a listener with mutual TLS." },
      { id: "tls", title: "TLS versions and ciphers", key: "tls", wide: true, bar: "connections",
        hint: "What clients connected with. TLS 1.0 and 1.1 are old protocols; on TLS 1.2, a cipher without ECDHE has no forward secrecy and one without GCM or ChaCha20 is CBC, which strict policies drop. Click a row to see only that TLS version." },
      { id: "tls_policy", title: "What a stricter TLS policy would turn away", static: true, wide: true,
        hint: "Connections in this range that each kind of listener security policy would refuse, and from how many clients. Before you tighten the policy, look at who they are: filter by a TLS version." },
      { id: "clients", title: "Top clients", key: "client_ip", wide: true, bar: "connections",
        hint: "The clients whose connections failed most, then with the most on old TLS versions, then the busiest. Click one to see only its connections." },
      { id: "listeners", title: "Listeners", key: "port", wide: true, bar: "connections", hint: "By port. Click one to see only its connections." },
      { id: "countries", title: "Countries", key: "country", bar: "connections", hint: () => geoHint("Where the clients are, by GeoIP; - is private or unknown") },
      { id: "requests", title: latestTitle("failed connections", "connections"), key: "client_ip", valueCol: "client_ip", latest: true,
        hint: "Newest first, with the range and filters above (pick an outcome to see the rest). Click a row to see only that client." },
    ],
    "alb-health": [
      { id: "outages", title: "Outages", key: "target", wide: true, bar: "failed",
        hint: "Each stretch a target kept failing its checks, those that go on first (one is over once there was time for five checks with no failure), then the longest. Minutes: from the first failed check to the last. Failed %: of all checks made of it in that time. Nodes: how many of the load balancer's nodes saw it fail; a target down for one node alone points at the network between them. New target: it was failing when it was added, as while an app starts. Click one to see only that target.",
        empty: () => "No check failed in this range." },
      { id: "failures", title: "Why checks failed", key: "error", wide: true, bar: "checks",
        hint: "AWS's reason. TimedOut: no connection, or no answer in time (a security group, a slow or overloaded target); ConnectionReset: the target closed the connection; TargetError: it answered 5xx; ResponseCodeMismatch, ResponseStringMismatch: it answered something the target group's settings don't count as healthy; InternalError: the load balancer's own. Click one to see only those checks.",
        empty: () => "No check failed in this range." },
      { id: "targets", title: "Targets", key: "target", wide: true, bar: "checks",
        hint: "Those that failed most checks first. Now: how it stood at the end of the range, failing if any load balancer node's last check failed. p95 (ms): of the checks that passed. Click one to see only its checks." },
      { id: "target_groups", title: "Target groups", key: "target_group", wide: true, bar: "checks",
        hint: "Down at once: the most targets that passed no check in the same five minutes, of those checked. When all of a group's targets are down, the load balancer sends requests to them anyway. Click one to see only its checks." },
      { id: "nodes", title: "Load balancer nodes", key: "node", bar: "checks",
        hint: "Each of the load balancer's nodes checks the targets for itself: one node with failures the others don't have points at its zone or subnet, not at the targets. Click one to see only its checks." },
      { id: "codes", title: "Response codes", key: "rcode", bar: "checks", hint: "What targets answered; no answer: the check got none. Click one to see only those checks." },
      { id: "requests", title: latestTitle("failed checks", "checks"), key: "target", valueCol: "target", latest: true,
        hint: "Newest first, with the range and filters above (pick an outcome to see the rest). Click a row to see only that target." },
    ],
    cloudtrail: [
      { id: "findings", title: "Worth a look", key: "actor", valueCol: "actor", wide: true, bar: "calls",
        hint: "Calls that worked and open the account up, hand out access or hide tracks, and sign-ins that failed: most serious kind first. Many are routine when you know who made them. Click one to see everything that caller did.",
        empty: () => "No root use, sign-in trouble, or change to logging, access or keys in this range." },
      { id: "new_places", title: "Accounts used from a new place", key: "client_ip", valueCol: "client_ip", wide: true, bar: "calls", hide: ["username"], blank: ["access_key", "network"],
        hint: () => geoHint("Users, roles and root whose calls came from a country, or a network, that none of their earlier calls in the logs did: how a stolen access key shows itself. A travelling colleague, a new office and a VPN look the same, so ask first. Usual: where they called from most before. Access key: the end of the key, for one that doesn't expire. Someone is known after a day and 10 calls; someone who already used 5 networks is told of only for a new country, and all of Amazon's networks are one. Click one to see all that was called from its address") + "." + knownOut(),
        absent: () => "Not looked for: " + (info && info.geoip ? "the addresses in these logs are hidden, so where they are isn't known." : "it takes GeoIP data. Run local-athena geoip download, then start again."),
        empty: () => "Everyone called from places they had called from before in this range." },
      { id: "changes", title: "What changed", key: "event", wide: true, bar: "calls",
        hint: "Calls that changed something, by who made them, with how many things they changed and the one changed most. Click one to see only that call." },
      { id: "denied", title: "Denied calls", key: "actor", wide: true, bar: "calls",
        hint: "Calls their caller isn't allowed to make: a missing permission, or someone trying what they can reach. Click one to see only that caller.",
        empty: () => "No call was denied in this range." },
      { id: "actors", title: "Who made the calls", key: "actor", wide: true, bar: "calls",
        hint: "A user, a role and its session, root, or an AWS service: those with the most changes first. Click one to see only its calls." },
      { id: "errors", title: "Errors", key: "error", bar: "calls", hint: "Why calls were denied or failed. Click one to see only those calls.",
        empty: () => "No call failed in this range." },
      { id: "outcomes", title: "How calls went", key: "action", bar: "calls", hint: "Click one to see only those calls. Reads are left out of the latest calls until you do." },
      { id: "services", title: "Services", key: "service", bar: "calls" },
      { id: "events", title: "Calls", key: "event", bar: "calls" },
      { id: "sources", title: "Where calls came from", key: "client_ip", wide: true, bar: "calls",
        hint: "Addresses, or the AWS service that made the call for someone: the most denied first. Click one to see only its calls." },
      { id: "regions", title: "Regions", key: "region", bar: "calls", hint: "Calls in a region you don't use are worth a look. IAM and other global services are in us-east-1." },
      { id: "countries", title: "Countries", key: "country", bar: "calls", hint: () => geoHint("Where the addresses are, by GeoIP; - is private or unknown. Calls AWS services made are left out") },
      { id: "requests", title: latestTitle("changes, sign-ins and failed calls", "calls"), key: "actor", valueCol: "actor", latest: true,
        hint: "Newest first, with the range and filters above (pick an outcome or a call to see reads). Click a row to see only that caller." },
    ],
    guardduty: [
      { id: "findings", title: "Findings", key: "event", valueCol: "event", wide: true, bar: "times", wrap: "title", hide: ["id"], blank: ["note", "resource", "actor", "client_ip"], rowAct: FINDING_CLOSE,
        hint: () => "What GuardDuty found that is still open, the most serious first, each once however often it was updated. Times: how often it saw it. Client: the address at the other end." + (isOwner() ? " Close… one you have dealt with, or all like it: AWS doesn't say here what you archived there." : "") + " Click one to see only findings of its type.",
        empty: () => num(rowsOf(dashData.panels.totals.result)[0].closed) ? "Every finding in this range is closed." : "GuardDuty found nothing in this range." },
      { id: "clients", title: "Addresses in findings", key: "client_ip", wide: true, bar: "findings", blank: ["country_name", "network", "requests_here"],
        hint: "Who was at the other end: the attacker, or whom one of your own servers went to. Country and Network are GuardDuty's own. Requests in these logs: how many the address made in the web logs loaded, in the same range. The button opens everything your logs say about it; click a row to see only its findings." },
      { id: "resources", title: "Resources", key: "resource", wide: true, bar: "findings", rowAct: RESOURCE_CLOSE,
        hint: "What the findings are about: an instance, a bucket, a database, a cluster. Several kinds of finding on one is a sign of a break-in. Click one to see only its findings." },
      { id: "actors", title: "Users, roles and database users", key: "actor", wide: true, bar: "findings",
        hint: "Whose access keys or passwords were used. sources: how many addresses they were used from. Click one to see only its findings.",
        empty: () => "No finding in this range names one." },
      { id: "types", title: "Finding types", key: "event", wide: true, bar: "findings", rowAct: TYPE_CLOSE, hint: "The first part is what it looks like (UnauthorizedAccess, CryptoCurrency, Recon), the second what it is about. AWS's documentation says of each what to do. Click one to see only those." },
      { id: "levels", title: "Severity", key: "level", bar: "findings", hint: "Critical and high: act now, it most likely is a break-in. Medium: look into it soon. Low: tried, and didn't get in. Click one to see only those." },
      { id: "services", title: "Resource types", key: "service", bar: "findings" },
      { id: "regions", title: "Regions", key: "region", bar: "findings", hint: "GuardDuty is turned on for each region on its own: one you use that isn't here may not have it." },
      { id: "requests", title: latestTitle("findings of medium severity and above", "findings"), key: "event", valueCol: "event", latest: true, blank: ["resource", "actor", "client_ip"],
        hint: "Each time a finding was written, newest first: GuardDuty writes one again when it sees it again (pick a severity to see low ones). Click a row to see only that type." },
      closedFindings,
    ],
    securityhub: [
      { id: "findings", title: "Findings", key: "event", valueCol: "event", wide: true, bar: "none", wrap: "title", hide: ["id"], blank: ["note", "resource", "client_ip"], rowAct: FINDING_CLOSE,
        hint: () => "What is still open, the most serious first, each once however often it was updated. kind: a threat (something happened), sensitive data (in a file), an exposure (several weak spots that together let someone in), a vulnerability, or posture (a check of how something is set up that failed)." + (isOwner() ? " Close… one you have dealt with, or that you accept, or all like it." : "") + " Click one to see only findings of its type.",
        empty: () => num(rowsOf(dashData.panels.totals.result)[0].closed) ? "Every finding in this range is closed." : "Security Hub has no finding in this range." },
      { id: "sensitive", title: "Files with sensitive data", key: "resource", wide: true, bar: "found", hide: ["id"], wrap: "data_types", rowAct: FINDING_CLOSE,
        hint: () => "S3 files Amazon Macie found personal data, card numbers or passwords in: which bucket, which file, what kinds and how many. public: anyone on the internet can read it. Macie looks only where you told it to, so a bucket that isn't here may not have been looked at. Click one to see only its bucket's findings.",
        empty: () => "No open finding of sensitive data in this range. Macie sends these to Security Hub only once its publication settings say so: the README has how." },
      { id: "vulns", title: "Known vulnerabilities", key: "event", wide: true, bar: "resources", blank: ["package", "exploit_known", "has_fix"], rowAct: TYPE_CLOSE,
        hint: "What Amazon Inspector found in servers, containers and functions: those with a known way to use them first. Fix available: updating the package is enough. Click one to see only its findings.",
        empty: () => "No open finding of a vulnerability in this range." },
      { id: "types", title: "What was found most", key: "event", wide: true, bar: "findings", wrap: "title", blank: ["title"], rowAct: TYPE_CLOSE,
        hint: "By type: a control (S3.8), a vulnerability (CVE-…) or what GuardDuty and Macie call it. Click one to see only those." },
      { id: "resources", title: "Resources", key: "resource", wide: true, bar: "findings", rowAct: RESOURCE_CLOSE,
        hint: "What the findings are about: a bucket, an instance, a function, the account. Click one to see only its findings." },
      { id: "clients", title: "Addresses in findings", key: "client_ip", wide: true, bar: "findings", blank: ["country_name", "network", "requests_here"],
        hint: "Who was at the other end of a threat: the attacker, or whom one of your own servers went to. Requests in these logs: how many the address made in the web logs loaded, in the same range. The button opens everything your logs say about it; click a row to see only its findings.",
        empty: () => "No open finding in this range names an address." },
      { id: "kinds", title: "Kinds of finding", key: "kind", bar: "findings", hint: "Click one to see only those." },
      { id: "products", title: "Found by", key: "product", bar: "findings", hint: "Security Hub's own checks, and the tools that send it what they find. serious: high or critical. Click one to see only its findings." },
      { id: "levels", title: "Severity", key: "level", bar: "findings", hint: "Click one to see only those." },
      { id: "services", title: "Resource types", key: "service", bar: "findings" },
      { id: "regions", title: "Regions", key: "region", bar: "findings", hint: "Security Hub is turned on for each region on its own, unless it brings them together in one: one you use that isn't here may not have it." },
      { id: "requests", title: latestTitle("open findings of medium severity and above", "findings"), key: "event", valueCol: "event", latest: true, blank: ["resource", "client_ip"],
        hint: "Each time a finding was written, newest first: checks are done again every 12 to 24 hours (pick a severity to see low ones). Click a row to see only that type." },
      closedFindings,
    ],
    cloudwatch: [
      { id: "errors", title: "Errors and warnings", key: "pattern", wide: true, bar: "events", wrap: "pattern",
        hint: "What events say, with # for numbers and IDs, so the same message is one row. Before: how many there were in the period compared with, so 0 is new. Click one to see only its events.",
        empty: () => "No errors or warnings in this range." },
      { id: "guessing", title: "Login attacks", key: "client_ip", valueCol: "client_ip", static: true, wide: true, bar: "failed", users: usersOf("username", "got_in_as"), bad: (c, v) => c === "got_in" && num(v) > 0, blank: ["username", "users", "got_in_as"],
        hint: "Many failed logins in the application's log: 10 or more within an hour from one address, or for one user from 5 addresses or more (or none that the log gives), and more than worked there. Got in: how many users someone got in as after that, the top of the list: at an address where logins had failed before, and where that user hadn't been in already. Look at those first: change the password and end the sessions. Client is where they got in, or else where the most logins failed. People who mistype are in here too if they do it 10 times. Times are UTC.",
        empty: () => "Nobody failed to log in 10 times or more in an hour, more often than they got in." },
      { id: "travel", title: "Users in two distant places", key: "client_ip", valueCol: "client_ip", static: true, wide: true, bar: "times", users: usersOf("username"), blank: ["network"],
        hint: () => geoHint("Users who were in from two countries in less time than a plane takes: a password someone else has too, or a VPN. Km apart is the least there is between large cities of the two, and neighbours never count. Country is the unusual one, Usual where most of what they did was. Put a VPN's addresses on the allowlist and they don't count. Times are UTC"),
        empty: () => "No user was in two places too far apart for the time between." },
      { id: "new_logins", title: "Users in from a new place", key: "client_ip", valueCol: "client_ip", static: true, wide: true, bar: "times", users: usersOf("username"), blank: ["country", "network", "client_ip", "browser", "usual", "usual_browser"],
        hint: () => geoHint("Users who were in from a country, or with a browser, that none of their earlier days in the logs had. A stolen password shows itself this way, and so do a trip, a VPN and a new phone: both new at once, the top of the list, is the one to ask about first. Usual and Usual browser: what most of their days had. " +
          "For a country someone is known after 2 days, for a browser after 5, and who already had 5 isn't told of for another. A browser's new version is no new browser. Put a VPN's addresses on the allowlist and they don't count. Times are UTC" +
          (info && info.geoip ? "" : ". Countries take GeoIP data, so these are only browsers: run local-athena geoip download, then start again")) + ".",
        empty: () => (info && info.geoip ? "Everyone was in from countries and with browsers they had used before." : "Everyone was in with browsers they had used before. Countries take GeoIP data: run local-athena geoip download, then start again.") },
      { id: "many_records", title: "Users opening far more records than usual", key: "username", valueCol: "username", static: true, wide: true, bar: "records", users: usersOf("username"),
        hint: "Users who opened 30 different records of one kind or more in a day, 3 times as many as on a usual day of theirs and half as many again as on their busiest. Usual and Most before are of their own 30 days before. Someone counts once they opened records on 5 earlier days. " +
          "It takes what users did from the application's log and the records from the request logs, and counts only requests that are surely theirs: people who share an address and the same browser are left out. The button opens their page, which lists the records. New work explains many of these, so ask before you judge. Times are UTC.",
        empty: () => "Nobody opened far more records than on their own earlier days." },
      { id: "functions", title: "Lambda functions", key: "function", wide: true, bar: "invocations",
        hint: "Those with the most timeouts and crashes first. Average (ms): how long invocations took. GB-seconds: what Lambda bills by. Peak memory near 100% means the function needs more. Click one to see only its events.",
        empty: () => "No Lambda function's logs in this range." },
      { id: "slowest", title: "Slowest invocations", key: "request", wide: true, bar: "duration_ms",
        hint: "The Lambda invocations that took longest. Click one to see everything it logged, or Trace to see the request it was for.", rowAct: LOG_TRACE,
        empty: () => "No Lambda invocation in this range." },
      { id: "log_groups", title: "Log groups", key: "group", bar: "events", hint: "The most errors first. Click one to see only its events." },
      { id: "levels", title: "Levels", key: "level", bar: "events", hint: "- is an event that names no level, such as Lambda's own" },
      { id: "streams", title: "Log streams", key: "stream", wide: true, bar: "events", hint: "One container, or one copy of a function: errors in only one point at it, not at the code" },
      { id: "requests", title: () => ["action", "level", "pattern", "request"].some((k) => dash.filter[k]) || allOther(dashData) ? "Latest events" : "Latest errors and warnings", static: true, latest: true, wrap: "message", rowAct: LOG_TRACE, blank: ["client_ip"],
        hint: "Newest first, with the range and filters above (pick a level or a message to see others; where nothing went wrong, all events are here). Trace finds the request a line is about: by an ID in it, or as the nearest one of the address it names. Long messages are cut: open it in SQL for all of one." },
    ],
  };

  function boardPoints() {
    const spec = BOARD_SERIES[dashData.kind];
    const point = (r) => {
      const p = {};
      for (const [k, v] of Object.entries(r)) if (k !== "bucket") p[k] = num(v);
      if (dashData.kind === "waf") {
        p.rBlocked = rate(p.blocked, p.requests);
        p.rCounted = rate(p.counted, p.requests);
      }
      if (dashData.kind === "resolver") {
        p.rNx = rate(p.nxdomain, p.queries);
        p.rServ = rate(p.servfail, p.queries);
      }
      if (dashData.kind === "cloudtrail") {
        p.rDenied = rate(p.denied, p.calls);
        p.rFailed = rate(p.failed, p.calls);
      }
      if (dashData.kind === "guardduty" || dashData.kind === "securityhub") p.serious = p.high + p.critical;
      if (dashData.kind === "cloudwatch") {
        p.rErrors = rate(p.errors, p.events);
        p.rWarnings = rate(p.warnings, p.events);
      }
      p.total = spec.stack.reduce((a, x) => a + (p[x.key] || 0), 0); // the stack's height

      return p;
    };
    const side = sideRows(point);
    return rowsOf(dashData.panels.series.result).map((r) => {
      const t = parseTs(r.bucket);
      return { ...point(r), t, side: side.get(t.getTime()) || null };
    });
  }

  function renderBoard() {
    const d = dashData;
    renderDashControls();
    const from = parseTs(d.from), to = parseTs(d.to);
    $("dash-status").textContent = `${fmtSpan((to - from) / 1000)} · ${fmtBucket(d.bucket_seconds)} buckets · ${fmtMs(d.elapsed_ms)}` +
      (d.compare_note ? " · " + d.compare_note : "");
    renderSlos();
    renderBoardKpis(rowsOf(d.panels.totals.result)[0], (to - from) / 1000);
    renderBoardCharts();
    renderPanels(BOARD_PANELS[d.kind]);
    renderEvents();
  }

  function renderBoardCharts() {
    const d = dashData, spec = BOARD_SERIES[d.kind];
    const pts = boardPoints();
    charts.length = 0;
    const bucketMs = d.bucket_seconds * 1000;
    const t0 = pts.length ? pts[0].t.getTime() : 0;
    const marks = currentMarks().map((m) => ({ ...m, pos: (m.time.getTime() - t0) / bucketMs })).filter((m) => m.pos >= 0 && m.pos < pts.length);
    const spans = btSpans(t0, bucketMs).filter((s) => s.b > 0 && s.a < pts.length);
    $("board-a-title").textContent = spec.stackTitle;
    $("board-a-sub").textContent = spec.stackSub;
    $("board-b-title").textContent = spec.lineTitle;
    // Side by side: the total, and each line, dashed.
    const overA = sideLine(pts, "total", "c-side"), overB = spec.line.flatMap((x) => sideLine(pts, x.key, x.cls));
    charts.push(drawChart($("chart-board-a"), pts, spec.stack, { stacked: true, fmt: fmtCompact, marks, markLabels: true, spans, overlay: overA }));
    charts.push(drawChart($("chart-board-b"), pts, spec.line, { fmt: spec.lineFmt, marks, spans, overlay: overB }));
    for (const [id, series, over, what] of [["board-a", spec.stack, overA, spec.stackTitle.toLowerCase()], ["board-b", spec.line, overB, spec.line.map((x) => x.label).join(", ")]]) {
      const lg = document.querySelector(`.legend[data-for="${id}"]`);
      lg.replaceChildren(...series.map((x) => el("span", { class: "lg" }, el("i", { class: x.cls }), x.label)));
      if (over.length) lg.append(sideLegend(what, over.length === 1 ? over[0].cls : ""));
      if (id === "board-b" && spans.length) lg.append(firedLegend());
    }
    const worst = spec.worst;
    let peak = -1;
    pts.forEach((p, i) => { if (p[worst] > 0 && (peak < 0 || p[worst] > pts[peak][worst])) peak = i; });
    $("board-peak").textContent = peak < 0 ? spec.none : `${spec.most}: ${fmtInt(pts[peak][worst])} at ${fmtWhen(pts[peak].t, true)}`;
    charts.pts = pts;
    charts.bucketMs = bucketMs;
  }

  function renderBoardKpis(t, seconds) {
    const share = (n, of) => fmtPct(rate(n, of));
    const many = (n, one, more) => `${fmtInt(n)} ${n === 1 ? one : more}`;
    if (dashData.kind === "waf") {
      const req = num(t.requests), prev = num(t.prev_requests);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const rb = rate(num(t.blocked), req), pb = rate(num(t.prev_blocked), prev);
      tile("Requests", fmtCompact(req), `${(req / seconds).toFixed(req / seconds < 10 ? 2 : 0)} per second`, delta(req, prev, "rel", 0));
      tile("Blocked", fmtPct(rb), `${fmtInt(num(t.blocked))} requests · ${fmtInt(num(t.blocking_rules))} rules`, delta(rb, pb, "pts", 0));
      tile("Blocked clients", fmtCompact(num(t.blocked_clients)), `of ${fmtInt(num(t.clients))} clients`, delta(num(t.blocked_clients), num(t.prev_blocked_clients), "rel", 0));
      tile("CAPTCHA or challenge", fmtCompact(num(t.challenged)), `${share(num(t.challenged), req)} of requests`, delta(num(t.challenged), num(t.prev_challenged), "rel", 0));
      tile("COUNT-rule matches", fmtCompact(num(t.counted)), "let through: a rule in COUNT would block them", delta(num(t.counted), num(t.prev_counted), "rel", 0));
      return;
    }
    if (dashData.kind === "tgw") {
      const flows = num(t.flows), prev = num(t.prev_flows), lost = num(t.lost);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const rl = rate(lost, flows), pl = rate(num(t.prev_lost), prev);
      const why = [["no_route", "no route"], ["blackhole", "blackhole"], ["mtu", "MTU"]].filter(([k]) => num(t[k])).map(([k, name]) => `${fmtCompact(num(t[k]))} ${name}`);
      tile("Flows", fmtCompact(flows), `${many(num(t.sources), "source", "sources")} · ${many(num(t.attachments), "attachment", "attachments")}`, delta(flows, prev, "rel", 0));
      if (flows && !num(t.counted)) tile("Lost packets", "–", "this flow log doesn't count them", el("span", { class: "delta" }));
      else {
        tile("Flows that lost packets", fmtPct(rl), many(lost, "flow", "flows"), delta(rl, pl, "pts", 1), rl >= 1 ? "alert" : "");
        tile("Packets lost", fmtCompact(num(t.packets_lost)), why.join(" · ") || "none", delta(num(t.packets_lost), num(t.prev_packets_lost), "rel", 1));
        tile("Destinations not reached", fmtCompact(num(t.lost_dests)), `from ${many(num(t.lost_sources), "source", "sources")}`, delta(num(t.lost_dests), num(t.prev_lost_dests), "rel", 1));
      }
      tile("Traffic in", fmtBytes(num(t.bytes_in)), "from what is attached", delta(num(t.bytes_in), num(t.prev_bytes_in), "rel", 0));
      tile("Traffic out", fmtBytes(num(t.bytes_out)), "on to what is attached", delta(num(t.bytes_out), num(t.prev_bytes_out), "rel", 0));
      return;
    }
    if (dashData.kind === "netfw") {
      const ev = num(t.events), prev = num(t.prev_events);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      tile("Events", fmtCompact(ev), `${many(num(t.flows), "flow", "flows")} · ${many(num(t.sources), "source", "sources")}`, delta(ev, prev, "rel", 0));
      tile("Alerts", fmtCompact(num(t.alerts)), many(num(t.signatures), "rule", "rules"), delta(num(t.alerts), num(t.prev_alerts), "rel", 0));
      tile("Blocked", fmtCompact(num(t.blocked)), `${share(num(t.blocked), num(t.alerts))} of alerts`, delta(num(t.blocked), num(t.prev_blocked), "rel", 0));
      tile("Sources raising alerts", fmtCompact(num(t.alert_sources)), `of ${many(num(t.sources), "source", "sources")}`, delta(num(t.alert_sources), num(t.prev_alert_sources), "rel", 0));
      tile("Traffic", fmtBytes(t.bytes), "in the flow logs", delta(num(t.bytes), num(t.prev_bytes), "rel", 0));
      return;
    }
    if (dashData.kind === "nlb") {
      const c = num(t.connections), prev = num(t.prev_connections);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const rf = rate(num(t.failed), c), pf = rate(num(t.prev_failed), prev);
      tile("Connections", fmtCompact(c), `${(c / seconds).toFixed(c / seconds < 10 ? 2 : 0)} per second · ${many(num(t.clients), "client", "clients")}`, delta(c, prev, "rel", 0));
      tile("Handshakes failed", fmtPct(rf), `${many(num(t.failed), "connection", "connections")} · ${many(num(t.failed_clients), "client", "clients")}`, delta(rf, pf, "pts", 1), rf >= 5 ? "alert" : "");
      tile("TLS handshake", t.p95_handshake_ms == null ? "–" : `${fmtInt(Math.round(num(t.p95_handshake_ms)))} ms`,
        t.p50_handshake_ms == null ? "p95" : `p95 · median ${fmtInt(Math.round(num(t.p50_handshake_ms)))} ms`, delta(num(t.p95_handshake_ms), num(t.prev_p95_handshake_ms), "rel", 1));
      tile("TLS alerts", fmtCompact(num(t.alerts)), "after the handshake", delta(num(t.alerts), num(t.prev_alerts), "rel", 0));
      tile("Old TLS", fmtCompact(num(t.old_tls)), `${share(num(t.old_tls), c)} on TLS 1.0 or 1.1`, delta(num(t.old_tls), num(t.prev_old_tls), "rel", 0));
      tile("Traffic", fmtBytes(num(t.bytes_in) + num(t.bytes_out)), `${fmtBytes(t.bytes_in)} in · ${fmtBytes(t.bytes_out)} out`,
        delta(num(t.bytes_in) + num(t.bytes_out), num(t.prev_bytes), "rel", 0));
      return;
    }
    if (dashData.kind === "alb-conn") {
      const c = num(t.connections), prev = num(t.prev_connections);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const rf = rate(num(t.failed), c), pf = rate(num(t.prev_failed), prev);
      const expired = num(t.expired_certs), soon = num(t.expiring_certs);
      tile("Connections", fmtCompact(c), `${(c / seconds).toFixed(c / seconds < 10 ? 2 : 0)} per second · ${many(num(t.clients), "client", "clients")}`, delta(c, prev, "rel", 0));
      tile("Failed", fmtPct(rf), `${many(num(t.failed), "connection", "connections")} · ${many(num(t.failed_clients), "client", "clients")}`, delta(rf, pf, "pts", 1), rf >= 5 ? "alert" : "");
      tile("TLS handshake", t.p95_handshake_ms == null ? "–" : `${fmtInt(Math.round(num(t.p95_handshake_ms)))} ms`,
        t.p50_handshake_ms == null ? "p95" : `p95 · median ${fmtInt(Math.round(num(t.p50_handshake_ms)))} ms`, delta(num(t.p95_handshake_ms), num(t.prev_p95_handshake_ms), "rel", 1));
      tile("Old TLS", fmtCompact(num(t.old_tls)), `on TLS 1.0 or 1.1 · ${many(num(t.old_tls_clients), "client", "clients")}`, delta(num(t.old_tls), num(t.prev_old_tls), "rel", 0));
      tile("Not encrypted", fmtCompact(num(t.plain)), `${share(num(t.plain), c)} of connections`, el("span", { class: "delta" }));
      tile("Client certificates", fmtCompact(num(t.certs)), !num(t.certs) ? "none got in" : [expired ? `${fmtInt(expired)} expired` : "", soon ? `${fmtInt(soon)} within 30 days of it` : ""].filter(Boolean).join(" · ") || "none expire within 30 days",
        el("span", { class: "delta" }), expired || soon ? "alert" : "");
      return;
    }
    if (dashData.kind === "alb-health") {
      const c = num(t.checks), prev = num(t.prev_checks);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const rf = rate(num(t.failed), c), pf = rate(num(t.prev_failed), prev);
      const now = num(t.failing_now), targets = num(t.targets);
      const ms = (v) => v == null ? "–" : `${+num(v).toFixed(num(v) < 10 ? 1 : 0)} ms`;
      tile("Failing now", fmtInt(now), now ? `${now === 1 ? "target fails" : "targets fail"} checks at the end of the range` : "every target's last checks passed", el("span", { class: "delta" }), now ? "alert" : "");
      tile("Targets that failed", fmtInt(num(t.failed_targets)), `of ${many(targets, "target", "targets")} in ${many(num(t.target_groups), "target group", "target groups")}`, delta(num(t.failed_targets), num(t.prev_failed_targets), "rel", 1));
      tile("Failed checks", fmtPct(rf), many(num(t.failed), "check", "checks"), delta(rf, pf, "pts", 1), rf >= 5 ? "alert" : "");
      tile("Checks", fmtCompact(c), `from ${many(num(t.nodes), "load balancer node", "load balancer nodes")}`, delta(c, prev, "rel", 0));
      tile("Check time", ms(t.p95_ms), `p95 of those that passed · median ${ms(t.p50_ms)}`, delta(num(t.p95_ms), num(t.prev_p95_ms), "rel", 1));
      return;
    }
    if (dashData.kind === "resolver") {
      const q = num(t.queries), prev = num(t.prev_queries);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const rn = rate(num(t.nxdomain), q), pn = rate(num(t.prev_nxdomain), prev);
      const rs = rate(num(t.servfail), q), ps = rate(num(t.prev_servfail), prev);
      tile("Lookups", fmtCompact(q), `${(q / seconds).toFixed(q / seconds < 10 ? 2 : 0)} per second · ${many(num(t.clients), "client", "clients")}`, delta(q, prev, "rel", 0));
      tile("NXDOMAIN", fmtPct(rn), `${many(num(t.nxdomain), "lookup", "lookups")} · ${many(num(t.nxdomain_clients), "client", "clients")}`, delta(rn, pn, "pts", 0), rn >= 20 ? "alert" : "");
      tile("SERVFAIL", fmtPct(rs), `${many(num(t.servfail), "lookup", "lookups")} · ${many(num(t.other_failed), "other failure", "other failures")}`, delta(rs, ps, "pts", 0), rs >= 5 ? "alert" : "");
      tile("Names", fmtCompact(num(t.domains)), "looked up", delta(num(t.domains), num(t.prev_domains), "rel", 0));
      tile("DNS Firewall", fmtCompact(num(t.blocked)), `blocked · ${fmtInt(num(t.alerted))} flagged`, delta(num(t.blocked), num(t.prev_blocked), "rel", 0));
      return;
    }
    if (dashData.kind === "cloudtrail") {
      const c = num(t.calls), prev = num(t.prev_calls);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const rd = rate(num(t.denied), c), pd = rate(num(t.prev_denied), prev);
      const signins = [num(t.failed_signins) ? `${fmtInt(num(t.failed_signins))} failed` : "", num(t.nomfa_signins) ? `${fmtInt(num(t.nomfa_signins))} without MFA` : ""].filter(Boolean);
      tile("Calls", fmtCompact(c), `${many(num(t.actors), "caller", "callers")} · ${many(num(t.services), "service", "services")}`, delta(c, prev, "rel", 0));
      tile("Changes", fmtCompact(num(t.changes)), `by ${many(num(t.changers), "caller", "callers")}`, delta(num(t.changes), num(t.prev_changes), "rel", 0));
      tile("Denied", fmtPct(rd), `${many(num(t.denied), "call", "calls")} · ${many(num(t.denied_actors), "caller", "callers")}`, delta(rd, pd, "pts", 1), rd >= 10 ? "alert" : "");
      tile("Other failures", fmtCompact(num(t.failed)), `${share(num(t.failed), c)} of calls`, delta(num(t.failed), num(t.prev_failed), "rel", 1));
      tile("Root user", fmtCompact(num(t.root)), num(t.root) ? "calls: use a role instead" : "not used", delta(num(t.root), num(t.prev_root), "rel", 1), num(t.root) ? "alert" : "");
      tile("Console sign-ins", fmtCompact(num(t.signins)), signins.length ? signins.join(" · ") : "none failed", delta(num(t.signins), num(t.prev_signins), "rel", 0), num(t.nomfa_signins) ? "alert" : "");
      return;
    }
    if (dashData.kind === "guardduty") {
      const f = num(t.findings), prev = num(t.prev_findings);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const serious = num(t.high) + num(t.critical), crit = num(t.critical);
      tile("Findings", fmtInt(f), `${fmtInt(num(t.new_findings))} new · ${many(num(t.types), "type", "types")}`, delta(f, prev, "rel", 1));
      tile("High or critical", fmtInt(serious), serious ? `${crit ? `${fmtInt(crit)} critical · ` : ""}on ${many(num(t.serious_resources), "resource", "resources")}` : "none", delta(serious, num(t.prev_serious), "rel", 1), serious ? "alert" : "");
      tile("Medium", fmtInt(num(t.medium)), "look into them soon", delta(num(t.medium), num(t.prev_medium), "rel", 1));
      tile("Low", fmtInt(num(t.low)), "tried, and didn't get in", delta(num(t.low), num(t.prev_low), "rel", 0));
      tile("Resources", fmtInt(num(t.resources)), "named in findings", delta(num(t.resources), num(t.prev_resources), "rel", 1));
      if (num(t.samples)) tile("Samples", fmtInt(num(t.samples)), "made to try GuardDuty out: not real", el("span", { class: "delta" }));
      if (num(t.closed)) tile("Closed", fmtInt(num(t.closed)), "dealt with: not in the others", el("span", { class: "delta" }));
      return;
    }
    if (dashData.kind === "securityhub") {
      const f = num(t.findings), prev = num(t.prev_findings);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const serious = num(t.high) + num(t.critical), crit = num(t.critical), files = num(t.sensitive_objects), open = num(t.public_objects), exploit = num(t.exploitable);
      tile("Open findings", fmtInt(f), `${fmtInt(num(t.new_findings))} new · on ${many(num(t.resources), "resource", "resources")}`, delta(f, prev, "rel", 1));
      tile("High or critical", fmtInt(serious), serious ? `${crit ? `${fmtInt(crit)} critical · ` : ""}on ${many(num(t.serious_resources), "resource", "resources")}` : "none", delta(serious, num(t.prev_serious), "rel", 1), serious ? "alert" : "");
      tile("Files with sensitive data", fmtInt(files), open ? `${fmtInt(open)} readable by anyone` : files ? "none readable by anyone" : "none found", delta(files, num(t.prev_sensitive_objects), "rel", 1), files ? "alert" : "");
      tile("Threats", fmtInt(num(t.threats)), num(t.exposures) ? `and ${many(num(t.exposures), "exposure", "exposures")}` : "something that happened", delta(num(t.threats), num(t.prev_threats), "rel", 1));
      tile("Vulnerabilities", fmtInt(num(t.vulnerabilities)), exploit ? `${fmtInt(exploit)} with a known way to use ${exploit === 1 ? "it" : "them"}` : "none with a known way to use it", delta(num(t.vulnerabilities), num(t.prev_vulnerabilities), "rel", 1));
      tile("Failed checks", fmtInt(num(t.failed_checks)), `of ${many(num(t.failed_controls), "control", "controls")}`, delta(num(t.failed_checks), num(t.prev_failed_checks), "rel", 1));
      if (num(t.samples)) tile("Samples", fmtInt(num(t.samples)), "made to try things with: not real", el("span", { class: "delta" }));
      if (num(t.closed)) tile("Closed", fmtInt(num(t.closed)), "dealt with, or passed: not in the others", el("span", { class: "delta" }));
      return;
    }
    if (dashData.kind === "cloudwatch") {
      const ev = num(t.events), prev = num(t.prev_events);
      const { delta, tile } = kpiKit($("dash-kpis"), prev);
      const re = rate(num(t.errors), ev), pe = rate(num(t.prev_errors), prev);
      tile("Events", fmtCompact(ev), `${many(num(t.log_groups), "log group", "log groups")}`, delta(ev, prev, "rel", 0));
      tile("Errors", fmtCompact(num(t.errors)), `${fmtPct(re)} of events · ${many(num(t.error_groups), "log group", "log groups")}`, delta(re, pe, "pts", 1), re >= 5 ? "alert" : "");
      tile("Warnings", fmtCompact(num(t.warnings)), `${share(num(t.warnings), ev)} of events`, delta(num(t.warnings), num(t.prev_warnings), "rel", 1));
      tile("Messages", fmtBytes(num(t.bytes)), "of text", delta(num(t.bytes), num(t.prev_bytes), "rel", 0));
      if (num(t.invocations)) {
        const bad = num(t.timeouts) + num(t.crashes);
        const ms = (v) => v == null ? "–" : fmtMs(num(v));
        tile("Lambda invocations", fmtCompact(num(t.invocations)), `${many(num(t.functions), "function", "functions")} · ${many(num(t.cold_starts), "cold start", "cold starts")}`, delta(num(t.invocations), num(t.prev_invocations), "rel", 0));
        tile("Lambda duration", ms(t.p95_ms), `p95 · median ${ms(t.p50_ms)}`, delta(num(t.p95_ms), num(t.prev_p95_ms), "rel", 1));
        tile("Timeouts and crashes", fmtCompact(bad), `${many(num(t.timeouts), "timeout", "timeouts")} · ${many(num(t.crashes), "crash", "crashes")}`, delta(bad, num(t.prev_lambda_failed), "rel", 1), bad ? "alert" : "");
      }
      return;
    }
    const flows = num(t.flows), prev = num(t.prev_flows);
    const { delta, tile } = kpiKit($("dash-kpis"), prev);
    const rr = rate(num(t.rejected), flows), pr = rate(num(t.prev_rejected), prev);
    tile("Flows", fmtCompact(flows), `${fmtInt(num(t.sources))} sources`, delta(flows, prev, "rel", 0));
    tile("Rejected", fmtPct(rr), `${fmtInt(num(t.rejected))} flows`, delta(rr, pr, "pts", 0), rr >= 10 ? "alert" : "");
    tile("Rejected sources", fmtCompact(num(t.rejected_sources)), `tried ${fmtInt(num(t.rejected_ports))} ports`, delta(num(t.rejected_sources), num(t.prev_rejected_sources), "rel", 0));
    tile("Traffic", fmtBytes(t.bytes), `${fmtBytes(t.rejected_bytes)} rejected`, delta(num(t.bytes), num(t.prev_bytes), "rel", 0));
    // Only a flow log that says where traffic goes next can tell.
    if (num(t.next_hops)) {
      const nat = num(t.nat_bytes), all = num(t.bytes) - num(t.rejected_bytes);
      tile("Sent to NAT gateways", fmtBytes(nat), all ? `${share(nat, all)} of accepted bytes` : "", delta(nat, num(t.prev_nat_bytes), "rel", 0));
    }
    // The same for one that says which Kubernetes pod a flow is of.
    if (num(t.pod_flows)) {
      const pods = num(t.pod_bytes), all = num(t.bytes) - num(t.rejected_bytes);
      tile("Pod traffic", fmtBytes(pods), `${many(num(t.pods), "pod", "pods")}${all ? ` · ${share(pods, all)} of accepted` : ""}`, delta(pods, num(t.prev_pod_bytes), "rel", 0));
    }
  }

  function boardTip(ev, p, end) {
    const spec = BOARD_SERIES[dashData.kind];
    const [label, key] = { waf: ["Requests", "requests"], vpc: ["Flows", "flows"], tgw: ["Flows", "flows"], netfw: ["Events", "events"], resolver: ["Lookups", "queries"], nlb: ["Connections", "connections"], "alb-conn": ["Connections", "connections"], "alb-health": ["Checks", "checks"],
      cloudtrail: ["Calls", "calls"], cloudwatch: ["Events", "events"], guardduty: ["Findings", "findings"], securityhub: ["Findings", "findings"] }[dashData.kind] || ["", ""];
    const total = [label, p[key] || 0];
    showTip(ev,
      el("div", { class: "th", text: `${fmtWhen(p.t)} – ${hhmm(end)} UTC` }),
      ...(btFiring(p.t, end) ? [el("div", { class: "bt-tip", text: "Would have fired: " + btShown.rule })] : []),
      tipRow("", total[0], fmtInt(total[1])),
      ...spec.stack.filter((x) => p[x.key]).map((x) => tipRow(x.cls, x.label, fmtInt(p[x.key]))),
      ...spec.line.map((x) => tipRow(x.cls, x.label, spec.lineFmt(p[x.key]))),
      ...(p.blocked_clients ? [tipRow("", "clients blocked", fmtInt(p.blocked_clients))] : []),
      ...(p.rejected_sources ? [tipRow("", "sources rejected", fmtInt(p.rejected_sources))] : []),
      ...(p.packets_lost ? [tipRow("", "packets lost", fmtInt(p.packets_lost))] : []),
      ...(p.alert_sources ? [tipRow("", "sources raising alerts", fmtInt(p.alert_sources))] : []),
      ...(p.nxdomain_clients ? [tipRow("", "clients getting NXDOMAIN", fmtInt(p.nxdomain_clients))] : []),
      ...(p.failed_clients ? [tipRow("", "clients whose handshakes failed", fmtInt(p.failed_clients))] : []),
      ...(p.denied_actors ? [tipRow("", "callers denied", fmtInt(p.denied_actors))] : []),
      ...(p.invocations ? [tipRow("", "Lambda invocations", fmtInt(p.invocations) + (p.p95_ms == null ? "" : `, p95 ${fmtMs(p.p95_ms)}`))] : []),
      ...sideTip(p, p.side ? [[label, fmtInt(p.side[key] || 0)], ...spec.stack.filter((x) => p.side[x.key]).map((x) => [x.label, fmtInt(p.side[x.key])]),
        ...spec.line.map((x) => [x.label, spec.lineFmt(p.side[x.key])])] : []),
      ...currentMarks().filter((m) => m.time >= p.t && m.time < end).slice(0, 5)
        .map((m) => el("div", { class: "ev" + markClass(m) }, el("time", { text: hhmm(m.time) }), el("span", { text: m.label }))));
  }

  // ----------------------------------------------------------------- team
  // Team mode (--team), for whoever runs local-athena: who the UI is shared
  // with, what each can do, their links and the access log. A link is shown
  // once, when it is made; the server keeps only a hash of it.
  const teamDlg = $("team-dlg");
  $("team-close").addEventListener("click", () => teamDlg.close());
  teamDlg.addEventListener("click", (e) => { if (e.target === teamDlg) teamDlg.close(); });
  teamDlg.addEventListener("close", () => { $("team-body").replaceChildren(); }); // the link, if one is on show
  $("team-btn").addEventListener("click", () => openTeam());
  const RIGHT_LABELS = { sql: "Run SQL", notes: "Add notes", queries: "Save queries", whois: "Look up addresses" };
  const RIGHT_TITLES = {
    sql: "Run their own SQL in the SQL view, and download it: read-only (one SELECT), under the same lockdown as yours",
    notes: "Add timeline notes to the charts, and change or delete their own",
    queries: "Save queries everyone sees, and change or delete their own",
    whois: "Look up who holds a client's address, which sends the address to its internet registry, and with an AbuseIPDB key what is reported of it, which sends it there",
  };
  const fmtDay = (t) => (t ? fmtLocal(t) : "");
  async function openTeam(made) {
    const body = $("team-body");
    if (!teamDlg.open) {
      body.replaceChildren(el("p", { class: "muted", text: "Loading…" }));
      teamDlg.showModal();
    }
    let t, lg;
    try {
      [t, lg] = await Promise.all([api("/api/team"), api("/api/team/log?n=100")]);
    } catch (e) {
      body.replaceChildren(el("p", { class: "team-error", role: "alert", text: e.message }));
      return;
    }
    const out = [];
    out.push(el("p", { class: "team-addr" }, "Teammates open ", el("code", { text: t.url }),
      t.sso ? " and sign in, or use the link you give them. It is HTTPS only;" : " with the link you give each of them. It is HTTPS only; the certificate (" + (t.self_signed ? "self-signed" : "yours") +
      ") has the SHA-256 fingerprint ", el("code", { text: t.fingerprint }),
      t.self_signed ? ". Their browser warns about it once: have them check it shows this fingerprint before they go on." : "."));
    if (t.sso) {
      out.push(el("p", { class: "team-addr" }, "Single sign-on with ", el("code", { text: t.sso.issuer }),
        ": someone given an email address signs in as it, instead of using a link (" + plural(t.sso.signed_in, "sign-in", "sign-ins") + " now). The redirect URI the provider has: ",
        el("code", { text: t.sso.redirect_url }), "."));
    }
    if (made) {
      const input = el("input", { type: "text", readonly: "", value: made.link, "aria-label": "Link for " + made.name, spellcheck: "false" });
      const copy = el("button", { type: "button", class: "btn small", text: "Copy" });
      copy.addEventListener("click", () => copyText(copy, made.link, "Copy this link:"));
      out.push(el("div", { class: "team-link", role: "status" },
        el("b", { text: `${made.name}'s link` }), " — shown this once. Send it to them privately: whoever has it is them.",
        el("div", { class: "row" }, input, copy)));
    }
    const change = async (body, then) => {
      try {
        const r = await api("/api/team", body);
        await openTeam(r.link ? { name: r.person.name, link: r.link } : null);
        if (then) then();
      } catch (e) {
        alert(e.message);
        openTeam();
      }
    };
    const table = el("table", { class: "team-table" },
      el("tr", {}, el("th", { text: "Name" }), el("th", { text: "Can" }), el("th", { text: "Added" }), el("th", { text: "Last seen" }), el("th", {})));
    // setEmail asks for p's address: they sign in as it, and their link
    // stops working; none gives them a link instead.
    const setEmail = (p) => {
      const v = prompt(p.email
        ? `${p.name} signs in as ${p.email}. Their new address (setting it again lets another account sign in as it), or leave it empty to give them a link instead:`
        : `The address ${p.name} signs in as with single sign-on. Their link stops working:`, p.email || "");
      if (v === null) return;
      if (!v.trim() && !p.email) return;
      change({ action: "email", name: p.name, email: v.trim() });
    };
    for (const p of t.people) {
      const can = el("td", { class: "can" });
      for (const r of t.rights) {
        const box = el("input", { type: "checkbox" });
        box.checked = p.can.includes(r);
        box.disabled = !p.active;
        box.addEventListener("change", () => {
          const next = t.rights.filter((x) => (x === r ? box.checked : p.can.includes(x)));
          change({ action: "rights", name: p.name, can: next });
        });
        can.append(el("label", { title: RIGHT_TITLES[r] }, box, " " + RIGHT_LABELS[r]));
      }
      const acts = el("td", { class: "acts" });
      if (p.active) {
        if (p.email) {
          acts.append(el("span", { class: "muted signs-in", text: "signs in as " + p.email, title: `${p.name} signs in with single sign-on, as ${p.email}; they have no link` }), " ");
          if (t.sso) acts.append(el("button", { type: "button", class: "btn ghost small", text: "Address…", title: `Change the address ${p.name} signs in as, or give them a link instead`, onclick: () => setEmail(p) }));
          else acts.append(el("button", { type: "button", class: "btn ghost small", text: "Give a link", title: "Single sign-on is off, so they can't sign in: give them a link instead",
            onclick: () => { if (confirm(`Give ${p.name} a link instead of signing in as ${p.email}?`)) change({ action: "email", name: p.name, email: "" }); } }));
        } else {
          acts.append(el("button", { type: "button", class: "btn ghost small", text: "New link", title: `Make ${p.name} a new link; the old one stops working`,
            onclick: () => { if (confirm(`Make ${p.name} a new link? Their old one stops working.`)) change({ action: "link", name: p.name }); } }));
          if (t.sso) acts.append(el("button", { type: "button", class: "btn ghost small", text: "Sign in instead…", title: `Have ${p.name} sign in with single sign-on instead of their link`, onclick: () => setEmail(p) }));
        }
        acts.append(el("button", { type: "button", class: "btn ghost small", text: "Revoke", title: `${p.name} can no longer reach the team address, from now on`,
          onclick: () => { if (confirm(`Revoke ${p.name}? ${p.email ? "Their sign-in ends" : "Their link stops working"} at once.`)) change({ action: "revoke", name: p.name }); } }));
      } else {
        acts.append(el("span", { class: "muted", text: "revoked " + fmtDay(p.revoked) }));
      }
      table.append(el("tr", { class: p.active ? "" : "revoked" }, el("td", { text: p.name }), can,
        el("td", { text: fmtDay(p.added) }), el("td", { text: p.last_seen ? fmtDay(p.last_seen) : "never" }), acts));
    }
    if (t.people.length) out.push(table);
    else out.push(el("p", { class: "muted", text: "No one is on the team yet." }));

    const name = el("input", { type: "text", maxlength: "40", placeholder: "Name, e.g. Ann Lee", "aria-label": "Name", autocomplete: "off", spellcheck: "false" });
    const boxes = t.rights.map((r) => {
      const b = el("input", { type: "checkbox", value: r });
      b.checked = true;
      return b;
    });
    // With single sign-on, someone can be added by address, to sign in.
    const email = el("input", { type: "email", maxlength: "254", placeholder: "Email, to sign in (optional)", title: "Leave it empty to make them a link instead", "aria-label": "Email address they sign in as", autocomplete: "off", spellcheck: "false" });
    const submit = el("button", { type: "submit", class: "btn small", text: "Add and make a link" });
    email.addEventListener("input", () => { submit.textContent = email.value.trim() ? "Add, to sign in" : "Add and make a link"; });
    const add = el("form", { class: "team-add" }, name, ...(t.sso ? [email] : []),
      ...boxes.map((b) => el("label", { title: RIGHT_TITLES[b.value] }, b, " " + RIGHT_LABELS[b.value])), submit);
    add.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!name.value.trim()) return name.focus();
      change({ action: "add", name: name.value.trim(), email: t.sso ? email.value.trim() : "", can: boxes.filter((b) => b.checked).map((b) => b.value) });
    });
    out.push(add, el("p", { class: "muted", text: "Everyone can see the dashboards, boards, traces and saved queries. " +
      "Reloading the logs, the Ask box and this list are yours alone. On the command line: local-athena team add|list|link|rights|email|revoke|log." }));

    out.push(el("div", { class: "pop-title", text: "Access log (newest first)" }));
    if (!lg.entries.length) out.push(el("p", { class: "muted", text: "No requests on the team address yet." }));
    else {
      const log = el("table", { class: "team-log" }, el("tr", {}, ...["Time", "Who", "From", "Request", "Status", "SQL or note"].map((h) => el("th", { text: h }))));
      for (const e of lg.entries) {
        const what = e.sql || e.note || "";
        log.append(el("tr", { class: e.status >= 400 ? "bad" : "" },
          el("td", { text: fmtDay(e.time) }), el("td", { text: e.who || NONE }), el("td", { text: e.ip }),
          el("td", { text: e.method + " " + e.path }), el("td", { text: String(e.status) }),
          el("td", { class: "sql", text: what.replace(/\s+/g, " "), title: what })));
      }
      out.push(el("div", { class: "team-log-wrap" }, log));
    }
    $("team-body").replaceChildren(...out);
  }

  // ------------------------------------------------------------ allowlist
  // Known-good clients (--allowlist): the suspicious clients panel, the
  // blocklist, the suspects alert and the digest leave out the requests it
  // covers, and the panel says how many. Show them brings them back,
  // marked. The person running local-athena can add a client from its row:
  // the server checks the address and writes the line; nothing here
  // decides what goes in the file.
  const allowDlg = $("allow-dlg");
  $("allow-close").addEventListener("click", () => allowDlg.close());
  allowDlg.addEventListener("click", (e) => { if (e.target === allowDlg) allowDlg.close(); }); // the backdrop
  const canAllow = () => !!(info && info.allowlist && info.allowlist.can_add);
  const plural = (n, one, many) => `${fmtInt(n)} ${n === 1 ? one : many}`;

  // allowNote is what the allowlist did to the suspicious clients panel.
  function allowNote() {
    const st = dashData && dashData.allowlist;
    if (!st) return null;
    const note = el("div", { class: "panel-note" });
    if (canAllow()) note.title = "The allowlist: " + info.allowlist.file;
    if (st.error) {
      note.classList.add("warn");
      note.setAttribute("role", "alert");
      note.textContent = "The allowlist isn't used until it is fixed, so nobody is left out: " + sentence(st.error);
      return note;
    }
    // The owner can see each entry's share, and take entries off.
    const tail = () => {
      if (st.expired) note.append(" ", plural(st.expired, "entry has", "entries have") + " run out.");
      if (canAllow() && (st.entries || st.expired)) {
        const b = el("button", { class: "btn ghost tiny", type: "button", text: "Review…", title: "What each entry covered, which match nothing any more, and taking entries off" });
        b.addEventListener("click", openAllowReview);
        note.append(" ", b);
      }
      return note;
    };
    const a = dashData.panels.allowlisted;
    const row = a && a.result && rowsOf(a.result)[0];
    const n = row ? num(row.requests) || 0 : 0, c = row ? num(row.clients) || 0 : 0;
    if (!st.show && !n) {
      if (!a && st.entries) return null; // still on its way
      note.textContent = st.entries ? `Nothing in this range matched the allowlist (${plural(st.entries, "entry", "entries")}).` :
        canAllow() ? "The allowlist is empty: Known good… on a row adds the client to it." : "The allowlist is empty.";
      note.classList.add("quiet");
      return tail();
    }
    const cb = el("input", { type: "checkbox" });
    cb.checked = st.show;
    cb.addEventListener("change", () => { showKnown = cb.checked; loadDashboard(true); });
    note.append(st.show ? (row ? `Known-good clients are shown, marked: ${plural(n, "request", "requests")} from ${plural(c, "client", "clients")} matched the allowlist.` : "Known-good clients are shown, marked.") :
      `The allowlist left out ${plural(n, "request", "requests")} from ${plural(c, "known-good client", "known-good clients")}.`,
    " ", el("label", { class: "allow-show" }, cb, " Show them"));
    return tail();
  }

  // markKnown tags a row whose client the allowlist covers some of.
  function markKnown(tr, res, r) {
    const i = res.columns.indexOf("allowlisted");
    if (i < 0 || !(num(r[i]) > 0)) return;
    tr.classList.add("known");
    const why = tr.querySelector("td.wrap") || tr.cells[0];
    why.prepend(el("span", { class: "known-tag", text: "known good", title: `${plural(num(r[i]), "request", "requests")} of this client matched the allowlist` }), " ");
  }

  // allowButton puts the row's client on the allowlist; none for a client
  // it covers every request of already.
  function allowButton(res, r) {
    const ip = r[res.columns.indexOf("client_ip")];
    const k = res.columns.indexOf("allowlisted"), q = res.columns.indexOf("requests");
    if (ip == null || ip === "" || isLabel(ip) || (k >= 0 && q >= 0 && num(r[k]) >= num(r[q]))) return null;
    const b = el("button", { class: "btn ghost tiny", text: "Known good…", title: `Add ${ip} to the allowlist, so the security views leave it out` });
    b.addEventListener("click", (e) => { e.stopPropagation(); openAllow(String(ip)); });
    return b;
  }

  // --------------------------------------------------------- hidden paths
  // Paths that may hold what nobody should see here, patient data say, are
  // written as {hidden} before anything is stored (--hide-paths). The
  // person running local-athena can hide more from a path's row: the server
  // suggests and checks the patterns, writes the line and reads the logs
  // again. Changing or removing one can show what it hid, so that says what
  // it does and asks first.
  const hideDlg = $("hide-dlg");
  let hidMore = false;
  $("hide-close").addEventListener("click", () => hideDlg.close());
  hideDlg.addEventListener("click", (e) => { if (e.target === hideDlg) hideDlg.close(); }); // the backdrop
  // The page still has the path in it: in results, in the other views.
  hideDlg.addEventListener("close", () => { if (hidMore) loadAgain(); });
  const canHide = () => !!(info && info.hide_paths && info.hide_paths.can_add);
  const canHideThis = (v) => canHide() && v != null && v !== "" && v !== "-" && v !== "/" && !String(v).includes("{hidden}");
  // With the addresses hidden (a line saying addresses), a client is a
  // label. What needs the address itself can't be used on it.
  const isLabel = (v) => /^ip-[0-9a-f]{12}$/.test(String(v));
  const NO_ADDRESSES = "Whois, AbuseIPDB, countries and networks, the crawler, cloud and known-bad lists, the blocklist and the allowlist's addresses need the real ones, so they can't be used on them.";
  // The columns with a request's path, by log.
  const REQUEST_PATHS = ["request_url", "path", "url", "uri", "key", "http_url"];
  function hideButton(path, cls = "btn ghost tiny") {
    const b = el("button", { class: cls, type: "button", text: "Hide…", title: "Hide paths like this one: they read as {hidden}, and their requests still count" });
    b.addEventListener("click", (e) => { e.stopPropagation(); openHide(path); });
    return b;
  }

  async function openHide(path) {
    const body = $("hide-body");
    body.replaceChildren(el("p", { class: "muted", role: "status", text: "Reading the patterns…" }));
    if (!hideDlg.open) hideDlg.showModal();
    let r;
    try {
      r = await api("/api/hidden-paths", { path });
    } catch (e) {
      body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    const pat = el("input", { type: "text", maxlength: "1000", spellcheck: "false", autocomplete: "off", placeholder: "/patients/*", "aria-label": "What to hide" });
    if (r.suggest.length) pat.value = r.suggest[0].pattern;
    const seen = el("div", { class: "hide-preview", role: "status" });
    let looking = null, soon = 0;
    // look counts what the pattern would hide, in the logs as they are.
    const look = async (wait) => {
      clearTimeout(soon);
      if (looking) looking.abort();
      looking = null;
      const line = pat.value.trim();
      if (!line) { seen.replaceChildren(); return; }
      if (wait) { soon = setTimeout(look, 700); return; }
      const ctrl = looking = new AbortController();
      seen.replaceChildren(el("p", { class: "muted", text: "Looking for it in the logs…" }));
      try {
        const p = await api("/api/hidden-paths/preview", { pattern: line }, ctrl.signal);
        if (ctrl === looking) seen.replaceChildren(...hidePreview(p));
      } catch (e) {
        if (ctrl === looking) seen.replaceChildren(el("p", { class: "panel-error", text: sentence(e.message) }));
      }
    };
    const stopLooking = () => { clearTimeout(soon); if (looking) looking.abort(); looking = null; };
    hideDlg.addEventListener("close", stopLooking, { once: true });
    const picks = r.suggest.map((x, i) => {
      const radio = el("input", { type: "radio", name: "hide-pick" });
      radio.checked = i === 0;
      radio.addEventListener("change", () => { pat.value = x.pattern; look(); });
      return el("label", {}, radio, el("span", {}, el("code", { text: x.pattern }), el("span", { class: "muted" }, " reads as ", el("code", { text: x.shown }))));
    });
    pat.addEventListener("input", () => { for (const l of picks) l.firstChild.checked = l.querySelector("code").textContent === pat.value.trim(); look(true); });
    const add = el("button", { class: "btn", type: "submit", text: "Hide" });
    const preview = el("button", { class: "btn ghost", type: "button", text: "Preview", title: "What this would hide in the logs here. Nothing is hidden yet", onclick: () => look() });
    const done = el("button", { class: "btn ghost", type: "button", text: path ? "Cancel" : "Close", onclick: () => hideDlg.close() });
    const status = el("p", { class: "muted", role: "status" });
    const form = el("form", { class: "allow-form" }, pat, el("div", { class: "row" }, add, preview, done));
    // hide adds the lines, and shows the page what is left.
    const hide = async (lines) => {
      stopLooking();
      add.disabled = pat.disabled = preview.disabled = done.disabled = true;
      find.busy(true);
      status.className = "muted";
      status.textContent = "Hiding it, and reading the logs again…";
      status.scrollIntoView({ block: "nearest" });
      try {
        const a = await api("/api/hidden-paths/add", { patterns: lines });
        if (a.added) {
          hidMore = true;
          forgetHidden();
        }
        seen.replaceChildren(); // it has what was hidden just now
        kinds.remove();
        find.box.remove();
        preview.remove();
        status.textContent = a.added ? `Hidden from now on${lines.length > 1 ? `, with ${plural(a.lines, "new pattern", "new patterns")}` : ""}. The logs were read again: ${plural(a.stats.rows, "row", "rows")} in ${fmtMs(a.stats.load_seconds * 1000)}. Close loads the page anew, without what it still shows.` :
          `${lines.length > 1 ? "Those patterns are" : "That pattern is"} in ${a.file} already.`;
        if (a.stats.hide_problem) form.after(el("div", { class: "dlg-warn hide-after", role: "alert", text: sentence(a.stats.hide_problem) }));
        add.remove();
        done.textContent = "Close";
        done.disabled = false;
        done.focus();
        if (hidMore && !hideDlg.open) { // closed meanwhile
          loadAgain();
          return;
        }
        // The list with the new one; without it, the message says enough.
        relist().catch(() => {});
      } catch (err) {
        status.className = "panel-error";
        status.textContent = sentence(err.message);
        add.disabled = pat.disabled = preview.disabled = done.disabled = false;
        find.busy(false);
      }
    };
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!pat.value.trim()) { pat.focus(); return; }
      hide([pat.value]);
    });
    const find = hideFinder(hide, (line) => {
      pat.value = line;
      for (const l of picks) l.firstChild.checked = false;
      pat.scrollIntoView({ block: "nearest" });
      look();
    });
    const kinds = el("details", { class: "hide-kinds" }, el("summary", { text: "What else can be hidden" }), el("ul", {}, ...HIDE_KINDS.map(([line, what]) => el("li", {},
      el("button", { class: "btn ghost tiny", type: "button", text: line, title: "Put this in the box, to change",
        onclick: () => { pat.value = line; for (const l of picks) l.firstChild.checked = false; pat.focus(); look(); } }), el("span", { class: "muted", text: what })))));
    kinds.open = !path;
    const listOf = (r) => !r.rules.length ? [el("p", { class: "muted", text: r.strict ? "No patterns of its own: strict hides every path your routes don't name." : "Nothing is hidden yet." })] : [
      el("div", { class: "hide-rules" }, el("table", { class: "mini allow-review" },
        el("thead", {}, el("tr", {}, el("th", { class: "n", text: "Line" }), el("th", { text: "Hides" }), el("th", { text: "Reads as" }), el("th", { "aria-label": "Change or remove it" }))),
        el("tbody", {}, ...r.rules.map((x) => {
          const row = el("tr", {}, el("td", { class: "n", text: String(x.line) }), el("td", {}, el("code", { text: x.pattern })), el("td", {}, el("code", { text: x.shown })),
            el("td", { class: "hide-edit" }, el("button", { class: "btn ghost tiny", type: "button", text: "Edit", "aria-label": `Edit ${x.pattern}`, onclick: () => change(x, row) }),
              el("button", { class: "btn ghost tiny", type: "button", text: "Remove…", "aria-label": `Remove ${x.pattern}`, onclick: () => askFirst(x, "", row) })));
          return row;
        })))),
      ...(r.strict ? [el("p", { class: "muted", text: "And strict: every path your routes (--routes) don't name is hidden too. That is changed in the file." })] : [])];
    const list = el("div", {}, ...listOf(r));
    const relist = async () => { r = await api("/api/hidden-paths", {}); list.replaceChildren(...listOf(r)); };
    // edit changes (to) or removes the pattern on a line, once confirmed in
    // ask, a box under the table.
    const edit = async (x, to, ask) => {
      stopLooking();
      for (const b of body.querySelectorAll("button, input")) b.disabled = true;
      find.busy(true);
      const said = (cls, text) => { ask.className = cls; ask.replaceChildren(text); };
      said("muted", "Reading the logs again…");
      try {
        const a = await api("/api/hidden-paths/" + (to ? "change" : "remove"), to ? { line: x.line, was: x.pattern, pattern: to } : { line: x.line, was: x.pattern });
        hidMore = true;
        forgetHidden();
        if (!hideDlg.open) { // closed meanwhile
          loadAgain();
          return;
        }
        for (const gone of [...body.querySelectorAll(".hide-picks, .hide-find, .hide-kinds, .hide-preview, .hide-after")]) gone.remove();
        form.replaceChildren(el("div", { class: "row" }, done));
        status.replaceChildren(to ? "Changed. " : "Removed. ", a.active ? "" : "Nothing is hidden any more. ",
          `The logs were read again: ${plural(a.stats.rows, "row", "rows")} in ${fmtMs(a.stats.load_seconds * 1000)}. Close loads the page anew.`);
        if (a.stats.masked_files) form.after(el("div", { class: "dlg-warn hide-after", role: "alert", text: `${plural(a.stats.masked_files, "file", "files")} had been deleted once read, so what was hidden in their rows stays hidden. Starting local-athena with --rebuild downloads them again.` }));
        if (a.stats.hide_problem) form.after(el("div", { class: "dlg-warn hide-after", role: "alert", text: sentence(a.stats.hide_problem) }));
        await relist().catch(() => list.replaceChildren());
        for (const b of list.querySelectorAll("button")) b.disabled = false;
        done.textContent = "Close";
        done.disabled = false;
        done.focus();
        status.scrollIntoView({ block: "nearest" });
      } catch (err) {
        const text = sentence(err.message);
        for (const b of body.querySelectorAll("button, input")) b.disabled = false;
        find.busy(false);
        if (err.kind === "hide_changed") {
          await relist().catch(() => {});
          list.append(el("p", { class: "panel-error", role: "alert", text }));
          return;
        }
        said("panel-error", text);
        ask.append(el("div", { class: "row" }, el("button", { class: "btn ghost", type: "button", text: "OK", onclick: () => relist().catch(() => {}) })));
      }
    };
    // askFirst says what changing or removing a pattern does, and does it
    // if told so.
    const askFirst = (x, to, row) => {
      const words = x.pattern.startsWith("words ");
      const only = words ? (to ? "Words no longer in it are hidden in messages again." : "Its words are hidden in messages again.") :
        `What only ${to ? "the old pattern" : "this pattern"} hides comes back into view: here, in SQL, downloads, reports and alerts from now on${info.team ? ", and for your team" : ""}.`;
      const yes = el("button", { class: "btn", type: "button", text: to ? "Change it" : "Remove it" });
      const no = el("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => list.replaceChildren(...listOf(r)) });
      const ask = el("div", { class: "dlg-warn", role: "alert" }, el("p", {}, to ? "Hide " : "Stop hiding ", el("code", { text: to || x.pattern }),
        ...(to ? [" in place of ", el("code", { text: x.pattern })] : []), "? " + only), el("div", { class: "row" }, yes, no));
      yes.addEventListener("click", () => edit(x, to, ask));
      for (const b of list.querySelectorAll(".hide-edit button, .hide-edit input")) b.disabled = true;
      row.after(el("tr", { class: "hide-ask" }, el("td", { colspan: "4" }, ask)));
      no.focus();
      ask.scrollIntoView({ block: "nearest" });
    };
    // change puts the pattern in a box, in its row.
    const change = (x, row) => {
      const to = el("input", { type: "text", maxlength: "1000", spellcheck: "false", autocomplete: "off", "aria-label": `The pattern on line ${x.line}` });
      to.value = x.pattern;
      const go = el("form", { class: "hide-change" }, to, el("div", { class: "row" }, el("button", { class: "btn tiny", type: "submit", text: "Change…" }),
        el("button", { class: "btn ghost tiny", type: "button", text: "Cancel", onclick: () => list.replaceChildren(...listOf(r)) })));
      go.addEventListener("submit", (e) => {
        e.preventDefault();
        const line = to.value.trim();
        if (!line || line === x.pattern) { to.focus(); return; }
        askFirst(x, line, row);
      });
      for (const b of list.querySelectorAll(".hide-edit button")) b.disabled = true;
      row.replaceChildren(el("td", { class: "n", text: String(x.line) }), el("td", { class: "hide-edit", colspan: "3" }, go));
      to.focus();
    };
    const problem = info.stats && info.stats.hide_problem;
    body.replaceChildren(
      ...(problem ? [el("div", { class: "dlg-warn", role: "alert", text: sentence(problem) })] : []),
      ...(path ? [el("p", {}, "Hide ", el("code", { text: visible(path) }), " and the paths like it?")] : []),
      el("p", {}, "What is hidden reads as {hidden} before it is stored, a path with its query string and its referrer: no view, SQL, download, report or alert here has it any more. The requests still count in the traffic, errors, latency and alerts."),
      ...(picks.length > 1 ? [el("div", { class: "hide-picks", role: "radiogroup", "aria-label": "Suggested patterns" }, ...picks)] : []),
      form, status, seen, ...(path ? [] : [find.box]), kinds,
      el("div", { class: "dlg-warn", text: "Leave names, record numbers and the like out of the pattern: it is kept as you write it. * is everything beneath, {id} any one part." }),
      el("p", { class: "muted", text: "The logs are read again, which takes about as long as the first time. Your log files aren't changed, nor are reports made before now: those still have it. " + (HIDE_DOWNLOADS[r.downloads] || "") }),
      list,
      el("p", { class: "muted" }, "Kept in ", el("code", { text: r.file }), "."));
    pat.focus();
    look();
  }

  // What becomes of the logs downloaded from S3 and CloudWatch.
  const HIDE_DOWNLOADS = {
    deleted: "What is downloaded from S3 and CloudWatch is deleted once it is read, as it has it too.",
    next: "So do the logs downloaded from S3 and CloudWatch: from the next start of local-athena on, those are deleted once they are read.",
    kept: "So do the logs downloaded from S3 and CloudWatch, which this run keeps.",
  };

  // hideFinder is the part that looks through the logs for what may have to
  // be hidden: the lines that would hide it, to choose from. The server
  // tells where and how often, and nothing of the text itself.
  function hideFinder(hide, preview) {
    const box = el("section", { class: "hide-find", "aria-label": "Look for personal data" });
    const start = el("button", { class: "btn ghost", type: "button", text: "Look for personal data" });
    const said = el("p", { class: "muted", role: "status", text: "Finds what looks like names, record numbers, birth dates, e-mail addresses and phone numbers, and files called by them, that aren't hidden yet, and suggests a pattern for each." });
    const list = el("div");
    box.append(el("div", { class: "row" }, start), said, list);
    let looking = null;
    hideDlg.addEventListener("close", () => { if (looking) looking.abort(); }, { once: true });
    start.addEventListener("click", async () => {
      const ctrl = looking = new AbortController();
      start.disabled = true;
      said.className = "muted";
      said.textContent = "Looking through the logs. It can take up to a minute…";
      list.replaceChildren();
      try {
        const r = await api("/api/hidden-paths/find", {}, ctrl.signal);
        said.textContent = foundIn(r);
        list.replaceChildren(...choices(r.finds));
      } catch (e) {
        if (ctrl.signal.aborted) return;
        said.className = "panel-error";
        said.textContent = sentence(e.message);
      }
      start.textContent = "Look again";
      start.disabled = false;
    });
    const foundIn = (r) => {
      const all = r.rows >= r.of, left = (r.skipped || []).length ? ` There was no time for ${r.skipped.join(", ")}.` : "";
      const where = all ? plural(r.rows, "row", "rows") : `${fmtInt(r.rows)} of ${plural(r.of, "row", "rows")}, picked from all over them`;
      return (r.finds.length ? `Looked at ${where}.` : `Found nothing that looks like it, in ${where}. That isn't proof there is none: it knows common forms, not every one.`) + left;
    };
    let count = () => {};
    const choices = (finds) => {
      if (!finds.length) return [];
      const boxes = [];
      const go = el("button", { class: "btn", type: "button", onclick: () => hide(boxes.filter((b) => b.checked).map((b) => b.value)) });
      count = () => {
        const n = boxes.filter((b) => b.checked).length;
        go.disabled = !n;
        go.textContent = n ? `Hide the ${fmtInt(n)} chosen` : "Hide the chosen";
      };
      const part = (title, some) => !some.length ? [] : [el("h3", { text: title }), el("ul", {}, ...some.map((f) => {
        const pick = el("input", { type: "checkbox", value: f.pattern });
        pick.checked = f.sure;
        pick.addEventListener("change", count);
        boxes.push(pick);
        const cols = f.columns.map((c) => `${c.table}.${c.column}`);
        const more = cols.length > 3 ? ` and ${fmtInt(cols.length - 3)} more` : "";
        return el("li", {}, el("label", {}, pick, el("span", {}, el("strong", { text: sentence(f.what) }), el("span", { class: "muted", title: cols.join("\n"), text: ` in ${plural(f.rows, "row", "rows")}: ${cols.slice(0, 3).join(", ")}${more}` }), el("code", { text: f.pattern }))),
          el("button", { class: "btn ghost tiny", type: "button", text: "Preview", "aria-label": `Preview ${f.pattern}`, title: "What this one would hide, with some of the text itself", onclick: () => preview(f.pattern) }));
      }))];
      const out = [...part("Looks like personal data", finds.filter((f) => f.sure)), ...part("May be, or may be something else: preview it first", finds.filter((f) => !f.sure)),
        el("div", { class: "row" }, go)];
      count();
      return out;
    };
    const busy = (on) => {
      if (looking) looking.abort();
      for (const x of box.querySelectorAll("button, input")) x.disabled = on;
      if (!on) count();
    };
    return { box, busy };
  }

  const HIDE_KINDS = [
    ["/patients/*", "a path and all beneath it; {id} is any one part, /**/ in front is any depth"],
    ["/search?name&dob", "only these parameters of a path; ?* is its whole query string, /*?* every one there is"],
    ["text MRN-\\d+", "text a regular expression matches, wherever it is: messages, hosts, user agents, paths. With (…) in it, only that part"],
    ["text {email}", "e-mail addresses. Also {ssn}, {phone}, {date}, {name} (two or more capitalised words)"],
    ["files", "the names of documents, scans, recordings and the like, which often say who they are about, in paths and messages: /documents/{hidden}.pdf"],
    ["names", "people's names, however they are joined: Jane_Roe in a path, jane.roe, ROE^JANE, or Jane Roe in a message. A list of names tells them from other words"],
    ["strict messages", "of each message, only its fixed wording stays: names, numbers, quoted text and values are hidden"],
    ["field patient_name", "the value under this name: in JSON, name=value, query strings, headers and columns"],
    ["addresses", "public IP addresses, as one label each. Whois, AbuseIPDB, countries, blocklists and the like need the real ones, and stop working"],
  ];

  // hidePreview is what a pattern would hide, from the server's count.
  function hidePreview(p) {
    const share = p.rows ? p.hits / p.rows : 0;
    const out = [];
    if (!p.hits) {
      out.push(el("div", { class: "dlg-warn", text: p.rows ? `Nothing in the ${plural(p.rows, "row", "rows")} here matches it.` : "There was no time to look at any log." }));
    } else {
      const paths = p.tables.reduce((n, t) => n + (t.paths || 0), 0);
      const one = p.tables.length === 1;
      out.push(el("p", {}, el("strong", { text: `It would hide something in ${fmtInt(p.hits)} of ${plural(p.rows, "row", "rows")}` }),
        ` (${fmtPct(100 * share)})` + (paths && one ? `, ${plural(paths, "path", "paths")}` : "") + (one ? "" : `, in ${fmtInt(p.tables.length)} logs`) + "."));
      if (share > 0.5 && p.pattern[0] === "/") out.push(el("div", { class: "dlg-warn", text: "That is most of the logs: check that the pattern isn't broader than you mean." }));
      for (const t of p.tables.slice(0, 4)) {
        const top = t.top || [];
        const rows = top.length ? top.map((s) => [fmtInt(s.requests), s.was, s.now]) : t.columns.slice(0, 6).map((c) => [fmtInt(c.rows), c.was, c.now, c.name]);
        out.push(el("h3", { text: `${t.title}: ${fmtInt(t.hits)} of ${plural(t.rows, "row", "rows")}` + (t.paths ? `, ${plural(t.paths, "path", "paths")}` : "") }),
          el("div", { class: "table-wrap" }, el("table", { class: "mini allow-review" },
            el("thead", {}, el("tr", {}, el("th", { class: "n", text: top.length ? "Requests" : "Rows" }), ...(top.length ? [] : [el("th", { text: "Column" })]), el("th", { text: top.length ? "Path now" : "One now" }), el("th", { text: "Would read as" }))),
            el("tbody", {}, ...rows.map(([n, was, now, col]) => el("tr", {}, el("td", { class: "n", text: n }), ...(col ? [el("td", { class: "name" }, el("code", { text: col }))] : []),
              el("td", {}, el("code", { text: visible(was) })), el("td", {}, el("code", { text: visible(now) }))))))));
        if (t.paths > top.length && top.length) out.push(el("p", { class: "muted", text: `The ${fmtInt(top.length)} asked for most of ${fmtInt(t.paths)}.` }));
      }
      if (p.tables.length > 4) out.push(el("p", { class: "muted", text: "And in " + p.tables.slice(4).map((t) => `${t.table} (${fmtInt(t.hits)})`).join(", ") + "." }));
    }
    if (p.skipped) out.push(el("p", { class: "muted", text: "Not counted, as it took too long: " + p.skipped.join(", ") + "." }));
    out.push(el("p", { class: "muted", text: "Nothing is hidden yet: this is what Hide would do to the logs here." }));
    return out;
  }

  // forgetHidden drops the filters this page and its address have that may
  // be on what was hidden just now: a path, an address, a user agent.
  function forgetHidden() {
    dashHistory = [];
    clientReq = "";
    store.set("client", "");
    if (SEALED) {
      for (const at of [...links.keys()]) if (at !== here()) links.delete(at); // what Back goes to
      store.set("links", Object.fromEntries(links));
    }
    if (!Object.keys(dash.filter).length) return;
    dash = { ...dash, filter: {} };
    saveDash();
  }

  // ---------------------------------------------------------------- whois
  // Whois asks the address's internet registry who holds it, and AbuseIPDB
  // (with a key of whoever runs local-athena) what people reported of it:
  // the lookups that send anything about the logs off this machine, so only
  // on a click, and only for the person running local-athena or a
  // teammate given the right.
  const whoisOn = () => !!(info && info.whois && can("whois"));
  const abuseOn = () => !!(info && info.abuseipdb && can("whois"));
  const lookupButtons = (ip, cls) => isLabel(ip) ? [] : [...(whoisOn() ? [whoisButton(ip, cls)] : []), ...(abuseOn() ? [abuseButton(ip, cls)] : [])];
  const whoisDlg = $("whois-dlg");
  $("whois-close").addEventListener("click", () => whoisDlg.close());
  function whoisButton(ip, cls = "btn ghost tiny") {
    const b = el("button", { class: cls, type: "button", text: "Whois", title: `Who holds ${ip}: asks its internet registry (ARIN, RIPE NCC, …), sending it this address` });
    b.addEventListener("click", (e) => { e.stopPropagation(); openWhois(ip); });
    return b;
  }
  async function openWhois(ip) {
    const body = $("whois-body");
    $("whois-title").textContent = "Whois";
    body.replaceChildren(el("p", { class: "muted", role: "status", text: `Asking ${ip}'s registry…` }));
    if (!whoisDlg.open) whoisDlg.showModal();
    let r;
    try {
      r = await api("/api/whois", { ip });
    } catch (e) {
      body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    const dl = el("dl", { class: "kv-list whois" });
    const row = (k, v) => { if (v) dl.append(el("div", { class: "kv" }, el("dt", { text: k }), el("dd", { text: v }))); };
    row("Address", r.ip);
    row("Network", [r.network, r.handle && `(${r.handle})`].filter(Boolean).join(" "));
    row("Range", r.range);
    row("Prefixes", r.cidr);
    row("Type", r.type);
    row("Organization", r.org);
    row("Country", r.country);
    row("Abuse contact", (r.abuse || []).join(", "));
    row("Registered", r.registered);
    row("Changed", r.changed);
    const when = fmtLocal(r.fetched, true);
    body.replaceChildren(dl,
      el("p", { class: "muted", text: `From ${r.registry}, ${r.cached ? "kept from a lookup at " + when : "at " + when}. ` +
        "What a registry says is what the holder told it; the abuse contact is where to report what this address did." }),
      el("p", {}, ...reportButtons(r.ip, "btn small", "Write an abuse report…")));
  }

  // An abuse report: a mail to the abuse contact of the network an address
  // is in, about what it did here, and what others of the network did if
  // they are to be in it. The server gathers the evidence and
  // writes it, with everything out that is nobody else's business; here it
  // is read, changed and copied, saved for a mail program or, by whoever runs
  // local-athena, sent. Nothing is sent without the click that says so.
  const reportButtons = (ip, cls = "btn ghost tiny", text = "Report…", opts = {}) => {
    if (isLabel(ip) || !can("whois")) return [];
    const what = opts.network ? `the abuse contact of ${opts.network} about what these clients did here together` : `the abuse contact of ${ip}'s network about what it did here`;
    const b = el("button", { class: cls, type: "button", text, title: `Write to ${what}: you read it first, and nothing is sent by itself` });
    b.addEventListener("click", (e) => { e.stopPropagation(); if (whoisDlg.open) whoisDlg.close(); openReport(ip, { ...opts }); });
    return [b];
  };
  // The network of a group that attacks: not of one that shares a user
  // agent, which are all over, nor one that only gets errors or reads much.
  const groupNet = (p, res, r) => {
    const v = (c) => r[res.columns.indexOf(c)];
    return p.id === "together" && v("filter_key") === "client_ip" && /^(failed logins|probes)$/.test(v("what")) ? String(v("value")) : "";
  };
  const abuseDlg = $("abuse-dlg");
  $("abuse-close").addEventListener("click", () => abuseDlg.close());
  let abuseSeq = 0;
  // opts: also (the others it is about), network (only those of it, and all
  // of them unless also says which), sites, range and what kind of range it
  // is, and near, the last answer to who else there is.
  async function openReport(ip, opts = {}) {
    const body = $("abuse-body"), seq = ++abuseSeq;
    const title = (n) => ($("abuse-title").textContent = `Report ${ip}` + (n ? ` and ${n} more` : ""));
    title((opts.also || []).length);
    body.replaceChildren(el("p", { class: "muted", role: "status", text: `Gathering what ${ip}${(opts.also || []).length || opts.network ? " and others of its network" : ""} did, and looking up who holds it…` }));
    if (!abuseDlg.open) abuseDlg.showModal();
    let r;
    try {
      if (opts.network && !opts.also) {
        const near = await nearOf(ip, opts);
        if (seq !== abuseSeq) return;
        opts.also = near.near.slice(0, near.most).map((x) => x.client);
      }
      r = await api("/api/abuse/draft", { client: ip, also: opts.also || [], sites: !!opts.sites, ...(opts.range || {}) });
    } catch (e) {
      if (seq !== abuseSeq) return;
      body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }),
        ...(opts.range ? [el("p", {}, el("button", { class: "btn small", type: "button", text: "Look in all of the logs", onclick: () => openReport(ip, { ...opts, range: null, kind: "all" }) }))] : []),
        // Too little to report alone can be enough with the others.
        ...(e.kind === "no_abuse" ? [nearBox(ip, opts, opts.also || [], (o) => openReport(ip, { ...opts, ...o })).box] : []));
      return;
    }
    if (seq !== abuseSeq) return;
    title(r.also.length);
    renderReport(ip, opts, r);
  }

  // Who else in the network did the like, asked for once a range.
  async function nearOf(ip, opts) {
    const key = JSON.stringify([ip, opts.network || "", opts.range || null]);
    if (!opts.near || opts.near.key !== key) opts.near = { key, ...(await api("/api/abuse/near", { client: ip, network: opts.network || "", ...(opts.range || {}) })) };
    return opts.near;
  }

  // The others of the network, with a tick for each that the report is to be
  // about: also are those it is about now, and write has it written again.
  function nearBox(ip, opts, also, write) {
    const box = el("div", { class: "abuse-near" }, el("span", { class: "muted", role: "status", text: "Looking for others in the same network…" }));
    const set = el("fieldset", { "aria-label": "Others in the same network" });
    const fill = (near) => {
      const where = near.networks.length > 3 ? `${near.networks.slice(0, 3).join(", ")}, …` : near.networks.join(", ");
      // For who runs the site alone: it isn't in the report.
      const look = near.look ? [el("div", { class: "dlg-warn", text: near.look })] : [];
      const rows = [...near.near, ...also.filter((c) => !near.near.some((x) => x.client === c)).map((client) => ({ client }))];
      if (!rows.length) {
        box.replaceChildren(el("span", { class: "muted", text: `Nobody else in its network (${where}) did anything to report.` }), ...look);
        return;
      }
      const ticks = new Map();
      const ticked = () => rows.map((x) => x.client).filter((c) => ticks.get(c).checked);
      const all = el("button", { class: "btn small", type: "button" });
      const go = el("button", { class: "btn small", type: "button", text: "Write it about the ticked" });
      const said = el("span", { class: "muted", role: "status" });
      const show = () => {
        const now = ticked(), over = now.length > near.most;
        all.textContent = now.length ? "Tick none" : rows.length > near.most ? `Tick the first ${near.most}` : "Tick all";
        go.disabled = over || (now.length === also.length && now.every((c) => also.includes(c)));
        said.textContent = over ? `A report is about at most ${near.most + 1} addresses: leave out ${now.length - near.most}.` : `${now.length} ticked`;
      };
      const body = el("tbody", {}, ...rows.map((x) => {
        const t = el("input", { type: "checkbox" });
        t.checked = also.includes(x.client);
        t.addEventListener("change", show);
        ticks.set(x.client, t);
        return el("tr", {}, el("td", { class: "ip" }, el("label", {}, t, " " + x.client)), el("td", { text: x.what ? x.what + (x.together ? ", with the others" : "") : "" }),
          el("td", { text: x.last ? isoMin(new Date(x.last)) : "" }));
      }));
      all.addEventListener("click", () => { const on = !ticked().length; rows.forEach((x, i) => { ticks.get(x.client).checked = on && i < near.most; }); show(); });
      go.addEventListener("click", () => write({ also: ticked() }));
      set.replaceChildren(el("p", { class: "muted", text: "One mail can be about all of them, as the same holder is responsible for the network. They did what is reported, alone or, where each did only a little, together with others of the network." +
        (near.holder ? "" : " The registry's range isn't known, so this is only the addresses closest to it.") }),
        el("div", { class: "abuse-list", tabindex: "0", role: "region", "aria-label": "Others in the same network" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Address" }), el("th", { text: "What it did" }), el("th", { text: "Last (UTC)" }))), body)),
        ...(near.total > near.near.length ? [el("p", { class: "muted", text: `These are the ${fmtInt(near.near.length)} that did most, of ${fmtInt(near.total)}.` })] : []),
        el("div", { class: "abuse-btns" }, all, go, said));
      show();
      const n = Math.max(near.total, near.near.length);
      const d = el("details", {}, el("summary", { text: n ? `${plural(n, "other address", "other addresses")} in its network (${where}) attacked too` + (also.length ? `: ${also.length} in this report` : "") : `${also.length} of its network in this report` }), set);
      d.open = !!opts.nearOpen;
      d.addEventListener("toggle", () => (opts.nearOpen = d.open));
      box.replaceChildren(...look, d);
    };
    nearOf(ip, opts).then(fill, (e) => box.replaceChildren(el("span", { class: "muted", text: `Whether others in the network did the like couldn't be told: ${sentence(e.message)}` })));
    return { box, set };
  }

  function renderReport(ip, opts, r) {
    const out = [];
    for (const x of r.reported) out.push(el("div", { class: "dlg-warn", text: `${x.by ? x.by + " noted" : "Noted"} on ${fmtLocal(x.at, true)}: ${x.label}.` }));
    if (r.notes.length) out.push(el("div", { class: "dlg-warn" }, el("b", { text: "For you, and not in the report:" }), el("ul", { class: "abuse-notes" }, ...r.notes.map((t) => el("li", { text: t })))));

    // Which of the logs it covers, and whether it names your sites.
    const changed = () => subject.value !== r.subject || text.value !== r.text;
    const again = (o) => {
      if (changed() && !window.confirm("Write the report again? What you changed in it is lost.")) return false;
      openReport(ip, { ...opts, also: r.also, ...o });
      return true;
    };
    const kind = opts.range ? opts.kind || "range" : "all";
    const on = onShow(), shown = on && on.from && on.to ? { from: on.from, to: on.to } : kind === "range" ? opts.range : null;
    const last = kind === "since" ? opts.range.from : r.reported.length ? r.reported[0].at : "";
    const ranges = { all: null, range: shown, since: last && (kind === "since" ? opts.range : { from: last, to: new Date().toISOString() }) };
    const when = el("select", { "aria-label": "Which of the logs" }, el("option", { value: "all", text: "All of the logs" }),
      ...(shown ? [el("option", { value: "range", text: `The dashboard's range: ${rangeText(parseTs(shown.from), parseTs(shown.to))}` })] : []),
      ...(last ? [el("option", { value: "since", text: `Since it was last reported: ${isoMin(new Date(last))} UTC` })] : []));
    when.value = kind;
    when.addEventListener("change", () => { if (!again({ range: ranges[when.value], kind: when.value })) when.value = kind; });
    const sites = el("input", { type: "checkbox" });
    sites.checked = !!opts.sites;
    sites.addEventListener("change", () => { if (!again({ sites: sites.checked })) sites.checked = !!opts.sites; });
    out.push(el("div", { class: "abuse-opts" }, when, el("label", { class: "check", title: "The host names it asked for: some abuse desks want them, and they say whose logs these are" }, sites, " Name the sites it attacked")));
    const near = nearBox(ip, opts, r.also, again);
    out.push(near.box);

    const to = r.to.length > 1 ? el("select", { id: "abuse-to" }, ...r.to.map((a) => el("option", { value: a, text: a }))) :
      el("output", { id: "abuse-to", class: "mono", text: r.to[0] || "nobody known" });
    const toWho = () => (r.to.length > 1 ? to.value : r.to[0] || "");
    const subject = el("input", { type: "text", id: "abuse-subject", maxlength: "200", spellcheck: "false", autocomplete: "off" });
    subject.value = r.subject;
    const text = el("textarea", { id: "abuse-text", rows: "20", spellcheck: "false", "aria-label": "The report" });
    text.value = r.text;
    out.push(el("div", { class: "abuse-form" }, el("label", { for: "abuse-to", text: "To" }), el("div", {}, to, r.holder ? el("span", { class: "muted", text: ` ${r.holder}` }) : ""),
      el("label", { for: "abuse-subject", text: "Subject" }), subject), text);
    if (r.no_contact) out.push(el("p", { class: "muted", text: `Who to write to isn't known: ${sentence(r.no_contact)}` }));
    if (r.unsigned) out.push(el("p", { class: "muted" }, "Put your name and how to reach you in place of ", el("code", { text: r.unsigned }), ". To have it there from now on, start local-athena with ", el("code", { text: "--abuse-contact" }), "."));
    out.push(el("p", { class: "muted", text: "It says what was tried and never whether it worked. Of paths it shows what scanners look for and everyday words; {masked} stands for the rest, as that can be somebody's name or number. Read it before it goes out all the same." }));

    const status = el("p", { class: "abuse-status", role: "status" });
    const say = (t, bad) => { status.textContent = t; status.classList.toggle("bad", !!bad); };
    const letter = () => ({ client: r.client, also: r.also, to: toWho(), subject: subject.value, text: text.value });
    const btns = el("div", { class: "abuse-btns" });
    // A report sent from elsewhere is noted by hand, once there is one.
    const noteIt = el("button", { class: "btn ghost small hidden", type: "button", text: "I sent it: note that", title: "Adds a note to the dashboard's timeline, which the next report on this address mentions" });
    noteIt.addEventListener("click", async () => {
      noteIt.disabled = true;
      try {
        await api("/api/abuse/note", { client: r.client, also: r.also, to: toWho() });
        noteIt.classList.add("hidden");
        say("Noted on the timeline.");
      } catch (e) { say(sentence(e.message), true); }
      noteIt.disabled = false;
    });
    const offerNote = () => { if (r.can_note) noteIt.classList.remove("hidden"); };
    const copy = el("button", { class: "btn small", type: "button", text: "Copy", title: "Copy the text, to paste into a mail or an abuse form" });
    copy.addEventListener("click", async () => { await copyText(copy, text.value, "Copy the report:"); offerNote(); });
    const save = el("button", { class: "btn small", type: "button", text: "Save as a mail", title: "A file (.eml) that opens in your mail program, ready to send from there" });
    save.addEventListener("click", async () => {
      try {
        const f = await api("/api/abuse/file", letter());
        download(f.name, "message/rfc822", f.mail);
        offerNote();
      } catch (e) { say(sentence(e.message), true); }
    });
    const sentList = el("button", { class: "btn ghost small", type: "button", text: "Reports sent", title: "The abuse reports that were sent, and what each address did since" });
    sentList.addEventListener("click", () => {
      if (changed() && !window.confirm("Leave this report? What you changed in it is lost.")) return;
      abuseDlg.close();
      openSent();
    });
    btns.append(copy, save, noteIt, sentList);
    if (r.can_send && r.to.length) {
      const ask = el("div", { class: "abuse-ask hidden" });
      const send = el("button", { class: "btn primary small", type: "button", text: "Send…" });
      send.addEventListener("click", () => {
        if (r.unsigned && text.value.includes(r.unsigned)) { say(`Say who you are first: put your name and how to reach you in place of ${r.unsigned}`, true); text.focus(); return; }
        const l = letter();
        const now = el("button", { class: "btn primary small", type: "button", text: "Send it now" });
        const no = el("button", { class: "btn ghost small", type: "button", text: "Don't send" });
        const held = [subject, text, to, send, when, sites, near.set, sentList];
        const done = () => { ask.classList.add("hidden"); for (const x of held) x.disabled = false; };
        no.addEventListener("click", () => { done(); send.focus(); });
        now.addEventListener("click", async () => {
          now.disabled = no.disabled = true;
          say("Sending…");
          try {
            const s = await api("/api/abuse/send", l);
            done();
            send.disabled = true;
            say(`Sent to ${s.to}.` + (s.noted ? " It is noted on the timeline." : ""));
          } catch (e) { done(); say(sentence(e.message), true); }
        });
        // What is asked about is what is sent: nothing changes meanwhile.
        for (const x of held) x.disabled = true;
        ask.replaceChildren(el("span", { text: `Send this to ${l.to}${r.holder ? ` (${r.holder})` : ""}? It comes from ${r.from}, and ${r.copy_to} gets a copy.` }), now, no);
        ask.classList.remove("hidden");
        say("");
        no.focus();
      });
      btns.append(send);
      out.push(btns, ask, status);
    } else {
      out.push(btns, status);
      if (isOwner() && !r.can_send) out.push(el("p", { class: "muted" }, "To send it from here, set up the mail server that alerts use (", el("code", { text: "LOCAL_ATHENA_SMTP_HOST" }), ")."));
    }
    if (r.abuseipdb) out.push(listBox(r.abuseipdb, opts));
    $("abuse-body").replaceChildren(...out);
  }

  // The same for AbuseIPDB, where it is public: each report just as it is
  // sent. It can't be changed here, as the server sends what it wrote.
  function listBox(d, opts) {
    const box = el("details", { class: "abuse-near" });
    box.open = !!opts.listOpen;
    box.addEventListener("toggle", () => (opts.listOpen = box.open));
    const draw = (d, said) => {
      const n = d.reports.length;
      const status = el("p", { class: "abuse-status", role: "status" });
      const ask = el("div", { class: "abuse-ask hidden" });
      const send = el("button", { class: "btn small", type: "button", text: n > 1 ? `Report all ${n} to AbuseIPDB…` : "Report it to AbuseIPDB…" });
      const now = el("button", { class: "btn primary small", type: "button", text: "Publish it now" });
      const no = el("button", { class: "btn ghost small", type: "button", text: "Don't" });
      no.addEventListener("click", () => { ask.classList.add("hidden"); send.disabled = false; send.focus(); });
      send.addEventListener("click", () => { send.disabled = true; status.replaceChildren(); status.classList.remove("bad"); ask.classList.remove("hidden"); no.focus(); });
      now.addEventListener("click", async () => {
        now.disabled = no.disabled = true;
        status.textContent = "Sending…";
        let res;
        try {
          res = await api("/api/abuse/abuseipdb", { id: d.id });
        } catch (e) {
          now.disabled = no.disabled = send.disabled = false;
          ask.classList.add("hidden");
          status.classList.add("bad");
          status.textContent = sentence(e.message);
          return;
        }
        for (const x of res.results) if (x.sent) abuseSaid.delete(x.client);
        const lines = res.results.map((x) => el("li", { class: x.sent ? "" : "bad", text: x.sent ? `${x.client}: reported. AbuseIPDB's score for it is now ${x.score} of 100.` : `${x.client}: not reported. ${sentence(x.error)}` }));
        if (res.noted) lines.push(el("li", { text: "It is noted on the timeline." }));
        const left = res.id ? d.reports.filter((r) => res.results.some((x) => !x.sent && x.client === r.client)) : [];
        draw({ id: res.id, reports: left }, [...(said || []), ...lines]);
      });
      ask.append(el("span", { text: `Publish ${n > 1 ? `these ${n} reports` : "this report"} on abuseipdb.com, with your key's account? Everybody can read ${n > 1 ? "them" : "it"} there.` }), now, no);
      const results = said ? [el("ul", { class: "abuse-said", role: "status" }, ...said)] : [];
      box.replaceChildren(el("summary", { text: n ? "Report it to AbuseIPDB too" : "Reported to AbuseIPDB" }), ...results, ...(n ? [
        el("p", { class: "muted", text: "AbuseIPDB shows its reports to everybody, and many firewalls go by them. So this says how often the address did what, and when, and has no path, host or name in it. This is all that is sent:" }),
        ...d.reports.map((x) => el("div", { class: "abuse-pub" }, el("div", {}, el("b", { class: "mono", text: x.client }), ` ${x.categories.map((c) => c.name).join(", ")}; last at ${isoMin(new Date(x.at))} UTC`), el("div", { text: x.comment }))),
        el("div", { class: "abuse-btns" }, send), ask, status] : []));
      if (said) box.open = true;
    };
    draw(d);
    return box;
  }

  // The reports that were sent, as the timeline has them, and whether each
  // address came back: what it did in the logs since then.
  const sentDlg = $("sent-dlg");
  $("sent-close").addEventListener("click", () => sentDlg.close());
  let sentSeq = 0;
  async function openSent() {
    const body = $("sent-body"), seq = ++sentSeq;
    body.replaceChildren(el("p", { class: "muted", role: "status", text: "Looking up what the reported addresses did since…" }));
    if (!sentDlg.open) sentDlg.showModal();
    let d;
    try {
      d = await api("/api/abuse/sent", {});
    } catch (e) {
      if (seq === sentSeq) body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    if (seq !== sentSeq) return;
    if (!d.reports.length) {
      body.replaceChildren(el("p", { text: "None yet. A report you send from here is listed by itself; one you send from your mail program is once you click “I sent it: note that” in its dialog." }));
      return;
    }
    const states = { back: "Came back", seen: "Still sends requests, none of them an attack", quiet: "Not seen since", unknown: "Can't tell: no logs from after it" };
    const came = new Set(d.reports.flatMap((r) => r.clients.filter((c) => c.state === "back").map((c) => c.client)));
    const about = new Set(d.reports.flatMap((r) => r.clients.map((c) => c.client)));
    const out = [el("p", { text: `${plural(d.reports.length, "report", "reports")} on ${plural(about.size, "address", "addresses")}: ` +
      (came.size ? `${fmtInt(came.size)} came back.` : "none came back.") + (d.through ? ` The logs here go up to ${isoMin(new Date(d.through))} UTC.` : "") })];
    if (came.size) out.push(el("p", {}, el("button", { class: "btn small", type: "button", text: "Block…", title: "Files to block those that came back with: you look at them, and put them in place yourself",
      onclick: () => { sentDlg.close(); openReportedBlock(); } })));
    for (const r of d.reports) {
      const back = r.clients.filter((c) => c.state === "back").map((c) => c.client).filter((c) => !isLabel(c));
      const rows = r.clients.map((c) => el("tr", {}, el("td", { class: "ip", text: c.client }),
        el("td", { class: "since" + (c.state === "back" ? " back" : ""), text: (states[c.state] || c.state) + (c.what ? `: ${c.what}` : "") }),
        el("td", { text: c.requests ? fmtInt(c.requests) : "" }), el("td", { class: "when", text: c.last ? isoMin(new Date(c.last)) : "" }),
        el("td", {}, ...(isLabel(c.client) ? [] : [el("button", { class: "btn ghost tiny", type: "button", text: "Client", title: `Everything the logs say about ${c.client}, from every source`, onclick: () => { sentDlg.close(); openClient(c.client); } })]))));
      out.push(el("section", { class: "sent" },
        el("div", { class: "sent-head" }, el("h3", { text: `${isoMin(new Date(r.at))} UTC` }),
          el("span", {}, r.to ? "to " : "", r.to ? el("span", { class: "mono", text: r.to }) : el("span", { class: "muted", text: r.label })), ...(r.by ? [el("span", { class: "muted", text: `by ${r.by}` })] : []),
          ...(back.length ? [el("button", { class: "btn small", type: "button", text: "Report again…", title: "A new report, on what those that came back did since this one",
            onclick: () => { sentDlg.close(); openReport(back[0], { also: back.slice(1), kind: "since", range: { from: r.at, to: new Date().toISOString() } }); } })] : [])),
        el("div", { class: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, ...["Address", "Since then", "Requests", "Last seen (UTC)", ""].map((t) => el("th", { text: t })))), el("tbody", {}, ...rows)))));
    }
    out.push(el("p", { class: "muted", text: "These are the notes on the dashboard's timeline: deleting one there takes it off this list. An address can be somebody else's after a while." }));
    body.replaceChildren(...out);
  }

  // What AbuseIPDB said of the addresses asked about on this page: a row of
  // Suspicious clients shows it from then on. Not kept past the page.
  const abuseSaid = new Map();
  function abuseButton(ip, cls = "btn ghost tiny") {
    const b = el("button", { class: cls, type: "button", text: "AbuseIPDB", title: `What people have reported of ${ip}: asks AbuseIPDB, sending it this address` });
    b.addEventListener("click", (e) => { e.stopPropagation(); openAbuse(ip, b.closest("tr")); });
    return b;
  }
  async function openAbuse(ip, tr) {
    const body = $("whois-body");
    $("whois-title").textContent = "AbuseIPDB";
    body.replaceChildren(el("p", { class: "muted", role: "status", text: `Asking AbuseIPDB about ${ip}…` }));
    if (!whoisDlg.open) whoisDlg.showModal();
    let r;
    try {
      r = await api("/api/abuseipdb", { ip });
    } catch (e) {
      body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    abuseSaid.set(ip, r);
    if (tr && tr.querySelector("td.wrap")) tagAbuse(tr, r.score, abuseTitle(r));
    const dl = el("dl", { class: "kv-list whois" });
    const row = (k, v) => { if (v) dl.append(el("div", { class: "kv" }, el("dt", { text: k }), el("dd", { text: v }))); };
    row("Address", r.ip);
    row("Abuse score", `${r.score} of 100`);
    row("Reports", r.reports ? `${fmtInt(r.reports)} by ${plural(r.users, "person", "people")} in the last ${r.days} days` : `none in the last ${r.days} days`);
    row("Last reported", r.last && fmtLocal(r.last, true));
    row("Whitelisted", r.allowed && "yes, by AbuseIPDB: such as a search engine's crawler");
    row("Tor", r.tor && "a Tor exit");
    row("Used for", r.usage);
    row("Provider", r.isp);
    row("Domain", r.domain);
    row("Host names", (r.hosts || []).join(", "));
    row("Country", r.country);
    const when = fmtLocal(r.fetched, true);
    body.replaceChildren(dl,
      el("p", { class: "muted", text: `From AbuseIPDB, ${r.cached ? "kept from a check at " + when : "at " + when}` + (r.left != null ? `; your key has ${plural(r.left, "check", "checks")} left today` : "") + ". " +
        "The score is how sure it is that the address is abusive, from what its members report: a lead, not proof. An address can change hands, or be shared by many people." }),
      el("p", {}, el("a", { href: "https://www.abuseipdb.com/check/" + encodeURIComponent(r.ip), target: "_blank", rel: "noopener noreferrer", text: "The reports, on abuseipdb.com" })));
  }
  const abuseTitle = (r) => `AbuseIPDB's score for it is ${r.score} of 100: ` + (r.reports ? `${plural(r.reports, "report", "reports")} in the last ${r.days} days` : `no reports in the last ${r.days} days`);
  // markAbuse flags a suspicious client AbuseIPDB lists, or said something
  // of when it was asked about here.
  function markAbuse(tr, res, r) {
    const said = abuseSaid.get(String(r[res.columns.indexOf("client_ip")]));
    if (said) return tagAbuse(tr, said.score, abuseTitle(said));
    const on = /\bAbuseIPDB(?: score (\d+))?/.exec(String(r[res.columns.indexOf("listed")] || ""));
    if (on) tagAbuse(tr, on[1] == null ? null : Number(on[1]), "On AbuseIPDB's list of the addresses people reported most" + (on[1] == null ? "" : `, with a score of ${on[1]} of 100`));
  }
  function tagAbuse(tr, score, title) {
    const why = tr.querySelector("td.wrap") || tr.cells[0];
    const old = why.querySelector(".abuse-tag");
    const tag = el("span", { class: "abuse-tag" + (score != null && score < 25 ? " low" : ""), text: score == null ? "AbuseIPDB" : `AbuseIPDB ${score}`, title });
    if (old) old.replaceWith(tag); else why.prepend(tag, " ");
  }

  // Preview a --keep: where it would cut the logs here, and how many rows
  // and S3 downloads it would delete. It only counts, and it is the owner's,
  // as setting a --keep is.
  const keepDlg = $("keep-dlg");
  $("keep-close").addEventListener("click", () => keepDlg.close());
  // keepFlag writes a keep as --keep takes it: 14d, 36h, 20GB, 14d,20GB.
  function keepFlag(k) {
    const parts = [];
    const s = Number(k.age_seconds) || 0, b = Number(k.bytes) || 0;
    if (s > 0) parts.push(s % 86400 === 0 ? `${s / 86400}d` : s % 3600 === 0 ? `${s / 3600}h` : `${Math.round(s / 60)}m`);
    if (b > 0) parts.push(b % 2 ** 40 === 0 ? `${b / 2 ** 40}TB` : b % 2 ** 30 === 0 ? `${b / 2 ** 30}GB` : `${Math.round(b / 2 ** 20)}MB`);
    return parts.join(",");
  }
  function keepWords(k) {
    const parts = [];
    const s = Number(k.age_seconds) || 0, b = Number(k.bytes) || 0;
    if (s > 0) parts.push(s % 86400 === 0 ? plural(s / 86400, "day", "days") : s % 3600 === 0 ? plural(s / 3600, "hour", "hours") : plural(Math.round(s / 60), "minute", "minutes"));
    if (b > 0) parts.push("at most " + fmtBytes(b));
    return parts.join(", ");
  }
  function openKeep() {
    const body = $("keep-body");
    const input = el("input", { type: "text", maxlength: "64", spellcheck: "false", autocomplete: "off", class: "keep-input",
      value: info.keep ? keepFlag(info.keep) : "30d", placeholder: "14d, 20GB or 14d,20GB", "aria-label": "The --keep to preview" });
    const go = el("button", { class: "btn", type: "submit", text: "Preview" });
    const out = el("div", { class: "keep-out", "aria-live": "polite" });
    const form = el("form", { class: "keep-form" }, el("code", { text: "--keep" }), input, go);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const flag = input.value.trim();
      go.disabled = true;
      out.replaceChildren(el("p", { class: "muted", role: "status", text: "Counting…" }));
      try {
        out.replaceChildren(...keepResult(await api("/api/keep/preview", { keep: flag }), flag));
      } catch (err) {
        out.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(err.message) }));
      } finally {
        go.disabled = false;
      }
    });
    const now = info.keep ? `This run keeps ${keepWords(info.keep)}. ` : "This run keeps every log. ";
    body.replaceChildren(
      el("p", { class: "muted", text: now + "Give an age such as 14d, a size such as 20GB (the cache file and the S3 downloads), or both, as 14d,20GB, " +
        "to see where it would cut the logs here and what it would delete. This only counts: nothing is deleted." }),
      form, out);
    if (!keepDlg.open) keepDlg.showModal();
    input.focus();
    input.select();
  }
  function keepResult(p, flag) {
    const t16 = (ts) => String(ts || "").slice(0, 16);
    const parts = [];
    if (!p.rows) return [el("p", { text: "There are no logs here to cut." })];
    if (!p.cut) {
      parts.push(el("p", {}, el("b", { text: "It would cut nothing" }),
        ": every log here is within it" + (p.size_now ? ` (about ${fmtBytes(p.size_now)} of ${fmtBytes(p.bytes)})` : "") + "."));
    } else {
      let why = p.by === "size" ? "the size cuts there" : "the age cuts there";
      if (p.by === "size" && p.age_cut) why += `; the age alone would cut at ${t16(p.age_cut)}`;
      if (p.by === "age" && p.size_cut) why += `; the size alone would cut at ${t16(p.size_cut)}`;
      parts.push(el("p", {}, "It would keep the logs from ", el("b", { text: t16(p.cut) + " UTC" }),
        ` on (${why}), counted back from the newest log, ${t16(p.newest)} UTC.`));
      if (!p.drop && !p.copies) {
        parts.push(el("p", { text: "None of the logs here is older: it would delete nothing." }));
      } else {
        const row = (name, title, t) => el("tr", {},
          el("td", { title }, name), el("td", { class: "n", text: fmtInt(t.rows) }),
          el("td", { class: "n", text: fmtInt(t.drop) }),
          el("td", { text: t16(t.oldest) || "–" }), el("td", { text: t16(t.kept) || "–" }));
        const tb = el("tbody");
        for (const t of p.tables || []) tb.append(row(el("code", { text: t.table }), t.title, t));
        if ((p.tables || []).length > 1) tb.append(row("In all", "", { rows: p.rows, drop: p.drop }));
        parts.push(el("div", { class: "mini-wrap" }, el("table", { class: "mini keep-table" },
          el("thead", {}, el("tr", {}, el("th", { text: "Table" }), el("th", { class: "n", text: "Rows" }), el("th", { class: "n", text: "Would go" }),
            el("th", { text: "Oldest now" }), el("th", { text: "Oldest kept" }))), tb)));
        if (p.copies) parts.push(el("p", { text: `${plural(p.copies, "S3 download", "S3 downloads")} (${fmtBytes(p.copy_bytes)}) from before ${p.from} would be deleted, and not downloaded again.` }));
        else if (p.mirrors) parts.push(el("p", { class: "muted", text: `No S3 downloads are from before ${p.from}: none would be deleted.` }));
      }
    }
    if (p.size_now && p.cut) parts.push(el("p", { text: `About ${fmtBytes(p.size_kept)} of the ${fmtBytes(p.size_now)} the logs take now would be kept.` }));
    if (p.over) parts.push(el("p", { class: "dlg-warn", text: `The newest hour alone takes more than ${fmtBytes(p.bytes)}; it would be kept all the same.` }));
    if (p.kept_from) {
      parts.push(el("p", { class: "muted", text: p.cut && p.cut < p.kept_from ?
        `An earlier --keep cut these logs at ${t16(p.kept_from)} UTC; this one would import again what it cut that is still in your folders, and download again what it deleted.` :
        `An earlier --keep cut these logs at ${t16(p.kept_from)} UTC: what it cut is not counted.` }));
    }
    parts.push(el("p", { class: "muted", text: `Files in your own folders are never deleted; their old rows only leave the cache. To cut, start local-athena with --keep ${flag}.` }));
    return parts;
  }

  function openAllow(ip) {
    const body = $("allow-body");
    $("allow-title").textContent = "Mark as known good";
    const why = el("input", { type: "text", maxlength: "120", placeholder: "Why, for whoever reads the file later: our office, the uptime monitor…", "aria-label": "Why it is known good (optional)" });
    const days = el("select", { "aria-label": "For how long" },
      ...[[0, "For good"], [1, "For a day"], [7, "For 7 days"], [30, "For 30 days"], [90, "For 90 days"]].map(([v, t]) => el("option", { value: String(v), text: t })));
    const add = el("button", { class: "btn", type: "submit", text: "Add to the allowlist" });
    const done = el("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => allowDlg.close() });
    const status = el("p", { class: "muted", role: "status" });
    const form = el("form", { class: "allow-form" }, why, el("div", { class: "row" }, days, add, done));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      add.disabled = true;
      status.className = "muted";
      status.textContent = "Adding…";
      try {
        const r = await api("/api/allowlist", { client: ip, note: why.value, days: Number(days.value) });
        status.textContent = r.added ? `Added ${r.address}, as line ${fmtInt(r.line)} of ${r.file}.` :
          `${r.address} is on the allowlist already: line ${fmtInt(r.line)} of ${r.file}.`;
        add.remove();
        why.disabled = days.disabled = true;
        done.textContent = "Close";
        reloadShown();
      } catch (err) {
        status.className = "panel-error";
        status.textContent = sentence(err.message);
        add.disabled = false;
      }
    });
    body.replaceChildren(
      el("p", {}, "Add ", el("code", { text: ip }), " to the allowlist? From then on the suspicious clients panel, the blocklist, the suspects alert and the digest leave its requests out. They still count everywhere else."),
      el("div", { class: "dlg-warn", text: "Only for an address you know: one of your own, a partner's, your monitor's. A shared one (a mobile carrier, a big NAT, a cloud's) would hide everyone behind it, attackers too." }),
      el("p", { class: "muted" }, "It goes on a line of its own at the end of ", el("code", { text: info.allowlist.file }),
        ", with today's date, and for a while if you say: a pen test, a load test. Edit the file for ranges, crawler lists, networks, user agents and paths; Review… on the panel takes entries off."),
      form, status);
    allowDlg.classList.remove("wide");
    if (!allowDlg.open) allowDlg.showModal();
    why.focus();
  }

  // ------------------------------------------------------ closed findings
  // A finding someone has dealt with is closed here, for everyone who uses
  // this local-athena: AWS isn't told, and doesn't tell of what is archived
  // there.
  const findingDlg = $("finding-dlg");
  $("finding-close").addEventListener("click", () => findingDlg.close());
  findingDlg.addEventListener("click", (e) => { if (e.target === findingDlg) findingDlg.close(); }); // the backdrop
  const cellOf = (res, r, name) => { const i = res.columns.indexOf(name); return i < 0 || r[i] == null ? "" : String(r[i]); };
  // Close… on a finding is for it alone, or for all of its type or on its
  // resource; on a type or a resource, for all its findings.
  // masked is whether part of a name is hidden: others can read the same.
  const masked = (v) => v.includes("{hidden}");
  function closing(title, o) {
    const b = el("button", { class: "btn ghost tiny", text: "Close…", title });
    b.addEventListener("click", (e) => { e.stopPropagation(); openClose({ table: dashData.table, ...o }); });
    return b;
  }
  function closeButton(res, r) {
    const id = cellOf(res, r, "id");
    if (!id) return null;
    const file = cellOf(res, r, "object_key"), sensitive = res.columns.includes("object_key");
    // A threat happened, and can happen again; the others are how things are.
    const kind = sensitive ? "sensitive data" : cellOf(res, r, "kind") || "threat";
    return closing("This one is dealt with: take it out of the alerts, the digest and the figures here", {
      id, what: sensitive ? "sensitive data in " + file : cellOf(res, r, "event"), happens: kind === "threat",
      type: cellOf(res, r, "event"), resource: cellOf(res, r, "resource") || cellOf(res, r, "actor") });
  }
  const closeAllButton = (column, field, what) => (res, r) => {
    const v = cellOf(res, r, column);
    return v && !masked(v) ? closing(`All findings ${what} are dealt with: take them out of the alerts, the digest and the figures here`, { [field]: v }) : null;
  };
  const FINDING_KINDS = { threat: ["threat", "threats"], "sensitive data": ["finding of sensitive data", "findings of sensitive data"], exposure: ["exposure", "exposures"],
    vulnerability: ["vulnerability", "vulnerabilities"], posture: ["failed check", "failed checks"], other: ["other", "others"] };
  // pickedSaid is how many findings there are and of what, for a choice.
  function pickedSaid(p, of) {
    const more = [];
    if (of !== "type" && p.kinds.length) more.push(p.kinds.map((k) => plural(k.findings, ...(FINDING_KINDS[k.kind] || [k.kind, k.kind]))).join(", "));
    if (of !== "resource" && p.resources) more.push("on " + plural(p.resources, "resource", "resources"));
    if (p.accounts > 1) more.push(`in ${fmtInt(p.accounts)} accounts`);
    more.push(p.serious ? `${fmtInt(p.serious)} high or critical` : "none high or critical");
    return more.join(" · ");
  }
  // findingChoices are the choices of a dialog about findings: one alone, and
  // those the server counts, which come in when it has. pick() is the one
  // chosen, with n and threats; changed is called when that is another.
  function findingChoices(alone, more, closed, changed) {
    const box = el("div", { class: "choices", role: "radiogroup", "aria-label": "Which findings" });
    const status = el("p", { class: "muted", role: "status", text: more.length ? "Counting the others…" : "" });
    let all = [], chosen = null;
    const row = (c, text, small) => {
      const input = el("input", { type: "radio", name: "finding-which" });
      input.addEventListener("change", () => { chosen = c; changed(c); });
      c.input = input;
      return el("label", { class: "check" }, input, el("span", {}, text, small ? el("span", { class: "muted", text: " " + small }) : ""));
    };
    const count = async () => {
      const was = chosen && chosen.key;
      const got = await Promise.all(more.map(async (m) => {
        try {
          return { ...m, got: await api("/api/findings/pick", { pick: m.pick, closed }) };
        } catch (e) {
          return e.kind === "hidden" ? null : { ...m, error: e };
        }
      }));
      const bad = got.find((g) => g && g.error);
      all = alone ? [{ key: "one", n: 1, threats: alone.happens ? 1 : 0, body: { id: alone.id } }] : [];
      for (const g of got) {
        if (!g || g.error || (alone ? g.got.findings < 2 : !g.got.findings)) continue;
        all.push({ key: g.of, n: g.got.findings, threats: g.got.threats, body: { pick: g.pick, check: g.got.check }, text: g.text(g.got.findings), small: pickedSaid(g.got, g.of) });
      }
      box.replaceChildren(...all.map((c) => row(c, c.text || "Only this one", c.small)));
      status.textContent = bad ? sentence(bad.error.message) : all.length > (alone ? 1 : 0) ? "Counted in all the logs here, not only in the range on show." : alone ? "" : "There is none any more.";
      status.className = bad ? "panel-error" : "muted";
      box.hidden = all.length < 2 && !!alone;
      chosen = all.find((c) => c.key === was) || all[0] || null;
      if (chosen) chosen.input.checked = true;
      changed(chosen);
    };
    return { box, status, count, pick: () => chosen };
  }
  function openClose(o) {
    const note = el("input", { type: "text", maxlength: "200", placeholder: "Why, for whoever looks later: our own pen test, fixed, accepted…", "aria-label": "Why it is closed (optional)" });
    const keep = el("input", { type: "checkbox" }), kept = el("label", { class: "check" }, keep, " Keep it closed when it is seen again");
    const again = el("p", { class: "muted" });
    const ok = el("button", { class: "btn", type: "submit", text: "Close the finding" });
    const done = el("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => findingDlg.close() });
    const status = el("p", { class: "muted", role: "status" });
    const alone = o.id ? { id: o.id, happens: o.happens } : null;
    const more = [];
    if (o.type && !masked(o.type)) more.push({ of: "type", pick: { table: o.table, type: o.type }, text: (n) => alone ? `All ${fmtInt(n)} of this type` : n === 1 ? "The only one" : `All ${fmtInt(n)}` });
    if (o.resource && !masked(o.resource)) more.push({ of: "resource", pick: { table: o.table, resource: o.resource }, text: (n) => alone ? `All ${fmtInt(n)} on this resource` : n === 1 ? "The only one" : `All ${fmtInt(n)}` });
    const show = (c) => {
      const n = c ? c.n : 0, threats = c ? c.threats : 0;
      ok.disabled = !c;
      ok.textContent = n > 1 ? `Close ${fmtInt(n)} findings` : "Close the finding";
      kept.hidden = !threats;
      kept.lastChild.textContent = n > 1 ? " Keep threats closed when they are seen again" : " Keep it closed when it is seen again";
      const it = n > 1 ? "Each" : "It";
      again.textContent = !threats ? `${it} opens again by itself only when it gets more serious.` :
        n > threats ? "A threat opens again by itself when it is seen after now, unless you keep it closed. The others only do when they get more serious, and then a threat does too." :
          `${it} opens again by itself when it is seen after now, unless you keep it closed, and always when it gets more serious.`;
    };
    const which = findingChoices(alone, more, false, show);
    const form = el("form", { class: "allow-form" }, which.box, which.status, note, kept, el("div", { class: "row" }, ok, done));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const c = which.pick();
      if (!c) return;
      ok.disabled = true;
      status.className = "muted";
      status.textContent = "Closing…";
      try {
        await api("/api/findings/close", { ...c.body, note: note.value, keep: keep.checked });
        findingDlg.close();
        reloadShown();
      } catch (err) {
        status.className = "panel-error";
        status.textContent = sentence(err.message);
        if (err.kind === "changed") await which.count();
        ok.disabled = !which.pick();
      }
    });
    $("finding-title").textContent = alone ? "Close a finding" : "Close findings";
    const what = alone ? [el("code", { text: o.what }), ...(o.resource ? [" on ", el("code", { text: o.resource })] : [])] :
      ["every open finding ", o.type ? "of the type " : "on ", el("code", { text: o.type || o.resource })];
    $("finding-body").replaceChildren(
      el("p", {}, "Close ", ...what, "? What is closed counts in none of the figures, alerts and digests here, and no client is suspicious for it. It moves to Closed findings, where you can open it again."),
      form, status, again,
      el("p", { class: "muted", text: "AWS isn't told: local-athena only reads your logs. Archive or suppress it there too, so others see it is dealt with." }));
    if (alone) show({ n: 1, threats: o.happens ? 1 : 0 });
    else show(null);
    if (!findingDlg.open) findingDlg.showModal();
    note.focus();
    ok.disabled = true;
    which.count();
  }
  // Open again, for one that was closed here, asks first when others were
  // closed together with it.
  function reopenButton(res, r) {
    const id = cellOf(res, r, "id");
    if (!id || cellOf(res, r, "closed_as") !== "closed here") return null;
    const b = el("button", { class: "btn ghost tiny", text: "Open again", title: "Count it again, as if it had never been closed" });
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      b.disabled = true;
      try {
        const mates = await api("/api/findings/pick", { pick: { batch: id }, closed: true });
        if (mates.findings > 1) {
          openReopen(id, cellOf(res, r, "event"));
          b.disabled = false;
          return;
        }
        await api("/api/findings/reopen", { id });
        reloadShown();
      } catch (err) {
        b.disabled = false;
        b.textContent = "Couldn't: try again";
        b.title = sentence(err.message);
      }
    });
    return b;
  }
  function openReopen(id, what) {
    const ok = el("button", { class: "btn", type: "submit", text: "Open again", disabled: "" });
    const status = el("p", { class: "muted", role: "status" });
    const which = findingChoices({ id, happens: false }, [{ of: "batch", pick: { batch: id }, text: (n) => `All ${fmtInt(n)} that were closed together` }], true, (c) => {
      ok.disabled = !c;
      ok.textContent = c && c.n > 1 ? `Open ${fmtInt(c.n)} findings again` : "Open it again";
    });
    const form = el("form", { class: "allow-form" }, which.box, which.status,
      el("div", { class: "row" }, ok, el("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => findingDlg.close() })));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      ok.disabled = true;
      try {
        await api("/api/findings/reopen", which.pick().body);
        findingDlg.close();
        reloadShown();
      } catch (err) {
        status.className = "panel-error";
        status.textContent = sentence(err.message);
        if (err.kind === "changed") await which.count();
        ok.disabled = !which.pick();
      }
    });
    $("finding-title").textContent = "Open findings again";
    $("finding-body").replaceChildren(el("p", {}, "Count ", el("code", { text: what }), " again, as if it had never been closed? It was closed together with others."), form, status);
    if (!findingDlg.open) findingDlg.showModal();
    which.count();
  }

  // openAllowReview lists the allowlist's entries with what each covered in
  // the dashboard's range, and lets the owner take one off: the server
  // turns its line into a comment, if the line still says what it did.
  async function openAllowReview() {
    const body = $("allow-body");
    $("allow-title").textContent = "The allowlist";
    body.replaceChildren(el("p", { class: "muted", text: "Counting what each entry covered…" }));
    allowDlg.classList.add("wide");
    if (!allowDlg.open) allowDlg.showModal();
    const d = dashData;
    let r;
    try {
      r = await api("/api/allowlist/review", { table: d.table, from: d.from, to: d.to });
    } catch (e) {
      body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    const rv = r.review;
    const status = el("p", { class: "muted", role: "status" });
    const days = plural(rv.days, "day", "days");
    const stale = rv.entries.filter((x) => x.stale).length;
    const rows = rv.entries.map((x) => {
      const tags = [];
      if (x.expired) tags.push(el("span", { class: "known-tag off", text: `ran out ${x.until}` }));
      else if (x.stale) tags.push(el("span", { class: "known-tag stale", text: "stale", title: `Matched nothing in the last ${days} of logs` }));
      const off = el("button", { class: "btn ghost tiny", type: "button", text: "Remove…", title: `Make line ${x.line} a comment, so it counts no more` });
      off.addEventListener("click", async () => {
        if (!off.classList.contains("confirm")) {
          off.classList.add("confirm");
          off.textContent = `Remove line ${x.line}?`;
          return;
        }
        off.disabled = true;
        status.className = "muted";
        status.textContent = `Removing line ${x.line}…`;
        try {
          await api("/api/allowlist/remove", { line: x.line, text: x.text });
          reloadShown();
          await openAllowReview();
          $("allow-body").querySelector('[role="status"]').textContent = `Line ${x.line} is a comment now: ${x.text}`;
        } catch (e) {
          status.className = "panel-error";
          status.textContent = sentence(e.message);
          off.disabled = false;
        }
      });
      const last = x.last_seen ? fmtWhen(parseTs(x.last_seen)) : "–";
      return el("tr", { class: x.expired || x.stale ? "dim" : "" },
        el("td", { class: "n", text: String(x.line) }),
        el("td", { class: "wrap" }, el("code", { text: x.text }), " ", ...tags),
        el("td", { class: "n", text: fmtInt(x.requests) }),
        el("td", { class: "n", text: fmtInt(x.clients) }),
        el("td", { text: last }),
        el("td", {}, off));
    });
    const table = el("table", { class: "mini allow-review" },
      el("thead", {}, el("tr", {}, ...["Line", "Entry", "Requests", "Clients", `Last matched (${days})`, ""].map((h, i) => el("th", { class: i === 0 || i === 2 || i === 3 ? "n" : "", text: h })))),
      el("tbody", {}, ...rows));
    const aws = el("button", { class: "btn small", type: "button", text: "Compare with AWS…", title: "Whether the IP sets that a rule on countries leaves alone still say the same as this list", onclick: () => { allowDlg.close(); openKnown(); } });
    body.replaceChildren(
      el("p", {}, `The allowlist's entries, with the requests each covered in ${rv.table}, ${rangeText(parseTs(rv.from), parseTs(rv.to))}, and the last it covered in the ${days} up to the newest log.` +
        (stale ? ` ${plural(stale, "entry matches", "entries match")} nothing in that time: each is a blind spot that hides nobody you know of, so take it off unless you expect the client back.` : "")),
      el("p", { class: "muted" }, "From ", el("code", { text: r.file }), ". Each request counts for one entry, the first that covers it. Removing makes the line a comment that says when, so the file keeps a record and the other lines keep their numbers."),
      el("div", { class: "unblock-row" }, aws, el("span", { class: "muted", text: "whether a country rule that leaves these addresses alone still has the same ones" })),
      el("div", { class: "table-wrap" }, table), status);
  }

  // ------------------------------------------------------------ blocklist
  // The suspicious clients of the range and filters on show, as files to
  // block them with. The server writes the files (it checks each address);
  // this only saves them. Nothing here, or in the server, calls AWS.
  const blockDlg = $("block-dlg");
  $("block-close").addEventListener("click", () => blockDlg.close());
  blockDlg.addEventListener("click", (e) => { if (e.target === blockDlg) blockDlg.close(); }); // the backdrop

  // render gets the list, and again, which asks for it another way: focus is
  // the control that did, to go on from.
  let blockSeq = 0;
  async function askBlocklist(title, doing, path, req, render, focus) {
    const body = $("block-body"), seq = ++blockSeq;
    $("block-title").textContent = title;
    body.replaceChildren(el("p", { class: "muted", role: "status", text: doing }));
    if (!blockDlg.open) blockDlg.showModal();
    try {
      const b = await api(path, req);
      if (seq !== blockSeq) return;
      render(b, (more, from) => askBlocklist(title, doing, path, { ...req, ...more }, render, from));
      if (focus && $(focus)) $(focus).focus();
    } catch (e) {
      if (seq === blockSeq) body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
    }
  }

  // scans: on the boards of flows, those who scan for open ports.
  function openBlocklist(scans) {
    const d = dashData, f = d.filter || dash.filter;
    const [one, many] = scans ? ["port scanner", "port scanners"] : ["suspicious client", "suspicious clients"];
    askBlocklist(`Block the ${many}`, `Collecting the ${many}…`, "/api/blocklist", { table: d.table, from: d.from, to: d.to, filter: f }, (b, again) => {
      const where = blockedWhere(b, f);
      renderBlocklist(b, again, `from the ${plural(b.suspects, one, many)} in ${where}`, `None of the ${fmtInt(b.suspects)} ${many} in ${where} can be blocked by address.`);
    });
  }
  const blockedWhere = (b, f) => {
    const filters = LINK_FILTERS.filter((k) => f[k]).map((k) => `${filterLabel(k).toLowerCase()} ${f[k]}`);
    return `${b.table}, ${rangeText(parseTs(b.from), parseTs(b.to))}${filters.length ? ", with " + filters.join(", ") : ""}`;
  };

  // The reported addresses that attacked again, those Reports sent says
  // came back, whatever the range and filters on show.
  function openReportedBlock() {
    askBlocklist("Block the reported addresses that came back", "Looking up which reported addresses came back…", "/api/abuse/blocklist", {}, (b, again) =>
      renderBlocklist(b, again, `from the ${b.suspects === 1 ? "one" : fmtInt(b.suspects)} you reported that attacked again`, b.suspects ? "None of the reported addresses that attacked again can be blocked." : "No reported address attacked again."));
  }

  // A group's network, or those of it that acted together: who else in it
  // visits comes first, as it can be an office or a clinic.
  function blockNetButton(res, r) {
    const v = (c) => r[res.columns.indexOf(c)];
    if (v("filter_key") !== "client_ip") return null;
    const network = String(v("value"));
    const b = el("button", { class: "btn ghost tiny", type: "button", text: "Block…", title: `Who else in ${network} visits, and files to block it, or only those that acted together: local-athena blocks nobody itself` });
    b.addEventListener("click", (e) => { e.stopPropagation(); openNetworkBlock(network); });
    return b;
  }
  function openNetworkBlock(network) {
    const d = dashData, f = d.filter || dash.filter;
    askBlocklist(`Block ${network}`, `Looking for everybody from ${network} in all of the logs…`, "/api/blocklist", { table: d.table, from: d.from, to: d.to, filter: f, network }, (b, again) => {
      const n = b.network, where = blockedWhere(b, f);
      const those = n.acting === 1 ? "the one that acted" : `the ${fmtInt(n.acting)} that acted`;
      renderBlocklist(b, again, n.whole ? `: all of ${n.network}` : `of ${n.network}, from ${those} in ${where}`, `None of ${n.network} can be blocked by address.`, networkParts(b, again, where, those));
    });
  }
  function networkParts(b, again, where, those) {
    const n = b.network;
    const pick = (id, whole, text, off) => {
      const i = el("input", { type: "radio", name: "block-net", id });
      i.checked = n.whole === whole;
      i.disabled = !!off;
      i.addEventListener("change", () => again({ whole }, id));
      return el("label", { class: "dlg-pick", for: id }, i, el("span", {}, text, ...(off ? [el("br"), el("span", { class: "muted", text: off })] : [])));
    };
    const shown = n.clients.length, all = n.acting + n.others;
    return [
      el("p", { text: `${plural(n.acting, "address", "addresses")} of it acted together, or ${n.acting === 1 ? "was" : "were"} suspicious alone, in ${where}. ` +
        (n.others ? `${plural(n.others, "other was", "others were")} seen in any of the logs since ${isoMin(new Date(n.since)).slice(0, 10)}, with ${plural(n.requests, "request", "requests")}, and did nothing of that kind there: they can be people in the same office, clinic or mobile network, and blocking all of it turns them away too.` :
          `Nobody else from it was seen since ${isoMin(new Date(n.since)).slice(0, 10)}, when these logs start.`) }),
      el("fieldset", { class: "dlg-picks" }, el("legend", { text: "Block" }),
        pick("block-net-some", false, n.acting ? `only ${those}` : "only those that acted", !n.acting && "Nobody did, in this range."),
        pick("block-net-all", true, `all of ${n.network}, also the addresses that weren't seen yet`, n.why_not && "It can't be: " + n.why_not + ".")),
      el("div", { class: "abuse-list wide-rows", tabindex: "0", role: "region", "aria-label": "The network's addresses in the logs" }, el("table", {},
        el("thead", {}, el("tr", {}, ...["Address", "What it did", "Requests", "Answered", "First seen (UTC)", "Last seen (UTC)"].map((text) => el("th", { text })))),
        el("tbody", {}, ...n.clients.map((c) => el("tr", {}, el("td", { class: "ip", text: c.client }), el("td", { class: c.what ? "" : "muted", text: c.what ? visible(c.why ? c.what + ": " + c.why : c.what) : "nothing of that kind" }), el("td", { text: fmtInt(c.requests) }),
          el("td", { text: fmtInt(c.answered) }), el("td", { text: isoMin(new Date(c.first)) }), el("td", { text: isoMin(new Date(c.last)) })))))),
      ...(all > shown ? [el("p", { class: "muted", text: `These are the first ${fmtInt(shown)}: all of them are in the CSV.` })] : []),
    ];
  }

  // What the files are for, and of AWS's, what an IP set is for: AWS WAF has
  // those of CloudFront apart.
  const BLOCK_FOR = { aws: "AWS", nginx: "nginx", haproxy: "HAProxy", envoy: "Envoy", traefik: "Traefik", cloudflare: "Cloudflare" };
  const stillWhole = (b) => (b.network ? { whole: b.network.whole } : {});
  function forPick(b, again) {
    const s = el("select", { id: "block-for" }, ...Object.entries(BLOCK_FOR).map(([value, text]) => el("option", { value, text })));
    s.value = b.for;
    s.addEventListener("change", () => again({ for: s.value, ...stillWhole(b) }, "block-for"));
    return el("p", { class: "dlg-scope" }, el("label", { for: "block-for", text: "Files for " }), s);
  }
  function scopePick(b, again) {
    const s = el("select", { id: "block-scope" }, el("option", { value: "regional", text: "load balancers, API Gateway and the like (REGIONAL)" }), el("option", { value: "cloudfront", text: "CloudFront (CLOUDFRONT)" }));
    s.value = b.scope.toLowerCase();
    s.addEventListener("change", () => again({ scope: s.value, ...stillWhole(b) }, "block-scope"));
    return el("p", { class: "dlg-scope" }, el("label", { for: "block-scope", text: "The AWS WAF files are for " }), s);
  }

  function renderBlocklist(b, again, from, none, first = []) {
    const body = $("block-body");
    const n = b.ipv4.length + b.ipv6.length;
    const versions = [b.ipv4.length && `${fmtInt(b.ipv4.length)} IPv4`, b.ipv6.length && `${fmtInt(b.ipv6.length)} IPv6`].filter(Boolean).join(" and ");
    const out = [...first, el("p", { text: (b.network && b.network.whole ? `One network${from}.` : n ? `${fmtInt(n)} ${n === 1 ? "address" : "addresses"} (${versions}) ${from}.` : none) +
      // The reported ones: those that scanned get files for the network too.
      (!b.table && b.scanners.length ? ` ${b.scanners.length === n ? "All" : fmtInt(b.scanners.length)} of them came back scanning for open ports, which AWS WAF never sees: the files for Network Firewall and network ACLs are for ${b.scanners.length === 1 ? "that one" : "those"}.` : "") })];
    if (b.more) out.push(el("p", { text: b.network ? "A block list holds no more than that: the rest are left out." : `There were more than ${fmtInt(b.suspects)}: the rest are left out, as a block list holds at most that many. Narrow the range or the filters to see them.` }));
    if (b.skipped.length) {
      out.push(el("p", { text: `Left out: ${fmtInt(b.skipped.length)}.` }),
        el("ul", { class: "dlg-skipped" }, ...b.skipped.slice(0, 5).map((x) => el("li", {}, el("code", { text: visible(x.client) }), " " + x.why)),
          ...(b.skipped.length > 5 ? [el("li", { text: `and ${fmtInt(b.skipped.length - 5)} more, listed in the CSV` })] : [])));
    }
    out.push(el("div", { class: "dlg-warn", text: "These are leads, not verdicts: look at the evidence before you block anyone. Blocking a shared address (a company proxy, a NAT, a mobile carrier) blocks everyone behind it. local-athena blocks nobody itself: you run the commands." }));
    if (b.scope || b.for !== "aws") out.push(forPick(b, again)); // not for who scans: only AWS's see those
    if (b.scope) out.push(scopePick(b, again));
    out.push(...stepsOf(b));
    body.replaceChildren(...out);
  }

  // The files of a block list, or of one to take off, and what to run with
  // them.
  function stepsOf(b) {
    return [el("ul", { class: "dlg-files" }, ...b.files.map((f) => el("li", {},
      el("button", { class: "btn small", type: "button", text: "Download", title: `Save ${f.name}`, onclick: () => download(f.name, f.type, f.text) }),
      el("span", {}, el("code", { text: f.name }), el("br"), el("span", { class: "what", text: f.what }))))), ...thenOf(b, "Then, where you saved them:")];
  }
  function thenOf(b, first) {
    const out = [];
    if (b.steps.length) out.push(el("p", { text: first }), ...b.steps.flatMap((s) => [el("p", { class: "dlg-step", text: s.what + (s.run.length ? ":" : ".") }), ...(s.run.length ? [cmdBox(s.run.join("\n"))] : [])]));
    if (b.notes.length) out.push(el("ul", { class: "dlg-skipped" }, ...b.notes.map((text) => el("li", { text }))));
    return out;
  }
  function cmdBox(text) {
    const copy = el("button", { class: "btn ghost small", type: "button", text: "Copy", title: "Copy the commands" });
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(text); flash(copy, "Copied"); } catch { flash(copy, "Copy failed"); }
    });
    return el("div", { class: "dlg-cmds" }, el("pre", { text }), copy);
  }

  // A block list that is in use already: who on it still gets through, and
  // who the logs haven't seen for some days, and can come off. The list is
  // what was made here or what AWS prints of it, pasted or from a file, as
  // nothing here asks AWS or anything else.
  const checkDlg = $("check-dlg");
  $("check-close").addEventListener("click", () => checkDlg.close());
  let checkSeq = 0;
  const WAF_LISTS = [["AWS WAF, an IP set for load balancers, API Gateway and the like", "aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope REGIONAL"],
    ["AWS WAF, an IP set for CloudFront", "aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope CLOUDFRONT --region us-east-1"]];
  const FLOW_LISTS = [["AWS Network Firewall, the rule group", "aws network-firewall describe-rule-group --type STATEFUL --rule-group-name local-athena-blocklist"],
    ["A network ACL", "aws ec2 describe-network-acls --network-acl-ids NETWORK_ACL_ID"]];
  const CLOUDFLARE_LIST = ["Cloudflare, with a token that may read the account's filter lists",
    "printf 'Authorization: Bearer %s\\n' \"$CLOUDFLARE_API_TOKEN\" | \\\n  curl -sS -H @- \\\n  https://api.cloudflare.com/client/v4/accounts/ACCOUNT_ID/rules/lists/LIST_ID/items"];
  // openCheck asks for a list, or for a rule on countries; checks the "list" or
  // "rule" that is kept for the alerts at once, or the rule given.
  async function openCheck(kept, rule) {
    const list = el("textarea", { id: "check-list", rows: "7", spellcheck: "false", autocomplete: "off", placeholder: "The file made here, what the command printed, a Terraform file, or just the addresses; or a rule for countries, or their codes, such as BR, VN or only US, CA" });
    const file = el("input", { type: "file", accept: ".json,.txt,.csv,.tf,.conf,.lst,.list,.acl,.yml,.yaml", "aria-label": "A file with the list" });
    const last = el("select", { id: "check-last" }, ...[["3600", "the last hour"], ["86400", "the last 24 hours"], ["604800", "the last 7 days"], ["2592000", "the last 30 days"], ["-1", "all of the logs"]].map(([value, text]) => el("option", { value, text })));
    last.value = "86400";
    const days = el("input", { type: "number", id: "unblock-days", min: "1", max: "3650", value: "30" });
    const goCheck = el("button", { class: "btn primary small", type: "submit", text: "Check the block" });
    const goDays = el("button", { class: "btn small", type: "submit", text: "Look for them" });
    const out = el("div", { class: "unblock-out", role: "status" });
    const bad = (t) => out.replaceChildren(el("p", { class: "panel-error", role: "alert", text: t }));
    const most = 2 ** 20;
    const watch = el("div", { class: "check-kept" });
    $("check-title").textContent = "Check a block you have";
    file.addEventListener("change", async () => {
      const f = file.files[0];
      if (!f) return;
      if (f.size > most) { file.value = ""; return bad("That file is over 1 MB: it holds more than a block list."); }
      list.value = await f.text();
      out.replaceChildren();
    });
    const wrote = String(dashData && dashData.format).toLowerCase();
    const lists = wrote === "cloudflare" ? [CLOUDFLARE_LIST, ...WAF_LISTS, ...FLOW_LISTS] : [...(wrote.startsWith("cloudfront") ? [WAF_LISTS[1], WAF_LISTS[0]] : WAF_LISTS), ...FLOW_LISTS, CLOUDFLARE_LIST];
    const form = el("form", { class: "unblock-form" },
      el("p", {}, "Give a block list you have. These logs then tell who on it still gets through, or who they haven't seen for a while: an address can be somebody else's by then, and come off. For a rule on countries they tell who still gets in from there, and which of your users it turned away."),
      el("details", {}, el("summary", { text: "How to get the list" }), el("p", { class: "dlg-step", text: "For nginx, HAProxy, Envoy or Traefik, give the file with the addresses, such as the one Block… made." }),
        el("p", { class: "dlg-step", text: "For countries, give the rule as the AWS console's JSON editor has it, its Terraform, the expression of Cloudflare's rule, or just the two letters of each, with the word only in front for a rule that lets in no others." }), ...lists.flatMap(([what, cmd]) => [el("p", { class: "dlg-step", text: what + ":" }), cmdBox(cmd)])),
      el("label", { for: "check-list", text: "The block list, or the countries" }), list,
      el("div", { class: "unblock-row" }, el("span", { class: "muted", text: "or a file:" }), file),
      el("div", { class: "unblock-row" }, el("label", { for: "check-last", text: "Who still got through in" }), last, goCheck),
      el("div", { class: "unblock-row" }, el("label", { for: "unblock-days", text: "Who wasn't seen for" }), days, "days", goDays));
    days.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); form.requestSubmit(goDays); } });
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const off = e.submitter === goDays, n = Number(days.value), seq = ++checkSeq;
      if (!list.value.trim()) { bad("Give the block list first."); return list.focus(); }
      if (list.value.length > most) return bad("That is over 1 MB: more than a block list.");
      if (off && !(Number.isInteger(n) && n >= 1 && n <= 3650)) { bad("Give a number of days from 1 to 3650."); return days.focus(); }
      goCheck.disabled = goDays.disabled = true;
      out.replaceChildren(el("p", { class: "muted", text: `Looking for them in ${off || last.value === "-1" ? "all of " : ""}the logs…` }));
      try {
        const text = list.value, got = off ? renderUnblock(await api("/api/unblock", { list: text, days: n })) : await checked({ list: text });
        if (seq === checkSeq) out.replaceChildren(...got);
      } catch (err) {
        if (seq === checkSeq) bad(sentence(err.message));
        if (seq === checkSeq && err.kind === "known_good" && canAllow()) {
          const given = list.value;
          out.replaceChildren(el("p", { text: "Those are the known-good addresses that a rule on countries leaves alone, and no block list." }),
            el("div", { class: "unblock-row" }, el("button", { class: "btn small", type: "button", text: "Compare them with the allowlist", onclick: () => openKnown(given) })));
        }
      }
      goCheck.disabled = goDays.disabled = false;
    });
    const checked = async (which) => {
      const c = await api("/api/blockcheck", { ...which, last: Number(last.value) });
      return [...renderCheck(c), ...(which.list ? keepRow(which.list, c) : [])];
    };
    const checkKept = async (countries) => {
      const seq = ++checkSeq;
      goCheck.disabled = goDays.disabled = false;
      out.replaceChildren(el("p", { class: "muted", text: `Looking for them in ${last.value === "-1" ? "all of " : ""}the logs…` }));
      try { const got = await checked({ kept: true, countries }); if (seq === checkSeq) out.replaceChildren(...got); } catch (err) { if (seq === checkSeq) bad(sentence(err.message)); }
    };
    // The list and the rule on countries that are kept: what of them, and
    // whether an alert tells of it.
    const showKept = (now) => {
      keptNow = now;
      const { kept: k, rule: r, problem, rule_problem: amiss } = now, since = (x) => `since ${isoMin(new Date(x.since))} UTC. `;
      const row = (countries, x) => {
        const row = el("div", { class: "unblock-row" }, el("button", { class: "btn small", type: "button", text: countries ? "Check that rule" : "Check that one", title: `Who ${countries ? "it is for" : "on it"} still got through, in the time chosen below`, onclick: () => checkKept(countries) }));
        if (isOwner() && !x.file) row.append(el("button", { class: "btn ghost small", type: "button", text: "Stop watching it", onclick: async (e) => {
          e.target.disabled = true;
          try { showKept(await api("/api/blocklist/forget", { countries })); list.focus(); } catch (err) { e.target.disabled = false; bad(sentence(err.message)); }
        } }));
        return row;
      };
      watch.replaceChildren(...(k ? [el("p", {}, el("b", { text: "A block list is watched: " }), `${plural(k.addresses, "address or network", "addresses and networks")}, ${k.file ? "from the file --blocklist names, " : ""}${since(k)}`,
        k.watched ? "You get an alert when one of them still gets in, and the digest says so." : "The digest says when one of them still gets in. For an alert too, start local-athena with --follow --alert blocklist (or --alert security)."), row(false, k)] : []),
      ...(r ? [el("p", {}, el("b", { text: "A country rule is watched: " }), `${r.only ? "only " + namesOf(r.countries) + (r.countries.length === 1 ? " gets in" : " get in") : namesOf(r.countries) + (r.countries.length === 1 ? " is blocked" : " are blocked")}, ${r.file ? "by --country-rule, " : ""}${since(r)}`,
        r.watched ? "You get an alert when somebody from a country it blocks still gets in, or when it may have turned away one of your users, and the digest says so." : "The digest says when a country it blocks still gets in, and when it may have turned away one of your users. For an alert too, start local-athena with --follow --alert blockedcountries,turnedaway (or --alert security)."), row(true, r)] : []),
      ...(isOwner() && !k && !r && problem ? [el("p", { class: "muted", text: `No list can be kept for an alert: ${problem}.` })] : isOwner() && !r && amiss && amiss !== problem ? [el("p", { class: "muted", text: `No country rule can be kept for an alert: ${amiss}.` })] : []));
    };
    const keepRow = (text, c) => {
      const was = c.countries ? keptNow.rule : keptNow.kept, what = c.countries ? "rule" : "list";
      if (!isOwner() || (c.countries ? keptNow.rule_problem : keptNow.problem) || was && was.file) return [];
      const from = el("select", { id: "keep-from" }, el("option", { value: "", text: "from now on" }), el("option", { value: c.from, text: `since ${isoMin(new Date(c.from))} UTC, as above` }));
      const go = el("button", { class: "btn small", type: "button", text: `Watch this ${what}${was ? " instead" : ""}` });
      const said = el("span", { class: "muted", role: "status" });
      go.addEventListener("click", async () => {
        go.disabled = true;
        try {
          showKept(await api("/api/blocklist/keep", { list: text, from: from.value }));
          said.textContent = "It is watched.";
        } catch (err) { go.disabled = false; said.textContent = sentence(err.message); }
      });
      return [el("p", { text: c.countries ? "local-athena can keep this rule, on this computer, and tell when somebody from a country it blocks still gets in, or when it may have turned away one of your users:" : "local-athena can keep this list, on this computer, and tell when somebody on it still gets in:" }), el("div", { class: "unblock-row" }, el("label", { for: "keep-from", text: "Tell of what gets in" }), from, go, said)];
    };
    let keptNow = {};
    const seq = ++checkSeq;
    $("check-body").replaceChildren(watch, form, out);
    if (!checkDlg.open) checkDlg.showModal();
    list.focus();
    let now = {};
    try { now = await api("/api/blocklist/kept"); } catch { /* it can be checked all the same */ }
    if (seq !== checkSeq && !watch.isConnected) return; // opened again
    showKept(now);
    if (seq !== checkSeq) return;
    if (rule) { list.value = rule; return form.requestSubmit(goCheck); }
    if (kept === "rule" ? now.rule : kept && now.kept) checkKept(kept === "rule");
  }

  // Who opened a record, whose path the person gives. The path can say whom
  // it is about, so it goes to this server and nowhere else: not in the
  // address bar, the history, the browser's storage or the file. Only for the
  // owner, as it finds what --hide-paths hides too, for who has the path.
  const openedDlg = $("opened-dlg");
  let openedSeq = 0, openedStays = false;
  $("opened-close").addEventListener("click", () => openedDlg.close());
  $("dash-opened").addEventListener("click", () => openOpened());
  // The path goes with the dialog, unless it closed to show someone on it.
  openedDlg.addEventListener("close", () => { if (!openedStays) { openedSeq++; $("opened-body").replaceChildren(); } openedStays = false; });
  // The logs of requests with a path, as the server has them.
  const openedLogs = () => logTables().filter((t) => t.dashboard && !TABLE_BOARD[t.table]);
  const canOpened = () => isOwner() && openedLogs().length > 0;
  const openedSpan = (attrs) => el("select", attrs, ...[["0", "all of the logs"], ["86400", "the last 24 hours"], ["604800", "the last 7 days"], ["2592000", "the last 30 days"]].map(([value, text]) => el("option", { value, text })));
  // What a line of either list says: how sure the user is, and the rest.
  const openedSure = { named: "", likely: "likely", maybe: "maybe", doubt: "doubtful" };
  const openedUnder = (text) => text ? [el("br"), el("span", { class: "muted", text: visible(text) })] : [];
  const openedWhen = (o) => [o.last.slice(0, 10), ...openedUnder(o.first.slice(11, 16) === o.last.slice(11, 16) ? o.last.slice(11, 16) : `${o.first.slice(11, 16)} – ${o.last.slice(11, 16)}`)];
  const openedFrom = (o) => [o.geo && (o.geo.country || o.geo.asn) ? geoText(o.geo) : "", o.cloud].filter(Boolean).join(" · ");
  const openedCount = (o) => [fmtInt(o.requests), ...openedUnder(o.methods && !/^GET \d+$/.test(o.methods) ? o.methods : ""), ...(o.refused ? [el("br"), el("span", { class: "bad", text: o.refused === o.requests ? "got an error" : `${fmtInt(o.refused)} got an error` })] : []), ...openedUnder(o.elsewhere ? `${o.elsewhere === o.requests ? "" : fmtInt(o.elsewhere) + " "}sent to another page` : "")];
  // openedSave has the list v that url gave for asked as a file, with labels
  // while redaction is on.
  function openedSave(url, asked, v, title, [labels, plain]) {
    const save = el("button", { class: "btn small share", type: "button", text: "Save as CSV", title }), said = el("span", { class: "muted", role: "status" });
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        const f = (redactOn ? await api(url, { ...asked, redact: true }) : v).file;
        download(f.name, f.type, f.text);
        said.textContent = redactOn ? labels : plain;
      } catch (err) { said.textContent = sentence(err.message); }
      save.disabled = false;
    });
    return el("div", { class: "unblock-row" }, save, said);
  }
  // number is a watched record's, whose path nobody here knows.
  function openOpened(path, number) {
    if (!path && !number && $("opened-body").firstChild) { openedDlg.showModal(); return $("opened-path").focus(); } // as it was left
    const box = el("input", { type: "text", id: "opened-path", spellcheck: "false", autocomplete: "off", autocapitalize: "off", maxlength: "8192", placeholder: "/patients/17, or the page's whole address" });
    const last = openedSpan({ id: "opened-last" });
    const logs = openedLogs(), log = el("select", { id: "opened-log" }, el("option", { value: "", text: logs.length === 2 ? "both logs" : `all ${fmtInt(logs.length)} logs` }), ...logs.map((t) => el("option", { value: t.table, text: logName(t.table) })));
    const go = el("button", { class: "btn primary small", type: "submit", text: "Look it up" });
    const out = el("div", { class: "unblock-out", role: "status" });
    const bad = (t) => out.replaceChildren(el("p", { class: "panel-error", role: "alert", text: t }));
    // The records that are watched, by number: their paths are kept nowhere.
    const list = el("div", { class: "watched-list" }), watchSaid = el("p", { class: "watched-said", role: "status" });
    const note = el("input", { type: "text", id: "watched-note", maxlength: "200", autocomplete: "off", placeholder: "such as ticket 4711; no name" });
    const watchIt = el("button", { class: "btn small", type: "button", text: "Watch it" });
    const watchRow = el("div", { class: "watched-add hidden" },
      el("p", { text: "From now on the digest says when somebody opens this record, or anything under its path, and so does an alert where the rule watched is on. The path isn't kept: the record gets a number, and a code local-athena knows it by. Note which one it is, for yourself:" }),
      el("div", { class: "unblock-row" }, el("label", { for: "watched-note", text: "Note" }), note, watchIt, el("button", { class: "btn ghost small", type: "button", text: "Cancel", onclick: () => { watchRow.classList.add("hidden"); box.focus(); } })));
    const watch = el("button", { class: "btn small", type: "button", text: "Watch it…", title: "Be told when somebody opens this record from now on", onclick: () => {
      if (!box.value.trim()) { bad("Give the record's path first."); return box.focus(); }
      watchRow.classList.remove("hidden");
      note.focus();
    } });
    const showWatched = (w) => {
      if (!w.records.length) return list.replaceChildren();
      const row = (r) => {
        const gone = el("button", { class: "btn ghost tiny", type: "button", text: "Remove", onclick: async () => {
          if (!window.confirm(`Stop watching record ${r.number}${r.note ? ` (${r.note})` : ""}?\n\nIts path isn't kept, so to watch it again you need the path.`)) return;
          gone.disabled = true;
          try { showWatched(await api("/api/watched/remove", { number: r.number })); watchSaid.textContent = `Record ${r.number} isn't watched any more.`; box.focus(); } catch (err) { gone.disabled = false; watchSaid.textContent = sentence(err.message); }
        } });
        return el("tr", {}, el("td", { class: "still", text: `Record ${r.number}` }), el("td", { class: "still", text: r.added.slice(0, 10) }), el("td", { class: "wrap", text: visible(r.note || "") }),
          el("td", { class: "watched-do" }, el("button", { class: "btn tiny", type: "button", text: "Who opened it", onclick: () => lookUp({ watched: r.number }) }), " ", gone));
      };
      list.replaceChildren(el("h3", { text: `Watched records (${fmtInt(w.records.length)})` }),
        ...(w.problem ? [el("p", { class: "panel-error", role: "alert", text: sentence(w.problem) })] : []),
        el("div", { class: "abuse-list check-list", tabindex: "0", role: "region", "aria-label": "Watched records" }, el("table", {},
          el("thead", {}, el("tr", {}, ...["Number", "Since", "Note", ""].map((text) => el("th", { text })))), el("tbody", {}, ...w.records.map(row)))),
        el("p", { class: "muted", text: (w.alert ? "You get an alert when somebody opens one, and the digest says who did." : "The digest says who opened one. For an alert too, start local-athena with --follow --alert watched (or --alert security).") + (w.hidden ? " Paths are hidden in these logs, so this works for what is read from when a record was added." : "") }));
    };
    watchIt.addEventListener("click", async () => {
      watchIt.disabled = true;
      try {
        const w = await api("/api/watched/add", { path: box.value.trim(), note: note.value.trim() });
        showWatched(w);
        watchSaid.textContent = w.was ? `It was watched already, as record ${w.number}.` : `It is watched now, as record ${w.number}.`;
        watchRow.classList.add("hidden");
        note.value = "";
        out.replaceChildren();
      } catch (err) { watchSaid.textContent = sentence(err.message); }
      watchIt.disabled = false;
    });
    note.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); if (!watchIt.disabled) watchIt.click(); } });
    box.addEventListener("input", () => { watchSaid.textContent = ""; });
    const form = el("form", { class: "unblock-form" },
      el("p", {}, "Give the path of a patient's page, a document or another record, and the logs tell which users and addresses asked for it, and when. End it in ", el("code", { text: "/*" }), " for everything under it."),
      el("label", { for: "opened-path", text: "The record's path" }), box,
      el("div", { class: "unblock-row" }, el("label", { for: "opened-last", text: "Look in" }), last, ...(logs.length > 1 ? [el("label", { for: "opened-log", text: "of" }), log] : []), go, watch),
      watchRow, watchSaid,
      el("details", {}, el("summary", { text: "What this can tell, and what it can't" }), el("ul", { class: "dlg-skipped" },
        el("li", { text: "The logs of requests have addresses. The names come from the application's log in CloudWatch Logs: whom it named at the same address in the 12 hours before, and with the same browser where there are several. People share addresses, so a name says who may have opened it, not who did." }),
        el("li", { text: "A query is left out, but for a parameter that says which record it is, such as patientId=17." }),
        el("li", { text: "A path that is hidden in these logs is found by a code each request for one has. Other records can have the same code, so each line says how likely it is to be another." }),
        el("li", { text: "What you type isn't kept, and isn't in the file you can save." }))));
    const lookUp = async (which) => {
      const seq = ++openedSeq, asked = { ...which, last: Number(last.value), table: log.value };
      go.disabled = true;
      out.replaceChildren(el("p", { class: "muted", text: `Looking for ${which.watched ? "record " + which.watched : "it"} in ${asked.last ? "" : "all of "}the logs…` }));
      out.scrollIntoView({ block: "nearest" });
      try {
        const v = await api("/api/opened", asked);
        if (seq === openedSeq) { out.replaceChildren(...renderOpened(v, asked)); out.scrollIntoView({ block: "nearest" }); }
      } catch (err) { if (seq === openedSeq) bad(sentence(err.message)); }
      go.disabled = false;
    };
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!box.value.trim()) { bad("Give the record's path first."); return box.focus(); }
      lookUp({ path: box.value.trim() });
    });
    $("opened-body").replaceChildren(form, list, out);
    if (!openedDlg.open) openedDlg.showModal();
    box.focus();
    api("/api/watched").then(showWatched, () => watch.classList.add("hidden")); // none can be kept here
    if (path) { box.value = path; form.requestSubmit(go); } else if (number) lookUp({ watched: number });
  }
  function renderOpened(v, asked) {
    const shown = v.opens.slice(0, 200), all = v.opens.length + (v.more_opens || 0), many = v.logs.length > 1;
    const [first, ...rest] = v.says, out = [el("p", {}, el("b", { text: visible(first) }), ` Looked at ${v.logs.length > 3 ? `all ${fmtInt(v.logs.length)} logs of requests` : v.logs.map((l) => logName(l.table)).join(", ")}, ${rangeText(new Date(v.from), new Date(v.to))}.`), ...rest.map((text) => el("p", { text: visible(text) }))];
    if (!shown.length) return out;
    const away = (who) => () => { openedStays = true; openedDlg.close(); openClient(who); };
    const under = openedUnder, sure = openedSure;
    const chance = (p) => p < 0.01 ? "under 1%" : p > 0.99 ? "over 99%" : Math.round(p * 100) + "%";
    const cols = [
      ["When (UTC)", "still", openedWhen],
      ["Who", "", (o) => o.user ? [o.user.includes("{hidden}") ? o.user : el("button", { type: "button", class: "digest-ip", text: visible(o.user), title: "Everything the logs say about this user", onclick: away("user:" + o.user) }), ...(sure[o.sure] ? [" ", el("span", { class: "sure " + o.sure, text: sure[o.sure] })] : []), ...under(o.says)] : [el("span", { class: "muted", text: "not named" })]],
      ["From", "", (o) => [cleanClient(o.client) ? el("button", { type: "button", class: "digest-ip", text: o.client, title: "Everything the logs say about it", onclick: away(o.client) }) : visible(o.client), ...under(openedFrom(o))]],
      ["Browser", "", (o) => [visible(o.browser || "")]],
      ...(v.under || asked.watched && v.opens.some((o) => o.path) ? [["Asked for", "long", (o) => [el("code", { text: visible(o.path || "") }), ...under(o.paths > 1 ? `and ${fmtInt(o.paths - 1)} more` : "")]]] : []),
      ["Requests", "n", openedCount],
      ...(v.hidden ? [["Another record", "n", (o) => [o.other ? chance(o.other) : ""], "How likely it is that this was for another record, whose code is the same by chance"]] : []),
      ...(many ? [["In", "still", (o) => [logName(o.table)]]] : []),
    ];
    out.push(el("div", { class: "abuse-list wide-rows check-list tall", tabindex: "0", role: "region", "aria-label": "Who opened the record" }, el("table", {},
      el("thead", {}, el("tr", {}, ...cols.map(([text, cls, , title]) => el("th", { class: cls, text, ...(title ? { title } : {}) })))),
      el("tbody", {}, ...shown.map((o) => el("tr", {}, ...cols.map(([, cls, cell]) => el("td", { class: cls }, ...cell(o)))))))));
    if (all > shown.length) out.push(el("p", { class: "muted", text: `These are the newest ${fmtInt(shown.length)} of ${fmtInt(all)}: ${v.more_opens ? `the newest ${fmtInt(v.opens.length)} are in the file. Pick a shorter time for the others.` : "all of them are in the file."}` }));
    if (v.users) out.push(el("p", { class: "muted", text: "People share addresses, so a name says who may have opened it, not who did." }));
    out.push(openedSave("/api/opened", asked, v, "A line for each user, address and day. The path isn't in it", ["Saved, with labels in place of names and addresses.", "Saved. It has the names and addresses above."]));
    return out;
  }
  // userRecords is what a user opened, for their page: the other way around,
  // and looked up once the page is there, as it takes longer. Only for the
  // owner too: it is a list of records, and of who was in them.
  function userRecords(name) {
    const panel = tracePanel("Records they opened", ""), says = el("div", {}), out = el("div", { class: "user-records" }), last = openedSpan({ "aria-label": "Which of the logs to look in" });
    let seq = 0;
    const find = async () => {
      const mine = ++seq, asked = { user: name, last: Number(last.value) };
      says.replaceChildren(el("p", { class: "panel-hint", role: "status", text: "Looking for them in the logs of requests…" }));
      try {
        const v = await api("/api/user-opened", asked);
        if (mine === seq) { says.replaceChildren(...v.says.map((text, i) => el("p", { class: i ? "panel-hint" : "trace-says", text: visible(text) }))); out.replaceChildren(...renderUserRecords(v, asked)); }
      } catch (err) { if (mine === seq) { out.replaceChildren(); says.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(err.message) })); } }
    };
    last.addEventListener("change", find);
    panel.querySelector(".panel-head").append(last);
    panel.append(el("div", { class: "panel-hint", text: "Patients' pages, documents and others of which this user is likely the one who asked for them: the application's log named them last at that address in the 12 hours before, with the same browser where it named several. People share addresses, so it may have been someone else. A record is a document, or a page with a number or an ID in its path." }), says, out);
    find();
    return panel;
  }
  function renderUserRecords(v, asked) {
    if (!v.opens.length) return [];
    const all = v.opens.length + (v.more_opens || 0), many = v.logs.filter((l) => l.requests).length > 1, few = 25;
    const cols = [
      ["When (UTC)", "still", openedWhen],
      ["Record", "ip", (o) => [el("code", { text: visible(o.path) }), ...(o.path.includes("{hidden}") ? [] : [" ", el("button", { type: "button", class: "btn ghost tiny", text: "Who else", title: "Everyone who asked for this record", onclick: () => openOpened(o.path) })])]],
      ["Requests", "n", openedCount],
      ["How sure", "", (o) => [...(openedSure[o.sure] ? [el("span", { class: "sure " + o.sure, text: openedSure[o.sure] })] : []), ...openedUnder(o.says)]],
      ["From", "", (o) => [visible(o.client), ...openedUnder([openedFrom(o), o.browser].filter(Boolean).join(" · "))]],
      ...(many ? [["In", "still", (o) => [logName(o.table)]]] : []),
    ];
    const rows = (list) => list.map((o) => el("tr", {}, ...cols.map(([, cls, cell]) => el("td", { class: cls }, ...cell(o)))));
    const body = el("tbody", {}, ...rows(v.opens.slice(0, few))), out = [el("div", { class: "abuse-list wide-rows check-list tall", tabindex: "0", role: "region", "aria-label": "Records they opened" }, el("table", {}, el("thead", {}, el("tr", {}, ...cols.map(([text, cls]) => el("th", { class: cls === "ip" ? "" : cls, text })))), body))];
    if (v.opens.length > few) out.push(el("button", { type: "button", class: "btn small", text: `Show all ${fmtInt(v.opens.length)}`, onclick: (e) => { body.append(...rows(v.opens.slice(few))); e.currentTarget.remove(); } }));
    if (all > v.opens.length) out.push(el("p", { class: "panel-hint", text: `These are the newest ${fmtInt(v.opens.length)} of ${fmtInt(all)} lines. Pick a shorter time for the others.` }));
    out.push(openedSave("/api/user-opened", asked, v, "A line for each record, address and day. It has the paths", ["Saved, with labels and patterns in place of names, addresses and paths.", "Saved. It has the paths above, which can say whom a record is about."]));
    return out;
  }

  // The IP sets in AWS that a rule on countries leaves alone, next to the
  // allowlist they were made from: who went on it since and may be blocked, and
  // who is off it and still gets past the rule. They are given as the AWS CLI
  // prints them, as nothing here asks AWS. Only for the owner, as the allowlist
  // is.
  const knownCmd = (scope) => `aws wafv2 list-ip-sets ${scope} \\\n  --query "IPSets[?starts_with(Name, 'local-athena-known-good')].[Name,Id]" --output text |\nwhile read -r name id; do\n  aws wafv2 get-ip-set ${scope} --name "$name" --id "$id" </dev/null\ndone`;
  async function openKnown(given) {
    const list = el("textarea", { id: "known-list", rows: "7", spellcheck: "false", autocomplete: "off", placeholder: "What the command printed, for all of the IP sets at once; or the Terraform file with them" });
    const file = el("input", { type: "file", accept: ".json,.txt,.tf", "aria-label": "A file with the IP sets" });
    const last = el("select", { id: "known-last" }, ...[["86400", "the last 24 hours"], ["604800", "the last 7 days"], ["2592000", "the last 30 days"], ["-1", "all of the logs"]].map(([value, text]) => el("option", { value, text })));
    last.value = "604800";
    const go = el("button", { class: "btn primary small", type: "submit", text: "Compare" });
    const out = el("div", { class: "unblock-out", role: "status" }), watch = el("div", { class: "check-kept" }), most = 2 ** 20;
    const bad = (t) => out.replaceChildren(el("p", { class: "panel-error", role: "alert", text: t }));
    const wasOpen = ++checkSeq;
    $("check-title").textContent = "Compare the allowlist with AWS";
    file.addEventListener("change", async () => {
      const f = file.files[0];
      if (!f) return;
      if (f.size > most) { file.value = ""; return bad("That file is over 1 MB: it holds more than IP sets."); }
      list.value = await f.text();
      out.replaceChildren();
    });
    const front = String(dashData && dashData.format).toLowerCase().startsWith("cloudfront"), steps = [["For load balancers, API Gateway and the like", "--scope REGIONAL"], ["For CloudFront", "--scope CLOUDFRONT --region us-east-1"]];
    const form = el("form", { class: "unblock-form" },
      el("p", {}, "A rule on countries that leaves your known-good addresses alone has them in IP sets in AWS, which nobody changes when the allowlist does. Give those, and this says who is missing from them, and may be blocked, and who still gets past the rule and shouldn't."),
      el("details", {}, el("summary", { text: "How to get them" }), ...(front ? steps.reverse() : steps).flatMap(([what, scope]) => [el("p", { class: "dlg-step", text: what + ":" }), cmdBox(knownCmd(scope))]),
        el("p", { class: "dlg-step", text: "That is for those named as the rule made here has them. For others, give what aws wafv2 get-ip-set prints of each, one after another. Put the rule's JSON after them to compare the networks it leaves alone by number (asn:) as well." })),
      el("label", { for: "known-list", text: "The IP sets" }), list,
      el("div", { class: "unblock-row" }, el("span", { class: "muted", text: "or a file:" }), file),
      el("div", { class: "unblock-row" }, el("label", { for: "known-last", text: "Count what was blocked in" }), last, go));
    let now = {};
    const compare = async (which) => {
      const seq = ++checkSeq;
      go.disabled = true;
      out.replaceChildren(el("p", { class: "muted", text: "Comparing them…" }));
      try {
        const d = await api("/api/allowlist/compare", { ...which, last: Number(last.value) });
        if (seq === checkSeq) out.replaceChildren(...renderKnown(d), ...(which.sets ? keep(which.sets) : []));
      } catch (err) { if (seq === checkSeq) bad(sentence(err.message)); }
      go.disabled = false;
    };
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!list.value.trim()) { bad("Give the IP sets first."); return list.focus(); }
      if (list.value.length > most) return bad("That is over 1 MB: more than IP sets.");
      compare({ sets: list.value });
    });
    const showKept = (r) => {
      now = r;
      const k = r.kept;
      if (!k) return watch.replaceChildren();
      const row = el("div", { class: "unblock-row" }, el("button", { class: "btn small", type: "button", text: "Compare with those", onclick: () => compare({ kept: true }) }));
      if (!k.file) row.append(el("button", { class: "btn ghost small", type: "button", text: "Stop watching them", onclick: async (e) => {
        e.target.disabled = true;
        try { showKept(await api("/api/allowlist/known/forget", {})); list.focus(); } catch (err) { e.target.disabled = false; bad(sentence(err.message)); }
      } }));
      watch.replaceChildren(el("p", {}, el("b", { text: "IP sets are watched: " }), `${plural(k.sets.length, "IP set", "IP sets")} with ${plural(k.addresses, "address or network", "addresses and networks")}, ${k.file ? "from the file --known-good-sets names, " : ""}as they were ${isoMin(new Date(k.kept))} UTC. The digest says when they and the allowlist don't match, in numbers and without addresses.`), row);
    };
    const keep = (sets) => {
      if (now.problem || now.kept && now.kept.file) return [];
      const b = el("button", { class: "btn small", type: "button", text: `Watch these IP sets${now.kept ? " instead" : ""}` }), said = el("span", { class: "muted", role: "status" });
      b.addEventListener("click", async () => {
        b.disabled = true;
        try { showKept(await api("/api/allowlist/known/keep", { sets })); said.textContent = "They are watched."; } catch (err) { b.disabled = false; said.textContent = sentence(err.message); }
      });
      return [el("p", { text: "local-athena can keep these, on this computer, and the daily digest then says when the allowlist and they don't match any more. It knows them as they are in what you gave: once you have changed them in AWS, give them again." }), el("div", { class: "unblock-row" }, b, said)];
    };
    $("check-body").replaceChildren(watch, form, out);
    if (!checkDlg.open) checkDlg.showModal();
    list.focus();
    let r = {};
    try { r = await api("/api/allowlist/known"); } catch { /* they can be compared all the same */ }
    if (!watch.isConnected) return; // opened again
    showKept(r);
    if (wasOpen !== checkSeq) return;
    if (given) { list.value = given; form.requestSubmit(go); } else if (r.kept) compare({ kept: true });
  }
  function renderKnown(d) {
    const miss = d.missing, left = d.left, sets = d.sets.length === 1 ? "the IP set" : "the IP sets", isnt = (n) => (n === 1 ? "isn't" : "aren't");
    const out = [el("p", {}, el("b", { class: miss.length || left.length ? "bad" : "", text: miss.length || left.length ? "They don't match. " : "They match. " }),
      `Of the ${plural(d.entries, "entry", "entries")} of the allowlist with an address, ${miss.length ? fmtInt(miss.length) : "none"} ${miss.length ? isnt(miss.length) : "is missing"} ${miss.length ? "in" : "from"} ${sets}. `,
      left.length ? `${plural(left.length, "address", "addresses")} in ${d.sets.length === 1 ? "it" : "them"} ${isnt(left.length)} on the allowlist.` : `All that ${d.sets.length === 1 ? "is in it" : "is in them"} is on the allowlist.`)];
    const during = d.to ? rangeText(parseTs(d.from), parseTs(d.to)) : "";
    const ip = (a) => (/\/|^(list|asn):/.test(a) ? a : el("button", { type: "button", class: "digest-ip", text: a, title: "Everything the logs say about it", onclick: () => { checkDlg.close(); openClient(a); } }));
    const table = (label, heads, rows) => [el("div", { class: "abuse-list wide-rows check-list", tabindex: "0", role: "region", "aria-label": label }, el("table", {},
      el("thead", {}, el("tr", {}, ...heads.map(([text, n]) => el("th", { class: n ? "n" : "", text })))), el("tbody", {}, ...rows.slice(0, 200)))),
    ...(rows.length > 200 ? [el("p", { class: "muted", text: "These are the first 200: all of them are in the CSV." })] : [])];
    const entry = (x) => (x.line ? [`line ${x.line}`, ...(x.text !== x.address ? [": ", el("code", { text: visible(x.text) })] : [])] : []);
    if (miss.length) {
      out.push(el("h3", { class: "rule-part", text: "On the allowlist, and not in the IP sets" }), el("p", { class: "muted", text: "The rule blocks these as anybody else from their country." + (during ? ` ${d.stopped ? plural(d.stopped, "request", "requests") : "No request"} from them ${d.stopped === 1 || !d.stopped ? "was" : "were"} blocked in ${during}, by any rule.` : "") }),
        ...table("On the allowlist, and not in the IP sets", [["Address"], ["Entry"], ["Country"], ...(during ? [["Blocked", 1], ["Last (UTC)"]] : []), [""]], miss.map((x) => el("tr", {}, el("td", { class: "ip" }, ip(x.address)), el("td", {}, ...entry(x)),
          el("td", {}, ...(x.country ? [countryName(x.country), ...(x.blocked ? [el("br"), el("span", { class: "bad", text: "the rule blocks it" })] : [])] : [])),
          ...(during ? [el("td", { class: "n" + (x.stopped ? " bad" : ""), text: fmtInt(x.stopped || 0) }), el("td", { text: x.last_stopped ? isoMin(new Date(x.last_stopped)) : "" })] : []),
          el("td", { text: [x.of ? `${fmtInt(x.ranges)} of its ${fmtInt(x.of)} ranges` : x.part ? "a part of it is in them" : "", x.no_set ? "no IP set for its version" : ""].filter(Boolean).join("; ") })))));
    }
    if (left.length) {
      const why = (x) => x.why === "ended" ? [`Its entry ran out on ${x.until}`, ", ", ...entry(x)] : x.why === "wider" ? ["The allowlist has only a part of it" + ((x.known || []).length ? ", such as " + x.known.join(", ") : "")] : ["The allowlist doesn't have it"];
      out.push(el("h3", { class: "rule-part", text: "In the IP sets, and not on the allowlist" }), el("p", { class: "muted", text: "These still get past the rule on countries." }),
        ...table("In the IP sets, and not on the allowlist", [["Address"], ["In"], ["Why"], [""]], left.map((x) => el("tr", {}, el("td", { class: "ip" }, ip(x.address)), el("td", { text: x.set || (x.address.startsWith("asn:") ? "the rule" : "") }), el("td", {}, ...why(x)),
          el("td", {}, ...(x.why === "gone" && !/\/|^asn:/.test(x.address) ? [el("button", { class: "btn ghost tiny", type: "button", text: "Known good…", title: "Put it on the allowlist, to keep it in the IP set", onclick: () => openAllow(x.address) })] : []))))));
    }
    if (d.files.length) out.push(el("h3", { class: "rule-part", text: "To put it right" }), ...stepsOf(d), el("div", { class: "dlg-warn", text: "local-athena changes nothing in AWS itself: you run the commands. Look at who is taken off first." }));
    else if (d.notes.length) out.push(...thenOf({ steps: [], notes: d.notes }, ""));
    return out;
  }

  // namesOf lists countries as a sentence has them.
  const namesOf = (codes) => { const n = codes.map((c) => countryName(c)); return n.length > 1 ? n.slice(0, -1).join(", ") + " and " + n[n.length - 1] : n[0]; };
  const unreadNote = (n) => el("p", { class: "dlg-warn", text: `${plural(n, "entry looks", "entries look")} like an address and can't be read as one: ${n === 1 ? "it is" : "they are"} left as ${n === 1 ? "it is" : "they are"}.` });
  function renderCheck(c) {
    const all = c.addresses.length, shown = c.addresses.slice(0, 200), seen = c.through + c.stopped;
    const during = rangeText(parseTs(c.from), parseTs(c.to));
    const parts = [c.through && `${fmtInt(c.through)} still got through`, c.stopped && `${fmtInt(c.stopped)} ${c.stopped === 1 ? "was" : "were"} stopped`, c.unseen && `${fmtInt(c.unseen)} ${c.unseen === 1 ? "wasn't" : "weren't"} seen`].filter(Boolean);
    const rule = c.countries ? "rule" : "block";
    const out = [el("p", {}, el("b", { class: c.through ? "bad" : "", text: c.through ? `The ${rule} doesn't stop everybody ${c.only ? "from elsewhere" : c.countries ? "from there" : "on it"}. ` : seen ? `The ${rule} works, as far as these logs can tell. ` : `These logs can't tell whether the ${rule} works. ` }),
      c.only ? `It lets in only ${namesOf(c.only)}. ` : "", c.only && !all ? `Nobody from another country was seen in ${during}.` : `Of the ${c.only ? plural(all, "other country", "other countries") + " seen" : c.countries ? plural(all, "country", "countries") + " in it," : plural(all, "address", "addresses") + " on it,"} in ${during}: ${parts.length > 1 ? parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1] : parts[0]}.`)];
    if (c.unread) out.push(unreadNote(c.unread));
    const at = (p) => p.last_through && (!p.last_stopped || new Date(p.last_through) > new Date(p.last_stopped)) ? "let in " + isoMin(new Date(p.last_through)) : p.last_stopped ? "stopped " + isoMin(new Date(p.last_stopped)) : "";
    const says = { through: "gets through", stopped: "stopped", unseen: "not seen" };
    const client = (ip) => el("button", { type: "button", class: "digest-ip", text: ip, title: "Everything the logs say about it", onclick: () => { checkDlg.close(); openClient(ip); } });
    const spaced = (list) => list.flatMap((x, i) => i ? [", ", x] : [x]);
    const rows = shown.flatMap((a) => (a.seen.length ? a.seen : [null]).map((p, i) => el("tr", {}, el("td", { class: c.countries ? "" : "ip", text: i ? "" : c.countries ? countryName(a.address) : a.address }),
      el("td", {}, el("span", { class: (p || a).state === "through" ? "bad" : "", text: says[(p || a).state] }), ...(p && (p.clients > 1 || c.countries) ? [el("br"), el("span", { class: "muted", text: c.countries && (p.state !== "through" || p.clients === 1) ? plural(p.clients, "address", "addresses") : `${fmtInt(p.open)} of ${fmtInt(p.clients)} addresses` })] : [])),
      el("td", { class: "n", text: p ? fmtInt(p.through) : "" }), el("td", { class: "n" }, ...(p ? [fmtInt(p.stopped), ...(p.known_good ? [el("br"), el("span", { class: "muted", text: `${fmtInt(p.known_good)} known good`, title: "Addresses on the allowlist, or a known crawler's, that it stopped" })] : [])] : [])), el("td", { text: p ? at(p) : "" }),
      el("td", {}, ...(p ? [p.table, ...(p.where ? [el("br"), el("span", { class: "muted", text: visible(p.where) })] : [])] : [])), el("td", {}, ...(p ? [visible(p.why.join("; ")), ...((p.examples || []).length ? [el("br"), el("span", { class: "muted" }, "such as ", ...spaced(p.examples.map(client)))] : [])] : [])))));
    if (all) out.push(el("div", { class: "abuse-list wide-rows check-list" + (c.countries ? " tall" : ""), tabindex: "0", role: "region", "aria-label": c.only ? "The countries the rule is to keep out" : c.countries ? "The countries in the rule" : "The addresses on the list" }, el("table", {},
      el("thead", {}, el("tr", {}, ...[c.countries ? "Country" : "Address", "", "Let in", "Stopped", "Last (UTC)", "In", "Why it got through"].map((text, i) => el("th", { class: i === 2 || i === 3 ? "n" : "", text })))),
      el("tbody", {}, ...rows))));
    if (all > shown.length) out.push(el("p", { class: "muted", text: `These are the first ${fmtInt(shown.length)}: all of them are in the CSV.` }));
    if (c.fixes.length) out.push(el("p", { text: "What to look at:" }), el("ul", { class: "dlg-skipped" }, ...c.fixes.map((text) => el("li", { text }))));
    if (c.users_from) out.push(...turnedAway(c, client, spaced));
    if (c.countries && c.spares && c.kind === "waf" && canAllow()) out.push(el("div", { class: "unblock-row" }, el("button", { class: "btn small", type: "button", text: "Compare its known-good addresses…", title: "Whether the IP sets it leaves alone still say the same as your allowlist", onclick: () => openKnown() }),
      el("span", { class: "muted", text: "It leaves those on your allowlist alone, as they were when it was made." })));
    out.push(...stepsOf({ files: c.files, steps: [], notes: c.notes }));
    return out;
  }
  // turnedAway is a rule's toll on the users an application's log names.
  function turnedAway(c, client, spaced) {
    const users = c.users || [], n = users.length + (c.users_more || 0), stopped = users.filter((u) => u.stopped).length, log = logName(c.users_from), from = c.only ? "another country" : c.addresses.length === 1 ? "there" : "these countries";
    if (!n) return c.notes.some((t) => t.includes("names of the application's users are hidden")) ? [] : [el("p", { text: `Nobody ${log} names was in from ${from} and then stopped, or hasn't been in since.` })];
    const when = (t) => isoMin(new Date(t));
    return [el("p", {}, el("b", { text: `${plural(n, "user", "users")} it may have turned away. ` }), `${log} names them as in from ${from}, up to 30 days before this range or in it. ${stopped === n ? (n === 1 ? "That address was" : "Their addresses were") + " stopped after that" : stopped ? `The addresses of ${fmtInt(stopped)} were stopped after that, and the other${n - stopped === 1 ? " hasn't" : "s haven't"} been in since` : n === 1 ? "That one hasn't been in since" : "They haven't been in since"}.`),
      el("div", { class: "abuse-list wide-rows check-list", tabindex: "0", role: "region", "aria-label": "Users the rule may have turned away" }, el("table", {},
        el("thead", {}, el("tr", {}, ...["User", "From", "Addresses there", "Stopped", "Last in from there (UTC)", "In since (UTC)"].map((text) => el("th", { text })))),
        el("tbody", {}, ...users.map((u) => el("tr", {}, el("td", {}, el("button", { type: "button", class: "digest-ip", text: visible(u.user), title: "Everything the logs say about this user", onclick: () => { checkDlg.close(); openClient("user:" + u.user); } })),
          el("td", { text: u.countries.map((x) => countryName(x)).join(", ") }), el("td", {}, ...spaced(u.addresses.map(client))),
          el("td", { text: u.stopped ? `${plural(u.stopped, "request", "requests")}, the last ${when(u.last_stopped)}` : "no" }), el("td", { text: when(u.last_in) }),
          el("td", { text: u.since ? `${when(u.since)}${u.from ? ", from " + countryName(u.from) : ""}` : "no" })))))),
      ...(c.users_more ? [el("p", { class: "muted", text: `And ${fmtInt(c.users_more)} more: pick a shorter time to see them.` })] : []),
      el("p", { class: "muted", text: "Somebody at the same address, such as an office's or a mobile network's, can be who was stopped." })];
  }
  function renderUnblock(u) {
    const all = u.addresses.length, shown = u.addresses.slice(0, 200);
    const during = `in the ${plural(u.days, "day", "days")} up to ${isoMin(new Date(u.through))} UTC`;
    const out = [el("p", { text: all === 1 ? `The address on it was ${u.quiet ? "not " : ""}seen ${during}: it ${u.quiet ? "can come off" : "stays"}.` :
      !u.quiet ? `All ${fmtInt(all)} addresses on it were seen ${during}: none can come off.` :
        u.quiet === all ? `None of the ${fmtInt(all)} addresses on it were seen ${during}: all can come off.` :
        `${fmtInt(u.quiet)} of the ${fmtInt(all)} addresses on it ${u.quiet === 1 ? "wasn't" : "weren't"} seen ${during}, and can come off.` })];
    if (u.unread) out.push(unreadNote(u.unread));
    out.push(el("div", { class: "abuse-list", tabindex: "0", role: "region", "aria-label": "The addresses on the list" }, el("table", {},
      el("thead", {}, el("tr", {}, ...["Address", "Last seen (UTC)", "In", ""].map((text) => el("th", { text })))),
      el("tbody", {}, ...shown.map((a) => el("tr", {}, el("td", { class: "ip", text: a.address }), el("td", { text: a.last ? isoMin(new Date(a.last)) : "never" }), el("td", { text: a.table || "" }),
        el("td", { text: a.quiet ? "comes off" : "stays" })))))));
    if (all > shown.length) out.push(el("p", { class: "muted", text: `These are the first ${fmtInt(shown.length)}: all of them are in the CSV.` }));
    if (u.quiet) out.push(el("div", { class: "dlg-warn", text: "Not seen isn't harmless: whoever it was can come back. local-athena changes no list itself: you run the commands." }));
    out.push(...stepsOf(u));
    return out;
  }

  // ------------------------------------------------------------ bot rule
  // An AWS WAF rule that matches TLS fingerprints of the board's panel, in
  // Count mode, or the expression of one of Cloudflare's. The server writes it (from the logs' own values, each
  // checked); this shows what it would have matched, and saves it.
  const botDlg = $("bot-dlg");
  let botSeq = 0;
  $("bot-close").addEventListener("click", () => botDlg.close());
  botDlg.addEventListener("click", (e) => { if (e.target === botDlg) botDlg.close(); }); // the backdrop

  async function openBotRule(prints, focus) {
    const body = $("bot-body"), seq = ++botSeq, d = dashData;
    $("bot-title").textContent = d.kind === "waf" ? "An AWS WAF rule for a bot" : "A Cloudflare rule for a bot";
    if (!prints) body.replaceChildren(el("p", { class: "muted", text: "Counting what a rule would match…" }));
    if (!botDlg.open) botDlg.showModal();
    let r;
    try {
      const req = { table: d.table, from: d.from, to: d.to, filter: d.filter || dash.filter };
      if (prints) req.fingerprints = prints;
      r = await api("/api/botrule", req);
    } catch (e) {
      if (seq === botSeq) body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    if (seq !== botSeq) return; // another box was ticked meanwhile
    renderBotRule(r);
    const box = focus != null && body.querySelectorAll(".bot-pick")[focus];
    if (box) box.focus();
  }

  // ruleText is a rule to copy or save, as it is pasted in the AWS console,
  // and for Terraform.
  function ruleText(r) {
    return el("div", { class: "dlg-cmds" }, el("pre", { class: "bot-rule", tabindex: "0", text: r.file.text }), el("div", { class: "bot-save" }, copyOf(r.file.text, "Copy the rule"),
      el("button", { class: "btn ghost small", text: "Download", title: `Save ${r.file.name}`, onclick: () => download(r.file.name, r.file.type, r.file.text) }),
      el("button", { class: "btn ghost small", text: "For Terraform", title: `Save ${r.terraform.name}: ${r.terraform.what}`, onclick: () => download(r.terraform.name, r.terraform.type, r.terraform.text) })));
  }
  // expressionText is a rule of Cloudflare's, to copy.
  const expressionText = (text) => el("div", { class: "dlg-cmds" }, el("pre", { class: "bot-rule", tabindex: "0", text }), el("div", { class: "bot-save" }, copyOf(text, "Copy the expression")));
  function copyOf(text, title) {
    const copy = el("button", { class: "btn small", text: "Copy", title });
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(text); flash(copy, "Copied"); } catch { flash(copy, "Copy failed"); }
    });
    return copy;
  }
  // rulePaste is how it gets into a web ACL: those the requests came to.
  function rulePaste(acls) {
    const names = acls.map((a) => `${a.name}${a.region ? ` (${a.region === "global" ? "CloudFront" : a.region})` : ""}`);
    return el("li", {}, `In the AWS console, open the web ACL ${names.length ? `the requests came to, ${names.join(", ")},` : ""} and add a rule of your own to it with the JSON editor: paste this. Put it before your other rules: one that lets a request in, or stops it, keeps those after it from counting it.`);
  }

  function renderBotRule(r) {
    const all = r.fingerprints, inIt = all.filter((p) => p.in), aws = r.for === "aws";
    const table = el("table", { class: "mini" });
    table.append(el("thead", {}, el("tr", {}, ...["", "Fingerprint", "Looks like", "Says it is"].map((t) => el("th", { text: t })),
      el("th", { class: "n", text: "Requests", title: "All with this fingerprint in the range: a rule doesn't have the filters above" }),
      el("th", { class: "n", text: "Let through", title: "Of those, the ones nothing else turned away: what a Block would add" }),
      el("th", { class: "n", text: "Addresses" }),
      el("th", { class: "n", text: "Known good", title: "Addresses on the allowlist, or a known crawler's, which the rule would match too" }))));
    const rows = el("tbody"), boxes = [];
    all.forEach((p, i) => {
      const box = el("input", { type: "checkbox", class: "bot-pick", "aria-label": `In the rule: ${p.fingerprint}`, title: p.kind ? "" : "Not a JA4 or JA3 fingerprint: a rule can't look for it" });
      box.checked = p.in;
      box.disabled = !p.kind;
      box.addEventListener("change", () => openBotRule(all.filter((q, k) => boxes[k].checked).map((q) => q.fingerprint), i));
      boxes.push(box);
      const share = r.requests ? (100 * p.requests) / r.requests : 0;
      rows.append(el("tr", {}, el("td", {}, box), el("td", {}, el("code", { text: p.fingerprint })), el("td", { text: p.looks_like || "–" }), el("td", { text: p.says_it_is || "–" }),
        el("td", { class: "n", text: `${fmtInt(p.requests)} (${share > 0 && share < 0.1 ? "<0.1" : share.toFixed(1)}%)` }), el("td", { class: "n", text: fmtInt(p.let_through) }),
        el("td", { class: "n", text: fmtInt(p.addresses) }), el("td", { class: "n", text: p.known_good ? fmtInt(p.known_good) : "–" })));
    });
    table.append(rows);
    const out = [el("p", { text: `It matches the fingerprints ticked here, whichever address they come from${aws ? ", and only counts: nobody is turned away until you change it" : ""}. The figures are what it would have matched in ${r.table}, ${rangeText(parseTs(r.from), parseTs(r.to))}, whatever the filters.` })];
    if (!all.length) out[0] = el("p", { text: "No request in this range, with these filters, has a TLS fingerprint." });
    else out.push(el("div", { class: "mini-wrap" }, table));
    if (r.more) out.push(el("p", { text: `More look like a bot than the ${fmtInt(inIt.length)} one rule takes here: make a second one, with other boxes ticked and another name.` }));

    const warn = [`Everybody with the same software has the same fingerprint, and a bot that drives a real Chrome has Chrome's: look at what the rule ${aws ? "counted" : "matched"} before you let it block. local-athena changes nothing in ${aws ? "AWS" : "Cloudflare"}: you add the rule.`];
    const people = inIt.filter((p) => !p.looks_like).length, known = inIt.reduce((n, p) => n + p.known_good, 0);
    if (people) warn.push(`${people === 1 ? "One of those ticked doesn't" : `${fmtInt(people)} of those ticked don't`} look like a bot's: people, or programs you want, may well have ${people === 1 ? "it" : "them"}.`);
    if (known) warn.push(`${plural(known, "address", "addresses")} on your allowlist, or of a known crawler, ${known === 1 ? "has" : "have"} one of them too, and a rule doesn't leave ${known === 1 ? "it" : "them"} out: put it after one that lets ${known === 1 ? "that" : "those"} in.`);
    if (inIt.some((p) => p.kind === "JA3")) warn.push("One is a JA3, from logs that have no JA4. A Chrome browser's JA3 is a new one for each connection, so a rule on it catches nobody twice.");
    if (all.length) out.push(...warn.map((text) => el("div", { class: "dlg-warn", text })));

    if (r.file) {
      out.push(ruleText(r), el("ol", { class: "bot-steps" }, rulePaste(r.web_acls),
        el("li", {}, "After a day or so, pick the rule ", el("code", { text: r.name }), " on this board, in What COUNT rules would block: those are the requests it would have turned away."),
        el("li", {}, "If nobody you want is among them, change its action in the console from Count to Block; or to Challenge, a check that people's browsers pass by themselves, for pages rather than an API's calls.")));
    } else if (r.cloudflare) {
      out.push(expressionText(r.cloudflare), el("ol", { class: "bot-steps" },
        el("li", {}, "In Cloudflare's dashboard, in the site's Security rules, make a custom rule and paste this as its expression."),
        el("li", {}, "Take the action Log first, which the Enterprise plan has: nobody is turned away, and Cloudflare's logs say which requests it matched."),
        el("li", {}, "After a day or so, click the fingerprint in TLS fingerprints again, on the dashboard, and look at who asked for what. If nobody you want is among them, change the action to Block; or to Managed Challenge, which people's browsers mostly pass by themselves, for pages rather than an API's calls.")));
    } else if (all.length) {
      out.push(el("p", { text: "Tick a fingerprint to have a rule for it." + (all.some((p) => p.looks_like) ? "" : " None here looks like a bot that changes address.") }));
    }
    $("bot-body").replaceChildren(...out);
  }

  // -------------------------------------------------------- country rule
  // A rule for AWS WAF, or Cloudflare, that matches whole countries, from
  // the map: what it would have matched, and its text. Like the one for a
  // bot it only counts at first, and is for the person to add. With only it
  // lets in those countries, and is for all others; with none named, for the
  // server to say which. ruleCodes are those of each kind, to go back to.
  // ruleSpare is whether it leaves known-good addresses alone, undefined for
  // the server to say.
  let ruleCodes = { block: [], only: [] }, ruleSpare;
  async function openCountryRule(codes, focus, only) {
    const body = $("bot-body"), seq = ++botSeq, d = mapData, opened = botDlg.open;
    if (!opened) { ruleCodes = { block: [], only: [] }; ruleSpare = undefined; }
    $("bot-title").textContent = only ? "Let in only some countries" : codes.length === 1 ? `Block ${countryName(codes[0])}` : `Block ${fmtInt(codes.length)} countries`;
    if (!opened) { body.replaceChildren(el("p", { class: "muted", text: "Counting what a rule would match…" })); botDlg.showModal(); }
    let r;
    try { r = await api("/api/countryrule", { table: d.table, from: d.from, to: d.to, countries: codes, only: !!only, known_good: ruleSpare }); } catch (e) {
      if (seq === botSeq) body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    if (seq !== botSeq) return;
    ruleCodes[only ? "only" : "block"] = r.countries.map((c) => c.code);
    renderCountryRule(r);
    const at = focus && body.querySelector(focus);
    if (at) at.focus();
  }

  function renderCountryRule(r) {
    const list = r.countries, codes = list.map((c) => c.code), waf = r.kind === "waf", sum = (k) => list.reduce((n, c) => n + c[k], 0), one = list.length === 1;
    const all = r.only ? "every country but " + namesOf(codes) : one ? countryName(codes[0]) : "these countries", there = r.only ? "elsewhere" : one ? "there" : "in these countries";
    const other = r.only ? ruleCodes.block : ruleCodes.only;
    const modes = el("div", { class: "seg rule-modes", role: "group", "aria-label": "What the rule does" }, ...[[false, "Block some countries"], [true, "Let in only some"]].map(([only, text]) => {
      const on = !!r.only === only, b = el("button", { type: "button", id: only ? "rule-only" : "rule-block", class: on ? "active" : "", "aria-pressed": String(on), text, ...(only ? { title: "A rule that matches every country but those you let in" } : {}) });
      if (!only && r.only && !other.length) b.disabled = true;
      else b.addEventListener("click", () => { if (!on) openCountryRule(other, "#" + b.id, only); });
      return b;
    }));
    const share = (n) => { const s = r.requests ? (100 * n) / r.requests : 0; return s > 0 && s < 0.1 ? "<0.1" : s.toFixed(1); };
    const head = [["Country"], ["Requests", `All from there in the range: a rule doesn't have the filters above`], waf ? ["Let through", "Of those, the ones nothing else turned away: what a Block would add"] : ["Answered", "Of those, the ones answered without an error"],
      ["Addresses"], ...(r.users_from ? [["Users", `Different users ${logName(r.users_from)} names from there, without the logins that failed`]] : []), ["Known good", "Addresses on the allowlist, or a known crawler's, which the rule would match too"], ...(one && !r.only ? [] : [["", ""]])];
    const counted = (rows, act) => el("table", { class: "mini" }, el("thead", {}, el("tr", {}, ...head.map(([text, title], i) => el("th", { class: i && text ? "n" : "", text, ...(title ? { title } : {}) })))),
      el("tbody", {}, ...rows.map((c) => el("tr", { class: c.total ? "total" : "" }, el("td", { text: c.total || (c.code ? countryName(c.code) : "In no known country") }), el("td", { class: "n", text: `${fmtInt(c.requests)} (${share(c.requests)}%)` }), el("td", { class: "n", text: fmtInt(c.let_through) }), el("td", { class: "n", text: fmtInt(c.addresses) }),
        ...(r.users_from ? [el("td", { class: "n" + (c.users ? " bad" : ""), text: fmtInt(c.users) })] : []), el("td", { class: "n", text: c.known_good ? fmtInt(c.known_good) : "–" }),
        ...(head[head.length - 1][0] ? [] : [el("td", {}, ...(act(c) ? [act(c)] : []))])))));
    const takeOut = (c) => el("button", { class: "btn ghost small", type: "button", text: "Take out", "aria-label": `Take ${countryName(c.code)} out of the ${r.only ? "countries you let in" : "rule"}`, onclick: () => openCountryRule(codes.filter((x) => x !== c.code), "#rule-more", r.only) });
    const letIn = (c) => /^[A-Z]{2}$/.test(c.code) && list.length < 50 && el("button", { class: "btn ghost small", type: "button", text: "Let in", "aria-label": `Let ${countryName(c.code)} in too`, onclick: () => openCountryRule([...codes, c.code], "#rule-more", true) });
    const spare = spareBox(r, codes, there);
    if (r.only) return renderOnlyRule(r, { counted, takeOut, letIn, codes, all, there, modes, waf, spare });
    const table = counted(list, takeOut), rest = mapRows().filter((x) => /^[A-Z]{2}$/.test(x.code) && x.n > 0 && !codes.includes(x.code)), unit = mapOn().unit;
    const more = el("select", { id: "rule-more", "aria-label": "Put another country in the same rule" }, el("option", { value: "", text: "Another country in the same rule…" }), ...rest.slice(0, 100).map((x) => el("option", { value: x.code, text: `${x.name} (${fmtInt(x.n)})`, title: `${x.name}: ${fmtInt(x.n)} ${unit}` })));
    more.addEventListener("change", () => { if (more.value) openCountryRule([...codes, more.value], "#rule-more"); });
    const out = [el("p", { text: `It matches every request from ${all}${r.file ? ", and only counts: nobody is turned away until you change it" : ""}. The figures are what it would have matched in ${logName(r.table)}, ${rangeText(parseTs(r.from), parseTs(r.to))}, whatever the filters.` }), el("div", { class: "mini-wrap" }, table),
      ...(rest.length && list.length < 50 ? [el("p", {}, more)] : []), ...spare];
    out.unshift(modes);

    const warn = [], users = r.users, known = sum("known_good"), served = list.filter((c) => c.served).map((c) => countryName(c.code));
    if (served.length) warn.push(`${served.join(", ")} ${served.length === 1 ? "is one" : "are some"} of the countries you serve, by --countries.`);
    if (users) warn.push(`${plural(users, "user", "users")} your application's log names ${users === 1 ? "was" : "were"} in from ${one ? "there" : "these countries"} in this range: with a Block ${users === 1 ? "that one" : "they"} couldn't get in any more.`);
    if (known) warn.push(`${plural(known, "address", "addresses")} ${there} ${known === 1 ? "is" : "are"} on your allowlist, or a known crawler's, and would be caught too. ${spareHow(r)}`);
    warn.push(`It is for everybody ${there}, your own people on a trip too, and doesn't stop an attacker who uses a VPN or a cloud elsewhere. Block… on Suspicious clients, on the dashboard, is for the attackers' own addresses alone. local-athena changes nothing in ${r.file ? "AWS" : "Cloudflare"}: you add the rule.`);
    warn.push(...r.notes);
    $("bot-body").replaceChildren(...out, ...warn.map((text) => el("div", { class: "dlg-warn", text })), ...countryRuleSteps(r, waf));
  }

  // renderOnlyRule is the dialog for a rule that lets in some countries, and
  // matches all others: first who it lets in, then whom it would turn away.
  function renderOnlyRule(r, { counted, takeOut, letIn, codes, all, there, modes, waf, spare }) {
    const m = r.matched, others = r.others, n = others.length + (r.others_more || 0), list = r.countries, away = m.requests, share = r.requests ? (100 * away) / r.requests : 0;
    const names = list.map((c) => el("li", {}, el("b", { text: countryName(c.code) }), el("span", { class: "muted", text: ` ${plural(c.requests, "request", "requests")}` }), ...(list.length > 1 ? [takeOut(c)] : [])));
    const more = el("select", { id: "rule-more", "aria-label": "Let in another country" }, el("option", { value: "", text: "Let in another country…" }), ...[...new Set(world ? [...world.land.keys(), ...world.dot.keys()] : mapRows().map((x) => x.code))].filter((c) => /^[A-Z]{2}$/.test(c)).filter((c) => !codes.includes(c)).map((c) => [countryName(c), c]).sort((x, y) => x[0].localeCompare(y[0])).map(([text, value]) => el("option", { value, text })));
    more.addEventListener("change", () => { if (more.value) openCountryRule([...codes, more.value], "#rule-more", true); });
    const out = [modes, el("p", { text: `It lets in only the countries here, and matches every request from anywhere else${r.file ? ", and only counts: nobody is turned away until you change it" : ""}.` + (r.guessed ? ` It starts with ${countryName(codes[0])}, ${r.users_from ? "where most of your users are" : "where most requests come from"}: add the others you serve. --countries names them for good.` : "") }),
      el("ul", { class: "rule-in", "aria-label": "The countries it lets in" }, ...names), ...(list.length < 50 ? [el("p", {}, more)] : []),
      el("p", {}, el("b", { text: n ? `It would have matched ${fmtInt(away)} of ${fmtInt(r.requests)} requests (${share > 0 && share < 0.1 ? "<0.1" : share.toFixed(1)}%), from ${plural(n, "other country", "other countries")}. ` : "It would have matched nothing. " }), `That is in ${logName(r.table)}, ${rangeText(parseTs(r.from), parseTs(r.to))}, whatever the filters.`)];
    if (n) out.push(el("div", { class: "mini-wrap rule-others", tabindex: "0", role: "region", "aria-label": "The countries it would turn away" }, counted([...(n > 1 ? [{ ...m, code: "", total: "All together" }] : []), ...others], (c) => !c.total && letIn(c))));
    if (r.others_more) out.push(el("p", { class: "muted", text: `And ${plural(r.others_more, "country", "countries")} more, with fewer requests.` }));
    out.push(...spare);
    const warn = [], served = others.filter((c) => c.served).map((c) => c.code);
    if (r.users) warn.push(`${plural(r.users, "user", "users")} your application's log names ${r.users === 1 ? "was" : "were"} in from elsewhere in this range: with a Block ${r.users === 1 ? "that one" : "they"} couldn't get in from there any more.`);
    if (served.length) warn.push(`${namesOf(served)} ${served.length === 1 ? "is" : "are"} among the countries you serve, by --countries, and not let in.`);
    if (m.known_good) warn.push(`${plural(m.known_good, "address", "addresses")} elsewhere ${m.known_good === 1 ? "is" : "are"} on your allowlist, or a known crawler's, such as a search engine's, and would be caught too. ${spareHow(r)}`);
    warn.push(...r.notes, `It keeps out your own people on a trip too, and doesn't stop an attacker who uses a VPN or a cloud in a country you let in. local-athena changes nothing in ${r.file ? "AWS" : "Cloudflare"}: you add the rule.`);
    $("bot-body").replaceChildren(...out, ...warn.map((text) => el("div", { class: "dlg-warn", text })), ...countryRuleSteps(r, waf));
  }

  // spareBox is the box for the rule to leave the addresses on the allowlist
  // alone, where that has some and is one's own.
  function spareBox(r, codes, there) {
    const s = r.spare;
    if (!s) return [];
    const box = el("input", { type: "checkbox", id: "rule-spare" });
    box.checked = s.on;
    box.addEventListener("change", () => { ruleSpare = box.checked; openCountryRule(codes, "#rule-spare", r.only); });
    const sent = s.requests ? `${plural(s.requests, "request", "requests")} from ${plural(s.addresses, "address", "addresses")} ${there} ${s.requests === 1 ? "is" : "are"} by those on it${s.on ? ", and not in the figures" : ""}.` : `None of them sent anything from ${there} in this range.`;
    return [el("label", { class: "rule-spare" }, box, el("span", {}, el("b", { text: "Leave my known-good addresses alone" }), el("span", { class: "muted", text: ` Those on your allowlist: payment providers, uptime checks, partners. ${sent}` })))];
  }
  const spareHow = (r) => r.spare && !r.spare.on && r.spare.addresses ? "Tick the box above and the rule leaves those on the allowlist alone." : "Put them on the allowlist for the rule to leave them alone.";

  // spareSteps are the lists of those addresses that the rule names, and how
  // it gets to.
  function spareSteps(r) {
    const s = r.spare;
    if (!s || !s.on || !s.files.length) return [];
    return [el("h3", { class: "rule-part", text: "First, a list of your known-good addresses" }), ...stepsOf({ files: s.files, steps: s.steps, notes: [] }), el("h3", { class: "rule-part", text: "Then, the rule" })];
  }

  // countryRuleSteps are the rule's text and what to do with it.
  function countryRuleSteps(r, waf) {
    const out = spareSteps(r);
    if (r.file) {
      out.push(ruleText(r), el("ol", { class: "bot-steps" }, rulePaste(r.web_acls),
        el("li", {}, "After a day or so, pick the rule ", el("code", { text: r.name }), " on the AWS WAF dashboard, in What COUNT rules would block: those are the requests it would have turned away."),
        el("li", {}, "If nobody you want is among them, change its action in the console from Count to Block; or to Challenge, a check that people's browsers pass by themselves, for pages rather than an API's calls.")));
      if (!waf) out.push(el("p", { class: "muted", text: "Which country an address is in, AWS looks up in MaxMind's data, and these figures in the GeoIP data you have: for a few addresses the two say something else." }));
    } else {
      out.push(expressionText(r.cloudflare), el("ol", { class: "bot-steps" },
        el("li", {}, "In Cloudflare's dashboard, in the site's Security rules, make a custom rule and paste this as its expression."),
        el("li", {}, "Take the action Managed Challenge first: people get in when their browser passes a check. Block turns everybody away."),
        el("li", {}, "Once it blocks, look at Visitors who may be blocked by mistake, on the dashboard: that has the rules that turn away people who look like real visitors.")));
    }
    out.push(el("div", { class: "unblock-row" }, el("span", { text: "Once it is in place:" }), el("button", { class: "btn small", type: "button", text: "Check that it works", title: "Whether requests from there still get in, what lets them in, and which of your users it turned away",
      onclick: () => { botDlg.close(); openCheck("", r.file ? r.file.text : r.cloudflare); } })));
    return out;
  }

  // ---------------------------------------------------------- rate limit
  // A limit on how often one address, or everybody with one TLS fingerprint,
  // may ask for a page: what the logs say normal ones do, what a limit would
  // have done, and the rule for it, for AWS WAF or for what wrote the logs,
  // which only counts where that can. The server works it out and writes the
  // rule; another page, window or limit asks it again. Once one is in place,
  // the other half of the dialog says whom it turned away (checkRate).
  const rateDlg = $("rate-dlg");
  let rateSeq = 0;
  $("rate-close").addEventListener("click", () => rateDlg.close());
  rateDlg.addEventListener("click", (e) => { if (e.target === rateDlg) rateDlg.close(); }); // the backdrop
  // What was asked of each half last, for the other to go on with, and what
  // a limit can count over: one in place may do so over something else.
  let rateAsked = {}, rateSpans = [];
  const rateMode = (see) => {
    $("rate-title").textContent = see ? "Whom a rate limit turned away" : "A rate limit for a page";
    for (const [id, on] of [["rate-make", !see], ["rate-see", see]]) {
      $(id).setAttribute("aria-pressed", String(on));
      $(id).classList.toggle("active", on);
    }
  };
  $("rate-make").addEventListener("click", () => openRate(rateAsked.page ? { page: rateAsked.page, window: rateSpans.includes(rateAsked.window) ? rateAsked.window : 0 } : null));
  $("rate-see").addEventListener("click", () => checkRate({ page: rateAsked.page || "" }));
  const rateTurned = (r) => r.where_what === "web ACL" ? "The WAF turned away every request for this page in this range: these figures aren't what visitors do when they are let in. Log the requests it lets through too, or use the load balancer's or CloudFront's logs." :
    "Cloudflare turned away every request for this page in this range: these figures aren't what visitors do when they are let in.";
  const RATE_SHORT = "The logs here are of less than a day: a limit from a quiet time catches people at a busy one. Pick a range with your busiest hours in it.";
  const RATE_WINDOWS = { 10: "10 seconds", 60: "1 minute", 120: "2 minutes", 300: "5 minutes", 600: "10 minutes" };

  async function openRate(ask, focus, by) {
    const body = $("rate-body"), seq = ++rateSeq, d = dashData, filter = d.filter || dash.filter;
    rateMode(false);
    if (!ask || !$("rate-for")) body.replaceChildren(el("p", { class: "muted", text: "Counting how often each address asks for a page…" }));
    body.classList.toggle("loading", !!ask);
    if (!rateDlg.open) rateDlg.showModal();
    let r;
    try {
      // The page the dashboard is filtered to, if it is to one.
      r = await api("/api/ratelimit", { table: d.table, from: d.from, to: d.to, filter: { group: filter.group || "", source: filter.source || "" }, ...(ask || { page: filter.path || "", by: by || "" }) });
    } catch (e) {
      if (seq !== rateSeq) return;
      body.classList.remove("loading");
      const old = body.querySelector(".panel-error");
      if (old) old.remove();
      const why = el("p", { class: "panel-error", role: "alert", text: sentence(e.message) });
      if (ask && body.querySelector(".rate-form")) body.querySelector(".rate-form").after(why); // to try another
      else body.replaceChildren(why);
      return;
    }
    if (seq !== rateSeq) return;
    body.classList.remove("loading");
    rateAsked = { page: r.page, window: r.window };
    rateSpans = r.windows;
    renderRate(r);
    const box = focus && $(focus);
    if (box) box.focus();
  }

  function renderRate(r) {
    const span = RATE_WINDOWS[r.window], limit = fmtInt(r.limit), page = r.pages.find((p) => p.page === r.page), prints = r.by === "fingerprint";
    const out = [el("p", { text: `How often ${prints ? "everybody with the same TLS fingerprint" : "each address"} asked for one page in ${r.table}, ${rangeText(parseTs(r.from), parseTs(r.to))}, and a limit that normal ones stay under. ` +
      (prints ? "For a bot that changes address so often that none of them asks for much. Everybody with the same browser has the same fingerprint, so while it is over the limit, those people are turned away with the bot." : "For a bot that a rule on its fingerprint would confuse with people, as it drives a real browser.") + ` Only the filters on ${r.where_what} and source count here: a rule has none of the others.` })];
    if (!page) {
      out.push(el("p", { text: "No request in this range names both an address and a page." }));
      $("rate-body").replaceChildren(...out);
      return;
    }
    const pick = el("select", { id: "rate-page" }, ...r.pages.map((p) => el("option", { value: p.page,
      text: `${p.page}${p.login ? " (login)" : ""} – ${plural(p.requests, "request", "requests")}${p.flagged_requests ? `, ${fmtInt(p.flagged_requests)} from suspicious clients` : ""}` })));
    const win = el("select", { id: "rate-window" }, ...r.windows.map((w) => el("option", { value: String(w), text: RATE_WINDOWS[w] })));
    const aws = r.for === "aws", most = el("input", { id: "rate-limit", type: "number", min: aws ? "10" : "1", max: "2000000000", step: "1", value: String(r.limit) });
    pick.value = r.page;
    win.value = String(r.window);
    const by = el("select", { id: "rate-by" }, el("option", { value: "address", text: "address" }), el("option", { value: "fingerprint", text: "TLS fingerprint" }));
    by.value = r.by;
    const to = el("select", { id: "rate-for" }, ...Object.entries(BLOCK_FOR).map(([value, text]) => el("option", { value, text: value === "aws" ? "AWS WAF" : text })));
    to.value = r.for;
    const again = (change, focus) => openRate({ page: r.page, window: r.window, by: r.by, for: r.for, ...change }, focus);
    pick.addEventListener("change", () => again({ page: pick.value }, "rate-page"));
    // What it counts over, and by, is asked anew where the other has no such.
    to.addEventListener("change", () => again({ for: to.value, by: "", window: to.value === "cloudflare" || r.for === "cloudflare" || r.window < 60 ? 0 : r.window }, "rate-for"));
    by.addEventListener("change", () => again({ by: by.value }, "rate-by"));
    win.addEventListener("change", () => again({ window: +win.value }, "rate-window"));
    most.addEventListener("change", () => again({ limit: Math.trunc(+most.value) || 0 }, "rate-limit"));
    out.push(el("div", { class: "rate-form" }, el("label", {}, "Page", pick), el("label", {}, "Limit in", to), ...(r.bys.length > 1 ? [el("label", {}, "Count by", by)] : []), el("label", {}, "In any", win), el("label", {}, prints ? "Requests from one fingerprint" : "Requests from one address", most),
      ...(r.suggested && r.suggested !== r.limit ? [el("button", { class: "btn ghost small", type: "button", text: `Back to ${fmtInt(r.suggested)}`, title: "The limit worked out from the logs",
        onclick: () => again({}, "rate-limit") })] : [])));
    if (prints) {
      if (r.print) out.push(...ratePrints(r, span));
      rateRule(r, out);
      return;
    }

    // What it comes to, in words.
    const { flagged, known_good: known, apart, normal } = r, bad = flagged.addresses + apart.addresses, over = flagged.over + apart.over;
    const say = [], it = normal.addresses && r.limit === r.suggested ? "It" : `A limit of ${limit} in ${span}`;
    if (normal.addresses) {
      say.push(`Of ${plural(normal.addresses, "normal address", "normal addresses")}, the busiest asked for the page ${plural(normal.busiest, "time", "times")} in ${span}` +
        (normal.addresses >= 1000 ? `, and all but one in a thousand ${fmtInt(normal.usual)} at most.` : ".") +
        (r.limit !== r.suggested ? "" : r.limit === 10 ? (aws ? " So 10, the lowest limit AWS takes, leaves room above them." : " So 10, which leaves room above them.") : ` So ${limit}: twice what is usual or more, and room above the busiest.`));
    }
    if (!bad) say.push("No suspicious client asked for this page in this range, and no address stands apart from the others.");
    else if (over) {
      say.push(`${it} would have caught ${over === bad ? (bad === 1 ? "the one address that isn't normal" : `all ${fmtInt(bad)} addresses that aren't normal`) : `${fmtInt(over)} of the ${fmtInt(bad)} addresses that aren't normal`} (${plural(flagged.over_requests + apart.over_requests, "request", "requests")} over the limit)` +
        (normal.over ? `, but ${plural(normal.over, "normal one", "normal ones")} too.` : normal.addresses ? " and no normal one." : "."));
    } else {
      const busiest = Math.max(flagged.busiest, apart.busiest);
      say.push(`${it} would have caught ${bad === 1 ? "not even the one address that isn't normal: it" : `none of the ${fmtInt(bad)} addresses that aren't normal: the busiest`} asked for the page ${plural(busiest, "time", "times")} in ${span}.` +
        (busiest <= Math.max(20, r.suggested) ? " A limit for each address does little about a bot that goes slowly or uses many addresses: " + (r.bys.length > 1 ? "count by TLS fingerprint instead, or put a Challenge on the page." : aws ? "a limit or a rule on its TLS fingerprint (from the WAF's logs), or a Challenge on the page, does more." : "a check that people's browsers pass, such as a CAPTCHA, does more.") : ""));
      if (normal.over) say.push(`It would have caught ${plural(normal.over, "normal address", "normal addresses")}.`);
    }
    out.push(el("p", { class: "rate-sum", id: "rate-sum", text: say.join(" ") }));

    const sums = el("table", { class: "mini", id: "rate-kinds" });
    const n = (text, title) => el("th", { class: "n", text, ...(title && { title }) });
    sums.append(el("thead", {}, el("tr", {}, el("th", { text: "Addresses that are" }), n("Addresses"), n("Requests"), n(`Busiest, in ${span}`, "The most that one of them made in any stretch of that length"),
      n(`Over ${limit}`, "How many went over the limit at some time"), n("Requests over it", "Those made while over it: what a Block would have turned away"))),
      el("tbody", {}, ...[["suspicious", flagged, "Flagged in Suspicious clients; on the WAF board: a bot's TLS fingerprint, turned away most of the times, or looking for files that aren't there"],
        ["far above the others", apart, "Not flagged, but 100 requests or more in that time, and 10 times what the busy ones of the others make"],
        ["known good", known, "On your allowlist, or a known crawler's"], ["normal: all others", normal, ""]].filter(([, g]) => g.addresses).map(([what, g, title]) =>
        el("tr", {}, el("td", { text: what, title }), ...[g.addresses, g.requests, g.busiest, g.over, g.over_requests].map((v) => el("td", { class: "n", text: fmtInt(v) }))))));
    out.push(el("div", { class: "mini-wrap" }, sums));
    const kinds = { flagged: "suspicious", apart: "far above the others", "known good": "known good" };
    const top = el("table", { class: "mini", id: "rate-top" });
    top.append(el("thead", {}, el("tr", {}, el("th", { text: "Busiest addresses" }), n("Requests"), n(`Busiest, in ${span}`), n("Requests over it"), el("th", { text: "Why it isn't normal" }))),
      el("tbody", {}, ...r.top.map((c) => el("tr", {}, el("td", {}, el("button", { type: "button", class: "digest-ip", text: c.client, title: "Everything the logs say about it", onclick: () => { rateDlg.close(); openClient(c.client); } })),
        ...[c.requests, c.busiest, c.over_requests].map((v) => el("td", { class: "n", text: fmtInt(v) })), el("td", { class: "wrap", text: c.kind ? kinds[c.kind] + (c.why ? ": " + c.why : "") : "–" })))));
    out.push(el("div", { class: "mini-wrap" }, top));

    const warn = [];
    if (r.only_turned_away) warn.push(rateTurned(r));
    if (!normal.addresses) warn.push(`Nobody normal asked for this page in this range, so nothing says what is normal${r.suggested ? "" : ": 100 is only a start"}. Pick a longer range.`);
    else if (normal.addresses < 50) warn.push(`Only ${plural(normal.addresses, "normal address", "normal addresses")} asked for this page in this range: too few to say what is normal. Pick a longer range.`);
    if (r.hours < 24) warn.push(RATE_SHORT);
    if (apart.addresses) warn.push(`${plural(apart.addresses, "address is", "addresses are")} far above the others, and nothing else says ${apart.addresses === 1 ? "it is a bot" : "they are bots"}: ${apart.addresses === 1 ? "it" : "each"} can be many people behind one address, such as an office. Look at ${apart.addresses === 1 ? "it" : "them"} before you block.`);
    if (known.over) warn.push(`${plural(known.over, "address", "addresses")} on your allowlist, or of a known crawler, ${known.over === 1 ? "goes" : "go"} over it too, and a rule knows nothing of that list: put it after one that lets ${known.over === 1 ? "that" : "those"} in.`);
    if (r.cdn_percent >= 10) warn.push(`${r.cdn_percent}% of the requests came to the load balancer from CloudFront's own addresses, which many visitors share: a limit there catches everyone behind one. Use CloudFront's logs, and put the rule in the web ACL of the distribution.`);
    if (aws && r.where.length > 1) warn.push(`The figures are of ${plural(r.where.length, r.where_what, r.where_what === "web ACL" ? "web ACLs" : r.where_what + "s")} together, and a rule counts for the web ACL it is in: filter by one ${r.where_what} to see its own.`);
    warn.push(aws ? "People in one office, or on one mobile network, share an address, and AWS counts roughly and can take a minute to act: look at what the rule counted before you let it block. local-athena changes nothing in AWS: you add the rule." :
      `People in one office, or on one mobile network, share an address${r.only_counts ? ": look at what the limit counted before you let it turn anybody away" : `, and ${r.counter} turns away from the start: look at the addresses above first`}. local-athena changes nothing itself: you put it in.`);
    out.push(...warn.map((text) => el("div", { class: "dlg-warn", text })));
    rateRule(r, out);
  }

  // Whom the limits in place turned away at a page, or at every page, by what
  // each of them looks like, those who shouldn't have been first. ask is the
  // page and, if they know, the limit there: then who should have been turned
  // away and wasn't is told too.
  async function checkRate(ask, focus) {
    const body = $("rate-body"), seq = ++rateSeq, d = dashData, filter = d.filter || dash.filter, again = !!$("seen-page");
    rateMode(true);
    if (!again) body.replaceChildren(el("p", { class: "muted", text: "Looking at whom a limit turned away, and what else they did…" }));
    body.classList.toggle("loading", again);
    if (!rateDlg.open) rateDlg.showModal();
    let c;
    try {
      c = await api("/api/ratecheck", { table: d.table, from: d.from, to: d.to, filter: { group: filter.group || "", source: filter.source || "" }, ...ask });
    } catch (e) {
      if (seq !== rateSeq) return;
      body.classList.remove("loading");
      const old = body.querySelector(".panel-error");
      if (old) old.remove();
      const why = el("p", { class: "panel-error", role: "alert", text: sentence(e.message) });
      if (again) body.querySelector(".rate-form").after(why);
      else body.replaceChildren(why);
      return;
    }
    if (seq !== rateSeq) return;
    body.classList.remove("loading");
    rateAsked = { page: c.page, window: c.window };
    renderRateCheck(c, ask);
    const box = focus && $(focus);
    if (box) box.focus();
  }

  function renderRateCheck(c, ask) {
    const span = (s) => RATE_WINDOWS[s] || plural(s % 60 ? s : s / 60, ...(s % 60 ? ["second", "seconds"] : ["minute", "minutes"]));
    const reqs = (n) => plural(n, "request", "requests"), n = (text, title) => el("th", { class: "n", text, ...(title && { title }) }), num = (v) => el("td", { class: "n", text: fmtInt(v) });
    const out = [el("p", { text: `Whom the rate limits in place turned away in ${c.table}, ${rangeText(parseTs(c.from), parseTs(c.to))}. An office of people behind one address goes over a limit as a bot does: what else each address did tells them apart. Of the filters, only those on the source and on what the requests came to count here.` })];

    const pages = c.pages.map((p) => [p.page, `${p.page} – ${reqs(p.turned_away + p.only_counted)}`]);
    if (c.page && !pages.some(([p]) => p === c.page)) pages.unshift([c.page, `${c.page} – none`]);
    const pick = el("select", { id: "seen-page" }, el("option", { value: "", text: "every page" }), ...pages.map(([value, text]) => el("option", { value, text })));
    const windows = [...new Set([...Object.keys(RATE_WINDOWS).map(Number), 3600, c.window])].sort((a, b) => a - b);
    const win = el("select", { id: "seen-window" }, ...windows.map((w) => el("option", { value: String(w), text: w === 3600 ? "1 hour" : span(w) })));
    const most = el("input", { id: "seen-limit", class: "wide", type: "number", min: "1", max: "2000000000", step: "1", placeholder: "if you know it", value: c.limit ? String(c.limit) : "" });
    pick.value = c.page;
    win.value = String(c.window);
    // Another page has another limit.
    pick.addEventListener("change", () => checkRate({ page: pick.value, window: ask.window || 0 }, "seen-page"));
    const given = (focus) => checkRate({ page: c.page, window: +win.value, limit: Math.max(0, Math.trunc(+most.value)) || 0 }, focus);
    win.addEventListener("change", () => given("seen-window"));
    most.addEventListener("change", () => given("seen-limit"));
    out.push(el("div", { class: "rate-form" }, el("label", {}, "Turned away at", pick), ...(c.page ? [el("label", { title: "With it, who should have been turned away and wasn't is told too" }, "The limit there", most)] : []), el("label", {}, "In any", win)));
    out.push(el("p", { class: "rate-sum" + (c.visitors.addresses || c.missed ? " bad" : ""), id: "seen-says", role: "status", text: c.says }));

    const kinds = [["visitor", "a real visitor", c.visitors, "Opened several pages in a browser, or is hardly ever turned away, and did nothing a scanner or an attacker does"],
      ["known good", "known good", c.known_good, "On your allowlist, or a known crawler's"],
      ["unclear", "can't be told", c.unclear, "Did too little else to say"],
      ["suspicious", "suspicious", c.suspicious, "Would be in Suspicious clients without what the limit turned away, or was given nothing it asked for"]];
    if (c.clients.length) {
      const called = c.only_counted && !c.turned_away ? "Requests counted" : c.only_counted ? "Requests turned away or counted" : "Requests turned away";
      const sums = el("table", { class: "mini", id: "seen-kinds" });
      sums.append(el("thead", {}, el("tr", {}, el("th", { text: "Addresses that look" }), n("Addresses"), n(called))),
        el("tbody", {}, ...kinds.filter(([, , k]) => k.addresses).map(([, text, k, title]) => el("tr", {}, el("td", { text, title }), num(k.addresses), num(k.requests)))));
      out.push(el("div", { class: "mini-wrap" }, sums));
    }
    if (c.fixes.length) out.push(el("p", { text: "What to look at:" }), el("ul", { class: "dlg-skipped", id: "seen-fixes" }, ...c.fixes.map((text) => el("li", { text }))));
    if (c.higher && rateSpans.includes(c.window) && (c.still_over || !(c.unclear.addresses + c.suspicious.addresses))) out.push(el("p", {}, el("button", { type: "button", class: "btn small", text: `Work out a limit of ${fmtInt(c.higher)}`, title: "Who that would have caught, and the rule for it",
      onclick: () => openRate({ page: c.page, window: c.window, limit: c.higher }) })));
    if (c.clients.length) {
      const named = c.limits.filter((l) => l.name);
      if (named.length) {
        const by = el("table", { class: "mini", id: "seen-limits" });
        by.append(el("thead", {}, el("tr", {}, el("th", { text: "By the limit" }), el("th", { text: "It takes" }), n("Turned away"), n("Only counted"), n("Addresses"))),
          el("tbody", {}, ...named.map((l) => el("tr", {}, el("td", { class: "wrap", text: visible(l.name) }), el("td", { text: l.limit && l.window ? `${fmtInt(l.limit)} in ${span(l.window)}` : "–" }), num(l.turned_away), num(l.only_counted), num(l.addresses)))));
        out.push(el("div", { class: "mini-wrap" }, by));
      }
      const says = Object.fromEntries(kinds.map(([kind, text]) => [kind, text])), both = !!(c.turned_away && c.only_counted);
      const list = el("table", { class: "mini", id: "seen-top" });
      list.append(el("thead", {}, el("tr", {}, el("th", { text: "Address" }), el("th", { text: "Looks" }), el("th", { text: "Why: apart from that, it" }), n(c.turned_away ? "Turned away" : "Counted"), ...(both ? [n("Only counted")] : []), n("Let in"),
        n(`Busiest, in ${span(c.window)}`, "The most it asked for the page in any stretch of that length"), ...(c.page ? [] : [el("th", { text: "Mostly at" })]), el("th", { text: "Last (UTC)" }))),
        el("tbody", {}, ...c.clients.map((a) => el("tr", {}, el("td", {}, el("button", { type: "button", class: "digest-ip", text: a.client, title: "Everything the logs say about it", onclick: () => { rateDlg.close(); openClient(a.client); } })),
          el("td", { class: a.kind === "visitor" ? "bad" : "", text: says[a.kind] }), el("td", { class: "wrap" }, visible(a.why), ...(a.software ? [el("div", { class: "muted", text: visible(a.software) })] : [])), num(c.turned_away ? a.turned_away : a.only_counted), ...(both ? [num(a.only_counted)] : []), num(a.let_in), num(a.busiest),
          ...(c.page ? [] : [el("td", { class: "wrap", text: visible(a.page) })]), el("td", { text: isoMin(new Date(a.last)) })))));
      out.push(el("div", { class: "mini-wrap seen-list", tabindex: "0", role: "region", "aria-label": "The addresses turned away" }, list));
      if (c.addresses > c.clients.length) out.push(el("p", { class: "muted", text: `These are the first ${fmtInt(c.clients.length)} of ${fmtInt(c.addresses)}${c.more ? "." : ": all of them are in the CSV."}` }));
    }
    out.push(...stepsOf({ files: c.files, steps: [], notes: c.notes }));
    $("rate-body").replaceChildren(...out);
  }

  const inWords = (a) => a.length < 2 ? a.join("") : a.slice(0, -1).join(", ") + " and " + a[a.length - 1];

  // What a limit that counts by fingerprint comes to: whose requests it would
  // have caught, and with which browser.
  function ratePrints(r, span) {
    const { flagged, known_good: known, apart, normal } = r, limit = fmtInt(r.limit), out = [], say = [];
    const times = (n) => plural(n, "time", "times"), reqs = (n) => plural(n, "request", "requests"), others = normal.over_requests + apart.over_requests;
    const suggested = r.normal_prints && r.limit === r.suggested, it = suggested ? "It" : `A limit of ${limit} in ${span}`;
    if (r.normal_prints) {
      say.push(`Normal visitors came with ${plural(r.normal_prints, "fingerprint", "fingerprints")}. All of those with one of them together asked for the page ${times(normal.busiest)} in ${span} at most${apart.requests ? ", bursts aside" : ""}.` +
        (!suggested ? "" : r.limit === 10 ? " So 10, the lowest limit AWS takes." : ` So ${limit}: at least twice that.`));
    }
    if (!flagged.over_requests && !others) {
      say.push(`${it} would have caught nobody.` + (flagged.requests || apart.requests ? " A bot that asks for less than people with the same browser do stays under any limit they stay under: use a rule on its fingerprint if nobody else has it, or put a Challenge on the page." : ""));
    } else {
      const got = [];
      if (flagged.over_requests) got.push(`${reqs(flagged.over_requests)} of ${flagged.over === flagged.addresses && flagged.over > 1 ? "all" : fmtInt(flagged.over) + " of the"} ${plural(flagged.addresses, "suspicious client", "suspicious clients")}`);
      if (apart.over_requests) got.push(`${reqs(apart.over_requests)} of ${plural(apart.over, "address", "addresses")} in bursts, a bot's or people's`);
      if (normal.over_requests) got.push(`${reqs(normal.over_requests)} of ${plural(normal.over, "normal address", "normal addresses")}`);
      say.push(`${it} would have caught ${got.length ? inWords(got) : "none but known-good clients"}, in ${plural(r.minutes, "minute", "minutes")}.`);
      if (r.people) say.push(`Going by what is usual, about ${fmtInt(r.people)} of those in the bursts ${r.people === 1 ? "is a visitor's" : "are visitors'"} with the same browser.`);
    }
    out.push(el("p", { class: "rate-sum", id: "rate-sum", text: say.join(" ") }));

    const n = (text, title) => el("th", { class: "n", text, ...(title && { title }) }), over = [`Over ${limit}`, "Requests made while their fingerprint was over the limit: what a Block would have turned away"];
    const sums = el("table", { class: "mini", id: "rate-kinds" });
    sums.append(el("thead", {}, el("tr", {}, el("th", { text: "Requests from addresses that are" }), n("Addresses"), n("Requests"), n(...over), n("Their addresses"))),
      el("tbody", {}, ...[["suspicious", flagged, "With a bot's TLS fingerprint, turned away most of the times, or looking for files that aren't there"],
        ["in a burst", apart, "Not flagged, but asking while their fingerprint made 100 requests or more in that time, and 10 times what it does three quarters of the time: a bot's requests, and those of people with the same browser"],
        ["known good", known, "On your allowlist, or a known crawler's"], ["normal: all others", normal, ""]].filter(([, g]) => g.addresses).map(([what, g, title]) =>
        el("tr", {}, el("td", { text: what, title }), ...[g.addresses, g.requests, g.over_requests, g.over].map((v) => el("td", { class: "n", text: fmtInt(v) }))))));
    out.push(el("div", { class: "mini-wrap" }, sums));
    const top = el("table", { class: "mini", id: "rate-prints" });
    top.append(el("thead", {}, el("tr", {}, el("th", { text: `${r.print} fingerprints` }), el("th", { text: "Says it is" }), n("Addresses"), n("Requests"), n(`Usual, in ${span}`, "What those not flagged ask for in a usual stretch of that length in which they do"),
      n("Busiest", "The most that everybody with it made in any stretch of that length"), n(...over), el("th", { text: "When" }))),
      el("tbody", {}, ...(r.prints || []).map((p) => el("tr", {},
        el("td", {}, el("button", { type: "button", class: "digest-ip", text: p.fingerprint, title: "Filter the dashboard by it", onclick: () => { rateDlg.close(); addFilter("fingerprint", p.fingerprint); } }), ...(p.looks_like ? [el("div", { class: "muted", text: p.looks_like })] : [])),
        el("td", { class: "wrap", text: p.says_it_is || "–" }), ...[p.addresses, p.requests, p.usual, p.busiest, p.over_requests].map((v) => el("td", { class: "n", text: fmtInt(v) })),
        el("td", { class: "wrap", text: p.minutes ? `${plural(p.minutes, "minute", "minutes")}, ${rangeText(parseTs(p.over_from), parseTs(p.over_to))}` : "–" })))));
    out.push(el("div", { class: "mini-wrap" }, top));

    const warn = [];
    if (r.only_turned_away) warn.push(rateTurned(r));
    if (!r.normal_prints) warn.push(`Nobody normal asked for this page in this range, so nothing says what is normal${r.suggested ? "" : ": 100 is only a start"}. Pick a longer range.`);
    if (r.hours < 24) warn.push(RATE_SHORT);
    if (known.over_requests) warn.push(`${plural(known.over, "address", "addresses")} on your allowlist, or of a known crawler, ${known.over === 1 ? "goes" : "go"} over it too, and a rule knows nothing of that list: put it after one that lets ${known.over === 1 ? "that" : "those"} in.`);
    if (r.no_print) warn.push(`${reqs(r.no_print)} for this page had no ${r.print} fingerprint in the logs, as over plain HTTP: the rule doesn't count those.`);
    if (r.print === "JA3") warn.push("These logs have no JA4 fingerprints, only JA3, and Chrome's JA3 is different for each connection: a limit on it does nothing about a bot that drives Chrome.");
    if (r.where.length > 1) warn.push(`The figures are of ${fmtInt(r.where.length)} web ACLs together, and a rule counts for the web ACL it is in: filter by one web ACL to see its own.`);
    warn.push("Many of your visitors share a fingerprint, and more visitors make more requests with it: work the limit out again as your traffic grows. AWS counts roughly and can take a minute to act. Prefer Challenge to Block, as people's browsers pass it by themselves. local-athena changes nothing in AWS: you add the rule.");
    out.push(...warn.map((text) => el("div", { class: "dlg-warn", text })));
    return out;
  }

  // The rule and what to do with it, after what is in out.
  function rateRule(r, out) {
    if (r.no_file) out.push(el("p", { text: r.no_file }));
    if (r.file) {
      const aws = r.for === "aws", copy = el("button", { class: "btn small", text: "Copy", title: "Copy the rule" });
      copy.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(r.file.text); flash(copy, "Copied"); } catch { flash(copy, "Copy failed"); }
      });
      const save = (f, text) => el("button", { class: "btn ghost small", text, title: `Save ${f.name}: ${f.what}`, onclick: () => download(f.name, f.type, f.text) });
      out.push(el("div", { class: "dlg-cmds" }, el("pre", { class: "bot-rule", tabindex: "0", text: r.file.text }), el("div", { class: "bot-save" }, copy, save(r.file, "Download"), ...(aws ? [save(r.terraform, "For Terraform")] : []))));
      if (!aws) {
        out.push(...thenOf(r, `${r.only_counts ? "It only counts at first. Where" : "Where"} you saved ${r.file.name}:`), el("p", { text: "Once it turns somebody away, Check one in place, above, says whether any of them looks like a real visitor." }));
        $("rate-body").replaceChildren(...out);
        return;
      }
      const names = r.where.map((a) => `${a.name}${a.region ? ` (${a.region === "global" ? "CloudFront" : a.region})` : ""}`);
      const where = names.slice(0, 3).join(", ") + (names.length > 3 ? ` and ${fmtInt(names.length - 3)} more` : "");
      // The groups of AWS's logs are what has a web ACL; of others', not.
      const waf = r.where_what === "web ACL", behind = r.where_what === "host" || r.where_what === "frontend";
      out.push(
      el("ol", { class: "bot-steps" },
        el("li", {}, `In the AWS console, open the web ACL ${waf ? (where ? `the requests came to, ${where},` : "") : behind ? "in front of it," : `of the ${r.where_what} ${where}`} and add a rule of your own to it with the JSON editor: paste this. Put it before your other rules: one that lets a request in, or stops it, keeps those after it from counting it.`),
        el("li", {}, "After a few days, pick the rule ", el("code", { text: r.name }), `${waf ? " on this board" : " on the board of the WAF's logs, if you read those"}, in What COUNT rules would block: those are the requests it would have turned away. ${waf ? "Check one in place, above, says whether any of them looks like a real visitor's. " : ""}CloudWatch has a metric of that name too.`),
        el("li", {}, (r.by === "fingerprint" ? "If few that you want are among them, change its action in the console from Count to Challenge or CAPTCHA, which people get past, for pages; to Block only for an API's calls, or a fingerprint that is all a bot's." : "If nobody you want is among them, change its action in the console from Count to Block; or to Challenge or CAPTCHA, which people get past, for pages rather than an API's calls."))));
    }
    $("rate-body").replaceChildren(...out);
  }

  // ------------------------------------------------------ suggested routes
  // A draft --routes file from the paths in the dashboard's table and range
  // (and source): the server folds the parts that vary into {name}s. It
  // holds only patterns, so nothing from the logs is in it.
  const routesDlg = $("routes-dlg");
  $("routes-close").addEventListener("click", () => routesDlg.close());
  routesDlg.addEventListener("click", (e) => { if (e.target === routesDlg) routesDlg.close(); }); // the backdrop

  async function openRouteDraft() {
    const body = $("routes-body");
    body.replaceChildren(el("p", { class: "muted", text: "Reading the paths…" }));
    if (!routesDlg.open) routesDlg.showModal();
    const d = dashData;
    const source = (d.filter || dash.filter).source || "";
    let r;
    try {
      r = await api("/api/routes/suggest", { table: d.table, from: d.from, to: d.to, filter: source ? { source } : {} });
    } catch (e) {
      body.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(e.message) }));
      return;
    }
    const st = r.stats, n = r.suggestions.length;
    const where = `${r.tables.join(", ")}, ${rangeText(parseTs(r.from), parseTs(r.to))}${source ? ", source " + source : ""}`;
    const out = [el("p", { text: `${fmtInt(n)} ${n === 1 ? "route" : "routes"} from the ${fmtInt(st.paths)} distinct ${st.paths === 1 ? "path" : "paths"} in ${where}. Requests answered 404 are left out, so a scanner's probes don't become routes.` })];
    if (st.covered) out.push(el("p", { text: `${fmtInt(st.covered)} of the paths are covered by your --routes already and are left out: add these to them.` }));
    if (r.capped) out.push(el("p", { text: `There were more paths than a draft is made from: it is made from the ${fmtInt(st.paths)} with most requests.` }));
    if (!n) {
      out.push(el("p", { class: "muted", text: "No path here has a part that varies (an ID, a token, a slug), so there is nothing to group. Widen the range for more paths." }));
    } else {
      out.push(el("div", { class: "dlg-warn", text: "A draft: read it through before you use it. Rename a {name} to what it is, and write a segment out where a pattern lumps different things together." }));
      const copy = el("button", { class: "btn ghost small", text: "Copy", title: "Copy the draft" });
      copy.addEventListener("click", () => copyText(copy, r.text, "Copy the draft:"));
      out.push(el("div", { class: "dlg-cmds" }, el("pre", { class: "routes-draft", text: r.text }), copy),
        el("ul", { class: "dlg-files" }, el("li", {},
          el("button", { class: "btn small", text: "Download", title: "Save routes.txt", onclick: () => download("routes.txt", "text/plain;charset=utf-8", r.text) }),
          el("span", {}, el("code", { text: "routes.txt" }), el("br"), el("span", { class: "what", text: "Then: local-athena --routes routes.txt …, and the dashboard groups paths by these routes." })))));
    }
    body.replaceChildren(...out);
  }

  // ------------------------------------------------------------ replay
  // A k6 script that sends the range's requests (as filtered) again, to a
  // base URL the person gives: the server writes it, the browser saves it,
  // and nothing is sent until someone runs it with k6.
  const replayDlg = $("replay-dlg");
  $("replay-close").addEventListener("click", () => replayDlg.close());
  replayDlg.addEventListener("click", (e) => { if (e.target === replayDlg) replayDlg.close(); }); // the backdrop
  $("dash-replay").addEventListener("click", () => openReplay());

  function openReplay() {
    const d = dashData;
    if (!d) return;
    const filter = d.filter || dash.filter || {};
    const fl = Object.entries(filter).filter(([, v]) => v).map(([k, v]) => `${filterLabel(k)} ${v}`).join(", ");
    const base = el("input", { type: "url", id: "replay-base", required: "", maxlength: "2048", autocomplete: "url", spellcheck: "false",
      placeholder: "https://staging.example.com", value: store.get("replayBase", "") });
    const all = el("input", { type: "checkbox", id: "replay-all" });
    const dropQ = el("input", { type: "checkbox", id: "replay-dropq" });
    const tool = el("select", { id: "replay-tool", "aria-label": "What runs it" },
      el("option", { value: "k6", text: "a k6 script" }),
      el("option", { value: "vegeta", text: "vegeta targets" }));
    tool.value = store.get("replayTool", "k6") === "vegeta" ? "vegeta" : "k6";
    const go = el("button", { class: "btn small", type: "submit", text: "Make the script" });
    const toolNote = el("p", { class: "muted replay-tool-note" });
    const showTool = () => {
      go.textContent = tool.value === "vegeta" ? "Make the targets" : "Make the script";
      toolNote.textContent = tool.value === "vegeta"
        ? "vegeta sends the same requests in the same order, at one steady rate: the range's average."
        : "k6 sends them at the pace they came, 10 seconds, a minute or 5 minutes at a time.";
    };
    tool.addEventListener("change", showTool);
    showTool();
    const out = el("div", { "aria-live": "polite" });
    const form = el("form", { class: "replay-form" },
      el("label", {}, el("span", { text: "Send them to " }), el("span", { class: "muted", text: "(the base URL: each logged path goes after it)" }), base),
      el("label", {}, el("span", { text: "As " }), tool),
      toolNote,
      el("div", { class: "opts" },
        el("label", { title: "Logs keep no request bodies, so a POST or PUT goes without its own: most will be refused, and some may change things" }, all, " Every method, not only GET and HEAD"),
        el("label", {}, dropQ, " Leave out query strings")),
      el("div", {}, go));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      go.disabled = true;
      out.replaceChildren(el("p", { class: "muted", text: "Reading the requests…" }));
      try {
        const r = await api("/api/replay", { table: d.table, from: d.from, to: d.to, filter,
          base: base.value, methods: all.checked ? ["*"] : [], drop_query: dropQ.checked, tool: tool.value });
        store.set("replayBase", base.value.trim());
        store.set("replayTool", tool.value);
        out.replaceChildren(...replayResult(r));
      } catch (err) {
        out.replaceChildren(el("p", { class: "panel-error", role: "alert", text: sentence(err.message) }));
      } finally {
        go.disabled = false;
      }
    });
    $("replay-body").replaceChildren(
      el("p", { text: `A load test that sends the requests of ${rangeText(parseTs(d.from), parseTs(d.to))}${fl ? " (" + fl + ")" : ""} again, ` +
        "for k6 or vegeta: in the order they came, with the user agents that sent them. local-athena sends nothing: you run it, against the host you choose." }),
      form, out);
    if (!replayDlg.open) replayDlg.showModal();
    base.focus();
  }

  function replayResult(r) {
    const n = r.requests;
    const mins = Math.round(r.seconds / 60);
    const parts = [el("p", { text: `${fmtInt(n)} ${n === 1 ? "request" : "requests"} from ${r.table}, a ${mins >= 1 ? mins + "-minute" : r.seconds + "-second"} test.` })];
    const notes = r.notes.slice();
    const live = notes.findIndex((x) => x.includes("the site these logs came from"));
    if (live >= 0) parts.push(el("div", { class: "dlg-warn", role: "alert", text: notes.splice(live, 1)[0] }));
    if (notes.length) parts.push(el("ul", { class: "replay-notes" }, ...notes.map((x) => el("li", { text: x }))));
    const vegeta = r.tool === "vegeta";
    const cmd = vegeta ? r.command : `k6 run ${r.file}\nk6 run -e RATE=2 ${r.file}    # twice the pace`;
    const copy = el("button", { class: "btn ghost small", text: "Copy", title: "Copy the commands" });
    copy.addEventListener("click", () => copyText(copy, cmd, "Copy the commands:"));
    const type = vegeta ? "application/x-ndjson;charset=utf-8" : "text/javascript;charset=utf-8";
    const how = vegeta ? "Then send them with vegeta (github.com/tsenart/vegeta), from a machine that can reach the target:"
      : "Then run it with k6 (k6.io), from a machine that can reach the target:";
    parts.push(el("ul", { class: "dlg-files" }, el("li", {},
      el("button", { class: "btn small", text: "Download", title: `Save ${r.file}`, onclick: () => download(r.file, type, r.script) }),
      el("span", {}, el("code", { text: r.file }), el("br"), el("span", { class: "what", text: how })))),
      el("div", { class: "dlg-cmds" }, el("pre", { text: cmd }), copy));
    return parts;
  }

  // ------------------------------------------------------------ AWS cost
  // What the range's traffic cost on AWS, for the logs that say, as the
  // server works it out from them at list prices.
  const COST_FORMATS = ["alb", "nlb", "elb", "cloudfront", "cloudfront-realtime", "apigw", "waf", "cloudwatch", "tgw", "lattice", "netfw", "resolver", "vpc"];
  let costData = null; // the estimate on show, { cost, key }, for a report
  const LCU_RATES = {
    "new connections": "25 new connections a second",
    "active connections": "3,000 connections open in a minute",
    "processed bytes": "1 GB processed an hour (0.4 GB for Lambda)",
    "rule evaluations": "1,000 rule evaluations a second past the 10 free",
  };
  const NLCU_RATES = {
    "new connections": "50 new TLS connections a second",
    "active connections": "3,000 TLS connections open in a minute",
    "processed bytes": "1 GB processed an hour",
  };
  let costCtrl = null;

  async function loadCost(req, format) {
    const box = $("dash-cost");
    if (costCtrl) costCtrl.abort();
    costCtrl = null;
    costData = null;
    if (!COST_FORMATS.includes(format)) { box.classList.add("hidden"); box.replaceChildren(); return showSecs(); }
    const ctrl = (costCtrl = new AbortController());
    box.classList.add("loading");
    let c = null, err = "";
    try {
      c = (await api("/api/cost", req, ctrl.signal)).cost;
    } catch (e) {
      if (ctrl !== costCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      err = sentence(e.message);
    }
    if (ctrl !== costCtrl) return;
    costCtrl = null;
    // Few VPC flow logs say what is a NAT gateway: nothing to show, then.
    if (c && c.kind === "nat" && !c.items.length) c = null;
    // For a report of this dashboard.
    costData = c ? { cost: c, key: customKey(req) } : null;
    box.classList.remove("loading");
    box.classList.toggle("hidden", !c && !err);
    box.replaceChildren(err ? el("section", { class: "panel wide" }, el("div", { class: "panel-error", role: "alert", text: "What the traffic cost on AWS: " + err })) : c ? costPanel(c) : "");
    showSecs();
    tighten(box);
  }

  const fmtHours = (h) => h < 48 ? `${+h.toFixed(1)} ${h === 1 ? "hour" : "hours"}` : `${+(h / 24).toFixed(1)} days`;

  // costTable is an estimate's rows as the panel and a report show them:
  // [name, class] for each column, and each row's cells.
  function costTable(c) {
    if (c.kind === "alb" || c.kind === "nlb") {
      const n = c.kind === "nlb" ? "NLCU" : "LCU";
      const cols = [["Load balancer", ""], ["Region", ""], [c.kind === "nlb" ? "Connections" : "Requests", "n"], [n + "-hours", "n"], [`Most ${n}s`, "n"],
        ["Set by", ""], ["Hour cost", "n"], [n + " cost", "n"], ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.requests), +(it.lcu_hours || 0).toFixed(3) + "", +(it.peak_lcu || 0).toFixed(3) + "",
        driverText(it, n), fmtDollars(it.hour_cost || 0), fmtDollars(it.lcu_cost || 0), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "elb") {
      const cols = [["Load balancer", ""], ["Region", ""], ["Requests", "n"], ["Processed", "n"], ["Hour cost", "n"], ["Data cost", "n"], ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.requests), fmtBytes(it.bytes || 0),
        fmtDollars(it.hour_cost || 0), fmtDollars(it.data_cost || 0), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "apigw") {
      // Data out and connection minutes only when an API has some.
      const data = c.items.some((it) => it.bytes > 0), minutes = c.items.some((it) => it.connections > 0);
      const cols = [["API", ""], ["Kind", ""], ["Region", ""], ["Requests", "n"], ["Billed", "n"], ["A million", "n"], ["Requests cost", "n"],
        ...(data ? [["Data out", "n"], ["Data out cost", "n"]] : []), ...(minutes ? [["Connection minutes", "n"], ["Minutes cost", "n"]] : []), ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.api_type + (it.kind_guessed ? " (taken as)" : ""), it.region, fmtInt(it.requests), fmtInt(it.billed || 0),
        fmtDollars(it.per_million || 0), fmtDollars(it.request_cost || 0),
        ...(data ? [fmtBytes(it.bytes || 0), fmtDollars(it.transfer_cost || 0)] : []),
        ...(minutes ? [it.connections ? fmtInt(Math.round(it.connection_minutes || 0)) : "", fmtDollars(it.minute_cost || 0)] : []), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "waf") {
      // Challenges only when some were served.
      const challenges = c.items.some((it) => it.challenge_cost > 0);
      const cols = [["Web ACL", ""], ["Region", ""], ["Protects", "n"], ["Requests", "n"], ["Requests cost", "n"],
        ...(challenges ? [["Challenges cost", "n"]] : []), ["Fees", "n"], ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, `${fmtInt(it.resources || 0)} ${it.resources === 1 ? "resource" : "resources"}`, fmtInt(it.requests), fmtDollars(it.request_cost || 0),
        ...(challenges ? [fmtDollars(it.challenge_cost || 0)] : []), fmtDollars(it.fee_cost || 0), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "cloudwatch") {
      // Lambda's part only when a function ran.
      const lambda = c.items.some((it) => it.invocations > 0);
      const cols = [["Log group", ""], ["Region", ""], ["Events", "n"], ["Taken in", "n"], ["Logs cost", "n"],
        ...(lambda ? [["Invocations", "n"], ["GB-seconds", "n"], ["Lambda cost", "n"]] : []), ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.events || 0), fmtBytes(it.bytes || 0), fmtDollars(it.log_cost || 0),
        ...(!lambda ? [] : it.invocations ? [fmtInt(it.invocations), +(it.gb_seconds || 0).toFixed(3) + "", fmtDollars((it.request_cost || 0) + (it.compute_cost || 0))] : ["", "", ""]), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "tgw") {
      const cols = [["Transit gateway", ""], ["Region", ""], ["Attachments", "n"], ["Flows", "n"], ["Sent in", "n"], ["Attachments cost", "n"], ["Data cost", "n"], ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.units || 0), fmtInt(it.requests), fmtBytes(it.bytes || 0),
        fmtDollars(it.hour_cost || 0), fmtDollars(it.data_cost || 0), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "lattice") {
      const cols = [["Service", ""], ["Region", ""], ["Requests", "n"], ["Billed", "n"], ["Data", "n"], ["Hour cost", "n"], ["Requests cost", "n"], ["Data cost", "n"], ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.requests), fmtInt(it.billed || 0), fmtBytes(it.bytes || 0),
        fmtDollars(it.hour_cost || 0), fmtDollars(it.request_cost || 0), fmtDollars(it.data_cost || 0), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "netfw") {
      // TLS inspection only when a firewall does it.
      const inspects = c.items.some((it) => it.inspect_cost > 0);
      const cols = [["Firewall", ""], ["Region", ""], ["Endpoints", "n"], ["Processed", "n"], ["Endpoints cost", "n"],
        ...(inspects ? [["TLS inspection cost", "n"]] : []), ["Data cost", "n"], ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.units || 0), fmtBytes(it.bytes || 0), fmtDollars(it.hour_cost || 0),
        ...(inspects ? [fmtDollars(it.inspect_cost || 0)] : []), fmtDollars(it.data_cost || 0), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "resolver") {
      const cols = [["VPC or endpoint", ""], ["Region", ""], ["Queries", "n"], ["Billed", "n"], ["Network interfaces", "n"], ["Interfaces cost", "n"], ["Queries cost", "n"], ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.requests), fmtInt(it.billed || 0), it.endpoint ? fmtInt(it.units || 0) : "",
        fmtDollars(it.hour_cost || 0), fmtDollars(it.request_cost || 0), fmtDollars(it.total)]);
      return { cols, rows };
    }
    if (c.kind === "nat") {
      // What crossed Availability Zones only when some did.
      const crosses = c.items.some((it) => it.cross_bytes > 0);
      const cols = [["NAT gateway", ""], ["Region", ""], ["Zones", "n"], ["Flows", "n"], ["Processed", "n"], ["Hour cost", "n"], ["Data cost", "n"],
        ...(crosses ? [["From other zones", "n"], ["Cross-zone cost", "n"]] : []), ["Cost", "n"]];
      const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.units || 0), fmtInt(it.requests), fmtBytes(it.bytes || 0),
        fmtDollars(it.hour_cost || 0), fmtDollars(it.data_cost || 0),
        ...(crosses ? [fmtBytes(it.cross_bytes || 0), fmtDollars(it.cross_cost || 0)] : []), fmtDollars(it.total)]);
      return { cols, rows };
    }
    const cols = [["Distribution", ""], ["Pricing regions", ""], ["Requests", "n"], ["HTTPS", "n"], ["Data out", "n"], ["Data out cost", "n"], ["Requests cost", "n"],
      ...(c.realtime ? [["Log lines", "n"], ["Log cost", "n"]] : []), ["Cost", "n"]];
    const rows = c.items.map((it) => [it.name, it.region, fmtInt(it.requests), fmtInt(it.https || 0), fmtBytes(it.bytes), fmtDollars(it.transfer_cost || 0), fmtDollars(it.request_cost || 0),
      ...(c.realtime ? [fmtInt(it.log_lines || 0), fmtDollars(it.log_cost || 0)] : []), fmtDollars(it.total)]);
    return { cols, rows };
  }
  const isLB = (c) => c.kind === "alb" || c.kind === "nlb" || c.kind === "elb";
  const COST_TITLES = {
    apigw: "What API Gateway cost", waf: "What AWS WAF cost", tgw: "What the transit gateways cost", lattice: "What the VPC Lattice services cost",
    netfw: "What Network Firewall cost", resolver: "What Route 53 Resolver cost", nat: "What the NAT gateways cost",
  };
  const costTitle = (c) => c.kind === "nlb" ? "What the load balancers' TLS listeners cost" : isLB(c) ? "What the load balancers cost" :
    COST_TITLES[c.kind] ? COST_TITLES[c.kind] :
    c.kind === "cloudwatch" ? (c.items.some((it) => it.invocations > 0) ? "What the logs and Lambda functions cost" : "What the logs cost") : c.sampling ? `What CloudFront cost, counted up from a ${c.sampling}% sample` : "What CloudFront cost";
  const costPeak = (c) => c.series.reduce((m, h) => (h.cost > m.cost ? h : m), { cost: 0 });
  // The estimate's words: the total, the rate and the costliest hour.
  const costSum = (c) => {
    const peak = costPeak(c);
    return `${fmtDollars(c.total)} in ${fmtHours(c.hours)}: ${fmtDollars(c.per_hour)} an hour, about ${fmtDollars(c.per_month)} a month at this rate.` +
      (peak.cost > 0 && c.series.length > 1 ? ` The costliest hour, ${fmtWhen(parseTs(peak.hour))} UTC, came to ${fmtDollars(peak.cost)}.` : "");
  };
  const costWhat = (c) => (isLB(c) ? "load balancer" : { apigw: "API", waf: "web ACL", cloudwatch: "log group", tgw: "transit gateway", lattice: "service", netfw: "firewall", resolver: "VPC", nat: "NAT gateway" }[c.kind] || "distribution");
  const costIgnored = (c) => c.ignored && c.ignored.length ?
    `Left out: the ${c.ignored.map((k) => filterLabel(k).toLowerCase()).join(", ")} ${c.ignored.length === 1 ? "filter" : "filters"}. ${c.kind === "apigw" ? "An" : "A"} ${costWhat(c)} is billed for all it ${{ waf: "inspects", cloudwatch: "takes in", lattice: "answers", netfw: "processes", resolver: "asks", nat: "processes" }[c.kind] || "carries"}, so only the ${c.kind === "nat" ? "next hop, flow log" : costWhat(c)}${c.kind === "cloudwatch" ? ", function" : ""} and source filters apply.` : "";
  const costEmpty = (c) => `No ${{ nlb: "connections", cloudwatch: "events", tgw: "flows", netfw: "events", resolver: "queries" }[c.kind] || "requests"} in this range${isLB(c) ? ": each load balancer still costs " + fmtDollars(albHourly(c)) + " an hour it runs." : "."}`;
  const costHow = (c) => c.kind === "alb" ? "An ALB is billed for each hour it runs and for its LCUs each hour: the most, that hour, of " +
      Object.values(LCU_RATES).join("; ") + ", each of which makes one LCU."
    : c.kind === "nlb" ? "An NLB is billed for each hour it runs and for its NLCUs each hour: for a TLS listener, the most, that hour, of " +
      Object.values(NLCU_RATES).join("; ") + ", each of which makes one NLCU."
    : c.kind === "apigw" ? "Billed is what API Gateway bills: each request to a REST or HTTP API, each message to a WebSocket API. A million is the price a million of them came to, on average, by the API's kind and region, in the tier this range's rate would reach in a month."
    : c.kind === "waf" ? "Fees are what the web ACLs, or from 1 February 2027 the resources they protect, cost for the hours of the range, with or without requests."
    : c.kind === "tgw" ? "Sent in is what the attachments sent into the gateway, which is what it bills: a flow goes in at one attachment and out at another."
    : c.kind === "nat" ? "Processed is what went through a gateway, both ways, which is what it bills. A regional gateway pays the hours of each zone it is in. From other zones is what went between it and an interface in another Availability Zone, which is taken to be charged for as data between the two is."
    : c.kind === "lattice" ? "Billed is the requests past the first 300,000 of each hour, which are free."
    : c.kind === "resolver" ? "Billed is, for an endpoint, the queries through it, and for a VPC, those DNS Firewall inspected."
    : "";

  function costPanel(c) {
    const what = costWhat(c);
    const card = el("section", { class: "panel wide cost", "data-panel": "cost" },
      el("div", { class: "panel-head" }, el("h3", { text: costTitle(c) })),
      el("div", { class: "panel-hint", text: "An estimate from the logs, at list prices: " + c.prices + "." }));
    const peak = costPeak(c);
    card.append(el("p", { class: "cost-sum" }, el("b", { text: fmtDollars(c.total) }), ` in ${fmtHours(c.hours)}: ${fmtDollars(c.per_hour)} an hour, about `,
      el("b", { text: fmtDollars(c.per_month) }), " a month at this rate.",
      peak.cost > 0 && c.series.length > 1 ? ` The costliest hour, ${fmtWhen(parseTs(peak.hour))} UTC, came to ${fmtDollars(peak.cost)}.` : ""));
    if (costIgnored(c)) card.append(el("div", { class: "panel-note quiet", text: costIgnored(c) }));
    if (!c.items.length) {
      card.append(el("div", { class: "panel-empty", text: costEmpty(c) }));
    } else {
      const { cols, rows } = costTable(c);
      const body = el("tbody");
      c.items.forEach((it, k) => {
        // A resolver endpoint serves many VPCs, and a NAT gateway may be in
        // its own lines alone: nothing to filter by.
        const key = c.kind === "nat" ? "next_hop" : "group", active = dash.filter[key] === it.name;
        const none = it.endpoint ? "A resolver endpoint, which serves every VPC that uses it" :
          c.kind === "nat" && !it.next_hop ? "No flow in the range gives this gateway's ID as its next hop" : "";
        const tr = el("tr", { class: active ? "active" : none ? "static" : "",
          title: active ? "Already filtered by this" : none || `Filter by ${key === "next_hop" ? "next hop" : what} ${it.name}`,
          onclick: () => { if (!active && !none) addFilter(key, it.name); } },
          ...rows[k].map((t, i) => el("td", { class: cols[i][1] || (t && String(t).length > 22 ? "long" : ""), text: t })));
        if (c.kind === "alb" || c.kind === "nlb") tr.title += "\n" + (c.kind === "nlb" ? lcuText(it, NLCU_RATES, "NLCU") : lcuText(it, LCU_RATES));
        body.append(tr);
      });
      card.append(el("div", { class: "mini-wrap" }, el("table", { class: "mini cost-grid" },
        el("thead", {}, el("tr", {}, ...cols.map(([n, k]) => el("th", { class: k, text: n })))), body)));
    }
    card.append(el("details", { class: "cost-how" }, el("summary", { text: "How this is worked out" }),
      costHow(c) ? el("p", { text: costHow(c) }) : "",
      el("ul", {}, ...c.assumptions.map((a) => el("li", { text: a })))));
    return card;
  }

  // costReport is the estimate as a report's panel, if the dashboard
  // showed one for d: the hint says what the panel's words and "How this
  // is worked out" say.
  function costReport(d) {
    if (!costData || costData.key !== customKey({ table: d.table, from: d.from, to: d.to, filter: d.filter || dash.filter })) return null;
    const c = costData.cost;
    const { cols, rows } = costTable(c);
    const hint = [`An estimate from the logs, at list prices: ${c.prices}.`, costSum(c), costIgnored(c), costHow(c), ...c.assumptions].filter(Boolean).join(" ");
    return {
      id: "cost", wide: true, title: costTitle(c), hint, empty: costEmpty(c),
      cols: cols.map(([name, k], i) => ({ name, i, numeric: k === "n" })), rows, bars: -1, raw: rows.map((r) => [...r]), sql: "",
      columns: cols.map(([n]) => n), cell: (v) => (v == null ? "" : String(v)),
    };
  }

  // The hourly price of the first load balancer, for an empty range.
  const albHourly = (c) => {
    const it = c.items[0];
    if (it && (it.price || it.elb_price)) return (it.price || it.elb_price).hour;
    return c.kind === "elb" ? 0.025 : 0.0225;
  };

  // What set a load balancer's LCUs, and how often.
  function driverText(it, unit = "LCU") {
    if (!it.lcu_hours) return "–";
    const share = it.drivers[it.driver] || 0;
    return share >= 0.995 ? it.driver : `${it.driver} (${Math.round(share * 100)}% of ${unit}-hours)`;
  }

  // Each dimension's LCUs on average, for a row's tooltip.
  function lcuText(it, rates, unit = "LCU") {
    return unit + "s on average: " + Object.keys(rates).map((d) => `${d} ${+((it.avg_lcu || {})[d] || 0).toPrecision(3)}`).join(", ");
  }

  // ------------------------------------------------- pinned saved queries
  // A saved query with a "-- panel: table", "bar" or "line" line among the
  // comments it starts with shows above the panels, run by the server over
  // the dashboard's table, range and filters.
  let customData = null, customCtrl = null, customReq = null, customDraws = [];
  const PANEL_SHOWS = ["table", "bar", "line"];
  const PANEL_LINE = /^--\s*panel\s*:\s*([a-z]*)\s*$/i;
  // Which dashboard the panels were run for.
  const customKey = (r) => JSON.stringify([r.table, r.from, r.to, r.filter]);

  async function loadCustomPanels(req = customReq) {
    if (!req) return;
    customReq = req;
    if (customCtrl) customCtrl.abort();
    const ctrl = (customCtrl = new AbortController());
    $("dash-custom").classList.add("loading");
    let c;
    try {
      c = await api("/api/panels", req, ctrl.signal);
    } catch (e) {
      if (ctrl !== customCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      c = { panels: [], error: sentence(e.message) };
    } finally {
      if (ctrl === customCtrl) customCtrl = null;
    }
    customData = { ...c, key: customKey(req) };
    renderCustomPanels();
  }

  function renderCustomPanels() {
    const box = $("dash-custom");
    box.classList.remove("loading");
    box.replaceChildren();
    customDraws = [];
    const c = customData;
    const empty = !c || (!c.panels.length && !c.error && !c.more);
    box.classList.toggle("hidden", empty);
    showSecs();
    if (empty) return;
    if (c.error) box.append(el("section", { class: "panel wide" }, el("div", { class: "panel-error", role: "alert", text: "Your pinned panels: " + c.error })));
    for (const p of c.panels) box.append(customPanel(p));
    if (c.more) box.append(el("div", { class: "custom-more", text: `${fmtInt(c.more)} more pinned ${c.more === 1 ? "query is" : "queries are"} left out: the dashboard runs the first ${c.max} by name. Unpin some to make room.` }));
    customDraws.forEach((f) => f());
  }

  // How p's rows show: a line needs a number column, a bar the same.
  function customShape(p) {
    const res = p.result;
    if (!res || !res.rows.length) return { show: p.show };
    const g = guessChart(res);
    if (!g.y.length) return { show: "table", note: p.show === "table" ? "" : "No number column to draw, so a table." };
    return { show: p.show, chart: { ...g, kind: "line" } };
  }

  function customPanel(p) {
    const res = p.result;
    const shape = customShape(p);
    const card = el("section", { class: "panel custom" + (shape.show === "line" && shape.chart ? " wide" : "") });
    const sel = el("select", { class: "panel-show", "aria-label": `How ${p.name} shows`, title: "How this panel shows its rows (the -- panel: line in the query)",
      onchange: (e) => pinSaved(p.name, e.target.value) }, ...PANEL_SHOWS.map((x) => el("option", { value: x, text: x })));
    if (!PANEL_SHOWS.includes(p.show)) sel.prepend(el("option", { value: p.show, text: p.show, disabled: "" }));
    sel.value = p.show;
    // Only whoever saved it, with the right to save, can change how it shows
    // or unpin it; anyone can open it in the SQL view.
    const ours = mine(p.author) && can("queries");
    const by = p.author ? ` (saved by ${p.author})` : "";
    card.append(el("div", { class: "panel-head" }, el("h3", { text: p.name, title: `The saved query ${p.name}, pinned to the dashboard${by}` }),
      el("span", { class: "panel-tools" }, ours ? sel : "",
        ours ? el("button", { class: "btn ghost small", text: "Edit", title: "Open the saved query, placeholders and all, to change it", onclick: () => { setView("sql"); openSaved(p.name); } }) : "",
        sqlButton(p.sql, p.name, "Open the query as it ran here, the placeholders filled in"),
        ours ? el("button", { class: "panel-unpin", text: "×", title: `Unpin ${p.name} from the dashboard (the saved query stays)`, "aria-label": `Unpin ${p.name}`, onclick: () => pinSaved(p.name, "") }) : "")));
    const hint = [p.description, shape.note, res && res.truncated ? `First ${fmtInt(res.limit)} rows` : ""].filter(Boolean).join(" · ");
    if (hint) card.append(el("div", { class: "panel-hint", text: hint }));
    if (p.error) {
      card.append(el("div", { class: "panel-error", role: "alert", text: p.error }));
      return card;
    }
    if (!res.rows.length) {
      card.append(el("div", { class: "panel-empty", text: "Nothing in this range." }));
      return card;
    }
    if (shape.show === "line") {
      const plot = el("div", { class: "plot" }), legend = el("span", { class: "legend" });
      card.append(el("figure", { class: "chart custom-chart" }, el("figcaption", {}, legend), plot));
      const order = chartOrder(res, shape.chart, res.rows.map((_, k) => k));
      customDraws.push(() => {
        const series = drawResult(plot, res, shape.chart, order, 200);
        legend.replaceChildren(...series.map((x) => el("span", { class: "lg" }, el("i", { class: x.cls }), x.label)));
      });
      return card;
    }
    const numeric = res.types.map((t) => NUMERIC.test(t));
    const barCol = shape.show === "bar" && shape.chart ? res.columns.indexOf(shape.chart.y[0]) : -1;
    const max = barCol < 0 ? 0 : Math.max(...res.rows.map((r) => Math.abs(Number(r[barCol]) || 0)));
    const table = el("table", { class: "mini" }, el("thead", {}, el("tr", {}, ...res.columns.map((c, i) => el("th", { class: numeric[i] ? "n" : "", text: c })))));
    const body = el("tbody");
    for (const r of res.rows) {
      const tr = el("tr", { class: "static" });
      r.forEach((v, i) => {
        const t = panelCell(v);
        const td = el("td", { class: (numeric[i] ? "n" : "") + (v == null ? " null" : ""), text: t });
        if (i === barCol && max) { td.classList.add("bar-cell"); td.style.setProperty("--w", ((100 * Math.abs(Number(v) || 0)) / max).toFixed(1) + "%"); }
        if (t.length > 60) td.title = visible(t);
        tr.append(td);
      });
      body.append(tr);
    }
    table.append(body);
    card.append(el("div", { class: "mini-wrap" }, table));
    return card;
  }
  const panelCell = (v) => v == null ? NONE : typeof v === "number" ? (Number.isInteger(v) ? fmtInt(v) : String(v)) :
    typeof v === "object" ? JSON.stringify(v) : String(v) === "" ? "(empty)" : String(v);

  // sql with its "-- panel:" line set to show, or taken out for "". The
  // line goes after a first-line comment (what the query is for), else
  // first, as the server reads it: among the comments the query starts with.
  function withPanel(sql, show) {
    const bom = sql.startsWith("\ufeff") ? "\ufeff" : "";
    const cr = sql.includes("\r\n") ? "\r" : "";
    const lines = sql.slice(bom.length).split("\n");
    const out = [];
    let lead = true;
    for (const l of lines) {
      const t = l.trim();
      if (lead && t !== "" && !t.startsWith("--")) lead = false;
      if (lead && PANEL_LINE.test(t)) continue;
      out.push(l);
    }
    if (show) out.splice(out.length && out[0].trim().startsWith("--") ? 1 : 0, 0, "-- panel: " + show + cr);
    return bom + out.join("\n");
  }

  // Pins the saved query name to the dashboard (show: table, bar or line)
  // or unpins it (""), by rewriting its file's "-- panel:" line.
  async function pinSaved(name, show) {
    try {
      const q = await api(savedPath(name));
      const sql = withPanel(q.sql, show);
      if (sql !== q.sql) await api(savedPath(name), { sql, replace: true }, undefined, "PUT");
      // A tab with the query as it was saved gets the new line too.
      tabs.forEach((t, i) => {
        if (t.saved !== name || t.sql.trim() !== q.sql.trim()) return;
        t.sql = sql;
        if (i === active) setEditor(sql);
      });
      saveTabs();
      savedErr = "";
    } catch (e) {
      savedErr = sentence(e.message);
      if (view === "dashboard") alert(savedErr);
    }
    loadSaved();
    loadCustomPanels();
  }

  let resizeTimer;
  new ResizeObserver(() => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => { if (dashData && view === "dashboard") { renderCharts(); customDraws.forEach((f) => f()); } }, 120);
  }).observe($("dash-charts"));

  // --------------------------------------------------------------- trace
  let traceData = null;
  let traceCtrl = null;
  let traceStale = true;
  let noTrace = false;
  const ID_COLUMNS = ["trace_id", "request_id", "requestid"];

  // requestOf is what identifies row r of res to the trace API.
  function requestOf(res, r, table = dashData && dashData.table, client) {
    const at = (c) => { const i = res.columns.indexOf(c); return i < 0 || r[i] == null ? "" : String(r[i]); };
    const idc = ID_COLUMNS.find((c) => res.columns.includes(c));
    return { table, id: idc ? at(idc) : "", time: at("time"), client: client != null ? client : at("client_ip") };
  }

  // traceButton opens the trace of a row's request; null if it has no ID,
  // nor is a log line with an address, which its request is found by.
  function traceButton(res, r) {
    const t = requestOf(res, r);
    return t.id || (dashData.kind === "cloudwatch" && t.time && t.client) ? el("button", { type: "button", class: "btn ghost tiny", text: "Trace", title: "Everything logged for this request, and the request itself in the other logs",
      onclick: (e) => { e.stopPropagation(); openTrace(t, e.currentTarget); } }) : null;
  }

  // openTrace shows the trace of t in the panel at the side; from: what was
  // clicked. openTracePage shows it as a page of its own, a new entry of the
  // browser's history, so Back returns to where you were; data: its answer,
  // when it is there already.
  function openTrace(t, from) {
    t = cleanTrace(t);
    if (t) openPeek("trace", t, from);
  }
  function openTracePage(t, data) {
    t = cleanTrace(t);
    if (!t) return;
    hidePeek();
    traceReq = t;
    store.set("trace", t);
    traceStale = !data;
    showLink(traceLink(t), { la: 1 });
    if (data) {
      if (traceCtrl) traceCtrl.abort();
      traceData = data;
      $("trace-id").value = t.id !== "-" ? t.id : "";
      $("trace-error").classList.add("hidden");
      renderTrace();
    }
    setView("trace");
  }

  async function loadTrace() {
    traceStale = false;
    if (traceCtrl) traceCtrl.abort();
    $("trace-id").value = traceReq && traceReq.id !== "-" ? traceReq.id : "";
    renderTraceControls();
    $("trace-error").classList.add("hidden");
    if (!traceReq) {
      traceData = null;
      $("trace-body").replaceChildren();
      $("trace-intro").classList.remove("hidden");
      $("trace-status").textContent = "";
      return;
    }
    const ctrl = (traceCtrl = new AbortController());
    $("trace-progress").classList.remove("hidden");
    $("trace-progress").classList.add("indeterminate");
    $("trace-status").textContent = "Looking…";
    try {
      const d = await api("/api/trace", traceReq, ctrl.signal);
      if (ctrl !== traceCtrl) return;
      traceData = d;
      renderTrace();
    } catch (e) {
      if (ctrl !== traceCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      traceData = null;
      $("trace-body").replaceChildren();
      $("trace-intro").classList.remove("hidden");
      $("trace-error").textContent = visible(e.message);
      $("trace-error").classList.remove("hidden");
      $("trace-status").textContent = "";
    } finally {
      if (ctrl === traceCtrl) {
        $("trace-progress").classList.add("hidden");
        traceCtrl = null;
      }
      renderTraceControls();
    }
  }

  function renderTraceControls() {
    $("trace-back").disabled = !(history.state && history.state.la);
    $("trace-link").disabled = $("trace-report").disabled = !traceData;
  }

  const docOf = (table, col) => {
    const t = schema.find((x) => x.name === table);
    const c = t && t.columns.find((x) => x.name === col);
    return (c && c.doc) || "";
  };

  // tracePanel is a card like the dashboard's, with Open in SQL.
  // copyText puts text on the clipboard, or shows it to copy by hand where
  // there is no clipboard (plain HTTP away from localhost).
  async function copyText(btn, text, ask) {
    try {
      await navigator.clipboard.writeText(text);
      flash(btn, "Copied");
    } catch {
      window.prompt(ask, text);
    }
  }
  // The curl command for a request in a panel, from the server, which quotes
  // what came from the logs.
  async function copyCurl(btn, t) {
    try {
      const c = await api("/api/curl", { ...t, redact: redactOn });
      await copyText(btn, c.command, "Copy this command:");
    } catch (err) {
      flash(btn, err.message && err.message.length < 60 ? err.message : "No curl for this one");
    }
  }

  function tracePanel(title, sub, sql) {
    const head = el("div", { class: "panel-head" }, el("h3", {}, title, el("span", { class: "trace-sub", text: sub })));
    if (sql) head.append(sqlButton(sql, title, "Open this query in the SQL editor"));
    return el("section", { class: "panel" }, head);
  }

  // traceRows is a part's rows as a table: the traced request marked, the
  // others a click away from their own trace.
  function traceRows(d, part, client) {
    const res = part.result;
    return logRows(res, part.table, (r) => {
      const req = requestOf(res, r, part.table, client);
      return isTraced(d, res, r, part.table) ? { class: "anchor", title: "The request traced here" } :
        { title: "Trace this request", onclick: (e) => openTrace(req, e.currentTarget) };
    });
  }
  // logRows is rows of a log as a table, each value in full. A column that
  // says the same in every row, or nothing, is told of once over the table,
  // which leaves its room to the rest. What a row is about always has its
  // column. row gives the attributes of a row.
  const ALWAYS_SHOWN = /^(time|message|login|username|action|method|request_method|uri|url|.*_(time|url|uri|path|ip|status|status_code|method)|status)$/i;
  const A_TIME = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?$/;
  function logRows(res, source, row) {
    const numeric = res.types.map((t) => NUMERIC.test(t)), cells = res.rows.map((r) => r.map(cellText));
    const nothing = (t) => t == null || t === "" || t === "-";
    const left = [], empty = [], same = new Map(), as = new Map(); // what every row has: the columns that have it
    res.columns.forEach((c, i) => {
      const v = cells.length ? cells[0][i] : null, name = colName(c);
      if (!cells.length || ALWAYS_SHOWN.test(c)) return left.push(i);
      if (cells.every((r) => nothing(r[i]))) return empty.push(name);
      if (cells.length < 3) return left.push(i);
      if (cells.every((r) => r[i] === v)) return same.set(v, [...(same.get(v) || []), name]);
      const like = left.find((j) => !numeric[j] && !numeric[i] && cells.every((r) => r[j] === r[i]));
      if (like === undefined) return left.push(i);
      as.set(like, [...(as.get(like) || []), name]);
    });
    const says = [...same].map(([v, names]) => [names.join(", "), v]);
    const over = el("p", { class: "panel-hint same-cols" });
    if (says.length) over.append("The same in every row: ", ...says.flatMap(([n, v], i) => [...(i ? [" · "] : []), `${n} `, el("code", { text: v })]), ". ");
    for (const [j, names] of as) over.append(`${names.join(", ")}: the same as ${colName(res.columns[j])}. `);
    if (empty.length) over.append(`${cells.length > 1 ? "Empty in every row" : "Empty"}: ${empty.join(", ")}.`);
    const body = el("tbody", {}, ...res.rows.map((r, k) => el("tr", row(r), ...left.map((i) => {
      const t = cells[k][i], msg = res.columns[i] === "message";
      return el("td", { class: (numeric[i] ? "n" : msg ? "msg" : t && t.length > 22 ? (A_TIME.test(t) ? "when" : "long") : "") + (t == null ? " null" : ""), text: t == null ? NONE : msg ? cutLine(t.trimEnd(), "… (cut: open it in SQL for the rest)") : t });
    }))));
    const wrap = el("div", { class: "mini-wrap" }, el("table", { class: "mini log-rows" + (left.some((i) => res.columns[i] === "message") ? " log-lines" : "") },
      el("thead", {}, el("tr", {}, ...left.map((i) => el("th", { class: numeric[i] ? "n" : "", ...colHead(res.columns[i], docOf(source, res.columns[i])) })))), body));
    return over.childNodes.length ? [over, wrap] : [wrap];
  }

  // What makes an application's log lines name a request, by the log the
  // request is in.
  const LOG_ID_HINTS = {
    alb_logs: "The load balancer sends each request on with its trace ID in the X-Amzn-Trace-Id header: an application that logs the header can be followed.",
    elb_logs: "Classic ELB gives requests no ID.",
    cloudfront_logs: "CloudFront sends each request on with its ID in the X-Amz-Cf-Id header: an application that logs the header can be followed.",
    apigw_logs: "Put $context.integration.requestId in the API's access log format as integrationRequestId: it is the request ID in the Lambda function's own logs. A function that logs event.requestContext.requestId can be followed too.",
  };
  const logIDHint = (table) => LOG_ID_HINTS[table.replace("_realtime", "")] || "An application that logs the request's ID can be followed.";

  // What the view says of a trace, and a report on it: the same words.
  const traceWho = (d) => [geoText(d.client_geo), d.client_cloud, d.client_crawler && `a ${d.client_crawler} crawler address`, d.client_tor && "a Tor exit"].filter(Boolean).join(" · ");
  const traceWarnings = (d) => [
    // A crawler by its user agent only: its company doesn't list the address.
    d.fake_bot && `Says it is ${d.fake_bot}, but its address isn't one its company publishes for its crawlers: someone else using the name.`,
    d.client_bad && `The client's address is on a known-bad list: ${d.client_bad}.`].filter(Boolean);
  const NO_REQUEST = (d) => d.line ? `The log line of ${d.time} UTC names ${d.client}, which sent no request in the other logs here, from ${Math.round(d.window_seconds / 60)} minutes before it to ${d.line.after_hours} hours after it.` :
    `These log lines name ${d.id}, but no request in the other logs here has an ID that is in them: it was called another way, or by a request whose log isn't loaded.`;
  // How the request was found, when that was from a log line's address.
  const traceFrom = (d) => d.request && d.line ? `Found from the log line of ${d.line.time} UTC: the request of its address nearest to it${d.line.browser ? ", with the browser the line names" : ""}, ${nearText(-d.line.seconds)}.` +
    (d.line.browser ? "" : " Where several people share the address, it can be someone else's.") : "";
  // nearText words s seconds before something, or after it when s is under 0.
  const nearText = (s, it = " it") => {
    const d = Math.abs(s), long = d < 120 ? `${Math.round(d)} s` : d < 7200 ? `${Math.round(d / 60)} min` : `${Math.round(d / 3600)} h`;
    return d < 1 ? `within a second${it && " of" + it}` : `${long} ${s < 0 ? "after" : "before"}${it}`;
  };
  // Whom the applications' logs name at the client's address: { title, sub,
  // says, hint, users: { cols, right, rows: [{ cells, name }] }, lines }.
  const USERS_TITLE = "Who was at this address";
  const USERS_HINT = "People share an address (an office, a clinic, a phone network) and it passes from one to the next, so a name here says who may have sent the request, not who did.";
  function traceUsers(d) {
    const a = d.address, n = a.users.length + (a.more || 0), lines = a.lines.result.rows.length;
    const cols = ["user", d.request ? "when" : "", d.request ? "browser" : "", "lines", "failed", "first", "last"].filter(Boolean);
    const cell = { user: (u) => u.name, when: (u) => nearText(u.seconds || 0, ""), browser: (u) => ({ same: "the request's", other: "another" })[u.browser] || null,
      lines: (u) => fmtInt(u.lines), failed: (u) => fmtInt(u.failed || 0), first: (u) => u.first, last: (u) => u.last };
    const minutes = Math.round(a.window_seconds / 60);
    return { title: USERS_TITLE, says: a.says, hint: n ? USERS_HINT : "", sql: a.users_sql,
      sub: `${a.table} · ${plural(n, "user", "users")} named${a.more ? ` (the first ${fmtInt(a.users.length)} of them here)` : ""}`,
      users: n ? { cols, right: cols.map((c) => c === "lines" || c === "failed"), rows: a.users.map((u) => ({ cells: cols.map((c) => cell[c](u)), name: u.hidden ? "" : u.name })) } : null,
      lines: lines ? { title: "Lines that name the address", part: a.lines, sub: `${minutes} minutes either side · ${fmtInt(lines)} ${lines === 1 ? "line" : "lines"}${a.lines.result.truncated || lines >= 200 ? " (the first " + fmtInt(lines) + ")" : ""}` } : null };
  }
  // rowSize is a button made as small as the others of a table's row.
  const rowSize = (b) => { b.classList.replace("small", "tiny"); return b; };
  // userLines opens every line that names a user, at any address, in SQL.
  const userLines = (table, name) => rowSize(sqlButton(`SELECT time, login, client_ip, browser, log_group, message\nFROM ${table}\nWHERE lower(username) = '${name.toLowerCase().replaceAll("'", "''")}'\nORDER BY time DESC\nLIMIT 500;`,
    "Lines that name " + name, "Every line that names this user, at any address, in the SQL editor"));
  // usersTable is a table of users; name of a row: to open their lines.
  function usersTable(t, table) {
    return el("div", { class: "mini-wrap" }, el("table", { class: "mini" },
      el("thead", {}, el("tr", {}, ...t.cols.map((c, i) => el("th", { class: t.right[i] ? "n" : "", ...colHead(c, USER_COLS[c]) })), ...(table ? [el("th", { class: "act", "aria-label": "Actions" })] : []))),
      el("tbody", {}, ...t.rows.map((x) => el("tr", {}, ...x.cells.map((v, i) => el("td", { class: (t.right[i] ? "n" : v && v.length > 30 ? "long" : "") + (v == null ? " null" : ""), text: v == null ? NONE : v })),
        ...(table ? [el("td", { class: "act" }, ...(x.name ? [userButton(x.name), userLines(table, x.name)] : []))] : []))))));
  }
  const USER_COLS = { user: "Whom a log line names", when: "How long before the request they were last named, or after it first", browser: "Whether a line has the request's user agent", lines: "Lines that name them at this address",
    failed: "Those of the lines that tell of something that failed, such as a wrong password", first: "The first of the lines, UTC", last: "The last of them, UTC" };
  // traceWhoPanel is traceUsers as a card.
  function traceWhoPanel(d) {
    const g = traceUsers(d), card = tracePanel(g.title, g.sub, g.sql);
    card.append(el("p", { class: "trace-says", text: g.says }));
    if (g.hint) card.append(el("div", { class: "panel-hint", text: g.hint }));
    if (g.users) card.append(usersTable(g.users, d.address.table));
    if (g.lines) card.append(el("div", { class: "trace-part" }, el("h4", {}, g.lines.title, el("span", { class: "trace-sub", text: g.lines.sub }), sqlButton(g.lines.part.sql, g.lines.part.table, "Open this query in the SQL editor")), userLog(whoLines(g.lines.part), "… (cut: open it in SQL for the rest)")));
    return card;
  }
  const whoLines = (p) => {
    const at = (c) => p.result.columns.indexOf(c), [ti, ui, li, vi, mi] = ["time", "user", "log", "level", "message"].map(at);
    const str = (v) => (v == null ? null : String(v));
    return p.result.rows.map((r) => ({ time: String(r[ti]), user: str(r[ui]), log: String(r[li]), level: str(r[vi]), msg: String(r[mi] == null ? "" : r[mi]).trimEnd() }));
  };
  const userLog = (lines, cut) => el("div", { class: "mini-wrap" }, el("table", { class: "mini log-lines" },
    el("thead", {}, el("tr", {}, ...["Time", "User", "Log", "Message"].map((c) => el("th", { text: c })))),
    el("tbody", {}, ...lines.map((l) => el("tr", {}, el("td", { class: "at", text: l.time }), el("td", { class: l.user == null ? "null" : "", text: l.user == null ? NONE : l.user }),
      el("td", { text: l.log }), el("td", { class: "msg", text: cutLine(l.msg, cut) }))))));
  const traceID = (d) => (d.id_name && d.id && d.id !== "-" ? `${d.id_name} ${d.id}` : "");
  // How the request was matched in every log, or why it can't be.
  const traceMatched = (d) => !d.id_name ? `${d.title} logs have no request ID, so the request can't be followed into other logs. The client's requests around it are below.` :
    !traceID(d) ? "This request has no trace ID, so it can't be followed into other logs." :
    !d.xray_ids.length ? "Matched on the request ID." :
    d.xray_ids.some((x) => d.id.toLowerCase().includes(x)) ?
      `Matched on the X-Ray trace ID ${d.xray_ids[0]}${d.xray_ids.length > 1 ? " (and " + d.xray_ids.slice(1).join(", ") + ")" : ""}: each load balancer the request passed logs it, and WAF logs it as the request ID.` :
      `Matched on the request ID and the X-Ray trace ID ${d.xray_ids.join(", ")}.`;
  const traceAlone = (d) => d.related.length === 1 && d.related[0].result.rows.length === 1 ? "No other log has an entry with this ID." : "";
  const partSub = (p) => { const n = p.result.rows.length; return `${p.table} · ${fmtInt(n)} ${n === 1 ? "entry" : "entries"}`; };
  const nearbySub = (d) => {
    const n = d.nearby.result.rows.length;
    return `${d.client} · ${Math.round(d.window_seconds / 60)} minutes either side · ${fmtInt(n)} ${n === 1 ? "request" : "requests"}${d.nearby.result.truncated ? " (the first " + fmtInt(n) + ")" : ""}`;
  };
  // isTraced: row r of res, a part's rows from table, is the request itself.
  const isTraced = (d, res, r, table) => {
    const q = requestOf(res, r, table, "");
    return table === d.table && q.time === d.time && (!d.id_name || q.id === d.id);
  };
  // What the applications logged: { sub, hint, runs: [{ name, text, bad }],
  // lines: [{ time, log, level, msg, bad, title }] }, or why there is none.
  function traceLogs(d) {
    const g = d.logs, n = g.lines ? g.lines.result.rows.length : 0;
    if (!n) {
      const unanswered = d.request && ["target_status_code", "backend_status_code"].some((c) => { const i = d.request.result.columns.indexOf(c); return i >= 0 && d.request.result.rows[0] && d.request.result.rows[0][i] == null; });
      return { sub: g.table, runs: [], lines: [], sql: g.lines && g.lines.sql,
        empty: g.looked.length ? `No line within ${Math.round(g.window_seconds / 60)} minutes of the request names it.` : "This request has no ID to look for in the application's logs.",
        hint: (unanswered ? "The target never answered this request, so it may have nothing to say about it. " : "") + logIDHint(d.table) };
    }
    const runs = g.runs.map((r) => {
      const how = r.timed_out ? "timed out" : r.crashed ? "crashed" : r.errors ? `logged ${plural(r.errors, "error", "errors")}` : "";
      const facts = [r.duration_ms != null && `ran ${fmtMs(r.duration_ms)}`, how, r.cold_ms != null && `cold start ${fmtMs(r.cold_ms)}`,
        r.memory_mb != null && r.memory_size_mb != null && `${r.memory_mb} of ${r.memory_size_mb} MB used`].filter(Boolean);
      return { name: r.function, text: `${facts.join(" · ") || "no REPORT line yet"} · request ${r.request_id}`, bad: !!how };
    });
    const res = g.lines.result, at = (c) => res.columns.indexOf(c);
    const [ti, li, vi, mi, ri, si] = ["time", "log", "level", "message", "request_id", "log_stream"].map(at);
    const lines = res.rows.map((r) => {
      // Without the time, request ID and level Lambda's Node.js runtime puts
      // first: they are in columns of their own.
      const msg = String(r[mi] == null ? "" : r[mi]).trimEnd().replace(/^\d{4}-\d\d-\d\dT[0-9:.]+Z\t[0-9a-f-]{36}\t[A-Z]+\t/, "");
      const bad = /^(ERROR|FATAL|PANIC|SEVERE|ALERT|EMERG|EMERGENCY|50|60)$/.test(r[vi] || "") || (r[vi] == null && /Task timed out after |Runtime exited /.test(msg));
      return { time: String(r[ti]), log: String(r[li]), level: r[vi] == null ? null : String(r[vi]), msg, bad,
        title: [r[ri] && "request " + r[ri], "stream " + r[si]].filter(Boolean).join(", ") };
    });
    return { sub: `${g.table} · ${fmtInt(n)} ${n === 1 ? "line" : "lines"}${res.truncated || n >= 500 ? " (the first " + fmtInt(n) + ")" : ""}`, runs, lines, sql: g.lines.sql,
      hint: `Lines that name ${g.ids.join(" or ")}, and the rest of what was logged under the same request ID or by the same Lambda invocation.` };
  }

  // logPanel fills card with what traceLogs gives; cut: what a line too long
  // to show ends with.
  function logPanel(card, g, cut) {
    if (!g.lines.length) {
      card.append(el("div", { class: "panel-empty", text: g.empty }), el("div", { class: "panel-hint", text: g.hint }));
      return card;
    }
    card.append(el("div", { class: "panel-hint", text: g.hint }));
    for (const r of g.runs) card.append(el("p", { class: r.bad ? "trace-warn" : "trace-run", role: "note" }, el("b", { text: r.name }), " " + r.text));
    card.append(el("div", { class: "mini-wrap" }, el("table", { class: "mini log-lines" },
      el("thead", {}, el("tr", {}, ...["Time", "Log", "Level", "Message"].map((c) => el("th", { text: c })))),
      el("tbody", {}, ...g.lines.map((l) => el("tr", { class: l.bad ? "bad" : "", title: l.title },
        el("td", { class: "at", text: l.time }), el("td", { text: l.log }), el("td", { class: l.level == null ? "null" : "", text: l.level == null ? "–" : l.level }),
        el("td", { class: "msg", text: cutLine(l.msg, cut) })))))));
    return card;
  }
  const cutLine = (msg, cut) => (msg.length > 4000 ? msg.slice(0, 4000) + cut : msg);
  // traceLogLines is what the applications logged about the request.
  function traceLogLines(d) {
    const g = traceLogs(d);
    return logPanel(tracePanel("What the application logged", g.sub, g.sql), g, "… (cut: open it in SQL for the rest)");
  }

  const traceSays = (d) => `${d.title} · ${d.time} UTC · ${fmtMs(d.elapsed_ms)}`;
  function renderTrace() {
    $("trace-intro").classList.add("hidden");
    $("trace-status").textContent = traceSays(traceData);
    fillTrace($("trace-body"), traceData);
  }
  // fillTrace puts the trace d in box: the page's, or the side panel's.
  function fillTrace(box, d) {
    box.replaceChildren();
    if (!d.request) {
      box.append(el("div", { class: "panel" }, el("p", { class: "panel-hint", text: NO_REQUEST(d) })));
      if (d.address) box.append(traceWhoPanel(d));
      if (d.logs) box.append(traceLogLines(d));
      return;
    }

    // The request, every field.
    const res = d.request.result;
    const row = res.rows[0] || [];
    const dl = el("dl", { class: "record" });
    res.columns.forEach((c, i) => {
      const t = cellText(row[i]);
      dl.append(el("div", { class: "kv" }, el("dt", { text: c, title: docOf(d.table, c) }), el("dd", { class: t == null ? "null" : "", text: t == null ? "NULL" : t })));
    });
    const who = traceWho(d);
    const req = tracePanel("The request", `${d.table}${d.client ? " · client " + d.client : ""}${who ? " · " + who : ""}`, d.request.sql);
    if (d.client) req.querySelector(".panel-head").append(clientButton(String(d.client), "btn ghost small"));
    if (d.client) req.querySelector(".panel-head").append(...lookupButtons(String(d.client), "btn ghost small"));
    const asked = REQUEST_PATHS.map((c) => row[res.columns.indexOf(c)]).find(Boolean), path = canHide() && asked;
    if (asked && asked !== "-" && canOpened() && openedLogs().some((t) => t.table === d.table) && !String(asked).includes("{hidden}")) req.querySelector(".panel-head").append(el("button", { class: "btn ghost small", type: "button", text: "Who opened it", title: "Which users and addresses asked for this path, and when", onclick: () => openOpened(String(asked)) }));
    if (canHideThis(path)) req.querySelector(".panel-head").append(hideButton(String(path), "btn ghost small"));
    if (traceFrom(d)) req.append(el("p", { class: "trace-says", text: traceFrom(d) }));
    for (const text of traceWarnings(d)) req.append(el("p", { class: "trace-warn", role: "note", text }));
    req.append(dl);
    if (d.curl) {
      const copy = el("button", { class: "btn ghost small curl-btn share", text: "Copy as curl", title: "Copy a curl command that sends this request again (bash, zsh and other POSIX shells)",
        onclick: () => redactOn ? copyCurl(copy, traceOf(d)) : copyText(copy, d.curl.command, "Copy this command:") });
      req.querySelector(".panel-head").insertBefore(copy, req.querySelector(".panel-head button"));
      req.append(el("div", { class: "curl" }, el("pre", { text: d.curl.command }),
        ...(d.curl.notes || []).map((n) => el("div", { class: "panel-hint", text: n }))));
    }
    box.append(req);

    // The same ID in every log.
    const ids = traceID(d);
    const rel = tracePanel("The same request in every log", ids);
    rel.append(el("div", { class: "panel-hint", text: traceMatched(d) }));
    if (ids) {
      if (traceAlone(d)) rel.append(el("div", { class: "panel-empty", text: traceAlone(d) }));
      for (const p of d.related) {
        const part = el("div", { class: "trace-part" }, el("h4", {}, p.title,
          el("span", { class: "trace-sub", text: partSub(p) }),
          sqlButton(p.sql, p.table, "Open this query in the SQL editor")));
        part.append(...traceRows(d, p, ""));
        rel.append(part);
      }
    }
    box.append(rel);
    if (d.address) box.append(traceWhoPanel(d));
    if (d.logs) box.append(traceLogLines(d));

    // The client, a few minutes either side.
    if (d.nearby) {
      const near = tracePanel("This client around it", nearbySub(d), d.nearby.sql);
      near.append(...traceRows(d, d.nearby, d.client));
      box.append(near);
    }
  }

  $("trace-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const id = $("trace-id").value.trim();
    if (!id) return;
    if (!cleanTrace({ id })) {
      $("trace-error").textContent = "That doesn't look like an ID.";
      $("trace-error").classList.remove("hidden");
      return;
    }
    openTracePage({ id });
  });
  // goBack leaves a page for where you were, with the panel at its side.
  const goBack = () => { if (history.state && history.state.la) history.go(-1 - (peek && peekOf(history.state) ? peek.depth : 0)); };
  $("trace-back").addEventListener("click", goBack);
  // The request a trace is about, as a link or the curl call names it.
  const traceOf = (d) => ({ table: d.table, id: d.id_name ? d.id : "", time: d.time, client: d.client });
  $("trace-link").addEventListener("click", () => copyTraceLink($("trace-link"), traceData));
  async function copyTraceLink(btn, d) {
    if (!d) return;
    const t = traceOf(d);
    if (redactOn) {
      try {
        // An ID finds the request by itself; else the client's label does,
        // here.
        if (t.id && t.id !== "-") t.client = "";
        else if (t.client) t.client = (await redactItems([{ filter: "client_ip", value: t.client }]))[0];
      } catch {
        return flash(btn, "Not redacted: not copied");
      }
    }
    const url = location.origin + location.pathname + traceLink(t);
    try {
      await navigator.clipboard.writeText(url);
      flash(btn, "Link copied");
    } catch {
      window.prompt("Copy this link:", url);
    }
  }

  // Report: the trace on show as a page or Markdown, to hand to someone, as
  // the dashboard's is. Redacted, it is made of a copy the server redacted
  // (its log lines, curl command and all), never of what is on the screen.
  reportMenu($("trace-report"), $("trace-report-menu"), () => (!traceData || traceCtrl ? "Still looking" : makeTraceReport(traceData, traceReq)));
  async function makeTraceReport(d, req) {
    let source = info ? info.source : "";
    const redacted = redactOn;
    if (redacted) {
      [d, [source]] = await Promise.all([api("/api/trace", { ...req, redact: true }), redactItems([{ col: "source_file", value: source }])]);
    }
    const r = traceReport(d, source, redacted);
    return { name: r.name, html: () => traceHTML(r), md: () => traceMarkdown(r) };
  }
  // traceReport is everything both kinds of report show, as plain strings.
  function traceReport(d, source, redacted) {
    const list = (p, title, sub) => ({
      title, sub, sql: redacted ? "" : p.sql, cols: p.result.columns, right: p.result.types.map((t) => NUMERIC.test(t)),
      rows: p.result.rows.map((r) => ({ cells: r.map(cellText), traced: isTraced(d, p.result, r, p.table) })),
    });
    // An ID finds the request by itself; else the client does, by its label
    // in a redacted copy.
    const t = traceOf(d);
    if (redacted && t.id && t.id !== "-") t.client = "";
    const r = {
      title: `Trace: ${d.table}, ${d.time.slice(0, 19)} UTC`, source, table: d.table, time: d.time, id: traceID(d), client: d.client, who: traceWho(d), warnings: traceWarnings(d),
      link: location.origin + location.pathname + traceLink(t), generated: new Date(), redacted,
      name: ["trace", d.table, d.time.slice(0, 19), d.id_name ? d.id : ""].join("-").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 120),
      note: d.request ? "" : NO_REQUEST(d), from: traceFrom(d), users: d.address ? traceUsers(d) : null, logs: d.logs ? traceLogs(d) : null, lists: [],
    };
    if (r.logs && redacted) r.logs.sql = "";
    if (r.users && r.users.lines) r.users.lines = { ...r.users.lines, lines: whoLines(d.address.lines), sql: redacted ? "" : d.address.lines.sql };
    if (!d.request) return r;
    const res = d.request.result;
    r.fields = res.columns.map((c, i) => [c, cellText((res.rows[0] || [])[i] ?? null)]);
    r.sql = redacted ? "" : d.request.sql;
    r.curl = d.curl || null;
    r.matched = [traceMatched(d), traceID(d) && traceAlone(d)].filter(Boolean);
    r.lists = traceID(d) ? d.related.map((p) => list(p, p.title, partSub(p))) : [];
    r.nearby = d.nearby ? list(d.nearby, "This client around it", nearbySub(d)) : null;
    return r;
  }
  function traceHTML(r) {
    const dl = el("dl", { class: "report-meta" });
    const row = (k, ...v) => dl.append(el("dt", { text: k }), el("dd", {}, ...v));
    if (r.source) row("Source", r.source);
    row("Table", r.table);
    row("Time", r.time + " UTC");
    if (r.id) row("ID", r.id);
    if (r.client) row("Client", r.client + (r.who ? " (" + r.who + ")" : ""));
    row("Trace", el("a", { href: r.link, target: "_top", text: "Open in local-athena" }), " (while it runs, with these logs)");
    row("Generated", isoMin(r.generated) + " UTC by local-athena");
    if (r.redacted) row("Redacted", REDACTED_NOTE);
    const grid = el("div", { class: "dash-panels" });
    const card = (title, sub, ...kids) => {
      const c = el("section", { class: "panel wide" }, el("div", { class: "panel-head" }, el("h3", {}, title, el("span", { class: "trace-sub", text: sub }))), ...kids);
      grid.append(c);
      return c;
    };
    const table = (l) => el("div", { class: "mini-wrap" }, el("table", { class: "mini" },
      el("thead", {}, el("tr", {}, ...l.cols.map((c, i) => el("th", { class: l.right[i] ? "n" : "", text: c })))),
      el("tbody", {}, ...l.rows.map((x) => el("tr", { class: x.traced ? "anchor" : "" },
        ...x.cells.map((v, i) => el("td", { class: (l.right[i] ? "n" : l.cols[i] === "time" ? "when" : "") + (v == null ? " null" : ""), text: v == null ? NONE : v })))))));
    if (r.note) card("The request", r.table, el("p", { class: "panel-hint", text: r.note }));
    else {
      const c = card("The request", r.table, ...(r.from ? [el("p", { class: "trace-says", text: r.from })] : []), ...r.warnings.map((text) => el("p", { class: "trace-warn", text })),
        el("dl", { class: "record" }, ...r.fields.map(([k, v]) => el("div", { class: "kv" }, el("dt", { text: k }), el("dd", { class: v == null ? "null" : "", text: v == null ? "NULL" : v })))));
      if (r.curl) c.append(el("div", { class: "curl" }, el("pre", { text: r.curl.command }), ...(r.curl.notes || []).map((n) => el("div", { class: "panel-hint", text: n }))));
      c.append(reportSQL(r.sql));
      const rel = card("The same request in every log", r.id, ...r.matched.map((text) => el("div", { class: "panel-hint", text })));
      for (const l of r.lists) {
        rel.append(el("div", { class: "trace-part" }, el("h4", {}, l.title, el("span", { class: "trace-sub", text: l.sub })), table(l), reportSQL(l.sql)));
      }
    }
    if (r.users) {
      const u = r.users, c = card(u.title, u.sub, el("p", { class: "trace-says", text: u.says }));
      if (u.hint) c.append(el("div", { class: "panel-hint", text: u.hint }));
      if (u.users) c.append(usersTable(u.users), reportSQL(u.sql));
      if (u.lines) c.append(el("div", { class: "trace-part" }, el("h4", {}, u.lines.title, el("span", { class: "trace-sub", text: u.lines.sub })), userLog(u.lines.lines, "… (cut)"), reportSQL(u.lines.sql)));
    }
    if (r.logs) logPanel(card("What the application logged", r.logs.sub), r.logs, "… (cut)").append(reportSQL(r.logs.lines.length ? r.logs.sql : ""));
    if (r.nearby) card(r.nearby.title, r.nearby.sub, table(r.nearby), reportSQL(r.nearby.sql));
    return reportPage(r.title, dl, grid);
  }
  function traceMarkdown(r) {
    const code = (v) => "`" + mdCode(v) + "`";
    const out = [`# ${mdEsc(r.title)}`, ""];
    if (r.source) out.push(`- **Source:** ${mdEsc(r.source)}`);
    out.push(`- **Table:** ${mdEsc(r.table)}`, `- **Time:** ${mdEsc(r.time)} UTC`);
    if (r.id) out.push(`- **ID:** ${code(r.id)}`);
    if (r.client) out.push(`- **Client:** ${code(r.client)}${r.who ? " (" + mdEsc(r.who) + ")" : ""}`);
    out.push(`- **Trace:** <${r.link}> (while local\\-athena runs, with these logs)`, `- **Generated:** ${mdEsc(isoMin(r.generated) + " UTC by local-athena")}`);
    if (r.redacted) out.push(`- **Redacted:** ${mdEsc(REDACTED_NOTE)}`);
    out.push("");
    const sql = (q) => { if (q) out.push("<details><summary>SQL</summary>", "", mdFence(q), "", "</details>", ""); };
    const table = (l) => {
      // The request itself is marked, as its row can't be coloured.
      const cols = ["", ...l.cols], right = [false, ...l.right];
      out.push(mdTable(cols, l.rows.map((x) => [x.traced ? "→" : "", ...x.cells.map((v) => (v == null ? "" : v))]), right, right.map((n, i) => i > 0 && !n)), "");
      sql(l.sql);
    };
    out.push("## The request", "");
    if (r.note) out.push(mdEsc(r.note), "");
    else {
      if (r.from) out.push(mdEsc(r.from), "");
      for (const w of r.warnings) out.push(`**${mdEsc(w)}**`, "");
      out.push(mdTable(["Field", "Value"], r.fields.map(([k, v]) => [k, v == null ? "" : v]), [], [false, true]), "");
      if (r.curl) out.push(mdFence(visible(r.curl.command), "sh"), "", ...(r.curl.notes || []).flatMap((n) => [mdEsc(n), ""]));
      sql(r.sql);
      out.push("## The same request in every log", "");
      for (const m of r.matched) out.push(mdEsc(m), "");
      for (const l of r.lists) {
        out.push(`### ${mdEsc(l.title)} (${mdEsc(l.sub)})`, "");
        table(l);
      }
    }
    if (r.users) {
      const u = r.users;
      out.push(`## ${mdEsc(u.title)} (${mdEsc(u.sub)})`, "", mdEsc(u.says), "");
      if (u.hint) out.push(mdEsc(u.hint), "");
      if (u.users) {
        out.push(mdTable(u.users.cols, u.users.rows.map((x) => x.cells.map((v) => (v == null ? "" : v))), u.users.right, u.users.cols.map((c) => c === "user")), "");
        sql(u.sql);
      }
      if (u.lines) {
        out.push(`### ${mdEsc(u.lines.title)} (${mdEsc(u.lines.sub)})`, "", mdFence(u.lines.lines.map((l) => visible([l.time, l.user == null ? "-" : l.user, l.log, cutLine(l.msg, "… (cut)")].join("  "))).join("\n"), "text"), "");
        sql(u.lines.sql);
      }
    }
    if (r.logs) {
      out.push(`## What the application logged (${mdEsc(r.logs.sub)})`, "");
      if (r.logs.empty) out.push(`_${mdEsc(r.logs.empty)}_`, "");
      out.push(mdEsc(r.logs.hint), "");
      for (const x of r.logs.runs) out.push(`- **${mdEsc(x.name)}** ${mdEsc(x.text)}`);
      if (r.logs.runs.length) out.push("");
      // As text, line breaks and all: a stack trace stays one.
      if (r.logs.lines.length) {
        out.push(mdFence(r.logs.lines.map((l) => visible([l.time, l.level || "-", l.log, cutLine(l.msg, "… (cut)")].join("  "))).join("\n"), "text"), "");
        sql(r.logs.sql);
      }
    }
    if (r.nearby) {
      out.push(`## ${mdEsc(r.nearby.title)} (${mdEsc(r.nearby.sub)})`, "");
      table(r.nearby);
    }
    return out.join("\n");
  }

  // -------------------------------------------------------------- client
  // Everything the logs say about one address: each log that names it, on
  // one timeline, with its newest entries. Or about one user of an
  // application: where its log names them, and what those addresses did.
  let clientData = null, clientCtrl = null, clientStale = true;
  function clientButton(ip, cls = "btn ghost tiny") {
    return el("button", { type: "button", class: cls, text: "Client", title: `Everything the logs say about ${ip}, from every source`,
      onclick: (e) => { e.stopPropagation(); openClient(ip, e.currentTarget); } });
  }
  function userButton(name, cls = "btn ghost tiny") {
    return el("button", { type: "button", class: cls, text: "User", title: `Everything the logs say about ${name}: each address they used, their logins, and what those addresses did`,
      onclick: (e) => { e.stopPropagation(); openClient("user:" + name, e.currentTarget); } });
  }
  // usersOf is the users a row of a panel names in the columns cols, once each.
  function usersOf(...cols) {
    return (res, r) => {
      const names = cols.map((c) => r[res.columns.indexOf(c)]).filter((v) => v != null && v !== "" && !String(v).includes("{hidden}")).map(String);
      return names.filter((n, i) => names.findIndex((x) => x.toLowerCase() === n.toLowerCase()) === i);
    };
  }
  const logUsers = () => logTables().some((t) => isLog(t.table));
  const askWho = (c, signal) => isUser(c) ? api("/api/user", { user: userOf(c) }, signal) : api("/api/client", { client: c }, signal);
  // openClient and openClientPage: as openTrace and openTracePage.
  function openClient(ip, from) {
    ip = cleanWho(String(ip));
    if (ip) openPeek("client", ip, from);
  }
  function openClientPage(ip, data) {
    ip = cleanWho(String(ip));
    if (!ip) return;
    hidePeek();
    clientReq = ip;
    keepWho(ip);
    clientStale = !data;
    showLink(clientLink(ip), { la: 1 });
    setView("client");
    if (data) {
      // Once it is on show: the timeline is as wide as the page.
      if (clientCtrl) clientCtrl.abort();
      clientData = data;
      nameClient();
      $("client-error").classList.add("hidden");
      renderClient();
      renderClientControls();
    }
  }
  // nameClient has the page's bar say whom it is about.
  function nameClient() {
    const user = isUser(clientReq);
    $("client-ip").value = user ? userOf(clientReq) : clientReq || "";
    $("client-title").textContent = user ? "User" : "Client";
    const both = logUsers();
    $("client-ip").placeholder = both ? "An IP address, or a user's name" : "An IP address: 203.0.113.7 or 2001:db8::1";
    $("client-ip").setAttribute("aria-label", both ? "IP address or user" : "IP address");
    $("client-users").classList.toggle("hidden", !both);
  }
  function renderClientControls() {
    $("client-back").disabled = !(history.state && history.state.la);
    $("client-link").disabled = !clientData;
  }
  async function loadClient() {
    clientStale = false;
    if (clientCtrl) clientCtrl.abort();
    nameClient();
    $("client-error").classList.add("hidden");
    renderClientControls();
    if (!clientReq) {
      clientData = null;
      $("client-body").replaceChildren();
      $("client-intro").classList.remove("hidden");
      $("client-status").textContent = "";
      return;
    }
    const ctrl = (clientCtrl = new AbortController());
    $("client-progress").classList.remove("hidden");
    $("client-progress").classList.add("indeterminate");
    $("client-status").textContent = "Looking in every log…";
    try {
      const d = await askWho(clientReq, ctrl.signal);
      if (ctrl !== clientCtrl) return;
      clientData = d;
      renderClient();
    } catch (e) {
      if (ctrl !== clientCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      clientData = null;
      $("client-body").replaceChildren();
      $("client-intro").classList.remove("hidden");
      $("client-error").textContent = visible(e.message);
      $("client-error").classList.remove("hidden");
      $("client-status").textContent = "";
    } finally {
      if (ctrl === clientCtrl) {
        $("client-progress").classList.add("hidden");
        clientCtrl = null;
      }
      renderClientControls();
    }
  }
  const counts = (list) => (list || []).map((c) => `${c.value === "" ? "(empty)" : c.value} ${fmtInt(c.count)}`).join(" · ");
  const clientSays = (d) => {
    const total = d.sources.reduce((n, s) => n + s.rows, 0);
    return `${fmtInt(total)} ${total === 1 ? "entry" : "entries"} in ${d.sources.length} of ${plural(d.searched.length, "log", "logs")} · ${fmtMs(d.elapsed_ms)}`;
  };
  function renderClient() {
    $("client-intro").classList.add("hidden");
    $("client-status").textContent = clientSays(clientData);
    fillClient($("client-body"), clientData);
  }
  // withPlaces puts a small map beside what a panel says, which goes in the
  // box it gives.
  function withPlaces(panel, map) {
    if (!map.length) return panel;
    const facts = el("div", { class: "facts" });
    panel.append(el("div", { class: "with-map" }, facts, ...map));
    return facts;
  }
  // fillClient puts what the logs say of a client, d, in box: the page's, or
  // the side panel's.
  function fillClient(box, d) {
    box.replaceChildren();
    if (d.user) return fillUser(box, d);
    // What the address is.
    const who = [d.geo ? geoText(d.geo) : "", d.cloud, d.crawler && `a ${d.crawler} crawler address`, d.tor && "a Tor exit"].filter(Boolean).join(" · ");
    const head = tracePanel(`Client ${d.client}`, who);
    head.querySelector(".panel-head").append(...lookupButtons(d.client, "btn ghost small"), ...reportButtons(d.client, "btn ghost small"));
    const facts = withPlaces(head, placesMap(d.geo && d.geo.country ? [{ code: d.geo.country, kind: "here" }] : [], [], true));
    if (d.bad) facts.append(el("p", { class: "trace-warn", role: "note", text: `On a known-bad list: ${d.bad}.` }));
    for (const f of d.findings || []) facts.append(clientFindings(d, f));
    if (d.allowlisted) facts.append(el("p", { class: "panel-hint", text: `On the allowlist (line ${d.allowlisted})${d.allow_some ? ", for some of its requests" : ""}: the security panels leave it out.` }));
    facts.append(el("p", { class: "panel-hint", text: d.sources.length ?
      `First seen ${d.first} UTC, last ${d.last} UTC, in ${d.sources.map((s) => logName(s.table)).join(", ")}.` :
      `No log names it: looked in ${d.searched.map(logName).join(", ")}.` }));
    box.append(head);
    if (!d.sources.length) return;

    // One timeline: each log a colour, stacked.
    const tl = tracePanel("Timeline", `${fmtBucket(d.bucket_seconds)} bars, UTC`);
    tl.append(clientTimeline(d, box.clientWidth));
    box.append(tl);
    if ((d.users || []).length) box.append(clientUsers(d));
    for (const t of new Set((d.fingerprints || []).map((p) => p.table))) box.append(clientPrints(d.fingerprints.filter((p) => p.table === t)));

    d.sources.forEach((s, k) => box.append(clientLog(d, s, k)));
  }
  // clientLog is one log: what it says, and its newest entries.
  function clientLog(d, s, k) {
    const as = (s.as || []).length ? " · as " + s.as.map((a) => `${a.value} ${fmtInt(a.count)}`).join(", ") : "";
    const panel = tracePanel(s.title, `${s.table} · ${fmtInt(s.rows)} ${s.rows === 1 ? "entry" : "entries"} · ${s.first} to ${s.last} UTC${as}`, s.recent.sql);
    panel.querySelector("h3").prepend(el("i", { class: "swatch " + clientColor(d, k), "aria-hidden": "true" }));
    const mix = [["Statuses", s.statuses], ["Paths", s.paths], ["User agents", s.agents]].filter(([, l]) => l && l.length);
    if (mix.length) {
      const dl = el("dl", { class: "record client-mix" });
      for (const [k2, l] of mix) dl.append(el("div", { class: "kv" }, el("dt", { text: k2 }), el("dd", { text: counts(l) })));
      panel.append(dl);
    }
    const n = s.recent.result.rows.length;
    panel.append(el("div", { class: "panel-hint", text: (n < s.rows ? `The newest ${fmtInt(n)}, newest first.` : "Newest first.") +
      (!s.traceable ? "" : isLog(s.table) ? " Pick one to see the request it is about, or the nearest one." : " Pick one to trace it.") }));
    panel.append(...clientRows(d, s));
    return panel;
  }
  const isLog = (table) => table === "cloudwatch_logs";
  // fillUser puts what the logs say of a user, d, in box.
  function fillUser(box, d) {
    const n = d.addresses.length + (d.more_addresses || 0), shown = d.addresses.length, head = tracePanel(`User ${d.user}`, d.sources.length ? `named at ${plural(n, "address", "addresses")}` : "");
    const from = (a) => (a.geo && a.geo.country) || "", places = [...d.addresses.filter((a) => a.in).map((a) => ({ code: from(a), kind: "here" })), ...d.addresses.filter((a) => !a.in).map((a) => ({ code: from(a), kind: "tried" }))];
    const hops = (d.travel || []).map((t) => [t.usual, t.country]), facts = withPlaces(head, d.sources.length ? placesMap([...hops.flat().map((code) => ({ code, kind: "here" })), ...places], hops) : []);
    for (const t of d.travel || []) facts.append(el("p", { class: "trace-warn", role: "note", text: travelSays(t) }));
    for (const n of d.new || []) facts.append(el("p", { class: "trace-warn", role: "note", text: newSays(n) }));
    if (!d.sources.length) {
      head.append(el("p", { class: "panel-hint", text: `No line of the application's log names a user ${d.user}.` + ((d.similar || []).length ? " These have it in their names:" : " The name has to be as the log has it, in small or capital letters.") }));
      if ((d.similar || []).length) head.append(el("p", { class: "client-similar" }, ...d.similar.map((u) => el("button", { type: "button", class: "btn small", text: u, onclick: (e) => openClient("user:" + u, e.currentTarget) }))));
      box.append(head);
      return;
    }
    const out = d.addresses.filter((a) => !a.in), tried = out.reduce((n, a) => n + a.failed, 0);
    facts.append(el("p", { class: "trace-says", text: `${d.worked ? `${plural(d.worked, "login", "logins")} worked` : "No line says that a login of theirs worked"}, ${d.failed ? `and ${fmtInt(d.failed)} failed` : "and none failed"}` +
      (!tried ? "." : d.worked || out.length < shown ? `, ${d.more_addresses ? `at least ${fmtInt(tried)}` : tried === d.failed ? "all" : fmtInt(tried)} of them from ${plural(out.length, "address", "addresses")} they were never in from.` : ". They may never have been in at all: someone may only have tried their name.") }));
    facts.append(el("p", { class: "panel-hint", text: `First seen ${d.first} UTC, last ${d.last} UTC.` }));
    box.append(head);

    // Lines of logins that failed stand out from the log's others.
    const [log, ...rest] = d.sources, bad = d.failed_counts.reduce((a, c) => a + c, 0);
    const tl = tracePanel("Timeline", `${fmtBucket(d.bucket_seconds)} bars, UTC`);
    tl.append(clientTimeline(!bad ? d : { ...d, sources: [{ ...log, rows: log.rows - bad, counts: log.counts.map((c, i) => c - d.failed_counts[i]) }, ...rest], failed: { rows: bad, counts: d.failed_counts } }, box.clientWidth));
    box.append(tl, userAddresses(d));
    if (canOpened()) box.append(userRecords(d.user));
    d.sources.forEach((s, k) => box.append(clientLog(d, s, k)));
  }
  const travelSays = (t) => `In ${placeName(t.country)} (${t.client}${t.network ? ", " + t.network : ""}) and ${placeName(t.usual)} (${t.usual_client}) within ${t.minutes_apart < 1 ? "a minute" : t.minutes_apart < 120 ? plural(t.minutes_apart, "minute", "minutes") : plural(Math.round(t.minutes_apart / 60), "hour", "hours")}, ` +
    `at least ${fmtInt(t.km_apart)} km apart, ${t.times > 1 ? `${fmtInt(t.times)} times, last at` : "at"} ${t.last} UTC. Someone else may have their password, or one of the two is a VPN's.`;
  const newSays = (n) => {
    const at = [n.client, n.network].filter(Boolean).join(", "), place = n.country ? placeName(n.country) : "", both = n.new === "country and browser";
    const from = place ? ` from ${place}${at ? ` (${at})` : ""}` : at ? ` from ${at}` : "";
    return (n.new === "browser" ? `In with ${n.browser} for the first time, on ${n.first} UTC${from}. Most of their days before were with ${n.usual_browser}.` :
      `In${from}${both ? ` with ${n.browser}, both` : ""} for the first time, on ${n.first} UTC. Most of their days before were from ${placeName(n.usual)}${both && n.usual_browser ? ` with ${n.usual_browser}` : ""}.`) +
      (n.times > 1 ? ` ${fmtInt(n.times)} lines tell of it, the last on ${n.last} UTC.` : "");
  };
  // placeName is a country by its name, where the browser knows it.
  let placeNames = null;
  function placeName(code) {
    try { placeNames = placeNames || new Intl.DisplayNames(["en"], { type: "region" }); return placeNames.of(code) || code; } catch { return code; }
  }
  // userAddresses is every address a user was named at, and what it did.
  function userAddresses(d) {
    const more = d.more_addresses || 0, shown = d.addresses.length, asked = d.sources.length > 1 || d.addresses.some((a) => a.requests);
    const panel = tracePanel("Addresses", `${plural(shown + more, "address", "addresses")}${more ? `, ${fmtInt(shown)} of them here` : ""}`);
    if (!shown) {
      panel.append(el("p", { class: "panel-hint", text: "The lines that name this user give no address, so the other logs can't be searched for what they did." }));
      return panel;
    }
    panel.append(el("div", { class: "panel-hint", text: "Where the application's log names them: first those they were in from, then those where every login failed, the last seen first. " +
      "Requests are those the address made from a line that names them until one that names someone else, for 12 hours at most. People can share an address, so a request here may still be someone else's." +
      (d.requests_from ? ` Others were named in between so often that only requests from ${d.requests_from} UTC on are counted.` : "") }));
    const info = (a) => [a.geo ? geoText(a.geo) : "", a.cloud, a.crawler && `a ${a.crawler} crawler address`, a.tor && "a Tor exit", a.bad && `on ${a.bad}`].filter(Boolean).join(" · ");
    const what = d.addresses.some(info), blocked = d.addresses.some((a) => a.blocked);
    const cols = [["client_ip"], ...(what ? [["what_it_is", "", "From the databases on this computer"]] : []),
      ["worked", "n", "Logins that worked", "Logins worked"], ["failed", "n", "Logins that failed: several lines within a second are one", "Logins failed"],
      ...(asked ? [["requests", "n", "What the address asked for while they were who was named there, in all the logs: a request that is in several counts in each, but once for AWS WAF and a load balancer"], ["errors", "n", "Those answered with an error, 4xx or 5xx"]] : []),
      ...(blocked ? [["blocked", "n", "Those AWS WAF blocked"]] : []), ["first_seen"], ["last_seen"], ["lines", "n", "Lines of the log that name them at this address"], ["others", "n", "Other users named at this address in that time", "Other users"],
      ...(d.addresses.some((a) => a.others_failed) ? [["others_failed", "n", "Those of them whose logins failed here. Where that is all of them, and this user got in, it may be someone who tries passwords", "Theirs failed"]] : [])];
    const times = { first_seen: "first", last_seen: "last" };
    const cell = (a, c) => c === "client_ip" ? a.client : c === "what_it_is" ? info(a) || NONE : times[c] ? shortTime(a[times[c]]) || a[times[c]] : fmtInt(a[c]);
    panel.append(el("div", { class: "mini-wrap" }, el("table", { class: "mini" },
      el("thead", {}, el("tr", {}, ...cols.map(([c, cls, doc, text]) => el("th", { class: cls || "", ...(text ? { text, title: doc } : colHead(c, doc)) })), el("th", { class: "act", "aria-label": "Actions" }))),
      el("tbody", {}, ...d.addresses.map((a) => el("tr", {}, ...cols.map(([c, cls]) => el("td", { class: (cls || (c === "what_it_is" ? "long" : "")) + (c === "failed" && a.failed && !a.in || c === "others_failed" && a.in && a.others && a.others_failed === a.others || c === "blocked" && a.blocked ? " bad" : ""), text: cell(a, c), ...(times[c] ? { title: a[times[c]] + " UTC" } : {}) })),
        el("td", { class: "act" }, clientButton(a.client), ...lookupButtons(a.client))))))));
    return panel;
  }
  // clientUsers is whom the applications' logs name at the address.
  function clientUsers(d) {
    const n = d.users.length + (d.more_users || 0), s = d.sources.find((x) => isLog(x.table)), table = s ? s.table : "cloudwatch_logs";
    const panel = tracePanel("Users named at this address", `${table} · ${plural(n, "user", "users")}${d.more_users ? `, the last ${fmtInt(d.users.length)} here` : ""}`);
    const cols = ["user", "lines", "failed", "first", "last"];
    panel.append(el("div", { class: "panel-hint", text: (d.users.some((u) => u.hidden) ? "Names are hidden in these logs, so one {hidden} can be several people. " : "") +
      "Whom the application's log lines with this address are about, the last seen first. People share an address, and it passes from one to the next: a request's trace says who was named there just before it." }));
    panel.append(usersTable({ cols, right: cols.map((c) => c === "lines" || c === "failed"),
      rows: d.users.map((u) => ({ cells: [u.name, fmtInt(u.lines), fmtInt(u.failed || 0), u.first, u.last], name: u.hidden ? "" : u.name })) }, table));
    return panel;
  }
  // clientFindings is what GuardDuty, or Security Hub, found with the address
  // in it, in a sentence or two: the rows are the first of the logs below.
  function clientFindings(d, f) {
    const all = f.count === f.samples, closed = f.count === f.closed, serious = ["critical", "high", "medium"].includes(f.level) && !all && !closed && !f.victim;
    const says = [`${f.by}: ${plural(f.count, "finding names", "findings name")} this address, ${f.count === 1 ? "of" : "the worst of"} ${f.level} severity: ${f.type}${f.title ? ` (${f.title.replace(/\.$/, "")})` : ""}. Last seen ${f.last} UTC.`];
    if (closed) says.push(f.count === 1 ? "It is closed." : "All are closed.");
    else if (f.closed) says.push(`${fmtInt(f.closed)} of them ${f.closed === 1 ? "is" : "are"} closed.`);
    if (all) says.push("Made to try it out, so not real.");
    else if (f.own) says.push("It is your own server's: look at the server.");
    else if (f.victim) says.push("One of your own servers went to it, so the server is what to look at, not this address.");
    return el("p", serious ? { class: "trace-warn", role: "note" } : { class: "panel-hint" }, says.join(" ") + " ",
      el("a", { class: "btn ghost tiny", href: dashLink({ table: f.table, last: 0, from: f.from, to: f.to, filter: f.own ? {} : { client_ip: d.client } }), text: "On the dashboard", title: `The findings on ${f.by}'s dashboard` }));
  }
  // clientPrints is the address's TLS fingerprints in one table, and who else
  // has them: named when they look like one bot at many addresses, or are few.
  function clientPrints(prints) {
    const one = prints.length === 1, f = prints[0];
    const panel = tracePanel(one ? "TLS fingerprint" : "TLS fingerprints", `${f.table} · ${rangeText(parseTs(f.from), parseTs(f.to))}`);
    panel.append(el("p", { class: "panel-hint", text: "How its software opens a connection: the same for everyone with the same software, and it stays the same when a bot changes address." }));
    for (const p of prints) {
      const others = p.addresses - 1;
      const says = [`${plural(p.rows, "request", "requests")} of this address.`];
      if (p.looks_like) says.push(`It looks like a bot's (${p.looks_like}), which ${plural(p.addresses, "address", "addresses")} had, with ${plural(p.requests, "request", "requests")} in all: ${fmtInt(p.turned_away)} turned away, ${fmtInt(p.let_through)} let through.`);
      else if (!others) says.push("No other address has it.");
      else if (p.others) says.push(`${plural(others, "other address has", "other addresses have")} it too. So few are often one program or one person moving about, but it can be a chance likeness.`);
      else says.push(`${fmtInt(others)} other addresses have it too: most likely everyone with the same browser or library, so it says nothing of who this is.`);
      panel.append(el("div", { class: "client-print" },
        el("p", {}, el("code", { text: p.fingerprint }), " ", el("a", { class: "btn ghost tiny", href: dashLink({ table: p.table, from: p.from, to: p.to, filter: { fingerprint: p.fingerprint } }), text: "On the dashboard", title: "Everything done with this fingerprint, at every address" })),
        el("p", { text: says.join(" ") })));
      if (!(p.others || []).length) {
        if (others && p.others) panel.append(el("p", { class: "panel-hint", text: "Those are on your allowlist or a known crawler's, so they aren't listed." }));
        continue;
      }
      const table = el("table", { class: "mini" });
      const info = p.others.some((o) => o.country || o.cloud || o.bad);
      table.append(el("thead", {}, el("tr", {}, el("th", { text: "Other addresses" }), el("th", { class: "n", text: "Requests" }), el("th", { class: "n", text: "Turned away" }), el("th", { class: "n", text: "Let through" }),
        el("th", { text: "Last seen (UTC)" }), ...(info ? [el("th", { text: "What it is" })] : []))));
      table.append(el("tbody", {}, ...p.others.map((o) => el("tr", {}, el("td", {}, o.client + " ", clientButton(o.client)), el("td", { class: "n", text: fmtInt(o.requests) }), el("td", { class: "n", text: fmtInt(o.turned_away) }),
        el("td", { class: "n", text: fmtInt(o.let_through) }), el("td", { text: o.last }), ...(info ? [el("td", { text: [o.country, o.cloud, o.bad && `on ${o.bad}`].filter(Boolean).join(" · ") || "–" })] : [])))));
      panel.append(el("div", { class: "mini-wrap" }, table));
      if (p.more) panel.append(el("p", { class: "panel-hint", text: `And ${fmtInt(p.more)} more, on the dashboard.` }));
    }
    return panel;
  }
  // clientRows is a log's newest rows; a request opens its trace.
  function clientRows(d, s) {
    const res = s.recent.result;
    return logRows(res, s.table, (r) => (s.traceable ? { title: "Trace this request", onclick: (e) => openTrace(requestOf(res, r, s.table, d.client), e.currentTarget) } : {}));
  }
  // clientColor is the class of the colour of a client's k-th log. With more
  // logs than colours the last ones share the gray, so that no two others look alike.
  function clientColor(d, k) {
    // Not the red beside a user's failed logins, which are another.
    if (d.user) return d.sources.length > PALETTE - 1 && k >= PALETTE - 2 ? "pal-rest" : "pal-" + (k < 3 ? k : k + 1);
    return d.sources.length > PALETTE && k >= PALETTE - 1 ? "pal-rest" : "pal-" + k;
  }
  // clientTimeline draws each log's entries a bucket, stacked, as bars.
  function clientTimeline(d, width) {
    // As wide as it is shown, so that its letters are as large as the others.
    const ts = parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--ts")) || 1;
    const W = Math.max(240, (width || 960) - 34), H = 150 * ts, L = 44 * ts, B = 20 * ts, T = 6;
    const n = d.buckets.length;
    // parts are the logs, and of a user's the lines of logins that failed.
    const parts = d.sources.map((s, k) => ({ name: logName(s.table), rows: s.rows, counts: s.counts, color: clientColor(d, k) }));
    if (d.failed && d.failed.counts) parts.unshift({ name: "Lines of failed logins", ...d.failed, color: "pal-bad" });
    const tot = d.buckets.map((_, i) => parts.reduce((a, s) => a + s.counts[i], 0));
    const max = Math.max(1, ...tot);
    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "client-tl", role: "img",
      "aria-label": `Entries a ${fmtBucketShort(d.bucket_seconds)}, from ${d.first} to ${d.last} UTC` });
    const bw = (W - L) / n;
    svg.append(svgEl("line", { x1: L, x2: W, y1: H - B, y2: H - B, class: "axis" }));
    const yl = svgEl("text", { x: L - 6, y: T + 10 * ts, "text-anchor": "end", class: "tick" });
    yl.textContent = fmtCompact(max);
    svg.append(yl);
    for (let i = 0; i < n; i++) {
      let y = H - B;
      parts.forEach((s) => {
        const v = s.counts[i];
        if (!v) return;
        const h = ((H - B - T) * v) / max;
        y -= h;
        const r = svgEl("rect", { x: (L + i * bw + 0.5).toFixed(1), y: y.toFixed(1), width: Math.max(1, bw - 1).toFixed(1), height: Math.max(1, h).toFixed(1), class: s.color });
        const tip = svgEl("title");
        tip.textContent = `${fmtWhen(parseTs(d.buckets[i]))} UTC · ${s.name}: ${fmtInt(v)}`;
        r.append(tip);
        svg.append(r);
      });
    }
    // A few time labels along the bottom, as many as have room.
    const room = 92 * ts, every = Math.max(1, Math.ceil(n / Math.min(6, Math.max(1, Math.floor((W - L) / room)))));
    for (let i = 0; i < n; i += every) {
      const x = L + i * bw;
      if (i && x + room > W + 12 * ts) break;
      const t = svgEl("text", { x: x.toFixed(1), y: H - 5 * ts, class: "tick" });
      const at = parseTs(d.buckets[i]);
      t.textContent = d.bucket_seconds >= 86400 ? dayStr(at) : fmtWhen(at, i === 0 || d.bucket_seconds >= 3600);
      svg.append(t);
    }
    const keys = new Map();
    for (const s of parts) keys.set(s.color, [...(keys.get(s.color) || []), `${s.name} ${fmtInt(s.rows)}`]);
    const legend = el("div", { class: "legend client-legend" }, ...[...keys].map(([c, logs]) =>
      el("span", {}, el("i", { class: "swatch " + c, "aria-hidden": "true" }), logs.join(", "))));
    return el("div", { class: "client-chart" }, svg, legend);
  }
  $("client-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const typed = $("client-ip").value.trim(), ip = logUsers() && !likeAddress(typed) ? cleanUser(typed) : cleanClient(typed);
    if (!ip) {
      $("client-error").textContent = logUsers() ? "Type an IP address, or a user's name." : "That doesn't look like an IP address.";
      $("client-error").classList.remove("hidden");
      return;
    }
    openClientPage(ip);
  });
  // likeAddress is whether what was typed can be an address, in brackets or
  // with a port, or the label of one: anything else is a user's name.
  function likeAddress(v) {
    const bare = v.replace(/^\[(.*)\](:\d+)?$/, "$1").replace(/%[\w.-]+$/, "");
    return V4.test(bare.replace(/:\d+$/, "")) || V6.test(bare) || /^(client|ip)-[0-9a-f]{8,}$/.test(v) || /^[\d.:/]+$/.test(v) && /[.:]/.test(v);
  }
  $("client-back").addEventListener("click", goBack);
  $("client-link").addEventListener("click", () => copyClientLink($("client-link"), clientData));
  async function copyClientLink(btn, d) {
    if (!d) return;
    let ip = d.user || d.client;
    if (redactOn) {
      try {
        ip = (await redactItems([{ filter: d.user ? "actor" : "client_ip", value: ip }]))[0];
      } catch {
        return flash(btn, "Not redacted: not copied");
      }
    }
    const url = location.origin + location.pathname + clientLink(d.user ? "user:" + ip : ip);
    try {
      await navigator.clipboard.writeText(url);
      flash(btn, "Link copied");
    } catch {
      window.prompt("Copy this link:", url);
    }
  }

  // ---------------------------------------------------- the side panel
  // A client or a request picked anywhere opens in a panel at the side, over
  // the page it was picked on, which stays as it is; the next one picked,
  // there or on the page, takes its place. Each is an entry of the browser's
  // history, so Back goes to the one before and then closes it, and a reload
  // shows it again; the address bar stays the page's.
  //
  // peek: { kind: "trace" or "client", req, link, data, ctrl, depth: how many
  // entries it has added, base: the page's link when it opened, from: what
  // was clicked }.
  let peek = null;
  const peekBox = $("peek"), peekBody = $("peek-body");
  // An entry's state has peek: { h: its link, n: depth, b: base }. With
  // SEALED h and b are names in links, as an entry's own link is.
  const peekLink = (x) => (typeof x === "string" ? (SEALED ? links.get(x) || "" : x) : "");
  function peekOf(state) {
    const p = state && state.peek;
    if (!p || typeof p !== "object") return null;
    const link = readLink(peekLink(p.h)), kind = link && link.view, req = kind === "trace" ? link.trace : kind === "client" ? link.client : null;
    return req ? { kind, req, link: peekLink(p.h), depth: Number.isInteger(p.n) && p.n > 0 ? p.n : 1, base: peekLink(p.b) } : null;
  }
  function openPeek(kind, req, from) {
    const link = kind === "trace" ? traceLink(req) : clientLink(req);
    if (peek && peek.link === link) return peekBox.focus();
    const was = peek && peekOf(history.state) ? history.state.peek : null, base = viewLink();
    let h = link, b = was ? was.b : base;
    if (SEALED) {
      links.set(h = linkKey(), link);
      if (!was) b = here();
    }
    showLink(base, { ...(history.state && history.state.la ? { la: 1 } : {}), peek: { h, n: was ? was.n + 1 : 1, b } });
    // One picked in the panel itself is still about the row on the page.
    showPeek({ kind, req, link, depth: was ? was.n + 1 : 1, base: peekLink(b), from: from && !peekBox.contains(from) ? from : peek && peek.from });
  }
  // syncPeek has the panel as the browser's history has it.
  function syncPeek(quiet) {
    const p = peekOf(history.state);
    if (!p) return hidePeek(true);
    if (peek && peek.link === p.link) { Object.assign(peek, { depth: p.depth, base: p.base }); return renderPeekBar(); }
    showPeek({ ...p, from: peek && peek.from }, quiet);
  }
  function showPeek(p, quiet) {
    if (peek && peek.ctrl) peek.ctrl.abort();
    peek = p;
    peekBody.replaceChildren();
    $("peek-title").textContent = p.kind === "trace" ? "Request" : isUser(p.req) ? "User" : "Client";
    $("peek-what").textContent = p.kind === "client" ? (isUser(p.req) ? userOf(p.req) : p.req) : p.req.id && p.req.id !== "-" ? p.req.id : p.req.time;
    $("peek-what").title = $("peek-what").textContent;
    peekBox.classList.remove("hidden");
    $("peek-scroll").scrollTop = 0;
    // The row it is about is marked, on the page behind.
    markPeeked();
    const row = p.from && p.from.closest("tr");
    if (row) row.classList.add("peeked");
    coverPeek();
    if (!quiet) peekBox.focus({ preventScroll: true });
    loadPeek();
  }
  const markPeeked = () => document.querySelectorAll("tr.peeked").forEach((x) => x.classList.remove("peeked"));
  async function loadPeek() {
    const p = peek, ctrl = p.ctrl = new AbortController();
    $("peek-error").classList.add("hidden");
    $("peek-status").textContent = p.kind === "trace" ? "Looking…" : "Looking in every log…";
    $("peek-progress").classList.remove("hidden");
    $("peek-progress").classList.add("indeterminate");
    renderPeekBar();
    try {
      const d = await (p.kind === "trace" ? api("/api/trace", p.req, ctrl.signal) : askWho(p.req, ctrl.signal));
      if (p !== peek || ctrl !== p.ctrl) return;
      p.data = d;
      $("peek-status").textContent = p.kind === "trace" ? traceSays(d) : clientSays(d);
      (p.kind === "trace" ? fillTrace : fillClient)(peekBody, d);
    } catch (e) {
      if (p !== peek || ctrl !== p.ctrl || e.name === "AbortError" || e.kind === "cancelled") return;
      p.data = null;
      peekBody.replaceChildren();
      $("peek-status").textContent = "";
      $("peek-error").textContent = visible(e.message);
      $("peek-error").classList.remove("hidden");
    } finally {
      if (p === peek && ctrl === p.ctrl) {
        p.ctrl = null;
        $("peek-progress").classList.add("hidden");
        renderPeekBar();
      }
    }
  }
  function renderPeekBar() {
    if (!peek) return;
    $("peek-back").classList.toggle("hidden", !(peek.depth > 1 && peekOf(history.state)));
    $("peek-link").disabled = $("peek-report").disabled = !peek.data;
    $("peek-report-wrap").classList.toggle("hidden", peek.kind !== "trace");
  }
  // coverPeek takes what the panel lies over whole, as on a phone, out of
  // reach of the keyboard and of screen readers.
  function coverPeek() {
    const pages = peekBox.parentElement, stage = pages.parentElement, over = peekBox.offsetParent;
    const whole = !!peek && !!over && peekBox.offsetWidth >= over.clientWidth - 40;
    for (const x of pages.children) if (x !== peekBox) x.inert = whole;
    for (const x of stage.children) if (x !== pages) x.inert = whole && over === stage;
  }
  // hidePeek takes it off the page; focus: back to what was clicked.
  function hidePeek(focus) {
    if (!peek) return;
    if (peek.ctrl) peek.ctrl.abort();
    const { from } = peek, inside = peekBox.contains(document.activeElement);
    peek = null;
    peekBox.classList.add("hidden");
    peekBody.replaceChildren();
    $("peek-what").textContent = $("peek-what").title = $("peek-status").textContent = "";
    markPeeked();
    coverPeek();
    if (!focus || !inside || !from || !from.isConnected || from.closest(".hidden")) return;
    if (from.localName === "tr") from.tabIndex = -1; // or it can't have the keys
    from.focus({ preventScroll: true });
  }
  // closePeek closes it for good: the browser's history is back where it was
  // opened, unless the page has changed since, which Back then undoes.
  function closePeek() {
    if (!peek) return;
    const known = peekOf(history.state), { depth, base } = peek;
    hidePeek(true);
    if (!known) return;
    if (base && viewLink() === base) history.go(-depth); else dropPeek();
  }
  // dropPeek takes it out of the entry of the browser's history that is on.
  function dropPeek() {
    hidePeek();
    if (!history.state || !history.state.peek) return;
    const { peek: _, ...rest } = history.state;
    history.replaceState(rest, "");
  }
  $("peek-close").addEventListener("click", closePeek);
  $("peek-back").addEventListener("click", () => history.back());
  $("peek-full").addEventListener("click", () => { const { kind, req, data } = peek; (kind === "trace" ? openTracePage : openClientPage)(req, data); });
  $("peek-link").addEventListener("click", () => (peek.kind === "trace" ? copyTraceLink : copyClientLink)($("peek-link"), peek.data));
  reportMenu($("peek-report"), $("peek-report-menu"), () => (!peek || !peek.data || peek.ctrl ? "Still looking" : makeTraceReport(peek.data, peek.req)));
  new ResizeObserver(coverPeek).observe(peekBox);
  // Its edge can be dragged, or moved with the arrow keys; it is kept as a
  // part of the page's width, so that it fits another window too.
  const peekEdge = $("peek-edge"), PEEK_LEAST = 0.3;
  function sizePeek(part, save) {
    const own = typeof part === "number" && part >= PEEK_LEAST && part <= 1;
    if (own) peekBox.style.setProperty("--peek", (100 * part).toFixed(2) + "%"); else peekBox.style.removeProperty("--peek");
    if (save) store.set("peek-width", own ? Math.round(1e4 * part) / 1e4 : null);
    sayPeek();
  }
  const peekRoom = () => (peekBox.offsetParent || peekBox.parentElement).clientWidth || 1;
  function sayPeek() {
    if (!peek) return;
    const n = Math.round((100 * peekBox.offsetWidth) / peekRoom());
    peekEdge.setAttribute("aria-valuenow", String(Math.min(100, n)));
    peekEdge.setAttribute("aria-valuetext", `${Math.min(100, n)}% of the page`);
  }
  const partAt = (x) => Math.min(1, Math.max(PEEK_LEAST, (peekBox.getBoundingClientRect().right - x) / peekRoom()));
  peekEdge.addEventListener("pointerdown", (e) => {
    if (e.button) return;
    e.preventDefault();
    peekEdge.focus({ preventScroll: true });
    peekEdge.setPointerCapture(e.pointerId);
    const off = e.clientX - peekBox.getBoundingClientRect().left;
    let part = null;
    const move = (m) => { if (part != null || Math.abs(m.clientX - e.clientX) > 3) sizePeek(part = partAt(m.clientX - off)); };
    const end = () => {
      for (const [n, f] of [["pointermove", move], ["pointerup", end], ["pointercancel", end]]) peekEdge.removeEventListener(n, f);
      peekBox.classList.remove("sizing");
      if (part != null) sizePeek(part, true);
    };
    peekBox.classList.add("sizing");
    for (const [n, f] of [["pointermove", move], ["pointerup", end], ["pointercancel", end]]) peekEdge.addEventListener(n, f);
  });
  peekEdge.addEventListener("dblclick", () => sizePeek(null, true));
  peekEdge.addEventListener("keydown", (e) => {
    const now = peekBox.offsetWidth / peekRoom();
    const to = { ArrowLeft: now + 0.05, ArrowRight: now - 0.05, Home: PEEK_LEAST, End: 1 }[e.key];
    if (to === undefined && e.key !== "Enter") return;
    e.preventDefault();
    sizePeek(to === undefined ? null : Math.min(1, Math.max(PEEK_LEAST, to)), true);
  });
  new ResizeObserver(sayPeek).observe(peekBox);
  sizePeek(store.get("peek-width", null));

  // ----------------------------------------------------------------- map
  // Where the clients are, or the attackers: each country shaded by how much
  // there is of it, over the dashboard's range and filters, which the two
  // share. The outlines come with local-athena and GeoIP is looked up by it,
  // so nobody is asked about anyone. A country's addresses are listed under
  // the map; the table beside it says the same as the map, to read or to go
  // through with the keyboard.
  const MAP_IT = { text: "Map", title: "These on a map of the world", onclick: () => { mapLayer = ""; setView("map"); } };
  let world = null; // what draws it, once it was asked for
  // Logs by the names the page has for them, in what the engine says.
  const logsNamed = (s) => s.replace(/\b[a-z0-9]+(?:_[a-z0-9]+)+\b/g, (t) => logName(t));
  const mapOn = (d = mapData) => d.layers.find((l) => l.id === d.layer) || {};
  // mapDash is the dashboard the map is of: dash, or where that is of a log
  // without clients the one the engine took, whose filters are others.
  const mapDash = () => (mapData && mapData.note ? { ...DASH_DEFAULT, last: dash.last, from: dash.from, to: dash.to, compare: dash.compare, table: mapData.table,
    filter: dash.filter.country ? { country: dash.filter.country } : {} } : dash);
  const mapPicked = () => String(dash.filter.country || "").toUpperCase();

  const mapAsk = (s) => ({ table: s.table, last: s.last, from: s.from, to: s.to, filter: { ...s.filter, country: "" }, compare: s.compare });
  // quiet: an auto-refresh, which leaves the status line as it is.
  async function loadMap(quiet = false) {
    const ask = mapAsk(dash), key = JSON.stringify(ask), picked = mapPicked();
    const kept = mapData && mapGen === dataGen && mapKeys.includes(key) ? mapData : null;
    const layer = kept && (kept.layers.find((l) => l.id === mapLayer && !l.missing) || kept.layers[0]);
    const whole = !kept || layer.source !== mapOn().source;
    const people = picked && !(layer && layer.missing) ? picked + " " + (layer ? layer.id : "") : "";
    const now = JSON.stringify([key, mapLayer, picked]);
    if (mapCtrl && !mapCtrl.signal.aborted && mapCtrl.ask === now && mapCtrl.gen === dataGen) return; // on its way
    if (mapCtrl) mapCtrl.abort();
    mapCtrl = null;
    if (kept && !whole) {
      kept.layer = layer.id;
      if (!picked) { kept.addresses = null; mapPeople = ""; }
      if (!picked || people === mapPeople) return renderMap();
      kept.addresses = null;
    }
    lastMapLoad = Date.now();
    const ctrl = (mapCtrl = new AbortController());
    Object.assign(ctrl, { ask: now, gen: dataGen });
    $("map-progress").classList.remove("hidden");
    $("map-progress").classList.add("indeterminate");
    if (whole) {
      if (!quiet) $("map-status").textContent = "Loading…";
      $("map-body").classList.toggle("loading", !quiet);
      renderDashControls();
    } else renderMap();
    let d, failed;
    try {
      // The same minutes as the map has, when it is there already.
      d = await api("/api/map", { ...ask, ...(whole ? {} : { last: 0, from: kept.from, to: kept.to, compare: "" }), layer: whole ? mapLayer : layer.id, addresses: !whole, filter: { ...ask.filter, country: picked } }, ctrl.signal);
    } catch (e) { failed = e; }
    const mine = ctrl === mapCtrl;
    if (mine || !mapCtrl) { // or left, with nothing else on its way
      $("map-progress").classList.add("hidden");
      $("map-body").classList.remove("loading");
    }
    if (!mine) return;
    mapCtrl = null;
    if (failed) return mapFailed(failed, whole);
    if (whole) {
      mapData = d;
      mapGen = ctrl.gen;
      mapKeys = [key, JSON.stringify({ ...ask, table: d.table, filter: d.note ? { country: "" } : ask.filter })];
    } else {
      kept.addresses = d.addresses;
      kept.more_addresses = d.more_addresses;
    }
    mapPeople = picked ? picked + " " + mapData.layer : "";
    $("map-error").classList.add("hidden");
    if (!world && mapData.countries) await loadWorld().catch(() => {});
    renderMap();
  }
  function mapFailed(e, whole) {
    if (e.name === "AbortError" || e.kind === "cancelled") return;
    if (dash.table && /the map has no/.test(e.message)) { // a table from another source
      dash = { ...DASH_DEFAULT, last: dash.last };
      saveDash();
      return loadMap();
    }
    mapPeople = "";
    $("map-error").textContent = fullSentence(e.message);
    $("map-error").classList.remove("hidden");
    if (!whole) return renderMap();
    mapData = null;
    $("map-status").textContent = "";
    $("map-main").classList.add("hidden");
    $("map-where").replaceChildren();
  }

  function showLayer(id) {
    mapLayer = id;
    store.set("mapLayer", id);
    writeLink();
    loadMap();
  }
  // pickCountry lists a country's addresses, and is the filter of that name
  // on the dashboard; of the one picked, it takes that back.
  function pickCountry(code) {
    const s = mapDash(), { country, ...filter } = s.filter;
    if (mapPicked() !== code) filter.country = code;
    setDash({ ...s, table: mapData.table, filter });
  }

  let regionNames;
  // countryName is a country's, by its two letters.
  function countryName(code, other) {
    if (code === "-") return "Private or unknown";
    if (regionNames === undefined) { try { regionNames = new Intl.DisplayNames(["en"], { type: "region" }); } catch { regionNames = null; } }
    let name = "";
    try { name = regionNames ? regionNames.of(code) : ""; } catch { /* no country's letters */ }
    return name && name !== code ? name : other || code;
  }
  // mapRows are the countries the map shades, the most first.
  function mapRows(d = mapData, picked = mapPicked()) {
    if (!d || !d.countries) return [];
    const m = mapOn(d).measure;
    return rowsOf(d.countries.result).map((r) => ({ code: r.country, name: countryName(r.country, r.name), n: num(r[m]) || 0, was: num(r[m + "_before"]), clients: num(r.clients),
      change: (d.changes[r.country] || {})[m] || "", picked: r.country === picked, r })).filter((x) => x.n > 0 || x.picked)
      .sort((a, b) => b.n - a.n || (a.name < b.name ? -1 : 1));
  }
  // mapSteps are where the shades begin, at most five: by 1, 2 and 5 times
  // ten when the figures are far apart, as they mostly are, and evenly when
  // they aren't.
  function mapSteps(values) {
    const lo = Math.min(...values), hi = Math.max(...values), out = [];
    if (!values.length) return out;
    if (hi - lo < 5) { for (let v = lo; v <= hi; v++) out.push(v); return out; }
    const nice = (v) => { const p = 10 ** Math.floor(Math.log10(v)), f = v / p; return Math.round((f < 1.5 ? 1 : f < 3.5 ? 2 : f < 7.5 ? 5 : 10) * p); };
    if (hi / lo >= 12) {
      out.push(lo);
      for (let i = 1; i < 5; i++) { const v = nice(lo * (hi / lo) ** (i / 5)); if (v > out[out.length - 1] && v <= hi) out.push(v); }
      return out;
    }
    let step = Math.max(1, nice((hi - lo) / 5));
    while (Math.floor(hi / step) - Math.floor(lo / step) > 4) step = nice(step * 2);
    for (let v = Math.floor(lo / step) * step; v <= hi; v += step) out.push(Math.max(v, 1));
    return out;
  }
  // shadeOf is the shade of a figure, 1 to 5: the most is always the darkest.
  const shadeOf = (v, steps) => 5 - (steps.length - 1 - steps.findLastIndex((s) => v >= s));
  const MAP_TIMES = 2; // well up: this many times as much, as the engine has it
  const timesUp = (x) => { const t = x.n / x.was; return `${t < 10 ? t.toFixed(1).replace(/\.0$/, "") : fmtInt(Math.round(t))}×`; };

  function renderMap() {
    const d = mapData;
    if (!d || view !== "map") return;
    renderDashControls();
    const on = mapOn(), rows = mapRows(), bar = $("map-layers"), focused = bar.contains(document.activeElement) && document.activeElement.dataset.layer;
    bar.replaceChildren(...d.layers.map((l, i) => {
      const shown = l.id === d.layer && !l.missing, apart = i && l.attack && !d.layers[i - 1].attack;
      const b = el("button", { type: "button", class: (shown ? "active" : "") + (apart ? " apart" : ""), "data-layer": l.id, "aria-pressed": String(shown), text: l.name, onclick: () => showLayer(l.id),
        title: l.missing ? fullSentence(logsNamed(l.missing)) : l.other ? `From ${logName(l.table)}, over the same time. The filters are about ${logName(d.table)}, and aren't used for it.` : `From ${logName(l.table)}` });
      b.disabled = !!l.missing;
      return b;
    }));
    if (focused) { const b = bar.querySelector(`[data-layer="${focused}"]`); if (b) b.focus(); }
    $("map-status").textContent = $("map-status").title = on.missing ? "" : logsNamed(d.compare_note || "");

    // What it takes, when it can't be shown.
    const note = $("map-note");
    note.replaceChildren(...(on.missing ? on.need === "geoip" ? ["The map takes GeoIP data, which says which country an address is in. Run ", el("code", { text: "local-athena geoip download" }),
      " once, then start local-athena again. The data is kept on this computer, and addresses are looked up in it here: none is sent anywhere."] : [fullSentence(logsNamed(on.missing))] : d.note ? [logsNamed(d.note)] :
      on.other && Object.entries(mapDash().filter).some(([k, v]) => v && k !== "country" && k !== "source") ? [`This is from ${logName(on.table)}. The filters are about ${logName(d.table)}, and aren't used for it.`] : []));
    note.classList.toggle("hidden", !note.firstChild);
    $("map-main").classList.toggle("hidden", !!on.missing);
    if (on.missing) return $("map-where").replaceChildren();

    const title = on.name, about = infoFor("map", title, mapHint(on));
    $("map-title").textContent = title;
    $("map-about").replaceChildren(about.button);
    $("map-hint").replaceChildren(about.hint);
    $("map-credit").textContent = [d.attribution, "Outlines: Natural Earth"].filter(Boolean).join(" · ");
    const steps = mapSteps(rows.filter((x) => x.code !== "-" && x.n > 0).map((x) => x.n));
    renderWorld(rows, steps, on);
    renderNews(rows);
    renderCountries(rows, on);
    renderWhere(rows, on);
  }
  const MAP_BAD = new Set(["5xx", "4xx", "bad"]);
  const mapHue = (on) => (on.attack || MAP_BAD.has(on.id) ? " bad" : "");
  function mapHint(on) {
    const allow = info && info.allowlist ? " The clients your allowlist covers don't count." : "";
    const what = {
      suspects: "Clients that look like scanners or attackers, as Suspicious clients on the dashboard finds them." + allow,
      attacks: "Requests with an attack in the URL or the user agent, as Attack attempts on the dashboard finds them: most of it is scanners that try every address there is." + allow,
      logins: `Logins that failed, where ${logName(on.table)} names the address: what it names as the user doesn't have to exist.` + allow,
      waf: "Requests AWS WAF turned away, by the country WAF gives the client.",
      users: "Users your application's log names together with an address, without the logins that failed.",
    }[on.id] || `Where the ${on.unit} came from.`;
    return `${what} Click a country for its addresses${on.other ? "" : ", which filters the dashboard too"}; drag to move a map zoomed in on. An outline marks a country that is new, with none in ${compareName(mapData, true)}, or has far more than then: ${MAP_TIMES} times as many or more` +
      (on.source === "traffic" ? ", beyond how much the other countries grew" : "") + ". Small changes aren't marked. An address says where a network is, which for a VPN or a cloud isn't where the person is.";
  }

  // outlines has those of the countries, asked for once.
  let outlined = null;
  function outlines() {
    return outlined || (outlined = fetch("/world.json").then((res) => { if (!res.ok) throw new Error("no outlines"); return res.json(); }).catch((e) => { outlined = null; throw e; }));
  }
  // drawWorld draws them.
  function drawWorld(w) {
    const svg = svgEl("svg", { class: "world", role: "img" }), lands = svgEl("g"), marks = svgEl("g", { class: "marks" }), dots = svgEl("g");
    const out = { svg, marks, dots, w: w.w, h: w.h, at: { x: 0, y: 0, k: 1 }, land: new Map(), dot: new Map() };
    for (const [code, l] of Object.entries(w.land)) {
      if (l.d) {
        const p = svgEl("path", { d: l.d, class: "land", ...(code ? { "data-code": code } : {}) });
        lands.append(p);
        if (code) out.land.set(code, p);
      }
      if (l.small || !l.d) out.dot.set(code, svgEl("circle", { cx: l.p[0], cy: l.p[1], "data-code": code }));
    }
    svg.append(lands, marks, dots);
    return out;
  }
  async function loadWorld() {
    world = drawWorld(await outlines());
    $("map-box").replaceChildren(world.svg);
    readMap(world.svg);
  }
  // frame shows the part of the world that is zoomed in on. The dots of the
  // small countries stay as large on the screen.
  function frame() {
    if (!world) return;
    const { svg, at, w, h } = world, vw = w / at.k, vh = h / at.k;
    at.x = Math.min(Math.max(at.x, 0), w - vw);
    at.y = Math.min(Math.max(at.y, 0), h - vh);
    svg.setAttribute("viewBox", `${at.x.toFixed(1)} ${at.y.toFixed(1)} ${vw.toFixed(1)} ${vh.toFixed(1)}`);
    svg.classList.toggle("zoomed", at.k > 1);
    const r = (4.5 * vw) / Math.max(1, svg.clientWidth || 800);
    for (const c of world.dots.children) c.setAttribute("r", (r * (c.classList.contains("picked") ? 1.4 : 1)).toFixed(1));
    $("map-out").disabled = $("map-whole").disabled = at.k <= 1;
    $("map-in").disabled = at.k >= 24;
  }
  // zoomWorld keeps the point at (px, py) of the picture, as parts of its
  // size, where it is.
  function zoomWorld(by, px = 0.5, py = 0.5) {
    if (!world) return;
    const { at, w, h } = world, k = Math.min(24, Math.max(1, at.k * by));
    at.x += (w / at.k - w / k) * px;
    at.y += (h / at.k - h / k) * py;
    at.k = k;
    hideTip();
    frame();
  }
  $("map-in").addEventListener("click", () => zoomWorld(2));
  $("map-out").addEventListener("click", () => zoomWorld(0.5));
  $("map-whole").addEventListener("click", () => zoomWorld(0));
  new ResizeObserver(frame).observe($("map-box"));
  // readMap: pointing at a country says its figures, a click picks it, and
  // a drag moves the map, if it is zoomed in on.
  function readMap(svg) {
    let drag = null;
    const codeAt = (e) => (e.target.getAttribute && e.target.getAttribute("data-code")) || "";
    svg.addEventListener("pointerdown", (e) => {
      if (e.button) return;
      drag = { x: e.clientX, y: e.clientY, far: false, code: codeAt(e) };
      hideTip();
    });
    svg.addEventListener("pointermove", (e) => {
      if (drag && world.at.k > 1) {
        const dx = e.clientX - drag.x, dy = e.clientY - drag.y, unit = world.w / world.at.k / Math.max(1, svg.clientWidth);
        if (!drag.far && Math.hypot(dx, dy) < 5) return;
        if (!drag.far) { drag.far = true; svg.setPointerCapture(e.pointerId); svg.classList.add("dragged"); }
        world.at.x -= dx * unit;
        world.at.y -= dy * unit;
        [drag.x, drag.y] = [e.clientX, e.clientY];
        return frame();
      }
      const code = e.pointerType === "touch" ? "" : codeAt(e);
      if (code) tipCountry(e, code); else hideTip();
    });
    const end = () => { drag = null; svg.classList.remove("dragged"); };
    svg.addEventListener("pointerup", (e) => {
      const d = drag;
      end();
      if (d && !d.far && d.code && d.code === codeAt(e) && mapRows().some((x) => x.code === d.code)) { hideTip(); pickCountry(d.code); }
    });
    svg.addEventListener("pointercancel", end);
    svg.addEventListener("pointerleave", () => { hideTip(); if (drag && !drag.far) end(); });
    // As a pinch on a trackpad comes too; the wheel alone scrolls the page.
    svg.addEventListener("wheel", (e) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const r = svg.getBoundingClientRect();
      zoomWorld(Math.exp(-Math.max(-60, Math.min(60, e.deltaY)) * 0.012), (e.clientX - r.left) / r.width, (e.clientY - r.top) / r.height);
    }, { passive: false });
  }
  function tipCountry(ev, code) {
    const on = mapOn(), x = mapRows().find((r) => r.code === code), head = el("div", { class: "th", text: countryName(code) });
    if (!x || !x.n) return showTip(ev, head, el("div", { class: "tip-sub", text: `No ${on.unit}` }));
    const unit = on.unit.replace(/^[a-z]/, (c) => c.toUpperCase());
    showTip(ev, head, tipRow("mq mq" + shadeOf(x.n, world.steps) + mapHue(on), unit, fmtInt(x.n)),
      ...(x.was != null && !mapData.uncompared ? [tipRow("blank", compareName(mapData).replace(/^vs /, "").replace(/^[a-z]/, (c) => c.toUpperCase()), fmtInt(x.was) + (x.change ? x.change === "new" ? " · new" : " · " + timesUp(x) : ""))] : []),
      ...(x.clients != null && on.measure !== "clients" && on.measure !== "suspects" ? [tipRow("blank", "Addresses", fmtInt(x.clients))] : []),
      el("div", { class: "tip-sub", text: x.picked ? "Click to close its addresses" : "Click for its addresses" }));
  }

  // mainLand is the box around the largest part of a country: [left, top,
  // right, bottom]. Its outline is parts of steps, each from the last one's
  // start: m…l…z.
  function mainLand(l) {
    let x = 0, y = 0, best = null, most = -1;
    for (const part of (l.d || "").split("z")) {
      const n = (part.match(/-?\d+/g) || []).map(Number);
      if (n.length < 2) continue;
      let px = (x += n[0]), py = (y += n[1]);
      const box = [px, py, px, py];
      for (let i = 2; i + 1 < n.length; i += 2) {
        px += n[i]; py += n[i + 1];
        box[0] = Math.min(box[0], px); box[1] = Math.min(box[1], py); box[2] = Math.max(box[2], px); box[3] = Math.max(box[3], py);
      }
      const size = (box[2] - box[0]) * (box[3] - box[1]);
      if (size > most) { most = size; best = box; }
    }
    return best || [l.p[0], l.p[1], l.p[0], l.p[1]];
  }
  // placesMap is a small map of a few countries, zoomed in on them: each
  // { code, kind }, here or, of a country only failed logins came from,
  // tried; with a line from one to the other for each pair of hops. It says
  // the same in words under it, and is nothing where no country is known.
  const PLACE_KINDS = { here: "They were in from", tried: "Only failed logins from" };
  function placesMap(places, hops, where) {
    places = places.filter((p, i) => /^[A-Z]{2}$/.test(p.code) && places.findIndex((q) => q.code === p.code) === i);
    if (!places.length) return [];
    const fig = el("figure", { class: "place-map" }), few = (list) => (list.length < 6 ? list : [...list.slice(0, 4), `${list.length - 4} more`]).join(", ").replace(/, ([^,]*)$/, " and $1");
    const by = Object.keys(PLACE_KINDS).map((k) => [k, places.filter((p) => p.kind === k).map((p) => countryName(p.code))]).filter(([, l]) => l.length), pairs = hops.map(([a, b]) => `${countryName(a)} and ${countryName(b)}`);
    const says = where ? [countryName(places[0].code)] : by.map(([k, l]) => `${PLACE_KINDS[k]} ${few(l)}`);
    fig.append(el("figcaption", {}, ...(where ? [el("span", { class: "lg" }, el("i", { class: "here" }), says[0])] : by.map(([k], i) => el("span", { class: "lg", title: places.filter((p) => p.kind === k).map((p) => countryName(p.code)).join(", ") }, el("i", { class: k }), says[i]))),
      ...(pairs.length ? [el("span", { class: "lg", title: pairs.join("; ") }, el("i", { class: "hop" }), "Too far apart for the time between")] : []),
      el("span", { class: "muted", text: "By GeoIP, which says the country, and not where in it." })));
    outlines().then((w) => {
      const at = places.filter((p) => w.land[p.code]);
      if (!at.length) return fig.remove();
      const wide = w.w / w.h, points = at.map((p) => w.land[p.code]), boxes = points.map(mainLand);
      let [l, t, r, b] = [0, 1, 2, 3].map((i) => Math[i < 2 ? "min" : "max"](...boxes.map((x) => x[i])));
      // Around the nearer way round the world goes a line off one edge and
      // in at the other: all of it is shown then.
      const round = hops.some(([a, c]) => w.land[a] && w.land[c] && Math.abs(w.land[a].p[0] - w.land[c].p[0]) > w.w / 2);
      const vw = round ? w.w : Math.min(w.w, Math.max(2600, 1.5 * (r - l), 1.5 * (b - t) * wide)), vh = vw / wide;
      const x = Math.min(Math.max((l + r - vw) / 2, 0), w.w - vw), y = Math.min(Math.max((t + b - vh) / 2, 0), w.h - vh);
      const svg = svgEl("svg", { class: "world small", role: "img", viewBox: `${x.toFixed(0)} ${y.toFixed(0)} ${vw.toFixed(0)} ${vh.toFixed(0)}`, "aria-label": `Map: ${says.join(". ")}${pairs.length ? ". Too far apart for the time between: " + pairs.join("; ") : ""}` });
      const kind = new Map(at.map((p) => [p.code, p.kind])), lands = svgEl("g"), marks = svgEl("g", { class: "hops" }), dots = svgEl("g"), unit = vw / 320;
      for (const [code, c] of Object.entries(w.land)) if (c.d) lands.append(svgEl("path", { d: c.d, class: "land" + (kind.has(code) ? " " + kind.get(code) : "") }));
      const ends = new Set(hops.flat()), arc = (a, c) => {
        const dx = c[0] - a[0], dy = c[1] - a[1], up = (dx < 0 ? -1 : 1) * 0.22;
        for (const k of ["edge", "line"]) marks.append(svgEl("path", { class: k, d: `M${a[0]} ${a[1]}Q${(a[0] + dx / 2 + dy * up).toFixed(0)} ${(a[1] + dy / 2 - dx * up).toFixed(0)} ${c[0]} ${c[1]}` }));
      };
      for (const [a, c] of hops) {
        if (!w.land[a] || !w.land[c]) continue;
        const p = w.land[a].p, q = w.land[c].p, far = Math.abs(p[0] - q[0]) > w.w / 2 ? Math.sign(p[0] - q[0]) * w.w : 0;
        arc(p, [q[0] + far, q[1]]);
        if (far) arc([p[0] - far, p[1]], q);
      }
      for (const p of at) { const c = w.land[p.code]; if (c.small || !c.d || ends.has(p.code)) dots.append(svgEl("circle", { cx: c.p[0], cy: c.p[1], r: (4 * unit).toFixed(0), class: "dot " + p.kind })); }
      svg.append(lands, marks, dots);
      fig.prepend(svg);
    }).catch(() => fig.remove());
    return [fig];
  }

  // shadeWorld shades the countries of a map.
  function shadeWorld({ svg, land, dot, marks, dots }, rows, steps, on, picked) {
    const seen = new Map(rows.filter((x) => x.n > 0).map((x) => [x.code, x]));
    svg.setAttribute("class", "world" + mapHue(on) + (picked && (land.has(picked) || dot.has(picked)) ? " has-pick" : ""));
    const top = rows.filter((x) => x.code !== "-" && x.n > 0).slice(0, 3).map((x) => `${x.name} ${fmtInt(x.n)}`).join(", ");
    svg.setAttribute("aria-label", `Map of the world: ${on.name.replace(/^[A-Z](?![A-Z])/, (c) => c.toLowerCase())} by country${top ? ". The most: " + top : ""}. The table with it has the same figures.`);
    const cls = (x, code) => (x ? ` q q${shadeOf(x.n, steps)}${x.change ? " " + x.change : ""}` : "") + (code === picked ? " picked" : "");
    for (const [code, p] of land) p.setAttribute("class", "land" + cls(seen.get(code), code));
    // An outline is drawn over all the land, with an edge that sets it off
    // from a dark shade, and that of the one picked last.
    const around = [...seen.values()].filter((x) => x.change && x.code !== picked).map((x) => [x.code, x.change]);
    marks.replaceChildren(...(picked ? [...around, [picked, "picked"]] : around).filter(([code]) => land.has(code)).flatMap(([code, c]) => ["edge", "line"].map((k) => svgEl("path", { d: land.get(code).getAttribute("d"), class: `${k} ${c}` }))));
    dots.replaceChildren();
    for (const x of [...seen.values()].reverse()) {
      const c = dot.get(x.code);
      if (c) { c.setAttribute("class", "dot" + cls(x, x.code)); dots.append(c); }
    }
  }
  // mapLegend says what the shades and the outlines of d's map stand for.
  function mapLegend(rows, steps, on, d) {
    const swatch = (c, text, title = "") => el("span", { class: "lg", title }, el("i", { class: c }), text);
    const n = (v) => (v >= 1e4 ? fmtCompact(v) : fmtInt(v));
    return [el("span", { class: "map-unit", text: on.unit.replace(/^[a-z]/, (c) => c.toUpperCase()) }), swatch("mq mq0", "none"),
      ...steps.map((s, i) => { const to = steps[i + 1]; return swatch(`mq mq${5 - (steps.length - 1 - i)}${mapHue(on)}`, to == null ? (i || Math.max(...rows.map((x) => x.n)) > s ? `${n(s)} or more` : n(s)) : to - 1 > s ? `${n(s)}–${n(to - 1)}` : n(s)); }),
      ...(!d.uncompared && rows.some((x) => x.was != null) ? [swatch("mark new", "new", `None in ${compareName(d, true)}`), swatch("mark up", "well up", `At least ${MAP_TIMES} times as many as in ${compareName(d, true)}`)] : [])];
  }
  // renderWorld shades the countries and says in the legend what by.
  function renderWorld(rows, steps, on) {
    const legend = $("map-legend");
    legend.replaceChildren();
    if (!world) {
      $("map-box").replaceChildren(el("div", { class: "panel-empty", text: "The outlines of the countries didn't load. The table has all of it." }));
      return;
    }
    if (!world.svg.isConnected) $("map-box").replaceChildren(world.svg);
    world.steps = steps;
    shadeWorld(world, rows, steps, on, mapPicked());
    frame();
    legend.append(...mapLegend(rows, steps, on, mapData));
  }
  // mapPanels are the maps of an incident report: where the clients of the
  // dashboard d were, in its range and with its filters, and then where each
  // kind of attack came from, if there was any; each with the countries most
  // of it was from. There are none for a log without addresses of clients,
  // and without GeoIP data to say where those are.
  async function mapPanels(d) {
    const t = logTables().find((x) => x.table === d.table);
    if (!t || !t.map) return [];
    const iso = (s) => parseTs(s).toISOString(), filter = { ...d.filter };
    // Kept with the dashboard, for the next copy of its report.
    const asked = d.mapsAsked || (d.mapsAsked = {});
    const ask = async (layer) => {
      try {
        return await (asked[layer] || (asked[layer] = api("/api/map", { table: d.table, layer, last: 0, from: iso(d.from), to: iso(d.to), filter: { ...filter, country: "" }, addresses: false,
          compare: d.compare === "custom" ? iso(d.compare_from) : d.compare === "previous" ? "" : d.compare })));
      } catch (e) {
        asked[layer] = null;
        return "The map failed: " + sentence(e.message);
      }
    };
    const m = await ask("");
    if (typeof m === "string") return [{ ...mapPanel(d), empty: m }];
    const out = [], on = mapOn(m);
    let w = null;
    try { w = await outlines(); } catch { /* the tables have all of it */ }
    if (m.countries && !on.missing && !on.other) out.push(mapPanel(d, m, on, w));
    for (const l of m.layers.filter((x) => x.attack && !x.missing)) {
      // One answer has the figures of every layer with its source.
      const of = l.source === on.source ? m : await ask(l.id), p = mapPanel(d, of.countries ? of : null, l, w);
      if (typeof of === "string") out.push({ ...p, empty: of });
      else if (p.rows.length) out.push(p);
    }
    // The outlines are in the report once, in the first map: the others use
    // them from there.
    const first = out.find((p) => p.figure);
    if (first) {
      const defs = svgEl("defs");
      defs.append(svgEl("path", { id: REPORT_LAND, d: Object.values(w.land).map((l) => (l.d || "").replace(/^m/, "M")).join(""), "vector-effect": "non-scaling-stroke" }));
      first.figure.querySelector(".world").prepend(defs);
    }
    return out;
  }
  const REPORT_LAND = "world-land";
  // mapPanel is one of them: m's map of the layer on, and its countries.
  function mapPanel(d, m = null, on = {}, w = null) {
    const own = !on.attack, [MANY, MOST] = own ? [12, 30] : [8, 16], picked = on.other ? "" : String(d.filter.country || "").toUpperCase();
    const panel = { id: own ? "map" : "map-" + on.id, wide: own, title: own ? "Where the clients were" : `Where the ${on.unit} ${on.id === "suspects" ? "were" : "came from"}`, hint: "", empty: "", cols: [], rows: [], bars: -1, raw: [], sql: "", columns: [],
      cell: (v) => (v == null ? NONE : typeof v === "number" ? fmtInt(v) : String(v)) };
    if (!m) return panel;
    m = { ...m, layer: on.id };
    const rows = mapRows(m, picked), seen = rows.filter((x) => x.n > 0), known = seen.filter((x) => x.code !== "-");
    if (own) panel.title = `Where the ${m.kind === "cloudwatch" ? "users" : (m.layers.find((l) => l.id === "clients") || {}).unit || "clients"} were`;
    panel.sql = m.countries.sql;
    panel.empty = `No ${on.unit} in this range.`;
    if (!seen.length) return panel;
    if (w && known.length) {
      const steps = mapSteps(known.map((x) => x.n)), map = drawWorld({ ...w, land: Object.fromEntries(rows.filter((x) => w.land[x.code]).map((x) => [x.code, w.land[x.code]])) });
      map.svg.setAttribute("viewBox", `0 0 ${w.w} ${w.h}`);
      map.svg.prepend(svgEl("use", { href: "#" + REPORT_LAND, class: "land" }));
      shadeWorld(map, rows, steps, on, picked);
      for (const x of known) for (const at of [map.land.get(x.code), map.dot.get(x.code)]) {
        if (!at) continue;
        const says = svgEl("title");
        says.textContent = `${x.name}: ${fmtInt(x.n)} ${on.unit}`;
        at.append(says);
        if (at.localName === "circle") at.setAttribute("r", own ? "45" : "80");
      }
      panel.figure = el("div", {}, el("div", { class: "map-box" }, map.svg), el("div", { class: "map-legend" }, ...mapLegend(rows, steps, on, m)));
    }
    // The most, and those that are new or well up however few they have.
    const listed = rows.filter((x, i) => i < MANY || x.change || x.picked).slice(0, MOST), rest = seen.filter((x) => !listed.includes(x));
    const compared = !m.uncompared && rows.some((x) => x.was != null), people = on.measure !== "clients" && on.measure !== "suspects" && rows.some((x) => x.clients != null);
    const cols = [["country_name", "Country", (x) => x.name], [on.measure, on.name, (x) => x.n], ...(people ? [["clients", "Addresses", (x) => x.clients]] : []),
      ...(compared ? [["before", "Before", (x) => x.was], ["change", "Change", (x) => changeText(x)]] : [])];
    panel.columns = cols.map(([k]) => k);
    panel.cols = cols.map(([k, name], i) => ({ name, i, numeric: i > 0 }));
    panel.raw = listed.map((x) => cols.map(([, , of]) => of(x)));
    panel.rows = panel.raw.map((r) => r.map(panel.cell));
    panel.bars = 1;
    panel.hint = [on.other ? `From ${logName(on.table)}, over the same time.` + (Object.entries(d.filter).some(([k, v]) => v && k !== "source") ? ` The filters are about ${logName(d.table)}, and aren't used for it.` : "") : "",
      picked ? `All countries, the filter's (${(rows.find((x) => x.picked) || { name: countryName(picked) }).name}) outlined.` : "", compared ? `Change: compared with ${compareName(m, true)}; new is none in it.` : logsNamed(m.uncompared || ""),
      rest.length ? `${rest.length} more ${rest.length === 1 ? "country" : "countries"} had ${fmtInt(rest.reduce((n, x) => n + x.n, 0))} ${on.unit}.` : "",
      own && m.attribution ? `An address says where a network is, which for a VPN or a cloud isn't where the person is. ${m.attribution}.` : ""].filter(Boolean).join(" ");
    return panel;
  }

  // renderNews names the countries that are new or well up.
  function renderNews(rows) {
    const box = $("map-news"), MANY = 6;
    box.replaceChildren();
    const list = (name, xs, say) => {
      if (!xs.length) return;
      box.append(el("p", {}, el("b", { text: name + ": " }), ...xs.slice(0, MANY).flatMap((x, i) => [i ? ", " : "", el("button", { type: "button", class: "linkish", text: x.name, title: x.picked ? "Close its addresses" : "Its addresses", onclick: () => pickCountry(x.code) }), " " + say(x)]),
        xs.length > MANY ? ` and ${xs.length - MANY} more` : ""));
    };
    list("New", rows.filter((x) => x.change === "new"), (x) => `(${fmtInt(x.n)})`);
    list("Well up", rows.filter((x) => x.change === "up"), (x) => `(${timesUp(x)}, ${fmtInt(x.was)} → ${fmtInt(x.n)})`);
    if (!box.firstChild && rows.length) box.append(el("p", { class: "muted", text: logsNamed(mapData.uncompared || "") || `No country is new or well up on ${compareName(mapData, true)}.` }));
    box.classList.toggle("hidden", !box.firstChild);
  }

  // renderCountries is the table of them.
  function renderCountries(rows, on) {
    const box = $("map-list"), old = box.querySelector(".mini-wrap"), top = old ? old.scrollTop : 0, had = box.contains(document.activeElement) && document.activeElement.dataset.code;
    box.replaceChildren(el("div", { class: "panel-head" }, el("h3", { text: "Countries" }), el("span", { class: "map-count", text: fmtInt(rows.filter((x) => x.code !== "-" && x.n > 0).length) }),
      el("span", { class: "panel-tools" }, ...(mapData.rule_table ? [el("button", { type: "button", class: "btn ghost small", text: "Let in only…", title: "A rule for AWS WAF, or Cloudflare, that lets in only the countries you serve: whom it would turn away, and its text. local-athena changes nothing there", onclick: () => openCountryRule([], "", true) })] : []), sqlButton(mapData.countries.sql, `${on.name} by country`, "Open this table's query in the SQL editor"))));
    if (!rows.some((x) => x.n > 0)) { box.append(el("div", { class: "panel-empty", text: `No ${on.unit} in this range.` })); return; }
    const compared = !mapData.uncompared && rows.some((x) => x.was != null), people = on.measure !== "clients" && on.measure !== "suspects" && rows.some((x) => x.clients != null), most = Math.max(...rows.map((x) => x.n));
    const head = el("tr", {}, el("th", { ...colHead("country") }), el("th", { class: "n", ...colHead(on.measure) }), ...(people ? [el("th", { class: "n", text: "Addresses", title: "Different addresses" })] : []),
      ...(compared ? [el("th", { class: "n", text: "Change", title: "Compared with " + compareName(mapData, true) })] : []));
    const body = el("tbody");
    for (const x of rows) {
      const count = el("td", { class: "n bar-cell", text: fmtInt(x.n) });
      count.style.setProperty("--w", ((100 * x.n) / most).toFixed(1) + "%");
      body.append(el("tr", { class: x.picked ? "active picked" : "", title: x.picked ? "Close its addresses" : `The addresses ${x.code === "-" ? "no country is known for" : "in " + x.name}`, onclick: () => pickCountry(x.code) },
        el("td", {}, el("button", { type: "button", class: "name-btn", "data-code": x.code, "aria-pressed": String(x.picked), text: x.name })), count, ...(people ? [el("td", { class: "n", text: x.clients == null ? NONE : fmtInt(x.clients) })] : []),
        ...(compared ? [changeCell(x)] : [])));
    }
    const wrap = el("div", { class: "mini-wrap" }, el("table", { class: "mini" }, el("thead", {}, head), body));
    box.append(wrap);
    wrap.scrollTop = top;
    if (had) { const b = body.querySelector(`[data-code="${had}"]`); if (b) b.focus({ preventScroll: true }); }
  }
  function changeText(x) {
    if (x.change) return x.change === "new" ? "new" : timesUp(x);
    const by = x.was ? (100 * (x.n - x.was)) / x.was : null;
    return x.was == null ? NONE : by == null ? "from 0" : Math.abs(by) < 0.5 ? "same" : by >= 1000 ? timesUp(x) : `${by > 0 ? "+" : "−"}${Math.abs(by).toFixed(0)}%`;
  }
  function changeCell(x) {
    const title = x.was == null ? "" : `${fmtInt(x.was)} in ${compareName(mapData, true)}`, text = changeText(x);
    return x.change ? el("td", { class: "n", title }, el("span", { class: "map-tag " + x.change, text })) : el("td", { class: "n muted", title, text });
  }

  // renderWhere lists the addresses of the country picked, in a panel as the
  // dashboard's are.
  function renderWhere(rows, on) {
    const box = $("map-where"), code = mapPicked(), d = mapData;
    if (!code) return box.replaceChildren(rows.some((x) => x.n > 0) ? el("p", { class: "chart-hint", text: "Click a country, on the map or in the table, for its addresses." }) : "");
    const name = countryName(code), ipOf = (res, r) => r[res.columns.indexOf("client_ip")];
    const p = {
      id: "map_addresses", title: code === "-" ? "Private or unknown addresses" : `Addresses in ${name}`, wide: true, wrap: "why", report: on.attack,
      bar: d.addresses && d.addresses.result.columns.includes(on.measure) ? on.measure : on.source === "traffic" && d.addresses ? d.addresses.result.columns[1] : on.id === "suspects" ? "requests" : on.measure,
      hint: `Who the ${on.unit} came from, the most first. Click one for everything the logs say about it.`,
      ip: ipOf, blank: ["network", "cloud", "listed", "why"], mark: markAbuse,
      open: (res, r) => ({ title: "Everything the logs say about it", go: (e) => openClient(String(ipOf(res, r)), e.currentTarget) }),
      rowAct: { on: () => on.attack && canAllow(), button: (res, r) => allowButton(res, r) },
      action: [...(/^[A-Z]{2}$/.test(code) && d.rule_table ? [{ text: "Block…", title: `A rule for AWS WAF that matches every request from ${name}, which only counts at first: what it would turn away, and its text. local-athena changes nothing there`, onclick: () => openCountryRule([code]) }] : []),
        { text: "On the dashboard", title: `${logName(on.table)} from there, on the dashboard`, onclick: () => mapToDash(on, code) }, { text: "Close", always: true, title: "Close this list, and take the country out of the filters", onclick: () => pickCountry(code) }],
      empty: () => (rows.some((x) => x.code === code && x.n > 0) ? "Nothing in this range." : `No ${on.unit} from there in this range.`),
    };
    const data = { panels: {}, pending: [], panel_errors: {} };
    if (d.addresses) data.panels[p.id] = { ...d.addresses, note: d.more_addresses ? `The first ${fmtInt(d.addresses.result.rows.length)} of ${fmtInt(d.addresses.result.rows.length + d.more_addresses)} addresses.` : "" };
    else if (mapCtrl) data.pending.push(p.id);
    else return box.replaceChildren();
    box.replaceChildren(panelCard(p, data));
  }
  // mapToDash goes on with a country on the dashboard of what it was picked
  // for: where its attacks are listed, say.
  function mapToDash(on, code) {
    if (on.id === "suspects" || on.id === "attacks") return goPanel(on.id);
    if (on.id === "logins") return goPanel("guessing", on.table);
    if (on.other) setDash({ ...DASH_DEFAULT, last: dash.last, from: dash.from, to: dash.to, compare: dash.compare, table: on.table, filter: { ...(dash.filter.source ? { source: dash.filter.source } : {}), country: code } }, "dashboard");
    setView("dashboard");
  }

  // -------------------------------------------------------------- digest
  // A day of the logs summed up in a few lines, as the daily digest is, for
  // any day. With Redact on it is the redacted one that is shown, and so
  // the one that is copied.
  let digestData = null, digestCtrl = null, digestStale = true;
  const DAY_MS = 86400e3;
  // Days of a time zone: how far its clocks are ahead of UTC's then, the day
  // there, and when one starts, which near a change of the clocks takes a
  // second look.
  function zoneAhead(ms, tz) {
    if (tz === "UTC") return 0;
    const p = {};
    for (const { type, value } of new Intl.DateTimeFormat("en-US", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric" }).formatToParts(ms)) p[type] = +value;
    return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(ms / 1000) * 1000;
  }
  const dayIn = (ms, tz) => isoDay(new Date(ms + zoneAhead(ms, tz)));
  const dayBy = (day, by) => isoDay(new Date(Date.parse(day) + by * DAY_MS));
  const dayStart = (day, tz) => {
    const at = Date.parse(day);
    return at - zoneAhead(at - zoneAhead(at, tz), tz);
  };
  const dayOver = (day, tz) => dayStart(dayBy(day, 1), tz) <= Date.now();
  // The day before (by -1) or after the one shown. From the last 24 hours
  // back is the day the logs end on, or the one before if they end before its
  // last hour: half a day looks like a drop.
  function digestStep(by) {
    if (digestReq.day) return dayBy(digestReq.day, by);
    if (by > 0) return "";
    const to = digestData ? Date.parse(digestData.to) : Date.now(), end = dayIn(to, digestReq.tz);
    return dayOver(end, digestReq.tz) && to >= dayStart(dayBy(end, 1), digestReq.tz) - 3600e3 ? end : dayBy(end, -1);
  }
  function openDigest(req, push = true) {
    digestReq = cleanDigest(req);
    store.set("digest", digestReq);
    digestStale = true;
    if (push) showLink(digestLink(digestReq), { la: 1 });
    setView("digest");
  }
  function digestRedacted() {
    digestStale = true;
    if (view === "digest") loadDigest();
  }
  function renderDigestControls() {
    $("digest-back").disabled = !(history.state && history.state.la);
    $("digest-copy").disabled = !digestData;
    $("digest-day").value = digestReq.day;
    $("digest-day").max = dayBy(dayIn(Date.now(), digestReq.tz), -1);
    const next = digestStep(1);
    $("digest-next").disabled = !next || !dayOver(next, digestReq.tz);
    // Its own, UTC, and the one a link brought.
    const zone = $("digest-zone"), zones = [...new Set([ownZone(), "UTC", digestReq.tz])];
    zone.replaceChildren(...zones.map((z) => el("option", { value: z, text: z.replace(/_/g, " ") + (z === ownZone() && z !== "UTC" ? " (yours)" : "") })));
    zone.value = digestReq.tz;
    zone.classList.toggle("hidden", zones.length < 2);
    $("digest-day").setAttribute("aria-label", zones.length < 2 ? "Day (UTC)" : "Day");
    $("digest-last").setAttribute("aria-pressed", String(!digestReq.day));
    $("digest-last").classList.toggle("on", !digestReq.day);
    const sel = $("digest-table"), names = digestData ? digestData.tables : [...sel.options].map((o) => o.value).filter(Boolean);
    if (digestReq.table && !names.includes(digestReq.table)) names.push(digestReq.table);
    sel.replaceChildren(el("option", { value: "", text: "All logs" }), ...names.map((t) => el("option", { value: t, text: t })));
    sel.value = digestReq.table;
    sel.classList.toggle("hidden", names.length < 2);
  }
  async function loadDigest() {
    digestStale = false;
    if (digestCtrl) digestCtrl.abort();
    $("digest-error").classList.add("hidden");
    const ctrl = (digestCtrl = new AbortController());
    $("digest-progress").classList.remove("hidden");
    $("digest-progress").classList.add("indeterminate");
    $("digest-status").textContent = "Summing it up…";
    $("digest-body").classList.add("loading");
    digestData = null; // nothing to copy, which it could be of the other kind
    renderDigestControls();
    try {
      const d = await api("/api/digest", { ...digestReq, redact: redactOn }, ctrl.signal);
      if (ctrl !== digestCtrl) return;
      digestData = d;
      renderDigest();
    } catch (e) {
      if (ctrl !== digestCtrl || e.name === "AbortError" || e.kind === "cancelled") return;
      $("digest-body").replaceChildren();
      $("digest-error").textContent = visible(e.message);
      $("digest-error").classList.remove("hidden");
      $("digest-status").textContent = "";
    } finally {
      if (ctrl === digestCtrl) {
        $("digest-progress").classList.add("hidden");
        $("digest-body").classList.remove("loading");
        digestCtrl = null;
        renderDigestControls();
      }
    }
  }
  // digestLine is a line of a digest: what is in backticks as code, and
  // each address (or its label) opening its page.
  const DIGEST_CLIENT = /(?<![\w.:/-])(\d{1,3}(?:\.\d{1,3}){3}|client-[0-9a-f]{8}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w:/]|\.\d)/g;
  const looksV6 = (s) => s.includes("::") || s.split(":").length === 8;
  function digestLine(text) {
    return quoted(text).flatMap((part) => typeof part !== "string" ? [part] : part.split(DIGEST_CLIENT).map((s, i) =>
      i % 2 && (!s.includes(":") || looksV6(s)) ? el("button", { type: "button", class: "digest-ip", text: s, title: "Everything the logs say about it", onclick: (e) => openClient(s, e.currentTarget) }) : s));
  }
  function renderDigest() {
    const d = digestData, box = $("digest-body");
    box.replaceChildren();
    $("digest-status").textContent = d.redacted ? "Redacted" : "";
    box.append(el("h2", { class: "digest-title", text: d.title }));
    if (d.redacted) box.append(el("p", { class: "panel-hint", text: "Labels stand in for who it names, as in the other redacted copies. Turn Redact off to see the logs as they are." }));
    for (const s of d.sections) {
      const panel = el("section", { class: "panel digest-part" });
      const head = el("div", { class: "panel-head" }, el("h3", {}, s.table ? logName(s.table) : s.title, s.table && logName(s.table) !== s.table ? el("span", { class: "trace-sub", text: s.table }) : ""));
      if (s.table) {
        head.append(el("a", { class: "btn ghost small", href: dashLink({ table: s.table, last: 0, from: new Date(d.from).toISOString(), to: new Date(d.to).toISOString(), filter: {} }),
          text: "On the dashboard", title: `${logName(s.table)} over the same time, on the dashboard` }));
      }
      panel.append(head);
      if (s.head) panel.append(el("p", { class: "digest-head" }, ...digestLine(s.head)));
      if (s.lines.length) panel.append(el("ul", { class: "cmp-findings" }, ...s.lines.map((l) => el("li", {}, ...digestLine(l)))));
      box.append(panel);
    }
  }
  $("digest-prev").addEventListener("click", () => openDigest({ ...digestReq, day: digestStep(-1) }));
  $("digest-next").addEventListener("click", () => openDigest({ ...digestReq, day: digestStep(1) }));
  $("digest-last").addEventListener("click", () => openDigest({ ...digestReq, day: "" }));
  $("digest-table").addEventListener("change", () => openDigest({ ...digestReq, table: $("digest-table").value }));
  // The same date there, or the one before while that isn't over there yet.
  $("digest-zone").addEventListener("change", () => {
    const tz = $("digest-zone").value, day = digestReq.day;
    openDigest({ ...digestReq, tz, day: day && !dayOver(day, tz) ? dayBy(day, -1) : day });
  });
  // While a year is being typed the box has a date all along: 0002-12-15.
  $("digest-day").addEventListener("change", () => {
    const day = $("digest-day").value;
    if (day && day >= "1970-01-01" && day !== digestReq.day) openDigest({ ...digestReq, day });
  });
  $("digest-back").addEventListener("click", () => { if (history.state && history.state.la) history.back(); });
  $("digest-link").addEventListener("click", () => copyText($("digest-link"), location.origin + location.pathname + digestLink(digestReq), "Copy this link:"));
  $("digest-copy").addEventListener("click", () => {
    if (!digestData || digestData.redacted !== redactOn) return flash($("digest-copy"), "Not copied");
    copyText($("digest-copy"), digestData.text, "Copy the digest:");
  });
  // Escape closes the side panel, or else goes back; in a box to type in it
  // is the box's, and over a dialog the dialog's.
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || e.defaultPrevented || document.querySelector("dialog[open]")) return;
    if (peek) { e.preventDefault(); return closePeek(); }
    const typing = { trace: "trace-id", client: "client-ip", digest: "digest-day" }[view], b = $(view === "dashboard" || view === "map" ? "dash-back" : view + "-back");
    if (b && !b.disabled && !(typing && e.target === $(typing))) b.click();
  });

  // -------------------------------------------------------- kept reports
  // The reports --alert-report-dir keeps: a list of them, and the one picked
  // there or that an alert's message links to. A report is a page of its
  // own, shown in a frame that runs no script and can't reach this one: the
  // form asks for it with the token, as a download does, so no address has
  // the token in it.
  let reportStale = true, reportSeq = 0;
  let reportsData = null, reportsAt = 0, reportSort = { by: "at", desc: true };
  // What the list is sorted by. The names come from the folder, and are
  // text here as anything else is.
  const REPORT_COLS = [
    { by: "at", name: "Made (UTC)", of: (r) => r.at },
    { by: "table", name: "Log", of: (r) => (r.table ? logName(r.table) : "") },
    { by: "rule", name: "Alert rule", of: (r) => r.rule || "" },
    { by: "from", name: "Logs from – to (UTC)", of: (r) => r.from || "" },
    { by: "size", name: "Size", of: (r) => r.size },
  ];
  const reportSpan = (r) => (r.from && r.to ? rangeText(new Date(r.from), new Date(r.to)).replace(/ UTC$/, "") : "");
  const reportText = (r) => [isoMin(new Date(r.at)), r.table, r.table && logName(r.table), r.rule, reportSpan(r), r.name].filter(Boolean).join(" ").toLowerCase();
  async function loadReports() {
    reportStale = false;
    reportsAt = Date.now();
    const seq = ++reportSeq;
    if (!reportsData) $("report-status").textContent = "looking…";
    try {
      const d = await api("/api/reports");
      if (seq !== reportSeq) return;
      const same = JSON.stringify(d) === JSON.stringify(reportsData);
      reportsData = d;
      $("report-error-wrap").classList.add("hidden");
      if (!same || !$("reports-list").firstChild) renderReports();
    } catch (e) {
      if (seq !== reportSeq) return;
      $("report-error").textContent = fullSentence(e.message);
      $("report-error-wrap").classList.remove("hidden");
      $("report-status").textContent = "";
    } finally {
      if (seq === reportSeq) reportStale = true; // asked again on coming back to it
    }
  }
  function renderReports() {
    const d = reportsData, box = $("reports-list");
    if (!d) return;
    const words = $("reports-filter").value.toLowerCase().split(/\s+/).filter(Boolean);
    const col = REPORT_COLS.find((c) => c.by === reportSort.by);
    const rows = d.reports.filter((r) => { const t = reportText(r); return words.every((w) => t.includes(w)); })
      .sort((a, b) => { const x = col.of(a), y = col.of(b); return (x < y ? -1 : x > y ? 1 : 0) * (reportSort.desc ? -1 : 1) || (a.at < b.at ? 1 : -1); });
    $("report-status").textContent = !d.reports.length ? "" : (words.length ? `${fmtInt(rows.length)} of ` : "") + plural(d.reports.length, "report", "reports");
    const keep = d.keep_seconds ? `Each is removed ${fmtSpan(d.keep_seconds)} after it was made.` : can("owner") ? "They are kept until you delete them (--alert-report-keep 30d would remove each after 30 days)." : "They are kept until someone deletes them.";
    const card = el("section", { class: "panel wide" }, el("div", { class: "panel-head" }, el("h3", { text: "Kept reports" })),
      el("div", { class: "panel-hint", text: `The incident report of each alert, when it starts and when it resolves, and of each table in the daily digest, which has no rule. ${d.sealed ? "They are encrypted on disk. " : ""}${keep}` }));
    if (!rows.length) {
      card.append(el("div", { class: "panel-empty", text: d.reports.length ? "No report matches the filter." : "None yet: the next alert makes the first." }));
    } else {
      const head = el("tr", {}, ...REPORT_COLS.map((c) => {
        const on = c.by === reportSort.by;
        return el("th", { class: c.by === "size" ? "n" : "", "aria-sort": on ? (reportSort.desc ? "descending" : "ascending") : "none" },
          el("button", { type: "button", class: "sort", "data-by": c.by, text: c.name + (on ? (reportSort.desc ? " ▼" : " ▲") : ""), title: "Sort by this" }));
      }));
      const body = el("tbody", {}, ...rows.map((r) => {
        // A link, so that Back, a new tab and the keyboard work as for any.
        const a = el("a", { href: "#report=" + r.name, text: isoMin(new Date(r.at)), title: r.name, onclick: (e) => {
          if (!SEALED || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          go("#report=" + r.name);
        } });
        return el("tr", { onclick: (e) => { if (!e.target.closest("a, button") && !String(window.getSelection()).length) a.click(); } },
          el("td", { class: "when" }, a), el("td", { class: "wrap", text: r.table ? logName(r.table) : r.name, title: r.table || "" }), el("td", { class: "wrap" + (r.rule ? "" : " null"), text: r.rule || "–" }),
          el("td", { class: "when", text: reportSpan(r) }), el("td", { class: "n", text: fmtBytes(r.size) }),
          ...(can("owner") ? [el("td", { class: "act" }, el("button", { type: "button", class: "btn ghost small", text: "Delete…", title: "Delete this report from the folder it is kept in",
            "aria-label": `Delete the report of ${[isoMin(new Date(r.at)), r.table, r.rule].filter(Boolean).join(", ")}`, onclick: () => deleteReport(r) }))] : []));
      }));
      if (can("owner")) head.append(el("th", { class: "act", "aria-label": "Delete" }));
      card.append(el("div", { class: "mini-wrap whole" }, el("table", { class: "mini reports" }, el("thead", {}, head), body)));
    }
    if (d.more) card.append(el("div", { class: "panel-hint", text: `${plural(d.more, "older report is", "older reports are")} in the folder too.` }));
    if (d.locked) {
      const one = d.locked === 1;
      card.append(el("div", { class: "panel-hint", text: `${plural(d.locked, "report", "reports")} here can't be opened: ` +
        (d.sealed ? (one ? "it is encrypted with another key, or damaged." : "they are encrypted with another key, or damaged.") :
          `${one ? "it is" : "they are"} encrypted. Start local-athena with the --encrypt-cache ${one ? "it was" : "they were"} made with to see ${one ? "it" : "them"}.`) }));
    }
    const at = document.activeElement && box.contains(document.activeElement) && document.activeElement.dataset.by;
    box.replaceChildren(card);
    if (at) box.querySelector(`[data-by="${at}"]`).focus();
  }
  // deleteReport removes a kept report for good, after a word: r is what is
  // known of it, its name at least.
  async function deleteReport(r) {
    const what = [r.table, r.rule, reportSpan(r) && reportSpan(r) + " UTC"].filter(Boolean).join(", ");
    if (!window.confirm(`Delete this report?\n\n${what ? what + "\n" : ""}${r.name}\n\nIt is removed from the folder for good, and links to it in alert messages stop working.`)) return;
    let failed = "";
    try { await api("/api/reports/" + encodeURIComponent(r.name), undefined, undefined, "DELETE"); } catch (e) { failed = fullSentence(e.message); }
    const list = !reportReq && !reportLinked;
    if (list) await loadReports();
    // One that had gone already is as good as deleted.
    if (failed && !(list && reportsData && !reportsData.reports.some((x) => x.name === r.name))) {
      $("report-error").textContent = failed;
      $("report-error-wrap").classList.remove("hidden");
    } else if (reportReq === r.name) go("#reports");
    else if (list) $("reports-filter").focus();
  }
  $("report-delete").addEventListener("click", () => {
    deleteReport((reportsData && reportsData.reports.find((r) => r.name === reportReq)) || { name: reportReq });
  });
  $("reports-list").addEventListener("click", (e) => {
    const b = e.target.closest("button.sort");
    if (!b) return;
    const by = b.dataset.by;
    reportSort = { by, desc: by === reportSort.by ? !reportSort.desc : by === "at" || by === "from" || by === "size" };
    renderReports();
  });
  $("reports-filter").addEventListener("input", renderReports);
  $("report-all").addEventListener("click", () => go("#reports"));
  function sendReportForm(target, download) {
    const f = $("report-form");
    f.action = "/api/reports/" + encodeURIComponent(reportReq);
    f.target = target;
    f.elements.token.value = TOKEN;
    f.elements.download.value = download ? "1" : "";
    f.submit();
    f.elements.token.value = "";
  }
  const fullSentence = (s) => sentence(s) + (/[.!?]$/.test(s) ? "" : ".");
  // loadReport shows the report picked, or the list when none is.
  async function loadReport() {
    const list = !reportReq && !reportLinked;
    for (const id of ["reports-filter", "reports-list"]) $(id).classList.toggle("hidden", !list);
    for (const id of ["report-link", "report-save", "report-name"]) $(id).classList.toggle("hidden", list);
    $("report-delete").classList.toggle("hidden", list || !can("owner"));
    $("report-all").classList.toggle("hidden", list || !(info && info.reports));
    if (list) {
      $("report-frame").classList.add("hidden");
      $("report-error-wrap").classList.add("hidden");
      return loadReports();
    }
    reportStale = false;
    const seq = ++reportSeq, name = reportReq;
    const show = (info, err) => {
      $("report-name").textContent = info ? info.name : "";
      $("report-status").textContent = info ? "kept " + isoMin(new Date(info.at)) + " UTC" : "";
      $("report-error").textContent = err || "";
      $("report-error-wrap").classList.toggle("hidden", !err);
      $("report-frame").classList.toggle("hidden", !info);
      $("report-link").disabled = $("report-save").disabled = $("report-delete").disabled = !info;
    };
    show(null, "");
    if (!name) return show(null, "That isn't a link to a report: open the one in the message again, all of it.");
    $("report-status").textContent = "opening…";
    try {
      const info = await api("/api/reports/" + encodeURIComponent(name));
      if (seq !== reportSeq) return;
      // A new frame each time, so that Back doesn't go through the reports
      // the last one showed.
      const old = $("report-frame"), frame = old.cloneNode(false);
      old.replaceWith(frame);
      show(info, "");
      sendReportForm("report-frame", false);
    } catch (e) {
      if (seq !== reportSeq) return;
      show(null, fullSentence(e.message));
      reportStale = true; // asked again on coming back to it
    }
  }
  $("report-save").addEventListener("click", () => {
    if (redactOn && !window.confirm("Redact doesn't change a report that was kept: it is saved as it was made. One made redacted says so at its top.\n\nSave it?")) return;
    sendReportForm("_self", true);
  });
  $("report-link").addEventListener("click", async () => {
    const url = location.origin + location.pathname + "#report=" + reportReq;
    try {
      await navigator.clipboard.writeText(url);
      flash($("report-link"), "Link copied");
    } catch {
      window.prompt("Copy this link:", url);
    }
  });

  // ----------------------------------------------------------- text size
  // The ids match html[data-text-size] in style.css, which scales every font
  // size (and the widths sized around text) by --ts; pct is for the menu.
  const TEXT_SIZES = [
    { id: "small", label: "Small", pct: 90 },
    { id: "default", label: "Default", pct: 100 },
    { id: "large", label: "Large", pct: 115 },
    { id: "larger", label: "Larger", pct: 130 },
    { id: "largest", label: "Largest", pct: 150 },
  ];
  const tsBtn = $("text-size-btn"), tsMenu = $("text-size-menu");
  let textSize = "default";
  tsMenu.append(el("div", { class: "menu-title", "aria-hidden": "true", text: "Text size" }));
  for (const t of TEXT_SIZES) {
    tsMenu.append(el("button", {
      type: "button", role: "menuitemradio", "aria-checked": "false", tabindex: "-1", "data-size": t.id,
      onclick: () => { setTextSize(t.id); closeTextMenu(true); },
    }, el("span", { text: t.label }), el("span", { class: "pct", text: t.pct + "%" })));
  }
  const tsItems = () => [...tsMenu.querySelectorAll('[role="menuitemradio"]')];
  const closeTextMenu = menuOn(tsBtn, tsMenu, { first: (items) => items.find((b) => b.getAttribute("aria-checked") === "true") });

  // setTextSize applies a size by id. Only ids from TEXT_SIZES reach the
  // page, whatever is stored; anything else means the default.
  function setTextSize(id, save = true) {
    const t = TEXT_SIZES.find((x) => x.id === id) || TEXT_SIZES[1];
    textSize = t.id;
    if (t.id === "default") delete document.documentElement.dataset.textSize;
    else document.documentElement.dataset.textSize = t.id;
    for (const b of tsItems()) b.setAttribute("aria-checked", String(b.dataset.size === t.id));
    tsBtn.title = `Text size: ${t.label} (Ctrl+Alt+= larger, Ctrl+Alt+− smaller, Ctrl+Alt+0 default; ⌘ on a Mac)`;
    if (!save) return;
    store.set("textSize", t.id);
    // Charts lay out their labels in script, so they are drawn again.
    if (view === "dashboard" && dashData) renderCharts();
    else if (view === "sql") renderResultChart();
  }
  function stepTextSize(d) {
    const i = TEXT_SIZES.findIndex((x) => x.id === textSize) + d;
    if (i >= 0 && i < TEXT_SIZES.length) setTextSize(TEXT_SIZES[i].id);
  }
  // Ctrl/⌘+Alt with =, − or 0. Keys are matched by position (e.code), and
  // AltGr is left alone: on many layouts it types characters such as } or \.
  document.addEventListener("keydown", (e) => {
    if (!(e.ctrlKey || e.metaKey) || !e.altKey || e.shiftKey || e.getModifierState("AltGraph")) return;
    switch (e.code) {
      case "Equal": case "NumpadAdd": stepTextSize(1); break;
      case "Minus": case "NumpadSubtract": stepTextSize(-1); break;
      case "Digit0": case "Numpad0": setTextSize("default"); break;
      default: return;
    }
    e.preventDefault();
  });
  setTextSize(store.get("textSize", "default"), false);

  // --------------------------------------------------------------- views
  let view = startLink ? startLink.view : here() && readLink(location.hash) ? readLink(location.hash).view : store.get("view", "dashboard");
  if (view === "report" && reportOver) view = "dashboard";
  if (startLink) store.set("view", view); // for after signing in, which loads the page again
  // keep: the side panel is as the browser's history says, not closed here.
  function setView(v, keep) {
    if (!["dashboard", "map", "trace", "client", "digest", "sql", "report"].includes(v) || v === "map" && noMap || v === "report" && !reportReq && !reportLinked && !(info && info.reports)) v = "dashboard";
    if ((v === "dashboard" || v === "digest") && noDashboard) v = noTrace ? "sql" : "trace";
    if (v === "trace" && noTrace) v = "sql";
    if (v !== view && !keep) dropPeek();
    if (view === "map" && v !== "map" && mapCtrl) mapCtrl.abort();
    // A country isn't among what the dashboard of an application's log is filtered by.
    if (v === "dashboard" && dash.filter.country && mapData && mapData.kind === "cloudwatch" && (dash.table || mapData.table) === mapData.table) {
      const { country: _, ...filter } = dash.filter;
      dash = { ...dash, filter };
      store.set("dash", dash);
      dashStale = true;
    }
    view = v;
    store.set("view", v);
    writeLink();
    document.querySelectorAll(".view-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === v);
      if (b.dataset.view === v) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    });
    document.querySelectorAll("[data-bar]").forEach((b) => b.classList.toggle("hidden", b.dataset.bar !== (v === "map" ? "dashboard" : v)));
    document.querySelectorAll("[data-only]").forEach((b) => b.classList.toggle("hidden", b.dataset.only !== v));
    showNav();
    renderTitle();
    $("view-dashboard").classList.toggle("hidden", v !== "dashboard" && v !== "map");
    $("view-dashboard").classList.toggle("on-map", v === "map");
    $("view-sql").classList.toggle("hidden", v !== "sql");
    $("view-trace").classList.toggle("hidden", v !== "trace");
    $("view-client").classList.toggle("hidden", v !== "client");
    $("view-digest").classList.toggle("hidden", v !== "digest");
    $("view-report").classList.toggle("hidden", v !== "report");
    if (v === "trace") { if (traceStale) loadTrace(); else renderTraceControls(); }
    if (v === "client") { if (clientStale) loadClient(); else renderClientControls(); }
    if (v === "digest") { if (digestStale) loadDigest(); else renderDigestControls(); }
    if (v === "report") {
      $("report-tab").classList.remove("hidden");
      if (reportStale) loadReport();
    }
    if (v === "map") loadMap();
    if (v === "dashboard" && dashStale) loadDashboard();
    else if (v === "dashboard" && dashData) { renderDashControls(); renderCharts(); }
    if (v === "sql") { refresh(); ed.focus(); }
  }
  document.querySelectorAll(".view-btn").forEach((b) => b.addEventListener("click", () => { drawer(false); dropPeek(); setView(b.dataset.view); }));

  // ------------------------------------------------------------- search
  // Ctrl/⌘+K: any log, panel, address, saved query or action, by typing some
  // of its name. It looks through what the page has already; what is typed
  // isn't sent or kept, until an address or an ID in it is opened.
  const findDlg = $("find-dlg"), findBox = $("find-q"), findList = $("find-list");
  const MAC = /Mac|iPhone|iPad/.test(navigator.platform || "");
  $("find-key").textContent = MAC ? "⌘K" : "Ctrl K";
  let found = [], foundAt = 0, findFrom = [];
  // The boards of logs that aren't on show, by their kind, and the panels
  // every web log's dashboard has, for those that are.
  const TABLE_BOARD = { alb_connection_logs: "alb-conn", alb_health_check_logs: "alb-health", nlb_logs: "nlb", vpc_flow_logs: "vpc", tgw_flow_logs: "tgw", waf_logs: "waf", network_firewall_logs: "netfw",
    resolver_query_logs: "resolver", cloudtrail_logs: "cloudtrail", guardduty_findings: "guardduty", securityhub_findings: "securityhub", cloudwatch_logs: "cloudwatch" };
  const EVERY_WEB_LOG = new Set(["changes", "errors", "paths", "slow_paths", "new_paths", "suspects", "offenders", "got_in", "attacks", "logins", "together", "walks", "bulk", "steady", "url_secrets", "clients", "ua_kinds", "user_agents"]);
  // Other words for the charts.
  const CHART_WORDS = { "chart-requests": "traffic volume count", "chart-errors": "errors 5xx 4xx failures", "chart-latency": "latency speed slow seconds p50 p95 p99", "chart-latheat": "latency heatmap slow speed",
    "chart-heat": "heatmap errors targets", "chart-phases": "latency speed processing" };
  const usable = (b) => !!b && !b.disabled && !b.classList.contains("hidden");
  // findItems is all there is to go to now: { group, label, note: what it is
  // or where, keys: other words for it, also: what it says of itself, icon,
  // run }.
  function findItems() {
    const out = [], add = (group, label, run, more = {}) => out.push({ group, label, run, note: "", keys: "", icon: "", ...more });
    const click = (id) => () => $(id).click(), bare = (go) => () => { dropPeek(); go(); }, dashed = view === "dashboard" && !!dashData;
    const table = dashed ? dashData.table : "";
    if (dashed) {
      for (const sec of dashSecs()) if (!sec.classList.contains("hidden") && sec.getAttribute("aria-label")) add("This page", sec.getAttribute("aria-label"), bare(() => goSec(sec)), { note: "Section", icon: "down" });
      for (const fig of document.querySelectorAll("#view-dashboard figure.chart")) {
        const sec = fig.closest(".sec"), cap = fig.querySelector("figcaption");
        if (!fig.id || !sec || fig.closest(".hidden") || !cap) continue;
        const said = (ns) => ns.map((n) => n.textContent).join("").trim().replace(/\s+/g, " "), b = cap.querySelector("b");
        const more = said([...cap.childNodes].filter((n) => n !== b && (!n.classList || !n.classList.contains("legend") && !n.classList.contains("peak"))));
        if (b && said([b])) add("This page", said([b]) + (more ? " · " + more : ""), bare(() => landOn(fig, true)), { note: "Chart", keys: CHART_WORDS[fig.id] || "", icon: "chart" });
      }
      for (const [id, card] of shownCards) {
        const title = card.querySelector("h3").textContent, sec = card.closest(".sec"), hint = card.querySelector(".panel-hint");
        add("This page", title, bare(() => goPanel(id)), { note: card.classList.contains("none") ? "Nothing found" : sec.dataset.sec === "top" ? "Panel" : sec.getAttribute("aria-label"), keys: id.replaceAll("_", " "), also: hint ? hint.textContent : "", icon: "panel" });
        for (const b of card.querySelectorAll('.panel-tools > .btn:not([aria-label="Open in SQL"])')) add("Actions", b.textContent, () => b.click(), { note: title, keys: b.title, icon: "more" });
      }
    }
    if (view === "map" && mapData) {
      for (const l of mapData.layers) if (!l.missing) add("This page", l.name, bare(() => showLayer(l.id)), { note: "Shade the map by", keys: "map layer " + l.unit, icon: "map" });
      for (const x of mapRows()) add("This page", x.name, bare(() => { if (!x.picked) pickCountry(x.code); }), { note: `${fmtInt(x.n)} ${mapOn().unit}`, keys: "country " + x.code, icon: "map", later: true });
    }
    const bar = { dashboard: "dash", map: "dash", trace: "trace", client: "client" }[view];
    for (const b of document.querySelectorAll(".view-btn")) if (usable(b)) add("Views", b.textContent.trim(), () => b.click(), { keys: b.title, icon: b.querySelector("use").getAttribute("href").slice(3) });
    for (const t of logTables()) add("Logs", logName(t.table), () => openLogs(t), { note: `${fmtCompact(t.rows)} rows`, keys: `${t.table} ${t.title}`, icon: t.dashboard ? "dash" : "table" });
    for (const t of logTables()) {
      if (!t.dashboard || t.table === table) continue;
      const kind = TABLE_BOARD[t.table];
      for (const p of kind ? BOARD_PANELS[kind] || [] : PANELS) {
        if (typeof p.title !== "string" || !kind && !EVERY_WEB_LOG.has(p.id)) continue;
        add("Panels of other logs", p.title, bare(() => goPanel(p.id, t.table)), { note: logName(t.table), keys: `${t.table} ${p.id.replaceAll("_", " ")}`, also: typeof p.hint === "string" ? p.hint : "", icon: "panel", later: true });
      }
    }
    if (can("sql")) {
      for (const t of schema) add("Tables in SQL", t.name, () => { setView("sql"); previewTable(t.name); }, { note: "First rows", keys: logName(t.name), icon: "sql", later: true });
      for (const q of (info && info.samples) || []) add("Queries", q.name, () => { setView("sql"); openSql(q.sql, q.name); }, { note: "Example", keys: q.description || "", icon: "code", later: true });
    }
    for (const q of saved.enabled ? saved.queries : []) add("Queries", q.name, () => { setView("sql"); openSaved(q.name); }, { note: "Saved", keys: q.description || "", icon: "code" });
    if (!noDashboard) for (const b of document.querySelectorAll("#dash-presets button")) add("Actions", b.textContent, () => { if (view !== "map") setView("dashboard"); b.click(); }, { note: "Time range", keys: "time range newest logs", icon: "clock", later: true });
    const act = (label, id, more) => { if (usable($(id))) add("Actions", label, click(id), more); };
    if (peek) {
      act("Copy a link to the one in the side panel", "peek-link", { icon: "link", keys: "share" });
      act("Open the side panel as a page", "peek-full", { icon: "full", keys: "full expand" });
    }
    if (bar) act("Copy a link to this page", bar + "-link", { icon: "link", keys: "share" });
    if (bar && view !== "map" && usable($(bar + "-report"))) {
      const menu = $(bar === "dash" ? "report-menu" : bar + "-report-menu"), what = bar === "dash" ? "dashboard" : "trace";
      for (const [do_, label] of [["html", `Save this ${what} as an HTML report`], ["md", `Save this ${what} as a Markdown report`], ["copy", `Copy this ${what} as Markdown`]]) {
        add("Actions", label, () => menu.querySelector(`[data-act="${do_}"]`).click(), { icon: "save", keys: "incident report download export share", later: do_ !== "html" });
      }
    }
    act(redactOn ? "Stop redacting what you share" : "Redact what you share", "redact-btn", { icon: "hide", keys: "redact anonymize hide addresses privacy" });
    if (dashed) {
      act("Events on the charts", "dash-events", { icon: "flag", keys: "marks deploys notes" });
      act("Test an alert", "dash-backtest", { icon: "bell", keys: "rule backtest" });
      act("Load test", "dash-replay", { icon: "gauge", keys: "k6 vegeta replay" });
    }
    act("Look for new log files", "reload", { icon: "reload", keys: "reload logs refresh import" });
    act("What to hide", "hide-btn", { icon: "hide", keys: "hide patterns patient data paths names" });
    act("How much to keep", "keep-btn", { icon: "clock", keys: "keep size age delete old" });
    if (canOpened()) add("Actions", "Who opened a record", () => openOpened(), { icon: "open", keys: "record patient document page path audit viewed looked at access watch watched records alert" });
    if (canAllow()) add("Actions", "Compare the allowlist with AWS", () => openKnown(), { icon: "more", keys: "known good ip set country rule drift missing partner", later: true });
    act("Team", "team-btn", { icon: "team", keys: "people links rights access log" });
    if (can("sql")) add("Actions", "New query", () => { setView("sql"); newTab(); }, { icon: "sql", keys: "sql tab" });
    const theme = store.get("theme", "auto");
    for (const [id, label] of [["light", "Light colors"], ["dark", "Dark colors"], ["auto", "Colors as your system"]]) if (id !== theme) add("Actions", label, () => showTheme(id), { icon: id, keys: "theme mode colours", later: true });
    if (textSize !== TEXT_SIZES[TEXT_SIZES.length - 1].id) add("Actions", "Larger text", () => stepTextSize(1), { icon: "", keys: "text size font zoom bigger", later: true });
    if (textSize !== TEXT_SIZES[0].id) add("Actions", "Smaller text", () => stepTextSize(-1), { icon: "", keys: "text size font zoom", later: true });
    return out;
  }
  // typedItems is what the text itself can be: an address, a request's ID, a
  // day.
  const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/, V6 = /^(?=.*::|(?:[^:]+:){7}[^:]+$)[0-9a-f:]{2,39}$/i, ID = /^(?=[^\s]*\d)[A-Za-z0-9=_+/;:.-]{16,1024}$/;
  function typedItems(text) {
    const t = text.trim(), out = [], add = (label, note, icon, run) => out.push({ group: "Go to", label, note, icon, run });
    const ip = t.replace(/^\[(.*)\]$/, "$1");
    if (V4.test(ip) || V6.test(ip)) add(ip, "Everything the logs say about this address", "client", () => openClient(ip));
    else if (logUsers() && /^user[: ]\s*\S|^[^\s@/]+@[^\s@/]+$/i.test(t)) add(t.replace(/^user[: ]\s*/i, ""), "Everything the logs say about this user", "client", () => openClient("user:" + t.replace(/^user[: ]\s*/i, "")));
    else if (/^\d{4}-\d\d-\d\d$/.test(t) && !noDashboard && cleanDigest({ day: t }).day && dayOver(t, digestReq.tz)) add(t, "The digest of that day", "digest", () => openDigest({ day: t, tz: digestReq.tz }));
    else if (canOpened() && /^(\/[^/]|https?:\/\/[^/]+\/.)/i.test(t)) add(t, "Who opened this record, and when", "open", () => openOpened(t));
    else if (!noTrace && ID.test(t) && !t.startsWith("/") && cleanTrace({ id: t })) add(t, "Trace the request with this ID", "trace", () => openTrace({ id: t }));
    return out;
  }
  // fits is how well an item goes with the words typed, the less the
  // better; null for not at all. Every word has to be in it, and for a panel
  // of another log one in the panel's own name.
  function fits(item, words) {
    const label = item.label.toLowerCase(), keys = `${item.note} ${item.keys}`.toLowerCase(), also = (item.also || "").toLowerCase();
    const starts = (text, w) => { for (let i = text.indexOf(w); i >= 0; i = text.indexOf(w, i + 1)) if (!i || !/[a-z0-9]/.test(text[i - 1])) return true; return false; };
    const rank = (w) => (label.startsWith(w) ? 0 : starts(label, w) ? 1 : starts(keys, w) ? 2 : label.includes(w) ? 2.5 : w.length > 2 && keys.includes(w) ? 3 : w.length > 2 && starts(also, w) ? 4 : -1);
    let sum = 0, own = item.group !== "Panels of other logs";
    for (const w of words) {
      let n = rank(w);
      // One for many, and the other way round: countries, country.
      if (n < 0 && w.length > 4) n = rank(w.replace(/(?:ies|es|[yes])$/, ""));
      if (n < 0) return null;
      if (n < 2 || n === 2.5) own = true;
      sum += n;
    }
    if (!own) return null;
    return sum / words.length + (label === words.join(" ") ? -1 : 0) + (item.later ? 0.4 : 0);
  }
  function renderFound() {
    const text = findBox.value, words = text.toLowerCase().split(/\s+/).filter(Boolean), groups = new Map();
    const put = (item, rank) => { const g = groups.get(item.group) || { items: [], best: 9 }; groups.set(item.group, g); g.items.push({ item, rank }); g.best = Math.min(g.best, rank); };
    for (const x of typedItems(text)) put(x, -9);
    for (const x of findFrom) {
      if (!words.length) { if (!x.later && !(x.group === "This page" && x.note !== "Section") && !(x.group === "Actions" && x.icon === "more")) put(x, 0); continue; }
      const rank = fits(x, words);
      if (rank != null) put(x, rank);
    }
    found = [];
    const show = [...groups].sort((a, b) => a[1].best - b[1].best).map(([name, g], k) => {
      const head = el("div", { class: "find-group", id: "find-g" + k, role: "presentation", text: name });
      const items = g.items.sort((a, b) => a.rank - b.rank).slice(0, words.length ? 7 : 40).map(({ item }) => {
        const i = found.push(item) - 1;
        const o = el("div", { class: "find-item", role: "option", id: "find-" + i, "aria-selected": "false" }, item.icon ? icon(item.icon) : el("span", { class: "i", "aria-hidden": "true" }), el("span", { class: "find-label", text: item.label }), el("span", { class: "find-note", text: item.note }));
        o.addEventListener("click", () => openFound(i));
        o.addEventListener("pointermove", () => { if (foundAt !== i) markFound(i, true); });
        return o;
      });
      return el("div", { role: "group", "aria-labelledby": head.id }, head, ...items);
    });
    findList.replaceChildren(...show);
    if (!found.length) findList.append(el("div", { class: "find-none", text: "Nothing goes by that name. An IP address or a request's ID can be looked up here too" + (canOpened() ? ", and the path of a record, for who opened it." : ".") }));
    $("find-say").textContent = words.length ? plural(found.length, "result", "results") : "";
    findBox.removeAttribute("aria-activedescendant");
    foundAt = 0;
    findList.scrollTop = 0;
    if (found.length) markFound(0);
  }
  function markFound(i, still) {
    const old = $("find-" + foundAt), now = $("find-" + i);
    if (old) old.setAttribute("aria-selected", "false");
    foundAt = i;
    now.setAttribute("aria-selected", "true");
    findBox.setAttribute("aria-activedescendant", now.id);
    if (still) return;
    if (!i) findList.scrollTop = 0; else now.scrollIntoView({ block: "nearest" });
  }
  function openFound(i) {
    const item = found[i];
    if (!item) return;
    findDlg.close();
    drawer(false);
    item.run();
  }
  function openFind() {
    if (findDlg.open || document.querySelector("dialog[open]")) return;
    findFrom = findItems();
    findBox.value = "";
    findDlg.showModal();
    renderFound();
    findBox.focus();
  }
  // What was typed goes as it closes.
  findDlg.addEventListener("close", () => { findBox.value = ""; found = []; findFrom = []; findList.replaceChildren(); $("find-say").textContent = ""; });
  findDlg.addEventListener("pointerdown", (e) => { if (e.target === findDlg) findDlg.close(); });
  $("find-btn").addEventListener("click", openFind);
  findBox.addEventListener("input", renderFound);
  findDlg.addEventListener("keydown", (e) => {
    const n = found.length;
    if (e.isComposing || !n) return;
    switch (e.key) {
      case "ArrowDown": markFound((foundAt + 1) % n); break;
      case "ArrowUp": markFound((foundAt + n - 1) % n); break;
      case "PageDown": markFound(Math.min(n - 1, foundAt + 8)); break;
      case "PageUp": markFound(Math.max(0, foundAt - 8)); break;
      case "Enter": openFound(foundAt); break;
      default: return;
    }
    e.preventDefault();
  });
  // ⌘K on a Mac, where Ctrl+K in a box cuts to the end of the line.
  document.addEventListener("keydown", (e) => {
    if (e.key.toLowerCase() !== "k" || !(MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey) || e.altKey || e.shiftKey) return;
    e.preventDefault();
    if (findDlg.open) findDlg.close(); else openFind();
  });

  // ----------------------------------------------------------------- go
  (async () => {
    try {
      await Promise.all([loadInfo(), loadSchema()]);
      dataGen = info.stats.generation;
      schedulePoll();
    } catch (e) {
      $("error").textContent = "Could not reach local-athena: " + e.message;
      $("error").dataset.startup = "1"; // cleared once it answers
      $("error").classList.remove("hidden");
    }
    if (!tabs.length) {
      tabs = [];
      const first = info && info.samples[0];
      tabs.push({ title: first ? first.name : "Query 1", sql: first ? first.sql : "", fromSample: !!first, sampleSql: first ? first.sql.trim() : "" });
      active = 0;
    }
    if (active >= tabs.length) active = 0;
    setEditor(tabs[active].sql);
    renderTabs();
    renderHistory();
    saveTabs();
    setView(view);
    syncPeek(true);
    loadSaved();
  })();
})();
