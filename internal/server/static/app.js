"use strict";
(() => {
  const TOKEN = document.querySelector('meta[name="local-athena-token"]').content;
  const $ = (id) => document.getElementById(id);
  const el = (tag, attrs = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    for (const k of kids) n.append(k);
    return n;
  };
  const fmtInt = (n) => (typeof n === "number" ? n.toLocaleString() : String(n));
  const store = {
    get(k, d) { try { return JSON.parse(localStorage.getItem("local-athena." + k)) ?? d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem("local-athena." + k, JSON.stringify(v)); } catch {} },
  };

  async function api(path, body, signal) {
    const opts = { headers: { "X-Local-Athena-Token": TOKEN }, signal };
    if (body !== undefined) {
      opts.method = "POST";
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    let data;
    try { data = await res.json(); } catch { data = { error: res.statusText } }
    if (!res.ok) { const e = new Error(data.error || res.statusText); e.kind = data.kind; throw e; }
    return data;
  }

  // ---------------------------------------------------------------- info
  let info = null;
  async function loadInfo() {
    info = await api("/api/info");
    $("source").textContent = info.source;
    $("source").title = info.source + (info.db_path ? "\ncache: " + info.db_path : "\nno cache (in memory)") + "\nDuckDB " + info.duckdb_version;
    const s = info.stats;
    const stats = $("stats");
    stats.replaceChildren();
    const add = (label, value, cls) => stats.append(el("span", { class: cls || "" }, el("b", { text: value }), " " + label));
    add("rows", fmtInt(s.rows));
    add("files", fmtInt(s.files));
    if (s.min_time) add("", s.min_time.slice(0, 16) + " → " + s.max_time.slice(0, 16));
    if (s.unparsed_rows) add("unparsed lines", fmtInt(s.unparsed_rows), "warn");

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
  }

  // -------------------------------------------------------------- schema
  let schema = [];
  async function loadSchema() {
    schema = await api("/api/schema");
    renderSchema();
  }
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
        onclick: (e) => { e.preventDefault(); openSql(`SELECT *\nFROM ${t.name}\nLIMIT 100;`, t.name, true); } });
      d.append(el("summary", {}, el("span", { text: t.name }), el("span", { class: "kind", text: t.kind }), preview));
      for (const c of cols) {
        d.append(el("div", { class: "col", title: (c.doc ? c.doc + "\n" : "") + "Click to insert",
          onclick: () => insertText(c.name) }, el("span", { text: c.name }), el("span", { class: "t", text: c.type })));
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
    Object.assign(tabs[active], { fromSample: true, sampleSql: sql.trim(), sql });
    renderTabs();
    saveTabs();
    if (run) runQuery();
    else ed.focus();
  }

  // -------------------------------------------------------------- editor
  const ed = $("sql");
  const hl = $("highlight");
  const gutter = $("gutter");
  const KW = new Set(("select from where group by order having limit offset as and or not in is null like ilike between case when then else end " +
    "join left right inner outer full cross on using with distinct all union intersect except insert into values update set delete create " +
    "table view or replace drop if exists true false asc desc nulls first last filter over partition window rows range cast try_cast interval " +
    "describe show summarize pivot unpivot qualify materialized temp temporary macro copy to explain analyze date timestamp").split(" "));
  const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);
  const TOK = /(--[^\n]*|\/\*[\s\S]*?(?:\*\/|$))|('(?:[^']|'')*'?)|("(?:[^"]|"")*"?)|(\b\d+(?:\.\d+)?(?:e[+-]?\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)(?=(\s*\())?/gi;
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

  async function runQuery() {
    if (running) return;
    const sql = querySql();
    if (!sql) return;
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
      const r = await api("/api/query", { sql, limit: +$("limit").value, query_id: id }, ctrl.signal);
      result = { ok: true, sql, data: r };
    } catch (e) {
      const cancelled = e.kind === "cancelled" || e.name === "AbortError";
      result = { ok: false, sql, error: cancelled ? "Query cancelled." : e.message, cancelled,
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
    $("run").disabled = b;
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
  const NUMERIC = /^(TINYINT|SMALLINT|INTEGER|BIGINT|HUGEINT|UTINYINT|USMALLINT|UINTEGER|UBIGINT|UHUGEINT|FLOAT|DOUBLE|DECIMAL.*|REAL)$/i;
  let shown = null; // { data, order }
  const PAGE = 400;

  function showResult(res) {
    const grid = $("grid");
    grid.replaceChildren();
    $("error").classList.add("hidden");
    $("copy").disabled = $("download").disabled = true;
    shown = null;
    if (!res) { $("status").textContent = "Pick a sample on the left or write a query, then press Run."; return; }
    if (!res.ok) {
      $("status").textContent = res.cancelled ? "" : "Query failed.";
      $("error").textContent = res.error;
      $("error").classList.remove("hidden");
      return;
    }
    const d = res.data;
    const status = $("status");
    status.replaceChildren();
    if (!d.columns.length) { status.append("Done in ", el("b", { text: fmtMs(d.elapsed_ms) }), "."); return; }
    status.append(el("b", { text: fmtInt(d.rows.length) }), d.rows.length === 1 ? " row" : " rows",
      d.truncated ? ` (first ${fmtInt(d.limit)}; Download CSV gets them all)` : "", " · ", el("b", { text: fmtMs(d.elapsed_ms) }));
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
        else { td.textContent = t; if (shown.numeric[i]) td.className = "n"; if (t.length > 40) td.title = t.length > 2000 ? t.slice(0, 2000) + "…" : t; }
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
  }

  $("copy").addEventListener("click", async () => {
    if (!shown) return;
    const d = shown.res.data;
    const clean = (v) => { const t = cellText(v); return t === null ? "" : t.replace(/[\t\n\r]/g, " "); };
    const lines = [d.columns.join("\t"), ...shown.order.map((k) => d.rows[k].map(clean).join("\t"))];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      flash($("copy"), "Copied");
    } catch { flash($("copy"), "Copy failed"); }
  });
  function flash(btn, text) {
    const old = btn.textContent;
    btn.textContent = text;
    setTimeout(() => (btn.textContent = old), 1200);
  }

  $("download").addEventListener("click", () => {
    if (!shown) return;
    const f = $("export-form");
    f.elements.token.value = TOKEN;
    f.elements.sql.value = shown.res.sql;
    const name = (tabs[active].title || "results").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-|-$/g, "") || "results";
    f.elements.filename.value = name + ".csv";
    f.submit();
  });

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
      const when = new Date(q.at).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
      const meta = q.ok ? `${when} · ${fmtInt(q.rows)} rows · ${fmtMs(q.ms)}` : `${when} · ${q.error}`;
      box.append(el("button", { class: "item" + (q.ok ? "" : " failed"), title: q.sql, onclick: () => openSql(q.sql, "History") },
        el("div", { class: "sql", text: q.sql.replace(/\s+/g, " ") }), el("div", { class: "meta", text: meta })));
    }
  }
  $("clear-history").addEventListener("click", () => { store.set("history", []); renderHistory(); });

  // ------------------------------------------------------------- sidebar
  document.querySelectorAll(".side-tab").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".side-tab").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".side-pane").forEach((p) => p.classList.toggle("hidden", p.id !== "pane-" + b.dataset.pane));
  }));

  $("reload").addEventListener("click", async () => {
    const b = $("reload");
    b.disabled = true;
    b.textContent = "Reloading…";
    try {
      const s = await api("/api/reload", {});
      await Promise.all([loadInfo(), loadSchema()]);
      flash(b, s.files_loaded_now ? `+${fmtInt(s.files_loaded_now)} files` : "No new files");
    } catch (e) {
      alert("Reload failed:\n" + e.message);
    } finally {
      b.disabled = false;
      if (b.textContent === "Reloading…") b.textContent = "Reload logs";
    }
  });

  // ----------------------------------------------------------------- go
  (async () => {
    try {
      await Promise.all([loadInfo(), loadSchema()]);
    } catch (e) {
      $("error").textContent = "Could not reach local-athena: " + e.message;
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
    ed.focus();
  })();
})();
