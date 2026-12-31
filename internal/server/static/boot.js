"use strict";
// What the page has to know before it is first drawn, so that it doesn't
// change under the reader's eyes: light or dark, the text size, and whether
// the menu on the left is folded. app.js sets them; none says anything of
// the logs, so they are kept as they are even with an encrypted cache.
(() => {
  const root = document.documentElement;
  const kept = (k) => { try { return JSON.parse(localStorage.getItem("local-athena." + k)); } catch { return null; } };
  const theme = kept("theme"), size = kept("textSize"), sql = kept("view") === "sql";
  if (theme === "light" || theme === "dark") root.dataset.theme = theme;
  if (["small", "large", "larger", "largest"].includes(size)) root.dataset.textSize = size;
  if ((kept(sql ? "navSql" : "nav") || (sql ? "rail" : "open")) === "rail") root.dataset.nav = "rail";
})();
