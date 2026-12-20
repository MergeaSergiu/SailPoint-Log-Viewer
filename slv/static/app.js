"use strict";
/* SailPoint Log Viewer front end. Everything talks only to the local app (127.0.0.1). */

const TOKEN = document.querySelector('meta[name="slv-token"]').content;
const $ = (id) => document.getElementById(id);
const state = {
  view: localStorage.getItem("slv.view") || "file", stickBottom: true,
  q: "", offset: 0, limit: 100, last: null, range: null, zoomStack: [],
  followTimer: null, sources: null, expanded: new Set(), tab: "events",
};

// ------------------------------------------------------------------ helpers
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function fmtNum(n) { return n == null ? "" : Number(n).toLocaleString(); }
function pad(n, w = 2) { return String(n).padStart(w, "0"); }
// Times are local wall-clock values stored as if UTC; always format with UTC getters.
function fmtTs(ts, withMs) {
  if (ts == null) return "";
  const d = new Date(ts * 1000);
  let s = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
  if (withMs) s += "." + pad(d.getUTCMilliseconds(), 3);
  return s;
}
function nowWall() { return Date.now() / 1000 - new Date().getTimezoneOffset() * 60; }
function parseWall(v) { // "YYYY-MM-DDTHH:MM(:SS)" -> wall epoch
  if (!v) return null;
  const m = v.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?/);
  if (!m) return null;
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)) / 1000;
}
function toLocalInput(ts) { return ts == null ? "" : fmtTs(ts).replace(" ", "T"); }
function fmtSize(b) {
  if (b == null) return "";
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (b >= 1024 && i < 3) { b /= 1024; i++; }
  return b.toFixed(i ? 1 : 0) + " " + u[i];
}
function quoteVal(v) {
  v = String(v);
  return /^[\w.\-:@\/]+$/.test(v) ? v : '"' + v.replace(/"/g, '\\"') + '"';
}

async function api(path, body, raw) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-SLV-Token": TOKEN },
    body: body instanceof Blob || body instanceof ArrayBuffer ? body : JSON.stringify(body || {}),
  });
  if (raw && res.ok) return res;
  let data;
  try { data = await res.json(); } catch (e) { throw new Error("HTTP " + res.status); }
  if (!res.ok || data.error) throw new Error(data.error || "HTTP " + res.status);
  return data;
}
function showError(msg) {
  const el = $("error");
  if (!msg) { el.classList.add("hidden"); return; }
  el.textContent = msg; el.classList.remove("hidden");
}
function openModal(title, html) {
  $("modalTitle").textContent = title;
  $("modalBody").innerHTML = html;
  $("modal").classList.remove("hidden");
  return $("modalBody");
}
function closeModal() { $("modal").classList.add("hidden"); }

// ------------------------------------------------------------- time range
function currentRange() {
  if (state.range) return state.range;               // zoomed via histogram
  const v = $("timeRange").value;
  if (v === "all") return { earliest: null, latest: null };
  if (v === "custom") return { earliest: parseWall($("fromTime").value), latest: parseWall($("toTime").value) };
  const secs = +v;
  let end = nowWall();
  if ($("anchorLatest").checked && state.sources && state.sources.max_ts) end = state.sources.max_ts + 1;
  return { earliest: end - secs, latest: null };
}

// ------------------------------------------------------------------ search
async function runSearch(opts = {}) {
  const q = $("q").value.trim();
  if (!opts.keepPage) { state.offset = 0; state.expanded.clear(); }
  state.q = q;
  const r = currentRange();
  $("status").textContent = "Searching…";
  showError(null);
  document.body.classList.add("searching");
  try {
    const res = await api("/api/search", {
      q, earliest: r.earliest, latest: r.latest, offset: state.offset, limit: state.limit,
      fields: !opts.keepPage,
    });
    if (opts.keepPage && state.last && !res.fields) res.fields = state.last.fields;
    state.last = res;
    if (!opts.keepPage) pushHistory(q);
    render(res, r);
  } catch (e) {
    $("status").textContent = "";
    showError(e.message);
  } finally {
    document.body.classList.remove("searching");
  }
}

function render(res, r) {
  let txt = `<b>${fmtNum(res.matched)}</b> events matched`;
  if (res.type === "table") txt += ` → <b>${fmtNum(res.total)}</b> result rows`;
  else if (res.total !== res.matched) txt += ` → <b>${fmtNum(res.total)}</b> after commands`;
  if (r.earliest || r.latest) txt += ` <span>(${esc(fmtTs(r.earliest) || "start")} → ${esc(fmtTs(r.latest) || "now")})</span>`;
  txt += ` · ${res.elapsed}s`;
  if (res.truncated) txt += ` · <span style="color:var(--warn)">commands ran on the newest 300,000 events only</span>`;
  $("status").innerHTML = txt;
  renderHistogram(res.histogram);
  renderFields(res.fields);
  if (res.type === "table") {
    renderTable(res);
    $("eventsView").innerHTML = `<div class="empty">This search returns a table. See the Statistics tab.</div>`;
    setTab(res.chart === "timechart" || (res.chart && state.tab === "chart") ? "chart" : "stats");
    renderChart(res);
    $("pager").innerHTML = "";
  } else {
    renderEvents(res);
    $("statsView").innerHTML = `<div class="empty">Add a command such as <code>| stats count by level</code> to get a table.</div>`;
    $("chartView").innerHTML = `<div class="empty">Use <code>| timechart count by level</code>, <code>| top field</code> or <code>| stats count by field</code> to draw a chart.</div>`;
    setTab("events");
    renderPager(res);
  }
  if (!res.matched && (r.earliest || r.latest) && state.sources && state.sources.total_events) {
    $("eventsView").innerHTML = `<div class="empty">No events in this time range. The newest event in the index is from
      <b>${esc(fmtTs(state.sources.max_ts))}</b>.<br><br><button id="allTimeBtn">Search all time</button></div>`;
    $("allTimeBtn").onclick = () => { $("timeRange").value = "all"; state.range = null; runSearch(); };
  }
}

function setTab(tab) {
  state.tab = tab;
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  $("eventsView").classList.toggle("hidden", tab !== "events");
  $("statsView").classList.toggle("hidden", tab !== "stats");
  $("chartView").classList.toggle("hidden", tab !== "chart");
}

// ------------------------------------------------------------------ events
function searchTerms(q) {
  const base = q.split("|")[0];
  const terms = [];
  const rx = /"([^"]+)"|(\S+)/g; let m;
  while ((m = rx.exec(base))) {
    const t = m[1] || m[2];
    if (!t || /^(AND|OR|NOT)$/.test(t) || /[=<>]/.test(t) || t === "*" || t.startsWith("(") && t.length === 1) continue;
    const clean = t.replace(/^\(+|\)+$/g, "").replace(/\*/g, "");
    if (clean.length >= 2) terms.push(clean);
  }
  return terms;
}
function highlight(text, terms) {
  if (!terms.length) return esc(text);
  const rx = new RegExp(terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "gi");
  let out = "", last = 0, m;
  while ((m = rx.exec(text))) {
    if (!m[0].length) { rx.lastIndex++; continue; }
    out += esc(text.slice(last, m.index)) + "<mark>" + esc(m[0]) + "</mark>";
    last = m.index + m[0].length;
  }
  return out + esc(text.slice(last));
}

function renderEvents(res) {
  if (state.view === "file") return renderFileView(res);
  const view = $("eventsView");
  if (!res.events || !res.events.length) {
    view.innerHTML = `<div class="empty">${state.sources && state.sources.total_events ? "No matching events." :
      "No logs indexed yet. Add a folder (for example your mapped drive) in Log sources."}</div>`;
    return;
  }
  const terms = searchTerms(state.q);
  const rows = res.events.map((ev, i) => {
    const lines = ev.raw.split("\n");
    const open = state.expanded.has(ev.id);
    const shown = open ? ev.raw : lines.slice(0, 8).join("\n");
    const more = !open && lines.length > 8 ? `<div class="more" data-act="expand" data-i="${i}">Show all ${lines.length} lines</div>` : "";
    const f = ev.fields;
    const meta = ["level", "logger", "thread", "sourcetype", "source"].filter((k) => f[k])
      .map((k) => `<span><span class="k">${k}=</span><span class="v" data-f="${esc(k)}" data-v="${esc(f[k])}">${esc(k === "source" ? f[k].split(/[\\/]/).pop() : f[k])}</span></span>`).join("");
    return `<tr data-i="${i}">
      <td class="exp" data-act="toggle" data-i="${i}">${open ? "▾" : "▸"}</td>
      <td class="t">${esc(ev.time)}</td>
      <td>${ev.level ? `<span class="lvl lvl-${esc(ev.level)}">${esc(ev.level)}</span>` : ""}<pre class="raw">${highlight(shown, terms)}</pre>${more}
        <div class="meta">${meta}</div>${open ? detailHtml(ev) : ""}</td></tr>`;
  });
  view.innerHTML = `<table class="events"><tbody>${rows.join("")}</tbody></table>`;
}

function detailHtml(ev) {
  const keys = Object.keys(ev.fields).filter((k) => k !== "message").sort((a, b) => a.localeCompare(b));
  const rows = keys.map((k) => {
    const v = ev.fields[k];
    return `<tr><td class="k">${esc(k)}</td><td class="v">${esc(v)}</td>
      <td class="a"><button class="mini" data-act="add" data-f="${esc(k)}" data-v="${esc(v)}" title="Filter to this value">+</button>
      <button class="mini" data-act="exclude" data-f="${esc(k)}" data-v="${esc(v)}" title="Exclude this value">−</button></td></tr>`;
  }).join("");
  return `<div class="detail"><table>${rows}</table>
    <div class="actions"><button class="link" data-act="context" data-ts="${ev.ts}" data-src="${esc(ev.fields.source || "")}">Show events around this one (±1 min, same file)</button>
    <button class="link" data-act="copy" data-id="${ev.id}">Copy raw event</button></div></div>`;
}

$("eventsView").addEventListener("click", (e) => {
  const t = e.target.closest("[data-act], .v[data-f]");
  if (!t) return;
  const res = state.last;
  if (t.classList.contains("v") && t.dataset.f) { addFilter(t.dataset.f, t.dataset.v, e.shiftKey || e.altKey); return; }
  const act = t.dataset.act;
  if (act === "toggle" || act === "expand") {
    const ev = res.events[+t.dataset.i];
    if (state.expanded.has(ev.id)) state.expanded.delete(ev.id); else state.expanded.add(ev.id);
    renderEvents(res);
  } else if (act === "add") addFilter(t.dataset.f, t.dataset.v, false);
  else if (act === "exclude") addFilter(t.dataset.f, t.dataset.v, true);
  else if (act === "context") {
    const ts = +t.dataset.ts;
    $("q").value = `source=${quoteVal(t.dataset.src)}`;
    state.range = { earliest: ts - 60, latest: ts + 60 };
    $("zoomOutBtn").classList.remove("hidden");
    runSearch();
  } else if (act === "copy") {
    const ev = res.events.find((x) => String(x.id) === t.dataset.id);
    if (ev && navigator.clipboard) navigator.clipboard.writeText(ev.raw);
    t.textContent = "Copied";
  }
});

function addFilter(field, value, exclude) {
  const base = $("q").value.trim();
  const parts = base.split("|");
  const term = `${field}${exclude ? "!=" : "="}${quoteVal(value)}`;
  parts[0] = (parts[0].trim() ? parts[0].trim() + " " : "") + term;
  $("q").value = parts.length > 1 ? parts[0] + " | " + parts.slice(1).map((s) => s.trim()).join(" | ") : parts[0];
  closeModal();
  runSearch();
}

function renderPager(res) {
  const total = res.total || 0;
  const from = total ? state.offset + 1 : 0;
  const to = Math.min(state.offset + state.limit, total);
  $("pager").innerHTML = `${fmtNum(from)}–${fmtNum(to)} of ${fmtNum(total)}
    <button class="mini" id="prevPg" ${state.offset ? "" : "disabled"}>‹ Prev</button>
    <button class="mini" id="nextPg" ${to < total ? "" : "disabled"}>Next ›</button>
    <select id="pgSize">${(state.view === "file" ? [500, 1000, 2000] : [50, 100, 200, 500]).map((n) => `<option ${n === state.limit ? "selected" : ""}>${n}</option>`).join("")}</select> per page`;
  $("prevPg").onclick = () => { state.offset = Math.max(0, state.offset - state.limit); runSearch({ keepPage: true }); };
  if (state.view === "file") { $("prevPg").textContent = "Newer ›"; $("nextPg").textContent = "‹ Older"; }
  $("nextPg").onclick = () => { state.offset += state.limit; runSearch({ keepPage: true }); };
  $("pgSize").onchange = (e) => { state.limit = +e.target.value; state.offset = 0; runSearch({ keepPage: true }); };
}

// Plain text, like opening the log file: oldest at the top, newest at the bottom.
function renderFileView(res) {
  const view = $("eventsView");
  if (!res.events || !res.events.length) {
    view.innerHTML = `<div class="empty">${state.sources && state.sources.total_events ? "No matching lines." :
      "No logs yet. Click Open file… or Open folder… on the left."}</div>`;
    return;
  }
  const terms = searchTerms(state.q);
  const evs = res.events.slice().reverse();
  const multi = new Set(evs.map((e) => e.source)).size > 1;
  const more = state.offset + res.events.length < res.total;
  const body = evs.map((ev) => {
    const tag = multi ? `<span class="ftag" title="${esc(ev.source)}">${esc(ev.source.split(/[\\/:]/).pop())}</span> ` : "";
    return `<div class="fl lv-${esc(ev.level || "NONE")}"><span class="ft">${esc(ev.time)}</span>` +
      `<span class="fb">${ev.level ? `<span class="lvl lvl-${esc(ev.level)}">${esc(ev.level)}</span>` : ""}</span>` +
      `<span class="fx">${tag}${highlight(ev.raw, terms)}</span></div>`;
  }).join("");
  view.innerHTML = (more ? `<div class="earlier"><button class="mini" id="earlierBtn">Show earlier lines</button></div>` : "") +
    `<div class="filetext">${body}</div>`;
  if (more) $("earlierBtn").onclick = () => { state.offset += state.limit; state.stickBottom = false; runSearch({ keepPage: true }); };
  if (state.stickBottom) view.scrollTop = view.scrollHeight;
  else view.scrollTop = 0;
  state.stickBottom = true;
}
function setView(v) {
  state.view = v; localStorage.setItem("slv.view", v);
  state.limit = v === "file" ? 1000 : 100;
  document.querySelectorAll(".vbtn").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
  if (state.last) runSearch();
}
document.querySelectorAll(".vbtn").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));

// --------------------------------------------------------------- histogram
let histMeta = null;
function renderHistogram(h) {
  const svg = $("histogram");
  const W = svg.clientWidth || 800, H = 90, top = 4, bottom = 16;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  if (!h || !h.buckets || !h.buckets.length) { svg.innerHTML = ""; $("histLabel").textContent = ""; histMeta = null; return; }
  const n = Math.max(h.count, 1);
  const bw = W / n;
  const max = Math.max(...h.buckets.map((b) => b[1]), 1);
  const scale = (v) => (v / max) * (H - top - bottom);
  let out = "";
  const byIdx = {};
  for (const [i, total, err, warn] of h.buckets) {
    byIdx[i] = [total, err, warn];
    const x = i * bw + (bw > 3 ? 0.5 : 0), w = Math.max(bw - (bw > 3 ? 1 : 0), 1);
    const other = total - err - warn;
    let y = H - bottom;
    for (const [v, cls] of [[other, "b-o"], [warn, "b-w"], [err, "b-e"]]) {
      if (v <= 0) continue;
      const hh = Math.max(scale(v), 1); y -= hh;
      out += `<rect class="${cls}" x="${x}" y="${y}" width="${w}" height="${hh}"></rect>`;
    }
  }
  // axis labels
  const labels = Math.min(6, n);
  for (let k = 0; k < labels; k++) {
    const i = Math.round((k * (n - 1)) / Math.max(labels - 1, 1));
    const ts = h.start + i * h.span;
    const x = Math.min(Math.max(i * bw, 2), W - 110);
    out += `<text class="axis" x="${x}" y="${H - 3}">${esc(fmtTs(ts).slice(h.span >= 86400 ? 0 : 5, h.span >= 86400 ? 10 : 16))}</text>`;
  }
  out += `<rect id="brush" class="brush hidden" x="0" y="0" width="0" height="${H - bottom}"></rect>`;
  svg.innerHTML = out;
  histMeta = { h, bw, W, byIdx };
  $("histLabel").textContent = `Each bar = ${h.span_label}. Click a bar or drag across bars to zoom in.`;
}

(function histInteraction() {
  const svg = $("histogram"), tip = $("histTip");
  let dragStart = null;
  const idxAt = (e) => {
    const rect = svg.getBoundingClientRect();
    const x = ((e.clientX - rect.left) / rect.width) * (histMeta ? histMeta.W : 1);
    return Math.max(0, Math.floor(x / histMeta.bw));
  };
  svg.addEventListener("mousemove", (e) => {
    if (!histMeta) return;
    const i = idxAt(e), h = histMeta.h;
    const b = histMeta.byIdx[i] || [0, 0, 0];
    tip.innerHTML = `${esc(fmtTs(h.start + i * h.span))} – ${esc(fmtTs(h.start + (i + 1) * h.span).slice(11))}<br>
      <b>${fmtNum(b[0])}</b> events · ${fmtNum(b[1])} errors · ${fmtNum(b[2])} warnings`;
    const wrap = svg.parentElement.getBoundingClientRect();
    tip.style.left = Math.min(e.clientX - wrap.left + 10, wrap.width - 230) + "px";
    tip.style.top = (e.clientY - wrap.top - 40) + "px";
    tip.classList.remove("hidden");
    if (dragStart != null) {
      const a = Math.min(dragStart, i), z = Math.max(dragStart, i);
      const br = $("brush");
      br.classList.remove("hidden");
      br.setAttribute("x", a * histMeta.bw); br.setAttribute("width", (z - a + 1) * histMeta.bw);
    }
  });
  svg.addEventListener("mouseleave", () => { tip.classList.add("hidden"); });
  svg.addEventListener("mousedown", (e) => { if (histMeta) { dragStart = idxAt(e); e.preventDefault(); } });
  window.addEventListener("mouseup", (e) => {
    if (dragStart == null || !histMeta) return;
    const i = idxAt(e), h = histMeta.h;
    const a = Math.min(dragStart, i), z = Math.max(dragStart, i);
    dragStart = null;
    state.zoomStack.push(state.range);
    state.range = { earliest: h.start + a * h.span, latest: h.start + (z + 1) * h.span };
    $("zoomOutBtn").classList.remove("hidden");
    runSearch();
  });
})();
$("zoomOutBtn").onclick = () => {
  state.range = state.zoomStack.length ? state.zoomStack.pop() : null;
  if (!state.range) { state.zoomStack = []; $("zoomOutBtn").classList.add("hidden"); }
  runSearch();
};

// ------------------------------------------------------------------ fields
function renderFields(fs) {
  const list = $("fieldList");
  if (!fs) { list.innerHTML = ""; $("fieldsNote").textContent = ""; return; }
  state.fieldSummary = fs;
  $("fieldsNote").textContent = fs.sample ? `From the ${fmtNum(fs.sample)} newest matching events. Click a field.` : "";
  const filt = $("fieldFilter").value.trim().toLowerCase();
  list.innerHTML = fs.fields.filter((f) => !filt || f.name.toLowerCase().includes(filt)).map((f) =>
    `<div class="field" data-name="${esc(f.name)}" title="${f.coverage}% of events">
      <span class="ftype">${f.numeric ? "#" : "a"}</span><span class="fname">${esc(f.name)}</span>
      <span class="fcount">${f.distinct_capped ? "2000+" : fmtNum(f.distinct)}</span></div>`).join("");
}
$("fieldFilter").addEventListener("input", () => renderFields(state.fieldSummary));
$("fieldList").addEventListener("click", (e) => {
  const el = e.target.closest(".field");
  if (!el) return;
  const f = state.fieldSummary.fields.find((x) => x.name === el.dataset.name);
  const max = Math.max(...f.top.map((t) => t[1]), 1);
  const rows = f.top.map(([v, c]) => `<tr><td class="val" data-v="${esc(v)}" title="Click: filter · Shift+click: exclude">${esc(v)}</td>
      <td style="width:35%"><div class="bar" style="width:${(c / max) * 100}%"></div></td>
      <td style="text-align:right">${fmtNum(c)}</td><td style="text-align:right;color:var(--muted)">${((c / state.fieldSummary.sample) * 100).toFixed(1)}%</td></tr>`).join("");
  const body = openModal(f.name, `
    <div class="note">${fmtNum(f.count)} of ${fmtNum(state.fieldSummary.sample)} sampled events have this field ·
      ${f.distinct_capped ? "2000+" : fmtNum(f.distinct)} distinct values</div>
    <div class="btnrow">
      <button data-cmd="top">Top values</button><button data-cmd="rare">Rare values</button>
      <button data-cmd="timechart">Values over time</button><button data-cmd="stats">Count by ${esc(f.name)}</button>
      ${f.numeric ? `<button data-cmd="num">Avg / min / max</button>` : ""}
      <button data-cmd="exists">Events with this field</button>
    </div>
    <table class="topvals">${rows}</table>`);
  body.onclick = (ev) => {
    const val = ev.target.closest(".val");
    if (val) { addFilter(f.name, val.dataset.v, ev.shiftKey); return; }
    const b = ev.target.closest("[data-cmd]");
    if (!b) return;
    const base = $("q").value.split("|")[0].trim();
    const name = f.name;
    const cmd = {
      top: `top limit=20 ${name}`, rare: `rare ${name}`, timechart: `timechart count by ${name}`,
      stats: `stats count by ${name} | sort -count`, num: `stats count avg(${name}) min(${name}) max(${name})`,
    }[b.dataset.cmd];
    $("q").value = b.dataset.cmd === "exists" ? `${base} ${name}=*`.trim() : `${base || "*"} | ${cmd}`;
    closeModal();
    if (b.dataset.cmd === "timechart") state.tab = "chart";
    runSearch();
  };
});

// ------------------------------------------------------------------- table
function renderTable(res) {
  const view = $("statsView");
  if (!res.rows.length) { view.innerHTML = `<div class="empty">No results.</div>`; return; }
  const numCols = res.columns.map((c, i) => res.rows.slice(0, 50).every((r) => r[i] == null || r[i] === "" || !isNaN(+r[i])));
  const head = res.columns.map((c, i) => `<th data-i="${i}">${esc(c)}</th>`).join("");
  const body = res.rows.slice(0, 5000).map((r) => "<tr>" + r.map((v, i) => {
    const clickable = !numCols[i] && res.columns[i] !== "_time" && !res.columns[i].includes("(");
    return `<td class="${numCols[i] ? "num" : ""} ${clickable ? "clickable" : ""}" data-c="${i}" title="${esc(v)}">${esc(typeof v === "number" ? fmtNum(v) : v)}</td>`;
  }).join("") + "</tr>").join("");
  view.innerHTML = `<table class="stats"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>` +
    (res.rows.length > 5000 ? `<div class="note">Showing 5,000 of ${fmtNum(res.rows.length)} rows. Export CSV for all.</div>` : "");
  view.querySelector("thead").onclick = (e) => {
    const th = e.target.closest("th"); if (!th) return;
    const i = +th.dataset.i; const desc = state.sortCol === i ? !state.sortDesc : true;
    state.sortCol = i; state.sortDesc = desc;
    res.rows.sort((a, b) => {
      const x = a[i], y = b[i]; const nx = +x, ny = +y;
      const cmp = !isNaN(nx) && !isNaN(ny) && x !== "" && y !== "" ? nx - ny : String(x).localeCompare(String(y));
      return desc ? -cmp : cmp;
    });
    renderTable(res);
  };
  view.querySelector("tbody").onclick = (e) => {
    const td = e.target.closest("td.clickable"); if (!td) return;
    const col = res.columns[+td.dataset.c];
    // drill down: go back to events filtered on this value
    $("q").value = $("q").value.split("|")[0].trim();
    addFilter(col, td.getAttribute("title"), e.shiftKey);
  };
}

// ------------------------------------------------------------------- chart
function niceStep(raw) {
  if (raw <= 1) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  const f = raw / p;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
}
const PALETTE = ["#3fa9f5", "#e5534b", "#e3a33a", "#5cc05c", "#b07de0", "#3fc8c0", "#e07db3", "#c8c84a", "#8a96a0", "#f08a5d", "#6c8cff"];
function renderChart(res) {
  const view = $("chartView");
  if (!res.chart || !res.rows.length) {
    view.innerHTML = `<div class="empty">No chart for this result. Try <code>| timechart count by level</code> or <code>| top exception</code>.</div>`;
    return;
  }
  const W = Math.max(view.clientWidth || 900, 500);
  if (res.chart === "timechart") {
    const series = res.columns.slice(1);
    const H = 320, L = 50, R = 10, T = 10, B = 40;
    const n = res.rows.length;
    const max = Math.max(1, ...res.rows.flatMap((r) => r.slice(1).map((v) => +v || 0)));
    const x = (i) => L + (n === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (n - 1));
    const y = (v) => T + (H - T - B) * (1 - v / max);
    let svg = "";
    const stepV = niceStep(max / 4);
    for (let v = 0; v <= max; v += stepV) {
      svg += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"></line><text class="axis" x="4" y="${y(v) + 4}">${esc(fmtNum(Math.round(v)))}</text>`;
    }
    series.forEach((s, si) => {
      const pts = res.rows.map((r, i) => `${x(i).toFixed(1)},${y(+r[si + 1] || 0).toFixed(1)}`).join(" ");
      svg += `<polyline fill="none" stroke="${PALETTE[si % PALETTE.length]}" stroke-width="2" points="${pts}"></polyline>`;
    });
    const step = Math.max(1, Math.ceil(n / 7));
    for (let i = 0; i < n; i += step) svg += `<text class="axis" x="${Math.min(x(i), W - 100)}" y="${H - 22}">${esc(String(res.rows[i][0]).slice(5, 16))}</text>`;
    const legend = series.map((s, si) => `<span style="margin-right:14px"><i style="display:inline-block;width:10px;height:10px;background:${PALETTE[si % PALETTE.length]};margin-right:4px"></i>${esc(s)}</span>`).join("");
    view.innerHTML = `<div class="chart"><svg viewBox="0 0 ${W} ${H}" height="${H}">${svg}</svg><div style="font-size:12px">${legend}</div></div>`;
    return;
  }
  // bar chart: first column = label, first numeric column = value
  const valIdx = res.columns.findIndex((c, i) => i > 0 && res.rows.every((r) => r[i] == null || !isNaN(+r[i])));
  if (valIdx < 0) { view.innerHTML = `<div class="empty">No numeric column to chart.</div>`; return; }
  const rows = res.rows.slice().sort((a, b) => (+b[valIdx] || 0) - (+a[valIdx] || 0)).slice(0, 30);
  const max = Math.max(1, ...rows.map((r) => +r[valIdx] || 0));
  const rowH = 24, labelW = Math.min(320, W * 0.35), H = rows.length * rowH + 10;
  let svg = "";
  rows.forEach((r, i) => {
    const w = ((+r[valIdx] || 0) / max) * (W - labelW - 90);
    const lbl = String(r[0]); const short = lbl.length > 45 ? "…" + lbl.slice(-44) : lbl;
    svg += `<text class="lbl" x="${labelW - 6}" y="${i * rowH + 17}" text-anchor="end">${esc(short)}</text>
      <rect x="${labelW}" y="${i * rowH + 5}" width="${Math.max(w, 1)}" height="${rowH - 8}" fill="${PALETTE[0]}" rx="2"></rect>
      <text class="axis" x="${labelW + w + 6}" y="${i * rowH + 17}">${esc(fmtNum(r[valIdx]))}</text>`;
  });
  view.innerHTML = `<div class="chart"><div class="note">${esc(res.columns[valIdx])} by ${esc(res.columns[0])}${res.rows.length > 30 ? " (top 30)" : ""}</div>
    <svg viewBox="0 0 ${W} ${H}" height="${H}">${svg}</svg></div>`;
}

document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
  setTab(b.dataset.tab);
  if (b.dataset.tab === "chart" && state.last && state.last.type === "table") renderChart(state.last);
}));

// ----------------------------------------------------------------- sources
async function loadSources() {
  try {
    const s = await api("/api/sources");
    state.sources = s;
    const parents = s.sources.filter((x) => !x.parent);
    const children = s.sources.filter((x) => x.parent);
    const html = [];
    for (const p of parents) {
      html.push(srcRow(p, false));
      for (const c of children.filter((x) => x.parent === p.id)) html.push(srcRow(c, true));
    }
    $("sourceList").innerHTML = html.join("") || `<div class="note">No sources yet.</div>`;
    const files = s.sources.filter((x) => x.kind !== "dir").length;
    $("sourceSummary").textContent = `${fmtNum(files)} files · ${fmtNum(s.total_events)} events`;
  } catch (e) { showError(e.message); }
}
function srcRow(s, child) {
  const name = s.kind === "dir" ? "📁 " + s.path : s.kind === "docker" ? "🐳 " + s.path.slice(9)
    : s.kind === "dockerlogs" ? "console (docker logs)" : s.path.split(/[\\/]/).pop();
  return `<div class="src ${child ? "child" : ""}" title="${esc(s.path)}${s.sourcetype ? "\nsourcetype=" + esc(s.sourcetype) : ""}${s.error ? "\n" + esc(s.error) : ""}">
    <span class="name" data-src="${esc(s.path)}" data-kind="${esc(s.kind)}">${esc(name)}</span>
    ${s.error ? `<span class="err" title="${esc(s.error)}">⚠</span>` : ""}
    <span class="cnt">${s.kind === "dir" ? "" : fmtNum(s.events)}</span>
    <button class="mini x" data-rm="${s.id}" title="Remove from index (does not touch the file)">✕</button></div>`;
}
$("sourceList").addEventListener("click", async (e) => {
  const rm = e.target.closest("[data-rm]");
  if (rm) {
    await api("/api/sources/remove", { id: +rm.dataset.rm });
    await loadSources(); runSearch(); return;
  }
  const n = e.target.closest(".name");
  if (n && n.dataset.kind !== "dir" && n.dataset.kind !== "docker") {
    $("q").value = `source=${quoteVal(n.dataset.src)}`;
    $("timeRange").value = "all"; state.range = null;
    if (state.view !== "file") setView("file"); else runSearch();
  }
});

async function addPath(path) {
  if (!path) return;
  setBusy(true, "Indexing " + path + " … (large folders on a network drive can take a while)");
  try {
    const r = await api("/api/sources/add", { path });
    localStorage.setItem("slv.lastPath", path);
    await loadSources();
    $("status").textContent = `Indexed ${fmtNum(r.added_files)} new file(s).`;
    runSearch();
  } catch (e) { showError(e.message); $("status").textContent = ""; }
  finally { setBusy(false); }
}
function setBusy(on, msg) {
  document.querySelector(".sidebar").classList.toggle("busy", on);
  if (msg) $("status").textContent = msg;
}
$("addPathBtn").onclick = () => addPath($("pathInput").value.trim());
async function pickAndAdd(kind) {
  setBusy(true, kind === "folder" ? "Choose a folder in the window that opened…" : "Choose log files in the window that opened…");
  showError(null);
  try {
    const last = localStorage.getItem("slv.lastPath") || "";
    const r = await api("/api/pick", { kind, initial: last && !last.startsWith("docker:") ? last : "" });
    if (!r.paths.length) { $("status").textContent = "Nothing chosen."; return; }
    $("pathInput").value = r.paths.length === 1 ? r.paths[0] : "";
    localStorage.setItem("slv.lastPath", r.paths[0]);
    await loadSources();
    $("status").textContent = `Added ${r.paths.length === 1 ? r.paths[0] : r.paths.length + " files"}.`;
    runSearch();
  } catch (e) { showError(e.message); $("status").textContent = ""; }
  finally { setBusy(false); }
}
$("openFileBtn").onclick = () => pickAndAdd("files");
$("openFolderBtn").onclick = () => pickAndAdd("folder");
$("pathInput").addEventListener("keydown", (e) => { if (e.key === "Enter") addPath($("pathInput").value.trim()); });

let refreshing = false;
async function refresh(silent) {
  if (refreshing) return;
  refreshing = true;
  try {
    const r = await api("/api/refresh");
    await loadSources();
    if (r.new_events || r.new_files || !silent) {
      if (!silent || state.offset === 0) runSearch({ keepPage: silent && state.offset > 0 });
    }
    if (r.errors && r.errors.length) showError(r.errors.join("\n"));
  } catch (e) { if (!silent) showError(e.message); }
  finally { refreshing = false; }
}
$("refreshBtn").onclick = () => refresh(false);
function setFollow() {
  clearTimeout(state.followTimer);
  state.followTimer = null;
  if (!$("followChk").checked) return;
  // the next check is planned only after the previous one finished
  const tick = async () => {
    await refresh(true);
    if ($("followChk").checked) state.followTimer = setTimeout(tick, +$("followInterval").value * 1000);
  };
  state.followTimer = setTimeout(tick, +$("followInterval").value * 1000);
}
$("followChk").onchange = setFollow;
$("followInterval").onchange = setFollow;

$("clearBtn").onclick = async () => {
  const body = openModal("Clear the index?", `<p>This removes all indexed events from this app's own index.
    Your log files are not touched.</p><div class="btnrow"><button id="confirmClear" class="primary">Clear index</button>
    <button id="cancelClear">Cancel</button></div>`);
  body.querySelector("#cancelClear").onclick = closeModal;
  body.querySelector("#confirmClear").onclick = async () => {
    closeModal(); await api("/api/sources/clear"); await loadSources(); runSearch();
  };
};

// Folder browser (read-only listing)
async function browse(path) {
  try {
    const r = await api("/api/browse", { path });
    const items = [];
    if (r.path) items.push(`<div class="browse-item" data-p="${esc(r.parent || "")}" data-d="1">⬆ ..</div>`);
    for (const e of r.entries) {
      items.push(`<div class="browse-item" data-p="${esc(e.path)}" data-d="${e.dir ? 1 : 0}">
        ${e.dir ? "📁" : "📄"} ${esc(e.name)}${e.dir ? "" : `<span class="sz">${fmtSize(e.size)}</span>`}</div>`);
    }
    let dockerHtml = "";
    {
      const d = await api("/api/docker").catch((e) => ({ containers: [], error: e.message }));
      dockerHtml = `<div class="panel-title" style="margin-top:12px">Running Docker containers</div>` + (d.containers.length
        ? `<div class="browse-list">${d.containers.map((c) => `<div class="browse-item" data-docker="${esc(c.name)}">🐳 ${esc(c.name)}
            <span class="sz">${esc(c.image)} · ${esc(c.status)}</span></div>`).join("")}</div>
           <div class="note">Click a container to index its console output (Tomcat + IdentityIQ) and the log files in its Tomcat logs folder. Read-only.</div>`
        : `<div class="note">${esc(d.error || "No running containers found.")}</div>`);
    }
    const body = openModal("Choose a log folder", `
      <div class="add-row"><input id="browsePath" value="${esc(r.path)}" placeholder="Type a path, e.g. Z:\\ or \\\\server\\share">
        <button id="browseGo" class="small">Go</button></div>
      <div class="browse-list">${items.join("") || '<div class="note" style="padding:8px">No sub-folders or log files here.</div>'}</div>
      <div class="btnrow" style="margin-top:10px">${r.path ? `<button id="browseAdd" class="primary">Index this folder</button>` : ""}
        <span class="note">Only log-like files are shown (.log, .txt, .out, .json, .csv, .gz). Files are opened read-only.</span></div>
      ${dockerHtml}`);
    body.querySelector("#browseGo").onclick = () => browse(body.querySelector("#browsePath").value);
    body.querySelector("#browsePath").onkeydown = (e) => { if (e.key === "Enter") browse(e.target.value); };
    if (r.path) body.querySelector("#browseAdd").onclick = () => { closeModal(); $("pathInput").value = r.path; addPath(r.path); };
    body.onclick = (e) => {
      const it = e.target.closest(".browse-item"); if (!it) return;
      if (it.dataset.docker) { closeModal(); $("pathInput").value = "docker:" + it.dataset.docker; addPath("docker:" + it.dataset.docker); return; }
      if (it.dataset.d === "1") browse(it.dataset.p);
      else { closeModal(); $("pathInput").value = it.dataset.p; addPath(it.dataset.p); }
    };
  } catch (e) { showError(e.message); }
}
$("browseBtn").onclick = () => browse($("pathInput").value.trim() || localStorage.getItem("slv.lastPath") || "");

// Upload / drag & drop
async function uploadFiles(files) {
  for (const f of files) {
    setBusy(true, `Uploading and indexing ${f.name}…`);
    try {
      const res = await fetch("/api/upload?name=" + encodeURIComponent(f.name), {
        method: "POST", headers: { "X-SLV-Token": TOKEN }, body: f,
      });
      const d = await res.json();
      if (d.error) throw new Error(d.error);
    } catch (e) { showError(f.name + ": " + e.message); }
  }
  setBusy(false);
  await loadSources(); runSearch();
}
$("fileInput").onchange = (e) => uploadFiles([...e.target.files]);
let dragDepth = 0;
window.addEventListener("dragenter", (e) => { if (e.dataTransfer.types.includes("Files")) { dragDepth++; $("dropHint").classList.remove("hidden"); } });
window.addEventListener("dragleave", () => { if (--dragDepth <= 0) { dragDepth = 0; $("dropHint").classList.add("hidden"); } });
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", (e) => {
  e.preventDefault(); dragDepth = 0; $("dropHint").classList.add("hidden");
  if (e.dataTransfer.files.length) uploadFiles([...e.dataTransfer.files]);
});

// ------------------------------------------------------- saved searches
async function loadSaved() {
  const list = await api("/api/saved");
  $("savedSelect").innerHTML = `<option value="">Saved searches…</option>` +
    list.map((s) => `<option value="${esc(s.query)}">${esc(s.name)}</option>`).join("") +
    (list.length ? `<option value="__manage">Manage saved searches…</option>` : "");
  state.saved = list;
}
$("savedSelect").onchange = (e) => {
  const v = e.target.value; e.target.value = "";
  if (!v) return;
  if (v === "__manage") {
    const body = openModal("Saved searches", state.saved.map((s) =>
      `<div class="add-row"><code style="flex:1">${esc(s.name)}</code><button class="mini" data-del="${esc(s.name)}">Delete</button></div>`).join(""));
    body.onclick = async (ev) => {
      const b = ev.target.closest("[data-del]"); if (!b) return;
      await api("/api/saved/delete", { name: b.dataset.del }); b.parentElement.remove(); loadSaved();
    };
    return;
  }
  $("q").value = v; runSearch();
};
$("saveBtn").onclick = () => {
  const q = $("q").value.trim();
  if (!q) return;
  const body = openModal("Save search", `<div class="add-row"><input id="saveName" placeholder="Name, e.g. Aggregation errors" style="flex:1">
    <button id="saveOk" class="primary">Save</button></div><code>${esc(q)}</code>`);
  const go = async () => {
    const name = body.querySelector("#saveName").value.trim(); if (!name) return;
    await api("/api/saved/put", { name, query: q }); closeModal(); loadSaved();
  };
  body.querySelector("#saveOk").onclick = go;
  body.querySelector("#saveName").onkeydown = (e) => { if (e.key === "Enter") go(); };
  body.querySelector("#saveName").focus();
};

// ----------------------------------------------------------------- export
$("exportBtn").onclick = async () => {
  const r = currentRange();
  try {
    const res = await api("/api/export", { q: $("q").value.trim(), earliest: r.earliest, latest: r.latest }, true);
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = "sailpoint-logs-results.csv"; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  } catch (e) { showError(e.message); }
};

// ------------------------------------------------------------------- help
const EXAMPLES = [
  ["level=ERROR", "All errors"],
  ['level=ERROR component=connector | stats count by application, exception', "Connector errors per application"],
  ["exception=* | top limit=20 exception", "Most common exceptions"],
  ["root_cause=* | stats count by root_cause | sort -count", "Root causes of stack traces"],
  ["level=ERROR OR level=WARN | timechart span=15m count by level", "Errors and warnings over time"],
  ['"login failed" | stats count by user | sort -count', "Failed logins per user"],
  ['Aggregator | rex "Aggregated (?<accounts>\\d+) accounts" | stats sum(accounts) by application', "Extract your own field with rex"],
  ["sailpoint.task* | table _time level logger message", "Task log lines as a table"],
  ['status=FAILED | stats count by type, action', "Failed ISC audit events (JSON exports)"],
];
$("helpBtn").onclick = () => {
  const body = openModal("Search help", `<div class="help">
  <p><b>Search</b> (before the first <code>|</code>)</p>
  <table>
    <tr><td><code>timeout</code></td><td>events containing the word (case-insensitive, matches inside words)</td></tr>
    <tr><td><code>"read timed out"</code></td><td>exact phrase</td></tr>
    <tr><td><code>conn*tion</code></td><td><code>*</code> is a wildcard</td></tr>
    <tr><td><code>level=ERROR</code></td><td>field equals value (case-insensitive, <code>*</code> allowed: <code>logger=sailpoint.api*</code>)</td></tr>
    <tr><td><code>level!=DEBUG</code></td><td>field exists and is not the value</td></tr>
    <tr><td><code>duration&gt;5000</code></td><td>numeric compare: <code>&gt; &lt; &gt;= &lt;=</code></td></tr>
    <tr><td><code>a OR b</code>, <code>NOT x</code>, <code>( … )</code></td><td>boolean logic; words next to each other mean AND</td></tr>
    <tr><td><code>exception=*</code></td><td>events that have the field</td></tr>
  </table>
  <p><b>Built-in fields</b>: <code>level thread logger message source sourcetype _raw</code>, plus <code>component class line exception root_cause</code>
     and every <code>key=value</code> pair found in the message. JSON/CSV exports become fields automatically (nested keys use dots, e.g. <code>actor.name</code>).</p>
  <p><b>Commands</b> (after <code>|</code>)</p>
  <table>
    <tr><td><code>stats count, dc(f), avg(f), sum(f), min(f), max(f), values(f), latest(f) by f1, f2</code></td><td>aggregate</td></tr>
    <tr><td><code>top [limit=N] f [by g]</code>, <code>rare f</code></td><td>most / least common values</td></tr>
    <tr><td><code>timechart [span=5m] count [by f]</code></td><td>counts over time (chart)</td></tr>
    <tr><td><code>table f1 f2</code>, <code>fields f1 f2</code></td><td>show only these columns</td></tr>
    <tr><td><code>sort -count</code>, <code>head 20</code>, <code>tail 20</code>, <code>reverse</code>, <code>dedup f</code></td><td>order and limit</td></tr>
    <tr><td><code>rex [field=message] "(?&lt;name&gt;regex)"</code></td><td>extract new fields with a regular expression</td></tr>
    <tr><td><code>search …</code> / <code>where f&gt;10</code></td><td>filter again (also on fields made by rex)</td></tr>
  </table>
  <p><b>Examples</b> (click to run)</p>
  ${EXAMPLES.map(([q, d]) => `<div class="add-row"><code class="ex" data-q="${esc(q)}" style="cursor:pointer">${esc(q)}</code><span class="note">${esc(d)}</span></div>`).join("")}
  <p class="note">Tips: Enter runs the search (Shift+Enter for a new line). Click any field value to filter on it, Shift+click to exclude it.
    Drag across the timeline to zoom. Times are shown exactly as written in each log (no time-zone conversion). "Last …" ranges count back from the newest event unless you untick "from latest event".</p></div>`);
  body.onclick = (e) => { const ex = e.target.closest(".ex"); if (ex) { $("q").value = ex.dataset.q; closeModal(); runSearch(); } };
};

// --------------------------------------------------------------- history
function pushHistory(q) {
  if (!q) return;
  let h = JSON.parse(localStorage.getItem("slv.history") || "[]").filter((x) => x !== q);
  h.unshift(q); localStorage.setItem("slv.history", JSON.stringify(h.slice(0, 50)));
  localStorage.setItem("slv.lastQuery", q);
}
let histPos = -1;
$("q").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); state.range = null; state.zoomStack = []; $("zoomOutBtn").classList.add("hidden"); runSearch(); histPos = -1; return; }
  const h = JSON.parse(localStorage.getItem("slv.history") || "[]");
  if ((e.key === "ArrowUp" || e.key === "ArrowDown") && e.ctrlKey && h.length) {
    e.preventDefault();
    histPos = Math.max(-1, Math.min(h.length - 1, histPos + (e.key === "ArrowUp" ? 1 : -1)));
    $("q").value = histPos < 0 ? "" : h[histPos];
  }
});
$("q").addEventListener("input", () => { $("q").style.height = "auto"; $("q").style.height = Math.min($("q").scrollHeight + 2, 200) + "px"; });

// ------------------------------------------------------------------- init
function setViewButtons() {
  state.limit = state.view === "file" ? 1000 : 100;
  document.querySelectorAll(".vbtn").forEach((b) => b.classList.toggle("active", b.dataset.view === state.view));
}
$("searchBtn").onclick = () => { state.range = null; state.zoomStack = []; $("zoomOutBtn").classList.add("hidden"); runSearch(); };
$("timeRange").onchange = () => {
  state.range = null; state.zoomStack = []; $("zoomOutBtn").classList.add("hidden");
  const custom = $("timeRange").value === "custom";
  $("customRange").classList.toggle("hidden", !custom);
  if (custom && !$("fromTime").value && state.sources && state.sources.max_ts) {
    $("fromTime").value = toLocalInput(state.sources.max_ts - 3600);
    $("toTime").value = toLocalInput(state.sources.max_ts + 1);
  }
  if (!custom) runSearch();
  localStorage.setItem("slv.range", $("timeRange").value);
};
$("anchorLatest").onchange = () => { localStorage.setItem("slv.anchor", $("anchorLatest").checked ? "1" : ""); runSearch(); };
$("applyRange").onclick = () => runSearch();
$("modalClose").onclick = closeModal;
$("modal").addEventListener("mousedown", (e) => { if (e.target.id === "modal") closeModal(); });
window.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });
window.addEventListener("resize", () => { if (state.last) { renderHistogram(state.last.histogram); if (state.last.type === "table") renderChart(state.last); } });

(async function init() {
  setViewButtons();
  $("pathInput").value = localStorage.getItem("slv.lastPath") || "";
  $("q").value = localStorage.getItem("slv.lastQuery") || "";
  const r = localStorage.getItem("slv.range");
  if (r && r !== "custom") $("timeRange").value = r;
  const anchor = localStorage.getItem("slv.anchor");
  $("anchorLatest").checked = anchor === null ? true : !!anchor;   // on by default
  await loadSources();
  await loadSaved();
  runSearch();
})();
