/* Shared by every view: requests, the loaded ruleset, the drawer, small helpers.
   No framework and no CDN: this runs on isolated networks. */

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

export function esc(text) {
  return String(text ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
export const num = (n) => Number(n || 0).toLocaleString("en-US");
export const plural = (n, word, many = word + "s") => `${num(n)} ${n === 1 ? word : many}`;
export const clip = (text, max) => (text.length > max ? text.slice(0, max - 1) + "…" : text);
/* 99.96 must not read as 100%, nor 0.04 as 0%. */
export function percent(part, whole) {
  if (!whole) return "0%";
  const p = (100 * part) / whole;
  if (part && p < 0.1) return "< 0.1%";
  if (part < whole && p > 99.9) return "> 99.9%";
  return `${p.toFixed(1)}%`;
}

export async function api(path, options = {}) {
  let response;
  try {
    response = await fetch(path, { headers: { "Content-Type": "application/json" }, ...options });
  } catch (_) {
    throw new Error("SigmaForge is not answering. Check that the server is still running.");
  }
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = typeof body.detail === "string" ? body.detail : detail;
    } catch (_) { /* not JSON */ }
    throw new Error(detail);
  }
  const type = response.headers.get("content-type") || "";
  return type.includes("json") ? response.json() : response.text();
}
export const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });

export function toast(message, isError) {
  const el = document.createElement("div");
  el.className = "toast" + (isError ? " err" : "");
  el.textContent = message;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), isError ? 8000 : 3500);
}

export async function copyText(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied`);
  } catch (_) {
    toast("The browser blocked copying. Select the text and copy it yourself.", true);
  }
}

export function saveText(text, name) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  Object.assign(document.createElement("a"), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* A cell that starts with = + - @ would run as a formula in a spreadsheet, and rule text is untrusted. */
export function saveCsv(head, rows, name) {
  const cell = (v) => {
    const text = String(v ?? "");
    const safe = /^[=+\-@\t\r]/.test(text) && Number.isNaN(Number(text)) ? `'${text}` : text;
    return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  saveText("\ufeff" + [head, ...rows].map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n", name);
}

/* UTF-8, or what Windows tools write: UTF-16 from PowerShell, or the old code page. */
export async function readText(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes);
  try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch (_) { return new TextDecoder("windows-1252").decode(bytes); }
}

/* Widths are set from script: the page's content policy refuses inline styles. */
export function applySizes(root) {
  $$("[data-grow]", root).forEach((el) => { el.style.flex = `${el.dataset.grow} 1 0`; });
  $$("[data-width]", root).forEach((el) => { el.style.width = `${el.dataset.width}%`; });
}

/* Just enough colour to find your way: keys, tags and comments. */
export function highlight(text) {
  const safe = esc(text);
  if (/^\s*&lt;/.test(safe)) {
    return safe
      .replace(/&lt;!--[\s\S]*?--&gt;/g, (m) => `<span class="c">${m}</span>`)
      .replace(/(&lt;\/?)([a-zA-Z_][\w.-]*)/g, '$1<span class="k">$2</span>');
  }
  return safe.split("\n").map((line) => (/^\s*#/.test(line) ? `<span class="c">${line}</span>`
    : line.replace(/^(\s*(?:- )?)([\w.|@-]+)(:)(?=\s|$)/, '$1<span class="k">$2</span>$3'))).join("\n");
}

/* ------------------------------------------------------- what things are called */
export const STATUS = {
  converted: { word: "Converts", long: "convert" },
  monitor: { word: "Becomes a monitor", long: "become a monitor" },
  todo: { word: "Not mapped yet", long: "not mapped yet" },
  gap: { word: "Not possible", long: "not possible in Wazuh 5.0.0" },
  defect: { word: "Already broken", long: "already broken" },
  silent: { word: "Never alerts", long: "never alert" },
  native: { word: "Already Wazuh 5", long: "already Wazuh 5" },
};
export const statusTag = (status) =>
  `<span class="status"><i class="swatch fill-${status}"></i>${STATUS[status].word}</span>`;

/* ----------------------------------------------------------- the loaded ruleset */
export const store = { summary: null, version: 0, childAlerts: "both", sysmonTags: false, cache: new Map(), edits: false };
const listeners = [];
export const onRuleset = (fn) => listeners.push(fn);
export const loaded = () => Boolean(store.summary && store.summary.rules);

export function setRuleset(summary) {
  store.summary = summary;
  store.version += 1;
  store.cache.clear();
  listeners.forEach((fn) => fn());
}

/* One request per ruleset for each thing the views share. */
export function cached(path) {
  if (!store.cache.has(path)) {
    const request = api(path);
    store.cache.set(path, request);
    request.catch(() => store.cache.delete(path));
  }
  return store.cache.get(path);
}
export const migrationOptions = () => `child_alerts=${store.childAlerts}&sysmon_tags=${store.sysmonTags}`;
export const getMigration = () => cached(`api/migration?${migrationOptions()}`);

/* ---------------------------------------------------------------------- drawer */
const drawer = $("#drawer");
let returnTo = null;
let onClose = null;

export function openDrawer(html, { closed, beside } = {}) {
  document.body.classList.toggle("beside", Boolean(beside));
  if (drawer.hidden) returnTo = document.activeElement;
  if (onClose && onClose !== closed) onClose();
  onClose = closed || null;
  drawer.innerHTML = html;
  drawer.hidden = false;
  drawer.scrollTop = 0;
  drawer.focus({ preventScroll: true });
  return drawer;
}
export function closeDrawer() {
  if (drawer.hidden) return;
  drawer.hidden = true;
  document.body.classList.remove("beside");
  drawer.innerHTML = "";
  if (onClose) onClose();
  onClose = null;
  if (returnTo && returnTo.isConnected) returnTo.focus({ preventScroll: true });
}
drawer.addEventListener("click", (e) => { if (e.target.closest(".close")) closeDrawer(); });
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("#load-dialog").open && !$("#edit-dialog").open) closeDrawer();
  if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && !e.target.closest("input, textarea, select, dialog[open]")) {
    const find = $('.view:not([hidden]) input[type="search"]');
    if (find) { e.preventDefault(); find.focus(); find.select(); }
  }
});
export const drawerHead = (title, sub) => `<header><h2>${esc(title)}</h2>
  <button class="close" type="button" aria-label="Close">&times;</button><p>${sub}</p></header>`;

/* --------------------------------------------------------------------- tooltip */
const tip = $("#tip");
function showTip(target, x, y) {
  tip.textContent = target.dataset.tip;
  tip.hidden = false;
  const box = tip.getBoundingClientRect();
  tip.style.left = `${Math.max(8, Math.min(x + 12, innerWidth - box.width - 8))}px`;
  tip.style.top = `${y + 18 + box.height > innerHeight ? y - box.height - 10 : y + 18}px`;
}
document.addEventListener("pointermove", (e) => {
  const target = e.target.closest && e.target.closest("[data-tip]");
  if (target) showTip(target, e.clientX, e.clientY); else tip.hidden = true;
});
document.addEventListener("focusin", (e) => {
  const target = e.target.closest("[data-tip]");
  if (!target || !target.matches(":focus-visible")) { tip.hidden = true; return; }
  const box = target.getBoundingClientRect();
  showTip(target, box.left, box.bottom - 12);
});
