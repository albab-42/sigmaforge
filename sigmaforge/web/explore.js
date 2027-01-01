/* The dependency tree: parents on the left, what hangs off them on the right. */
import { $, $$, api, cached, clip, closeDrawer, drawerHead, esc, getMigration, highlight, loaded, num, openDrawer,
  plural, STATUS, statusTag, store, toast } from "./core.js";
import * as manage from "./manage.js";

const W = 236, H = 46, GAP_X = 84, GAP_Y = 10, PAD = 24;
const MAX_NODES = 600;      // past this the drawing is neither readable nor quick
const OWN = "*own";        // not a domain name anyone can have
const FLOW_STEP = 30;      // rules shown per column before "more"
const ZOOM = { min: 0.2, max: 3, step: 1.25 };
const view = { domain: "", q: "", selected: "", flow: "", more: new Map(), zoom: 1, back: null };
const isOwn = (n) => !n.external && !/^0\d{3}-.+\.xml$/.test(n.source);
let graph = null;           // { nodes: Map, up: Map, down: Map, domains }
let status = new Map();

export function forget() { graph = null; status = new Map(); Object.assign(view, { domain: "", q: "", selected: "", zoom: 1 }); leaveFlow(); $("#tree-filter").value = ""; }

export async function render(focus) {
  if (!loaded()) {
    graph = null;
    $("#domain-list").innerHTML = "";
    $("#tree").replaceChildren();
    size(0, 0);
    $("#tree-note").textContent = "Load rules to draw their tree.";
    return;
  }
  if (!graph) {
    $("#tree-note").textContent = "Drawing…";
    try {
      const [raw, done] = await Promise.all([cached("api/workspace/graph"), getMigration().catch(() => null)]);
      graph = index(raw);
      view.domain = defaultDomain();
      status = new Map((done ? done.rows : []).map((r) => [r.id, r.status]));
    } catch (error) { $("#tree-note").textContent = error.message; return; }
  }
  if (focus && graph.nodes.has(focus)) {
    Object.assign(view, { domain: "", q: "", selected: focus });
    leaveFlow();
    $("#tree-filter").value = "";
  }
  domains();
  draw();
  if (focus) select(focus);
}

function index(raw) {
  const nodes = new Map(raw.nodes.map((n) => [n.id, n]));       // an overwritten rule is listed twice; the last is in force
  const up = new Map(), down = new Map(), seen = new Set(), edges = [];
  for (const e of raw.edges) {
    const key = `${e.source}>${e.target}`;
    if (seen.has(key) || e.source === e.target || !nodes.has(e.source) || !nodes.has(e.target)) continue;
    seen.add(key);
    edges.push(e);
    if (!up.has(e.target)) up.set(e.target, []);
    if (!down.has(e.source)) down.set(e.source, []);
    up.get(e.target).push(e.source);
    down.get(e.source).push(e.target);
  }
  return { nodes, up, down, edges };
}

/* With a whole manager loaded, open on the rules that are yours. */
function defaultDomain() {
  const own = [...graph.nodes.values()].filter(isOwn).length;
  return own && own < [...graph.nodes.values()].filter((n) => !n.external).length ? OWN : "";
}
const inDomain = (n) => !view.domain || (view.domain === OWN ? isOwn(n) : n.domain === view.domain);

function reach(start, links) {
  const seen = new Set(start);
  const todo = [...start];
  while (todo.length) for (const next of links.get(todo.pop()) || []) if (!seen.has(next)) { seen.add(next); todo.push(next); }
  return seen;
}

function domains() {
  const count = new Map();
  graph.nodes.forEach((n) => count.set(n.domain, (count.get(n.domain) || 0) + 1));
  const row = (value, label, n) => `<button type="button" data-domain="${esc(value)}" aria-pressed="${view.domain === value}">
    <span>${esc(label)}</span><span class="count">${num(n)}</span></button>`;
  const own = [...graph.nodes.values()].filter(isOwn).length;
  $("#domain-list").innerHTML = row("", "All rules", graph.nodes.size)
    + (defaultDomain() ? row(OWN, "Your own rules", own) : "")
    + [...count].sort((a, b) => b[1] - a[1]).map(([name, n]) => row(name, name === "External" ? "Not loaded" : name, n)).join("");
  $$("#domain-list button").forEach((b) => b.addEventListener("click", () => {
    view.domain = b.dataset.domain;
    view.selected = "";
    leaveFlow();
    closeDrawer();
    domains();
    draw();
  }));
}

const levelStep = (level) => (level <= 0 ? 0 : level < 7 ? 1 : level < 10 ? 2 : level < 13 ? 3 : 4);
const tone = (n) => (n.external ? "external" : $("#tree-colour").value === "level" ? `l${levelStep(n.level)}` : status.get(n.id) || "silent");

function visible() {
  const q = view.q;
  const all = [...graph.nodes.values()];
  if (view.selected && !q && !view.domain && graph.nodes.size > MAX_NODES) {
    // Opened from another page: draw this rule's own family.
    return { ids: new Set([...reach([view.selected], graph.up), ...reach([view.selected], graph.down)]), found: 1, family: true };
  }
  const hits = all.filter((n) => inDomain(n)
    && (!q || `${n.id} ${n.label} ${n.groups.join(" ")} ${n.mitre.join(" ")}`.toLowerCase().includes(q)));
  // Add one whole chain at a time, so nothing is ever drawn cut off from its parents.
  const ids = new Set();
  let found = 0;
  for (const n of hits) {
    const chain = reach([n.id], graph.up);
    let extra = 0;
    chain.forEach((id) => { if (!ids.has(id)) extra += 1; });
    if (ids.size + extra > MAX_NODES && ids.size) continue;
    chain.forEach((id) => ids.add(id));
    found += 1;
  }
  return { ids, found, of: hits.length };
}

/* ------------------------------------------------------------------ zoom */
let full = { width: 0, height: 0 };
function size(width, height) {
  full = { width, height };
  $("#tree").setAttribute("viewBox", `0 0 ${width || 1} ${height || 1}`);
  scale();
}
function scale() {
  const svg = $("#tree");
  svg.setAttribute("width", full.width * view.zoom);
  svg.setAttribute("height", full.height * view.zoom);
  const label = `${Math.round(view.zoom * 100)}%`;
  $("#zoom-reset").textContent = label;
  $("#zoom-reset").setAttribute("aria-label", `Zoom ${label}, reset`);
  $("#zoom-out").disabled = view.zoom <= ZOOM.min;
  $("#zoom-in").disabled = view.zoom >= ZOOM.max;
}
/* Keep the point at x, y (or the middle of the box) where it is on screen. */
function zoomTo(value, x, y) {
  const canvas = $("#canvas"), svg = $("#tree"), box = canvas.getBoundingClientRect();
  const cx = x ?? box.left + canvas.clientWidth / 2, cy = y ?? box.top + canvas.clientHeight / 2;
  const was = svg.getBoundingClientRect();
  const px = (cx - was.left) / view.zoom, py = (cy - was.top) / view.zoom;
  view.zoom = Math.min(ZOOM.max, Math.max(ZOOM.min, value));
  scale();
  const now = svg.getBoundingClientRect();
  canvas.scrollLeft += now.left + px * view.zoom - cx;
  canvas.scrollTop += now.top + py * view.zoom - cy;
}
const fitting = () => {
  const canvas = $("#canvas");
  return Math.min(1, (canvas.clientWidth - 2) / (full.width || 1), (canvas.clientHeight - 2) / (full.height || 1));
};

function draw() {
  if (view.flow) { drawFlow(); return; }
  const svg = $("#tree");
  svg.classList.remove("flow");
  const shown = visible();
  note(shown);
  svg.classList.remove("focus");
  if (!shown.ids.size) { svg.replaceChildren(); size(0, 0); return; }

  const order = (a, b) => a.localeCompare(b, "en", { numeric: true });
  const kids = (id) => (graph.down.get(id) || []).filter((c) => shown.ids.has(c)).sort(order);
  const roots = [...shown.ids].filter((id) => !(graph.up.get(id) || []).some((p) => shown.ids.has(p))).sort(order);
  const at = new Map();
  const placing = new Set();
  let y = PAD;
  const place = (id, depth) => {
    if (placing.has(id)) return null;
    placing.add(id);
    const top = y;
    const centres = kids(id).map((c) => place(c, depth + 1)).filter((c) => c !== null);
    let mid;
    if (centres.length) mid = Math.max((centres[0] + centres[centres.length - 1]) / 2, top + H / 2);
    else { mid = y + H / 2; y += H + GAP_Y; }
    at.set(id, { x: PAD + depth * (W + GAP_X), y: mid });
    return mid;
  };
  roots.forEach((id) => { place(id, 0); y += GAP_Y; });
  shown.ids.forEach((id) => { if (!at.has(id)) place(id, 0); });      // a loop has no root

  let width = 0, height = 0;
  at.forEach((p) => { width = Math.max(width, p.x + W + PAD); height = Math.max(height, p.y + H / 2 + PAD); });
  size(width, height);

  const lines = graph.edges.filter((e) => at.has(e.source) && at.has(e.target)).map((e) => {
    const a = at.get(e.source), b = at.get(e.target);
    const x1 = a.x + W, mid = b.x - GAP_X / 2;
    return `<path class="edge ${e.kind.startsWith("trigger") ? "trigger" : ""}" data-a="${esc(e.source)}" data-b="${esc(e.target)}"
      d="M${x1} ${a.y}H${mid}V${b.y}H${b.x}"/>`;
  });
  svg.innerHTML = lines.join("") + [...at].map(([id, p]) => box(id, p)).join("");
  if (view.selected) focusOn(view.selected);
}

function box(id, p) {
  const n = graph.nodes.get(id);
  const top = p.y - H / 2;
  const word = n.external ? "not loaded" : `level ${n.level}${status.has(id) ? `, ${STATUS[status.get(id)].word.toLowerCase()}` : ""}`;
  return `<g class="node${n.external ? " external" : ""}${view.flow === id ? " centre" : ""}" data-id="${esc(id)}" tabindex="0" role="button"
      aria-label="${esc(`Rule ${id}, ${word}: ${n.label}`)}" ${n.label.length > 34 ? `data-tip="${esc(n.label)}"` : ""}>
    <rect class="box" x="${p.x}" y="${top}" width="${W}" height="${H}" rx="5"/>
    <rect class="tone-${tone(n)}" x="${p.x + 8}" y="${top + 8}" width="4" height="${H - 16}" rx="2"/>
    <text class="id" x="${p.x + 20}" y="${top + 19}">${esc(clip(id, 26))}</text>
    <text class="meta" x="${p.x + W - 10}" y="${top + 19}" text-anchor="end">${n.external ? "" : `L${n.level}`}</text>
    <text x="${p.x + 20}" y="${top + 36}">${esc(clip(n.external ? "Not in the loaded rules" : n.label, 34))}</text></g>`;
}

/* ------------------------------------------------- one rule, its parents and its children */
function openFlow(id) {
  if (!id) { toast("Click a rule in the tree first, then view its tree."); return; }
  const canvas = $("#canvas");
  if (!view.flow) view.back = { zoom: view.zoom, left: canvas.scrollLeft, top: canvas.scrollTop };
  Object.assign(view, { flow: id, more: new Map() });
  closeDrawer();
  view.selected = id;          // closing the drawer lets go of the rule
  view.zoom = 1;
  draw();
  view.zoom = Math.max(0.85, fitting());
  scale();
  centre(id);
  canvas.focus({ preventScroll: true });
}

function leaveFlow() {
  if (view.back) view.zoom = view.back.zoom;
  Object.assign(view, { flow: "", back: null, more: new Map() });
}

function closeFlow() {
  const back = view.back, id = view.flow;
  closeDrawer();
  leaveFlow();
  view.selected = view.domain || view.q || graph.nodes.size <= MAX_NODES ? id : "";
  draw();
  if (back) $("#canvas").scrollTo(back.left, back.top);
}

/* How many steps each rule is from the start, by the longest way, so every line runs left to right. */
function steps(start, links) {
  const members = reach([start], links), depth = new Map([[start, 0]]), order = [], mark = new Map();
  const visit = (id) => {
    mark.set(id, 1);
    for (const next of links.get(id) || []) if (!mark.has(next)) visit(next);
    order.push(id);
  };
  visit(start);
  const rank = new Map(order.map((id, n) => [id, n]));
  for (const id of order.reverse()) for (const next of links.get(id) || []) {
    if (rank.get(next) < rank.get(id)) depth.set(next, Math.max(depth.get(next) || 0, depth.get(id) + 1));   // else: a loop
  }
  depth.delete(start);
  return { depth, total: members.size - 1 };
}

function drawFlow() {
  const svg = $("#tree"), id = view.flow;
  const byId = (a, b) => a.localeCompare(b, "en", { numeric: true });
  const columns = new Map([[0, [id]]]), hidden = new Map(), drawn = new Set([id]), lines = [];
  const totals = [[-1, graph.up, graph.down], [1, graph.down, graph.up]].map(([side, away, home]) => {
    const { depth, total } = steps(id, away);
    const row = new Map([[id, 0]]), shown = new Set([id]);
    for (let n = 1; n <= Math.max(0, ...depth.values()); n += 1) {
      const near = (c) => (home.get(c) || []).filter((h) => shown.has(h));
      const place = (c) => { const at = near(c).map((h) => row.get(h)); return at.reduce((a, b) => a + b, 0) / at.length; };
      const list = [...depth].filter(([c, d]) => d === n && near(c).length).map(([c]) => [c, place(c)])
        .sort((a, b) => a[1] - b[1] || byId(a[0], b[0])).map(([c]) => c);
      if (!list.length) continue;
      const limit = view.more.get(side * n) || FLOW_STEP;
      const kept = list.length > limit + 1 ? list.slice(0, limit) : list;
      if (kept.length < list.length) hidden.set(side * n, list.length - kept.length);
      kept.forEach((c, i) => { shown.add(c); drawn.add(c); row.set(c, i - (kept.length - 1) / 2); });
      columns.set(side * n, kept);
    }
    graph.edges.forEach((e) => {
      const [far, close] = side < 0 ? [e.source, e.target] : [e.target, e.source];
      if (shown.has(far) && shown.has(close) && (depth.get(far) || 0) > (depth.get(close) || 0)) lines.push(e);
    });
    return total;
  });

  const keys = [...columns.keys()].sort((a, b) => a - b), head = 30;
  const tall = Math.max(...keys.map((k) => columns.get(k).length + (hidden.has(k) ? 1 : 0)));
  const height = PAD * 2 + head + tall * (H + GAP_Y) - GAP_Y, middle = PAD + head + (height - PAD * 2 - head) / 2;
  const at = new Map(), extra = [], heads = [];
  keys.forEach((k, i) => {
    const list = columns.get(k), count = list.length + (hidden.has(k) ? 1 : 0);
    const x = PAD + i * (W + GAP_X), first = middle - ((count - 1) * (H + GAP_Y)) / 2;
    list.forEach((c, n) => at.set(c, { x, y: first + n * (H + GAP_Y) }));
    const word = k === 0 ? "Selected rule" : k === -1 ? "Parents" : k === 1 ? "Children" : `${Math.abs(k)} levels ${k < 0 ? "up" : "down"}`;
    heads.push(`<text class="head" x="${x}" y="${first - H / 2 - 12}">${word}${k ? ` (${num(list.length + (hidden.get(k) || 0))})` : ""}</text>`);
    if (hidden.has(k)) {
      const y = first + list.length * (H + GAP_Y) - H / 2, step = Math.min(200, hidden.get(k));
      extra.push(`<g class="more" data-more="${k}" tabindex="0" role="button" aria-label="Show ${step} more rules in this column">
        <rect class="box" x="${x}" y="${y}" width="${W}" height="${H}" rx="5"/>
        <text x="${x + W / 2}" y="${y + H / 2 + 4}" text-anchor="middle">Show ${num(step)} more${step < hidden.get(k) ? ` of ${num(hidden.get(k))}` : ""}</text></g>`);
    }
  });

  svg.classList.add("flow");
  svg.classList.remove("focus");
  size(PAD * 2 + keys.length * (W + GAP_X) - GAP_X, height);
  svg.innerHTML = `<defs><marker id="tip-end" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0 8 4 0 8z"/></marker></defs>`
    + lines.map((e) => {
      const a = at.get(e.source), b = at.get(e.target), x1 = a.x + W, x2 = b.x - 2;
      const bend = GAP_X / 2;
      return `<path class="edge ${e.kind.startsWith("trigger") ? "trigger" : ""}" data-a="${esc(e.source)}" data-b="${esc(e.target)}"
        marker-end="url(#tip-end)" d="M${x1} ${a.y}C${x1 + bend} ${a.y} ${x2 - bend} ${b.y} ${x2} ${b.y}"/>`;
    }).join("") + heads.join("") + [...at].map(([c, p]) => box(c, p)).join("") + extra.join("");

  const counts = lines.some((e) => e.kind.startsWith("trigger"));
  const [before, after] = totals;
  note({ ids: drawn, flow: `Rule ${id}: ${before ? `${plural(before, "rule")} above it` : "no parent"}, ${after ? `${plural(after, "rule")} below it` : "no children"}.`, counts });
  if (view.selected && view.selected !== id) focusOn(view.selected);
}

function centre(id) {
  const on = $$("#tree .node").find((g) => g.dataset.id === id);
  if (!on) return;
  const canvas = $("#canvas"), box = canvas.getBoundingClientRect(), b = on.getBoundingClientRect();
  canvas.scrollLeft += b.left + b.width / 2 - box.left - canvas.clientWidth / 2;
  canvas.scrollTop += b.top + b.height / 2 - box.top - canvas.clientHeight / 2;
}

function note(shown) {
  const used = new Set([...shown.ids].map((id) => tone(graph.nodes.get(id))));
  const names = $("#tree-colour").value === "level"
    ? [["l0", "Level 0"], ["l1", "1 to 6"], ["l2", "7 to 9"], ["l3", "10 to 12"], ["l4", "13 and up"]]
    : ["converted", "todo", "gap", "defect", "native", "silent"].map((k) => [k, STATUS[k].word]);
  let text;
  if (shown.flow) text = shown.flow;
  else if (!shown.ids.size) text = view.domain ? "No rule matches in this list." : "No rule matches.";
  else if (shown.family) text = `Rule ${view.selected} and everything connected to it.`;
  else if (shown.found < shown.of) text = `Showing ${num(shown.found)} of ${num(shown.of)} rules. Search or pick a domain to see the others.`;
  else text = `${plural(shown.found, "rule")}${shown.ids.size > shown.found ? `, with ${plural(shown.ids.size - shown.found, "parent")}` : ""}.`;
  $("#tree-note").innerHTML = `${shown.flow ? `<button class="btn small" type="button" id="flow-back">&larr; All rules</button>` : ""}<span>${esc(text)}</span>
    ${!shown.flow && !shown.ids.size && view.domain ? `<button class="link" type="button" id="search-all">Search all rules</button>` : ""}
    ${shown.family ? `<button class="link" type="button" id="all-nodes">Show all rules</button>` : ""}<span class="push"></span>
    <ul class="legend">${names.filter(([k]) => used.has(k)).map(([k, w]) => `<li><i class="swatch fill-${k}"></i>${w}</li>`).join("")}${shown.counts ? `<li><i class="dash"></i>Counts its alerts</li>` : ""}</ul>`;
  if ($("#search-all")) $("#search-all").addEventListener("click", () => { view.domain = ""; domains(); draw(); });
  if ($("#flow-back")) $("#flow-back").addEventListener("click", closeFlow);
  if ($("#all-nodes")) $("#all-nodes").addEventListener("click", () => { view.selected = ""; closeDrawer(); draw(); });
}

/* Light the chosen rule's chain without redrawing anything. */
function focusOn(id) {
  const svg = $("#tree");
  const near = id ? new Set([...reach([id], graph.up), ...reach([id], graph.down)]) : null;
  svg.classList.toggle("focus", Boolean(near));
  let on = null;
  $$(".node", svg).forEach((g) => {
    g.classList.toggle("near", Boolean(near && near.has(g.dataset.id)));
    g.classList.toggle("on", g.dataset.id === id);
    if (g.dataset.id === id) on = g;
  });
  $$(".edge", svg).forEach((p) => p.classList.toggle("near", Boolean(near && near.has(p.dataset.a) && near.has(p.dataset.b))));
  return on;
}

function reveal(id) {
  const on = $$("#tree .node").find((g) => g.dataset.id === id);
  if (!on) return;
  const canvas = $("#canvas"), frame = canvas.getBoundingClientRect(), b = on.getBoundingClientRect();
  const x = b.left - frame.left, y = b.top - frame.top;
  if (x < 0 || y < 0 || x + b.width > canvas.clientWidth - 40 || y + b.height > canvas.clientHeight - 20) {
    canvas.scrollLeft += x - 60;
    canvas.scrollTop += y - canvas.clientHeight / 2;
  }
}

async function select(id) {
  view.selected = id;
  let on = focusOn(id);
  if (!on && view.flow) { openFlow(id); on = focusOn(id); }
  if (!on) { view.domain = ""; view.q = ""; $("#tree-filter").value = ""; domains(); draw(); on = focusOn(id); }
  if (on) reveal(id);
  const closed = () => { if (view.selected === id) { view.selected = ""; if (graph) focusOn(""); } };
  const n = graph.nodes.get(id);
  if (n && n.external) {
    openDrawer(`${drawerHead(id, "Not in the loaded rules")}<section><p>Other rules point to this one, but its file was not loaded.
      Add the stock rules from <code>/var/ossec/ruleset/rules</code> to see it here.</p></section>`, { closed, beside: true });
    return;
  }
  try {
    const rule = await api(`api/workspace/rule/${encodeURIComponent(id)}`);
    if (view.selected !== id) return;
    const el = openDrawer(details(rule), { closed, beside: true });
    reveal(id);
    $("button[data-flow]", el).addEventListener("click", () => openFlow(id));
    $$("button[data-do]", el).forEach((b) => b.addEventListener("click", () => {
      const what = b.dataset.do;
      if (what === "edit") manage.editRule(rule.file, rule.id);
      else if (what === "file") manage.editFile(rule.file);
      else if (what === "child") manage.newRule({ parent: rule.id, file: rule.writable ? rule.file : "", after: rule.writable ? rule.id : "" });
      else if (what === "copy") manage.newRule({ copyOf: rule.id, file: rule.file, after: rule.id });
      else if (what === "override") manage.newRule({ override: rule.id });
      else manage.act(what, rule.file, rule.id);
    }));
    $$("button[data-go]", el).forEach((b) => b.addEventListener("click", () => select(b.dataset.go)));
  } catch (error) { toast(error.message, true); }
}

const WORDS = { equals: "is", contains: "contains", startswith: "starts with", endswith: "ends with", re: "matches",
  cidr: "is in", gt: "is above", gte: "is at least", lt: "is below", lte: "is at most", exists: "exists", keyword: "appears in the log" };

function details(rule) {
  const parents = graph.up.get(rule.id) || [];
  const chip = (id) => `<button type="button" class="chip" data-go="${esc(id)}">${esc(id)}</button>`;
  const chips = (ids) => `<div class="chips">${ids.slice(0, 80).map(chip).join("")}${ids.length > 80 ? `<span class="muted">and ${num(ids.length - 80)} more</span>` : ""}</div>`;
  const c = rule.correlation;
  return `${drawerHead(rule.description || `Rule ${rule.id}`,
    `Rule ${esc(rule.id)}, level ${esc(rule.level)}, ${esc(rule.source)}${rule.line ? ` line ${rule.line}` : ""}`)}
    ${view.flow === rule.id ? `<span data-flow hidden></span>`
      : `<section><button class="btn" type="button" data-flow>View rule tree</button></section>`}
    ${changes(rule)}
    ${status.has(rule.id) ? `<section><h3>In Wazuh 5</h3>${statusTag(status.get(rule.id))}</section>` : ""}
    ${rule.yaml ? `<section><h3>Wazuh 5 rule</h3><pre class="code block" tabindex="0">${highlight(rule.yaml)}</pre></section>`
      : `<section><h3>Conditions</h3>${rule.decoder ? `<div class="cond"><em>decoded as</em> ${esc(rule.decoder)}</div>` : ""}${rule.conditions.length || rule.decoder
      ? rule.conditions.map((m) => `<div class="cond"><em>${m.negate ? "not " : ""}</em>${esc(m.field === "_keyword" ? "log text" : m.field)}
          <em>${WORDS[m.operator] || esc(m.operator)}</em> ${esc(clip(m.values.join(" | "), 400))}</div>`).join("")
      : `<p class="muted">None of its own. It matches whatever its parent matches.</p>`}</section>`}
    ${c ? `<section><h3>Counts</h3><dl class="kv">
        ${c.frequency ? `<dt>Threshold</dt><dd>${esc(c.frequency)} in ${esc(c.timeframe || "?")} seconds</dd>` : ""}
        ${c.if_matched_sid ? `<dt>Alerts of rule</dt><dd>${esc(c.if_matched_sid)}</dd>` : ""}
        ${c.if_matched_group ? `<dt>Alerts in group</dt><dd>${esc(c.if_matched_group)}</dd>` : ""}
        ${c.same_fields.length ? `<dt>Same</dt><dd>${esc(c.same_fields.join(", "))}</dd>` : ""}</dl></section>` : ""}
    ${rule.findings.length ? `<section><h3>Problems</h3>${rule.findings.map((f) => `<div class="notice${f.severity === "error" ? " err" : ""}">
        <b>${esc(f.message)}</b> ${esc(f.detail)} ${esc(f.fix)}</div>`).join("")}</section>` : ""}
    ${parents.length ? `<section><h3>Runs after</h3>${chips(parents)}</section>` : ""}
    <section><h3>Depends on it</h3>${rule.downstream.length ? chips(rule.downstream) : `<p class="muted">Nothing. It is safe to change on its own.</p>`}</section>
    ${rule.groups.length || rule.mitre.length ? `<section><dl class="kv">
        ${rule.groups.length ? `<dt>Groups</dt><dd>${esc(rule.groups.join(", "))}</dd>` : ""}
        ${rule.mitre.length ? `<dt>ATT&amp;CK</dt><dd>${esc(rule.mitre.join(", "))}</dd>` : ""}</dl></section>` : ""}
    ${rule.xml ? `<section><h3>Source</h3><pre class="code block" tabindex="0">${highlight(rule.xml)}</pre></section>` : ""}`;
}

/* What can be done to the rule. Each button opens a check first; none changes anything by itself. */
function changes(rule) {
  if (!store.edits || !rule.file) return "";
  const b = (what, label) => `<button class="btn small" type="button" data-do="${what}">${label}</button>`;
  if (rule.writable && rule.file_format === "wazuh-xml") {
    return `<section class="row">${b("edit", "Edit")}${b("child", "Add a rule under it")}${b("copy", "Copy")}${b("disable", "Disable")}${b("delete", "Delete")}</section>`;
  }
  if (rule.writable) return `<section class="row">${b("file", "Edit its file")}</section>`;
  if (rule.file_format === "wazuh-xml") {
    return `<section><p class="muted">${esc(rule.why_not)}</p><div class="row">${b("override", "Change a copy")}${b("child", "Add a rule under it")}</div></section>`;
  }
  return "";
}

function pick(target) {
  const g = target.closest(".node"), more = target.closest(".more");
  if (g) select(g.dataset.id);
  if (more) {
    const k = Number(more.dataset.more), canvas = $("#canvas"), top = canvas.scrollTop;
    view.more.set(k, (view.more.get(k) || FLOW_STEP) + 200);
    draw();
    canvas.scrollTop = top;
  }
  return Boolean(g || more);
}
$("#canvas").addEventListener("click", (e) => {
  if (dragged || pick(e.target) || !graph || !$("#drawer").hidden) return;
  view.selected = "";          // a click beside the rules lets go of the highlighted one
  focusOn("");
});
$("#flow-open").addEventListener("click", () => { if (graph) openFlow(view.selected); else toast("Load rules first.", true); });
$("#zoom-in").addEventListener("click", () => zoomTo(view.zoom * ZOOM.step));
$("#zoom-out").addEventListener("click", () => zoomTo(view.zoom / ZOOM.step));
$("#zoom-reset").addEventListener("click", () => zoomTo(1));
$("#zoom-fit").addEventListener("click", () => { zoomTo(fitting()); if (view.flow) centre(view.flow); });

const canvas = $("#canvas");
canvas.addEventListener("wheel", (e) => {
  if (!e.ctrlKey && !e.metaKey) return;        // a plain wheel scrolls; pinching a touchpad sends ctrlKey
  e.preventDefault();
  zoomTo(view.zoom * Math.exp(-Math.max(-100, Math.min(100, e.deltaY)) * 0.0022), e.clientX, e.clientY);
}, { passive: false });
canvas.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "+" || e.key === "=") zoomTo(view.zoom * ZOOM.step);
  else if (e.key === "-") zoomTo(view.zoom / ZOOM.step);
  else if (e.key === "0") zoomTo(1);
  else return;
  e.preventDefault();
});
/* Drag the drawing with the mouse. Touch already scrolls the box. */
let drag = null, dragged = false;
canvas.addEventListener("pointerdown", (e) => {
  dragged = false;
  const inside = e.offsetX < canvas.clientWidth && e.offsetY < canvas.clientHeight;
  if (e.pointerType === "mouse" && e.button === 0 && (e.target !== canvas || inside)) {
    drag = { x: e.clientX, y: e.clientY, left: canvas.scrollLeft, top: canvas.scrollTop };
  }
});
canvas.addEventListener("pointermove", (e) => {
  if (!drag) return;
  const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
  if (!dragged && Math.hypot(dx, dy) < 5) return;
  if (!dragged) { dragged = true; canvas.setPointerCapture(e.pointerId); canvas.classList.add("dragging"); }
  canvas.scrollTo(drag.left - dx, drag.top - dy);
});
for (const name of ["pointerup", "pointercancel"]) {
  canvas.addEventListener(name, () => { drag = null; canvas.classList.remove("dragging"); });
}
$("#tree").addEventListener("keydown", (e) => {
  if ((e.key === "Enter" || e.key === " ") && pick(e.target)) e.preventDefault();
});
let timer;
$("#tree-filter").addEventListener("input", (e) => {
  clearTimeout(timer);
  timer = setTimeout(() => {
    view.q = e.target.value.trim().toLowerCase();
    view.selected = "";
    leaveFlow();
    if (graph) { closeDrawer(); draw(); $("#canvas").scrollTo(0, 0); }
  }, 150);
});
$("#tree-colour").addEventListener("change", () => graph && draw());
$("#export-format").addEventListener("change", (e) => {
  const format = e.target.value;
  e.target.value = "";
  if (!format) return;
  if (!loaded()) { toast("Load rules first.", true); return; }
  const link = Object.assign(document.createElement("a"), { href: `api/workspace/export/${format}`, download: "" });
  link.click();
});
