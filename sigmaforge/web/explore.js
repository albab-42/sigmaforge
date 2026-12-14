/* The dependency tree: parents on the left, what hangs off them on the right. */
import { $, $$, api, cached, clip, closeDrawer, drawerHead, esc, getMigration, highlight, loaded, num, openDrawer,
  plural, STATUS, statusTag, toast } from "./core.js";

const W = 236, H = 46, GAP_X = 84, GAP_Y = 10, PAD = 24;
const MAX_NODES = 600;      // past this the drawing is neither readable nor quick
const OWN = "*own";        // not a domain name anyone can have
const view = { domain: "", q: "", selected: "" };
const isOwn = (n) => !n.external && !/^0\d{3}-.+\.xml$/.test(n.source);
let graph = null;           // { nodes: Map, up: Map, down: Map, domains }
let status = new Map();

export function forget() { graph = null; status = new Map(); Object.assign(view, { domain: "", q: "", selected: "" }); $("#tree-filter").value = ""; }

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

function size(width, height) {
  const svg = $("#tree");
  svg.setAttribute("width", width);
  svg.setAttribute("height", height);
}

function draw() {
  const svg = $("#tree");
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
  const boxes = [...at].map(([id, p]) => {
    const n = graph.nodes.get(id);
    const top = p.y - H / 2;
    const word = n.external ? "not loaded" : `level ${n.level}${status.has(id) ? `, ${STATUS[status.get(id)].word.toLowerCase()}` : ""}`;
    return `<g class="node${n.external ? " external" : ""}" data-id="${esc(id)}" tabindex="0" role="button"
        aria-label="${esc(`Rule ${id}, ${word}: ${n.label}`)}" ${n.label.length > 34 ? `data-tip="${esc(n.label)}"` : ""}>
      <rect class="box" x="${p.x}" y="${top}" width="${W}" height="${H}" rx="5"/>
      <rect class="tone-${tone(n)}" x="${p.x + 8}" y="${top + 8}" width="4" height="${H - 16}" rx="2"/>
      <text class="id" x="${p.x + 20}" y="${top + 19}">${esc(clip(id, 26))}</text>
      <text class="meta" x="${p.x + W - 10}" y="${top + 19}" text-anchor="end">${n.external ? "" : `L${n.level}`}</text>
      <text x="${p.x + 20}" y="${top + 36}">${esc(clip(n.external ? "Not in the loaded rules" : n.label, 34))}</text></g>`;
  });
  svg.innerHTML = lines.join("") + boxes.join("");
  if (view.selected) focusOn(view.selected);
}

function note(shown) {
  const used = new Set([...shown.ids].map((id) => tone(graph.nodes.get(id))));
  const names = $("#tree-colour").value === "level"
    ? [["l0", "Level 0"], ["l1", "1 to 6"], ["l2", "7 to 9"], ["l3", "10 to 12"], ["l4", "13 and up"]]
    : ["converted", "todo", "gap", "defect", "silent"].map((k) => [k, STATUS[k].word]);
  let text;
  if (!shown.ids.size) text = "No rule matches.";
  else if (shown.family) text = `Rule ${view.selected} and everything connected to it.`;
  else if (shown.found < shown.of) text = `Showing ${num(shown.found)} of ${num(shown.of)} rules. Search or pick a domain to see the others.`;
  else text = `${plural(shown.found, "rule")}${shown.ids.size > shown.found ? `, with ${plural(shown.ids.size - shown.found, "parent")}` : ""}.`;
  $("#tree-note").innerHTML = `<span>${esc(text)}</span>
    ${shown.family ? `<button class="link" type="button" id="all-nodes">Show all rules</button>` : ""}<span class="push"></span>
    <ul class="legend">${names.filter(([k]) => used.has(k)).map(([k, w]) => `<li><i class="swatch fill-${k}"></i>${w}</li>`).join("")}</ul>`;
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
  const canvas = $("#canvas"), box = on.getBBox();
  const x = box.x - canvas.scrollLeft, y = box.y - canvas.scrollTop;
  if (x < 0 || y < 0 || x + box.width > canvas.clientWidth - 40 || y + box.height > canvas.clientHeight - 20) {
    canvas.scrollTo(Math.max(0, box.x - 60), Math.max(0, box.y - canvas.clientHeight / 2));
  }
}

async function select(id) {
  view.selected = id;
  let on = focusOn(id);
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
    ${status.has(rule.id) ? `<section><h3>In Wazuh 5</h3>${statusTag(status.get(rule.id))}</section>` : ""}
    <section><h3>Conditions</h3>${rule.decoder ? `<div class="cond"><em>decoded as</em> ${esc(rule.decoder)}</div>` : ""}${rule.conditions.length || rule.decoder
      ? rule.conditions.map((m) => `<div class="cond"><em>${m.negate ? "not " : ""}</em>${esc(m.field === "_keyword" ? "log text" : m.field)}
          <em>${WORDS[m.operator] || esc(m.operator)}</em> ${esc(clip(m.values.join(" | "), 400))}</div>`).join("")
      : `<p class="muted">None of its own. It matches whatever its parent matches.</p>`}</section>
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

$("#tree").addEventListener("click", (e) => { const g = e.target.closest(".node"); if (g) select(g.dataset.id); });
$("#tree").addEventListener("keydown", (e) => {
  const g = e.target.closest(".node");
  if (g && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); select(g.dataset.id); }
});
let timer;
$("#tree-filter").addEventListener("input", (e) => {
  clearTimeout(timer);
  timer = setTimeout(() => {
    view.q = e.target.value.trim().toLowerCase();
    view.selected = "";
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
