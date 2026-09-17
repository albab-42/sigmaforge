/* SigmaForge front end. No framework, no CDN -- this runs on isolated networks. */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const state = {
  graph: null,
  summary: null,
  lint: null,
  selected: null,
  domainFilter: null,
  textFilter: "",
  flagged: new Set(),
};

/* ------------------------------------------------------------- helpers */

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!response.ok) {
    let detail = response.statusText;
    try { detail = (await response.json()).detail || detail; } catch (_) {}
    throw new Error(detail);
  }
  const type = response.headers.get("content-type") || "";
  return type.includes("json") ? response.json() : response.text();
}

function esc(text) {
  return String(text ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function toast(message, isError) {
  const el = document.createElement("div");
  el.className = "toast" + (isError ? " err" : "");
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

function levelClass(level) {
  if (level >= 13) return "l-crit";
  if (level >= 10) return "l-high";
  if (level >= 7) return "l-med";
  return "l-low";
}

function levelColor(level) {
  if (level >= 13) return "var(--crit)";
  if (level >= 10) return "var(--high)";
  if (level >= 7) return "var(--warn)";
  if (level > 0) return "var(--ok)";
  return "var(--faint)";
}

/* -------------------------------------------------------------- routing */

$$(".rail-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".rail-btn").forEach((b) => b.setAttribute("aria-current", String(b === btn)));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + btn.dataset.view));
    if (btn.dataset.view === "explore" && !state.graph) refreshGraph();
    if (btn.dataset.view === "check" && !state.lint) runLint();
  });
});

/* -------------------------------------------------------------- convert */

const SAMPLE = `title: SSH brute force followed by success
id: 8f3a12c4-0b21-4d6a-9e77-2a1f0c9d5b31
status: experimental
description: Repeated SSH authentication failures from one source address against one account
references:
  - https://attack.mitre.org/techniques/T1110/
author: SOC
logsource:
  product: linux
  service: sshd
detection:
  failed:
    - 'Failed password'
    - 'authentication failure'
  internal:
    src_ip|cidr: 10.0.0.0/8
  condition: failed and not internal | count() by user > 10
  timeframe: 6m
falsepositives:
  - Backup jobs using password authentication
level: high`;

$("#load-sample").addEventListener("click", () => {
  $("#input").value = SAMPLE;
  detectFormat();
});

let detectTimer;
$("#input").addEventListener("input", () => {
  clearTimeout(detectTimer);
  detectTimer = setTimeout(detectFormat, 350);
});

/* The Convert view resolves if_sid/if_group against whatever is loaded in
   Explore. Say so on the toolbar -- otherwise the two features look
   unrelated and nobody loads the stock ruleset before converting. */
function renderScopeHint() {
  const host = $("#scope-hint");
  if (!host) return;
  const loaded = (state.summary && state.summary.rules) || 0;
  if (!loaded) {
    host.className = "scope-hint empty";
    host.textContent = "no ruleset loaded — parents will not resolve";
    host.title = "Load your rules (and /var/ossec/ruleset/rules) under Explore, "
      + "then if_sid references resolve during conversion.";
    return;
  }
  host.className = "scope-hint";
  host.textContent = `resolving parents against ${loaded} loaded rules`;
  host.title = "Parent references are looked up in the ruleset loaded under Explore.";
}

async function detectFormat() {
  const content = $("#input").value;
  if (!content.trim()) { $("#src-detected").textContent = "input"; return; }
  try {
    const { format } = await api("/api/detect", { method: "POST", body: JSON.stringify({ content }) });
    const chosen = $("#src-format").value;
    $("#src-detected").textContent = chosen === "auto" ? `input · detected ${format}` : `input · ${chosen}`;
  } catch (_) { /* detection is a convenience, never block on it */ }
}

$("#src-format").addEventListener("change", detectFormat);

$("#do-convert").addEventListener("click", async () => {
  const content = $("#input").value;
  if (!content.trim()) { toast("Paste a rule first", true); return; }
  const button = $("#do-convert");
  button.disabled = true;
  button.textContent = "Converting…";
  try {
    const payload = {
      content,
      source_format: $("#src-format").value,
      target_format: $("#dst-format").value,
      start_id: parseInt($("#start-id").value, 10) || null,
      fold_parents: $("#fold-parents").checked,
      use_workspace: true,
    };
    const result = await api("/api/convert", { method: "POST", body: JSON.stringify(payload) });
    $("#output").textContent = result.output || "";
    $("#dst-label").textContent = payload.target_format;
    const s = result.stats || {};
    $("#out-stats").textContent = s.rules_in
      ? `${s.rules_in} in → ${s.rules_out} out · ${s.conditions} conditions · ${s.elapsed_ms}ms`
      : "";
    renderVerdict(result);
    renderDependencies(result.dependencies);
    renderConvertDiagnostics(result);
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "Convert";
  }
});


/* ---------------------------------------------------------- dependencies */
/* What the analyst has to know before this output goes anywhere. Ordered by
   severity, because the blockers are the ones that make a rule silently
   wrong rather than obviously broken. */

const DEP_GROUPS = [
  { severity: "blocker", label: "Must resolve", hint: "deploying as-is means the rule is wrong or dead" },
  { severity: "attention", label: "Confirm before deploy", hint: "likely to bite, check it" },
  { severity: "info", label: "For your information", hint: "context, no action needed" },
];

const KIND_LABEL = {
  applied: "changed for you",
  confirm: "verify",
  manual: "needs hand work",
};

/* The verdict band.
   Everything else in this interface is quiet so that this is not. An analyst
   reading a conversion has exactly one decision to make -- can this be
   deployed -- and the whole tool exists because a rule can look healthy and
   be silently dead. So the band answers that in a sentence, in plain
   language, before any of the detail. */

function renderVerdict(result) {
  const host = $("#convert-verdict");
  const report = result && result.dependencies;
  if (!report || !report.items) { host.hidden = true; return; }
  const counts = report.counts || {};
  const blockers = counts.blocker || 0;
  const confirms = counts.attention || 0;
  const rules = (result.stats && result.stats.rules_out) || 0;

  let state, headline, detail;
  if (blockers) {
    state = "stop";
    headline = blockers === 1
      ? "One thing must be resolved before this is deployed"
      : `${blockers} things must be resolved before this is deployed`;
    detail = "As it stands, at least one rule is wrong or will never fire.";
  } else if (confirms) {
    state = "check";
    headline = confirms === 1 ? "One thing to confirm" : `${confirms} things to confirm`;
    detail = "Nothing is known to be broken. These are the assumptions worth testing first.";
  } else {
    state = "clear";
    headline = "Nothing flagged";
    detail = "Still test it against a real log before you trust it.";
  }

  host.hidden = false;
  host.className = `verdict ${state}`;
  host.innerHTML = `
    <div class="verdict-mark" aria-hidden="true"></div>
    <div class="verdict-text">
      <p class="verdict-headline">${esc(headline)}</p>
      <p class="verdict-detail">${esc(detail)}</p>
    </div>
    <dl class="verdict-counts">
      <div><dt>rules written</dt><dd>${rules || "&ndash;"}</dd></div>
      <div><dt>must resolve</dt><dd class="${blockers ? "n-stop" : ""}">${blockers}</dd></div>
      <div><dt>to confirm</dt><dd class="${confirms ? "n-check" : ""}">${confirms}</dd></div>
    </dl>`;
}

function renderDependencies(report) {
  const host = $("#convert-dependencies");
  if (!report || !report.items || !report.items.length) {
    host.innerHTML = "";
    return;
  }
  const counts = report.counts || {};
  let html = `<div class="deps-head">
    <h3>Dependencies</h3>
    <span class="deps-route">${esc(report.source_format)} &#8594; ${esc(report.target_format)}</span>
    <span class="spacer"></span>
    ${counts.blocker ? `<span class="count err">${counts.blocker} to resolve</span>` : ""}
    ${counts.attention ? `<span class="count warn">${counts.attention} to confirm</span>` : ""}
    ${counts.info ? `<span class="count info">${counts.info} noted</span>` : ""}
    <button class="btn ghost" id="deps-toggle-all">Collapse all</button>
    <button class="btn ghost" id="copy-deps">Copy as markdown</button>
  </div>`;

  for (const group of DEP_GROUPS) {
    const items = report.items.filter((i) => i.severity === group.severity);
    if (!items.length) continue;
    // Blockers open by default; the rest start collapsed so the whole
    // section fits on screen and you can see what other groups exist.
    const open = group.severity === "blocker";
    html += `<details class="dep-group" data-sev="${group.severity}" ${open ? "open" : ""}>
      <summary class="dep-group-head ${group.severity}">
        <span class="dep-caret" aria-hidden="true"></span>
        <span class="dep-group-title">${group.label}</span>
        <span class="dep-group-count">${items.length}</span>
        <span class="dep-group-hint">${group.hint}</span>
      </summary>
      <div class="dep-group-body">`;
    for (const item of items) {
      const rules = item.rules || [];
      html += `<details class="dep ${item.severity}">
        <summary class="dep-line">
          <span class="dep-caret" aria-hidden="true"></span>
          <code class="dep-code">${esc(item.code)}</code>
          <span class="dep-kind">${esc(KIND_LABEL[item.kind] || item.kind)}</span>
          <span class="dep-note">${esc(item.note)}</span>
          ${rules.length ? `<span class="dep-count">${rules.length} rule${rules.length > 1 ? "s" : ""}</span>` : ""}
        </summary>
        <div class="dep-body">
          ${item.detail ? `<div class="dep-detail">${esc(item.detail)}</div>` : ""}
          ${rules.length ? `<div class="dep-rules">${rules.map((r) =>
              `<code>${esc(r)}</code>`).join(" ")}</div>` : ""}
        </div>
      </details>`;
    }
    html += "</div></details>";
  }
  host.innerHTML = html;

  $("#copy-deps").addEventListener("click", async () => {
    await navigator.clipboard.writeText(dependenciesAsMarkdown(report));
    toast("Dependencies copied as markdown");
  });

  const toggle = $("#deps-toggle-all");
  toggle.addEventListener("click", () => {
    const groups = $$("details.dep-group", host);
    const anyOpen = groups.some((g) => g.open);
    groups.forEach((g) => { g.open = !anyOpen; });
    if (anyOpen) $$("details.dep", host).forEach((d) => { d.open = false; });
    toggle.textContent = anyOpen ? "Expand all" : "Collapse all";
  });
}

function dependenciesAsMarkdown(report) {
  let out = `# Dependencies\n\nConversion: \`${report.source_format}\` to \`${report.target_format}\`\n`;
  for (const group of DEP_GROUPS) {
    const items = report.items.filter((i) => i.severity === group.severity);
    if (!items.length) continue;
    out += `\n## ${group.label}\n\n`;
    for (const item of items) {
      out += `- **${item.code}** (${item.kind}) ${item.note}\n`;
      if (item.detail) out += `  - Check: ${item.detail}\n`;
      if (item.rules && item.rules.length) out += `  - Affects: ${item.rules.join(", ")}\n`;
    }
  }
  return out;
}

function renderConvertDiagnostics(result) {
  const host = $("#convert-diagnostics");
  const errors = result.errors || [];
  const warnings = result.warnings || [];
  const unmapped = (result.stats && result.stats.unmapped_fields) || [];

  if (!errors.length && !warnings.length && !unmapped.length) {
    host.innerHTML = `<div class="diag-head"><span class="count ok">Clean conversion</span>
      <span style="color:var(--muted)">Nothing needed a human decision. Still review the output before it reaches a manager.</span></div>`;
    return;
  }

  let html = `<div class="diag-head">
    ${errors.length ? `<span class="count err">${errors.length} errors</span>` : ""}
    ${warnings.length ? `<span class="count warn">${warnings.length} need review</span>` : ""}
    ${unmapped.length ? `<span class="count info">${unmapped.length} unmapped fields</span>` : ""}
  </div>`;

  errors.forEach((message) => {
    html += `<div class="diag"><span class="sev error">error</span><span class="where">conversion</span>
      <div>${esc(message)}</div></div>`;
  });
  warnings.forEach((message) => {
    html += `<div class="diag"><span class="sev warning">review</span><span class="where">conversion</span>
      <div>${esc(message)}</div></div>`;
  });
  if (unmapped.length) {
    html += `<div class="diag"><span class="sev info">mapping</span><span class="where">field map</span>
      <div>No Wazuh field name is known for ${unmapped.map((f) => `<code>${esc(f)}</code>`).join(", ")}.
      <div class="fix">Add them to config/fieldmaps/ so the next conversion resolves them, then confirm the decoder
      actually produces those fields with a Log test.</div></div></div>`;
  }
  host.innerHTML = html;
}

$("#copy-output").addEventListener("click", async () => {
  const text = $("#output").textContent;
  if (!text) return;
  try { await navigator.clipboard.writeText(text); toast("Output copied"); }
  catch (_) { toast("Copy blocked by the browser; select the text instead", true); }
});

$("#download-output").addEventListener("click", () => {
  const text = $("#output").textContent;
  if (!text) return;
  const format = $("#dst-format").value;
  const name = format === "wazuh-xml" ? "sigmaforge_rules.xml" : "sigmaforge_rules.yml";
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  link.click();
  URL.revokeObjectURL(url);
});

/* file drop onto the input pane */
const inputArea = $("#input");
["dragover", "dragenter"].forEach((event) =>
  inputArea.addEventListener(event, (e) => { e.preventDefault(); inputArea.style.outline = "2px solid var(--signal)"; })
);
["dragleave", "drop"].forEach((event) =>
  inputArea.addEventListener(event, () => { inputArea.style.outline = ""; })
);
inputArea.addEventListener("drop", async (e) => {
  e.preventDefault();
  const file = e.dataTransfer.files[0];
  if (!file) return;
  inputArea.value = await file.text();
  detectFormat();
});

/* -------------------------------------------------------------- explore */

$("#load-rules").addEventListener("click", () => $("#rules-file").click());

$("#rules-file").addEventListener("change", async (e) => {
  const files = Array.from(e.target.files || []);
  if (!files.length) return;
  const payload = { files: [], replace: true };
  for (const file of files) payload.files.push({ name: file.name, content: await file.text() });
  await loadWorkspace(payload);
});

$("#load-path").addEventListener("click", async () => {
  const path = $("#path-input").value.trim();
  if (!path) { toast("Enter a path first", true); return; }
  await loadWorkspace({ paths: [path], replace: true });
});

async function loadWorkspace(payload) {
  try {
    const summary = await api("/api/workspace/load", { method: "POST", body: JSON.stringify(payload) });
    if (summary.errors && summary.errors.length) summary.errors.forEach((e) => toast(e, true));
    toast(`${summary.rules} rules loaded from ${summary.sources.length} file(s)`);
    state.summary = summary;
    state.lint = null;
    renderScopeHint();
    await refreshGraph();
  } catch (error) {
    toast(error.message, true);
  }
}

async function refreshGraph() {
  try {
    state.graph = await api("/api/workspace/graph");
    if (!state.lint) {
      state.lint = await api("/api/workspace/lint");
      state.flagged = new Set(
        state.lint.findings.filter((f) => f.severity === "error" && f.rule_id).map((f) => f.rule_id)
      );
    }
    renderDomains();
    renderTree();
  } catch (error) {
    toast(error.message, true);
  }
}

function renderDomains() {
  const graph = state.graph;
  const host = $("#domain-list");
  if (!graph || !graph.nodes.length) {
    host.innerHTML = `<div class="empty"><b>No rules loaded</b>Load local_rules.xml, a whole rules directory, or a folder of Sigma files.</div>`;
    return;
  }
  const entries = Object.entries(graph.domains).sort((a, b) => b[1].length - a[1].length);
  let html = `<div class="side-sec"><h3>Loaded set</h3>
    <div style="font-family:var(--mono);font-size:11.5px;color:var(--muted);line-height:1.8">
      ${graph.stats.rules} rules<br>
      ${graph.stats.edges} dependency edges<br>
      <span style="color:${graph.stats.dangling ? "var(--warn)" : "var(--faint)"}">${graph.stats.dangling} references outside the set</span>
    </div></div>
    <div class="side-sec"><h3>Use-case domains</h3>`;
  html += `<button class="domain" data-domain="" aria-pressed="${state.domainFilter === null}">
    <span>All domains</span><span class="n">${graph.stats.rules}</span></button>`;
  for (const [name, members] of entries) {
    html += `<button class="domain" data-domain="${esc(name)}" aria-pressed="${state.domainFilter === name}">
      <span>${esc(name)}</span><span class="n">${members.length}</span></button>`;
  }
  html += `</div>`;
  host.innerHTML = html;
  $$(".domain", host).forEach((btn) =>
    btn.addEventListener("click", () => {
      state.domainFilter = btn.dataset.domain || null;
      renderDomains();
      renderTree();
    })
  );
}

$("#tree-filter").addEventListener("input", (e) => {
  state.textFilter = e.target.value.trim().toLowerCase();
  renderTree();
});

$("#export-format").addEventListener("change", async (e) => {
  const format = e.target.value;
  if (!format) return;
  e.target.value = "";
  try {
    const text = await api(`/api/workspace/export/${format}`);
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const extension = format === "wazuh-xml" ? "xml" : "yml";
    Object.assign(document.createElement("a"), { href: url, download: `sigmaforge-export.${extension}` }).click();
    URL.revokeObjectURL(url);
    toast(`Exported as ${format}`);
  } catch (error) {
    toast(error.message, true);
  }
});

/* ---- tree layout -------------------------------------------------------
   Depth is distance from a root along parent edges, drawn left to right so
   long correlation chains stay readable. Children are stacked vertically
   within their parent's band. Written by hand rather than with a graph
   library so the whole thing stays dependency-free. */

const NODE_W = 250, NODE_H = 46, GAP_X = 96, GAP_Y = 12, PAD = 28;

function renderTree() {
  const svg = $("#tree");
  const graph = state.graph;
  if (!graph || !graph.nodes.length) {
    svg.setAttribute("viewBox", "0 0 600 200");
    svg.innerHTML = `<text x="24" y="40" class="lane-label">Load a ruleset to draw its dependency tree.</text>`;
    return;
  }

  const visible = new Set(
    graph.nodes
      .filter((n) => !state.domainFilter || n.domain === state.domainFilter)
      .filter((n) => !state.textFilter || matchesFilter(n))
      .map((n) => n.id)
  );
  // Keep ancestors of visible nodes so chains never appear cut off.
  const parents = new Map();
  graph.edges.forEach((e) => {
    if (!parents.has(e.target)) parents.set(e.target, []);
    parents.get(e.target).push(e.source);
  });
  let frontier = Array.from(visible);
  while (frontier.length) {
    const next = [];
    frontier.forEach((id) => (parents.get(id) || []).forEach((p) => {
      if (!visible.has(p)) { visible.add(p); next.push(p); }
    }));
    frontier = next;
  }

  const nodes = graph.nodes.filter((n) => visible.has(n.id));
  const edges = graph.edges.filter((e) => visible.has(e.source) && visible.has(e.target));
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const children = new Map();
  const hasParent = new Set();
  edges.forEach((e) => {
    if (!children.has(e.source)) children.set(e.source, []);
    children.get(e.source).push(e);
    hasParent.add(e.target);
  });

  const roots = nodes.filter((n) => !hasParent.has(n.id)).map((n) => n.id).sort();
  const placed = new Map();
  let cursorY = PAD;
  const seen = new Set();

  function place(id, depth) {
    if (seen.has(id)) return null;
    seen.add(id);
    const kids = (children.get(id) || []).filter((e) => !seen.has(e.target));
    const start = cursorY;
    const childCenters = [];
    kids.forEach((edge) => {
      const center = place(edge.target, depth + 1);
      if (center !== null) childCenters.push(center);
    });
    let y;
    if (childCenters.length) {
      y = (childCenters[0] + childCenters[childCenters.length - 1]) / 2;
    } else {
      y = cursorY + NODE_H / 2;
      cursorY += NODE_H + GAP_Y;
    }
    // Avoid overlapping a node onto its own subtree band.
    if (childCenters.length && y - NODE_H / 2 < start) y = start + NODE_H / 2;
    placed.set(id, { x: PAD + depth * (NODE_W + GAP_X), y, depth });
    return y;
  }

  roots.forEach((id) => { place(id, 0); cursorY += GAP_Y * 2; });
  nodes.forEach((n) => { if (!placed.has(n.id)) place(n.id, 0); });

  const width = Math.max(...Array.from(placed.values()).map((p) => p.x)) + NODE_W + PAD;
  const height = Math.max(...Array.from(placed.values()).map((p) => p.y)) + NODE_H + PAD;
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("width", width);
  svg.setAttribute("height", height);

  let markup = "";
  edges.forEach((edge) => {
    const from = placed.get(edge.source), to = placed.get(edge.target);
    if (!from || !to) return;
    const x1 = from.x + NODE_W, y1 = from.y, x2 = to.x, y2 = to.y;
    const mid = x1 + Math.max(24, (x2 - x1) / 2);
    markup += `<path class="link ${edge.kind}${edge.dangling ? " dangling" : ""}"
      d="M${x1} ${y1} H${mid} V${y2} H${x2}" />`;
  });

  nodes.forEach((node) => {
    const pos = placed.get(node.id);
    if (!pos) return;
    const classes = ["node-box"];
    if (node.external) classes.push("external");
    if (state.flagged.has(node.id)) classes.push("flagged");
    if (state.selected === node.id) classes.push("selected");
    const top = pos.y - NODE_H / 2;
    const meta = [
      node.external ? "outside set" : `L${node.level}`,
      node.has_correlation ? "correlated" : null,
      node.condition_count ? `${node.condition_count} cond` : "no conditions",
      node.mitre.length ? node.mitre.join(" ") : null,
    ].filter(Boolean).join("  ·  ");
    markup += `<g class="${classes.join(" ")}" data-id="${esc(node.id)}" tabindex="0" role="button"
        aria-label="Rule ${esc(node.id)}: ${esc(node.label)}">
      <rect class="node-bg" x="${pos.x}" y="${top}" width="${NODE_W}" height="${NODE_H}" rx="2"/>
      <rect x="${pos.x}" y="${top}" width="3" height="${NODE_H}" fill="${levelColor(node.level)}"/>
      <text class="node-id" x="${pos.x + 12}" y="${top + 17}">${esc(node.id)}</text>
      <text class="node-label" x="${pos.x + 12}" y="${top + 30}">${esc(clip(node.label, 34))}</text>
      <text class="node-meta" x="${pos.x + 12}" y="${top + 41}">${esc(clip(meta, 42))}</text>
    </g>`;
  });

  svg.innerHTML = markup;
  $$(".node-box", svg).forEach((group) => {
    const open = () => selectRule(group.dataset.id);
    group.addEventListener("click", open);
    group.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
  });
}

function matchesFilter(node) {
  const needle = state.textFilter;
  return (
    node.id.toLowerCase().includes(needle) ||
    node.label.toLowerCase().includes(needle) ||
    node.groups.join(" ").toLowerCase().includes(needle) ||
    node.mitre.join(" ").toLowerCase().includes(needle)
  );
}

function clip(text, max) {
  return text.length > max ? text.slice(0, max - 1) + "…" : text;
}

async function selectRule(id) {
  state.selected = id;
  renderTree();
  const drawer = $("#rule-drawer");
  if (id.startsWith("group:")) {
    drawer.innerHTML = `<h2>${esc(id)}</h2><div class="sub">group referenced but not defined in this set</div>
      <div class="notice">Rules in this group live outside what you loaded — most likely the stock ruleset in
      <code>/var/ossec/ruleset/rules</code>. Load that directory alongside your local rules to resolve the chain.</div>`;
    return;
  }
  try {
    const rule = await api(`/api/workspace/rule/${encodeURIComponent(id)}`);
    drawer.innerHTML = renderDrawer(rule);
  } catch (error) {
    drawer.innerHTML = `<div class="notice err">${esc(error.message)}</div>`;
  }
}

function renderDrawer(rule) {
  const conditions = rule.conditions.length
    ? rule.conditions.map((c) => `<div class="cond">${c.negate ? '<span class="neg">NOT </span>' : ""}
        ${esc(c.field)} <span class="op">${esc(c.operator)}</span> ${esc(clip(c.values.join(" | "), 90))}</div>`).join("")
    : `<div class="cond" style="color:var(--muted)">No field conditions. This rule fires on everything its parent matches.</div>`;

  const correlation = rule.correlation
    ? `<h3>Correlation</h3><dl class="kv">
        ${rule.correlation.frequency ? `<dt>threshold</dt><dd>${rule.correlation.frequency} in ${rule.correlation.timeframe || "?"}s</dd>` : ""}
        ${rule.correlation.if_matched_sid ? `<dt>counts</dt><dd>rule ${esc(rule.correlation.if_matched_sid)}</dd>` : ""}
        ${rule.correlation.if_matched_group ? `<dt>counts</dt><dd>group ${esc(rule.correlation.if_matched_group)}</dd>` : ""}
        ${rule.correlation.same_fields.length ? `<dt>grouped by</dt><dd>${esc(rule.correlation.same_fields.join(", "))}</dd>` : ""}
      </dl>`
    : "";

  const findings = rule.findings.length
    ? `<h3>Checks</h3>` + rule.findings.map((f) =>
        `<div class="notice${f.severity === "error" ? " err" : ""}">
          <b style="color:var(--text)">${esc(f.code)} ${esc(f.message)}</b>
          ${f.detail ? `<div style="margin-top:4px">${esc(f.detail)}</div>` : ""}
          ${f.fix ? `<div style="margin-top:4px;color:var(--link)">${esc(f.fix)}</div>` : ""}
        </div>`).join("")
    : "";

  const downstream = rule.downstream.length
    ? `<h3>Downstream (${rule.downstream.length})</h3>
       <div style="font-family:var(--mono);font-size:11.5px;color:var(--muted)">
         Changing this rule affects: ${rule.downstream.map((d) => esc(d)).join(", ")}</div>`
    : `<h3>Downstream</h3><div style="color:var(--faint);font-size:12px">Nothing depends on this rule.</div>`;

  return `
    <h2>${esc(rule.description || rule.id)}</h2>
    <div class="sub">rule ${esc(rule.id)} · ${esc(rule.source)}${rule.line ? ` line ${rule.line}` : ""}</div>
    <span class="chip ${levelClass(rule.level)}">level ${rule.level}</span>
    ${rule.mitre.map((m) => `<span class="chip">${esc(m)}</span>`).join("")}
    <dl class="kv" style="margin-top:12px">
      <dt>if_sid</dt><dd>${esc(rule.parent_sid || "—")}</dd>
      <dt>if_group</dt><dd>${esc(rule.parent_group || "—")}</dd>
      <dt>groups</dt><dd>${esc(rule.groups.join(", ") || "—")}</dd>
    </dl>
    <h3>Conditions (all must match)</h3>
    ${conditions}
    ${correlation}
    ${findings}
    ${downstream}
    ${rule.xml ? `<h3>Source</h3><pre class="code" style="max-height:240px;padding:10px;border:1px solid var(--line)">${esc(rule.xml)}</pre>` : ""}
  `;
}

/* ---------------------------------------------------------------- check */

$("#run-lint").addEventListener("click", runLint);
$("#sev-filter").addEventListener("change", () => renderLint());

async function runLint() {
  try {
    state.lint = await api("/api/workspace/lint");
    state.flagged = new Set(
      state.lint.findings.filter((f) => f.severity === "error" && f.rule_id).map((f) => f.rule_id)
    );
    renderLint();
  } catch (error) {
    toast(error.message, true);
  }
}

function renderLint() {
  const host = $("#lint-results");
  const report = state.lint;
  if (!report) return;
  if (!report.summary.checked) {
    host.innerHTML = `<div class="empty"><b>No rules loaded</b>Go to Explore and load a ruleset first.</div>`;
    $("#lint-summary").textContent = "";
    return;
  }
  const ranks = { info: 0, warning: 1, error: 2 };
  const minimum = ranks[$("#sev-filter").value];
  const findings = report.findings.filter((f) => ranks[f.severity] >= minimum);

  $("#lint-summary").innerHTML =
    `<span class="count err">${report.summary.errors} errors</span> &nbsp;
     <span class="count warn">${report.summary.warnings} warnings</span> &nbsp;
     <span class="count info">${report.summary.info} info</span> &nbsp;
     <span style="color:var(--faint)">across ${report.summary.checked} rules</span>`;

  if (!findings.length) {
    host.innerHTML = `<div class="empty"><b>Nothing to report at this level</b>Lower the filter to see informational findings.</div>`;
    return;
  }

  const order = { error: 0, warning: 1, info: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || String(a.rule_id).localeCompare(String(b.rule_id)));

  host.innerHTML = findings.map((f) => `
    <div class="diag">
      <span class="sev ${f.severity}">${f.severity}</span>
      <span class="where">${f.rule_id ? `rule ${esc(f.rule_id)}` : "ruleset"}${f.line ? `:${f.line}` : ""}</span>
      <div>
        <div><code>${esc(f.code)}</code> ${esc(f.message)}</div>
        ${f.detail ? `<div class="detail">${esc(f.detail)}</div>` : ""}
        ${f.fix ? `<div class="fix">${esc(f.fix)}</div>` : ""}
      </div>
    </div>`).join("");
}

/* -------------------------------------------------------------- logtest */

$("#run-logtest").addEventListener("click", async () => {
  const log = $("#raw-log").value.trim();
  if (!log) { toast("Paste a log line first", true); return; }
  const button = $("#run-logtest");
  button.disabled = true;
  button.textContent = "Testing…";
  try {
    const result = await api("/api/logtest", {
      method: "POST",
      body: JSON.stringify({
        log,
        log_format: $("#log-format").value,
        location: $("#location").value,
        backend: $("#backend").value,
        rules_content: $("#scratch-rules").value.trim() || null,
      }),
    });
    renderLogtest(result);
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "Test log";
  }
});

function renderLogtest(result) {
  const host = $("#logtest-result");
  if (!result.ok) {
    host.innerHTML = `<div class="notice err"><b>${esc(result.backend)} backend failed</b><br>${esc(result.error)}</div>`;
    return;
  }

  let html = `<div class="result-block">
    <h3>Engine</h3>
    <div style="font-family:var(--mono);font-size:12px">${esc(result.backend)}${result.approximate ? " · approximate" : ""}</div>
  </div>`;

  if (!result.approximate) {
    html += `<div class="result-block"><h3>Decoder</h3>`;
    html += result.decoder
      ? `<div class="verdict hit">${esc(result.decoder)}</div>`
      : `<div class="verdict miss">No decoder claimed this line</div>
         <div style="color:var(--muted);font-size:12.5px">Every rule that reads a decoded field is unreachable for
         this log until a decoder extracts it. Fix the decoder before touching the rule.</div>`;
    html += `</div>`;

    const fields = Object.entries(result.fields || {});
    if (fields.length) {
      html += `<div class="result-block"><h3>Decoded fields (${fields.length})</h3>` +
        fields.map(([k, v]) => `<div class="field-row"><span>${esc(k)}</span><span>${esc(v)}</span></div>`).join("") +
        `</div>`;
    }
  }

  html += `<div class="result-block"><h3>Rule</h3>`;
  if (result.rule_id) {
    html += `<div class="verdict hit">${esc(result.rule_id)} · level ${result.rule_level}</div>
             <div style="color:var(--muted);font-size:13px">${esc(result.rule_description || "")}</div>
             ${result.groups.length ? `<div style="margin-top:6px">${result.groups.map((g) => `<span class="chip">${esc(g)}</span>`).join("")}</div>` : ""}`;
  } else if (result.candidates && result.candidates.length) {
    html += `<div class="verdict partial">No rule matched completely</div>
             <div style="color:var(--muted);font-size:12.5px;margin-bottom:10px">Closest candidates, with the
             conditions that failed. A single unmatched condition is usually a case mismatch or a field the
             decoder never produced.</div>`;
    html += result.candidates.map((c) => `
      <div class="candidate ${c.complete ? "full" : ""}">
        <div><b style="font-family:var(--mono)">${esc(c.rule_id)}</b> · L${c.level} · ${esc(c.description || "")}</div>
        <div style="color:var(--muted);font-size:11.5px">${c.matched}/${c.total} conditions matched${c.parent ? ` · under ${esc(c.parent)}` : ""}</div>
        ${(c.unmatched || []).slice(0, 4).map((m) => `<div style="font-family:var(--mono);font-size:11px;color:var(--warn)">
            unmatched: ${esc(m.field)} ${esc(m.operator)} ${esc(clip(m.values.join(" | "), 60))}</div>`).join("")}
        <div class="bar"><i style="width:${Math.round((c.matched / Math.max(1, c.total)) * 100)}%"></i></div>
      </div>`).join("");
  } else {
    html += `<div class="verdict miss">No rule matched</div>`;
  }
  html += `</div>`;

  (result.messages || []).forEach((message) => {
    html += `<div class="notice">${esc(message)}</div>`;
  });
  host.innerHTML = html;
}

/* ----------------------------------------------------------------- boot */

(async function boot() {
  try {
    const health = await api("/api/health");
    $("#version").textContent = "v" + health.version;
    const socketUp = health.logtest.socket.available;
    const apiUp = health.logtest.api.configured;
    $("#engine-dot").className = "dot " + (socketUp || apiUp ? "live" : "approx");
    $("#engine-label").textContent = socketUp ? "manager" : apiUp ? "api" : "offline";
    $("#engine-label").title = socketUp
      ? `Connected to ${health.logtest.socket.path}`
      : apiUp
      ? `Using the Wazuh API at ${health.logtest.api.url}`
      : "No Wazuh engine reachable. Log tests will use pattern matching only.";
    if (health.workspace.rules) {
      state.summary = await api("/api/workspace");
      await refreshGraph();
    }
    renderScopeHint();
  } catch (_) {
    toast("Backend is not responding", true);
  }
})();
