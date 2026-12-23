/* The whole ruleset at once: what converts, what is lost, what to do first. */
import { $, $$, STATUS, api, applySizes, cached, copyText, drawerHead, esc, getMigration, highlight, loaded, migrationOptions, num,
  openDrawer, percent, plural, saveCsv, statusTag, store, toast } from "./core.js";
import { edit } from "./convert.js";
import { loadPanel } from "./load.js";

const body = $("#migrate-body");
const PAGE = 100;
const CLASSES = ["converted", "monitor", "todo", "gap", "defect"];
const view = { q: "", status: "", reason: "", confirm: false, from: "", sort: "", down: false, shown: PAGE, open: "" };
let data = null;
let listed = [];             // the rules in the table, all pages, in order
let weights = null;          // { counts: Map(id -> alerts), name }

function links() {
  $("#download-bundle").href = `api/migration/bundle?${migrationOptions()}&own_only=${scope() === "own"}`;
  $("#rail-coverage").href = `api/migration/coverage?${migrationOptions()}`;
}
/* Wazuh 5 brings its own version of the stock rules, so with both loaded the download starts as yours alone. */
const mixed = () => Boolean(data && sum(data.summary.own) && sum(data.summary.stock));
const scope = () => (mixed() ? $("#download-scope").value : "all");

export function forget() { data = null; weights = null; Object.assign(view, { q: "", status: "", reason: "", confirm: false, from: "", sort: "", shown: PAGE, open: "" });
  store.sysmonTags = false; links(); }

export async function render() {
  $("#migrate-actions").hidden = !loaded();
  if (!loaded()) { loadPanel(body); return; }
  if (!data) body.innerHTML = `<p class="busy">Converting ${plural(store.summary.rules, "rule")}…</p>`;
  const version = store.version;
  try {
    const next = await getMigration();
    if (version !== store.version) return;
    data = next;
    draw();
  } catch (error) {
    body.innerHTML = `<div class="notice err">${esc(error.message)}</div>`;
  }
}

/* ------------------------------------------------------------------- the page */

function draw() {
  const s = data.summary;
  $("#opt-scope").hidden = !mixed();
  links();
  if (!s.can_alert && s.native) {
    body.innerHTML = `${readErrors(s)}<section class="panel" aria-label="Result"><div class="headline">
        <div class="hero">${num(s.native)}</div>
        <p class="say">${s.native === 1 ? "rule is a Wazuh 5 rule already" : "rules are Wazuh 5 rules already"}, so there is nothing to convert.
          <small>They are shown as they are. Their ATT&amp;CK coverage is under ATT&amp;CK coverage in the menu.</small></p></div></section>
      <section class="panel" id="rules-panel"><div class="table-tools"><h2>Rules</h2>
        <label class="field"><span>Find</span><input type="search" id="row-q" size="26" placeholder="title, file or integration"></label>
        <select id="row-status" hidden><option value=""></option></select><select id="row-reason" hidden><option value=""></option></select>
      </div><div class="table-wrap" id="rows"></div></section>`;
    applySizes(body);
    $("#row-q").value = view.q;
    bind();
    rows();
    return;
  }
  if (!s.can_alert) {
    body.innerHTML = `${readErrors(s)}<div class="panel empty"><b>None of these rules can alert</b>
      All ${plural(s.silent, "rule")} are level 0 or marked noalert, so there is nothing to convert.</div>`;
    return;
  }
  body.innerHTML = `
    ${readErrors(s)}
    <section class="panel" aria-label="Result">
      <div class="headline">
        <div class="hero">${percent(s.counts.converted, s.can_alert)}</div>
        <p class="say">${num(s.counts.converted)} of the ${num(s.can_alert)} rules that can alert convert to Wazuh 5.
          <small>Leaving out what Wazuh ${esc(s.target)} cannot express, it is
          ${percent(s.counts.converted, s.counts.converted + s.counts.todo)}.
          ${s.monitors ? `Another ${plural(s.monitors, "rule")} that ${s.monitors === 1 ? "counts events becomes an alerting monitor" : "count events become alerting monitors"}.` : ""}
          ${s.silent ? `${plural(s.silent, "rule")} never alert in Wazuh 4 and are not counted.` : ""}
          ${s.native ? `${plural(s.native, "rule")} ${s.native === 1 ? "is a Wazuh 5 rule" : "are Wazuh 5 rules"} already and not counted.` : ""}</small></p>
      </div>
      ${sides(s)}
      <div id="weighed">${weighed()}</div>
      <ul class="legend">${CLASSES.map((c) => `<li><i class="swatch fill-${c}"></i>${STATUS[c].word}</li>`).join("")}
        ${weights ? `<li><i class="swatch fill-unknown"></i>Not in these rules</li>` : ""}</ul>
    </section>
    ${repair(s)}
    <div class="two">
      <section class="panel"><h2>Why rules do not convert</h2>${reasons(s)}</section>
      <section class="panel"><h2>Before you load them</h2><div id="first-steps">${firstSteps(s)}</div></section>
    </div>
    <section class="panel" id="rules-panel">
      <div class="table-tools"><h2>Rules</h2>
        <label class="field"><span>Find</span><input type="search" id="row-q" size="26" placeholder="id, title, file or field"></label>
        ${sum(s.own) && sum(s.stock) ? `<label class="field"><span>From</span><select id="row-from"><option value="">all</option>
          <option value="own">your own rules</option><option value="stock">Wazuh's stock rules</option></select></label>` : ""}
        <label class="field"><span>Result</span><select id="row-status"><option value="">all</option>
          ${[...CLASSES, "silent", ...(s.native ? ["native"] : [])].map((c) => `<option value="${c}">${STATUS[c].word}</option>`).join("")}</select></label>
        <label class="field"><span>Reason</span><select id="row-reason"><option value="">any</option>
          ${s.reasons.map((r) => `<option value="${r.key}">${esc(r.label)}</option>`).join("")}</select></label>
      </div>
      <div class="table-wrap" id="rows"></div>
    </section>`;
  applySizes(body);
  $("#row-q").value = view.q;
  bind();
  rows();
}

const readErrors = (s) => (s.read_errors.length ? `<div class="notice err" role="alert">
  <b>${plural(s.read_errors.length, "file")} could not be read.</b> Those rules are missing from every number below.
  <ul>${s.read_errors.slice(0, 8).map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div>` : "");

const sum = (counts) => CLASSES.reduce((n, c) => n + counts[c], 0);

/* Wazuh 5 brings rules of its own, so the share of the site's rules says more than the share of everything. */
function sides(s) {
  const parts = [["own", "Your own rules"], ["stock", "Wazuh's stock rules"]].filter(([key]) => sum(s[key]));
  if (parts.length < 2) return `<div class="bar-title">By rule</div>${segments(s.counts, s.can_alert, "rule")}`;
  return parts.map(([key, label]) => {
    const total = sum(s[key]);
    const carried = s[key].converted + s[key].monitor;
    return `<div class="bar-title">${label}
        <span class="muted">${num(carried)} of ${num(total)} carry over${s[key].monitor ? ", monitors included" : ""}</span></div>
      ${segments(s[key], total, "rule", CLASSES, key)}`;
  }).join("");
}

function repair(s) {
  if (!s.repairable) return "";
  const on = store.sysmonTags;
  return `<section class="panel repair" aria-label="Repair">
    <div><h2>${on ? `${plural(s.repairable, "rule")} repaired` : `${plural(s.repairable, "rule")} can be repaired`}</h2>
      <p>They test the ATT&amp;CK technique that another rule reported, which never matches in Wazuh 4 or 5. Sysmon can write
      the technique into the event itself, and the repaired rules test that.</p>
      <p class="muted">${on ? "Check first that" : "This only helps if"} your Sysmon configuration puts <code>technique_id=T…</code>
      in RuleName.${on ? " Without it these rules load and never fire." : ""}</p></div>
    <button class="btn" type="button" id="toggle-repair" aria-pressed="${on}">${on ? "Undo the repair" : "Repair them"}</button>
  </section>`;
}

function segments(counts, total, word, classes = CLASSES, from = "") {
  return `<div class="seg" role="group" aria-label="Share of ${word}s by result">${classes.filter((c) => counts[c]).map((c) => {
    const share = counts[c] / total;
    const name = c === "unknown" ? "Not in these rules" : STATUS[c].word;
    const say = `${name}: ${plural(counts[c], word)}, ${percent(counts[c], total)}`;
    return `<button type="button" class="fill-${c}${share < 0.07 ? " slim" : ""}" data-status="${c}" data-from="${from}" data-grow="${counts[c]}"
      data-tip="${say}" aria-label="${say}">${share < 0.07 ? "" : percent(counts[c], total)}</button>`;
  }).join("")}</div>`;
}

function weighed() {
  if (!weights) {
    return `<div class="bar-title">By alert volume
      <span class="muted">Rules that fire daily matter more than rules that never do.</span></div>
      <button class="btn small" type="button" id="pick-alerts">Add alerts.json</button>
      <span class="muted">Counted in this browser. The alerts are not uploaded.</span>`;
  }
  const t = tally();
  return `<div class="bar-title">By alert volume
      <span class="muted">${percent(t.converted, t.total)} of ${plural(t.total, "alert")} in ${esc(weights.name)} came from rules that convert. ${num(t.carried)} of the ${plural(t.rules, "rule")} that raised them carry over</span>
      <button class="link" type="button" id="drop-alerts">Remove</button></div>
    ${segments(t, t.total, "alert", [...CLASSES, "unknown"])}`;
}

function tally() {
  const known = new Map(data.rows.map((r) => [r.id, r.status]));
  const out = { converted: 0, monitor: 0, todo: 0, gap: 0, defect: 0, unknown: 0, total: 0, rules: 0, carried: 0 };
  weights.counts.forEach((n, id) => {
    const status = known.get(id);
    out[CLASSES.includes(status) ? status : "unknown"] += n;
    out.total += n;
    if (known.has(id)) out.rules += 1;
    if (status === "converted" || status === "monitor") out.carried += 1;
  });
  return out;
}

function reasons(s) {
  if (!s.reasons.length) return `<p class="muted">Every rule that can alert converts.</p>`;
  const top = s.reasons[0].rules;
  return `<div class="reasons">${s.reasons.map((r) => `
    <button type="button" data-reason="${r.key}" aria-pressed="${view.reason === r.key}" data-tip="${esc(r.what)}">
      <span>${esc(r.label)}</span>
      <span class="track"><i class="fill-${r.class}" data-width="${(100 * r.rules) / top}"></i></span>
      <span class="n">${num(r.rules)}</span></button>`).join("")}</div>`;
}

const naming = (items) => {
  const names = items.slice(0, 4).map((i) => i.integration);
  if (items.length > 4) names.push(`${items.length - 4} more`);
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
};

function firstSteps(s) {
  const steps = [];
  const load = s.load[scope()];
  if (load.rules > s.draft_limit) {
    steps.push([`Raise the limit of ${num(s.draft_limit)} rules in the draft space`,
      `The download has ${num(load.rules)}. The setting is <code>plugins.content_manager.max_rules</code>, or load them in parts.`]);
  }
  if (load.over_limit.length) {
    steps.push([`Raise the limit of ${s.detector_limit} rules per detector`,
      `${esc(load.over_limit.map((o) => `${o.integration} has ${num(o.rules)}`).join(", "))}. Above the limit Wazuh refuses the
       detector, and that integration raises nothing. The setting is
       <code>plugins.security_analytics.max_rules_per_detector</code>.`]);
  }
  if (load.enable.length) {
    const n = load.enable.reduce((sum, e) => sum + e.rules, 0);
    steps.push([`Enable ${esc(naming(load.enable))}`,
      `Wazuh ${esc(s.target)} ships ${load.enable.length === 1 ? "this integration" : "these integrations"} switched off.
       Until then ${plural(n, "rule")} will load and never fire.`]);
  }
  if (load.monitors) {
    steps.push([`Create ${plural(load.monitors, "monitor")} after the rules`,
      `They are in the <code>monitors</code> folder of the download and count the findings of the rules they name.
       ${load.monitors > s.monitor_limit ? `Wazuh ${esc(s.target)} allows ${num(s.monitor_limit)} until you raise
       <code>plugins.alerting.monitor.max_monitors</code>.` : ""}
       <button class="link" type="button" id="show-monitors">Show them</button>`]);
  }
  if (load.confirm) {
    steps.push([`Review ${plural(load.confirm, "rule")}`,
      `Each rests on an assumption you can confirm, shown in its details.
       <button class="link" type="button" id="show-confirm">Show them</button>`]);
  }
  steps.push(["Create a detector for the rules",
    `Wazuh ${esc(s.target)} creates none for rules in the custom space, and without one they never alert. In the dashboard:
     Ruleset management, Detectors, Create detector.`]);
  steps.push(["Send one known event through",
    `SigmaForge checks the rules, not your server. Confirm once that a match there becomes a finding before you rely on it.`]);
  return `<ul class="todo-list">${steps.map(([title, text]) => `<li><h3>${title}</h3><p>${text}</p></li>`).join("")}</ul>`;
}

function bind() {
  $$(".seg [data-status], .reasons [data-reason]", body).forEach((el) => el.addEventListener("click", () => {
    if (el.dataset.status === "unknown") return;
    if (el.dataset.reason) {
      const off = view.reason === el.dataset.reason;
      filter({ reason: off ? "" : el.dataset.reason, status: "", confirm: false }, !off);
    } else filter({ status: el.dataset.status, from: el.dataset.from || "", reason: "", confirm: false }, true);
  }));
  $("#row-q").addEventListener("input", (e) => filter({ q: e.target.value }));
  $("#row-status").addEventListener("change", (e) => filter({ status: e.target.value, reason: "", confirm: false }));
  if ($("#row-from")) $("#row-from").addEventListener("change", (e) => filter({ from: e.target.value }));
  if ($("#toggle-repair")) $("#toggle-repair").addEventListener("click", () => { store.sysmonTags = !store.sysmonTags; optionsChanged(); });
  $("#row-reason").addEventListener("change", (e) => filter({ reason: e.target.value, status: "", confirm: false }));
  bindSteps();
  if ($("#pick-alerts")) $("#pick-alerts").addEventListener("click", () => {
    const input = $("#alerts-file");
    input.value = "";
    input.onchange = () => input.files[0] && countAlerts(input.files[0]);
    input.click();
  });
  if ($("#drop-alerts")) $("#drop-alerts").addEventListener("click", () => {
    weights = null;
    if (view.sort === "alerts") view.sort = "";
    draw();
  });
}

function bindSteps() {
  const from = scope() === "own" ? "own" : "";
  if ($("#show-confirm")) $("#show-confirm").addEventListener("click", () => filter({ from, confirm: true, status: "", reason: "" }, true));
  if ($("#show-monitors")) $("#show-monitors").addEventListener("click", () => filter({ from, status: "monitor", confirm: false, reason: "" }, true));
}

function filter(change, scroll) {
  Object.assign(view, change, { shown: PAGE });
  $$(".reasons button", body).forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.reason === view.reason)));
  rows();
  if (scroll) $("#rules-panel").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}

/* ------------------------------------------------------------------ the table */

const byId = (a, b) => String(a.id).localeCompare(String(b.id), "en", { numeric: true });
const SORTS = {
  id: byId,
  level: (a, b) => Number(b.level) - Number(a.level) || byId(a, b),
  alerts: (a, b) => (weights.counts.get(b.id) || 0) - (weights.counts.get(a.id) || 0) || byId(a, b),
};

function rows() {
  $("#row-status").value = view.status;
  $("#row-reason").value = view.reason;
  if ($("#row-from")) $("#row-from").value = view.from;
  const q = view.q.trim().toLowerCase();
  let list = data.rows.filter((r) =>
    (!view.from || r.own === (view.from === "own")) && (!view.status || r.status === view.status) && (!view.reason || r.reason_key === view.reason) &&
    (!view.confirm || (r.confirm && r.status === "converted")) &&
    (!q || `${r.id} ${r.title} ${r.file} ${r.integration} ${r.detail}`.toLowerCase().includes(q)));
  const sort = view.sort || (weights ? "alerts" : "id");
  list = list.sort(SORTS[sort]);
  if (view.down) list.reverse();
  listed = list.map((r) => r.key);
  const head = (key, label, cls = "") => `<th class="${cls}" ${sort === key ? `aria-sort="${view.down ? "descending" : "ascending"}"` : ""}>
    <button type="button" data-sort="${key}">${label}${sort === key ? (view.down ? " ↑" : " ↓") : ""}</button></th>`;
  const host = $("#rows");
  if (!list.length) {
    host.innerHTML = `<div class="empty"><b>No rule matches</b><button class="link" type="button" id="clear-filters">Clear the filters</button></div>`;
    $("#clear-filters").addEventListener("click", () => {
      $("#row-q").value = "";
      filter({ q: "", status: "", from: "", reason: "", confirm: false });
    });
    return;
  }
  host.innerHTML = `<table><thead><tr>${head("id", "Rule")}${head("level", "Level", "num")}<th>Title</th><th>Result</th><th>Why, or where it goes</th>
      ${weights ? head("alerts", "Alerts", "num") : ""}</tr></thead>
    <tbody>${list.slice(0, view.shown).map((r) => `<tr data-key="${esc(r.key)}" class="${r.key === view.open ? "on" : ""}">
      <td><button class="rowlink" type="button">${esc(r.id)}</button></td><td class="num">${esc(r.level)}</td>
      <td class="title">${esc(r.title)}</td><td>${statusTag(r.status)}</td>
      <td class="why">${["converted", "native"].includes(r.status) ? `${esc(r.integration)}${r.confirm ? ", to review" : ""}` : esc(r.status === "monitor" ? r.detail : r.reason)}</td>
      ${weights ? `<td class="num">${num(weights.counts.get(r.id))}</td>` : ""}</tr>`).join("")}</tbody></table>
    <div class="more"><span>${view.confirm ? "To review: " : ""}${num(Math.min(view.shown, list.length))} of ${plural(list.length, "rule")}</span>
      ${list.length > view.shown ? `<button class="link" type="button" id="more">Show ${num(Math.min(PAGE, list.length - view.shown))} more</button>` : ""}
      ${view.confirm ? `<button class="link" type="button" id="all-rules">Show all rules</button>` : ""}
      <span class="push"></span><button class="link" type="button" id="save-list">Download this list as CSV</button></div>`;
  $("#save-list").addEventListener("click", () => saveCsv(
    ["rule", "level", "title", "file", "result", "reason", "detail", "integration", ...(weights ? ["alerts"] : [])],
    list.map((r) => [r.id, r.level, r.title, r.file, STATUS[r.status].word, r.reason, r.detail, r.integration,
      ...(weights ? [weights.counts.get(r.id) || 0] : [])]), "sigmaforge-rules.csv"));
  $$("[data-sort]", host).forEach((b) => b.addEventListener("click", () => {
    view.down = sort === b.dataset.sort ? !view.down : false;
    view.sort = b.dataset.sort;
    rows();
  }));
  $$("tbody tr", host).forEach((tr) => tr.addEventListener("click", () => {
    if (!String(getSelection())) openRule(tr.dataset.key);
  }));
  if ($("#more")) $("#more").addEventListener("click", () => { view.shown += PAGE; rows(); });
  if ($("#all-rules")) $("#all-rules").addEventListener("click", () => filter({ confirm: false }));
}

function mark(key) {
  view.open = key;
  $$("#rows tbody tr").forEach((tr) => tr.classList.toggle("on", tr.dataset.key === key));
}

/* ------------------------------------------------------------- one rule, in full */

const ROUTINE = new Set(["ROUTE-CONFIRM"]);

export async function openRule(key) {
  try {
    const r = await cached(`api/migration/rule?key=${encodeURIComponent(key)}&${migrationOptions()}`);
    mark(key);
    const confirm = r.notes.filter((n) => n.severity === "attention" && !ROUTINE.has(n.code));
    const done = r.notes.filter((n) => n.severity === "info");
    const at = listed.indexOf(key);
    const el = openDrawer(`
      ${drawerHead(r.title, `Rule ${esc(r.id)}, level ${esc(r.level)}${r.file ? `, ${esc(r.file)}` : ""}`)}
      ${at >= 0 && listed.length > 1 ? `<nav class="steps" aria-label="Rules in the list">
        <button class="btn small" type="button" data-step="-1" ${at ? "" : "disabled"}>Previous</button>
        <button class="btn small" type="button" data-step="1" ${at < listed.length - 1 ? "" : "disabled"}>Next</button>
        <span class="muted">${num(at + 1)} of ${num(listed.length)}</span></nav>` : ""}
      <section>${statusTag(r.status)}
        ${r.status === "converted" ? `<p>Goes to the <code>${esc(r.integration)}</code> integration.</p>`
        : r.status === "monitor" ? `<p>${esc(r.detail)} A Wazuh 5 rule judges one event, so this is a monitor for the alerting plugin.</p>
          <p class="muted">Create it with <code>POST /_plugins/_alerting/monitors</code>.</p>`
        : r.status === "silent" ? `<p>${esc(r.detail)}</p>`
        : r.status === "native" ? `<p>A Wazuh 5 rule already, shown as it is. It belongs to the <code>${esc(r.integration)}</code> integration.</p>`
        : `<p>${esc(r.what)}</p><p class="muted">${esc(r.detail)}</p>${/then convert again/.test(r.detail) ? "" : `<p><b>What to do:</b> ${esc(r.todo)}</p>`}`}</section>
      ${confirm.length && ["converted", "monitor"].includes(r.status) ? `<section><h3>Confirm</h3><ul class="notes">${confirm.map((n) => `<li>${esc(n.message)}</li>`).join("")}</ul></section>` : ""}
      ${r.yaml ? `<section><h3>Wazuh 5 rule<span class="push"></span><button class="link" type="button" data-copy="yaml">Copy</button></h3>
        <pre class="code block" tabindex="0">${highlight(r.yaml)}</pre></section>` : ""}
      ${r.monitor ? `<section><h3>Alerting monitor<span class="push"></span><button class="link" type="button" data-copy="monitor">Copy</button></h3>
        <pre class="code block" tabindex="0">${highlight(r.monitor)}</pre></section>` : ""}
      ${r.source ? `<section><h3>Wazuh 4 rule<span class="push"></span><button class="link" type="button" id="edit-rule">Edit in Convert</button></h3><pre class="code block" tabindex="0">${highlight(r.source)}</pre></section>` : ""}
      ${done.length && ["converted", "monitor"].includes(r.status) ? `<section><h3>Changed in translation</h3><ul class="notes">${done.map((n) => `<li class="info">${esc(n.message)}</li>`).join("")}</ul></section>` : ""}
      ${r.format === "wazuh-xml" ? `<section><a class="btn small" href="#explore/${encodeURIComponent(r.id)}">Show what depends on it</a></section>` : ""}`,
    { closed: () => mark("") });
    const copy = $("[data-copy]", el);
    if (copy) copy.addEventListener("click", () => copyText(r[copy.dataset.copy], copy.dataset.copy === "monitor" ? "Monitor" : "Rule"));
    if ($("#edit-rule", el)) $("#edit-rule", el).addEventListener("click", () => edit(`<group name="${esc(r.wrapper || "local,")}">\n  ${r.source.trim()}\n</group>\n`));
    $$("[data-step]", el).forEach((b) => b.addEventListener("click", async () => {
      await openRule(listed[listed.indexOf(key) + Number(b.dataset.step)]);
      const again = $(`[data-step="${b.dataset.step}"]`);          // focus stays, so Enter goes on to the next
      if (again && !again.disabled) again.focus();
    }));
    mark(key);
  } catch (error) { toast(error.message, true); }
}

/* ------------------------------------------------------------ weighing by alerts */

async function countAlerts(file) {
  const button = $("#pick-alerts");
  button.disabled = true;
  const counts = new Map();
  const add = (id, n) => counts.set(String(id), (counts.get(String(id)) || 0) + n);
  const take = (line) => {
    const text = line.trim();
    if (text[0] === "{") {
      try {
        const doc = JSON.parse(text);
        const rule = (doc._source || doc).rule;
        if (rule && rule.id) add(rule.id, 1);
      } catch (_) { /* a cut-off line */ }
    } else {
      const m = /^"?(\d+)"?\s*[,;\t]\s*"?(\d+)"?$/.exec(text);
      if (m) add(m[1], Number(m[2]));
    }
  };
  try {
    let read = 0;
    let stream = file.stream().pipeThrough(new TransformStream({
      transform(chunk, out) {
        read += chunk.byteLength;
        button.textContent = `Counting… ${Math.round((100 * read) / file.size)}%`;
        out.enqueue(chunk);
      } }));
    if (/\.gz$/i.test(file.name)) stream = stream.pipeThrough(new DecompressionStream("gzip"));
    const reader = stream.pipeThrough(new TextDecoderStream()).getReader();
    let rest = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      const lines = (rest + value).split("\n");
      rest = lines.pop();
      lines.forEach(take);
    }
    take(rest);
    if (!counts.size) throw new Error("No alerts were found in that file. Use alerts.json with one alert per line, or a CSV of rule,count.");
    weights = { counts, name: file.name };
    draw();
  } catch (error) {
    toast(error.message || "That file could not be read.", true);
    button.disabled = false;
    button.textContent = "Add alerts.json";
  }
}

function optionsChanged() {
  links();
  // The old numbers stay on screen until the new ones are in, so say that they are old.
  body.setAttribute("aria-busy", "true");
  const button = $("#toggle-repair");
  if (button) { button.disabled = true; button.textContent = "Converting…"; }
  render().finally(() => body.removeAttribute("aria-busy"));
}
$("#download-scope").addEventListener("change", () => {
  links();
  $("#first-steps").innerHTML = firstSteps(data.summary);
  bindSteps();
});
$("#child-alerts").addEventListener("change", (e) => { store.childAlerts = e.target.value; optionsChanged(); });
