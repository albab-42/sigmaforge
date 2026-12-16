/* Findings, grouped: forty rules with one mistake is one thing to learn, not forty. */
import { $, $$, cached, esc, loaded, num, plural, saveCsv } from "./core.js";

const TITLES = {
  ID001: "Rule without an id", ID002: "The same id is defined twice", ID003: "Rule id is not a number",
  ID004: "Uses a stock rule's id without overwrite", ID005: "Replaces a stock rule", ID006: "Id outside your configured range",
  ST001: "Level outside 0 to 16", ST002: "No description", ST003: "Placeholder description",
  ST004: "Fires on everything its parent matches", ST005: "Matches every event", ST006: "Counts events but is level 0, so it never alerts",
  ST007: "Both if_sid and if_group are set", RF001: "Parent is not in the loaded rules", RF002: "Parent group has no members here",
  CR001: "Frequency without a time window", CR002: "Time window without a frequency", CR003: "Counts its own matches",
  CR004: "Counts a rule that is not loaded", CR005: "Counts a rule that never alerts", CR006: "Counts a rule whose children take its events",
  CR007: "Groups by a field it does not test", CR008: "Counts its own alerts", RX001: "Pattern does not compile",
  RX002: "Pattern is case-sensitive", RX003: "Pattern matches anything", RX004: "Pattern can be very slow",
  OV001: "Same conditions as another rule", FD001: "Field is unknown to SigmaForge", CY001: "Rules depend on each other in a circle",
  RE001: "No parent can be found, so it never runs",
};
const RANK = { info: 0, warning: 1, error: 2 };
const WORD = { error: "Error", warning: "Warning", info: "Note" };
const SHOWN = 50;

let listed = [];           // the findings on screen

export async function render() {
  const host = $("#lint-results");
  $("#check-csv").hidden = true;
  if (!loaded()) {
    host.innerHTML = `<div class="panel empty"><b>No rules loaded</b>Load your rules with the button on the left to check them.</div>`;
    return;
  }
  host.innerHTML = `<p class="busy">Checking…</p>`;
  let report;
  try { report = await cached("api/workspace/lint"); }
  catch (error) { host.innerHTML = `<div class="notice err">${esc(error.message)}</div>`; return; }

  const least = RANK[$("#sev-filter").value];
  const groups = new Map();
  const q = $("#check-q").value.trim().toLowerCase();
  listed = report.findings.filter((f) => RANK[f.severity] >= least
    && (!q || `${f.rule_id} ${f.source} ${f.message} ${f.detail} ${TITLES[f.code] || ""}`.toLowerCase().includes(q)));
  $("#check-csv").hidden = !listed.length;
  for (const f of listed) {
    const key = `${f.severity}:${f.code}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  const s = report.summary;
  const shipped = s.shipped ? ` Wazuh's own ${num(s.shipped)} rules were read but not checked.` : "";
  const head = s.checked
    ? `<div class="outcome">${s.errors ? plural(s.errors, "error") : "No errors"} <span class="muted">and ${plural(s.warnings, "warning")}
        in ${plural(s.checked, "rule")} of yours.${shipped}</span></div>`
    : `<div class="outcome">Nothing of yours to check <span class="muted">${shipped}</span></div>`;
  const sorted = [...groups.values()].sort((a, b) => RANK[b[0].severity] - RANK[a[0].severity] || b.length - a.length);
  host.innerHTML = head + (sorted.length ? `<div class="finds">${sorted.map((list) => {
    const f = list[0];
    const sameFix = list.every((x) => x.fix === f.fix);
    return `<details><summary><span class="sev ${f.severity}">${WORD[f.severity]}</span><span>${esc(TITLES[f.code] || f.message)}</span>
        <span class="count">${plural(list.length, "rule")}</span></summary>
      <div class="body">${sameFix && f.fix ? `<p><b>What to do:</b> ${esc(f.fix)}</p>` : ""}
        ${list.slice(0, SHOWN).map((x) => `<div>${x.rule_id ? `<a class="mono" href="#explore/${encodeURIComponent(x.rule_id)}">${esc(x.rule_id)}</a>` : ""}
          <span class="muted">${esc(x.source)}${x.line ? ` line ${x.line}` : ""}</span><br>${esc(x.message)}. <span class="muted">${esc(x.detail)}${sameFix ? "" : ` ${esc(x.fix)}`}</span></div>`).join("")}
        ${list.length > SHOWN ? `<p class="muted">and ${num(list.length - SHOWN)} more</p>` : ""}
        <p class="muted">Reference: <code>${esc(f.code)}</code></p></div></details>`;
  }).join("")}</div>` : s.checked ? `<div class="panel empty">${q ? "No finding matches that." : "Nothing to show at this level."}</div>` : "");
}

$("#sev-filter").addEventListener("change", render);
$("#check-q").addEventListener("input", render);
$("#check-csv").addEventListener("click", () => saveCsv(["severity", "code", "rule", "file", "line", "message", "detail", "fix"],
  listed.map((f) => [WORD[f.severity], f.code, f.rule_id, f.source, f.line, f.message, f.detail, f.fix]), "sigmaforge-findings.csv"));
