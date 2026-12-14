/* One rule, or a few, pasted in. */
import { $, $$, api, copyText, esc, highlight, loaded, num, plural, post, saveText, store, toast } from "./core.js";

/* Each sample shows what its source format makes hard: an inherited parent, and an OR. */
const SAMPLES = {
  wazuh: `<group name="local,windows,">
  <rule id="130100" level="12">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.image" type="pcre2">(?i)\\\\certutil\\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)urlcache</field>
    <description>certutil used to download a file</description>
    <mitre>
      <id>T1105</id>
    </mitre>
  </rule>
</group>`,
  sigma: `title: File downloaded with certutil or bitsadmin
id: 8f3a12c4-0b21-4d6a-9e77-2a1f0c9d5b31
status: experimental
description: Built-in Windows tools used to fetch a file from the internet
logsource:
  product: windows
  category: process_creation
detection:
  certutil:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: urlcache
  bitsadmin:
    Image|endswith: '\\bitsadmin.exe'
    CommandLine|contains: transfer
  condition: certutil or bitsadmin
tags:
  - attack.t1105
level: high
`,
};
const NAMES = { wazuh5: "Wazuh 5 rule", sigma: "Sigma", "wazuh-xml": "Wazuh 4 XML", elastalert2: "ElastAlert2", "wazuh5-yaml": "Wazuh 5 beta asset" };
const input = $("#input");
let output = "";
let outputFormat = "";
let run = 0;

export function render() {
  $("#scope-hint").textContent = loaded()
    ? `Parents and exceptions come from your ${num(store.summary.rules)} loaded rules.`
    : "Parents and exceptions come from the Wazuh 4 rules that ship with SigmaForge. Load your own if you changed them.";
  options();
}

async function detected() {
  if ($("#src-format").value !== "auto") return $("#src-format").value;
  if (!input.value.trim()) return "";
  try { return (await post("api/detect", { content: input.value })).format; } catch (_) { return ""; }
}
async function options() {
  const target = $("#dst-format").value;
  const source = await detected();
  $("#src-detected").textContent = $("#src-format").value === "auto" && source ? `read as ${NAMES[source]}` : "";
  $("#opt-start").hidden = target !== "wazuh-xml";
  $("#opt-fold").hidden = !(source === "wazuh-xml" && (target === "sigma" || target === "elastalert2"));
}

let timer;
input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(options, 300); });
["src-format", "dst-format"].forEach((id) => $("#" + id).addEventListener("change", () => { options(); if (output) convert(); }));

$("#load-sample").addEventListener("click", () => {
  const sigma = $("#src-format").value === "sigma" || $("#dst-format").value === "wazuh-xml";
  if ($("#src-format").value === "elastalert2") $("#src-format").value = "auto";
  if ($("#src-format").value === "wazuh-xml" && sigma) $("#src-format").value = "auto";
  input.value = sigma ? SAMPLES.sigma : SAMPLES.wazuh;
  options();
  convert();
});

async function convert() {
  if (!input.value.trim()) { input.focus(); toast("Paste a rule first.", true); return; }
  const button = $("#do-convert");
  const mine = ++run;
  button.disabled = true;
  try {
    const target = $("#dst-format").value;
    const result = await post("api/convert", {
      content: input.value, source_format: $("#src-format").value, target_format: target,
      start_id: parseInt($("#start-id").value, 10) || null, fold_parents: $("#fold-parents").checked,
    });
    if (mine !== run) return;
    show(result, target);
  } catch (error) {
    if (mine === run) toast(error.message, true);
  } finally {
    if (mine === run) button.disabled = false;
  }
}

function show(result, target) {
  output = result.output || "";
  outputFormat = target;
  $("#output").innerHTML = output ? highlight(output) : "";
  $("#output").scrollTop = 0;
  $("#dst-label").textContent = NAMES[target];
  const s = result.stats || {};
  $("#out-stats").textContent = s.rules_in ? `${plural(s.rules_in, "rule")} in, ${num(s.rules_out)} out` : "";
  $("#copy-output").disabled = $("#download-output").disabled = !output;
  $("#convert-notes").innerHTML = notes(result, target);
  const copy = $("#copy-notes");
  if (copy) copy.addEventListener("click", () => copyText(markdown(result.dependencies), "Notes"));
}

const GROUPS = [["blocker", "Fix"], ["attention", "Confirm"], ["info", "Note"]];
/* Not when the sentence opens with a field or an id. */
const capital = (t) => (/^[a-z]+(?=[\s,;:]|$)/.test(t) ? t.charAt(0).toUpperCase() + t.slice(1) : t);

function notes(result, target) {
  const errors = result.errors || [];
  const deps = result.dependencies;
  const errorBox = errors.length ? `<div class="notice err" role="alert"><b>The input could not be converted.</b>
    <ul>${errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div>` : "";
  if (!deps) return errorBox;

  const warnings = (result.warnings || []).map((w) => ({ severity: "attention", code: "", note: w, detail: "", rules: [] }));
  const fields = (result.stats && result.stats.unmapped_fields) || [];
  if (fields.length) {
    warnings.push({ severity: "attention", code: "", rules: [], note: `no Wazuh name is known for ${fields.join(", ")}`,
      detail: "Add them to config/fieldmaps/, then check with a log test that the decoder produces them." });
  }
  const items = [...deps.items, ...warnings];
  const count = (sev) => items.filter((i) => i.severity === sev).length;
  const written = (result.stats && result.stats.rules_out) || 0;
  const blocked = count("blocker");
  const toConfirm = count("attention");
  const silent = (result.stats && result.stats.silent) || 0;
  let head;
  if (!output && target === "wazuh5") head = blocked ? "No rule was written" : "Nothing to convert";
  else if (blocked && target === "wazuh5") head = `${plural(written, "rule")} written, ${num(result.stats.rules_in - written - silent)} not`;
  else if (blocked) head = blocked === 1 ? "Fix one thing before you deploy this" : `Fix ${blocked} things before you deploy this`;
  else head = `${plural(written, "rule")} written`;
  const tail = blocked && target !== "wazuh5" ? "As it stands, at least one rule is wrong or will never fire."
    : toConfirm ? `${plural(toConfirm, "assumption")} to confirm.`
    : output ? "Nothing to confirm. Try it on a real event before you rely on it." : "";

  return `${errorBox}<div class="outcome">${esc(head)} <span class="muted">${esc(tail)}</span>
      <span class="push"></span>${items.length ? `<button class="link" type="button" id="copy-notes">Copy notes</button>` : ""}</div>
    ${items.length ? `<div class="finds">${GROUPS.map(([sev, word]) => items.filter((i) => i.severity === sev).map((i) => `
      <details ${sev === "blocker" ? "open" : ""}><summary><span class="sev ${sev}">${word}</span><span>${esc(capital(i.note))}</span>
        <span class="count">${i.rules.length > 1 ? plural(i.rules.length, "rule") : ""}</span></summary>
        <div class="body">${i.detail ? `<p>${esc(i.detail)}</p>` : ""}
          ${i.rules.length ? `<div class="chips">${i.rules.slice(0, 60).map((r) => `<span class="chip">${esc(r)}</span>`).join("")}
            ${i.rules.length > 60 ? `<span class="muted">and ${i.rules.length - 60} more</span>` : ""}</div>` : ""}
          ${i.code ? `<p class="muted">Reference: <code>${esc(i.code)}</code></p>` : ""}</div></details>`).join("")).join("")}</div>` : ""}`;
}

function markdown(report) {
  let out = `# Conversion notes\n\nFrom \`${report.source_format}\` to \`${report.target_format}\`\n`;
  for (const [sev, word] of GROUPS) {
    const items = report.items.filter((i) => i.severity === sev);
    if (!items.length) continue;
    out += `\n## ${word}\n\n`;
    for (const i of items) {
      out += `- **${i.code}** ${i.note}\n`;
      if (i.detail) out += `  - ${i.detail}\n`;
      if (i.rules.length) out += `  - Rules: ${i.rules.join(", ")}\n`;
    }
  }
  return out;
}

$("#do-convert").addEventListener("click", convert);
input.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); convert(); } });
$("#copy-output").addEventListener("click", () => copyText(output, "Result"));
$("#download-output").addEventListener("click", () => saveText(output, outputFormat === "wazuh-xml" ? "sigmaforge_rules.xml" : "sigmaforge_rules.yml"));
["dragenter", "dragover"].forEach((t) => input.addEventListener(t, (e) => { e.preventDefault(); input.classList.add("over"); }));
["dragleave", "drop"].forEach((t) => input.addEventListener(t, () => input.classList.remove("over")));
input.addEventListener("drop", async (e) => {
  e.preventDefault();
  const file = e.dataTransfer.files[0];
  if (!file) return;
  input.value = await file.text();
  options();
});
