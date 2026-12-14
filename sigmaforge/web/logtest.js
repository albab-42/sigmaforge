/* One raw log line through Wazuh 4: the manager if there is one, the patterns alone if not. */
import { $, applySizes, clip, esc, loaded, plural, post, toast } from "./core.js";

let engine = null;
export function setEngine(status) { engine = status; }

export function render() {
  const live = engine && (engine.socket.available || engine.api.configured);
  $("#logtest-lede").textContent = live
    ? "Runs on your manager, so decoders and parents behave as they do live."
    : "No manager is connected, so this only compares the patterns with the text. It cannot run decoders.";
  if (!$("#logtest-result").childElementCount) {
    $("#logtest-result").innerHTML = `<div class="empty"><b>Nothing tested yet</b>${loaded()
      ? "Paste a log line and test it against the loaded rules." : "Paste a log line and a rule, or load your rules first."}</div>`;
  }
}

$("#run-logtest").addEventListener("click", async () => {
  const log = $("#raw-log").value.trim();
  const rules = $("#scratch-rules").value.trim();
  if (!log) { $("#raw-log").focus(); toast("Paste a log line first.", true); return; }
  const button = $("#run-logtest");
  button.disabled = true;
  try {
    show(await post("api/logtest", { log, log_format: $("#log-format").value, location: $("#location").value,
      backend: $("#backend").value, rules_content: rules || null }));
  } catch (error) { toast(error.message, true); }
  finally { button.disabled = false; }
});

function show(r) {
  const host = $("#logtest-result");
  if (!r.ok) {
    host.innerHTML = `<div class="notice err" role="alert"><b>The test did not run.</b> ${esc(r.error)}</div>`;
    return;
  }
  const parts = [];
  if (r.rule_id) {
    parts.push(`<section><div class="outcome">Rule ${esc(r.rule_id)} fires <span class="muted">level ${esc(r.rule_level)}</span></div>
      <p>${esc(r.rule_description || "")}</p>
      ${r.groups.length ? `<div class="chips">${r.groups.map((g) => `<span class="chip">${esc(g)}</span>`).join("")}</div>` : ""}</section>`);
  } else if (r.candidates && r.candidates.length) {
    const full = r.candidates.some((c) => c.complete);
    parts.push(`<section><div class="outcome">${full ? "These patterns match" : "No rule matches completely"}</div>
      <p class="muted">${full ? "Whether the rule fires also depends on its decoder and parents, which only a manager can run."
        : "These come closest, with the conditions that failed."}</p></section>
      <ul class="todo-list">${r.candidates.map((c) => `<li><h3>${esc(c.rule_id)} <span class="muted">level ${esc(c.level)}, ${esc(c.matched)} of ${plural(c.total, "condition")}</span></h3>
        <p>${esc(c.description || "")}</p>${(c.unmatched || []).slice(0, 4).map((m) =>
          `<div class="cond"><em>failed:</em> ${esc(m.field)} <em>${esc(m.operator)}</em> ${esc(clip(m.values.join(" | "), 160))}</div>`).join("")}</li>`).join("")}</ul>`);
  } else {
    parts.push(`<section><div class="outcome">No rule matches</div></section>`);
  }
  if (!r.approximate) {
    const fields = Object.entries(r.fields || {});
    parts.push(`<section><h3>Decoder</h3>${r.decoder ? `<p class="mono">${esc(r.decoder)}</p>`
      : `<p>None claimed this line, so no rule that reads a decoded field can fire. Fix the decoder first.</p>`}
      ${fields.length ? `<dl class="kv">${fields.map(([k, v]) => `<dt class="mono">${esc(k)}</dt><dd class="mono">${esc(v)}</dd>`).join("")}</dl>` : ""}</section>`);
  }
  (r.messages || []).forEach((m) => parts.push(`<div class="notice">${esc(m)}</div>`));
  host.innerHTML = parts.join("");
  applySizes(host);
}
