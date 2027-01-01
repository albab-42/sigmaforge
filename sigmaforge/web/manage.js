/* Changing rules, on purpose only. Every change is checked first and shown as a diff; nothing changes until the
   person presses the button that names the change, and nothing reaches a file on disk until they save. */
import { $, $$, api, esc, highlight, loaded, plural, post, setRuleset, store, toast } from "./core.js";

const dialog = $("#edit-dialog");
let pending = null;          // { request, check, done } for the change on screen

/* ---------------------------------------------------------------- the page */
export async function render() {
  const host = $("#manage-body");
  ["#manage-new", "#manage-download", "#manage-save"].forEach((s) => { $(s).hidden = true; });
  if (!loaded()) {
    host.innerHTML = `<div class="panel empty"><b>No rules loaded</b>Load your rules with the button on the left to change them.</div>`;
    return;
  }
  host.innerHTML = `<p class="busy">Reading…</p>`;
  let s;
  try { s = await api("api/manage"); } catch (error) { host.innerHTML = `<div class="notice err">${esc(error.message)}</div>`; return; }
  const xmlFiles = s.files.filter((f) => f.writable && f.format === "wazuh-xml");
  $("#manage-new").hidden = !s.edits;
  $("#manage-download").hidden = !s.unsaved.length;
  $("#manage-save").hidden = !s.unsaved.length || !s.edits;
  $("#manage-save").disabled = !s.savable.length;
  $("#manage-save").dataset.tip = s.savable.length ? "Writes the changed files, after a backup of each"
    : "None of the changed files came from a folder on this computer. Download them instead.";

  const changes = s.changes.slice().reverse();
  const unsaved = s.files.filter((f) => f.changed);
  host.innerHTML = `
    ${s.edits ? "" : `<div class="notice">This SigmaForge was started read-only, so rules cannot be changed here.</div>`}
    <section class="panel"><h2>Unsaved changes</h2>
      ${changes.length ? `<ol class="changes">${changes.map((c, i) => `<li><span class="mono muted">${esc(c.at.replace("T", " "))}</span>
          <span>${esc(c.summary)}</span>${i === 0 && s.edits ? `<button class="link" type="button" data-undo="${c.number}">Undo</button>` : ""}</li>`).join("")}</ol>`
        : `<p class="muted">None. Change a rule from its details in Explore, or add one with New rule.</p>`}
      ${unsaved.length ? `<h3>Files that differ from what was loaded</h3><ul class="files">${unsaved.map((f) => `<li>
          <details data-diff="${esc(f.key)}"><summary><b>${esc(f.name)}</b> <span class="muted">${f.new ? "new file, " : ""}${f.on_disk
            ? `saves to ${esc(f.path)}` : "not from a folder here: download it"}</span></summary><pre class="code block diff">Reading…</pre></details></li>`).join("")}</ul>
        ${s.edits ? `<p><button class="btn small" type="button" id="discard-all">Discard all changes</button></p>` : ""}` : ""}
    </section>
    ${s.disabled.length ? `<section class="panel"><h2>Disabled rules</h2><p class="muted">Kept in their files as comments, so Wazuh skips them.</p>
      <table><thead><tr><th>Rule</th><th>Description</th><th>File</th><th>Disabled</th><th></th></tr></thead><tbody>
      ${s.disabled.map((d) => `<tr><td class="mono">${esc(d.id)}</td><td>${esc(d.description)}</td><td>${esc(d.name)}</td>
        <td class="muted">${esc(d.on.replace("T", " "))}</td><td>${s.edits ? `<button class="link" type="button" data-enable="${esc(d.id)}" data-file="${esc(d.file)}">Enable</button>` : ""}</td></tr>`).join("")}
      </tbody></table></section>` : ""}
    <section class="panel"><h2>Files</h2>
      <table><thead><tr><th>File</th><th>Rules</th><th>Can be changed</th><th></th></tr></thead><tbody>
      ${s.files.map((f) => `<tr><td>${esc(f.name)}${f.changed ? ` <span class="sev warning">changed</span>` : ""}</td><td>${f.rules}</td>
        <td class="muted">${f.writable ? (f.on_disk ? "yes, and it can be saved here" : "yes, then downloaded") : esc(f.why)}</td>
        <td>${f.writable && s.edits ? `${f.format === "wazuh-xml" ? `<button class="link" type="button" data-add="${esc(f.key)}">Add a rule</button> · ` : ""}
          <button class="link" type="button" data-file-edit="${esc(f.key)}">Edit the file</button>` : ""}</td></tr>`).join("")}
      </tbody></table></section>`;

  $$("[data-undo]", host).forEach((b) => b.addEventListener("click", () => confirmSimple({
    title: "Undo the latest change?", body: `<p>${esc(s.changes.at(-1).summary)}</p>`, button: "Undo it",
    send: () => post("api/manage/undo", { number: Number(b.dataset.undo), confirm: true }) })));
  const discard = $("#discard-all", host);
  if (discard) discard.addEventListener("click", () => confirmSimple({
    title: "Discard all changes?", button: "Discard them", danger: true,
    body: `<p>${plural(unsaved.length, "file")} go back to what was loaded. ${plural(s.changes.length, "change")} will be lost. This cannot be undone.</p>`,
    send: () => post("api/manage/discard", { confirm: true }) }));
  $$("[data-enable]", host).forEach((b) => b.addEventListener("click", () => act("enable", b.dataset.file, b.dataset.enable)));
  $$("[data-add]", host).forEach((b) => b.addEventListener("click", () => newRule({ file: b.dataset.add })));
  $$("[data-file-edit]", host).forEach((b) => b.addEventListener("click", () => editFile(b.dataset.fileEdit)));
  $$("details[data-diff]", host).forEach((d) => d.addEventListener("toggle", async () => {
    if (!d.open || d.dataset.read) return;
    d.dataset.read = "1";
    try {
      const f = await api(`api/manage/file?file=${encodeURIComponent(d.dataset.diff)}`);
      $("pre", d).innerHTML = f.diff ? diffHtml(f.diff) : highlight(f.text);
    } catch (error) { $("pre", d).textContent = error.message; }
  }));
  $("#manage-new").onclick = () => newRule({ files: xmlFiles, folders: s.folders });
  $("#manage-save").onclick = () => confirmSave(s);
}

$("#manage-download").addEventListener("click", () => {
  Object.assign(document.createElement("a"), { href: "api/manage/download", download: "" }).click();
});

/* --------------------------------------------------------------- the dialog */
function show(html) {
  dialog.innerHTML = `<form method="dialog"><button class="close" aria-label="Close">&times;</button></form>${html}`;
  if (!dialog.open) dialog.showModal();
  return dialog;
}
dialog.addEventListener("close", () => { pending = null; dialog.innerHTML = ""; });
/* Esc or the cross must not lose typing: ask first when the text was changed. */
dialog.addEventListener("cancel", (e) => { if (dirty()) { e.preventDefault(); askToLeave(); } });
dialog.addEventListener("click", (e) => {
  if (e.target.closest(".close") && dirty()) { e.preventDefault(); askToLeave(); }
});
function dirty() {
  const text = $("#edit-text", dialog);
  return Boolean(text && text.value !== text.dataset.start);
}
function askToLeave() {
  const bar = $(".leave", dialog);
  if (bar) { bar.hidden = false; $("button", bar).focus(); }
}

function diffHtml(diff) {
  return diff.split("\n").map((line) => {
    const cls = line.startsWith("+++") || line.startsWith("---") ? "hd" : line.startsWith("@@") ? "hk"
      : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : "";
    return cls ? `<span class="${cls}">${esc(line)}</span>` : esc(line);
  }).join("\n");
}

function result(check) {
  const diffs = check.diff.filter((d) => d.diff).map((d) => `<pre class="code block diff" tabindex="0">${diffHtml(d.diff)}</pre>`).join("");
  return `${check.errors.length ? `<div class="notice err"><b>This change is refused.</b><ul>${check.errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div>` : ""}
    ${check.warnings.length ? `<div class="notice"><b>Look at these before you go on.</b><ul>${check.warnings.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></div>` : ""}
    ${check.ok ? `<h3>What changes</h3>${diffs}` : ""}`;
}

/* A change with a text box: edit a rule, add one, or edit a whole file. */
function editor({ title, note, text, request, button, place = "", whole = false }) {
  const el = show(`<h2>${esc(title)}</h2>${note ? `<p class="muted">${note}</p>` : ""}${place}
    <label class="field grow"><span>${whole ? "The whole file" : "Rule, in Wazuh 4 XML"}</span>
      <textarea class="code" id="edit-text" spellcheck="false" rows="16"></textarea></label>
    <div id="edit-result" aria-live="polite"></div>
    <p class="leave notice" hidden>Close without keeping what you typed? <button class="btn small" type="button" data-leave>Close it</button>
      <button class="link" type="button" data-stay>Keep editing</button></p>
    <div class="row end"><button class="btn" type="button" id="edit-check">Check the change</button>
      <button class="btn primary" type="button" id="edit-apply" disabled>${esc(button)}</button></div>`);
  const box = $("#edit-text", el);
  box.value = text;
  box.dataset.start = text;
  box.rows = Math.max(6, Math.min(22, text.split("\n").length + 1));     // a short rule gets a short box
  const apply = $("#edit-apply", el);
  const stale = () => { apply.disabled = true; pending = null; $("#edit-result", el).innerHTML = ""; };
  box.addEventListener("input", stale);
  $$("select, input", el).forEach((i) => i.addEventListener("input", stale));
  $("[data-leave]", el).addEventListener("click", () => dialog.close());
  $("[data-stay]", el).addEventListener("click", () => { $(".leave", el).hidden = true; box.focus(); });
  $("#edit-check", el).addEventListener("click", () => check(request(), el));
  apply.addEventListener("click", () => send(el));
  box.focus();
}

async function check(request, el) {
  const out = $("#edit-result", el), apply = $("#edit-apply", el);
  apply.disabled = true;
  out.innerHTML = `<p class="busy">Checking against the whole ruleset…</p>`;
  try {
    const c = await post("api/manage/check", request);
    pending = { request, check: c };
    out.innerHTML = result(c);
    apply.disabled = !c.ok;
    if (c.ok) apply.focus();
  } catch (error) {
    pending = null;
    out.innerHTML = `<div class="notice err">${esc(error.message)}</div>`;
  }
}

async function send(el) {
  if (!pending || !pending.check.ok) return;
  const apply = $("#edit-apply", el);
  apply.disabled = true;
  try {
    const done = await post("api/manage/apply", { ...pending.request, base: pending.check.base, confirm: true });
    const rule = done.rule_id, op = pending.request.op;
    dialog.close();
    finish(done, op !== "delete" && op !== "disable" && rule ? rule : "");
  } catch (error) {
    $("#edit-result", el).insertAdjacentHTML("afterbegin", `<div class="notice err">${esc(error.message)}</div>`);
  }
}

function finish(done, focusRule) {
  setRuleset(done.summary);
  toast(`${done.done}. Not saved yet: see Manage.`);
  if (focusRule && location.hash.startsWith("#explore")) location.hash = `#explore/${encodeURIComponent(focusRule)}`;
}

/* A change with no text: disable, enable, delete. Checked first, then the button names what it does. */
export async function act(op, file, id) {
  const words = { disable: ["Disable", "It stays in its file as a comment, so Wazuh skips it. Enable it again on the Manage page."],
    enable: ["Enable", "It goes back to being a rule Wazuh loads."],
    delete: ["Delete", "It is removed from its file. Until you save, Undo on the Manage page brings it back."] }[op];
  const el = show(`<h2>${words[0]} rule ${esc(id)}?</h2><p>${words[1]}</p>
    ${op === "delete" ? `<label class="field"><span>Type the rule id to delete it</span><input type="text" id="typed" autocomplete="off" size="10"></label>` : ""}
    <div id="edit-result" aria-live="polite"><p class="busy">Checking against the whole ruleset…</p></div>
    <div class="row end"><button class="btn" type="button" data-cancel>Cancel</button>
      <button class="btn primary${op === "delete" ? " danger" : ""}" type="button" id="edit-apply" disabled>${words[0]} rule ${esc(id)}</button></div>`);
  $("[data-cancel]", el).addEventListener("click", () => dialog.close());
  const request = () => ({ op, file, id, typed: op === "delete" ? $("#typed", el).value.trim() : "" });
  const typed = $("#typed", el);
  const run = () => check(op === "delete" ? { ...request(), typed: id } : request(), el);
  await run();
  if (typed) {
    // Checked with the id filled in to show what would go; sent with what was typed, so the server refuses a slip.
    const gate = () => { $("#edit-apply", el).disabled = !(pending && pending.check.ok && typed.value.trim() === id); };
    typed.addEventListener("input", () => { if (pending) pending.request = request(); gate(); });
    gate();
    typed.focus();
  }
  $("#edit-apply", el).addEventListener("click", () => send(el));
}

async function confirmSimple({ title, body, button, send: request, danger }) {
  const el = show(`<h2>${esc(title)}</h2>${body}<div id="edit-result"></div>
    <div class="row end"><button class="btn" type="button" data-cancel>Cancel</button>
      <button class="btn primary${danger ? " danger" : ""}" type="button" id="edit-apply">${esc(button)}</button></div>`);
  $("[data-cancel]", el).addEventListener("click", () => dialog.close());
  $("#edit-apply", el).addEventListener("click", async () => {
    $("#edit-apply", el).disabled = true;
    try { const done = await request(); dialog.close(); setRuleset(done.summary); toast(done.done); }
    catch (error) { $("#edit-result", el).innerHTML = `<div class="notice err">${esc(error.message)}</div>`; $("#edit-apply", el).disabled = false; }
  });
}

function confirmSave(s) {
  const files = s.files.filter((f) => f.changed);
  const el = show(`<h2>Save the changes to disk?</h2>
    <p>SigmaForge copies each file it replaces into the <code>backups</code> folder inside its own folder first, and
      refuses a file that was changed on disk since it was read. Nothing is sent to a manager: load the saved files there
      yourself, and restart it.</p>
    <ul class="files">${files.map((f) => `<li>${f.on_disk ? `<b>${esc(f.name)}</b> <span class="muted">${esc(f.path)}${f.new ? ", a new file" : ""}</span>`
      : `<b>${esc(f.name)}</b> <span class="muted">not from a folder here, so not saved: download it</span>`}</li>`).join("")}</ul>
    <label class="tick"><input type="checkbox" id="reviewed"> I have looked at what changes in each file</label>
    <div id="edit-result"></div>
    <div class="row end"><button class="btn" type="button" data-cancel>Cancel</button>
      <button class="btn primary" type="button" id="edit-apply" disabled>Save ${plural(s.savable.length, "file")}</button></div>`);
  $("[data-cancel]", el).addEventListener("click", () => dialog.close());
  $("#reviewed", el).addEventListener("change", (e) => { $("#edit-apply", el).disabled = !e.target.checked; });
  $("#edit-apply", el).addEventListener("click", async () => {
    $("#edit-apply", el).disabled = true;
    try {
      const done = await post("api/manage/save", { confirm: true, reviewed: $("#reviewed", el).checked });
      dialog.close();
      setRuleset(done.summary);
      toast(`Saved ${plural(done.saved.written.length, "file")}${done.saved.backups ? `. Backups are in ${done.saved.backups}` : ""}`);
    } catch (error) { $("#edit-result", el).innerHTML = `<div class="notice err">${esc(error.message)}</div>`; }
  });
}

/* ----------------------------------------------------------- the entry points */
export async function editRule(file, id) {
  try {
    const r = await api(`api/manage/rule?file=${encodeURIComponent(file)}&id=${encodeURIComponent(id)}`);
    editor({ title: `Edit rule ${id}`, text: r.xml, button: "Apply the change",
      note: "Change the rule, then check it. Its comments and the rest of the file stay as they are.",
      request: () => ({ op: "edit", file, id, xml: $("#edit-text").value }) });
  } catch (error) { toast(error.message, true); }
}

export async function editFile(file) {
  try {
    const f = await api(`api/manage/file?file=${encodeURIComponent(file)}`);
    editor({ title: `Edit ${f.name}`, text: f.text, button: "Apply the change", whole: true,
      note: "The whole file. It must still read without errors.",
      request: () => ({ op: "file", file, text: $("#edit-text").value }) });
  } catch (error) { toast(error.message, true); }
}

/* A new rule: blank, under a parent, a copy of another, or a copy that overwrites one of Wazuh's. */
export async function newRule({ file = "", parent = "", copyOf = "", override = "", after = "", files, folders } = {}) {
  let t, state;
  try {
    const q = new URLSearchParams({ parent, copy_of: copyOf, override });
    [t, state] = await Promise.all([api(`api/manage/template?${q}`), files ? null : api("api/manage")]);
  } catch (error) { toast(error.message, true); return; }
  files = files || state.files.filter((f) => f.writable && f.format === "wazuh-xml");
  folders = folders || (state ? state.folders : []);
  const chosen = file || (files.at(-1) || {}).key || "";
  const place = `<div class="row">
    <label class="field"><span>Add it to</span><select id="new-where">
      ${files.map((f) => `<option value="${esc(f.key)}"${f.key === chosen ? " selected" : ""}>${esc(f.name)}</option>`).join("")}
      <option value="">a new file…</option></select></label>
    <span id="new-file" class="row" hidden>
      <label class="field"><span>File name</span><input type="text" id="new-name" size="22" placeholder="my_rules.xml"></label>
      ${folders.length ? `<label class="field"><span>Folder</span><select id="new-folder">${folders.map((d) => `<option>${esc(d)}</option>`).join("")}
        <option value="">none: download it</option></select></label>` : ""}
      <label class="field"><span>Group names</span><input type="text" id="new-group" size="16" value="local,"></label></span></div>`;
  editor({
    title: override ? `Change a copy of rule ${override}` : copyOf ? `Copy rule ${copyOf}` : "New rule",
    note: esc(t.note), text: t.xml, place, button: "Add the rule",
    request: () => {
      const where = $("#new-where").value;
      const xml = $("#edit-text").value;
      if (where) return { op: "create", file: where, xml, after: where === file ? after : "" };
      return { op: "create", xml, new_file: { name: $("#new-name").value.trim(), group: $("#new-group").value.trim(),
        folder: $("#new-folder") ? $("#new-folder").value : "" } };
    },
  });
  const where = $("#new-where");
  const toggle = () => { $("#new-file").hidden = Boolean(where.value); };
  where.addEventListener("change", toggle);
  toggle();
}

/* Leaving the page with unsaved changes loses them: the browser asks first. */
addEventListener("beforeunload", (e) => {
  if (store.summary && store.summary.unsaved) { e.preventDefault(); e.returnValue = ""; }
});
