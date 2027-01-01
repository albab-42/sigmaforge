/* Getting a ruleset in: files, a folder, an archive, or a path on the server. */
import { $, $$, api, esc, loaded, num, plural, post, readText, setRuleset, store, toast } from "./core.js";

const RULE_FILE = /\.(xml|ya?ml)(\.\w+)?$/i;         // local_rules.xml.bak counts
const ARCHIVE = /\.(zip|tar|tgz|tar\.gz)$/i;
let busy = false;

/* The same panel is the Migrate page's empty state and the dialog's content. */
/* A backup beside the live file holds the same rule ids, and would replace the rules in force. */
const IN_FOLDER = /\.(xml|ya?ml)$/i;

export function loadPanel(host) {
  host.innerHTML = `
    <div class="drop">
      <b>Drop a folder, files or an archive here</b>
      <p class="muted">Wazuh 4, Sigma or ElastAlert2. A whole manager works best, so parents and exceptions
        resolve against your own version of the stock rules.</p>
      <div class="row">
        <button class="btn primary" type="button" data-pick="rules-folder">Choose a folder</button>
        <button class="btn" type="button" data-pick="rules-file">Choose files or an archive</button>
      </div>
      <p class="muted">No rules at hand? <button class="link" type="button" id="try-stock">Look around with Wazuh's own rules</button></p>
      <p class="muted">A folder is read with all its subfolders. The browser may ask you to confirm an upload: the files
        go to this SigmaForge and nowhere else.</p>
      <p class="busy loading" role="status" hidden></p>
      <label class="tick" ${loaded() ? "" : "hidden"}><input type="checkbox" class="keep"> Keep the rules already loaded</label>
      ${store.summary && store.summary.unsaved ? `<p class="notice">${plural(store.summary.unsaved, "changed file")} not saved. Loading other rules in
        their place is refused until you save, download or discard the changes on the Manage page.</p>` : ""}
    </div>
    <div class="path-row">
      <label class="field"><span>Or a path on the computer running SigmaForge</span>
        <input type="text" class="path" spellcheck="false" placeholder="/var/ossec/etc/rules"></label>
      <button class="btn load-path" type="button">Load path</button>
    </div>
    <div class="howto muted">To collect both rule folders from a manager:
      <pre>sudo tar czf wazuh-rules.tar.gz -C / var/ossec/ruleset/rules var/ossec/etc/rules</pre>
    </div>`;
  const drop = $(".drop", host);
  const keep = () => $(".keep", host).checked;
  $$("[data-pick]", host).forEach((button) => button.addEventListener("click", () => {
    const input = $("#" + button.dataset.pick);
    input.value = "";
    input.onchange = () => loadFiles(Array.from(input.files).map((f) => [f.webkitRelativePath || f.name, f]), keep());
    input.click();
  }));
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  drop.addEventListener("dragleave", (e) => { if (!drop.contains(e.relatedTarget)) drop.classList.remove("over"); });
  drop.addEventListener("drop", async (e) => {
    e.preventDefault();
    drop.classList.remove("over");
    const keepRules = keep();
    loadFiles(await droppedFiles(e.dataTransfer), keepRules);
  });
  $("#try-stock", host).addEventListener("click", () => load(() => post("api/workspace/stock", {})));
  const path = $(".path", host);
  const go = () => {
    if (path.value.trim()) load(() => post("api/workspace/load", { paths: [path.value.trim()], replace: !keep() }));
    else path.focus();
  };
  $(".load-path", host).addEventListener("click", go);
  path.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
}

export async function droppedFiles(transfer) {
  // The entries must be taken before the first await: the list is emptied after the event.
  const entries = Array.from(transfer.items || []).map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
  if (!entries.length) return Array.from(transfer.files).map((f) => [f.name, f]);
  const out = [];
  async function walk(entry) {
    if (entry.isFile) {
      out.push([entry.fullPath.slice(1), await new Promise((ok, no) => entry.file(ok, no))]);
      return;
    }
    const reader = entry.createReader();
    for (;;) {                                        // readEntries answers in blocks of 100
      const block = await new Promise((ok, no) => reader.readEntries(ok, no));
      if (!block.length) break;
      for (const child of block) await walk(child);
    }
  }
  for (const entry of entries) await walk(entry);
  return out;
}

const inFolder = ([name]) => name.includes("/");
/* Several files, a folder or an archive are a ruleset; one rule file may also be text to convert. */
export const isRuleset = (files) => files.length > 1 || files.some((f) => inFolder(f) || ARCHIVE.test(f[0]));

export async function loadFiles(files, keep) {
  const rules = files.filter((f) => (inFolder(f) ? IN_FOLDER : RULE_FILE).test(f[0]));
  // An archive lying among rule files is mostly an old copy of them.
  const packed = files.filter(([name]) => ARCHIVE.test(name));
  const archives = packed.filter((f) => !(rules.length && inFolder(f)));
  const folders = new Set(rules.filter(inFolder).map(([name]) => name.slice(0, name.lastIndexOf("/")))).size;
  if (!archives.length && !rules.length) {
    toast(files.length ? `No rule files in ${plural(files.length, "file")}. SigmaForge reads .xml, .yml, .zip and .tar.gz.` : "Nothing was chosen.", true);
    return;
  }
  await load(async () => {
    let replace = !keep;
    let summary;
    const failed = [];
    for (const [name, file] of archives) {
      try {
        summary = await api(`api/workspace/archive?replace=${replace}`, {
          method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file });
        replace = false;
      } catch (error) { failed.push(`${name}: ${error.message}`); }        // one bad archive must not lose the rest
    }
    if (!summary && !rules.length) throw new Error(failed[0]);
    if (failed.length) toast(failed.join("; "), true);
    if (rules.length) {
      const read = await Promise.all(rules.map(async ([name, file]) => ({ name, content: await readText(file) })));
      summary = await post("api/workspace/load", { files: read, replace });
    }
    if (packed.length > archives.length) toast(`${plural(packed.length - archives.length, "archive")} inside the folder not opened. To use one, choose it directly.`);
    return summary;
  }, folders, rules.length || archives.length);
}

async function load(request, folders = 0, files = 0) {
  if (busy) return;
  busy = true;
  const buttons = $$(".drop button, .load-path");
  buttons.forEach((b) => { b.disabled = true; });
  $("#ruleset-state").textContent = "Loading…";
  const waiting = $$(".loading");
  waiting.forEach((el) => { el.textContent = files > 1 ? `Reading ${plural(files, "file")}…` : "Reading…"; el.hidden = false; });
  try {
    const summary = await request();
    setRuleset(summary);
    if (summary.rules) {
      $("#load-dialog").close();
      const unread = summary.errors.length;
      toast(`${plural(summary.rules, "rule")} loaded from ${plural(summary.sources.length, "file")}`
        + (folders > 1 ? ` in ${num(folders)} folders` : "")
        + (unread ? `. ${plural(unread, "problem")} while reading, listed on the Migrate page` : ""));
    } else {
      toast(summary.errors[0] || "No rules were found there.", true);
    }
  } catch (error) {
    toast(error.message, true);
    renderState();
  } finally {
    busy = false;
    waiting.forEach((el) => { el.hidden = true; });
    buttons.forEach((b) => { b.disabled = false; });
  }
}

export function renderState() {
  const s = store.summary;
  $("#ruleset-state").innerHTML = loaded()
    ? `${plural(s.rules, "rule")} from ${s.sources.length === 1 ? esc(s.sources[0].name) : plural(s.sources.length, "file")}`
    : "Nothing loaded";
  $("#ruleset-load").textContent = loaded() ? "Change" : "Load rules";
  const unsaved = (s && s.unsaved) || 0;
  $("#unsaved-state").hidden = !unsaved;
  $("#unsaved-state a").textContent = `${plural(unsaved, "changed file")} not saved`;
  $("#unsaved-badge").hidden = !unsaved;
  $("#unsaved-badge").textContent = unsaved ? String(unsaved) : "";
}

$("#ruleset-load").addEventListener("click", () => {
  loadPanel($("#load-slot"));
  $("#load-dialog").showModal();
});
/* The whole page takes a drop. A box that handles its own has already called preventDefault. */
const hasFiles = (e) => Array.from(e.dataTransfer ? e.dataTransfer.types : []).includes("Files");
addEventListener("dragover", (e) => {
  if (!hasFiles(e)) return;
  if (!e.defaultPrevented) document.body.classList.add("dropping"); else document.body.classList.remove("dropping");
  e.preventDefault();
});
addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("dropping"); });
addEventListener("drop", async (e) => {
  document.body.classList.remove("dropping");
  if (e.defaultPrevented || !hasFiles(e)) return;
  e.preventDefault();
  loadFiles(await droppedFiles(e.dataTransfer), false);
});
