/* Getting a ruleset in: files, a folder, an archive, or a path on the server. */
import { $, $$, api, esc, loaded, plural, post, setRuleset, store, toast } from "./core.js";

const RULE_FILE = /\.(xml|ya?ml)(\.\w+)?$/i;         // local_rules.xml.bak counts
const ARCHIVE = /\.(zip|tar|tgz|tar\.gz)$/i;
let busy = false;

/* The same panel is the Migrate page's empty state and the dialog's content. */
export function loadPanel(host) {
  host.innerHTML = `
    <div class="drop">
      <b>Drop your rules here</b>
      <p class="muted">Wazuh 4, Sigma or ElastAlert2. A whole manager works best, so parents and exceptions
        resolve against your own version of the stock rules.</p>
      <div class="row">
        <button class="btn primary" type="button" data-pick="rules-file">Choose files or an archive</button>
        <button class="btn" type="button" data-pick="rules-folder">Choose a folder</button>
      </div>
      <label class="tick" ${loaded() ? "" : "hidden"}><input type="checkbox" class="keep"> Keep the rules already loaded</label>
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
  const path = $(".path", host);
  const go = () => {
    if (path.value.trim()) load(() => post("api/workspace/load", { paths: [path.value.trim()], replace: !keep() }));
    else path.focus();
  };
  $(".load-path", host).addEventListener("click", go);
  path.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
}

async function droppedFiles(transfer) {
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

async function loadFiles(files, keep) {
  const archives = files.filter(([name]) => ARCHIVE.test(name));
  const rules = files.filter(([name]) => RULE_FILE.test(name));
  if (!archives.length && !rules.length) {
    toast(files.length ? "None of those are rule files. SigmaForge reads .xml, .yml, .zip and .tar.gz." : "Nothing was chosen.", true);
    return;
  }
  await load(async () => {
    let replace = !keep;
    let summary;
    for (const [, file] of archives) {
      summary = await api(`api/workspace/archive?replace=${replace}`, {
        method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file });
      replace = false;
    }
    if (rules.length) {
      const read = await Promise.all(rules.map(async ([name, file]) => ({ name, content: await file.text() })));
      summary = await post("api/workspace/load", { files: read, replace });
    }
    return summary;
  });
}

async function load(request) {
  if (busy) return;
  busy = true;
  const buttons = $$(".drop button, .load-path");
  buttons.forEach((b) => { b.disabled = true; });
  $("#ruleset-state").textContent = "Loading…";
  try {
    const summary = await request();
    setRuleset(summary);
    if (summary.rules) {
      $("#load-dialog").close();
      toast(`${plural(summary.rules, "rule")} loaded from ${plural(summary.sources.length, "file")}`);
    } else {
      toast(summary.errors[0] || "No rules were found there.", true);
    }
  } catch (error) {
    toast(error.message, true);
    renderState();
  } finally {
    busy = false;
    buttons.forEach((b) => { b.disabled = false; });
  }
}

export function renderState() {
  const s = store.summary;
  $("#ruleset-state").innerHTML = loaded()
    ? `${plural(s.rules, "rule")} from ${s.sources.length === 1 ? esc(s.sources[0].name) : plural(s.sources.length, "file")}`
    : "Nothing loaded";
  $("#ruleset-load").textContent = loaded() ? "Change" : "Load rules";
}

$("#ruleset-load").addEventListener("click", () => {
  loadPanel($("#load-slot"));
  $("#load-dialog").showModal();
});
/* A file dropped beside the target must not replace the page. */
["dragover", "drop"].forEach((t) => addEventListener(t, (e) => e.preventDefault()));
