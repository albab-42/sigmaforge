/* Starts the page: which view is showing, the theme, and what the server says about itself. */
import { $, $$, api, closeDrawer, loaded, onRuleset, setRuleset, store, toast } from "./core.js";
import { renderState } from "./load.js";
import * as migrate from "./migrate.js";
import * as convert from "./convert.js";
import * as explore from "./explore.js";
import * as check from "./check.js";
import * as logtest from "./logtest.js";
import * as manage from "./manage.js";

const VIEWS = { migrate, convert, explore, check, manage, logtest };

/* The address carries the view (and a rule, for Explore), so back and bookmarks work. */
function route() {
  const [name, rest] = location.hash.slice(1).split("/");
  const key = Object.hasOwn(VIEWS, name) ? name : "migrate";
  let focus = "";
  try { focus = decodeURIComponent(rest || ""); } catch (_) { /* a mangled address */ }
  closeDrawer();
  $$(".view").forEach((v) => { v.hidden = v.id !== `view-${key}`; });
  $$(".views a").forEach((a) => {
    if (a.dataset.view === key) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  document.title = `${$(`#view-${key} h1`).textContent} · SigmaForge`;
  VIEWS[key].render(focus);
}
addEventListener("hashchange", () => { if (location.hash !== "#stage") { route(); scrollTo(0, 0); } });

onRuleset(() => {
  migrate.forget();
  explore.forget();
  renderState();
  if (location.hash.startsWith("#explore/")) history.replaceState(null, "", "#explore");
  route();
});

/* ----------------------------------------------------------------------- theme */
const dark = matchMedia("(prefers-color-scheme: dark)");
const isDark = () => (document.documentElement.dataset.theme || (dark.matches ? "dark" : "light")) === "dark";
const label = () => { $("#theme-toggle").textContent = isDark() ? "Light theme" : "Dark theme"; };
$("#theme-toggle").addEventListener("click", () => {
  const next = isDark() ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("sigmaforge-theme", next); } catch (_) { /* not stored, still applied */ }
  label();
});
dark.addEventListener("change", label);
label();

$("#rail-coverage").addEventListener("click", (e) => {
  if (loaded()) return;
  e.preventDefault();
  toast("Load rules first. The page shows which ATT&CK techniques they cover.", true);
});

/* ------------------------------------------------------------------------ boot */
(async function boot() {
  try {
    const health = await api("api/health");
    $("#version").textContent = `Version ${health.version}`;
    store.edits = Boolean(health.edits);
    logtest.setEngine(health.logtest);
    $("#engine-label").textContent = `Log tests: ${health.logtest.socket.available ? "manager"
      : health.logtest.api.configured ? "Wazuh API" : "offline"}`;
    if (health.workspace.rules) { setRuleset(await api("api/workspace")); return; }
  } catch (error) { toast(error.message, true); }
  renderState();
  route();
})();
