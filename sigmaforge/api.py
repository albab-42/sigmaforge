"""HTTP API behind the web interface.

State is a single in-process workspace. That is deliberate: this is an
engineering tool for a small team, not a multi-tenant service, and a shared
workspace means two engineers looking at the same loaded ruleset see the
same thing. Nothing is persisted, so restarting clears it.
"""

from __future__ import annotations

import copy
import ipaddress
import mimetypes
import os
import socket
from typing import Any, Dict, List, Optional

import yaml

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import __version__, coverage_html
from .logtest import LogtestRunner
from .manage import Editor, Refused
from .migrate import REASONS, TARGET_VERSION
from .service import (FORMATS, SOURCE_NAMES, Converter, Workspace, default_home, detect_format, is_decoder_file, load_order,
                      load_settings)

BASE_DIR = default_home()
WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

app = FastAPI(title="SigmaForge", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json")

_settings = load_settings(os.path.join(BASE_DIR, "config/settings.yml"))
_api = _settings.setdefault("logtest", {}).setdefault("api", {})
for key, env in (("url", "SIGMAFORGE_API_URL"), ("user", "SIGMAFORGE_API_USER"), ("password", "SIGMAFORGE_API_PASSWORD")):
    if os.environ.get(env):
        _api[key] = os.environ[env]

converter = Converter(_settings, base_dir=BASE_DIR)
workspace = Workspace(converter)
editor = Editor(workspace)
runner = LogtestRunner(_settings.get("logtest", {}))
# Changing rules is on when SigmaForge serves this computer only. `sigmaforge serve` turns it off for a server
# others can reach, unless started with --allow-edits, and --read-only turns it off everywhere.
EDITS = os.environ.get("SIGMAFORGE_EDITS", "on").lower() not in ("off", "0", "no", "false")


class ConvertRequest(BaseModel):
    content: str
    source_format: str = "auto"
    target_format: str = "wazuh5"
    source_name: str = ""
    start_id: Optional[int] = None
    fold_parents: bool = True
    use_workspace: bool = True   # resolve parents against the loaded ruleset


class ChangeRequest(BaseModel):
    op: str
    file: str = ""
    id: str = ""
    xml: str = ""
    text: str = ""
    after: str = ""
    typed: str = ""
    new_file: Optional[Dict[str, str]] = None

    def plain(self) -> Dict[str, Any]:
        return self.model_dump() if hasattr(self, "model_dump") else self.dict()


class ApplyRequest(ChangeRequest):
    base: str
    confirm: bool = False


class ConfirmRequest(BaseModel):
    confirm: bool = False
    reviewed: bool = False
    number: int = 0


class LoadRequest(BaseModel):
    files: List[Dict[str, str]] = Field(default_factory=list)  # [{name, content}]
    paths: List[str] = Field(default_factory=list)
    replace: bool = True


class LogtestRequest(BaseModel):
    log: str
    log_format: str = "syslog"
    location: str = "sigmaforge"
    backend: str = "auto"
    rules_content: Optional[str] = None
    rules_format: str = "auto"


ALLOWED_HOSTS = {h.strip().lower() for h in os.environ.get("SIGMAFORGE_ALLOWED_HOSTS", "").split(",") if h.strip()}


def host_allowed(header: str) -> bool:
    """A web page anywhere can point its own domain name at 127.0.0.1 and then read this server's answers
    (DNS rebinding). It cannot do that with an address, localhost or this machine's name."""
    host = header.rsplit(":", 1)[0] if not header.endswith("]") and ":" in header else header
    host = host.strip("[]").rstrip(".").lower()
    if "." not in host and ":" not in host:
        return bool(host)                   # localhost, or a machine name on the local network
    if host in ALLOWED_HOSTS or host in (socket.gethostname().lower(), socket.getfqdn().lower()):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@app.exception_handler(Exception)
async def unexpected(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse({"detail": f"SigmaForge hit an error it did not expect ({type(exc).__name__}). "
                                   "The details are in the window it runs in."}, status_code=500)


@app.middleware("http")
async def headers(request: Request, call_next):
    if not host_allowed(request.headers.get("host", "")):
        return PlainTextResponse("SigmaForge does not answer to this name. Use its address, or list the name in "
                                 "SIGMAFORGE_ALLOWED_HOSTS.", status_code=421)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    if not request.url.path.startswith("/api/docs"):
        # Rule files are untrusted text. Nothing inline runs, nothing is fetched from elsewhere.
        # The coverage page brings its own: it carries its script inside, locked by hash.
        response.headers.setdefault("Content-Security-Policy",
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    if not request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache"      # an upgrade must not run last version's script
    return response


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "version": __version__,
        "base_dir": BASE_DIR,
        "fieldmaps": [m.name for m in converter.mapper.maps],
        "local_id_range": converter.settings["local_id_range"],
        "wazuh5_target": TARGET_VERSION,
        "stock_rules": len(converter.stock),
        "logtest": runner.status(),
        "workspace": {"rules": len(workspace.rules), "sources": len(workspace.sources)},
        "edits": EDITS,
    }


@app.post("/api/detect")
def detect(payload: ConvertRequest) -> Dict[str, str]:
    return {"format": detect_format(payload.content, payload.source_name)}


@app.post("/api/convert")
def convert(payload: ConvertRequest) -> Dict[str, Any]:
    if not payload.content.strip():
        raise HTTPException(status_code=400, detail="content is empty")
    if payload.target_format not in FORMATS:
        raise HTTPException(status_code=400, detail=f"unknown target format {payload.target_format!r}")
    if payload.source_format not in ("auto", *SOURCE_NAMES):
        raise HTTPException(status_code=400, detail=f"unknown source format {payload.source_format!r}")
    result = converter.convert(
        payload.content, payload.source_format, payload.target_format, payload.source_name,
        payload.start_id, fold_parents=payload.fold_parents,
        scope=(workspace.rules if payload.use_workspace and workspace.rules else None),
    )
    return {
        "output": result.output,
        "warnings": result.warnings,
        "errors": result.errors,
        "monitors": result.monitors,
        "stats": result.stats,
        "ok": result.ok,
        "dependencies": result.dependencies.to_dict() if result.dependencies else None,
        "scope_rules": len(workspace.rules) if payload.use_workspace else 0,
        "rules": [
            {
                "id": r.id,
                "title": r.title,
                "level": r.level,
                "conditions": len(r.conditions),
                "variant_of": r.variant_of,
                "variant_index": r.variant_index,
                "logsource": r.logsource,
                "mitre": r.mitre,
            }
            for r in result.rules
        ],
    }


def _keep_unsaved(replace: bool) -> None:
    """Loading something new in place of the rules must not throw away changes nobody saved."""
    if replace and workspace.unsaved:
        n = len(workspace.unsaved)
        raise HTTPException(status_code=409, detail=f"{n} changed file{'s are' if n > 1 else ' is'} not saved. Save or "
                            "download the changes on the Manage page, or discard them there, then load again.")


@app.post("/api/workspace/load")
def load(payload: LoadRequest) -> Dict[str, Any]:
    _keep_unsaved(payload.replace)
    try:
        with workspace.replacing(payload.replace):
            # `name` may carry the folder the browser read the file from; it decides which definition wins.
            for entry in sorted(payload.files, key=lambda e: load_order(e.get("name", ""))):
                name, content = entry.get("name") or "upload", entry.get("content", "")
                if not is_decoder_file(name, content):
                    flat = name.replace("\\", "/")
                    workspace.load_text(content, flat.rsplit("/", 1)[-1], key=flat)
            if payload.paths:
                resolved = [p if os.path.isabs(p) else os.path.join(BASE_DIR, p) for p in payload.paths]
                workspace.load_paths(resolved, replace=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return workspace.summary()


MAX_UPLOAD = 64 * 1024 * 1024


@app.post("/api/workspace/archive")
async def load_archive(request: Request, replace: bool = True) -> Dict[str, Any]:
    """A .zip or .tar.gz of a manager's rule folders, as the raw request body."""
    # A cross-site form can only send three content types without a preflight; this is none of them.
    if request.headers.get("content-type", "").split(";")[0] != "application/octet-stream":
        raise HTTPException(status_code=415, detail="send the archive as application/octet-stream")
    _keep_unsaved(replace)
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_UPLOAD:
            raise HTTPException(status_code=413, detail="the archive is larger than 64 MB")
    def work() -> Dict[str, Any]:
        with workspace.replacing(replace):
            workspace.load_archive(bytes(data))
        return workspace.summary()
    try:
        return await run_in_threadpool(work)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/workspace/stock")
def load_stock() -> Dict[str, Any]:
    """Wazuh's own Wazuh 4 rules, which ship with SigmaForge: something to look at without a ruleset at hand."""
    _keep_unsaved(True)
    with workspace.replacing():
        workspace.load_stock()
    return workspace.summary()


def _migration(child_alerts: str, sysmon_tags: bool = False):
    if child_alerts not in ("both", "deepest"):
        raise HTTPException(status_code=400, detail="child_alerts must be 'both' or 'deepest'")
    if not workspace.rules:
        raise HTTPException(status_code=400, detail="no rules loaded")
    return workspace.migration(child_alerts, sysmon_tags)


@app.get("/api/migration")
def migration(child_alerts: str = "both", sysmon_tags: bool = False) -> Dict[str, Any]:
    done = _migration(child_alerts, sysmon_tags)
    slim = [{k: v for k, v in row.items() if k not in ("notes", "problems", "counts")} for row in done.rows]
    return {"summary": done.summary(), "rows": slim}


@app.get("/api/migration/rule")
def migration_rule(key: str, child_alerts: str = "both", sysmon_tags: bool = False) -> Dict[str, Any]:
    done = _migration(child_alerts, sysmon_tags)
    row = next((r for r in done.rows if r["key"] == key), None)
    if row is None:
        raise HTTPException(status_code=404, detail=f"rule {key} is not loaded")
    source = wrapper = ""
    if row["format"] == "wazuh-xml":    # the last definition of an id is the one in force
        rule = next((r for r in reversed(workspace.rules) if str(r.id) == row["id"]), None)
        source = rule.raw.get("xml", "") if rule else ""
        wrapper = "".join(f"{g}," for g in rule.raw.get("wrapper_groups") or []) if rule else ""
    why = REASONS.get(row["reason_key"])
    # An ElastAlert monitor comes with a rule for the single event it counts, which has no row of its own.
    single = next((i for i in row.get("counts") or [] if row["format"] == "elastalert2"), "")
    return {**row, "yaml": done.rule_yaml(key if key in done.docs else single), "monitor": done.monitor_json(key),
            "source": source, "wrapper": wrapper,
            "what": why[2] if why else "", "todo": why[3] if why else ""}


@app.get("/api/migration/bundle")
def migration_bundle(child_alerts: str = "both", sysmon_tags: bool = False, own_only: bool = False) -> Response:
    return Response(_migration(child_alerts, sysmon_tags).bundle(own_only), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="sigmaforge-wazuh5.zip"'})


@app.get("/api/migration/coverage")
def migration_coverage(child_alerts: str = "both", sysmon_tags: bool = False) -> Response:
    """The ATT&CK use-case page for the rules that convert."""
    _migration(child_alerts, sysmon_tags)
    page = workspace.coverage_page(child_alerts, sysmon_tags)
    return Response(page, media_type="text/html; charset=utf-8",
                    headers={"Content-Security-Policy": coverage_html.policy(page) + "; frame-ancestors 'none'"})


@app.get("/api/workspace")
def workspace_summary() -> Dict[str, Any]:
    return workspace.summary()


@app.get("/api/workspace/graph")
def graph() -> Dict[str, Any]:
    return workspace.graph().to_dict()


@app.get("/api/workspace/lint")
def lint_workspace() -> Dict[str, Any]:
    return workspace.lint().to_dict()


@app.get("/api/workspace/rule/{rule_id}")
def rule_detail(rule_id: str) -> Dict[str, Any]:
    match = next((r for r in reversed(workspace.rules) if r.id == rule_id), None)
    if match is None:
        raise HTTPException(status_code=404, detail=f"rule {rule_id} is not loaded")
    findings = [f for f in workspace.lint().findings if f.rule_id == rule_id]
    native = match.origin == "wazuh5-rule"       # a Wazuh 5 rule already: shown as it is
    entry = workspace.file_of(match)
    writable, why = workspace.writable(entry) if entry else (False, "")
    return {
        "file": entry.key if entry else "",
        "file_format": entry.format if entry else "",
        "writable": writable and EDITS,
        "why_not": why if EDITS else "This SigmaForge was started read-only.",
        "stock": bool(entry and not writable),
        "id": match.id,
        "level": match.severity if native else match.level,
        "description": match.title if native else match.description,
        "yaml": yaml.safe_dump(match.raw, sort_keys=False, allow_unicode=True, width=120) if native else "",
        "groups": match.groups,
        "mitre": match.mitre,
        "parent_sid": match.parent_sid,
        "parent_group": match.parent_group,
        "decoder": match.logsource.get("decoder", ""),
        "source": match.source_name,
        "line": match.line,
        "conditions": [
            {"field": c.field, "operator": c.operator, "values": c.values, "negate": c.negate}
            for c in match.conditions
        ],
        "correlation": (
            {
                "frequency": match.correlation.frequency,
                "timeframe": match.correlation.timeframe,
                "same_fields": match.correlation.same_fields,
                "if_matched_sid": match.correlation.if_matched_sid,
                "if_matched_group": match.correlation.if_matched_group,
            }
            if match.correlation
            else None
        ),
        "xml": match.raw.get("xml", ""),
        "downstream": workspace.blast_radius(rule_id),
        "findings": [
            {"code": f.code, "severity": f.severity, "message": f.message, "detail": f.detail, "fix": f.fix}
            for f in findings
        ],
    }


@app.get("/api/workspace/export/{target_format}", response_class=PlainTextResponse)
def export(target_format: str) -> PlainTextResponse:
    if not workspace.rules:
        raise HTTPException(status_code=400, detail="no rules loaded")
    if target_format == "wazuh5":
        done = workspace.migration()
        return PlainTextResponse("---\n".join(done.rule_yaml(k) for k in done.docs), headers={
            "Content-Disposition": 'attachment; filename="sigmaforge-export.yml"'})
    rules = [r for r in workspace.rules if r.origin != "wazuh5-rule"]     # converted into Wazuh 5, never out of it
    if not rules:
        raise HTTPException(status_code=400, detail="These are Wazuh 5 rules already. SigmaForge converts into Wazuh 5, "
                                                    "not out of it.")
    try:
        # a copy: writing Wazuh XML allocates new ids, and the loaded rules must keep theirs
        output, _warnings = converter.write(copy.deepcopy(rules), target_format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    extension = {"sigma": "yml", "wazuh-xml": "xml", "wazuh5-yaml": "yml", "elastalert2": "yml"}[target_format]
    return PlainTextResponse(
        output,
        headers={"Content-Disposition": f'attachment; filename="sigmaforge-export.{extension}"'},
    )


# ------------------------------------------------------------------ changing rules


def _edits() -> None:
    if not EDITS:
        raise HTTPException(status_code=403, detail="This SigmaForge was started read-only, so rules cannot be changed "
                                                    "here. Start it on your own computer to change them.")


def _refused(exc: Refused) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


def _state() -> Dict[str, Any]:
    return {**editor.state(), "edits": EDITS, "summary": workspace.summary()}


@app.get("/api/manage")
def manage_state() -> Dict[str, Any]:
    return _state()


@app.get("/api/manage/template")
def manage_template(parent: str = "", copy_of: str = "", override: str = "") -> Dict[str, str]:
    try:
        return editor.template(parent=parent, copy_of=copy_of, override=override)
    except Refused as exc:
        raise _refused(exc) from exc


@app.get("/api/manage/rule")
def manage_rule(file: str, id: str) -> Dict[str, str]:
    try:
        return {"file": file, "id": id, "xml": editor.rule_text(file, id)}
    except Refused as exc:
        raise _refused(exc) from exc


@app.get("/api/manage/file")
def manage_file(file: str) -> Dict[str, Any]:
    try:
        entry = editor.entry(file)
    except Refused as exc:
        raise _refused(exc) from exc
    return {"file": entry.key, "name": entry.name, "format": entry.format, "text": entry.text or "",
            "changed": entry.changed, "diff": editor.diff(file)[0]["diff"] if entry.changed and not entry.new else ""}


@app.post("/api/manage/check")
def manage_check(payload: ChangeRequest) -> Dict[str, Any]:
    """What a change would do. Changes nothing."""
    _edits()
    try:
        plan = editor.plan(payload.plain())
    except Refused as exc:
        raise _refused(exc) from exc
    return {"ok": plan.ok, "summary": plan.summary, "errors": plan.errors, "warnings": plan.warnings,
            "diff": editor.diff(plan), "base": editor.base(plan)}


@app.post("/api/manage/apply")
def manage_apply(payload: ApplyRequest) -> Dict[str, Any]:
    """Makes a change that was checked, if the files are still as they were then."""
    _edits()
    request = payload.plain()
    base, confirm = request.pop("base"), request.pop("confirm")
    try:
        change = editor.apply(request, base, confirm)
    except Refused as exc:
        raise _refused(exc) from exc
    return {"done": change.summary, "rule_id": change.rule_id, **_state()}


@app.post("/api/manage/undo")
def manage_undo(payload: ConfirmRequest) -> Dict[str, Any]:
    _edits()
    try:
        change = editor.undo(payload.number, payload.confirm)
    except Refused as exc:
        raise _refused(exc) from exc
    return {"done": f"Undone: {change.summary}", **_state()}


@app.post("/api/manage/discard")
def manage_discard(payload: ConfirmRequest) -> Dict[str, Any]:
    _edits()
    try:
        count = editor.discard(payload.confirm)
    except Refused as exc:
        raise _refused(exc) from exc
    return {"done": f"Discarded the changes to {count} file{'s' if count != 1 else ''}", **_state()}


@app.post("/api/manage/save")
def manage_save(payload: ConfirmRequest) -> Dict[str, Any]:
    _edits()
    try:
        saved = editor.save(payload.confirm, payload.reviewed)
    except Refused as exc:
        raise _refused(exc) from exc
    return {"saved": saved, **_state()}


@app.get("/api/manage/download")
def manage_download() -> Response:
    if not workspace.unsaved:
        raise HTTPException(status_code=400, detail="Nothing has changed.")
    return Response(editor.download(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="sigmaforge-changed-rules.zip"'})


@app.post("/api/logtest")
def logtest(payload: LogtestRequest) -> Dict[str, Any]:
    if len(payload.log) > 65535:
        raise HTTPException(status_code=400, detail="that is more than 64 KB, the most Wazuh reads as one event")
    rules = workspace.rules
    if payload.rules_content:
        scratch = Workspace(converter)
        scratch.load_text(payload.rules_content, "scratch", payload.rules_format)
        rules = scratch.rules
    result = runner.run(payload.log, payload.log_format, payload.location, payload.backend, rules)
    return result.to_dict()


@app.get("/api/logtest/status")
def logtest_status() -> Dict[str, Any]:
    return runner.status()


mimetypes.add_type("text/javascript", ".js")     # Windows may map .js to text/plain, which modules refuse
app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
