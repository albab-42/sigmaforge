"""HTTP API behind the web interface.

State is a single in-process workspace. That is deliberate: this is an
engineering tool for a small team, not a multi-tenant service, and a shared
workspace means two engineers looking at the same loaded ruleset see the
same thing. Nothing is persisted, so restarting clears it.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import __version__
from .logtest import LogtestRunner
from .service import Converter, Workspace, detect_format, load_settings

BASE_DIR = os.environ.get("SIGMAFORGE_HOME", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

app = FastAPI(title="SigmaForge", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json")

_settings = load_settings(os.path.join(BASE_DIR, "config/settings.yml"))
_api = _settings.setdefault("logtest", {}).setdefault("api", {})
for key, env in (("url", "SIGMAFORGE_API_URL"), ("user", "SIGMAFORGE_API_USER"), ("password", "SIGMAFORGE_API_PASSWORD")):
    if os.environ.get(env):
        _api[key] = os.environ[env]

converter = Converter(_settings, base_dir=BASE_DIR)
workspace = Workspace(converter)
runner = LogtestRunner(_settings.get("logtest", {}))


class ConvertRequest(BaseModel):
    content: str
    source_format: str = "auto"
    target_format: str = "wazuh-xml"
    source_name: str = ""
    start_id: Optional[int] = None
    fold_parents: bool = True
    use_workspace: bool = True   # resolve parents against the loaded ruleset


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


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    with open(os.path.join(WEB_DIR, "index.html"), "r", encoding="utf-8") as handle:
        return HTMLResponse(handle.read())


@app.get("/app.js")
def app_js() -> FileResponse:
    return FileResponse(os.path.join(WEB_DIR, "app.js"), media_type="application/javascript")


@app.get("/styles.css")
def styles() -> FileResponse:
    return FileResponse(os.path.join(WEB_DIR, "styles.css"), media_type="text/css")


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "version": __version__,
        "base_dir": BASE_DIR,
        "fieldmaps": [m.name for m in converter.mapper.maps],
        "local_id_range": converter.settings["local_id_range"],
        "logtest": runner.status(),
        "workspace": {"rules": len(workspace.rules), "sources": len(workspace.sources)},
    }


@app.post("/api/detect")
def detect(payload: ConvertRequest) -> Dict[str, str]:
    return {"format": detect_format(payload.content, payload.source_name)}


@app.post("/api/convert")
def convert(payload: ConvertRequest) -> Dict[str, Any]:
    if not payload.content.strip():
        raise HTTPException(status_code=400, detail="content is empty")
    result = converter.convert(
        payload.content, payload.source_format, payload.target_format, payload.source_name,
        payload.start_id, fold_parents=payload.fold_parents,
        scope=(workspace.rules if payload.use_workspace and workspace.rules else None),
    )
    return {
        "output": result.output,
        "warnings": result.warnings,
        "errors": result.errors,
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


@app.post("/api/workspace/load")
def load(payload: LoadRequest) -> Dict[str, Any]:
    if payload.replace:
        workspace.rules, workspace.sources, workspace.errors, workspace.warnings = [], [], [], []
    for entry in payload.files:
        workspace.load_text(entry.get("content", ""), entry.get("name", "upload"))
    if payload.paths:
        resolved = [p if os.path.isabs(p) else os.path.join(BASE_DIR, p) for p in payload.paths]
        existing = workspace.rules
        workspace.load_paths(resolved)
        if not payload.replace:
            workspace.rules = existing + workspace.rules
    return workspace.summary()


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
    match = next((r for r in workspace.rules if r.id == rule_id), None)
    if match is None:
        raise HTTPException(status_code=404, detail=f"rule {rule_id} is not loaded")
    findings = [f for f in workspace.lint().findings if f.rule_id == rule_id]
    return {
        "id": match.id,
        "level": match.level,
        "description": match.description,
        "groups": match.groups,
        "mitre": match.mitre,
        "parent_sid": match.parent_sid,
        "parent_group": match.parent_group,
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
    try:
        output, _warnings = converter.write(list(workspace.rules), target_format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    extension = {"sigma": "yml", "wazuh-xml": "xml", "wazuh5-yaml": "yml", "elastalert2": "yml"}[target_format]
    return PlainTextResponse(
        output,
        headers={"Content-Disposition": f'attachment; filename="sigmaforge-export.{extension}"'},
    )


@app.post("/api/logtest")
def logtest(payload: LogtestRequest) -> Dict[str, Any]:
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
