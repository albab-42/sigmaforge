"""Run a raw log through Wazuh's analysis engine.

Three backends, tried in the order listed unless one is forced:

socket   Talks to /var/ossec/queue/sockets/logtest directly. Only works when
         SigmaForge runs on the manager itself. This is what the shipped
         wazuh-logtest CLI uses, and it gives the real decoder output.
api      Uses the Wazuh RESTful API's /logtest endpoint. Works from a
         separate host, needs credentials. Preferred for staging.
offline  No Wazuh at all. Matches the loaded rules' patterns against the raw
         line and reports what would plausibly fire. It knows nothing about
         decoders, so it cannot tell you whether a field was extracted -- and
         that is usually the question. Treated as a fallback, and every
         result is labelled approximate.
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import ssl
import struct
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .models import Rule

DEFAULT_SOCKET = "/var/ossec/queue/sockets/logtest"


@dataclass
class LogtestResult:
    backend: str
    ok: bool
    approximate: bool = False
    decoder: Optional[str] = None
    fields: Dict[str, Any] = field(default_factory=dict)
    rule_id: Optional[str] = None
    rule_level: Optional[int] = None
    rule_description: Optional[str] = None
    groups: List[str] = field(default_factory=list)
    candidates: List[Dict[str, Any]] = field(default_factory=list)
    messages: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# Local socket
# --------------------------------------------------------------------------


class LogtestSocket:
    """Length-prefixed JSON over the analysisd logtest UNIX socket."""

    def __init__(self, path: str = DEFAULT_SOCKET, timeout: float = 10.0):
        self.path = path
        self.timeout = timeout
        self.token: Optional[str] = None

    def available(self) -> bool:
        return os.path.exists(self.path)

    def _send(self, payload: dict) -> dict:
        message = json.dumps(payload).encode("utf-8")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.path)
            sock.sendall(struct.pack("<I", len(message)) + message)
            header = _recv_exact(sock, 4)
            size = struct.unpack("<I", header)[0]
            body = _recv_exact(sock, size)
        return json.loads(body.decode("utf-8", errors="replace"))

    def run(self, log: str, log_format: str = "syslog", location: str = "sigmaforge") -> LogtestResult:
        parameters = {
            "event": log,
            "log_format": log_format,
            "location": location,
        }
        if self.token:
            parameters["token"] = self.token
        payload = {
            "version": 1,
            "origin": {"name": "sigmaforge", "module": "sigmaforge"},
            "command": "log_processing",
            "parameters": parameters,
        }
        try:
            response = self._send(payload)
        except (OSError, ValueError) as exc:
            return LogtestResult(backend="socket", ok=False, error=str(exc))
        data = response.get("data") or {}
        self.token = data.get("token") or self.token
        return _result_from_wazuh_output("socket", data)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise OSError("logtest socket closed early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


# --------------------------------------------------------------------------
# Wazuh API
# --------------------------------------------------------------------------


class LogtestAPI:
    def __init__(self, base_url: str, user: str, password: str, verify_tls: bool = False, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.user = user
        self.password = password
        self.timeout = timeout
        self.context = ssl.create_default_context()
        if not verify_tls:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE
        self.jwt: Optional[str] = None
        self.token: Optional[str] = None

    def available(self) -> bool:
        return bool(self.base_url and self.user)

    def _authenticate(self) -> None:
        credentials = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        request = urllib.request.Request(
            f"{self.base_url}/security/user/authenticate",
            method="POST",
            headers={"Authorization": f"Basic {credentials}"},
        )
        with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
            body = json.loads(response.read().decode())
        self.jwt = (body.get("data") or {}).get("token")
        if not self.jwt:
            raise RuntimeError("authentication succeeded but no token was returned")

    def run(self, log: str, log_format: str = "syslog", location: str = "sigmaforge") -> LogtestResult:
        try:
            if not self.jwt:
                self._authenticate()
            payload: Dict[str, Any] = {"event": log, "log_format": log_format, "location": location}
            if self.token:
                payload["token"] = self.token
            request = urllib.request.Request(
                f"{self.base_url}/logtest",
                method="PUT",
                data=json.dumps(payload).encode(),
                headers={"Authorization": f"Bearer {self.jwt}", "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
                body = json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:400]
            if exc.code == 401:
                self.jwt = None
            return LogtestResult(backend="api", ok=False, error=f"HTTP {exc.code}: {detail}")
        except (urllib.error.URLError, OSError, ValueError, RuntimeError) as exc:
            return LogtestResult(backend="api", ok=False, error=str(exc))

        data = (body.get("data") or {})
        self.token = data.get("token") or self.token
        return _result_from_wazuh_output("api", data)


def _result_from_wazuh_output(backend: str, data: dict) -> LogtestResult:
    output = data.get("output") or {}
    decoder = (output.get("decoder") or {}).get("name")
    rule = output.get("rule") or {}
    result = LogtestResult(
        backend=backend,
        ok=True,
        decoder=decoder,
        fields=_flatten(output.get("data") or {}),
        rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
        rule_level=rule.get("level"),
        rule_description=rule.get("description"),
        groups=list(rule.get("groups") or []),
        messages=list(data.get("messages") or []),
        raw=data,
    )
    if not decoder:
        result.messages.append(
            "No decoder matched this log. Rules that reference decoded fields cannot fire until a decoder "
            "extracts them, so fix the decoder before looking at the rule."
        )
    return result


def _flatten(obj: Any, prefix: str = "") -> Dict[str, Any]:
    flat: Dict[str, Any] = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            flat.update(_flatten(value, f"{prefix}{key}."))
    elif isinstance(obj, list):
        flat[prefix.rstrip(".")] = obj
    else:
        flat[prefix.rstrip(".")] = obj
    return flat


# --------------------------------------------------------------------------
# Offline
# --------------------------------------------------------------------------


def run_offline(log: str, rules: List[Rule]) -> LogtestResult:
    """Pattern-match the raw line. No decoding, so this is a hint, not a verdict."""
    candidates: List[Dict[str, Any]] = []
    for rule in rules:
        if not rule.conditions:
            continue
        hits, misses = [], []
        for match in rule.conditions:
            matched = _condition_hits_raw(match, log)
            entry = {
                "field": match.field,
                "operator": ("must NOT " + match.operator) if match.negate else match.operator,
                "values": match.values,
                "negate": match.negate,
            }
            (hits if matched != match.negate else misses).append(entry)
        if not hits:
            continue
        candidates.append(
            {
                "rule_id": rule.id or rule.source_name or rule.title or "(unnumbered)",
                "level": rule.level,
                "description": rule.description or rule.title,
                "matched": len(hits),
                "total": len(rule.conditions),
                "complete": not misses,
                "unmatched": misses,
                "parent": rule.parent_sid or rule.parent_group,
                "source": rule.source_name,
            }
        )
    candidates.sort(key=lambda c: (c["complete"], c["matched"] / max(1, c["total"]), c["level"]), reverse=True)

    best = next((c for c in candidates if c["complete"]), None)
    return LogtestResult(
        backend="offline",
        ok=True,
        approximate=True,
        rule_id=best["rule_id"] if best else None,
        rule_level=best["level"] if best else None,
        rule_description=best["description"] if best else None,
        candidates=candidates[:25],
        messages=[
            "Offline mode matches patterns against the raw line only. It does not run decoders, so it cannot "
            "tell you whether a field was extracted -- point SigmaForge at a manager socket or the Wazuh API "
            "for a real answer."
        ],
    )


def _condition_hits_raw(match, log: str) -> bool:
    for value in match.values:
        try:
            if match.operator == "equals":
                if re.search(rf"(?i)(?:^|\s|=|\"){re.escape(value)}(?:$|\s|\"|,)", log):
                    return True
            elif match.operator in ("contains", "keyword"):
                if value.lower() in log.lower():
                    return True
            elif match.operator == "startswith":
                if re.search(rf"(?i){re.escape(value)}", log):
                    return True
            elif match.operator == "endswith":
                if re.search(rf"(?i){re.escape(value)}", log):
                    return True
            elif match.operator == "re":
                if re.search(value, log):
                    return True
            elif match.operator == "exists":
                if match.field.lower() in log.lower():
                    return True
            else:
                if value.lower() in log.lower():
                    return True
        except re.error:
            continue
    return False


# --------------------------------------------------------------------------


class LogtestRunner:
    """Picks a backend and remembers the session token between calls."""

    def __init__(self, settings: Dict[str, Any]):
        self.settings = settings or {}
        self.socket_backend = LogtestSocket(self.settings.get("socket_path", DEFAULT_SOCKET))
        api_conf = self.settings.get("api") or {}
        self.api_backend = (
            LogtestAPI(
                api_conf.get("url", ""),
                api_conf.get("user", ""),
                api_conf.get("password", ""),
                verify_tls=bool(api_conf.get("verify_tls", False)),
            )
            if api_conf.get("url")
            else None
        )

    def status(self) -> Dict[str, Any]:
        return {
            "socket": {"path": self.socket_backend.path, "available": self.socket_backend.available()},
            "api": {"url": self.api_backend.base_url if self.api_backend else None,
                    "configured": bool(self.api_backend)},
            "offline": {"available": True},
        }

    def run(self, log: str, log_format: str = "syslog", location: str = "sigmaforge",
            backend: str = "auto", rules: Optional[List[Rule]] = None) -> LogtestResult:
        order = [backend] if backend != "auto" else ["socket", "api", "offline"]
        last: Optional[LogtestResult] = None
        for name in order:
            if name == "socket" and self.socket_backend.available():
                last = self.socket_backend.run(log, log_format, location)
                if last.ok:
                    return last
            elif name == "api" and self.api_backend and self.api_backend.available():
                last = self.api_backend.run(log, log_format, location)
                if last.ok:
                    return last
            elif name == "offline":
                return run_offline(log, rules or [])
        if last is not None:
            return last
        return LogtestResult(backend=backend, ok=False, error=f"backend '{backend}' is not available")
