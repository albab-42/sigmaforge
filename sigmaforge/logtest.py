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
import pickle
import re
import socket
import ssl
import struct
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field, replace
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


# Conditions on the log text itself, which is the one thing offline mode has.
_TEXT_FIELDS = {"_keyword", "keyword", "full_log", "message", "log"}


def run_offline(log: str, rules: List[Rule]) -> LogtestResult:
    """Pattern-match the raw line. No decoding, so this lists rules worth a look and never names a winner."""
    candidates: List[Dict[str, Any]] = []
    for rule in rules:
        hits, misses, evidence = [], [], 0
        for match in rule.conditions:
            weight = _raw_evidence(match, log)
            entry = {
                "field": match.field,
                "operator": ("must NOT " + match.operator) if match.negate else match.operator,
                "values": match.values,
                "negate": match.negate,
            }
            (hits if bool(weight) != match.negate else misses).append(entry)
            if not match.negate:
                evidence += weight
        if not evidence:            # an exclusion that holds is true of almost every line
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
                "evidence": evidence,
            }
        )
    candidates.sort(key=lambda c: (c["complete"], c["matched"] / max(1, c["total"]), c["evidence"], c["level"] or 0),
                    reverse=True)
    return LogtestResult(
        backend="offline",
        ok=True,
        approximate=True,
        candidates=candidates[:25],
        messages=[
            "Offline mode compares patterns with the raw line. It does not run decoders, so a condition on a "
            "decoded field only counts when its text is visible in the line. Connect a manager for a real answer."
        ],
    )


OFFLINE_SECONDS = 10


def run_offline_limited(log: str, rules: List[Rule], seconds: float = OFFLINE_SECONDS) -> LogtestResult:
    """run_offline in a process of its own, which can be stopped.

    A pattern such as (a+)+$ can need years for one line, and Python's `re` neither stops nor lets another
    thread run meanwhile, so inside the web server it would take the whole server down.
    """
    home = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in (home, os.environ.get("PYTHONPATH")) if p)}
    job = pickle.dumps((log, [replace(r, raw={}) for r in rules]))
    try:
        done = subprocess.run([sys.executable, "-c", "from sigmaforge.logtest import _worker; _worker()"], input=job,
                              capture_output=True, timeout=seconds, env=env, check=True,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        slow = [str(r.id) for r in rules for m in r.conditions for v in m.values
                if m.operator == "re" and NESTED_QUANTIFIER.search(str(v))]
        hint = f" Look at rule {', '.join(list(dict.fromkeys(slow))[:5])}: a repeat inside a repeat." if slow else ""
        return LogtestResult(backend="offline", ok=False, approximate=True,
                             error=f"A pattern was still running on this line after {seconds:g} seconds, so the test was stopped.{hint}")
    except (OSError, subprocess.CalledProcessError) as exc:
        return LogtestResult(backend="offline", ok=False, approximate=True, error=f"the offline test could not run: {exc}")
    return LogtestResult(**json.loads(done.stdout))


def _worker() -> None:
    log, rules = pickle.loads(sys.stdin.buffer.read())      # written by run_offline_limited, never by a client
    sys.stdout.buffer.write(json.dumps(run_offline(log, rules).to_dict()).encode())


# (a+)+ and the like. Not every slow pattern, but the usual ones; lint reports them as RX004.
NESTED_QUANTIFIER = re.compile(r"\((?:[^()]*\+\)|[^()]*\*\))[+*]")


def _raw_evidence(match, log: str) -> int:
    """How many characters of the line support this condition; 0 if none do.

    A decoded field cannot be read here. `Severity` matching `9|10` is not supported by a 9 in a
    timestamp, so a field condition needs its name next to the value, or text long enough to mean something.
    """
    on_text = match.field.lower() in _TEXT_FIELDS
    leaf = re.escape(match.field.rsplit(".", 1)[-1])
    named = re.search(rf"(?i)(?<![\w.]){leaf}\"?\s*[=:]\s*(?:\"([^\"]*)\"|([^\s,;}}]+))", log) if not on_text else None
    if match.operator == "exists":
        return len(match.field) if named else 0
    best = 0
    for value in match.values:
        if named:
            text = named.group(1) if named.group(1) is not None else named.group(2)
            best = max(best, _found(match, value, text, anchored=True))
        else:
            size = _found(match, value, log, anchored=False)
            if on_text or size >= 4 and _literal(match, value) >= 4:
                best = max(best, size)
    return best


def _literal(match, value: str) -> int:
    if match.operator != "re":
        return len(value)
    plain = re.sub(r"\(\?[a-z-]+\)|\[[^\]]*\]|\\[A-Za-z]|\{[^}]*\}", " ", value)
    return max(map(len, re.findall(r"[A-Za-z0-9_-]+", plain)), default=0)


def _found(match, value: str, text: str, anchored: bool) -> int:
    """Length of the match of one value in the text, 0 if there is none."""
    pattern = value if match.operator == "re" else re.escape(value)
    if anchored and match.operator in ("equals", "startswith"):
        pattern = "^" + pattern
    if anchored and match.operator in ("equals", "endswith"):
        pattern += "$"
    if not anchored and match.operator == "equals":
        pattern = rf"(?<!\w){pattern}(?!\w)"
    flags = 0 if match.operator == "re" and match.flavor == "pcre2" else re.IGNORECASE
    try:
        hit = re.search(pattern, text, flags)
    except re.error:
        return 0
    return max(1, len(hit.group())) if hit else 0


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
                return run_offline_limited(log, rules or [])
        if last is not None:
            return last
        return LogtestResult(backend=backend, ok=False, error=f"backend '{backend}' is not available")
