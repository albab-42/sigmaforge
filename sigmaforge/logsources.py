"""Turn a Sigma logsource into a Wazuh anchor.

Sigma says *what kind of data* a rule is for. Wazuh says *which rule ran
first*. Neither can be derived from the other by string manipulation, so the
translation lives in `config/logsources.yml` as data an analyst can read and
extend without touching Python.

Why this matters more than it sounds: a Wazuh rule with no anchor is
evaluated against every event from every agent. It is not wrong exactly -- it
will still match what it was written to match -- but it also matches the same
string arriving from an unrelated log, and it costs the manager a regex
evaluation on every single event. Converting 3,000 Sigma rules without
anchors produces a ruleset nobody can deploy.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import yaml


@dataclass
class Anchor:
    """How a converted rule attaches to the Wazuh rule tree."""

    if_sid: str = ""
    if_group: str = ""
    decoded_as: str = ""
    channel: str = ""
    wazuh5_parent: str = ""
    fieldmap: str = ""
    note: str = ""
    matched: Dict[str, str] = field(default_factory=dict)
    specificity: int = 0

    @property
    def ok(self) -> bool:
        return bool(self.if_sid or self.if_group or self.decoded_as)

    def describe(self) -> str:
        if self.if_group:
            return f"if_group {self.if_group}"
        if self.if_sid:
            return f"if_sid {self.if_sid}"
        if self.decoded_as:
            return f"decoded_as {self.decoded_as}"
        return "unanchored"


class LogsourceIndex:
    def __init__(self, entries: Optional[List[Dict[str, Any]]] = None):
        self.entries = entries or []

    @classmethod
    def load(cls, path: str) -> "LogsourceIndex":
        if not path or not os.path.exists(path):
            return cls([])
        with open(path, "r", encoding="utf-8") as handle:
            doc = yaml.safe_load(handle) or {}
        return cls(list(doc.get("entries") or []))

    def resolve(self, logsource: Dict[str, str]) -> Optional[Anchor]:
        """First entry whose every key matches. Entries are ordered most
        specific first, so `windows + process_creation` wins over `windows`."""
        if not logsource:
            return None
        normalised = {k: str(v).lower() for k, v in logsource.items() if v}
        for entry in self.entries:
            criteria = entry.get("match") or {}
            if not criteria:
                continue
            if all(normalised.get(k) == str(v).lower() for k, v in criteria.items()):
                wazuh = entry.get("wazuh") or {}
                return Anchor(
                    if_sid=str(wazuh.get("if_sid") or ""),
                    if_group=str(wazuh.get("if_group") or ""),
                    decoded_as=str(wazuh.get("decoded_as") or ""),
                    channel=str(wazuh.get("channel") or ""),
                    wazuh5_parent=str(entry.get("wazuh5_parent") or ""),
                    fieldmap=str(entry.get("fieldmap") or ""),
                    note=str(entry.get("note") or "").strip(),
                    matched=dict(criteria),
                    specificity=len(criteria),
                )
        return None

    def logsource_for(self, anchor_value: str) -> Dict[str, str]:
        """Reverse lookup: which Sigma logsource does this Wazuh group mean?

        Used when converting Wazuh rules the other way, so a rule anchored on
        `sysmon_event1` comes out as `category: process_creation` rather than
        the useless `product: wazuh`.
        """
        if not anchor_value:
            return {}
        for entry in self.entries:
            wazuh = entry.get("wazuh") or {}
            if anchor_value in (str(wazuh.get("if_group") or ""), str(wazuh.get("if_sid") or "")):
                return {k: str(v) for k, v in (entry.get("match") or {}).items()}
        return {}
