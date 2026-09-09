"""Field name translation between Sigma, Wazuh decoders and ECS.

Sigma names fields the way the vendor's own documentation does
(`EventID`, `CommandLine`, `TargetUserName`). Wazuh names them the way its
decoder extracted them (`win.system.eventID`, `win.eventdata.commandLine`).
Wazuh 5's engine uses ECS (`process.command_line`). None of these can be
derived from each other, so the mapping is data, not code: everything lives
in config/fieldmaps/*.yml and the SOC edits it without touching Python.

A mapping file looks like:

    name: windows-sysmon
    match:                       # which logsources this file claims
      - {product: windows, service: sysmon}
    wazuh:
      if_group: sysmon
      decoder: windows_eventchannel
    fields:
      EventID:      {wazuh: win.system.eventID, ecs: event.code}
      CommandLine:  {wazuh: win.eventdata.commandLine, ecs: process.command_line}
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import yaml


@dataclass
class FieldSpec:
    wazuh: Optional[str] = None
    ecs: Optional[str] = None
    elastalert: Optional[str] = None
    note: str = ""


@dataclass
class FieldMap:
    name: str
    match: List[Dict[str, str]] = field(default_factory=list)
    wazuh: Dict[str, str] = field(default_factory=dict)
    fields: Dict[str, FieldSpec] = field(default_factory=dict)
    priority: int = 50

    def score(self, logsource: Dict[str, str]) -> int:
        """How well this map claims a logsource. -1 means no claim."""
        best = -1
        for candidate in self.match:
            if not candidate:
                continue
            hits = 0
            for key, want in candidate.items():
                got = (logsource.get(key) or "").lower()
                if got != str(want).lower():
                    hits = -1
                    break
                hits += 1
            if hits > best:
                best = hits
        return best


class FieldMapper:
    def __init__(self, maps: List[FieldMap]):
        self.maps = maps
        self._reverse_cache: Dict[str, str] = {}
        for fm in maps:
            for sigma_name, spec in fm.fields.items():
                for alias in (spec.wazuh, spec.ecs, spec.elastalert):
                    if alias and alias not in self._reverse_cache:
                        self._reverse_cache[alias] = sigma_name

    # -- loading ----------------------------------------------------------
    @classmethod
    def from_dir(cls, directory: str) -> "FieldMapper":
        maps: List[FieldMap] = []
        for path in sorted(glob.glob(os.path.join(directory, "*.yml")) + glob.glob(os.path.join(directory, "*.yaml"))):
            with open(path, "r", encoding="utf-8") as handle:
                data = yaml.safe_load(handle) or {}
            fields = {
                key: FieldSpec(**(value if isinstance(value, dict) else {"wazuh": value}))
                for key, value in (data.get("fields") or {}).items()
            }
            maps.append(
                FieldMap(
                    name=data.get("name") or os.path.basename(path),
                    match=data.get("match") or [],
                    wazuh=data.get("wazuh") or {},
                    fields=fields,
                    priority=int(data.get("priority", 50)),
                )
            )
        return cls(maps)

    # -- lookup -----------------------------------------------------------
    def select(self, logsource: Dict[str, str]) -> List[FieldMap]:
        """Maps that claim this logsource, most specific first, then defaults."""
        scored = [(fm.score(logsource), fm) for fm in self.maps]
        claimed = [(score, fm) for score, fm in scored if score >= 0]
        claimed.sort(key=lambda pair: (-pair[0], pair[1].priority))
        fallback = [fm for score, fm in scored if score < 0 and not fm.match]
        return [fm for _, fm in claimed] + fallback

    def to_wazuh(self, sigma_field: str, logsource: Dict[str, str]) -> tuple[str, bool]:
        """Return (wazuh field name, was_mapped)."""
        for fm in self.select(logsource):
            spec = fm.fields.get(sigma_field)
            if spec and spec.wazuh:
                return spec.wazuh, True
        return sigma_field, False

    def to_ecs(self, sigma_field: str, logsource: Dict[str, str]) -> tuple[str, bool]:
        for fm in self.select(logsource):
            spec = fm.fields.get(sigma_field)
            if spec and spec.ecs:
                return spec.ecs, True
        return sigma_field, False

    def to_sigma(self, other_field: str) -> str:
        """Reverse lookup, used when converting Wazuh XML back to Sigma."""
        return self._reverse_cache.get(other_field, other_field)

    def wazuh_anchor(self, logsource: Dict[str, str]) -> Dict[str, str]:
        """The if_sid / if_group / decoder hint for a logsource."""
        for fm in self.select(logsource):
            if fm.wazuh:
                return dict(fm.wazuh)
        return {}

    def known_wazuh_fields(self) -> List[str]:
        out = set()
        for fm in self.maps:
            for spec in fm.fields.values():
                if spec.wazuh:
                    out.add(spec.wazuh)
        return sorted(out)
