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
        # Which maps claim a given field name. A field claimed by several
        # maps (srcip, user) says nothing about which log source a rule
        # belongs to, so only single-owner fields get a vote in inference.
        owners: Dict[str, set] = {}
        for fm in maps:
            for sigma_name, spec in fm.fields.items():
                for alias in (spec.wazuh, spec.ecs, spec.elastalert, sigma_name):
                    if alias and alias not in self._reverse_cache:
                        self._reverse_cache[alias] = sigma_name
                    if alias and fm.match:
                        owners.setdefault(alias, set()).add(id(fm))
        self._maps_by_id = {id(fm): fm for fm in maps}
        self._owner_cache: Dict[str, "FieldMap"] = {
            alias: self._maps_by_id[next(iter(ids))]
            for alias, ids in owners.items() if len(ids) == 1
        }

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

    def to_ecs_any(self, field: str) -> tuple[str, bool]:
        """ECS lookup across every map, ignoring logsource.

        Wazuh 4 rules carry no logsource -- they are anchored by decoder and
        parent rule instead -- so a logsource-scoped lookup finds nothing and
        the field silently keeps its pre-mapping name. That is worse than not
        mapping at all, because the emitted name is then neither the Wazuh
        name nor the ECS one. Searching every map fixes it: field names are
        near enough unique across log sources that a global lookup is right
        far more often than it is wrong, and anything genuinely ambiguous is
        resolved by the logsource-scoped lookup that runs first.
        """
        sigma_field = self._reverse_cache.get(field, field)
        for fm in self.maps:
            spec = fm.fields.get(sigma_field)
            if spec and spec.ecs:
                return spec.ecs, True
        return field, False

    def infer_logsource(self, fields: List[str]) -> Dict[str, str]:
        """Guess a logsource from the field names a rule matches on.

        Data-driven: whichever map claims the most of the rule's fields wins,
        and its own `match` block is the answer. Nothing is hardcoded, so a
        SOC that adds a field map gets inference for it for free.
        """
        votes: Dict[int, int] = {}
        for name in fields:
            owner = self._owner_cache.get(name) or self._owner_cache.get(
                self._reverse_cache.get(name, name))
            if owner is not None:
                votes[id(owner)] = votes.get(id(owner), 0) + 1
        if not votes:
            return {}
        best_id = max(votes, key=lambda k: votes[k])
        best = self._maps_by_id.get(best_id)
        return dict(best.match[0]) if best and best.match else {}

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
