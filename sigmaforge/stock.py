"""The Wazuh stock ruleset, indexed and bundled.

Parent folding only works for parents it can see, and in practice the parent
is nearly always a stock rule: of the rules in a typical `local_rules.xml`,
most anchor on something in the 0000-0999 or 60000-99999 stock ranges. That
left every conversion asking the analyst to go and find
`/var/ossec/ruleset/rules` first, and reporting `PARENT-UNRESOLVED` until
they did.

So the stock ruleset ships with the tool: 4,285 rules from the 163 shipped
XML files, reduced to what resolution actually needs -- id, level, parent,
groups, decoder, description and conditions. 119 KB gzipped, read lazily on
first use.

This is a *fallback*, always outranked by rules the user actually loaded. A
SOC that has overwritten a stock rule wants its own version to win, and the
whole point of `overwrite="yes"` is that the deployed behaviour differs from
what shipped. `stale` records which manager version the index came from, so
the mismatch can be reported rather than silently trusted.
"""

from __future__ import annotations

import gzip
import json
import os
from typing import Dict, List, Optional

from .models import FieldMatch, Rule

BUNDLED = "config/stock_rules.json.gz"


class StockIndex:
    def __init__(self, payload: Optional[Dict] = None):
        payload = payload or {}
        self.source: str = payload.get("source", "")
        self._raw: Dict[str, Dict] = payload.get("rules", {})
        self._cache: Dict[str, Rule] = {}
        self._by_group: Optional[Dict[str, List[str]]] = None

    def __len__(self) -> int:
        return len(self._raw)

    @classmethod
    def load(cls, path: str) -> "StockIndex":
        if not path or not os.path.exists(path):
            return cls({})
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", encoding="utf-8") as handle:
                return cls(json.load(handle))
        except (OSError, ValueError):
            return cls({})

    def has(self, rule_id: str) -> bool:
        return str(rule_id) in self._raw

    def describe(self, rule_id: str) -> str:
        entry = self._raw.get(str(rule_id))
        return str(entry.get("t", "")) if entry else ""

    def level(self, rule_id: str) -> Optional[int]:
        entry = self._raw.get(str(rule_id))
        return int(entry.get("l", 0)) if entry else None

    def groups(self, rule_id: str) -> List[str]:
        entry = self._raw.get(str(rule_id))
        return list(entry.get("G", []) if entry else [])

    def get(self, rule_id: str) -> Optional[Rule]:
        """Rebuild a Rule from the index, lazily and once."""
        key = str(rule_id)
        if key in self._cache:
            return self._cache[key]
        entry = self._raw.get(key)
        if entry is None:
            return None
        rule = Rule(
            id=key,
            title=str(entry.get("t", "")),
            description=str(entry.get("t", "")),
            level=int(entry.get("l", 0)),
            parent_sid=str(entry.get("s", "")),
            parent_group=str(entry.get("p", "")),
            groups=list(entry.get("G", [])),
            origin="wazuh-xml",
            source_name="wazuh stock ruleset",
            logsource={"decoder": entry["d"]} if entry.get("d") else {},
            conditions=[
                FieldMatch(field=c[0], operator=c[1], values=list(c[2]),
                           negate=bool(c[3]), source_field=c[0])
                for c in entry.get("c", [])
            ],
            raw={"stock": True},
        )
        self._cache[key] = rule
        return rule

    def in_group(self, group: str) -> List[Rule]:
        if self._by_group is None:
            self._by_group = {}
            for rule_id, entry in self._raw.items():
                for name in entry.get("G", []):
                    self._by_group.setdefault(name, []).append(rule_id)
        return [r for r in (self.get(i) for i in self._by_group.get(group, [])) if r]

    def resolution_scope(self, needed: List[str]) -> List[Rule]:
        """Only the stock rules a conversion actually references.

        Handing the folder all 4,285 rules would make every `if_group` look
        ambiguous -- `syslog` alone matches hundreds -- so pull the chain for
        the ids that are genuinely referenced and nothing else.
        """
        out: List[Rule] = []
        seen: set = set()
        queue = [str(n) for n in needed if n]
        while queue:
            rule_id = queue.pop()
            if rule_id in seen:
                continue
            seen.add(rule_id)
            rule = self.get(rule_id)
            if rule is None:
                continue
            out.append(rule)
            if rule.parent_sid:
                queue.append(rule.parent_sid)
        return out
