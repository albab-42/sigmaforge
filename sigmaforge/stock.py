"""The Wazuh stock ruleset, indexed and bundled.

Parent folding only works for parents it can see, and in practice the parent
is nearly always a stock rule: of the rules in a typical `local_rules.xml`,
most anchor on something in the 0000-0999 or 60000-99999 stock ranges. That
left every conversion asking the analyst to go and find
`/var/ossec/ruleset/rules` first, and reporting `PARENT-UNRESOLVED` until
they did.

So the stock ruleset ships with the tool: 4,486 rules from the 163 shipped
XML files, each with its own XML and the few values that looking a rule up
needs (level, parent, groups, options). A rule is read from that XML by the
same code that reads your files, so a stock parent means the same whether you
loaded it or not. An earlier index kept a reduced copy instead, and lost that
a rule looks up a CDB list.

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

from .models import Correlation, FieldMatch, Rule

BUNDLED = "config/stock_rules.json.gz"


# First-class Wazuh 4 elements that are OS_Match patterns by default.
_OSMATCH_ELEMENTS = {"srcport", "dstport", "srcuser", "dstuser", "user", "program_name", "hostname",
                     "id", "url", "status", "action", "protocol", "system_name", "extra_data"}


def _condition(c: List) -> FieldMatch:
    """[field, op, values, negate(, flavor)] -> FieldMatch.

    The fifth element is the Wazuh 4 pattern dialect (tools/stock_index.py).
    Index entries written before it existed stored native elements as
    `equals`; those are OS_Match patterns, so they are read as such.
    """
    field_name, op, values, negate = c[0], c[1], list(c[2]), bool(c[3])
    flavor = c[4] if len(c) > 4 else None
    if flavor is None and op == "equals" and field_name in _OSMATCH_ELEMENTS:
        from .wazuh_xml import _split_alternatives
        op, flavor = "contains", "osmatch"
        values = [part for v in values for part in _split_alternatives(v)]
    return FieldMatch(field=field_name, operator=op, values=values, negate=negate,
                      source_field=field_name, flavor=flavor)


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

    def all(self) -> List[Rule]:
        return [r for r in map(self.get, self._raw) if r]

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
        if entry.get("x"):
            from xml.etree import ElementTree
            from .wazuh_xml import _rule_from_element
            rule, _ = _rule_from_element(ElementTree.fromstring(entry["x"]), list(entry.get("w", [])), str(entry.get("f", "")))
            if entry.get("L"):              # with the log source inferred from its fields
                rule.logsource = dict(entry["L"])
            rule.raw["stock"] = True
            if entry.get("i"):
                rule.raw["logsource_inferred"] = True
            self._cache[key] = rule
            return rule
        rule = Rule(
            id=key,
            title=str(entry.get("t", "")),
            description=str(entry.get("t", "")),
            level=int(entry.get("l", 0)),
            parent_sid=str(entry.get("s", "")),
            parent_group=str(entry.get("p", "")),
            groups=list(entry.get("G", [])),
            origin="wazuh-xml",
            source_name=str(entry.get("f") or "wazuh stock ruleset"),
            logsource=dict(entry.get("L") or ({"decoder": entry["d"]} if entry.get("d") else {})),
            conditions=[_condition(c) for c in entry.get("c", [])],
            correlation=Correlation(**entry["k"]) if entry.get("k") else None,
            options=list(entry.get("o", [])),
            raw={"stock": True, **({"unhandled_tags": dict(entry["u"])} if entry.get("u") else {})},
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

    def scope_for(self, rules: List[Rule]) -> List[Rule]:
        """The stock rules a conversion of `rules` needs for parent folding.

        Parent chains for if_sid (comma lists split) and if_group references the
        input does not define itself, plus the stock original of every
        `overwrite="yes"` rule, whose if_sid / if_group Wazuh 4 keeps.
        """
        from .inherit import MAX_ALTERNATIVES
        known = {str(r.id) for r in rules if r.id}
        needed: List[str] = []
        for r in rules:
            if r.parent_sid:
                needed += [p for p in str(r.parent_sid).replace(",", " ").split() if p not in known]
            elif r.parent_group:
                members = self.in_group(r.parent_group.strip())
                if len(members) <= MAX_ALTERNATIVES:
                    needed += [str(m.id) for m in members if m.id and str(m.id) not in known]
            if r.id and "overwrite" in (r.options or []):
                needed.append(str(r.id))
        return self.resolution_scope(needed)

    def silencers_for(self, rules: List[Rule]) -> List[Rule]:
        """Stock rules that never alert and sit below one of `rules`.

        Converting only a custom file that overwrites 61618 must still see stock 61619
        (level 0, if_sid 61618): in Wazuh 4 it takes the event and 61618 stays quiet.
        """
        known = {str(r.id) for r in rules if r.id}
        kids: Dict[str, List[str]] = {}
        for rid, e in self._raw.items():
            for p in str(e.get("s", "")).replace(",", " ").split():
                kids.setdefault(p, []).append(rid)
        out, seen, todo = [], set(), list(known)
        while todo:
            for kid in kids.get(todo.pop(), []):
                if kid in seen or kid in known:
                    continue
                seen.add(kid)
                todo.append(kid)
                e = self._raw[kid]
                if int(e.get("l", 0)) == 0 or {"noalert", "no_log"} & set(e.get("o", [])):
                    out.append(self.get(kid))
        return out

    def resolution_scope(self, needed: List[str]) -> List[Rule]:
        """Only the stock rules a conversion actually references.

        Handing the folder all 4,486 rules would make every `if_group` look
        ambiguous -- `syslog` alone matches hundreds -- so pull the chain for
        the ids that are genuinely referenced and nothing else.
        """
        from .inherit import MAX_ALTERNATIVES
        out: List[Rule] = []
        seen: set = set()
        queue = [p for n in needed if n for p in str(n).replace(",", " ").split()]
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
                # `if_sid a,b` names several parents; each one's chain is needed.
                queue += str(rule.parent_sid).replace(",", " ").split()
            elif rule.parent_group:
                # inherit.py folds a multi-member if_group as an OR of its members'
                # chains (up to MAX_ALTERNATIVES); a wider group stays unresolved.
                members = self.in_group(rule.parent_group.strip())
                if len(members) <= MAX_ALTERNATIVES:
                    queue += [str(m.id) for m in members if m.id]
        return out
