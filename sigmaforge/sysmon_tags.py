"""Repair rules that test another rule's ATT&CK technique on a Sysmon event.

A rule with `<field name="rule.mitre.id">T1546.008</field>` never fires in Wazuh 4: rules see events, not the alert
of another rule. Sysmon itself can carry the technique. Configurations such as sysmon-modular name each filter
`technique_id=T1546.008,technique_name=Accessibility Features`, and Sysmon writes that into the event as RuleName,
which Wazuh 5 stores as `rule.name`. This rewrites the test to that field.

It is a repair and not a conversion, so it is off unless asked for: the rule then fires only where the Sysmon
configuration adds these names.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import Rule

FIELD = "win.eventdata.ruleName"
_ID = re.compile(r"\^?(T\d{4}(?:\\?\.\d{3})?)\$?")
_NAME = re.compile(r"\^?([A-Za-z0-9][A-Za-z0-9 ,/&()'.:#-]*)\$?")
_TESTS = {"rule.mitre.id": _ID, "rule.mitre.technique": _NAME}


def _pattern(field: str, value: Any) -> Optional[str]:
    """The same test on `technique_id=<id>,technique_name=<name>`; None when the value is more than a literal."""
    m = _TESTS[field].fullmatch(str(value).strip())
    if not m:
        return None
    text = re.sub(r"([().])", r"\\\1", m.group(1).replace("\\", ""))
    return f"technique_id={text}," if field == "rule.mitre.id" else f"technique_name={text}$"


def _on_sysmon(rule: Rule, by_id: Dict[str, Rule], stock: Any) -> bool:
    """True when the rule, or a rule it runs under, belongs to a Sysmon group."""
    seen: Set[str] = set()
    todo = [rule]
    while todo:
        r = todo.pop()
        if any("sysmon" in g.lower() for g in list(r.groups or []) + [r.parent_group or ""]):
            return True
        for sid in re.findall(r"\d+", str(r.parent_sid or "")):
            if sid not in seen:
                seen.add(sid)
                parent = by_id.get(sid) or (stock.get(sid) if stock else None)
                if parent:
                    todo.append(parent)
    return False


def repair(rules: Sequence[Rule], stock: Any = None) -> Tuple[List[Rule], Set[str]]:
    """(rules, ids that were rewritten). The input is not changed."""
    by_id = {str(r.id): r for r in rules if r.id}
    out: List[Rule] = []
    done: Set[str] = set()
    for rule in rules:
        tests = [m for m in rule.conditions if m.field.lower() in _TESTS]
        new = {id(m): [_pattern(m.field.lower(), v) for v in m.values] for m in tests}
        if not tests or any(None in v or not v for v in new.values()) or not _on_sysmon(rule, by_id, stock):
            out.append(rule)
            continue
        out.append(dataclasses.replace(rule, conditions=[
            dataclasses.replace(m, field=FIELD, operator="re", values=new[id(m)], flavor="pcre2")
            if id(m) in new else m for m in rule.conditions]))
        done.add(str(rule.id))
    return out, done
