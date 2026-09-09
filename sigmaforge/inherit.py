"""Resolve a Wazuh rule's real match by walking its parent chain.

Wazuh rules are only ever evaluated after their parent matched. A rule that
says `if_sid 60122` plus `<field name="win.eventdata.targetUserName">svc_</field>`
actually matches *everything 60122 matches* and *that field* -- but the XML
only shows the second half.

Sigma, ElastAlert and every other flat format have no inheritance. Converting
the rule as written produces something much broader than the original, which
is the quiet way a converted ruleset ends up drowning an analyst in false
positives while looking like a faithful translation.

So before writing a flat format we walk the chain upward and merge the
parents' conditions in.

Resolution is a lookup, not a guess. `if_sid 60122` names exactly one rule;
either it is in scope or it is not. Where the reference is genuinely
ambiguous -- an `if_sid` listing several ids, an `if_group` matching several
loaded rules -- this module refuses to pick one and reports it, because a
converter that guesses is worse than one that says it does not know.

Scope comes from two places:
  * the rules being converted
  * the loaded workspace (the ruleset behind the Explore view), which is how
    a stock parent gets resolved without pasting the whole ruleset into the
    conversion input

The reverse direction matters too. A level-0 rule with six children is a base
match, not a detection; converting it alone gives you something that never
alerted in Wazuh either. `children` records that so the caller can say so.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .models import FieldMatch, Rule

MAX_DEPTH = 12


@dataclass
class FoldResult:
    """What folding did, in enough detail to explain it to an analyst."""

    rules: List[Rule] = field(default_factory=list)
    # rule label -> parent ids merged into it
    folded: Dict[str, List[str]] = field(default_factory=dict)
    # rule label -> the parent reference that could not be resolved
    unresolved: Dict[str, str] = field(default_factory=dict)
    # rule label -> parent ids that came from the loaded context, not the input
    from_context: Dict[str, List[str]] = field(default_factory=dict)
    # rule label -> ids of rules that declare it as their parent
    children: Dict[str, List[str]] = field(default_factory=dict)
    # how many rules were available for resolution
    scope_size: int = 0


def _label(rule: Rule) -> str:
    return str(rule.id or rule.title or rule.source_name or "rule")


def _signature(match: FieldMatch) -> tuple:
    return (match.field, match.operator, tuple(match.values), match.negate)


def _index(rules: Sequence[Rule]) -> Tuple[Dict[str, Rule], Dict[str, List[Rule]]]:
    by_id: Dict[str, Rule] = {}
    by_group: Dict[str, List[Rule]] = {}
    for rule in rules:
        if rule.id:
            by_id.setdefault(str(rule.id), rule)
        for group in rule.groups:
            by_group.setdefault(group, []).append(rule)
    return by_id, by_group


def fold_parents(rules: Sequence[Rule], scope: Optional[Sequence[Rule]] = None) -> FoldResult:
    """Merge parent conditions into `rules`.

    `scope` is additional rules used only for resolution -- typically the
    loaded workspace, including the stock ruleset. Nothing in `scope` is
    converted; it is there so `if_sid 60122` can be answered.
    """
    input_ids = {str(r.id) for r in rules if r.id}
    resolvable: List[Rule] = list(rules)
    if scope:
        # Rules being converted win over the same id in scope, so an edited
        # local copy is not shadowed by the deployed one.
        resolvable += [r for r in scope if not (r.id and str(r.id) in input_ids)]

    by_id, by_group = _index(resolvable)
    result = FoldResult(scope_size=len(resolvable))

    # Reverse direction: who depends on the rules we are converting.
    for candidate in resolvable:
        for reference in _parent_ids(candidate):
            if reference in input_ids and candidate.id and str(candidate.id) != reference:
                result.children.setdefault(reference, []).append(str(candidate.id))

    for rule in rules:
        label = _label(rule)
        inherited: List[FieldMatch] = []
        chain: List[str] = []
        context_chain: List[str] = []
        seen: set = set()
        cursor = rule
        depth = 0

        while depth < MAX_DEPTH:
            depth += 1
            parent, problem = _resolve_parent(cursor, by_id, by_group)
            if problem:
                result.unresolved[label] = problem
                break
            if parent is None or id(parent) in seen or parent is rule:
                break
            seen.add(id(parent))
            inherited = list(parent.conditions) + inherited
            if parent.id:
                chain.append(str(parent.id))
                if str(parent.id) not in input_ids:
                    context_chain.append(str(parent.id))
            cursor = parent

        if not inherited:
            result.rules.append(rule)
            continue

        merged = copy.deepcopy(rule)
        existing = {_signature(m) for m in merged.conditions}
        prefix = [copy.deepcopy(m) for m in inherited if _signature(m) not in existing]
        merged.conditions = prefix + merged.conditions
        if chain:
            result.folded[label] = chain
            if context_chain:
                result.from_context[label] = context_chain
            merged.raw = dict(merged.raw or {})
            merged.raw["folded_parents"] = chain
            # The logsource anchor usually lives on the topmost stock parent.
            if not merged.logsource and cursor.logsource:
                merged.logsource = dict(cursor.logsource)
        result.rules.append(merged)

    return result


def _parent_ids(rule: Rule) -> List[str]:
    if not rule.parent_sid:
        return []
    return [p.strip() for p in rule.parent_sid.replace(",", " ").split() if p.strip()]


def _resolve_parent(rule: Rule, by_id, by_group) -> Tuple[Optional[Rule], Optional[str]]:
    """Return (parent, problem). Exactly one of the two is set."""
    if rule.parent_sid:
        ids = _parent_ids(rule)
        if len(ids) > 1:
            # `if_sid 1002,1003` means "any of these". Folding one branch in
            # would be a guess, and a wrong guess narrows the rule.
            return None, f"if_sid {rule.parent_sid} names several parents"
        parent = by_id.get(ids[0]) if ids else None
        if parent is None:
            return None, f"if_sid {ids[0] if ids else '?'} is not in scope"
        return parent, None

    if rule.parent_group:
        group = rule.parent_group.strip()
        candidates = by_group.get(group, [])
        if len(candidates) == 1:
            return candidates[0], None
        if candidates:
            # Many rules share the group; the child runs after any of them, so
            # there is no single set of conditions to inherit.
            return None, f"if_group {group} matches {len(candidates)} rules in scope"
        return None, f"if_group {group} is not in scope"

    return None, None
