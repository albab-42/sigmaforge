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
MAX_ALTERNATIVES = 16     # an OR of more parent chains than this is not folded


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
    # A later definition of the same id replaces the earlier one, as in Wazuh 4
    # (`overwrite="yes"` in local_rules after the stock file). Group membership is
    # then taken from the surviving definitions only.
    by_id: Dict[str, Rule] = {}
    anonymous: List[Rule] = []
    for rule in rules:
        if rule.id:
            by_id[str(rule.id)] = rule
        else:
            anonymous.append(rule)
    by_group: Dict[str, List[Rule]] = {}
    for rule in list(by_id.values()) + anonymous:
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
    pool: List[Rule] = list(scope or []) + list(rules)
    rules = _apply_overwrites(list(rules), pool)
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
        ancestor_logsource: Dict[str, str] = {}
        ancestor_groups: List[str] = []     # nearest ancestor first, for routing

        alternatives: Optional[List[List[FieldMatch]]] = None
        sources: List[Dict[str, str]] = []      # where each alternative's events come from
        rule_dropped: List[str] = []
        narrowed: List[str] = []            # ancestors whose match is not just their conditions
        while depth < MAX_DEPTH:
            depth += 1
            parent, problem = _resolve_parent(cursor, by_id, by_group)
            if problem:
                # Formats without OR support (the generic converter) keep refusing this
                # (PARENT-AMBIGUOUS); the Wazuh 5 compiler uses parent_alternatives.
                result.unresolved[label] = problem
                # Several parents (`if_sid a,b` or a shared if_group): the rule runs
                # after ANY of them, i.e. an OR of their full condition chains.
                cands = [c for c in _candidates(cursor, by_id, by_group) if c is not rule and c is not cursor]
                cands = _reachable(cands, list(rule.conditions) + inherited, by_id, by_group)
                cands = _absorb(cands, by_id, by_group)
                if len(cands) > MAX_ALTERNATIVES:
                    cands = []          # too wide to fold faithfully; stays unresolved
                chains = [_chains(c, by_id, by_group, {id(rule), id(cursor)}) for c in cands]
                dropped = [str(c.id) for c, a in zip(cands, chains) if a is None]
                alts = [a for chain_set in chains if chain_set for a in chain_set]
                if len(alts) > MAX_ALTERNATIVES:
                    alts, cands = [], []
                if dropped and alts:
                    # A member whose own chain cannot be resolved (missing or branching
                    # parent) is left out: events reaching the rule only through it are
                    # missed, which is said, not hidden.
                    rule_dropped = dropped
                else:
                    rule_dropped = []
                if alts and not (dropped and not rule_dropped):
                    uniq: Dict[tuple, Tuple[List[FieldMatch], Dict[str, str]]] = {}
                    for c, chain_set in zip(cands, chains):
                        src = _chain_logsource(c, by_id, by_group)
                        for a in chain_set or []:
                            key = (tuple(sorted(_signature(m) for m in a)), src.get("decoder"), src.get("category"))
                            uniq.setdefault(key, (a, src))
                    alternatives = [a for a, _src in uniq.values()]
                    sources = [src for _a, src in uniq.values()]
                    for c in cands:
                        ancestor_groups += [g for g in (c.groups or []) if g not in ancestor_groups]
                    # The anchor (<decoded_as>, <category>) every alternative agrees on.
                    common = None
                    for c in cands:
                        ls = _chain_logsource(c, by_id, by_group)
                        common = ls if common is None else {k: v for k, v in common.items() if ls.get(k) == v}
                    for key, value in (common or {}).items():
                        ancestor_logsource.setdefault(key, value)
                break
            if parent is None or id(parent) in seen or parent is rule:
                break
            seen.add(id(parent))
            if _narrowing(parent):
                narrowed.append(f"{_label(parent)} {_narrowing(parent)}")
            inherited = list(parent.conditions) + inherited
            # Keep the nearest ancestor's anchor: <decoded_as>/<category> on a
            # condition-less parent (e.g. 31100 `<category>web-log`) still
            # decides which events the child sees.
            for key, value in (parent.logsource or {}).items():
                ancestor_logsource.setdefault(key, value)
            ancestor_groups += [g for g in (parent.groups or []) if g not in ancestor_groups]
            if parent.id:
                chain.append(str(parent.id))
                if str(parent.id) not in input_ids:
                    context_chain.append(str(parent.id))
            cursor = parent

        missing = {k: v for k, v in ancestor_logsource.items() if k not in (rule.logsource or {})}
        extra_raw: Dict[str, object] = {}
        if alternatives is not None:
            if len(alternatives) == 1:
                inherited = list(alternatives[0]) + inherited
            else:
                extra_raw["parent_alternatives"] = [[copy.deepcopy(m) for m in a] for a in alternatives]
                extra_raw["parent_sources"] = sources
        if label in result.unresolved and alternatives is None:
            extra_raw["parent_unresolved"] = result.unresolved[label]
        if narrowed:
            extra_raw["ancestor_narrowing"] = narrowed
        if alternatives is not None and rule_dropped:
            extra_raw["parent_alternatives_dropped"] = rule_dropped
        if not inherited:
            if missing or depth > 1 or extra_raw:
                rule = copy.deepcopy(rule)
                rule.logsource = {**missing, **(rule.logsource or {})}
                rule.raw = dict(rule.raw or {})
                rule.raw.update(extra_raw)
                if seen or alternatives is not None:
                    rule.raw["ancestor_groups"] = ancestor_groups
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
        if missing:
            merged.logsource = {**missing, **(merged.logsource or {})}
        if seen or alternatives is not None or extra_raw:
            merged.raw = dict(merged.raw or {})
            merged.raw["ancestor_groups"] = ancestor_groups
            merged.raw.update(extra_raw)
        result.rules.append(merged)

    return result


def _apply_overwrites(rules: List[Rule], pool: Sequence[Rule]) -> List[Rule]:
    """`overwrite="yes"` keeps the original's if_sid / if_group in Wazuh 4.

    The Wazuh docs: those labels "are not taken into account when overwriting a
    rule. The original ones are kept." Without this a redefined child (a local
    61618, 61603) loses its whole parent chain and matches far more.
    """
    original: Dict[str, Rule] = {}
    for r in pool:
        if r.id and "overwrite" not in (r.options or []):
            original.setdefault(str(r.id), r)
    out: List[Rule] = []
    for r in rules:
        base = original.get(str(r.id)) if r.id and "overwrite" in (r.options or []) else None
        if base is not None and base is not r and (base.parent_sid or base.parent_group):
            r = copy.deepcopy(r)
            r.parent_sid, r.parent_group = base.parent_sid, base.parent_group
            r.raw = dict(r.raw or {})
            r.raw["overwrite_kept_parent"] = str(base.id)
        out.append(r)
    return out


def _candidates(rule: Rule, by_id, by_group) -> List[Rule]:
    """Every rule a multi-parent reference names, or [] if any is missing."""
    if rule.parent_sid:
        out = [by_id.get(i) for i in _parent_ids(rule)]
        return [] if any(c is None for c in out) else out
    if rule.parent_group:
        group = rule.parent_group.strip()
        # A member that itself runs only after this group (135041-135044) needs another member
        # to match first, so it adds nothing to the OR -- and would make the chain circular.
        return [c for c in by_group.get(group, [])
                if c.parent_sid or (c.parent_group or "").strip() != group]
    return []


RATE_ONLY_TAGS = {"ignore", "check_if_ignored"}     # limit repeats, not what matches


def _narrowing(rule: Rule) -> str:
    """Why the rule matches less than its conditions say, or ""."""
    c = rule.correlation
    if c and (c.frequency or c.if_matched_sid or c.if_matched_group):
        return "correlates over time"
    tags = sorted(set((rule.raw or {}).get("unhandled_tags") or {}) - RATE_ONLY_TAGS)
    if tags:
        return f"uses <{tags[0]}>"
    if any(str(v).startswith("etc/lists/") for m in rule.conditions for v in m.values):
        return "uses a <list> lookup"
    return ""


def _is_plain(rule: Rule) -> bool:
    """The rule's conditions are its whole match: no correlation, no unconverted element."""
    return not _narrowing(rule)


def _reachable(cands: List[Rule], tested: Sequence[FieldMatch], by_id, by_group) -> List[Rule]:
    """Drop possible parents whose events can never satisfy the rule's own conditions.

    Sysmon groups hold two parents per event: the eventchannel rule (61612) and its old syslog
    copy under 18100, `<category>windows</category>`. `win.*` fields come only from the
    windows_eventchannel decoder, whose category is `ossec` (rule 60000), so a rule that
    requires one never runs after the syslog copy (F-068).
    """
    if not any(not m.negate and m.field.lower().startswith(("win.", "data.win.")) for m in tested):
        return cands
    return [c for c in cands if _chain_logsource(c, by_id, by_group).get("category") != "windows"] or cands


def _absorb(cands: List[Rule], by_id, by_group) -> List[Rule]:
    """Drop the members of an OR that another member already covers: A or (A and B) = A.

    A custom file that tags its own children of 61603 `sysmon_event1` (the group 61603
    itself carries) makes that if_group match 104 rules, yet every one of them runs only
    after 61603: the OR is still just 61603's condition (F-064).
    A member covers another only if its full chain is known, is its whole match, and its
    conditions and source anchor are all required by the other member too.
    """
    info = []
    for c in cands:
        conds = _chain_conditions(c, by_id, by_group)
        if conds is None:
            info.append(None)
            continue
        plain, cursor, seen = _is_plain(c), c, {id(c)}
        for _ in range(MAX_DEPTH):
            parent, problem = _resolve_parent(cursor, by_id, by_group)
            if problem or parent is None or id(parent) in seen:
                break
            seen.add(id(parent))
            plain = plain and _is_plain(parent)
            cursor = parent
        info.append((frozenset(_signature(m) for m in conds),
                     frozenset(_chain_logsource(c, by_id, by_group).items()), plain))
    # Smallest first: a member can only be covered by one that requires no more than it does.
    order = sorted((i for i, x in enumerate(info) if x), key=lambda i: (len(info[i][0]) + len(info[i][1]), i))
    keep: List[int] = []
    for i in order:
        sig, ls, _ = info[i]
        if not any(info[j][2] and info[j][0] and info[j][0] <= sig and info[j][1] <= ls for j in keep):
            keep.append(i)
    return [c for i, c in enumerate(cands) if info[i] is None or i in keep]


def _chain_logsource(rule: Rule, by_id, by_group, depth: int = 0) -> Dict[str, str]:
    """The nearest-wins logsource along the chain; where it branches, what every parent agrees on."""
    ls: Dict[str, str] = dict(rule.logsource or {})
    cursor, seen = rule, {id(rule)}
    for _ in range(MAX_DEPTH):
        parent, problem = _resolve_parent(cursor, by_id, by_group)
        if problem and depth < 4:
            cands = [c for c in _candidates(cursor, by_id, by_group) if id(c) not in seen]
            if cands and len(cands) <= MAX_ALTERNATIVES:
                shared = [_chain_logsource(c, by_id, by_group, depth + 1) for c in cands]
                for k, v in shared[0].items():
                    if all(x.get(k) == v for x in shared[1:]):
                        ls.setdefault(k, v)
        if problem or parent is None or id(parent) in seen:
            break
        seen.add(id(parent))
        for k, v in (parent.logsource or {}).items():
            ls.setdefault(k, v)
        cursor = parent
    return ls


def _chain_conditions(rule: Rule, by_id, by_group) -> Optional[List[FieldMatch]]:
    """A candidate parent's full match: its own conditions plus a single-parent chain.

    None when the chain itself branches again (an OR inside an OR is not folded).
    """
    conds = list(rule.conditions)
    cursor, seen = rule, {id(rule)}
    for _ in range(MAX_DEPTH):
        parent, problem = _resolve_parent(cursor, by_id, by_group)
        if problem:
            return None
        if parent is None or id(parent) in seen:
            break
        seen.add(id(parent))
        conds = list(parent.conditions) + conds
        cursor = parent
    return conds


def _chains(rule: Rule, by_id, by_group, seen: set, depth: int = 0) -> Optional[List[List[FieldMatch]]]:
    """Every condition chain that can lead to `rule`, as a list of ANDs.

    One entry for a single-parent chain; several when an ancestor has several parents
    itself (92226 runs after 92203 or 92225, each after either of two rules; F-066).
    None when some ancestor is missing or its group is too wide to enumerate.
    """
    if depth > MAX_DEPTH or not _is_plain(rule):
        return None         # a parent that also counts or looks up a list is not its conditions
    own = list(rule.conditions)
    parent, problem = _resolve_parent(rule, by_id, by_group)
    if not problem:
        if parent is None or id(parent) in seen or parent is rule:
            return [own]
        parents = [parent]
    else:
        parents = [c for c in _candidates(rule, by_id, by_group) if id(c) not in seen and c is not rule]
        parents = _reachable(parents, own, by_id, by_group)
        parents = _absorb(parents, by_id, by_group)
        if not parents or len(parents) > MAX_ALTERNATIVES:
            return None
    out: List[List[FieldMatch]] = []
    for p in parents:
        got = _chains(p, by_id, by_group, seen | {id(rule)}, depth + 1)
        if got is None:
            return None
        out += [chain + own for chain in got]
        if len(out) > MAX_ALTERNATIVES:
            return None
    return out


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
