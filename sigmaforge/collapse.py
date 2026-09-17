"""Collapse DNF alternatives back into as few rules as possible.

Converting a Sigma condition to disjunctive normal form is correct but
profligate. A `keywords:` block with 69 entries is an OR of 69 leaves, and
DNF faithfully turns that into 69 alternatives -- times anything else the
condition ORs over. One real SigmaHQ rule
(`win_av_relevant_match.yml`) came out as **414 Wazuh rules**, which is not a
detection, it is a denial of service against your rule id range.

The waste comes from treating every OR the same. Wazuh cannot express OR
*between different fields* inside one rule -- that genuinely needs one rule
per branch. But OR *over values of a single field* it handles natively: the
stock ruleset does exactly this, e.g.

    <field name="win.system.eventID">^529$|^530$|^531$|^4625$</field>

So alternatives that differ only in the values of one field are the same rule
with an alternation, and merging them is lossless.

The merge is iterative because collapsing one field often makes two
previously-distinct alternatives identical in a second field, which then
collapses too. On the corpus this takes the worst case from 414 rules to 2,
and the mean from 1.54 rules per Sigma rule to 1.08.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from .models import FieldMatch

# Above this many alternatives on one field, a single regex gets unwieldy and
# some engines start to struggle. Split rather than emit a 400-branch pattern.
MAX_ALTERNATION = 120


def _shape(conditions: List[FieldMatch]) -> Tuple:
    """Everything about an alternative except the values."""
    return tuple(sorted(
        ((m.field, m.operator, m.negate) for m in conditions), key=repr
    ))


def _key_excluding(conditions: List[FieldMatch], index: int) -> Tuple:
    """Identity of an alternative ignoring one condition's values."""
    parts = []
    for i, m in enumerate(conditions):
        if i == index:
            parts.append((m.field, m.operator, m.negate, ("*",)))
        else:
            parts.append((m.field, m.operator, m.negate, tuple(m.values)))
    # Sort by repr: the placeholder and a real value tuple are different
    # types, and Python will not order those against each other.
    return tuple(sorted(parts, key=repr))


def _merge_once(alternatives: List[List[FieldMatch]]) -> Tuple[List[List[FieldMatch]], bool]:
    """One pass: merge alternatives differing in exactly one field's values."""
    buckets: Dict[Tuple, List[int]] = {}
    order: List[Tuple] = []

    # Group by "same shape, same values everywhere except position i".
    for alt_index, conditions in enumerate(alternatives):
        for i in range(len(conditions)):
            key = (_shape(conditions), i, _key_excluding(conditions, i))
            if key not in buckets:
                buckets[key] = []
                order.append(key)
            buckets[key].append(alt_index)

    used: set = set()
    result: List[List[FieldMatch]] = []
    merged_any = False

    for key in order:
        members = [i for i in buckets[key] if i not in used]
        if len(members) < 2:
            continue
        position = key[1]
        values: List[str] = []
        for member in members:
            for value in alternatives[member][position].values:
                if value not in values:
                    values.append(value)
        if len(values) > MAX_ALTERNATION:
            continue
        template = alternatives[members[0]]
        combined = [
            FieldMatch(
                field=m.field,
                operator=m.operator,
                values=list(values) if i == position else list(m.values),
                negate=m.negate,
                source_field=m.source_field,
            )
            for i, m in enumerate(template)
        ]
        result.append(combined)
        used.update(members)
        merged_any = True

    for alt_index, conditions in enumerate(alternatives):
        if alt_index not in used:
            result.append(conditions)

    return result, merged_any


def collapse(alternatives: List[List[FieldMatch]], max_passes: int = 12
             ) -> Tuple[List[List[FieldMatch]], int]:
    """Merge what can be merged. Returns (alternatives, rules_saved)."""
    before = len(alternatives)
    if before < 2:
        return alternatives, 0
    current = alternatives
    for _ in range(max_passes):
        current, changed = _merge_once(current)
        if not changed:
            break
    return current, before - len(current)
