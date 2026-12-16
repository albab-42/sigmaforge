"""Read and write Sigma YAML."""

from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List, Tuple

import yaml

from . import yamlio
from .collapse import collapse
from .condition import (
    And,
    ConditionError,
    Not,
    Or,
    Ref,
    expand_quantifiers,
    parse_condition,
    to_dnf,
)
from .models import Correlation, FieldMatch, Rule, level_to_severity, severity_to_level


class _NoAliasDumper(yaml.SafeDumper):
    """YAML anchors (&id001 / *id001) make a converted rule unreadable in
    review and unusable as a diff artefact, so they are disabled here."""

    def ignore_aliases(self, data):
        return True


def _dump(doc) -> str:
    return yaml.dump(doc, Dumper=_NoAliasDumper, sort_keys=False, allow_unicode=True, width=100)



# Sigma value modifiers we understand. Anything else is reported rather than
# silently dropped -- a silently dropped modifier is a rule that looks
# converted but matches the wrong thing, which is worse than a hard failure.
MODIFIER_TO_OPERATOR = {
    "contains": "contains",
    "startswith": "startswith",
    "endswith": "endswith",
    "re": "re",
    "cidr": "cidr",
    "gt": "gt",
    "gte": "gte",
    "lt": "lt",
    "lte": "lte",
    "exists": "exists",
}
SET_MODIFIERS = {"all", "windash", "base64", "base64offset", "utf16", "utf16le", "utf16be", "wide"}


def split_documents(text: str) -> List[dict]:
    docs = [d for d in yamlio.load_all(text) if isinstance(d, dict)]
    return docs


# --------------------------------------------------------------------------
# Sigma -> Rule
# --------------------------------------------------------------------------


def _parse_field_key(key: str) -> Tuple[str, str, List[str]]:
    """`CommandLine|contains|all` -> ("CommandLine", "contains", ["all"])."""
    parts = key.split("|")
    name = parts[0]
    operator = "equals"
    extras: List[str] = []
    for part in parts[1:]:
        low = part.lower()
        if low in MODIFIER_TO_OPERATOR:
            operator = MODIFIER_TO_OPERATOR[low]
        else:
            extras.append(low)
    return name, operator, extras


def _windash_variants(value: str) -> List[str]:
    """Sigma's windash modifier: a leading `-` also matches `/`, `–`, `—`."""
    if not value or value[0] not in "-/":
        return [value]
    stem = value[1:]
    return [prefix + stem for prefix in ("-", "/", "\u2013", "\u2014", "\u2212")]


def _build_matches(spec: Any, warnings: List[str]) -> List[List[FieldMatch]]:
    """Turn one search identifier into a list of alternative AND-groups.

    A mapping is a single AND-group. A list of mappings is one group per
    element, OR-ed. A list of bare strings is a keyword search.
    """
    if isinstance(spec, dict):
        group: List[FieldMatch] = []
        for key, raw in spec.items():
            name, operator, extras = _parse_field_key(str(key))
            unknown = [e for e in extras if e not in SET_MODIFIERS]
            if unknown:
                warnings.append(f"field '{key}': unsupported modifier(s) {', '.join(unknown)}")
            values = raw if isinstance(raw, list) else [raw]
            values = ["" if v is None else str(v) for v in values]
            if "windash" in extras:
                expanded: List[str] = []
                for v in values:
                    expanded.extend(_windash_variants(v))
                values = expanded
            if any(e.startswith("base64") or e.startswith("utf16") or e == "wide" for e in extras):
                warnings.append(
                    f"field '{key}': base64/utf16 encoding modifiers are not applied; "
                    "the value is emitted verbatim and must be encoded by hand"
                )
            if "all" in extras and len(values) > 1:
                # `|all` means every value must be present -> separate matches.
                for value in values:
                    group.append(FieldMatch(field=name, operator=operator, values=[value], source_field=name))
                continue
            group.append(FieldMatch(field=name, operator=operator, values=values, source_field=name))
        return [group]
    if isinstance(spec, list):
        if all(isinstance(item, dict) for item in spec):
            groups: List[List[FieldMatch]] = []
            for item in spec:
                groups.extend(_build_matches(item, warnings))
            return groups
        keywords = ["" if item is None else str(item) for item in spec]
        return [[FieldMatch(field="_keyword", operator="keyword", values=[kw])] for kw in keywords]
    if isinstance(spec, str):
        return [[FieldMatch(field="_keyword", operator="keyword", values=[spec])]]
    warnings.append(f"search identifier of type {type(spec).__name__} ignored")
    return [[]]


def _parse_aggregation(agg: str, warnings: List[str], timeframe: str | None) -> Correlation | None:
    """Best-effort translation of `count() by X > N` into a Wazuh frequency."""
    if not agg:
        return None
    match = re.search(r"count\(\s*([\w.]*)\s*\)\s*(?:by\s+([\w.]+)\s*)?([<>=]+)\s*(\d+)", agg, re.I)
    if not match:
        warnings.append(f"aggregation '{agg}' could not be parsed; add frequency/timeframe by hand")
        return None
    _, by_field, operator, threshold = match.groups()
    if operator.startswith("<"):
        warnings.append(f"aggregation '{agg}' uses '<'; Wazuh frequency only counts upward")
    corr = Correlation(frequency=int(threshold), timeframe=_timeframe_seconds(timeframe))
    if by_field:
        corr.same_fields = [by_field]
    return corr


def _timeframe_seconds(value: str | None) -> int | None:
    if not value:
        return None
    match = re.fullmatch(r"(\d+)\s*([smhd])?", str(value).strip(), re.I)
    if not match:
        return None
    amount = int(match.group(1))
    unit = (match.group(2) or "s").lower()
    return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def load_sigma(text: str) -> Tuple[List[Rule], List[str], List[str]]:
    """Parse Sigma YAML into rules. Returns (rules, warnings, errors).

    One Sigma rule can yield several Rule objects: Wazuh AND-s all conditions
    within a rule, so each disjunct of the condition's DNF becomes its own
    rule and they are linked by `variant_of`.
    """
    rules: List[Rule] = []
    warnings: List[str] = []
    errors: List[str] = []

    try:
        documents = split_documents(text)
    except yaml.YAMLError as exc:
        return [], [], [f"YAML parse error: {exc}"]

    for doc_index, doc in enumerate(documents):
        title = doc.get("title") or f"sigma-doc-{doc_index}"
        detection = doc.get("detection") or {}
        if not detection:
            errors.append(f"'{title}': no detection block")
            continue
        if not isinstance(detection, dict) or not isinstance(doc.get("logsource") or {}, dict):
            errors.append(f"'{title}': `detection` and `logsource` must hold `name: value` pairs")
            continue
        doc_warnings: List[str] = []

        identifiers = {k: v for k, v in detection.items() if k not in ("condition", "timeframe")}
        try:
            parsed = parse_condition(detection.get("condition", ""))
            tree = expand_quantifiers(parsed.tree, identifiers.keys())
        except ConditionError as exc:
            errors.append(f"'{title}': {exc}")
            continue

        missing = [n for n in _refs(tree) if n not in identifiers]
        if missing:
            errors.append(f"'{title}': condition references undefined identifier(s) {', '.join(sorted(set(missing)))}")
            continue

        terms = to_dnf(tree)
        if len(terms) > 1:
            doc_warnings.append(
                f"condition expands to {len(terms)} alternatives; Wazuh AND-s conditions within a rule, "
                "so this emits one rule per alternative sharing the same description and group"
            )

        correlation = _parse_aggregation(parsed.aggregation or "", doc_warnings, detection.get("timeframe"))
        if parsed.near:
            doc_warnings.append("'| near' correlation has no Wazuh equivalent; model it with if_matched_sid manually")

        # Wazuh's <mitre><id> takes technique ids only. Tactic tags
        # (attack.credential_access) become rule groups instead.
        attack_tags = [str(t) for t in (doc.get("tags") or []) if str(t).lower().startswith("attack.")]
        mitre = [t for t in attack_tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t.lower())]
        tactics = [t.split(".", 1)[1].lower() for t in attack_tags if t not in mitre]
        severity = str(doc.get("level") or "medium").lower()

        variants: List[Rule] = []
        for term_index, term in enumerate(terms):
            conditions: List[FieldMatch] = []
            expanded_alternatives: List[List[FieldMatch]] = [[]]
            for leaf in term:
                negate = isinstance(leaf, Not)
                ref = leaf.node if negate else leaf
                groups = _build_matches(identifiers.get(ref.name), doc_warnings)
                if negate and len(groups) > 1:
                    doc_warnings.append(
                        f"'not {ref.name}' negates a multi-alternative selection; "
                        "each alternative is negated independently, verify the logic"
                    )
                merged: List[List[FieldMatch]] = []
                for existing in expanded_alternatives:
                    for group in groups:
                        stamped = [
                            FieldMatch(
                                field=m.field,
                                operator=m.operator,
                                values=list(m.values),
                                negate=negate,
                                source_field=m.source_field,
                            )
                            for m in group
                        ]
                        merged.append(existing + stamped)
                expanded_alternatives = merged

            # DNF is correct but profligate: an OR over the values of ONE
            # field becomes one alternative per value, when Wazuh expresses
            # that natively as `a|b|c` inside a single element. Merge those
            # back before emitting rules.
            expanded_alternatives, saved = collapse(expanded_alternatives)
            if saved:
                doc_warnings.append(
                    f"{saved} of the {saved + len(expanded_alternatives)} condition alternatives "
                    "differed only in the values of one field and were merged into an alternation, "
                    "which is how the stock ruleset expresses the same thing"
                )

            for alt_index, conditions in enumerate(expanded_alternatives):
                rule = Rule(
                    title=title,
                    description=doc.get("description") or title,
                    severity=severity,
                    level=severity_to_level(severity),
                    status=doc.get("status") or "experimental",
                    author=doc.get("author") or "",
                    date=str(doc.get("date") or ""),
                    references=list(doc.get("references") or []),
                    tags=[str(t) for t in (doc.get("tags") or [])],
                    logsource={k: str(v) for k, v in (doc.get("logsource") or {}).items()},
                    conditions=conditions,
                    correlation=correlation,
                    mitre=[t.split(".", 1)[1].upper() for t in mitre],
                    groups=list(tactics),
                    falsepositives=[str(f) for f in (doc.get("falsepositives") or [])],
                    fields=[str(f) for f in (doc.get("fields") or [])],
                    origin="sigma",
                    source_name=str(doc.get("id") or title),
                    variant_index=len(variants),
                    raw=doc,
                )
                variants.append(rule)

        if len(variants) > 1:
            for rule in variants:
                rule.variant_of = variants[0].source_name
        for rule in variants:
            rule.warnings = list(doc_warnings)
        rules.extend(variants)
        warnings.extend(f"'{title}': {w}" for w in doc_warnings)

    return rules, warnings, errors


def _refs(node) -> List[str]:
    out: List[str] = []
    if isinstance(node, Ref):
        out.append(node.name)
    elif isinstance(node, Not):
        out.extend(_refs(node.node))
    elif isinstance(node, (And, Or)):
        for child in node.nodes:
            out.extend(_refs(child))
    return out


# --------------------------------------------------------------------------
# Rule -> Sigma
# --------------------------------------------------------------------------

_MODIFIER_SUFFIX = {
    "contains": "|contains",
    "startswith": "|startswith",
    "endswith": "|endswith",
    "re": "|re",
    "cidr": "|cidr",
    "gt": "|gt",
    "gte": "|gte",
    "lt": "|lt",
    "lte": "|lte",
}


# Sigma requires a UUID in `id`. Wazuh rule ids are integers, so derive a v5
# UUID from them: deterministic, so re-converting the same rule produces the
# same id and a rule repository sees an update rather than a new rule.
_SIGMA_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://sigmaforge.local/wazuh-rule")


def _unique_sigma_id(rule: Rule, used: set) -> str:
    """Deterministic, but never colliding.

    Two rules sharing a Wazuh id (a defect the linter reports as ID002) would
    otherwise derive the same UUID, and a Sigma repository would treat the
    second as an update to the first and silently drop it.
    """
    base = _sigma_id(rule)
    if base not in used:
        used.add(base)
        return base
    index = 2
    while True:
        candidate = str(uuid.uuid5(_SIGMA_NS, f"{base}#dup{index}"))
        if candidate not in used:
            used.add(candidate)
            return candidate
        index += 1


def _sigma_id(rule: Rule) -> str:
    # A rule that came from Sigma keeps the id it was published with.
    original = str((rule.raw or {}).get("id") or "")
    try:
        return str(uuid.UUID(original))
    except (ValueError, AttributeError, TypeError):
        pass
    seed = str(rule.id) if rule.id else (rule.source_name or rule.title or "unnamed")
    if rule.variant_of and rule.variant_index:
        seed = f"{seed}#{rule.variant_index}"
    return str(uuid.uuid5(_SIGMA_NS, seed))


def dump_sigma(rules: List[Rule], mapper=None) -> str:
    """Emit Sigma YAML. Used for Wazuh XML -> Sigma and as a review artefact."""
    used_ids: set = set()
    documents: List[str] = []
    for rule in rules:
        selection: Dict[str, Any] = {}
        filters: Dict[str, Any] = {}
        keywords: List[str] = []
        for match in rule.conditions:
            # `_keyword` is a whole-log-line match with no field to bind to,
            # whatever operator it carries. Sigma expresses that as a keywords
            # block, not as a field called _keyword.
            if match.operator == "keyword" or match.field == "_keyword":
                keywords.extend(match.values)
                continue
            name = mapper.to_sigma(match.field) if mapper else match.field
            key = f"{name}{_MODIFIER_SUFFIX.get(match.operator, '')}"
            value: Any = match.values[0] if len(match.values) == 1 else list(match.values)
            target = filters if match.negate else selection
            if key in target:
                existing = target[key] if isinstance(target[key], list) else [target[key]]
                new = value if isinstance(value, list) else [value]
                target[key] = existing + new
            else:
                target[key] = value

        detection: Dict[str, Any] = {}
        parts: List[str] = []
        if selection:
            detection["selection"] = selection
            parts.append("selection")
        if keywords:
            detection["keywords"] = keywords
            parts.append("keywords")
        if filters:
            detection["filter"] = filters
        condition = " and ".join(parts) if parts else "selection"
        if filters:
            condition = f"{condition} and not filter" if parts else "not filter"
        if not detection:
            detection["selection"] = {"_placeholder": "review: source rule had no field conditions"}
            condition = "selection"
        detection["condition"] = condition
        if rule.correlation and rule.correlation.timeframe:
            detection["timeframe"] = f"{rule.correlation.timeframe // 60}m" if rule.correlation.timeframe % 60 == 0 else f"{rule.correlation.timeframe}s"

        doc: Dict[str, Any] = {
            "title": (rule.title or rule.description or f"wazuh-{rule.id}")[:256],
            "id": _unique_sigma_id(rule, used_ids),
            "status": rule.status or "experimental",
            "description": rule.description,
            "references": rule.references,
            "author": rule.author or "converted from Wazuh XML",
            "date": rule.date,
            "tags": rule.tags or [f"attack.{m.lower()}" for m in rule.mitre],
            "logsource": rule.logsource or {"product": "wazuh"},
            "detection": detection,
            "falsepositives": rule.falsepositives or ["Unknown"],
            "level": rule.severity or level_to_severity(rule.level),
        }
        doc = {k: v for k, v in doc.items() if v not in (None, "", [], {})}
        header = f"# converted from Wazuh rule id {rule.id}" if rule.id else "# converted rule"
        documents.append(header + "\n" + _dump(doc))
    return "\n---\n".join(documents)
