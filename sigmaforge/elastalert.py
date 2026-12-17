"""ElastAlert2 rule conversion.

ElastAlert2 queries the indexer with Lucene, so field conditions become a
`query_string`. Two rule types cover almost everything a Sigma rule can say:
`any` for a plain match and `frequency` for a threshold with a timeframe.
"""

from __future__ import annotations

import copy
import re
from dataclasses import replace
from typing import Any, Dict, List, Tuple

import yaml

from . import lucene, yamlio
from .models import Correlation, FieldMatch, Rule, level_to_severity


class _NoAliasDumper(yaml.SafeDumper):
    """YAML anchors (&id001 / *id001) make a converted rule unreadable in
    review and unusable as a diff artefact, so they are disabled here."""

    def ignore_aliases(self, data):
        return True


def _dump(doc) -> str:
    return yaml.dump(doc, Dumper=_NoAliasDumper, sort_keys=False, allow_unicode=True, width=100)



LUCENE_SPECIALS = r'+-=&|><!(){}[]^"~*?:\\/'


def lucene_escape(value: str) -> str:
    out = []
    for char in value:
        if char in LUCENE_SPECIALS:
            out.append("\\" + char)
        elif char == " ":
            out.append("\\ ")
        else:
            out.append(char)
    return "".join(out)


def _term(match: FieldMatch, field_name: str) -> str:
    parts: List[str] = []
    for value in match.values:
        if match.operator == "equals":
            parts.append(f'{field_name}:"{value}"')
        elif match.operator == "contains":
            parts.append(f"{field_name}:*{lucene_escape(value)}*")
        elif match.operator == "startswith":
            parts.append(f"{field_name}:{lucene_escape(value)}*")
        elif match.operator == "endswith":
            parts.append(f"{field_name}:*{lucene_escape(value)}")
        elif match.operator == "re":
            parts.append(f"{field_name}:/{value}/")
        elif match.operator == "cidr":
            parts.append(f'{field_name}:"{value}"')
        elif match.operator == "exists":
            parts.append(f"_exists_:{field_name}")
        elif match.operator == "keyword":
            parts.append(f"*{lucene_escape(value)}*")
        elif match.operator in ("gt", "gte", "lt", "lte"):
            bounds = {
                "gt": f"{{{value} TO *}}",
                "gte": f"[{value} TO *]",
                "lt": f"{{* TO {value}}}",
                "lte": f"[* TO {value}]",
            }
            parts.append(f"{field_name}:{bounds[match.operator]}")
        else:
            parts.append(f'{field_name}:"{value}"')
    clause = parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"
    return f"NOT {clause}" if match.negate else clause


def dump_elastalert(
    rules: List[Rule],
    mapper=None,
    index: str = "wazuh-alerts-*",
    alert: List[str] | None = None,
    extra: Dict[str, Any] | None = None,
) -> Tuple[str, List[str]]:
    warnings: List[str] = []
    alert = alert or ["debug"]
    documents: List[str] = []

    for rule in rules:
        clauses: List[str] = []
        for match in rule.conditions:
            if match.operator == "keyword":
                field_name = ""
                clauses.append(_term(match, field_name).lstrip(":"))
                continue
            field_name = mapper.to_ecs(match.field, rule.logsource)[0] if mapper else match.field
            clauses.append(_term(match, field_name))
        query = " AND ".join(c for c in clauses if c) or "*"

        doc: Dict[str, Any] = {
            "name": (rule.title or rule.description or f"wazuh-{rule.id}")[:120],
            "index": index,
            "type": "any",
            "filter": [{"query": {"query_string": {"query": query}}}],
            "alert": list(alert),
            "alert_subject": (rule.title or rule.description or "")[:120],
            "alert_text": rule.description or rule.title,
            "alert_text_type": "alert_text_only",
            "priority": _priority(rule.level),
            "realert": {"minutes": 5},
        }
        if rule.correlation and rule.correlation.frequency:
            doc["type"] = "frequency"
            doc["num_events"] = rule.correlation.frequency
            doc["timeframe"] = {"seconds": rule.correlation.timeframe or 300}
            if rule.correlation.same_fields:
                doc["query_key"] = [
                    (mapper.to_ecs(f, rule.logsource)[0] if mapper else f) for f in rule.correlation.same_fields
                ]
            if not rule.correlation.timeframe:
                warnings.append(f"'{doc['name']}': no timeframe in source, defaulted to 300s")
        if rule.mitre:
            doc["mitre_technique_ids"] = rule.mitre
        if extra:
            doc.update(extra)

        header = f"# {rule.title}\n# source: {rule.origin} {rule.id or rule.source_name}"
        documents.append(header + "\n" + _dump(doc))

    return "\n---\n".join(documents), warnings


def _priority(level: int) -> int:
    if level >= 13:
        return 1
    if level >= 10:
        return 2
    if level >= 7:
        return 3
    if level >= 4:
        return 4
    return 5


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value] if value else []


def _timeframe(value: Any) -> int:
    units = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400, "weeks": 604800}
    if not isinstance(value, dict):
        return 0
    return int(sum(float(n) * units[u] for u, n in value.items()
                   if u in units and re.fullmatch(r"\d{1,6}(\.\d{1,6})?", str(n))))


def _listed(doc: Dict[str, Any], notes: List[lucene.Note]):
    """The extra condition of a `blacklist` or `whitelist` rule."""
    kind = doc["type"]
    key, values = doc.get("compare_key"), doc.get(kind)
    if not isinstance(key, str) or not isinstance(values, list) or not values:
        raise lucene.QueryError(f"a {kind} rule needs compare_key and a list named {kind}", broken=True)
    if any(str(v).startswith("!file") for v in values):
        raise lucene.QueryError(f"its {kind} is in a separate file; write the values into the rule")
    found = lucene.join(lucene.Or, [lucene.wildcard(notes, key, [(c, False) for c in str(v)]) for v in values])
    if kind == "blacklist":
        return found
    if not doc.get("ignore_null"):
        return lucene.Not(found)
    return lucene.join(lucene.And, [lucene.Not(found), FieldMatch(key, "exists", ["true"])])


def _source(flat: List[FieldMatch], rest: List[Any]) -> Dict[str, str]:
    """ElastAlert names no log source, but the fields of a Wazuh alert do."""
    out: Dict[str, str] = {}
    decoder = [m for m in flat if m.field == "decoder.name" and m.operator == "equals" and not m.negate]
    if len(decoder) == 1 and len(decoder[0].values) == 1:
        out["decoder"] = decoder[0].values[0]
        flat.remove(decoder[0])
    every = flat + [m for node in rest for m in lucene.leaves(node)]
    windows = [m.field.startswith("data.win.") for m in every if m.field not in lucene.TEXT_FIELDS]
    if any(m.field.startswith("data.win.") and not m.negate for m in flat) or (windows and all(windows)):
        out["product"] = "windows"
    return out


def load_elastalert(text: str) -> Tuple[List[Rule], List[str], List[str]]:
    warnings: List[str] = []
    errors: List[str] = []
    rules: List[Rule] = []
    try:
        documents = [d for d in yamlio.load_all(text) if isinstance(d, dict)]
    except yaml.YAMLError as exc:
        return [], [], [f"YAML parse error: {exc}"]

    for doc in documents:
        rule = Rule(
            title=str(doc.get("name") or ""),
            description=str(doc.get("alert_text") or doc.get("name") or ""),
            origin="elastalert2",
            source_name=str(doc.get("name") or ""),
            mitre=[str(t) for t in _as_list(doc.get("mitre_technique_ids"))],
        )
        rule.raw = dict(doc)
        rtype = str(doc.get("type") or "any")
        notes: List[lucene.Note] = []
        counted = None
        try:
            filters = doc.get("filter")
            if filters is None:
                # `-query:` without the space, or `query:` beside `filter:`, is a setting ElastAlert ignores.
                key = next((k for k in ("-query", "query", "- query") if isinstance(doc.get(k), dict)), None)
                if key is None:
                    raise lucene.QueryError("it has no filter, so it would match every event", broken=True)
                notes.append(("EA-NO-FILTER", "attention", f"the query is under `{key}:` instead of `filter:`, so ElastAlert "
                              "ignores it and matches every event. Read as the filter it was meant to be"))
                filters = [{"query": doc[key]}]
            tree = lucene.read_filters(filters, notes)
            if rtype in ("blacklist", "whitelist"):
                tree = lucene.simplify(lucene.join(lucene.And, [tree, _listed(doc, notes)]))
            rule.conditions, rest = lucene.split(tree)
            rule.logsource = _source(rule.conditions, rest)
            if rest:
                rule.raw["_ea_groups"] = rest
            if rtype == "frequency" and not rest and not rule.logsource and [m.field for m in rule.conditions] == ["rule.id"] \
                    and rule.conditions[0].operator == "equals" and not rule.conditions[0].negate:
                counted = " ".join(rule.conditions.pop().values)        # it counts the alerts of Wazuh 4 rules
        except (lucene.QueryError, RecursionError) as exc:
            rule.raw["_ea_error"] = (str(exc), getattr(exc, "broken", False))
            warnings.append(f"'{rule.title}': its filter cannot be converted: {exc}")
        warnings.extend(f"'{rule.title}': {message}" for _code, severity, message in notes if severity == "attention")
        rule.raw["_ea_notes"] = notes
        if rtype == "frequency":
            rule.correlation = Correlation(
                frequency=doc.get("num_events"),
                timeframe=_timeframe(doc.get("timeframe")) or None,
                same_fields=[str(k) for k in _as_list(doc.get("query_key"))],
                if_matched_sid=counted,
            )
        priority = doc.get("priority")
        if isinstance(priority, int):
            rule.level = {1: 14, 2: 12, 3: 8, 4: 5, 5: 3}.get(priority, 5)
            rule.severity = level_to_severity(rule.level)
        if rtype not in ("any", "frequency", "blacklist", "whitelist"):
            # cardinality, change, spike, flatline, new_term, metric_aggregation, ...:
            # an aggregation, never a plain match (D-rules-04).
            rule.raw["_ea_aggregation"] = rtype[:40]
        rules.append(rule)
    return rules, warnings, errors


def flat_rules(rules: List[Rule], for_wazuh4: bool = False) -> Tuple[List[Rule], List[str]]:
    """For formats whose rules only AND: one rule per alternative. Returns (rules, errors).

    A rule whose filter was not understood is left out: without its conditions it would match everything.
    """
    out: List[Rule] = []
    errors: List[str] = []
    for rule in rules:
        raw = rule.raw or {}
        if raw.get("_ea_error") or raw.get("_ea_aggregation"):
            why = raw["_ea_error"][0] if raw.get("_ea_error") else \
                f"type '{raw['_ea_aggregation']}' compares events with each other, which one rule cannot do"
            errors.append(f"'{rule.title}' was not converted: {why}")
            continue
        if not raw.get("_ea_groups"):
            out.append(rule)
            continue
        if rule.correlation:
            errors.append(f"'{rule.title}' was not converted: it counts events that match one of several alternatives, and "
                          "this format would count each alternative on its own")
            continue
        terms: List[List[Any]] = [[]]
        for node in raw["_ea_groups"]:
            choices = lucene.alternatives(node)
            terms = [t + c for t in terms for c in choices]
            if len(terms) > lucene.MAX_CHOICES:
                break
        if len(terms) > lucene.MAX_CHOICES:
            errors.append(f"'{rule.title}' was not converted: it has more than {lucene.MAX_CHOICES} alternatives, and this "
                          "format needs one rule for each")
            continue
        for n, term in enumerate(terms):
            one = copy.deepcopy(rule)
            one.conditions += lucene.split(lucene.And(tuple(term)))[0]
            one.raw.pop("_ea_groups")
            one.variant_of, one.variant_index = rule.title, n
            out.append(one)
    if for_wazuh4:          # an alert stores `win.system.eventID` under `data.`, a rule reads it without
        for rule in out:
            rule.conditions = [replace(m, field=m.field.removeprefix("data.")) for m in rule.conditions]
            if rule.correlation:
                rule.correlation.same_fields = [f.removeprefix("data.") for f in rule.correlation.same_fields]
    return out, errors


def parse_lucene(query: str) -> Tuple[List[FieldMatch], List[str]]:
    """(the tests every match must pass, warnings)."""
    notes: List[lucene.Note] = []
    try:
        flat, rest = lucene.split(lucene.parse(query, notes))
    except lucene.QueryError as exc:
        return [], [str(exc)]
    return flat, [m for _c, _s, m in notes] + (["the query also has alternatives (OR)"] if rest else [])
