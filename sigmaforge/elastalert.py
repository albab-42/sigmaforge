"""ElastAlert2 rule conversion.

ElastAlert2 queries the indexer with Lucene, so field conditions become a
`query_string`. Two rule types cover almost everything a Sigma rule can say:
`any` for a plain match and `frequency` for a threshold with a timeframe.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

import yaml

from .models import Correlation, FieldMatch, Rule, severity_to_level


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


def _extract_query(filters) -> str:
    """Pull the Lucene string out of an ElastAlert filter list."""
    for entry in filters or []:
        if not isinstance(entry, dict):
            continue
        query = entry.get("query") or entry
        if isinstance(query, dict):
            qs = query.get("query_string")
            if isinstance(qs, dict) and qs.get("query"):
                return str(qs["query"])
            if query.get("query") and isinstance(query["query"], str):
                return query["query"]
        if isinstance(entry.get("query_string"), dict):
            return str(entry["query_string"].get("query", ""))
    return ""


def load_elastalert(text: str) -> Tuple[List[Rule], List[str], List[str]]:
    warnings: List[str] = []
    errors: List[str] = []
    rules: List[Rule] = []
    try:
        documents = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except yaml.YAMLError as exc:
        return [], [], [f"YAML parse error: {exc}"]

    for doc in documents:
        rule = Rule(
            title=doc.get("name") or "",
            description=doc.get("alert_text") or doc.get("name") or "",
            origin="elastalert2",
            source_name=doc.get("name") or "",
            mitre=list(doc.get("mitre_technique_ids") or []),
        )
        query = _extract_query(doc.get("filter") or [])
        if query:
            matches, query_warnings = parse_lucene(query)
            rule.conditions = matches
            warnings.extend(f"'{rule.title}': {w}" for w in query_warnings)
        else:
            warnings.append(f"'{rule.title}': no query_string filter found; conditions left empty")
        if doc.get("type") == "frequency":
            timeframe = doc.get("timeframe") or {}
            seconds = (
                timeframe.get("seconds", 0)
                + timeframe.get("minutes", 0) * 60
                + timeframe.get("hours", 0) * 3600
                + timeframe.get("days", 0) * 86400
            )
            query_key = doc.get("query_key") or []
            rule.correlation = Correlation(
                frequency=doc.get("num_events"),
                timeframe=seconds or None,
                same_fields=[query_key] if isinstance(query_key, str) else list(query_key),
            )
        priority = doc.get("priority")
        if isinstance(priority, int):
            rule.level = {1: 14, 2: 12, 3: 8, 4: 5, 5: 3}.get(priority, 5)
        rule.raw = doc
        rules.append(rule)
    return rules, warnings, errors


_LUCENE_TERM = re.compile(r'(NOT\s+)?([\w.@\-]+)\s*:\s*("(?:[^"]*)"|\S+)', re.I)


def parse_lucene(query: str) -> Tuple[List[FieldMatch], List[str]]:
    """A deliberately small Lucene reader: AND-ed `field:value` terms only."""
    warnings: List[str] = []
    if re.search(r"\bOR\b", query):
        warnings.append("query contains OR; only the AND-ed terms are extracted, review the result")
    matches: List[FieldMatch] = []
    for negate, field_name, raw in _LUCENE_TERM.findall(query):
        value = raw.strip('"')
        operator = "equals"
        if value.startswith("*") and value.endswith("*") and len(value) > 2:
            operator, value = "contains", value.strip("*")
        elif value.endswith("*"):
            operator, value = "startswith", value.rstrip("*")
        elif value.startswith("*"):
            operator, value = "endswith", value.lstrip("*")
        elif value.startswith("/") and value.endswith("/"):
            operator, value = "re", value.strip("/")
        matches.append(
            FieldMatch(field=field_name, operator=operator, values=[value.replace("\\", "")], negate=bool(negate))
        )
    if not matches:
        warnings.append("no field:value terms recognised in the query")
    return matches, warnings
