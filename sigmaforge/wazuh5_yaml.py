"""Wazuh 5 engine YAML assets.

What this module emits is checked against the asset contract published in
wazuh/wazuh v5.0.0-beta5 (`src/engine/ruleset/schemas/wazuh-decoders.json`
and the helper descriptions under `src/engine/test/helper_tests`). From that
schema, verified rather than assumed:

  * an asset is `name` / `id` / `enabled` / `metadata` / `parents` / `check`
    / `normalize`, and `id`, `enabled`, `metadata`, `name` are required
  * `name` has exactly three parts: `<kind>/<name>/<version>`
  * `metadata` allows only title, description, author, compatibility, date,
    documentation, modified, references, supports -- and rejects anything
    else, so migration provenance goes in `documentation`
  * `check` is either a checklist (a list of single-key `{field: condition}`
    objects, all AND-ed) or a free expression string with `$field`
    references and AND / OR / NOT
  * conditions are helper calls: `string_equal`, `contains`, `starts_with`,
    `ends_with`, `regex_match`, `ip_cidr_match`, `number_greater`, and so on
  * `normalize` is a list of blocks whose `map` is a list of single-key
    objects, not a mapping

The one thing beta5 does *not* ship is a schema for rule assets specifically
-- only decoders, filters and outputs. So the shape below is the decoder
contract applied to rules, which is why it stays in config/wazuh5_schema.yml
rather than in code: when you pin a build in staging, diff a shipped asset
against this output and edit the config.

The structural win over Wazuh 4: `check` supports OR, so a Sigma rule that
Wazuh 4 needed several XML rules for collapses back into one asset. This
module recombines DNF variants that share a `variant_of` key.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Tuple

import yaml

from . import yamlio
from .models import FieldMatch, Rule, level_to_severity


class _NoAliasDumper(yaml.SafeDumper):
    """YAML anchors (&id001 / *id001) make a converted rule unreadable in
    review and unusable as a diff artefact, so they are disabled here."""

    def ignore_aliases(self, data):
        return True


def _dump(doc) -> str:
    return yaml.dump(doc, Dumper=_NoAliasDumper, sort_keys=False, allow_unicode=True, width=100)


DEFAULT_SCHEMA: Dict[str, Any] = {
    "asset_prefix": "rule",
    "asset_version": 0,
    "namespace": "wazuh",
    "default_parent": "decoder/core-wazuh-message/0",
    "parents_by_decoder": {
        "windows_eventchannel": "decoder/windows-event/0",
        "json": "decoder/core-json/0",
        "sshd": "decoder/sshd/0",
        "syslog": "decoder/core-syslog/0",
    },
    "emit_normalize": True,
    "schema_reference": "wazuh/wazuh v5.0.0-beta5",
    "metadata_author": "SOC detection engineering",
    "keyword_field": "event.original",
    "parent_marker_field": "~wazuh.rule.parent",
    "level_field": "rule.level",
    "id_field": "rule.id",
    "name_field": "rule.name",
    "description_field": "rule.description",
    "mitre_field": "rule.mitre.technique.id",
    "groups_field": "rule.tags",
    "sigma_id_field": "rule.sigma_id",
}

# Engine filter helpers, from the helper descriptions shipped with the beta.
# Where a negative helper exists it is preferred over wrapping in NOT, which
# behaves differently when the field is absent.
HELPERS = {
    "equals": ("string_equal", "string_not_equal"),
    "contains": ("contains", None),
    "startswith": ("starts_with", None),
    "endswith": ("ends_with", None),
    "re": ("regex_match", "regex_not_match"),
    "cidr": ("ip_cidr_match", None),
    "gt": ("number_greater", None),
    "gte": ("number_greater_or_equal", None),
    "lt": ("number_less", None),
    "lte": ("number_less_or_equal", None),
    "exists": ("exists", "not_exists"),
    "keyword": ("contains", None),
}

# Assets whose check cannot be expressed in helper-call syntax at all. Module
# level so the dependency analyser can report them as a blocker rather than
# leaving them buried in a 90-line warning stream.
UNREPRESENTABLE: set = set()

# RE2, the engine's regex flavour, has neither of these.
RE2_UNSUPPORTED = re.compile(r"\(\?=|\(\?!|\(\?<=|\(\?<!|\\[1-9]")


def load_schema(path: Optional[str] = None) -> Dict[str, Any]:
    schema = dict(DEFAULT_SCHEMA)
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as handle:
            schema.update(yaml.safe_load(handle) or {})
    return schema


def _slug(text: str) -> str:
    out = "".join(c.lower() if c.isalnum() else "-" for c in str(text))
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-")[:64] or "unnamed"


def _helper_call(match: FieldMatch, value: str, warnings: List[str], where: str) -> str:
    """Render one condition as an engine helper call."""
    positive, negative = HELPERS.get(match.operator, ("string_equal", "string_not_equal"))
    name = negative if (match.negate and negative) else positive

    if match.operator == "exists":
        return f"{name}()"
    if match.operator == "cidr":
        # ip_cidr_match takes the subnet and the mask as two arguments.
        subnet, _, mask = value.partition("/")
        return f"{name}({subnet}, {mask or '32'})"
    if match.operator == "re":
        # Keep (?i). RE2 supports inline flags, and dropping the prefix for
        # tidiness silently makes the pattern case-sensitive -- which on a
        # negated exclusion means the exclusion stops matching and the rule
        # starts alerting on everything it was tuned to suppress.
        if RE2_UNSUPPORTED.search(value):
            warnings.append(
                f"{where}: regex '{value[:48]}' uses lookaround or a backreference. The engine's "
                "regex_match is RE2, which supports neither; rewrite the pattern before loading"
            )
    if ")" in value or "," in value:
        # The engine schema matches a helper call as `name([^)]*)`, so a value
        # containing a bracket or comma cannot be expressed this way at all --
        # the asset is rejected at load time, not merely imprecise.
        UNREPRESENTABLE.add(where)
        warnings.append(
            f"{where}: value '{value[:48]}' contains a comma or bracket, which the helper call syntax "
            "cannot carry; the engine will reject this asset until the condition is rewritten"
        )
    return f"{name}({value})"


def _condition_value(match: FieldMatch, value: str, warnings: List[str], where: str) -> Any:
    """Checklist form: a bare value means equality, anything else is a helper."""
    if match.operator == "equals" and not match.negate:
        return value
    return _helper_call(match, value, warnings, where)


def _expression_term(field_name: str, match: FieldMatch, value: str,
                     warnings: List[str], where: str) -> str:
    """Expression form: `$field == value` or `helper($field, args)`."""
    if match.operator == "equals":
        operator = "!=" if match.negate else "=="
        return f"${field_name} {operator} {value}"
    call = _helper_call(match, value, warnings, where)
    name, _, args = call.partition("(")
    args = args.rstrip(")")
    inner = f"${field_name}, {args}" if args else f"${field_name}"
    rendered = f"{name}({inner})"
    _, negative = HELPERS.get(match.operator, ("string_equal", "string_not_equal"))
    if match.negate and not negative:
        return f"NOT {rendered}"
    return rendered


def _ecs_field(match: FieldMatch, mapper, logsource, schema, warnings, where) -> str:
    if match.operator == "keyword" or match.field == "_keyword":
        return schema["keyword_field"]
    if mapper is None:
        return match.field
    ecs_field, mapped = mapper.to_ecs(match.field, logsource)
    if not mapped:
        # Coming from Wazuh 4 the field is a decoder name; the ECS entry hangs
        # off the Sigma name, so go through the reverse map first.
        sigma_name = mapper.to_sigma(match.field)
        if sigma_name != match.field:
            ecs_field, mapped = mapper.to_ecs(sigma_name, logsource)
    if not mapped:
        # Wazuh 4 rules carry no logsource, so the scoped lookup above finds
        # nothing and would leave the Sigma name in place -- neither the Wazuh
        # name nor ECS. Search every map before giving up.
        ecs_field, mapped = mapper.to_ecs_any(match.field)
    if not mapped:
        # Still nothing: keep the ORIGINAL decoder field name. An unmapped
        # field the analyst recognises is fixable; a half-translated one is a
        # silent wrong answer.
        ecs_field = match.field
        warnings.append(
            f"{where}: field '{match.field}' has no ECS mapping and was emitted unchanged. Wazuh 5 "
            "normalises to ECS, so confirm the 5.x decoder produces this name or the check never matches"
        )
    return ecs_field


def dump_wazuh5_yaml(rules: List[Rule], mapper=None, schema: Optional[Dict[str, Any]] = None
                     ) -> Tuple[str, List[str]]:
    schema = schema or dict(DEFAULT_SCHEMA)
    warnings: List[str] = []
    UNREPRESENTABLE.clear()

    buckets: Dict[str, List[Rule]] = {}
    order: List[str] = []
    seen_ids: Dict[str, int] = {}
    for index, rule in enumerate(rules):
        # ONLY true DNF variants merge -- rules the converter itself split
        # apart because Wazuh 4 has no OR, which `variant_of` marks.
        #
        # Anything else gets its own bucket, keyed by position. Keying on the
        # rule id looks tidier but is wrong: a ruleset with the same id
        # defined twice (a real defect, and one the linter reports as ID002)
        # would have its two rules silently merged into a single asset with an
        # OR between them -- conflating two unrelated detections and losing
        # whichever metadata the second one carried.
        if rule.variant_of:
            key = f"variant:{rule.variant_of}"
        else:
            key = f"rule:{index}"
            if rule.id:
                seen_ids[str(rule.id)] = seen_ids.get(str(rule.id), 0) + 1
                if seen_ids[str(rule.id)] > 1:
                    warnings.append(
                        f"rule id {rule.id} is defined more than once in the source. Wazuh 4 loads "
                        "the last definition and drops the earlier one; each is emitted as its own "
                        "asset here so nothing is lost, but fix the duplicate before migrating"
                    )
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(rule)

    documents: List[str] = []
    used_names: Dict[str, int] = {}
    for key in order:
        group = buckets[key]
        head = group[0]
        slug = _slug(head.title or head.description or head.id or key)
        # Asset names are the catalog's primary key. Two rules with the same
        # description would silently overwrite each other on load, so a
        # repeated slug gets the rule id appended.
        if slug in used_names:
            used_names[slug] += 1
            slug = f"{slug}-{head.id}" if head.id else f"{slug}-{used_names[slug]}"
            warnings.append(
                f"two rules produced the same asset name; renamed to '{slug}' so the second does "
                "not overwrite the first in the engine catalog"
            )
        used_names.setdefault(slug, 1)
        name = f"{schema['asset_prefix']}/{slug}/{schema['asset_version']}"

        variant_terms: List[List[Tuple[str, FieldMatch]]] = []
        for variant in group:
            terms: List[Tuple[str, FieldMatch]] = []
            for match in variant.conditions:
                field_name = _ecs_field(match, mapper, variant.logsource, schema, warnings, name)
                terms.append((field_name, match))
            variant_terms.append(terms)

        needs_expression = len([t for t in variant_terms if t]) > 1 or any(
            len(match.values) > 1 for terms in variant_terms for _, match in terms
        )

        if not any(variant_terms):
            check: Any = [{schema["parent_marker_field"]: head.parent_sid or head.parent_group or "review"}]
            warnings.append(
                f"{name}: the 4.x rule had no field conditions of its own -- it inherited them through "
                "if_sid/if_group, which the 5.x engine does not have. The parent's conditions must be "
                "written into this check by hand before the asset matches anything"
            )
        elif not needs_expression:
            terms = next(t for t in variant_terms if t)
            check = [
                {field_name: _condition_value(match, match.values[0] if match.values else "", warnings, name)}
                for field_name, match in terms
            ]
        else:
            clauses: List[str] = []
            for terms in variant_terms:
                parts: List[str] = []
                for field_name, match in terms:
                    values = match.values or [""]
                    rendered = [_expression_term(field_name, match, v, warnings, name) for v in values]
                    # Several values on one field are alternatives, unless the
                    # field is negated, in which case all of them must fail.
                    joiner = " AND " if match.negate else " OR "
                    parts.append(rendered[0] if len(rendered) == 1 else "(" + joiner.join(rendered) + ")")
                if parts:
                    clauses.append(" AND ".join(parts))
            check = clauses[0] if len(clauses) == 1 else "(" + ") OR (".join(clauses) + ")"
            if len(clauses) > 1:
                warnings.append(
                    f"{name}: {len(clauses)} Wazuh 4 rules were merged into one Wazuh 5 asset using an "
                    "OR expression; the 4.x rule ids are recorded in metadata.documentation"
                )

        decoder = head.logsource.get("decoder") or ""
        if not decoder and mapper is not None:
            # The logsource may have been inferred from the fields rather than
            # read from a decoded_as, in which case the decoder name lives on
            # the field map that matched.
            decoder = _decoder_for(mapper, head.logsource)
        parent = schema["parents_by_decoder"].get(decoder, schema["default_parent"])

        doc: Dict[str, Any] = {
            "name": name,
            "id": _asset_id(head, slug),
            "enabled": True,
            "metadata": {
                "title": (head.title or head.description or name)[:120],
                "description": head.description or head.title or name,
                "author": head.author or schema.get("metadata_author", "detection engineering"),
                "compatibility": [f"Wazuh 5 engine asset contract, {schema.get('schema_reference')}"],
                "references": list(head.references) if head.references else None,
                "documentation": _documentation(head, group),
            },
            "parents": [parent],
            "check": check,
        }
        doc["metadata"] = {k: v for k, v in doc["metadata"].items() if v}

        if schema.get("emit_normalize", True):
            mapping: List[Dict[str, Any]] = [
                {schema["description_field"]: head.description or head.title},
                {schema["level_field"]: head.level},
            ]
            if head.id:
                mapping.append({schema["id_field"]: str(head.id)})
            if head.title:
                mapping.append({schema["name_field"]: head.title[:120]})
            if head.mitre:
                mapping.append({schema["mitre_field"]: head.mitre})
            if head.groups:
                mapping.append({schema["groups_field"]: head.groups})
            sigma_id = str((head.raw or {}).get("id") or "")
            if sigma_id and schema.get("sigma_id_field"):
                mapping.append({schema["sigma_id_field"]: sigma_id})
            doc["normalize"] = [{"map": mapping}]

        banner = (
            "# Wazuh 5 engine asset generated by SigmaForge.\n"
            f"# Shape follows the asset contract in {schema.get('schema_reference')}; the engine does\n"
            "# not yet publish a schema for rule assets. Diff against a shipped asset before loading."
        )
        documents.append(banner + "\n" + _dump(doc))

    seen: set = set()
    unique = [w for w in warnings if not (w in seen or seen.add(w))]
    return "\n---\n".join(documents), unique


def _decoder_for(mapper, logsource: Dict[str, str]) -> str:
    """The Wazuh decoder a field map declares for its log source."""
    if not logsource:
        return ""
    for fm in mapper.select(logsource):
        decoder = (fm.wazuh or {}).get("decoder")
        if decoder:
            return str(decoder)
    return ""


def _asset_id(head: Rule, slug: str) -> str:
    """`id` is required and must be unique. Prefer the identifier the rule
    already had -- the Sigma UUID, or the Wazuh 4 rule id -- so the asset can
    be traced back to whatever it was converted from."""
    sigma_id = str((head.raw or {}).get("id") or "")
    if head.origin == "sigma" and sigma_id:
        return sigma_id
    return str(head.id or sigma_id or slug)


def _documentation(head: Rule, group: List[Rule]) -> str:
    """Migration provenance.

    metadata rejects unknown keys, so everything that would otherwise be a
    custom field goes here as prose. It is the part a migrating analyst reads
    first, so it leads with what did not survive the conversion.
    """
    lines: List[str] = []
    ids = [str(v.id) for v in group if v.id]
    if ids:
        lines.append(f"Migrated from Wazuh 4 rule id(s): {', '.join(ids)}.")
    if len(group) > 1:
        lines.append(
            f"The source condition has {len(group)} alternative branches. Wazuh 4 cannot express OR "
            "inside a rule and would need one rule per branch; the 5.x check expression combines "
            "them into this single asset."
        )
    if head.parent_sid or head.parent_group:
        anchor = f"if_sid {head.parent_sid}" if head.parent_sid else f"if_group {head.parent_group}"
        lines.append(
            f"Wazuh 4 anchor was {anchor}. The 5.x engine has no rule inheritance -- parents chain "
            "decoders, not rules -- so any condition the parent contributed must be written into "
            "the check here."
        )
    correlation = head.correlation
    if correlation and (correlation.frequency or correlation.if_matched_sid or correlation.if_matched_group):
        counted = correlation.if_matched_sid or correlation.if_matched_group or "n/a"
        same = f", same_field={', '.join(correlation.same_fields)}" if correlation.same_fields else ""
        lines.append(
            f"Wazuh 4 correlation: frequency={correlation.frequency}, "
            f"timeframe={correlation.timeframe}, counting={counted}{same}. Correlation is not a "
            "rule-level feature in the 5.x engine; this asset will not correlate on its own and "
            "must be rebuilt as a stateful detection."
        )
    if head.groups:
        lines.append(f"Wazuh 4 groups: {', '.join(head.groups)}.")
    lines.append(f"Severity in the 4.x ruleset was level {head.level} ({level_to_severity(head.level)}).")
    lines.append("Converted by SigmaForge; review before enabling.")
    return "\n".join(lines)


# --------------------------------------------------------------------------


def load_wazuh5_yaml(text: str) -> Tuple[List[Rule], List[str], List[str]]:
    """Read Wazuh 5 assets back into the model, best effort."""
    warnings: List[str] = []
    errors: List[str] = []
    rules: List[Rule] = []
    try:
        documents = [d for d in yamlio.load_all(text) if isinstance(d, dict)]
    except yaml.YAMLError as exc:
        return [], [], [f"YAML parse error: {exc}"]

    for doc in documents:
        metadata = doc.get("metadata") or {}
        rule = Rule(
            title=metadata.get("title") or doc.get("name") or "",
            description=metadata.get("description") or "",
            author=metadata.get("author") or "",
            origin="wazuh5",
            source_name=doc.get("name") or "",
            references=list(metadata.get("references") or []),
            raw=doc,
        )
        check = doc.get("check")
        if isinstance(check, list):
            for entry in check:
                if not isinstance(entry, dict):
                    continue
                for field_name, value in entry.items():
                    if str(field_name).startswith("~"):
                        rule.parent_sid = str(value)
                        continue
                    rule.conditions.append(_match_from_check(field_name, value))
        elif isinstance(check, dict):
            for field_name, value in check.items():
                rule.conditions.append(_match_from_check(field_name, value))
        elif isinstance(check, str):
            warnings.append(
                f"{rule.source_name}: check is an expression string and is read as one opaque "
                "condition; rewrite it as a checklist for a faithful conversion"
            )
            rule.conditions.append(FieldMatch(field="_expression", operator="keyword", values=[check]))

        for block in doc.get("normalize") or []:
            for entry in (block or {}).get("map") or []:
                if not isinstance(entry, dict):
                    continue
                for key, value in entry.items():
                    if key.endswith("rule.level"):
                        try:
                            rule.level = int(value)
                        except (TypeError, ValueError):
                            pass
                    elif key.endswith("rule.id"):
                        rule.id = str(value)
                    elif key.endswith("technique.id"):
                        rule.mitre = list(value) if isinstance(value, list) else [str(value)]
                    elif key.endswith("rule.tags"):
                        rule.groups = list(value) if isinstance(value, list) else [str(value)]
        rule.severity = level_to_severity(rule.level)
        rules.append(rule)
    return rules, warnings, errors


_CALL = re.compile(r"^([a-z_]+)\((.*)\)$")

_HELPER_TO_OPERATOR = {
    "string_equal": ("equals", False),
    "string_not_equal": ("equals", True),
    "contains": ("contains", False),
    "starts_with": ("startswith", False),
    "ends_with": ("endswith", False),
    "regex_match": ("re", False),
    "regex_not_match": ("re", True),
    "ip_cidr_match": ("cidr", False),
    "number_greater": ("gt", False),
    "number_greater_or_equal": ("gte", False),
    "number_less": ("lt", False),
    "number_less_or_equal": ("lte", False),
    "int_greater": ("gt", False),
    "int_less": ("lt", False),
    "exists": ("exists", False),
    "not_exists": ("exists", True),
}


def _match_from_check(field_name: str, value: Any) -> FieldMatch:
    if isinstance(value, str):
        call = _CALL.match(value.strip())
        if call:
            helper, args = call.group(1), call.group(2)
            operator, negate = _HELPER_TO_OPERATOR.get(helper, ("equals", False))
            if operator == "cidr":
                parts = [a.strip() for a in args.split(",")]
                args = "/".join(p for p in parts if p)
            values = [args] if args else []
            return FieldMatch(field=field_name, operator=operator, values=values,
                              negate=negate, source_field=field_name)
    return FieldMatch(field=field_name, operator="equals", values=[str(value)], source_field=field_name)
