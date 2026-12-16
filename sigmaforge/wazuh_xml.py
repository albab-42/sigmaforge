"""Wazuh 4.x XML rule reading and writing.

Notes that shaped this module:

* Wazuh AND-s every condition inside a `<rule>`. There is no OR. Sigma's OR
  is therefore handled upstream by DNF expansion in sigma_io.
* `<match>` uses OS_Match (substring, limited syntax), `<regex>` uses
  OS_Regex (a custom flavour, not PCRE). Only `<field ... type="pcre2">` and
  `<regex type="pcre2">` give you real PCRE2. We emit pcre2 everywhere so
  that what an engineer reads in a Sigma rule is what the manager runs.
* local_rules.xml has several `<group>` elements at top level, which is not
  well-formed XML. Reading wraps the document in a synthetic root.
"""

from __future__ import annotations

import copy
import ipaddress
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Optional, Tuple
from xml.sax.saxutils import escape

from .models import Correlation, FieldMatch, Rule, level_to_severity

# Fields Wazuh exposes as first-class rule elements rather than <field name>.
NATIVE_ELEMENTS = {
    "srcip": "srcip",
    "dstip": "dstip",
    "srcport": "srcport",
    "dstport": "dstport",
    "srcuser": "srcuser",
    "dstuser": "dstuser",
    "user": "user",
    "program_name": "program_name",
    "hostname": "hostname",
    "id": "id",
    "url": "url",
    "status": "status",
    "action": "action",
    "protocol": "protocol",
    "system_name": "system_name",
    "extra_data": "extra_data",
    "location": "location",
}

CONDITION_TAGS = {
    "field",
    "match",
    "regex",
    "srcip",
    "dstip",
    "srcport",
    "dstport",
    "srcuser",
    "dstuser",
    "user",
    "program_name",
    "hostname",
    "id",
    "url",
    "status",
    "action",
    "protocol",
    "system_name",
    "extra_data",
    "location",
    "pcre2",
    "decoded_as",
    "category",
    "list",
    "time",
    "weekday",
}


# --------------------------------------------------------------------------
# Value encoding
# --------------------------------------------------------------------------


def pcre2_literal(value: str) -> str:
    r"""Escape for PCRE2, but leave spaces alone.

    re.escape() escapes spaces, which is valid but only meaningful under the
    /x flag. In a rule an engineer has to read at 3am, `Failed\ password` is
    noise -- so it is unescaped back to `Failed password`.
    """
    return re.escape(value).replace("\\ ", " ")


def build_pattern(match: FieldMatch) -> Tuple[str, List[str]]:
    """Turn a FieldMatch into one PCRE2 pattern. Returns (pattern, warnings)."""
    warnings: List[str] = []
    op = match.operator
    parts: List[str] = []
    for value in match.values:
        if op == "equals":
            parts.append(f"^{pcre2_literal(value)}$")
        elif op == "contains":
            parts.append(pcre2_literal(value))
        elif op == "startswith":
            parts.append(f"^{pcre2_literal(value)}")
        elif op == "endswith":
            parts.append(f"{pcre2_literal(value)}$")
        elif op == "re":
            parts.append(value)
        elif op == "keyword":
            parts.append(pcre2_literal(value))
        elif op == "exists":
            parts.append(".")
        elif op == "cidr":
            parts.append(cidr_to_regex(value, warnings))
        elif op in ("gt", "gte", "lt", "lte"):
            warnings.append(
                f"field '{match.field}': numeric comparison '{op} {value}' has no Wazuh rule-language "
                "equivalent; emitted as an exact match placeholder that needs manual work"
            )
            parts.append(f"^{pcre2_literal(value)}$")
        else:
            parts.append(pcre2_literal(value))

    # Sigma string matching is case-insensitive by default.
    inline_flag = "" if op == "re" else "(?i)"
    if len(parts) == 1:
        return inline_flag + parts[0], warnings
    return inline_flag + "(?:" + "|".join(parts) + ")", warnings


CRAWLER_NETWORKS = ("66.249.0.0/16", "72.14.0.0/16", "209.85.0.0/16", "65.55.0.0/16",
                    "207.46.0.0/16", "74.6.0.0/16", "72.30.0.0/16", "67.195.0.0/16")


def cidr_to_regex(value: str, warnings: List[str]) -> str:
    """Only whole-octet prefixes convert cleanly; anything else gets a warning."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        warnings.append(f"'{value}' is not a valid CIDR; emitted verbatim")
        return pcre2_literal(value)
    if network.version == 4 and network.prefixlen in (8, 16, 24, 32):
        octets = str(network.network_address).split(".")
        keep = network.prefixlen // 8
        prefix = r"\.".join(re.escape(o) for o in octets[:keep])
        if keep == 4:
            return f"^{prefix}$"
        return f"^{prefix}\\."
    warnings.append(
        f"CIDR {value} is not on an octet boundary; use a Wazuh <srcip>/<dstip> element or a CDB list instead"
    )
    return pcre2_literal(str(network.network_address))


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------


class RuleIdAllocator:
    """Hands out local rule ids, skipping any already in use."""

    def __init__(self, start: int = 100000, end: int = 199999, taken: Iterable[int] = ()):
        self.next_id = start
        self.end = end
        self.taken = set(int(t) for t in taken)

    def allocate(self) -> str:
        while self.next_id in self.taken:
            self.next_id += 1
        if self.next_id > self.end:
            raise ValueError(f"rule id range exhausted at {self.end}")
        allocated = self.next_id
        self.taken.add(allocated)
        self.next_id += 1
        return str(allocated)


def _indent(depth: int) -> str:
    return "  " * depth


def dump_wazuh_xml(
    rules: List[Rule],
    mapper=None,
    logsource_index=None,
    group_name: str = "sigmaforge,",
    allocator: Optional[RuleIdAllocator] = None,
    header_comment: str = "",
) -> Tuple[str, List[str]]:
    """Render rules as a Wazuh local_rules.xml fragment."""
    warnings: List[str] = []
    allocator = allocator or RuleIdAllocator()
    lines: List[str] = []
    if header_comment:
        lines.append(f"<!--\n{header_comment}\n-->")
    lines.append(f'<group name="{escape(group_name)}">')

    for rule in rules:
        rule_id = rule.id or allocator.allocate()
        rule.id = rule_id
        attrs = [f'id="{rule_id}"', f'level="{max(0, min(16, rule.level))}"']
        if rule.correlation and rule.correlation.frequency:
            attrs.append(f'frequency="{rule.correlation.frequency}"')
            if rule.correlation.timeframe:
                attrs.append(f'timeframe="{rule.correlation.timeframe}"')
            else:
                warnings.append(f"rule {rule_id}: frequency without timeframe; Wazuh will not correlate")
        lines.append(f"{_indent(1)}<rule {' '.join(attrs)}>")

        # The logsource index is authoritative: it maps a Sigma category to
        # the stock rule that already decoded that event. Fall back to the
        # field map's coarser hint only when the index has nothing.
        resolved = logsource_index.resolve(rule.logsource) if logsource_index else None
        anchor = mapper.wazuh_anchor(rule.logsource) if mapper else {}
        parent_sid = rule.parent_sid or (resolved.if_sid if resolved else "") or anchor.get("if_sid")
        parent_group = (rule.parent_group or (resolved.if_group if resolved else "")
                        or anchor.get("if_group"))
        decoder = (resolved.decoded_as if resolved else "") or anchor.get("decoder")
        if parent_sid:
            lines.append(f"{_indent(2)}<if_sid>{escape(str(parent_sid))}</if_sid>")
        elif parent_group:
            lines.append(f"{_indent(2)}<if_group>{escape(str(parent_group))}</if_group>")
        elif decoder:
            lines.append(f"{_indent(2)}<decoded_as>{escape(decoder)}</decoded_as>")
        else:
            warnings.append(
                f"rule {rule_id}: no if_sid/if_group anchor for logsource {rule.logsource or '{}'}; "
                "it will be evaluated against every event, which is expensive"
            )
        # Some sources need a channel test alongside the anchor -- PowerShell
        # has no dedicated stock parent, so the channel is what narrows it.
        if resolved and resolved.channel and not rule.parent_sid:
            lines.append(
                f'{_indent(2)}<field name="win.system.channel">'
                f"^{escape(resolved.channel)}$</field>"
            )

        if rule.correlation:
            corr = rule.correlation
            if corr.if_matched_sid:
                lines.append(f"{_indent(2)}<if_matched_sid>{escape(corr.if_matched_sid)}</if_matched_sid>")
            if corr.if_matched_group:
                lines.append(f"{_indent(2)}<if_matched_group>{escape(corr.if_matched_group)}</if_matched_group>")
            for same in corr.same_fields:
                wazuh_name = mapper.to_wazuh(same, rule.logsource)[0] if mapper else same
                lines.append(f"{_indent(2)}<same_field>{escape(wazuh_name)}</same_field>")
            for diff in corr.different_fields:
                wazuh_name = mapper.to_wazuh(diff, rule.logsource)[0] if mapper else diff
                lines.append(f"{_indent(2)}<different_field>{escape(wazuh_name)}</different_field>")

        for match in rule.conditions:
            pattern, pattern_warnings = build_pattern(match)
            warnings.extend(f"rule {rule_id}: {w}" for w in pattern_warnings)
            negate = ' negate="yes"' if match.negate else ""
            if match.operator == "keyword" or match.field == "_keyword":
                lines.append(f'{_indent(2)}<regex type="pcre2"{negate}>{escape(pattern)}</regex>')
                continue
            wazuh_field, mapped = (mapper.to_wazuh(match.field, rule.logsource) if mapper else (match.field, True))
            if not mapped:
                warnings.append(
                    f"rule {rule_id}: field '{match.field}' has no mapping for logsource "
                    f"{rule.logsource or '{}'}; emitted unchanged, confirm the decoder produces it"
                )
            if wazuh_field in NATIVE_ELEMENTS and match.operator in ("equals", "cidr"):
                tag = NATIVE_ELEMENTS[wazuh_field]
                value = match.values[0] if len(match.values) == 1 else "|".join(match.values)
                lines.append(f"{_indent(2)}<{tag}{negate}>{escape(value)}</{tag}>")
                continue
            lines.append(
                f'{_indent(2)}<field name="{escape(wazuh_field)}" type="pcre2"{negate}>{escape(pattern)}</field>'
            )

        description = (rule.description or rule.title or "").replace("\n", " ").strip()
        if rule.variant_of and rule.variant_index:
            description = f"{description} (alternative {rule.variant_index + 1})"
        lines.append(f"{_indent(2)}<description>{escape(description[:255])}</description>")

        if rule.mitre:
            lines.append(f"{_indent(2)}<mitre>")
            for technique in rule.mitre:
                lines.append(f"{_indent(3)}<id>{escape(technique)}</id>")
            lines.append(f"{_indent(2)}</mitre>")

        for option in rule.options:
            lines.append(f"{_indent(2)}<options>{escape(option)}</options>")

        groups = list(dict.fromkeys(rule.groups + _derive_groups(rule)))
        if groups:
            lines.append(f"{_indent(2)}<group>{escape(','.join(groups))},</group>")

        for note in rule.warnings:
            lines.append(f"{_indent(2)}<!-- review: {escape(note)} -->")
        lines.append(f"{_indent(1)}</rule>")
        lines.append("")

    lines.append("</group>")
    return "\n".join(lines).rstrip() + "\n", warnings


def _derive_groups(rule: Rule) -> List[str]:
    groups: List[str] = []
    for key in ("product", "service", "category"):
        value = rule.logsource.get(key)
        if value:
            groups.append(re.sub(r"[^a-z0-9_]+", "_", value.lower()))
    for technique in rule.mitre:
        groups.append(technique.lower())
    return groups


# --------------------------------------------------------------------------
# Reading
# --------------------------------------------------------------------------


# `\<` and `\>` inside a Wazuh pattern are regex escapes for a literal angle
# bracket. They are not markup, but they are also not legal XML, and a strict
# parser rejects the file. Wazuh's own loader is lenient enough not to care,
# which is why its shipped ruleset contains them
# (0910-ms-exchange-proxylogon_rules.xml does this).
#
# Wazuh flips an "escaped" state on every backslash (os_xml.c, _ReadElem), so only
# an odd run escapes the bracket: in `E:\\\\</field>` the tag really closes. Reading
# that as an escape lost all 82 rules of 0800-sysmon_id_1.xml (F-079).
_STRAY_ANGLE = re.compile(r"(?<!\\)((?:\\\\)*)\\([<>])")


def _sanitize(text: str) -> Tuple[str, int]:
    """Escape regex angle brackets so a real XML parser can read the file."""
    fixed, count = _STRAY_ANGLE.subn(
        lambda m: m.group(1) + ("&lt;" if m.group(2) == "<" else "&gt;"), text)
    return fixed, count


def _wrap(text: str) -> str:
    """local_rules.xml has multiple top-level <group> elements; give it a root."""
    return f"<sigmaforge_root>\n{text}\n</sigmaforge_root>"


def load_wazuh_xml(text: str, source_name: str = "", mapper=None) -> Tuple[List[Rule], List[str], List[str]]:
    warnings: List[str] = []
    errors: List[str] = []
    rules: List[Rule] = []

    line_index = _build_line_index(text)
    text, escaped = _sanitize(text)
    if escaped:
        warnings.append(
            f"{source_name or 'input'}: {escaped} escaped angle bracket(s) in patterns are not legal "
            "XML and were escaped before parsing. Wazuh's own loader tolerates them, so the source "
            "file is fine as it stands, but any strict XML tooling will reject it"
        )
    try:
        root = ET.fromstring(_wrap(text))
    except ET.ParseError as exc:
        # The wrapper adds a line, and an unclosed element is only noticed after the last one.
        line = min(max(1, exc.position[0] - 1), text.count("\n") + 1)
        return [], [], [f"XML parse error in {source_name or 'input'}, line {line}: {str(exc).split(': line')[0]}"]

    # Wazuh rule files can declare variables and use them anywhere a value
    # goes -- `<var name="MS_FREQ">8</var>` then `frequency="$MS_FREQ"`, or a
    # shared pattern like BAD_WORDS reused across a dozen rules. 16 of the 163
    # files in the stock ruleset use them, including the Windows security and
    # Sysmon files, so a reader that ignores them cannot read the ruleset it
    # most needs to.
    variables = _collect_variables(root)
    if variables:
        _expand_variables(root, variables)

    for group_el in root.iter("group"):
        group_names = [g.strip() for g in (group_el.get("name") or "").split(",") if g.strip()]
        for rule_el in group_el.findall("rule"):
            rule, rule_warnings = _rule_from_element(rule_el, group_names, source_name)
            rule.line = line_index.get(rule.id)
            warnings.extend(rule_warnings)
            rules.append(rule)
    if mapper is not None:
        # Wazuh 4 rules have no logsource; they are anchored by decoder and
        # parent instead. Infer one from the fields the rule matches on so
        # downstream ECS mapping and Sigma logsource have something to work
        # with. Only fields owned by a single field map vote, so this stays
        # quiet rather than guessing.
        for rule in rules:
            if rule.logsource:
                continue
            inferred = mapper.infer_logsource([m.field for m in rule.conditions])
            if inferred:
                rule.logsource = dict(inferred)
                rule.raw["logsource_inferred"] = True
    if not rules:
        warnings.append(f"{source_name or 'input'}: no <rule> elements found")
    return rules, warnings, errors


def _collect_variables(root) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for var_el in root.iter("var"):
        name = (var_el.get("name") or "").strip()
        if name:
            out[name] = (var_el.text or "").strip()
    return out


_VAR_REF = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def _substitute(value: str, variables: Dict[str, str]) -> str:
    if not value or "$" not in value:
        return value
    return _VAR_REF.sub(lambda m: variables.get(m.group(1), m.group(0)), value)


def _expand_variables(root, variables: Dict[str, str]) -> None:
    """Replace $NAME everywhere before anything tries to read a value.

    Wazuh substitutes at load time, so a rule that says frequency="$MS_FREQ"
    really does have a frequency of 8. Leaving the reference in place means
    int() on a dollar sign, which is how this surfaced.
    """
    for element in root.iter():
        if element.tag == "var":
            continue
        for key, value in list(element.attrib.items()):
            element.attrib[key] = _substitute(value, variables)
        if element.text:
            element.text = _substitute(element.text, variables)


def _join_repeated(rule_el) -> List[Any]:
    """Wazuh 4 joins a repeated <match>, <regex>, <url>... into ONE pattern.

    analysisd (Rules_OP_ReadRules) appends each occurrence with loadmemory(), and the last
    one's negate and type apply. Stock rules rely on it: 31103's first <url> ends in `|` and
    its second carries on the list (F-071). Reading two elements as two tests needs both
    lists to match, which almost never happens. Addresses are a list, so any may match;
    <field> stays one test per element.
    """
    out: List[Any] = []
    first: Dict[str, Any] = {}
    for child in rule_el:
        tag = child.tag
        if tag not in ("match", "regex") and tag not in NATIVE_ELEMENTS:
            out.append(child)
            continue
        if tag not in first:
            joined = copy.copy(child)
            joined.text = (child.text or "").strip()
            first[tag] = joined
            out.append(joined)
            continue
        joined = first[tag]
        joined.text += (" " if tag in ("srcip", "dstip") else "") + (child.text or "").strip()
        joined.attrib.clear()
        joined.attrib.update(child.attrib)
    return out


def _split_alternatives(value: str) -> List[str]:
    r"""Split an OS_Match / OS_Regex pattern on unescaped `|`.

    Both engines use `|` to separate whole alternative patterns rather than
    as a grouped regex alternation, so each side becomes its own value. An
    escaped `\|` is a literal pipe and does not split.
    """
    parts: List[str] = []
    current: List[str] = []
    escaped = False
    for char in value:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == "|":
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    # A value continued over several XML lines (`...|^4735$|\n            |^641$`, stock 60113)
    # leaves whitespace-only alternatives containing a newline. They match only a log line
    # holding that newline, which a decoded single-line event never has: drop them.
    # A plain-space alternative (" ") is kept: in osmatch it matches any line with a space.
    parts = [p for p in parts if p != "" and not ("\n" in p and not p.strip())]
    return parts or [value]


def _build_line_index(text: str) -> Dict[str, int]:
    index: Dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        match = re.search(r'<rule\s+[^>]*id\s*=\s*"(\d+)"', line)
        if match and match.group(1) not in index:
            index[match.group(1)] = number
    return index


def _rule_from_element(rule_el: ET.Element, group_names: List[str], source_name: str) -> Tuple[Rule, List[str]]:
    warnings: List[str] = []
    rule_id = rule_el.get("id") or ""
    try:
        level = int(rule_el.get("level") or 0)
    except ValueError:
        level = 0
        warnings.append(f"rule {rule_id}: level '{rule_el.get('level')}' is not an integer")

    rule = Rule(
        id=rule_id,
        level=level,
        severity=level_to_severity(level),
        origin="wazuh-xml",
        source_name=source_name,
        groups=list(group_names),
    )
    correlation = Correlation()
    has_correlation = False
    os_regex_fields: List[str] = []

    unhandled: Dict[str, str] = {}
    for name in ("frequency", "timeframe"):
        if rule_el.get(name):
            has_correlation = True
            try:
                setattr(correlation, name, int(rule_el.get(name)))
            except ValueError:              # the rule still counts something, so it must not convert as if it did not
                unhandled[name] = rule_el.get(name)
                warnings.append(f"rule {rule_id}: {name} '{rule_el.get(name)}' is not a whole number")
    if rule_el.get("overwrite") == "yes":
        rule.options.append("overwrite")
    if rule_el.get("noalert") == "1":
        rule.options.append("noalert")

    for child in _join_repeated(rule_el):
        tag = child.tag
        value = (child.text or "").strip()
        negate = child.get("negate") == "yes"
        if tag == "description":
            rule.description = value
            rule.title = value
        elif tag == "if_sid":
            rule.parent_sid = value
        elif tag == "if_group":
            rule.parent_group = value
        elif tag == "if_matched_sid":
            correlation.if_matched_sid = value
            has_correlation = True
        elif tag == "if_matched_group":
            correlation.if_matched_group = value
            has_correlation = True
        elif tag == "same_field":
            correlation.same_fields.append(value)
            has_correlation = True
        elif tag == "different_field":
            correlation.different_fields.append(value)
            has_correlation = True
        elif tag.startswith("same_"):
            correlation.same_fields.append(tag[len("same_"):])
            has_correlation = True
        elif tag.startswith("different_"):
            correlation.different_fields.append(tag[len("different_"):])
            has_correlation = True
        elif tag == "group":
            rule.groups.extend(g.strip() for g in value.split(",") if g.strip())
        elif tag == "mitre":
            rule.mitre.extend((el.text or "").strip() for el in child.findall("id"))
        elif tag == "options":
            rule.options.append(value)
        elif tag == "info":
            if value.startswith("http"):
                rule.references.append(value)
        elif tag == "field":
            name = child.get("name") or "unknown"
            # <field> defaults to OS_Regex; type="pcre2" makes it real PCRE2.
            # The distinction decides whether the pattern converts faithfully,
            # so record it rather than assuming one flavour for all of them.
            ftype = (child.get("type") or "").lower()
            pcre2 = ftype == "pcre2"
            if ftype == "osmatch":
                # type="osmatch": OS_Match semantics (substring, ^/$ anchors, `|` list),
                # not OS_Regex (D-conformance-04).
                rule.conditions.append(
                    FieldMatch(field=name, operator="contains", values=_split_alternatives(value),
                               negate=negate, source_field=name, flavor="osmatch"))
                continue
            if not pcre2:
                os_regex_fields.append(name)
            rule.conditions.append(
                FieldMatch(field=name, operator="re", values=[value], negate=negate, source_field=name,
                           flavor="pcre2" if pcre2 else "osregex")
            )
        elif tag in ("match", "regex"):
            # In OS_Match and OS_Regex an unescaped `|` separates alternative
            # patterns -- `<match>illegal user|invalid user</match>` means
            # either one. Reading it as a single literal is the difference
            # between a rule that fires and one that does not.
            values = _split_alternatives(value)
            pcre2 = (child.get("type") or "").lower() == "pcre2"
            flavor = "pcre2" if pcre2 else ("osregex" if tag == "regex" else "osmatch")
            if pcre2:
                # pcre2 has no `|`-separated alternative list: the whole text is one pattern.
                values = [value]
            rule.conditions.append(
                FieldMatch(field="_keyword", operator="re" if (tag == "regex" or pcre2) else "contains",
                           values=values, negate=negate, flavor=flavor)
            )
        elif tag == "compiled_rule" and value == "is_simple_http_request":
            # analysisd/compiled_rules/generic_samples.c (4.9.2): the URL exists and holds no '?'.
            rule.conditions.append(FieldMatch(field="url", operator="contains", values=["?"], negate=True,
                                              source_field="url", flavor="osmatch"))
        elif tag == "compiled_rule" and value == "is_valid_crawler":
            # Same file: the log line starts with one of eight crawler networks. An access-log
            # line starts with the client address.
            rule.conditions.append(FieldMatch(field="srcip", operator="cidr", source_field="srcip",
                                              values=list(CRAWLER_NETWORKS)))
        elif tag in ("srcip", "dstip"):
            # Address lists (CIDR allowed), not patterns.
            rule.conditions.append(
                FieldMatch(field=tag, operator="equals", values=value.replace(",", " ").split(), negate=negate, source_field=tag)
            )
        elif tag in NATIVE_ELEMENTS:
            # Every other first-class element is a *pattern*: OS_Match by
            # default (case-insensitive substring, ^/$ anchors, `|` between
            # alternatives), or OS_Regex / pcre2 when type= says so. Reading
            # `<status>^ERROR</status>` as equality with "^ERROR" makes a rule
            # that can never fire.
            kind = (child.get("type") or "osmatch").lower()
            if kind == "pcre2":
                rule.conditions.append(FieldMatch(field=tag, operator="re", values=[value], negate=negate,
                                                  source_field=tag, flavor="pcre2"))
            elif kind in ("osregex", "os_regex"):
                rule.conditions.append(FieldMatch(field=tag, operator="re", values=[value], negate=negate,
                                                  source_field=tag, flavor="osregex"))
            else:
                rule.conditions.append(FieldMatch(field=tag, operator="contains",
                                                  values=_split_alternatives(value), negate=negate,
                                                  source_field=tag, flavor="osmatch"))
        elif tag == "decoded_as":
            rule.logsource["decoder"] = value
        elif tag == "category":
            rule.logsource["category"] = value
        elif tag == "list":
            rule.conditions.append(
                FieldMatch(field=child.get("field") or "_cdb", operator="contains", values=[value], negate=negate)
            )
            warnings.append(f"rule {rule_id}: <list> CDB lookup has no Sigma equivalent; review after conversion")
        else:
            # Never drop a tag silently: <if_fts/>, <time>, <check_diff/> ... narrow the
            # rule in 4.x, and losing them widens it (precision batch 341: 60119 if_fts).
            unhandled.setdefault(tag, (child.text or "").strip() or "true")
            warnings.append(f"rule {rule_id}: <{tag}> is not converted; review after conversion")

    if has_correlation:
        rule.correlation = correlation
    rule_el.tail = None         # text between this rule and the next is not part of it
    rule.raw = {"xml": ET.tostring(rule_el, encoding="unicode"), "wrapper_groups": list(group_names)}
    if unhandled:
        rule.raw["unhandled_tags"] = unhandled
    if os_regex_fields:
        rule.raw["os_regex_fields"] = sorted(set(os_regex_fields))
    return rule, warnings
