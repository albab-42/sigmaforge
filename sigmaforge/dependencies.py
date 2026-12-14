"""The Dependencies section: what an analyst must know about a conversion.

A converter that only emits a file is not much use in a SOC. Every format
disagrees with every other one somewhere, and the disagreements that matter
are the silent ones -- the rule converts cleanly, loads cleanly, and never
fires. This module turns each conversion into a list of plain notes an L2/L3
can read before they deploy anything.

Every note has:

  kind      applied  - SigmaForge changed something; know what it did
            confirm  - correct as far as the tool can tell, you must verify
            manual   - could not be converted, someone has to write it

  severity  blocker    - deploying as-is means the rule is wrong or dead
            attention  - likely to bite, check it
            info       - context, no action

Codes are stable so they can be grepped, suppressed, or referenced in a
ticket. DEPENDENCIES.md documents each one.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .models import Rule

KINDS = ("applied", "confirm", "manual")
SEVERITIES = ("blocker", "attention", "info")
SEVERITY_RANK = {"blocker": 0, "attention": 1, "info": 2}

# Wazuh 5 asset facts verified against wazuh/wazuh v5.0.0-beta5
# (src/engine/ruleset/schemas/wazuh-decoders.json and the engine helper
# descriptions). Referenced in note text so the analyst knows the claim has a
# source and can re-check it against a newer beta.
W5_REF = "v5.0.0-beta5"


@dataclass
class Dependency:
    code: str
    kind: str
    severity: str
    note: str
    detail: str = ""
    rules: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "kind": self.kind,
            "severity": self.severity,
            "note": self.note,
            "detail": self.detail,
            "rules": self.rules,
        }


@dataclass
class DependencyReport:
    source_format: str = ""
    target_format: str = ""
    items: List[Dependency] = field(default_factory=list)

    @property
    def counts(self) -> Dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for item in self.items:
            out[item.severity] += 1
        return out

    @property
    def blockers(self) -> List[Dependency]:
        return [i for i in self.items if i.severity == "blocker"]

    def sorted_items(self) -> List[Dependency]:
        return sorted(self.items, key=lambda i: (SEVERITY_RANK[i.severity], i.code))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_format": self.source_format,
            "target_format": self.target_format,
            "counts": self.counts,
            "items": [i.to_dict() for i in self.sorted_items()],
        }

    # -- rendering --------------------------------------------------------
    def render_text(self, show_rules: bool = True) -> str:
        if not self.items:
            return "Dependencies: nothing to flag for this conversion."
        lines = [f"Dependencies ({self.source_format} -> {self.target_format})", ""]
        label = {"blocker": "Must resolve", "attention": "Confirm before deploy", "info": "For your information"}
        for severity in SEVERITIES:
            group = [i for i in self.sorted_items() if i.severity == severity]
            if not group:
                continue
            lines.append(f"{label[severity]}:")
            for item in group:
                lines.append(f"  - [{item.code}] {item.note}")
                if item.detail:
                    lines.append(f"      check: {item.detail}")
                if show_rules and item.rules:
                    shown = ", ".join(item.rules[:6])
                    more = f" (+{len(item.rules) - 6} more)" if len(item.rules) > 6 else ""
                    lines.append(f"      rules: {shown}{more}")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def render_markdown(self, title: str = "Dependencies") -> str:
        label = {"blocker": "Must resolve", "attention": "Confirm before deploy", "info": "For your information"}
        lines = [f"# {title}", "",
                 f"Conversion: `{self.source_format}` to `{self.target_format}`", ""]
        if not self.items:
            lines.append("Nothing to flag for this conversion.")
            return "\n".join(lines) + "\n"
        for severity in SEVERITIES:
            group = [i for i in self.sorted_items() if i.severity == severity]
            if not group:
                continue
            lines.append(f"## {label[severity]}")
            lines.append("")
            for item in group:
                lines.append(f"- **{item.code}** ({item.kind}) {item.note}")
                if item.detail:
                    lines.append(f"  - Check: {item.detail}")
                if item.rules:
                    shown = ", ".join(f"`{r}`" for r in item.rules[:10])
                    more = f" (+{len(item.rules) - 10} more)" if len(item.rules) > 10 else ""
                    lines.append(f"  - Affects: {shown}{more}")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------


class _Collector:
    def __init__(self) -> None:
        self._by_code: Dict[str, Dependency] = {}

    def add(self, code: str, kind: str, severity: str, note: str, detail: str = "",
            rules: Optional[Iterable[str]] = None) -> None:
        existing = self._by_code.get(code)
        if existing is None:
            self._by_code[code] = Dependency(code, kind, severity, note, detail, sorted(set(rules or [])))
            return
        merged = set(existing.rules) | set(rules or [])
        existing.rules = sorted(merged)

    @property
    def items(self) -> List[Dependency]:
        return list(self._by_code.values())


def _label(rule: Rule) -> str:
    if rule.id:
        return str(rule.id)
    title = rule.title or rule.source_name or "untitled"
    return title[:48]


def _condition_text(rule: Rule) -> str:
    detection = (rule.raw or {}).get("detection")
    if isinstance(detection, dict):
        return str(detection.get("condition") or "")
    return ""


def _raw_xml(rule: Rule) -> str:
    return str((rule.raw or {}).get("xml") or "")


def _groups_of(rules: Sequence[Rule]) -> Dict[str, List[Rule]]:
    """Group DNF variants back to the rule the analyst wrote."""
    out: Dict[str, List[Rule]] = {}
    for rule in rules:
        key = rule.variant_of or rule.source_name or _label(rule)
        out.setdefault(key, []).append(rule)
    return out


def load_wazuh5_fields(path: str) -> set:
    if not path or not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8") as handle:
        return {line.strip() for line in handle if line.strip() and not line.startswith("#")}


# --------------------------------------------------------------------------


def analyse(
    rules: Sequence[Rule],
    source_format: str,
    target_format: str,
    mapper=None,
    settings: Optional[Dict[str, Any]] = None,
    warnings: Optional[Sequence[str]] = None,
    wazuh5_fields: Optional[set] = None,
    fold=None,
    anchored: Optional[Dict[str, str]] = None,
) -> DependencyReport:
    """Build the Dependencies section for one conversion."""
    settings = settings or {}
    warnings = list(warnings or [])
    collector = _Collector()

    _universal(collector, rules, source_format, target_format, mapper, settings)

    if source_format == "sigma":
        _from_sigma(collector, rules, warnings)
    elif source_format == "wazuh-xml":
        _from_wazuh_xml(collector, rules, target_format, fold)
    elif source_format == "wazuh5-yaml":
        _from_wazuh5(collector, rules)
    elif source_format == "elastalert2":
        _from_elastalert(collector, rules, warnings)

    if target_format == "wazuh-xml":
        _to_wazuh_xml(collector, rules, source_format, settings, anchored or {})
    elif target_format == "sigma":
        _to_sigma(collector, rules, source_format, mapper)
    elif target_format == "wazuh5-yaml":
        _to_wazuh5(collector, rules, source_format, mapper, wazuh5_fields or set())
    elif target_format == "elastalert2":
        _to_elastalert(collector, rules, settings)

    return DependencyReport(source_format, target_format, collector.items)


# -- applies to every conversion -------------------------------------------


def _universal(c: _Collector, rules, source_format, target_format, mapper, settings) -> None:  # noqa: C901
    # A correlation rule legitimately has no field conditions -- it counts a
    # parent instead of matching anything itself. Those are covered by the
    # CORR-* notes, so keep them out of this one.
    empty = [_label(r) for r in rules if not r.conditions and not r.correlation]
    if empty:
        c.add(
            "LOGIC-EMPTY", "manual", "blocker",
            "some rules carry no field conditions of their own, so the converted rule matches "
            "everything its parent matches",
            "in the source these inherited all their logic from a parent rule or were pure grouping "
            "rules; either fold the parent conditions in by hand or drop them from the output",
            empty,
        )

    counters = [_label(r) for r in rules
                if not r.conditions and r.correlation
                and (r.correlation.if_matched_sid or r.correlation.if_matched_group)]
    if counters and target_format != "wazuh-xml":
        c.add(
            "CORR-COUNTER-ONLY", "manual", "blocker",
            "some rules match nothing themselves; they exist only to count how often another rule "
            "fired, and the target format has no way to express that",
            "the whole detection lives in the counted parent plus the threshold. Convert the parent "
            "rule, then rebuild the threshold using the target platform's own aggregation, and check "
            "that the parent is a rule that actually raises alerts",
            counters,
        )

    lossy = [_label(r) for r in rules if r.level not in (0, 5)] if source_format == "wazuh-xml" else []
    if lossy and target_format in ("sigma", "elastalert2"):
        c.add(
            "LEVEL-MAP", "applied", "info",
            "Wazuh level 0-16 was mapped onto Sigma's five severity bands, which is lossy and does "
            "not round-trip to the same number",
            "if the exact level matters (alert thresholds, email triggers, integrator filters), set it "
            "explicitly after conversion rather than trusting the reverse mapping",
            lossy[:20],
        )

    negated = [_label(r) for r in rules for m in r.conditions if m.negate]
    if negated:
        c.add(
            "LOGIC-NOT", "confirm", "attention",
            "the rule contains a negated condition, and every format treats a missing field "
            "differently when negating it",
            "Wazuh's negate=\"yes\" is false when the field is absent, Sigma's 'not' is true when the "
            "field is absent; decide which behaviour you want and test with a log that lacks the field",
            sorted(set(negated)),
        )


# -- reading side ----------------------------------------------------------


def _from_sigma(c: _Collector, rules, warnings) -> None:
    groups = _groups_of(rules)
    split = {key: group for key, group in groups.items() if len(group) > 1}
    if split:
        total = sum(len(g) for g in split.values())
        c.add(
            "LOGIC-OR", "applied", "attention",
            f"the Sigma condition contains an OR, which Wazuh 4 cannot express inside one rule, so "
            f"{len(split)} source rule(s) were converted into {total} Wazuh rules for equivalent logic",
            "deploy all of the generated rules together and keep them together; each one carries a "
            "single branch of the OR, so deleting or disabling one silently removes a detection path "
            "without any error at load time",
            list(split.keys()),
        )

    capped = [_label(r) for r in rules if any("capped" in w or "alternatives" in w for w in r.warnings)]
    if len(rules) >= 64 and capped:
        c.add(
            "LOGIC-DNF-CAP", "manual", "blocker",
            "the condition expanded past the 64-alternative cap, so some branches were dropped",
            "simplify the Sigma condition (split it into several rules by logsource or by selection) "
            "and convert again; do not deploy the truncated output",
            capped[:10],
        )

    quantified = [_label(r) for r in rules if re.search(r"\b(\d+|all)\s+of\s+", _condition_text(r), re.I)]
    if quantified:
        c.add(
            "LOGIC-1OF", "applied", "info",
            "quantifiers such as '1 of selection_*' or 'all of them' were expanded into explicit "
            "AND/OR before conversion",
            "read the generated rules against the original condition once; the expansion is where a "
            "wildcard that matched an unexpected selection name shows up",
            quantified[:12],
        )

    near = [_label(r) for r in rules if "| near" in _condition_text(r)]
    if near:
        c.add(
            "LOGIC-NEAR", "manual", "blocker",
            "'| near' temporal correlation has no Wazuh equivalent and was not converted",
            "rebuild it as two rules plus a third with if_matched_sid and a timeframe, or drop the rule",
            near,
        )

    encoded = [_label(r) for r in rules
               if any("base64" in w or "utf16" in w for w in r.warnings)]
    if encoded:
        c.add(
            "MATCH-B64", "manual", "blocker",
            "base64/utf16 value modifiers were not applied; the plaintext value was emitted as-is",
            "encode the value yourself and put the encoded string in the rule, or the rule will never "
            "match the encoded field it was written for",
            encoded,
        )

    keyworded = [_label(r) for r in rules for m in r.conditions if m.operator == "keyword"]
    if keyworded:
        c.add(
            "MATCH-KEYWORD", "confirm", "attention",
            "a Sigma keyword search has no field to bind to, so it became a match against the whole "
            "log line",
            "full-line matching is both slower and looser than a field match; if the decoder extracts "
            "the field you actually meant, rewrite the condition against that field",
            sorted(set(keyworded)),
        )

    unsupported = [w for w in warnings if "unsupported modifier" in w]
    if unsupported:
        c.add(
            "MATCH-MODIFIER", "manual", "attention",
            "one or more Sigma value modifiers have no equivalent and were ignored",
            "search the conversion warnings for 'unsupported modifier' and reproduce the intent by hand",
        )


def _from_wazuh_xml(c: _Collector, rules, target_format, fold) -> None:
    folded = getattr(fold, "folded", None) or {}
    unresolved_parents = getattr(fold, "unresolved", None) or {}
    from_context = getattr(fold, "from_context", None) or {}
    children = getattr(fold, "children", None) or {}
    scope_size = getattr(fold, "scope_size", 0)

    if folded:
        c.add(
            "PARENT-FOLD", "applied", "info",
            "Wazuh rules inherit their parent's conditions through if_sid/if_group, and Sigma has no "
            "inheritance, so the parent conditions were folded into the converted rule",
            "the folded rule should read as the full match the Wazuh rule actually performs; compare it "
            "against the parent chain once before you trust it",
            sorted(folded.keys()),
        )

    if from_context:
        resolved = sorted({p for chain in from_context.values() for p in chain})
        c.add(
            "PARENT-CONTEXT", "applied", "info",
            f"some parents were resolved from the loaded ruleset rather than from the converted "
            f"input, against a scope of {scope_size} rules",
            "this is why the converted rule is narrower than the XML alone would suggest. The "
            "conversion is only as complete as what is loaded, so if you load a different ruleset "
            "later you will get a different result. Parents used: " + ", ".join(resolved[:12]),
            sorted(from_context.keys()),
        )

    if unresolved_parents:
        ambiguous = {k: v for k, v in unresolved_parents.items() if "several" in v or "matches" in v}
        missing = {k: v for k, v in unresolved_parents.items() if k not in ambiguous}
        if missing:
            c.add(
                "PARENT-UNRESOLVED", "manual", "blocker",
                "a rule depends on a parent that is not in scope (usually a stock Wazuh rule), so its "
                "conditions could not be folded in and the converted rule is broader than the original",
                "load the stock ruleset in the Explore view, or pass --context /var/ossec/ruleset/rules, "
                "and convert again; the parents will then resolve without pasting anything into the "
                "input. As it stands the rule will match events the Wazuh rule never saw",
                sorted(missing.keys()),
            )
        if ambiguous:
            c.add(
                "PARENT-AMBIGUOUS", "manual", "attention",
                "a parent reference points at more than one rule, so there is no single set of "
                "conditions to inherit and nothing was folded in",
                "an `if_sid` naming several ids, or an `if_group` matching several loaded rules, means "
                "the child runs after *any* of them. Decide which case you are converting and write "
                "that parent's conditions in by hand -- the tool will not pick one for you, because a "
                "wrong guess narrows the rule silently. " + "; ".join(
                    f"{k}: {v}" for k, v in sorted(ambiguous.items())[:6]),
                sorted(ambiguous.keys()),
            )

    if children:
        c.add(
            "CHILD-DETECTIONS", "confirm", "attention",
            "a rule being converted has child rules in the loaded ruleset that depend on it, and those "
            "children are where the actual detections live",
            "converting a parent on its own gives you the base match, not the detection built on top "
            "of it -- and if the parent is level 0 or noalert it never raised an alert in Wazuh either. "
            "Convert the children too, or convert the child and let folding pull this rule in. "
            "Dependents: " + ", ".join(
                f"{k} <- {', '.join(v[:4])}" for k, v in sorted(children.items())[:6]),
            sorted(children.keys()),
        )

    # <field> defaults to OS_Regex but can declare type="pcre2", in which case
    # the pattern is real PCRE2 and converts faithfully. Only flag the ones
    # that are actually OS_Regex, or the note cries wolf on a tuned ruleset.
    regexy = [_label(r) for r in rules
              if (r.raw or {}).get("os_regex_fields") or "<regex" in _raw_xml(r)]
    if regexy:
        c.add(
            "MATCH-REGEX-OSREGEX", "confirm", "attention",
            "Wazuh <regex> and <field> use OS_Regex, which is not PCRE, so the pattern may not mean "
            "the same thing in the target format",
            "in OS_Regex '+' and '*' only apply to the character classes \\w \\d \\s \\p \\W \\D \\S, "
            "there are no groups and no alternation; read every converted pattern and rewrite the ones "
            "that relied on OS_Regex behaviour",
            regexy[:20],
        )

    matchy = [_label(r) for r in rules if "<match" in _raw_xml(r)]
    if matchy:
        c.add(
            "MATCH-SUBSTRING", "applied", "info",
            "Wazuh <match> is a substring test against the whole log line, converted to a 'contains' "
            "condition rather than a field comparison",
            "if you know which field the substring lives in, bind it to that field after conversion; "
            "a whole-line contains is the most common cause of false positives in a converted ruleset",
            matchy[:20],
        )

    alternation = [_label(r) for r in rules for m in r.conditions
                   if m.field == "_keyword" and len(m.values) > 1]
    if alternation:
        c.add(
            "MATCH-ALTERNATION", "applied", "info",
            "an unescaped `|` inside <match> or <regex> separates alternative patterns in OS_Match "
            "and OS_Regex, so the pattern was split into separate OR-ed values",
            "`<match>illegal user|invalid user</match>` means either string, not the literal text with "
            "a pipe in it. If the pipe really was meant literally it should have been escaped in the "
            "source rule, and the converted rule is now wrong -- check the ones listed here",
            alternation,
        )

    cdb = [_label(r) for r in rules if "<list" in _raw_xml(r)]
    if cdb:
        c.add(
            "MATCH-CDB", "manual", "blocker",
            "a <list> CDB lookup was converted as a placeholder condition; no other format has CDB "
            "lists",
            "replace it with the actual values, a Sigma value list, or an enrichment in the target "
            "platform; leaving the placeholder in means the rule does not test what it used to",
            cdb,
        )

    dropped = [_label(r) for r in rules
               if any(t in _raw_xml(r) for t in ("<options>", "no_full_log", "alert_by_email",
                                                 "<check_diff", "<srcip", "<action"))]
    if dropped and target_format != "wazuh-xml":
        c.add(
            "META-LOST", "confirm", "info",
            "Wazuh-only rule elements such as <options>, no_full_log, alert_by_email and check_diff "
            "have no equivalent in the target format and were dropped",
            "these affect alerting behaviour, not matching, so the detection logic is intact; "
            "reproduce the alerting side in the target platform's own configuration",
            dropped[:20],
        )

    overwritten = [_label(r) for r in rules if "overwrite" in r.options]
    if overwritten:
        c.add(
            "ID-OVERWRITE", "confirm", "attention",
            "some source rules use overwrite=\"yes\" against a stock Wazuh rule id",
            "the converted output represents your modified version only; whoever reads it later will "
            "not know a stock rule was being replaced unless you say so in the description",
            overwritten,
        )

    correlated = [_label(r) for r in rules if r.correlation]
    if correlated:
        c.add(
            "CORR-FREQ", "confirm", "attention",
            "the rule is a correlation rule (frequency / if_matched_sid / same_field) and correlation "
            "is the least portable thing in any rule format",
            "confirm the counted parent actually alerts on its own; a frequency rule pointed at a rule "
            "that never raises an alert stays silent forever and looks perfectly healthy in the "
            "manager (lint codes CR005 and CR006 test for exactly this)",
            correlated,
        )

    no_time = [_label(r) for r in rules
               if r.correlation and r.correlation.frequency and not r.correlation.timeframe]
    if no_time:
        c.add(
            "CORR-NOTIME", "manual", "blocker",
            "a frequency was set with no timeframe, which means the source rule never correlated in "
            "the first place",
            "fix the source rule before converting it; add a timeframe or drop the frequency",
            no_time,
        )


def _from_wazuh5(c: _Collector, rules) -> None:
    opaque = [_label(r) for r in rules if any("opaque" in w for w in r.warnings)]
    if opaque:
        c.add(
            "W5-EXPR-OPAQUE", "manual", "attention",
            "the source asset used a check expression string rather than a checklist, and expressions "
            "are read as a single opaque condition",
            f"Wazuh 5 ({W5_REF}) allows check to be either a list of field/condition pairs or a free "
            "expression with $field references, AND/OR/NOT and helper calls; rewrite the expression as "
            "a checklist before converting, or translate it by hand",
            opaque,
        )
    c.add(
        "W5-HELPERS", "confirm", "info",
        "Wazuh 5 checks are helper calls, and helper semantics do not map one-to-one onto Wazuh 4 "
        "elements",
        f"string_equal is byte-for-byte, contains/starts_with/ends_with are literal substrings and "
        f"regex_match is RE2; verify each converted condition against the helper description shipped "
        f"with your engine build ({W5_REF})",
    )


def _from_elastalert(c: _Collector, rules, warnings) -> None:
    if any("contains OR" in w for w in warnings):
        c.add(
            "EA-OR-DROPPED", "manual", "blocker",
            "the Lucene query contains an OR and only the AND-ed terms were extracted",
            "split the query into one rule per OR branch and convert each, or write the missing "
            "branches by hand; the converted rule currently detects less than the original",
        )
    if any("no field:value terms" in w for w in warnings):
        c.add(
            "EA-NO-TERMS", "manual", "blocker",
            "no field:value terms could be recognised in the query, so the rule has no conditions",
            "the query is probably using a syntax the parser does not cover (ranges, wildcards on "
            "field names, nested queries); write the conditions by hand",
        )
    c.add(
        "EA-SECOND-ORDER", "confirm", "attention",
        "ElastAlert rules query the Wazuh alerts index, not raw events, so a rule converted from "
        "ElastAlert was only ever seeing events that had already alerted",
        "when moving that logic into a Wazuh rule it now runs against every event instead, which "
        "changes both the volume and the field names available; re-test against raw logs",
    )


# -- writing side ----------------------------------------------------------


def _to_wazuh_xml(c: _Collector, rules, source_format, settings, anchored: Dict[str, str]) -> None:
    low, high = settings.get("local_id_range", [100000, 999999])
    if source_format != "wazuh-xml":
        c.add(
            "ID-ALLOC", "confirm", "attention",
            f"new rule ids were allocated sequentially from the local range {low}-{high}",
            "the allocator only knows about the rules in this conversion, not what is already deployed; "
            "run 'sigmaforge lint' over the target rules directory together with this file before "
            "loading it, or you will overwrite an existing rule id",
        )

    if anchored:
        kinds = sorted(set(anchored.values()))
        c.add(
            "ANCHOR-INFERRED", "applied", "attention",
            "Sigma rules carry no parent, so each rule was anchored to the stock Wazuh rule that "
            "already decodes that log source, from the logsource table",
            "the anchor decides which events the rule ever sees, so check it against your own "
            "ruleset -- especially if you have renamed or overwritten stock groups. Anchors used: "
            + ", ".join(kinds[:8]),
            sorted(anchored.keys()),
        )

    unanchored = [_label(r) for r in rules if not r.parent_sid and not r.parent_group
                  and not r.logsource.get("decoder")]
    if unanchored:
        c.add(
            "PARENT-NONE", "confirm", "attention",
            "the generated rule has no if_sid, if_group or decoded_as, so the manager evaluates it "
            "against every event from every agent",
            "anchor it to the decoder or parent group for its log source; an unanchored rule is both a "
            "performance problem on a busy manager and a false-positive source, because it will happily "
            "match the same string arriving from an unrelated log",
            unanchored[:20],
        )

    c.add(
        "MATCH-CASE-SIGMA2WZ", "applied", "attention",
        "Sigma matches case-insensitively by default and Wazuh does not, so patterns were emitted "
        "with a (?i) prefix to preserve the original meaning",
        "this is the single most common reason a hand-translated rule reads correctly and never "
        "fires; if you strip the (?i) for performance, confirm the log source really does have "
        "stable casing",
    )
    c.add(
        "MATCH-PCRE2", "applied", "info",
        "conditions were emitted as type=\"pcre2\" rather than <match> or <regex>",
        "Wazuh's <match> is OS_Match and <regex> is OS_Regex, neither of which is PCRE; pcre2 is the "
        "only type that behaves the way the source pattern expects, and it needs a manager that "
        "supports it (4.3 and later)",
    )

    cidr = [_label(r) for r in rules for m in r.conditions if m.operator == "cidr"]
    if cidr:
        c.add(
            "MATCH-CIDR", "confirm", "attention",
            "CIDR conditions were expanded into a regular expression over the address text",
            "a text regex over an IP is not a subnet test; check the generated pattern against an "
            "address just inside and just outside the range, and prefer Wazuh's native <srcip> or "
            "<dstip> element where the field allows it",
            sorted(set(cidr)),
        )

    numeric = [_label(r) for r in rules for m in r.conditions
               if m.operator in ("gt", "gte", "lt", "lte")]
    if numeric:
        c.add(
            "MATCH-NUMERIC", "manual", "attention",
            "numeric comparisons were converted to text patterns because Wazuh rules compare strings",
            "greater-than and less-than on a decoded field are not reliable this way; move the "
            "comparison into the decoder, or accept that the rule only matches the exact values in "
            "the generated pattern",
            sorted(set(numeric)),
        )

    correlated = [_label(r) for r in rules if r.correlation and r.correlation.frequency]
    if correlated:
        c.add(
            "CORR-SIGMA2WZ", "manual", "attention",
            "a Sigma aggregation became a Wazuh frequency rule, which needs a parent that alerts "
            "before it can count anything",
            "add if_matched_sid or if_matched_group pointing at a rule that raises its own alert, and "
            "set a timeframe; a frequency rule with no counted parent never fires",
            correlated,
        )

    c.add(
        "DEPLOY-XML", "confirm", "info",
        "the output is a draft for review, not a file to drop straight into production",
        "put it in /var/ossec/etc/rules/, run 'wazuh-logtest' against a real sample of the log it "
        "targets, then restart wazuh-manager and confirm the rule id appears in the alerts",
    )


def _to_sigma(c: _Collector, rules, source_format, mapper) -> None:
    if source_format == "wazuh-xml":
        c.add(
            "MATCH-CASE-WZ2SIGMA", "confirm", "attention",
            "a Wazuh pcre2 pattern without (?i) is case-sensitive and Sigma is case-insensitive by "
            "default, so for those the Sigma rule is broader than the Wazuh rule it came from",
            "usually this is what you want; where the casing was load-bearing (a specific service "
            "account name, a case-sensitive path on Linux) keep it exact with a |re modifier",
        )
        c.add(
            "ID-SIGMA-UUID", "applied", "info",
            "Sigma requires a UUID in the id field, so each rule was given a UUIDv5 derived from its "
            "Wazuh rule id",
            "the id is deterministic, so converting the same rule again produces the same UUID and a "
            "rule repository sees an update rather than a duplicate; if you later renumber the Wazuh "
            "rule, the Sigma id changes with it and you must carry the old id across by hand",
        )

    no_logsource = [_label(r) for r in rules if not r.logsource]
    if no_logsource:
        c.add(
            "LOGSOURCE-GUESS", "confirm", "blocker",
            "a Sigma rule with no logsource matches against every index the backend searches",
            "Wazuh anchors rules by decoder and parent rule, Sigma anchors them by "
            "product/category/service, and the anchor usually lives on a stock parent rule rather "
            "than on your local rule. Convert with the stock ruleset loaded alongside your local "
            "rules so the decoder can be inherited, or set logsource by hand; a Sigma rule with no "
            "logsource compiles to a backend query that searches everything",
            no_logsource[:20],
        )

    if mapper is not None:
        unmapped = sorted({
            m.field for r in rules for m in r.conditions
            if not m.field.startswith("_") and mapper.to_sigma(m.field) == m.field
            and ("." in m.field or m.field.islower())
        })
        if unmapped:
            c.add(
                "FIELD-UNMAPPED", "confirm", "attention",
                "some decoder field names had no entry in the field maps and were carried into the "
                "Sigma rule unchanged",
                "a Wazuh decoder field name in a Sigma rule only works on a Wazuh backend; add the "
                "mapping to config/fieldmaps/ and convert again if the rule is going to be shared or "
                "run anywhere else. Unmapped: " + ", ".join(unmapped[:12]),
            )

    correlated = [_label(r) for r in rules if r.correlation and r.correlation.frequency]
    if correlated:
        c.add(
            "CORR-SIGMA", "confirm", "attention",
            "Wazuh correlation was written as a Sigma aggregation (count() by field), which many "
            "Sigma backends do not support",
            "check that your target backend compiles aggregations at all; several drop them silently "
            "and emit only the base condition, which turns a threshold rule into a per-event rule",
            correlated,
        )

    c.add(
        "DEPLOY-SIGMA", "confirm", "info",
        "the convention is one rule per file, and this output is a multi-document YAML stream",
        "split it before committing to a rule repository, and run 'sigma check' (sigma-cli) over the "
        "result to catch anything the conversion left malformed",
    )


def _to_wazuh5(c: _Collector, rules, source_format, mapper, w5_fields: set) -> None:
    c.add(
        "SCHEMA-W5-BETA", "confirm", "attention",
        f"Wazuh 5 is still beta and its rule assets are modelled here on the decoder asset contract "
        f"published in {W5_REF}",
        "the engine ships a JSON schema for decoders, filters and outputs but not yet for rules, so "
        "the shape below is an informed extrapolation; export one shipped asset from the version you "
        "pin in staging, diff it against this output, and adjust config/wazuh5_schema.yml",
    )

    groups = _groups_of(rules)
    recombined = {k: v for k, v in groups.items() if len(v) > 1}
    if recombined:
        c.add(
            "LOGIC-OR5", "applied", "info",
            "Wazuh 5 check expressions support OR and NOT natively, so rules that Wazuh 4 needed "
            "several copies of were recombined into a single asset",
            "this is the one place migration makes a ruleset smaller; when you migrate, look for "
            "sibling rules in the 4.x ruleset that exist only because of the OR limitation and collapse "
            "them the same way",
            sorted(recombined.keys()),
        )

    if source_format == "wazuh-xml":
        parented = [_label(r) for r in rules if r.parent_sid]
        if parented:
            c.add(
                "PARENT-W5", "manual", "blocker",
                "if_sid has no equivalent in the Wazuh 5 engine, so rules that inherited their match "
                "from a parent rule cannot be migrated automatically",
                "the asset is emitted with a ~wazuh.rule.parent marker instead of a check; rewrite the "
                "condition against decoder output fields, or express the relationship through the "
                "asset's parents list, which chains decoders rather than rules",
                parented,
            )

        correlated = [_label(r) for r in rules if r.correlation]
        if correlated:
            c.add(
                "CORR-W5", "manual", "blocker",
                "frequency, timeframe, same_field and if_matched_sid are not rule-level features in "
                "the Wazuh 5 engine",
                "the values are preserved in the asset documentation so nothing is lost, but the asset "
                "will not correlate on its own; plan to rebuild these as stateful detections and treat "
                "them as the hard part of the migration rather than the last part",
                correlated,
            )

        c.add(
            "MATCH-REGEX-RE2", "confirm", "attention",
            "Wazuh 5's regex_match helper uses RE2, which has no backreferences and no lookaround",
            "any pattern using (?=, (?!, (?<= or \\1 will be rejected by the engine at load time; "
            "rewrite those patterns before migrating rather than discovering it during cutover",
        )

    from .wazuh5_yaml import UNREPRESENTABLE
    if UNREPRESENTABLE:
        c.add(
            "W5-CHECK-INVALID", "manual", "blocker",
            "some conditions contain a bracket or a comma, which the engine's helper-call syntax "
            "cannot carry, so those assets will be rejected at load time rather than loaded imperfectly",
            "the engine matches a helper call as name(...) with no closing bracket inside the "
            "arguments, so a regex like C:\\\\(WINDOWS|Windows)\\\\ cannot be written this way. "
            "Rewrite the pattern without groups -- a character class or two separate conditions -- or "
            "hold these rules back from the migration and port them by hand",
            sorted({n.split("/")[1] if "/" in n else n for n in UNREPRESENTABLE}),
        )

    if w5_fields:
        unknown = sorted({
            ecs for r in rules for m in r.conditions
            if not m.field.startswith("_")
            for ecs in [mapper.to_ecs(mapper.to_sigma(m.field), r.logsource)[0] if mapper else m.field]
            if ecs not in w5_fields
        })
        if unknown:
            c.add(
                "FIELD-W5-UNKNOWN", "confirm", "attention",
                f"some target field names are not in the Wazuh 5 field schema shipped with {W5_REF}",
                "custom fields are allowed by the engine, so the asset will still load, but nothing "
                "populates a field the decoder does not produce and the rule will never match. Confirm "
                "each one against your 5.x decoder output: " + ", ".join(unknown[:12]),
            )

    c.add(
        "DEPLOY-W5", "confirm", "info",
        "assets are loaded through the engine's catalog API, not by dropping a file in a rules "
        "directory",
        "validate each asset with the engine tooling in a staging manager before you rely on it, and "
        "keep the 4.x rule alive in parallel until the 5.x one has fired on the same event",
    )


def _to_elastalert(c: _Collector, rules, settings) -> None:
    index = ((settings.get("elastalert") or {}).get("index")) or "wazuh-alerts-*"
    c.add(
        "EA-INDEX", "confirm", "attention",
        f"the generated rules query the index pattern '{index}', which holds Wazuh alerts rather "
        "than raw events",
        "this makes every converted rule second-order: it only ever sees events that already matched "
        "a Wazuh rule and passed the alert threshold. If the source rule was meant to detect something "
        "Wazuh does not already alert on, it will find nothing no matter how correct the query is",
    )
    correlated = [_label(r) for r in rules if r.correlation and r.correlation.frequency]
    if correlated:
        c.add(
            "EA-FREQ", "confirm", "info",
            "correlation was written as an ElastAlert frequency rule with num_events and timeframe",
            "set realert deliberately; without it a noisy frequency rule pages on every window it "
            "matches",
            correlated,
        )
    c.add(
        "EA-FIELDS", "confirm", "attention",
        "field names in the query must match the alert document, not the decoder",
        "Wazuh writes decoder output under a data. prefix in the alerts index (data.srcip, "
        "data.win.eventdata.commandLine); check one real alert document before trusting the query",
    )


def from_migration(migration: Any, source_format: str) -> DependencyReport:
    """The Dependencies section of a Wazuh 5 conversion, one entry per reason."""
    from .migrate import REASONS
    report = DependencyReport(source_format=source_format, target_format="wazuh5")
    seen: Dict[Any, Dependency] = {}

    def add(code: str, kind: str, severity: str, note: str, detail: str, rule: str) -> None:
        item = seen.get((code, note))
        if item is None:
            item = seen[(code, note)] = Dependency(code=code, kind=kind, severity=severity, note=note, detail=detail)
            report.items.append(item)
        if rule not in item.rules:
            item.rules.append(rule)

    for row in migration.rows:
        rule = str(row["id"])
        if row["status"] == "silent":
            add("W5-SILENT", "applied", "info", "never alerts in Wazuh 4, so no rule was written; its conditions "
                "were folded into the rules that depend on it", "", rule)
            continue
        if row["status"] == "monitor":
            add("W5-MONITOR", "applied", "info", f"rule {rule} was written as an alerting monitor, because it counts. "
                + row["detail"], "", rule)
        elif row["status"] != "converted":
            _, label, what, todo = REASONS[row["reason_key"]]
            add((row["problems"][0].split(":")[0] if row["problems"] else "W5-BLOCKED"), "manual", "blocker",
                f"not written: {label[0].lower() + label[1:]}. {what}", f"{row['detail']}."
                + ("" if "then convert again" in row["detail"] else f" {todo}"), rule)
            continue
        for note in row["notes"]:
            if note["code"] == "ROUTE-CONFIRM":
                add(note["code"], "applied", "info", f"stored in the '{row['integration']}' integration; if yours has "
                    "another title, change logsource.product to match it exactly", "", rule)
            elif note["severity"] == "info":
                add(note["code"], "applied", "info", note["message"], "", rule)
            elif note["severity"] == "attention":
                add(note["code"], "confirm", "attention", note["message"], "", rule)
    return report
