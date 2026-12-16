"""Static analysis for a loaded ruleset.

The checks here come from the failure modes that actually take a SOC's
detections offline, not from a style guide. Several are worth naming:

* A correlation rule pointed at an intermediate parent sid that never itself
  produces the final alert stays silent forever. `if_matched_group` is
  usually the fix.
* A local rule that overwrites a stock sid, or attaches `decoded_as` to one,
  can silently detach an entire subtree of the stock ruleset. Rules further
  down the tree stop being evaluated with no error anywhere.
* `same_field` on a field the rule never matches on means the correlation
  key may be absent at runtime, which quietly prevents grouping.

Findings have three severities: error (this rule cannot work), warning (this
rule probably does not do what was intended), info (worth knowing).
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set

from .graph import RuleGraph, build_graph, find_cycles
from .logtest import NESTED_QUANTIFIER
from .models import Rule

STOCK_ID_MAX = 99999
DEFAULT_LOCAL_RANGE = (100000, 999999)


@dataclass
class Finding:
    code: str
    severity: str  # error | warning | info
    rule_id: Optional[str]
    message: str
    detail: str = ""
    source: str = ""
    line: Optional[int] = None
    fix: str = ""


@dataclass
class LintReport:
    findings: List[Finding] = field(default_factory=list)
    checked: int = 0
    shipped: int = 0        # Wazuh's own rules: read to resolve references, not reported on

    def add(self, **kwargs) -> None:
        self.findings.append(Finding(**kwargs))

    def to_dict(self) -> dict:
        counts = Counter(f.severity for f in self.findings)
        return {
            "findings": [asdict(f) for f in self.findings],
            "summary": {
                "checked": self.checked,
                "shipped": self.shipped,
                "errors": counts.get("error", 0),
                "warnings": counts.get("warning", 0),
                "info": counts.get("info", 0),
            },
        }


def lint(rules: List[Rule], graph: Optional[RuleGraph] = None, known_fields: Optional[Set[str]] = None,
         local_range=DEFAULT_LOCAL_RANGE, stock=None) -> LintReport:
    report = LintReport(checked=len(rules))
    graph = graph or build_graph(rules)
    by_id: Dict[str, Rule] = {r.id: r for r in rules if r.id}
    # The bundled stock index answers "does 60105 alert on its own?" without
    # the analyst having to load /var/ossec/ruleset/rules first. That question
    # is the whole of CR005, and it is the failure mode that takes a
    # correlation chain offline while the manager reports nothing wrong.
    _stock = stock
    group_members: Dict[str, List[Rule]] = defaultdict(list)
    for rule in rules:
        for group in rule.groups:
            group_members[group].append(rule)

    _check_ids(rules, report, local_range)
    _check_structure(rules, report)
    _check_references(rules, by_id, group_members, report)
    _check_correlation(rules, by_id, group_members, report, _stock)
    _check_regex(rules, report)
    _check_overlap(rules, report)
    _check_fields(rules, report, known_fields)
    _check_cycles(graph, report)
    _check_reachability(rules, by_id, graph, report)

    # With a whole manager loaded, 4,300 rules are Wazuh's. Their quirks are not the
    # reader's to fix, and 3,321 of them used to bury the dozen findings that were.
    report.shipped = sum(1 for r in rules if _is_shipped(r.id, r.source_name, stock))
    report.checked = len(rules) - report.shipped
    own = {str(r.id) for r in rules if r.id and not _is_shipped(r.id, r.source_name, stock)}
    report.findings = [f for f in report.findings if not _is_shipped(f.rule_id, f.source, stock)
                       and not (f.code == "CY001" and not own & set(f.detail.split(" -> ")))]
    return report


_SHIPPED_FILE = re.compile(r"^0\d{3}-.+\.xml$")


def _is_shipped(rule_id: Optional[str], source: Optional[str], stock=None) -> bool:
    """A rule from a file Wazuh ships (0010-rules_config.xml ... 0998-...), as it shipped it.

    Fifty shipped rules (Sysmon, Unbound, FireEye) have ids above 99999, so the id alone does not decide.
    """
    rid = str(rule_id or "")
    if not _SHIPPED_FILE.match(source or "") or not rid.isdigit():
        return False
    return int(rid) <= STOCK_ID_MAX or bool(stock and stock.has(rid))


# --------------------------------------------------------------------------


def _check_ids(rules: List[Rule], report: LintReport, local_range) -> None:
    seen: Dict[str, Rule] = {}
    for rule in rules:
        if not rule.id:
            report.add(code="ID001", severity="error", rule_id=None,
                       message="Rule has no id attribute", source=rule.source_name, line=rule.line,
                       fix="Assign an id inside your local range.")
            continue
        if rule.id in seen and "overwrite" not in rule.options:     # overwrite="yes" is how it is meant to be done
            report.add(code="ID002", severity="error", rule_id=rule.id,
                       message=f"Duplicate rule id {rule.id}",
                       detail=f"Also defined in {seen[rule.id].source_name or 'the same file'}"
                              f"{f' line {seen[rule.id].line}' if seen[rule.id].line else ''}.",
                       source=rule.source_name, line=rule.line,
                       fix="Wazuh loads the last definition and silently drops the earlier one. Renumber.")
        seen[rule.id] = rule

        try:
            numeric = int(rule.id)
        except ValueError:
            report.add(code="ID003", severity="error", rule_id=rule.id,
                       message=f"Rule id '{rule.id}' is not numeric", source=rule.source_name, line=rule.line)
            continue

        if numeric <= STOCK_ID_MAX and "overwrite" not in rule.options:
            report.add(code="ID004", severity="error", rule_id=rule.id,
                       message=f"Local rule uses stock id {rule.id} without overwrite=\"yes\"",
                       detail="Wazuh will refuse to load the ruleset or will shadow the stock rule.",
                       source=rule.source_name, line=rule.line,
                       fix=f"Move it into {local_range[0]}-{local_range[1]}, or set overwrite=\"yes\" deliberately.")
        elif numeric <= STOCK_ID_MAX:
            report.add(code="ID005", severity="warning", rule_id=rule.id,
                       message=f"Overwrites stock rule {rule.id}",
                       detail="Every stock rule that chains off this id inherits the change. If this override "
                              "adds decoded_as, category or if_sid, the whole subtree below it can stop being "
                              "evaluated with no error logged anywhere.",
                       source=rule.source_name, line=rule.line,
                       fix="Confirm the override is intentional and permanent. Temporary test overrides left in "
                           "local_rules.xml activate on the next manager restart.")
        elif not (local_range[0] <= numeric <= local_range[1]):
            report.add(code="ID006", severity="info", rule_id=rule.id,
                       message=f"Rule id {rule.id} is outside the configured local range "
                               f"{local_range[0]}-{local_range[1]}",
                       source=rule.source_name, line=rule.line)


def _check_structure(rules: List[Rule], report: LintReport) -> None:
    for rule in rules:
        if not 0 <= rule.level <= 16:
            report.add(code="ST001", severity="error", rule_id=rule.id,
                       message=f"Level {rule.level} is outside 0-16", source=rule.source_name, line=rule.line)
        if not (rule.description or rule.title):
            report.add(code="ST002", severity="warning", rule_id=rule.id,
                       message="No description", source=rule.source_name, line=rule.line,
                       fix="Analysts see the description in the alert. Write it for whoever gets paged at 3am.")
        elif re.fullmatch(r"(test|todo|tbd|xxx|temp|temporary)\W*.{0,20}", (rule.description or "").strip(), re.I):
            report.add(code="ST003", severity="warning", rule_id=rule.id,
                       message=f"Placeholder description: '{rule.description}'",
                       source=rule.source_name, line=rule.line,
                       fix="Placeholder text usually means a test rule that was never cleaned up.")

        has_condition = bool(rule.conditions)
        has_correlation = bool(rule.correlation and (rule.correlation.frequency or rule.correlation.if_matched_sid
                                                     or rule.correlation.if_matched_group))
        if not has_condition and not has_correlation:
            if rule.parent_sid or rule.parent_group:
                report.add(code="ST004", severity="warning", rule_id=rule.id,
                           message="Rule has a parent but no match conditions",
                           detail="It fires on every event its parent matches.",
                           source=rule.source_name, line=rule.line,
                           fix="Intentional pass-through rules are fine; add a comment saying so.")
            elif (rule.logsource.get("decoder") or rule.logsource.get("category")) and not (
                    rule.raw or {}).get("logsource_inferred"):
                pass        # <decoded_as> or <category> alone is the normal base rule of a source
            else:
                report.add(code="ST005", severity="error", rule_id=rule.id,
                           message="Rule has neither conditions nor a parent",
                           detail="It matches every event that reaches the ruleset.",
                           source=rule.source_name, line=rule.line)
        if rule.level == 0 and rule.correlation and rule.correlation.frequency:
            report.add(code="ST006", severity="warning", rule_id=rule.id,
                       message="Frequency rule at level 0 never alerts",
                       source=rule.source_name, line=rule.line)
        if rule.parent_sid and rule.parent_group:
            report.add(code="ST007", severity="warning", rule_id=rule.id,
                       message="Both if_sid and if_group are set",
                       detail="Wazuh honours if_sid and ignores if_group.",
                       source=rule.source_name, line=rule.line)


def _check_references(rules, by_id, group_members, report) -> None:
    for rule in rules:
        for sid in _split(rule.parent_sid):
            if sid not in by_id:
                severity = "info" if sid.isdigit() and int(sid) <= STOCK_ID_MAX else "error"
                report.add(code="RF001", severity=severity, rule_id=rule.id,
                           message=f"if_sid references rule {sid}, which is not in the loaded set",
                           detail="Expected if it is a stock rule. If it was a local rule that has been "
                                  "renumbered or deleted, this rule is now orphaned and never evaluated.",
                           source=rule.source_name, line=rule.line,
                           fix="Load the stock ruleset alongside your local rules to resolve this properly.")
        for group in _split(rule.parent_group, r"[,|]"):
            if group not in group_members and not _is_stock_group(group):
                report.add(code="RF002", severity="warning", rule_id=rule.id,
                           message=f"if_group references group '{group}' with no members in the loaded set",
                           source=rule.source_name, line=rule.line)


def _check_correlation(rules, by_id, group_members, report, _stock=None) -> None:
    for rule in rules:
        corr = rule.correlation
        if not corr:
            continue
        if corr.frequency and not corr.timeframe:
            report.add(code="CR001", severity="error", rule_id=rule.id,
                       message="frequency set without timeframe",
                       detail="Wazuh needs a window to count within; the rule will not correlate.",
                       source=rule.source_name, line=rule.line)
        if corr.timeframe and not corr.frequency:
            report.add(code="CR002", severity="warning", rule_id=rule.id,
                       message="timeframe set without frequency", source=rule.source_name, line=rule.line)
        if corr.frequency and not (corr.if_matched_sid or corr.if_matched_group):
            report.add(code="CR003", severity="warning", rule_id=rule.id,
                       message="frequency rule has no if_matched_sid or if_matched_group",
                       detail="Without one, it counts its own matches, which is rarely what a correlation "
                              "rule is meant to do.",
                       source=rule.source_name, line=rule.line)

        for sid in _split(corr.if_matched_sid):
            target = by_id.get(sid)
            if target is None and _stock is not None:
                target = _stock.get(sid)
                if target is not None and (target.level == 0 or not target.conditions):
                    report.add(code="CR007", severity="error", rule_id=rule.id,
                               message=f"if_matched_sid points at stock rule {sid}, which is a level "
                                       f"{target.level} grouping rule and never alerts",
                               detail=f"{_stock.describe(sid)[:70]}. Correlation counts alerts, not "
                                      "matches, so this chain stays silent no matter how many events "
                                      "arrive.",
                               source=rule.source_name, line=rule.line,
                               fix="Point at a stock rule that raises its own alert, or use "
                                   "if_matched_group over the group it belongs to.")
                    continue
            if target is None:
                report.add(code="CR004", severity="warning", rule_id=rule.id,
                           message=f"if_matched_sid points at rule {sid}, not in the loaded set",
                           source=rule.source_name, line=rule.line)
                continue
            if target.level == 0 or "noalert" in target.options:
                report.add(code="CR005", severity="error", rule_id=rule.id,
                           message=f"if_matched_sid points at rule {sid}, which never alerts "
                                   f"(level {target.level}{', noalert' if 'noalert' in target.options else ''})",
                           detail="Correlation counts alerts, not matches. Pointing at a silent intermediate "
                                  "rule produces a chain that stays quiet forever.",
                           source=rule.source_name, line=rule.line,
                           fix="Point at the rule that actually raises the alert, or switch to if_matched_group "
                               "so any member of the group counts.")
            elif _has_children(sid, rules):
                report.add(code="CR006", severity="info", rule_id=rule.id,
                           message=f"if_matched_sid points at rule {sid}, which has child rules",
                           detail="If a child rule is the one that fires in production, the parent's own "
                                  "alerts may be rarer than expected and the correlation will undercount.",
                           source=rule.source_name, line=rule.line,
                           fix="if_matched_group over the shared group is usually more robust here.")

        if corr.if_matched_group and corr.if_matched_group.strip() in rule.groups:
            report.add(code="CR008", severity="warning", rule_id=rule.id,
                       message=f"Rule belongs to the group it counts ('{corr.if_matched_group.strip()}')",
                       detail="Its own alerts feed back into its own threshold, so one burst can retrigger it "
                              "repeatedly.",
                       source=rule.source_name, line=rule.line,
                       fix="Move this rule into a separate group, or count a narrower group that excludes it.")

        matched_fields = {c.field for c in rule.conditions}
        for same in corr.same_fields:
            if same in ("srcip", "dstip", "user", "srcuser", "dstuser", "id", "agent.name", "location"):
                continue
            if same not in matched_fields:
                report.add(code="CR007", severity="info", rule_id=rule.id,
                           message=f"same_field '{same}' is not matched on by this rule",
                           detail="If the decoder does not populate it for the events being counted, every "
                                  "event lands in its own correlation bucket and the threshold is never met.",
                           source=rule.source_name, line=rule.line,
                           fix="Confirm with wazuh-logtest that the field is present in the decoded output.")


def _check_regex(rules: List[Rule], report: LintReport) -> None:
    for rule in rules:
        for match in rule.conditions:
            # OS_Regex is its own dialect (a leading `+` is a plain character) and ignores case,
            # so neither of the first two checks applies to it.
            if match.operator != "re" or match.flavor in ("osregex", "osmatch"):
                continue
            for value in match.values:
                try:
                    re.compile(value)
                except re.error as exc:
                    report.add(code="RX001", severity="error", rule_id=rule.id,
                               message=f"Invalid regex on field '{match.field}': {exc}",
                               detail=value, source=rule.source_name, line=rule.line)
                    continue
                if value.startswith("(?i)"):
                    continue
                if re.search(r"[A-Z]", value) and re.search(r"[a-z]", value):
                    report.add(code="RX002", severity="info", rule_id=rule.id,
                               message=f"Mixed-case pattern on '{match.field}' with no (?i) flag",
                               detail=f"{value}\nA pcre2 pattern is case-sensitive. A single case mismatch "
                                      "against what the decoder produced is the most common reason a rule that "
                                      "reads correctly never fires.",
                               source=rule.source_name, line=rule.line,
                               fix="Add (?i) unless the case is genuinely significant.")
                if value in (".", ".*", "^.*$", "+"):
                    report.add(code="RX003", severity="warning", rule_id=rule.id,
                               message=f"Pattern '{value}' on '{match.field}' matches anything",
                               source=rule.source_name, line=rule.line)
                if NESTED_QUANTIFIER.search(value):
                    report.add(code="RX004", severity="warning", rule_id=rule.id,
                               message=f"Nested quantifier on '{match.field}' risks catastrophic backtracking",
                               detail=value, source=rule.source_name, line=rule.line,
                               fix="Anchor the pattern or replace the inner group with a character class.")


def _check_overlap(rules: List[Rule], report: LintReport) -> None:
    """Two rules with the same parent and identical conditions: one is dead."""
    signatures: Dict[tuple, Rule] = {}
    for rule in rules:
        if not rule.conditions:
            continue
        signature = (
            rule.parent_sid or "",
            rule.parent_group or "",
            tuple(sorted((c.field, c.operator, tuple(c.values), c.negate) for c in rule.conditions)),
        )
        if signature in signatures:
            first = signatures[signature]
            winner, loser = (first, rule) if (first.level >= rule.level) else (rule, first)
            report.add(code="OV001", severity="warning", rule_id=rule.id,
                       message=f"Identical conditions to rule {first.id}",
                       detail=f"Both hang off the same parent and match the same fields. Wazuh stops at the "
                              f"first match in the tree, so rule {loser.id} is likely never reached.",
                       source=rule.source_name, line=rule.line,
                       fix=f"Merge them, or differentiate rule {loser.id} with an extra condition.")
        else:
            signatures[signature] = rule


def _check_fields(rules: List[Rule], report: LintReport, known_fields: Optional[Set[str]]) -> None:
    if not known_fields:
        return
    for rule in rules:
        for match in rule.conditions:
            if match.field.startswith("_") or match.field in known_fields:
                continue
            if "." not in match.field and match.field.islower():
                continue  # plain native element like srcip
            report.add(code="FD001", severity="info", rule_id=rule.id,
                       message=f"Field '{match.field}' is not in the known decoder field inventory",
                       detail="Either the field map needs updating or the decoder does not produce this field.",
                       source=rule.source_name, line=rule.line,
                       fix="Run a sample log through Logtest and check the decoded field list.")


def _check_cycles(graph: RuleGraph, report: LintReport) -> None:
    for cycle in find_cycles(graph):
        report.add(code="CY001", severity="error", rule_id=cycle[0],
                   message="Circular rule dependency",
                   detail=" -> ".join(cycle),
                   fix="Break the loop; Wazuh will not evaluate any rule in it.")


def _check_reachability(rules, by_id, graph: RuleGraph, report: LintReport) -> None:
    """A rule whose entire parent chain is missing will never be evaluated."""
    for rule in rules:
        if not rule.id or not rule.parent_sid:
            continue
        sids = _split(rule.parent_sid)
        resolvable = [s for s in sids if s in by_id or (s.isdigit() and int(s) <= STOCK_ID_MAX)]
        if not resolvable:
            report.add(code="RE001", severity="error", rule_id=rule.id,
                       message=f"Parent chain is unresolvable (if_sid={rule.parent_sid})",
                       detail="No parent exists in the loaded set and none of the ids fall in the stock range. "
                              "This rule is orphaned and will never be evaluated.",
                       source=rule.source_name, line=rule.line)


def _split(value: Optional[str], pattern: str = r"[,\s]+") -> List[str]:
    if not value:
        return []
    return [part for part in re.split(pattern, value.strip()) if part]


def _has_children(sid: str, rules: List[Rule]) -> bool:
    return any(sid in _split(r.parent_sid) for r in rules)


_STOCK_GROUPS = {
    "syslog", "sshd", "windows", "sysmon", "web", "apache", "nginx", "ossec", "syscheck",
    "authentication_failed", "authentication_success", "authentication_failures", "attack",
    "invalid_login", "pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc", "firewall", "ids",
    "rootcheck", "sca", "virus", "policy_violation", "recon", "service_availability", "json",
}


def _is_stock_group(group: str) -> bool:
    return group in _STOCK_GROUPS or group.startswith(("pci_dss_", "gdpr_", "hipaa_", "nist_", "tsc_"))
