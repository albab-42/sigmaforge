import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sigmaforge.condition import ConditionError, Or, expand_quantifiers, parse_condition, to_dnf
from sigmaforge.service import Converter, Workspace, detect_format, load_settings

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(BASE, "tests", "samples")


@pytest.fixture(scope="module")
def converter():
    return Converter(load_settings(os.path.join(BASE, "config/settings.yml")), base_dir=BASE)


def read(name):
    with open(os.path.join(SAMPLES, name), "r", encoding="utf-8") as handle:
        return handle.read()


# ---------------------------------------------------------------- condition


def test_simple_and():
    parsed = parse_condition("selection and not filter")
    assert len(to_dnf(parsed.tree)) == 1


def test_or_expands_to_two_terms():
    parsed = parse_condition("a or b")
    assert len(to_dnf(parsed.tree)) == 2


def test_distribution_over_parentheses():
    parsed = parse_condition("base and (x or y or z)")
    terms = to_dnf(parsed.tree)
    assert len(terms) == 3
    assert all(len(term) == 2 for term in terms)


def test_de_morgan_on_negated_or():
    parsed = parse_condition("sel and not (a or b)")
    terms = to_dnf(parsed.tree)
    assert len(terms) == 1
    assert len(terms[0]) == 3  # sel, not a, not b


def test_quantifier_one_of_glob():
    tree = expand_quantifiers(parse_condition("1 of selection_*").tree, ["selection_a", "selection_b", "other"])
    assert isinstance(tree, Or)
    assert len(to_dnf(tree)) == 2


def test_quantifier_all_of_them():
    tree = expand_quantifiers(parse_condition("all of them").tree, ["a", "b", "c"])
    assert len(to_dnf(tree)) == 1
    assert len(to_dnf(tree)[0]) == 3


def test_aggregation_is_split_off():
    parsed = parse_condition("selection | count() by user > 10")
    assert parsed.aggregation.startswith("count()")


def test_unbalanced_parenthesis_raises():
    with pytest.raises(ConditionError):
        parse_condition("a and (b or c")


def test_unknown_identifier_is_reported(converter):
    text = "title: t\nlogsource:\n  product: linux\ndetection:\n  a:\n    f: v\n  condition: a and ghost\n"
    _rules, _warnings, errors = converter.read(text, "sigma")
    assert any("ghost" in e for e in errors)


# --------------------------------------------------------------- detection


def test_format_detection():
    assert detect_format(read("wazuh_local_rules.xml"), "local_rules.xml") == "wazuh-xml"
    assert detect_format(read("sigma_sshd_bruteforce.yml")) == "sigma"
    assert detect_format(read("elastalert_dns_beacon.yml")) == "elastalert2"


# -------------------------------------------------------------- conversion


def test_sigma_to_wazuh_xml(converter):
    result = converter.convert(read("sigma_sshd_bruteforce.yml"), "sigma", "wazuh-xml")
    assert result.ok, result.errors
    assert "<rule id=" in result.output
    assert "if_sid>5700" in result.output  # anchored from the sshd field map
    assert "T1110.001" in result.output


def test_or_condition_produces_multiple_rules(converter):
    result = converter.convert(read("sigma_sysmon_lolbin.yml"), "sigma", "wazuh-xml")
    assert result.ok, result.errors
    # lolbins and (suspicious_path or parent_office) -> two Wazuh rules
    assert result.output.count("<rule id=") == 2
    assert result.stats["rules_out"] == 2


def test_field_mapping_applied(converter):
    result = converter.convert(read("sigma_sysmon_lolbin.yml"), "sigma", "wazuh-xml")
    assert "win.eventdata.image" in result.output
    assert "win.eventdata.parentImage" in result.output


def test_case_insensitive_by_default(converter):
    result = converter.convert(read("sigma_sysmon_lolbin.yml"), "sigma", "wazuh-xml")
    assert "(?i)" in result.output


def test_allocated_ids_respect_configured_range(converter):
    result = converter.convert(read("sigma_sshd_bruteforce.yml"), "sigma", "wazuh-xml", start_id=130900)
    assert 'id="130900"' in result.output


def test_wazuh_xml_to_sigma(converter):
    result = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "sigma")
    assert result.ok, result.errors
    assert "detection:" in result.output
    assert "logsource:" in result.output


def test_wazuh_xml_to_wazuh5(converter):
    result = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "wazuh5-yaml")
    assert result.ok, result.errors
    assert "parents:" in result.output
    # metadata rejects unknown keys in the beta5 contract, so provenance is prose.
    assert "Migrated from Wazuh 4 rule id" in result.output


def test_wazuh5_assets_match_the_beta5_contract(converter):
    """The four keys the engine schema marks required, and the shapes it fixes."""
    import yaml

    result = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "wazuh5-yaml")
    assets = [d for d in yaml.safe_load_all(result.output) if isinstance(d, dict)]
    assert assets
    allowed_metadata = {"title", "description", "author", "compatibility", "date",
                        "documentation", "modified", "references", "supports"}
    for asset in assets:
        for required in ("id", "enabled", "metadata", "name"):
            assert required in asset, f"{asset.get('name')} is missing {required}"
        assert len(asset["name"].split("/")) == 3, asset["name"]
        assert set(asset["metadata"]) <= allowed_metadata, set(asset["metadata"]) - allowed_metadata
        for key in ("title", "author", "description"):
            assert asset["metadata"].get(key)
        # check is a checklist of single-key objects, or an expression string
        check = asset["check"]
        assert isinstance(check, (list, str))
        if isinstance(check, list):
            assert all(isinstance(e, dict) and len(e) == 1 for e in check)
        # normalize[].map is a LIST of single-key objects, not a mapping
        for block in asset.get("normalize", []):
            assert isinstance(block["map"], list)
            assert all(isinstance(e, dict) and len(e) == 1 for e in block["map"])


def test_wazuh5_fields_come_from_the_shipped_schema(converter):
    """Every normalize target must exist in the beta5 field schema."""
    import yaml

    known = converter.wazuh5_fields
    assert len(known) > 2000, "config/wazuh5_fields.txt did not load"
    result = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "wazuh5-yaml")
    for asset in yaml.safe_load_all(result.output):
        if not isinstance(asset, dict):
            continue
        for block in asset.get("normalize", []):
            for entry in block["map"]:
                for key in entry:
                    assert key in known, f"{key} is not a Wazuh 5 field"


def test_sigma_to_elastalert(converter):
    result = converter.convert(read("sigma_sshd_bruteforce.yml"), "sigma", "elastalert2")
    assert result.ok, result.errors
    assert "query_string" in result.output
    assert "wazuh-alerts" in result.output


def test_elastalert_to_wazuh_xml(converter):
    result = converter.convert(read("elastalert_dns_beacon.yml"), "elastalert2", "wazuh-xml")
    assert result.ok, result.errors
    assert "frequency=" in result.output
    assert "timeframe=" in result.output


def test_aggregation_becomes_frequency(converter):
    text = read("sigma_sshd_bruteforce.yml").replace(
        "condition: failed and not jump_hosts",
        "condition: failed and not jump_hosts | count() by user > 10",
    ).replace("  condition: failed", "  timeframe: 6m\n  condition: failed")
    result = converter.convert(text, "sigma", "wazuh-xml")
    assert 'frequency="10"' in result.output
    assert 'timeframe="360"' in result.output


def test_cidr_on_octet_boundary(converter):
    text = (
        "title: cidr\nlogsource:\n  product: linux\n  service: sshd\n"
        "detection:\n  sel:\n    src_ip|cidr: 10.0.0.0/8\n  condition: sel\nlevel: low\n"
    )
    result = converter.convert(text, "sigma", "wazuh-xml")
    assert "10" in result.output and result.ok


def test_negation_emits_negate_attribute(converter):
    result = converter.convert(read("sigma_sshd_bruteforce.yml"), "sigma", "wazuh-xml")
    assert 'negate="yes"' in result.output


# -------------------------------------------------------------------- lint


@pytest.fixture(scope="module")
def workspace(converter):
    ws = Workspace(converter)
    ws.load_paths([os.path.join(SAMPLES, "wazuh_local_rules.xml")])
    return ws


def test_ruleset_loads(workspace):
    assert len(workspace.rules) == 10


def test_lint_catches_silent_correlation(workspace):
    codes = {(f.code, f.rule_id) for f in workspace.lint().findings}
    # 130502 counts 130510, which is level 0 and never alerts.
    assert ("CR005", "130502") in codes


def test_lint_catches_missing_timeframe(workspace):
    codes = {(f.code, f.rule_id) for f in workspace.lint().findings}
    assert ("CR001", "130530") in codes


def test_lint_catches_orphan(workspace):
    codes = {(f.code, f.rule_id) for f in workspace.lint().findings}
    assert ("RE001", "130540") in codes


def test_lint_catches_duplicate_conditions(workspace):
    codes = {(f.code, f.rule_id) for f in workspace.lint().findings}
    assert ("OV001", "130521") in codes


def test_lint_catches_case_sensitivity(workspace):
    findings = [f for f in workspace.lint().findings if f.code == "RX002"]
    assert any(f.rule_id == "130520" for f in findings)


# ------------------------------------------------------------------- graph


def test_graph_edges(workspace):
    graph = workspace.graph()
    parent_edges = {(e.source, e.target) for e in graph.edges if e.kind == "parent"}
    assert ("130500", "130501") in parent_edges
    trigger_edges = {(e.source, e.target) for e in graph.edges if e.kind == "trigger"}
    assert ("130510", "130502") in trigger_edges


def test_graph_classifies_domains(workspace):
    graph = workspace.graph()
    assert "Authentication & Access" in graph.domains


def test_blast_radius(workspace):
    assert "130501" in workspace.blast_radius("130500")


def test_external_references_are_nodes(workspace):
    graph = workspace.graph()
    external = {n.id for n in graph.nodes if n.external}
    assert "60122" in external  # stock rule referenced but not loaded


# ----------------------------------------------------------------- logtest


def test_offline_logtest_ranks_candidates(converter):
    from sigmaforge.logtest import run_offline

    ws = Workspace(converter)
    ws.load_text(read("sigma_sshd_bruteforce.yml"), "sshd.yml", "sigma")
    result = run_offline("Jan 1 00:00:00 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2", ws.rules)
    assert result.approximate
    assert result.candidates


# ------------------------------------------------------------ inheritance


PARENT_CHAIN_XML = """<group name="local,windows,">
  <rule id="130800" level="0">
    <if_sid>60009</if_sid>
    <field name="win.system.eventID">^4688$</field>
    <description>Base: process creation</description>
  </rule>
  <rule id="130801" level="10">
    <if_sid>130800</if_sid>
    <field name="win.eventdata.image">rundll32.exe$</field>
    <description>rundll32 spawned</description>
  </rule>
</group>"""


def test_parent_conditions_are_folded_into_flat_formats(converter):
    """A Wazuh child rule matches its parent's fields too; Sigma has no
    inheritance, so converting without folding widens the rule silently."""
    result = converter.convert(PARENT_CHAIN_XML, "wazuh-xml", "sigma", "local_rules.xml")
    documents = result.output.split("\n---\n")
    child = [d for d in documents if "rundll32" in d][0]
    assert "EventID" in child, "parent condition was not folded in"
    assert "Image" in child


def test_folding_is_reported_and_unresolved_parents_are_flagged(converter):
    result = converter.convert(PARENT_CHAIN_XML, "wazuh-xml", "sigma", "local_rules.xml")
    codes = {i.code for i in result.dependencies.items}
    assert "PARENT-FOLD" in codes           # 130800 folded into 130801
    assert "PARENT-UNRESOLVED" in codes     # stock rule 60009 was not loaded


def test_folding_can_be_turned_off(converter):
    result = converter.convert(PARENT_CHAIN_XML, "wazuh-xml", "sigma", "local_rules.xml",
                               fold_parents=False)
    child = [d for d in result.output.split("\n---\n") if "rundll32" in d][0]
    assert "EventID" not in child


def test_converted_sigma_ids_are_uuids_and_stable(converter):
    import uuid

    first = converter.convert(PARENT_CHAIN_XML, "wazuh-xml", "sigma", "local_rules.xml").output
    second = converter.convert(PARENT_CHAIN_XML, "wazuh-xml", "sigma", "local_rules.xml").output
    ids = [line.split("id:", 1)[1].strip() for line in first.splitlines() if line.startswith("id:")]
    assert len(ids) == 2 and len(set(ids)) == 2
    for value in ids:
        uuid.UUID(value)  # raises if not a UUID
    assert first == second, "ids must be deterministic across runs"


# ----------------------------------------------------------- dependencies


def test_or_condition_raises_the_or_dependency(converter):
    result = converter.convert(read("sigma_sysmon_lolbin.yml"), "sigma", "wazuh-xml")
    item = {i.code: i for i in result.dependencies.items}["LOGIC-OR"]
    assert "OR" in item.note
    assert "one rule per" in item.detail or "deploy all" in item.detail


def test_dependencies_are_direction_aware(converter):
    to_sigma = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "sigma")
    to_xml = converter.convert(read("sigma_sshd_bruteforce.yml"), "sigma", "wazuh-xml")
    assert "MATCH-CASE-WZ2SIGMA" in {i.code for i in to_sigma.dependencies.items}
    assert "MATCH-CASE-SIGMA2WZ" in {i.code for i in to_xml.dependencies.items}
    # and never both at once
    assert "MATCH-CASE-SIGMA2WZ" not in {i.code for i in to_sigma.dependencies.items}


def test_correlation_rules_are_not_reported_as_empty(converter):
    """A frequency rule legitimately has no conditions of its own."""
    result = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "sigma")
    empty = [i for i in result.dependencies.items if i.code == "LOGIC-EMPTY"]
    if empty:
        assert "130500" not in empty[0].rules  # counts 60122, matches nothing itself


def test_wazuh5_conversion_flags_the_beta_schema(converter):
    result = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "wazuh5-yaml")
    codes = {i.code for i in result.dependencies.items}
    assert "SCHEMA-W5-BETA" in codes
    assert "PARENT-W5" in codes       # if_sid has no 5.x equivalent
    assert "CORR-W5" in codes         # correlation left the rule asset


def test_dependency_report_renders_both_ways(converter):
    report = converter.convert(read("wazuh_local_rules.xml"), "wazuh-xml", "sigma").dependencies
    text = report.render_text()
    assert "Dependencies (wazuh-xml -> sigma)" in text
    markdown = report.render_markdown()
    assert markdown.startswith("# Dependencies")
    assert "**PARENT-UNRESOLVED**" in markdown
    payload = report.to_dict()
    assert set(payload["counts"]) == {"blocker", "attention", "info"}


def test_every_dependency_is_well_formed(converter):
    """No note ships without a code, a kind, a severity and a check line."""
    from sigmaforge.dependencies import KINDS, SEVERITIES

    seen = set()
    pairs = [("wazuh-xml", "sigma"), ("wazuh-xml", "wazuh5-yaml"), ("sigma", "wazuh-xml"),
             ("sigma", "elastalert2"), ("wazuh-xml", "elastalert2")]
    for source, target in pairs:
        sample = "wazuh_local_rules.xml" if source == "wazuh-xml" else "sigma_sysmon_lolbin.yml"
        for item in converter.convert(read(sample), source, target).dependencies.items:
            assert item.kind in KINDS
            assert item.severity in SEVERITIES
            assert item.note and item.note[0].islower() or item.note[0].isupper()
            assert item.detail, f"{item.code} has no check line"
            seen.add(item.code)
    assert len(seen) > 15, seen


def test_every_code_is_documented():
    """DEPENDENCIES.md and the analyser must not drift apart."""
    import re

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    source = open(os.path.join(root, "sigmaforge", "dependencies.py"), encoding="utf-8").read()
    doc = open(os.path.join(root, "DEPENDENCIES.md"), encoding="utf-8").read()

    in_code = set(re.findall(r'"([A-Z][A-Z0-9]+-[A-Z0-9-]+)"', source))
    in_doc = set(re.findall(r"\*\*`([A-Z][A-Z0-9]+-[A-Z0-9-]+)`\*\*", doc))
    assert in_code, "no codes found in dependencies.py"
    assert not (in_code - in_doc), f"undocumented codes: {sorted(in_code - in_doc)}"
    assert not (in_doc - in_code), f"documented but never emitted: {sorted(in_doc - in_code)}"


# ------------------------------------------------- resolution against scope

STOCK_XML = """<group name="syslog,sshd,">
  <rule id="5700" level="0">
    <decoded_as>sshd</decoded_as>
    <description>SSHD messages grouped.</description>
  </rule>
  <rule id="5710" level="5">
    <if_sid>5700</if_sid>
    <match>illegal user|invalid user</match>
    <description>Attempt to login using a non-existent user</description>
  </rule>
</group>"""

LOCAL_XML = """<group name="local,sshd,">
  <rule id="130601" level="10">
    <if_sid>5710</if_sid>
    <field name="srcip">^203\\.0\\.113\\.</field>
    <description>Invalid user attempt from the DMZ range</description>
  </rule>
</group>"""


def _stock(converter):
    rules, _w, _e = converter.read(STOCK_XML, "wazuh-xml", "stock_rules.xml")
    return rules


def test_parent_resolves_from_loaded_scope(converter):
    """The graph the Explore view builds is the index Convert looks parents up in."""
    without = converter.convert(LOCAL_XML, "wazuh-xml", "sigma", "local.xml")
    with_scope = converter.convert(LOCAL_XML, "wazuh-xml", "sigma", "local.xml",
                                   scope=_stock(converter))

    assert "illegal user" not in without.output
    assert "illegal user" in with_scope.output, "parent condition was not resolved from scope"
    # the logsource anchor lives on the topmost stock parent
    assert "decoder: sshd" in with_scope.output
    assert "decoder: sshd" not in without.output


def test_scope_resolution_is_reported(converter):
    result = converter.convert(LOCAL_XML, "wazuh-xml", "sigma", "local.xml",
                               scope=_stock(converter))
    codes = {i.code for i in result.dependencies.items}
    assert "PARENT-CONTEXT" in codes
    assert "PARENT-UNRESOLVED" not in codes
    item = {i.code: i for i in result.dependencies.items}["PARENT-CONTEXT"]
    assert "5710" in item.detail and "5700" in item.detail


def test_input_rule_wins_over_the_same_id_in_scope(converter):
    """An edited local copy must not be shadowed by the deployed one."""
    edited = STOCK_XML.replace("<match>illegal user|invalid user</match>",
                               "<match>EDITED MARKER</match>")
    result = converter.convert(edited, "wazuh-xml", "sigma", "local.xml",
                               scope=_stock(converter))
    assert "EDITED MARKER" in result.output
    assert "illegal user" not in result.output


def test_ambiguous_parents_are_refused_not_guessed(converter):
    xml = """<group name="local,">
      <rule id="130610" level="9">
        <if_sid>5700,5710</if_sid>
        <field name="srcip">^10\\.</field>
        <description>ambiguous parent</description>
      </rule>
    </group>"""
    result = converter.convert(xml, "wazuh-xml", "sigma", "local.xml", scope=_stock(converter))
    codes = {i.code for i in result.dependencies.items}
    assert "PARENT-AMBIGUOUS" in codes
    # nothing from either candidate parent was folded in
    assert "illegal user" not in result.output


def test_children_in_scope_are_reported(converter):
    """Converting a base rule alone gives the match, not the detection."""
    result = converter.convert(STOCK_XML, "wazuh-xml", "sigma", "stock.xml",
                               scope=converter.read(LOCAL_XML, "wazuh-xml", "local.xml")[0])
    item = {i.code: i for i in result.dependencies.items}.get("CHILD-DETECTIONS")
    assert item is not None
    assert "5710" in item.rules          # 130601 depends on it
    assert "130601" in item.detail


def test_os_match_pipe_is_alternation_not_a_literal(converter):
    """`<match>a|b</match>` means either string in OS_Match."""
    result = converter.convert(STOCK_XML, "wazuh-xml", "sigma", "stock.xml")
    assert "- illegal user" in result.output
    assert "- invalid user" in result.output
    assert "illegal user|invalid user" not in result.output
    assert "MATCH-ALTERNATION" in {i.code for i in result.dependencies.items}


def test_escaped_pipe_stays_literal(converter):
    from sigmaforge.wazuh_xml import _split_alternatives

    assert _split_alternatives("illegal user|invalid user") == ["illegal user", "invalid user"]
    assert _split_alternatives("a\\|b") == ["a\\|b"]
    assert _split_alternatives("solo") == ["solo"]


def test_whole_line_matches_become_sigma_keywords(converter):
    """A <match> has no field to bind to; Sigma calls that a keywords block."""
    result = converter.convert(STOCK_XML, "wazuh-xml", "sigma", "stock.xml")
    assert "keywords:" in result.output
    assert "_keyword" not in result.output, "internal field name leaked into the output"
