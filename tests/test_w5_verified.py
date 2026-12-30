"""Regression tests for defects found by verification against Wazuh 5.0.0 GA.

Every expectation here was observed on the 5.0.0 VM (engine /logtest replay,
content snapshot rc2-t1-ruleset-5, indexer plugins 5.0.0.1) -- see
verification/FINDINGS.md for the finding id in each docstring. All events and
rules below are synthetic.
"""
import json
import os, re

import pytest

from sigmaforge import w5, inherit
from sigmaforge.service import Converter

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = w5.W5Target(BASE)
# The probes below are plain syslog rules. 5.0.0 final has no integration for those (F-089), so the
# tests route them the way an operator would in config/w5_routing.yml.
T.routes["decoder:syslog"] = "system-auth"


def compile_xml(xml: str):
    conv = Converter()
    rules, _, _ = conv.read(xml, "wazuh-xml", "test.xml")
    folded = inherit.fold_parents(rules).rules
    res = w5.compile_all([("wazuh-xml", r, str(r.id)) for r in folded], T)
    return {r.label: r for r in res}


def group(body: str) -> str:
    return f'<group name="test,">{body}</group>'


def det(res):
    return {k: v for k, v in res.doc["detection"].items()}


def lucene_matches(rx: str, value: str) -> bool:
    start, end = rx.startswith("^"), rx.endswith("$") and not rx.endswith("\\$")
    body = rx[1 if start else 0: len(rx) - (1 if end else 0)]
    pat = body if (start and end) else ("" if start else ".*") + "(" + body + ")" + ("" if end else ".*")
    return re.fullmatch(pat, value, re.S) is not None


WIN_PARENTS = """
<rule id="90000" level="0">
  <decoded_as>windows_eventchannel</decoded_as>
  <field name="win.system.providerName">\\.+</field>
  <description>windows group</description>
</rule>
<rule id="90001" level="0">
  <if_sid>90000</if_sid>
  <field name="win.system.channel">^Security$</field>
  <description>security group</description>
</rule>
"""


def test_F001_channel_becomes_event_dataset_not_provider():
    """F-001: 5.0.0 writes the channel to event.dataset; event.provider is absent."""
    res = compile_xml(group(WIN_PARENTS + """
<rule id="90010" level="5">
  <if_sid>90001</if_sid>
  <field name="win.system.eventID">^4625$</field>
  <description>logon failure</description>
</rule>"""))["90010"]
    assert res.accepted, res.problems
    sel = det(res)["selection"]
    assert sel["event.dataset"] == "security"
    assert not any(k.startswith("event.provider") for k in sel)
    assert any(n.code == "CHANNEL-TO-DATASET" for n in res.notes)


def test_F001_application_channel_is_mapped():
    res = compile_xml(group("""
<rule id="90020" level="5">
  <decoded_as>windows_eventchannel</decoded_as>
  <field name="win.system.channel">^Application$</field>
  <field name="win.system.eventID">^1000$</field>
  <description>app crash</description>
</rule>"""))["90020"]
    assert res.accepted, res.problems
    assert det(res)["selection"]["event.dataset"] == "application"


def test_F002_provider_any_is_dropped_and_provider_value_blocks():
    """F-002: `providerName \\.+` (OS_Regex: any) needs no 5.x condition; a provider value has no 5.x home."""
    acc = compile_xml(group(WIN_PARENTS + """
<rule id="90011" level="5"><if_sid>90001</if_sid>
  <field name="win.system.eventID">^4624$</field><description>x</description></rule>"""))["90011"]
    assert acc.accepted and any(n.code == "PROVIDER-ANY" for n in acc.notes)
    blk = compile_xml(group("""
<rule id="90030" level="5"><decoded_as>windows_eventchannel</decoded_as>
  <field name="win.system.providerName">^VSS$</field><description>x</description></rule>"""))["90030"]
    assert not blk.accepted and blk.problems[0].startswith("FIELD-NOT-EMITTED")


def test_F003_osregex_flavor_survives_parent_folding():
    """F-003: an inherited OS_Regex `\\.` means any character, not a literal dot."""
    res = compile_xml(group("""
<rule id="90040" level="0"><decoded_as>web-accesslog</decoded_as>
  <field name="url">\\.+</field><description>p</description></rule>
<rule id="90041" level="5"><if_sid>90040</if_sid>
  <srcip>10.1.2.3</srcip><description>c</description></rule>"""))["90041"]
    assert res.accepted, res.problems
    rx = det(res)["selection"]["url.original|re"]
    assert lucene_matches(rx, "abc"), rx            # any character
    assert rx != "\\.+"


def test_F003_stock_index_conditions_carry_flavor():
    stock = Converter().stock
    r = stock.get("60000")
    if r is None:
        return
    assert all(c.flavor for c in r.conditions)


def test_F004_doubled_backslashes_are_halved_for_win_fields():
    """F-004: 4.x stores C:\\\\Windows (two chars per separator); 5.x stores one."""
    res = compile_xml(group("""
<rule id="90050" level="5"><decoded_as>windows_eventchannel</decoded_as>
  <field name="win.eventdata.image" type="pcre2">(?i)\\\\\\\\system32\\\\\\\\cmd\\.exe$</field>
  <description>x</description></rule>"""))["90050"]
    assert res.accepted, res.problems
    rx = det(res)["selection"]["process.executable|re"]
    assert lucene_matches(rx, "C:\\Windows\\System32\\cmd.exe"), rx
    assert not lucene_matches(rx, "C:\\\\Windows\\\\System32\\\\cmd.exe".replace("\\\\System32\\\\cmd", "\\\\System32\\\\cmdx"))
    assert any(n.code == "WIN-BACKSLASH" for n in res.notes)


def test_F005_audit_failure_becomes_event_outcome():
    """F-005: AUDIT_FAILURE -> event.outcome failure; log.level is 'information' on 5.0.0."""
    res = compile_xml(group(WIN_PARENTS + """
<rule id="90060" level="5"><if_sid>90001</if_sid>
  <field name="win.system.severityValue">^AUDIT_FAILURE$|^failure$</field>
  <description>x</description></rule>"""))["90060"]
    assert res.accepted, res.problems
    sel = det(res)["selection"]
    assert sel["event.outcome"] == "failure"
    assert not any(k.startswith("log.level") for k in sel)


def test_F005_error_severity_becomes_lowercase_log_level():
    res = compile_xml(group("""
<rule id="90061" level="5"><decoded_as>windows_eventchannel</decoded_as>
  <field name="win.system.channel">^System$</field>
  <field name="win.system.severityValue">^ERROR$</field><description>x</description></rule>"""))["90061"]
    assert res.accepted, res.problems
    assert det(res)["selection"]["log.level"] == "error"


def test_F006_linux_auth_routes_to_system_auth_and_paloalto_blocks():
    """F-006: 5.0.0 decodes sshd/pam/sudo under `system-auth`; no `paloalto` integration exists."""
    ssh = compile_xml(group("""
<rule id="90070" level="5"><decoded_as>sshd</decoded_as>
  <match>Failed password</match><description>x</description></rule>"""))["90070"]
    assert ssh.accepted, ssh.problems
    assert ssh.doc["logsource"]["product"] == "system-auth"
    pan = compile_xml(group("""
<rule id="90071" level="5"><decoded_as>paloalto</decoded_as>
  <field name="action">deny</field><description>x</description></rule>"""))["90071"]
    assert not pan.accepted and pan.problems[0].startswith("ROUTE-NO-INTEGRATION")


def test_F007_image_load_maps_to_file_not_dll():
    """F-007: decoder/windows-sysmon/0 writes ImageLoaded to file.path; there is no dll.* on 5.0.0."""
    res = compile_xml(group("""
<rule id="90080" level="5"><decoded_as>windows_eventchannel</decoded_as>
  <field name="win.eventdata.imageLoaded" type="pcre2">(?i)\\\\\\\\evil\\.dll$</field>
  <description>x</description></rule>"""))["90080"]
    assert res.accepted, res.problems
    assert "file.path|re" in det(res)["selection"]


def test_F007_query_results_is_not_emitted():
    res = compile_xml(group("""
<rule id="90081" level="5"><decoded_as>windows_eventchannel</decoded_as>
  <field name="win.eventdata.queryResults">1.2.3.4</field><description>x</description></rule>"""))["90081"]
    assert not res.accepted and res.problems[0].startswith("FIELD-NOT-EMITTED")


def test_F008_case_insensitive_wazuh4_lookup():
    """F-008: rules write RuleName, the map (and decoder) say ruleName."""
    res = compile_xml(group("""
<rule id="90090" level="5"><decoded_as>windows_eventchannel</decoded_as>
  <field name="win.eventdata.RuleName">technique_id=T1003</field><description>x</description></rule>"""))["90090"]
    assert res.accepted, res.problems
    assert "rule.name|re" in det(res)["selection"]
    assert any(n.code == "FIELD-CASE" for n in res.notes)


def test_F008_auditd_fields_map():
    res = compile_xml(group("""
<rule id="90091" level="5"><decoded_as>auditd</decoded_as>
  <field name="audit.key">^susp_exec$</field><description>x</description></rule>"""))["90091"]
    assert res.accepted, res.problems
    assert res.doc["logsource"]["product"] == "auditd"
    assert "rule.name|re" in det(res)["selection"]


def test_F011_native_elements_are_osmatch_patterns():
    """F-011: <status>^ERROR</status> is an OS_Match prefix, not equality with '^ERROR'."""
    res = compile_xml(group("""
<rule id="90100" level="5"><decoded_as>web-accesslog</decoded_as>
  <url>login.php</url><description>x</description></rule>"""))["90100"]
    assert res.accepted, res.problems
    rx = det(res)["selection"]["url.original|re"]
    assert lucene_matches(rx, "/app/LOGIN.php?x=1"), rx
    assert not lucene_matches(rx, "/app/index.php")


def test_F011_native_alternatives_split():
    res = compile_xml(group("""
<rule id="90101" level="5"><decoded_as>sshd</decoded_as>
  <program_name>vmware-hostd|vmware-authd</program_name><description>x</description></rule>"""))["90101"]
    assert res.accepted, res.problems
    rx = det(res)["selection"]["process.name|re"]
    vals = rx if isinstance(rx, list) else [rx]
    assert len(vals) == 2, vals                      # two alternatives, not one literal with a pipe
    assert any(lucene_matches(v, "vmware-authd") for v in vals)
    assert any(lucene_matches(v, "vmware-hostd") for v in vals)
    assert not any("|" in v for v in vals)


def test_F012_rule_mitre_reference_blocks():
    """Decision 2026-12-11: rules matching another rule's MITRE tag are blocked."""
    res = compile_xml(group("""
<rule id="90110" level="10"><if_group>syscheck</if_group>
  <field name="rule.mitre.id">T1078</field><description>x</description></rule>"""))["90110"]
    assert not res.accepted and res.problems[0].startswith("META-RULE-REFERENCE")


def test_wcs_is_the_5_0_0_schema():
    """The live mapping of wazuh-events-v5*: message is match_only_text since 5.0.0 final, event.original is not indexed."""
    assert T.wcs_type("message") == ("match_only_text", True)
    assert T.wcs_type("process.command_line")[0] == "keyword"
    assert T.wcs_type("event.original") == ("keyword", False)
    assert "process.tty" not in T.wcs          # object node, not a leaf, on 5.0.0


def test_F013_match_binds_to_message_not_every_field():
    """F-013: 4.x <match> tests the post-header log text; 5.0.0 stores it in `message`."""
    res = compile_xml(group("""
<rule id="90120" level="5"><decoded_as>sshd</decoded_as>
  <match>Failed password</match><description>x</description></rule>"""))["90120"]
    assert res.accepted, res.problems
    sel = det(res)["selection"]
    assert "message|re" in sel and not any(k.startswith("|") for k in sel)
    assert lucene_matches(sel["message|re"], "Failed password for root from 1.2.3.4 port 22 ssh2")


def test_F014_negated_regex_is_a_filter_not_a_requirement():
    """F-014: <regex negate="yes"> used to compile as a positive keyword (inverted rule)."""
    res = compile_xml(group("""
<rule id="90130" level="5"><decoded_as>sshd</decoded_as>
  <match>Accepted</match>
  <regex type="pcre2" negate="yes">trusted\\.example</regex><description>x</description></rule>"""))["90130"]
    assert res.accepted, res.problems
    d = det(res)
    assert "not filter_1" in d["condition"]
    assert "message|re" in d["filter_1"]


def test_F015_syscheck_decoder_becomes_fim_action():
    """F-015: <decoded_as>syscheck_deleted</decoded_as> selects deletions; 5.0.0 FIM writes event.action."""
    res = compile_xml(group("""
<rule id="90140" level="7"><category>ossec</category><decoded_as>syscheck_deleted</decoded_as>
  <group>syscheck,</group><description>File deleted.</description></rule>"""))["90140"]
    assert res.accepted, res.problems
    assert res.doc["logsource"]["product"] == "wazuh-fim"
    sel = det(res)["selection"]
    assert sel["event.action"] == "deleted" and sel["event.category"] == "file"


def _compile_mode(xml, mode, target=None):
    conv = Converter()
    rules, _, _ = conv.read(xml, "wazuh-xml", "test.xml")
    folded = inherit.fold_parents(rules).rules
    res = w5.compile_all([("wazuh-xml", r, str(r.id)) for r in folded], target or T, unbound_match=mode)
    return {r.label: r for r in res}


WIN_KEYWORD = group("""
<rule id="90150" level="5"><decoded_as>windows_eventchannel</decoded_as>
  <match>mimikatz</match><description>x</description></rule>""")


def _keys(res):
    return [k for v in det(res).values() if isinstance(v, dict) for k in v]


def test_F027_fieldless_rule_bound_to_message_by_default():
    """F-027 / Round 2 §1.1: a field-less condition widens the whole detector to whole-event
    reads (RuleFieldScope.java; VM: +~5 s/event per rule). Default: bind it to `message`,
    and say the measured coverage in the note and in metadata.documentation."""
    r = _compile_mode(WIN_KEYWORD, "message")["90150"]
    assert r.accepted, r.problems
    assert all(not k.startswith("|") for k in _keys(r)), _keys(r)
    assert any(k.startswith("message|") for k in _keys(r))
    note = [n for n in r.notes if n.code == "UNBOUND-BOUND-TO-MESSAGE"]
    assert note and "55%" in note[0].message
    assert "55%" in r.doc["metadata"]["documentation"]


def test_F027_block_mode_refuses_fieldless_rule():
    r = _compile_mode(WIN_KEYWORD, "block")["90150"]
    assert not r.accepted and any(p.startswith("FIELDLESS-RULE") for p in r.problems)


def test_F027_quarantine_mode_isolates_fieldless_rule():
    r = _compile_mode(WIN_KEYWORD, "quarantine")["90150"]
    assert r.accepted, r.problems
    assert any(k.startswith("|") for k in _keys(r))
    assert r.doc["logsource"]["product"] == T.routes.get("quarantine", "sigmaforge-unbound")
    assert r.doc["logsource"]["product"] != "windows"


def test_F027_hand_bound_override_sets_field_and_integration():
    """Round 2 §1.1 step 3: a per-rule override binds the keyword and the integration
    (synthetic rule; the real overrides live in config/w5_rule_overrides.yml)."""
    t = w5.W5Target(BASE)
    t.overrides = {"90151": {"keyword_field": "message", "integration5": "lab-network",
                             "reason": "synthetic uplink status line"}}
    xml = group(r"""<rule id="90151" level="12"><regex>uplink\pis\poffline</regex>
      <description>Uplink offline</description></rule>""")
    r = _compile_mode(xml, "block", target=t)["90151"]     # block mode: the override must avoid it
    assert r.accepted, r.problems
    assert r.doc["logsource"]["product"] == "lab-network"
    assert any(k.startswith("message|re") for k in _keys(r))
    assert any(n.code == "HAND-BOUND" for n in r.notes)


def test_F027_pta_overrides_file_is_well_formed():
    for rid, ov in T.overrides.items():
        assert ov.get("reason"), rid
        assert ov.get("keyword_field") in (None, "message") or ov["keyword_field"] in T.wcs, rid


def test_F016_web_status_prefix_becomes_range():
    """F-016: web-accesslog `id` is the HTTP status (replay: http.response.status_code, a long)."""
    res = compile_xml(group("""
<rule id="90160" level="5"><decoded_as>web-accesslog</decoded_as>
  <id>^4</id><description>Web server 400 error code.</description></rule>"""))["90160"]
    assert res.accepted, res.problems
    assert res.doc["logsource"]["product"] == "apache-http"
    sel = det(res)["selection"]
    assert sel["http.response.status_code|gte"] == 400 and sel["http.response.status_code|lte"] == 499


def test_F017_conditionless_parent_still_anchors_child():
    """F-017: a parent with only <category>/<decoded_as> lost its anchor during folding,
    so the child routed to the generic fallback (wrong integration, wrong fields)."""
    res = compile_xml(group("""
<rule id="90170" level="0"><category>web-log</category><description>grouped</description></rule>
<rule id="90171" level="5"><if_sid>90170</if_sid><id>^5</id><description>5xx</description></rule>"""))["90171"]
    assert res.accepted, res.problems
    assert res.doc["logsource"]["product"] == "apache-http"
    assert det(res)["selection"]["http.response.status_code|gte"] == 500


def test_F015b_registry_value_and_key_variants():
    """Registry value events carry registry.value; key events do not (decoder/wazuh-fim/0).
    Key rules use `registry.value|exists: false`, verified on 5.0.0 by L1 probe P1."""
    rules = compile_xml(group("""
<rule id="90180" level="5"><category>ossec</category><decoded_as>syscheck_registry_value_added</decoded_as>
  <group>syscheck,</group><description>value added</description></rule>
<rule id="90181" level="5"><category>ossec</category><decoded_as>syscheck_registry_key_added</decoded_as>
  <group>syscheck,</group><description>key added</description></rule>"""))
    v = rules["90180"]
    assert v.accepted, v.problems
    assert det(v)["selection"] == {"event.action": "created", "event.category": "registry", "registry.value": "*"}
    k = rules["90181"]
    # Released by the L1 probe P1 (exists: false fired on the key event only).
    assert k.accepted, k.problems
    assert det(k)["selection"] == {"event.action": "created", "event.category": "registry",
                                   "registry.value|exists": False}


def test_F018_integration_field_is_routing():
    """F-018: <field name="integration">aws</field> selects the aws integration's events;
    in 5.0.0 that is the rule's integration, not a field (`integration` is not in WCS)."""
    rules = compile_xml(group("""
<rule id="90190" level="3"><decoded_as>json</decoded_as>
  <field name="integration">aws</field><description>AWS grouped</description></rule>
<rule id="90191" level="5"><if_sid>90190</if_sid><field name="event.action">ConsoleLogin</field>
  <description>AWS console login</description></rule>
<rule id="90192" level="5"><decoded_as>json</decoded_as>
  <field name="integration">virustotal</field><description>VT</description></rule>"""))
    r = rules["90191"]
    assert r.accepted, r.problems
    assert r.doc["logsource"] == {"product": "aws"}
    assert "integration" not in json.dumps(det(r))
    assert rules["90192"].problems[0].startswith("ROUTE-NO-INTEGRATION")


def test_F019_derived_fields_route_to_their_integration():
    """F-019: github.action -> event.code (5.0.0 decoder/github-audit), and a rule using a
    family's fields without an explicit integration test still routes to that integration."""
    rules = compile_xml(group("""
<rule id="90200" level="5"><decoded_as>json</decoded_as>
  <field name="github.action">^repo.destroy$</field><description>repo destroyed</description></rule>"""))
    r = rules["90200"]
    assert r.accepted, r.problems
    assert r.doc["logsource"]["product"] == "github"
    assert any(k.startswith("event.code") for k in det(r)["selection"])
    assert any(n.code == "FIELD-DERIVED" and n.severity == "attention" for n in r.notes)


def test_F020_lookup_table_value_translation():
    r"""F-020: o365 writes event.code = table[RecordType]; a 4.x RecordType test is evaluated
    over that table. `\d+` (any type) is dropped; `^15$` becomes the name for 15."""
    rules = compile_xml(group(r"""
<rule id="90210" level="3"><decoded_as>json</decoded_as><field name="integration">office365</field>
  <field name="office365.RecordType" type="osregex">\d+</field><description>o365</description></rule>
<rule id="90211" level="5"><if_sid>90210</if_sid>
  <field name="office365.RecordType" type="osregex">^1$</field><description>Exchange admin</description></rule>"""))
    r = rules["90211"]
    assert r.accepted, r.problems
    assert r.doc["logsource"]["product"] == "o365"
    assert det(r)["selection"] == {"event.code": "ExchangeAdmin"}
    assert any(n.code == "VALUE-ANY" for n in r.notes)


def test_F022_negated_field_requires_the_field():
    """F-022: Wazuh 4 fails a rule whose negated <field> is absent (rules.c:2722); Wazuh 5.0.0
    `not X` is true on an absent field (L1 probe P3). The guard restores 4.x meaning."""
    r = compile_xml(group("""
<rule id="90220" level="5"><decoded_as>sshd</decoded_as><match>Accepted</match>
  <srcip negate="yes">10.0.0.0/8</srcip><description>login from outside</description></rule>"""))["90220"]
    assert r.accepted, r.problems
    d = det(r)
    assert d["selection"]["source.ip|exists"] is True
    assert "not filter_1" in d["condition"]
    assert any(n.code == "NEGATION-GUARD" for n in r.notes)


def test_F022_negated_match_needs_no_guard():
    r = compile_xml(group(r"""
<rule id="90221" level="5"><decoded_as>sshd</decoded_as><match>Accepted</match>
  <regex type="pcre2" negate="yes">from 10\.</regex><description>x</description></rule>"""))["90221"]
    assert r.accepted, r.problems
    assert not any(k.endswith("|exists") for k in det(r)["selection"])


def _java_safe(rx):
    """No '{' unless it opens {n}, {n,} or {n,m}: what java.util.regex enforces."""
    i, in_class = 0, False
    while i < len(rx):
        if rx[i] == "\\":
            i += 2
            continue
        if rx[i] == "[" and not in_class:
            in_class = True
            i += 2 if rx[i + 1:i + 2] == "]" else 1   # a ']' first in a class is literal
            continue
        if rx[i] == "]" and in_class:
            in_class = False
        elif rx[i] == "{" and not in_class and not re.match(r"\{\d+(,\d*)?\}", rx[i:]):
            return False
        i += 1
    return True


def test_F023_literal_braces_are_escaped():
    """F-023: `%{S-1-1-0}` (rule 18218) compiled to an unescaped '{'; the CM rejected it
    with 'Illegal repetition' (VM acceptance batch 5, 40 rules)."""
    pats, _ = w5.translate_regex(r" ID:\s+%{S-1-1-0}", "osregex", fold=True)
    assert all(_java_safe(p) for p in pats), pats
    assert re.fullmatch(".*" + pats[0] + ".*", " ID:  %{S-1-1-0}")
    pats, _ = w5.translate_regex(r"\(\)\s*{\s*:;\s*}\s*;", "pcre2", fold=False)
    assert all(_java_safe(p) for p in pats), pats
    pats, _ = w5.translate_regex(r"a{2,3}b", "pcre2", fold=False)
    assert pats[0] == "a{2,3}b"
    pats, _ = w5.translate_regex(r"a{2}", "osregex", fold=False)
    assert _java_safe(pats[0]) and re.fullmatch(pats[0], "a{2}")


def _as_backend(rx):
    """What 5.0.0 runs: every backslash doubled (L1 probes R1-R7), unpinned ends padded."""
    return re.compile(".*" + rx.replace("\\", "\\\\") + ".*")


def test_F024_escapes_survive_backslash_doubling():
    r"""F-024: the backend doubles backslashes in |re values, so `a\.b` stopped matching
    `a.b` (probe R1) and 489 accepted rules silently mismatched. Literals are now
    one-character classes, which doubling leaves intact (probes R3, R7, S1-S13, T1-T4)."""
    B = "\\"
    cases = [  # (regex as the translator writes it, should match, should not match)
        ("a" + B + ".b", "a.b", "axb"),
        ("a" + B + B + "b", "a" + B + "b", "a" + B + B + "b"),
        (B + B + "spoolsv" + B + ".exe$", "C:" + B + "spoolsv.exe", "C:" + B + "spoolsvXexe"),
        ("x" + B + "(y" + B + ")", "x(y)", "xy"),
        ('say ' + B + '"hi' + B + '"', 'say "hi"', "say hi"),
        ("[a" + B + "-z]", "-", "b"),
        ("[" + B + "]x]", "]", "y"),
        ("[" + B + "]" + B + "-]", "-", "q"),
        ("[" + B + "]" + B + "-]", "]", "q"),
        ("v" + B + "{1" + B + "}", "v{1}", "v1"),
    ]
    for rx, yes, no in cases:
        safe, _ = w5.backend_safe(rx)
        assert _as_backend(safe).fullmatch(yes), (rx, safe, yes)
        assert not _as_backend(safe).fullmatch(no), (rx, safe, no)


def test_F024_literal_lbracket_is_widened_and_flagged():
    """VM batch 107: a raw `[\\[]` (one backslash) matches '[' and '\\' only; it replaced
    the old widening to '.', which matched any character (conformance C0249 etc.)."""
    B = "\\"
    safe, approx = w5.backend_safe("a" + B + "[b")
    assert safe == "a[" + B + "[]b" and approx
    rx = _as_backend(safe)
    assert rx.fullmatch("a[b") and not rx.fullmatch("axb")


def test_conformance_caret_does_not_admit_backslash():
    """Conformance C0267-C0270: `[\\\\^]` also fired on 'a\\b'. VM batch 107: `[]^]` matches
    '^' and ']' only; ']' is much rarer than '\\' in real logs."""
    B = "\\"
    safe, approx = w5.backend_safe("a" + B + "^b")
    assert safe == "a[]^]b" and approx
    rx = re.compile(".*" + safe + ".*")
    assert rx.fullmatch("a^b") and not rx.fullmatch("a" + B + "b")


def test_F024_compiled_rules_carry_no_bare_escapes():
    r = compile_xml(group(r"""
<rule id="90240" level="5"><decoded_as>json</decoded_as>
  <field name="github.action">^repo.destroy$</field><description>x</description></rule>"""))["90240"]
    assert r.accepted, r.problems
    for v in det(r)["selection"].values():
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, str):
                assert not re.search(r"\[^\]", x.replace("[\\]", "")), x
                assert _as_backend(x).fullmatch("repo.destroy") and not _as_backend(x).fullmatch("repoXdestroy")


def test_F025_wazuh4_question_marks_are_literal():
    """F-025: 4.x <match>?????</match> is literal text; as a Sigma contains it became
    five wildcards and rule 40104 fired on nearly every event on the VM."""
    r = compile_xml(group(r"""
<rule id="90250" level="5"><decoded_as>syslog</decoded_as><match>?????</match><description>x</description></rule>"""))["90250"]
    assert r.accepted, r.problems
    vals = [v for k, v in det(r)["selection"].items() if k.startswith("message")]
    assert vals and all("|re" in k for k in det(r)["selection"] if k.startswith("message")), det(r)
    rx = vals[0] if isinstance(vals[0], str) else vals[0][0]
    assert _as_backend(rx).fullmatch("x ????? y")
    assert not _as_backend(rx).fullmatch("abcdefgh")


def test_F026_class_ranges_fold_as_ranges():
    """F-026: `(?i)[c-z]:` folded to `[c-zCZ]`, so `D:` (upper case) failed (92200, 92206 filters)."""
    pats, _ = w5.translate_regex("(?i)[c-z]:", "pcre2", fold=True)
    rx = pats[0]
    for drive in "cCdDzZ":
        assert re.search(rx, drive + ":"), (rx, drive)
    assert not re.search(rx, "A:") and not re.search(rx, "b:")
    assert w5._fold_class_extra("a-fx") == "A-FX"
    assert w5._fold_class_extra(r"\w") == ""


def test_F028_catch_all_wrapper_groups_do_not_route_children():
    """F-028: a local_rules file wrapped in <group name="windows,syscheck,...">: a child of an
    ossec or syscheck parent routes like its parent, not by the file's catch-all wrapper."""
    xml = ('<group name="ossec,"><rule id="90280" level="3"><decoded_as>ossec</decoded_as>'
           '<match>Agent disconnected</match><description>p</description></rule></group>'
           '<group name="syscheck,"><rule id="90282" level="7"><category>ossec</category>'
           '<decoded_as>syscheck_integrity_changed</decoded_as><description>p</description></rule></group>'
           '<group name="windows,syscheck,sshd,">'
           '<rule id="90281" level="12"><if_sid>90280</if_sid><field name="agent.id">^001$</field>'
           '<description>c</description></rule>'
           '<rule id="90283" level="7"><if_sid>90282</if_sid><field name="file">/root</field>'
           '<description>c</description></rule></group>')
    res = compile_xml(xml)
    # Without a route for decoder `ossec` the honest outcome is ROUTE-UNRESOLVED (§1.2);
    # what must never happen is the wrapper's `windows` guess.
    r = res["90281"]
    if r.accepted:
        assert r.doc["logsource"]["product"] != "windows"
    else:
        assert any(p.startswith("ROUTE-UNRESOLVED") for p in r.problems), r.problems
    if res["90283"].accepted:
        assert res["90283"].doc["logsource"]["product"] == "wazuh-fim"


def test_class_with_bracket_is_narrowed_not_widened():
    r"""Round 2 precision-first: OS_Regex \p (punctuation, holds '[') must not become '.'."""
    safe, approx = w5.backend_safe(r"a[(),\[\]]b")
    assert safe != "a.b"
    assert _as_backend(safe).fullmatch("a(b") and _as_backend(safe).fullmatch("a]b")
    assert not _as_backend(safe).fullmatch("axb")
    assert approx



def test_R2_unrouted_source_is_a_blocker_not_a_guess():
    """Round 2 §1.2: no default fallback; an unrouted source blocks with ROUTE-UNRESOLVED."""
    r = compile_xml(group("""<rule id="90290" level="5"><decoded_as>netscaler</decoded_as>
      <match>login failed</match><description>x</description></rule>"""))["90290"]
    assert not r.accepted and any(p.startswith("ROUTE-UNRESOLVED") for p in r.problems), r.problems


def test_R2_operator_fallback_is_a_decision_and_says_so():
    t = w5.W5Target(BASE)
    t.routes["fallback"] = "lab-generic"
    conv = Converter()
    rules, _, _ = conv.read(group("""<rule id="90291" level="5"><decoded_as>netscaler</decoded_as>
      <match>login failed</match><description>x</description></rule>"""), "wazuh-xml", "t.xml")
    r = w5.compile_all([("wazuh-xml", x, str(x.id)) for x in inherit.fold_parents(rules).rules], t)[0]
    assert r.accepted and r.doc["logsource"]["product"] == "lab-generic"
    assert any(n.code == "ROUTE-FALLBACK" for n in r.notes)



def _ea(text):
    conv = Converter()
    rules, _, _ = conv.read(text, "elastalert2", "t.yml")
    return w5.compile_all([("elastalert2", r, "t") for r in rules], T)[0]


EA_HEAD = "name: t\ntype: any\nindex: wazuh-*\nfilter:\n- query:\n    query_string:\n      query: "


def test_D_rules_01_ea_or_query_is_not_flattened():
    """An OR query used to be AND-ed term by term and reported ACCEPTED."""
    r = _ea(EA_HEAD + '"data.win.eventdata.image:*cmd.exe OR data.win.eventdata.image:*pwsh.exe"\n')
    assert r.accepted, r.problems
    assert r.doc["detection"]["selection"] == {"process.executable|endswith": ["cmd.exe", "pwsh.exe"]}


def test_D_rules_01_ea_grouped_not_keeps_its_meaning():
    r = _ea(EA_HEAD + '"data.win.eventdata.image:*cmd.exe AND NOT (data.win.eventdata.user:a AND data.win.eventdata.company:b)"\n')
    assert r.accepted, r.problems
    assert r.doc["detection"]["condition"] == "selection and (not match_1 or not match_2)"


def test_D_rules_01_ea_lucene_escapes_are_unescaped_not_stripped():
    from sigmaforge import elastalert as ea
    m, _ = ea.parse_lucene(r"data.win.eventdata.image:C\:\\Windows\\bash.exe")
    assert m[0].values == ["C:\\Windows\\bash.exe"]
    m, _ = ea.parse_lucene(r"a:/.*\.exe/")             # a Lucene regex covers the whole value
    assert m[0].operator == "endswith" and m[0].values == [".exe"]
    m, _ = ea.parse_lucene(r"a:/b[0-9]+\.exe/")
    assert m[0].operator == "re" and m[0].values == [r"^b[0-9]+\.exe$"]


def test_D_rules_04_ea_cardinality_is_an_aggregation_block():
    text = ("name: t\ntype: cardinality\nindex: wazuh-*\ncardinality_field: user\nmax_cardinality: 5\n"
            "filter:\n- query:\n    query_string:\n      query: \"data.win.system.eventID:4625\"\n")
    r = _ea(text)
    assert not r.accepted and any(p.startswith("CORRELATION") for p in r.problems), r.problems


def test_D_rules_05_sigma_keyword_list_is_field_scoped():
    """A keyword list that could not become a regex (values with '/') used to ship field-less."""
    doc = {"title": "t", "id": "5f1e8b33-1111-4a1a-9a1a-111111111112", "status": "test", "level": "high",
           "logsource": {"product": "linux"},
           "detection": {"keywords": ["rm /var/log/syslog", "rm -rf /var/log/syslog"], "condition": "keywords"}}
    r = w5.compile_all([("sigma", doc, "t")], T)[0]
    assert r.accepted, r.problems
    for name, sel in r.doc["detection"].items():
        if name == "condition":
            continue
        assert isinstance(sel, dict) and all(not k.startswith("|") for k in sel), sel



def _one(xml_body, rid):
    r = compile_xml(group(xml_body))[rid]
    assert r.accepted, r.problems
    sel = det(r)["selection"]
    return r, sel


def _rx_of(sel, prefix):
    for k, v in sel.items():
        if k.startswith(prefix) and k.endswith("|re"):
            return v if isinstance(v, str) else v[0]
    raise AssertionError(sel)


def test_conformance_02_osregex_brackets_are_literal():
    """D-conformance-02: OS_Regex has no character class; `a[b` used to become a class."""
    _, sel = _one('<rule id="90301" level="5"><decoded_as>syslog</decoded_as>'
                  '<regex>a[b</regex><description>x</description></rule>', "90301")
    rx = _as_backend(_rx_of(sel, "message"))
    assert rx.fullmatch("xa[bx")
    assert not rx.fullmatch("ab")


def test_conformance_03_osregex_question_mark_is_literal():
    """D-conformance-03: `?` is not a quantifier in OS_Regex (VM cell C0484 over-fired on 'ab')."""
    _, sel = _one('<rule id="90302" level="5"><decoded_as>syslog</decoded_as>'
                  '<regex>a?b</regex><description>x</description></rule>', "90302")
    rx = _as_backend(_rx_of(sel, "message"))
    assert rx.fullmatch("a?b")
    assert not rx.fullmatch("ab") and not rx.fullmatch("axb")


def test_conformance_04_field_type_osmatch_is_osmatch():
    """D-conformance-04: <field type="osmatch">a*b</field> is the literal text a*b, not a regex."""
    r, sel = _one('<rule id="90303" level="5"><decoded_as>syslog</decoded_as>'
                  '<field name="file" type="osmatch">a*b</field><description>x</description></rule>', "90303")
    k = next(iter(sel))
    v = sel[k] if isinstance(sel[k], str) else sel[k][0]
    if k.endswith("|re"):
        rx = _as_backend(v)
        assert rx.fullmatch("xa*bx") and not rx.fullmatch("ab") and not rx.fullmatch("aab")
    else:
        assert "*" in v.replace("\\*", "*") and not k.endswith("|re"), sel


def test_conformance_05_osmatch_slash_keeps_anchors():
    """D-conformance-05: <url>^/var/x$</url> was compiled as a contains (VM cells C0557-C0559)."""
    r, sel = _one('<rule id="90304" level="5"><decoded_as>web-accesslog</decoded_as>'
                  '<url>^/var/x$</url><description>x</description></rule>', "90304")
    keys = list(sel)
    assert keys and not any("|contains" in k for k in keys), sel


def test_conformance_01_tab_escape_in_class_is_a_tab():
    """D-conformance-01: [\t] used to become [t] (VM cell C0609 missed 'a<TAB>b')."""
    _, sel = _one('<rule id="90305" level="5"><decoded_as>syslog</decoded_as>'
                  '<field name="file" type="pcre2">a[\\t]b</field><description>x</description></rule>', "90305")
    rx = _rx_of(sel, "")
    assert "\t" in rx and "[t]" not in rx and "[tT]" not in rx, rx


def test_conformance_07_folded_trailing_dash_class_compiles():
    """D-conformance-07: folding [a-] gave the invalid range [a-A] and a false block."""
    doc = {"title": "t", "id": "5f1e8b33-1111-4a1a-9a1a-111111111113", "status": "test", "level": "high",
           "logsource": {"product": "windows", "category": "process_creation"},
           "detection": {"selection": {"CommandLine|re": "x[a-]y"}, "condition": "selection"}}
    r = w5.compile_all([("sigma", doc, "t")], T)[0]
    assert r.accepted, r.problems


def test_conformance_08_slash_only_class_widens_not_blocks():
    """D-conformance-08: [/] became [] and was blocked as REGEX-INVALID."""
    doc = {"title": "t", "id": "5f1e8b33-1111-4a1a-9a1a-111111111114", "status": "test", "level": "high",
           "logsource": {"product": "windows", "category": "process_creation"},
           "detection": {"selection": {"CommandLine|re": "a[/]b"}, "condition": "selection"}}
    r = w5.compile_all([("sigma", doc, "t")], T)[0]
    assert r.accepted, r.problems


def test_slash_carried_as_slash_safe_class():
    r"""VM batch 107: `[\/]` (one backslash) matches '/' (and '\'); a bare '/' never matches
    (conformance C0140). Long or |all values with '/' used to be blocked (CASE-ALL-SLASH,
    LITERAL-WILDCARD-SLASH) or approximated with lower/UPPER variants."""
    doc = {"title": "t", "id": "5f1e8b33-1111-4a1a-9a1a-11111111111a", "status": "test", "level": "high",
           "logsource": {"product": "linux", "category": "process_creation"},
           "detection": {"selection": {"CommandLine|contains|all": ["/etc/shadow", "/tmp/exfiltrate"]},
                         "condition": "selection"}}
    r = w5.compile_all([("sigma", doc, "t")], T)[0]
    assert r.accepted, r.problems
    vals = r.doc["detection"]["selection"]["process.command_line|re|all"]
    for v in vals:
        assert "/" not in v.replace(w5.SLASH_SAFE, ""), v
    rx = _as_backend(vals[0])
    assert rx.fullmatch("cat /ETC/Shadow") and not rx.fullmatch("cat etcshadow")
    assert any(n.code == "REGEX-APPROX" for n in r.notes)


def test_level0_child_is_folded_as_exception():
    r"""Precision batch 300: 61618 (svchost.exe) fired at 125x its 4.x rate because its
    level-0 child 61619 (parent \services.exe), which silences it in 4.x, was skipped."""
    res = compile_xml(group(r"""
<rule id="90400" level="12"><decoded_as>syslog</decoded_as><match>svchost-probe</match><description>p</description></rule>
<rule id="90401" level="0"><if_sid>90400</if_sid><match>legit-parent</match><description>c</description></rule>"""))
    r = res["90400"]
    assert r.accepted, r.problems
    d = r.doc["detection"]
    assert "exception_1" in d and "not exception_1" in d["condition"], d
    assert any(n.code == "EXCEPTION-FOLDED" for n in r.notes)
    assert res["90401"].skipped


def test_osregex_punct_class_keeps_lbracket():
    r"""Conformance C0517/C0518 (re-run 113): OS_Regex \p missed 'a[b' because '[' was
    dropped from the class; it is now its own branch `[\[]` (VM batch 107)."""
    B = "\\"
    pats, _ = w5.translate_regex(B + "p+b", "osregex", False)
    safe, approx = w5.backend_safe(pats[0])
    assert w5.backend_safe(safe)[0] == safe          # idempotent
    rx = _as_backend("a" + safe)
    assert rx.fullmatch("a[b") and rx.fullmatch("a(b") and not rx.fullmatch("axb")


def test_multi_parent_rule_is_an_or_of_parent_chains():
    r"""Precision batch 320: 61625 (if_group sysmon_event1) fired at 25x its 4.x rate because
    an if_group matching several rules was left unresolved and the rule shipped without
    any parent condition. It is now (parent_1 or parent_2) and the rule's own match."""
    res = compile_xml(group(r"""
<rule id="90500" level="0"><decoded_as>syslog</decoded_as><match>evt-one</match><group>probe_grp,</group><description>a</description></rule>
<rule id="90501" level="0"><decoded_as>syslog</decoded_as><match>evt-uno</match><group>probe_grp,</group><description>b</description></rule>
<rule id="90502" level="10"><if_group>probe_grp</if_group><match>lsass-probe</match><description>c</description></rule>"""))
    r = res["90502"]
    assert r.accepted, r.problems
    d = r.doc["detection"]
    assert "parent_1" in d and "parent_2" in d, d
    assert d["condition"].startswith("((parent_1) or (parent_2))"), d["condition"]


def test_unresolvable_parent_blocks_instead_of_shipping_broader():
    res = compile_xml(group(r"""
<rule id="90510" level="10"><if_sid>99990001,99990002</if_sid><decoded_as>syslog</decoded_as><match>x-probe</match><description>c</description></rule>"""))
    r = res["90510"]
    assert not r.accepted and any(p.startswith("PARENT-UNRESOLVED") for p in r.problems), r.problems


def test_overwrite_keeps_the_original_parent():
    r"""A site redefines 61618 with overwrite="yes" and no if_group. Wazuh 4 keeps the original's
    if_sid/if_group on overwrite, so the parent conditions must still be folded in."""
    res = compile_xml(group(r"""
<rule id="90520" level="0"><decoded_as>syslog</decoded_as><match>parent-marker</match><description>p</description></rule>
<rule id="90521" level="10"><if_sid>90520</if_sid><match>old-child</match><description>c</description></rule>
<rule id="90521" level="12" overwrite="yes"><match>new-child</match><description>c2</description></rule>"""))
    r = res["90521"]
    assert r.accepted, r.problems
    d = r.doc["detection"]
    assert d["selection"] == {"message|re": "[pP][aA][rR][eE][nN][tT]-[mM][aA][rR][kK][eE][rR]"}, d
    assert d["selection_2"] == {"message|re": "[nN][eE][wW]-[cC][hH][iI][lL][dD]"}, d
    assert d["condition"] == "selection and selection_2", d


def test_converter_does_not_depend_on_the_working_directory(tmp_path, monkeypatch):
    """Precision regeneration from verification/agents/precision loaded an empty stock
    index and no log-source map because config paths were resolved against the cwd."""
    monkeypatch.delenv("SIGMAFORGE_HOME", raising=False)
    monkeypatch.delenv("SIGMAFORGE_SETTINGS", raising=False)
    monkeypatch.chdir(tmp_path)
    conv = Converter()
    assert len(conv.stock) > 1000
    rules, _, _ = conv.read('<group name="windows,"><rule id="90530" level="5"><if_sid>60001</if_sid>'
                            '<field name="win.system.eventID">^4624$</field><description>x</description></rule></group>',
                            "wazuh-xml", "t.xml")
    folded = inherit.fold_parents(rules, scope=conv.stock.scope_for(rules)).rules
    assert folded[0].raw.get("folded_parents") == ["60001", "60000"], folded[0].raw
    assert len(conv.logsources.__dict__) and os.path.samefile(conv.base_dir, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_child_alerts_deepest_silences_parent_where_child_matches():
    """Precision batch 341: 60105 (4625 logon failure) alerted on every event its child 60122
    took in 4.x (480x). child_alerts='deepest' folds alerting children like level-0 ones."""
    xml = group(r"""
<rule id="90540" level="5"><decoded_as>syslog</decoded_as><match>logon-fail</match><description>parent</description></rule>
<rule id="90541" level="8"><if_sid>90540</if_sid><match>admin-acct</match><description>child</description></rule>""")
    conv = Converter()
    rules, _, _ = conv.read(xml, "wazuh-xml", "t.xml")
    folded = inherit.fold_parents(rules).rules
    items = [("wazuh-xml", r, str(r.id)) for r in folded]
    both = {r.label: r for r in w5.compile_all(items, T)}
    deep = {r.label: r for r in w5.compile_all(items, T, child_alerts="deepest")}
    assert "exception_1" not in both["90540"].doc["detection"]
    d = deep["90540"].doc["detection"]
    assert d["condition"] == "selection and not exception_1", d
    assert d["exception_1"] == {"message|re": "[aA][dD][mM][iI][nN]-[aA][cC][cC][tT]"}, d
    assert deep["90541"].doc["detection"] == both["90541"].doc["detection"]


def test_unconverted_w4_tags_block_or_note_never_vanish():
    """Precision batch 341: 60119 (<if_fts/>) fired on every logon because the reader
    dropped the tag. Narrowing tags block; rate-only tags are noted."""
    res = compile_xml(group(r"""
<rule id="90550" level="0"><decoded_as>syslog</decoded_as><match>login-ok</match><description>p</description></rule>
<rule id="90551" level="3"><if_sid>90550</if_sid><if_fts /><description>first time</description></rule>
<rule id="90552" level="3"><if_sid>90550</if_sid><weekday>weekends</weekday><match>x</match><description>w</description></rule>
<rule id="90553" level="3"><if_sid>90550</if_sid><match>y-probe</match><ignore>60</ignore><description>i</description></rule>"""))
    for rid in ("90551", "90552"):
        assert not res[rid].accepted and res[rid].problems[0].startswith("W4-TAG-UNSUPPORTED"), res[rid].problems
    assert res["90553"].accepted and any(n.code == "W4-RATE-LIMIT" for n in res["90553"].notes)


def test_multiline_field_value_has_no_whitespace_alternatives():
    """Stock 60113 continues its eventID list over several lines; the line breaks became
    `"\n            "` alternatives in the compiled rule (precision batch 391)."""
    res = compile_xml(group(
        '<rule id="90560" level="5"><decoded_as>syslog</decoded_as>'
        '<match>^632$|^4728$|\n            |^641$|^4737$</match><description>m</description></rule>'))
    text = str(res["90560"].doc["detection"])
    assert "\n" not in text and "            " not in text, text


def test_syslog_decoder_without_anchor_is_flagged():
    """Precision batch 395: 5301 (<decoded_as>su</decoded_as>) matched an nginx line; the
    missing source anchor must be visible, not silent."""
    res = compile_xml(group(r"""
<rule id="90580" level="0" noalert="1"><decoded_as>pam</decoded_as><description>g</description></rule>
<rule id="90581" level="5"><if_sid>90580</if_sid><match>failed</match><description>f</description></rule>"""))
    r = res["90581"]
    assert any(n.code == "DECODER-UNANCHORED" for n in r.notes), [n.code for n in r.notes]


def test_unfoldable_exception_blocks_the_parent():
    """Precision batch 397: 60602 shipped without its level-0 children 61016/91004
    (providerName not emitted) and fired at 56x. Such a parent is not emitted."""
    res = compile_xml(group(r"""
<rule id="90590" level="9"><decoded_as>syslog</decoded_as><match>app-error</match><description>p</description></rule>
<rule id="90591" level="0"><if_sid>90590</if_sid><field name="no.such.field.x">dotnet</field><description>c</description></rule>"""))
    r = res["90590"]
    assert not r.accepted and r.problems[0].startswith("EXCEPTION-UNFOLDED"), r.problems


def test_outcome_on_application_dataset_blocks():
    """Precision batch 397: on the 5.0.0 engine an Application audit failure has
    event.outcome 'unknown', so 61071 (outcome failure) could never fire."""
    res = compile_xml(group(r"""
<rule id="90600" level="0"><decoded_as>windows_eventchannel</decoded_as><field name="win.system.channel">^Application$</field><description>a</description></rule>
<rule id="90601" level="0"><if_sid>90600</if_sid><field name="win.system.severityValue">^AUDIT_FAILURE$</field><description>b</description></rule>
<rule id="90602" level="5"><if_sid>90601</if_sid><field name="win.system.eventID">^18456$</field><description>c</description></rule>
<rule id="90610" level="0"><decoded_as>windows_eventchannel</decoded_as><field name="win.system.channel">^Security$</field><description>s</description></rule>
<rule id="90611" level="5"><if_sid>90610</if_sid><field name="win.system.severityValue">^AUDIT_FAILURE$</field><field name="win.system.eventID">^4625$</field><description>t</description></rule>"""))
    r = res["90602"]
    assert not r.accepted and r.problems[0].startswith("OUTCOME-NOT-EMITTED"), r.problems
    assert res["90611"].accepted, res["90611"].problems


def test_noalert_and_no_log_rules_are_silent_like_level0():
    """Precision batch 400: 31530 (<options>no_log</options>, base of a frequency rule) alerted
    on every POST at 200x. noalert="1" and no_log never alert in 4.x: skipped, folded into children."""
    res = compile_xml(group(r"""
<rule id="90620" level="3"><decoded_as>syslog</decoded_as><match>POST </match><options>no_log</options><description>a</description></rule>
<rule id="90621" level="3" noalert="1"><decoded_as>syslog</decoded_as><match>GET </match><description>b</description></rule>
<rule id="90622" level="6"><if_sid>90620</if_sid><match>/login</match><description>c</description></rule>"""))
    assert res["90620"].skipped and not res["90620"].accepted
    assert res["90621"].skipped and not res["90621"].accepted
    d = res["90622"].doc["detection"]
    assert d["selection"]["message|re"].startswith("[pP][oO][sS][tT]"), d


def test_deepest_refuses_parent_when_a_child_cannot_be_folded():
    """Round 3 §1.1: in 'deepest' mode a parent whose child cannot be expressed would alert on
    events that child took in 4.x (silent un-suppression). It is blocked; in 'both' it ships."""
    xml = group(r"""
<rule id="90630" level="5"><decoded_as>syslog</decoded_as><match>logon-fail</match><description>parent</description></rule>
<rule id="90631" level="8"><if_sid>90630</if_sid><match>admin-acct</match><description>foldable child</description></rule>
<rule id="90632" level="9"><if_sid>90630</if_sid><match negate="yes">svc-acct</match><description>negated child</description></rule>""")
    conv = Converter()
    rules, _, _ = conv.read(xml, "wazuh-xml", "t.xml")
    items = [("wazuh-xml", r, str(r.id)) for r in inherit.fold_parents(rules).rules]
    both = {r.label: r for r in w5.compile_all(items, T)}
    deep = {r.label: r for r in w5.compile_all(items, T, child_alerts="deepest")}
    assert both["90630"].accepted
    assert not deep["90630"].accepted and any("EXCEPTION-UNFOLDED" in p for p in deep["90630"].problems)
    assert deep["90631"].accepted and deep["90632"].accepted


def test_documentation_records_wazuh4_parent():
    """Round 3 §1.1: the 4.x parent id is kept so a parent+child pair can be collapsed downstream."""
    res = compile_xml(group(r"""
<rule id="90640" level="5"><decoded_as>syslog</decoded_as><match>logon-fail</match><description>parent</description></rule>
<rule id="90641" level="8"><if_sid>90640</if_sid><match>admin-acct</match><description>child</description></rule>"""))
    assert "Wazuh 4 parent rule: 90640." in res["90641"].doc["metadata"]["documentation"]


def test_group_members_below_the_same_rule_collapse_to_it():
    """F-064: a custom file tagging 20 children of a rule with that rule's own group made the
    if_group look 21 ways ambiguous and blocked 29 stock rules. A or (A and B) is A."""
    kids = "".join(f'<rule id="{90700 + i}" level="3"><if_sid>90699</if_sid><match>tool-{i}-x</match>'
                   f'<group>probe_evt,</group><description>k{i}</description></rule>' for i in range(20))
    res = compile_xml(group(
        '<rule id="90699" level="0"><decoded_as>syslog</decoded_as><match>evt-base</match>'
        '<group>probe_evt,</group><description>base</description></rule>' + kids +
        '<rule id="90730" level="9"><if_group>probe_evt</if_group><match>bad-image</match>'
        '<description>child</description></rule>'))
    r = res["90730"]
    assert r.accepted, r.problems
    text = str(r.doc["detection"])
    assert "parent_2" not in text and "tool" not in text.lower(), text
    assert "[eE][vV][tT]-[bB][aA][sS][eE]" in text, text


def test_group_member_that_correlates_does_not_absorb():
    """F-064: a frequency rule matches less than its conditions say, so it covers nothing."""
    kids = "".join(f'<rule id="{90741 + i}" level="3"><decoded_as>syslog</decoded_as><match>evt-cov</match>'
                   f'<match>tool-{i}-x</match><group>probe_cov,</group><description>k{i}</description></rule>'
                   for i in range(20))
    xml = (group(
        '<rule id="90740" level="5" frequency="5" timeframe="60"><decoded_as>syslog</decoded_as>'
        '<match>evt-cov</match><group>probe_cov,</group><description>freq</description></rule>' + kids +
        '<rule id="90770" level="9"><if_group>probe_cov</if_group><match>bad-image</match>'
        '<description>child</description></rule>'))
    rules, _, _ = Converter().read(xml, "wazuh-xml", "t.xml")
    child = next(r for r in inherit.fold_parents(rules).rules if str(r.id) == "90770")
    assert "matches 21 rules" in child.raw["parent_unresolved"], child.raw


def test_silent_grandchild_silences_every_ancestor():
    """F-065: level-0 C under B under A takes the event from A as well as from B."""
    res = compile_xml(group(r"""
<rule id="90780" level="6"><decoded_as>syslog</decoded_as><match>script-drop</match><description>a</description></rule>
<rule id="90781" level="9"><if_sid>90780</if_sid><match>system-temp</match><description>b</description></rule>
<rule id="90782" level="0"><if_sid>90781</if_sid><match>policy-probe</match><description>c</description></rule>"""))
    for rid in ("90780", "90781"):
        d = res[rid].doc["detection"]
        assert "exception_1" in d["condition"] and "not " in d["condition"], (rid, d)
    top = res["90780"].doc["detection"]
    assert "not (exception_1_1 and exception_1_2)" in top["condition"], top       # B and C, not C alone


def test_multiline_regex_field_has_no_whitespace_alternatives():
    """F-050 fixed <match> only: stock 60113's <field> list still carried newline alternatives."""
    res = compile_xml(group(WIN_PARENTS + '<rule id="90790" level="5"><if_sid>90001</if_sid>'
        '<field name="win.system.eventID">^4728$|^4735$|\n            |^4737$</field><description>g</description></rule>'))
    text = str(res["90790"].doc["detection"])
    assert res["90790"].accepted and "\\n" not in text and "4737" in text, text


def _agrees_with_pcre(pattern, pieces, n=12000, seed=11):
    """Emitted patterns (an OR) against the original regex on random strings built from `pieces`."""
    import random
    rng = random.Random(seed)
    got, _ = w5.translate_regex(pattern, "pcre2", True)
    want = re.compile(pattern, re.S)
    hits = 0
    for _ in range(n):
        s = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 5)))
        w = want.search(s) is not None
        g = any(lucene_matches(rx, s) for rx in got)
        assert w == g, (pattern, s, w, got)
        hits += w
    assert 50 < hits < n - 50, hits     # the sample exercises both outcomes
    return got


def test_single_char_negative_lookahead_is_rewritten_exactly():
    """F-066: rules 92213/101200 use `opera(?!t)` in an exclusion list and were blocked."""
    got = _agrees_with_pcre(r"(?i).*(foo|opera(?!t)|bar ?x).*\.exe$",
                            ["opera", "Opera", "t", "T", "foo", "bar x", ".exe", "\\", "z", "a.exe", "exe"])
    assert not any("(?" in g for g in got)


def test_other_lookaheads_stay_blocked():
    import pytest
    for rx in (r"^(?=.*a)(?=.*x)", r"a(?!bc)d", r"x(?<!y)z", r"(a(?!t)|b)c.*\.exe$", r"(a(?!t)|b(?!u)).*\.exe$"):
        with pytest.raises(w5.Block):
            w5.translate_regex(rx, "pcre2", True)


def test_word_boundary_at_the_edges_is_rewritten_exactly():
    r"""F-066: `.*\b(?:RemoteHelp|DeskLink)\.exe$` (an example rule) was blocked for its \b."""
    words = ["RemoteHelp", "remotehelp", "DeskLink", ".exe", "\\", "x", "_", " ", "-", "9"]
    _agrees_with_pcre(r"(?i).*\b(?:RemoteHelp|DeskLink)\.exe$", words)
    _agrees_with_pcre(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2})\b",
                      ["10.1.2.3", "192.168.1.1", " ", "1", "x", ".4", "/", "10.1.2"])


def test_word_boundary_elsewhere_stays_blocked():
    import pytest
    for rx in (r"foo\b.*bar", r"\b(?:-x|y)z", r"a\b"[:-2] + r"-\b"):
        with pytest.raises(w5.Block):
            w5.translate_regex(rx, "pcre2", True)


def test_osregex_plus_is_literal_unless_after_an_escape():
    r"""F-066: stock 5303/5304 `^+ \S+` is a line starting with '+'; OS_Regex quantifies only escapes."""
    (rx,), _ = w5.translate_regex(r"^+ \S+ \d+x", "osregex", False)
    safe, _ = w5.backend_safe(rx)
    assert lucene_matches(safe, "+ pts/0 12x") and not lucene_matches(safe, " pts/0 12x")


def test_alternative_holding_a_line_break_is_dropped():
    """F-066: stock 60138 continues its list as `^653$|\\n      ^4749$`; the rule was blocked."""
    res = compile_xml(group(WIN_PARENTS + '<rule id="90800" level="5"><if_sid>90001</if_sid>'
        '<field name="win.system.eventID">^653$|\n          ^4749$|^663$</field><description>g</description></rule>'))
    text = str(res["90800"].doc["detection"])
    assert res["90800"].accepted and "653" in text and "663" in text and "4749" not in text, text


def test_anchored_numbers_and_status_prefixes():
    """F-066: `^3389$` on a long field is an exact value; `^2|^3` on a status is 200-399."""
    assert w5._exact_numbers(["^(135|445)$"]) == [135, 445]
    assert w5._exact_numbers(["^22$|^3389$"]) == [22, 3389]
    assert w5._exact_numbers(["22"]) is None and w5._exact_numbers(["^22"]) is None
    res = compile_xml(group(r"""
<rule id="90810" level="0"><category>web-log</category><description>w</description></rule>
<rule id="90811" level="5"><if_sid>90810</if_sid><id>^2|^3</id><url>probe-x</url><description>r</description></rule>
<rule id="90812" level="5"><if_sid>90810</if_sid><id>^2|^5</id><url>probe-y</url><description>gap</description></rule>"""))
    text = str(res["90811"].doc["detection"])
    assert "'http.response.status_code|gte': 200" in text and "'http.response.status_code|lte': 399" in text, text
    assert not res["90812"].accepted            # 200-299 or 500-599 is two ranges: not one field test


def test_parents_that_have_several_parents_themselves():
    """F-066: stock 92226 (if_sid 92203,92225, each under a two-member group) was PARENT-UNRESOLVED."""
    res = compile_xml(group(r"""
<rule id="90820" level="0"><decoded_as>syslog</decoded_as><match>evt-a</match><group>nest_grp,</group><description>a</description></rule>
<rule id="90821" level="0"><decoded_as>syslog</decoded_as><match>evt-b</match><group>nest_grp,</group><description>b</description></rule>
<rule id="90822" level="3"><if_group>nest_grp</if_group><match>mid-c</match><description>c</description></rule>
<rule id="90823" level="3"><if_group>nest_grp</if_group><match>mid-d</match><description>d</description></rule>
<rule id="90824" level="9"><if_sid>90822,90823</if_sid><match>leaf-e</match><description>e</description></rule>"""))
    r = res["90824"]
    assert r.accepted, r.problems
    assert all(f"parent_{i}" in r.doc["detection"] for i in (1, 2, 3, 4)) and "parent_5" not in str(r.doc["detection"])


def test_windash_is_exactly_the_five_dashes():
    """Round 3 §1.4: the flag class matched any symbol (C0329/C0332: ' !foo')."""
    rx, _ = w5.backend_safe(w5._string_regex(" -foo", "contains", True, True, slash=True))
    for d in "-/–—―":
        assert lucene_matches(rx, f"cmd {d}foo"), (d, rx)
    for d in "!_+x ":
        assert not lucene_matches(rx, f"cmd {d}foo"), (d, rx)


def test_mixed_anchors_with_slash_keep_each_anchor():
    """F-066: stock 31516 (`.swp$`, `/.ssh`) was blocked; a regex keeps both forms."""
    res = compile_xml(group(r"""
<rule id="90830" level="0"><category>web-log</category><description>w</description></rule>
<rule id="90831" level="6"><if_sid>90830</if_sid><url>.swp$|/.ssh</url><description>u</description></rule>"""))
    assert res["90831"].accepted, res["90831"].problems
    d = res["90831"].doc["detection"]
    pats = next(v for sel in d.values() if isinstance(sel, dict) for k, v in sel.items() if k.endswith("|re"))
    hit = lambda s: any(lucene_matches(p, s) for p in pats)
    assert hit("/a/x.swp") and hit("/.ssh/id") and not hit("/x.swp/y") and not hit("/ssh")


def test_group_members_that_are_children_of_the_same_group():
    """F-066: 135041-135044 carry the group they are children of; that must not read as circular."""
    res = compile_xml(group(r"""
<rule id="90840" level="0"><decoded_as>syslog</decoded_as><match>evt-self</match><group>self_grp,</group><description>a</description></rule>
<rule id="90841" level="3"><if_group>self_grp</if_group><match>kid-one</match><group>self_grp,</group><description>b</description></rule>
<rule id="90842" level="3"><if_group>self_grp</if_group><match>kid-two</match><group>self_grp,</group><description>c</description></rule>"""))
    for rid in ("90841", "90842"):
        assert res[rid].accepted, res[rid].problems
        assert "parent_2" not in str(res[rid].doc["detection"])


def test_syslog_program_decoders_are_anchored():
    """F-052/F-067: the engine sets process.name on every syslog line, so 5301 (<decoded_as>su)
    no longer matches an sshd or nginx line holding the same word."""
    res = compile_xml(group(r"""
<rule id="90850" level="0" noalert="1"><decoded_as>su</decoded_as><description>g</description></rule>
<rule id="90851" level="5"><if_sid>90850</if_sid><match>failed</match><description>f</description></rule>"""))
    r = res["90851"]
    assert r.accepted and r.doc["logsource"]["product"] == "system-auth"
    assert "'process.name': 'su'" in str(r.doc["detection"]), r.doc["detection"]


def test_sources_without_an_integration_are_blocked():
    """F-067: nginx error, dropbear and unix_chkpwd lines end in wazuh-core, which no detector reads."""
    for dec in ("nginx-errorlog", "dropbear", "unix_chkpwd"):
        res = compile_xml(group(f'<rule id="90855" level="5"><decoded_as>{dec}</decoded_as><match>probe</match>'
                                '<description>f</description></rule>'))
        assert res["90855"].problems[0].startswith("ROUTE-NO-INTEGRATION"), (dec, res["90855"].problems)


def test_auditd_rules_go_to_the_auditd_integration():
    """F-067: the inferred product (linux) beat the decoder, so 29 rules were filed where no
    auditd event arrives; and auditd events carry no message."""
    res = compile_xml(group(r"""
<rule id="90860" level="0"><decoded_as>auditd</decoded_as><description>g</description></rule>
<rule id="90861" level="5"><if_sid>90860</if_sid><field name="audit.type">ANOM_PROBE</field><description>a</description></rule>
<rule id="90862" level="5"><if_sid>90860</if_sid><match>prom=256</match><description>b</description></rule>"""))
    assert res["90861"].accepted and res["90861"].doc["logsource"]["product"] == "auditd", res["90861"].problems
    assert res["90862"].problems[0].startswith("MESSAGE-NOT-EMITTED"), res["90862"].problems


def test_text_match_on_web_access_log_is_blocked_and_url_match_is_not():
    """F-067: 0 of 236 apache-access events carried a message."""
    res = compile_xml(group(r"""
<rule id="90870" level="0"><category>web-log</category><description>w</description></rule>
<rule id="90871" level="5"><if_sid>90870</if_sid><match>probe-agent</match><description>a</description></rule>
<rule id="90872" level="5"><if_sid>90870</if_sid><url>probe-path</url><description>b</description></rule>"""))
    assert res["90871"].problems[0].startswith("MESSAGE-NOT-EMITTED"), res["90871"].problems
    assert res["90872"].accepted, res["90872"].problems


def test_child_of_a_rule_that_narrows_is_blocked():
    """F-067: a child inherits its parent's conditions, not its frequency count or list lookup."""
    res = compile_xml(group(r"""
<rule id="90880" level="3"><decoded_as>syslog</decoded_as><match>base-probe</match><description>b</description></rule>
<rule id="90881" level="8" frequency="5" timeframe="60"><if_matched_sid>90880</if_matched_sid><description>f</description></rule>
<rule id="90882" level="9"><if_sid>90881</if_sid><match>leaf-probe</match><description>c</description></rule>
<rule id="90883" level="3"><decoded_as>syslog</decoded_as><list field="srcip" lookup="address_match_key">etc/lists/x</list><group>lst_grp,</group><description>l</description></rule>
<rule id="90884" level="9"><if_group>lst_grp</if_group><match>leaf-probe</match><description>c</description></rule>"""))
    assert not res["90882"].accepted
    assert res["90884"].problems[0].startswith("PARENT-NARROWS"), res["90884"].problems


WIN_SEC = r"""
<rule id="90900" level="0"><decoded_as>windows_eventchannel</decoded_as><field name="win.system.channel">^Security$</field><description>s</description></rule>"""


def test_group_fields_follow_the_event_id():
    """F-068: targetSid is group.id on group events and user.target.id on account events."""
    res = compile_xml(group(WIN_SEC + r"""
<rule id="90901" level="5"><if_sid>90900</if_sid><field name="win.system.eventID">^636$|^4732$</field>
  <field name="win.eventdata.targetSid">^S-1-5-32-9999$</field><description>g</description></rule>
<rule id="90902" level="5"><if_sid>90900</if_sid><field name="win.system.eventID">^(4720|4726)$</field>
  <field name="win.eventdata.targetSid">^S-1-5-32-9999$</field><description>a</description></rule>
<rule id="90903" level="5"><if_sid>90900</if_sid>
  <field name="win.eventdata.targetSid">^S-1-5-32-9999$</field><description>u</description></rule>
<rule id="90904" level="5"><if_sid>90900</if_sid><field name="win.system.eventID">^4732$|^4720$</field>
  <field name="win.eventdata.targetSid">^S-1-5-32-9999$</field><description>m</description></rule>"""))
    assert "group.id" in str(res["90901"].doc["detection"])
    assert "user.target.id" in str(res["90902"].doc["detection"])
    for rid in ("90903", "90904"):
        assert res[rid].problems[0].startswith("FIELD-BY-EVENT"), (rid, res[rid].problems)


def test_script_block_id_presence_is_read_from_event_reason():
    """F-068: 5.0.0 writes `ScriptBlockId=<id> MessageNumber=...` to event.reason; the stock
    parent 91802 only asks whether it is there."""
    res = compile_xml(group(r"""
<rule id="90910" level="0"><decoded_as>windows_eventchannel</decoded_as><field name="win.system.channel">^Microsoft-Windows-PowerShell/Operational$</field>
  <field name="win.eventdata.ScriptBlockId" type="pcre2">.+</field><description>s</description></rule>
<rule id="90911" level="5"><if_sid>90910</if_sid><field name="win.eventdata.scriptBlockText" type="pcre2">Probe-Cmd</field><description>c</description></rule>"""))
    r = res["90911"]
    assert r.accepted and r.doc["detection"]["selection"]["event.reason|contains"] == "ScriptBlockId=", r.problems


def test_rule_on_win_fields_never_runs_after_the_syslog_copy_of_its_parent():
    """F-068: sysmon groups hold an eventchannel and a pre-Vista syslog parent; win.* fields
    exist only after the first, and the OR hid the event ID the field mapping needs."""
    res = compile_xml(group(r"""
<rule id="90920" level="0"><category>windows</category><match>Probe-Sysmon: (10)</match><description>old</description><group>probe_ev10,</group></rule>
<rule id="90921" level="0"><decoded_as>windows_eventchannel</decoded_as><category>ossec</category>
  <field name="win.system.channel">^Microsoft-Windows-Sysmon/Operational$</field>
  <field name="win.system.eventID">^10$</field><description>new</description><group>probe_ev10,</group></rule>
<rule id="90922" level="5"><if_group>probe_ev10</if_group><field name="win.eventdata.targetImage" type="pcre2">probe\.exe</field>
  <field name="win.eventdata.grantedAccess" type="pcre2">0x1010</field><description>c</description></rule>"""))
    det = res["90922"].doc["detection"]
    assert not any(k.startswith("parent_") for k in det), det
    assert "file.path|re" in det["selection"] and "event.reason|re" in det["selection"], det


def test_silencer_under_two_parents_silences_only_on_those_paths():
    """F-068: a level 0 rule under 60154 under (60144 or 60145) must not silence 60113 on
    the other group events that 60113 also covers."""
    res = compile_xml(group(WIN_SEC + r"""
<rule id="90930" level="5"><if_sid>90900</if_sid><field name="win.system.eventID">^4728$|^4732$|^4733$</field><description>top</description></rule>
<rule id="90931" level="5"><if_sid>90930</if_sid><field name="win.system.eventID">^4732$</field><description>a</description></rule>
<rule id="90932" level="5"><if_sid>90930</if_sid><field name="win.system.eventID">^4733$</field><description>b</description></rule>
<rule id="90933" level="0"><if_sid>90931,90932</if_sid><field name="win.eventdata.targetSid">^S-1-5-32-9999$</field><description>q</description></rule>"""))
    det = res["90930"].doc["detection"]
    exc = [v for k, v in det.items() if k.startswith("exception_")]
    assert len(exc) == 2 and all("event.code|re" in e or "event.code" in e for e in exc), det
    assert "exception_1" in res["90931"].doc["detection"]


def test_silencer_on_a_field_no_event_carries_is_ignored():
    """F-068: 60161 tests subjectAccountName, which no 47xx event has; it blocked three rules."""
    res = compile_xml(group(WIN_SEC + r"""
<rule id="90940" level="5"><if_sid>90900</if_sid><field name="win.system.eventID">^4728$</field><description>p</description></rule>
<rule id="90941" level="0"><if_sid>90940</if_sid><field name="win.eventdata.subjectAccountName">^None$</field><description>q</description></rule>"""))
    r = res["90940"]
    assert r.accepted and not any(k.startswith("exception") for k in r.doc["detection"]), r.problems


def test_provider_is_implied_only_by_the_security_channel():
    """F-069: 5.0.0 drops the provider name. Security events from 4608 up have one provider;
    System and Application IDs are shared (7036, 1000), so there the rule stays blocked."""
    prov = '<field name="win.system.providerName">Microsoft-Windows-Security-Auditing</field>'
    res = compile_xml(group(WIN_SEC + rf"""
<rule id="90950" level="3"><if_sid>90900</if_sid>{prov}<field name="win.system.eventID">4688</field><description>a</description></rule>
<rule id="90951" level="3"><if_sid>90900</if_sid>{prov}<field name="win.system.eventID">^1102$</field><description>b</description></rule>
<rule id="90952" level="3"><if_sid>90900</if_sid>{prov}<description>c</description></rule>
<rule id="90953" level="3"><if_sid>90900</if_sid><field name="win.system.providerName">^Probe$</field><field name="win.system.eventID">^4688$</field><description>d</description></rule>
<rule id="90954" level="0"><decoded_as>windows_eventchannel</decoded_as><field name="win.system.channel">^System$</field><description>s</description></rule>
<rule id="90955" level="3"><if_sid>90954</if_sid><field name="win.system.providerName">^Service Control Manager$</field><field name="win.system.eventID">^7036$</field><description>e</description></rule>"""))
    assert res["90950"].accepted, res["90950"].problems
    for rid in ("90951", "90952", "90953", "90955"):
        assert res[rid].problems[0].startswith("FIELD-NOT-EMITTED"), (rid, res[rid].problems)


def test_silencer_with_a_negated_test_keeps_the_negation():
    """F-069: 110100 (level 0, image NOT the real powershell path) silences 92200 on the others."""
    res = compile_xml(group(WIN_SEC + r"""
<rule id="90960" level="5"><if_sid>90900</if_sid><field name="win.system.eventID">^4688$</field><description>p</description></rule>
<rule id="90961" level="0"><if_sid>90960</if_sid><field name="win.eventdata.newProcessName" type="pcre2" negate="yes">probe-ok\.exe</field><description>q</description></rule>
<rule id="90962" level="5"><if_sid>90900</if_sid><field name="win.system.eventID">^4689$</field><description>p</description></rule>
<rule id="90963" level="0"><if_sid>90962</if_sid><compiled_rule>probe_func</compiled_rule><field name="win.eventdata.processName">probe</field><description>q</description></rule>"""))
    d = res["90960"].doc["detection"]
    assert d["condition"].endswith("(not exception_1_1 or exception_1_2)")      # `not (a and not b)` never fires (F-076), d
    assert d["exception_1_1"] == {"process.executable|exists": True}, d
    assert res["90962"].problems[0].startswith("EXCEPTION-UNFOLDED"), res["90962"].problems


def test_docker_status_is_the_action_of_containers_and_images():
    """F-070: 5.0.0 reads only Action (event.code, trailing space trimmed); Docker sets `status`
    on container and image events only, so a volume `create` must not trip the container rule."""
    res = compile_xml(group(r"""
<rule id="90970" level="0"><decoded_as>json</decoded_as><field name="integration">^docker$</field><description>d</description></rule>
<rule id="90971" level="3"><if_sid>90970</if_sid><field name="docker.status">^exec_start: sh $|^create$</field><description>c</description></rule>"""))
    r = res["90971"]
    assert r.accepted and r.doc["logsource"]["product"] == "docker", r.problems
    sel = r.doc["detection"]["selection"]
    assert sel["orchestrator.resource.type"] == ["container", "image"]
    assert any(lucene_matches(x, "exec_start: sh") for x in sel["event.code|re"]), sel
    assert any(n.code == "INTEGRATION-DISABLED" for n in r.notes)


def test_sca_result_rules_use_the_values_5x_writes():
    """F-070: type check -> event.action, result failed -> check.result Failed; score is dropped."""
    res = compile_xml(group(r"""
<rule id="90975" level="0"><decoded_as>sca</decoded_as><description>s</description><group>sca,</group></rule>
<rule id="90976" level="7"><if_sid>90975</if_sid><field name="sca.type">^check</field><field name="sca.check.result">^failed</field><description>f</description></rule>
<rule id="90977" level="7"><if_sid>90975</if_sid><field name="sca.score">^4\d</field><description>o</description></rule>"""))
    sel = res["90976"].doc["detection"]["selection"]
    assert sel["event.action"] == "policy-check-evaluated" and lucene_matches(sel["check.result|re"], "Failed"), sel
    assert not res["90977"].accepted


def test_repeated_elements_are_one_pattern():
    """F-071: 4.x appends a repeated <url>/<match>/<regex>; 31103's list continues in a second one.
    Two <field>s stay two tests."""
    res = compile_xml(group(r"""
<rule id="90980" level="0"><category>web-log</category><description>w</description></rule>
<rule id="90981" level="6"><if_sid>90980</if_sid><url>probe-a|</url><url>probe-b</url><description>j</description></rule>
<rule id="90982" level="6"><decoded_as>sshd</decoded_as><match>probe one|</match><match>probe two</match><description>m</description></rule>"""))
    sel = res["90981"].doc["detection"]
    assert sel["condition"] == "selection", sel
    assert any(lucene_matches(x, "/probe-a") for x in sel["selection"]["url.original|re"])
    assert any(lucene_matches(x, "/probe-b") for x in sel["selection"]["url.original|re"])
    assert "selection_2" not in res["90982"].doc["detection"], res["90982"].doc


def test_parent_without_a_test_makes_the_or_always_true():
    """F-071: 31103 runs after 31100 (any web log) or 31108; the second adds nothing. Dropping the
    empty parent instead left only 31108's narrower one."""
    res = compile_xml(group(r"""
<rule id="90985" level="0"><category>web-log</category><description>any</description></rule>
<rule id="90986" level="0"><if_sid>90985</if_sid><id>^2</id><compiled_rule>is_simple_http_request</compiled_rule><description>simple</description></rule>
<rule id="90987" level="6"><if_sid>90985,90986</if_sid><url>probe</url><description>c</description></rule>
<rule id="90988" level="6"><if_sid>90986</if_sid><url>probe</url><description>s</description></rule>"""))
    d = res["90987"].doc["detection"]
    assert d["condition"] == "selection" and not any(k.startswith("parent") for k in d), d
    d = res["90988"].doc["detection"]          # the URL holds no '?'
    assert "not filter_1" in d["condition"] and d["filter_1"] == {"url.original|re": "[?]"}, d


def test_parents_on_different_integrations_are_refused():
    """Round 3 3.1: a Wazuh 5 rule is evaluated for one integration only."""
    res = compile_xml(group(r"""
<rule id="90990" level="0"><decoded_as>sshd</decoded_as><match>x</match><description>a</description></rule>
<rule id="90991" level="0"><decoded_as>auditd</decoded_as><field name="audit.type">PROBE</field><description>b</description></rule>
<rule id="90992" level="6"><if_sid>90990,90991</if_sid><srcip>192.0.2.0/24</srcip><description>c</description></rule>
<rule id="90993" level="0"><decoded_as>sudo</decoded_as><match>y</match><description>a</description></rule>
<rule id="90994" level="6"><if_sid>90990,90993</if_sid><srcip>192.0.2.0/24</srcip><description>c</description></rule>"""))
    assert res["90992"].problems[0].startswith("PARENT-MULTI-ROUTE"), res["90992"].problems
    d = res["90994"].doc["detection"]          # both in system-auth: each parent keeps its own program
    assert d["parent_1"]["process.name"] == ["sshd", "sshd-session", "sshd-auth"] and d["parent_2"]["process.name"] == "sudo", d
    assert d["selection"] == {"source.ip|cidr": "192.0.2.0/24"}, d


def test_stock_index_gives_the_same_rule_as_the_stock_files():
    """F-072: converting only custom rules must see the stock parents, and the stock rules that
    silence an overwritten one, exactly as a full conversion does."""
    from sigmaforge.service import Converter
    conv = Converter()
    assert (conv.stock.get("31108").raw.get("unhandled_tags") or {}) == {}
    assert conv.stock.get("31103").conditions[0].values[-1] == "xp_cmdshell" and len(conv.stock.get("31103").conditions) == 1
    quiet = {r.id for r in conv.stock.silencers_for([conv.stock.get("61618")])}
    assert "61619" in quiet
    assert conv.stock.get("60119").raw["unhandled_tags"], "elements without a converter must be kept"


def test_testless_parent_of_another_source_is_not_always_true():
    """F-071: 82203 runs after `every freeipa event` or an apache error line. freeipa has no 5.x
    integration, so only the apache parent is left -- not `any apache-http event`."""
    res = compile_xml(group(r"""
<rule id="90995" level="0"><decoded_as>freeipa</decoded_as><description>a</description></rule>
<rule id="90996" level="0"><decoded_as>apache-errorlog</decoded_as><match>probe-ipa</match><description>b</description></rule>
<rule id="90997" level="6"><if_sid>90995,90996</if_sid><match>probe-text</match><description>c</description></rule>"""))
    d = res["90997"].doc["detection"]
    assert "probe-ipa" in str(d).lower() or "[pP]-[iI]" in str(d) or "parent_2" in d, d
    assert "parent" in d["condition"], d


APACHE = r"""
<rule id="91000" level="0"><decoded_as>apache-errorlog</decoded_as><description>a</description></rule>
<rule id="91001" level="0"><if_sid>91000</if_sid><match>^[error] </match><description>2.2</description></rule>
<rule id="91002" level="0"><if_sid>91000</if_sid><regex> [\S*:error] </regex><description>2.4</description></rule>
<rule id="91003" level="0"><if_sid>91000</if_sid><regex> [\S+:warn] </regex><description>2.4</description></rule>
<rule id="91004" level="6"><if_sid>91001</if_sid><match>probe-text</match><description>b</description></rule>
<rule id="91005" level="6"><if_sid>91002</if_sid><id>AH09999</id><description>c</description></rule>
<rule id="91006" level="6"><if_sid>91003</if_sid><match>probe-text</match><description>d</description></rule>
<rule id="91007" level="6"><if_sid>91000</if_sid><match>^[client 192.0.2.7]</match><description>e</description></rule>"""


def test_apache_error_header_is_read_from_its_fields():
    """F-073: 5.0.0 moves `[core:error]` out of `message`. Every stock 301xx/303xx rule tested it
    there, loaded, and could never fire."""
    res = compile_xml(group(APACHE))
    d = res["91004"].doc["detection"]["selection"]                  # 2.2: a level and no module
    assert d["log.level"] == "error" and d["log.logger|exists"] is False, d
    assert "error" not in str(d["message|re"]).lower()
    d = res["91006"].doc["detection"]["selection"]                  # 2.4: both
    assert d["log.level"] == "warn" and d["log.logger|exists"] is True, d
    assert res["91007"].problems[0].startswith("MESSAGE-HEADER-STRIPPED"), res["91007"].problems


def test_apache_code_and_empty_module():
    """F-073: 4.x `id` is the AH code that now opens `message`; `[:error]` reaches log.level as
    ':error] [pid 9' (a 5.0.0 decoder defect), so `\\S*` needs both readings."""
    d = compile_xml(group(APACHE))["91005"].doc["detection"]
    assert d["parent_1"] == {"log.level": "error", "log.logger|exists": True}, d
    assert d["parent_2"] == {"log.level|startswith": ":error]"}, d
    rx = d["selection"]["message|re"]
    assert any(lucene_matches(x, "AH09999: client denied") for x in rx)
    assert any(lucene_matches(x, "(36)Name too long: [client 192.0.2.7:4] AH09999: x") for x in rx)
    assert not any(lucene_matches(x, "AH01111: see AH09999") for x in rx)


def test_exists_false_survives_the_model():
    """FieldMatch stores values as text; bool('False') is True and inverted the test (F-073)."""
    from sigmaforge.models import FieldMatch
    from sigmaforge import w5
    t = w5.W5Target(BASE)
    m = FieldMatch(field="x", operator="exists", values=[False])
    assert w5.Compiler(t).match(w5.Compiled("t", "wazuh-xml"), "log.logger", "exists", m.values, ci=False)[1] is False


def test_location_and_osquery():
    """F-074: 5.0.0 keeps the source in wazuh.protocol.location and the agent in its own field;
    `osquery$` is the osquery integration itself, whose decoder puts the query name in rule.name."""
    res = compile_xml(group(r"""
<rule id="91020" level="3"><location>osquery$</location><description>a</description></rule>
<rule id="91021" level="3"><if_sid>91020</if_sid><regex>^E\d\d\d\d </regex><description>text</description></rule>
<rule id="91022" level="4"><if_sid>91020</if_sid><decoded_as>json</decoded_as><field name="osquery.pack">^probe-pack$</field><field name="osquery.name">probe_query</field><description>q</description></rule>
<rule id="91023" level="4"><decoded_as>sshd</decoded_as><location>probe.log$</location><match>x</match><description>l</description></rule>
<rule id="91024" level="4"><decoded_as>sshd</decoded_as><location type="pcre2">^\((probe-a|probe-b)\)</location><match>x</match><description>g</description></rule>
<rule id="91025" level="4"><decoded_as>sshd</decoded_as><location>^/var/log/probe</location><match>x</match><description>h</description></rule>"""))
    assert res["91020"].doc["detection"] == {"selection": {"rule.name|exists": True}, "condition": "selection"}
    assert res["91021"].problems[0].startswith("MESSAGE-NOT-EMITTED")
    d = res["91022"].doc
    assert d["logsource"]["product"] == "osquery" and "integration5" not in str(d), d
    rx = [v for k, s in d["detection"].items() if isinstance(s, dict) for v in s.values()]
    assert all(lucene_matches(x, "pack_probe-pack_probe_query") for x in rx), rx
    assert not all(lucene_matches(x, "pack_other_probe_query") for x in rx), rx
    assert any(k.startswith("wazuh.protocol.location") for k in res["91023"].doc["detection"]["selection"])
    assert set(res["91024"].doc["detection"]["selection"]["wazuh.agent.name"]) == {"probe-a", "probe-b"} \
        or "wazuh.agent.name" in str(res["91024"].doc["detection"])
    assert res["91025"].problems[0].startswith("LOCATION-ANCHORED"), res["91025"].problems


def test_vulnerability_rules_follow_the_5x_scanner():
    """F-075: 370 real wazuh-vd events: id, severity, and the status as event.action."""
    res = compile_xml("""<group name="vulnerability-detector,">
<rule id="91030" level="0"><decoded_as>json</decoded_as><field name="vulnerability.cve">\\.+</field><description>p</description></rule>
<rule id="91031" level="7"><if_sid>91030</if_sid><field name="vulnerability.status">Active</field><field name="vulnerability.severity">Medium|Untriaged</field><description>a</description></rule>
<rule id="91032" level="3"><if_sid>91030</if_sid><field name="vulnerability.status">Solved</field><description>s</description></rule>
<rule id="91033" level="3"><decoded_as>json</decoded_as><field name="vulnerability.status">Clear</field><description>c</description></rule>
</group>""")
    assert res["91031"].doc["logsource"]["product"] == "wazuh-vd"
    sel = res["91031"].doc["detection"]["selection"]
    assert sel["event.action"] == "vulnerability-detected" and "vulnerability.id" in str(sel), sel
    assert "vulnerability-resolved" in str(res["91032"].doc["detection"])
    assert not res["91033"].accepted


def test_literal_prefix_lookahead_becomes_a_negation():
    """`^P(?!L)R` = `^PR` and not `^PL`; any other lookahead stays blocked."""
    res = compile_xml(group(r"""
<rule id="91040" level="5"><decoded_as>windows_eventchannel</decoded_as><field name="win.system.eventID">^4732$</field><field name="win.eventdata.memberSid" type="pcre2">^S-1-5-21-(?!11-22-33-)\d+-\d+-\d+-\d+$</field><description>a</description></rule>
<rule id="91041" level="5"><decoded_as>windows_eventchannel</decoded_as><field name="win.system.eventID">^4732$</field><field name="win.eventdata.memberSid" type="pcre2">^S-\d(?!x).*</field><description>b</description></rule>"""))
    d = res["91040"].doc["detection"]
    pos = next(v for s in (d["selection"],) for k, v in s.items() if k == "user.target.id|re")
    neg = next(iter(d["filter_1"].values()))
    assert "not filter_1" in d["condition"]
    hit = lambda sid: lucene_matches(pos, sid) and not lucene_matches(neg, sid)
    assert hit("S-1-5-21-44-55-66-1001") and not hit("S-1-5-21-11-22-33-1001") and hit("S-1-5-21-11-22-34-1001")
    assert res["91041"].problems[0].startswith("REGEX-UNSUPPORTED")


def test_whole_literal_regex_becomes_an_exact_value():
    """F-077: an exact event ID lets the percolator skip the rule for other events; a regex does not."""
    from sigmaforge import w5
    assert w5._exact_terms({"event.code|re": ["^4732$", "^4733$", "^4732$"]}) == {"event.code": ["4732", "4733"]}
    assert w5._exact_terms({"event.code|re": "^11$", "a|exists": True}) == {"event.code": "11", "a|exists": True}
    assert w5._exact_terms({"f|re": "^[sS]-1-5-18$"}) == {"f": ["S-1-5-18", "s-1-5-18"]}
    assert w5._exact_terms({"f|re": "^[aA]b$"}) == {"f": ["Ab", "ab"]}
    for keep in ({"f|re": "^47.*$"}, {"f|re": "4732$"}, {"f|re": "^[cC]-[aA][bB][cC][dD]$"}, {"f|re": "^[xY]1$"}, {"f|re": ["^1$", "^2"]},
                 {"f|re": "^a$", "f": "b"}):
        assert w5._exact_terms(keep) == keep


def test_slash_class_matches_only_a_slash():
    """VM batch 4572: the stand-in for '/' rejects a backslash and every other printable character."""
    from sigmaforge import w5
    rx = w5.backend_safe("^a\\/b$")[0]
    assert "/" not in rx
    assert lucene_matches(rx, "a/b")
    assert not [c for c in "\\.0 -:_A\u00e9\u2013\U0001f600" if lucene_matches(rx, f"a{c}b")]


def test_w5probe_reads_both_behaviours_and_refuses_to_guess(tmp_path):
    import sys
    sys.path.insert(0, os.path.join(BASE, "tools"))
    import w5probe, json
    w5probe.make(str(tmp_path / "b.json"))
    batch = json.load(open(tmp_path / "b.json", encoding="utf-8"))

    def result(which, drop=None):
        return {"posts": [{"id": r["id"], "status": 201} for r in batch["rules"]],
                "detections": [{"id": k, "evaluated": 0 if k == drop else 5,
                                "fired": [n for n, p in w5probe.PROBES.items() if k in p[which]]}
                               for k in w5probe.EVENTS]}
    assert set(w5probe.read(result(1)).values()) == {True}
    assert set(w5probe.read(result(2)).values()) == {False}
    assert set(w5probe.read(result(1, drop="none")).values()) == {None}     # F-062: not evaluated
    prof = tmp_path / "p.yml"
    prof.write_text("# head\nquirks:\n  other: {present: true}\n", encoding="utf-8")
    w5probe.write(str(prof), w5probe.read(result(1)), "t")
    import yaml
    q = yaml.safe_load(prof.read_text(encoding="utf-8"))["quirks"]
    assert q["other"]["present"] and q["negation_true_when_absent"]["scope"] == "any"


# ------------------------------------------------------- the 1,000 character limit (F-080)


def _words(n):
    return [f"tool{i:03d}[.]exe" for i in range(n)]


def test_long_alternation_is_split_without_changing_it():
    import re as _re
    from sigmaforge.w5 import MAX_REGEX, _regex_cost, split_long_regex
    words = _words(200)
    for rx in ("[\\\\](" + "|".join(words) + ")$",                       # one group
               "|".join(words),                                           # no group
               ".*((" + "|".join(words) + ").*|opera([^tT].*)?)[.]old$",  # nested, with an optional part
               "a[](|)]b(" + "|".join(words) + ")"):                      # brackets and bars inside a class
        parts = split_long_regex(rx)
        assert len(parts) > 1 and all(_regex_cost(p) <= MAX_REGEX for p in parts)
        for text in ("\\tool000.exe", "\\tool199.exe", "tool200.exe", "xtool007.exey.old", "opera.old", "operat.old",
                     "a|btool150.exe", "a(btool001.exe", ""):
            py = lambda p: p.replace("[](|)]", "[\\](|)]")
            assert any(_re.search(py(p), text) for p in parts) == bool(_re.search(py(rx), text)), (rx[:30], text)


def test_what_cannot_be_split_is_refused():
    from sigmaforge.w5 import split_long_regex
    assert split_long_regex("x" * 1200) is None
    assert split_long_regex("(" + "|".join(_words(200)) + ")+") is None     # (a|b)+ is not a+ or b+


def test_long_rules_load_or_are_blocked():
    from sigmaforge.service import Converter
    conv = Converter()
    wrap = lambda p: ('<group name="local,"><rule id="130100" level="10"><if_sid>61603</if_sid><field '
                      f'name="win.eventdata.image" type="pcre2">{p}</field><description>d</description></rule></group>')
    good = conv.convert(wrap("(?i)(" + "|".join(f"tool{i:03d}" for i in range(150)) + ")\\.exe$"), target_format="wazuh5")
    import yaml as _yaml
    values = [v for s in _yaml.safe_load(good.output)["detection"].values() if isinstance(s, dict)
              for k, v in s.items() if "|re" in k][0]
    assert isinstance(values, list) and all(len(v) <= 1000 for v in values)
    bad = conv.convert(wrap("(?i)" + "abcdefghij" * 40), target_format="wazuh5")
    assert not bad.output and "1,000" in str([d.note + d.detail for d in bad.dependencies.blockers])


# --------------------------------------------------------- PCRE2 escapes (F-081)


def test_unicode_code_points_are_characters():
    r"""`(*UTF)\N{U+202E}` finds the right-to-left override that disguises file names; it was blocked."""
    from sigmaforge.w5 import translate_regex
    for p in (r"(*UTF)\N{U+202E}", r"\x{202E}", r"(*UTF)(?i)\x{202e}"):
        assert translate_regex(p, "pcre2", False)[0] == ["\u202e"], p
    assert translate_regex(r"a[\x{202A}-\x{202E}]", "pcre2", False)[0] == ["a[\u202a-\u202e]"]


def test_letter_escapes_are_never_that_letter():
    import pytest
    from sigmaforge.w5 import Block, translate_regex
    assert translate_regex(r"a\Nb", "pcre2", False)[0] == ["a[^\n]b"]
    assert translate_regex(r"a\hb", "pcre2", False)[0] == ["a[ \t]b"]
    for p in (r"\p{L}x", r"a\Kb", r"\Qa.b\E", r"a\Rb", r"a\mb", "(?x)a b"):
        with pytest.raises(Block):
            translate_regex(p, "pcre2", False)


def test_preflight_counts_the_padded_pattern():
    """1,000 characters load and never fire (VM batch 4560)."""
    from sigmaforge.w5 import preflight
    doc = lambda n: {"metadata": {"title": "t"}, "status": "experimental", "level": "low",
                     "logsource": {"product": "windows"},
                     "detection": {"s": {"process.command_line|re": "x" * n}, "condition": "s"}}
    target = T
    assert not preflight(doc(996), target) and preflight(doc(1000), target)


# ---------------------------------------------------------------- 5.0.0 final, content 1702 (F-089)
def _user_rule(rid, decoder, element="user"):
    return compile_xml(group(f'''
<rule id="{rid}" level="5"><decoded_as>{decoder}</decoded_as><{element}>^probe$</{element}>
  <description>p</description></rule>'''))[str(rid)]


def test_target_user_field_depends_on_the_program():
    """decoder/system-auth/0 keeps the user who ran su/sudo in user.name and the target elsewhere;
    "session opened for user X" no longer writes user.name at all."""
    for n, (dec, field) in enumerate({"su": "user.target.name", "sudo": "user.effective.name",
                                      "pam": "related.user", "sshd": "user.name"}.items()):
        sel = _user_rule(90600 + n, dec).doc["detection"]["selection"]
        assert [k for k in sel if "user" in k and k.split("|")[0] == field], (dec, sel)


def test_sshd_rules_cover_the_openssh_9_8_program_names():
    sel = _user_rule(90610, "sshd").doc["detection"]["selection"]
    assert sel["process.name"] == ["sshd", "sshd-session", "sshd-auth"]


def test_dpkg_status_is_read_from_the_new_decoder():
    """decoder/linux-dpkg/0 decodes install/upgrade/remove lines; "status ..." lines stay unclassified."""
    xml = '''<rule id="{}" level="5"><decoded_as>dpkg-decoder</decoded_as>
<field name="dpkg_status">{}</field><description>p</description></rule>'''
    res = compile_xml(group(xml.format(90620, "^install$") + xml.format(90621, "^status installed$")))
    doc = res["90620"].doc
    assert doc["logsource"]["product"] == "linux"
    assert doc["detection"]["selection"] == {"package.type": "deb", "process.name|exists": False,
                                             "event.action": "package-installed"}
    assert not res["90621"].accepted


def test_no_default_route_names_a_removed_integration():
    """Content 1702 removed wazuh-generic-1, -2, wazuh-wodle and windows-rules."""
    gone = {"wazuh-generic-1", "wazuh-generic-2", "wazuh-wodle", "windows-rules"}
    assert not gone & set(w5.DEFAULT_ROUTES.values())
    fresh = w5.W5Target(BASE)
    if "decoder:syslog" not in fresh.routes and not fresh.routes.get("fallback"):
        with pytest.raises(w5.Block) as e:
            fresh.route({"decoder": "syslog"})
        assert e.value.code == "ROUTE-UNRESOLVED"


def test_derive_reads_both_names_of_the_lookup_function(tmp_path):
    """The final decoders renamed get_key_in to lookup; the o365 RecordType table was lost until both were read."""
    import sys
    sys.path.insert(0, os.path.join(BASE, "tools"))
    import w5derive
    for fn in ("get_key_in", "lookup"):
        dec = {"id": "d", "name": "decoder/probe/0", "check": "$_tmp_json.integration == 'probe'",
               "definitions": {"tbl": {"1": "One"}},
               "normalize": [{"map": [{"_tmp.k": "to_string($_tmp_json.probe.Kind)"},
                                      {"event.code": f"{fn}($_tbl, $_tmp.k)"}]}]}
        dec["definitions"]["_tbl"] = dec["definitions"].pop("tbl")
        by = {"integration": [{"document": {"metadata": {"title": "probe"}, "decoders": ["d"]}}],
              "decoder": [{"document": dec}]}
        got = w5derive.derive(by, "probe", "probe", {"event.code"})["translations"]
        assert got["probe.Kind"]["table"] == {"1": "One"}, (fn, got)


def test_sca_previous_result_converts_and_says_which_agents_send_it():
    res = compile_xml('<group name="sca,">' + ('''<rule id="90630" level="9">
<field name="sca.check.result">^failed</field><field name="sca.check.previous_result">^passed</field>
<description>p</description></rule>''') + "</group>")["90630"]
    assert res.accepted, res.problems
    assert any(k.startswith("check.previous.result") for k in res.doc["detection"]["selection"])
    assert any(n.code == "PARTIAL-FIELD" and "Wazuh 4 agent" in n.message for n in res.notes)
