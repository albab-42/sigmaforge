"""Regression tests for the Wazuh 5 compiler.

The expected shapes come from the Wazuh 5 source, not documentation:
OSQueryBackend.toLuceneRegex (anchors), SigmaModifierFacade (15 modifiers),
detector-settings.json (case-sensitive keyword tokenizer), and Wazuh 4's
os_regex charmap (OS_Match/OS_Regex are case-insensitive).
"""
import os, re
import pytest
from sigmaforge import w5
from sigmaforge.models import FieldMatch, Rule

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = w5.W5Target(BASE)
# The probes below are plain syslog rules. 5.0.0 final has no integration for those (F-089), so the
# tests route them the way an operator would in config/w5_routing.yml.
T.routes["decoder:syslog"] = "system-auth"


def lucene_form(rx: str) -> str:
    """Mirror of OSQueryBackend.toLuceneRegex: strip anchors, pad free ends."""
    start, end = rx.startswith("^"), rx.endswith("$") and not rx.endswith("\\$")
    body = rx[1 if start else 0: len(rx) - (1 if end else 0)]
    if start and end:
        return body
    return ("" if start else ".*") + "(" + body + ")" + ("" if end else ".*")


def backend_matches(rx: str, value: str) -> bool:
    """Whole-value, case-sensitive: what the percolator does with rule_analyzer."""
    return re.fullmatch(lucene_form(rx), value, re.S) is not None


def sigma(detection, category="process_creation", product="windows", **extra):
    doc = {"title": "t", "id": "5f1e8b33-1111-4a1a-9a1a-111111111111", "status": "test",
           "level": "high", "logsource": {"product": product, "category": category},
           "detection": detection}
    doc.update(extra)
    return w5.compile_all([("sigma", doc, "t")], T)[0]


def test_field_map_has_no_invalid_targets():
    assert T.map_errors == []


def test_contains_is_case_folded_and_matches_any_case():
    r = sigma({"sel": {"CommandLine|contains": "mimikatz"}, "condition": "sel"})
    rx = r.doc["detection"]["sel"]["process.command_line|re"]
    assert rx == "[mM][iI][mM][iI][kK][aA][tT][zZ]"
    assert backend_matches(rx, "c:\\tools\\MimiKatz.exe privilege::debug")
    assert not backend_matches(rx, "notepad.exe")


def test_endswith_anchors_and_escapes_backslash_and_dot():
    r = sigma({"sel": {"Image|endswith": "\\cmd.exe"}, "condition": "sel"})
    rx = r.doc["detection"]["sel"]["process.executable|re"]
    # literal dot and backslash as one-character classes: the 5.0.0 backend doubles
    # backslashes, so an escaped dot would arrive broken (F-024, VM probes R1/T4)
    assert rx.endswith("$") and "[.]" in rx and "[\\\\]" in rx
    assert backend_matches(rx, "C:\\WINDOWS\\SYSTEM32\\CMD.EXE")
    assert not backend_matches(rx, "C:\\Windows\\System32\\cmd.exe.bak")


def test_values_without_letters_stay_literal():
    r = sigma({"sel": {"EventID": 4688}, "condition": "sel"}, category=None, service="security")
    r = w5.compile_all([("sigma", {"title": "x", "status": "test", "level": "low",
                                   "logsource": {"product": "windows", "service": "security"},
                                   "detection": {"sel": {"EventID": 4688}, "condition": "sel"}}, "x")], T)[0]
    assert r.doc["detection"]["sel"] == {"event.code": "4688"}


def test_slash_values_enumerate_case_permutations_exactly():
    r = sigma({"sel": {"CommandLine|contains": " /c "}, "condition": "sel"})
    assert sorted(r.doc["detection"]["sel"]["process.command_line|contains"]) == [" /C ", " /c "]
    assert "CASE-ENUMERATED" in {n.code for n in r.notes}


def _noprofile_target():
    t = w5.W5Target(BASE)
    t.profile = {}
    return t


def test_negation_is_compensated_for_absent_fields_without_profile():
    doc = {"title": "t", "id": "5f1e8b33-1111-4a1a-9a1a-111111111111", "status": "test", "level": "high",
           "logsource": {"product": "windows", "category": "process_creation"},
           "detection": {"sel": {"Image|endswith": "\\a.exe"}, "filter": {"ParentImage|endswith": "\\b.exe"},
                         "condition": "sel and not filter"}}
    r = w5.compile_all([("sigma", doc, "t")], _noprofile_target())[0]
    assert any(n.code == "PROFILE-MISSING" for n in r.notes)
    det = r.doc["detection"]
    assert det["filter__absent_1"] == {"process.parent.executable|exists": False}
    assert "not filter or filter__absent_1" in det["condition"]


def test_negation_native_when_profile_says_so():
    """Round 2 §2.1 / F-022: the lab profile records `not X` true-when-absent (single field),
    so the redundant `exists: false` alternative is not emitted on the Sigma path."""
    assert T.quirk("negation_true_when_absent") is True
    r = sigma({"sel": {"Image|endswith": "\\a.exe"}, "filter": {"ParentImage|endswith": "\\b.exe"},
               "condition": "sel and not filter"})
    det = r.doc["detection"]
    assert not any(k.startswith("filter__absent") for k in det)
    assert "not filter" in det["condition"] and "__absent" not in det["condition"]
    assert any(n.code == "NEGATION-NATIVE" for n in r.notes)


def test_negation_multi_field_filter_follows_the_profile_scope():
    """VM batch 4571 measured a two-field filter (form N6), so this profile's scope is `any`. A
    profile that only verified one field keeps the alternatives."""
    import copy
    doc = {"title": "t", "logsource": {"product": "windows", "category": "process_creation"},
           "detection": {"sel": {"Image|endswith": "\\a.exe"},
                         "filter": {"ParentImage|endswith": "\\b.exe", "User": "SYSTEM"},
                         "condition": "sel and not filter"}}
    absent = lambda t: any(k.startswith("filter__absent")
                           for k in w5.compile_all([("sigma", doc, "t")], t)[0].doc["detection"])
    assert not absent(T)
    narrow = w5.W5Target(BASE)
    narrow.profile = copy.deepcopy(T.profile)
    narrow.profile["quirks"]["negation_true_when_absent"]["scope"] = "single-field"
    assert absent(narrow)


def test_category_is_made_explicit():
    r = sigma({"sel": {"Image|endswith": "\\a.exe"}, "condition": "sel"})
    assert r.doc["detection"]["sigmaforge_logsource"] == {"event.code": "1"}
    assert r.doc["detection"]["condition"].startswith("sigmaforge_logsource and (")


def test_unregistered_modifier_is_blocked_not_emitted():
    r = sigma({"sel": {"Image|fieldref": "ParentImage"}, "condition": "sel"})
    assert not r.accepted and r.problems[0].startswith("MODIFIER-UNSUPPORTED")


def test_re_i_is_encoded_not_passed_through():
    r = sigma({"sel": {"CommandLine|re|i": "abc.*def"}, "condition": "sel"})
    key = next(k for k in r.doc["detection"]["sel"])
    assert key == "process.command_line|re"          # never |re|i: the parser rejects it
    assert backend_matches(r.doc["detection"]["sel"][key], "xxABC123DEFxx")


def test_ip_prefix_becomes_cidr():
    r = sigma({"sel": {"DestinationIp|startswith": ["10.", "192.168."]}, "condition": "sel"},
              category="network_connection")
    assert r.doc["detection"]["sel"]["destination.ip|cidr"] == ["10.0.0.0/8", "192.168.0.0/16"]


def test_contains_and_endswith_on_one_field_merge_exactly():
    r = sigma({"sel": {"Image|contains": "\\temp\\", "Image|endswith": ".exe"}, "condition": "sel"})
    assert "process.executable|re|all" in r.doc["detection"]["sel"]


def test_osregex_dot_semantics():
    got, _ = w5.translate_regex(r"a\.b.c\d+", "osregex", fold=False)
    assert got == [r"a.b\.c[0-9]+"]          # OS_Regex: \. is any char, a bare dot is literal


def test_lookaround_is_blocked():
    with pytest.raises(w5.Block):
        w5.translate_regex(r"foo(?!bar)", "pcre", fold=False)


def test_top_level_alternation_is_split():
    got, _ = w5.translate_regex(r"^a|b$", "pcre", fold=False)
    assert got == ["^a", "b$"]               # the backend would anchor both branches


def test_wazuh4_level0_is_skipped_and_levels_map():
    r = Rule(id="1", title="parent", level=0, conditions=[FieldMatch("srcip", "equals", ["1.1.1.1"])])
    assert w5.compile_all([("wazuh-xml", r, "1")], T)[0].skipped
    assert w5._w4_level(12) == "high" and w5._w4_level(3) == "informational"


def test_preflight_rejects_product_with_space():
    r = sigma({"sel": {"Image": "x"}, "condition": "sel"})
    doc = dict(r.doc, logsource={"product": "bad name"})
    assert any("logsource.product" in p for p in w5.preflight(doc, T))


def test_compliance_groups_become_compliance_block():
    got = w5._w4_compliance(["pci_dss_10.2.4", "nist_800_53_AU.14", "gdpr_IV_35.7.d", "authentication_failed"])
    assert got == {"pci_dss": ["10.2.4"], "nist_800_53": ["AU-14"], "gdpr": ["IV_35.7.d"]}


def _det(r):
    return {k: v for k, v in r.doc["detection"].items() if k != "condition"} if r.doc else {}


def test_sysmon_eventtype_becomes_what_the_5_decoder_stores():
    """5.0.0 overwrites EventType: every Sysmon 13 is registry-value-modified (lab VM replay)."""
    r = sigma({"sel": {"EventType": "SetValue", "TargetObject|contains": "\\Run\\"}, "condition": "sel"},
              category="registry_set")
    assert _det(r)["sel"]["event.action"] == "registry-value-modified"
    r = sigma({"sel": {"EventType|contains": "Key"}, "condition": "sel"}, category="registry_event")
    assert sorted(_det(r)["sel"]["event.action"]) == ["RenameKey", "registry-key-created", "registry-key-deleted"]
    r = sigma({"sel": {"EventType": "DeleteValue"}, "condition": "sel"}, category="registry_delete")
    assert _det(r)["sel"]["event.action"] == "DeleteValue"


def test_eventtype_no_sysmon_value_admits_is_blocked():
    r = sigma({"sel": {"EventType": "NoSuchType"}, "condition": "sel"}, category="registry_set")
    assert not r.accepted and any("VALUE-NOT-EMITTED" in p for p in r.problems)


@pytest.mark.parametrize("value, pattern, op, lone", [
    ("C:\\\\Program Files", True, "re", True),        # one literal backslash between ':' and 'P'
    ("C:\\\\\\\\Program Files", True, "re", False),   # two: what 4.x stores
    ("\\\\cmd[.]exe$", True, "re", False),            # free left side matches the pair's second half
    ("txt\\:", False, "contains", True),
    ("\\cmd.exe", False, "endswith", False),
    ("\\\\windows\\\\ntds", False, "contains", False),
    ("C:\\Windows", False, "equals", True),
    ("[Cc]\\\\\\:\\\\\\\\[Uu]sers", True, "re", True),   # `[Cc]\\\:` asks for C, one backslash, ':'
])
def test_lone_backslash_is_one_4x_could_never_match(value, pattern, op, lone):
    assert w5._lone_backslash(value, pattern, op) is lone


def test_exact_term_rewrite_keeps_a_second_test_on_the_field():
    r = sigma({"sel": {"CommandLine|contains": "notify", "CommandLine": "123"}, "condition": "sel"})
    sel = _det(r)["sel"]
    assert "process.command_line|re" in sel and sel.get("process.command_line") == "123", sel


@pytest.mark.parametrize("value, pattern, out", [
    ('name=\\"domain admins\\"', False, 'name="domain admins"'),   # 4.x stores a quote as \"
    ('\\\\\\"C:\\\\\\\\x', False, '\\"C:\\\\x'),                   # an escaped backslash, then a quote
    ('\\\\\\"C:', True, '\\"C:'),                                  # pattern: `\\` + `\"` is the quote's escape
    ('\\\\\\\\x', True, '\\\\x'),
])
def test_wazuh4_quote_escape_is_undone(value, pattern, out):
    """Real 4.x alerts: 281 of 281 quotes in Windows values are stored as \\" (alerts sample)."""
    assert w5._halve_backslashes(value, pattern) == out
    assert not w5._lone_backslash(value, pattern, "contains")
