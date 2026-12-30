"""ATT&CK coverage scoring. Every rule, technique and log line here is made up."""
import json, os, sys
import pytest
from sigmaforge import coverage as c

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))
import coverage_layer  # noqa: E402

SYS, SEC, TEXT, NET = "WinEventLog:Sysmon", "WinEventLog:Security", "linux:syslog", "NSM:Flow"
LSMAP = {"sources": {
    SYS: {"products": ["windows"], "dataset": "sysmon", "event_code_field": "event.code", "platform": "Windows",
          "decoder_hint": ["windows_eventchannel"], "channel": "Sysmon/Op", "events_configured": True},
    SEC: {"products": ["windows"], "dataset": "security", "event_code_field": "event.code", "platform": "Windows",
          "decoder_hint": ["windows_eventchannel"], "channel": "Security"},
    "auditd:SYSCALL": {"products": ["auditd"], "event_code_field": "event.code", "codes": ["SYSCALL"],
                       "decoder_hint": ["auditd"], "platform": "Linux"},
    TEXT: {"products": ["system-auth"], "decoder_hint": ["sshd"], "platform": "Linux"},
    NET: {"products": ["zeek"], "decoder_hint": ["zeek*"]}},
    "aliases": {"linuxsyslog": TEXT},
    "equivalent_events": [[[SYS, "1"], [SEC, "4688"]]],
    "defining_events": {SEC: {"4720": ["T10"]}}}
SCOPE = {"platforms": ["Windows", "Linux"], "specific_event_max_techniques": 1}


def src(name, *codes):
    return {"name": name, "channel": "EventCode=" + ", ".join(codes) if codes else "words", "event_codes": list(codes)}


def tech(tid, *sources, platform="Windows", terms=(), strong=(), tactics=("execution",), groups=(), parent=None):
    return {"id": tid, "name": "Name " + tid, "tactics": list(tactics), "platforms": [platform], "is_subtechnique": bool(parent),
            "parent": parent, "terms": list(terms), "strong_terms": list(strong), "groups": list(groups), "software_count": 0,
            "strategies": [{"id": "DET", "name": "s", "analytics": [
                {"id": "AN" + tid, "platforms": [platform], "text": "t", "mutable": [], "log_sources": list(sources)}]}]}


def attack(*techs):
    return {"attack_version": "20.1", "notice": "n", "tactics": {"execution": {"id": "TA0002", "name": "Execution"}}, "techniques": list(techs),
            "groups": {"G1": {"name": "a", "sectors": ["telecom"]}, "G2": {"name": "b", "sectors": []}}}


def rule(rid, sel, product="windows", claims=(), condition="selection", **blocks):
    doc = {"metadata": {"title": rid}, "level": "high", "logsource": {"product": product},
           "detection": {"selection": sel, **blocks, "condition": condition}}
    if claims:
        doc["mitre"] = {"technique": {"id": list(claims), "name": list(claims)}}
    return rid, doc


def win(code, n=1, channel="Sysmon/Op"):
    return [channel, code, n]


def telemetry(*events, decoders=("windows_eventchannel", "sshd", "auditd")):
    return {"decoders": {d: 10 for d in decoders}, "events": list(events)}


ALL = telemetry(win("1"), win("11"), win("4688", channel="Security"), win("4720", channel="Security"), ["auditd", "SYSCALL", 1])


def one(rules, technique, tel=ALL, scope=SCOPE, evidence=None, extra=()):
    r = c.compute(rules, attack(technique, *extra), LSMAP, scope, tel, evidence)
    t = r["techniques"][0]
    return t["analytics"][0], t, r


def test_a_tag_alone_never_covers():
    a, t, r = one([rule("r", {"message|re": "x"}, product="docker", claims=["T1"])], tech("T1", src(SYS, "1")))
    assert (a["tier"], a["status"], t["satisfied"], t["claimed_by"]) == (0, "rule_gap", 0, ["r"])
    assert r["mistagged"][0]["claims"] == ["T1"]


def test_right_event_wrong_behaviour_is_a_gap():
    """One rule on Sysmon 1 must not satisfy every technique that lists Sysmon 1."""
    r = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.command_line|re": "[wW][hH][oO][aA][mM][iI]"})
    a, _, _ = one([r], tech("T1", src(SYS, "1"), terms=["certutil"]))
    assert (a["tier"], a["status"], a["review"]) == (2, "rule_gap", False)
    assert "none looks for this behaviour" in a["why"]


def test_value_counts_when_the_rule_also_claims_the_technique():
    sel = {"event.dataset": "sysmon", "event.code": "1", "process.command_line|re": "[cC][eE][rR][tT][uU][tT][iI][lL][.][eE][xX][eE]"}
    t = tech("T1", src(SYS, "1"), terms=["certutil"])
    a, _, _ = one([rule("r", sel, claims=["T1"])], t)
    assert (a["tier"], a["status"], a["rules"][0]["basis"], a["rules"][0]["terms"]) == (3, "satisfied", "value", ["certutil"])
    assert one([rule("r", sel)], t)[0]["status"] == "rule_gap"
    strong = tech("T1", src(SYS, "1"), terms=["certutil"], strong=["certutil"])
    assert one([rule("r", sel)], strong)[0]["status"] == "satisfied"


def test_claim_with_the_right_event_but_no_matching_value_waits_for_review():
    r = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.command_line|re": "zzzz"}, claims=["T1"])
    t = tech("T1", src(SYS, "1"), terms=["certutil"])
    a, _, res = one([r], t, extra=[tech("T2", src(SYS, "1"))])
    assert a["review"] and a["status"] == "rule_gap" and res["totals"]["needs_review"] == 1
    a, _, _ = one([r], t, scope={**SCOPE, "confirmed": [{"analytic": "ANT1", "rule": "r"}]}, extra=[tech("T2", src(SYS, "1"))])
    assert a["status"] == "satisfied" and a["rules"][0]["basis"] == "confirmed"


def test_a_value_in_an_exclusion_is_not_an_observation():
    r = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.name": "other"}, claims=["T1"],
             condition="selection and not filter_1", filter_1={"process.command_line|re": "certutil"})
    assert one([r], tech("T1", src(SYS, "1"), terms=["certutil"]), extra=[tech("T2", src(SYS, "1"))])[0]["tier"] == 2


def test_dataset_and_event_code_must_both_match():
    t = tech("T1", src(SYS, "1"), terms=["certutil"], strong=["certutil"])
    sel = lambda ds, code: {"event.dataset": ds, "event.code": code, "process.name": "certutil.exe"}
    assert one([rule("r", sel("application", "1"))], t)[0]["tier"] == 0
    assert one([rule("r", sel("sysmon", "11"))], t)[0]["tier"] == 1
    assert one([rule("r", sel("sysmon", ["11", "1"]))], t)[0]["tier"] == 3


def test_no_event_code_test_means_the_rule_sees_every_event():
    t = tech("T1", src(SYS, "1"), terms=["certutil"], strong=["certutil"])
    assert one([rule("r", {"event.dataset": "sysmon", "process.name": "certutil.exe"})], t)[0]["tier"] == 3
    assert one([rule("r", {"event.dataset": "sysmon", "log.level": "error"})], t)[0]["tier"] == 1


def test_process_creation_is_the_same_event_from_either_sensor():
    r = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.name": "mshta.exe"})
    assert one([r], tech("T1", src(SEC, "4688"), strong=["mshta"]))[0]["status"] == "satisfied"


def test_an_event_that_is_the_behaviour_needs_nothing_more():
    r = rule("r", {"event.dataset": "security", "event.code": "4720"})
    a, _, _ = one([r], tech("T10", src(SEC, "4720")))
    assert (a["status"], a["rules"][0]["basis"]) == ("satisfied", "event")
    assert one([r], tech("T11", src(SEC, "4720")))[0]["status"] == "rule_gap"


def test_a_rare_event_does_not_spread_from_the_claimed_parent_to_its_children():
    r = rule("r", {"event.dataset": "security", "event.code": "5136"}, claims=["T1"])
    res = c.compute([r], attack(tech("T1", src(SEC, "5136")), tech("T1.001", src(SEC, "5136"), parent="T1")), LSMAP,
                    {**SCOPE, "specific_event_max_techniques": 7}, ALL)
    assert [t["satisfied"] for t in res["techniques"]] == [1, 0]


def test_a_claimed_parent_does_not_lend_its_children_their_weak_words():
    r = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.name": "cscript.exe"}, claims=["T1"])
    weak = attack(tech("T1", src(SYS, "1")), tech("T1.001", src(SYS, "1"), parent="T1", terms=["cscript"]))
    strong = attack(tech("T1", src(SYS, "1")), tech("T1.001", src(SYS, "1"), parent="T1", strong=["cscript"]))
    assert [t["satisfied"] for t in c.compute([r], weak, LSMAP, SCOPE, ALL)["techniques"]][1] == 0
    assert [t["satisfied"] for t in c.compute([r], strong, LSMAP, SCOPE, ALL)["techniques"]][1] == 1


def test_an_unclaimed_strong_term_must_be_what_the_rule_is_built_on():
    t = tech("T1", src(SYS, "1"), strong=["mshta"])
    many = ["cmd.exe", "powershell.exe", "mshta.exe", "rundll32.exe", "wscript.exe"]
    listed = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.name": many, "process.parent.name": "w3wp.exe"})
    built = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.name": "mshta.exe", "process.command_line|contains": "http"})
    claimed = rule("r", {"event.dataset": "sysmon", "event.code": "1", "process.name": many}, claims=["T1"])
    assert one([listed], t)[0]["tier"] == 2
    assert one([built], t)[0]["tier"] == 3
    assert one([claimed], tech("T1", src(SYS, "1"), terms=["mshta"]))[0]["tier"] == 3


def test_detected_on_any_events_needs_the_claim_and_a_word():
    t = tech("T1", src(SYS, "10"), terms=["keystrokes"])           # the analytic asks for Sysmon 10
    script = {"event.dataset": "powershell-operational", "event.code": "4104", "message|contains": "keystrokes logged"}
    claimed = c.compute([rule("r", script, claims=["T1"])], attack(t), LSMAP, SCOPE, ALL)
    assert claimed["techniques"][0]["satisfied"] == 0
    assert [d["basis"] for d in claimed["techniques"][0]["detected_by"]] == ["claim"]
    assert claimed["totals"]["techniques_detected"] == 1 and claimed["totals"]["techniques_detected_elsewhere"] == 1
    assert claimed["totals"]["techniques_detected_analytic"] == 0
    for r in (rule("r", script), rule("r", {**script, "message|contains": "other"}, claims=["T1"])):   # no claim, no word
        assert c.compute([r], attack(t), LSMAP, SCOPE, ALL)["techniques"][0]["detected_by"] == []


def test_a_sub_technique_claim_detects_its_parent_and_an_analytic_credit_counts():
    sub = rule("s", {"event.dataset": "sysmon", "event.code": "1", "message|contains": "keystrokes"}, claims=["T1.001"])
    res = c.compute([sub], attack(tech("T1", src(SYS, "10"), terms=["keystrokes"]),
                                  tech("T1.001", src(SYS, "1"), parent="T1", terms=["keystrokes"])), LSMAP, SCOPE, ALL)
    assert [[d["basis"] for d in t["detected_by"]] for t in res["techniques"]] == [["claim"], ["analytic"]]


def test_auditd_record_type_is_the_event_code():
    t = tech("T1", src("auditd:SYSCALL"), platform="Linux", strong=["useradd"])
    assert one([rule("r", {"event.code|re": "[aA][nN][oO][mM]_", "process.name": "useradd"}, product="auditd")], t)[0]["tier"] == 1
    assert one([rule("r", {"event.code": "SYSCALL", "process.name": "useradd"}, product="auditd")], t)[0]["tier"] == 3


def test_prose_channel_never_reaches_the_channel_tier_by_itself():
    t = tech("T1", src(TEXT), platform="Linux", terms=["sshd"])
    a, _, _ = one([rule("r", {"message|re": "other"}, product="system-auth")], t)
    assert a["tier"] == 1 and "in words here, not by code" in a["why"]


def test_telemetry_gap_leaves_the_feasible_denominator_and_unknown_does_not():
    r = c.compute([rule("r", {"event.dataset": "security", "event.code": "4720"})],
                  attack(tech("T10", src(SEC, "4720")), tech("T2", src(NET)), tech("T3", src("made:up"))), LSMAP, SCOPE, ALL)
    assert [t["analytics"][0]["status"] for t in r["techniques"]] == ["satisfied", "telemetry_gap", "unknown"]
    n = r["totals"]
    assert (n["satisfied"], n["telemetry_gap"], n["unknown"], n["rule_gap"], n["analytics_total"]) == (1, 1, 1, 0, 3)
    assert (n["coverage_feasible"], n["coverage_raw"]) == (50.0, 33.3)
    assert r["unmapped_sources"] == [{"name": "made:up", "references": 1}]


def test_a_rule_whose_own_events_are_not_collected_does_not_cover():
    """The analytic is feasible through Sysmon 1, but the rule reads Sysmon 10, which nobody collects."""
    r = rule("r", {"event.dataset": "sysmon", "event.code": "10", "process.name": "dumper.exe"}, claims=["T1"])
    a, t, res = one([r], tech("T1", src(SYS, "10"), src(SYS, "1"), terms=["dumper"]))
    assert (a["tier"], a["status"], t["satisfied"], t["satisfied_without_telemetry"]) == (3, "rule_gap", 0, 1)
    assert "Sysmon 10) were not seen" in a["why"] and res["totals"]["rule_without_its_telemetry"] == 1


def test_rare_event_missing_from_a_sample_is_flagged_not_excluded():
    r = rule("r", {"event.dataset": "security", "event.code": "4720"})
    a, _, res = one([r], tech("T10", src(SEC, "4720")), tel=telemetry(win("4688", channel="Security")))
    assert (a["status"], a["telemetry"], res["totals"]["event_not_in_sample"]) == ("satisfied", "unseen", 1)
    assert "not in the sample" in a["why"]


def test_evidence_lifts_only_a_behaviour_match():
    hit = rule("hit", {"event.dataset": "security", "event.code": "4720"})
    miss = rule("miss", {"event.dataset": "sysmon", "event.code": "1", "process.name": "x"})
    assert one([hit], tech("T10", src(SEC, "4720")), evidence={"hit": 3})[0]["tier_name"] == "validated"
    assert one([miss], tech("T1", src(SYS, "1")), evidence={"miss": 3})[0]["tier"] == 2


def test_scope_and_priority():
    t = tech("T1", src(SYS, "1"), groups=["G1", "G2"], tactics=["impact"])
    scope = {**SCOPE, "platforms": ["Linux"], "priority": {"tactic_weights": {"impact": 2}, "sectors": ["telecom"]}}
    a, row, r = one([], t, scope=scope)
    assert a["status"] == "out_of_scope" and not row["in_scope"] and r["totals"]["analytics_total"] == 0
    assert r["totals"]["coverage_feasible"] is None
    assert (row["groups"], row["groups_all"], row["priority"]) == (1, 2, 4.0)


def test_automatic_platforms_come_from_the_telemetry():
    scope = {"platforms": "auto"}
    assert one([], tech("T1", src(SYS, "1")), scope=scope)[2]["scope"]["platforms"] == ["Linux", "Windows"]
    assert one([], tech("T1", src(SYS, "1")), scope=scope, tel=telemetry(decoders=["sshd"]))[2]["scope"]["platforms"] == ["Linux"]


def test_without_telemetry_the_scope_is_what_the_rules_read():
    r = rule("r", {"event.dataset": "security", "event.code": "4720"})
    a, _, res = one([r], tech("T10", src(SEC, "4720")), scope={"platforms": "auto"}, tel=None)
    assert res["scope"]["platforms"] == ["Windows"] and a["status"] == "satisfied" and a["telemetry"] == "unknown"
    assert res["totals"]["telemetry_gap"] == res["totals"]["unknown"] == 0
    with pytest.raises(ValueError, match="found none"):
        one([], tech("T1", src(SYS, "1")), scope={"platforms": "auto"}, tel=None)


def test_inventory_keeps_no_log_content():
    win_line = {"decoder": {"name": "windows_eventchannel"}, "full_log": json.dumps(
        {"win": {"system": {"channel": "Security", "eventID": "4625", "computer": "SECRET-HOST"}}})}
    lines = [json.dumps(win_line), json.dumps({"decoder": {"name": "auditd"}, "data": {"audit": {"type": "SYSCALL", "exe": "SECRET"}}}),
             "not json", json.dumps({"decoder": {"name": "sshd"}, "full_log": "SECRET", "agent": {"name": "SECRET"}})]
    inv = c.inventory(lines)
    assert inv["decoders"] == {"windows_eventchannel": 1, "auditd": 1, "sshd": 1}
    assert inv["events"] == [["Security", "4625", 1], ["auditd", "SYSCALL", 1]] and "SECRET" not in json.dumps(inv)


def test_literal_reads_case_enumerated_patterns():
    assert c.literal("[cC][mM][dD][.][eE][xX][eE]$") == "cmd.exe "
    assert c.rule_words("[\\\\](([cC]|[wW])[sS][cC][rR][iI][pP][tT])[.][eE][xX][eE]", True) == {"script"}


def test_shipped_map_is_valid():
    _, lsmap, _ = c.load_config(BASE)
    with open(os.path.join(BASE, "config", "wcs_fields.json"), encoding="utf-8") as handle:
        assert c.check_map(lsmap, json.load(handle)["fields"], c.known_products(BASE)) == []
    bad = {**lsmap, "sources": {"X": {"products": ["nope"], "event_code_field": "winlog.event_id"}}, "aliases": {}}
    assert len(c.check_map(bad, {"event.code": 1}, {"windows"})) >= 2
    with open(os.path.join(BASE, "config", "coverage_scope.yml"), encoding="utf-8") as handle:      # not a local copy
        import yaml
        scope = yaml.safe_load(handle)
    assert scope["platforms"] == "auto" and scope["confirmed"] == []


def test_navigator_layers_stay_separate_and_grey_what_is_out_of_scope():
    r = c.compute([rule("r", {"event.dataset": "security", "event.code": "4720"}, claims=["T2"])],
                  attack(tech("T10", src(SEC, "4720")), tech("T2", src(SYS, "1")), tech("T3", src(SYS, "1"), platform="macOS")),
                  LSMAP, SCOPE, ALL)
    logic, claimed = coverage_layer.logic_layer(r), coverage_layer.claimed_layer(r)
    assert logic["versions"] == {"attack": "20.1", "layer": "4.5", "navigator": "5.0.0"}
    rows = {t["techniqueID"]: t for t in logic["techniques"]}
    assert rows["T10"]["score"] == 100 and rows["T2"]["score"] == 0
    assert "score" not in rows["T3"] and rows["T3"]["color"] == coverage_layer.GREY and not rows["T3"]["enabled"]
    assert [t["techniqueID"] for t in claimed["techniques"]] == ["T2"]


def test_cli_writes_everything(tmp_path, capsys):
    import coverage as cli
    import yaml
    (tmp_path / "in" / "rules").mkdir(parents=True)
    _, doc = rule("r", {"event.dataset": "security", "event.code": "4720"})
    (tmp_path / "in" / "rules" / "r.yml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    line = {"decoder": {"name": "windows_eventchannel"}, "data": {"win": {"system": {"channel": "Security", "eventID": "4720"}}}}
    (tmp_path / "t.jsonl").write_text(json.dumps(line), encoding="utf-8")
    assert cli.main([str(tmp_path / "in"), "--telemetry", str(tmp_path / "t.jsonl"), "-o", str(tmp_path / "out"), "--layer"]) == 0
    assert {p.name for p in (tmp_path / "out").iterdir()} == {"coverage.json", "telemetry.json", "gaps.csv", "techniques.csv",
                                                             "layer-logic.json", "layer-claimed.json", "layer-detected.json"}
    out = capsys.readouterr().out
    assert "platforms: Windows" in out and "minus" in out
    assert cli.cell("") == "" and cli.cell("=1+1") == "'=1+1" and cli.cell(-3) == "-3"


def test_html_is_self_contained_and_a_title_cannot_break_out():
    from sigmaforge import coverage_html
    rid, doc = rule("r", {"event.dataset": "security", "event.code": "4720"})
    doc["metadata"]["title"] = "</script><script>alert(1)</script>"
    page = coverage_html.render(c.compute([(rid, doc)], attack(tech("T10", src(SEC, "4720"))), LSMAP, SCOPE, ALL),
                                attack())
    assert "alert(1)</script>" not in page and page.count("</script>") == 2
    assert "src=" not in page and "@import" not in page and "url(" not in page and "innerHTML" not in page
    policy = coverage_html.policy(page)
    assert policy in page and "unsafe-inline" not in page and policy.count("sha256-") == 2
    data = page.split('type="application/json">')[1].split("</script>")[0]
    assert json.loads(data)["rules"]["r"]["title"].startswith("</script>")


def test_an_event_seen_in_any_sample_is_collected():
    """Sysmon 8 is only in the second sample, so reading the first one alone called it missing."""
    merged = c.merge_inventories([telemetry(win("1", 5), decoders=["windows_eventchannel"]), telemetry(win("8"), win("1", 2))])
    assert ["Sysmon/Op", "1", 7] in merged["events"] and ["Sysmon/Op", "8", 1] in merged["events"]
    assert merged["decoders"]["windows_eventchannel"] == 20


def test_evidence_for_older_logic_does_not_count():
    rid, doc = rule("r", {"event.code": "1"})
    same = {"per_rule": [{"rule": "r", "positives": {"fired": 2}, "detection": c.fingerprint(doc)}]}
    assert c.load_evidence(same, [(rid, doc)]) == ({"r": 2}, [])
    old = {"per_rule": [{"rule": "r", "positives": {"fired": 2}, "detection": "other"}, {"rule": "gone", "positives": {"fired": 1}}]}
    assert c.load_evidence(old, [(rid, doc)]) == ({}, ["r"])
    assert c.fingerprint(doc) == c.fingerprint({**doc, "tags": ["x"], "metadata": {"title": "renamed"}})


def test_app_serves_the_page_for_the_loaded_rules():
    from fastapi.testclient import TestClient
    from sigmaforge import api
    xml = ("<group name='windows,'><rule id='100900' level='8'><field name='win.system.channel'>^Security$</field>"
           "<field name='win.system.eventID'>^4720$</field><description>made up</description></rule></group>")
    client = TestClient(api.app)
    assert client.post("/api/workspace/load", json={"files": [{"name": "local.xml", "content": xml}]}).status_code == 200
    answer = client.get("/api/migration/coverage")
    api.workspace.clear()
    assert answer.status_code == 200 and answer.headers["content-type"].startswith("text/html")
    policy = answer.headers["content-security-policy"]
    assert "unsafe-inline" not in policy and "sha256-" in policy and "frame-ancestors 'none'" in policy
    assert "ATT&amp;CK use-case coverage" in answer.text
    assert "default-src 'self'" in client.get("/api/health").headers["content-security-policy"]
