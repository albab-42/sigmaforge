"""ATT&CK tables: the pinned version, and what happens to rules tagged with names it retired."""
import json, os, sys
import pytest
from sigmaforge import w5

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))
import attack_sync  # noqa: E402

T = w5.W5Target(BASE)


def tagged(*tags):
    doc = {"title": "t", "id": "5f1e8b33-1111-4a1a-9a1a-111111111111", "status": "test", "level": "high",
           "logsource": {"product": "windows", "category": "process_creation"}, "tags": list(tags),
           "detection": {"sel": {"CommandLine|contains": "x"}, "condition": "sel"}}
    r = w5.compile_all([("sigma", doc, "t")], T)[0]
    return r.doc, {n.code for n in r.notes}


def test_tables_are_v20_1_with_fifteen_tactics():
    assert T.mitre["attack_version"] == "20.1"
    assert len(T.mitre["tactics"]) == 15 and "defense-evasion" not in T.mitre["tactics"]
    assert T.mitre["tactics"]["stealth"] == {"id": "TA0005", "name": "Stealth"}
    assert T.mitre["tactics"]["defense-impairment"] == {"id": "TA0112", "name": "Defense Impairment"}
    assert len(T.mitre["techniques"]) == 706


def test_defense_evasion_resolves_by_the_rules_own_technique():
    doc, notes = tagged("attack.defense-evasion", "attack.t1036.005")         # masquerading
    assert doc["mitre"]["tactic"] == {"id": ["TA0005"], "name": ["Stealth"]}
    assert doc["tags"] == ["attack.stealth", "attack.t1036.005"] and "ATTACK-TACTIC-SPLIT" in notes
    doc, _ = tagged("attack.defense_evasion", "attack.t1112")                  # modify registry, underscore spelling
    assert doc["mitre"]["tactic"]["id"] == ["TA0112"]


def test_defense_evasion_can_resolve_to_both_tactics():
    doc, _ = tagged("attack.defense-evasion", "attack.t1036", "attack.t1112")
    assert doc["mitre"]["tactic"]["id"] == ["TA0005", "TA0112"]


@pytest.mark.parametrize("tags", [["attack.defense-evasion"], ["attack.defense-evasion", "attack.t1059.001"]])
def test_unresolvable_defense_evasion_is_noted_and_never_guessed(tags):
    doc, notes = tagged(*tags)
    assert "ATTACK-TACTIC-UNRESOLVED" in notes
    assert "tactic" not in (doc.get("mitre") or {})
    assert "attack.defense-evasion" in doc["tags"]


def test_retired_technique_becomes_its_successor():
    doc, notes = tagged("attack.defense-evasion", "attack.t1562.001")
    assert doc["mitre"]["technique"]["id"] == ["T1685"]
    assert doc["mitre"]["tactic"]["id"] == ["TA0112"]
    assert doc["tags"] == ["attack.defense-impairment", "attack.t1685"] and "ATTACK-ID-RETIRED" in notes


def test_every_successor_and_split_target_exists():
    m = T.mitre
    assert all(new in m["techniques"] for new in m["retired_techniques"].values())
    assert not set(m["retired_techniques"]) & set(m["techniques"])
    assert all(t in m["tactics"] for new in m["retired_tactics"].values() for t in new)
    assert not [t for t, tac in m["technique_tactics"].items() if {"stealth", "defense-impairment"} <= set(tac)]


def test_current_tags_are_left_alone():
    doc, notes = tagged("attack.execution", "attack.t1059.001")
    assert doc["tags"] == ["attack.execution", "attack.t1059.001"]
    assert not [n for n in notes if n.startswith("ATTACK-")]


@pytest.mark.parametrize("channel,codes", [
    ("EventCode=1", ["1"]), ("EventCode=3, 22", ["3", "22"]), ("EventCode=4663, 4670, 4656", ["4663", "4670", "4656"]),
    ("EventID=4688", ["4688"]), ("execve", []), (None, []), ("WMI Object Creation Events", []),
    ("System shutdowns due to bugcheck (Event ID 1001) or watchdog timer expirations", [])])
def test_event_codes(channel, codes):
    assert attack_sync.event_codes(channel) == codes


def test_build_follows_chains_and_ignores_dead_objects():
    ext = lambda i: [{"source_name": "mitre-attack", "external_id": i}]
    ph = lambda t: [{"kill_chain_name": "mitre-attack", "phase_name": t}]
    pat = lambda n, i, **k: dict({"type": "attack-pattern", "id": f"attack-pattern--{n}", "name": n,
                                  "external_references": ext(i), "kill_chain_phases": ph("stealth")}, **k)
    rel = lambda s, k, t: {"type": "relationship", "id": f"relationship--{s}{t}", "relationship_type": k,
                           "source_ref": s, "target_ref": t}
    ana = lambda n, **k: dict({"type": "x-mitre-analytic", "id": f"x-mitre-analytic--{n}", "name": n, "description": "d",
                               "external_references": ext(f"AN{n}"), "x_mitre_platforms": ["Windows"],
                               "x_mitre_log_source_references": [{"name": "Src ", "channel": "EventCode=1"}]}, **k)
    bundle = {"objects": [
        {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "9"},
        {"type": "x-mitre-tactic", "id": "t1", "name": "Stealth", "x_mitre_shortname": "stealth",
         "external_references": ext("TA0005")},
        pat("a", "T1", revoked=True), pat("b", "T2", revoked=True), pat("c", "T3"), pat("d", "T4", x_mitre_deprecated=True),
        rel("attack-pattern--a", "revoked-by", "attack-pattern--b"), rel("attack-pattern--b", "revoked-by", "attack-pattern--c"),
        ana("1"), ana("2", x_mitre_deprecated=True),
        {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--1", "name": "s",
         "external_references": ext("DET1"), "x_mitre_analytic_refs": ["x-mitre-analytic--1", "x-mitre-analytic--2"]},
        rel("x-mitre-detection-strategy--1", "detects", "attack-pattern--c"),
        {"type": "intrusion-set", "id": "intrusion-set--1", "name": "g", "external_references": ext("G1"),
         "description": "targets telecommunications"}, rel("intrusion-set--1", "uses", "attack-pattern--c")]}
    mitre, cov = attack_sync.build(bundle)
    assert mitre["retired_techniques"] == {"T1": "T3", "T2": "T3"} and mitre["deprecated_techniques"] == ["T4"]
    assert [t["id"] for t in cov["techniques"]] == ["T3"] and cov["techniques"][0]["groups"] == ["G1"]
    assert cov["techniques"][0]["strategies"][0]["analytics"][0]["log_sources"] == [
        {"name": "Src", "channel": "EventCode=1", "event_codes": ["1"]}]
    assert cov["counts"]["analytics_in_bundle"] == 2 and cov["counts"]["analytics_on_active_techniques"] == 1
    assert cov["groups"]["G1"]["sectors"] == ["telecom"]


def test_wrong_checksum_stops_the_sync(tmp_path):
    f = tmp_path / "b.json"
    f.write_text(json.dumps({"objects": []}))
    with pytest.raises(SystemExit, match="checksum mismatch"):
        attack_sync.main(["--bundle", str(f), "--out", str(tmp_path)])
    assert sorted(x.name for x in tmp_path.iterdir()) == ["b.json"]
