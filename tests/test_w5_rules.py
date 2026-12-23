"""Rules that are Wazuh 5 rules already. Synthetic rules only."""
import pytest

from sigmaforge import migrate
from sigmaforge.service import Converter, Workspace, detect_format

RULE = """id: 0f7c2a55-1111-4c2e-9a3b-000000000001
metadata:
  title: Example tool started
  author: {author}
  description: A synthetic rule.
detection:
  condition: selection
  selection:
    event.code: '1'
    process.executable|endswith: example.exe
enabled: true
level: high
logsource:
  product: windows-sysmon
mitre:
  tactic:
    id: [TA0002]
    name: [Execution]
  technique:
    id: [T1059]
    name: [Command and Scripting Interpreter]
  subtechnique:
    id: [T1059.001]
    name: [PowerShell]
status: stable
tags: [attack.execution, attack.t1059]
"""
SIGMA = "title: Example\nlogsource: {product: windows, category: process_creation}\ndetection:\n  s: {Image|endswith: x.exe}\n  condition: s\n"


@pytest.fixture(scope="module")
def conv():
    return Converter()


def test_it_is_told_apart_from_sigma():
    assert detect_format(RULE.format(author="Wazuh, Inc."), "r.yml") == "wazuh5"
    assert detect_format(SIGMA, "r.yml") == "sigma"


def test_it_is_read_with_its_techniques(conv):
    rules, _, errors = conv.read(RULE.format(author="Wazuh, Inc."), "wazuh5", "r.yml")
    assert not errors and rules[0].title == "Example tool started"
    assert rules[0].mitre == ["T1059", "T1059.001"] and rules[0].groups == ["execution"]


def test_it_passes_through_unchanged_and_is_not_counted(conv):
    space = Workspace(conv)
    space.load_text(RULE.format(author="Wazuh, Inc."), "wazuh.yml")
    space.load_text(RULE.format(author="Me").replace("Example tool", "My tool"), "mine.yml")
    space.load_text(SIGMA, "sigma.yml")
    done = space.migration()
    rows = {r["key"]: r for r in done.rows}
    assert rows["Example tool started"]["status"] == "native" and not rows["Example tool started"]["own"]
    assert rows["My tool started"]["own"] and rows["My tool started"]["id"] == "0f7c2a55-1111-4c2e-9a3b-000000000001"
    assert done.docs["Example tool started"] is space.rules[0].raw
    s = done.summary()
    assert s["native"] == 2 and s["can_alert"] == 1
    assert done.to_load()["rules"] == 1                      # only the converted Sigma rule needs loading
    assert "Example tool started" in space.coverage_page()


def test_it_is_not_converted_out_of_wazuh_5(conv):
    result = conv.convert(RULE.format(author="Wazuh, Inc."), "auto", "sigma")
    assert result.errors and "already" in result.errors[0] and not result.output


def test_a_document_of_the_wrong_shape_is_an_error(conv):
    _, _, errors = conv.read("metadata:\n  author: x\ndetection:\n  condition: s\n", "wazuh5", "r.yml")
    assert errors and "metadata.title" in errors[0]


def test_the_app_shows_it_as_it_is_and_exports_it_only_as_wazuh_5():
    from fastapi.testclient import TestClient
    from sigmaforge import api
    client = TestClient(api.app)
    client.post("/api/workspace/load", json={"files": [{"name": "w.yml", "content": RULE.format(author="Wazuh, Inc.")}],
                                             "replace": True})
    detail = client.get("/api/workspace/rule/0f7c2a55-1111-4c2e-9a3b-000000000001").json()
    assert detail["description"] == "Example tool started" and "process.executable|endswith" in detail["yaml"]
    assert client.get("/api/workspace/export/sigma").status_code == 400
    assert "Example tool started" in client.get("/api/workspace/export/wazuh5").text


def test_placeholder_techniques_are_no_claim():
    from sigmaforge.coverage import technique_ids
    assert technique_ids({"mitre": {"technique": {"id": "{{check.mitre.technique.id}}"}}}) == []
    assert technique_ids({"mitre": {"technique": {"id": "T1059"}, "subtechnique": {"id": ["t1059.001"]}}}) == ["T1059", "T1059.001"]


def test_wazuh_channel_products_are_scored(conv):
    """Wazuh 5.0.0's own rules name the channel as their product, such as windows-sysmon."""
    import yaml
    from sigmaforge import coverage
    attack, lsmap, scope = coverage.load_config(conv.base_dir)
    doc = yaml.safe_load(RULE.format(author="Wazuh, Inc.").replace("event.code: '1'", "event.code: '1'\n    event.dataset: sysmon"))
    for product, seen in (("windows-sysmon", True), ("no-such-integration", False)):
        doc["logsource"]["product"] = product
        result = coverage.compute([("r", doc)], attack, lsmap, {"platforms": ["Windows"]})
        assert (not result["mistagged"]) is seen, product
