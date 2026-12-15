"""The 4.0 release: migration engine, API, archive loading, linter and graph fixes.

Synthetic rules only. Nothing here comes from a customer's ruleset.
"""

import csv
import io
import json
import os
import re
import tarfile
import zipfile

import pytest
import yaml

from sigmaforge import api, migrate, service
from sigmaforge.cli import main as cli
from sigmaforge.graph import find_cycles
from sigmaforge.service import Converter, Workspace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rule(rid, body, level=10, attrs=""):
    return f'<rule id="{rid}" level="{level}" {attrs}>{body}<description>rule {rid}</description></rule>'


def group(*rules, name="local,"):
    return f'<group name="{name}">{"".join(rules)}</group>'


CERTUTIL = rule(130100, '<if_sid>61603</if_sid><field name="win.eventdata.image" type="pcre2">(?i)certutil</field>')
BRUTE = rule(130101, "<if_matched_sid>5710</if_matched_sid>", attrs='frequency="8" timeframe="120"')
META = rule(130102, '<if_sid>61603</if_sid><field name="rule.mitre.id">T1105</field>')
SILENT = rule(130103, '<if_sid>61603</if_sid><field name="win.eventdata.image">x</field>', level=0)
MIXED = group(CERTUTIL, BRUTE, META, SILENT)


@pytest.fixture(scope="module")
def converter():
    return Converter()


def space(converter, *texts):
    ws = Workspace(converter)
    for n, text in enumerate(texts):
        ws.load_text(text, f"local_{n}.xml")
    return ws


# ------------------------------------------------------------------- reader (F-079)


@pytest.mark.parametrize("pattern, closes", [
    (r"E:\\", True),          # the second backslash is escaped, so the tag really closes
    (r"E:\\\\", True),
    (r"a\<b", False),         # one backslash: the bracket is part of the pattern
    (r"a\\\<b", False),
])
def test_backslashes_before_a_bracket(converter, pattern, closes):
    text = group(rule(130200, f'<field name="win.eventdata.x" type="pcre2">{pattern}</field>'), CERTUTIL)
    rules, _, errors = converter.read(text, "wazuh-xml", "a.xml")
    assert not errors
    assert [r.id for r in rules] == ["130200", "130100"]
    assert ("<" in rules[0].conditions[0].values[0]) is not closes


def test_stock_index_has_the_sysmon_process_rules(converter):
    """All 82 were missing while the reader gave up on their file."""
    assert converter.stock.has("92000") and converter.stock.has("92078")
    assert len(converter.stock) > 4480


# ---------------------------------------------------------------------- migration


def test_every_rule_lands_in_one_class(converter):
    done = space(converter, MIXED).migration()
    assert {r["id"]: r["status"] for r in done.rows} == {
        "130100": "converted", "130101": "gap", "130102": "defect", "130103": "silent"}
    s = done.summary()
    assert s["counts"] == {"converted": 1, "monitor": 0, "todo": 0, "gap": 1, "defect": 1}
    assert s["can_alert"] == 3 and s["silent"] == 1 and s["share"] == 33.3 and s["share_expressible"] == 100.0
    assert {r["key"] for r in s["reasons"]} == {"correlation", "meta"}
    assert set(done.docs) == {"130100"}


def test_every_reason_explains_itself():
    for key, (cls, label, what, todo) in migrate.REASONS.items():
        assert cls in migrate.CLASSES and label and what.endswith(".") and todo.endswith("."), key
    assert set(migrate._BY_CODE.values()) <= set(migrate.REASONS)


def test_a_later_definition_replaces_the_earlier_one(converter):
    again = group(rule(130100, '<if_sid>61603</if_sid><field name="win.eventdata.image" type="pcre2">(?i)mshta</field>'))
    done = space(converter, group(CERTUTIL), again).migration()
    assert len(done.rows) == 1
    assert "mM" in json.dumps(done.docs["130100"]) and "cC" not in json.dumps(done.docs["130100"]["detection"])


def test_a_replaced_rule_that_no_longer_converts_leaves_no_file(converter):
    again = group(rule(130100, "<if_matched_sid>5710</if_matched_sid>", attrs='frequency="8" timeframe="120"'))
    done = space(converter, group(CERTUTIL), again).migration()
    assert done.docs == {} and done.rows[0]["status"] == "gap"


def test_weighing_counts_alerts_not_rules(converter):
    done = space(converter, MIXED).migration()
    lines = ['{"rule":{"id":"130100","level":12}}'] * 9 + ['{"_source":{"rule":{"id":"130101"}}}', "{broken", "", '777,5']
    hits = migrate.count_alerts(lines)
    assert hits == {"130100": 9, "130101": 1, "777": 5}
    w = done.weigh(hits)
    assert (w["converted"], w["gap"], w["unknown"], w["total"]) == (9, 1, 5, 15)
    assert [m["id"] for m in w["missed"]] == ["777", "130101"]


def test_context_gives_the_same_rule_as_the_whole_set(converter):
    """Converting one rule against its context must equal converting everything."""
    parent = rule(130300, '<if_sid>61603</if_sid><field name="win.eventdata.image" type="pcre2">(?i)powershell</field>', level=5)
    child = rule(130301, '<if_sid>130300</if_sid><field name="win.eventdata.commandLine" type="pcre2">(?i)-enc</field>')
    quiet = rule(130302, '<if_sid>130301</if_sid><field name="win.eventdata.user" type="pcre2">(?i)backup</field>', level=0)
    other = rule(130303, '<if_sid>61603</if_sid><field name="win.eventdata.image" type="pcre2">(?i)mshta</field>')
    ws = space(converter, group(parent, child, quiet, other))
    one = next(r for r in ws.rules if r.id == "130301")
    context = migrate.context_for([one], ws.rules)
    assert {r.id for r in context} == {"130300", "130302"}
    alone = migrate.run(converter, context + [one], only={"130301"})
    assert alone.docs["130301"]["detection"] == ws.migration().docs["130301"]["detection"]
    assert "user.name" in json.dumps(alone.docs["130301"])          # the exception came along


def test_convert_resolves_against_the_loaded_rules(converter):
    parent = group(rule(130300, '<if_sid>61603</if_sid><field name="win.eventdata.image" type="pcre2">(?i)powershell</field>'))
    child = group(rule(130301, '<if_sid>130300</if_sid><field name="win.eventdata.commandLine" type="pcre2">(?i)-enc</field>'))
    alone = converter.convert(child, target_format="wazuh5")
    assert not alone.output and alone.dependencies.blockers
    with_parent = converter.convert(child, target_format="wazuh5", scope=space(converter, parent).rules)
    docs = list(yaml.safe_load_all(with_parent.output))
    assert len(docs) == 1 and "process.executable|re" in json.dumps(docs[0])


def test_convert_writes_only_the_pasted_rules(converter):
    result = converter.convert(group(CERTUTIL), target_format="wazuh5", scope=space(converter, MIXED).rules)
    assert result.stats["rules_in"] == result.stats["rules_out"] == 1


def test_sigma_to_wazuh5_reports_each_document(converter):
    text = """title: good
logsource: {product: windows, category: process_creation}
detection: {s: {Image|endswith: '\\a.exe'}, condition: s}
---
title: bad
logsource: {product: windows, category: process_creation}
detection: {s: {NoSuchField: 1}, condition: s}
"""
    result = converter.convert(text, target_format="wazuh5")
    assert (result.stats["rules_in"], result.stats["rules_out"]) == (2, 1)
    assert [d.rules for d in result.dependencies.blockers] == [["bad"]]


def test_two_sigma_rules_with_one_title_both_survive(converter):
    doc = "title: same\nlogsource: {product: windows, category: process_creation}\ndetection: {s: {Image|endswith: '\\%s.exe'}, condition: s}\n"
    ws = Workspace(converter)
    ws.load_text(doc % "a", "a.yml")
    ws.load_text(doc % "b", "b.yml")
    done = ws.migration()
    assert len(done.rows) == len(done.docs) == 2


@pytest.mark.parametrize("text", ["", "nonsense", "title: [unclosed", "<group><rule id='1'", "<group name='a,'></group>"])
def test_bad_input_is_an_error_not_a_crash(converter, text):
    result = converter.convert(text, target_format="wazuh5")
    assert not result.output and result.errors


def test_the_beta_format_is_refused_and_flagged(converter):
    asset = converter.convert(group(CERTUTIL), target_format="wazuh5-yaml")
    assert any("5.0.0 does not load" in w for w in asset.warnings)
    assert converter.convert("name: rule/x/0\ncheck: []\n", "wazuh5-yaml", "wazuh5").errors


# ------------------------------------------------------------------------- output


def test_bundle_holds_loadable_rules_and_the_full_list(converter):
    done = space(converter, MIXED).migration()
    with zipfile.ZipFile(io.BytesIO(done.bundle())) as z:
        names = z.namelist()
        assert "rules/130100.yml" in names and len([n for n in names if n.startswith("rules/")]) == 1
        assert yaml.safe_load(z.read("rules/130100.yml"))["logsource"]["product"] == "windows"
        assert len(json.loads(z.read("content-manager-payloads.json"))) == 1
        rows = list(csv.DictReader(io.StringIO(z.read("coverage.csv").decode())))
        assert {r["rule"]: r["status"] for r in rows}["130101"] == "gap"
        assert "1 of the 3 rules that can alert convert" in z.read("REPORT.md").decode()


def test_file_names_do_not_collide_or_escape(converter):
    doc = "title: '%s'\nlogsource: {product: windows, category: process_creation}\ndetection: {s: {Image|endswith: '\\a.exe'}, condition: s}\n"
    ws = Workspace(converter)
    for n, title in enumerate(["Same", "same", "../../etc/passwd", "..."]):
        ws.load_text(doc % title, f"{n}.yml")
    names = [n for n, _ in ws.migration().files() if n.startswith("rules/")]
    assert len({n.lower() for n in names}) == 4
    assert all(re.fullmatch(r"rules/[\w.-]+\.yml", n) and "/." not in n for n in names), names


def test_csv_cells_cannot_run_as_formulas(converter):
    text = group(rule(130100, '<if_sid>61603</if_sid><field name="win.eventdata.image">x</field>')
                 .replace("rule 130100", "=HYPERLINK(1)"))
    assert "'=HYPERLINK(1)" in space(converter, text).migration().coverage_csv()


def test_report_names_what_must_be_enabled_and_unread_files(converter):
    ws = space(converter, group(CERTUTIL), "<group name='x,'><rule id='1'")
    report = ws.migration().report_markdown()
    assert "could not be read" in report and "local_1.xml" in report


def test_disabled_integrations_are_whole_names():
    """The list was wrapped inside words: `eset-` and `protect` instead of `eset-protect`."""
    from sigmaforge.w5 import DISABLED_BY_DEFAULT
    assert len(DISABLED_BY_DEFAULT) == 107
    assert {"eset-protect", "box-events", "microsoft-defender-endpoint"} <= DISABLED_BY_DEFAULT
    assert not [n for n in DISABLED_BY_DEFAULT if n.startswith("-") or n.endswith("-")]


# ------------------------------------------------------------------------ loading


def tar_of(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(text.encode())
            t.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def zip_of(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return out.getvalue()


MANAGER = {
    "var/ossec/etc/rules/local_rules.xml": group(rule(130100, '<if_sid>61603</if_sid><field name="win.eventdata.image">mine</field>')),
    "var/ossec/etc/decoders/local_decoder.xml": '<decoder name="x"><prematch>y</prematch></decoder>',
    "var/ossec/ruleset/rules/0999-x_rules.xml": group(rule(130100, '<if_sid>61603</if_sid><field name="win.eventdata.image">theirs</field>')),
    "var/ossec/etc/lists/amazon": "1.2.3.4:",
    "../../evil.xml": group(rule(130999, '<if_sid>61603</if_sid><field name="win.eventdata.image">z</field>')),
}


@pytest.mark.parametrize("pack", [tar_of, zip_of])
def test_archive_of_a_manager(converter, pack, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ws = Workspace(converter)
    ws.load_archive(pack(MANAGER))
    assert {s["name"] for s in ws.sources} == {"local_rules.xml", "0999-x_rules.xml", "evil.xml"}
    assert [r for r in ws.rules if r.id == "130100"][-1].conditions[-1].values == ["mine"]     # etc/rules wins
    assert not ws.errors and not list(tmp_path.iterdir())                                      # nothing on disk


def test_archive_limits(converter, monkeypatch):
    monkeypatch.setattr(service, "MAX_ARCHIVE_BYTES", 50)
    with pytest.raises(ValueError, match="too large"):
        Workspace(converter).load_archive(tar_of(MANAGER))
    with pytest.raises(ValueError, match="not a readable"):
        Workspace(converter).load_archive(b"not an archive")


def test_one_bad_file_does_not_lose_the_rest(converter):
    ws = space(converter, "<group name='x,'><rule id='1'", group(CERTUTIL))
    assert [r.id for r in ws.rules] == ["130100"] and len(ws.errors) == 1


# ---------------------------------------------------------------- linter and graph


def lint(converter, files):
    ws = Workspace(converter)
    for name, text in files.items():
        ws.load_text(text, name)
    return ws.lint()


def test_wazuhs_own_rules_are_not_reported(converter):
    stock = group(rule(5700, "<decoded_as>sshd</decoded_as>", level=0), rule(5710, "<if_sid>5700</if_sid><match>x</match>"))
    report = lint(converter, {"0095-sshd_rules.xml": stock, "local_rules.xml": group(CERTUTIL)})
    assert report.checked == 1 and report.shipped == 2
    assert not [f for f in report.findings if f.severity != "info"]
    assert [f.code for f in lint(converter, {"mine.xml": stock}).findings if f.rule_id == "5710"][:1] == ["ID004"]


def test_overwrite_is_not_a_duplicate(converter):
    twice = lambda attrs: {"a.xml": group(CERTUTIL), "b.xml": group(CERTUTIL.replace('level="10"', f'level="10" {attrs}'))}
    assert "ID002" in {f.code for f in lint(converter, twice("")).findings}
    assert "ID002" not in {f.code for f in lint(converter, twice('overwrite="yes"')).findings}


def test_only_pcre2_is_checked_for_case_and_syntax(converter):
    os_regex = group(rule(130100, "<if_sid>5700</if_sid><regex>^+ Failed \\S+</regex>"))
    assert not {f.code for f in lint(converter, {"a.xml": os_regex}).findings} & {"RX001", "RX002"}
    pcre = group(rule(130100, '<if_sid>5700</if_sid><regex type="pcre2">(Failed</regex>'))
    assert "RX001" in {f.code for f in lint(converter, {"a.xml": pcre}).findings}


def test_base_rule_of_a_decoder_does_not_match_everything(converter):
    codes = lambda body: {f.code for f in lint(converter, {"a.xml": group(rule(130100, body, level=3))}).findings}
    assert "ST005" not in codes("<decoded_as>unbound</decoded_as>")
    assert "ST005" in codes("")


def test_a_named_parent_that_is_not_a_number(converter):
    assert "RF001" in {f.code for f in lint(converter, {"a.xml": group(rule(130100, "<if_sid>abc</if_sid>"))}).findings}


def test_siblings_in_a_group_are_not_a_loop(converter):
    sib = lambda i: rule(i, '<if_group>probe</if_group><field name="win.eventdata.image">x</field>')
    ws = space(converter, group(rule(130000, "<decoded_as>probe</decoded_as>"), sib(130001), sib(130002), name="probe,"))
    graph = ws.graph()
    assert not find_cycles(graph)
    assert {(e.source, e.target) for e in graph.edges} == {("130000", "130001"), ("130000", "130002"), ("130001", "130002")}


# ---------------------------------------------------------------------------- API


@pytest.fixture()
def client():
    testclient = pytest.importorskip("fastapi.testclient")
    api.workspace.clear()
    yield testclient.TestClient(api.app)
    api.workspace.clear()


def load(client, **files):
    return client.post("/api/workspace/load", json={"files": [{"name": k + ".xml", "content": v} for k, v in files.items()]})


def test_page_and_scripts_are_served_locally(client):
    page = client.get("/")
    assert page.status_code == 200 and "default-src 'self'" in page.headers["content-security-policy"]
    web = os.path.join(ROOT, "sigmaforge", "web")
    for name in os.listdir(web):
        got = client.get("/" + name)
        assert got.status_code == 200, name
        if name.endswith(".js"):
            assert "javascript" in got.headers["content-type"]
        with open(os.path.join(web, name), encoding="utf-8") as handle:
            text = handle.read().replace("http://www.w3.org/2000/svg", "")
        assert not re.search(r"https?://|style=\"", text), f"{name}: external address or inline style"


def test_migration_endpoints(client):
    assert client.get("/api/migration").status_code == 400
    assert load(client, local=MIXED).json()["rules"] == 4
    body = client.get("/api/migration").json()
    assert body["summary"]["counts"]["converted"] == 1 and len(body["rows"]) == 4
    one = client.get("/api/migration/rule", params={"key": "130100"}).json()
    assert yaml.safe_load(one["yaml"])["sigma_id"] and "certutil" in one["source"]
    assert client.get("/api/migration/rule", params={"key": "130101"}).json()["todo"]
    assert client.get("/api/migration/rule", params={"key": "nope"}).status_code == 404
    assert client.get("/api/migration", params={"child_alerts": "x"}).status_code == 400
    assert zipfile.is_zipfile(io.BytesIO(client.get("/api/migration/bundle").content))


def test_a_new_ruleset_replaces_the_old_result(client):
    load(client, local=MIXED)
    assert client.get("/api/migration").json()["summary"]["can_alert"] == 3
    load(client, local=group(CERTUTIL))
    assert client.get("/api/migration").json()["summary"]["can_alert"] == 1
    assert client.get("/api/workspace/lint").json()["summary"]["checked"] == 1


def test_a_failed_load_keeps_the_ruleset(client):
    load(client, local=MIXED)
    octets = {"Content-Type": "application/octet-stream"}
    for answer in (client.post("/api/workspace/load", json={"paths": ["no/such/folder"]}),
                   load(client, bad="<group name='x,'><rule id='1'"),
                   client.post("/api/workspace/archive", content=b"junk", headers=octets),
                   client.post("/api/workspace/archive", content=tar_of({"a.txt": "x"}), headers=octets)):
        assert answer.status_code == 400 and answer.json()["detail"]
        summary = client.get("/api/workspace").json()
        assert summary["rules"] == 4 and not summary["errors"]


def test_keeping_the_loaded_rules(client):
    load(client, a=group(CERTUTIL))
    more = {"files": [{"name": "b.xml", "content": group(BRUTE)}], "replace": False}
    assert client.post("/api/workspace/load", json=more).json()["rules"] == 2


def test_archive_upload(client):
    octets = {"Content-Type": "application/octet-stream"}
    good = client.post("/api/workspace/archive", content=tar_of(MANAGER), headers=octets)
    assert good.status_code == 200 and good.json()["rules"] == 3
    assert client.post("/api/workspace/archive", content=b"junk", headers=octets).status_code == 400
    # what a form on another site could send without the browser asking first
    assert client.post("/api/workspace/archive", content=b"x", headers={"Content-Type": "text/plain"}).status_code == 415


def test_export_leaves_the_loaded_rules_alone(client):
    sigma = "title: a\nid: 8f3a12c4-0b21-4d6a-9e77-2a1f0c9d5b31\nlogsource: {product: windows, category: process_creation}\ndetection: {s: {Image: a}, condition: s}\n"
    client.post("/api/workspace/load", json={"files": [{"name": "a.yml", "content": sigma}]})
    before = [r.id for r in api.workspace.rules]
    for target in ("wazuh-xml", "wazuh5", "sigma", "elastalert2"):
        assert client.get(f"/api/workspace/export/{target}").status_code == 200, target
    assert [r.id for r in api.workspace.rules] == before


def test_convert_endpoint(client):
    ok = client.post("/api/convert", json={"content": group(CERTUTIL)}).json()
    assert ok["output"] and ok["dependencies"]["counts"]["blocker"] == 0
    assert client.post("/api/convert", json={"content": "x", "target_format": "nope"}).status_code == 400
    assert client.post("/api/convert", json={"content": "  "}).status_code == 400


# ---------------------------------------------------------------------------- CLI


def test_cli_migrate(tmp_path, capsys):
    (tmp_path / "local.xml").write_text(MIXED, encoding="utf-8")
    (tmp_path / "alerts.json").write_text('{"rule":{"id":"130100"}}\n' * 3 + '{"rule":{"id":"130101"}}\n', encoding="utf-8")
    out = tmp_path / "out"
    code = cli(["--base-dir", ROOT, "migrate", str(tmp_path / "local.xml"), "-o", str(out),
                "--alerts", str(tmp_path / "alerts.json"), "--json"])
    summary = json.loads(capsys.readouterr().out)
    assert code == 0 and summary["counts"]["converted"] == 1 and summary["alerts"]["converted"] == 3
    assert (out / "rules" / "130100.yml").exists() and "75.0%" in (out / "REPORT.md").read_text(encoding="utf-8")


def test_cli_migrate_fails_when_a_file_cannot_be_read(tmp_path, capsys):
    (tmp_path / "a.xml").write_text(group(CERTUTIL), encoding="utf-8")
    (tmp_path / "b.xml").write_text("<group name='x,'><rule id='1'", encoding="utf-8")
    assert cli(["--base-dir", ROOT, "migrate", str(tmp_path)]) == 1
    assert "b.xml" in capsys.readouterr().err


def test_wazuh5_codes_are_documented():
    with open(os.path.join(ROOT, "sigmaforge", "w5.py"), encoding="utf-8") as handle:
        source = handle.read()
    with open(os.path.join(ROOT, "DEPENDENCIES.md"), encoding="utf-8") as handle:
        doc = handle.read()
    used = set(re.findall(r'(?:Block|note)\(\s*"([A-Z][A-Z0-9]+(?:-[A-Z0-9]+)*)"', source))
    assert len(used) > 40
    assert not sorted(c for c in used if f"`{c}`" not in doc)


def test_shipped_rules_with_high_ids_are_not_yours(converter):
    ws = Workspace(converter)
    high = next(i for i in converter.stock._raw if int(i) > 99999)
    ws.load_text(group(rule(high, "<match>a</match>"), rule("130100", "<match>b</match>")), "0330-sysmon_rules.xml", "wazuh-xml")
    report = ws.lint()
    assert report.shipped == 1 and report.checked == 1


def test_offline_logtest_never_names_a_winner(converter):
    """A 9 in a timestamp is not `Severity 9`, and an exclusion that holds is not a match."""
    from sigmaforge.logtest import run_offline

    ws = Workspace(converter)
    ws.load_text(group(rule("130100", '<field name="Severity">9|10</field>', 14),
                       rule("130101", '<field name="status" negate="yes">200</field>', 12),
                       rule("130102", "<match>invalid user</match>", 5),
                       rule("130103", '<field name="Severity">7</field>', 9)), "a.xml", "wazuh-xml")
    result = run_offline("Dec 14 09:14:22 gateway sshd[812]: Invalid user admin from 203.0.113.5 port 52210", ws.rules)
    assert result.rule_id is None and [c["rule_id"] for c in result.candidates] == ["130102"]
    named = run_offline('{"Severity": "9", "host": "a"}', ws.rules)
    assert [c["rule_id"] for c in named.candidates] == ["130100"]


@pytest.mark.parametrize("command", [["lint", "nope", "--fail-on", "error"], ["lint", "nope"], ["graph", "nope"],
                                     ["logtest", "a line", "--paths", "nope"], ["convert", "nope", "-t", "wazuh5"]])
def test_cli_fails_on_a_path_that_does_not_exist(command, capsys):
    """A typing mistake in a pipeline used to pass as a clean check."""
    assert cli(["--base-dir", ROOT, *command]) == 1
    assert "nope" in capsys.readouterr().err


def test_own_integration_name_changes_only_where_the_rule_is_stored():
    """Checks on what an event contains were tied to the name `windows`; a renamed route switched them off."""
    from sigmaforge.service import load_settings
    rules = group(CERTUTIL, rule("130190", "<if_sid>60009</if_sid><match>some text</match>"))

    def migrated(routes):
        fresh = Converter(load_settings(os.path.join(ROOT, "config", "settings.yml")), base_dir=ROOT)
        fresh.w5_target.routes.update(routes)
        ws = Workspace(fresh)
        ws.load_text(rules, "local.xml", "wazuh-xml")
        return ws.migration()

    plain = migrated({})
    own = migrated({"product:windows": "my-windows", "decoder:windows_eventchannel": "my-windows"})
    assert [r["status"] for r in plain.rows] == [r["status"] for r in own.rows]
    assert {k: d["detection"] for k, d in plain.docs.items()} == {k: d["detection"] for k, d in own.docs.items()}
    assert {d["logsource"]["product"] for d in own.docs.values()} == {"my-windows"}


# ---------------------------------------------------------------------- counting rules


SSH = rule(130598, "<if_sid>5710,5716,5503</if_sid><group>ssh_failed,</group>", 7)
BURST = rule(130601, "<if_matched_group>ssh_failed</if_matched_group>", 11, 'frequency="60" timeframe="3600"')


def monitor_of(converter, text, *scope):
    result = converter.convert(text, "wazuh-xml", "wazuh5", scope=space(converter, *scope).rules if scope else None)
    return result, [json.loads(m["text"]) for m in result.monitors]


def test_a_rule_whose_parents_all_convert_needs_no_condition_of_its_own(converter):
    done = space(converter, group(SSH)).migration()
    det = done.docs["130598"]["detection"]
    assert det["condition"] == "((parent_1) or (parent_2) or (parent_3))"


def test_a_counting_rule_becomes_a_monitor_with_the_rule_it_counts(converter):
    result, (body,) = monitor_of(converter, group(BURST), group(SSH))
    search = body["inputs"][0]["search"]["query"]
    window, tags = search["query"]["bool"]["filter"]
    assert tags == {"terms": {"wazuh.rule.tags": ["wazuh4.rule-130598"]}}
    assert window["range"]["@timestamp"]["gte"] == "{{period_end}}||-3660s"
    assert search["aggregations"]["counted"]["composite"]["sources"] == [
        {"wazuh_agent_id": {"terms": {"field": "wazuh.agent.id"}}}]
    assert body["triggers"][0]["bucket_level_trigger"]["condition"]["script"]["source"] == "params.n >= 60"
    assert "wazuh4.rule-130598" in result.output and "counted by 130601" in result.output
    assert result.stats["rules_in"] == 1 and result.stats["rules_out"] == 0 and result.stats["monitors_out"] == 1


def test_a_counting_rule_without_its_base_says_what_to_load(converter):
    result, made = monitor_of(converter, group(BURST))
    assert not made and not result.output
    assert "'ssh_failed'" in result.dependencies.items[0].detail and "Load the file" in result.dependencies.items[0].detail


def test_a_counted_stock_rule_comes_along(converter):
    text = group(rule(130110, "<if_matched_sid>5710</if_matched_sid><same_source_ip />", 10, 'frequency="8" timeframe="120"'))
    result, (body,) = monitor_of(converter, text)
    sources = body["inputs"][0]["search"]["query"]["aggregations"]["counted"]["composite"]["sources"]
    assert [list(s)[0] for s in sources] == ["wazuh_agent_id", "source_ip"]
    assert "wazuh4.rule-5710" in result.output


def test_one_event_that_matches_two_counted_rules_counts_once(converter):
    pair = [rule(i, f"<if_sid>{p}</if_sid><group>two,</group>") for i, p in ((130001, 5710), (130002, 5716))]
    _, (body,) = monitor_of(converter, group(rule(130003, "<if_matched_group>two</if_matched_group>", 10, 'frequency="5"')),
                            group(*pair))
    assert body["inputs"][0]["search"]["query"]["aggregations"]["counted"]["aggregations"]["events"]["cardinality"][
        "field"] == "event.doc_id"
    assert body["triggers"][0]["bucket_level_trigger"]["condition"]["buckets_path"] == {"n": "events"}


@pytest.mark.parametrize("body,attrs,why", [
    ("<if_matched_sid>5710</if_matched_sid><user>root</user>", 'frequency="5"', "tests the last event itself"),
    ("<if_matched_sid>5710</if_matched_sid><different_user />", 'frequency="5"', "differs between events"),
    ("<if_matched_sid>5710</if_matched_sid>", 'timeframe="60"', "names no frequency"),
    ("<if_matched_sid>5700</if_matched_sid>", 'frequency="5"', "never alerts"),
    ("<if_matched_sid>999999</if_matched_sid>", 'frequency="5"', "not loaded"),
])
def test_what_a_count_cannot_repeat_is_not_written(converter, body, attrs, why):
    result, made = monitor_of(converter, group(rule(130009, body, 10, attrs)))
    assert not made
    assert why in result.dependencies.items[0].detail


def test_monitors_are_counted_apart_and_shipped(converter, tmp_path):
    done = space(converter, group(SSH, BURST)).migration()
    s = done.summary()
    assert s["counts"]["monitor"] == s["monitors"] == 1 and s["counts"]["converted"] == 1
    assert s["share"] == 50.0 and s["share_expressible"] == 100.0
    done.write(str(tmp_path))
    assert json.loads((tmp_path / "monitors" / "130601.json").read_text("utf-8"))["type"] == "monitor"
    assert "Counting rules" in (tmp_path / "REPORT.md").read_text("utf-8")


@pytest.mark.parametrize("target", ["sigma", "elastalert2", "wazuh5"])
def test_every_target_answers_the_page(target):
    from fastapi.testclient import TestClient
    from sigmaforge.api import app
    answer = TestClient(app).post("/api/convert", json={"content": group(CERTUTIL), "target_format": target})
    assert answer.status_code == 200 and answer.json()["output"] and answer.json()["monitors"] == []


def test_a_folder_is_read_to_the_bottom_and_an_error_names_its_file(converter, tmp_path):
    deep = tmp_path / "a" / "b c" / "d"
    deep.mkdir(parents=True)
    (tmp_path / "one.xml").write_text(group(CERTUTIL), "utf-8")
    (deep / "two.xml").write_text(group(SSH), "utf-8")
    (deep / "two.xml.bak").write_text(group(rule(130598, "<if_sid>1</if_sid>", 0)), "utf-8")
    (deep / "bad.yml").write_text("title: nothing here\n", "utf-8")
    ws = Workspace(converter)
    ws.load_paths([str(tmp_path)])
    assert sorted(r.id for r in ws.rules) == ["130100", "130598"]
    assert ws.errors and all("bad.yml" in e for e in ws.errors)


# ---------------------------------------------------------------------- repair, severity digits, own and stock


def tagged(rid, tech="T1546.008", name="Accessibility Features", parent="61603"):
    return rule(rid, f'<if_sid>{parent}</if_sid><field name="rule.mitre.id">{tech}</field>'
                     f'<field name="rule.mitre.technique">{name}</field>')


def test_the_sysmon_repair_is_off_until_asked_for(converter):
    ws = space(converter, group(tagged(130300)))
    off, on = ws.migration(), ws.migration(sysmon_tags=True)
    assert off.summary()["repairable"] == on.summary()["repairable"] == 1
    assert off.rows[0]["status"] == "defect" and not off.docs
    assert on.rows[0]["status"] == "converted" and on.rows[0]["confirm"]
    text = json.dumps(on.docs["130300"]["detection"])
    assert "technique_id=T1546[.]008," in text and "technique_name=Accessibility Features$" in text
    assert "SYSMON-TAG" in {n["code"] for n in on.rows[0]["notes"]}
    assert ws.rules[0].conditions[0].field == "rule.mitre.id"         # the loaded rules stay as they were


def test_the_repair_leaves_alone_what_it_cannot_know(converter):
    outside = rule(130301, '<if_sid>5716</if_sid><field name="rule.mitre.id">T1110</field>')
    pattern = tagged(130302, tech="T1546|T1547")
    other = rule(130303, '<if_sid>61603</if_sid><field name="rule.level">7</field>')
    done = space(converter, group(outside, pattern, other)).migration(sysmon_tags=True)
    assert {r["status"] for r in done.rows} == {"defect"} and done.summary()["repairable"] == 0


def test_a_child_of_a_repaired_rule_says_so_too(converter):
    child = rule(130305, '<if_sid>130304</if_sid><field name="win.eventdata.image" type="pcre2">(?i)mshta</field>')
    done = space(converter, group(tagged(130304), child)).migration(sysmon_tags=True)
    row = next(r for r in done.rows if r["id"] == "130305")
    assert row["status"] == "converted" and "SYSMON-TAG" in {n["code"] for n in row["notes"]}


@pytest.mark.parametrize("value,expected", [("5|6", [5, 6]), ("^3$", 3), ("12", None), ("8", None)])
def test_a_cisco_ftd_severity_is_one_digit(converter, value, expected):
    text = group(rule(130310, f'<decoded_as>cisco-ftd</decoded_as><field name="event.severity">{value}</field>'
                              '<field name="event.id">605004</field>'))
    done = space(converter, text).migration()
    if expected is None:
        assert done.rows[0]["status"] != "converted"
        return
    det = done.docs["130310"]["detection"]["selection"]
    assert det["event.severity"] in (expected, [expected])
    assert any(k.startswith("event.code") for k in det) and not any(k.startswith("event.id") for k in det)


def test_own_and_stock_rules_are_counted_apart(converter):
    ws = Workspace(converter)
    ws.load_text(group(CERTUTIL), "local_rules.xml")
    ws.load_text(group(rule(5716, "<decoded_as>sshd</decoded_as><match>Failed</match>", 5)), "0095-sshd_rules.xml")
    s = ws.migration().summary()
    assert s["own"]["converted"] == 1 and sum(s["own"].values()) == 1 and sum(s["stock"].values()) == 1
    weighed = ws.migration().weigh({"130100": 3, "999": 5})
    assert (weighed["rules"], weighed["rules_carried"]) == (1, 1)
    assert "Your own rules" in ws.migration().report_markdown()


def test_the_repair_reaches_the_command_line(converter, tmp_path, capsys):
    (tmp_path / "a.xml").write_text(group(tagged(130300)), "utf-8")
    cli(["--base-dir", ROOT, "migrate", str(tmp_path)])
    assert "--sysmon-tags" in capsys.readouterr().out
    cli(["--base-dir", ROOT, "migrate", str(tmp_path), "--sysmon-tags"])
    assert "1 of 1 rules" in capsys.readouterr().out


def test_every_id_the_page_scripts_ask_for_exists():
    web = os.path.join(ROOT, "sigmaforge", "web")
    text = {}
    for name in os.listdir(web):
        if name.endswith((".js", ".html")):
            with open(os.path.join(web, name), encoding="utf-8") as handle:
                text[name] = handle.read()
    made = set(re.findall(r'\bid="([\w-]+)"', "".join(text.values())))
    for name, source in text.items():
        asked = set(re.findall(r'\$\("#([\w-]+)"\)', source))
        assert not sorted(asked - made), name
    assert {"zoom-in", "zoom-out", "zoom-reset", "zoom-fit", "flow-open"} <= made
