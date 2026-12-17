"""Input that is broken, hostile or in another encoding, and the 4.0.0rc8 additions. Synthetic data only."""

import io
import json
import os
import re
import subprocess
import sys
import time
import zipfile

import pytest

from sigmaforge import __version__, api, migrate, service, w5, yamlio
from sigmaforge.cli import main as cli
from sigmaforge.logtest import run_offline_limited
from sigmaforge.service import Converter, Workspace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIN = "title: t\nlogsource: {product: windows, category: process_creation}\ndetection:\n"
XML = '<group name="local,"><rule id="{}" level="5" {}>{}<description>{}</description></rule></group>'


@pytest.fixture(scope="module")
def conv():
    return Converter(base_dir=ROOT)


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    api.workspace.clear()
    yield TestClient(api.app, raise_server_exceptions=False)
    api.workspace.clear()


# ------------------------------------------------------------------ reading
ALIAS_BOMB = ("title: b\na0: &a0 [x,x,x,x,x,x,x,x,x]\n"
              + "".join(f"a{i}: &a{i} [{','.join([f'*a{i - 1}'] * 9)}]\n" for i in range(1, 9))
              + "logsource: {product: windows}\ndetection:\n  s: {Image: *a8}\n  condition: s\n")


@pytest.mark.parametrize("text", [
    ALIAS_BOMB,
    "title: &t\n  - *t\nlogsource: {product: windows}\ndetection: {s: {Image: x}, condition: s}\n",
    WIN + "  s: {Image: x}\n  condition: " + "(" * 3000 + "s" + ")" * 3000 + "\n",
    "title: x\nlogsource: windows\ndetection: [1, 2]\n",
    "- a\n- b\n",
    "!!python/object/apply:os.system ['echo hi']\n",
], ids=["alias-bomb", "self-reference", "deep-condition", "detection-list", "list", "python-tag"])
def test_hostile_yaml_is_an_error_not_a_crash(conv, text):
    started = time.time()
    result = conv.convert(text, "sigma", "wazuh5")
    assert result.errors and not result.output.strip()
    assert time.time() - started < 10


def test_elastalert_of_the_wrong_shape(conv):
    assert conv.convert("name: 5\ntype: any\nfilter: 5\nquery_string: 1\n", "elastalert2", "wazuh5").output == ""


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "cp1252"])
def test_encodings(conv, encoding, tmp_path):
    path = tmp_path / "r.xml"
    path.write_bytes(XML.format(130500, "", "<match>café</match>", "café").encode(encoding))
    workspace = Workspace(conv)
    workspace.load_paths([str(path)])
    assert [r.description for r in workspace.rules] == ["café"] and not workspace.errors
    assert yamlio.decode("é".encode(encoding)) == "é"


def test_xml_error_names_the_line_of_the_file(conv):
    result = conv.convert('<group name="l,">\n<rule id="1" level="3">\n</group>\n', "wazuh-xml", "wazuh5")
    assert "line 3" in result.errors[0]


def test_frequency_that_is_no_number_does_not_become_a_plain_rule(conv):
    result = conv.convert(XML.format(130501, 'frequency="many" timeframe="60"', "<if_matched_sid>5710</if_matched_sid>", "d"),
                          "wazuh-xml", "wazuh5")
    assert "detection:" not in result.output


def test_one_malformed_rule_does_not_stop_the_others(conv, monkeypatch):
    workspace = Workspace(conv)
    workspace.load_text(XML.format(130502, "", '<if_sid>61603</if_sid><field name="win.eventdata.image">aa</field>', "one"), "a.xml")
    workspace.load_text(XML.format(130503, "", '<if_sid>61603</if_sid><field name="win.eventdata.image">bb</field>', "two"), "b.xml")
    real = w5.Compiler.from_rule

    def fails_once(self, rule, *args, **kwargs):
        if rule.id == "130502":
            raise TypeError("odd value")
        return real(self, rule, *args, **kwargs)
    monkeypatch.setattr(w5.Compiler, "from_rule", fails_once)
    rows = {r["id"]: r for r in workspace.migration().rows}
    assert rows["130503"]["status"] == "converted"
    assert rows["130502"]["status"] != "converted" and "odd value" in rows["130502"]["detail"]


def test_locked_zip(conv):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.xml", "<group/>")
    data = bytearray(buffer.getvalue())
    for mark, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        data[data.index(mark) + offset] |= 1
    with pytest.raises(ValueError, match="password"):
        service.archive_members(bytes(data))


# ------------------------------------------------------------- stock index
def test_stock_parent_with_a_list_is_known_to_have_one(conv):
    """80780 looks up a CDB list. A counter on it used to search for the list's file name instead."""
    result = conv.convert(XML.format(130504, 'frequency="5" timeframe="60"', "<if_matched_sid>80780</if_matched_sid>", "d"),
                          "wazuh-xml", "wazuh5")
    assert "audit-keys" not in result.output


def test_loading_the_stock_rules(client):
    summary = client.post("/api/workspace/stock", json={}).json()
    assert sum(s["rules"] for s in summary["sources"]) == 4486
    counts = client.get("/api/migration").json()["summary"]["counts"]
    assert (counts["converted"], counts["monitor"], counts["gap"], counts["defect"]) == (1294, 33, 1648, 0)


# ---------------------------------------------------------------- own only
def test_own_only_holds_your_rules_and_the_stock_rules_they_count(conv, tmp_path):
    workspace = Workspace(conv)
    workspace.load_stock()
    workspace.load_text(XML.format(130505, "", '<if_sid>61603</if_sid><field name="win.eventdata.image">aa</field>', "mine"), "l.xml")
    done = workspace.migration()
    load = done.summary()["load"]
    assert (load["own"]["rules"], load["own"]["monitors"]) == (1, 0) and load["all"]["rules"] > 1200
    assert done.write(str(tmp_path), None, own_only=True) == []
    assert len(os.listdir(tmp_path / "rules")) == 1
    own = zipfile.ZipFile(io.BytesIO(done.bundle(own_only=True))).namelist()
    assert len([n for n in own if "rules/" in n and n.endswith(".yml")]) == 1
    assert len([n for n in zipfile.ZipFile(io.BytesIO(done.bundle())).namelist() if n.endswith(".yml")]) == load["all"]["rules"]


def test_files_of_an_earlier_run_are_named(conv, tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "old.yml").write_text("x")
    workspace = Workspace(conv)
    workspace.load_text(XML.format(130506, "", '<if_sid>61603</if_sid><field name="win.eventdata.image">aa</field>', "m"), "l.xml")
    assert workspace.migration().write(str(tmp_path)) == ["rules/old.yml"]


# ---------------------------------------------------------------- log test
def test_a_runaway_pattern_is_stopped(conv):
    rules = conv.read(XML.format(130507, "", '<regex type="pcre2">^(a+)+$</regex>', "d"), "wazuh-xml")[0]
    started = time.time()
    result = run_offline_limited("a" * 40 + "!", rules, seconds=3)
    assert not result.ok and "130507" in result.error and time.time() - started < 15
    good = run_offline_limited("aaa", rules, seconds=30)
    assert good.ok and [c["rule_id"] for c in good.candidates] == ["130507"]


# --------------------------------------------------------------------- api
@pytest.mark.parametrize("host,ok", [
    ("127.0.0.1:8787", True), ("localhost:8787", True), ("[::1]:8787", True), ("192.0.2.10", True), ("soc-box:8787", True),
    ("evil.example", False), ("evil.example:8787", False), ("127.0.0.1.evil.example", False), ("", False)])
def test_host_names(host, ok):
    assert api.host_allowed(host) is ok


def test_foreign_host_name_is_refused(client, monkeypatch):
    refused = client.get("/api/health", headers={"Host": "evil.example"})
    assert refused.status_code == 421 and "SIGMAFORGE_ALLOWED_HOSTS" in refused.text
    monkeypatch.setattr(api, "ALLOWED_HOSTS", {"rules.example"})
    assert client.get("/api/health", headers={"Host": "rules.example"}).status_code == 200


def test_unknown_formats_and_unexpected_errors_are_json(client, monkeypatch):
    for field in ("source_format", "target_format"):
        assert client.post("/api/convert", json={"content": "x", "target_format": "wazuh5", field: "nope"}).status_code == 400

    def broken(*args, **kwargs):
        raise RuntimeError("boom")
    monkeypatch.setattr(api.Converter, "convert", broken)
    answer = client.post("/api/convert", json={"content": "x", "target_format": "wazuh5"})
    assert answer.status_code == 500 and "RuntimeError" in answer.json()["detail"]


# ----------------------------------------------------------------- command
def run(*args, **kwargs):
    env = {**os.environ, "PYTHONPATH": ROOT, "SIGMAFORGE_HOME": ROOT, "PYTHONIOENCODING": ""}
    return subprocess.run([sys.executable, "-m", "sigmaforge", *args], capture_output=True, env=env, timeout=60, **kwargs)


def test_version_and_module():
    assert __version__ in run("--version").stdout.decode()


def test_any_language_through_a_pipe(tmp_path):
    path = tmp_path / "r.xml"
    path.write_text(XML.format(130508, "", '<if_sid>61603</if_sid><field name="win.eventdata.image">x</field>', "規則 ق"), "utf-8")
    done = run("convert", str(path), "-t", "wazuh5", "--no-deps")
    assert done.returncode == 0 and "規則 ق" in done.stdout.decode("utf-8")
    piped = run("convert", "-", "-t", "wazuh5", "--no-deps", input=path.read_text("utf-8").encode("utf-16"))
    assert "規則 ق" in piped.stdout.decode("utf-8")


@pytest.mark.parametrize("args,says", [
    (["convert", "FOLDER", "-t", "wazuh5"], "migrate"),
    (["convert", "missing.xml", "-t", "wazuh5"], "not found"),
    (["graph", "RULES", "--rule", "999999"], "not in these rules"),
    (["--settings", "missing.yml", "lint", "RULES"], "not found"),
    (["--base-dir", "FOLDER", "lint", "RULES"], "config"),
    (["migrate", "RULES", "--alerts", "EMPTY"], "no alerts")])
def test_mistakes_get_a_sentence(tmp_path, args, says):
    rules, empty = tmp_path / "r.xml", tmp_path / "alerts.json"
    rules.write_text(XML.format(130509, "", "<match>x</match>", "d"))
    empty.write_text("")
    names = {"FOLDER": str(tmp_path), "RULES": str(rules), "EMPTY": str(empty)}
    done = run(*[names.get(a, a) for a in args])
    text = done.stderr.decode()
    assert done.returncode != 0 and says in text and "Traceback" not in text


# --------------------------------------------------------------- packaging
def test_every_config_file_is_installed_and_no_local_one():
    tomllib = pytest.importorskip("tomllib")
    with open(os.path.join(ROOT, "pyproject.toml"), "rb") as handle:
        listed = {f for fs in tomllib.load(handle)["tool"]["setuptools"]["data-files"].values() for f in fs}
    there = {f"{folder}/{name}" for folder in ("config", "config/fieldmaps") for name in os.listdir(os.path.join(ROOT, folder))
             if os.path.isfile(os.path.join(ROOT, folder, name)) and ".local." not in name}
    assert listed == there


def test_versions_agree():
    for name in ("pyproject.toml", "docker-compose.yml", "Makefile", "SETUP.md"):
        with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
            found = set(re.findall(r"\b\d+\.\d+\.\d+rc\d+\b", handle.read()))
        assert found <= {__version__}, name
