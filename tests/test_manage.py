"""Changing rules: every change is checked, confirmed and reversible, and nothing changes by accident."""

import os
import zipfile
import io

import pytest

from sigmaforge.manage import DASHES, Editor, Refused, spans
from sigmaforge.service import Converter, Workspace

LOCAL = """<!-- Local rules -->
<var name="ADMINS">alice|bob</var>
<group name="local,syslog,">

  <!-- base rule, kept as it is -->
  <rule id="130100" level="5">
    <if_sid>5716</if_sid>
    <user>$ADMINS</user>
    <description>Admin login</description>
  </rule>

  <rule id="130101" level="10">
    <if_sid>130100</if_sid>
    <match>--force</match>
    <description>Admin login with force</description>
  </rule>

  <rule id="130102" level="3">
    <if_sid>5716</if_sid>
    <match>lab</match>
    <description>Login from the lab</description>
  </rule>

</group>
"""

NEW_RULE = """<rule id="130150" level="6">
  <if_sid>130100</if_sid>
  <srcip>10.0.0.0/8</srcip>
  <description>Admin login from inside</description>
  <group>authentication_success,</group>
</rule>"""


@pytest.fixture()
def setup(tmp_path):
    folder = tmp_path / "etc" / "rules"
    folder.mkdir(parents=True)
    path = folder / "local_rules.xml"
    path.write_bytes(LOCAL.encode("utf-8"))
    conv = Converter(base_dir=None)
    conv.base_dir = str(tmp_path)          # backups go here, not into the project
    ws = Workspace(conv)
    ws.load_paths([str(folder)])
    key = next(iter(ws.files))
    return ws, Editor(ws), key, path


def do(editor, request):
    plan = editor.plan(request)
    assert plan.ok, plan.errors
    return editor.apply(request, editor.base(plan), True)


def test_spans_skip_comments_and_find_every_rule():
    text = '<group name="a,">\n<!-- <rule id="1"> not a rule </rule> -->\n<rule id="2" level="1"><description>x</description></rule>\n</group>'
    assert [s.rule_id for s in spans(text)] == ["2"]


def test_edit_changes_only_that_rule(setup):
    ws, ed, key, _ = setup
    xml = ed.rule_text(key, "130102").replace('level="3"', 'level="4"')
    do(ed, {"op": "edit", "file": key, "id": "130102", "xml": xml})
    text = ws.files[key].text
    assert '<rule id="130102" level="4">' in text
    assert "<!-- base rule, kept as it is -->" in text and '<var name="ADMINS">' in text
    assert text.replace('level="4"', 'level="3"', 1) == LOCAL
    assert next(r for r in ws.rules if r.id == "130102").level == 4


def test_nothing_changes_without_confirm_or_with_a_stale_check(setup):
    ws, ed, key, _ = setup
    request = {"op": "create", "file": key, "xml": NEW_RULE}
    plan = ed.plan(request)
    base = ed.base(plan)
    with pytest.raises(Refused):
        ed.apply(request, base, False)
    with pytest.raises(Refused):
        ed.apply(request, "not-the-base", True)
    assert ws.files[key].text == LOCAL and not ws.changes
    other = ed.rule_text(key, "130102").replace("lab", "lab2")
    do(ed, {"op": "edit", "file": key, "id": "130102", "xml": other})
    with pytest.raises(Refused, match="changed since"):
        ed.apply(request, base, True)        # checked before the other change


def test_create_places_the_rule_and_refuses_placeholders_and_duplicates(setup):
    ws, ed, key, _ = setup
    template = ed.template(parent="130100")
    with pytest.raises(Refused, match="placeholder"):
        ed.plan({"op": "create", "file": key, "xml": template["xml"]})
    do(ed, {"op": "create", "file": key, "xml": NEW_RULE, "after": "130101"})
    text = ws.files[key].text
    assert text.index("130101") < text.index("130150") < text.index("130102")
    assert '  <rule id="130150" level="6">\n    <if_sid>130100</if_sid>' in text
    plan = ed.plan({"op": "create", "file": key, "xml": NEW_RULE})
    assert not plan.ok and any("ID002" in e for e in plan.errors)


def test_new_rule_in_a_new_file(setup):
    ws, ed, key, path = setup
    folder = ed.folders()[0]
    do(ed, {"op": "create", "xml": NEW_RULE, "new_file": {"name": "extra_rules", "folder": folder, "group": "local,ssh"}})
    entry = ws.files[folder + "/extra_rules.xml"]
    assert entry.new and entry.text.startswith('<group name="local,ssh,">')
    with pytest.raises(Refused):
        ed.plan({"op": "create", "xml": NEW_RULE.replace("130150", "130151"), "new_file": {"name": "0100-x.xml"}})
    saved = ed.save(True, True)
    assert os.path.exists(path.parent / "extra_rules.xml") and saved["written"]


def test_rules_that_others_depend_on_cannot_be_removed(setup):
    ws, ed, key, _ = setup
    for op in ("disable", "delete"):
        plan = ed.plan({"op": op, "file": key, "id": "130100", "typed": "130100"})
        assert not plan.ok and "130101" in plan.errors[0]
    edited = ed.rule_text(key, "130101").replace("<if_sid>130100</if_sid>", "<if_sid>130999</if_sid>")
    plan = ed.plan({"op": "edit", "file": key, "id": "130101", "xml": edited})
    assert not plan.ok and "130999" in plan.errors[0]


def test_a_group_wrapper_is_refused(setup):
    ws, ed, key, _ = setup
    with pytest.raises(Refused, match="without the <group"):
        ed.plan({"op": "create", "file": key, "xml": '<group name="x,">' + NEW_RULE + "</group>"})


def test_delete_needs_the_id_typed(setup):
    ws, ed, key, _ = setup
    with pytest.raises(Refused, match="type the rule id"):
        ed.plan({"op": "delete", "file": key, "id": "130102", "typed": "13010"})
    do(ed, {"op": "delete", "file": key, "id": "130102", "typed": "130102"})
    assert "130102" not in ws.files[key].text and "\n\n\n" not in ws.files[key].text


def test_disable_and_enable_give_back_the_same_text(setup):
    ws, ed, key, _ = setup
    do(ed, {"op": "disable", "file": key, "id": "130101"})
    text = ws.files[key].text
    assert "<!-- sigmaforge:disabled" in text and "--force" not in text and DASHES in text
    assert "130101" not in {r.id for r in ws.rules}
    assert [d["id"] for d in ed.disabled_rules()] == ["130101"]
    do(ed, {"op": "enable", "file": key, "id": "130101"})
    assert ws.files[key].text == LOCAL and not ws.files[key].changed


def test_new_lint_errors_are_refused(setup):
    ws, ed, key, _ = setup
    xml = ed.rule_text(key, "130102").replace('level="3"', 'level="3" frequency="5"')
    plan = ed.plan({"op": "edit", "file": key, "id": "130102", "xml": xml})
    assert not plan.ok and any("CR001" in e for e in plan.errors)


def test_overwrite_needs_a_rule_to_replace(setup):
    ws, ed, key, _ = setup
    bad = NEW_RULE.replace('<rule id="130150"', '<rule id="130150" overwrite="yes"')
    plan = ed.plan({"op": "create", "file": key, "xml": bad})
    assert not plan.ok and any("overwrite" in e for e in plan.errors)
    if ws.converter.stock.has("5716"):
        copy = ed.template(override="5716")
        assert '<rule overwrite="yes"' in copy["xml"] and 'id="5716"' in copy["xml"]
        plan = ed.plan({"op": "create", "file": key, "xml": copy["xml"]})
        assert plan.ok, plan.errors


def test_undo_only_the_latest_and_discard(setup):
    ws, ed, key, _ = setup
    first = do(ed, {"op": "create", "file": key, "xml": NEW_RULE})
    second = do(ed, {"op": "disable", "file": key, "id": "130102"})
    with pytest.raises(Refused):
        ed.undo(first.number, True)
    ed.undo(second.number, True)
    assert "sigmaforge:disabled" not in ws.files[key].text and "130150" in ws.files[key].text
    assert ed.discard(True) == 1
    assert ws.files[key].text == LOCAL and not ws.changes


def test_shipped_files_are_read_only(tmp_path):
    folder = tmp_path / "var" / "ossec" / "ruleset" / "rules"
    folder.mkdir(parents=True)
    (folder / "0095-sshd_rules.xml").write_text(
        '<group name="sshd,">\n  <rule id="5799" level="3">\n    <match>x</match>\n    <description>y</description>\n  </rule>\n</group>\n')
    ws = Workspace(Converter())
    ws.load_paths([str(folder)])
    ed = Editor(ws)
    key = next(iter(ws.files))
    with pytest.raises(Refused, match="ships with Wazuh"):
        ed.plan({"op": "disable", "file": key, "id": "5799"})
    ws2 = Workspace(Converter())
    ws2.load_stock()
    assert not ws2.writable(next(iter(ws2.files.values())))[0]


def test_save_backs_up_keeps_line_endings_and_refuses_a_file_changed_on_disk(setup):
    ws, ed, key, path = setup
    path.write_bytes(LOCAL.replace("\n", "\r\n").encode("utf-8-sig"))
    ws.clear()
    ws.load_paths([str(path.parent)])
    key = next(iter(ws.files))
    do(ed, {"op": "create", "file": key, "xml": NEW_RULE})
    with pytest.raises(Refused):
        ed.save(True, False)
    saved = ed.save(True, True)
    data = path.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf") and b"\r\n" in data and b"130150" in data and b"\n\n" not in data
    backup = os.listdir(saved["backups"])
    assert len(backup) == 1
    assert not ws.unsaved and not ws.changes
    do(ed, {"op": "delete", "file": key, "id": "130150", "typed": "130150"})
    path.write_bytes(data + b"<!-- someone else -->\r\n")
    with pytest.raises(Refused, match="changed on disk"):
        ed.save(True, True)
    assert b"130150" in path.read_bytes()


def test_download_holds_the_changed_files_and_the_list(setup):
    ws, ed, key, _ = setup
    do(ed, {"op": "create", "file": key, "xml": NEW_RULE})
    with zipfile.ZipFile(io.BytesIO(ed.download())) as archive:
        names = archive.namelist()
        assert "local_rules.xml" in names and "CHANGES.txt" in names
        assert b"130150" in archive.read("local_rules.xml")


def test_api_refuses_to_replace_unsaved_changes_and_honours_read_only(setup, monkeypatch):
    from fastapi.testclient import TestClient
    from sigmaforge import api

    ws, _, key, path = setup
    client = TestClient(api.app)
    monkeypatch.setattr(api, "workspace", ws)
    monkeypatch.setattr(api, "editor", Editor(ws))
    request = {"op": "create", "file": key, "xml": NEW_RULE}
    checked = client.post("/api/manage/check", json=request).json()
    assert checked["ok"] and "+  <rule id=\"130150\"" in checked["diff"][0]["diff"]
    assert client.post("/api/manage/apply", json={**request, "base": checked["base"]}).status_code == 409   # no confirm
    done = client.post("/api/manage/apply", json={**request, "base": checked["base"], "confirm": True})
    assert done.status_code == 200 and done.json()["summary"]["unsaved"] == 1
    again = client.post("/api/workspace/load", json={"paths": [str(path.parent)], "replace": True})
    assert again.status_code == 409 and "not saved" in again.json()["detail"]
    monkeypatch.setattr(api, "EDITS", False)
    assert client.post("/api/manage/check", json=request).status_code == 403
    assert client.get(f"/api/workspace/rule/130100").json()["writable"] is False


def test_a_whole_file_edit_must_still_read(tmp_path):
    rule = tmp_path / "rule.yml"
    rule.write_text("title: Test rule\nlogsource:\n  product: windows\n  service: security\n"
                    "detection:\n  sel:\n    EventID: 4625\n  condition: sel\nlevel: low\n")
    ws = Workspace(Converter())
    ws.load_paths([str(rule)])
    ed = Editor(ws)
    key = next(iter(ws.files))
    plan = ed.plan({"op": "file", "file": key, "text": "just: text\n"})
    assert not plan.ok
    do(ed, {"op": "file", "file": key, "text": rule.read_text().replace("level: low", "level: medium")})
    assert ws.rules[0].severity == "medium"


def test_serve_flags():
    from sigmaforge.cli import build_parser
    args = build_parser().parse_args(["serve", "--host", "0.0.0.0", "--allow-edits"])
    assert args.allow_edits and not args.read_only
    with pytest.raises(SystemExit):
        build_parser().parse_args(["serve", "--read-only", "--allow-edits"])
