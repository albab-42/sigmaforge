"""Regression tests for the verification harness (tools/), on synthetic records only."""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import w5engine  # noqa: E402
import w5verify  # noqa: E402
from sigmaforge import w5  # noqa: E402


def test_fim_decoder_from_content_not_archive_name():
    """F-059: an 'added' file event stored with decoder syscheck_integrity_changed is a new entry."""
    rec = {"decoder": {"name": "syscheck_integrity_changed"},
           "syscheck": {"event": "added", "path": "/etc/example.conf"}}
    assert w5engine.decoder_key(rec) == "syscheck_new_entry"
    assert w5engine.fim_decoder({"event": "deleted", "path": "/tmp/x"}) == "syscheck_deleted"


def test_fim_registry_with_arch_prefix():
    """F-059: '[x32] HKEY_...' paths are registry entries; value vs key from value_name."""
    sc = {"event": "modified", "path": "[x32] HKEY_LOCAL_MACHINE\Software\Example", "value_name": "Val"}
    assert w5engine.fim_decoder(sc) == "syscheck_registry_value_modified"
    assert w5engine.fim_decoder({"event": "added", "path": "HKEY_LOCAL_MACHINE\Software\Example"}) \
        == "syscheck_registry_key_added"
    assert '"path":"HKEY_LOCAL_MACHINE' in w5engine.fim_legacy(sc)


def test_synthesize_does_not_write_presence_anchor_literal():
    """F-059: the anchor registry.value: "*" means 'present'; synthesis must take the value from
    syscheck.value_name, never write the literal '*' (that made every registry event a value event)."""
    t = w5.W5Target(os.path.join(os.path.dirname(__file__), ".."))
    key_ev = w5verify.synthesize({"data": {"syscheck": {"path": "HKEY_LOCAL_MACHINE\Software\Example",
                                                        "event": "added"}},
                                  "decoder_name": "syscheck_registry_key_added"}, t)
    assert "value" not in (key_ev.get("registry") or {}), key_ev
    val_ev = w5verify.synthesize({"data": {"syscheck": {"path": "HKEY_LOCAL_MACHINE\Software\Example",
                                                        "event": "added", "value_name": "Val"}},
                                  "decoder_name": "syscheck_registry_value_added"}, t)
    assert val_ev["registry"]["value"] == "Val", val_ev


def test_synthesized_events_have_no_message_where_the_engine_writes_none():
    """F-067: a made-up message let rules pass the sweep that can never fire on a real event."""
    t = w5.W5Target(os.path.join(os.path.dirname(__file__), ".."))
    line = '192.0.2.1 - - [04/Dec/2026:10:00:00 +0000] "GET /probe HTTP/1.1" 404 10 "-" "probe"'
    ev = w5verify.synthesize({"data": {"id": "404", "url": "/probe"}, "full_log": line, "decoder_name": "web-accesslog"}, t)
    assert "message" not in ev and ev["event"]["dataset"] == "apache-access", ev
    ev = w5verify.synthesize({"data": {}, "full_log": "Dec  4 10:00:00 h sshd[1]: probe text", "decoder_name": "sshd"}, t)
    assert ev["message"] == "probe text" and ev["process"]["name"] == "sshd", ev


def test_synthesized_group_event_puts_target_in_group():
    """F-068: the harness follows the same event-ID table the engine replay established."""
    t = w5.W5Target(os.path.join(os.path.dirname(__file__), ".."))
    win = {"system": {"eventID": "4732", "channel": "Security"}, "eventdata": {"targetSid": "S-1-5-32-9999", "targetUserName": "Probe"}}
    ev = w5verify.synthesize({"data": {"win": win}, "decoder_name": "windows_eventchannel"}, t)
    assert ev["group"] == {"id": "S-1-5-32-9999", "name": "Probe"} and "target" not in ev.get("user", {}), ev
