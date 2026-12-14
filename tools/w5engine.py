#!/usr/bin/env python3
"""Layer-2 harness: replay Wazuh 4 archive records through the Wazuh 5 engine.

Three sub-commands:

  prepare  ARCHIVES.jsonl [...] -o IN.jsonl [--per-key N]
      Host side. Stratified sample (N per decoder key; Windows split by channel).
      Non-Windows records replay their full_log. Windows records have no raw
      EventXML in a 4.x archive, so EventXML is rebuilt from win.system and
      win.eventdata (Wazuh 4 lower-cases the first letter of each Data Name; it
      is upper-cased back -- recorded per record as `rebuilt: true`).

  run      IN.jsonl -o OUT.jsonl [--socket PATH] [--space standard]
      VM side, stdlib only. POSTs each record to the engine's /logtest on its
      local API socket (no indexer credentials involved) and stores the output.

  compare  IN.jsonl OUT.jsonl --json REPORT.json
      Host side. For each 4.x data.* key, finds the 5.x fields carrying the same
      value in the same event -> empirical 4.x->5.x correspondence, and checks
      it against config/w5_fieldmap.yml.
"""
import argparse, collections, json, os, re, socket, sys
from xml.sax.saxutils import escape, quoteattr

SOCK = "/usr/share/wazuh-indexer/engine/sockets/engine-api-http.sock"


def flatten(d, prefix=""):
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            out.update(flatten(v, f"{prefix}{k}."))
    elif isinstance(d, list):
        for v in d:
            for k, vv in flatten(v, prefix).items():
                out.setdefault(k, vv if not isinstance(vv, list) else vv)
                if k in out and out[k] != vv:
                    out[k] = out[k] if isinstance(out[k], list) else [out[k]]
                    if vv not in out[k]:
                        out[k].append(vv)
    else:
        out[prefix[:-1]] = d
    return out


# ------------------------------------------------------------------ prepare
def _upper1(k):
    return k[:1].upper() + k[1:]


def _w4_unescape(v):
    # Wazuh 4's eventchannel JSON stores each backslash of a real Windows value
    # as two literal backslashes. Real EventXML (what 5.x parses) has one.
    return str(v).replace("\\\\", "\\")


def windows_xml(win):
    s = win.get("system") or {}
    ed = {k: _w4_unescape(v) for k, v in (win.get("eventdata") or {}).items()}
    sysxml = (
        f"<Provider Name={quoteattr(s.get('providerName', ''))} Guid={quoteattr(s.get('providerGuid', ''))}/>"
        f"<EventID>{escape(str(s.get('eventID', '')))}</EventID>"
        f"<Version>{escape(str(s.get('version', '')))}</Version>"
        f"<Level>{escape(str(s.get('level', '')))}</Level>"
        f"<Task>{escape(str(s.get('task', '')))}</Task>"
        f"<Opcode>{escape(str(s.get('opcode', '')))}</Opcode>"
        f"<Keywords>{escape(str(s.get('keywords', '')))}</Keywords>"
        f"<TimeCreated SystemTime={quoteattr(s.get('systemTime', ''))}/>"
        f"<EventRecordID>{escape(str(s.get('eventRecordID', '')))}</EventRecordID>"
        f"<Execution ProcessID={quoteattr(str(s.get('processID', '')))} ThreadID={quoteattr(str(s.get('threadID', '')))}/>"
        f"<Channel>{escape(s.get('channel', ''))}</Channel>"
        f"<Computer>{escape(s.get('computer', ''))}</Computer>"
    )
    data = "".join(f"<Data Name={quoteattr(_upper1(k))}>{escape(str(v))}</Data>" for k, v in ed.items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            f"<System>{sysxml}</System><EventData>{data}</EventData></Event>")


def decoder_key(rec, by_rule=False):
    if by_rule and (rec.get("rule") or {}).get("id"):
        return "rule:" + str(rec["rule"]["id"])
    name = (rec.get("decoder") or {}).get("name", "?")
    if rec.get("syscheck") and name.startswith("syscheck"):
        return fim_decoder(rec["syscheck"])
    if name == "windows_eventchannel":
        ch = (((rec.get("data") or {}).get("win") or {}).get("system") or {}).get("channel", "unknown")
        return f"{name}:{ch}"
    return name


def prepare(a):
    per = collections.Counter()
    n = 0
    with open(a.out, "w", encoding="utf-8") as o:
        for f in a.files:
            with open(f, encoding="utf-8", errors="replace") as h:
                for line in h:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    key = decoder_key(rec, a.by_rule)
                    if per[key] >= a.per_key:
                        continue
                    data = rec.get("data") or {}
                    rebuilt = False
                    queue = 1
                    if (rec.get("decoder") or {}).get("name") == "windows_eventchannel" and "win" in data:
                        event, rebuilt, loc = windows_xml(data["win"]), True, "EventChannel"
                    elif rec.get("syscheck"):
                        event, rebuilt, loc, queue = fim_legacy(rec["syscheck"]), True, "syscheck", 8
                    elif rec.get("full_log"):
                        event, loc = rec["full_log"], rec.get("location") or "unknown"
                    else:
                        continue
                    per[key] += 1
                    n += 1
                    top = {k: rec[k] for k in ("syscheck", "rule") if k in rec}
                    o.write(json.dumps({"n": n, "key": key, "location": loc, "event": event, "queue": queue,
                                        "decoder_name": (rec.get("decoder") or {}).get("name", ""),
                                        "rebuilt": rebuilt, "data": data, "top": top,
                                        "full_log": rec.get("full_log", "")}) + "\n")
    print(json.dumps(per, indent=1))


_ARCH_PREFIX = re.compile(r"^\[x(?:32|64)\]\s*")


def is_registry(sc):
    """4.x syscheck block is a registry entry: the path is a hive (optionally behind an
    "[x32] "/"[x64] " arch prefix, A100509) or the agent reported an arch."""
    path = _ARCH_PREFIX.sub("", str(sc.get("path", "")))
    return path.startswith("HKEY_") or bool(sc.get("arch"))


def fim_decoder(sc):
    """The 4.x FIM decoder a syscheck block goes through, from its content. The archive's
    decoder.name is not reliable for FIM: A47547 is an "added" event (4.x fired 554) stored
    with decoder syscheck_integrity_changed (precision F-059)."""
    ev = str(sc.get("event") or "modified")
    if is_registry(sc):
        kind = "value" if sc.get("value_name") else "key"
        return f"syscheck_registry_{kind}_{ {'added': 'added', 'deleted': 'deleted'}.get(ev, 'modified') }"
    return {"added": "syscheck_new_entry", "deleted": "syscheck_deleted"}.get(ev, "syscheck_integrity_changed")


def fim_legacy(sc):
    """Rebuild the Wazuh 4 agent's syscheck message (what decoder/wazuh-fim-legacy/0
    reads: type=event, data.path/type/version) from an alert's syscheck block."""
    ev = sc.get("event") or "modified"
    reg = is_registry(sc)
    attrs = {"type": ("registry_value" if sc.get("value_name") else "registry_key") if reg else "file"}
    for k4, k5 in (("size_after", "size"), ("perm_after", "perm"), ("uid_after", "uid"), ("gid_after", "gid"),
                   ("uname_after", "user_name"), ("gname_after", "group_name"), ("inode_after", "inode"),
                   ("mtime_after", "mtime"), ("md5_after", "hash_md5"), ("sha1_after", "hash_sha1"),
                   ("sha256_after", "hash_sha256"), ("value_type", "value_type")):
        if sc.get(k4) not in (None, ""):
            v = sc[k4]
            attrs[k5] = int(v) if k5 in ("size", "inode", "mtime") and str(v).isdigit() else v
    data = {"path": _ARCH_PREFIX.sub("", str(sc.get("path", ""))) if reg else sc.get("path"), "version": "2.0", "mode": sc.get("mode", "scheduled"), "type": ev,
            "timestamp": 0, "attributes": attrs}
    if sc.get("arch"):
        data["arch"] = sc["arch"]
    if sc.get("value_name"):
        data["value_name"] = sc["value_name"]
    if sc.get("changed_attributes"):
        data["changed_attributes"] = sc["changed_attributes"]
    return json.dumps({"type": "event", "data": data}, separators=(",", ":"))


# ---------------------------------------------------------------------- run
def post(path, body, sock=SOCK):
    raw = json.dumps(body).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(sock)
    req = (f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
           f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n").encode() + raw
    s.sendall(req)
    buf = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    if b"chunked" in head.lower():
        out, rest = b"", body
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            size = int(size.split(b";")[0] or b"0", 16)
            if size == 0:
                break
            out += rest[:size]
            rest = rest[size + 2:]
        body = out
    return json.loads(body.decode("utf-8", "replace"))


def run(a):
    done = 0
    with open(a.inp, encoding="utf-8") as h, open(a.out, "w", encoding="utf-8") as o:
        for line in h:
            rec = json.loads(line)
            body = {"queue": rec.get("queue", 1), "location": rec["location"], "event": rec["event"],
                    "space": a.space, "trace_level": a.trace}
            try:
                res = post("/logtest", body, a.socket)
            except Exception as exc:  # recorded, never fatal
                res = {"status": "EXC", "error": repr(exc)}
            o.write(json.dumps({"n": rec["n"], "key": rec["key"], "res": res}) + "\n")
            done += 1
    print("records", done)


# ------------------------------------------------------------------ compare
def _vals(v):
    if isinstance(v, list):
        return {str(x) for x in v}
    return {str(v)}


def compare(a):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from sigmaforge import w5
    t = w5.W5Target(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ins = {}
    with open(a.inp, encoding="utf-8") as h:
        for line in h:
            r = json.loads(line)
            ins[r["n"]] = r
    corr = collections.defaultdict(collections.Counter)   # 4x key -> 5x field -> hits
    seen4 = collections.Counter()
    per_key = collections.defaultdict(lambda: collections.Counter())
    integ = collections.defaultdict(collections.Counter)
    fields5 = collections.defaultdict(collections.Counter)
    with open(a.out, encoding="utf-8") as h:
        for line in h:
            r = json.loads(line)
            src = ins.get(r["n"])
            res = r["res"]
            ok = res.get("status") == "OK"
            per_key[r["key"]]["ok" if ok else "error"] += 1
            if not ok:
                continue
            out = (res.get("result") or {}).get("output") or {}
            flat5 = flatten(out)
            name = (((out.get("wazuh") or {}).get("integration") or {}).get("name")) or "(none)"
            integ[r["key"]][name] += 1
            for k in flat5:
                fields5[r["key"]][k] += 1
            if not (res.get("result") or {}).get("validation", {}).get("valid", True):
                per_key[r["key"]]["invalid"] += 1
            vindex = collections.defaultdict(set)
            for k, v in flat5.items():
                if k.startswith(("event.original", "wazuh.", "@timestamp", "related.")):
                    continue
                for x in _vals(v):
                    vindex[x].add(k)
                    if "\\" in x:
                        vindex[x.split("\\")[-1]].add(k + "~tail")
            data = flatten(src["data"]) if src else {}
            for k4, v4 in data.items():
                if isinstance(v4, (dict, list)) or v4 in ("", None):
                    continue
                seen4[k4] += 1
                hits = set()
                for x in _vals(v4):
                    hits |= vindex.get(x, set())
                    hits |= {h + "~lc" for h in vindex.get(x.lower(), set())} if x.lower() != x else set()
                for hit in hits:
                    corr[k4][hit] += 1
    rows = []
    for k4, n in seen4.most_common():
        best = corr[k4].most_common(3)
        try:
            mapped, how = t.resolve(k4, {}, wazuh4=True)
        except w5.Block as b:
            mapped, how = "", b.code
        top = best[0][0] if best else ""
        rows.append({"w4": k4, "events": n, "map": mapped, "map_how": how,
                     "observed": [{"w5": f, "hits": c, "pct": round(100 * c / n, 1)} for f, c in best],
                     "agrees": bool(mapped) and any(f.split("~")[0] == mapped for f, _ in best)})
    rep = {"per_key": {k: dict(v) for k, v in per_key.items()},
           "integration_by_key": {k: dict(v) for k, v in integ.items()},
           "w5_fields_by_key": {k: dict(v.most_common()) for k, v in fields5.items()},
           "correspondence": rows}
    json.dump(rep, open(a.json, "w"), indent=1)
    print(json.dumps(rep["per_key"], indent=0))
    print(json.dumps(rep["integration_by_key"], indent=0))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare"); p.add_argument("files", nargs="+"); p.add_argument("-o", "--out", required=True)
    p.add_argument("--per-key", type=int, default=300)
    p.add_argument("--by-rule", action="store_true", help="stratify by 4.x rule.id (alerts files)")
    p.set_defaults(fn=prepare)
    p = sub.add_parser("run"); p.add_argument("inp"); p.add_argument("-o", "--out", required=True)
    p.add_argument("--socket", default=SOCK); p.add_argument("--space", default="standard")
    p.add_argument("--trace", default="NONE"); p.set_defaults(fn=run)
    p = sub.add_parser("compare"); p.add_argument("inp"); p.add_argument("out"); p.add_argument("--json", required=True)
    p.set_defaults(fn=compare)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
