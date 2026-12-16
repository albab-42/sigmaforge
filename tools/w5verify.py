#!/usr/bin/env python3
"""Host side of the Wazuh 5 verification harness (pairs with w5lab.py on the VM).

  rules   CORPUS... -o RULES.jsonl --product TITLE [--all]
        Compile Wazuh 4 XML; write accepted rules with logsource.product set to
        the test integration's title. --all also writes blocked rules that got
        as far as a document (for false-block probing).
  l1      ALERTS_IN.jsonl -o EVENTS.jsonl
        Layer 1: synthesize each 4.x event's normalized form from its data.*
        keys through w5_fieldmap.yml (independent of 5.x decoders).
  l3      ALERTS_IN.jsonl ENGINE_OUT.jsonl -o EVENTS.jsonl
        Layer 3 input: the 5.0.0 engine's own normalized output for the same event.
  score   ALERTS_IN.jsonl RULES.jsonl DETECT_OUT.jsonl --json REPORT.json
        Recall per 4.x rule id: did the converted rule fire on the event that
        fired it in 4.x? Plus every other converted rule that fired (precision).
"""
import argparse, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sigmaforge import w5, inherit
from sigmaforge.service import Converter

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def compile_corpora(paths, child_alerts="both"):
    conv = Converter()
    import glob
    rules = []
    for p in paths:
        files = sorted(glob.glob(os.path.join(p, "**", "*.xml"), recursive=True)) if os.path.isdir(p) else [p]
        for f in files:
            got, _, errors = conv.read(open(f, encoding="utf-8", errors="replace").read(), "wazuh-xml", os.path.basename(f))
            if errors:      # never measure a corpus with a file missing (F-079)
                raise SystemExit("cannot read the whole corpus: " + "; ".join(errors))
            rules += got
    known = {str(r.id) for r in rules if r.id}
    folded, quiet = w5.fold_with_stock(rules, conv.stock)
    t = w5.W5Target(BASE)
    return w5.compile_all([("wazuh-xml", r, str(r.id)) for r in folded], t, child_alerts=child_alerts,
                          silencers=quiet), folded


def _record(r, product, predicted, code=""):
    doc = json.loads(json.dumps(r.doc))
    orig = doc["logsource"]["product"]
    doc["logsource"]["product"] = product
    doc["metadata"]["title"] = f"sf-{r.label} {doc['metadata']['title']}"[:256]
    return {"id": r.label, "orig_product": orig, "predicted": predicted, "code": code,
            "problems": r.problems, "doc": doc}


def blocked_with_raw_fields(paths, sample, seed=7):
    """Rules blocked only because a field has no WCS mapping, recompiled with the
    Wazuh 4 field name kept as-is. The compiler predicts the CM rejects them."""
    import random
    orig = w5.W5Target.resolve

    def raw(self, name, logsource, wazuh4):
        try:
            return orig(self, name, logsource, wazuh4)
        except w5.Block as b:
            if b.code in ("FIELD-UNKNOWN",):
                return (name[5:] if name.startswith("data.") else name), "native"
            raise
    first, _ = compile_corpora(paths)
    code = {r.label: (r.problems[0].split(":")[0] if r.problems else "") for r in first}
    w5.W5Target.resolve = raw
    try:
        again, _ = compile_corpora(paths)
    finally:
        w5.W5Target.resolve = orig
    cands = [r for r in again if r.accepted and code.get(r.label) == "FIELD-UNKNOWN"]
    random.Random(seed).shuffle(cands)
    return cands[:sample]


INVALID = [  # (id, mutation, expected) -- deliberately broken documents
    ("INV-unknown-field", lambda d: d["detection"].update(selection={"no.such.field.sf": "x"}), "reject"),
    ("INV-i-modifier", lambda d: d["detection"].update(selection={"message|re|i": "x"}), "reject"),
    ("INV-bad-level", lambda d: d.update(level="severe"), "reject"),
    ("INV-bad-status", lambda d: d.update(status="draftish"), "reject"),
    ("INV-no-condition", lambda d: d["detection"].pop("condition"), "reject"),
    ("INV-product-space", lambda d: d["logsource"].update(product="sigmaforge test"), "reject"),
    ("INV-no-title", lambda d: d["metadata"].pop("title"), "reject"),
    ("INV-dup-title", None, "reject"),
]


def cmd_rules(a):
    res, _ = compile_corpora(a.corpora)
    n = 0
    with open(a.out, "w", encoding="utf-8") as o:
        for r in res:
            if r.accepted:
                o.write(json.dumps(_record(r, a.product, "accept")) + "\n")
                n += 1
        print("accepted", n)
        if a.blocked_sample:
            # The field the compiler could not map, in an otherwise valid rule:
            # tests the prediction "the CM rejects a field WCS does not define".
            import random
            base = next(r for r in res if r.accepted)
            seen, picked = set(), []
            blocked = [r for r in res if r.problems and r.problems[0].startswith("FIELD-UNKNOWN")]
            random.Random(7).shuffle(blocked)
            for r in blocked:
                hit = re.search(r"'([^']+)'", r.problems[0])
                fld = hit.group(1) if hit else None
                if fld:
                    fld = fld[5:] if fld.startswith("data.") else fld
                if not fld or fld in seen:
                    continue
                seen.add(fld)
                rec = _record(base, a.product, "block", "FIELD-UNKNOWN")
                rec["id"] = f"{r.label}-raw"
                rec["field"] = fld
                rec["doc"]["metadata"]["title"] = f"sf-{r.label}-raw {fld}"[:256]
                rec["doc"]["detection"] = {"selection": {fld: "sigmaforge-probe"}, "condition": "selection"}
                picked.append(rec)
                if len(picked) >= a.blocked_sample:
                    break
            for rec in picked:
                o.write(json.dumps(rec) + "\n")
            print("blocked sample (raw fields)", len(picked))
        if a.invalid:
            base = next(r for r in res if r.accepted)
            for iid, mutate, exp in INVALID:
                rec = _record(base, a.product, "block", "INVALID")
                rec["id"] = iid
                if mutate:
                    rec["doc"]["metadata"]["title"] = f"sf-{iid}"
                    mutate(rec["doc"])
                o.write(json.dumps(rec) + "\n")
            print("invalid", len(INVALID))


# ---------------------------------------------------------------- layer 1
def _flat(d, prefix=""):
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, dict):
            out.update(_flat(v, f"{prefix}{k}."))
        else:
            out[f"{prefix}{k}"] = v
    return out


def _get(ev, dotted):
    cur = ev
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _set(ev, dotted, value):
    cur = ev
    parts = dotted.split(".")
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
        if not isinstance(cur, dict):
            return
    cur[parts[-1]] = value


def synthesize(rec, t):
    """4.x archive record -> WCS event, using only the field map (Layer 1)."""
    ev = {}
    data = _flat(rec.get("data") or {})
    win = rec.get("decoder_name") == "windows_eventchannel" or any(k.startswith("win.") for k in data)
    for k, v in data.items():
        if v in (None, ""):
            continue
        lk = k.lower()
        if win and isinstance(v, str):
            v = w5._halve_backslashes(v, False)
        if lk == "win.system.providername":
            continue            # not carried into WCS by the 5.0.0 windows decoders (F-002)
        if lk == "win.system.channel":
            ds = t.channel_to_dataset.get(v)
            if ds:
                _set(ev, "event.dataset", ds)
            continue
        if lk == "win.system.severityvalue":
            low = str(v).lower()
            if low in ("audit_success", "audit_failure"):
                _set(ev, "event.outcome", low.split("_")[1])
                _set(ev, "log.level", "information")
            else:
                _set(ev, "log.level", low)
            continue
        if lk in t.wazuh4_by_event:
            code = str(data.get("win.system.eventID") or "")
            for codes, field, label in t.wazuh4_by_event[lk]:
                if codes is None or (code.isdigit() and int(code) in codes):
                    _set(ev, field, label + str(v))
                    break
            continue
        try:
            wcs, how = t.resolve(k, {"decoder": rec.get("decoder_name") or ""}, wazuh4=True)
        except w5.Block:
            continue
        if how == "hashes" or not wcs or wcs in t.not_emitted:
            continue
        ftype, _ = t.wcs_type(wcs)
        if ftype in w5.NUMERIC_TYPES:
            try:
                v = int(v)
            except (TypeError, ValueError):
                continue
        if wcs == "process.args":
            cur = ev.get("process", {}).get("args", [])
            _set(ev, wcs, cur + [v])
            continue
        _set(ev, wcs, v)
    dec = rec.get("decoder_name") or ""
    for f, v in (t.decoder_anchors.get(dec) or {}).items():
        # "*" means "present" (the value comes from the data, e.g. registry.value from
        # syscheck.value_name) and "!f" means "absent": neither is a value to write.
        if v == "*" or f.startswith("!"):
            continue
        _set(ev, f, v[0] if isinstance(v, list) else v)     # a list is "any of these": an event has one
    # F-067: these 5.0.0 decoders write no `message`; inventing one hid rules that can never fire.
    source = {"auditd": "auditd", "web-accesslog": "apache-http/apache-access", "sca": "wazuh-sca",
              "syscollector": "wazuh-it-hygiene"}.get(dec)
    if source == "apache-http/apache-access":
        _set(ev, "event.dataset", "apache-access")
    silent = source in set((t.verified or {}).get("no_message") or [])
    if rec.get("full_log") and not win and not silent and not dec.startswith("syscheck"):
        msg = re.sub(r"^\w{3}\s+\d+\s[\d:]+\s\S+\s[^:]+:\s", "", rec["full_log"])
        _set(ev, "message", msg)
        # The 4.x predecoder takes program_name/pid from the syslog header; the
        # archive record does not store them, so read them back (40704 needs
        # program_name via its parent 40700).
        hdr = re.match(r"^\w{3}\s+\d+\s[\d:]+\s\S+\s([^\[:\s]+)(?:\[(\d+)\])?:\s", rec["full_log"])
        if hdr:
            for name, val in (("program_name", hdr.group(1)), ("pid", hdr.group(2))):
                if not val:
                    continue
                try:
                    wcs, _how = t.resolve(name, {"decoder": dec}, wazuh4=True)
                except w5.Block:
                    continue
                if wcs and wcs not in t.not_emitted and not _get(ev, wcs):
                    ftype, _ = t.wcs_type(wcs)
                    _set(ev, wcs, int(val) if ftype in w5.NUMERIC_TYPES and val.isdigit() else val)
    return ev


def cmd_l1(a):
    t = w5.W5Target(BASE)
    n = 0
    with open(a.inp, encoding="utf-8") as h, open(a.out, "w", encoding="utf-8") as o:
        for line in h:
            r = json.loads(line)
            data = dict(r["data"] or {})
            if (r.get("top") or {}).get("syscheck"):
                data["syscheck"] = r["top"]["syscheck"]
            rec = {"data": data, "full_log": r.get("full_log"), "decoder_name": r.get("decoder_name", "")}
            if r["key"].startswith("rule:") is False and r["key"].startswith("windows_eventchannel"):
                rec["decoder_name"] = "windows_eventchannel"
            if r.get("rebuilt"):
                rec["decoder_name"] = "windows_eventchannel"
            o.write(json.dumps({"id": r["n"], "key": r["key"], "event": synthesize(rec, t)}) + "\n")
            n += 1
    print("events", n)


def cmd_l3(a):
    n = 0
    with open(a.engine, encoding="utf-8") as h, open(a.out, "w", encoding="utf-8") as o:
        for line in h:
            r = json.loads(line)
            out = ((r.get("res") or {}).get("result") or {}).get("output")
            if not out:
                continue
            o.write(json.dumps({"id": r["n"], "key": r["key"], "event": out}) + "\n")
            n += 1
    print("events", n)


# ---------------------------------------------------------------- scoring
def cmd_score(a):
    title_to_label = {}
    with open(a.rules, encoding="utf-8") as h:
        for line in h:
            q = json.loads(line)
            title_to_label[q["doc"]["metadata"]["title"]] = q["id"]
    converted = set(title_to_label.values())
    keys = {}
    with open(a.inp, encoding="utf-8") as h:
        for line in h:
            r = json.loads(line)
            keys[r["n"]] = r["key"]
    per = collections.defaultdict(lambda: collections.Counter())
    errors = collections.Counter()
    extra = collections.Counter()
    with open(a.detect, encoding="utf-8") as h:
        for line in h:
            d = json.loads(line)
            key = keys.get(d["id"], "?")
            expected = key.split(":", 1)[1] if key.startswith("rule:") else None
            resp = d.get("response") or {}
            if d.get("status") != 200 or not isinstance(resp, dict):
                errors[str(d.get("status"))] += 1
                continue
            fired = {title_to_label.get((m.get("rule") or {}).get("title"), "?") for m in resp.get("matches") or []}
            if expected:
                bucket = "converted" if expected in converted else "not-converted"
                per[expected][bucket] += 1
                per[expected]["fired" if expected in fired else "missed"] += 1
            for f in fired - {expected}:
                extra[(f, expected or key)] += 1
    rows = []
    for rid, c in sorted(per.items(), key=lambda x: -sum(x[1].values())):
        if c["converted"]:
            rows.append({"rule": rid, "events": c["converted"], "fired": c["fired"], "missed": c["missed"],
                         "recall": round(c["fired"] / c["converted"], 3)})
    tot_e = sum(r["events"] for r in rows)
    tot_f = sum(r["fired"] for r in rows)
    rep = {"rules_scored": len(rows), "events": tot_e, "fired": tot_f,
           "recall_events": round(tot_f / tot_e, 3) if tot_e else None,
           "rules_full_recall": sum(r["recall"] == 1 for r in rows),
           "rules_zero_recall": sum(r["recall"] == 0 for r in rows),
           "errors": dict(errors), "per_rule": rows,
           "other_rules_fired": [{"rule": k[0], "on_event_of": k[1], "count": v} for k, v in extra.most_common(200)]}
    json.dump(rep, open(a.json, "w"), indent=1)
    print(json.dumps({k: v for k, v in rep.items() if k not in ("per_rule", "other_rules_fired")}, indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("rules"); p.add_argument("corpora", nargs="+"); p.add_argument("-o", "--out", required=True)
    p.add_argument("--product", required=True); p.add_argument("--blocked-sample", type=int, default=0)
    p.add_argument("--invalid", action="store_true"); p.set_defaults(fn=cmd_rules)
    p = sub.add_parser("l1"); p.add_argument("inp"); p.add_argument("-o", "--out", required=True); p.set_defaults(fn=cmd_l1)
    p = sub.add_parser("l3"); p.add_argument("inp"); p.add_argument("engine"); p.add_argument("-o", "--out", required=True)
    p.set_defaults(fn=cmd_l3)
    p = sub.add_parser("score"); p.add_argument("inp"); p.add_argument("rules"); p.add_argument("detect")
    p.add_argument("--json", required=True); p.set_defaults(fn=cmd_score)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
