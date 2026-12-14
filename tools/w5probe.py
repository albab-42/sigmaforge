#!/usr/bin/env python3
"""Measure how a Wazuh 5 deployment evaluates rules, and write the compiler's target profile.

  python tools/w5probe.py make BATCH.json
        Writes a probe batch. Drop it in the queue (tools/w5qsync.py) or run tools/w5queue.py on it.
  python tools/w5probe.py read BATCH.json BATCH-result.json [-o config/w5_target_profile.yml]
        Compares what fired with each possible behaviour, prints the profile section, and with -o
        replaces the probed quirks in that file. Hand-written entries are kept.

Every probe is synthetic: the rules read `message`, `process.name` and `user.name` of made-up events.
A probe that was rejected, or was not evaluated on every event, is reported as unknown and never
written: the compiler then takes its conservative branch.
"""
import argparse, json, os, sys, uuid

import yaml

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A, B, S = {"process.name": "aa"}, {"user.name": "bb"}, {"message": "probe"}
SLASH = "[^ !-.0-\U0010fffd]"


def _ev(process=None, user=None, message="probe"):
    e = {"message": message}
    if process:
        e["process"] = {"name": process}
    if user:
        e["user"] = {"name": user}
    return e


EVENTS = {
    "both": _ev("aa", "bb"), "a": _ev("aa", "zz"), "b": _ev("zz", "bb"), "neither": _ev("zz", "zz"),
    "a-only": _ev("aa"), "b-only": _ev(None, "bb"), "none": _ev(),
    "slash": _ev(message="x/y"), "backslash": _ev(message="x\\y"), "dot": _ev(message="x.y"),
}
# quirk -> (detection, events that fire if the quirk is present, events that fire if it is absent)
PROBES = {
    "negation_true_when_absent": (
        {"s": S, "f": A, "condition": "s and not f"},
        {"b", "neither", "b-only", "none"}, {"b", "neither"}),
    "negation_true_when_absent_multi": (
        {"s": S, "f": {**A, **B}, "condition": "s and not f"},
        {"a", "b", "neither", "a-only", "b-only", "none"}, {"a", "b", "neither"}),
    "exists_false_supported": (
        {"s": {**S, "process.name|exists": False}, "condition": "s"}, {"b-only", "none"}, set()),
    "nested_negation_never_fires": (
        {"s": S, "a": A, "b": B, "condition": "s and not (a and not b)"},
        set(), {"both", "b", "neither", "b-only", "none"}),
    "slash_class_is_exact": (
        {"s": {"message|re": "^x" + SLASH + "y$"}, "condition": "s"}, {"slash"}, {"slash", "backslash"}),
}


def make(path):
    rules = []
    for name, (det, _, _) in PROBES.items():
        rules.append({"id": name, "expect": "201", "doc": {
            "metadata": {"title": f"probe {name}", "author": "SigmaForge", "description": "synthetic probe",
                         "documentation": "tools/w5probe.py"},
            "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"w5probe:{name}")),
            "status": "experimental", "level": "low", "enabled": True, "tags": ["sigmaforge.probe"],
            "logsource": {"product": "sigmaforge-test"}, "detection": det}})
    events = [{"id": k, "event": e, "expect_fire": sorted(n for n, p in PROBES.items() if k in p[1]),
               "expect_not_fire": sorted(n for n, p in PROBES.items() if k not in p[1])} for k, e in EVENTS.items()]
    with open(path, "w", encoding="utf-8") as h:
        json.dump({"producer": "conformance", "topic": "target-profile", "force_product": True,
                   "rules": rules, "events": events}, h, ensure_ascii=False)
    print(f"{len(rules)} probes x {len(events)} events -> {path}")


def read(result):
    """{quirk: True | False | None}; None = not measured or neither known behaviour."""
    posted = {p["id"] for p in result["posts"] if p.get("status") == 201}
    det = {d["id"]: d for d in result["detections"]}
    complete = all(k in det and det[k].get("evaluated") for k in EVENTS)
    out = {}
    for name, (_, present, absent) in PROBES.items():
        fired = {k for k in EVENTS if name in set(map(str, (det.get(k) or {}).get("fired") or []))}
        ok = complete and name in posted
        out[name] = True if ok and fired == present else False if ok and fired == absent else None
        print(f"{name}: {out[name]}" + ("" if out[name] is not None else f"  (posted {name in posted}, "
                                        f"all events evaluated {complete}, fired on {sorted(fired)})"))
    return out


def write(path, seen, evidence):
    with open(path, encoding="utf-8") as h:
        text = h.read()
    prof = yaml.safe_load(text) or {}
    quirks = prof.setdefault("quirks", {})
    multi = seen.pop("negation_true_when_absent_multi", None)
    for name, value in seen.items():
        if value is None:
            continue
        quirks[name] = {"present": value, "evidence": evidence}
        if name == "negation_true_when_absent":
            quirks[name]["scope"] = "any" if value and multi else "single-field"
    head = "".join(line for line in text.splitlines(True) if line.startswith("#"))
    with open(path, "w", encoding="utf-8", newline="\n") as h:
        h.write(head + yaml.safe_dump(prof, sort_keys=False, allow_unicode=True, width=110))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make"); m.add_argument("batch")
    r = sub.add_parser("read"); r.add_argument("batch"); r.add_argument("result"); r.add_argument("-o", "--out")
    a = ap.parse_args()
    if a.cmd == "make":
        return make(a.batch)
    with open(a.result, encoding="utf-8") as h:
        seen = read(json.load(h))
    if a.out:
        write(a.out, seen, f"tools/w5probe.py, {os.path.basename(a.batch)}")
        print("written to", a.out)


if __name__ == "__main__":
    sys.exit(main())
