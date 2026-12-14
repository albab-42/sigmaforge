#!/usr/bin/env python3
"""Measure Wazuh 4 XML -> Wazuh 5 acceptance per corpus, with blocker breakdown.

    python tools/w5baseline.py NAME=PATH [NAME=PATH ...] [--json OUT] [--case fold|literal]

PATH is an XML file or a directory of them. Percentages are of non-skipped rules,
as in the project baseline table.
"""
import argparse, collections, glob, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sigmaforge import w5, inherit
from sigmaforge.service import Converter

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def compile_xml(paths, target, case="fold"):
    conv = Converter()
    rules = []
    for p in paths:
        files = sorted(glob.glob(os.path.join(p, "**", "*.xml"), recursive=True)) if os.path.isdir(p) else [p]
        for f in files:
            got, _, errors = conv.read(open(f, encoding="utf-8", errors="replace").read(), "wazuh-xml", os.path.basename(f))
            if errors:
                raise SystemExit("cannot read the whole corpus: " + "; ".join(errors))
            rules += got
    known = {str(r.id) for r in rules if r.id}
    folded, quiet = w5.fold_with_stock(rules, conv.stock)
    return w5.compile_all([("wazuh-xml", r, str(r.id)) for r in folded], target, case=case, silencers=quiet)


def summarize(results):
    acc = sum(r.accepted for r in results)
    skip = sum(bool(r.skipped) for r in results)
    blocked = [r for r in results if not r.accepted and not r.skipped]
    codes, fields, preflight = collections.Counter(), collections.Counter(), collections.Counter()
    for r in blocked:
        first = r.problems[0] if r.problems else "UNKNOWN"
        code = first.split(":", 1)[0]
        if not re.fullmatch(r"[A-Z0-9-]+", code):
            code = "PREFLIGHT"
            preflight[first[:120]] += 1
        codes[code] += 1
        m = re.search(r"'([^']+)' has no WCS mapping", first)
        if m:
            fields[m.group(1)] += 1
        m = re.search(r"channel '([^']+)'", first)
        if m:
            fields["channel:" + m.group(1)] += 1
    denom = len(results) - skip
    return {"rules": len(results), "accepted": acc, "skipped": skip, "blocked": len(blocked),
            "accepted_pct": round(100 * acc / denom, 1) if denom else 0.0,
            "blocker_codes": dict(codes.most_common()), "top_fields": dict(fields.most_common(60)),
            "preflight": dict(preflight.most_common(20))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpora", nargs="+")
    ap.add_argument("--json")
    ap.add_argument("--case", default="fold")
    a = ap.parse_args()
    target = w5.W5Target(BASE)
    out, tot = {}, collections.Counter()
    print(f"{'Corpus':28} {'Rules':>6} {'Accepted':>16} {'Skipped':>8} {'Blocked':>8}")
    for spec in a.corpora:
        name, _, path = spec.partition("=")
        t0 = time.time()
        s = summarize(compile_xml([path], target, a.case))
        s["seconds"] = round(time.time() - t0, 2)
        out[name] = s
        for k in ("rules", "accepted", "skipped", "blocked"):
            tot[k] += s[k]
        print(f"{name:28} {s['rules']:6} {s['accepted']:6} ({s['accepted_pct']:5.1f}%) {s['skipped']:8} {s['blocked']:8}")
    d = tot["rules"] - tot["skipped"]
    print(f"{'TOTAL':28} {tot['rules']:6} {tot['accepted']:6} ({100 * tot['accepted'] / d:5.1f}%) {tot['skipped']:8} {tot['blocked']:8}")
    out["_total"] = dict(tot, accepted_pct=round(100 * tot["accepted"] / d, 1))
    if a.json:
        json.dump(out, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()
