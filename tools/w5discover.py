#!/usr/bin/env python3
"""Discover a Wazuh 5 target's integrations and write a routing skeleton (Round 2 §1.2).

    python tools/w5discover.py --dump vmref/ruleset_bytype.json CORPUS... [-o config/w5_routing.yml]
    python tools/w5discover.py --live CORPUS...         (via tools/vmssh.py; lab helper)

Writes:
  * every integration on the target: title, category, mode (protected integrations cannot
    take user rules), and whether an enabled detector reads its category's events index;
  * every source the corpus uses that has no route, as a TODO with its rule count and the
    most similar integration titles as comments. Nothing is filled in automatically: an
    operator decides, and the compiler refuses to guess (ROUTE-UNRESOLVED).
"""
import argparse
import collections
import difflib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from sigmaforge import w5  # noqa: E402


def integrations_from_dump(path):
    d = json.load(open(path, encoding="utf-8"))
    out = []
    for i in d["integration"]:
        doc = i.get("document", i)
        det = doc.get("detector") or {}
        out.append({"title": (doc.get("metadata") or {}).get("title"), "id": doc.get("id"),
                    "category": doc.get("category"), "mode": doc.get("mode"),
                    "detector": bool(det.get("enabled")), "sources": det.get("source") or [],
                    "rules": len(doc.get("rules") or [])})
    return out


def integrations_live():
    import vmssh
    code = ("import json,sys; sys.path.insert(0,'/opt/sigmaforge-data'); from w5cm import call; "
            "s,r,_=call('POST','/.cti-integrations*/_search',{'size':500}); print(json.dumps(r))")
    rc, o, e = vmssh.run(f"python3 -c \"{code}\"")
    hits = json.loads(o).get("hits", {}).get("hits", [])
    return integrations_from_dump_obj([{"document": h["_source"].get("document", h["_source"])} for h in hits])


def integrations_from_dump_obj(items):
    tmp = {"integration": items}
    path = os.path.join(HERE, ".discover_tmp.json")
    json.dump(tmp, open(path, "w"))
    try:
        return integrations_from_dump(path)
    finally:
        os.remove(path)


def unrouted_sources(corpora):
    from w5verify import compile_corpora
    res, folded = compile_corpora(corpora)
    by_label = {str(f.id): f for f in folded}
    need = collections.Counter()
    for r in res:
        if any(p.startswith("ROUTE-UNRESOLVED") for p in r.problems):
            f = by_label.get(r.label)
            ls = (f.logsource if f else {}) or {}
            key = (f"decoder:{ls['decoder']}" if ls.get("decoder") else
                   f"category:{ls['category']}" if ls.get("category") else
                   f"product:{ls['product']}" if ls.get("product") else "no-source (match/regex only)")
            need[key] += 1
    return need


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpora", nargs="*")
    ap.add_argument("--dump")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("-o", "--out", default="config/w5_routing.skeleton.yml")
    a = ap.parse_args()
    ints = integrations_live() if a.live else integrations_from_dump(a.dump)
    titles = [i["title"] for i in ints if i["title"]]
    read_cats = {s.replace("wazuh-events-v5-", "") for i in ints if i["detector"] for s in i["sources"]}
    need = unrouted_sources(a.corpora) if a.corpora else collections.Counter()
    t = w5.W5Target(os.path.dirname(HERE))
    lines = ["# Routing for this deployment: written by tools/w5discover.py, completed by an operator.",
             "# A rule is stored under `integration` and is only ever evaluated if an enabled",
             "# detector reads the events index of that integration's category (F-029).",
             f"# Categories read by some enabled detector: {sorted(read_cats)}",
             f"# Categories NO detector reads: "
             f"{sorted({i['category'] for i in ints} - read_cats)}", "",
             "# ---- integrations on the target (title | category | mode | detector) ----"]
    for i in sorted(ints, key=lambda x: (x["category"] or "", x["title"] or "")):
        lines.append(f"#   {i['title']:<42} {i['category']:<18} {i['mode']:<13} "
                     f"{'detector' if i['detector'] else '-'}")
    lines += ["", "routes:"]
    for key, target in sorted(t.routes.items()):
        ok = target in titles
        lines.append(f"  {json.dumps(key)}: {json.dumps(target)}"
                     + ("" if ok else "   # NOT ON TARGET: create it or change this"))
    lines += ["", "# ---- unrouted sources in the corpus (TODO: decide each) ----"]
    for key, n in need.most_common():
        name = key.split(":", 1)[-1]
        sugg = difflib.get_close_matches(name, titles, n=3, cutoff=0.5)
        lines.append(f"  # TODO {json.dumps(key)}: ???      # {n} rules"
                     + (f"; similar: {', '.join(sugg)}" if sugg else ""))
    lines += ["", "# fallback: <title>   # an explicit decision; every rule using it is flagged ROUTE-FALLBACK",
              "# quarantine: <title> # where --unbound-match=quarantine sends field-less rules", ""]
    open(a.out, "w", encoding="utf-8").write("\n".join(lines))
    print(f"{len(ints)} integrations, {len(read_cats)} categories read by detectors, "
          f"{sum(need.values())} unrouted rules in {len(need)} sources -> {a.out}")


if __name__ == "__main__":
    main()
