#!/usr/bin/env python3
"""Build config/stock_rules.json.gz from the stock Wazuh 4 XML, with the same reader used for input.

    python tools/stock_index.py WAZUH4_RULES_DIR [--source "Wazuh 4.x stock ruleset"]

The index is the fallback for parents the user did not load. The old one was made by an earlier
reader: it kept `a|b|c` as one exact string, read repeated elements as separate tests and
dropped elements without a converter (<compiled_rule>, <if_fts/>), so a custom rule inherited
wrong conditions (F-072). The one after it kept conditions but not <list>, so a child of a rule with
a CDB lookup was written as a search for the list's file name. Each rule is now stored as its own XML.

Entry keys: x the rule's XML, w groups of the surrounding <group>, f file, L logsource, i 1 if that was
inferred; and for looking up without parsing: l level, s if_sid, p if_group, G groups, t description, o options.
"""
import argparse, glob, gzip, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sigmaforge.service import Converter

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "stock_rules.json.gz")


def entry(r):
    e = {"l": r.level, "t": r.description, "G": list(r.groups or []),
         "x": r.raw["xml"].strip(), "w": r.raw["wrapper_groups"], "f": r.source_name}
    for key, value in (("s", r.parent_sid), ("p", r.parent_group), ("L", r.logsource), ("o", r.options),
                       ("i", int(bool(r.raw.get("logsource_inferred"))))):
        if value:
            e[key] = value
    return e


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules_dir")
    ap.add_argument("--source", default="Wazuh 4.x stock ruleset")
    a = ap.parse_args()
    conv, rules = Converter(), {}
    for f in sorted(glob.glob(os.path.join(a.rules_dir, "*.xml"))):
        got, _, errors = conv.read(open(f, encoding="utf-8", errors="replace").read(), "wazuh-xml", os.path.basename(f))
        if errors:
            raise SystemExit("cannot read the whole corpus: " + "; ".join(errors))
        for r in got:
            rules[str(r.id)] = entry(r)
    payload = {"version": 3, "source": a.source, "count": len(rules), "rules": rules}
    with open(PATH, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as h:
        h.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    print(len(rules), "rules,", os.path.getsize(PATH) // 1024, "KB")


if __name__ == "__main__":
    main()
