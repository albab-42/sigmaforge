#!/usr/bin/env python3
"""Compile Wazuh 4 XML, ElastAlert and Sigma rules into Wazuh 5 rules.

    python tools/w5compile.py RULES... -o OUTDIR [--case fold|literal]
                              [--unbound-match message|quarantine|block] [--routing-report]

The same engine as `sigmaforge migrate`, plus --routing-report, which prints where every
rule would be stored and every unrouted source, then stops: run it before posting anything.

--unbound-match  what to do with a condition that names no field (F-027). Such a rule makes
                 its whole detector read whole events (~+5 s/event per rule on 5.0.0).
                 message (default): bind it to `message` and state the measured coverage;
                 quarantine: keep it field-less but route it to the quarantine integration
                 (`quarantine:` in config/w5_routing.yml); block: refuse it.

Writes OUTDIR/rules/*.yml, OUTDIR/REPORT.md, OUTDIR/coverage.csv (every rule, with the
reason) and OUTDIR/content-manager-payloads.json (bodies for
POST /_plugins/_content_manager/rules; replace the integration placeholders).
"""
import argparse, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sigmaforge import migrate, w5
from sigmaforge.service import Converter, Workspace


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--case", choices=["fold", "literal"], default="fold")
    ap.add_argument("--unbound-match", choices=list(w5.UNBOUND_MODES), default="message")
    ap.add_argument("--child-alerts", choices=["both", "deepest"], default="both")
    ap.add_argument("--routing-report", action="store_true")
    a = ap.parse_args()
    conv = Converter()
    space = Workspace(conv)
    space.load_paths(a.paths)
    for e in space.errors:
        print("ERROR", e, file=sys.stderr)
    done = migrate.run(conv, space.rules, space.sigma, space.errors, case=a.case, unbound_match=a.unbound_match,
                       child_alerts=a.child_alerts)
    if a.routing_report:
        routed = collections.Counter(d["logsource"]["product"] for d in done.docs.values())
        unrouted = collections.Counter(p.split("(", 1)[1].split(")", 1)[0] for r in done.rows
                                       for p in r["problems"] if p.startswith("ROUTE-UNRESOLVED"))
        fallback = sum(1 for r in done.rows if any(n["code"] == "ROUTE-FALLBACK" for n in r["notes"]))
        print("Routing report (nothing posted)\n\nintegration -> accepted rules")
        for k, v in routed.most_common():
            print(f"  {k:<40} {v}")
        print(f"\n{fallback} rules use the operator's fallback.\nUnrouted sources (ROUTE-UNRESOLVED) -> rules")
        for k, v in unrouted.most_common():
            print(f"  {k[:70]:<70} {v}")
        print("\nFix with config/w5_routing.yml; tools/w5discover.py writes a skeleton.")
        return
    done.write(a.out)
    c = done.summary()["counts"]
    print(f"{len(done.docs)} rules written to {a.out}; {c}")
    sys.exit(1 if space.errors else 0)


if __name__ == "__main__":
    main()
