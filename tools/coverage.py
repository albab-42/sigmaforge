#!/usr/bin/env python3
"""Which ATT&CK use cases your converted Wazuh 5 rules can observe, and what nothing covers.

    python tools/coverage.py out/ --telemetry archives_sample.jsonl --evidence verification/05-precision.json \\
        -o coverage/ --layer --html

<rules> is a folder `sigmaforge migrate` wrote. Writes coverage.json, gaps.csv and techniques.csv; --layer adds three
ATT&CK Navigator layers and --html one self-contained page. Nothing is sent anywhere. From the telemetry sample only
decoder names, Windows channels and event codes are kept, never log content.
"""
import argparse, csv, json, os, sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
sys.path.insert(0, os.path.join(BASE, "tools"))
import yaml  # noqa: E402
from sigmaforge import coverage  # noqa: E402


def cell(value):
    """Spreadsheets run a cell that starts with one of these as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text and text[0] in "=+-@\t\r" and not text.lstrip("-").replace(".", "", 1).isdigit() else text


GAPS = ("rule_gap", "telemetry_gap", "unknown")


def gaps(cov):
    """Rule gaps first, then telemetry gaps, each by priority."""
    rows = [(t, a) for t in cov["techniques"] for a in t["analytics"] if a["status"] in GAPS]
    return sorted(rows, key=lambda x: (GAPS.index(x[1]["status"]), -x[0]["priority"], x[0]["id"], x[1]["id"]))


def write_csv(cov, out):
    with open(os.path.join(out, "gaps.csv"), "w", encoding="utf-8-sig", newline="") as handle:
        w = csv.writer(handle)
        w.writerow(["kind", "priority", "technique", "name", "tactics", "platform", "analytic", "tier", "needs_review", "telemetry",
                    "groups", "tactic_weight", "log_sources", "claimed_by", "why"])
        for t, a in gaps(cov):
            w.writerow([cell(x) for x in (
                a["status"], t["priority"], t["id"], t["name"], ", ".join(t["tactics"]), ", ".join(a["platforms"]), a["id"],
                a["tier_name"], "yes" if a["review"] else "", a["telemetry"], t["groups"], t["tactic_weight"],
                "; ".join(f"{s['name']} {s['channel']}".strip() for s in a["log_sources"]), " ".join(t["claimed_by"]), a["why"])])
    with open(os.path.join(out, "techniques.csv"), "w", encoding="utf-8-sig", newline="") as handle:
        w = csv.writer(handle)
        w.writerow(["technique", "name", "tactics", "in_scope", "satisfied", "analytics_with_telemetry", "analytics_in_scope",
                    "percent_feasible", "percent_raw", "rules_claiming", "groups", "priority", "rules_detecting_any_events"])
        for t in cov["techniques"]:
            w.writerow([cell(x) for x in (
                t["id"], t["name"], ", ".join(t["tactics"]), "yes" if t["in_scope"] else "no", t["satisfied"],
                t["analytics_total"] - t["telemetry_gap"], t["analytics_total"], t["coverage_feasible"], t["coverage_raw"],
                len(t["claimed_by"]), t["groups"], t["priority"], len(t.get("detected_by") or []))])


def summary(cov):
    n, feasible = cov["totals"], cov["totals"]["analytics_total"] - cov["totals"]["telemetry_gap"]
    return "\n".join([
        f"ATT&CK {cov['scope']['attack_version']}, platforms: {', '.join(cov['scope']['platforms'])}",
        f"Claimed    {n['techniques_claimed']} of {n['techniques_in_scope']} techniques in scope carry a rule's tag (unchecked)",
        f"Detected   {n['techniques_detected']} of {n['techniques_in_scope']} techniques in scope: a rule claims it and tests a word ATT&CK "
        f"uses for it, on any events ({n['techniques_detected_elsewhere']} only through events no analytic names; about 9 in 10 "
        "right when checked by hand; telemetry not applied)",
        f"Analytic   {n['satisfied']} of {feasible} analytics satisfied ({n['coverage_feasible']}%; {n['analytics_total']} in scope minus {n['telemetry_gap']} without telemetry); "
        f"{n['satisfied'] + n['satisfied_without_telemetry']} of all {n['analytics_total']} ({n['coverage_raw']}%)",
        f"           {n['needs_review']} more have a rule that claims them and needs a check by hand; "
        f"{n['validated']} of the {n['satisfied']} satisfied have fired on real telemetry",
        "Telemetry  no sample given, so nothing is known about what is collected" if not cov["scope"]["telemetry_sample"] else
        f"Telemetry  {n['telemetry_gap']} analytics have no telemetry, {n['rule_gap']} have telemetry and no rule, "
        f"{n['unknown']} unknown (log source not mapped; counted as not covered)",
        f"Tags       {n['rules_mistagged']} of {n['rules_claiming']} tagged rules claim a technique ATT&CK's analytics do not "
        "back with the events the rule reads",
        f"{len(cov['unmapped_sources'])} ATT&CK log sources in scope are not in config/attack_logsource_map.yml "
        f"({sum(s['references'] for s in cov['unmapped_sources'])} references)"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules", help="folder of converted rules")
    ap.add_argument("--scope", help="scope file (default config/coverage_scope.yml)")
    ap.add_argument("--telemetry", action="append", default=[],
                    help="Wazuh archives or alerts sample (JSON lines), or a telemetry.json this tool wrote; may be repeated")
    ap.add_argument("--evidence", action="append", default=[], help="precision run JSON; may be repeated")
    ap.add_argument("-o", "--out", default="coverage")
    ap.add_argument("--layer", action="store_true", help="write ATT&CK Navigator layers")
    ap.add_argument("--html", action="store_true", help="write the dashboard page")
    a = ap.parse_args(argv)
    attack, lsmap, scope = coverage.load_config(BASE)
    if a.scope:
        with open(a.scope, encoding="utf-8") as handle:
            scope = yaml.safe_load(handle) or {}
    with open(os.path.join(BASE, "config", "wcs_fields.json"), encoding="utf-8") as handle:
        faults = coverage.check_map(lsmap, json.load(handle)["fields"], coverage.known_products(BASE))
    if faults:
        sys.exit("config/attack_logsource_map.yml:\n  " + "\n  ".join(faults))
    telemetry = None
    if a.telemetry:
        parts = []
        for path in a.telemetry:
            with open(path, encoding="utf-8") as handle:
                parts.append(json.load(handle) if path.endswith(".json") else coverage.inventory(handle))
        telemetry = coverage.merge_inventories(parts)
    rules = coverage.load_rules(a.rules)
    if not rules:
        sys.exit(f"no converted rules in {a.rules}")
    evidence, stale = {}, set()
    for path in a.evidence:
        with open(path, encoding="utf-8") as handle:
            fired, old = coverage.load_evidence(json.load(handle), rules)
        stale |= set(old)
        for rule, n in fired.items():
            evidence[rule] = max(n, evidence.get(rule, 0))
    stale -= set(evidence)
    try:
        cov = coverage.compute(rules, attack, lsmap, scope, telemetry, evidence, coverage.rule_origins(a.rules), stale)
    except ValueError as exc:
        sys.exit(str(exc))
    os.makedirs(a.out, exist_ok=True)

    def save(name, data):
        with open(os.path.join(a.out, name), "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, ensure_ascii=False)
    save("coverage.json", cov)
    if telemetry:
        save("telemetry.json", telemetry)
    write_csv(cov, a.out)
    if a.layer:
        import coverage_layer
        coverage_layer.write(cov, a.out)
    if a.html:
        from sigmaforge import coverage_html
        coverage_html.write(cov, attack, os.path.join(a.out, "coverage.html"))
    print(summary(cov))
    print("wrote", a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
