#!/usr/bin/env python3
"""ATT&CK Navigator layers from a coverage.json (tools/coverage.py writes it).

    python tools/coverage_layer.py coverage/coverage.json -o coverage/

Three layers, never merged: layer-logic.json scores ATT&CK's analytics met by rule logic, layer-detected.json the
techniques rule logic detects on any events, layer-claimed.json what the tags say.
"""
import argparse, json, os

VERSIONS = {"layer": "4.5", "navigator": "5.0.0"}
GREY = "#d9d9d9"


def _layer(name, description, cov, techniques, gradient, legend):
    return {"name": name, "versions": {"attack": cov["scope"]["attack_version"], **VERSIONS}, "domain": "enterprise-attack",
            "description": description, "filters": {"platforms": cov["scope"]["platforms"]}, "sorting": 0,
            "layout": {"layout": "side", "aggregateFunction": "average", "showID": False, "showName": True,
                       "showAggregateScores": False, "countUnscored": False, "expandedSubtechniques": "none"},
            "hideDisabled": False, "techniques": techniques, "gradient": gradient, "legendItems": legend, "metadata": [],
            "links": [], "showTacticRowBackground": False, "tacticRowBackground": "#dddddd",
            "selectTechniquesAcrossTactics": True, "selectSubtechniquesWithParent": False, "selectVisibleTechniques": False}


def logic_layer(cov):
    rows = []
    for t in cov["techniques"]:
        scoped = [a for a in t["analytics"] if a["in_scope"]]
        row = {"techniqueID": t["id"], "enabled": t["in_scope"], "showSubtechniques": False}
        if not t["in_scope"]:
            rows.append({**row, "color": GREY, "comment": "Out of scope: " + ", ".join(cov["scope"]["platforms"])})
            continue
        if t["coverage_feasible"] is None:
            row["color"] = GREY
        else:
            row["score"] = t["coverage_feasible"]
        row["comment"] = " ".join(f"[{'/'.join(a['platforms'])}] {a['why']}" for a in scoped)
        meta = [("Satisfied", f"{t['satisfied']} of {t['analytics_total'] - t['telemetry_gap']} analytics with telemetry"),
                ("All analytics in scope", str(t["analytics_total"])), ("No telemetry", str(t["telemetry_gap"])),
                ("Waiting for review", str(sum(a["review"] for a in scoped))),
                ("Best tier", max(((a["tier"], a["tier_name"]) for a in scoped), default=(0, "claimed"))[1])]
        rules = list(dict.fromkeys(r["id"] for a in scoped for r in a["rules"] if r["tier"] >= 3))
        if rules:
            meta.append(("Rules", ", ".join(rules[:12]) + (f" and {len(rules) - 12} more" if len(rules) > 12 else "")))
        rows.append({**row, "metadata": [{"name": k, "value": v} for k, v in meta]})
    n = cov["totals"]
    return _layer("SigmaForge: what rule logic observes",
                  f"{n['satisfied']} of {n['analytics_total'] - n['telemetry_gap']} analytics satisfied ({n['analytics_total']} in scope minus "
                  f"{n['telemetry_gap']} without telemetry). Score = satisfied / analytics with "
                  "telemetry, per technique. MITRE's analytics are a baseline: 100 does not mean done.",
                  cov, rows, {"colors": ["#ffffff", "#9ecae1", "#2171b5"], "minValue": 0, "maxValue": 100},
                  [{"label": "No analytic satisfied", "color": "#ffffff"}, {"label": "All satisfied", "color": "#2171b5"},
                   {"label": "Out of scope or no telemetry", "color": GREY}])


def claimed_layer(cov):
    top = max([len(t["claimed_by"]) for t in cov["techniques"]] or [1]) or 1
    rows = [{"techniqueID": t["id"], "enabled": t["in_scope"], "score": len(t["claimed_by"]), "showSubtechniques": False,
             "comment": "Claimed by tag only, not checked: " + ", ".join(t["claimed_by"][:12]),
             "metadata": [{"name": "Rules claiming it", "value": str(len(t["claimed_by"]))}]}
            for t in cov["techniques"] if t["claimed_by"]]
    return _layer("SigmaForge: what rule tags claim (unchecked)",
                  "Number of rules tagged with each technique. A tag is the author's claim; it does not show that the rule "
                  "can observe the technique. See the logic layer for that.", cov, rows,
                  {"colors": ["#f2f0f7", "#6a51a3"], "minValue": 0, "maxValue": top},
                  [{"label": "Claimed by one rule or more", "color": "#6a51a3"}])


def detected_layer(cov):
    rows = []
    for t in cov["techniques"]:
        found = t.get("detected_by") or []
        if not (found and t["in_scope"]):
            continue
        elsewhere = [d["id"] for d in found if d["basis"] == "claim"]
        rows.append({"techniqueID": t["id"], "enabled": True, "score": len(found), "showSubtechniques": False,
                     "color": "#2171b5" if t["satisfied"] else "#9ecae1",
                     "comment": ("Meets an ATT&CK analytic. " if t["satisfied"] else "Only through events ATT&CK's analytics do not name. ")
                     + "Rules: " + ", ".join(d["id"] for d in found[:12]),
                     "metadata": [{"name": "Rules detecting it", "value": str(len(found))},
                                  {"name": "Through other events", "value": str(len(elsewhere))}]})
    n = cov["totals"]
    return _layer("SigmaForge: what rule logic detects, on any events",
                  f"{n['techniques_detected']} of {n['techniques_in_scope']} techniques in scope: a rule claims the technique and "
                  "tests a word ATT&CK uses for it, whatever events it reads. Looser than the logic layer: about 9 in 10 are "
                  "right when checked by hand. Telemetry is not applied.", cov, rows, {"colors": ["#9ecae1", "#2171b5"], "minValue": 0, "maxValue": 1},
                  [{"label": "Meets an ATT&CK analytic too", "color": "#2171b5"}, {"label": "Only through other events", "color": "#9ecae1"}])


def write(cov, out):
    paths = []
    for name, layer in (("layer-logic.json", logic_layer(cov)), ("layer-detected.json", detected_layer(cov)),
                        ("layer-claimed.json", claimed_layer(cov))):
        paths.append(os.path.join(out, name))
        with open(paths[-1], "w", encoding="utf-8", newline="\n") as handle:
            json.dump(layer, handle, ensure_ascii=False, indent=1)
    return paths


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("coverage")
    ap.add_argument("-o", "--out", default=".")
    a = ap.parse_args()
    with open(a.coverage, encoding="utf-8") as handle:
        print(*write(json.load(handle), a.out), sep="\n")
