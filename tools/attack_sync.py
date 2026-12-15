#!/usr/bin/env python3
"""Build SigmaForge's ATT&CK tables from a pinned MITRE STIX bundle.

    python tools/attack_sync.py                                # downloads the pinned version
    python tools/attack_sync.py --bundle enterprise-attack-20.1.json
    python tools/attack_sync.py --version 21.0 --sha256 ...

Writes config/mitre_attack.json (tactics, techniques and what became of retired ids; the converter reads it) and
config/attack_coverage.json (techniques, their published analytics and who uses them; the coverage scorer reads it).
The bundle itself (about 55 MB) is never copied into the project.
"""
import argparse, collections, hashlib, json, os, re, sys, tempfile, urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = "20.1"
SHA256 = {"20.1": "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"}
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{v}.json"
NOTICE = ("(c) The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE "
          "Corporation. ATT&CK(R) is a registered trademark of The MITRE Corporation. Terms: "
          "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/")
# Tactics that no longer exist, and the ones that took over their techniques. v19 split Defense Evasion.
RETIRED_TACTICS = {"defense-evasion": ["stealth", "defense-impairment"]}
# Group targeting exists only as prose in the bundle, so this is a keyword match on the group's description.
SECTORS = {"telecom": r"telecom|\bISPs?\b|internet service provider|mobile operator",
           "government": r"government|ministr(y|ies)|diplomat|embass|public sector|military|defen[cs]e (sector|industr|contractor)"}

MAX_TECHNIQUES_PER_TERM = 12
# Not lsass, winlogon or netsh: rules name those for many reasons besides the technique.
PROGRAMS = {"autohotkey", "autoit", "dcsync"}


def external_id(obj):
    return next((r.get("external_id") for r in obj.get("external_references") or []
                 if r.get("source_name") == "mitre-attack"), None)


def active(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def event_codes(channel):
    """'EventCode=4663, 4670, 4656' -> ['4663', '4670', '4656']. Prose channels give [], also when they mention a number."""
    m = re.match(r"\s*Event ?(?:Code|ID)s?\s*(?:=|:|\bIN\b)\s*\(?\s*((?:\d+)(?:\s*(?:,|/|\bor\b|\band\b)\s*\d+)*)", str(channel or ""), re.I)
    return list(dict.fromkeys(re.findall(r"\d+", m.group(1)))) if m else []


def clean(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", str(text or ""))
    return re.sub(r"\s+", " ", re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)).strip()


def words(text):
    """Lower-case words of four letters or more; program names lose their extension."""
    out = set()
    for w in re.findall(r"[A-Za-z][A-Za-z0-9_$-]{2,}(?:\.[A-Za-z0-9]+)*", text):
        w = re.sub(r"\.(exe|dll|sys|ps1|vbs|bat|cmd|py|sh)$", "", w.lower()).strip("-_$")
        out |= {x for x in [w, *w.split(".")] if len(x) >= 4}
    return out


def build(bundle):
    objs = bundle["objects"]
    by = {o["id"]: o for o in objs}
    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), None)
    tactics = {o["x_mitre_shortname"]: {"id": external_id(o), "name": o["name"]}
               for o in objs if o["type"] == "x-mitre-tactic" and active(o)}
    order = next(([by[t]["x_mitre_shortname"] for t in o["tactic_refs"] if t in by]
                  for o in objs if o["type"] == "x-mitre-matrix"), sorted(tactics))
    tactics = {k: tactics[k] for k in order if k in tactics}
    patterns = [o for o in objs if o["type"] == "attack-pattern" and external_id(o)]
    live = {external_id(o): o for o in patterns if active(o)}

    rel = collections.defaultdict(list)
    for r in objs:
        if r["type"] == "relationship" and not r.get("revoked"):
            rel[r["relationship_type"]].append((r["source_ref"], r["target_ref"]))
    successor = {s: t for s, t in rel["revoked-by"]}
    retired = {}
    for o in patterns:
        if not o.get("revoked"):
            continue
        seen, cur = set(), o["id"]
        while cur in successor and cur not in seen and not active(by.get(cur, {"revoked": True})):
            seen.add(cur)
            cur = successor[cur]                         # T1073 -> T1574.002 -> T1574.001
        if cur in by and active(by[cur]):
            retired[external_id(o)] = external_id(by[cur])
    deprecated = sorted(external_id(o) for o in patterns if o.get("x_mitre_deprecated") and not o.get("revoked"))

    phases = {t: [k["phase_name"] for k in o.get("kill_chain_phases") or []] for t, o in live.items()}
    names = {t: live[t]["name"] for t in sorted(live)}
    mitre = {"attack_version": version, "notice": NOTICE, "tactics": tactics, "techniques": names,
             "technique_tactics": {t: phases[t] for t in sorted(live)},
             "retired_techniques": dict(sorted(retired.items())), "deprecated_techniques": deprecated,
             "retired_tactics": {k: v for k, v in RETIRED_TACTICS.items() if k not in tactics}}

    strategies = collections.defaultdict(list)
    for s, t in rel["detects"]:
        if s in by and by[s]["type"] == "x-mitre-detection-strategy" and active(by[s]):
            strategies[t].append(by[s])
    users = collections.defaultdict(set)
    groups, software = {}, collections.defaultdict(set)
    for s, t in rel["uses"]:
        src = by.get(s)
        if not src or not active(src) or t not in by or by[t]["type"] != "attack-pattern":
            continue
        if src["type"] == "intrusion-set":
            users[t].add(external_id(src))
        elif src["type"] in ("malware", "tool"):
            software[t].add(external_id(src))
    for o in objs:
        if o["type"] == "intrusion-set" and active(o):
            text = o.get("description") or ""
            groups[external_id(o)] = {"name": o["name"],
                                      "sectors": [k for k, rx in SECTORS.items() if re.search(rx, text, re.I)]}

    techniques, analytics_total, no_source, aliases = [], 0, 0, collections.defaultdict(set)
    for tid in sorted(live):
        o, strats = live[tid], []
        for s in sorted(strategies[o["id"]], key=lambda x: external_id(x) or ""):
            rows = []
            for ref in s.get("x_mitre_analytic_refs") or []:
                a = by.get(ref)
                if not a or not active(a):
                    continue
                sources = []
                for r in a.get("x_mitre_log_source_references") or []:
                    name = re.sub(r"\s+", " ", r["name"]).strip()
                    aliases[name.lower()].add(r["name"])
                    channel = re.sub(r"\s+", " ", str(r.get("channel") or "")).strip()
                    row = {"name": name, "channel": "" if channel == "None" else channel,
                           "event_codes": event_codes(channel)}
                    if row not in sources:
                        sources.append(row)
                analytics_total += 1
                no_source += not sources
                rows.append({"id": external_id(a), "platforms": a.get("x_mitre_platforms") or [],
                             "text": clean(a.get("description")), "log_sources": sources,
                             "mutable": [m["field"] for m in a.get("x_mitre_mutable_elements") or [] if m.get("field")]})
            strats.append({"id": external_id(s), "name": s["name"], "analytics": rows})
        techniques.append({"id": tid, "name": o["name"], "tactics": phases[tid],
                           "platforms": o.get("x_mitre_platforms") or [],
                           "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
                           "parent": tid.split(".")[0] if "." in tid else None, "strategies": strats,
                           "groups": sorted(users[o["id"]]), "software_count": len(software[o["id"]])})
    # Words that tell one technique from the rest: what a rule has to look for before it counts as observing it.
    vocab = {}
    for t in techniques:
        o = live[t["id"]]
        text = [o["name"], clean(o.get("description"))]
        for a in (a for s in t["strategies"] for a in s["analytics"]):
            text += [a["text"]] + [x["channel"] for x in a["log_sources"]]
        vocab[t["id"]] = words(re.sub(r"https?://\S+", " ", " ".join(text)))
    seen_in = collections.Counter(w for v in vocab.values() for w in v)
    in_names = collections.Counter(w for t in techniques for w in words(t["name"]))
    for t in techniques:
        own = {w for w in words(t["name"]) if in_names[w] <= 2}          # "powershell" is common text but names one technique
        # Words that identify the technique alone: its whole name (Mshta, Regsvcs/Regasm), or a program in it.
        t["strong_terms"] = sorted({w for part in t["name"].split("/") if " " not in t["name"] for w in words(part)}
                                   | (words(t["name"]) & PROGRAMS))
        t["terms"] = sorted(own | {w for w in vocab[t["id"]] if seen_in[w] <= MAX_TECHNIQUES_PER_TERM})
    raw = sum(o["type"] == "x-mitre-analytic" for o in objs)
    coverage = {"attack_version": version, "notice": NOTICE, "tactics": tactics,
                "counts": {"techniques": len(techniques), "analytics_in_bundle": raw,
                           "analytics_on_active_techniques": analytics_total,
                           "analytics_without_log_source": no_source, "groups": len(groups)},
                "log_source_spellings": {k: sorted(v) for k, v in sorted(aliases.items()) if len(v) > 1 or k != k.strip()},
                "groups": dict(sorted(groups.items())), "techniques": techniques}
    return mitre, coverage


def write(path, data):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, ensure_ascii=False, separators=(",", ":"))
        handle.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", default=VERSION, help=f"ATT&CK version to pin (default {VERSION})")
    ap.add_argument("--bundle", help="use this local STIX file instead of downloading")
    ap.add_argument("--sha256", help="expected checksum, for a version this tool does not know")
    ap.add_argument("--out", default=os.path.join(BASE, "config"))
    a = ap.parse_args(argv)
    path = a.bundle
    if not path:
        path = os.path.join(tempfile.gettempdir(), f"enterprise-attack-{a.version}.json")
        print("downloading", URL.format(v=a.version))
        urllib.request.urlretrieve(URL.format(v=a.version), path)
    with open(path, "rb") as handle:
        data = handle.read()
    digest, expected = hashlib.sha256(data).hexdigest(), a.sha256 or SHA256.get(a.version)
    if expected and digest != expected:
        sys.exit(f"checksum mismatch for {path}\n  expected {expected}\n  found    {digest}")
    if not expected:
        print(f"note: no pinned checksum for {a.version}; this file is {digest}")
    mitre, coverage = build(json.loads(data))
    if coverage["attack_version"] != a.version:
        sys.exit(f"the bundle says it is ATT&CK {coverage['attack_version']}, not {a.version}")
    mitre["bundle_sha256"] = coverage["bundle_sha256"] = digest
    write(os.path.join(a.out, "mitre_attack.json"), mitre)
    write(os.path.join(a.out, "attack_coverage.json"), coverage)
    print(f"ATT&CK {a.version}: {len(mitre['tactics'])} tactics,", json.dumps(coverage["counts"]))
    print(f"{len(mitre['retired_techniques'])} retired technique ids mapped, "
          f"{len(mitre['deprecated_techniques'])} deprecated without a successor")


if __name__ == "__main__":
    main()
