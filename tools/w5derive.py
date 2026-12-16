#!/usr/bin/env python3
"""Derive Wazuh 4 -> WCS field mappings from the 5.0.0 decoders' own source.

Wazuh 4 JSON integrations (github, office365, aws, gcp...) name fields after the
raw JSON path under the integration key: `github.action` is `action` in
{"integration":"github","github":{...}}. The 5.0.0 decoders read the same
wrapper (check: `$_tmp_json.integration == 'github'`), re-root
`_tmp_json.github` onto `_tmp_json`, then map `$_tmp_json.<path>` to WCS.
Following that chain gives `github.<path>` -> WCS without guessing.

Rules:
  * `related.*` targets are enrichment copies; ignored when another target exists.
  * a path with two or more distinct remaining targets is AMBIGUOUS: not mapped.
  * the target must be in the live WCS schema (config/wcs_fields.json).

Output: config/w5_fieldmap_derived.yml (class "derived": source-read, not yet
replayed). The compiler uses it after the hand-verified tables.

  python tools/w5derive.py ../../vmref/ruleset_bytype.json github:github office365:o365 aws:aws gcp:gcp
"""
import collections, json, os, re, sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REF = re.compile(r"^\$([A-Za-z0-9_]+)\.([A-Za-z0-9_.@-]+)$")


def maps_of(doc):
    blocks = list(doc.get("normalize") or [])
    if doc.get("map"):
        blocks.append({"map": doc["map"]})
    for b in blocks:
        for m in b.get("map") or []:
            for k, v in m.items():
                yield k, v


def owned_decoders(by, integration):
    """Decoders listed by the integration (by UUID), plus their descendants."""
    by_id = {x["document"]["id"]: x["document"] for x in by["decoder"]}
    by_name = {d["name"]: d for d in by_id.values()}
    integ = [x["document"] for x in by["integration"] if x["document"]["metadata"]["title"] == integration]
    if not integ:
        return []
    names = {by_id[u]["name"] for u in integ[0].get("decoders", []) if u in by_id}
    grew = True
    while grew:
        grew = False
        for d in by_name.values():
            if d["name"] not in names and set(d.get("parents") or []) & names:
                names.add(d["name"]); grew = True
    return [by_name[n] for n in sorted(names)]


def derive(by, w4_prefix, integration, wcs):
    decs = owned_decoders(by, integration)
    by_name = {d["name"]: d for d in decs}
    # Roots standing for the Wazuh 4 wrapper object `<prefix>`. `_tmp_json.<prefix>`
    # is always one. A decoder that re-roots (`_tmp_json = $_tmp_json.<prefix>`) or
    # copies it (`_o365audit = $_tmp_json.office365`) adds a root valid for itself
    # and its descendants only: sibling decoders of the same integration read raw
    # vendor JSON through `_tmp_json`, which is not the Wazuh 4 wrapper.
    own_roots = {}
    for d in decs:
        own_roots[d["name"]] = {k for k, v in maps_of(d)
                                if k.startswith("_") and str(v).strip() == f"$_tmp_json.{w4_prefix}"}

    def roots_for(name, seen=()):
        d = by_name.get(name)
        if d is None or name in seen:
            return set()
        r = set(own_roots.get(name, ()))
        for p in d.get("parents") or []:
            r |= roots_for(p, seen + (name,))
        return r

    targets = collections.defaultdict(set)
    used_roots = set()
    for d in decs:
        roots = sorted(roots_for(d["name"]) | {f"_tmp_json.{w4_prefix}"}, key=len, reverse=True)
        for k, v in maps_of(d):
            hit = REF.match(str(v).strip())
            if not hit or k.startswith("_"):
                continue
            full = f"{hit.group(1)}.{hit.group(2)}"
            for root in roots:
                if full.startswith(root + "."):
                    targets[full[len(root) + 1:]].add(k)
                    used_roots.add(f"{d['name']}:{root}")
                    break
    out, ambiguous, outside = {}, {}, {}
    for path, ks in sorted(targets.items()):
        real = {k for k in ks if not k.startswith("related.")} or ks
        if len(real) > 1:
            ambiguous[f"{w4_prefix}.{path}"] = sorted(real)
            continue
        tgt = next(iter(real))
        if tgt not in wcs:
            outside[f"{w4_prefix}.{path}"] = tgt
            continue
        out[f"{w4_prefix}.{path}"] = tgt
    # Value translations: `_tmp.x = to_string($<root>.F)` then `T = get_key_in($_table, $_tmp.x)` (`lookup` since content 1702)
    # with the table in the decoder's definitions. The Wazuh 4 test on F becomes
    # a test on T over the table's (finite) domain.
    translations = {}
    for d in decs:
        roots = sorted(roots_for(d["name"]) | {f"_tmp_json.{w4_prefix}"}, key=len, reverse=True)
        tmp_src = {}
        for k, v in maps_of(d):
            hit = re.match(r"^to_string\(\$([A-Za-z0-9_.@-]+)\)$", str(v).strip())
            if hit:
                for root in roots:
                    if hit.group(1).startswith(root + "."):
                        tmp_src[k] = hit.group(1)[len(root) + 1:]
        for k, v in maps_of(d):
            hit = re.match(r"^(?:get_key_in|lookup)\(\$([A-Za-z0-9_]+),\s*\$([A-Za-z0-9_.]+)\)$", str(v).strip())
            if hit and hit.group(2) in tmp_src and k in wcs:
                table = (d.get("definitions") or {}).get(hit.group(1))
                if isinstance(table, dict):
                    translations[f"{w4_prefix}.{tmp_src[hit.group(2)]}"] = {
                        "field": k, "decoder": d["name"], "table": {str(a): str(b) for a, b in table.items()}}
    return {"integration": integration, "decoders": [d["name"] for d in decs], "roots": sorted(used_roots),
            "translations": translations,
            "mapped": out, "ambiguous": ambiguous, "not_in_wcs": outside}


def main():
    by = json.load(open(sys.argv[1], encoding="utf-8"))
    wcs = set(json.load(open(os.path.join(BASE, "config", "wcs_fields.json")))["fields"])
    report, merged, translations = {}, {}, {}
    for spec in sys.argv[2:]:
        prefix, integ = spec.split(":")
        r = derive(by, prefix, integ, wcs)
        report[prefix] = r
        merged.update(r["mapped"])
        translations.update(r["translations"])
        for f in r["translations"]:
            merged.pop(f, None)
        print(f"{prefix:12} -> {integ:10} decoders={len(r['decoders']):2} roots={len(r['roots']):2} "
              f"mapped={len(r['mapped']):3} ambiguous={len(r['ambiguous']):3} not_in_wcs={len(r['not_in_wcs'])}")
    path = os.path.join(BASE, "config", "w5_fieldmap_derived.yml")
    with open(path, "w", encoding="utf-8") as h:
        h.write("# GENERATED by tools/w5derive.py from the 5.0.0 decoder source. Do not edit.\n"
                "# Class 'derived': read from decoder maps, not yet confirmed by replay.\n"
                "# Paths are followed from the Wazuh 4 wrapper through the owning integration's decoders.\n")
        h.write("derived:\n")
        for k, v in sorted(merged.items()):
            h.write(f"  {json.dumps(k)}: {json.dumps(v)}\n")
        h.write("value_translations:\n")
        for k, v in sorted(translations.items()):
            h.write(f"  {json.dumps(k)}:\n    field: {json.dumps(v['field'])}\n"
                    f"    decoder: {json.dumps(v['decoder'])}\n"
                    f"    table: {json.dumps(v['table'], sort_keys=True)}\n")
    out = os.path.join(BASE, "..", "..", "verification", "evidence", "agent6", "derived_fieldmap.json")
    json.dump(report, open(out, "w"), indent=1)
    print("wrote", path, len(merged), "entries; report", os.path.normpath(out))


if __name__ == "__main__":
    main()
