#!/usr/bin/env python3
"""Field-map coverage weighted by real event volume (Wazuh 4 archives JSONL).

    python tools/w5coverage.py archives.jsonl [more.jsonl] --json OUT

Flattens data.* in every record, ranks keys by frequency and classifies each
key through W5Target.resolve(): mapped | native | inferred | hashes |
unsupported | unknown. Reads local data only; writes aggregate counts, no values.
"""
import argparse, collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sigmaforge import w5

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def flatten(d, prefix=""):
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            yield from flatten(v, key + ".")
        else:
            yield key


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--json")
    a = ap.parse_args()
    t = w5.W5Target(BASE)
    keys, by_decoder, events = collections.Counter(), collections.defaultdict(collections.Counter), 0
    for f in a.files:
        with open(f, encoding="utf-8", errors="replace") as h:
            for line in h:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                events += 1
                dec = (rec.get("decoder") or {}).get("name", "?")
                for k in set(flatten(rec.get("data") or {})):
                    keys[k] += 1
                    by_decoder[dec][k] += 1
    rows, cls_occ, cls_keys = [], collections.Counter(), collections.Counter()
    for k, n in keys.most_common():
        lk = k.lower()
        try:
            if lk in ("win.system.channel", "win.system.severityvalue"):
                wcs, how = {"win.system.channel": "event.dataset", "win.system.severityvalue": "log.level|event.outcome"}[lk], "special"
            elif lk == "win.system.providername":
                raise w5.Block("FIELD-NOT-EMITTED", "")
            else:
                wcs, how = t.resolve(k, {}, wazuh4=True)
                if wcs in t.not_emitted:
                    raise w5.Block("FIELD-NOT-EMITTED", "")
        except w5.Block as b:
            wcs, how = "", {"FIELD-UNSUPPORTED": "unsupported", "FIELD-NOT-EMITTED": "not-emitted"}.get(b.code, "unknown")
        rows.append({"key": k, "events": n, "class": how, "wcs": wcs})
        cls_occ[how] += n
        cls_keys[how] += 1
    total = sum(keys.values())
    covered = sum(cls_occ[c] for c in ("mapped", "mapped-ci", "native", "inferred", "hashes", "special"))
    summary = {"events": events, "distinct_keys": len(keys), "key_occurrences": total,
               "covered_occurrence_pct": round(100 * covered / total, 1) if total else 0,
               "covered_key_pct": round(100 * sum(cls_keys[c] for c in ("mapped", "mapped-ci", "native", "inferred", "hashes", "special")) / len(keys), 1),
               "by_class_occurrences": dict(cls_occ), "by_class_keys": dict(cls_keys)}
    cls_of = {r["key"]: r["class"] for r in rows}
    dec_cov = {}
    for dec, c in by_decoder.items():
        tot = sum(c.values())
        cov = sum(n for k, n in c.items() if cls_of[k] not in ("unknown", "unsupported", "not-emitted"))
        dec_cov[dec] = {"key_occurrences": tot, "covered_pct": round(100 * cov / tot, 1), "distinct_keys": len(c)}
    print(json.dumps(summary, indent=1))
    for r in rows[:40]:
        print(f"{r['events']:8} {r['class']:11} {r['key']:50} {r['wcs']}")
    if a.json:
        json.dump({"summary": summary, "by_decoder": dec_cov, "keys": rows}, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()
