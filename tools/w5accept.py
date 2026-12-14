#!/usr/bin/env python3
"""Acceptance + Layer-1 detection run, ON the VM (stdlib only). Run under nohup.

  python3 w5accept.py INTEGRATION_UUID RULES.jsonl EVENTS.jsonl OUTDIR [--batch 100] [--per-rule 5] [--control 100]

Per batch of rules: POST each to the draft space, promote draft -> test, run
/logtest/detection on (a) up to --per-rule events whose Wazuh 4 rule is in the
batch and (b) a fixed control sample of --control events from every source,
then DELETE the batch and promote again so the next batch starts clean.

OUTDIR/posts.jsonl   one line per rule: id, predicted, code, status, message
OUTDIR/detect.jsonl  one line per (batch, event): id, key, matched rule titles
OUTDIR/progress.txt  overwritten after every step
"""
import json, os, random, sys, time
sys.path.insert(0, "/opt/sigmaforge-data")
from w5cm import call  # noqa: E402

CM = "/_plugins/_content_manager"


def progress(outdir, msg):
    with open(os.path.join(outdir, "progress.txt"), "w") as h:
        h.write(time.strftime("%H:%M:%S ") + msg + "\n")


def promote():
    s, prev, _ = call("GET", f"{CM}/promote?space=draft")
    if s != 200:
        return s, prev
    changes = prev.get("changes", prev) if isinstance(prev, dict) else prev
    if not any(changes.get(k) for k in ("rules", "integrations", "decoders", "kvdbs", "filters")):
        return 200, "nothing to promote"
    s2, resp, _ = call("POST", f"{CM}/promote", {"space": "draft", "changes": changes})
    return s2, resp


def main():
    a = sys.argv[1:]
    uuid, rules_path, events_path, outdir = a[:4]
    opt = dict(zip(a[4::2], a[5::2]))
    batch = int(opt.get("--batch", 100))
    per_rule = int(opt.get("--per-rule", 5))
    n_control = int(opt.get("--control", 100))
    os.makedirs(outdir, exist_ok=True)
    rules = [json.loads(l) for l in open(rules_path)]
    events = [json.loads(l) for l in open(events_path)]
    by_rule = {}            # rule id -> layer -> events
    for e in events:
        if e["key"].startswith("rule:"):
            by_rule.setdefault(e["key"][5:], {}).setdefault(e.get("layer", "L1"), []).append(e)
    # control: spread across every 4.x rule id
    rnd = random.Random(11)
    control, keys = [], sorted(by_rule)
    while len(control) < n_control and keys:
        for k in list(keys):
            pool = [e for lst in by_rule[k].values() for e in lst if e not in control]
            if not pool:
                keys.remove(k)
                continue
            control.append(rnd.choice(pool))
            if len(control) >= n_control:
                break
    posts = open(os.path.join(outdir, "posts.jsonl"), "a")
    detect = open(os.path.join(outdir, "detect.jsonl"), "a")
    done = set()
    if os.path.exists(os.path.join(outdir, "done.txt")):
        done = set(open(os.path.join(outdir, "done.txt")).read().split())
    batches = [rules[i:i + batch] for i in range(0, len(rules), batch)]
    for bi, chunk in enumerate(batches):
        if str(bi) in done:
            continue
        posted = []
        for j, q in enumerate(chunk):
            progress(outdir, f"batch {bi + 1}/{len(batches)} post {j + 1}/{len(chunk)}")
            s, resp, ms = call("POST", f"{CM}/rules", {"integration": uuid, "resource": q["doc"]})
            rid = resp.get("message") if isinstance(resp, dict) and s in (200, 201) else None
            if rid:
                posted.append((q, rid))
            posts.write(json.dumps({"batch": bi, "id": q["id"], "predicted": q.get("predicted"),
                                    "code": q.get("code"), "field": q.get("field"), "status": s, "ms": ms,
                                    "rule_id": rid,
                                    "message": resp.get("message") if isinstance(resp, dict) else str(resp)[:500]}) + "\n")
            posts.flush()
        # The deliberate duplicate: re-post the first accepted doc of batch 0 unchanged.
        if bi == 0 and posted:
            s, resp, ms = call("POST", f"{CM}/rules", {"integration": uuid, "resource": posted[0][0]["doc"]})
            posts.write(json.dumps({"batch": bi, "id": "INV-dup-title-live", "predicted": "block", "code": "INVALID",
                                    "status": s, "ms": ms, "rule_id": resp.get("message") if s in (200, 201) else None,
                                    "message": resp.get("message") if isinstance(resp, dict) else str(resp)[:500]}) + "\n")
            if s in (200, 201):
                posted.append(({"id": "INV-dup-title-live"}, resp.get("message")))
        progress(outdir, f"batch {bi + 1}/{len(batches)} promote")
        ps, pr = promote()
        detect.write(json.dumps({"batch": bi, "promote_status": ps, "promote": str(pr)[:300]}) + "\n")
        ids_in = {q["id"] for q, _ in posted}
        todo = [e for rid in sorted(ids_in) for lst in by_rule.get(rid, {}).values() for e in lst[:per_rule]]
        todo += [e for e in control if e not in todo]
        for j, e in enumerate(todo):
            progress(outdir, f"batch {bi + 1}/{len(batches)} detect {j + 1}/{len(todo)}")
            s, resp, ms = call("POST", f"{CM}/logtest/detection",
                               {"space": "test", "integration": uuid, "input": e["event"]})
            msg = resp.get("message") if isinstance(resp, dict) else None
            matches = [m.get("rule", {}).get("title") for m in (msg or {}).get("matches", [])] \
                if isinstance(msg, dict) else None
            detect.write(json.dumps({"batch": bi, "event": e["id"], "key": e["key"], "layer": e.get("layer", "L1"),
                                     "status": s, "ms": ms,
                                     "evaluated": msg.get("rules_evaluated") if isinstance(msg, dict) else None,
                                     "matches": matches,
                                     "error": None if isinstance(msg, dict) else str(resp)[:300]}) + "\n")
            detect.flush()
        for j, (q, rid) in enumerate(posted):
            progress(outdir, f"batch {bi + 1}/{len(batches)} delete {j + 1}/{len(posted)}")
            call("DELETE", f"{CM}/rules/{rid}")
        progress(outdir, f"batch {bi + 1}/{len(batches)} promote-clean")
        promote()
        with open(os.path.join(outdir, "done.txt"), "a") as h:
            h.write(f"{bi}\n")
    progress(outdir, "DONE")


if __name__ == "__main__":
    main()
