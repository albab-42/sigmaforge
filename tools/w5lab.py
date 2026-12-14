#!/usr/bin/env python3
"""Wazuh 5 lab runner, run ON the VM (stdlib only). Layers 1 and 3, acceptance.

Talks to the Content Manager on the local indexer (credentials read from the
env file at run time, never printed) and to the engine's local API socket.

  python3 w5lab.py integration TITLE                 -> prints {"uuid": ...}
  python3 w5lab.py post-rules UUID RULES.jsonl OUT.jsonl
        RULES.jsonl lines: {"id": label, "doc": {...wazuh5 sigma rule...}}
        OUT.jsonl  lines: {"id", "status", "response", "rule_id"}
  python3 w5lab.py promote                            -> draft -> test, prints result
  python3 w5lab.py detect UUID EVENTS.jsonl OUT.jsonl [--space test]
        EVENTS.jsonl lines: {"id": ..., "event": {...normalized WCS event...}}
  python3 w5lab.py full-logtest EVENTS.jsonl OUT.jsonl
        EVENTS.jsonl lines: {"id", "location", "event": "<raw>"}  (indexer /logtest)
  python3 w5lab.py cleanup UUID                      -> deletes the rules, then the integration
"""
import json, sys, time
sys.path.insert(0, "/opt/sigmaforge-data")
from w5cm import call  # noqa: E402

CM = "/_plugins/_content_manager"


def _out(o):
    print(json.dumps(o, indent=1)[:4000])


def integration(title, category="security"):
    body = {"resource": {"category": category, "enabled": True,
                         "metadata": {"title": title, "author": "SigmaForge",
                                      "description": "SigmaForge conversion verification"}}}
    status, resp, _ = call("POST", f"{CM}/integrations", body)
    return status, resp


def post_rules(uuid, rules_path, out_path, max_batch=100):
    n = 0
    with open(rules_path) as h, open(out_path, "w") as o:
        for line in h:
            q = json.loads(line)
            status, resp, ms = call("POST", f"{CM}/rules", {"integration": uuid, "resource": q["doc"]})
            rid = resp.get("message") if isinstance(resp, dict) and status in (200, 201) else None
            o.write(json.dumps({"id": q["id"], "status": status, "ms": ms, "rule_id": rid, "response": resp}) + "\n")
            o.flush()
            n += 1
    return n


def promote(space="draft"):
    status, preview, _ = call("GET", f"{CM}/promote?space={space}")
    if status != 200:
        return {"preview_status": status, "preview": preview}
    changes = preview.get("changes", preview) if isinstance(preview, dict) else preview
    status2, resp, _ = call("POST", f"{CM}/promote", {"space": space, "changes": changes})
    return {"preview_status": status, "promote_status": status2, "response": resp,
            "preview": preview if len(json.dumps(preview)) < 3000 else "(large)"}


def detect(uuid, events_path, out_path, space="test"):
    n = 0
    with open(events_path) as h, open(out_path, "w") as o:
        for line in h:
            q = json.loads(line)
            status, resp, ms = call("POST", f"{CM}/logtest/detection",
                                    {"space": space, "integration": uuid, "input": q["event"]})
            o.write(json.dumps({"id": q["id"], "status": status, "ms": ms, "response": resp}) + "\n")
            n += 1
    return n


def full_logtest(events_path, out_path, space="test"):
    n = 0
    with open(events_path) as h, open(out_path, "w") as o:
        for line in h:
            q = json.loads(line)
            body = {"queue": 1, "location": q.get("location", "unknown"), "event": q["event"],
                    "space": space, "trace_level": q.get("trace_level", "NONE")}
            if q.get("integration"):
                body["integration"] = q["integration"]
            status, resp, ms = call("POST", f"{CM}/logtest", body)
            o.write(json.dumps({"id": q["id"], "status": status, "ms": ms, "response": resp}) + "\n")
            n += 1
    return n


def cleanup(uuid, rules_out=None):
    done = []
    if rules_out:
        with open(rules_out) as h:
            for line in h:
                r = json.loads(line)
                if r.get("rule_id"):
                    done.append(call("DELETE", f"{CM}/rules/{r['rule_id']}")[0])
    status, resp, _ = call("DELETE", f"{CM}/integrations/{uuid}")
    return {"rules_deleted": len(done), "rule_status": sorted(set(done)), "integration": status, "response": resp}


def main():
    a = sys.argv[1:]
    if a[0] == "integration":
        _out(integration(a[1], a[2] if len(a) > 2 else "security"))
    elif a[0] == "post-rules":
        print("posted", post_rules(a[1], a[2], a[3]))
    elif a[0] == "promote":
        _out(promote(a[1] if len(a) > 1 else "draft"))
    elif a[0] == "detect":
        print("detected", detect(a[1], a[2], a[3], a[5] if len(a) > 5 and a[4] == "--space" else "test"))
    elif a[0] == "full-logtest":
        print("logtests", full_logtest(a[1], a[2]))
    elif a[0] == "cleanup":
        _out(cleanup(a[1], a[2] if len(a) > 2 else None))
    elif a[0] == "call":
        _out(call(a[1], a[2], json.loads(a[3]) if len(a) > 3 else None))


if __name__ == "__main__":
    main()
