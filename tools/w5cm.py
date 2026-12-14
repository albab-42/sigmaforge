#!/usr/bin/env python3
"""Wazuh 5 Content Manager client, run ON the VM (stdlib only).

The indexer admin password is read from WAZUH_INDEXER_ADMIN_PASSWORD, or from
the env file given by --env (default /root/credentials.env), at run time. It is
never printed or written anywhere.

  python3 w5cm.py req METHOD PATH [JSON_BODY]
  python3 w5cm.py batch IN.jsonl OUT.jsonl
      each input line: {"id": ..., "method": "POST", "path": "/_plugins/...", "body": {...}}
      each output line: {"id": ..., "status": <http>, "response": <json or text>, "ms": <int>}
"""
import base64, json, os, ssl, sys, time, urllib.request, urllib.error

BASE = os.environ.get("W5_INDEXER", "https://127.0.0.1:9200")


def password(env_file="/root/credentials.env"):
    pw = os.environ.get("WAZUH_INDEXER_ADMIN_PASSWORD")
    if pw:
        return pw
    with open(env_file) as h:
        for line in h:
            k, _, v = line.strip().partition("=")
            if k == "WAZUH_INDEXER_ADMIN_PASSWORD":
                return v.strip().strip('"').strip("'")
    raise SystemExit("indexer admin password not found")


CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
AUTH = None


def call(method, path, body=None, timeout=120):
    global AUTH
    if AUTH is None:
        AUTH = "Basic " + base64.b64encode(f"admin:{password()}".encode()).decode()
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Authorization": AUTH, "Content-Type": "application/json"})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except Exception as e:  # network-level; recorded, not fatal
        status, raw = 0, repr(e).encode()
    ms = int((time.time() - t0) * 1000)
    try:
        resp = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        resp = raw.decode("utf-8", "replace")
    return status, resp, ms


def main():
    cmd = sys.argv[1]
    if cmd == "req":
        body = json.loads(sys.argv[4]) if len(sys.argv) > 4 else None
        status, resp, ms = call(sys.argv[2], sys.argv[3], body)
        print(json.dumps({"status": status, "ms": ms, "response": resp}, indent=1))
    elif cmd == "batch":
        n = 0
        with open(sys.argv[2]) as h, open(sys.argv[3], "w") as o:
            for line in h:
                if not line.strip():
                    continue
                q = json.loads(line)
                status, resp, ms = call(q["method"], q["path"], q.get("body"))
                o.write(json.dumps({"id": q.get("id"), "status": status, "ms": ms, "response": resp}) + "\n")
                o.flush()
                n += 1
        print("requests", n)


if __name__ == "__main__":
    main()
