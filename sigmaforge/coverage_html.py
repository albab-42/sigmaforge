"""The coverage dashboard: one HTML file with everything inside, for networks with no way out."""
import base64
import hashlib
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))


def slim(cov):
    """What the page shows. Analytics out of scope are only counted there, so their sources and text stay out."""
    out, used = [], set()
    for t in cov["techniques"]:
        rows = []
        for a in t["analytics"]:
            if not a["in_scope"]:
                rows.append({"id": a["id"], "platforms": a["platforms"], "in_scope": False, "status": a["status"], "review": False,
                             "why": "This platform is outside the scope.", "text": "", "log_sources": [], "rules": []})
                continue
            used |= {r["id"] for r in a["rules"]}
            rows.append({**{k: a[k] for k in ("id", "platforms", "in_scope", "status", "review", "why", "text")},
                         "log_sources": [{k: s[k] for k in ("name", "channel", "collected")} for s in a["log_sources"]],
                         "rules": [{k: r[k] for k in ("id", "tier", "live", "terms")} for r in a["rules"]]})
        keep = ("id", "name", "tactics", "parent", "claimed_by", "groups", "groups_all", "tactic_weight", "priority")
        detected = [{k: d[k] for k in ("id", "basis", "terms")} for d in t.get("detected_by") or []]
        used |= {d["id"] for d in detected}
        out.append({**{k: t[k] for k in keep}, "detected_by": detected, "analytics": rows})
    return {**{k: cov[k] for k in ("scope", "totals", "mistagged", "unmapped_sources")}, "techniques": out,
            "rules": {i: {k: cov["rules"][i][k] for k in ("title", "origin")} for i in sorted(used)}}


def policy(page):
    """A Content-Security-Policy that runs this page's own script and style, and nothing else."""
    digest = lambda text: "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"
    script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
    style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    return f"default-src 'none'; script-src {digest(script)}; style-src {digest(style)}; base-uri 'none'; form-action 'none'"


def render(cov, attack):
    with open(os.path.join(HERE, "coverage_page.html"), encoding="utf-8") as handle:
        page = handle.read()
    with open(os.path.join(HERE, "web", "styles.css"), encoding="utf-8") as handle:
        tokens = handle.read().split("* { box-sizing")[0]          # the app's colours and fonts, light and dark
    page = page.replace("/*TOKENS*/", tokens)
    page = page.replace("/*POLICY*/", policy(page))
    data = json.dumps({**slim(cov), "tactics": attack["tactics"], "notice": attack["notice"]}, ensure_ascii=False,
                      separators=(",", ":"))
    # A rule title may hold "</script>": inside JSON, \u003c is the same character and cannot end the block.
    data = data.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return page.replace("/*DATA*/", data)


def write(cov, attack, path):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render(cov, attack))
    return path
