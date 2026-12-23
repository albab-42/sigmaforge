"""A whole ruleset to Wazuh 5: what converts, what does not, and why.

`w5.py` decides one rule at a time. This module runs it over a ruleset and
answers the questions a migration is planned with: how much carries over, what
is blocked by the platform and what only by our field map, which integrations
have to be switched on, and which files to load. The web page, `sigmaforge
migrate` and tools/w5compile.py all read the same result, so they cannot
disagree about a number.

Every rule that can alert falls in exactly one class, by the first thing that
blocks it:

  converted   a Wazuh 5 rule was written
  monitor     a counting rule, written as a monitor for the alerting plugin (monitors.py)
  todo        5.0.0 decodes the source, but a field or route is not mapped here yet
  gap         Wazuh 5.0.0 has no way to express it
  defect      the 4.x rule itself cannot fire or does not compile

Rules that never alert in 4.x (level 0, noalert, no_log) are `silent` and are
left out of every percentage.
"""

from __future__ import annotations

import collections
import csv
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from . import __version__, monitors, w5, w5_rules
from . import sysmon_tags as sysmon_tags_module
from . import yamlio
from .models import Rule

CLASSES = ("converted", "monitor", "todo", "gap", "defect")
NOT_XML = ("sigma", "elastalert2", "wazuh5", "wazuh5-rule")
TARGET_VERSION = "5.0.0"
MONITOR_LIMIT = 10       # plugins.alerting.monitor.max_monitors, read from a 5.0.0 server
DRAFT_LIMIT = 200        # plugins.content_manager.max_rules, the same
DETECTOR_LIMIT = 50      # plugins.security_analytics.max_rules_per_detector, the 5.0.0 default

# Stock 4.x file -> the 5.0.0 integration that decodes the source. A source that
# is not listed has none.
FILE_INTEGRATION = {
    "0015-ossec": "wazuh-fim", "0020-syslog": "system-auth", "0050-ms-exchange": "microsoft-exchange-server",
    "0075-cisco-ios": "cisco-ios", "0080-sonicwall": "sonicwall-firewall", "0085-pam": "system-auth",
    "0095-sshd": "system-auth", "0110-ms_dhcp": "microsoft-dhcp", "0245-web": "apache-http",
    "0250-apache": "apache-http", "0260-nginx": "nginx", "0270-web_appsec": "apache-http", "0275-squid": "squid",
    "0295-mysql": "mysql", "0300-postgresql": "postgresql", "0315-apparmor": "linux", "0320-clam_av": "clamav",
    "0345-netscaler": "citrix", "0350-amazon": "aws", "0365-auditd": "auditd", "0380-redis": "redis",
    "0391-fortigate": "fortinet", "0415-sophos": "sophos", "0440-ms_sqlserver": "microsoft-sqlserver",
    "0450-mongodb": "mongodb", "0455-docker": "docker", "0475-suricata": "suricata",
    "0520-vulnerability-detector": "wazuh-vd", "0540-pfsense": "pfsense", "0545-osquery": "osquery",
    "0555-azure": "azure", "0560-docker_integration": "docker", "0570-sca": "wazuh-sca",
    "0625-cisco-asa": "cisco-asa", "0635-owlh-zeek": "zeek", "0640-junos": "juniper-junos",
    "0680-checkpoint-smart1": "checkpoint", "0690-gcp": "gcp", "0695-f5_bigip": "f5-bigip",
    "0705-sophos_fw": "sophos", "0755-office365": "o365", "0770-gitlab": "gitlab", "0780-fireeye": "fireeye",
    "0850-audit": "auditd", "0905-cisco-ftd": "cisco-ftd", "0920-oracledb": "oracle",
    "0925-eset-remote": "eset-protect", "0935-cloudflare-waf": "cloudflare", "0960-macos": "macos",
    "0990-amazon-security-lake": "aws-amazon-security-lake", "0995-microsoft-graph": "azure",
    "0998-aws-security-hub-rules": "aws",
}
_WINDOWS_FILE = re.compile(r"^0(5[78]|59|6[012]|8[0-9]{2}|9[14]|95)|sysmon|win")
# Sent by the agent, not stored by the 5.0.0 decoders.
_DROPPED_FIELDS = {"sca.score", "sca.passed", "sca.failed",
                   "win.eventdata.className"}

# reason key -> (class, short label, what it means, what to do)
REASONS: Dict[str, Tuple[str, str, str, str]] = {
    "correlation": ("gap", "Counts or sequences",
                    "The rule fires on the Nth event in a time window, or after another rule. Wazuh 5 rules judge "
                    "one event at a time.",
                    "Rebuild it by hand as an alerting monitor over the findings. The rule it counts, on its own, would "
                    "alert on every single event."),
    "provider": ("gap", "Needs the Windows provider name",
                 "5.0.0 does not store the event provider. Outside the Security channel one event ID means "
                 "different things under different providers.",
                 "Wait for a decoder that stores it, or write a custom decoder."),
    "source": ("gap", "No decoder for this source",
               "No Wazuh 5 integration reads this log source, so its events never reach a rule.",
               "Write a custom integration for the source, then add it to config/w5_routing.yml."),
    "dropped": ("gap", "Field is discarded",
                "The value arrives in the raw event, but the 5.0.0 decoders do not store it.",
                "Wait for a decoder that stores it, or write a custom decoder."),
    "message": ("gap", "Log text is not stored",
                "The rule searches the log text and this source writes none that can be searched.",
                "Rewrite the rule on a stored field, if one carries the same fact."),
    "cdb": ("gap", "Looks up a CDB list",
            "Wazuh 5 rules cannot look a value up in a list.",
            "For a short, stable list, write its values into the rule. For threat intelligence, use enrichment."),
    "state": ("gap", "Needs memory or a clock",
              "The rule depends on an earlier event (first time seen, value changed) or on the time of day.",
              "Rebuild it as an alerting monitor."),
    "silencer": ("gap", "Its exception cannot be written",
                 "In Wazuh 4 another rule keeps this one quiet for known cases, and that rule does not convert. "
                 "Without it this rule would fire on events you chose to ignore.",
                 "Convert the exception by hand, or accept the extra alerts."),
    "unmapped": ("todo", "Field or source not mapped yet",
                 "Wazuh 5 reads this source, but SigmaForge has no verified mapping for what the rule tests.",
                 "Add the mapping to config/w5_fieldmap.yml after checking it on a real event."),
    "meta": ("defect", "Tests another rule's details",
             "The rule tests something like rule.mitre.id. Rules see events, not other rules' alerts, so it never "
             "fires in Wazuh 4 either.",
             "If it runs on Sysmon events, SigmaForge can test Sysmon's own RuleName instead: turn on the repair on the "
             "Migrate page, or use --sysmon-tags. Otherwise delete it."),
    "alert": ("gap", "Looks for another rule's alert",
              "ElastAlert searched the Wazuh 4 alerts and this rule picks them by rule number or group. Wazuh 5 rules "
              "judge events, not alerts.",
              "Convert the Wazuh 4 rule it names. If the ElastAlert rule only repeated that alert, nothing is lost."),
    "broken": ("defect", "Does not work as written",
               "ElastAlert or the indexer refuses this rule, or reads it as something else than it says.",
               "Correct the rule first, then convert it again."),
    "pattern": ("todo", "Pattern not understood",
                "SigmaForge could not translate the pattern. It may also be invalid in Wazuh 4.",
                "Check the pattern with wazuh-logtest, then write it more simply."),
}
_BY_CODE = {"CORRELATION": "correlation", "META-RULE-REFERENCE": "meta", "CDB-LIST": "cdb",
            "W4-TAG-UNSUPPORTED": "state", "FIELD-UNSUPPORTED": "dropped", "MESSAGE-NOT-EMITTED": "message",
            "OUTCOME-NOT-EMITTED": "dropped", "VALUE-NOT-EMITTED": "dropped", "REGEX-INVALID": "pattern",
            "LOCATION-ANCHORED": "message", "EXCEPTION-UNFOLDED": "silencer",
            "INPUT-MALFORMED": "pattern", "EA-BROKEN": "broken", "EA-RULE-REFERENCE": "alert", "NEVER-TRUE": "broken",
            "EA-QUERY-UNSUPPORTED": "pattern"}
# On every rule, so it says nothing about one of them.
_ROUTINE_NOTES = {"ROUTE-CONFIRM", "EA-SOURCE"}


# Wazuh names its rule files 0015-ossec_rules.xml. Everything else is the site's own.
_STOCK_FILE = re.compile(r"0\d{3}-.+\.xml")


def _stem(name: str) -> str:
    return os.path.basename(name or "").replace(".xml", "").replace("_rules", "")


def classify(result: w5.Compiled, rule: Optional[Rule], file: str) -> Tuple[str, str, str]:
    """(class, reason key, integration that reads the source) of one compiled rule."""
    if result.accepted:
        return "converted", "", str(result.doc["logsource"]["product"])
    if result.skipped:
        return "silent", "", ""
    problem = result.problems[0] if result.problems else ""
    code, stem = problem.split(":")[0], _stem(file)
    named = (re.findall(r"'([^']+)'", problem) or [""])[0]
    groups = {g.strip() for g in (rule.groups if rule else [])}
    integration = FILE_INTEGRATION.get(stem, "")
    if "dpkg" in groups:
        integration = "linux"         # decoder/linux-dpkg/0, in the 5.0.0 ruleset since content 1702 (F-089)
    if not integration and (_WINDOWS_FILE.search(stem) or
                            any(m.field.removeprefix("data.").startswith("win.") for m in (rule.conditions if rule else []))):
        integration = "windows"

    reason = _BY_CODE.get(code, "")
    if code == "FIELD-NOT-EMITTED":
        reason = "provider" if "providerName" in problem else "dropped"
    elif code == "PARENT-NARROWS":
        reason = "cdb" if "<list>" in problem else (
            "correlation" if "count" in problem or "frequency" in problem else "state")
    elif not reason and named in _DROPPED_FIELDS:
        reason = "dropped"
    elif not reason:
        custom = bool(rule and rule.id and str(rule.id).isdigit() and int(rule.id) >= 100000)
        not_xml = result.source_format != "wazuh-xml"
        reason = "unmapped" if integration or custom or not_xml else "source"
    return REASONS[reason][0], reason, integration


@dataclass
class Migration:
    rows: List[Dict[str, Any]] = field(default_factory=list)
    docs: Dict[str, Dict[str, Any]] = field(default_factory=dict)     # key -> Wazuh 5 rule
    monitors: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # key -> alerting monitor
    read_errors: List[str] = field(default_factory=list)
    options: Dict[str, Any] = field(default_factory=dict)
    repairable: int = 0         # rules that test a technique another rule reported, on Sysmon events

    def weigh(self, alerts: Dict[str, int]) -> Dict[str, Any]:
        """Coverage by alert volume: the same classes, each rule counted as often as it fired."""
        known = {r["id"]: r for r in self.rows}
        out: Dict[str, Any] = {c: 0 for c in CLASSES + ("silent", "unknown")}
        missed = []
        for rule_id, n in alerts.items():
            row = known.get(str(rule_id))
            out[row["status"] if row else "unknown"] += n
            if not row or row["status"] != "converted":
                missed.append({"id": str(rule_id), "alerts": n, "title": row["title"] if row else "",
                               "reason": row["reason"] if row else "not in the loaded rules"})
        out["total"] = sum(alerts.values())
        # Volume alone hides a rule that fires rarely and matters, so the rules are counted too.
        out["rules"] = sum(1 for i in alerts if str(i) in known)
        out["rules_carried"] = sum(1 for i in alerts if str(i) in known
                                   and known[str(i)]["status"] in ("converted", "monitor"))
        out["missed"] = sorted(missed, key=lambda m: -m["alerts"])[:25]
        return out

    def keys_to_load(self, own_only: bool = False) -> set:
        """Keys of the rules and monitors to load. Wazuh 5 brings its own version of the stock rules, so a site
        mostly wants its own, plus any stock rule that one of its monitors counts."""
        made = {r["key"] for r in self.rows if r["status"] in ("converted", "monitor")}
        own = {r["key"] for r in self.rows if r["own"] or not own_only} & made
        return own | {i for r in self.rows if r["key"] in own for i in r.get("counts") or [] if i in self.docs}

    def to_load(self, own_only: bool = False) -> Dict[str, Any]:
        """What has to be done on the server for that set."""
        keys = self.keys_to_load(own_only)
        rows = [r for r in self.rows if r["key"] in keys]
        rules = [r for r in rows if r["status"] == "converted"]
        # Rules with no row of their own: the single event an ElastAlert monitor counts.
        single = [self.docs[k]["logsource"]["product"] for k in keys - {r["key"] for r in rows}]
        routes = collections.Counter([r["integration"] for r in rules] + single).most_common()
        need = collections.Counter([r["integration"] for r in rules if r["enable"]]
                                   + [p for p in single if p in w5.DISABLED_BY_DEFAULT]).most_common()
        return {"rules": len(rules) + len(single), "monitors": len(rows) - len(rules),
                "confirm": sum(1 for r in rules if r["confirm"]),
                "enable": [{"integration": k, "rules": n} for k, n in need],
                "over_limit": [{"integration": k, "rules": n} for k, n in routes if n > DETECTOR_LIMIT]}

    def summary(self) -> Dict[str, Any]:
        count = collections.Counter(r["status"] for r in self.rows)
        counts = {c: count.get(c, 0) for c in CLASSES}
        can_alert = sum(counts.values())
        expressible = counts["converted"] + counts["todo"]
        reasons = collections.Counter(r["reason_key"] for r in self.rows if r["reason_key"])
        everything = self.to_load()
        routes = collections.Counter(r["integration"] for r in self.rows if r["status"] == "converted")
        part = lambda own: {c: sum(1 for r in self.rows if r["own"] == own and r["status"] == c) for c in CLASSES}
        return {
            "own": part(True), "stock": part(False), "repairable": self.repairable,
            "counts": counts, "silent": count.get("silent", 0), "native": count.get("native", 0), "can_alert": can_alert,
            "share": round(100 * counts["converted"] / can_alert, 1) if can_alert else 0.0,
            "share_expressible": round(100 * counts["converted"] / expressible, 1) if expressible else 0.0,
            "load": {"all": everything, "own": self.to_load(own_only=True)},
            "confirm": everything["confirm"],
            "monitors": counts["monitor"], "monitor_limit": MONITOR_LIMIT,
            "reasons": [{"key": k, "class": REASONS[k][0], "label": REASONS[k][1], "what": REASONS[k][2],
                         "todo": REASONS[k][3], "rules": n} for k, n in reasons.most_common()],
            "enable": everything["enable"],
            "integrations": [{"integration": k, "rules": n} for k, n in routes.most_common()],
            "over_limit": everything["over_limit"], "draft_limit": DRAFT_LIMIT,
            "detector_limit": DETECTOR_LIMIT,
            "read_errors": self.read_errors, "options": self.options, "target": TARGET_VERSION,
        }

    def rule_yaml(self, key: str) -> str:
        doc = self.docs.get(key)
        return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=120) if doc else ""

    def monitor_json(self, key: str) -> str:
        body = self.monitors.get(key)
        return json.dumps(body, indent=2, ensure_ascii=False) + "\n" if body else ""

    # -- what is written to disk -------------------------------------------
    def report_markdown(self, weighed: Optional[Dict[str, Any]] = None, own_only: bool = False) -> str:
        s = self.summary()
        c, load, keys = s["counts"], s["load"]["own" if own_only else "all"], self.keys_to_load(own_only)
        out = [f"# Wazuh 4 to Wazuh {TARGET_VERSION}\n\nWritten by SigmaForge {__version__}.\n\n",
               f"**{c['converted']} of the {s['can_alert']} rules that can alert convert ({s['share']}%).** "
               f"Of the rules {TARGET_VERSION} is able to express, that is {s['share_expressible']}%.\n\n",
               "| | Rules |\n|---|---|\n",
               f"| Converted | {c['converted']} |\n| Becomes an alerting monitor | {c['monitor']} |\n| Not mapped yet | {c['todo']} |\n"
               f"| Wazuh {TARGET_VERSION} cannot express it | {c['gap']} |\n| Already broken | {c['defect']} |\n"
               f"| Never alerts in Wazuh 4 (not counted) | {s['silent']} |\n"]
        sides = [(name, s[key], sum(s[key].values())) for name, key in
                 (("Your own rules", "own"), ("Wazuh's stock rules", "stock")) if sum(s[key].values())]
        if len(sides) == 2:
            out.append("\n## Your rules and Wazuh's\n\nWazuh 5 brings its own ruleset, so your own rules matter most.\n\n"
                       "| | Can alert | Converted | Monitor | Carried over |\n|---|---|---|---|---|\n")
            out += [f"| {name} | {total} | {k['converted']} | {k['monitor']} | "
                    f"{100 * (k['converted'] + k['monitor']) / total:.1f}% |\n" for name, k, total in sides]
        if own_only:
            out.append(f"\n## What is in this folder\n\n`rules/` holds {load['rules']} rules: your own, and any stock rule that "
                       "one of your monitors counts. Wazuh 5 has its own version of the other stock rules. The numbers above "
                       "and `coverage.csv` cover every rule that was read.\n")
        if self.repairable:
            out.append(f"\n## Rules that test another rule's technique\n\n{self.repairable} rules test `rule.mitre.id` or "
                       "`rule.mitre.technique`, which never matches. "
                       + ("They were repaired to test Sysmon's RuleName. They fire only where your Sysmon configuration "
                          "writes `technique_id=...` there, so check that first.\n" if self.options.get("sysmon_tags") else
                          "`--sysmon-tags` rewrites them to test Sysmon's RuleName, if your Sysmon configuration writes "
                          "`technique_id=...` there.\n"))
        if self.read_errors:
            out.append("\n## Files that could not be read\n\nTheir rules are in none of these numbers.\n\n")
            out += [f"- {e}\n" for e in self.read_errors]
        if weighed and weighed["total"]:
            t = weighed["total"]
            out.append(f"\n## Weighted by your alerts\n\n{weighed['converted']:,} of {t:,} alerts "
                       f"({100 * weighed['converted'] / t:.1f}%) came from rules that convert. "
                       f"{weighed['rules_carried']} of the {weighed['rules']} rules that raised them carry over, "
                       "monitors included.\n\n"
                       "| Rule | Alerts | Lost because |\n|---|---|---|\n")
            out += [f"| {m['id']} {_cell(m['title'])} | {m['alerts']:,} | {_cell(m['reason'])} |\n"
                    for m in weighed["missed"][:15]]
        out.append("\n## Before you load the rules\n\n"
                   "1. Try a few first. Promote them from draft to test to custom, then create a detector for them: "
                   "Wazuh creates none for custom rules, and without one they never alert. "
                   "Confirm that one known event raises one finding.\n"
                   "2. A parent and its child both alert in Wazuh 5. Wazuh 4 showed only the child"
                   + (", and this set was written to keep it that way.\n"
                      if self.options.get("child_alerts") == "deepest" else ".\n")
                   + "3. A draft space holds 200 rules by default, and a detector 50. Wazuh refuses a detector above "
                   "its limit, and that integration then raises nothing. "
                   + ("Over 50 here: " + ", ".join(f"{o['integration']} ({o['rules']})" for o in load["over_limit"])
                      + ". Raise `plugins.security_analytics.max_rules_per_detector` first.\n"
                      if load["over_limit"] else "Nothing here is over it.\n"))
        if load["enable"]:
            out.append(f"4. Enable these integrations. {TARGET_VERSION} ships them disabled, and until then the "
                       "rules load and never fire.\n\n| Integration | Rules |\n|---|---|\n")
            out += [f"| {e['integration']} | {e['rules']} |\n" for e in load["enable"]]
        if load["monitors"]:
            out.append("\n## Counting rules\n\nA Wazuh 5 rule judges one event, so rules that count were written as "
                       "monitors for the alerting plugin, in `monitors/`. Create each with "
                       "`POST /_plugins/_alerting/monitors`. A monitor counts the findings of the rules named here, so "
                       "load those first. It notifies nobody until you add an action.\n\n"
                       + (f"Wazuh {TARGET_VERSION} allows {MONITOR_LIMIT} monitors and refuses the rest. Raise "
                          "`plugins.alerting.monitor.max_monitors` first.\n\n" if load["monitors"] > MONITOR_LIMIT else "") +
                       "| Rule | What it does |\n|---|---|\n")
            out += [f"| {r['id']} {_cell(r['title'])} | {_cell(r['detail'])} |\n" for r in self.rows
                    if r["status"] == "monitor" and r["key"] in keys]
        out.append("\n## Why rules did not convert\n\n| Reason | Rules | What to do |\n|---|---|---|\n")
        out += [f"| {r['label']} | {r['rules']} | {r['todo']} |\n" for r in s["reasons"]]
        out.append("\n## Every rule\n\nThe full list, with the reason for each, is in `coverage.csv`.\n")
        return "".join(out)

    def coverage_csv(self) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["rule", "level", "title", "file", "status", "reason", "detail", "integration",
                         "enable_integration", "confirm"])
        for r in self.rows:
            writer.writerow([_plain(x) for x in (
                r["id"], r["level"], r["title"], r["file"], r["status"], r["reason"], r["detail"], r["integration"],
                "yes" if r["enable"] else "", " | ".join(n["message"] for n in r["notes"] if n["severity"] == "attention"
                                                         and n["code"] not in _ROUTINE_NOTES))])
        return buffer.getvalue()

    def files(self, weighed: Optional[Dict[str, Any]] = None, own_only: bool = False) -> Iterable[Tuple[str, str]]:
        keys = self.keys_to_load(own_only)
        used: Dict[str, int] = {}
        payload = []
        for key, doc in self.docs.items():
            if key not in keys:
                continue
            name = "".join(c if c.isalnum() or c in "-_." else "_" for c in key).strip(".") or "rule"
            # Windows and macOS file names ignore case: `A.yml` would replace `a.yml`.
            n = used[name.lower()] = used.get(name.lower(), 0) + 1
            yield f"rules/{name}{'' if n == 1 else f'_{n}'}.yml", self.rule_yaml(key)
            payload.append({"integration": f"<{doc['logsource']['product']}-integration-uuid>", "resource": doc})
        for key in self.monitors:
            if key not in keys:
                continue
            yield f"monitors/{''.join(c if c.isalnum() or c in '-_' else '_' for c in key)}.json", self.monitor_json(key)
        yield "content-manager-payloads.json", json.dumps(payload, indent=1, ensure_ascii=False)
        yield "coverage.csv", self.coverage_csv()
        yield "REPORT.md", self.report_markdown(weighed, own_only)

    def write(self, out_dir: str, weighed: Optional[Dict[str, Any]] = None, own_only: bool = False) -> List[str]:
        """Write everything; returns rule and monitor files an earlier run left there and this one did not write."""
        os.makedirs(os.path.join(out_dir, "rules"), exist_ok=True)
        written = set()
        for name, text in self.files(weighed, own_only):
            written.add(name.lower())
            os.makedirs(os.path.dirname(os.path.join(out_dir, *name.split("/"))), exist_ok=True)
            with open(os.path.join(out_dir, *name.split("/")), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        return [f"{folder}/{name}" for folder, kind in (("rules", ".yml"), ("monitors", ".json"))
                if os.path.isdir(os.path.join(out_dir, folder))
                for name in sorted(os.listdir(os.path.join(out_dir, folder)))
                if name.endswith(kind) and f"{folder}/{name}".lower() not in written]

    def bundle(self, own_only: bool = False) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, text in self.files(own_only=own_only):
                archive.writestr(name, text)
        return buffer.getvalue()


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _plain(value: Any) -> Any:
    """Rule text is untrusted: a cell starting with = + - @ would run as a formula in a spreadsheet."""
    return "'" + value if isinstance(value, str) and value[:1] and value[:1] in "=+-@\t\r" else value


# ------------------------------------------------------------------- running


def sigma_documents(text: str) -> List[Dict[str, Any]]:
    return [d for d in yamlio.load_all(text) if isinstance(d, dict)]


def run(converter: Any, rules: Sequence[Rule], sigma: Sequence[Tuple[str, Dict[str, Any]]] = (),
        read_errors: Sequence[str] = (), only: Optional[set] = None, target: Optional[w5.W5Target] = None,
        case: str = "fold", unbound_match: str = "message", child_alerts: str = "both", sysmon_tags: bool = False) -> Migration:
    """Compile a ruleset. `rules` are Wazuh 4 and ElastAlert rules in load order (a later rule
    with the same id wins, as in Wazuh); `sigma` is (file name, document). `only` limits the
    result to these rule ids while the rest still resolve parents and exceptions."""
    target = target or w5.W5Target(converter.base_dir)
    xml = [r for r in rules if r.origin not in NOT_XML]
    repaired, repairable = sysmon_tags_module.repair(xml, converter.stock)
    if only is not None:
        repairable &= only
    if sysmon_tags:
        xml = repaired
    folded, quiet = w5.fold_with_stock(xml, converter.stock) if xml else ([], [])
    items: List[Tuple[str, Any, str]] = [("wazuh-xml", r, str(r.id)) for r in folded]
    meta: List[Tuple[str, Optional[Rule], str, Any]] = [(str(r.id), r, r.source_name, r.level) for r in folded]
    for r in (r for r in rules if r.origin == "elastalert2"):
        counts = monitors.counting(r) and not (r.raw or {}).get("_ea_error") and not r.correlation.if_matched_sid
        items.append(("elastalert2", monitors.elastalert_base(r) if counts else r, r.title or r.source_name))
        meta.append((r.title or r.source_name, r, r.source_name, r.level))
    for name, doc in sigma:
        label = str(doc.get("title") or doc.get("id") or name)
        items.append(("sigma", doc, label))
        meta.append((label, None, name, str(doc.get("level") or "medium")))
    results = w5.compile_all(items, target, case=case, unbound_match=unbound_match, child_alerts=child_alerts,
                             silencers=quiet)

    out = Migration(read_errors=list(read_errors),
                    repairable=len(repairable),
                    options={"case": case, "unbound_match": unbound_match, "child_alerts": child_alerts,
                             "sysmon_tags": sysmon_tags})
    rows: Dict[str, Dict[str, Any]] = {}
    alerts: Dict[str, Rule] = {}
    for (label, rule, file, level), (fmt, payload, _), res in zip(meta, items, results):
        if only is not None and label not in only:
            continue
        key = label
        if fmt != "wazuh-xml":                       # only Wazuh ids replace one another
            n = 2
            while key in rows:
                key, n = f"{label} #{n}", n + 1
        if sysmon_tags and res.accepted and "technique_" in json.dumps(res.doc["detection"]):
            res.note("SYSMON-TAG", "attention", "this rule, or one it runs under, tests the technique in Sysmon's "
                                                "RuleName. That matches only where your Sysmon configuration writes "
                                                "technique_id=... there")
        made = None
        if fmt == "elastalert2" and payload is not rule and res.accepted:
            try:
                made = monitors.build_elastalert(rule, payload, target)
            except monitors.NoMonitor as why:
                res = w5.Compiled(res.label, fmt, problems=[f"CORRELATION: An alerting monitor could do the counting, but {why}"])
        if fmt == "elastalert2" and rule.correlation and rule.correlation.if_matched_sid:
            alerts[key] = rule
        status, reason, integration = classify(res, rule, file)
        detail = (res.problems[0].split(": ", 1)[-1] if res.problems else "") if status != "silent" else res.skipped
        notes = [n.to_dict() for n in res.notes]
        title = (rule.description or rule.title) if rule else str(payload.get("title") or label)
        rows[key] = {
            "key": key, "id": label, "title": title or label, "level": level, "file": os.path.basename(file or ""),
            "own": not _STOCK_FILE.fullmatch(os.path.basename(file or "")),
            "format": fmt, "status": status, "reason_key": reason, "reason": REASONS[reason][1] if reason else "",
            "detail": detail, "integration": integration,
            "enable": status == "converted" and integration in w5.DISABLED_BY_DEFAULT,
            "confirm": any(n["severity"] == "attention" and n["code"] not in _ROUTINE_NOTES
                           and n["code"] != "INTEGRATION-DISABLED" for n in notes),
            "notes": notes, "problems": list(res.problems),
        }
        out.docs.pop(key, None)
        if made:
            single = f"{key} (single event)"
            out.docs[single], out.monitors[key] = res.doc, made.body
            rows[key].update(status="monitor", detail=made.summary, counts=[single], integration="", enable=False, confirm=False,
                             notes=made.notes + [n for n in notes if n["code"] != "ROUTE-CONFIRM"])
        elif status == "converted":
            out.docs[key] = res.doc
    _add_monitors(out, rows, folded, target, child_alerts, alerts)
    for r in (r for r in rules if r.origin == "wazuh5-rule"):     # Wazuh 5 rules already: nothing to convert
        if only is not None and r.title not in only:
            continue
        key, n = r.title, 2
        while key in rows:
            key, n = f"{r.title} #{n}", n + 1
        rows[key] = {
            "key": key, "id": str(r.id or key), "title": r.title, "level": r.severity, "file": os.path.basename(r.source_name or ""),
            "own": r.author != w5_rules.WAZUH_AUTHOR, "format": "wazuh5", "status": "native", "reason_key": "", "reason": "",
            "detail": "", "integration": str(r.logsource.get("product", "")), "enable": False, "confirm": False,
            "notes": [], "problems": [],
        }
        out.docs[key] = r.raw
    out.rows = list(rows.values())
    return out


def _groups(rules: Sequence[Rule]) -> Dict[str, List[str]]:
    by_group: Dict[str, List[str]] = {}
    for r in rules:
        for g in dict.fromkeys(r.groups or []):
            by_group.setdefault(g, []).append(str(r.id))
    return by_group


def _add_monitors(out: Migration, rows: Dict[str, Dict[str, Any]], folded: Sequence[Rule],
                  target: w5.W5Target, child_alerts: str, alerts: Dict[str, Rule]) -> None:
    """`alerts`: ElastAlert rules, by row key, that count the alerts of Wazuh 4 rules."""
    by_id = {str(r.id): r for r in folded}
    by_group = _groups(list(by_id.values()))
    kids: Dict[str, List[str]] = {}
    for r in by_id.values():
        for p in str(r.parent_sid or "").replace(",", " ").split():
            kids.setdefault(p, []).append(str(r.id))

    def below(rule_id: str) -> List[str]:
        if child_alerts == "deepest":
            return []                   # there the parent is written to stay quiet
        return [k for k in kids.get(rule_id, []) if status(k) == "converted"]

    def status(rule_id: str) -> str:
        return rows[rule_id]["status"] if rule_id in rows else "missing"

    for key, row in rows.items():
        rule = by_id.get(key) if row["format"] == "wazuh-xml" else alerts.get(key)
        if row["reason_key"] != "correlation" or not monitors.counting(rule):
            continue
        try:
            made = monitors.build(rule, target, lambda g: by_group.get(g, []), status,
                                  lambda i: by_id[i].logsource or {}, below)
        except monitors.NoMonitor as why:
            row["detail"] = f"An alerting monitor could do the counting, but {why}"
            continue
        out.monitors[key] = made.body
        row.update(status="monitor", reason_key="", reason="", detail=made.summary, counts=made.counts,
                   notes=made.notes, problems=[], confirm=False, integration="")


def counted_rules(rules: Sequence[Rule], scope: Sequence[Rule], stock: Any) -> List[Rule]:
    """The rules that counting rules in `rules` count and that are not among them: from the loaded ruleset, else
    from the stock rules."""
    own = {str(r.id) for r in rules}
    loaded = {str(r.id): r for r in scope if r.id and r.origin not in NOT_XML}
    by_group = _groups([*loaded.values(), *rules])
    found: Dict[str, Rule] = {}
    for r in rules:
        if not monitors.counting(r):
            continue
        ids = monitors.base_ids(r, lambda g: by_group.get(g) or [str(s.id) for s in stock.in_group(g)])
        for i in ids:
            rule = loaded.get(i) or (stock.get(i) if i not in own else None)
            if rule is not None and i not in own:
                found[i] = rule
    return list(found.values())


def context_for(rules: Sequence[Rule], scope: Sequence[Rule]) -> List[Rule]:
    """The part of a loaded ruleset a conversion of `rules` depends on: the parents they
    inherit from, the silent children that keep them quiet, and those children's parents."""
    own = {str(r.id) for r in rules if r.id}
    keep_original = {str(r.id) for r in rules if "overwrite" in (r.options or [])}
    by_id: Dict[str, List[Rule]] = {}
    by_group: Dict[str, List[str]] = {}
    children: Dict[str, List[str]] = {}
    for r in scope:
        if not r.id or r.origin in NOT_XML:
            continue
        by_id.setdefault(str(r.id), []).append(r)
        for g in r.groups:
            by_group.setdefault(g, []).append(str(r.id))
        for p in str(r.parent_sid or "").replace(",", " ").split():
            children.setdefault(p, []).append(str(r.id))

    def above(r: Rule) -> List[str]:
        return (str(r.parent_sid).replace(",", " ").split() if r.parent_sid
                else by_group.get((r.parent_group or "").strip(), []))

    wanted: set = set()
    todo = list(own)
    while todo:
        for kid in children.get(todo.pop(), []):
            if kid not in wanted:
                wanted.add(kid)
                todo.append(kid)
    todo = [p for r in rules for p in above(r)] + [p for i in wanted for r in by_id[i] for p in above(r)]
    while todo:
        i = todo.pop()
        if i in by_id and i not in wanted:
            wanted.add(i)
            todo += [p for r in by_id[i] for p in above(r)]
    wanted = (wanted - own) | (keep_original & set(by_id))
    return [r for r in scope if r.id and str(r.id) in wanted]


def count_alerts(lines: Iterable[str]) -> Dict[str, int]:
    """Alerts per rule id, from alerts.json (one per line) or a `rule,count` CSV."""
    hits: collections.Counter = collections.Counter()
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            try:
                rule = json.loads(line)
            except ValueError:
                continue
            rule = rule.get("_source", rule).get("rule")
            if isinstance(rule, dict) and rule.get("id"):
                hits[str(rule["id"])] += 1
        else:
            m = re.match(r'"?(\d+)"?\s*[,;\t]\s*"?(\d+)"?\s*$', line)
            if m:
                hits[m.group(1)] += int(m.group(2))
    return dict(hits)
