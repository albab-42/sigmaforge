"""Wazuh 4 counting rules as Wazuh 5 alerting monitors.

A Wazuh 5 rule judges one event. `frequency` / `if_matched_sid` / `if_matched_group` judge many, and the
indexer's alerting plugin can do that: a bucket-level monitor counts the findings of the counted rules, which
carry the tag `wazuh4.rule-<id>`, per agent and per `same_*` field.

Verified with `_plugins/_alerting/monitors/_execute` on a 5.0.0 lab server: 60 in the window fires, 59 does
not, and neither do findings outside the window or of another rule (WAZUH5.md).

ElastAlert2 `frequency` rules become the same monitor over a rule for the single event, tagged
`elastalert2.rule-<uuid>`. One that counts over everything together is a query-level monitor.

What is not written: a counting rule that also tests something itself, or whose threshold needs
`different_*`. Wazuh 4 compares those with the last event only, which a count cannot repeat.
"""

from __future__ import annotations

import copy
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import w5
from .models import Rule

FINDINGS = "wazuh-findings-v5-*"
DEFAULT_TIMEFRAME = 360         # analysisd's default when a rule names none
INTERVAL_MINUTES = 1            # the alerting plugin's shortest period
BUCKETS = 1000
AGENT, EVENT = "wazuh.agent.id", "event.doc_id"
_SAME = {"source_ip": "srcip", "src_ip": "srcip", "src_port": "srcport", "dst_ip": "dstip", "dst_port": "dstport",
         "srcuser": "srcuser", "user": "dstuser"}
_GROUPABLE = {"keyword", "ip", "long", "integer", "short", "boolean"}
_HARMLESS = set(w5.RATE_ONLY_TAGS) | {"global_frequency"}


@dataclass
class Monitor:
    body: Dict[str, Any]
    counts: List[str]                                   # Wazuh 4 ids of the rules it counts
    summary: str
    notes: List[Dict[str, str]] = field(default_factory=list)


class NoMonitor(Exception):
    """Why a counting rule cannot become a monitor, in words for the person who owns the rule."""


def counting(rule: Optional[Rule]) -> bool:
    c = rule.correlation if rule else None
    return bool(c and (c.frequency or c.if_matched_sid or c.if_matched_group))


def base_ids(rule: Rule, in_group: Callable[[str], Sequence[str]]) -> List[str]:
    """The rules a counting rule counts."""
    c = rule.correlation
    if c.if_matched_sid:
        return str(c.if_matched_sid).replace(",", " ").split()
    return [i for i in in_group(c.if_matched_group.strip()) if i != str(rule.id)] if c.if_matched_group else []


def _bare(name: str) -> str:
    return re.sub(r"\.(keyword|raw)$", "", name)


def _span(seconds: int) -> str:
    for size, word in ((3600, "hour"), (60, "minute")):
        if seconds % size == 0:
            n = seconds // size
            return f"{n} {word}{'' if n == 1 else 's'}"
    return f"{seconds} seconds"


def _severity(level: Any) -> str:
    n = int(level) if str(level).isdigit() else 0
    return "1" if n >= 15 else "2" if n >= 12 else "3" if n >= 7 else "4" if n >= 4 else "5"


def _few(ids: Sequence[str]) -> str:
    return ", ".join(ids[:8]) + (f" and {len(ids) - 8} more" if len(ids) > 8 else "")


def _monitor(name: str, what: str, tags: List[str], by: List[str], count: int, seconds: int, severity: str,
             several: bool) -> Tuple[Dict[str, Any], str, List[Dict[str, str]]]:
    """(monitor, what it does in a sentence, notes). Without `by` it counts over everything together."""
    # Sampled once a minute, a window of exactly `seconds` would miss a burst that needs all of it.
    window = seconds + 60 * INTERVAL_MINUTES
    inner = {"events": {"cardinality": {"field": EVENT, "precision_threshold": 40000}}}
    query: Dict[str, Any] = {"size": 0, "query": {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": f"{{{{period_end}}}}||-{window}s", "lte": "{{period_end}}",
                                  "format": "epoch_millis"}}},
        {"terms": {"wazuh.rule.tags": tags}}]}}}
    trigger: Dict[str, Any] = {"name": f"{count} in {_span(seconds)}", "severity": severity}
    if by:
        query["aggregations"] = {"counted": {
            "composite": {"size": BUCKETS, "sources": [{f.replace(".", "_"): {"terms": {"field": f}}} for f in by]},
            **({"aggregations": inner} if several else {})}}
        trigger["condition"] = {"buckets_path": {"n": "events" if several else "_count"}, "parent_bucket_path": "counted",
                                "script": {"source": f"params.n >= {count}", "lang": "painless"}}
    else:
        query["track_total_hits"] = True
        if several:
            query["aggregations"] = inner
        found = "aggregations.events.value" if several else "hits.total.value"
        trigger["condition"] = {"script": {"source": f"ctx.results[0].{found} >= {count}", "lang": "painless"}}
    kind = "bucket" if by else "query"
    per = " and ".join({AGENT: "agent"}.get(f, f) for f in by)
    body = {
        "type": "monitor", "name": name[:200], "monitor_type": f"{kind}_level_monitor", "enabled": True,
        "schedule": {"period": {"interval": INTERVAL_MINUTES, "unit": "MINUTES"}},
        "inputs": [{"search": {"indices": [FINDINGS], "query": query}}],
        "triggers": [{f"{kind}_level_trigger": {**trigger, "actions": []}}],
    }
    notes = [
        {"severity": "attention", "code": "MONITOR-ACTION", "message":
            "Its alerts appear under Alerting, not among the findings, and it notifies nobody until you add an action"},
        {"severity": "info", "code": "MONITOR-WINDOW", "message":
            f"Runs every minute and looks back one minute further than the rule's {_span(seconds)}, so a burst between "
            "two runs is not missed"}]
    return body, (f"Alerts when {what} matches {count} times within {_span(seconds)} "
                  + (f"for one {per}." if by else "over all agents together.")), notes


def elastalert_base(rule: Rule) -> Rule:
    """The single event an ElastAlert `frequency` rule counts, as a rule of its own."""
    base = copy.deepcopy(rule)
    base.correlation = None
    base.title = f"{rule.title or 'ElastAlert rule'} (single event)"
    base.description = f"One event counted by the monitor '{rule.title}'. On its own it is not an alert."
    base.level, base.severity = 3, "informational"
    base.tags = [f"elastalert2.rule-{uuid.uuid5(w5.NAMESPACE, json.dumps([rule.title, str(rule.raw.get('filter'))]))}"]
    return base


def build_elastalert(rule: Rule, base: Rule, target: w5.W5Target) -> Monitor:
    """The monitor of an ElastAlert `frequency` rule, whose `base` rule converted. Raises NoMonitor."""
    c = rule.correlation
    if not str(c.frequency or "").isdigit() or not int(c.frequency) or not c.timeframe:
        raise NoMonitor("it has no usable num_events and timeframe, so there is nothing to count to")
    by: List[str] = []
    for name in c.same_fields:
        try:
            wcs = target.resolve(_bare(name), base.logsource or {}, wazuh4=True)[0]
        except w5.Block:
            raise NoMonitor(f"it counts per '{name}', which has no known Wazuh 5 field") from None
        if (target.wcs.get(wcs) or [""])[0] not in _GROUPABLE:
            raise NoMonitor(f"it counts per '{name}', and Wazuh 5 cannot group by {wcs}")
        if wcs not in by:
            by.append(wcs)
    body, summary, notes = _monitor(rule.title or "ElastAlert rule", "its single-event rule", base.tags, by, int(c.frequency),
                                    int(c.timeframe), _severity(rule.level), False)
    notes.insert(0, {"severity": "attention", "code": "MONITOR-BASE", "message":
                     f"Counts the findings of the rule '{base.title}', which is written along with it. Load both, or the "
                     "count stays at zero"})
    return Monitor(body, [], summary, notes)


def build(rule: Rule, target: w5.W5Target, in_group: Callable[[str], Sequence[str]],
          status: Callable[[str], str], sources: Callable[[str], Dict[str, str]],
          alerting_children: Callable[[str], Sequence[str]] = lambda _id: ()) -> Monitor:
    """`status(id)`: converted, silent, missing or anything else. Raises NoMonitor."""
    c = rule.correlation
    raw = rule.raw or {}
    if rule.conditions or rule.parent_sid or rule.parent_group or (rule.logsource or {}).get("decoder"):
        raise NoMonitor("besides counting, it tests the last event itself. A monitor only counts")
    if c.different_fields:
        raise NoMonitor("it needs a value that differs between events, which Wazuh 4 compares with the last event "
                        "only. A count cannot repeat that")
    odd = sorted(set(raw.get("unhandled_tags") or {}) - _HARMLESS)
    if odd:
        raise NoMonitor(f"<{odd[0]}> narrows it further, and a count cannot repeat that")
    if not c.frequency:
        raise NoMonitor("it names no frequency, so there is no number to count to")

    wanted = base_ids(rule, in_group)
    what = f"rule {c.if_matched_sid}" if c.if_matched_sid else f"the group '{c.if_matched_group}'"
    if not wanted:
        raise NoMonitor(f"no loaded rule belongs to {what}, so nothing is known to count. Load the file that "
                        "defines it, then convert again" if c.if_matched_group else "the rule does not say which rule to count")
    state = {i: status(i) for i in wanted}
    counted = [i for i in wanted if state[i] == "converted"]
    lost = [i for i in wanted if state[i] not in ("converted", "silent")]
    if not counted:
        if all(s == "missing" for s in state.values()):
            raise NoMonitor(f"the rule it counts, {_few(wanted)}, is not loaded. Load it, then convert again")
        if all(s == "silent" for s in state.values()):
            raise NoMonitor(f"the rule it counts, {_few(wanted)}, never alerts, so there is nothing to count")
        raise NoMonitor(f"the rule it counts, {_few(lost or wanted)}, does not convert, so there is nothing to count")

    whole = rule.origin == "elastalert2" or "global_frequency" in (raw.get("unhandled_tags") or {})
    by = [] if whole else [AGENT]
    for name in c.same_fields:
        if name == "agent":
            continue
        found = set()
        for i in counted:
            try:
                found.add(target.resolve(_SAME.get(name, _bare(name)), sources(i), wazuh4=True)[0])
            except w5.Block:
                raise NoMonitor(f"it counts per '{name}', which has no known Wazuh 5 field") from None
        if len(found) != 1:
            raise NoMonitor(f"it counts per '{name}', which is a different Wazuh 5 field in each rule it counts")
        wcs = found.pop()
        if (target.wcs.get(wcs) or [""])[0] not in _GROUPABLE:
            raise NoMonitor(f"it counts per '{name}', and Wazuh 5 cannot group by {wcs}")
        if wcs not in by:
            by.append(wcs)
    several = len(counted) > 1          # one event can match two of them; it still counts once
    what = what if c.if_matched_group else "rule " + _few(counted)
    name = (rule.description or rule.title or "Counting rule") + (f" ({rule.id})" if rule.id else "")
    body, summary, notes = _monitor(name, what,
                                    [f"wazuh4.rule-{i}" for i in counted], by, int(c.frequency),
                                    int(c.timeframe or DEFAULT_TIMEFRAME), _severity(rule.level), several)
    notes.insert(0, {"severity": "attention", "code": "MONITOR-BASE", "message":
                     f"Counts the findings of rule {_few(counted)}. Load the converted version of "
                     f"{'it' if len(counted) == 1 else 'each'} too, or the count stays at zero"})
    if lost:
        notes.insert(0, {"severity": "attention", "code": "MONITOR-PARTIAL", "message":
                         f"Counts {len(counted)} of the {len(counted) + len(lost)} rules in {what}. It cannot see "
                         f"{_few(lost)}, which did not convert, so it can alert later than Wazuh 4 or not at all"})
    kids = sorted({k for i in counted for k in alerting_children(i)} - set(counted) - {str(rule.id)})
    if kids:
        notes.append({"severity": "attention", "code": "MONITOR-CHILDREN", "message":
                      f"Also counts events that Wazuh 4 handed to a more specific rule ({_few(kids)}), because in "
                      "Wazuh 5 the parent matches them too"})
    return Monitor(body, counted, summary, notes)
