"""Which ATT&CK use cases converted Wazuh 5 rules can observe. Pure and offline: no network, no clock, no VM.

Four answers, kept apart on purpose:
  claimed     the technique ids a rule carries. Anyone can write one.
  detected    a rule claims the technique and tests a word ATT&CK uses for it, whatever events it reads. Looser: about
              9 in 10 right when checked by hand. A technique, not an analytic, is the unit.
  analytic    what the rule's logic reads, compared with MITRE's published analytics.
  telemetry   whether the events that analytic needs were seen in a telemetry sample.

A rule's standing with one analytic is a tier:
  0 claimed    only the tag connects them
  1 logsource  the rule reads a log source the analytic names
  2 channel    ... and the events the analytic asks for (the event code, where ATT&CK gives one)
  3 behaviour  ... and looks for that behaviour. One of:
               - the event is the behaviour (defining_events in the map: 4720, an account was created)
               - it looks for the program the technique is named after (mshta)
               - it claims the technique, and looks for a value from ATT&CK's own description of it
               - it claims exactly this technique, and the event is one few techniques use
               - an analyst confirmed the link in the scope file
  4 validated  ... and the rule has fired on real telemetry
An analytic whose log sources are not in the map is "unknown": it stays in the denominator and is never called covered.
An analytic is satisfied from tier 3. Tier 2 alone is not enough: one rule on Sysmon 1 reaches tier 2 with more than
260 techniques.
"""
import collections
import fnmatch
import functools
import hashlib
import itertools
import json
import os
import re

import yaml

from . import condition as cond
from . import w5

TIERS = ("claimed", "logsource", "channel", "behaviour", "validated")
# Fields that say where an event came from or how it was graded, not what happened.
_ENVELOPE = ("event.code", "event.dataset", "event.provider", "event.module", "event.category", "event.kind", "event.type",
             "event.severity", "event.outcome", "log.level", "rule.name", "observer.", "wazuh.", "agent.", "host.")
_WHERE = ("event.dataset", "event.code")          # the fields that decide which events a rule reads
_LIMIT = 64


# ------------------------------------------------------------------ inputs

def load_config(base_dir="."):
    """(attack, logsource map, scope defaults) from config/."""
    cfg = lambda name: os.path.join(base_dir, "config", name)
    with open(cfg("attack_coverage.json"), encoding="utf-8") as handle:
        attack = json.load(handle)
    merged = {"sources": {}, "aliases": {}, "equivalent_events": [], "defining_events": {}}
    for name in ("attack_logsource_map.yml", "attack_logsource_map.local.yml"):
        if not os.path.exists(cfg(name)):
            continue
        with open(cfg(name), encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        merged["aliases"].update(data.get("aliases") or {})
        merged["equivalent_events"] += data.get("equivalent_events") or []
        merged["defining_events"].update(data.get("defining_events") or {})
        for source, entry in (data.get("sources") or {}).items():
            if source in merged["sources"]:              # a local file adds products and decoders to a source
                old = merged["sources"][source]
                entry = {**old, **entry, **{k: list(dict.fromkeys((old.get(k) or []) + (entry.get(k) or [])))
                                            for k in ("products", "decoder_hint", "codes") if old.get(k) or entry.get(k)}}
            merged["sources"][source] = entry
    mine = cfg("coverage_scope.local.yml")
    with open(mine if os.path.exists(mine) else cfg("coverage_scope.yml"), encoding="utf-8") as handle:
        scope = yaml.safe_load(handle) or {}
    return attack, merged, scope


def check_map(lsmap, wcs_fields, known_products):
    """Faults in the log source map: products no integration has, fields Wazuh 5 does not know."""
    faults = []
    for source, e in lsmap["sources"].items():
        faults += [f"{source}: no integration called {p}" for p in e.get("products") or [] if p not in known_products]
        if not e.get("products"):
            faults.append(f"{source}: no products")
        field = e.get("event_code_field")
        if field and field not in _WHERE:
            faults.append(f"{source}: {field} cannot hold the event code, only event.code is compared")
        if field and field not in wcs_fields:
            faults.append(f"{source}: {field} is not a Wazuh Common Schema field")
    folded = {_fold(s) for s in lsmap["sources"]}
    faults += [f"alias {a}: points at {b}, which is not listed" for a, b in lsmap["aliases"].items()
               if _fold(b) not in folded and _fold(a) in folded]
    named = [s for pair in lsmap.get("equivalent_events") or [] for s, _ in pair] + list(lsmap.get("defining_events") or {})
    faults += [f"{s}: used in an event list but not listed as a source" for s in named if _fold(s) not in folded]
    return faults


# Wazuh 5.0.0's own Windows rules name the channel as their product (read from the ruleset of a 5.0.0 server).
WAZUH_CHANNEL_INTEGRATIONS = {"windows-sysmon", "windows-security", "windows-system", "windows-powershell", "windows-defender"}


def known_products(base_dir="."):
    """Integration titles the converter can route to, this site's own included."""
    out = set(w5.DEFAULT_ROUTES.values()) | set(w5.DISABLED_BY_DEFAULT) | WAZUH_CHANNEL_INTEGRATIONS
    for name in ("w5_routing.yml", "w5_rule_overrides.yml", "w5_rule_overrides.local.yml"):
        path = os.path.join(base_dir, "config", name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                data = yaml.safe_load(handle) or {}
            out |= {str(v) for v in (data.get("routes") or {}).values()}
            out |= {str(r["integration5"]) for r in (data.get("rules") or {}).values()
                    if isinstance(r, dict) and r.get("integration5")}
    return out


def load_rules(folder):
    """Every rule under a converter output folder, as (id, document)."""
    root = os.path.join(folder, "rules") if os.path.isdir(os.path.join(folder, "rules")) else folder
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    out = []
    for path, _, names in os.walk(root):
        for name in names:
            if not name.endswith((".yml", ".yaml")):
                continue
            with open(os.path.join(path, name), encoding="utf-8") as handle:
                doc = yaml.load(handle, loader)
            if isinstance(doc, dict) and isinstance(doc.get("detection"), dict):
                out.append((os.path.splitext(name)[0], doc))
    return sorted(out, key=lambda x: x[0])


def rule_origins(folder):
    """{rule id: 'own' | 'stock'} from the converter's coverage.csv, when it is there."""
    import csv
    from .migrate import _STOCK_FILE
    path = os.path.join(folder, "coverage.csv")
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8-sig", newline="") as handle:
        return {r["rule"]: "stock" if _STOCK_FILE.fullmatch(os.path.basename(r["file"])) else "own"
                for r in csv.DictReader(handle)}


def inventory(lines):
    """Count what a Wazuh archives sample (JSON lines) holds. Keeps decoder, channel and event code, never content."""
    decoders, events = collections.Counter(), collections.Counter()
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        name = (d.get("decoder") or {}).get("name") or "(none)"
        decoders[name] += 1
        data = d.get("data") or {}
        if name == "windows_eventchannel":
            win = data.get("win")
            if not win:
                try:
                    win = json.loads(d.get("full_log") or "{}").get("win")
                except ValueError:
                    win = None
            system = (win or {}).get("system") or {}
            if system.get("channel"):
                events[system["channel"], str(system.get("eventID"))] += 1
        elif name == "auditd":
            kind = (data.get("audit") or {}).get("type")
            if kind:
                events["auditd", str(kind)] += 1
    return {"decoders": dict(decoders), "events": [[c, e, n] for (c, e), n in sorted(events.items())]}


def local_data(base_dir="."):
    """(telemetry, evidence) this site keeps beside its config, or None for each. Neither is part of a release."""
    out = []
    for name in ("coverage_telemetry.local.json", "coverage_evidence.local.json"):
        path = os.path.join(base_dir, "config", name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                out.append(json.load(handle))
        else:
            out.append(None)
    return tuple(out)


def merge_inventories(parts):
    """One inventory from several samples. An event seen in any of them is collected."""
    decoders, events = collections.Counter(), collections.Counter()
    for part in parts:
        decoders.update(part["decoders"])
        for channel, code, n in part["events"]:
            events[channel, code] += n
    return {"decoders": dict(decoders), "events": [[c, e, n] for (c, e), n in sorted(events.items())]}


def fingerprint(doc):
    """Identifies a rule's logic: the same detection block gives the same value, whatever its title or tags."""
    return hashlib.sha256(json.dumps(doc["detection"], sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def load_evidence(data, rules=None):
    """({rule id: real events it fired on}, [rules whose evidence is out of date]) from a precision run.

    A row with `detection` (see fingerprint) counts only for a rule whose logic is still the one that was tested.
    """
    now = {rid: fingerprint(doc) for rid, doc in rules or []}
    out, stale = {}, set()
    for row in (data or {}).get("per_rule") or []:
        rid, fired = str(row["rule"]), (row.get("positives") or {}).get("fired") or 0
        if not fired or (rules is not None and rid not in now):
            continue
        if row.get("detection") and rid in now and row["detection"] != now[rid]:
            stale.add(rid)
        else:
            out[rid] = max(fired, out.get(rid, 0))
    return out, sorted(stale - set(out))


# ------------------------------------------------------------------ what a rule reads

def _fold(name):
    return re.sub(r"\s+", " ", str(name)).strip().lower()


def literal(rx):
    """The readable text of a converted pattern: '[cC][mM][dD][.][eE]' -> 'cmd.e'. Anything that is not text is a gap."""
    out, i = [], 0
    while i < len(rx):
        c = rx[i]
        if c == "[":
            end = rx.find("]", i + 2)
            if end < 0:
                break
            body = rx[i + 1:end].replace("\\\\", "\\")
            out.append(body.lower()[0] if len(set(body.lower())) == 1 else " ")
            i = end + 1
        elif c == "\\" and i + 1 < len(rx):
            out.append(rx[i + 1] if not rx[i + 1].isalnum() else " ")
            i += 2
        else:
            out.append(" " if c in "^$.*+?(){}|" else c.lower())
            i += 1
    return "".join(out)


def rule_words(value, is_regex):
    text = literal(value) if is_regex else str(value).lower()
    out = set()
    for w in re.findall(r"[a-z][a-z0-9_$-]{2,}(?:\.[a-z0-9]+)*", text):
        w = re.sub(r"\.(exe|dll|sys|ps1|vbs|bat|cmd|py|sh)$", "", w).strip("-_$")
        out |= {x for x in [w, *w.split(".")] if len(x) >= 4}
    return out


def technique_ids(doc):
    """The technique ids a Wazuh 5 rule names. Wazuh's SCA rules name a placeholder, {{check.mitre.technique.id}},
    filled in from the event: that is no claim, and a single id may be written without a list."""
    mitre = doc.get("mitre") if isinstance(doc.get("mitre"), dict) else {}
    out = []
    for kind in ("technique", "subtechnique"):
        block = mitre.get(kind) if isinstance(mitre.get(kind), dict) else {}
        ids = block.get("id") or []
        for i in ids if isinstance(ids, list) else [ids]:
            i = str(i).strip().upper()
            if _TECHNIQUE.fullmatch(i):
                out.append(i)
    return out


_FOCUS_MAX = 3
_TECHNIQUE = re.compile(r"T\d+(\.\d+)?")


class RuleView:
    """What one converted rule requires of an event. Exclusions ('and not filter') are not observations."""

    def __init__(self, rid, doc):
        self.id, self.doc = rid, doc
        self.title = str((doc.get("metadata") or {}).get("title") or doc.get("title") or rid)
        self.product = str((doc.get("logsource") or {}).get("product") or "")
        self.level = str(doc.get("level") or "")
        self.claims = set(technique_ids(doc))
        # T1059 beside T1059.001 is the parent of what the author meant, not a second claim.
        self.claims -= {c.split(".")[0] for c in self.claims if "." in c}
        self.variants = self._variants(doc["detection"])
        self.words = set().union(*(v["words"] for v in self.variants)) if self.variants else set()

    @staticmethod
    def _variants(detection):
        names = [k for k in detection if k != "condition"]
        try:
            tree = cond.parse_condition(str(detection.get("condition") or ""))
            terms = cond.to_dnf(cond.expand_quantifiers(tree.tree, names), _LIMIT)
        except cond.ConditionError:
            terms = [[cond.Ref(n) for n in names]]
        out = []
        for term in terms:
            blocks = []
            for ref in term:
                if isinstance(ref, cond.Ref) and ref.name in detection:
                    block = detection[ref.name]
                    maps = [b for b in (block if isinstance(block, list) else [block])]
                    blocks.append([b if isinstance(b, dict) else {"message": b} for b in maps] or [{}])
            for combo in itertools.islice(itertools.product(*blocks), _LIMIT):
                tests = [(k.split("|")[0], k.split("|")[1:], v if isinstance(v, list) else [v])
                         for b in combo for k, v in b.items()]
                fields, words, focus = set(), set(), set()
                for field, mods, values in tests:
                    if "exists" in mods or field.startswith(_ENVELOPE) or all(str(x) in ("*", "None") for x in values):
                        continue
                    fields.add(field)
                    found = set().union(*(rule_words(str(x), "re" in mods) for x in values))
                    words |= found
                    # A word the rule cannot do without, not one of a long list of alternatives (any of ten programs).
                    if len(values) <= _FOCUS_MAX or "all" in mods:
                        focus |= found
                out.append({"tests": [t for t in tests if t[0] in _WHERE], "fields": fields, "words": words, "focus": focus})
        # Alternatives that read the same events differ only in what they look for: one entry holds it all.
        merged = {}
        for v in out:
            same = merged.setdefault((repr(v["tests"]), bool(v["fields"])), v)
            if same is not v:
                same["fields"] |= v["fields"]
                same["words"] |= v["words"]
                same["focus"] |= v["focus"]
        return list(merged.values())

    @staticmethod
    def _accepts(tests, field, candidate):
        """None when the rule does not test the field, else whether `candidate` would pass."""
        mine = [(mods, values) for f, mods, values in tests if f == field and "exists" not in mods]
        if not mine:
            return None
        for mods, values in mine:
            ok = False
            for v in values:
                v = str(v)
                if "re" in mods:
                    try:
                        ok |= re.search(v, candidate) is not None
                    except re.error:
                        pass
                elif "contains" in mods or "startswith" in mods or "endswith" in mods:
                    ok |= v.lower() in candidate.lower()
                else:
                    ok |= fnmatch.fnmatchcase(candidate.lower(), v.lower())
            if not ok:
                return False
        return True

    def reads(self, entry, codes):
        """How far this rule gets with one log source reference: (tier 0-2, the variants that got there, codes hit)."""
        if self.product not in entry["products"]:
            return 0, [], []
        best, variants, hit = 0, [], []
        for v in self.variants:
            if entry.get("dataset") and self._accepts(v["tests"], "event.dataset", entry["dataset"]) is False:
                continue
            got = [c for c in codes if self._accepts(v["tests"], entry.get("event_code_field") or "event.code", c) is not False]
            tier = 2 if got or not codes else 1
            # Without an event code test the rule sees every event of the source: it has to look at something else.
            untested = self._accepts(v["tests"], entry.get("event_code_field") or "event.code", "") is None
            if tier == 2 and untested and not v["fields"]:
                tier = 1
            if tier > best:
                best, variants, hit = tier, [], []
            if tier == best:
                variants.append(v)
                hit += [] if untested else [c for c in got if c not in hit]
        return best, variants, hit


# ------------------------------------------------------------------ scoring

class Sources:
    """ATT&CK log source names resolved through the map, with what the telemetry sample says about each."""

    def __init__(self, lsmap, telemetry):
        self.entries = {_fold(k): dict(v, name=k) for k, v in lsmap["sources"].items()}
        self.aliases = {_fold(k): _fold(v) for k, v in lsmap["aliases"].items()}
        self.defining = {(self.entries[_fold(s)]["name"], str(c)): set(t) for s, codes in (lsmap.get("defining_events") or {}).items()
                         for c, t in codes.items()}
        self.same = collections.defaultdict(list)
        for pair in lsmap.get("equivalent_events") or []:
            for mine in pair:
                self.same[_fold(mine[0]), str(mine[1])] += [(s, str(c)) for s, c in pair if [s, c] != mine]
        self.telemetry = telemetry
        self._collected = {}
        self.seen = collections.defaultdict(collections.Counter)
        for channel, code, n in (telemetry or {}).get("events") or []:
            self.seen[_fold(channel)][code] += n

        self.entry = functools.lru_cache(maxsize=None)(self._entry)

    def _entry(self, name):
        key = _fold(name)
        return self.entries.get(self.aliases.get(key, key))

    def places(self, entry, ref):
        """Where this reference can be read: the source itself, then sensors that record the same happening."""
        out = [(entry, self.codes(entry, ref))]
        for code in ref["event_codes"]:
            out += [(self.entry(s), [c]) for s, c in self.same.get((_fold(entry["name"]), code), []) if self.entry(s)]
        return out

    def codes(self, entry, ref):
        return list(ref["event_codes"]) or [str(c) for c in entry.get("codes") or []]

    def collected(self, entry, codes=()):
        """'yes' | 'unseen' (source collected, these events not in the sample) | 'no' | 'unknown' (no sample given)."""
        key = (entry["name"], tuple(codes))
        if key not in self._collected:
            self._collected[key] = self._look(entry, codes)
        return self._collected[key]

    def _look(self, entry, codes):
        if not self.telemetry:
            return "unknown"
        names = [d for d in self.telemetry["decoders"] if any(fnmatch.fnmatchcase(d, h) for h in entry.get("decoder_hint") or [])]
        channel = entry.get("channel") or ("auditd" if "auditd" in names else None)
        if not names or (entry.get("channel") and not self.seen.get(_fold(entry["channel"]))):
            return "no"
        if not codes or channel is None:
            return "yes"
        seen = self.seen[_fold(channel)]
        if any(seen.get(c) for c in codes):
            return "yes"
        return "no" if entry.get("events_configured") else "unseen"


def platforms_from(sources):
    return sorted({e["platform"] for e in sources.entries.values() if e.get("platform") and sources.collected(e) == "yes"})


def compute(rules, attack, lsmap, scope, telemetry=None, evidence=None, origins=None, stale=()):
    """Score converted rules. `rules` is [(id, document)]; see the module docstring for what the result means."""
    evidence, origins = evidence or {}, origins or {}
    sources = Sources(lsmap, telemetry)
    platforms = scope.get("platforms") or "auto"
    if platforms == "auto":
        platforms = platforms_from(sources) if telemetry else sorted(
            {e["platform"] for e in sources.entries.values() if e.get("platform")
             and any((doc.get("logsource") or {}).get("product") in e["products"] for _, doc in rules)})
        if not platforms:
            raise ValueError("platforms: auto found none in the telemetry or the rules; list them in the scope file")
    weights = (scope.get("priority") or {}).get("tactic_weights") or {}
    sectors = set((scope.get("priority") or {}).get("sectors") or [])
    specific_max = int(scope.get("specific_event_max_techniques", 7))
    confirmed = {(str(c["analytic"]), str(c["rule"])) for c in scope.get("confirmed") or []}
    views = [RuleView(rid, doc) for rid, doc in rules]

    asked_by = collections.defaultdict(set)          # (source, code) -> techniques that ask for it
    for t in attack["techniques"]:
        for a in (a for s in t["strategies"] for a in s["analytics"]):
            for ref in a["log_sources"]:
                e = sources.entry(ref["name"])
                for c in ref["event_codes"]:
                    asked_by[e["name"] if e else _fold(ref["name"]), c].add(t["id"])

    children = collections.defaultdict(set)
    for t in attack["techniques"]:
        children[t["parent"]].add(t["id"])
    cache, unmapped = {}, collections.Counter()
    by_product, by_claim = collections.defaultdict(list), collections.defaultdict(list)
    for v in views:
        by_product[v.product].append(v)
        for c in v.claims:
            by_claim[c].append(v)

    def readers(entry, codes):
        """Every rule that gets anywhere with these events. Many analytics ask for the same ones."""
        key = (entry["name"], tuple(codes))
        if key not in cache:
            found = ((v, *v.reads(entry, codes)) for p in entry["products"] for v in by_product.get(p, ()))
            cache[key] = [(v, tier, frozenset().union(*(x["words"] for x in variants)),
                           frozenset().union(*(x["focus"] for x in variants)), hit)
                          for v, tier, variants, hit in found if tier]
        return cache[key]

    out, observed = [], collections.defaultdict(set)      # observed: rule -> techniques reached at tier 2 or more
    for t in attack["techniques"]:
        terms, strong = set(t["terms"]), set(t.get("strong_terms") or [])
        family = {t["id"]}
        # A rule claiming this technique or one of its children is judged on its full word list. One claiming only the
        # parent is not: T1216 on a cscript rule says nothing about PubPrn, so it needs the strong terms, like any rule.
        near = family | children[t["id"]]
        rows = []
        for a in (a for s in t["strategies"] for a in s["analytics"]):
            in_scope = bool(set(a["platforms"]) & set(platforms))
            best, states, srcs = {}, [], []
            for ref in a["log_sources"]:
                entry = sources.entry(ref["name"])
                if entry is None:
                    if in_scope:
                        unmapped[ref["name"]] += 1
                    srcs.append({**ref, "mapped": False, "collected": "unmapped"})
                    continue
                places = sources.places(entry, ref)
                here = [sources.collected(e, codes) for e, codes in places]
                states += here
                srcs.append({**ref, "mapped": True, "collected": here[0]})
                for (entry, codes), place in zip(places, here):
                    for v, tier, words, focus, hit in readers(entry, codes):
                        state = place
                        why = {"basis": "", "terms": []}
                        if tier == 2:
                            # Unclaimed, a strong term must be one the rule is built on: a web shell rule listing mshta
                            # among ten child programs is not a detection of mshta.
                            found = sorted(words & terms if v.claims & near else focus & strong)
                            means = [c for c in hit if t["id"] in sources.defining.get((entry["name"], c), ())]
                            rare = [c for c in hit if t["id"] in v.claims and c in ref["event_codes"]
                                    and len(asked_by[entry["name"], c]) <= specific_max]
                            if found:
                                tier, why = 3, {"basis": "value", "terms": found}
                            elif means:
                                tier, why = 3, {"basis": "event", "terms": means}
                            elif rare:
                                tier, why = 3, {"basis": "rare_event", "terms": rare}
                            elif (a["id"], v.id) in confirmed:
                                tier, why = 3, {"basis": "confirmed", "terms": []}
                            if tier == 3 and v.id in evidence:
                                tier = 4
                        if tier >= 2:
                            observed[v.id].add(t["id"])
                        # Prose instead of an event code: reading the source does not show the rule sees that event.
                        prose = tier == 2 and not codes
                        if prose:
                            tier = 1
                        if hit and state != "unknown":       # this rule's own events, not just any the analytic names
                            state = sources.collected(entry, hit)
                        old = best.get(v.id, {"tier": 0, "live": False})
                        if (tier, state != "no") > (old["tier"], old["live"]):
                            best[v.id] = {"live": state != "no", "id": v.id, "tier": tier, "source": entry["name"], "codes": hit, "prose": prose, **why}
            claimed = [v.id for v in views if v.claims & family]
            rows.append(_analytic(a, in_scope, best, states, srcs, claimed, telemetry, evidence))
        scoped = [r for r in rows if r["in_scope"]]
        detected = _detected(t, scoped, by_claim, family | children[t["id"]], terms | strong)
        users = [g for g in t["groups"] if not sectors or sectors & set(attack["groups"][g]["sectors"])]
        weight = max([float(weights.get(x, 1.0)) for x in t["tactics"]] or [1.0])
        out.append({"id": t["id"], "name": t["name"], "tactics": t["tactics"], "parent": t["parent"],
                    "in_scope": bool(scoped), "claimed_by": [v.id for v in views if v.claims & family],
                    "detected_by": detected,
                    **_count(scoped), "groups": len(users), "groups_all": len(t["groups"]), "tactic_weight": weight,
                    "priority": round((1 + len(users)) * weight, 1), "analytics": rows})

    scoped = [a for t in out for a in t["analytics"] if a["in_scope"]]
    used = {r["id"] for a in scoped for r in a["rules"] if r["tier"] >= 3}
    active = {t["id"] for t in attack["techniques"]}
    mistagged = [{"rule": v.id, "title": v.title, "claims": sorted(bad), "product": v.product,
                  "why": _mistag(v, sources, attack)}
                 for v in views for bad in [{c for c in v.claims if c in active and c not in observed[v.id]}] if bad]
    totals = {"techniques_in_scope": sum(t["in_scope"] for t in out), "analytics_in_scope": len(scoped), **_count(scoped),
              "rule_gap": sum(a["status"] == "rule_gap" for a in scoped),
              "unknown": sum(a["status"] == "unknown" for a in scoped),
              "needs_review": sum(a["review"] for a in scoped),
              "channel_or_better": sum(a["tier"] >= 2 for a in scoped),
              "rule_without_its_telemetry": sum(a["status"] == "rule_gap" and a["tier"] >= 3 for a in scoped),
              "validated": sum(a["status"] == "satisfied" and a["tier"] == 4 for a in scoped),
              "event_not_in_sample": sum(a["telemetry"] == "unseen" for a in scoped),
              "techniques_satisfied": sum(t["satisfied"] > 0 for t in out),
              "techniques_claimed": sum(bool(t["claimed_by"]) and t["in_scope"] for t in out),
              "techniques_detected": sum(bool(t["detected_by"]) and t["in_scope"] for t in out),
              "techniques_detected_analytic": sum(t["in_scope"] and any(d["basis"] == "analytic" for d in t["detected_by"])
                                                  for t in out),
              "techniques_detected_elsewhere": sum(t["in_scope"] and bool(t["detected_by"])
                                                   and all(d["basis"] == "claim" for d in t["detected_by"]) for t in out),
              "rules": len(views), "rules_claiming": sum(bool(v.claims) for v in views), "rules_used": len(used),
              "rules_mistagged": len(mistagged)}
    return {"scope": {"platforms": platforms, "attack_version": attack["attack_version"],
                      "telemetry_sample": bool(telemetry), "evidence_rules": len(evidence), "evidence_stale": len(stale), "sectors": sorted(sectors),
                      "specific_event_max_techniques": specific_max},
            "totals": totals, "techniques": out,
            "rules": {v.id: {"title": v.title, "level": v.level, "product": v.product, "origin": origins.get(v.id, "unknown"),
                             "claims": sorted(v.claims), "fired": evidence.get(v.id, 0)} for v in views},
            "mistagged": mistagged,
            "unmapped_sources": [{"name": n, "references": c} for n, c in unmapped.most_common()]}


def _detected(t, scoped, by_claim, own, words):
    """Rules that detect the technique on whatever events they read: every rule an analytic credits, and every rule
    that claims it (or one of its sub-techniques) and tests a word of its ATT&CK description. Not tied to the events
    ATT&CK's analytic names, so a PowerShell script block rule can count for keylogging. Telemetry is not applied."""
    out = {}
    for a in scoped:
        for r in a["rules"]:
            if r["tier"] >= 3 and r["id"] not in out:
                out[r["id"]] = {"id": r["id"], "basis": "analytic", "terms": r["terms"]}
    for c in own:
        for v in by_claim.get(c, ()):
            found = v.id not in out and sorted(v.words & words)
            if found:
                out[v.id] = {"id": v.id, "basis": "claim", "terms": found[:5]}
    return sorted(out.values(), key=lambda d: (d["basis"] != "analytic", d["id"]))


def _mistag(view, sources, attack):
    reads = sorted(e["name"] for e in sources.entries.values() if view.reads(e, [])[0])
    if not reads:
        return f"its events ({view.product or 'no integration'}) are not a log source ATT&CK names for anything"
    return "ATT&CK's analytics for the technique do not use the events this rule reads (" + ", ".join(reads[:3]) + ")"


def _count(rows):
    total = len(rows)
    gap = sum(a["status"] == "telemetry_gap" for a in rows)
    raw = sum(a["tier"] >= 3 for a in rows)
    sat = sum(a["status"] == "satisfied" for a in rows)
    pct = lambda n, d: round(100 * n / d, 1) if d else None
    return {"analytics_total": total, "satisfied": sat, "satisfied_without_telemetry": raw - sat, "telemetry_gap": gap,
            "coverage_feasible": pct(sat, total - gap), "coverage_raw": pct(raw, total)}


def _analytic(a, in_scope, best, states, srcs, claimed, telemetry, evidence):
    rules = sorted(best.values(), key=lambda r: (-r["tier"], not r["live"], r["id"]))
    proven = [r for r in rules if r["tier"] >= 3]
    live = [r for r in proven if r["live"]]
    rules = live + [r for r in rules if r not in live]
    tier = rules[0]["tier"] if rules else 0
    collected = ("yes" if "yes" in states else "unseen" if "unseen" in states else
                 "unknown" if not telemetry or not srcs or not all(s["mapped"] for s in srcs) else "no")
    # A rule that claims the technique and reads the right events, with nothing in its values to confirm it.
    unproven = [r["id"] for r in rules if r["id"] in claimed and (r["tier"] == 2 or r["prose"])]
    review = in_scope and tier < 3 and collected != "no" and bool(unproven)
    status = ("out_of_scope" if not in_scope else "telemetry_gap" if collected == "no" else
              "satisfied" if live else "unknown" if telemetry and collected == "unknown" else "rule_gap")
    names = ", ".join(dict.fromkeys(s["name"] + (" " + "/".join(s["event_codes"]) if s["event_codes"] else
                                                 " records" if s["name"].startswith("auditd:") else "") for s in srcs))
    if not a["log_sources"]:
        why = "ATT&CK names no log source for this analytic, so no rule can be matched to it."
    elif status == "unknown":
        missing = ", ".join(dict.fromkeys(s["name"] for s in srcs if not s["mapped"]))
        why = f"Not known whether its events are collected: {missing} is not in config/attack_logsource_map.yml."
    elif status == "telemetry_gap":
        why = f"None of its events were seen in the telemetry sample: {names}."
        if tier >= 3:
            why += f" Rule {rules[0]['id']} is ready for when they are collected."
    elif proven and not live:
        r = proven[0]
        why = (f"Rule {r['id']} looks for this, but its events ({r['source']} {'/'.join(r['codes'])}".rstrip() + ") were not seen in "
               "the telemetry sample. Collect them, or write a rule on the events that are: " + ", ".join(
                   dict.fromkeys(f"{s['name']} {'/'.join(s['event_codes'])}".strip() for s in srcs if s["collected"] in ("yes", "unseen"))) + ".")
    elif tier >= 3:
        r = rules[0]
        how = {"value": "looks for " + ", ".join(r["terms"][:4]), "event": "matches event " + ", ".join(r["terms"][:4])
               + ", which is this behaviour", "rare_event": "claims it, and matches event " + ", ".join(r["terms"][:4])
               + ", which few techniques use", "confirmed": "was linked by hand in the scope file"}[r["basis"]]
        why = f"Rule {r['id']} reads {r['source']} and {how}."
        why += (f" It fired on {evidence[r['id']]} real events." if tier == 4 else " It has not been shown to fire on real telemetry.")
    elif review:
        many = len(unproven) > 1
        why = (f"{'Rules' if many else 'Rule'} {', '.join(unproven[:4])}{' and others' if len(unproven) > 4 else ''} "
               f"{'are' if many else 'is'} tagged with this technique and read{'' if many else 's'} a source ATT&CK names for it, "
               f"but nothing {'they look' if many else 'it looks'} for appears in ATT&CK's description. Check by hand, and add "
               "the link under `confirmed` in the scope file if it fits.")
    elif tier == 2:
        read = sorted({r["source"] + (" " + "/".join(r["codes"]) if r["codes"] else "") for r in rules if r["tier"] == 2})
        why = f"Rules read {', '.join(read[:4])}, but none looks for this behaviour."
    elif tier == 1 and any(r["prose"] for r in rules):
        why = (f"Rules read {', '.join(sorted({r['source'] for r in rules}))}, but none looks for this behaviour. ATT&CK "
               "describes the event in words here, not by code.")
    elif tier == 1:
        near = sorted({"auditd" if r["source"].startswith("auditd:") else r["source"] for r in rules})
        why = f"Rules read {', '.join(near)}, but none tests for the events this needs: {names}."
    else:
        why = f"No converted rule reads any of its log sources: {names}."
        if claimed:
            why += f" Rule {', '.join(claimed[:3])} claims the technique but reads something else."
    if status in ("rule_gap", "satisfied") and collected == "unseen":
        why += " The source is collected, but these events are not in the sample; check that they are logged."
    keep = [r for r in rules if r["tier"] >= 3 or r["id"] in unproven]
    return {"id": a["id"], "platforms": a["platforms"], "in_scope": in_scope, "status": status, "tier": tier,
            "tier_name": TIERS[tier], "review": review, "telemetry": collected, "text": a["text"], "log_sources": srcs,
            "event_codes": sorted({c for s in srcs for c in s["event_codes"]}, key=lambda c: (len(c), c)),
            "rules": keep, "rules_at_channel": sum(r["tier"] >= 2 for r in rules), "rules_at_source": len(rules),
            "evidence": {r["id"]: evidence[r["id"]] for r in keep if r["id"] in evidence}, "why": why}
