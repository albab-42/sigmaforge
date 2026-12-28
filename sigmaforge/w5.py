"""SigmaForge 4: compile Wazuh 4 XML, ElastAlert and Sigma into Wazuh 5 rules.

One direction only. Wazuh 5 detection rules are Sigma rules with Wazuh
extensions, evaluated by the indexer's Security Analytics fork -- not by the
engine, which only decodes and normalises. Everything below was read out of
source rather than documentation, and where the two disagree the source wins:

  wazuh/wazuh-indexer-plugins
    docs/ref/modules/ruleset-management/rules.md     rule format
    docs/ref/modules/content-manager/api.md          what create-rule rejects
    wcs/stateless/events/main/docs/fields.csv        the field schema
  wazuh/wazuh-indexer-security-analytics
    rules/backend/OSQueryBackend.java                Sigma -> query_string
    rules/modifiers/SigmaModifierFacade.java         the 15 real modifiers
    resources/mappings/detector-settings.json        rule_analyzer
    test/.../QueryBackendTests.java                  input -> query pairs

The facts that decide whether a converted rule means what its source meant:

  1. Matching is case-sensitive and whole-value. rule_analyzer is a keyword
     tokenizer with no lowercase filter. Sigma is case-insensitive.
  2. `re|i` is documented but not registered as a modifier, so a rule that
     uses it does not parse. Case-insensitivity has to be encoded into the
     regex as [aA] character classes.
  3. The regex escaper escapes only `"` and `\\`. A `/` inside `re` closes the
     query_string regex term early. Values with a slash cannot be a regex.
  4. `not X` compiles to `NOT X AND _exists_: field`, so a negation is false
     when the field is absent. Standard Sigma says true. Restoring that means
     adding `field|exists: false` alternatives.
  5. A plain keyword compiles to a phrase over every field, which under a
     keyword tokenizer means "some field equals this exactly". Sigma means
     "the event contains this". Keywords become unbound contains-regexes.
  6. Every detection field must exist in WCS or the rule is rejected, and
     regex/wildcards on long/ip/date fields are query errors.

A rule is never emitted in a form known to be wrong. Anything that cannot be
expressed faithfully is blocked with a reason, not approximated silently;
the few deliberate approximations are always reported.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from .condition import Not, Or
from .models import FieldMatch, Rule

LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("stable", "experimental", "test", "deprecated", "unsupported")
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "base64", "base64offset", "wide",
                       "windash", "re", "cidr", "all", "lt", "lte", "gt", "gte", "exists"}
ENCODING = {"base64", "base64offset", "wide"}
STRING_TYPES = {"keyword", "match_only_text", "text", "constant_keyword", "wildcard"}
NUMERIC_TYPES = {"long", "integer", "short", "byte", "float", "double", "half_float",
                 "scaled_float", "unsigned_long"}
# Characters Lucene's RegExp treats specially (with every optional operator on,
# which is what query_string uses). ^ and $ are literal to Lucene but the
# backend strips a leading ^ / trailing $ as anchors, so they are escaped too.
LUCENE_SPECIAL = set('.?+*|{}[]()"\\#@&<>~^$')
DASHES = "-/\u2013\u2014\u2015"
# Exactly the five flag dashes (Round 3 §1.4). '/' travels only as SLASH_SAFE, its own branch.
FLAG_DASH_CLASS = "([-\u2013\u2014\u2015]|\\/)"
PRODUCT_FORBIDDEN = re.compile(r'[\\/:*?"<>| ]')
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://sigmaforge.local/wazuh5")

# Sigma category -> Sysmon / PowerShell event id. SigmaHQ leaves these implicit
# and relies on the backend's pipeline to add them. Wazuh 5 evaluates a rule
# against every event of its integration, so without them a process_creation
# rule on process.executable also matches network (3), image load (7) and
# process access (10) events from the same binary.
IMPLIED_EVENT = {
    "process_creation": ["1"], "network_connection": ["3"], "process_terminated": ["5"],
    "driver_load": ["6"], "image_load": ["7"], "create_remote_thread": ["8"],
    "raw_access_thread": ["9"], "process_access": ["10"], "file_event": ["11"],
    "file_change": ["2"], "registry_add": ["12"], "registry_delete": ["12"],
    "registry_set": ["13"], "registry_rename": ["14"], "registry_event": ["12", "13", "14"],
    "create_stream_hash": ["15"], "pipe_created": ["17", "18"], "wmi_event": ["19", "20", "21"],
    "dns_query": ["22"], "file_delete": ["23", "26"], "clipboard_capture": ["24"],
    "process_tampering": ["25"], "file_block_executable": ["27"],
    "ps_script": ["4104"], "ps_module": ["4103"], "ps_classic_start": ["400"],
    "ps_classic_provider_start": ["600"], "ps_classic_script": ["800"],
}

# Sigma product -> Wazuh 5 integration name (logsource.product is a routing
# key and must equal the integration's metadata.title). These are defaults:
# integration names are deployment-specific, so every rule is flagged
# ROUTE-CONFIRM until config/w5_routing.yml has been checked against 5.x.
# Verified on Wazuh 5.0.0 final (content public-ruleset-5, offset 1702, 2026-12-16): every value
# is a stock integration title, and every Wazuh-4 decoder route was observed on the engine
# (the replayed event came out with wazuh.integration.name equal to the value).
DEFAULT_ROUTES = {
    "product:windows": "windows", "product:linux": "linux", "product:macos": "macos",
    "product:aws": "aws", "product:azure": "azure", "product:gcp": "gcp",
    "product:m365": "o365", "product:okta": "okta", "product:github": "github",
    "product:suricata": "suricata",
    "decoder:windows_eventchannel": "windows",
    "decoder:sshd": "system-auth", "decoder:pam": "system-auth", "decoder:sudo": "system-auth",
    "decoder:su": "system-auth", "decoder:auditd": "auditd",
    "decoder:web-accesslog": "apache-http", "decoder:apache-errorlog": "apache-http",
    "category:web-log": "apache-http",
    "decoder:cisco-ftd": "cisco-ftd",       # read from the shipped decoders, not replayed yet
    "decoder:dpkg-decoder": "linux",        # decoder/linux-dpkg/0, new in content 1702 (F-089)
    # No route for decoder:syslog or decoder:json: content 1702 removed `wazuh-generic-1`, and a
    # line only the syslog header parser reads is unclassified, which no detector reads (F-089).
    "group:sysmon": "windows", "group:windows": "windows", "group:win_evt_channel": "windows",
    "group:sshd": "system-auth", "group:pam": "system-auth", "group:sudo": "system-auth",
    "group:audit": "auditd", "group:web": "apache-http", "group:accesslog": "apache-http",
    "group:suricata": "suricata", "group:syscheck": "wazuh-fim", "group:rootcheck": "wazuh-rootcheck",
    "group:sca": "wazuh-sca", "group:vulnerability-detector": "wazuh-vd",
    # No default "fallback": an unrouted source is a blocker (ROUTE-UNRESOLVED, Round 2
    # §1.2). An operator may set `fallback:` in config/w5_routing.yml as a decision.
}
# Products with no Wazuh 5.0.0 integration. A rule for one would be stored under
# a title no detector reads, so it is blocked instead.
NO_INTEGRATION = {"paloalto", "product:paloalto", "decoder:paloalto", "group:paloalto",
                  # Replayed on the 5.0.0 engine (F-067): these lines end in `wazuh-core`,
                  # category unclassified, which no detector reads (F-028).
                  "decoder:nginx-errorlog", "decoder:dropbear", "decoder:unix_chkpwd",
                  # Archive replay, 300 of 300 each (F-069). Generic JSON too: without an
                  # integration of its own a JSON line is not classified.
                  "decoder:postfix", "decoder:postfix-warning",
                  "decoder:freeipa", "decoder:wazuh", "decoder:json"}


# Shipped with 5.0.0 but switched off (107 of 135, content 1702). Their events are decoded as `wazuh-core`,
# which no detector reads, until the integration is enabled in the standard policy (F-070:
# 69 of 69 docker messages).
DISABLED_BY_DEFAULT = set("""
    anthropic apache-tomcat aws aws-amazon-security-lake aws-bedrock aws-fargate aws-firehose azure
    azure-app-service azure-blob-storage azure-frontdoor azure-functions azure-metrics
    azure-network-watcher-nsg azure-network-watcher-vnet azure-openai barracuda bitwarden box-events
    carbon-black-cloud carbonblack-edr checkpoint cisco-aironet cisco-asa cisco-ftd cisco-ios
    cisco-ise cisco-meraki cisco-nexus cisco-secure-email-gateway cisco-umbrella citrix clamav
    cloudflare containerd coredns crowdstrike cursor cybereason docker eset-protect f5-bigip fireeye
    fortinet gcp github gitlab google-scc google-workspace haproxy iis infoblox-bloxone-ddi iptables
    jamf-protect jumpcloud juniper-junos juniper-srx kafka keycloak kubernetes lastpass
    m365-defender menlo microsoft-defender-cloud microsoft-defender-endpoint microsoft-dhcp
    microsoft-dnsserver microsoft-exchange-online-message-trace microsoft-exchange-server
    microsoft-sqlserver mimecast modsecurity mongodb mysql netflow netscout nginx
    nginx-ingress-controller o365 okta opencanary oracle oracle-weblogic osquery panw-cortex-xdr
    pfsense ping-one postgresql prisma-cloud proofpoint-tap rapid7-insightvm redis salesforce
    sentinel-one slack snort sonicwall-firewall sophos springboot squid suricata tenable-io
    tenable-sc websphere wiz zeek zoom
""".split())


class Block(Exception):
    """This rule cannot be expressed faithfully; say why and do not emit it."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Note:
    code: str
    severity: str      # blocker | attention | info
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


@dataclass
class Compiled:
    label: str
    source_format: str
    doc: Optional[Dict[str, Any]] = None
    notes: List[Note] = field(default_factory=list)
    problems: List[str] = field(default_factory=list)   # preflight rejections
    skipped: str = ""                                   # reason, if deliberately not emitted

    @property
    def accepted(self) -> bool:
        return self.doc is not None and not self.problems and not self.skipped

    def note(self, code: str, severity: str, message: str) -> None:
        if not any(n.code == code and n.message == message for n in self.notes):
            self.notes.append(Note(code, severity, message))


# ---------------------------------------------------------------- the target


class W5Target:
    def __init__(self, base_dir: str = "."):
        cfg = lambda name: os.path.join(base_dir, "config", name)
        with open(cfg("wcs_fields.json"), encoding="utf-8") as handle:
            self.wcs: Dict[str, List[Any]] = json.load(handle)["fields"]
        with open(cfg("w5_fieldmap.yml"), encoding="utf-8") as handle:
            fm = yaml.safe_load(handle) or {}
        derived_path = cfg("w5_fieldmap_derived.yml")
        derived = {}
        if os.path.exists(derived_path):
            with open(derived_path, encoding="utf-8") as handle:
                derived = (yaml.safe_load(handle) or {}).get("derived") or {}
        # Generated by tools/w5derive.py from the 5.0.0 decoders: source-read, not replayed.
        self.derived: Dict[str, str] = {k: v for k, v in derived.items() if v in self.wcs}
        translations = {}
        if os.path.exists(derived_path):
            with open(derived_path, encoding="utf-8") as handle:
                translations = (yaml.safe_load(handle) or {}).get("value_translations") or {}
        self.value_translations: Dict[str, Dict[str, Any]] = {
            k: v for k, v in translations.items() if v.get("field") in self.wcs}
        self.value_translations.update(fm.get("value_translations") or {})
        self.wazuh4_rewrites: Dict[str, Dict[str, Any]] = fm.get("wazuh4_rewrites") or {}
        with open(cfg("mitre_attack.json"), encoding="utf-8") as handle:
            self.mitre = json.load(handle)
        self.routes = dict(DEFAULT_ROUTES)
        self.no_integration = set(NO_INTEGRATION)
        if os.path.exists(cfg("w5_routing.yml")):
            with open(cfg("w5_routing.yml"), encoding="utf-8") as handle:
                routing = yaml.safe_load(handle) or {}
            self.routes.update(routing.get("routes") or {})
            self.no_integration -= set(routing.get("routes") or {})     # the operator's own integration
            self.no_integration |= {str(x) for x in (routing.get("no_integration") or [])}

        self.map_errors: List[str] = []
        self.common = self._checked(fm.get("common") or {}, "common")
        self.by_logsource = {k: self._checked(v or {}, k)
                             for k, v in (fm.get("by_logsource") or {}).items()}
        self.wazuh4 = self._checked(fm.get("wazuh4") or {}, "wazuh4")
        # Wazuh 4 rules and decoders disagree on casing (rules write RuleName,
        # the eventchannel decoder emits ruleName), so the lookup ignores case.
        self.wazuh4_ci: Dict[str, Tuple[str, str]] = {}
        for key, target in self.wazuh4.items():
            self.wazuh4_ci.setdefault(key.lower(), (key, target))
        self.channel_to_dataset: Dict[str, str] = fm.get("channel_to_dataset") or {}
        self.not_emitted: Dict[str, str] = fm.get("not_emitted") or {}
        self.decoder_anchors: Dict[str, Dict[str, str]] = fm.get("decoder_anchors") or {}
        self.verified: Dict[str, bool] = fm.get("verified") or {}
        self.partial_fields: Dict[str, str] = fm.get("partial_fields") or {}
        self.never_sent = {str(x).lower() for x in (fm.get("never_sent") or [])}
        # Target capability profile (tools/w5probe.py writes it from probes against the
        # real deployment). A quirk-dependent shortcut is taken only when the profile
        # says the quirk is present; with no profile the conservative branch is used.
        profile_path = os.environ.get("SF_W5_PROFILE") or cfg("w5_target_profile.yml")
        self.profile: Dict[str, Any] = {}
        if os.path.exists(profile_path):
            with open(profile_path, encoding="utf-8") as handle:
                self.profile = yaml.safe_load(handle) or {}
        # Hand-made per-rule decisions (config/w5_rule_overrides.yml), each with its reason.
        # The .local file holds the site's own rules and wins.
        self.overrides: Dict[str, Dict[str, Any]] = {}
        for ov_path in (cfg("w5_rule_overrides.yml"), cfg("w5_rule_overrides.local.yml")):
            if os.path.exists(ov_path):
                with open(ov_path, encoding="utf-8") as handle:
                    self.overrides.update({str(k): v for k, v in
                                           ((yaml.safe_load(handle) or {}).get("rules") or {}).items()})
        self.integration_from_wazuh4: Dict[str, str] = fm.get("integration_from_wazuh4") or {}
        self.wazuh4_by_event: Dict[str, List[Tuple[Optional[set], str, str]]] = {}
        for name, rows in (fm.get("wazuh4_by_event") or {}).items():
            table = []
            for row in rows:
                codes = None if "*" in row["events"] else set()
                for item in (row["events"] if codes is not None else []):
                    lo, _, hi = str(item).partition("-")
                    codes |= set(range(int(lo), int(hi or lo) + 1))
                self._checked({name: row["field"]}, f"wazuh4_by_event.{name}")
                table.append((codes, row["field"], row.get("label") or ""))
            self.wazuh4_by_event[name.lower()] = table
        self.wazuh4_by_decoder = {dec: self._checked(tbl or {}, f"wazuh4_by_decoder.{dec}")
                                  for dec, tbl in (fm.get("wazuh4_by_decoder") or {}).items()}
        self.unsupported: Dict[str, str] = fm.get("unsupported") or {}
        self.inferred: Dict[str, Dict[str, str]] = fm.get("inferred") or {}
        self.value_maps: Dict[str, Dict[str, str]] = fm.get("value_maps") or {}
        self.hashes: Dict[str, Dict[str, str]] = fm.get("hashes") or {}
        self.channel_to_provider: Dict[str, str] = fm.get("channel_to_provider") or {}

    def quirk(self, name: str) -> Optional[bool]:
        """True/False if the target profile measured this quirk, None if unknown."""
        q = (self.profile.get("quirks") or {}).get(name)
        return None if q is None else bool(q.get("present") if isinstance(q, dict) else q)

    def _checked(self, table: Dict[str, str], where: str) -> Dict[str, str]:
        """Drop any target that is not a real WCS field, and remember it.

        A mapping to a field WCS does not have produces a rule the Content
        Manager rejects, so it must never ship -- even by typo.
        """
        out = {}
        for source, target in table.items():
            target = str(target)
            if target.startswith("~") or target == "__hashes__" or target in self.wcs:
                out[source] = target
            else:
                self.map_errors.append(f"{where}: {source} -> {target} is not a WCS field")
        return out

    def wcs_type(self, name: str) -> Tuple[str, bool]:
        entry = self.wcs.get(name)
        return (entry[0], bool(entry[1])) if entry else ("", False)

    # -- field resolution --------------------------------------------------
    def resolve(self, name: str, logsource: Dict[str, str], wazuh4: bool) -> Tuple[str, str]:
        """(wcs_field, how). how: mapped | native | inferred | hashes. Raises Block."""
        original = name
        if wazuh4:
            if name.startswith("data."):
                name = name[5:]
            scoped = self.wazuh4_by_decoder.get(str(logsource.get("decoder") or "")) or \
                self.wazuh4_by_decoder.get(f"category:{logsource.get('category')}", {})
            if name in scoped:
                return self._resolved(scoped[name], original)
            target = self.wazuh4.get(name)
            case_fixed = False
            if target is None and name.lower() in self.wazuh4_ci:
                target, case_fixed = self.wazuh4_ci[name.lower()][1], True
            if target is None and name.startswith("agent."):
                candidate = "wazuh." + name
                if candidate in self.wcs:
                    return candidate, "mapped"
            if target is not None:
                wcs, how = self._resolved(target, original)
                return wcs, ("mapped-ci" if case_fixed and how == "mapped" else how)
            if name in self.derived:
                return self.derived[name], "derived"
        if name in self.wcs:
            return name, "native"
        for key in self._logsource_keys(logsource):
            target = (self.by_logsource.get(key) or {}).get(name)
            if target:
                return self._resolved(target, original)
        target = self.common.get(name)
        if target:
            return self._resolved(target, original)
        if name in self.unsupported:
            raise Block("FIELD-UNSUPPORTED", f"'{original}': {self.unsupported[name]}")
        if name in self.inferred:
            return self.inferred[name]["wcs"], "inferred"
        raise Block("FIELD-UNKNOWN", f"'{original}' has no WCS mapping; the Content Manager "
                                     "rejects rules that name a field WCS does not define")

    def _resolved(self, target: str, original: str) -> Tuple[str, str]:
        if target == "__hashes__":
            return target, "hashes"
        if target.startswith("~unsupported:"):
            key = target.split(":", 1)[1]
            raise Block("FIELD-UNSUPPORTED", f"'{original}': {self.unsupported.get(key, 'no WCS field')}")
        if target.startswith("~inferred:"):
            key = target.split(":", 1)[1]
            return self.inferred[key]["wcs"], "inferred"
        return target, "mapped"

    @staticmethod
    def _logsource_keys(ls: Dict[str, str]) -> List[str]:
        keys = []
        if ls.get("category"):
            keys.append(str(ls["category"]))
        if ls.get("service"):
            keys.append(f"service:{ls['service']}")
        if ls.get("product"):
            keys.append(f"product:{ls['product']}")
        return keys

    def origin(self, logsource: Dict[str, str], groups: Sequence[str] = ()) -> str:
        """The shipped integration whose decoders write these events.

        `route` is where the rule is stored, and an operator may rename that. What an event
        contains does not change with it, so every check on content asks this one.
        """
        if logsource.get("integration5"):
            return logsource["integration5"]
        keys = [f"product:{logsource.get('product')}", f"decoder:{logsource.get('decoder')}",
                f"category:{logsource.get('category')}"]
        if logsource.get("decoder") not in (None, "", "json", "syslog"):
            keys[0], keys[1] = keys[1], keys[0]
        keys += [f"group:{group}" for group in groups]
        for key in keys:
            if key in NO_INTEGRATION or key.split(":", 1)[1] in NO_INTEGRATION:
                break                                # read by the operator's own decoders, if by any
            if key in DEFAULT_ROUTES:
                self.route(logsource, groups)        # still refused when the operator says so
                return DEFAULT_ROUTES[key]
        return self.route(logsource, groups)

    def route(self, logsource: Dict[str, str], groups: Sequence[str] = ()) -> str:
        if logsource.get("integration5"):
            return logsource["integration5"]
        keys = [f"product:{logsource.get('product')}", f"decoder:{logsource.get('decoder')}",
                f"category:{logsource.get('category')}"]
        if logsource.get("decoder") not in (None, "", "json", "syslog"):
            # A specific <decoded_as> is the rule's own statement of its source; the product
            # is inferred from it (auditd -> linux) and names the wrong integration (F-067).
            keys[0], keys[1] = keys[1], keys[0]
        for key in keys:
            if key in self.no_integration or key.split(":", 1)[1] in self.no_integration:
                raise Block("ROUTE-NO-INTEGRATION", f"'{key}' has no Wazuh 5 integration to own the rule; "
                                                    "stored under any other title it would never be evaluated")
            if key in self.routes:
                return self.routes[key]
        for group in groups:
            if f"group:{group}" in self.routes:
                return self.routes[f"group:{group}"]
        if self.routes.get("fallback"):
            self.last_route_fallback = True
            return self.routes["fallback"]
        known = [f"{k}={v}" for k, v in logsource.items() if v]
        if groups:
            known.append("groups " + ", ".join(list(groups)[:4]))
        raise Block("ROUTE-UNRESOLVED", f"no route for this source ({'; '.join(known) or 'the rule names none'}): add it "
                                        "to config/w5_routing.yml (tools/w5discover.py writes a skeleton). "
                                        "A guessed integration loads and never fires (F-028)")


# ------------------------------------------------------------ value building


def _event_ids(conds: Sequence[Any]) -> Optional[set]:
    """The Windows event IDs a condition list admits, or None when it does not pin them.

    Rules still list the pre-Vista numbers (636 beside 4732). No eventchannel event carries
    those; each is the same event as number + 4096, so it stands for that.
    """
    scope: Optional[set] = None
    for m in conds:
        if m.negate or m.field.lower().replace("data.", "", 1) != "win.system.eventid":
            continue
        codes: Optional[set] = set()
        for v in m.values:
            whole = re.fullmatch(r"\^\((?:\?:)?([\d|]+)\)\$", str(v).strip())
            parts = [f"^{n}$" for n in whole.group(1).split("|")] if whole else str(v).split("|")
            for part in parts:
                got = re.fullmatch(r"\^?\(?(\d+)\)?\$?", part.strip())
                exact = got and (m.operator == "equals" or (part.strip().startswith("^") and part.strip().endswith("$")))
                if not exact:
                    codes = None
                    break
                n = int(got.group(1))
                codes.add(n + 4096 if 512 <= n <= 1000 else n)
            if codes is None:
                break
        if codes is not None:
            scope = _narrow(scope, codes)
    return scope


# The Security log accepts events only from the audit subsystem; Eventlog itself adds 1100-1108.
# Archive: 6,736 of 6,740 Security events, the other 4 being 1107 (F-069). System and
# Application IDs are shared between providers (7036, 1000, 1022), so nothing is implied there.
SECURITY_PROVIDER, SECURITY_FIRST_ID = "Microsoft-Windows-Security-Auditing", 4608


def _matches_all(values: Sequence[Any], op: str, flavor: Optional[str], text: str) -> bool:
    """Does one of the values match `text`? Only plain, optionally anchored, literals are read."""
    for v in values:
        for part in str(v).split("|"):
            got = re.fullmatch(r"(\^?)([\w .-]+)(\$?)", part.replace("\\-", "-").replace("\\.", "."))
            if not got:
                continue
            a, lit, z = got.groups()
            a, z = a or (op in ("equals", "startswith") and "^"), z or (op in ("equals", "endswith") and "$")
            low, t = lit.lower(), text.lower()
            if (t == low if a and z else t.startswith(low) if a else t.endswith(low) if z else low in t):
                return True
    return False


# Sysmon's EventType, as the 5.0.0 windows-sysmon decoder stores it. Events 12-14 copy it into
# event.action and then overwrite three values: 12 CreateKey -> registry-key-created, 12 DeleteKey ->
# registry-key-deleted, and every 13 -> registry-value-modified. Events 17/18 copy it into event.reason.
# WMI events 19-21 do not carry it. Read from the decoder in the 5.0.0 content index, and confirmed by
# engine replay of a Sysmon 13 event (event.action registry-value-modified, EventType nowhere else).
SYSMON_EVENT_TYPES: Dict[str, Tuple[Optional[str], Optional[str]]] = {
    "CreateKey": ("event.action", "registry-key-created"),
    "DeleteKey": ("event.action", "registry-key-deleted"),
    "SetValue": ("event.action", "registry-value-modified"),
    "DeleteValue": ("event.action", "DeleteValue"),
    "RenameKey": ("event.action", "RenameKey"),
    "CreatePipe": ("event.reason", "CreatePipe"),
    "ConnectPipe": ("event.reason", "ConnectPipe"),
    "WmiFilterEvent": (None, None),
    "WmiConsumerEvent": (None, None),
    "WmiBindingEvent": (None, None),
}


def _admits(values: Sequence[Any], op: str, ci: bool, text: str, osregex: bool = False) -> Optional[bool]:
    """Does one of the values match `text`? None when that cannot be read with certainty."""
    for v in values:
        v = str(v)
        if op == "re":
            if osregex:
                if not re.fullmatch(r"\^?[\w .-]+\$?", v):     # only plain literals read the same in OS_Regex
                    return None
                got = _matches_all([v], "re", "osregex", text)
            else:
                try:
                    got = re.search(v, text, re.I if ci else 0) is not None
                except re.error:
                    return None
        elif op in ("equals", "contains", "startswith", "endswith"):
            a, b = (v.lower(), text.lower()) if ci else (v, text)
            got = {"equals": b == a, "contains": a in b, "startswith": b.startswith(a), "endswith": b.endswith(a)}[op]
        else:
            return None
        if got:
            return True
    return False


def _sysmon_event_type(name: str, values: Sequence[Any], op: str, ci: bool,
                       osregex: bool = False) -> Tuple[str, List[str]]:
    """Rewrite a test on Sysmon's EventType as the field and values 5.0.0 stores (SYSMON_EVENT_TYPES).

    The vocabulary is closed, so any operator is read exactly: the source test is run against every
    value Sysmon writes, and the ones it admits become an exact test on what the decoder stores.
    """
    hits = []
    for raw in SYSMON_EVENT_TYPES:
        got = _admits(values, op, ci, raw, osregex)
        if got is None:
            raise Block("VALUE-TRANSLATION", f"'{name}': cannot tell which Sysmon EventType values "
                                             f"{list(values)[:3]} admit, and 5.0.0 rewrites them")
        if got:
            hits.append(raw)
    if not hits:
        raise Block("VALUE-NOT-EMITTED", f"'{name}' admits none of the EventType values Sysmon writes "
                                           f"({', '.join(SYSMON_EVENT_TYPES)})")
    fields = {SYSMON_EVENT_TYPES[h][0] for h in hits}
    if None in fields:
        raise Block("FIELD-NOT-EMITTED", f"'{name}': the 5.0.0 decoder does not carry the EventType of "
                                         f"WMI events ({', '.join(h for h in hits if not SYSMON_EVENT_TYPES[h][0])})")
    if len(fields) > 1:
        raise Block("VALUE-TRANSLATION", f"'{name}' admits registry and pipe EventType values, which 5.0.0 "
                                         "stores in two different fields")
    return fields.pop(), [SYSMON_EVENT_TYPES[h][1] for h in hits]


def _security_audit_only(rule: Rule) -> bool:
    """The rule admits only Security-channel events with an ID of 4608 or more."""
    def pinned(conds: Sequence[Any]) -> Tuple[bool, bool]:
        chan = ids = False
        for m in conds:
            f = m.field.lower()
            if m.negate:
                continue
            if f == "win.system.channel" and all(str(v).strip("^$") == "Security" and str(v).startswith("^")
                                                  and str(v).endswith("$") for v in m.values):
                chan = True
            elif f == "win.system.eventid":
                parts = [p.strip() for v in m.values for p in str(v).split("|")]
                nums = [re.fullmatch(r"\^?(\d{4,5})\$?", p) for p in parts]
                # An unanchored 4688 matches only numbers that contain it, all of them larger.
                if parts and all(n and int(n.group(1)) >= SECURITY_FIRST_ID for n in nums):
                    ids = True
        return chan, ids
    own = pinned(rule.conditions)
    alts = [pinned(a) for a in (rule.raw or {}).get("parent_alternatives") or []]
    return all((own[i] or (alts and all(a[i] for a in alts))) for i in (0, 1))


def _narrow(a: Optional[set], b: Optional[set]) -> Optional[set]:
    return b if a is None else a if b is None else a & b


def _rule_event_ids(rule: Rule) -> Optional[set]:
    """Event IDs the whole rule admits: its own conditions and any of its parents."""
    own = _event_ids(rule.conditions)
    alts = (rule.raw or {}).get("parent_alternatives") or []
    if not alts:
        return own
    sets = [_event_ids(a) for a in alts]
    return own if any(s is None for s in sets) else _narrow(own, set().union(*sets))


def _route_groups(rule: Rule) -> List[str]:
    """Groups to route a Wazuh 4 rule by, strongest evidence first.

    A file-level <group name="..."> wrapper tags every rule in its file; a
    local_rules file often wraps everything in one catch-all list
    (`windows,syscheck,sshd,paloalto,...`). A child routes by its own <group>
    tags, then its ancestors' groups (wrappers included); its own file's
    wrapper counts only for a rule with no parent (F-028: a local rule for "Agent disconnected" routed to windows, and
    FIM children 100010/100200/100201 too).
    """
    raw = rule.raw or {}
    wrapper = list(raw.get("wrapper_groups") or [])
    own = [g for g in rule.groups if g not in wrapper]
    if "ancestor_groups" in raw:
        # A child sees only events its parents matched: route like them.
        return own + [g for g in raw["ancestor_groups"] if g not in own]
    return own + wrapper


def _sigma_segments(value: str) -> List[Tuple[str, str]]:
    """Split a Sigma string into literals and wildcards.

    Sigma's escaping: a backslash escapes only `*`, `?` and itself. Any other
    backslash is literal, which is why `\\rundll32.exe` means a backslash
    followed by `r`.
    """
    out: List[Tuple[str, str]] = []
    buf = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            buf.append(value[i + 1])
            i += 2
            continue
        if ch in "*?":
            if buf:
                out.append(("lit", "".join(buf)))
                buf = []
            out.append((ch, ch))
        else:
            buf.append(ch)
        i += 1
    if buf:
        out.append(("lit", "".join(buf)))
    return out


def _case_variants(value: str, limit: int = 5) -> Tuple[List[str], bool]:
    """Every upper/lower permutation, when there are few enough letters.

    Used when a value contains '/', which cannot go inside a Wazuh 5 regex.
    Up to `limit` letters the enumeration is complete, so the match is exact;
    beyond that it falls back to original/lower/UPPER and says so.
    """
    idx = [i for i, c in enumerate(value) if c.isascii() and c.isalpha()]
    if len(idx) <= limit:
        out = []
        for mask in range(1 << len(idx)):
            chars = list(value)
            for bit, i in enumerate(idx):
                chars[i] = value[i].upper() if (mask >> bit) & 1 else value[i].lower()
            out.append("".join(chars))
        return list(dict.fromkeys(out)), True
    return list(dict.fromkeys([value, value.lower(), value.upper()])), False


def _has_letters(value: str) -> bool:
    return any(c.isascii() and c.isalpha() for c in value)


def _lit(text: str, fold: bool) -> str:
    out = []
    for ch in text:
        if fold and ch.isascii() and ch.isalpha():
            out.append(f"[{ch.lower()}{ch.upper()}]")
        elif ch in LUCENE_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _string_regex(value: str, op: str, fold: bool, windash: bool, slash: bool = False) -> str:
    """A Sigma string match as a Lucene-safe regex with the right anchors.

    The backend strips a leading ^ / trailing $ and pads the unpinned ends
    with .*, so equals -> ^x$, startswith -> ^x, endswith -> x$, contains -> x.
    """
    parts = []
    for kind, text in _sigma_segments(value):
        if kind == "*":
            parts.append(".*")
        elif kind == "?":
            parts.append(".")
        else:
            chunk = []
            for j, ch in enumerate(text):
                at_flag = windash and ch in DASHES and (
                    (not parts and not chunk and j == 0) or (j > 0 and text[j - 1].isspace()))
                chunk.append(FLAG_DASH_CLASS if at_flag else _lit(ch, fold))
            parts.append("".join(chunk))
    body = "".join(parts)
    if "/" in body.replace("\\/", ""):
        if not slash:
            raise ValueError("slash")
        # escaped here; backend_safe turns `\/` into SLASH_SAFE and notes the approximation
        body = re.sub(r"(?<!\\)/", lambda m: "\\/", body)
    return {"equals": f"^{body}$", "startswith": f"^{body}", "endswith": f"{body}$"}.get(op, body)


_PCRE_CLASSES = {"d": "[0-9]", "D": "[^0-9]", "w": "[a-zA-Z0-9_]", "W": "[^a-zA-Z0-9_]",
                 "s": "[ \t\r\n]", "S": "[^ \t\r\n]"}
_OSREGEX_CLASSES = {"d": "[0-9]", "D": "[^0-9]", "w": "[a-zA-Z0-9_@\\-]", "W": "[^a-zA-Z0-9_@\\-]",
                    "s": "[ ]", "S": "[^ ]", "p": "[()*+,\\-.:;<=>?\\[\\]!\"'#$%&|{}]",
                    ".": ".", "t": "\t"}


def _fold_class_extra(body: str) -> str:
    """What a character-class body needs added to match case-insensitively.

    A range folds as a range (`c-z` adds `C-Z`, F-026; the old code added only
    the swapped endpoints `C` and `Z`). Escapes such as `\\w` are left alone.
    """
    tokens: List[str] = []
    i, n = (1 if body.startswith("^") else 0), len(body)
    while i < n:
        if body[i] == "\\" and i + 1 < n:
            tokens.append(body[i:i + 2]); i += 2; continue
        if i + 2 < n and body[i + 1] == "-" and body[i + 2] != "\\":
            tokens.append(body[i:i + 3]); i += 3; continue
        tokens.append(body[i]); i += 1
    extra: List[str] = []
    for t in tokens:
        if len(t) == 1 and t.isascii() and t.isalpha():
            s = t.swapcase()
            if s not in body and s not in extra:
                extra.append(s)
        elif len(t) == 3 and t[1] == "-":
            lo, hi = t[0], t[2]
            if lo.isascii() and hi.isascii() and lo.isalpha() and hi.isalpha() and \
                    lo.islower() == hi.islower():
                s = lo.swapcase() + "-" + hi.swapcase()
                if s not in body and s not in extra:
                    extra.append(s)
    return "".join(extra)


# Literal '[' and '^' on 5.0.0 (VM batch 107, raw backend): no encoding is exact.
#   [\[]  (one backslash)  matches '[' and '\'   (two backslashes: rejected, 400)
#   []^]                   matches '^' and ']'   ([\^] / [\\^] match '^' and '\')
# ']' is far rarer than '\' in real logs, so '^' takes the ']' form.
# Decoders whose events carry their own source fields (event.dataset, cloud provider),
# so a rule from them is anchored by its field conditions, not by the decoder name.
STRUCTURED_DECODERS = {"json", "windows_eventchannel"}

# Wazuh 4 rule elements the reader does not convert (wazuh_xml unhandled_tags).
# These only throttle repeats; every other one changes what the rule matches.
RATE_ONLY_TAGS = {"ignore", "check_if_ignored"}
W4_TAG_MEANING = {
    "if_fts": "first time seen: stateful",
    "check_diff": "fires only when the command output changed: stateful",
    "compiled_rule": "a C-compiled matcher",
    "time": "only within a time-of-day window",
    "weekday": "only on given weekdays",
    "location": "only for a given log location",
}
LBRACK_SAFE = "[\\[]"
CARET_SAFE = "[]^]"
# A bare '/' ends the query_string regex (conformance C0140) and `[\/]` also matches a
# backslash. This class names every printable character except '/', so '/' never appears in the
# pattern; only control characters slip through (VM batch 4572). The space stands alone because
# the backend rewrites it to `_ws_` before it validates ranges.
SLASH_SAFE = "[^ !-.0-\U0010fffd]"
SLASH_NOTE = "a literal '/' also admits a control character at that position (VM batch 4572)"


# Wazuh 5.0.0 answers 400 above 1,000. It then pads the pattern and applies the limit again without
# a word: one of exactly 1,000 was accepted and never fired (VM batch 4560). Hence _regex_cost.
MAX_REGEX = 1000


def _regex_cost(rx: str) -> int:
    """Length at its longest on the server: backslashes doubled, both ends padded with `.*`."""
    return len(rx) + rx.count("\\") + 4


def _groups(rx: str) -> List[Tuple[int, int, List[int]]]:
    """(start, end, bars) of every outermost alternation: groups, and the pattern itself when a `|`
    stands outside any group (start -1). Quantified groups are left out: they cannot be split."""
    found, bars, top = [], [], []
    depth = start = i = 0
    while i < len(rx):
        ch = rx[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            i += 2 if rx[i + 1:i + 2] == "^" else 1
            first = True
            while i < len(rx) and (rx[i] != "]" or first):
                i += 2 if rx[i] == "\\" else 1
                first = False
        elif ch == "(":
            depth += 1
            if depth == 1:
                start, bars = i, []
        elif ch == ")":
            depth -= 1
            if depth == 0 and rx[i + 1:i + 2] not in ("*", "+", "?", "{"):
                found.append((start, i, bars))
        elif ch == "|":
            (bars if depth else top).append(i) if depth < 2 else None
        i += 1
    return [(-1, len(rx), top)] if top else found


def split_long_regex(rx: str) -> Optional[List[str]]:
    """The same pattern as several, each short enough for the server; None when that is impossible."""
    if _regex_cost(rx) <= MAX_REGEX:
        return [rx]
    groups = _groups(rx)
    if not groups:
        return None
    start, end, bars = max(groups, key=lambda g: g[1] - g[0])
    before, inner, after = rx[:max(start, 0)], rx[start + 1:end], rx[end + 1:]
    if not bars:                            # (x) holds one thing: drop the brackets and look inside
        return split_long_regex(before + inner + after)
    cut = min(bars, key=lambda b: abs(b - (start + end) // 2))
    out: List[str] = []
    for half in (rx[start + 1:cut], rx[cut + 1:end]):
        part = split_long_regex(f"{before}({half}){after}" if start >= 0 else half)
        if part is None:
            return None
        out += part
    return out


def backend_safe(rx: str) -> Tuple[str, List[str]]:
    """Rewrite a Lucene regex so the 5.0.0 backend leaves its meaning alone.

    The Security Analytics backend doubles every backslash in a `|re` value
    before Lucene sees it (L1 probes R1-R7, F-024): `a\\.b` arrives as "a,
    literal backslash, any character, b". Inside a character class doubling is
    harmless (`[\\\\]` still means one backslash). So every escaped literal
    outside a class becomes a one-character class, and class bodies are
    rebuilt without escapes: `]` first, `-` first (`[x-]` does not match a
    dash on 5.0.0, `[-x]` does; probes S3, T1-T3). A literal `[` cannot be
    carried at all (`[[]` is rejected, probe S2): it is widened to `.`.
    Returns (pattern, approximations).
    """
    out: List[str] = []
    approx: List[str] = []
    i, n = 0, len(rx)
    while i < n:
        ch = rx[i]
        if ch == "\\" and i + 1 < n:
            nxt = rx[i + 1]
            if nxt == "[":
                out.append(LBRACK_SAFE)
                approx.append("a literal '[' also admits a backslash at that position (VM batch 107)")
            elif nxt == "\\":
                out.append("[\\\\]")
            elif nxt == "^":
                out.append(CARET_SAFE)
                approx.append("a literal '^' also admits ']' at that position (VM batch 107)")
            elif nxt == "/":
                out.append(SLASH_SAFE)
                approx.append(SLASH_NOTE)
            elif nxt == "]":
                out.append("[]]")
            elif nxt == "-":
                out.append("-")
            elif nxt in "\t\n\r":
                out.append(nxt)
            else:
                out.append(f"[{nxt}]")
            i += 2
            continue
        if ch == "[":
            j = i + 1
            negate = j < n and rx[j] == "^"
            if negate:
                j += 1
            members: List[str] = []       # raw characters and "a-z" ranges
            first = True
            while j < n and (rx[j] != "]" or first):
                first = False
                c = rx[j]
                if c == "\\" and j + 1 < n:
                    c, j = rx[j + 1], j + 2
                else:
                    j += 1
                if j + 1 < n and rx[j] == "-" and rx[j + 1] != "]":
                    hi = rx[j + 1]
                    if hi == "\\" and j + 2 < n:
                        hi, j = rx[j + 2], j + 3
                    else:
                        j += 2
                    members.append(c + "-" + hi)
                else:
                    members.append(c)
            i = j + 1
            singles = [m for m in members if len(m) == 1]
            ranges = [m for m in members if len(m) == 3]
            if not negate and singles == ["/"] and not ranges:
                out.append(SLASH_SAFE)      # idempotent on our own output
                continue
            if "/" in singles:
                singles.remove("/")
                approx.append("'/' was dropped from a character class: the 5.0.0 backend cannot "
                              "carry it there" + (" (widens it)" if negate else ""))
            add_lb = False
            if "[" in singles:
                singles.remove("[")
                if not negate and not singles and not ranges:
                    out.append(LBRACK_SAFE)
                    approx.append("a literal '[' also admits a backslash at that position (VM batch 107)")
                    continue
                if not negate:
                    # '[' cannot sit inside a class with other members, so it becomes
                    # its own branch: (class|[\[]) -- also admits a backslash (VM batch 107).
                    add_lb = True
                    approx.append("a literal '[' in a character class also admits a backslash "
                                  "at that position (VM batch 107)")
                else:
                    approx.append("'[' was dropped from a negated class (widens it)")
            has_rb, has_dash = "]" in singles, "-" in singles
            rest = [m for m in singles if m not in ("]", "-", "\\", "^")]
            body = "".join(rest) + "".join(ranges)
            if "\\" in singles:
                body += "\\\\"
            if "^" in singles:
                body += "^"                  # never first: the negation marker comes first if any
            hat = "^" if negate else ""
            alt = False
            if not negate and body == "^" and not (has_rb or has_dash):
                piece = CARET_SAFE
                approx.append("a literal '^' also admits ']' at that position (VM batch 107)")
            elif has_rb and has_dash:
                if negate:
                    approx.append("']' dropped from a negated class that also holds '-' (widens it)")
                    piece = f"[{hat}-{body}]"
                else:
                    piece, alt = f"[-{body}]|[]]", True
            elif has_rb:
                piece = f"[{hat}]{body}]"
            elif has_dash:
                piece = f"[{hat}-{body}]"
            else:
                piece = f"[{hat}{body}]" if body else ""
            if add_lb:
                piece = f"({piece}|{LBRACK_SAFE})" if piece else LBRACK_SAFE
            elif alt:
                piece = f"({piece})"
            out.append(piece)
            continue
        out.append(ch)
        i += 1
    return "".join(out), approx


def _split_top_alternation(pattern: str) -> List[str]:
    """Top-level alternatives. A value continued over several XML lines leaves alternatives
    that hold the line break (stock 60113, and 60138's `\\n      ^4749$`). 4.x looks for that
    break in the event too, and a single-line event has none: such a branch never matches."""
    parts = _split_top_alternation_raw(pattern)
    return [p for p in parts if "\n" not in p] or parts


def _split_top_alternation_raw(pattern: str) -> List[str]:
    parts, depth, cls, buf, i = [], 0, False, [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            buf.append(pattern[i:i + 2])
            i += 2
            continue
        if cls:
            cls = ch != "]"
        elif ch == "[":
            cls = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return [p for p in parts if p != ""]


def _expand_negative_char_lookahead(pattern: str) -> str:
    """`(a|b(?!t)|c).*REST` -> `((a|c).*|b([^t].*)?)REST`, the same language without a lookahead.

    Only this shape: one literal character, at the end of a group alternative, the group
    followed by `.*`, REST starting with another literal. Two local rules use it
    (`opera(?!t)`). Anything else is left for the lookaround block.
    """
    m = re.search(r"\(\?!([A-Za-z0-9])\)(?=[|)])", pattern)
    if not m or pattern.count("(?!") != 1:
        return pattern
    depth, start = 0, None
    for i in range(m.start() - 1, -1, -1):
        if pattern[i] in "[]" or (i and pattern[i - 1] == "\\" and pattern[i] in "()"):
            return pattern          # classes and escaped parentheses: not worth the risk
        if pattern[i] == ")":
            depth += 1
        elif pattern[i] == "(":
            if depth == 0:
                start = i
                break
            depth -= 1
    if start is None:
        return pattern
    depth, end = 0, None
    for i in range(m.end(), len(pattern)):
        if pattern[i] in "[]":
            return pattern
        if pattern[i] == "(":
            depth += 1
        elif pattern[i] == ")":
            if depth == 0:
                end = i
                break
            depth -= 1
    if end is None or not pattern.startswith(".*", end + 1) or pattern[end + 3:end + 4] in ("?", "+"):
        return pattern
    rest = pattern[end + 3:]
    first = re.match(r"\\([^A-Za-z0-9])", rest) or re.match(r"([A-Za-z0-9])", rest)
    if not first or first.group(1).lower() == m.group(1).lower():
        return pattern
    body_start = start + 3 if pattern.startswith("(?:", start) else start + 1
    body = pattern[body_start:end]
    branches = _split_top_alternation_raw(body)
    cut = "(?!" + m.group(1) + ")"
    special = [b[:-len(cut)] for b in branches if b.endswith(cut)]
    plain = [b for b in branches if not b.endswith(cut)]
    if len(special) != 1 or cut in special[0]:
        return pattern
    alts = (["(" + "|".join(plain) + ").*"] if plain else []) + [f"{special[0]}([^{m.group(1)}].*)?"]
    return pattern[:start] + "(" + "|".join(alts) + ")" + rest


def _expand_word_boundary(branch: str) -> List[str]:
    """`.*\\bWORD` / `\\bWORD...` / `...WORD\\b` as plain alternatives: the text edge, or one
    non-word character. Only where the neighbouring atom is certainly a word character."""
    if "\\b" not in branch:
        return [branch]
    word = r"(?:\(\?:|\()*(?:[A-Za-z0-9_]|\\d|\\w)"
    lead = re.match(r"(?:\.\*)?\\b(?=" + word + ")", branch)
    heads = [("", branch)]
    if lead:
        rest = branch[lead.end():]
        grp = re.match(r"\(\?:|\(", rest)
        if grp:                         # every alternative of the group must start with a word character
            depth, j = 0, 0
            for j, c in enumerate(rest):
                if c == "(" and rest[j - 1:j] != "\\":
                    depth += 1
                elif c == ")" and rest[j - 1:j] != "\\":
                    depth -= 1
                    if depth == 0:
                        break
            inner = _split_top_alternation_raw(rest[grp.end():j])
            if not all(re.match(word, b) for b in inner):
                return [branch]
        heads = [("^", rest), ("[^a-zA-Z0-9_]", rest)]
    out: List[str] = []
    for head, rest in heads:
        if rest.endswith("\\b") and re.search(r"(?:[A-Za-z0-9_]|\\d|\\w|\\d\{[^}]*\})\)*(?:\{[^}]*\})?\)*\\b$", rest):
            core = rest[:-2]
            out += [head + core + "$", head + core + "[^a-zA-Z0-9_]"]
        else:
            out.append(head + rest)
    return out


_CODE_POINT = re.compile(r"\\(?:x\{|N\{U\+)([0-9A-Fa-f]{1,6})\}")
_PCRE_ESCAPES = {"N": "[^\n]", "h": "[ \t]", "e": "\x1b", "f": "\x0c", "a": "\x07"}


def translate_regex(pattern: str, flavor: str, fold: bool) -> Tuple[List[str], List[str]]:
    """PCRE / OS_Regex -> Lucene RegExp, as a list of alternatives.

    Returns (patterns, approximations). Raises Block for constructs Lucene has
    no equivalent for. A top-level alternation is split into separate values,
    because the backend applies an anchor on one branch to the whole pattern
    (documented in OSQueryBackend.toLuceneRegex).
    """
    approximations: List[str] = []
    if flavor != "osregex":
        pattern = re.sub(r"^\(\*UTF8?\)", "", pattern)       # "read as Unicode", which Wazuh 5 always does
    flags = re.match(r"^\(\?([a-zA-Z]+)\)", pattern)
    if flags:
        if "x" in flags.group(1):
            raise Block("REGEX-UNSUPPORTED", f"(?x) ignores spaces in the pattern, not supported: {pattern[:60]}")
        if "i" in flags.group(1):
            fold = True
        pattern = pattern[flags.end():]
    classes = _OSREGEX_CLASSES if flavor == "osregex" else _PCRE_CLASSES
    out: List[str] = []
    branches = _split_top_alternation(pattern)
    if flavor != "osregex":
        pattern = _expand_negative_char_lookahead(pattern)
        branches = [b for br in _split_top_alternation(pattern) for b in _expand_word_boundary(br)]
    for branch in branches:
        res, i, n = [], 0, len(branch)
        quantifiable = False        # OS_Regex: + and * quantify only a backslash escape
        while i < n:
            ch = branch[i]
            if ch == "\\" and i + 1 < n:
                nxt = branch[i + 1]
                if nxt in classes:
                    res.append(classes[nxt] if not (fold and nxt in "wW") else classes[nxt])
                elif nxt in "bB":
                    raise Block("REGEX-UNSUPPORTED", f"word boundary \\{nxt} has no Lucene equivalent: {pattern[:60]}")
                elif nxt.isdigit() and flavor != "osregex":
                    raise Block("REGEX-UNSUPPORTED", f"backreference \\{nxt} has no Lucene equivalent")
                elif flavor != "osregex" and (code := _CODE_POINT.match(branch, i)):
                    res.append(_lit(chr(int(code.group(1), 16)), fold))    # \x{202E}, \N{U+202E}
                    i = code.end()
                    quantifiable = True
                    continue
                elif nxt == "x" and i + 3 < n:
                    res.append(_lit(chr(int(branch[i + 2:i + 4], 16)), fold))
                    i += 4
                    continue
                elif nxt in "tnr":
                    res.append({"t": "\t", "n": "\n", "r": "\r"}[nxt])
                elif nxt in "AzZ":
                    res.append("^" if nxt == "A" else "$")
                elif nxt == "/":
                    res.append("\\/")      # backend_safe carries it as SLASH_SAFE
                elif flavor != "osregex" and nxt in _PCRE_ESCAPES:
                    res.append(_PCRE_ESCAPES[nxt])
                elif flavor != "osregex" and nxt.isascii() and nxt.isalpha():
                    # A letter after a backslash is never that letter in PCRE2: it is a class, a
                    # control code or an error (F-081).
                    raise Block("REGEX-UNSUPPORTED", f"\\{nxt} has no Lucene equivalent: {pattern[:60]}")
                else:
                    res.append(_lit(nxt, fold))
                i += 2
                quantifiable = True
                continue
            if flavor == "osregex" and ch in "+*" and not quantifiable:
                res.append("\\" + ch)      # literal: stock 5304 `^+` is a line starting with '+'
                i += 1
                continue
            quantifiable = False
            if flavor == "osregex" and ch in "[]?":
                # OS_Regex has no character classes and no `?` quantifier: these are
                # literal characters there (Wazuh 4 regex docs; D-conformance-02/03).
                res.append(_lit(ch, fold))
                i += 1
                continue
            if ch == "[":
                j = i + 1
                if j < n and branch[j] == "^":
                    j += 1
                if j < n and branch[j] == "]":
                    j += 1
                while j < n and branch[j] != "]":
                    j += 2 if branch[j] == "\\" else 1
                body = branch[i + 1:j]
                # Escapes the backend cannot carry inside a class (D-conformance-01):
                # control escapes become the character itself; negated shorthands
                # have no class form.
                if re.search(r"(?<!\\)(?:\\\\)*\\[SDW]", body):
                    raise Block("REGEX-UNSUPPORTED", f"negated shorthand inside a character class: {pattern[:60]}")
                body = _CODE_POINT.sub(lambda m: chr(int(m.group(1), 16)), body)
                body = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), body)
                body = body.replace("\\t", "\t").replace("\\n", "\n").replace("\\r", "\r")
                if fold:
                    extra = _fold_class_extra(body)
                    if body.endswith("-") and not body.endswith("\\-"):
                        body = body[:-1] + extra + "-"     # keep a trailing '-' literal (D-conformance-07)
                    else:
                        body = body + extra
                if "/" in body:
                    body = body.replace("\\/", "/").replace("/", "")
                    if body == "":
                        # the class held only '/': a literal '/' (D-conformance-08, VM batch 107)
                        res.append("\\/")
                        i = j + 1
                        continue
                    if body == "^":
                        res.append(".")
                        approximations.append("[^/] cannot be carried by the 5.0.0 backend; widened to '.'")
                        i = j + 1
                        continue
                    approximations.append("'/' removed from a character class")
                for key, rep in (("\\d", "0-9"), ("\\w", "a-zA-Z0-9_"), ("\\s", " \t")):
                    body = body.replace(key, rep)
                res.append("[" + body + "]")
                i = j + 1
                continue
            if ch == "(" and branch[i + 1:i + 2] == "?":
                look = branch[i + 2:i + 4]
                if look[:1] in "=!" or look in ("<=", "<!"):
                    raise Block("REGEX-UNSUPPORTED", f"lookaround has no Lucene equivalent: {pattern[:60]}")
                if look[:1] == ":":
                    res.append("(")
                    i += 3
                    continue
                if look[:1] in "P<":
                    close = branch.find(">", i)
                    res.append("(")
                    i = close + 1
                    continue
                raise Block("REGEX-UNSUPPORTED", f"inline group '(?{look}' not supported")
            if ch == "{":
                # A brace is a repetition only as {n}, {n,} or {n,m} after an atom,
                # and never in OS_Regex (it has no counted repetition). Anything else
                # is a literal: Python's re accepts a bare '{' as one, but Java and
                # Lucene reject it ("Illegal repetition"; F-023, VM batch 5).
                quant = re.match(r"\{\d+(,\d*)?\}", branch[i:])
                if quant and flavor != "osregex" and res:
                    res.append(quant.group(0))
                    i += len(quant.group(0))
                    if branch[i:i + 1] == "?":
                        i += 1          # lazy -> greedy: same whole-value match result
                    continue
                res.append("\\{")
                i += 1
                continue
            if ch == "}":
                res.append("\\}")
                i += 1
                continue
            if ch in "*+?" and branch[i + 1:i + 2] == "?" and flavor != "osregex":
                res.append(ch)          # lazy -> greedy: same whole-value match result
                i += 2
                continue
            if ch == "/":
                res.append("\\/")          # backend_safe carries it as SLASH_SAFE
                i += 1
                continue
            if ch == "^" and i == 0 or ch == "$" and i == n - 1:
                res.append(ch)
            elif ch in "^$":
                raise Block("REGEX-UNSUPPORTED", f"mid-pattern anchor in {pattern[:60]}")
            elif flavor == "osregex" and ch == ".":
                res.append("\\.")      # in OS_Regex a bare dot is literal; \. is "any"
            elif ch in "#@&<>~\"":
                res.append("\\" + ch)
            elif fold and ch.isascii() and ch.isalpha():
                res.append(f"[{ch.lower()}{ch.upper()}]")
            else:
                res.append(ch)
            i += 1
        rx = "".join(res)
        try:
            re.compile(rx)
        except re.error as exc:
            raise Block("REGEX-INVALID", f"translated pattern does not compile ({exc}): {rx[:80]}")
        out.append(rx)
    return out, approximations


# -------------------------------------------------------------- compilation


def _exact_numbers(values: Sequence[Any]) -> Optional[List[int]]:
    """[22, 3389] for `^22$|^3389$` or `^(22|3389)$`; None if any branch is not one whole number."""
    out: List[int] = []
    for v in values:
        for branch in _split_top_alternation(str(v)):
            m = re.fullmatch(r"\^(?:\((?:\?:)?(\d+(?:\|\d+)*)\)|(\d+))\$", branch)
            if not m:
                return None
            out += [int(x) for x in (m.group(1) or m.group(2)).split("|")]
    return list(dict.fromkeys(out)) or None


# 5.0.0 decoders that fill event.severity from the digit in `%FTD-6-305011`, which is 0 to 7. An unanchored
# digit in a Wazuh 4 pattern can match nothing else there, so it is the exact value. Read from the decoder source.
ONE_DIGIT_SEVERITY = {"cisco-ftd"}


def _single_digits(values: Sequence[Any]) -> Optional[List[int]]:
    """[5, 6] for `5|6`; None when any branch is more than one digit from 0 to 7."""
    parts = [b for v in values for b in str(v).split("|")]
    if not parts or not all(re.fullmatch(r"\^?[0-7]\$?", b) for b in parts):
        return None
    return list(dict.fromkeys(int(b.strip("^$")) for b in parts))


UNBOUND_MODES = ("block", "message", "quarantine")


_WHOLE_LITERAL = re.compile(r"^\^((?:[A-Za-z0-9_-]|\[[a-z][A-Z]\])+)\$$")
MAX_SPELLINGS = 16      # exact values listed instead of one folded regex


def _spellings(body: str) -> List[str]:
    """`[sS]-1-5-18` -> s-1-5-18, S-1-5-18."""
    out = [""]
    for part in re.findall(r"\[..\]|.", body):
        if len(part) == 1:
            choices = [part]
        elif part[1].upper() == part[2]:
            choices = [part[2], part[1]]
        else:
            return []           # a real class, not a folded letter
        out = [o + c for o in out for c in choices]
        if len(out) > MAX_SPELLINGS:
            return []
    return out


def _exact_terms(item: Dict[str, Any]) -> Dict[str, Any]:
    """`field|re: ^4732$` as `field: "4732"`, the same test (F-077).

    The percolator can index a rule by an exact term and skip it for every other event. It cannot
    do that with a regex, so a regex event ID makes each rule a candidate for every event.
    """
    out: Dict[str, Any] = {}
    for key, value in item.items():
        fld = key[:-3]
        if key.endswith("|re") and fld and "|" not in fld and fld not in item:
            hits = [_WHOLE_LITERAL.match(str(v)) for v in (value if isinstance(value, list) else [value])]
            lists = [_spellings(h[1]) for h in hits if h]
            terms = list(dict.fromkeys(t for spelled in lists for t in spelled))
            # Many plain values (event IDs) are fine; only the spellings of folded letters are capped.
            if hits and all(hits) and all(lists) and len(terms) <= max(MAX_SPELLINGS, len(hits)):
                out[fld] = terms if len(terms) > 1 else terms[0]
                continue
        out[key] = value
    return out


class Compiler:
    def __init__(self, target: W5Target, case: str = "fold", author: str = "SigmaForge",
                 unbound_match: str = "message"):
        self.t = target
        self.case = case          # fold | literal
        self.author = author
        if unbound_match not in UNBOUND_MODES:
            raise ValueError(f"unbound_match must be one of {UNBOUND_MODES}")
        self.unbound_match = unbound_match

    # -- one condition ------------------------------------------------------
    def match(self, out: Compiled, wcs: str, op: str, values: List[Any], *, ci: bool,
              all_: bool = False, windash: bool = False, encoding: Sequence[str] = (),
              flavor: str = "sigma") -> Tuple[str, Any]:
        """Return (key, value) for one detection entry. Raises Block."""
        ftype, indexed = self.t.wcs_type(wcs)
        if wcs and not indexed:
            raise Block("FIELD-NOT-INDEXED", f"'{wcs}' is in WCS but not indexed, so it cannot be queried")
        suffix = "|all" if all_ and len(values) > 1 else ""

        if op == "exists":
            return f"{wcs}|exists", str(values[0]).strip().lower() not in ("false", "no", "0") if values else True
        if all(v is None for v in values):
            return wcs, None
        if op in ("lt", "lte", "gt", "gte"):
            if ftype not in NUMERIC_TYPES:
                raise Block("TYPE-MISMATCH", f"numeric comparison on '{wcs}' ({ftype})")
            number = str(values[0]).strip()
            return f"{wcs}|{op}", int(number) if re.fullmatch(r"-?\d+", number) else values[0]
        if op == "cidr":
            if ftype != "ip":
                raise Block("TYPE-MISMATCH", f"cidr on '{wcs}' ({ftype}), which is not an ip field")
            return f"{wcs}|cidr{suffix}", values if len(values) > 1 else values[0]

        if ftype == "ip":
            return self._ip(out, wcs, op, values)
        if ftype in NUMERIC_TYPES and op == "re":
            exact = _exact_numbers(values)
            if exact is not None:
                out.note("NUMERIC-EXACT", "info", f"anchored number pattern on '{wcs}' rewritten as exact values")
                op, values = "equals", exact
        if ftype in NUMERIC_TYPES or ftype == "boolean":
            if op != "equals" or any(isinstance(v, str) and any(c in v for c in "*?") for v in values):
                raise Block("TYPE-MISMATCH", f"{op} on '{wcs}' ({ftype}); only exact values are queryable")
            if ftype == "boolean":
                values = [str(v).lower() == "true" for v in values]
            return wcs, values if len(values) > 1 else values[0]
        if ftype and ftype not in STRING_TYPES:
            raise Block("TYPE-MISMATCH", f"'{wcs}' is a {ftype} field")

        if op == "re":
            patterns, approx = [], []
            for value in values:
                got, a = translate_regex(str(value), flavor, fold=ci and self.case == "fold")
                patterns += got
                approx += a
            for message in approx:
                out.note("REGEX-APPROX", "attention", message)
            if re.search(r"(?<!\\)/", "".join(patterns)):
                raise Block("REGEX-SLASH", "regex still contains a bare '/', which the backend cannot carry")
            return (f"{wcs}|re{'|all' if all_ and len(patterns) > 1 else ''}" if wcs else "|re",
                    patterns if len(patterns) > 1 else patterns[0])

        mods = [op] if op in ("contains", "startswith", "endswith") else []
        if encoding:
            enc = [m for m in encoding]
            key = "|".join([wcs] + enc + mods) + suffix
            return key, values if len(values) > 1 else values[0]

        strs = ["" if v is None else str(v) for v in values]
        # Wazuh 4 values are literal text: `?` and `*` are characters, not Sigma
        # wildcards (rule 40104 `?????...` matched every long message, F-025).
        # A Sigma escape (`\?`) would itself be broken by the backend's backslash
        # doubling, so such values go through the regex path, where the
        # one-character-class encoding carries them.
        literal_special = getattr(self, "_literal_source", False) and any(
            c in s for s in strs for c in "*?\\")
        if literal_special:
            strs = [s.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?") for s in strs]
        need_fold = ci and self.case == "fold" and any(_has_letters(s) for s in strs)
        if not need_fold and not literal_special:
            if ci and any(_has_letters(s) for s in strs):
                out.note("CASE-LITERAL", "attention",
                         "matched case-sensitively (--case literal); Sigma meant case-insensitive")
            key = "|".join([wcs] + (["windash"] if windash else []) + mods) + suffix
            return key, strs if len(strs) > 1 else strs[0]
        try:
            patterns = [_string_regex(s, op, need_fold, windash) for s in strs]
        except ValueError:
            enumerable = (not literal_special and not (all_ and len(strs) > 1)
                          and all(_case_variants(s)[1] for s in strs))
            if not enumerable:
                # The exact case enumeration is not available (long value, |all list, or a
                # literal * ? \): carry '/' inside the regex as SLASH_SAFE (VM batch 107),
                # which also admits a backslash there. Was LITERAL-WILDCARD-SLASH /
                # CASE-ALL-SLASH blocks or recall-losing lower/UPPER variants.
                patterns = [_string_regex(s, op, need_fold, windash, slash=True) for s in strs]
                if windash:
                    out.note("WINDASH", "info", "a flag may start with -, /, or an en, em or bar dash")
                key = (f"{wcs}|re" if wcs else "|re") + suffix
                return key, patterns if len(patterns) > 1 else patterns[0]
            variants: List[str] = []
            exact = True
            for s in strs:
                got, ok = _case_variants(s)
                exact = exact and ok
                variants += [v for v in got if v not in variants]
            if all_ and len(strs) > 1:
                raise Block("CASE-ALL-SLASH", "an |all list with '/' values cannot be case-folded "
                                              "exactly (variants would turn AND into OR)")
            if exact:
                out.note("CASE-ENUMERATED", "info",
                         "a value contains '/', which cannot go inside a Wazuh 5 regex, so every "
                         "case permutation was listed instead -- exact")
            else:
                out.note("CASE-VARIANTS", "attention",
                         "a long value contains '/', which cannot go inside a Wazuh 5 regex, so "
                         "case-insensitivity is approximated with original/lower/UPPER variants")
            key = "|".join([wcs] + (["windash"] if windash else []) + mods) + suffix
            return key, variants if len(variants) > 1 else variants[0]
        if windash:
            out.note("WINDASH", "info", "a flag may start with -, /, or an en, em or bar dash")
        key = (f"{wcs}|re" if wcs else "|re") + suffix
        return key, patterns if len(patterns) > 1 else patterns[0]

    def _ip(self, out: Compiled, wcs: str, op: str, values: List[Any]) -> Tuple[str, Any]:
        """Sigma often writes private ranges as startswith '10.'; ip fields need CIDR."""
        cidrs, exact = [], []
        for raw in values:
            v = str(raw)
            if op == "equals" and "/" in v and "*" not in v:
                cidrs.append(v)         # <srcip>192.0.2.0/24</srcip> is a network in 4.x (F-071)
                continue
            if op == "equals" and "*" not in v:
                exact.append(v)
                continue
            if op in ("startswith",) or (op == "equals" and v.endswith("*")):
                prefix = v.rstrip("*")
                octets = [p for p in prefix.split(".") if p != ""]
                if "." in prefix and prefix.endswith(".") and all(p.isdigit() for p in octets) and len(octets) <= 3:
                    cidrs.append(".".join(octets + ["0"] * (4 - len(octets))) + f"/{8 * len(octets)}")
                    continue
                if ":" in prefix and prefix.endswith(":") and all(g == "" or len(g) <= 4 for g in prefix.split(":")):
                    groups = [g for g in prefix.split(":") if g]
                    cidrs.append(":".join(groups) + f"::/{16 * len(groups)}")
                    continue
                if prefix in ("::1",):
                    exact.append(prefix)
                    continue
                if re.fullmatch(r"[0-9a-fA-F]{2}", prefix):
                    cidrs.append(f"{prefix}00::/8")
                    continue
            raise Block("TYPE-MISMATCH", f"'{op} {v}' on ip field '{wcs}' is not expressible as an address or CIDR")
        if cidrs:
            out.note("IP-PREFIX-CIDR", "info", "address prefixes on ip fields rewritten as CIDR ranges")
        if cidrs and exact:
            raise Block("IP-MIXED", f"'{wcs}' mixes exact addresses and prefixes in one list")
        if cidrs:
            return f"{wcs}|cidr", cidrs if len(cidrs) > 1 else cidrs[0]
        return wcs, exact if len(exact) > 1 else exact[0]

    # -- Sigma --------------------------------------------------------------
    def from_sigma(self, doc: Dict[str, Any], label: str) -> Compiled:
        out = Compiled(label=label, source_format="sigma")
        self._literal_source = False
        try:
            if doc.get("correlation") or "|" in str((doc.get("detection") or {}).get("condition", "")):
                raise Block("CORRELATION", "Sigma correlation/aggregation has no Wazuh 5 rule equivalent")
            ls = {k: str(v) for k, v in (doc.get("logsource") or {}).items() if v}
            det = doc.get("detection") or {}
            cond = det.get("condition")
            if isinstance(cond, list):
                if len(cond) != 1:
                    raise Block("CONDITION-LIST", "multiple conditions in one rule")
                cond = cond[0]
            names = [k for k in det if k != "condition"]
            new_det: Dict[str, Any] = {}
            guards: Dict[str, List[str]] = {}
            expand: Dict[str, List[str]] = {}
            for name in names:
                built, guard_fields = self._sigma_selection(out, det[name], ls)
                if isinstance(built, tuple):
                    built, extras = built
                    expand[name] = []
                    for i, extra in enumerate(extras, 1):
                        helper = f"{name}__and_{i}"
                        new_det[helper] = extra
                        expand[name].append(helper)
                        guards[helper] = [next(iter(extra)).split("|")[0]]
                    out.note("DUP-FIELD-SPLIT", "info", "two OR-lists on one field split into "
                                                        "AND-ed selections")
                new_det[name] = built
                if guard_fields:
                    guards[name] = guard_fields
            cond = self._rewrite_condition(out, str(cond), names, new_det, guards, expand)
            cond = self._imply(out, ls, new_det, cond)
            ls = self._field_scope(out, new_det, ls, self.t.origin(ls))
            self._backend_safe_det(out, new_det)
            new_det["condition"] = cond
            body = self._envelope(out, doc, ls, new_det, source="sigma")
            out.doc = body
        except Block as blk:
            out.note(blk.code, "blocker", blk.message)
            out.problems.append(f"{blk.code}: {blk.message}")
        return out

    def _sigma_selection(self, out: Compiled, sel: Any, ls: Dict[str, str]) -> Tuple[Any, List[str]]:
        if isinstance(sel, list) and sel and all(isinstance(x, dict) for x in sel):
            parts, guards = [], []
            for item in sel:
                built, g = self._sigma_selection(out, item, ls)
                parts.extend(built if isinstance(built, list) else [built])
                guards += [x for x in g if x not in guards]
            return parts, guards
        if isinstance(sel, (str, int, float)) or (isinstance(sel, list) and all(not isinstance(x, dict) for x in sel)):
            return self._keywords(out, sel if isinstance(sel, list) else [sel]), []
        if not isinstance(sel, dict):
            raise Block("SELECTION-SHAPE", f"unsupported selection shape: {type(sel).__name__}")

        alternatives: List[Dict[str, Any]] = [{}]
        guards: List[str] = []
        extras: List[Dict[str, Any]] = []
        for key, value in sel.items():
            field_name, *mods = str(key).split("|")
            vals = value if isinstance(value, list) else [value]
            for mod in mods:
                if mod not in SUPPORTED_MODIFIERS | {"cased", "utf16le", "i", "m", "s"}:
                    raise Block("MODIFIER-UNSUPPORTED",
                                f"'|{mod}' is not one of the 15 modifiers the Wazuh 5 parser registers")
            if "utf16le" in mods:
                mods = ["wide" if m == "utf16le" else m for m in mods]
                out.note("MOD-UTF16LE", "info", "utf16le rewritten as wide, its Wazuh 5 equivalent")
            op = next((m for m in mods if m in ("contains", "startswith", "endswith", "re", "cidr",
                                                "lt", "lte", "gt", "gte", "exists")), "equals")
            ci = "cased" not in mods and (op != "re" or "i" in mods)
            encoding = [m for m in mods if m in ENCODING]
            if field_name == "":
                frag = {}
                k, v = self.match(out, "", op, vals, ci=ci, all_="all" in mods,
                                  windash="windash" in mods, encoding=encoding)
                frag[k] = v
                alternatives = [dict(a, **frag) for a in alternatives]
                continue
            wcs, how = self.t.resolve(field_name, ls, wazuh4=False)
            if how == "inferred":
                out.note("FIELD-INFERRED", "attention",
                         f"'{field_name}' mapped to '{wcs}' by inference: {self.t.inferred[field_name]['why']}")
            if field_name in self.t.value_maps:
                vmap = self.t.value_maps[field_name]
                vals = [vmap.get(str(v).lower(), v) for v in vals]
            if field_name.lower() == "eventtype" and wcs == "event.action" and op != "exists":
                wcs, vals = _sysmon_event_type(field_name, vals, op, ci)
                op, ci = "equals", False
                out.note("EVENTTYPE-REWRITTEN", "info", f"Sysmon EventType test rewritten as {wcs} {vals}, "
                                                        "the values the 5.0.0 decoder stores")
            if how == "hashes":
                frags = self._hashes(out, vals, ls, op)
                alternatives = [dict(a, **f) for a in alternatives for f in frags]
                continue
            k, v = self.match(out, wcs, op, vals, ci=ci, all_="all" in mods,
                              windash="windash" in mods, encoding=encoding)
            merged = []
            for alt in alternatives:
                base = k[:-4] if k.endswith("|all") else k
                clash = base if base in alt else (base + "|all" if base + "|all" in alt else None)
                if clash is None:
                    merged.append(dict(alt, **{k: v}))
                    continue
                old_v, new_v = alt[clash], v
                old_is_and = clash.endswith("|all") or not isinstance(old_v, list)
                new_is_and = k.endswith("|all") or not isinstance(new_v, list)
                if old_is_and and new_is_and:
                    # AND of ANDs: one |all list says exactly the same thing.
                    combined = (old_v if isinstance(old_v, list) else [old_v]) + \
                               (new_v if isinstance(new_v, list) else [new_v])
                    alt = {kk: vv for kk, vv in alt.items() if kk != clash}
                    alt[base + "|all"] = combined
                    merged.append(alt)
                    out.note("DUP-FIELD-MERGED", "info",
                             f"two conditions on one field combined into '{base}|all'")
                elif len(alternatives) == 1:
                    # AND of two ORs cannot share a key; the second goes into a
                    # helper selection that the condition ANDs back in.
                    extras.append({k: v})
                    merged.append(alt)
                else:
                    raise Block("DUP-FIELD", f"two OR-lists on '{base}' inside a list selection")
            alternatives = merged
            if op != "exists" and not all(x is None for x in vals):
                guards.append(k.split("|")[0])
        result = alternatives[0] if len(alternatives) == 1 else alternatives
        if extras:
            return (result, extras), guards
        return result, guards

    def _keywords(self, out: Compiled, values: List[Any]) -> Any:
        out.note("KEYWORD-SUBSTRING", "info",
                 "keywords became unbound substring matches: a plain Wazuh 5 keyword only "
                 "matches a field whose entire value equals it")
        strs = [str(v) for v in values]
        if self.case == "fold" and any(_has_letters(s) for s in strs):
            try:
                return {"|re": [_string_regex(s, "contains", True, False) for s in strs]}
            except ValueError:
                variants = []
                for s_ in strs:
                    variants += [v for v in _case_variants(s_)[0] if v not in variants]
                return [f"*{v}*" for v in variants]
        return [s if ("*" in s) else f"*{s}*" for s in strs]

    def _hashes(self, out: Compiled, vals: List[Any], ls: Dict[str, str], op: str) -> List[Dict[str, Any]]:
        family = "dll" if ls.get("category") == "image_load" else (
            "file" if ls.get("category") in ("driver_load", "file_event", "create_stream_hash") else "process")
        table = self.t.hashes.get(family, {})
        by_field: Dict[str, List[str]] = {}
        for raw in vals:
            s = str(raw)
            if "=" in s:
                algo, _, digest = s.partition("=")
                target = table.get(algo.upper())
            else:
                digest = s
                target = {40: table.get("SHA1"), 64: table.get("SHA256")}.get(len(s))
            if not target:
                raise Block("HASH-AMBIGUOUS", f"cannot tell which hash field '{s[:40]}' belongs to")
            by_field.setdefault(target, []).append(digest.strip())
        out.note("HASHES-SPLIT", "info", "Sysmon Hashes split into per-algorithm ECS fields, "
                                         "case-folded because Sysmon writes hashes in upper case")
        frags = []
        for target, digests in by_field.items():
            k, v = self.match(out, target, "equals", digests, ci=True)
            frags.append({k: v})
        return frags

    # -- condition rewriting -----------------------------------------------
    def _rewrite_condition(self, out: Compiled, cond: str, names: List[str],
                           det: Dict[str, Any], guards: Dict[str, List[str]],
                           expand: Optional[Dict[str, List[str]]] = None) -> str:
        """Restore Sigma's meaning of `not` on an absent field.

        The backend compiles `not X` to `NOT X AND _exists_: field`, so an
        event missing X's field is filtered out. Standard Sigma lets it
        through. `not X` becomes `(not X or X__absent_1 ...)`.
        """
        tree = _parse(cond, names)
        if expand:
            tree = _subst(tree, expand)
        tree = _push_not(tree)
        added: Dict[str, str] = {}
        native = self.t.quirk("negation_true_when_absent")
        scope = ((self.t.profile.get("quirks") or {}).get("negation_true_when_absent") or {})
        scope = scope.get("scope", "single-field") if isinstance(scope, dict) else "single-field"
        skipped: List[str] = []
        if guards and self.t.quirk("negation_true_when_absent") is None:
            out.note("PROFILE-MISSING", "attention", "no target profile: negations compensated for "
                                                     "absent fields (correct on any build, slower); run "
                                                     "tools/w5probe.py against the target")

        def fix(node):
            if node[0] == "not" and node[1][0] == "ident" and node[1][1] in guards:
                sel = node[1][1]
                if native and (len(guards[sel]) == 1 or scope == "any"):
                    # F-022: this target already lets an event missing the field
                    # through `not X`; the alternatives would only cost time.
                    skipped.append(sel)
                    return node
                alts = [node]
                for i, fld in enumerate(guards[sel], 1):
                    guard = f"{sel}__absent_{i}"
                    det[guard] = {f"{fld}|exists": False}
                    added[guard] = fld
                    alts.append(("ident", guard))
                return ("or", alts)
            if node[0] in ("and", "or"):
                return (node[0], [fix(c) for c in node[1]])
            if node[0] == "not":
                return ("not", fix(node[1]))
            return node

        tree = fix(tree)
        if skipped:
            out.note("NEGATION-NATIVE", "info", f"target profile: `not X` is true when X is absent "
                                                f"(F-022); no absent-field alternatives for {skipped}")
        if added or expand:
            out.note("NEGATION-ABSENT", "info",
                     "negations compensated so an event missing the filtered field still matches, "
                     "as in standard Sigma (Wazuh 5 otherwise drops it)")
            return _render(tree)
        return cond

    def _imply(self, out: Compiled, ls: Dict[str, str], det: Dict[str, Any], cond: str) -> str:
        if str(ls.get("product", "")).lower() != "windows":
            return cond
        codes = IMPLIED_EVENT.get(str(ls.get("category", "")))
        if not codes:
            return cond
        det["sigmaforge_logsource"] = {"event.code": codes if len(codes) > 1 else codes[0]}
        out.note("CATEGORY-IMPLIED", "attention",
                 f"category '{ls['category']}' made explicit as event.code {', '.join(codes)}; "
                 "Wazuh 5 runs a rule against every event of its integration")
        return f"sigmaforge_logsource and ({cond})"

    # -- metadata ------------------------------------------------------------
    def _mitre(self, technique_ids: Sequence[str], tactic_names: Sequence[str]) -> Dict[str, Any]:
        techs = self.mitre_names = self.t.mitre.get("techniques", {})
        tactics = self.t.mitre.get("tactics", {})
        block: Dict[str, Dict[str, List[str]]] = {}

        def add(cat, ident, name):
            entry = block.setdefault(cat, {"id": [], "name": []})
            if ident not in entry["id"]:
                entry["id"].append(ident)
                entry["name"].append(name)

        for short in tactic_names:
            tac = tactics.get(short.replace("_", "-"))
            if tac:
                add("tactic", tac["id"], tac["name"])
        for tid in technique_ids:
            tid = tid.upper()
            parent = tid.split(".")[0]
            if parent in techs:
                add("technique", parent, techs[parent])
            if "." in tid and tid in techs:
                add("subtechnique", tid, f"{techs.get(parent, parent)}: {techs[tid]}")
        return block

    def _current_attack(self, out: Compiled, technique_ids: Sequence[str],
                        tactic_names: Sequence[str]) -> Tuple[List[str], List[str], Dict[str, List[str]]]:
        """Bring technique ids and tactics up to the pinned ATT&CK version.

        Returns (technique ids, tactic names, {old tag: [new tags]}). A retired technique becomes its successor. A
        retired tactic is replaced by the one the rule's own techniques belong to now; without such a technique it
        stays as the author wrote it, gets no tactic id, and a note says so.
        """
        m = self.t.mitre
        gone, where, split = m.get("retired_techniques", {}), m.get("technique_tactics", {}), m.get("retired_tactics", {})
        version, renames = m.get("attack_version", "?"), {}
        techs: List[str] = []
        for tid in (t.upper() for t in technique_ids):
            new = gone.get(tid, tid)
            if new != tid:
                renames["attack." + tid.lower()] = ["attack." + new.lower()]
                out.note("ATTACK-ID-RETIRED", "info", f"{tid} no longer exists in ATT&CK {version}; its successor {new} is used")
            if new not in techs:
                techs.append(new)
        tactics: List[str] = []
        for name in tactic_names:
            new_names = [name]
            if name in split:
                now = {t for tid in techs for t in (where.get(tid) or where.get(tid.split(".")[0]) or [])}
                new_names = [t for t in split[name] if t in now]
                if new_names:
                    renames["attack." + name] = ["attack." + t for t in new_names]
                    out.note("ATTACK-TACTIC-SPLIT", "info",
                             f"tactic {name} was split in ATT&CK v19; the rule's techniques put it under {' and '.join(new_names)}")
                else:
                    out.note("ATTACK-TACTIC-UNRESOLVED", "attention",
                             f"tactic {name} was split into {' and '.join(split[name])} in ATT&CK v19, and the rule's "
                             "techniques do not say which one applies; no tactic was written, choose one by hand")
            tactics += [t for t in new_names if t not in tactics]
        return techs, tactics, renames

    def _envelope(self, out: Compiled, doc: Dict[str, Any], ls: Dict[str, str],
                  det: Dict[str, Any], source: str, groups: Sequence[str] = ()) -> Dict[str, Any]:
        tags = [str(t) for t in (doc.get("tags") or [])]
        norm_tags, tactic_names, technique_ids = [], [], []
        for tag in tags:
            if tag.startswith("attack."):
                rest = tag[7:]
                if re.fullmatch(r"[tT]\d{4}(\.\d{3})?", rest):
                    technique_ids.append(rest.upper())
                    tag = "attack." + rest.lower()
                elif re.fullmatch(r"[gs]\d{4}", rest.lower()):
                    pass
                else:
                    rest = rest.replace("_", "-")
                    tactic_names.append(rest)
                    tag = "attack." + rest
            if re.fullmatch(r"[a-z0-9_-]+\.[A-Za-z0-9_.-]+", tag) and tag not in norm_tags:
                norm_tags.append(tag)
        technique_ids += [str(m).upper() for m in (doc.get("_mitre_ids") or [])]
        technique_ids, tactic_names, renames = self._current_attack(out, technique_ids, tactic_names)
        norm_tags = list(dict.fromkeys(new for tag in norm_tags for new in renames.get(tag, [tag])))
        self.t.last_route_fallback = False
        product = self.t.route(ls, groups)
        if self.t.last_route_fallback:
            out.note("ROUTE-FALLBACK", "attention", f"routed to the operator's fallback '{product}' "
                                                    "(config/w5_routing.yml), not by source")
        out.note("ROUTE-CONFIRM", "attention",
                 f"logsource.product set to '{product}'; it must equal the Wazuh 5 integration's "
                 "metadata.title exactly or the rule is stored where no detector reads it")
        if product in DISABLED_BY_DEFAULT:
            out.note("INTEGRATION-DISABLED", "attention",
                     f"enable the '{product}' integration in Wazuh 5 first: it ships disabled, and until then "
                     "its events are not decoded and this rule never fires")
        level = str(doc.get("level") or "medium").lower()
        status = str(doc.get("status") or "experimental").lower()
        meta = {"title": str(doc.get("title") or out.label)[:256], "author": str(doc.get("author") or self.author)}
        if doc.get("description"):
            meta["description"] = str(doc["description"])
        if doc.get("references"):
            meta["references"] = [str(r) for r in doc["references"]]
        if doc.get("_documentation"):
            meta["documentation"] = doc["_documentation"]
        if getattr(out, "bound_note", None):
            meta["documentation"] = (meta.get("documentation", "") + " " + out.bound_note).strip()
        body: Dict[str, Any] = {"metadata": meta}
        sid = str(doc.get("id") or "")
        body["sigma_id"] = sid if _is_uuid(sid) else str(uuid.uuid5(NAMESPACE, f"{source}:{sid or out.label}"))
        body["status"] = status if status in STATUSES else "experimental"
        body["level"] = level if level in LEVELS else "medium"
        body["enabled"] = True
        if norm_tags:
            body["tags"] = norm_tags
        out_ls = {"product": product}
        for key in ("category", "service", "definition"):
            if ls.get(key):
                out_ls[key] = ls[key]
        body["logsource"] = out_ls
        body["detection"] = det
        if doc.get("falsepositives"):
            body["falsepositives"] = [str(f) for f in doc["falsepositives"]]
        mitre = self._mitre(technique_ids, tactic_names)
        if mitre:
            body["mitre"] = mitre
        if doc.get("_compliance"):
            body["compliance"] = doc["_compliance"]
        return body

    # -- Wazuh 4 XML / ElastAlert (via the shared rule model) --------------
    def _integration_anchor(self, out: Compiled, rule: Rule) -> Rule:
        """`<field name="integration">` -> route to the 5.0.0 integration, drop the test."""
        hits = [m for m in rule.conditions if str(m.field or "").lower() == "integration"]
        if not hits:
            # No explicit test, but fields named after a Wazuh 4 integration
            # (`gcp.jsonPayload.*`) exist only on that integration's events.
            fams = {str(m.field).removeprefix("data.").split(".", 1)[0] for m in rule.conditions
                    if "." in str(m.field or "")}
            fams = fams & set(self.t.integration_from_wazuh4)
            if len(fams) == 1 and not (rule.logsource or {}).get("integration5"):
                fam = fams.pop()
                target = self.t.integration_from_wazuh4[fam]
                rule = copy.deepcopy(rule)
                rule.logsource = {**(rule.logsource or {}), "integration5": target}
                out.note("INTEGRATION-BY-FIELDS", "info", f"fields under '{fam}.' exist only on events of "
                                                          f"the 5.0.0 '{target}' integration")
            return rule
        if len(hits) > 1 or hits[0].negate or len(hits[0].values) != 1:
            raise Block("INTEGRATION-AMBIGUOUS", "several or negated <field name=\"integration\"> tests")
        raw = str(hits[0].values[0]).strip().lstrip("^").rstrip("$").lower()
        target = self.t.integration_from_wazuh4.get(raw)
        if target is None:
            raise Block("ROUTE-NO-INTEGRATION", f"Wazuh 4 integration '{raw}' has no 5.0.0 integration; "
                                                "its events never reach a 5.0.0 rule")
        rule = copy.deepcopy(rule)
        rule.conditions = [m for m in rule.conditions if str(m.field or "").lower() != "integration"]
        rule.logsource = {**(rule.logsource or {}), "integration5": target}
        out.note("INTEGRATION-ANCHOR", "info", f"<field name=\"integration\">{raw}</field> routes the rule "
                                               f"to the 5.0.0 '{target}' integration")
        return rule

    def from_rule(self, rule: Rule, source_format: str) -> Compiled:
        label = str(rule.id or rule.title or rule.source_name)
        out = Compiled(label=label, source_format=source_format)
        self._literal_source = source_format in ("wazuh-xml", "elastalert2")    # no Sigma wildcards in their values
        self._keyword_field = None
        ov = self.t.overrides.get(label) if source_format == "wazuh-xml" else None
        if ov:
            rule = copy.deepcopy(rule)
            if ov.get("integration5"):
                rule.logsource = {**(rule.logsource or {}), "integration5": ov["integration5"]}
            self._keyword_field = ov.get("keyword_field")
            out.note("HAND-BOUND", "attention", f"per-rule override (config/w5_rule_overrides.yml): "
                                                f"{ov.get('reason', 'no reason recorded')}")
        try:
            if source_format == "elastalert2":
                raw = rule.raw or {}
                if raw.get("_ea_aggregation"):
                    raise Block("CORRELATION", f"ElastAlert type '{raw['_ea_aggregation']}' is an "
                                               "aggregation; a Wazuh 5 Sigma rule would alert on every "
                                               "matching event instead (D-rules-04)")
                if raw.get("_ea_error"):
                    why, broken = raw["_ea_error"]
                    raise Block("EA-BROKEN" if broken else "EA-QUERY-UNSUPPORTED", why)
                for note in raw.get("_ea_notes") or []:
                    out.note(*note)
                out.note("EA-SOURCE", "attention", "ElastAlert searched the Wazuh 4 alerts, so it saw only events that "
                                                   "already had an alert. This rule sees every event and can fire more often")
            if source_format == "wazuh-xml" and _silent_in_4x(rule):
                why = "level 0" if rule.level == 0 else ("noalert=\"1\"" if "noalert" in rule.options else "<options>no_log")
                out.skipped = (f"{why}: in Wazuh 4 this rule never alerts; it exists to be a parent or a "
                               "frequency base, and its conditions are folded into the children that do")
                return out
            if rule.correlation and (rule.correlation.frequency or rule.correlation.if_matched_sid
                                     or rule.correlation.if_matched_group):
                raise Block("CORRELATION", "frequency/timeframe/if_matched correlation is not "
                                           "expressible as a Wazuh 5 Sigma rule; emitting only the "
                                           "base match would alert on every event instead of the threshold")
            if "<list" in str((rule.raw or {}).get("xml", "")):
                raise Block("CDB-LIST", "a <list> CDB lookup has no Sigma equivalent")
            if (rule.raw or {}).get("ancestor_narrowing"):
                raise Block("PARENT-NARROWS", f"parent rule {rule.raw['ancestor_narrowing'][0]}; a Wazuh 5 rule "
                                              "cannot, and without it this rule fires on events 4.x never "
                                              "passed down to it")
            tags = (rule.raw or {}).get("unhandled_tags") or {}
            narrowing = sorted(t for t in tags if t not in RATE_ONLY_TAGS)
            if narrowing:
                raise Block("W4-TAG-UNSUPPORTED", f"<{narrowing[0]}> narrows the rule in 4.x "
                                                  f"({W4_TAG_MEANING.get(narrowing[0], 'unconverted element')}); "
                                                  "without it the 5.x rule fires on more events")
            for t in sorted(tags):
                out.note("W4-RATE-LIMIT", "attention", f"<{t}> limits how often 4.x repeats this alert; "
                                                       "5.x alerts on every match")
            if source_format in ("wazuh-xml", "elastalert2"):
                rule = self._integration_anchor(out, rule)
            if (rule.raw or {}).get("rewrite_block"):
                raise Block(*rule.raw["rewrite_block"])
            anchors = self.t.decoder_anchors.get(str((rule.logsource or {}).get("decoder") or "")) \
                if source_format in ("wazuh-xml", "elastalert2") else None
            groups = (rule.raw or {}).get("_ea_groups") or [] if source_format == "elastalert2" else []
            if not rule.conditions and not anchors and not groups and not (rule.raw or {}).get("parent_alternatives"):
                raise Block("NO-CONDITIONS", "no field conditions after parent folding")
            os_regex = set((rule.raw or {}).get("os_regex_fields") or [])
            wazuh4 = source_format in ("wazuh-xml", "elastalert2")
            # "!field" = field must be absent. Not `not field: '*'`: the backend
            # compiles `not X` to `NOT X AND _exists_:field` (WAZUH5.md), which
            # is false whenever the field is absent, so it could never fire.
            absent = [k[1:] for k in (anchors or {}) if k.startswith("!")]
            positives: List[Dict[str, Any]] = [{
                **{k: v for k, v in (anchors or {}).items() if not k.startswith("!")},
                **{f"{k}|exists": False for k in absent}}]
            if absent and not self.t.verified.get("exists_false"):
                raise Block("ABSENCE-UNVERIFIED", f"<decoded_as>{rule.logsource.get('decoder')}</decoded_as> "
                                                  f"needs {absent[0]}|exists: false; held until that is "
                                                  "observed on the 5.0.0 engine")
            filters: List[Dict[str, Any]] = []
            if anchors:
                out.note("DECODER-ANCHOR", "info", f"<decoded_as>{rule.logsource.get('decoder')}</decoded_as> "
                                                   f"is itself a condition; rewritten as {anchors}")
            elif source_format in ("wazuh-xml", "elastalert2") and (rule.logsource or {}).get("decoder") and (rule.logsource or {}).get("decoder") not in STRUCTURED_DECODERS:
                # Precision batch 395: 5301 (<decoded_as>su</decoded_as> via 5300) matched an
                # nginx "failed" line. Only integration routing separates it from other
                # sources, and every auth decoder (sshd, pam, su, sudo) shares system-auth.
                out.note("DECODER-UNANCHORED", "attention",
                         f"<decoded_as>{rule.logsource.get('decoder')}</decoded_as> has no 5.x field "
                         "equivalent yet; the rule also matches other sources routed to the same "
                         "integration (F-052)")
            keywords: List[Dict[str, Any]] = []
            if (rule.raw or {}).get("parent_sources"):
                rule = self._check_parent_routes(rule, rule.raw["parent_sources"])
            base_scope = _rule_event_ids(rule)
            self._event_scope = base_scope
            self._security_audit = _security_audit_only(rule)
            guards_needed = source_format == "elastalert2"
            for m in rule.conditions:
                entry = self._ir_entry(out, m, rule, os_regex, wazuh4)
                if entry is None:
                    continue
                key, value = entry
                if key == "__range__":
                    fld, lo, hi = value
                    if m.negate:
                        raise Block("NEGATED-RANGE", f"negated status-code range on '{fld}'")
                    if f"{fld}|gte" in positives[-1] or f"{fld}|lte" in positives[-1]:
                        positives.append({})
                    positives[-1][f"{fld}|gte"] = lo
                    positives[-1][f"{fld}|lte"] = hi
                    continue
                unbound = key.startswith("|") or key == ""
                target = filters if m.negate else (keywords if unbound else None)
                if target is not None:
                    target.append({key: value})
                    continue
                if key in positives[-1]:
                    positives.append({})
                positives[-1][key] = value
            det: Dict[str, Any] = {}
            parts: List[str] = []
            for i, sel in enumerate(p for p in positives if p):
                name = "selection" if i == 0 else f"selection_{i + 1}"
                det[name] = sel
                parts.append(name)
            for i, kw in enumerate(keywords, 1):
                det[f"keywords_{i}"] = kw
                parts.append(f"keywords_{i}")
            guards: Dict[str, List[str]] = {}
            for i, flt in enumerate(filters, 1):
                name = f"filter_{i}"
                det[name] = flt
                parts.append(f"not {name}")
                if guards_needed:
                    guards[name] = [k.split("|")[0] for k in flt if "|exists" not in k]
            for node in groups:
                expr = self._tree(out, det, node, rule, guards)
                if expr:
                    parts.append(expr)
            if source_format == "wazuh-xml":
                for i, exc in enumerate(self._exception_selections(out, rule, os_regex, wazuh4), 1):
                    # No exists-guard here: in 4.x an absent field means the child does
                    # not match and the parent alerts -- exactly 5.x `not` (F-022).
                    if len(exc) == 1:
                        det[f"exception_{i}"] = exc[0]
                        parts.append(f"not exception_{i}")
                    else:       # two tests on one field: the silencer needs both
                        names = [f"exception_{i}_{j}" for j in range(1, len(exc) + 1)]
                        det.update(zip(names, [e.get("!", e) for e in exc]))
                        # `not (a and not b)` is accepted and never fires on 5.0.0 (VM batch
                        # 4571, F-076), so the negation is pushed down to the single tests.
                        if any("!" in e for e in exc):
                            parts.append("(" + " or ".join(
                                ("" if "!" in e else "not ") + n for n, e in zip(names, exc)) + ")")
                        else:
                            parts.append("not (" + " and ".join(names) + ")")
                raw = rule.raw or {}
                if raw.get("parent_alternatives_dropped"):
                    out.note("PARENT-ALT-DROPPED", "attention",
                             f"possible parent(s) {raw['parent_alternatives_dropped']} have an unresolvable "
                             "chain of their own; events reaching this rule only through them are missed")
                if raw.get("parent_unresolved"):
                    raise Block("PARENT-UNRESOLVED", f"{raw['parent_unresolved']}; without the parent's "
                                                     "conditions the rule would match far more than in 4.x")
                if raw.get("parent_alternatives"):
                    exprs = []
                    srcs = raw.get("parent_sources") or [{}] * len(raw["parent_alternatives"])
                    always = False
                    for j, (alt, src) in enumerate(zip(raw["parent_alternatives"], srcs), 1):
                        own_dec = (rule.logsource or {}).get("decoder")
                        anchor = self.t.decoder_anchors.get(str(src.get("decoder"))) if src.get("decoder") != own_dec else None
                        if self._unrouted(rule, src):
                            out.note("PARENT-ALT-DROPPED", "info", f"parent alternative {j} reads {src.get('decoder')} events, "
                                                                   "which no Wazuh 5 integration decodes; none can arrive")
                            continue
                        via = copy.copy(rule)       # read the parent's tests as its own source does
                        via.logsource = {**(rule.logsource or {}), **{k: v for k, v in src.items()
                                                                      if k in ("decoder", "category")}}
                        expr = self._alternative(out, det, j, alt, via, os_regex, wazuh4, anchor or {})
                        if expr == "":
                            if any(src.get(k) and src[k] != (rule.logsource or {}).get(k) for k in ("decoder", "category")):
                                raise Block("PARENT-UNANCHORED", f"a parent is just `every {src.get('decoder') or src.get('category')} "
                                                                 "event`, and no 5.x field tells those from the integration's others")
                            always = True
                        elif expr:
                            exprs.append(expr)
                    if not exprs and not always:
                        raise Block("PARENT-UNRESOLVED", "none of the rule's possible parents can be "
                                                         "expressed in Wazuh 5")
                    if always:
                        # One parent tests nothing (31100 is just <category>web-log</category>), so
                        # `it or the others` is always true on this source (F-071).
                        for key in [k for k in det if k.startswith("parent_")]:
                            del det[key]
                        out.note("PARENT-ANY", "info", "one of the rule's parents has no test of its own; the "
                                                       "other parents add nothing")
                    else:
                        parts.insert(0, "(" + " or ".join(exprs) + ")")
                    out.note("PARENT-ALTERNATIVES", "info", f"the rule runs after any of {len(raw['parent_alternatives'])} "
                                                            "parents in 4.x; folded as an OR of their conditions")
            if not parts:
                raise Block("NO-CONDITIONS", "nothing left to match after conversion")
            cond = " and ".join(parts)
            if guards:
                cond = self._rewrite_condition(out, cond, list(det), det, guards)
            if source_format == "wazuh-xml" and filters:
                # Wazuh 4 (rules.c:2722, 2786-2797): an absent field fails the rule
                # before negate is looked at. Wazuh 5.0.0 `not X` is TRUE on an
                # absent field (L1 probe P3, evidence/agent3/probe_det.jsonl), so
                # each negated field must also be required to exist. `message`
                # holds lf->log, which 4.x always has; keywords bind to no field.
                needed = sorted({k.split("|")[0] for flt in filters for k in flt
                                 if k and not k.startswith("|") and k.split("|")[0] != "message"})
                if needed:
                    target = det.get("selection")
                    if target is None:
                        target = det["selection"] = {}
                        cond = "selection and " + cond
                    for fld in needed:
                        target.setdefault(f"{fld}|exists", True)
                    out.note("NEGATION-GUARD", "info", f"negated field(s) {', '.join(needed)} must exist, as in Wazuh 4; "
                                                       "a Wazuh 5 `not` alone also fires when the field is absent")
            self._check_outcome_scope(det)
            self._check_message_scope(det, rule)
            ls = self._field_scope(out, det, dict(rule.logsource or {}),
                                   self.t.origin(rule.logsource or {}, _route_groups(rule)))
            self._backend_safe_det(out, det)
            det["condition"] = cond
            doc = {
                "title": rule.title or rule.description or label, "description": rule.description,
                "author": rule.author or self.author, "level": _w4_level(rule.level)
                if source_format == "wazuh-xml" else (rule.severity or "medium"),
                "status": "experimental", "id": "",
                "tags": ([f"wazuh4.rule-{rule.id}"] if rule.id and source_format == "wazuh-xml" else list(rule.tags)
                         if source_format == "elastalert2" else []),
                "_mitre_ids": list(rule.mitre or []),
                "_compliance": _w4_compliance(rule.groups),
                "_documentation": _provenance(rule, source_format),
                "references": list(rule.references or []),
            }
            out.doc = self._envelope(out, doc, ls, det, source=source_format, groups=_route_groups(rule))
            out.doc["sigma_id"] = str(uuid.uuid5(NAMESPACE, f"{source_format}:{label}"))
        except Block as blk:
            out.note(blk.code, "blocker", blk.message)
            out.problems.append(f"{blk.code}: {blk.message}")
        return out

    def _tree(self, out: Compiled, det: Dict[str, Any], node: Any, rule: Rule, guards: Dict[str, List[str]]) -> str:
        """Write a tree of field tests (lucene.py) into `det`; returns its condition, "" when always true."""
        def add(sel: Dict[str, Any]) -> str:
            name = next((n for n, s in det.items() if s == sel), None)
            if name is None:
                name = f"match_{1 + sum(n.startswith('match_') for n in det)}"
                det[name] = sel
            return name

        def test(m: FieldMatch) -> Optional[Dict[str, Any]]:
            entry = self._ir_entry(out, m, rule, set(), True)
            if entry is None:
                return None
            if entry[0] == "__range__":
                fld, low, high = entry[1]
                return {f"{fld}|gte": low, f"{fld}|lte": high}
            return {entry[0]: entry[1]}

        if isinstance(node, Not):
            sel = test(node.node)
            if sel is None:
                raise Block("NEVER-TRUE", f"it excludes every event its source writes ('{node.node.field}')")
            if len(sel) > 1:
                raise Block("NEGATED-RANGE", f"negated range on '{node.node.field}'")
            name = add(sel)
            fields = [k.split("|")[0] for k in sel if "|exists" not in k]
            if fields:
                guards[name] = fields
            return f"not {name}"
        if isinstance(node, FieldMatch):
            sel = test(node)
            return add(sel) if sel else ""
        if isinstance(node, Or):
            exprs = [self._tree(out, det, n, rule, guards) for n in node.nodes]
            return "" if "" in exprs else "(" + " or ".join(dict.fromkeys(exprs)) + ")"
        merged: Dict[str, Any] = {}
        exprs = []
        for n in node.nodes:
            if isinstance(n, FieldMatch):
                sel = test(n) or {}
                if not set(sel) & set(merged):
                    merged.update(sel)
                    continue
                exprs.append(add(sel))
            else:
                exprs.append(self._tree(out, det, n, rule, guards))
        exprs = ([add(merged)] if merged else []) + [e for e in exprs if e]
        return exprs[0] if len(exprs) == 1 else "(" + " and ".join(exprs) + ")" if exprs else ""

    def _field_scope(self, out: Compiled, det: Dict[str, Any], ls: Dict[str, str],
                     product: str) -> Dict[str, str]:
        """No rule may name no field (F-027, Round 2 §1.1).

        Security Analytics reads only the fields a monitor's queries name, unless one
        query names none: then the whole monitor reads whole events (RuleFieldScope).
        One field-less rule slows every rule in its detector (VM: +5 s/event per rule).
        --unbound-match: message (bind to `message`, the 5.0.0 post-header log text),
        quarantine (keep it, but only in the quarantine integration), block.
        """
        loose = []
        bare = []           # selections that are plain keyword strings (D-rules-05)
        for name, sel in det.items():
            if name == "condition":
                continue
            if isinstance(sel, str) or (isinstance(sel, list) and sel and all(isinstance(x, str) for x in sel)):
                bare.append(name)
                continue
            items = sel if isinstance(sel, list) else [sel]
            for item in items:
                if isinstance(item, dict):
                    loose += [(name, item, k) for k in item if k.startswith("|") or k == ""]
        if not loose and not bare:
            return ls
        if bare and self.unbound_match == "message":
            for name in bare:
                vals = det[name] if isinstance(det[name], list) else [det[name]]
                # Sigma keyword semantics are "contains"; the values already carry their
                # `*` wildcards where the compiler could not use a regex (values with '/').
                det[name] = {"message": vals if len(vals) > 1 else vals[0]}
        mode = self.unbound_match
        if mode == "block":
            raise Block("FIELDLESS-RULE", "a condition names no field; on 5.0.0 that makes the whole "
                                          "detector read whole events (+~5 s/event per such rule, F-027). "
                                          "Use --unbound-match=message or quarantine")
        if mode == "quarantine":
            title = self.t.routes.get("quarantine", "sigmaforge-unbound")
            out.note("UNBOUND-QUARANTINED", "attention",
                     f"field-less condition kept, rule routed to the '{title}' integration so its "
                     "whole-event cost stays out of the main detectors (F-027)")
            return {**ls, "integration5": title}
        for _name, item, key in loose:
            item["message" + (key if key.startswith("|") else "")] = item.pop(key)
        cov = ((self.t.profile.get("message_coverage") or {}).get(product)
               or (self.t.profile.get("message_coverage") or {}).get("default"))
        msg = ("a condition with no field was bound to `message` (F-027: a field-less rule makes the "
               "whole detector read whole events). Coverage: "
               + (str(cov) if cov else "unmeasured for this integration") + ".")
        out.note("UNBOUND-BOUND-TO-MESSAGE", "attention", msg)
        out.bound_note = msg
        return ls

    def _backend_safe_det(self, out: Compiled, det: Dict[str, Any]) -> None:
        """Encode every `|re` value for the 5.0.0 backend (see backend_safe, F-024)."""
        notes: List[str] = []

        def fix(v):
            if not isinstance(v, str):
                return v
            rx, ap = backend_safe(v)
            notes.extend(ap)
            return rx

        def short(key, values):
            """No pattern over the server's limit: a list is an OR, so a long one may be split."""
            many = values if isinstance(values, list) else [values]
            out_: List[Any] = []
            for rx in many:
                parts = split_long_regex(rx) if isinstance(rx, str) else [rx]
                if parts is None or (len(parts) > 1 and "|all" in key):
                    raise Block("REGEX-LENGTH", f"a pattern on '{key.split('|')[0]}' is {len(rx):,} characters "
                                                f"long and cannot be split; Wazuh 5 allows {MAX_REGEX:,}")
                out_ += parts
            if len(out_) > len(many):
                out.note("REGEX-SPLIT", "info", f"a pattern longer than the {MAX_REGEX:,} characters Wazuh 5 "
                                                "allows was split into several with the same meaning")
            return out_ if len(out_) > 1 else out_[0]

        for name, sel in det.items():
            items = sel if isinstance(sel, list) else [sel]
            for item in items:
                if not isinstance(item, dict):
                    continue
                for key, value in _exact_terms(item).items():
                    if key not in item:     # `key|re` rewritten as an exact term; anything else is untouched
                        # (popping a twin unconditionally dropped one of `f|re` + `f`, two tests on one field)
                        item.pop(f"{key}|re")
                        item[key] = value
                for key in list(item):
                    if "|re" in key:
                        val = item[key]
                        item[key] = short(key, [fix(x) for x in val] if isinstance(val, list) else fix(val))
        for msg in dict.fromkeys(notes):
            out.note("REGEX-APPROX", "attention", msg)

    def _alternative(self, out: Compiled, det: Dict[str, Any], j: int, conds: List[Any], rule: Any,
                     os_regex: set, wazuh4: bool, anchor: Dict[str, Any]) -> Optional[str]:
        """One parent chain of a multi-parent rule as `(parent_j and not parent_j_not_1 ...)`.

        "" when the chain tests nothing (always true); None when it cannot be expressed."""
        pos: List[Dict[str, Any]] = [{**{k: v for k, v in anchor.items() if not k.startswith("!")},
                                      **{f"{k[1:]}|exists": False for k in anchor if k.startswith("!")}}]
        neg: List[Dict[str, Any]] = []
        outer = self._event_scope
        self._event_scope = _narrow(outer, _event_ids(conds))
        try:
            for m in conds:
                entry = self._ir_entry(out, m, rule, os_regex, wazuh4)
                if entry is None:
                    continue
                key, value = entry
                if key == "__range__":
                    if m.negate:
                        raise Block("NEGATED-RANGE", "negated range in a parent alternative")
                    fld, lo, hi = value
                    pos.append({f"{fld}|gte": lo, f"{fld}|lte": hi})
                    continue
                if m.negate:
                    neg.append({key: value})
                    fld = key.split("|")[0]
                    if fld and fld != "message":
                        pos[0].setdefault(f"{fld}|exists", True)     # 4.x: absent field fails (as NEGATION-GUARD)
                    continue
                if key in pos[-1]:
                    pos.append({})
                pos[-1][key] = value
        except Block as exc:
            out.note("PARENT-ALT-DROPPED", "attention", f"parent alternative {j} cannot be expressed "
                                                        f"({exc.code}); events reaching the rule only through "
                                                        "that parent are missed")
            return None
        finally:
            self._event_scope = outer
        names = []
        for k, sel in enumerate(p for p in pos if p):
            name = f"parent_{j}" if k == 0 else f"parent_{j}_{k + 1}"
            det[name] = sel
            names.append(name)
        for k, sel in enumerate(neg, 1):
            det[f"parent_{j}_not_{k}"] = sel
            names.append(f"not parent_{j}_not_{k}")
        return "(" + " and ".join(names) + ")" if names else ""

    def _unrouted(self, rule: Rule, src: Dict[str, str]) -> bool:
        if not src.get("decoder"):
            return False
        try:
            self.t.route({"decoder": src["decoder"], "category": src.get("category", "")}, ())
        except Block as exc:
            return exc.code == "ROUTE-NO-INTEGRATION" or src["decoder"] != (rule.logsource or {}).get("decoder")
        return False

    def _check_parent_routes(self, rule: Rule, sources: Sequence[Dict[str, str]]) -> Rule:
        """A Wazuh 5 rule belongs to one integration; parents on several need one rule each."""
        products: Dict[str, List[str]] = {}
        for src in sources:
            ls = {**(rule.logsource or {}), **{k: v for k, v in src.items() if k in ("decoder", "category")}}
            if not src.get("decoder") and not src.get("category"):
                continue
            try:
                products.setdefault(self.t.route(ls, _route_groups(rule)), []).append(str(src.get("decoder") or src.get("category")))
            except Block:
                continue            # no integration: no event of that source reaches a rule
        if len(products) > 1:
            raise Block("PARENT-MULTI-ROUTE", "its parents' events belong to different integrations ("
                        + "; ".join(f"{p}: {', '.join(sorted(set(d)))}" for p, d in sorted(products.items()))
                        + "); one Wazuh 5 rule is evaluated for one of them only")
        try:
            self.t.route(rule.logsource or {}, _route_groups(rule))
        except Block:
            if products:        # no decoder in common, but one integration owns them all
                rule = copy.copy(rule)
                rule.logsource = {**(rule.logsource or {}), "integration5": next(iter(products))}
        return rule

    def _exception_selections(self, out: Compiled, rule: Any, os_regex: set, wazuh4: bool) -> List[List[Dict[str, Any]]]:
        """Selections for this rule's level-0 children (see _level0_exceptions). Each child is
        a list of selections that must all match; the parent is silent only then."""
        sels: List[List[Dict[str, Any]]] = []
        unfolded: List[str] = []
        for cid, own in (getattr(self, "exceptions", None) or {}).get(str(rule.id), []):
            why = None if own is not None else "it correlates, uses an element 5.x lacks, or tests nothing of its own"
            group: List[Dict[str, Any]] = [{}]
            unless: List[Dict[str, Any]] = []
            if why is None:
                self._event_scope = _narrow(_rule_event_ids(rule), _event_ids(own))
                if self._event_scope == set():
                    continue        # the silencer needs an event ID this rule never matches
                if any(m.field.lower() in self.t.never_sent for m in own):
                    out.note("SILENCER-DEAD", "info", f"child {cid} tests a field no Windows event carries, so it "
                                                      "never takes the event in 4.x; not folded")
                    continue
                for m in own:
                    try:
                        entry = self._ir_entry(out, m, rule, os_regex, wazuh4)
                    except Block as exc:
                        why = f"{exc.code}"
                        break
                    if entry is not None and entry[0] == "__range__" and not m.negate:
                        fld, lo, hi = entry[1]
                        group.append({f"{fld}|gte": lo, f"{fld}|lte": hi})
                        continue
                    if entry is None or entry[0] == "__range__":
                        why = "a condition cannot be expressed on its own"
                        break
                    if m.negate:
                        # 4.x: an absent field fails the silencer, negated or not (NEGATION-GUARD).
                        unless.append({entry[0]: entry[1]})
                        fld = entry[0].split("|")[0]
                        if fld and fld != "message":
                            group[0].setdefault(f"{fld}|exists", True)
                        continue
                    free = next((g for g in group if entry[0] not in g), None)
                    if free is None:
                        free = {}
                        group.append(free)
                    free[entry[0]] = entry[1]
            group = [g for g in group if g] or [{}]
            if why is None and group[0]:
                sel = sorted({k for g in group for k in g})
                sels.append(group + [{"!": u} for u in unless])
                out.note("EXCEPTION-FOLDED", "info", f"child {cid} takes the event in 4.x (this rule does not alert); "
                                                     f"folded as `not` {sel}")
            else:
                unfolded.append(f"{cid} ({why})")
        if unfolded:
            # Precision batch 397: 60602 shipped without its .NET Runtime / MSExchange
            # silencers (providerName is not emitted) and fired at 56x. A rule known to fire
            # on events 4.x suppressed is not emitted.
            raise Block("EXCEPTION-UNFOLDED", f"child rule(s) {', '.join(unfolded)} take the event in 4.x "
                                              "and cannot be expressed in 5.x; without them this rule "
                                              "fires on events 4.x suppressed")
        return sels

    def _translate(self, out: Compiled, name: str, vt: Dict[str, Any], values: List[str], op: str,
                   flavor: Optional[str]) -> Optional[Tuple[str, Any]]:
        """A test on a field the 5.0.0 decoder replaces by a table lookup.

        The table's keys are the whole domain 5.0.0 can emit, so the Wazuh 4
        test is evaluated against each key and the matching names kept. A test
        every key passes (`\\d+`: "has a record type") only restates that the
        event comes from this integration, which routing already guarantees.
        """
        table: Dict[str, str] = vt["table"]
        domain = sorted(table)
        keys: set = set()
        for v in values:
            v = str(v)
            if op == "equals":
                hits = {v} & set(table)
            elif op == "contains" or flavor == "osmatch":
                # OS_Match: case-insensitive substring, ^/$ anchors.
                lit = v.lstrip("^").rstrip("$").lower()
                head, tail = v.startswith("^"), v.endswith("$")
                hits = {k for k in domain if (k.lower() == lit if head and tail else
                                              k.lower().startswith(lit) if head else
                                              k.lower().endswith(lit) if tail else lit in k.lower())}
            elif op == "re":
                pats, _ = translate_regex(v, flavor or "pcre2", fold=False)
                try:
                    hits = {k for k in domain if any(re.fullmatch(p, k) for p in pats)}
                except re.error:
                    raise Block("VALUE-TRANSLATION", f"'{name}': cannot evaluate {v[:40]!r} against "
                                                     f"{vt['decoder']}'s table")
            else:
                raise Block("VALUE-TRANSLATION", f"'{name}': operator {op} cannot be carried through "
                                                 f"{vt['decoder']}'s lookup table")
            if not hits:
                out.note("VALUE-OUTSIDE-TABLE", "attention", f"'{name}' value {v!r} matches nothing in "
                                                             f"{vt['decoder']}'s table; 5.0.0 writes no "
                                                             f"{vt['field']} for it")
            keys |= hits
        if keys == set(domain):
            out.note("VALUE-ANY", "info", f"'{name}' {values} holds for every value 5.0.0 can emit; "
                                          "dropped (routing already selects these events)")
            return None
        if not keys:
            raise Block("VALUE-NOT-EMITTED", f"'{name}': none of {values} is in {vt['decoder']}'s table, so "
                                             f"5.0.0 never writes a matching {vt['field']}")
        names = sorted({table[k] for k in keys})
        out.note("VALUE-TRANSLATED", "attention", f"'{name}' {sorted(keys)} -> {vt['field']} {names} "
                                                  f"via {vt['decoder']}'s lookup table")
        return (vt["field"], names[0] if len(names) == 1 else names)

    def _by_event(self, out: Compiled, name: str, values: List[Any], op: str,
                  flavor: Optional[str]) -> Optional[Tuple[str, List[Any], str, Optional[str]]]:
        """(field, values, op, flavor) for a Windows field whose 5.0.0 home depends on the event ID."""
        table = self.t.wazuh4_by_event[name.lower()]
        scope = self._event_scope
        specific = set().union(*(c for c, _f, _l in table if c is not None))
        homes = []
        for codes, field, label in table:
            hit = (scope is None or scope & codes) if codes is not None else \
                  (scope is None or scope - specific)
            if hit:
                homes.append((field, label))
        unknown = scope is not None and scope - specific and not any(c is None for c, _f, _l in table)
        if scope is None and all(label for _c, _f, label in table):
            unknown = False         # the label itself says what the value is
        elif scope is None and all(c is not None for c, _f, _l in table):
            unknown = True
        if not homes or unknown:
            where = "any event ID" if scope is None else f"event ID {sorted(scope)[:4]}"
            raise Block("FIELD-BY-EVENT", f"'{name}': the rule can match {where}, and 5.0.0 is only known to "
                                          f"write this value for events {sorted(specific)[:4]}...")
        if len(homes) > 1:
            raise Block("FIELD-BY-EVENT", f"'{name}': 5.0.0 writes it to {' or '.join(f for f, _l in homes)} "
                                          "depending on the event ID, and the rule does not say which event")
        field, label = homes[0]
        out.note("FIELD-BY-EVENT", "info", f"'{name}' -> '{field}' for the event IDs this rule matches")
        if not label:
            return field, values, op, flavor
        if op == "re" and all(str(v) in (".+", "\\.+") for v in values):
            return field, [label], "contains", None
        if op == "equals":
            return field, [label + str(v) for v in values], "contains", None
        raise Block("FIELD-BY-EVENT", f"'{name}': 5.0.0 packs it into '{field}' as `{label}...`; only an exact "
                                      "value or 'present' can be tested there")

    def _ir_entry(self, out: Compiled, m: FieldMatch, rule: Rule, os_regex: set,
                  wazuh4: bool) -> Optional[Tuple[str, Any]]:
        name = m.field
        values = list(m.values)
        op = {"keyword": "contains"}.get(m.operator, m.operator)
        bare = name[5:] if name.startswith("data.") else name
        low = bare.lower()
        flavor = m.flavor
        if flavor is None and op == "re":
            # Legacy IR without per-condition flavour: fall back to the rule's own record.
            if name in os_regex or (name in ("_keyword", "full_log")
                                    and "pcre2" not in str((rule.raw or {}).get("xml", ""))):
                flavor = "osregex"
            elif "pcre2" in str((rule.raw or {}).get("xml", "")) or (rule.raw or {}).get("os_regex_fields") is not None:
                flavor = "pcre2"
            elif wazuh4 and (rule.raw or {}).get("stock"):
                flavor = None       # stock entry whose dialect could not be recovered
            else:
                flavor = "pcre2"
        if wazuh4 and op == "re" and flavor is None:
            if _dialect_sensitive(values):
                raise Block("FLAVOR-UNKNOWN", f"'{name}': cannot tell whether {values[0][:50]!r} is OS_Regex "
                                              "or PCRE2, and the two read it differently")
            flavor = "pcre2"

        if wazuh4 and rule.origin == "elastalert2" and low.split(".")[0] == "rule":
            raise Block("EA-RULE-REFERENCE", f"it looks for alerts by '{name}'"
                        + (f" {', '.join(values[:5])}" if op == "equals" else ""))
        if wazuh4 and low in META_RULE_FIELDS:
            raise Block("META-RULE-REFERENCE", f"'{name}' tests another rule's metadata; a Wazuh 5 rule "
                                                "evaluates events, not other rules' alerts")
        if wazuh4 and low.startswith("win."):
            if any(_lone_backslash(str(v), op == "re", op) for v in values):
                # ceil(k/2) keeps a lone backslash as one: what the author meant, but not what 4.x did.
                out.note("WIN-BACKSLASH-LONE", "attention",
                         f"'{name}' asks for a single backslash between two characters, but Wazuh 4 stores every "
                         "backslash of a Windows value twice, so this test never matched on Wazuh 4. Wazuh 5 "
                         "stores one, so the converted rule can: check the value says what was meant")
            halved = [_halve_backslashes(v, op == "re") for v in values]
            if halved != values:
                out.note("WIN-BACKSLASH", "info", "Wazuh 4 stores each backslash of a Windows event value "
                                                  "twice; Wazuh 5 decodes the EventXML and stores one, so "
                                                  "backslash pairs in the pattern were halved")
                values = halved
        if wazuh4 and bare in self.t.value_translations:
            return self._translate(out, name, self.t.value_translations[bare], values, op, flavor)
        if wazuh4 and low == "win.system.channel":
            if rule.origin == "elastalert2" and not set(values) <= set(self.t.channel_to_dataset):
                # Matched against the channels 5.0.0 decodes; only a test that picks exactly one is certain.
                rxs = [re.compile(v if op == "re" else {"equals": "^{}$", "contains": "{}", "startswith": "^{}",
                                                        "endswith": "{}$"}.get(op, "^$").format(re.escape(v)), re.I) for v in values]
                found = [c for c in self.t.channel_to_dataset if any(r.search(c) for r in rxs)]
                values = found if len(found) == 1 else values
            return self._channel(out, values)
        if wazuh4 and low == "win.system.providername":
            if op == "re" and flavor == "osregex" and all(v in ("\\.+", "\\.*", ".+") for v in values):
                out.note("PROVIDER-ANY", "info", "Wazuh 4 'any provider' test dropped: every event the "
                                                 "windows integration decodes has one")
                return None
            if not m.negate and self._security_audit and _matches_all(values, op, flavor, SECURITY_PROVIDER):
                out.note("PROVIDER-IMPLIED", "info", f"'{name}' dropped: on the Security channel every event ID "
                                                     f"from {SECURITY_FIRST_ID} up comes from {SECURITY_PROVIDER}")
                return None
            raise Block("FIELD-NOT-EMITTED", f"'{name}': the 5.0.0 windows decoders do not carry "
                                             "System/Provider/@Name into any WCS field (event.provider is "
                                             "filled only from EventData Provider_Name)")
        if wazuh4 and low == "win.system.severityvalue":
            return self._severity(out, values, op)

        if name in ("_keyword", "full_log"):
            # Wazuh 4 runs <match>/<regex> against the log message after the
            # syslog header is stripped. 5.0.0 stores exactly that in `message`
            # (engine replay); event.original is not indexed. An unbound Sigma
            # keyword would instead test every field of every event.
            if self._keyword_field:
                wcs = self._keyword_field
            elif self.t.origin(rule.logsource or {}, _route_groups(rule)) == "windows":
                # 4.x matched the whole eventchannel JSON: "some field contains
                # X", which is what an unbound Sigma keyword means.
                wcs = ""
                out.note("KEYWORD-ALL-FIELDS", "attention", "<match>/<regex> on a Windows event searched the "
                                                            "whole 4.x eventchannel JSON; kept as an unbound "
                                                            "keyword (any field)")
            else:
                wcs = "message"
                out.note("KEYWORD-TO-MESSAGE", "info", "<match>/<regex> bound to `message`, the field 5.0.0 "
                                                       "writes the post-header log text to")
        elif wazuh4 and low in self.t.wazuh4_by_event:
            wcs, values, op, flavor = self._by_event(out, bare, values, op, flavor)
        else:
            wcs, how = self.t.resolve(name, rule.logsource or {}, wazuh4=wazuh4)
            if how == "mapped-ci":
                canonical = self.t.wazuh4_ci[bare.lower()][0]
                out.note("FIELD-CASE", "info", f"'{name}' matched the map entry '{canonical}' ignoring case "
                                               "(Wazuh 4 rules and decoders disagree on casing)")
            if how == "inferred":
                out.note("FIELD-INFERRED", "attention", f"'{name}' mapped to '{wcs}' by inference")
            if how == "derived":
                out.note("FIELD-DERIVED", "attention", f"'{name}' -> '{wcs}' read from the 5.0.0 decoder "
                                                       "source (tools/w5derive.py); not yet confirmed by replay")
            if how == "hashes":
                frags = self._hashes(out, values, rule.logsource or {}, op)
                if len(frags) != 1:
                    raise Block("HASH-AMBIGUOUS", "hash values span several algorithms")
                return next(iter(frags[0].items()))
            if wazuh4 and low == "win.eventdata.initiated":
                vmap = self.t.value_maps.get("Initiated") or {}
                if op != "equals" or not set(values) <= set(vmap):
                    raise Block("VALUE-TRANSLATION", f"'{name}' is stored as a direction; only true or false can be tested")
                values = [vmap[v] for v in values]
            if wazuh4 and low == "win.eventdata.eventtype" and op != "exists":
                ci = (flavor == "pcre2-ci" or (flavor == "osregex" and OSREGEX_CASE_INSENSITIVE)) if op == "re" \
                    else flavor in ("ci", "osmatch")
                wcs, values = _sysmon_event_type(name, values, op, ci, osregex=flavor == "osregex")
                out.note("EVENTTYPE-REWRITTEN", "info", f"Sysmon EventType test rewritten as {wcs} {values}, "
                                                        "the values the 5.0.0 decoder stores")
                return self.match(out, wcs, "equals", values, ci=False)
            if wcs in self.t.not_emitted:
                raise Block("FIELD-NOT-EMITTED", f"'{name}' maps to '{wcs}', which no 5.0.0 decoder "
                                                 f"writes: {self.t.not_emitted[wcs]}")
            if wcs in self.t.partial_fields:
                out.note("PARTIAL-FIELD", "attention", f"'{wcs}': {self.t.partial_fields[wcs]}")
        if op == "re" and wazuh4 and wcs == "event.severity" and \
                self.t.origin(rule.logsource or {}, _route_groups(rule)) in ONE_DIGIT_SEVERITY:
            digits = _single_digits(values)
            if digits is not None:
                out.note("SEVERITY-DIGIT", "attention", "severity pattern written as exact numbers, because the 5.0.0 "
                                                        "decoder stores the one digit of the message code. Read "
                                                        "from the decoder source, not yet confirmed by replay")
                return self.match(out, wcs, "equals", digits, ci=False)
        if op == "re":
            ci = flavor == "osregex" and OSREGEX_CASE_INSENSITIVE or flavor == "pcre2-ci"
            return self.match(out, wcs, "re", values, ci=ci,
                              flavor="osregex" if flavor == "osregex" else "pcre")
        if flavor == "osmatch" or (op == "contains" and name in ("_keyword", "full_log")):
            # OS_Match: case-insensitive substring, ^ / $ anchor an alternative.
            ci = OSREGEX_CASE_INSENSITIVE
            anchored = [(str(v).startswith("^"), str(v).endswith("$") and not str(v).endswith("\\$"))
                        for v in values]
            if any(a or b for a, b in anchored):
                rx = [("^" if a else "") + _lit(str(v)[1 if a else 0:len(str(v)) - (1 if b else 0)], ci)
                      + ("$" if b else "") for v, (a, b) in zip(values, anchored)]
                if any("/" in x for x in rx):
                    # '/' cannot travel inside a backend regex, so keep the anchors as
                    # string operators instead of dropping them (D-conformance-05).
                    shapes = set(anchored)
                    if len(shapes) != 1:
                        # Stock 31516 (`.swp$`, `/.ssh`): a regex keeps each anchor; '/' goes in as
                        # SLASH_SAFE, which backend_safe notes (it also admits a backslash).
                        if wcs and self.t.wcs_type(wcs)[0] not in STRING_TYPES:
                            raise Block("OSMATCH-MIXED-ANCHORS", "OS_Match alternatives containing '/' mix "
                                                                 "anchored and unanchored forms on a "
                                                                 "non-text field")
                        return (f"{wcs}|re" if wcs else "|re"), [re.sub(r"(?<!\\)/", r"\\/", x) for x in rx]
                    a, b = shapes.pop()
                    sop = "equals" if a and b else "startswith" if a else "endswith" if b else "contains"
                    return self.match(out, wcs, sop, [str(v)[1 if a else 0:len(str(v)) - (1 if b else 0)]
                                                     for v in values], ci=ci)
                key = f"{wcs}|re" if wcs else "|re"
                if wcs:
                    ftype, _ = self.t.wcs_type(wcs)
                    if ftype and ftype not in STRING_TYPES:
                        if all(a and b for a, b in anchored):
                            return self.match(out, wcs, "equals", [str(v)[1:-1] for v in values], ci=False)
                        if wcs == "http.response.status_code" and all(
                                a and re.fullmatch(r"\^[1-5]\d{0,2}\$?", str(v)) for v, (a, _b) in zip(values, anchored)):
                            # HTTP status codes are three digits, so `^4` is exactly 400-499.
                            spans = []
                            for v in values:
                                prefix = str(v).strip("^$")
                                scale = 10 ** (3 - len(prefix))
                                spans.append((int(prefix) * scale, (int(prefix) + 1) * scale - 1))
                            spans.sort()
                            if all(b[0] <= a[1] + 1 for a, b in zip(spans, spans[1:])):
                                out.note("STATUS-PREFIX-RANGE", "info", f"OS_Match {values} on a 3-digit HTTP "
                                                                        "status rewritten as a numeric range")
                                return "__range__", (wcs, spans[0][0], max(hi for _, hi in spans))
                        raise Block("TYPE-MISMATCH", f"OS_Match pattern on '{wcs}' ({ftype}); only exact "
                                                     "values are queryable")
                return key, rx if len(rx) > 1 else rx[0]
            return self.match(out, wcs, "contains", values, ci=ci)
        return self.match(out, wcs, op, values, ci=flavor == "ci")

    def _channel(self, out: Compiled, values: List[str]) -> Tuple[str, Any]:
        datasets = []
        for v in values:
            for branch in _split_top_alternation(str(v)):
                chan = branch.strip("^$").replace("\\", "")
                if chan not in self.t.channel_to_dataset:
                    raise Block("CHANNEL-UNMAPPED", f"channel '{chan}' has no verified event.dataset value")
                ds = self.t.channel_to_dataset[chan]
                if ds not in datasets:
                    datasets.append(ds)
        out.note("CHANNEL-TO-DATASET", "info", "Wazuh 4 channel test rewritten as event.dataset, the field "
                                               "the 5.0.0 windows decoders write the channel to")
        return self.match(out, "event.dataset", "equals", datasets, ci=False)

    def _check_message_scope(self, det: Dict[str, Any], rule: Rule) -> None:
        """Block a text match on a source whose 5.0.0 events carry no `message` (F-067).

        The raw line survives only in event.original, which is not indexed. A required test
        never matches there; a negated one never excludes. `verified.no_message` lists the
        integrations and integration/dataset pairs, from the engine replay.
        """
        uses = [n for n, sel in det.items() if isinstance(sel, dict)
                and any(k.split("|")[0] in ("message", "") for k in sel)]
        if not uses:
            return
        must = [n for n in uses if not n.startswith("parent_")]
        parents = {n.split("_not_")[0] for n in det if n.startswith("parent_")}
        if not must and not parents <= {n.split("_not_")[0] for n in uses}:
            return          # another parent alternative still works without the text
        try:
            product = self.t.origin(rule.logsource or {}, _route_groups(rule))
        except Block:
            return          # reported by the route itself
        datasets = {v for sel in det.values() if isinstance(sel, dict) for k, vs in sel.items()
                    if k == "event.dataset" for v in (vs if isinstance(vs, list) else [vs])}
        if not datasets and product == "apache-http":
            access = (rule.logsource or {}).get("category") == "web-log" or (
                (rule.logsource or {}).get("decoder") == "web-accesslog") or (
                not (rule.logsource or {}).get("decoder") and "accesslog" in (rule.groups or []))
            datasets = {"apache-access"} if access else set()
        dead = set((self.t.verified or {}).get("no_message") or [])
        if product in dead or (datasets and all(f"{product}/{d}" in dead for d in datasets)):
            where = product if product in dead else ", ".join(f"{product}/{d}" for d in sorted(datasets))
            raise Block("MESSAGE-NOT-EMITTED", f"the rule tests the log text, but 5.0.0 writes no `message` for "
                                               f"{where} events and event.original is not searchable")

    def _check_outcome_scope(self, det: Dict[str, Any]) -> None:
        """event.outcome is only written for some event.datasets (verified.outcome_datasets).

        Precision batch 397: 61071 (MSSQL logon failure, Application) required outcome
        failure, but the 5.0.0 engine emits "unknown" there, so it could never fire.
        """
        ok = set((self.t.verified or {}).get("outcome_datasets") or [])
        outcome, datasets = False, set()
        for name, sel in det.items():
            if not isinstance(sel, dict):
                continue
            for k, v in sel.items():
                base = k.split("|")[0]
                if base == "event.outcome":
                    outcome = True
                elif base == "event.dataset":
                    datasets |= set(v if isinstance(v, list) else [v])
        if outcome and datasets and not datasets <= ok:
            raise Block("OUTCOME-NOT-EMITTED", f"event.outcome is tested for dataset(s) {sorted(datasets - ok)}, "
                                               "where the 5.0.0 decoder does not write the audit result "
                                               "(observed 'unknown'); the rule would never fire")

    def _severity(self, out: Compiled, values: List[str], op: str) -> Tuple[str, Any]:
        """win.system.severityValue -> log.level (lower-case) or event.outcome (audit result)."""
        outcome, level = [], []
        for v in values:
            for branch in (_split_top_alternation(str(v)) if op == "re" else [str(v)]):
                lit = branch.strip("^$")
                if not re.fullmatch(r"[A-Za-z_]+", lit):
                    raise Block("SEVERITY-PATTERN", f"severityValue pattern '{branch}' is not a plain value")
                key = lit.lower()
                if key in ("audit_failure", "failure"):
                    outcome.append("failure")
                elif key in ("audit_success", "success"):
                    outcome.append("success")
                else:
                    level.append(key)
        if outcome and level:
            raise Block("SEVERITY-MIXED", "one severityValue test mixes audit results and log levels")
        out.note("SEVERITY-REWRITE", "info", "Wazuh 4 severityValue rewritten: AUDIT_SUCCESS/FAILURE -> "
                                             "event.outcome, other values -> log.level (lower-case)")
        if outcome:
            vals = list(dict.fromkeys(outcome))
            return self.match(out, "event.outcome", "equals", vals, ci=False)
        vals = list(dict.fromkeys(level))
        return self.match(out, "log.level", "equals", vals, ci=False)


# Wazuh 4 fields that describe another rule's alert rather than the event.
META_RULE_FIELDS = {"rule.mitre.id", "rule.mitre.technique", "rule.mitre.tactic", "rule.id",
                    "rule.groups", "rule.level", "rule.description"}

# Characters whose meaning differs between OS_Regex and PCRE2.
_DIALECT_SENSITIVE = re.compile(r"\\[.wWsSdDp]|(?<!\\)\.|\\\(|\\\)")


def _dialect_sensitive(values: Sequence[str]) -> bool:
    return any(_DIALECT_SENSITIVE.search(str(v)) or "." in str(v) for v in values)


_FIXED = re.compile(r"[\w: -]")


def _lone_backslash(value: str, is_pattern: bool, op: str) -> bool:
    """An odd run of literal backslashes held between two fixed characters.

    4.x stores every backslash of a Windows value twice, so such a run can never match there
    (`C:\\Program`), while one with a free side can (`\\cmd.exe` matches the second of the pair).
    """
    if is_pattern:
        for m in re.finditer(r"(?:\\\\)+", value):          # `\\` is one literal backslash
            i, j = m.span()
            if (j - i) // 2 % 2 == 0 or i == 0 or j >= len(value) or value[j] == '"' or value[j:j + 2] == '\\"':
                continue            # even, at an edge, or 4.x's escape of a quote
            left = value[i - 1]
            # a one-character class (`[Cc]`) is as fixed as a letter
            right_fixed = _FIXED.fullmatch(value[j]) or value[j] == "[" or \
                (value[j] == "\\" and value[j + 1:j + 2] in (":", ".", " ", "-"))
            if (_FIXED.fullmatch(left) or left == "]") and (i < 2 or value[i - 2] != "\\") and right_fixed:
                return True
        return False
    for m in re.finditer(r"\\+", value):
        i, j = m.span()
        if (j - i) % 2 == 0 or value[j:j + 1] == '"':
            continue
        left_free = i == 0 and op in ("contains", "endswith")
        right_free = j == len(value) and op in ("contains", "startswith")
        if not left_free and not right_free:
            return True
    return False


def _halve_backslashes(value: str, is_pattern: bool) -> str:
    """Undo Wazuh 4's escaping of eventchannel values: `\\` for a backslash, `\"` for a quote.

    Checked on real 4.x alerts: every quote in a Windows value is stored as `\"` (281 of 281), and
    866 of 867 odd backslash runs end at a quote. In a pattern a literal backslash is the
    two-character token `\\\\`; a run of k such tokens becomes ceil(k/2), or (k-1)/2 when it is the
    escape of a following quote. In a literal, a run of r backslash characters likewise.
    """
    out, i, n = [], 0, len(value)
    while i < n:
        if value[i] == "\\":
            if is_pattern:
                if i + 1 < n and value[i + 1] == "\\":
                    k = 0
                    while value[i:i + 2] == "\\\\":
                        k += 1
                        i += 2
                    quote = value[i:i + 1] == '"' or value[i:i + 2] == '\\"'
                    out.append("\\\\" * ((k - 1) // 2 if quote and k % 2 else (k + 1) // 2))
                    continue
                out.append(value[i:i + 2])
                i += 2
                continue
            r = 0
            while i < n and value[i] == "\\":
                r += 1
                i += 1
            quote = value[i:i + 1] == '"'
            out.append("\\" * ((r - 1) // 2 if quote and r % 2 else (r + 1) // 2))
            continue
        out.append(value[i])
        i += 1
    return "".join(out)


# Wazuh 4's OS_Match / OS_Regex compare through a lower-casing character map,
# so <match>, <regex> and <field> without type="pcre2" are case-insensitive.
# pcre2 is case-sensitive unless the pattern says (?i). Set at import from
# config if the analyst has evidence otherwise.
OSREGEX_CASE_INSENSITIVE = True


def _w4_level(level: int) -> str:
    if level <= 3:
        return "informational"
    if level <= 6:
        return "low"
    if level <= 9:
        return "medium"
    if level <= 12:
        return "high"
    return "critical"


_COMPLIANCE_PREFIX = [("pci_dss_", "pci_dss"), ("gdpr_", "gdpr"), ("hipaa_", "hipaa"),
                      ("nist_800_53_", "nist_800_53"), ("tsc_", "tsc"), ("nist_800_171_", "nist_800_171")]


def _w4_compliance(groups: Sequence[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for group in groups or []:
        for prefix, key in _COMPLIANCE_PREFIX:
            if group.startswith(prefix):
                req = group[len(prefix):]
                if key == "nist_800_53":
                    req = re.sub(r"^([A-Z]{2})\.(\d+)", r"\1-\2", req)
                out.setdefault(key, [])
                if req not in out[key]:
                    out[key].append(req)
                break
    return out


def _provenance(rule: Rule, source_format: str) -> str:
    lines = [f"Converted from {source_format} rule {rule.id or rule.title} by SigmaForge 4."]
    if (rule.raw or {}).get("folded_parents"):
        lines.append("Parent conditions folded in from: " + ", ".join(rule.raw["folded_parents"]) + ".")
    if source_format == "wazuh-xml":
        lines.append(f"Wazuh 4 level {rule.level}.")
        # Round 3 §1.1: keep the 4.x chain so a downstream dedup (or the analyst) can collapse a
        # parent + child pair that both alert in 5.x into the one alert 4.x gave.
        raw = rule.raw or {}
        parents = [p.strip() for p in str(rule.parent_sid or "").replace(",", " ").split() if p.strip()]
        if parents:
            lines.append("Wazuh 4 parent rule: " + ", ".join(parents) + ".")
        if raw.get("parent_group") or getattr(rule, "parent_group", None):
            lines.append(f"Wazuh 4 parent group: {raw.get('parent_group') or rule.parent_group}.")
    return " ".join(lines)


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except (ValueError, TypeError):
        return False


# ------------------------------------------------ minimal condition algebra


def _parse(cond: str, names: List[str]):
    tokens = re.findall(r"\(|\)|[^\s()]+", cond)
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take():
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def expr():
        items = [term()]
        while peek() and peek().lower() == "or":
            take()
            items.append(term())
        return items[0] if len(items) == 1 else ("or", items)

    def term():
        items = [factor()]
        while peek() and peek().lower() == "and":
            take()
            items.append(factor())
        return items[0] if len(items) == 1 else ("and", items)

    def factor():
        tok = peek()
        if tok is None:
            raise Block("CONDITION-SYNTAX", f"unexpected end of condition: {cond}")
        if tok.lower() == "not":
            take()
            return ("not", factor())
        if tok == "(":
            take()
            node = expr()
            if take() != ")":
                raise Block("CONDITION-SYNTAX", f"unbalanced parentheses: {cond}")
            return node
        if tok.lower() in ("1", "any", "all") and pos[0] + 1 < len(tokens) and tokens[pos[0] + 1].lower() == "of":
            quant = take().lower()
            take()
            pattern = take()
            matched = [n for n in names if pattern == "them" or fnmatch.fnmatchcase(n, pattern)]
            if not matched:
                raise Block("CONDITION-SYNTAX", f"'{quant} of {pattern}' matches no selection")
            idents = [("ident", n) for n in matched]
            if len(idents) == 1:
                return idents[0]
            return ("and" if quant == "all" else "or", idents)
        take()
        if tok not in names:
            raise Block("CONDITION-SYNTAX", f"condition names '{tok}', which is not a selection")
        return ("ident", tok)

    tree = expr()
    if peek() is not None:
        raise Block("CONDITION-SYNTAX", f"trailing tokens in condition: {cond}")
    return tree


def _subst(node, expand):
    kind = node[0]
    if kind == "ident" and node[1] in expand:
        return ("and", [node] + [("ident", h) for h in expand[node[1]]])
    if kind == "not":
        return ("not", _subst(node[1], expand))
    if kind in ("and", "or"):
        return (kind, [_subst(c, expand) for c in node[1]])
    return node


def _push_not(node, neg=False):
    kind = node[0]
    if kind == "ident":
        return ("not", node) if neg else node
    if kind == "not":
        return _push_not(node[1], not neg)
    flipped = {"and": "or", "or": "and"}[kind] if neg else kind
    return (flipped, [_push_not(c, neg) for c in node[1]])


def _render(node, top=True) -> str:
    kind = node[0]
    if kind == "ident":
        return node[1]
    if kind == "not":
        return "not " + _render(node[1], False)
    joined = f" {kind} ".join(_render(c, False) for c in node[1])
    return joined if top else f"({joined})"


# ------------------------------------------------------------- preflight


def preflight(doc: Dict[str, Any], target: W5Target) -> List[str]:
    """Reproduce what the Content Manager rejects, so a rule that passes here
    is a rule that loads."""
    problems: List[str] = []
    meta = doc.get("metadata") or {}
    if not meta.get("title"):
        problems.append("metadata.title is required")
    if doc.get("status") not in STATUSES:
        problems.append(f"status must be one of {STATUSES}")
    if doc.get("level") not in LEVELS:
        problems.append(f"level must be one of {LEVELS}")
    product = (doc.get("logsource") or {}).get("product", "")
    if not product:
        problems.append("logsource.product is required")
    elif PRODUCT_FORBIDDEN.search(product):
        problems.append(f"logsource.product '{product}' contains a space or one of \\ / : * ? \" < > |")
    det = doc.get("detection") or {}
    if "condition" not in det or len(det) < 2:
        problems.append("detection needs a condition and at least one selection")
    for name, sel in det.items():
        if name == "condition":
            continue
        for item in (sel if isinstance(sel, list) else [sel]):
            if not isinstance(item, dict):
                continue
            for key, value in item.items():
                fld, *mods = key.split("|")
                for mod in mods:
                    if mod not in SUPPORTED_MODIFIERS:
                        problems.append(f"{name}: modifier '|{mod}' is not registered")
                if fld and fld not in target.wcs:
                    problems.append(f"{name}: field '{fld}' is not in WCS")
                if "re" in mods:
                    for rx in (value if isinstance(value, list) else [value]):
                        if _regex_cost(str(rx)) > MAX_REGEX:
                            problems.append(f"{name}: a regex of {len(str(rx))} characters; "
                                            f"the server allows {MAX_REGEX}")
                        if "/" in str(rx).replace(SLASH_SAFE, ""):
                            problems.append(f"{name}: '/' inside a regex breaks the query "
                                            f"(only {SLASH_SAFE} carries it, VM batch 107)")
    return problems


# ------------------------------------------------------------------ driver


def _silent_in_4x(rule: Any) -> bool:
    """The rule matches in 4.x but never produces an alert: level 0, noalert="1" (e.g. local
    100100) or <options>no_log</options> (31530, the base of the "too many POSTs" frequency
    rule: precision batch 400, 200x)."""
    opts = {o.strip() for o in (getattr(rule, "options", None) or []) for o in str(o).split(",")}
    return rule.level == 0 or "noalert" in opts or "no_log" in opts


_APACHE22 = re.compile(r"^\^\[(error|warn|notice)\]$")
_APACHE24 = re.compile(r"^\[\\S([*+]):(error|warn|notice|info)\]$")


def _apache_header(conds: Sequence[Any]) -> List[List[Any]]:
    """Text tests on the Apache error log header, as tests on the fields 5.0.0 puts it in (F-073).

    4.x searched `[error] [client 192.0.2.7] text` (2.2) or `[date] [core:error] [pid 9] ...` (2.4).
    5.0.0 keeps only the text in `message`; level and module go to log.level / log.logger. The 4.x
    `id` is the AHnnnnn code, which now opens the message. Returns alternatives: a 2.4 header with
    an empty module is garbled by the decoder into log.level ":error] [pid 9", so it is read there.
    """
    paths: List[List[Any]] = [[]]

    def both(*ms: Any) -> None:
        for p in paths:
            p.extend(ms)

    for m in conds:
        values = [str(v).strip() for v in m.values]
        text = m.field == "_keyword"
        old = [_APACHE22.match(v) for v in values] if text else [None]
        new = [_APACHE24.match(v) for v in values] if text else [None]
        if text and all(old) and not m.negate:
            both(FieldMatch(field="apache.level", operator="equals", values=[x[1] for x in old]),
                 FieldMatch(field="apache.module", operator="exists", values=[False]))
        elif text and all(new) and len(new) == 1 and not m.negate:
            level = new[0][2]
            plain = [FieldMatch(field="apache.level", operator="equals", values=[level]),
                     FieldMatch(field="apache.module", operator="exists", values=[True])]
            if new[0][1] == "*":
                garbled = [FieldMatch(field="apache.level", operator="startswith", values=[f":{level}]"])]
                paths = [p + extra for p in paths for extra in (plain, garbled)]
            else:
                both(*plain)
        elif m.field == "id" and m.flavor == "osmatch" and all(re.fullmatch(r"AH\d+", v) for v in values):
            both(FieldMatch(field="_keyword", operator="re", negate=m.negate, source_field="id", flavor="osregex",
                            values=[p + v + r"\S*: " for v in values for p in (r"^\S*", r"[client \S+] \S*")]))
        elif text and any(v.startswith("] ") for v in values):
            new_m = copy.copy(m)        # `] ipa:` = the text right after the header, now the start
            new_m.values = list(m.values) + ["^" + v[2:] for v in values if v.startswith("] ")]
            both(new_m)
        elif text and any(v.startswith(("^", "[")) for v in values):
            raise Block("MESSAGE-HEADER-STRIPPED", f"{values[0][:50]!r} tests the Apache error log header, which "
                                                   "5.0.0 removes from `message`")
        else:
            both(m)
    return paths


def _split_apache(rule: Rule) -> Rule:
    """Apply _apache_header to a rule and to each parent alternative that reads the Apache error log."""
    raw = rule.raw or {}
    alts = raw.get("parent_alternatives") or []
    srcs = list(raw.get("parent_sources") or [{}] * len(alts))
    own = (rule.logsource or {}).get("decoder") == "apache-errorlog"
    reads = [(s.get("decoder") or (rule.logsource or {}).get("decoder")) == "apache-errorlog" for s in srcs]
    if not own and not any(reads):
        return rule
    rule = copy.copy(rule)
    rule.raw = raw = dict(raw)
    new_alts: List[List[Any]] = []
    new_srcs: List[Dict[str, str]] = []
    for alt, src, hit in zip(alts, srcs, reads):
        for path in (_apache_header(alt) if hit else [alt]):
            new_alts.append(path)
            new_srcs.append(src)
    if own:
        paths = _apache_header(rule.conditions)
        if len(paths) == 1:
            rule.conditions = paths[0]
        elif new_alts:
            raise Block("MESSAGE-HEADER-STRIPPED", "header test next to several parents")
        else:
            shared = [m for m in paths[0] if all(any(m is x for x in p) for p in paths[1:])]
            rule.conditions = shared
            new_alts = [[m for m in p if not any(m is s for s in shared)] for p in paths]
            new_srcs = [{"decoder": "apache-errorlog"}] * len(paths)
    if new_alts:
        raw["parent_alternatives"], raw["parent_sources"] = new_alts, new_srcs
    return rule


_AGENT_LOCATION = re.compile(r"^\^\\\(\(?([A-Za-z0-9_.|-]+)\)?\\\)$")


def _split_location(rule: Rule) -> Rule:
    """`<location>` and osquery's pack, as 5.0.0 carries them (F-074).

    4.x location is `(agent) ip->source`; 5.0.0 keeps only the source, and the agent is its own
    field. `osquery$` just says "an osquery result": the osquery integration is that test.
    """
    alts = (rule.raw or {}).get("parent_alternatives") or []
    if not any(m.field in ("location", "osquery.pack") for c in [rule.conditions, *alts] for m in c):
        return rule

    def one(conds: Sequence[Any]) -> Tuple[List[Any], bool]:
        out: List[Any] = []
        osquery = False
        for m in conds:
            values = [str(v).strip() for v in m.values]
            agents = [_AGENT_LOCATION.match(v) for v in values]
            if m.field == "osquery.pack":
                # The 4.x agent cut the pack out of `pack_<pack>_<query>`; `name` still holds it.
                packs = [re.fullmatch(r"\^([A-Za-z0-9-]+)\$", v) for v in values]
                if m.negate or not all(packs):
                    raise Block("FIELD-UNSUPPORTED", "osquery.pack is only readable as an exact pack name")
                out.append(FieldMatch(field="osquery.name", operator="re", flavor="osregex",
                                      values=[f"^pack_{p[1]}_" for p in packs]))
            elif m.field != "location":
                out.append(m)
            elif not m.negate and values in (["osquery$"], ["osquery"]):
                osquery = True
            elif m.flavor == "pcre2" and all(agents):
                out.append(FieldMatch(field="agent.name", operator="equals", negate=m.negate,
                                      values=[n for a in agents for n in a[1].split("|")]))
            elif any(v.startswith("^") for v in values):
                raise Block("LOCATION-ANCHORED", f"<location>{values[0][:50]}</location> is anchored on 4.x's "
                                                 "`(agent) ip->` prefix, which 5.0.0 does not store")
            else:
                out.append(m)
        if osquery and not any(m.field == "osquery.name" for m in out):
            out.append(FieldMatch(field="osquery.name", operator="exists", values=[True]))
        return out, osquery

    rule = copy.copy(rule)
    rule.conditions, is_osquery = one(rule.conditions)
    if is_osquery:
        rule.logsource = {"integration5": "osquery"}
    if alts:
        rule.raw = {**rule.raw, "parent_alternatives": [one(a)[0] for a in alts]}
    return rule


_PREFIX_LOOKAHEAD = re.compile(r"^\^([A-Za-z0-9_-]+)\(\?!([A-Za-z0-9_-]+)\)([^|]*)$")


def _split_lookahead(rule: Rule) -> Rule:
    """`^P(?!L)R` is `^PR` and not `^PL`, exactly, when P and L are literal text and R has no
    alternation: both tests look at the same spot. Lucene has no lookahead."""
    def one(conds: Sequence[Any]) -> List[Any]:
        out: List[Any] = []
        for m in conds:
            hit = _PREFIX_LOOKAHEAD.match(str(m.values[0])) if (
                m.operator == "re" and m.flavor == "pcre2" and not m.negate and len(m.values) == 1) else None
            if not hit:
                out.append(m)
                continue
            for value, negate in ((f"^{hit[1]}{hit[3]}", False), (f"^{hit[1]}{hit[2]}", True)):
                new = copy.copy(m)
                new.values, new.negate = [value], negate
                out.append(new)
        return out
    alts = (rule.raw or {}).get("parent_alternatives") or []
    if not any("(?!" in str(v) for c in [rule.conditions, *alts] for m in c for v in m.values):
        return rule
    rule = copy.copy(rule)
    rule.conditions = one(rule.conditions)
    if alts:
        rule.raw = {**rule.raw, "parent_alternatives": [one(a) for a in alts]}
    return rule


def _rewrite_fields(rule: Rule, target: W5Target) -> Rule:
    """Apply `wazuh4_rewrites` to a rule's conditions and its parents' (F-070)."""
    def rewrite(conds: Sequence[Any]) -> List[Any]:
        out: List[Any] = []
        for m in conds:
            how = target.wazuh4_rewrites.get(m.field)
            if not how or m.negate:
                out.append(m)           # a negated one stays and is reported as unmapped
                continue
            new = copy.copy(m)
            new.field = how["field"]
            if how.get("rtrim"):
                new.values = [re.sub(r"[ ]+\$(?=\||$)", "$", str(v)) for v in m.values]
            out.append(new)
            for fld, vals in (how.get("and") or {}).items():
                out.append(FieldMatch(field=fld, operator="equals", values=list(vals)))
        return out
    try:
        rule = _split_apache(_split_location(_split_lookahead(rule)))
    except Block as exc:
        rule = copy.copy(rule)
        rule.raw = {**(rule.raw or {}), "rewrite_block": (exc.code, str(exc))}
        return rule
    alts = (rule.raw or {}).get("parent_alternatives") or []
    if not any(m.field in target.wazuh4_rewrites for c in [rule.conditions, *alts] for m in c):
        return rule
    rule = copy.copy(rule)
    rule.conditions = rewrite(rule.conditions)
    rule.raw = dict(rule.raw or {})
    if alts:
        rule.raw["parent_alternatives"] = [rewrite(a) for a in alts]
    return rule


def _cond_key(m: Any) -> tuple:
    return (m.field, m.operator, tuple(map(str, m.values)), bool(m.negate))


def fold_with_stock(rules: List[Rule], stock: Any) -> Tuple[List[Rule], List[Rule]]:
    """(rules with their parents folded in, folded stock rules that silence them)."""
    from . import inherit
    scope = stock.scope_for(rules)
    quiet = stock.silencers_for(rules)
    folded = inherit.fold_parents(rules, scope=scope).rules
    if not quiet:
        return folded, []
    known = {str(r.id) for r in quiet} | {str(r.id) for r in rules}
    more = [r for r in stock.scope_for(quiet) if str(r.id) not in known]
    return folded, inherit.fold_parents(quiet, scope=list(rules) + more).rules


def _level0_exceptions(items: List[Tuple[str, Any, str]],
                       child_alerts: str = "both") -> Dict[str, List[Tuple[str, Any]]]:
    """Level-0 children that silence an alerting parent (Wazuh 4 exceptions).

    In 4.x a matching child takes the event; a level-0 child therefore means
    "parent, except when these conditions hold" (61619 silences 61618 for
    svchost.exe started by services.exe). 5.x evaluates every rule on its own,
    so without this the parent fires on everything the child used to absorb
    (precision batch 300: 61618 at 125x the 4.x rate).
    child_alerts="deepest" also folds ALERTING children: in 4.x only the deepest
    matching rule alerts (60122 takes a 4625 event; its parent 60105 does not
    alert), whereas 5.x alerts on both (precision batch 341: 60105 at 480x).
    "both" (default) keeps the 5.x behaviour: the parent alert stays, as a
    second, broader alert alongside the child's.
    Returns parent id -> [(child id, own conditions | None if not foldable)].
    """
    rules = {str(r.id): r for fmt, r, _ in items if fmt == "wazuh-xml" and getattr(r, "id", None)}
    out: Dict[str, List[Tuple[str, Any]]] = {}

    def above(rule: Any) -> List[str]:
        """Every if_sid ancestor. A silent rule takes the event from all of them, not only
        from its direct parent: a level 0 rule under 92205 under 92203 leaves 92203 silent
        too (F-065). Conditions are folded, so `c minus ancestor` is the whole path between."""
        found: List[str] = []
        todo = [rule]
        while todo:
            r = todo.pop()
            for p in str(r.parent_sid or "").replace(",", " ").split():
                if p not in found and p != str(rule.id):
                    found.append(p)
                    if p in rules:
                        todo.append(rules[p])
        return found

    for cid, c in rules.items():
        if not c.parent_sid or (not _silent_in_4x(c) and child_alerts != "deepest"):
            continue
        for pid in above(c):
            parent = rules.get(pid)
            if parent is None or _silent_in_4x(parent):
                continue
            own = [m for m in c.conditions if m not in parent.conditions]
            foldable = (own and any(not m.negate for m in c.conditions)
                        and not (c.raw or {}).get("unhandled_tags") and not (c.raw or {}).get("ancestor_narrowing")
                        and not (c.correlation and (c.correlation.frequency or c.correlation.if_matched_sid
                                                    or c.correlation.if_matched_group)))
            if not foldable:
                out.setdefault(pid, []).append((cid, None))
                continue
            # A silent rule with several parents takes the event only on a path through this
            # one: without that path's own tests it would silence more than 4.x does (F-068).
            alts = (c.raw or {}).get("parent_alternatives") or []
            have = {_cond_key(m) for m in parent.conditions}
            paths = [a for a in alts if have <= {_cond_key(m) for m in a}] \
                if alts and not (parent.raw or {}).get("parent_alternatives") else []
            for a in paths or [[]]:
                extra = [m for m in a if _cond_key(m) not in have]
                out.setdefault(pid, []).append((cid, extra + own))
    return out


def compile_all(items: List[Tuple[str, Any, str]], target: W5Target, case: str = "fold",
                unbound_match: str = "message", child_alerts: str = "both",
                silencers: Sequence[Rule] = ()) -> List[Compiled]:
    """items: (source_format, payload, label). payload is a Sigma dict or a Rule.

    silencers: rules that are not converted but keep a converted one quiet (fold_with_stock)."""
    if child_alerts not in ("both", "deepest"):
        raise ValueError(f"child_alerts must be 'both' or 'deepest', not {child_alerts!r}")
    compiler = Compiler(target, case=case, unbound_match=unbound_match)
    items = [(f, _rewrite_fields(r, target) if f == "wazuh-xml" else r, label) for f, r, label in items]
    quiet = [("wazuh-xml", _rewrite_fields(r, target), str(r.id)) for r in silencers]
    compiler.exceptions = _level0_exceptions(items + quiet, child_alerts)
    results: List[Compiled] = []
    titles: Dict[str, int] = {}
    for fmt, payload, label in items:
        try:
            res = compiler.from_sigma(payload, label) if fmt == "sigma" else compiler.from_rule(payload, fmt)
        except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError) as exc:
            # One rule of a shape nobody expected must not cost the other 4,000.
            res = Compiled(label, fmt, problems=[f"INPUT-MALFORMED: the rule has a value of the wrong kind "
                                                 f"({type(exc).__name__}: {exc})"])
        if res.doc is not None and not res.skipped:
            title = res.doc["metadata"]["title"]
            if title in titles:
                titles[title] += 1
                res.doc["metadata"]["title"] = f"{title} ({res.label})"
                res.note("TITLE-DEDUPED", "info", "title made unique: Content Manager rejects duplicates in a space")
            else:
                titles[title] = 1
            res.problems += preflight(res.doc, target)
        results.append(res)
    return results
