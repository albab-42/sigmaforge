"""Change rules on purpose: create, edit, disable, enable and delete them, then save or download the files.

Nothing changes by accident. Every change is first checked against the whole loaded ruleset and shown as a
diff (`plan`). It is only made when the same request comes back with the file versions it was checked against
and `confirm` (`apply`), so a stale page or a double click cannot change a file nobody looked at. A change that
would break a rule, or leave rules that depend on another pointing at nothing, is refused rather than warned
about. Changes stay in SigmaForge until they are saved, which writes a backup of each file first and refuses a
file that changed on disk since it was read.

Wazuh 4 rule files are changed as text, one rule at a time: comments, variables and layout around a rule stay
as they were. Other formats are changed a whole file at a time.
"""

from __future__ import annotations

import datetime as dt
import difflib
import hashlib
import io
import os
import posixpath
import re
import tempfile
import textwrap
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .lint import lint
from .service import DiskFile, RuleFile, Workspace

MAX_RULE_ID = 999999
PLACEHOLDER = "REPLACE_ME"
DISABLED = "<!-- sigmaforge:disabled"
# "--" cannot appear inside an XML comment. A disabled rule keeps its text with each "--" written as this,
# and gets it back when enabled. A rule that already holds this text is not disabled this way.
DASHES = "-&#x2D;"

_TOKENS = re.compile(r"<!--.*?-->|<rule\b[^>]*>|</rule\s*>", re.S)
_ID = re.compile(r"""\bid\s*=\s*["']([^"']*)["']""")
_GROUP_END = re.compile(r"</group\s*>")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


class Refused(ValueError):
    """A request that cannot be carried out as asked. The message says why, in words for the person."""


@dataclass
class Span:
    rule_id: str
    start: int
    end: int
    disabled: bool = False


def spans(text: str) -> List[Span]:
    """Where each rule sits in a Wazuh 4 file, in order, including rules SigmaForge disabled."""
    found: List[Span] = []
    opened: Optional[Tuple[str, int]] = None
    for m in _TOKENS.finditer(text):
        token = m.group(0)
        if token.startswith("<!--"):
            if opened is None and token.startswith(DISABLED):
                found.append(Span(_attr_id(token), m.start(), m.end(), True))
            continue
        if token.startswith("</"):
            if opened is not None:
                found.append(Span(opened[0], opened[1], m.end()))
                opened = None
        else:
            opened = (_attr_id(token), m.start())
    return found


def _attr_id(tag: str) -> str:
    m = _ID.search(tag)
    return m.group(1).strip() if m else ""


def _line_start(text: str, pos: int) -> int:
    return text.rfind("\n", 0, pos) + 1


def _indent_at(text: str, pos: int) -> str:
    start = _line_start(text, pos)
    head = text[start:pos]
    return head if not head.strip() else ""


def _reindent(snippet: str, indent: str) -> str:
    """The rule laid out at `indent`: its closing tag lines up with its opening tag, as Wazuh's files have it."""
    lines = snippet.strip("\n").split("\n")
    if len(lines) == 1:
        return lines[0].strip()
    last = lines[-1]
    base = last[:len(last) - len(last.lstrip())]
    out = [lines[0].strip()]
    for line in lines[1:]:
        if not line.strip():
            out.append("")
            continue
        body = line[len(base):] if line.startswith(base) else line.lstrip(" \t")
        out.append(indent + body)
    return "\n".join(out)


def disable_text(rule_text: str, rule_id: str, when: str, indent: str = "") -> str:
    if DASHES in rule_text:
        raise Refused(f"Rule {rule_id} holds the text {DASHES}, so SigmaForge cannot disable it as a comment. "
                      "Set its level to 0 instead: it then stops alerting and the rules after it keep working.")
    return f'{DISABLED} id="{rule_id}" on="{when}"\n{indent}{rule_text.replace("--", DASHES)}\n{indent}-->'


def enable_text(comment: str) -> str:
    body = comment[comment.index("\n") + 1:comment.rindex("-->")].rstrip(" \t\n").lstrip(" \t")
    return body.replace(DASHES, "--")


# --------------------------------------------------------------------------- one change


@dataclass
class Change:
    number: int
    summary: str
    at: str
    before: Dict[str, Optional[str]]          # file key -> text before; None: the file did not exist
    after: Dict[str, str]
    rule_id: str = ""


@dataclass
class Plan:
    """What a request would do, and whether it may."""

    summary: str
    after: Dict[str, str] = field(default_factory=dict)       # file key -> new text
    new_files: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    rule_id: str = ""

    @property
    def ok(self) -> bool:
        return not self.errors


def _sha(text: Optional[str]) -> str:
    return hashlib.sha256((text if text is not None else "\0none").encode("utf-8")).hexdigest()[:16]


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


class Editor:
    """All changes to a workspace go through here."""

    def __init__(self, workspace: Workspace):
        self.ws = workspace

    # ------------------------------------------------------------------ reading
    def entry(self, key: str) -> RuleFile:
        entry = self.ws.files.get(key)
        if entry is None:
            raise Refused(f"{key} is not loaded. Load it again, then retry.")
        return entry

    def _writable(self, entry: RuleFile) -> None:
        ok, why = self.ws.writable(entry)
        if not ok:
            raise Refused(why)

    def _span(self, entry: RuleFile, rule_id: str, disabled: Optional[bool] = False) -> Span:
        if entry.format != "wazuh-xml":
            raise Refused(f"{entry.name} is not a Wazuh 4 file. Change it a whole file at a time.")
        found = [s for s in spans(entry.text or "") if s.rule_id == rule_id and (disabled is None or s.disabled == disabled)]
        if not found:
            state = "a disabled rule" if disabled else "a rule"
            raise Refused(f"{entry.name} has no {state} with id {rule_id}. It may have changed; reload the page.")
        if len(found) > 1:
            raise Refused(f"Rule {rule_id} is in {entry.name} {len(found)} times. Change that file as a whole.")
        return found[0]

    def rule_text(self, key: str, rule_id: str) -> str:
        entry = self.entry(key)
        span = self._span(entry, rule_id, None)
        whole = entry.text or ""
        text = whole[span.start:span.end]
        text = enable_text(text) if span.disabled else text
        # Shown as it sits in the file, moved left: the first line has no indent of its own in the span.
        return textwrap.dedent(_indent_at(whole, span.start) + text) if not span.disabled else textwrap.dedent(text)

    def disabled_rules(self) -> List[Dict[str, str]]:
        out = []
        for entry in self.ws.files.values():
            if entry.format != "wazuh-xml" or not entry.text or DISABLED not in entry.text:
                continue
            for span in spans(entry.text):
                if span.disabled:
                    body = enable_text(entry.text[span.start:span.end])
                    m = re.search(r"<description>(.*?)</description>", body, re.S)
                    when = re.search(r'\bon="([^"]*)"', entry.text[span.start:span.start + 200])
                    out.append({"file": entry.key, "name": entry.name, "id": span.rule_id,
                                "description": (m.group(1).strip() if m else ""), "on": when.group(1) if when else ""})
        return out

    def next_id(self, near: str = "") -> str:
        """The first free id in the local range; after `near` when that is in the range, to keep families together."""
        low, high = (int(v) for v in self.ws.converter.settings["local_id_range"])
        taken = {str(r.id) for r in self.ws.rules if r.id}
        taken |= {d["id"] for d in self.disabled_rules()}
        start = int(near) + 1 if near.isdigit() and low <= int(near) < high else low
        for number in list(range(start, high + 1)) + list(range(low, start)):
            if str(number) not in taken and not self.ws.converter.stock.has(str(number)):
                return str(number)
        raise Refused(f"Every id from {low} to {high} is taken. Widen local_id_range in config/settings.yml.")

    def template(self, parent: str = "", copy_of: str = "", override: str = "") -> Dict[str, str]:
        """A rule to start from. Its placeholders must be replaced before it can be added."""
        if override:
            rule = next((r for r in reversed(self.ws.rules) if str(r.id) == override), None) \
                or self.ws.converter.stock.get(override)
            if rule is None or not (rule.raw or {}).get("xml"):
                raise Refused(f"Rule {override} is not loaded as a Wazuh 4 rule.")
            xml = re.sub(r"<rule\b", '<rule overwrite="yes"', rule.raw["xml"].strip(), count=1) \
                if "overwrite=" not in rule.raw["xml"][:200] else rule.raw["xml"].strip()
            return {"xml": xml, "id": override,
                    "note": "A copy that overwrites Wazuh's rule. Change what you need; the id stays the same."}
        rule_id = self.next_id(parent or copy_of)
        if copy_of:
            rule = next((r for r in reversed(self.ws.rules) if str(r.id) == copy_of), None)
            if rule is None or not (rule.raw or {}).get("xml"):
                raise Refused(f"Rule {copy_of} is not loaded as a Wazuh 4 rule.")
            xml = re.sub(r"""\bid\s*=\s*["'][^"']*["']""", f'id="{rule_id}"', rule.raw["xml"].strip(), count=1)
            xml = xml.replace(' overwrite="yes"', "")
            xml = re.sub(r"<description>(.*?)</description>", rf"<description>{PLACEHOLDER}: \1</description>", xml,
                         count=1, flags=re.S)
            return {"xml": xml, "id": rule_id, "note": f"A copy of rule {copy_of} with a new id. Change its description."}
        parent_line = f"\n  <if_sid>{parent}</if_sid>" if parent else "\n  <if_sid>PARENT_ID</if_sid>"
        xml = (f'<rule id="{rule_id}" level="5">{parent_line}\n'
               f'  <field name="FIELD_NAME" type="pcre2">{PLACEHOLDER}</field>\n'
               f"  <description>{PLACEHOLDER}: what this rule detects</description>\n"
               f"</rule>")
        if not parent:
            xml = xml.replace("PARENT_ID", PLACEHOLDER)
        return {"xml": xml, "id": rule_id, "note": "Replace every REPLACE_ME, and the field name, before adding it."}

    # ------------------------------------------------------------------ planning
    def plan(self, request: Dict[str, Any]) -> Plan:
        """What the request would change, with every reason it may not. Changes nothing."""
        op = request.get("op", "")
        handler = {"edit": self._plan_edit, "create": self._plan_create, "delete": self._plan_delete,
                   "disable": self._plan_disable, "enable": self._plan_enable, "file": self._plan_file}.get(op)
        if handler is None:
            raise Refused(f"unknown change {op!r}")
        with self.ws._lock:
            plan = handler(request)
            if plan.after:
                self._check(plan, request)
            return plan

    def _snippet(self, xml: str) -> str:
        xml = (xml or "").strip()
        if PLACEHOLDER in xml or "FIELD_NAME" in xml:
            raise Refused(f"The rule still has a placeholder ({PLACEHOLDER} or FIELD_NAME). Replace it first.")
        if re.search(r"<group\s+name\s*=", xml):
            raise Refused('Give the rule alone, without the <group name="..."> around it. The file already has one.')
        if not xml.startswith("<rule") or not xml.endswith("</rule>"):
            raise Refused("Give exactly one <rule> element, from <rule ...> to </rule>.")
        found = spans(xml)
        if len(found) != 1 or found[0].disabled or (found[0].start, found[0].end) != (0, len(xml)):
            raise Refused("Give exactly one <rule> element, from <rule ...> to </rule>.")
        if not found[0].rule_id:
            raise Refused("The rule has no id.")
        return xml

    def _plan_edit(self, request: Dict[str, Any]) -> Plan:
        entry = self.entry(request.get("file", ""))
        self._writable(entry)
        rule_id = str(request.get("id", ""))
        span = self._span(entry, rule_id)
        xml = self._snippet(request.get("xml", ""))
        text = entry.text or ""
        if text[span.start:span.end] == xml:
            raise Refused("Nothing changed.")
        new_id = spans(xml)[0].rule_id
        after = text[:span.start] + _reindent(xml, _indent_at(text, span.start)) + text[span.end:]
        summary = f"Edit rule {rule_id} in {entry.name}" + (f", now rule {new_id}" if new_id != rule_id else "")
        plan = Plan(summary=summary, after={entry.key: after}, rule_id=new_id)
        if new_id != rule_id:
            plan.warnings.append(f"The id changes from {rule_id} to {new_id}. Alerts already stored keep the old id.")
        return plan

    def _plan_create(self, request: Dict[str, Any]) -> Plan:
        xml = self._snippet(request.get("xml", ""))
        rule_id = spans(xml)[0].rule_id
        new = request.get("new_file")
        if new:
            name = str(new.get("name", "")).strip()
            if not name.endswith(".xml"):
                name += ".xml"
            if not _SAFE_NAME.match(name) or SHIPPED_PREFIX.match(name):
                raise Refused("Name the file with letters, digits, dots, dashes or underscores, not starting with "
                              "four digits and a dash (that is how Wazuh names its own files), and ending in .xml.")
            folder = str(new.get("folder") or "")
            folders = self.folders()
            if folder and folder not in folders:
                raise Refused("Choose one of the folders your rules were loaded from.")
            key = posixpath.join(folder, name) if folder else name
            if key in self.ws.files or any(f.name == name for f in self.ws.files.values()):
                raise Refused(f"A file named {name} is loaded already. Add the rule to it, or pick another name.")
            if folder and os.path.exists(key):
                raise Refused(f"{key} exists on disk but is not loaded. Load it, or pick another name.")
            groups = str(new.get("group") or "local,").strip()
            if not re.fullmatch(r"[A-Za-z0-9_.,-]+", groups):
                raise Refused("Group names take letters, digits, dots, dashes and underscores, separated by commas.")
            groups = groups if groups.endswith(",") else groups + ","
            text = f'<group name="{groups}">\n\n  {_reindent(xml, "  ")}\n\n</group>\n'
            plan = Plan(summary=f"Add rule {rule_id} in a new file {name}", after={key: text}, rule_id=rule_id,
                        new_files={key: {"name": name, "folder": folder}})
            return plan
        entry = self.entry(request.get("file", ""))
        self._writable(entry)
        if entry.format != "wazuh-xml":
            raise Refused(f"{entry.name} is not a Wazuh 4 file. Add the rule to a Wazuh 4 file, or to a new one.")
        text = entry.text or ""
        after_id = str(request.get("after") or "")
        if after_id:
            span = self._span(entry, after_id)
            indent = _indent_at(text, span.start)
            new_text = text[:span.end] + "\n\n" + indent + _reindent(xml, indent) + text[span.end:]
        else:
            ends = [m for m in _GROUP_END.finditer(text) if not _in_comment(text, m.start())]
            if not ends:
                raise Refused(f"{entry.name} has no <group> to add the rule to.")
            end = ends[-1].start()
            rules_in = [s for s in spans(text) if s.end <= end]
            indent = _indent_at(text, rules_in[-1].start) if rules_in else "  "
            head = text[:end].rstrip(" \t")
            new_text = head.rstrip("\n") + "\n\n" + indent + _reindent(xml, indent) + "\n\n" + text[end:]
        return Plan(summary=f"Add rule {rule_id} to {entry.name}", after={entry.key: new_text}, rule_id=rule_id)

    def _plan_delete(self, request: Dict[str, Any]) -> Plan:
        entry = self.entry(request.get("file", ""))
        self._writable(entry)
        rule_id = str(request.get("id", ""))
        span = self._span(entry, rule_id, None)
        if str(request.get("typed", "")).strip() != rule_id:
            raise Refused(f"To delete it, type the rule id {rule_id}.")
        text = entry.text or ""
        start = _line_start(text, span.start) if not text[_line_start(text, span.start):span.start].strip() else span.start
        end = span.end
        while end < len(text) and text[end] in " \t":
            end += 1
        if text[end:end + 1] == "\n":
            end += 1
        if text[end:end + 1] == "\n" and (start == 0 or text[start - 2:start] == "\n\n"):
            end += 1            # one blank line goes with it, not the layout of the whole file
        return Plan(summary=f"Delete rule {rule_id} from {entry.name}", after={entry.key: text[:start] + text[end:]},
                    rule_id=rule_id)

    def _plan_disable(self, request: Dict[str, Any]) -> Plan:
        entry = self.entry(request.get("file", ""))
        self._writable(entry)
        rule_id = str(request.get("id", ""))
        span = self._span(entry, rule_id)
        text = entry.text or ""
        comment = disable_text(text[span.start:span.end], rule_id, _now(), _indent_at(text, span.start))
        return Plan(summary=f"Disable rule {rule_id} in {entry.name}",
                    after={entry.key: text[:span.start] + comment + text[span.end:]}, rule_id=rule_id)

    def _plan_enable(self, request: Dict[str, Any]) -> Plan:
        entry = self.entry(request.get("file", ""))
        self._writable(entry)
        rule_id = str(request.get("id", ""))
        span = self._span(entry, rule_id, True)
        text = entry.text or ""
        return Plan(summary=f"Enable rule {rule_id} in {entry.name}",
                    after={entry.key: text[:span.start] + enable_text(text[span.start:span.end]) + text[span.end:]},
                    rule_id=rule_id)

    def _plan_file(self, request: Dict[str, Any]) -> Plan:
        entry = self.entry(request.get("file", ""))
        self._writable(entry)
        text = str(request.get("text", "")).replace("\r\n", "\n")
        if text == entry.text:
            raise Refused("Nothing changed.")
        if not text.strip():
            raise Refused("The file would be empty. To stop using it, remove it from the rules folder yourself.")
        return Plan(summary=f"Edit the file {entry.name}", after={entry.key: text})

    # ------------------------------------------------------------------ checking
    def _check(self, plan: Plan, request: Dict[str, Any]) -> None:
        """Refuse what would break the ruleset; warn about the rest. Compares against the ruleset as it is now."""
        ws = self.ws
        candidate: Dict[str, List[Any]] = {}
        for key, text in plan.after.items():
            entry = ws.files.get(key)
            name = entry.name if entry else plan.new_files[key]["name"]
            fmt = entry.format if entry else "wazuh-xml"
            rules, _warnings, errors, _sigma = ws.parse_file(text, name, fmt)
            if errors:
                plan.errors += errors[:5]
            if not rules and DISABLED not in text:
                plan.errors.append(f"{name} would hold no rule that SigmaForge can read.")
            candidate[key] = rules
        if plan.errors:
            return
        before_rules = ws.rules
        after_rules = [r for key, entry in ws.files.items() for r in candidate.get(key, entry.rules)]
        after_rules += [r for key in plan.new_files for r in candidate[key]]

        if plan.rule_id and request.get("op") in ("edit", "create", "enable"):
            mine = [r for key in plan.after for r in candidate[key] if str(r.id) == plan.rule_id]
            if not mine:
                plan.errors.append(f"Rule {plan.rule_id} did not read back from the file. Check the XML.")
                return
            rule = mine[-1]
            if not plan.rule_id.isdigit() or not 1 <= int(plan.rule_id) <= MAX_RULE_ID:
                plan.errors.append(f"Rule ids are whole numbers from 1 to {MAX_RULE_ID}.")
            if "overwrite" in rule.options:
                earlier = self._defined_before(plan, plan.rule_id)
                if not earlier:
                    plan.errors.append(f'overwrite="yes" replaces a rule loaded earlier, and no rule {plan.rule_id} is. '
                                       "Remove overwrite, or load the file that defines it.")
            if not (rule.description or "").strip():
                plan.errors.append("The rule needs a description: it is what the alert says.")

        self._check_references(plan, before_rules, after_rules)
        if plan.errors:
            return
        self._check_lint(plan, before_rules, after_rules)

    def _defined_before(self, plan: Plan, rule_id: str) -> bool:
        """overwrite="yes" needs the rule it replaces loaded earlier: a file before this one, or Wazuh's own."""
        target = next(iter(plan.after))
        for key, entry in self.ws.files.items():
            if key == target:
                break
            if any(str(r.id) == rule_id for r in entry.rules):
                return True
        return self.ws.converter.stock.has(rule_id)

    def _check_references(self, plan: Plan, before: List[Any], after: List[Any]) -> None:
        """A rule that points at a rule which is gone stops working, in Wazuh 4 without a word."""
        stock = self.ws.converter.stock
        have_before = {str(r.id) for r in before if r.id}
        have_after = {str(r.id) for r in after if r.id}

        def pointers(rules):
            out = set()
            for r in rules:
                for field_name, value in (("if_sid", r.parent_sid),
                                          ("if_matched_sid", r.correlation.if_matched_sid if r.correlation else None)):
                    for sid in re.split(r"[,\s]+", value or ""):
                        if sid:
                            out.add((str(r.id), field_name, sid))
            return out

        old = pointers(before)
        # What pointed nowhere before is the Check page's business; only what this change breaks is refused.
        broken = sorted((rid, how, sid) for rid, how, sid in pointers(after)
                        if sid not in have_after and not stock.has(sid)
                        and (sid in have_before or (rid, how, sid) not in old))
        if broken:
            by_target: Dict[str, List[str]] = {}
            for rid, how, sid in broken:
                by_target.setdefault(sid, []).append(f"{rid} ({how})")
            for sid, who in by_target.items():
                if sid in have_before:
                    plan.errors.append(f"Rule {sid} would be gone, and {len(who)} rule(s) depend on it: "
                                       f"{', '.join(who[:12])}{' and more' if len(who) > 12 else ''}. Change or "
                                       "disable those first. To stop only its alerts, set its level to 0 instead.")
                else:
                    plan.errors.append(f"Rule {', '.join(w.split()[0] for w in who)} points at rule {sid}, which is not "
                                       "loaded. Fix the id, or load the file that defines it.")

    def _check_lint(self, plan: Plan, before: List[Any], after: List[Any]) -> None:
        ws = self.ws
        low, high = ws.converter.settings["local_id_range"]
        known = set(ws.converter.mapper.known_wazuh_fields())

        def findings(rules):
            report = lint([r for r in rules if r.origin != "wazuh5-rule"], known_fields=known, local_range=(low, high),
                          stock=ws.converter.stock)
            return Counter((f.severity, f.code, f.rule_id, f.message) for f in report.findings)

        old, new = findings(before), findings(after)
        added = new - old
        for (severity, code, rule_id, message), _n in sorted(added.items(), key=lambda kv: kv[0][0] != "error"):
            text = f"Rule {rule_id}: {message} ({code})" if rule_id else f"{message} ({code})"
            if severity == "error":
                plan.errors.append(text)
            elif severity == "warning":
                plan.warnings.append(text)

    # ------------------------------------------------------------------ changing
    def base(self, plan: Plan) -> str:
        """Names the file versions a plan was checked against."""
        parts = [f"{key}={_sha(self.ws.files[key].text if key in self.ws.files else None)}" for key in sorted(plan.after)]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]

    def apply(self, request: Dict[str, Any], base: str, confirm: bool) -> Change:
        if confirm is not True:
            raise Refused("Nothing was changed: the change was not confirmed.")
        with self.ws._lock:
            plan = self.plan(request)
            if self.base(plan) != base:
                raise Refused("The files changed since this change was checked. Check it again.")
            if not plan.ok:
                raise Refused(plan.errors[0])
            before = {key: (self.ws.files[key].text if key in self.ws.files else None) for key in plan.after}
            for key, text in plan.after.items():
                self._set(key, text, plan.new_files.get(key))
            number = (self.ws.changes[-1].number + 1) if self.ws.changes else 1
            change = Change(number=number, summary=plan.summary, at=_now(), before=before, after=dict(plan.after),
                            rule_id=plan.rule_id)
            self.ws.changes.append(change)
            self.ws.reassemble()
            return change

    def _set(self, key: str, text: Optional[str], new: Optional[Dict[str, Any]] = None) -> None:
        ws = self.ws
        if text is None:                    # undoing the change that made this file
            ws.files.pop(key, None)
            return
        entry = ws.files.get(key)
        if entry is None:
            folder = (new or {}).get("folder") or ""
            name = (new or {}).get("name") or posixpath.basename(key)
            entry = RuleFile(key=key, name=name, format="wazuh-xml", text=text, loaded=None, new=True,
                             disk=DiskFile(path=os.path.abspath(key), sha256="") if folder else None)
            ws.files[key] = entry
        rules, warnings, errors, sigma_docs = ws.parse_file(text, entry.name, entry.format)
        entry.text, entry.rules, entry.warnings, entry.errors, entry.sigma = text, rules, warnings, errors, sigma_docs

    def undo(self, number: int, confirm: bool) -> Change:
        if confirm is not True:
            raise Refused("Nothing was undone: it was not confirmed.")
        with self.ws._lock:
            if not self.ws.changes or self.ws.changes[-1].number != number:
                raise Refused("Only the latest change can be undone. Undo the ones after it first.")
            change = self.ws.changes[-1]
            for key, text in change.after.items():
                entry = self.ws.files.get(key)
                if entry is None or entry.text != text:
                    raise Refused(f"{key} changed after this change; it cannot be undone safely.")
            for key, text in change.before.items():
                self._set(key, text)
            self.ws.changes.pop()
            self.ws.reassemble()
            return change

    def discard(self, confirm: bool) -> int:
        if confirm is not True:
            raise Refused("Nothing was discarded: it was not confirmed.")
        with self.ws._lock:
            count = len(self.ws.unsaved)
            for entry in list(self.ws.unsaved):
                if entry.new:
                    self.ws.files.pop(entry.key)
                else:
                    self._set(entry.key, entry.loaded)
            self.ws.changes = []
            self.ws.reassemble()
            return count

    # ------------------------------------------------------------------ saving
    def folders(self) -> List[str]:
        """Folders on disk the loaded rule files came from, where SigmaForge may write."""
        out = set()
        for entry in self.ws.files.values():
            if entry.disk and not entry.new and self.ws.writable(entry)[0]:
                out.add(os.path.dirname(entry.disk.path).replace("\\", "/"))
        return sorted(out)

    def save(self, confirm: bool, reviewed: bool) -> Dict[str, Any]:
        if confirm is not True or reviewed is not True:
            raise Refused("Nothing was saved: confirm that you reviewed the changes.")
        with self.ws._lock:
            todo = [e for e in self.ws.unsaved if e.disk]
            if not todo:
                raise Refused("None of the changed files was loaded from a folder on this computer, so there is "
                              "nowhere to save them. Download them instead.")
            for entry in todo:                  # check all before writing any
                path = entry.disk.path
                if entry.new:
                    if os.path.exists(path):
                        raise Refused(f"{path} exists on disk now. Nothing was saved.")
                else:
                    try:
                        with open(path, "rb") as handle:
                            now = hashlib.sha256(handle.read()).hexdigest()
                    except OSError as exc:
                        raise Refused(f"{path} cannot be read ({exc.strerror}). Nothing was saved.") from exc
                    if now != entry.disk.sha256:
                        raise Refused(f"{path} changed on disk since SigmaForge read it. Nothing was saved. Load the "
                                      "file again and redo the change.")
            stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            backups = os.path.normpath(os.path.join(self.ws.converter.base_dir, "backups", stamp))
            written, used = [], set()
            for entry in todo:
                path = entry.disk.path
                if not entry.new:
                    os.makedirs(backups, exist_ok=True)
                    name = _backup_name(path, used)
                    with open(path, "rb") as source, open(os.path.join(backups, name), "wb") as copy_to:
                        copy_to.write(source.read())
                data = _encode(entry.text or "", entry.disk)
                folder = os.path.dirname(path)
                fd, temp = tempfile.mkstemp(prefix=".sigmaforge-", dir=folder)
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(data)
                    if not entry.new:
                        try:
                            os.chmod(temp, os.stat(path).st_mode)
                        except OSError:
                            pass
                    os.replace(temp, path)
                except BaseException:
                    if os.path.exists(temp):
                        os.remove(temp)
                    raise
                entry.disk.sha256 = hashlib.sha256(data).hexdigest()
                entry.loaded, entry.new = entry.text, False
                written.append(path)
            saved = {e.key for e in todo}
            self.ws.changes = [c for c in self.ws.changes if not set(c.after) <= saved]
            self.ws.reassemble()
            return {"written": written, "backups": backups if os.path.isdir(backups) else "",
                    "left": [e.key for e in self.ws.unsaved]}

    def download(self) -> bytes:
        """The changed files, under the names they were loaded with, and a list of what changed."""
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for entry in self.ws.unsaved:
                archive.writestr(_archive_name(entry), (entry.text or "").encode("utf-8"))
            log = ["Changes made in SigmaForge. Review them before you load these files into a manager.", ""]
            log += [f"{c.at}  {c.summary}" for c in self.ws.changes]
            archive.writestr("CHANGES.txt", "\n".join(log) + "\n")
        return buffer.getvalue()

    # ------------------------------------------------------------------ reporting
    def state(self) -> Dict[str, Any]:
        files = []
        for entry in self.ws.files.values():
            ok, why = self.ws.writable(entry)
            files.append({"key": entry.key, "name": entry.name, "format": entry.format, "rules": len(entry.rules),
                          "writable": ok, "why": why, "changed": entry.changed, "new": entry.new,
                          "on_disk": bool(entry.disk), "path": entry.disk.path if entry.disk else ""})
        return {"files": files,
                "changes": [{"number": c.number, "summary": c.summary, "at": c.at, "rule_id": c.rule_id,
                             "files": sorted(c.after)} for c in self.ws.changes],
                "unsaved": [e.key for e in self.ws.unsaved],
                "savable": [e.key for e in self.ws.unsaved if e.disk],
                "disabled": self.disabled_rules(),
                "folders": self.folders()}

    def diff(self, plan_or_key: Any) -> List[Dict[str, str]]:
        if isinstance(plan_or_key, Plan):
            pairs = [(key, self.ws.files[key].text if key in self.ws.files else "", text)
                     for key, text in plan_or_key.after.items()]
        else:
            entry = self.entry(plan_or_key)
            pairs = [(entry.key, entry.loaded or "", entry.text or "")]
        out = []
        for key, old, new in pairs:
            name = self.ws.files[key].name if key in self.ws.files else posixpath.basename(key)
            lines = difflib.unified_diff((old or "").splitlines(), (new or "").splitlines(), f"{name} (before)",
                                         f"{name} (after)", n=3, lineterm="")
            out.append({"file": key, "name": name, "diff": "\n".join(lines)})
        return out


SHIPPED_PREFIX = re.compile(r"^0\d{3}-")


def _in_comment(text: str, pos: int) -> bool:
    opened = text.rfind("<!--", 0, pos)
    return opened != -1 and text.rfind("-->", opened, pos) == -1


def _encode(text: str, disk: DiskFile) -> bytes:
    text = text.replace("\n", disk.newline) if disk.newline != "\n" else text
    if disk.encoding == "utf-16":
        return text.encode("utf-16")                    # writes its own BOM
    data = text.encode(disk.encoding, "strict" if disk.encoding == "utf-8" else "replace")
    return (b"\xef\xbb\xbf" + data) if disk.bom and disk.encoding == "utf-8" else data


def _backup_name(path: str, used: set) -> str:
    """The file's own name; with its folder's name in front when two saved files share a name."""
    name = os.path.basename(path)
    if name in used:
        name = f"{os.path.basename(os.path.dirname(path))}__{name}"
    used.add(name)
    return name


def _archive_name(entry: RuleFile) -> str:
    key = entry.key.replace("\\", "/")
    if entry.disk:
        return entry.name
    parts = [p for p in key.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) or entry.name
