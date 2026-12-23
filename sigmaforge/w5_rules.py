"""Rules that are Wazuh 5.0.0 rules already, such as the ruleset Wazuh ships. They are read to be looked at and scored
for ATT&CK coverage, and passed through unchanged: there is nothing to convert."""
from __future__ import annotations

import re
from typing import List, Tuple

import yaml

from . import yamlio
from .coverage import technique_ids
from .models import Rule, severity_to_level

WAZUH_AUTHOR = "Wazuh, Inc."


def looks_like(text: str) -> bool:
    """A Wazuh 5 rule keeps its title under `metadata`; a Sigma rule has one at the top."""
    return bool(re.search(r"(?m)^metadata:\s*$", text) and re.search(r"(?m)^detection:", text)
                and not re.search(r"(?m)^title:", text))


def load(text: str) -> Tuple[List[Rule], List[str], List[str]]:
    try:
        documents = [d for d in yamlio.load_all(text) if d is not None]
    except yaml.YAMLError as exc:
        return [], [], [f"YAML parse error: {exc}"]
    rules: List[Rule] = []
    errors: List[str] = []
    for n, doc in enumerate(documents):
        meta = doc.get("metadata") if isinstance(doc, dict) else None
        if not isinstance(meta, dict) or not meta.get("title") or not isinstance(doc.get("detection"), dict) \
                or not isinstance(doc.get("logsource"), dict):
            errors.append(f"document {n + 1} is not a Wazuh 5 rule: it needs metadata.title, detection and logsource")
            continue
        mitre = doc.get("mitre") if isinstance(doc.get("mitre"), dict) else {}
        techniques = technique_ids(doc)
        if not techniques and "{{" not in str(mitre):
            techniques = [str(t).split(".", 1)[1].upper() for t in doc.get("tags") or []
                          if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", str(t).lower())]
        tactic = mitre.get("tactic") if isinstance(mitre.get("tactic"), dict) else {}
        tactic = {"name": [n for n in (tactic.get("name") if isinstance(tactic.get("name"), list) else [tactic.get("name")])
                           if n and "{{" not in str(n)]}
        severity = str(doc.get("level") or "medium").lower()
        rules.append(Rule(
            id=str(doc.get("id") or "") or None,
            title=str(meta["title"]),
            description=str(meta.get("description") or meta["title"]).strip(),
            severity=severity,
            level=severity_to_level(severity),
            status=str(doc.get("status") or ""),
            author=str(meta.get("author") or ""),
            date=str(meta.get("date") or ""),
            references=[str(r) for r in meta.get("references") or []],
            tags=[str(t) for t in doc.get("tags") or []],
            logsource={k: str(v) for k, v in doc["logsource"].items()},
            mitre=techniques,
            groups=[str(t).lower().replace(" ", "_") for t in tactic.get("name") or []],
            falsepositives=[str(f) for f in doc.get("falsepositives") or []],
            origin="wazuh5-rule",
            raw=doc,
        ))
    return rules, [], errors
