"""Ties the format adapters, graph, linter and logtest together."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import yaml

from . import dependencies as deps_mod
from . import elastalert, inherit, logsources, sigma_io, stock, wazuh5_yaml, wazuh_xml
from .fieldmap import FieldMapper
from .graph import DEFAULT_DOMAINS, build_graph, descendants
from .lint import lint
from .logtest import LogtestRunner
from .models import ConversionResult, Rule

FORMATS = ("sigma", "wazuh-xml", "wazuh5-yaml", "elastalert2")
RULE_EXTENSIONS = (".yml", ".yaml", ".xml")


def default_settings_path() -> str:
    return os.environ.get("SIGMAFORGE_SETTINGS", "config/settings.yml")


def load_settings(path: Optional[str] = None) -> Dict[str, Any]:
    path = path or default_settings_path()
    settings: Dict[str, Any] = {
        "fieldmaps": "config/fieldmaps",
        "rules_dir": "rules",
        "wazuh5_schema": "config/wazuh5_schema.yml",
        "wazuh5_fields": "config/wazuh5_fields.txt",
        "logsources": "config/logsources.yml",
        "stock_rules": "config/stock_rules.json.gz",
        "use_stock_rules": True,
        "fold_parents": True,
        "domains": "config/domains.yml",
        "local_id_range": [100000, 999999],
        "output_group": "sigmaforge,",
        "elastalert": {"index": "wazuh-alerts-4.x-*", "alert": ["debug"]},
        "logtest": {"socket_path": "/var/ossec/queue/sockets/logtest", "api": {}},
    }
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as handle:
            settings.update(yaml.safe_load(handle) or {})
    return settings


def load_domains(path: str) -> List[Tuple[str, str]]:
    if not os.path.exists(path):
        return list(DEFAULT_DOMAINS)
    with open(path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return [(entry["name"], entry["pattern"]) for entry in data.get("domains", []) if entry.get("pattern")]


def detect_format(text: str, filename: str = "") -> str:
    lowered = filename.lower()
    if lowered.endswith(".xml"):
        return "wazuh-xml"
    stripped = text.lstrip()
    if stripped.startswith("<") or "<rule " in stripped[:2000]:
        return "wazuh-xml"
    if "\ndetection:" in text or text.startswith("detection:") or "logsource:" in text:
        return "sigma"
    if "\nparents:" in text or "\ncheck:" in text or "\nnormalize:" in text:
        return "wazuh5-yaml"
    if "query_string" in text or "\nnum_events:" in text or "\nrealert:" in text:
        return "elastalert2"
    return "sigma"


# --------------------------------------------------------------------------


class Converter:
    def __init__(self, settings: Optional[Dict[str, Any]] = None, base_dir: str = "."):
        self.base_dir = base_dir
        # Merge over the defaults rather than replacing them: a caller that
        # only wants to flip one switch should not have to restate every path.
        merged = load_settings()
        if settings:
            merged.update(settings)
        self.settings = merged
        self.mapper = FieldMapper.from_dir(self._path(self.settings["fieldmaps"]))
        self.domains = load_domains(self._path(self.settings["domains"]))
        self.wazuh5_schema = wazuh5_yaml.load_schema(self._path(self.settings["wazuh5_schema"]))
        self.wazuh5_fields = deps_mod.load_wazuh5_fields(self._path(self.settings.get("wazuh5_fields", "")))
        self.logsources = logsources.LogsourceIndex.load(
            self._path(self.settings.get("logsources", "config/logsources.yml")))
        self.stock = (stock.StockIndex.load(self._path(self.settings.get("stock_rules", "")))
                      if self.settings.get("use_stock_rules", True) else stock.StockIndex({}))

    def _path(self, relative: str) -> str:
        return relative if os.path.isabs(relative) else os.path.join(self.base_dir, relative)

    # -- reading ----------------------------------------------------------
    def read(self, text: str, source_format: str, source_name: str = "") -> Tuple[List[Rule], List[str], List[str]]:
        if source_format == "sigma":
            return sigma_io.load_sigma(text)
        if source_format == "wazuh-xml":
            return wazuh_xml.load_wazuh_xml(text, source_name, mapper=self.mapper)
        if source_format == "wazuh5-yaml":
            return wazuh5_yaml.load_wazuh5_yaml(text)
        if source_format == "elastalert2":
            return elastalert.load_elastalert(text)
        raise ValueError(f"unknown source format {source_format!r}")

    # -- writing ----------------------------------------------------------
    def write(self, rules: List[Rule], target_format: str, start_id: Optional[int] = None) -> Tuple[str, List[str]]:
        if target_format == "sigma":
            return sigma_io.dump_sigma(rules, self.mapper), []
        if target_format == "wazuh-xml":
            low, high = self.settings["local_id_range"]
            allocator = wazuh_xml.RuleIdAllocator(start=start_id or low, end=high)
            for rule in rules:
                if rule.origin != "wazuh-xml":
                    rule.id = None  # re-allocate; keep ids only when they came from Wazuh
            return wazuh_xml.dump_wazuh_xml(
                rules,
                mapper=self.mapper,
                logsource_index=self.logsources,
                group_name=self.settings["output_group"],
                allocator=allocator,
                header_comment=("Generated by SigmaForge. Review before loading into a manager.\n"
                                "Deploy to /var/ossec/etc/rules/ and restart wazuh-manager."),
            )
        if target_format == "wazuh5-yaml":
            return wazuh5_yaml.dump_wazuh5_yaml(rules, self.mapper, self.wazuh5_schema)
        if target_format == "elastalert2":
            conf = self.settings.get("elastalert") or {}
            return elastalert.dump_elastalert(
                rules, self.mapper, index=conf.get("index", "wazuh-alerts-*"), alert=conf.get("alert")
            )
        raise ValueError(f"unknown target format {target_format!r}")

    # -- end to end -------------------------------------------------------
    def convert(self, text: str, source_format: str = "auto", target_format: str = "wazuh-xml",
                source_name: str = "", start_id: Optional[int] = None,
                fold_parents: Optional[bool] = None,
                scope: Optional[List[Rule]] = None) -> ConversionResult:
        """Convert `text` between formats.

        `scope` is a ruleset used only to resolve parent references -- pass
        the loaded workspace so that `if_sid` pointing at a stock rule can be
        answered without pasting the stock ruleset into the input.
        """
        started = time.time()
        if source_format == "auto":
            source_format = detect_format(text, source_name)
        if source_format == target_format:
            return ConversionResult(errors=[f"source and target are both '{source_format}'"])

        rules, warnings, errors = self.read(text, source_format, source_name)
        result = ConversionResult(rules=rules, warnings=list(warnings), errors=list(errors))
        if errors and not rules:
            return result

        # Wazuh rules inherit from their parent; flat formats do not. Fold the
        # chain in before writing one, or the output silently widens the rule.
        fold: Optional[inherit.FoldResult] = None
        if fold_parents is None:
            fold_parents = bool(self.settings.get("fold_parents", True))
        if fold_parents and source_format == "wazuh-xml" and target_format in ("sigma", "elastalert2"):
            # Most parents are stock rules. Pull in just the chains this
            # conversion references rather than all 4,285, or every if_group
            # would look ambiguous -- `syslog` alone matches hundreds.
            combined = list(scope or [])
            if len(self.stock):
                known = {str(r.id) for r in rules if r.id} | {str(r.id) for r in combined if r.id}
                referenced = [r.parent_sid for r in rules
                              if r.parent_sid and str(r.parent_sid) not in known]
                from_stock = self.stock.resolution_scope(referenced)
                combined += [r for r in from_stock if str(r.id) not in known]
            fold = inherit.fold_parents(rules, scope=combined or None)
            rules = fold.rules

        # Resolve the Wazuh anchor before writing, not during, so the emitter,
        # the dependency notes and the linter all see the same rule. An
        # unanchored Wazuh rule runs against every event on every agent, so
        # this is the difference between a deployable ruleset and a pile of
        # regexes.
        anchored: Dict[str, str] = {}
        if target_format == "wazuh-xml" and self.logsources:
            for rule in rules:
                if rule.parent_sid or rule.parent_group or rule.logsource.get("decoder"):
                    continue
                resolved = self.logsources.resolve(rule.logsource)
                if not (resolved and resolved.ok):
                    continue
                rule.parent_sid = resolved.if_sid
                rule.parent_group = resolved.if_group
                rule.raw = dict(rule.raw or {})
                rule.raw["anchor_inferred"] = resolved.describe()
                anchored[str(rule.id or rule.title)[:48]] = resolved.describe()

        try:
            output, write_warnings = self.write(rules, target_format, start_id)
        except ValueError as exc:
            result.errors.append(str(exc))
            return result
        result.output = output
        result.rules = rules
        result.warnings.extend(write_warnings)
        result.dependencies = deps_mod.analyse(
            rules,
            source_format,
            target_format,
            mapper=self.mapper,
            settings=self.settings,
            warnings=result.warnings,
            wazuh5_fields=self.wazuh5_fields,
            fold=fold,
            anchored=anchored,
        )
        result.stats = {
            "source_format": source_format,
            "target_format": target_format,
            "rules_in": len({r.variant_of or r.source_name or r.id for r in rules}),
            "rules_out": len(rules) if target_format != "wazuh5-yaml" else len(
                {r.variant_of or r.source_name or r.id for r in rules}
            ),
            "conditions": sum(len(r.conditions) for r in rules),
            "unmapped_fields": sorted({
                m.field for r in rules for m in r.conditions
                if target_format in ("wazuh-xml",) and not self.mapper.to_wazuh(m.field, r.logsource)[1]
                and not m.field.startswith("_")
            }),
            "elapsed_ms": round((time.time() - started) * 1000, 1),
        }
        return result


# --------------------------------------------------------------------------


@dataclass
class Workspace:
    """A loaded ruleset plus everything derived from it."""

    converter: Converter
    rules: List[Rule] = field(default_factory=list)
    sources: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    loaded_at: float = 0.0

    def load_paths(self, paths: List[str]) -> None:
        self.rules, self.sources, self.errors, self.warnings = [], [], [], []
        files: List[str] = []
        for path in paths:
            if os.path.isdir(path):
                for root, _dirs, names in os.walk(path):
                    files.extend(
                        os.path.join(root, name) for name in sorted(names) if name.lower().endswith(RULE_EXTENSIONS)
                    )
            elif os.path.exists(path):
                files.append(path)
            else:
                self.errors.append(f"{path}: not found")
        for path in files:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
            self.load_text(text, os.path.basename(path))
        self.loaded_at = time.time()

    def load_text(self, text: str, name: str, source_format: str = "auto") -> None:
        if source_format == "auto":
            source_format = detect_format(text, name)
        rules, warnings, errors = self.converter.read(text, source_format, name)
        for rule in rules:
            rule.source_name = rule.source_name or name
            if not rule.source_name.endswith((".xml", ".yml", ".yaml")):
                rule.source_name = name
        self.rules.extend(rules)
        self.warnings.extend(warnings)
        self.errors.extend(errors)
        self.sources.append({"name": name, "format": source_format, "rules": len(rules),
                             "errors": len(errors), "warnings": len(warnings)})

    def graph(self):
        return build_graph(self.rules, self.converter.domains)

    def lint(self):
        low, high = self.converter.settings["local_id_range"]
        return lint(
            self.rules,
            graph=self.graph(),
            known_fields=set(self.converter.mapper.known_wazuh_fields()),
            local_range=(low, high),
            stock=self.converter.stock,
        )

    def blast_radius(self, rule_id: str) -> List[str]:
        return descendants(self.graph(), rule_id)

    def summary(self) -> Dict[str, Any]:
        graph = self.graph()
        return {
            "sources": self.sources,
            "rules": len(self.rules),
            "errors": self.errors,
            "warnings": self.warnings[:200],
            "graph": graph.to_dict()["stats"],
            "loaded_at": self.loaded_at,
        }
