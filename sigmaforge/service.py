"""Ties the format adapters, graph, linter and logtest together."""

from __future__ import annotations

import codecs
import hashlib
import io
import os
import posixpath
import re
import site
import sysconfig
import tarfile
import threading
import time
import zipfile
import zlib
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Tuple

import yaml

from . import dependencies as deps_mod
from . import coverage, coverage_html, elastalert, inherit, logsources, migrate, sigma_io, stock, w5, w5_rules, wazuh5_yaml, wazuh_xml, yamlio
from .fieldmap import FieldMapper
from .graph import DEFAULT_DOMAINS, build_graph, descendants
from .lint import lint
from .models import ConversionResult, Rule

# "wazuh5" writes the rules Wazuh 5.0.0 loads (w5.py). "wazuh5-yaml" is the engine asset
# of the 5.0.0 betas, which the release does not accept; it is kept for old files only.
FORMATS = ("sigma", "wazuh-xml", "wazuh5", "wazuh5-yaml", "elastalert2")
LEGACY_FORMATS = {"wazuh5-yaml": "the Wazuh 5 beta asset format, which 5.0.0 does not load; use wazuh5"}
SOURCE_NAMES = {"sigma": "Sigma", "wazuh-xml": "Wazuh 4", "elastalert2": "ElastAlert2", "wazuh5-yaml": "Wazuh 5 beta", "wazuh5": "Wazuh 5"}
RULE_EXTENSIONS = (".yml", ".yaml", ".xml")
ARCHIVES = (".zip", ".tar.gz", ".tgz", ".tar")


# The repo root (the folder holding config/). Relative config paths resolve
# against it, not the process's working directory: a tool run from another
# folder used to load an empty stock index and no log-source map, and silently
# produced different rules (precision batch 360 regeneration).
# `pip install .` copies the package without its neighbours, so config/ is installed under share/.
def _package_home() -> str:
    beside = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    installed = [os.path.join(sysconfig.get_path("data"), "share", "sigmaforge"),
                 os.path.join(site.getuserbase(), "share", "sigmaforge")]
    return next((d for d in [beside, *installed] if has_config(d)), beside)


def has_config(folder: str) -> bool:
    return os.path.exists(os.path.join(folder, "config", "wcs_fields.json"))


PACKAGE_HOME = _package_home()


def default_home() -> str:
    return os.environ.get("SIGMAFORGE_HOME") or PACKAGE_HOME


def default_settings_path() -> str:
    return os.environ.get("SIGMAFORGE_SETTINGS") or os.path.join(default_home(), "config", "settings.yml")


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
    if w5_rules.looks_like(text):
        return "wazuh5"
    if "\ndetection:" in text or text.startswith("detection:") or "logsource:" in text:
        return "sigma"
    if "\nparents:" in text or "\ncheck:" in text or "\nnormalize:" in text:
        return "wazuh5-yaml"
    if "query_string" in text or "\nnum_events:" in text or "\nrealert:" in text:
        return "elastalert2"
    return "sigma"


# --------------------------------------------------------------------------


class Converter:
    def __init__(self, settings: Optional[Dict[str, Any]] = None, base_dir: Optional[str] = None):
        self.base_dir = base_dir or default_home()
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
        self._w5_target: Optional[w5.W5Target] = None
        self.stock = (stock.StockIndex.load(self._path(self.settings.get("stock_rules", "")))
                      if self.settings.get("use_stock_rules", True) else stock.StockIndex({}))

    @property
    def w5_target(self) -> w5.W5Target:
        if self._w5_target is None:
            self._w5_target = w5.W5Target(self.base_dir)
        return self._w5_target

    def _path(self, relative: str) -> str:
        return relative if os.path.isabs(relative) else os.path.join(self.base_dir, relative)

    # -- reading ----------------------------------------------------------
    def read(self, text: str, source_format: str, source_name: str = "") -> Tuple[List[Rule], List[str], List[str]]:
        """(rules, warnings, errors). Input is untrusted, so a file of the wrong shape is an error in the list."""
        try:
            return self._read(text, source_format, source_name)
        except (AttributeError, IndexError, KeyError, RecursionError, TypeError) as exc:
            return [], [], [f"SigmaForge cannot read this as {SOURCE_NAMES.get(source_format, source_format)} rules "
                            f"({type(exc).__name__}: {exc})"]

    def _read(self, text: str, source_format: str, source_name: str) -> Tuple[List[Rule], List[str], List[str]]:
        if source_format == "sigma":
            return sigma_io.load_sigma(text)
        if source_format == "wazuh-xml":
            return wazuh_xml.load_wazuh_xml(text, source_name, mapper=self.mapper)
        if source_format == "wazuh5-yaml":
            return wazuh5_yaml.load_wazuh5_yaml(text)
        if source_format == "elastalert2":
            return elastalert.load_elastalert(text)
        if source_format == "wazuh5":
            return w5_rules.load(text)
        raise ValueError(f"unknown source format {source_format!r}")

    # -- writing ----------------------------------------------------------
    def write(self, rules: List[Rule], target_format: str, start_id: Optional[int] = None) -> Tuple[str, List[str]]:
        if target_format == "sigma":
            return sigma_io.dump_sigma(rules, self.mapper), []
        if target_format == "wazuh-xml":
            low, high = self.settings["local_id_range"]
            if start_id is not None and not 1 <= start_id <= high:
                raise ValueError(f"the first rule id must be between 1 and {high} (local_id_range in config/settings.yml)")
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
        if source_format == "wazuh5":
            return ConversionResult(errors=["This is a Wazuh 5 rule already. SigmaForge converts into Wazuh 5, not out of it. "
                                            "Load it on the Migrate page to see its ATT&CK coverage."])
        if source_format == target_format:
            return ConversionResult(errors=[f"source and target are both '{source_format}'"])

        if target_format == "wazuh5":
            return self._to_wazuh5(text, source_format, source_name, scope, started)

        rules, warnings, errors = self.read(text, source_format, source_name)
        result = ConversionResult(rules=rules, warnings=list(warnings), errors=list(errors))
        if source_format == "elastalert2":
            rules, refused = elastalert.flat_rules(rules, for_wazuh4=target_format == "wazuh-xml")
            result.rules = rules
            result.errors += refused
        if not rules:
            result.errors = result.errors or ["no rules found in the input"]
            return result

        # Wazuh rules inherit from their parent; flat formats do not. Fold the
        # chain in before writing one, or the output silently widens the rule.
        fold: Optional[inherit.FoldResult] = None
        if fold_parents is None:
            fold_parents = bool(self.settings.get("fold_parents", True))
        if fold_parents and source_format == "wazuh-xml" and target_format in ("sigma", "elastalert2"):
            # Most parents are stock rules. Pull in just the chains this
            # conversion references rather than all 4,486, or every if_group
            # would look ambiguous -- `syslog` alone matches hundreds.
            combined = list(scope or [])
            if len(self.stock):
                in_scope = {str(r.id) for r in combined if r.id}
                from_stock = self.stock.scope_for(list(rules) + combined)
                # Input ids stay in: fold_parents lets the input win, but needs the
                # stock original of an overwrite="yes" rule for its if_sid/if_group.
                combined += [r for r in from_stock if str(r.id) not in in_scope]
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
        if target_format in LEGACY_FORMATS:
            result.warnings.append(f"{target_format} is {LEGACY_FORMATS[target_format]}")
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

    def _to_wazuh5(self, text: str, source_format: str, source_name: str,
                   scope: Optional[List[Rule]], started: float) -> ConversionResult:
        """Rules for Wazuh 5.0.0. Parents are always resolved: a rule written without them is wrong."""
        if source_format == "wazuh5-yaml":
            return ConversionResult(errors=["a Wazuh 5 beta asset cannot be turned into a 5.0.0 rule; "
                                            "convert the original Wazuh 4, Sigma or ElastAlert2 rule"])
        rules, warnings, errors = self.read(text, source_format, source_name)
        if not rules:
            return ConversionResult(warnings=warnings, errors=errors or ["no rules found in the input"])
        sigma = ([(source_name or "input", d) for d in migrate.sigma_documents(text)]
                 if source_format == "sigma" else [])
        own = {str(r.id) if source_format == "wazuh-xml" else r.title for r in rules}
        counted: List[Rule] = []
        context: List[Rule] = []
        if source_format != "sigma":
            # A rule that counts others is worth nothing without them, so they are converted along.
            counted = migrate.counted_rules(rules, scope or [], self.stock)
        if source_format == "wazuh-xml" or counted:
            context = migrate.context_for(counted + rules, scope or [])
        done = migrate.run(self, context + counted + rules, sigma, target=self.w5_target,
                           only=own | {str(r.id) for r in counted} if source_format == "wazuh-xml" or counted else None)
        extra: Dict[str, List[str]] = {}            # converted counted rule -> the input rules that count it
        if counted:
            for row in done.rows:
                for i in row.get("counts") or []:
                    if row["id"] in own and i not in own:
                        extra.setdefault(i, []).append(row["id"])
            done.rows = [row for row in done.rows if row["id"] in own or row["id"] in extra]
            done.docs = {k: d for k, d in done.docs.items() if k in own or k in extra}
            done.monitors = {k: m for k, m in done.monitors.items() if k in own}
        named = {row["key"] for row in done.rows}
        for row in done.rows:                       # ElastAlert: the rule for the single event a monitor counts
            for i in row.get("counts") or []:
                if i not in named and i in done.docs:
                    extra[i] = [row["id"]]
        result = ConversionResult(rules=rules, warnings=list(warnings), errors=list(errors))
        result.output = "---\n".join(
            (f"# Not in your input: rule {_line(k)} is counted by {_line(', '.join(extra[k]))}. Load it too.\n" if k in extra else "")
            + done.rule_yaml(k) for k in sorted(done.docs, key=lambda k: k in extra))
        result.monitors = [{"id": k, "text": done.monitor_json(k)} for k in done.monitors]
        result.dependencies = deps_mod.from_migration(done, source_format)
        done.rows = [row for row in done.rows if row["id"] not in extra]
        counts = done.summary()
        result.stats = {
            "source_format": source_format, "target_format": "wazuh5", "rules_in": len(done.rows),
            "rules_out": len(done.docs) - len(extra), "monitors_out": len(done.monitors), "counted_out": len(extra),
            "silent": counts["silent"], "conditions": sum(len(r.conditions) for r in rules),
            "unmapped_fields": [], "elapsed_ms": round((time.time() - started) * 1000, 1),
        }
        return result


# --------------------------------------------------------------------------

MAX_ARCHIVE_BYTES = 200 * 1024 * 1024     # unpacked
MAX_ARCHIVE_FILES = 20000


def _line(text: str) -> str:
    """Text from a rule, safe inside a one-line YAML comment."""
    return " ".join(text.split())


def archive_members(data: bytes) -> List[Tuple[str, str]]:
    """(path, text) of the rule files in a .zip or .tar.gz. Nothing is written to disk, so a
    hostile path in the archive has nowhere to go; the size limits stop a decompression bomb."""
    found: List[Tuple[str, str]] = []
    total = 0

    def keep(name: str, size: int) -> bool:
        nonlocal total
        if not name.lower().endswith(RULE_EXTENSIONS) or posixpath.basename(name).startswith("._"):
            return False
        total += size
        if total > MAX_ARCHIVE_BYTES or len(found) >= MAX_ARCHIVE_FILES:
            raise ValueError("the archive is too large to load")
        return True

    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if not info.is_dir() and keep(info.filename, info.file_size):
                    if info.flag_bits & 1:
                        raise ValueError("the archive has a password; unpack it first")
                    with archive.open(info) as handle:
                        found.append((info.filename, yamlio.decode(handle.read(info.file_size + 1))))
    else:
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
                for member in archive:
                    if member.isfile() and keep(member.name, member.size):
                        found.append((member.name, yamlio.decode(archive.extractfile(member).read())))
        except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
            raise ValueError("not a readable .zip or .tar.gz") from exc
    return found


def load_order(path: str) -> Tuple[int, str]:
    """Wazuh reads ruleset/rules before etc/rules, and the later definition of an id wins."""
    flat = path.replace("\\", "/")
    return (1 if "etc/rules/" in flat else 0, flat)


def is_decoder_file(path: str, text: str) -> bool:
    return path.lower().endswith(".xml") and "<decoder" in text and "<rule " not in text


# --------------------------------------------------------------------------


@dataclass
class DiskFile:
    """Where a loaded file lives, and what it was when read: saving refuses a file someone changed since."""

    path: str
    sha256: str
    newline: str = "\n"
    encoding: str = "utf-8"
    bom: bool = False


@dataclass
class RuleFile:
    """One loaded file: its text as it is now, and as it was loaded or last saved."""

    key: str                        # unique: a path on disk, a path inside an archive, or the name it came with
    name: str                       # the file name alone, as Wazuh and the checks know it
    format: str
    text: Optional[str]             # None for Wazuh's own rules that ship with SigmaForge: there is no file
    loaded: Optional[str]
    rules: List[Rule] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    sigma: List[Tuple[str, Dict[str, Any]]] = field(default_factory=list)
    disk: Optional[DiskFile] = None
    new: bool = False               # made in SigmaForge, not saved yet

    @property
    def changed(self) -> bool:
        return self.new or self.text != self.loaded

    def source(self) -> Dict[str, Any]:
        return {"name": self.name, "format": self.format, "rules": len(self.rules),
                "errors": len(self.errors), "warnings": len(self.warnings)}


STOCK_KEY = "*wazuh-stock*"
SHIPPED_NAME = re.compile(r"^0\d{3}-.+\.xml$")


def read_disk(path: str) -> Tuple[str, DiskFile]:
    """The text of a file, and what is needed to write it back the way it was."""
    with open(path, "rb") as handle:
        data = handle.read()
    text = yamlio.decode(data).replace("\r\n", "\n")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding, bom = "utf-16", True
    elif data.startswith(codecs.BOM_UTF8):
        encoding, bom = "utf-8", True
    else:
        try:
            data.decode("utf-8")
            encoding, bom = "utf-8", False
        except UnicodeDecodeError:
            encoding, bom = "cp1252", False
    return text, DiskFile(path=os.path.abspath(path), sha256=hashlib.sha256(data).hexdigest(),
                          newline="\r\n" if b"\r\n" in data else "\n", encoding=encoding, bom=bom)


@dataclass
class Workspace:
    """A loaded ruleset plus everything derived from it."""

    converter: Converter
    rules: List[Rule] = field(default_factory=list)
    sources: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    loaded_at: float = 0.0
    sigma: List[Tuple[str, Dict[str, Any]]] = field(default_factory=list)   # documents as written
    files: Dict[str, RuleFile] = field(default_factory=dict)                # in load order
    loose_errors: List[str] = field(default_factory=list)                   # errors that belong to no file
    changes: List[Any] = field(default_factory=list)                        # manage.Change, newest last
    _cache: Dict[str, Any] = field(default_factory=dict, repr=False)
    # The web server answers requests in parallel. A page must not read a half-loaded ruleset, nor two
    # pages both do the same ten seconds of work.
    _lock: Any = field(default_factory=threading.RLock, repr=False, compare=False)

    def clear(self) -> None:
        self.rules, self.sources, self.errors, self.warnings, self.sigma = [], [], [], [], []
        self.files, self.loose_errors, self.changes = {}, [], []
        self._cache = {}

    @property
    def unsaved(self) -> List[RuleFile]:
        return [f for f in self.files.values() if f.changed]

    def _loose(self, message: str) -> None:
        self.errors.append(message)
        self.loose_errors.append(message)

    def parse_file(self, text: str, name: str, source_format: str) -> Tuple[List[Rule], List[str], List[str], List[Any]]:
        """(rules, warnings, errors, sigma documents) of one file's text."""
        sigma_docs: List[Any] = []
        try:
            rules, warnings, errors = self.converter.read(text, source_format, name)
            if source_format == "sigma" and rules:
                sigma_docs = [(name, d) for d in migrate.sigma_documents(text)]
        except Exception as exc:    # one unreadable file must not lose the other 200
            rules, warnings, errors = [], [], [f"{name}: {exc}"]
        for rule in rules:
            rule.source_name = rule.source_name or name
            if not rule.source_name.endswith((".xml", ".yml", ".yaml")):
                rule.source_name = name
        # With 200 files loaded, an error that names none of them cannot be acted on.
        errors = [e if name in e else f"{name}: {e}" for e in errors]
        return rules, list(warnings), errors, sigma_docs

    def reassemble(self) -> None:
        """Everything derived from the files, after one of them changed."""
        with self._lock:
            files = list(self.files.values())
            self.rules = [r for f in files for r in f.rules]
            self.sources = [f.source() for f in files]
            self.warnings = [w for f in files for w in f.warnings]
            self.errors = [e for f in files for e in f.errors] + list(self.loose_errors)
            self.sigma = [d for f in files for d in f.sigma]
            self._cache = {}
            self.loaded_at = time.time()

    def file_of(self, rule: Rule) -> Optional[RuleFile]:
        return next((f for f in self.files.values() if any(r is rule for r in f.rules)), None)

    def writable(self, entry: RuleFile) -> Tuple[bool, str]:
        """Whether SigmaForge may change this file, and why not."""
        if entry.key == STOCK_KEY or entry.text is None:
            return False, "These are Wazuh's own rules. Change one with a copy that overwrites it."
        flat = entry.key.replace("\\", "/")
        if "ruleset/rules/" in flat or ("etc/rules/" not in flat and SHIPPED_NAME.match(entry.name)):
            return False, ("This file ships with Wazuh, and an upgrade replaces it. Change a rule in it with a copy "
                           "in one of your own files that overwrites it.")
        return True, ""

    @contextmanager
    def replacing(self, replace: bool = True) -> Iterator[None]:
        """Load something new; if it yields no rule at all, keep what was there and raise ValueError."""
        with self._lock:
            with self._replacing(replace):
                yield

    @contextmanager
    def _replacing(self, replace: bool) -> Iterator[None]:
        names = ("rules", "sources", "errors", "warnings", "sigma", "files", "loose_errors", "changes", "_cache")
        before = {n: getattr(self, n) for n in names}
        rules = 0 if replace else len(self.rules)
        kept = {n: type(v)() if replace else copy(v) for n, v in before.items()}
        self.__dict__.update(kept)
        errors = len(self.errors)
        try:
            yield
            if len(self.rules) == rules:
                raise ValueError((self.errors[errors:] or ["no rules were found there"])[0])
        except BaseException:
            self.__dict__.update(before)
            raise

    def _cached(self, key: str, make: Any) -> Any:
        with self._lock:
            if key not in self._cache:
                self._cache[key] = make()
            return self._cache[key]

    def load_paths(self, paths: List[str], replace: bool = True) -> None:
        if replace:
            self.clear()
        files: List[str] = []
        for path in paths:
            if os.path.isdir(path):
                for root, _dirs, names in os.walk(path):
                    files.extend(
                        os.path.join(root, name) for name in sorted(names) if name.lower().endswith(RULE_EXTENSIONS)
                    )
            elif path.lower().endswith(ARCHIVES) and os.path.isfile(path):
                with open(path, "rb") as handle:
                    self.load_archive(handle.read())
            elif os.path.exists(path):
                files.append(path)
            else:
                self._loose(f"{path}: not found")
        for path in sorted(files, key=load_order):
            try:
                text, disk = read_disk(path)
            except OSError as exc:
                self._loose(f"{path}: {exc.strerror or exc}")
                continue
            if not is_decoder_file(path, text):
                self.load_text(text, os.path.basename(path), key=disk.path.replace("\\", "/"), disk=disk)

    def load_archive(self, data: bytes) -> None:
        members = [(n, t) for n, t in archive_members(data) if not is_decoder_file(n, t)]
        if not members:
            self._loose("the archive holds no rule files (.xml, .yml, .yaml)")
        for name, text in sorted(members, key=lambda m: load_order(m[0])):
            self.load_text(text, posixpath.basename(name), key=name)

    def load_stock(self) -> None:
        """The Wazuh 4 rules that ship with SigmaForge, to look around without a ruleset at hand."""
        rules = [copy(r) for r in self.converter.stock.all()]
        entry = RuleFile(key=self._unique(STOCK_KEY), name="Wazuh's own rules", format="wazuh-xml", text=None,
                         loaded=None, rules=rules)
        self._add(entry)

    def _unique(self, key: str) -> str:
        """The same file loaded twice keeps both, as Wazuh would read both."""
        out, n = key, 1
        while out in self.files:
            n += 1
            out = f"{key} ({n})"
        return out

    def _add(self, entry: RuleFile) -> None:
        self.files[entry.key] = entry
        self._cache = {}
        self.loaded_at = time.time()
        self.rules.extend(entry.rules)
        self.warnings.extend(entry.warnings)
        self.errors.extend(entry.errors)
        self.sigma += entry.sigma
        self.sources.append(entry.source())

    def load_text(self, text: str, name: str, source_format: str = "auto", key: Optional[str] = None,
                  disk: Optional[DiskFile] = None) -> None:
        if source_format == "auto":
            source_format = detect_format(text, name)
        rules, warnings, errors, sigma_docs = self.parse_file(text, name, source_format)
        self._add(RuleFile(key=self._unique(key or name), name=name, format=source_format, text=text, loaded=text,
                           rules=rules, warnings=warnings, errors=errors, sigma=sigma_docs, disk=disk))

    def graph(self):
        return self._cached("graph", lambda: build_graph(self.rules, self.converter.domains))

    def migration(self, child_alerts: str = "both", sysmon_tags: bool = False) -> migrate.Migration:
        return self._cached(f"migration:{child_alerts}:{sysmon_tags}", lambda: migrate.run(
            self.converter, self.rules, self.sigma, self.errors, target=self.converter.w5_target,
            child_alerts=child_alerts, sysmon_tags=sysmon_tags))

    def coverage_page(self, child_alerts: str = "both", sysmon_tags: bool = False) -> str:
        """ATT&CK coverage of the rules that convert, as one HTML page."""
        def make() -> str:
            done = self.migration(child_alerts, sysmon_tags)
            attack, lsmap, scope = coverage.load_config(self.converter.base_dir)
            telemetry, evidence = coverage.local_data(self.converter.base_dir)
            rules = list(done.docs.items())
            fired, stale = coverage.load_evidence(evidence, rules)
            origins = {r["key"]: "own" if r["own"] else "stock" for r in done.rows}
            return coverage_html.render(coverage.compute(rules, attack, lsmap, scope, telemetry, fired, origins, stale), attack)
        return self._cached(f"coverage:{child_alerts}:{sysmon_tags}", make)

    def lint(self):
        return self._cached("lint", self._lint)

    def _lint(self):
        low, high = self.converter.settings["local_id_range"]
        return lint(
            [r for r in self.rules if r.origin != "wazuh5-rule"],     # written for Wazuh 5, not checked as Wazuh 4
            graph=self.graph(),
            known_fields=set(self.converter.mapper.known_wazuh_fields()),
            local_range=(low, high),
            stock=self.converter.stock,
        )

    def blast_radius(self, rule_id: str) -> List[str]:
        return descendants(self.graph(), rule_id)

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            return self._summary()

    def _summary(self) -> Dict[str, Any]:
        graph = self.graph()
        return {
            "sources": self.sources,
            "rules": len(self.rules),
            "errors": self.errors,
            "warnings": self.warnings[:200],
            "graph": graph.to_dict()["stats"],
            "loaded_at": self.loaded_at,
            "unsaved": len(self.unsaved),
            "changes": len(self.changes),
        }
