"""The intermediate representation every format converts through.

Sigma, Wazuh 4 XML, Wazuh 5 engine YAML and ElastAlert2 all describe "match
these fields, then alert" but disagree on almost every detail. Rather than
write six pairwise converters, each adapter reads and writes this model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Comparison operators, named after their Sigma modifiers where one exists.
OPERATORS = (
    "equals",
    "contains",
    "startswith",
    "endswith",
    "re",
    "cidr",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
    "keyword",  # full-text match against the whole log line
)


@dataclass
class FieldMatch:
    """One field comparison. `values` are OR-ed together."""

    field: str
    operator: str = "equals"
    values: List[str] = field(default_factory=list)
    negate: bool = False
    source_field: Optional[str] = None  # pre-mapping name, kept for diffing
    # Wazuh 4 pattern dialect of this one condition: "osregex" (<field>/<regex>
    # without type), "pcre2", or "osmatch" (<match>). Carried per condition so
    # it survives parent folding; None for non-Wazuh-4 sources.
    flavor: Optional[str] = None

    def __post_init__(self) -> None:
        if self.operator not in OPERATORS:
            raise ValueError(f"unknown operator {self.operator!r}")
        self.values = [v if isinstance(v, str) else str(v) for v in self.values]


@dataclass
class Correlation:
    """Frequency / threshold behaviour (Wazuh frequency, Sigma count())."""

    frequency: Optional[int] = None
    timeframe: Optional[int] = None  # seconds
    same_fields: List[str] = field(default_factory=list)
    different_fields: List[str] = field(default_factory=list)
    if_matched_sid: Optional[str] = None
    if_matched_group: Optional[str] = None


@dataclass
class Rule:
    """A single detection, normalised."""

    id: Optional[str] = None
    title: str = ""
    description: str = ""
    level: int = 5  # Wazuh scale 0-16
    severity: str = "medium"  # Sigma scale
    status: str = "experimental"
    author: str = ""
    date: str = ""
    references: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)  # attack.t1110, etc.
    groups: List[str] = field(default_factory=list)  # Wazuh <group>
    logsource: Dict[str, str] = field(default_factory=dict)
    conditions: List[FieldMatch] = field(default_factory=list)  # AND-ed
    parent_sid: Optional[str] = None  # if_sid
    parent_group: Optional[str] = None  # if_group
    correlation: Optional[Correlation] = None
    options: List[str] = field(default_factory=list)
    mitre: List[str] = field(default_factory=list)
    falsepositives: List[str] = field(default_factory=list)
    fields: List[str] = field(default_factory=list)
    # Provenance and conversion bookkeeping
    origin: str = ""  # "sigma" | "wazuh-xml" | "wazuh5" | "elastalert2"
    source_name: str = ""  # original rule name/file
    variant_of: Optional[str] = None  # set when DNF split one rule into many
    variant_index: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    line: Optional[int] = None

    @property
    def display(self) -> str:
        return self.title or self.description or self.id or "(untitled rule)"


@dataclass
class ConversionResult:
    output: str = ""
    rules: List[Rule] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    monitors: List[Dict[str, str]] = field(default_factory=list)      # Wazuh 5 only: {id, text}
    stats: Dict[str, Any] = field(default_factory=dict)
    # A dependencies.DependencyReport. Typed loosely to keep models.py free of
    # imports from the modules that import it.
    dependencies: Any = None

    @property
    def ok(self) -> bool:
        return not self.errors


# Sigma severity <-> Wazuh level. Wazuh 0-15 is coarse at the top end, so the
# reverse map picks the midpoint of each band rather than the boundary.
SEVERITY_TO_LEVEL = {
    "informational": 3,
    "low": 5,
    "medium": 8,
    "high": 12,
    "critical": 14,
}


def level_to_severity(level: int) -> str:
    if level <= 3:
        return "informational"
    if level <= 6:
        return "low"
    if level <= 9:
        return "medium"
    if level <= 12:
        return "high"
    return "critical"


def severity_to_level(severity: str) -> int:
    return SEVERITY_TO_LEVEL.get((severity or "").lower(), 5)
