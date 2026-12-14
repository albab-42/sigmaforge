"""Build the rule dependency graph an L2/L3 analyst can actually read.

A Wazuh ruleset is a forest, not a list. `if_sid` and `if_group` decide which
rules are even evaluated for an event, and `if_matched_sid` /
`if_matched_group` wire correlation rules onto their triggers. When a chain
goes silent, the cause is almost always in those edges rather than in the
match conditions -- so the graph is the first thing to look at.

Two edge kinds, deliberately kept distinct:
  parent   -- if_sid / if_group: "this rule only runs when the parent fired"
  trigger  -- if_matched_sid / if_matched_group: correlation input
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set

from .models import Rule

# Use-case domains. The first pattern that matches a rule's groups, logsource
# or description wins. Edit config/domains.yml to change this without code.
DEFAULT_DOMAINS = [
    ("Authentication & Access", r"authentication|logon|login|brute|password|sshd|win_authentication|account"),
    ("Endpoint & Malware", r"sysmon|malware|virus|hash|process|lolbin|mimikatz|persistence|powershell"),
    ("Network & Perimeter", r"firewall|paloalto|suricata|ids|ips|network|dos|scan|portscan"),
    ("Email & Phishing", r"barracuda|mail|phish|smtp|spam|attachment"),
    ("Web & Application", r"web|apache|nginx|iis|sql|xss|attack|shellshock|url"),
    ("File Integrity", r"syscheck|fim|integrity|ossec.*checksum"),
    ("Threat Intelligence", r"misp|threatintel|ioc|virustotal|reputation"),
    ("System & Availability", r"oom|systemd|service|disk|memory|agent|ossec|manager"),
    ("Policy & Compliance", r"pci_dss|gdpr|hipaa|nist|tsc|policy|audit"),
]


@dataclass
class Node:
    id: str
    label: str
    level: int
    domain: str
    groups: List[str] = field(default_factory=list)
    mitre: List[str] = field(default_factory=list)
    origin: str = ""
    source: str = ""
    line: Optional[int] = None
    has_correlation: bool = False
    condition_count: int = 0
    external: bool = False  # referenced but not present in the loaded set
    noalert: bool = False


@dataclass
class Edge:
    source: str
    target: str
    kind: str  # parent | group | trigger | trigger_group
    dangling: bool = False


@dataclass
class RuleGraph:
    nodes: List[Node] = field(default_factory=list)
    edges: List[Edge] = field(default_factory=list)
    roots: List[str] = field(default_factory=list)
    domains: Dict[str, List[str]] = field(default_factory=dict)
    group_index: Dict[str, List[str]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "nodes": [asdict(n) for n in self.nodes],
            "edges": [asdict(e) for e in self.edges],
            "roots": self.roots,
            "domains": self.domains,
            "stats": {
                "rules": len([n for n in self.nodes if not n.external]),
                "external_refs": len([n for n in self.nodes if n.external]),
                "edges": len(self.edges),
                "dangling": len([e for e in self.edges if e.dangling]),
                "domains": len(self.domains),
            },
        }


def classify(rule: Rule, domains=None) -> str:
    domains = domains or DEFAULT_DOMAINS
    haystack = " ".join(
        rule.groups
        + list(rule.logsource.values())
        + rule.mitre
        + [rule.description or "", rule.title or ""]
    ).lower()
    for name, pattern in domains:
        if re.search(pattern, haystack):
            return name
    return "Unclassified"


def build_graph(rules: List[Rule], domains=None) -> RuleGraph:
    graph = RuleGraph()
    by_id: Dict[str, Rule] = {}
    group_members: Dict[str, List[str]] = defaultdict(list)

    for rule in rules:
        if rule.id:
            by_id[rule.id] = rule
            for group in rule.groups:
                group_members[group].append(rule.id)

    known: Set[str] = set(by_id)
    referenced_external: Set[str] = set()

    for rule in rules:
        if not rule.id:
            continue
        graph.nodes.append(
            Node(
                id=rule.id,
                label=(rule.description or rule.title or rule.id)[:110],
                level=rule.level,
                domain=classify(rule, domains),
                groups=rule.groups,
                mitre=rule.mitre,
                origin=rule.origin,
                source=rule.source_name,
                line=rule.line,
                has_correlation=bool(rule.correlation and (rule.correlation.frequency or rule.correlation.if_matched_sid or rule.correlation.if_matched_group)),
                condition_count=len(rule.conditions),
                noalert="noalert" in rule.options or rule.level == 0,
            )
        )

    def add_edge(parent: str, child: str, kind: str) -> None:
        dangling = parent not in known and not parent.startswith("group:")
        if dangling:
            referenced_external.add(parent)
        graph.edges.append(Edge(source=parent, target=child, kind=kind, dangling=dangling))

    # Wazuh hangs an if_group rule under the members it has already loaded, never under
    # later ones. Linking every member drew loops between siblings that do not exist.
    position: Dict[str, int] = {}
    for n, rule in enumerate(rules):
        if rule.id:
            position.setdefault(rule.id, n)

    for rule in rules:
        if not rule.id:
            continue
        has_parent = False
        if rule.parent_sid:
            # if_sid accepts a comma-separated list.
            for sid in re.split(r"[,\s]+", rule.parent_sid.strip()):
                if sid:
                    add_edge(sid, rule.id, "parent")
                    has_parent = True
        if rule.parent_group:
            for group in re.split(r"[,|]", rule.parent_group.strip()):
                group = group.strip()
                if not group:
                    continue
                members = [m for m in group_members.get(group, []) if position[m] < position[rule.id]]
                if members:
                    for member in members:
                        if member != rule.id:
                            graph.edges.append(Edge(source=member, target=rule.id, kind="group"))
                            has_parent = True
                else:
                    node_id = f"group:{group}"
                    if node_id not in known:
                        known.add(node_id)
                        graph.nodes.append(
                            Node(
                                id=node_id,
                                label=f"group: {group} (outside loaded set)",
                                level=0,
                                domain=classify(rule, domains),
                                external=True,
                            )
                        )
                    graph.edges.append(Edge(source=node_id, target=rule.id, kind="group"))
                    has_parent = True
        if rule.correlation:
            if rule.correlation.if_matched_sid:
                for sid in re.split(r"[,\s]+", rule.correlation.if_matched_sid.strip()):
                    if sid:
                        add_edge(sid, rule.id, "trigger")
            if rule.correlation.if_matched_group:
                group = rule.correlation.if_matched_group.strip()
                members = group_members.get(group, [])
                if members:
                    for member in members:
                        # A rule that belongs to the group it counts would
                        # trigger on its own alerts. That is a real defect, but
                        # drawing it as a self-loop makes the tree unreadable,
                        # so the linter reports it instead (CR008).
                        if member == rule.id:
                            continue
                        graph.edges.append(Edge(source=member, target=rule.id, kind="trigger_group"))
                else:
                    node_id = f"group:{group}"
                    if node_id not in known:
                        known.add(node_id)
                        graph.nodes.append(
                            Node(id=node_id, label=f"group: {group} (outside loaded set)", level=0, domain="Unclassified", external=True)
                        )
                    graph.edges.append(Edge(source=node_id, target=rule.id, kind="trigger_group"))
        if not has_parent:
            graph.roots.append(rule.id)

    for missing in sorted(referenced_external):
        graph.nodes.append(
            Node(
                id=missing,
                label=f"rule {missing} (not in loaded set - stock ruleset?)",
                level=0,
                domain="External",
                external=True,
            )
        )
        graph.roots.append(missing)

    domain_index: Dict[str, List[str]] = defaultdict(list)
    for node in graph.nodes:
        domain_index[node.domain].append(node.id)
    graph.domains = dict(sorted(domain_index.items()))
    graph.group_index = {k: v for k, v in sorted(group_members.items())}
    graph.roots = sorted(set(graph.roots))
    return graph


def descendants(graph: RuleGraph, rule_id: str) -> List[str]:
    """Everything downstream of a rule -- the blast radius of changing it."""
    children: Dict[str, List[str]] = defaultdict(list)
    for edge in graph.edges:
        children[edge.source].append(edge.target)
    seen: Set[str] = set()
    stack = [rule_id]
    while stack:
        current = stack.pop()
        for child in children.get(current, []):
            if child not in seen:
                seen.add(child)
                stack.append(child)
    return sorted(seen)


def find_cycles(graph: RuleGraph) -> List[List[str]]:
    children: Dict[str, List[str]] = defaultdict(list)
    for edge in graph.edges:
        if edge.kind in ("parent", "group"):
            children[edge.source].append(edge.target)
    cycles: List[List[str]] = []
    state: Dict[str, int] = {}
    path: List[str] = []

    def visit(node: str) -> None:
        state[node] = 1
        path.append(node)
        for child in children.get(node, []):
            if state.get(child, 0) == 0:
                visit(child)
            elif state.get(child) == 1:
                start = path.index(child)
                cycles.append(path[start:] + [child])
        path.pop()
        state[node] = 2

    for node in list(children):
        if state.get(node, 0) == 0:
            visit(node)
    return cycles
