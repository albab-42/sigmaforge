"""Sigma `condition:` expression parser.

Sigma conditions are a small boolean language over the named search
identifiers declared under `detection:`. Wazuh rules, by contrast, AND all
of their conditions together and have no grouping operator, so every OR in a
Sigma condition has to become a separate Wazuh rule. That means the parse
tree is only half the job -- we also expand it to disjunctive normal form so
the emitter can walk one conjunction per output rule.

Grammar:
    expr    := or_expr
    or_expr := and_expr ('or' and_expr)*
    and_expr:= not_expr ('and' not_expr)*
    not_expr:= 'not' not_expr | atom
    atom    := '(' expr ')' | quantifier | IDENT
    quant   := ('1' | 'all' | INT) 'of' (IDENT_GLOB | 'them')
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Iterable, List, Sequence

TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<lparen>\()
      | (?P<rparen>\))
      | (?P<pipe>\|)
      | (?P<word>[A-Za-z0-9_*\-./]+)
    )
    """,
    re.VERBOSE,
)

MAX_DEPTH = 50
KEYWORDS = {"and", "or", "not", "of", "them"}


class ConditionError(ValueError):
    """Raised when a condition string cannot be parsed."""


# --------------------------------------------------------------------------
# AST
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Ref:
    """A reference to a named search identifier under `detection:`."""

    name: str


@dataclass(frozen=True)
class Quant:
    """`1 of selection_*`, `all of them`, `2 of filter_*`."""

    count: int | str  # int, or "all"
    pattern: str  # glob, or "them"


@dataclass(frozen=True)
class Not:
    node: object


@dataclass(frozen=True)
class And:
    nodes: tuple


@dataclass(frozen=True)
class Or:
    nodes: tuple


@dataclass
class ParsedCondition:
    tree: object
    aggregation: str | None = None  # text after `|`, unsupported downstream
    near: bool = False


# --------------------------------------------------------------------------
# Tokenizer / parser
# --------------------------------------------------------------------------


def tokenize(text: str) -> List[str]:
    tokens: List[str] = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        match = TOKEN_RE.match(text, pos)
        if not match:
            raise ConditionError(f"unexpected character {text[pos]!r} at offset {pos}")
        pos = match.end()
        tokens.append(match.group().strip())
    return tokens


class _Parser:
    def __init__(self, tokens: Sequence[str]):
        self.tokens = list(tokens)
        self.i = 0
        self.depth = 0

    def peek(self) -> str | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def next(self) -> str:
        tok = self.peek()
        if tok is None:
            raise ConditionError("unexpected end of condition")
        self.i += 1
        return tok

    def accept(self, word: str) -> bool:
        if (tok := self.peek()) is not None and tok.lower() == word:
            self.i += 1
            return True
        return False

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise ConditionError(f"trailing tokens from {self.peek()!r}")
        return node

    def parse_or(self):
        nodes = [self.parse_and()]
        while self.accept("or"):
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else Or(tuple(nodes))

    def parse_and(self):
        nodes = [self.parse_not()]
        while self.accept("and"):
            nodes.append(self.parse_not())
        return nodes[0] if len(nodes) == 1 else And(tuple(nodes))

    def parse_not(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ConditionError(f"the condition is nested more than {MAX_DEPTH} levels deep")
        try:
            return Not(self.parse_not()) if self.accept("not") else self.parse_atom()
        finally:
            self.depth -= 1

    def parse_atom(self):
        tok = self.next()
        if tok == "(":
            node = self.parse_or()
            if self.next() != ")":
                raise ConditionError("unbalanced parenthesis")
            return node
        low = tok.lower()
        if low in {"all"} or low.isdigit():
            if not self.accept("of"):
                raise ConditionError(f"expected 'of' after {tok!r}")
            target = self.next()
            count = "all" if low == "all" else int(low)
            return Quant(count, target)
        if low in KEYWORDS:
            raise ConditionError(f"unexpected keyword {tok!r}")
        return Ref(tok)


def parse_condition(text: str) -> ParsedCondition:
    """Parse a Sigma condition string into an AST.

    Aggregations (`| count() > 5`) and `| near` are split off and returned
    separately; Wazuh expresses those with frequency/timeframe rules rather
    than with a match expression, so the emitter handles them apart from the
    boolean tree.
    """
    if not isinstance(text, str) or not text.strip():
        raise ConditionError("condition is empty")
    head, sep, tail = text.partition("|")
    tree = _Parser(tokenize(head)).parse()
    aggregation = tail.strip() if sep else None
    return ParsedCondition(
        tree=tree,
        aggregation=aggregation or None,
        near=bool(aggregation and aggregation.lower().startswith("near")),
    )


# --------------------------------------------------------------------------
# Resolution + DNF
# --------------------------------------------------------------------------


def expand_quantifiers(node, identifiers: Iterable[str]):
    """Replace `N of pattern` nodes with explicit And/Or trees."""
    names = list(identifiers)
    if isinstance(node, Quant):
        if node.pattern.lower() == "them":
            matched = names
        else:
            matched = [n for n in names if fnmatch.fnmatchcase(n, node.pattern)]
        if not matched:
            raise ConditionError(f"'{node.count} of {node.pattern}' matched no search identifiers")
        refs = tuple(Ref(n) for n in matched)
        if node.count == "all":
            return And(refs) if len(refs) > 1 else refs[0]
        if node.count == 1:
            return Or(refs) if len(refs) > 1 else refs[0]
        # `N of x*` with N>1 has no clean boolean expansion that Wazuh can
        # express; treat it as "all" and let the caller warn.
        return And(refs)
    if isinstance(node, Not):
        return Not(expand_quantifiers(node.node, names))
    if isinstance(node, And):
        return And(tuple(expand_quantifiers(n, names) for n in node.nodes))
    if isinstance(node, Or):
        return Or(tuple(expand_quantifiers(n, names) for n in node.nodes))
    return node


def push_negations(node):
    """Apply De Morgan so that Not only ever wraps a Ref."""
    if isinstance(node, Not):
        inner = node.node
        if isinstance(inner, Not):
            return push_negations(inner.node)
        if isinstance(inner, And):
            return Or(tuple(push_negations(Not(n)) for n in inner.nodes))
        if isinstance(inner, Or):
            return And(tuple(push_negations(Not(n)) for n in inner.nodes))
        return Not(push_negations(inner))
    if isinstance(node, And):
        return And(tuple(push_negations(n) for n in node.nodes))
    if isinstance(node, Or):
        return Or(tuple(push_negations(n) for n in node.nodes))
    return node


def to_dnf(node, limit: int = 64) -> List[List[object]]:
    """Return a list of conjunctions; each conjunction is a list of leaves.

    Leaves are `Ref` or `Not(Ref)`. `limit` caps the combinatorial blow-up
    from wide ORs so a pathological rule cannot generate thousands of Wazuh
    rules; callers should surface a warning when the cap trims output.
    """
    node = push_negations(node)

    def walk(n) -> List[List[object]]:
        if isinstance(n, Or):
            out: List[List[object]] = []
            for child in n.nodes:
                out.extend(walk(child))
            return out
        if isinstance(n, And):
            product: List[List[object]] = [[]]
            for child in n.nodes:
                child_terms = walk(child)
                merged: List[List[object]] = []
                for existing in product:
                    for term in child_terms:
                        merged.append(existing + term)
                        if len(merged) >= limit:
                            break
                    if len(merged) >= limit:
                        break
                product = merged
            return product
        return [[n]]

    return [dedupe(term) for term in walk(node)][:limit]


def dedupe(term: List[object]) -> List[object]:
    seen = []
    for item in term:
        if item not in seen:
            seen.append(item)
    return seen


def referenced_names(node) -> List[str]:
    out: List[str] = []

    def walk(n):
        if isinstance(n, Ref):
            out.append(n.name)
        elif isinstance(n, Not):
            walk(n.node)
        elif isinstance(n, (And, Or)):
            for child in n.nodes:
                walk(child)

    walk(node)
    return out


def render(node) -> str:
    """Render an AST back to Sigma condition syntax (used for XML -> Sigma)."""
    if isinstance(node, Ref):
        return node.name
    if isinstance(node, Not):
        inner = render(node.node)
        if isinstance(node.node, (And, Or)):
            inner = f"({inner})"
        return f"not {inner}"
    if isinstance(node, And):
        return " and ".join(_wrap(n, Or) for n in node.nodes)
    if isinstance(node, Or):
        return " or ".join(render(n) for n in node.nodes)
    if isinstance(node, Quant):
        return f"{node.count} of {node.pattern}"
    raise ConditionError(f"cannot render node {node!r}")


def _wrap(node, lower_precedence) -> str:
    text = render(node)
    return f"({text})" if isinstance(node, lower_precedence) else text
