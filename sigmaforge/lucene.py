"""What an ElastAlert2 filter matches, as a tree of field tests.

`parse` reads Lucene's query_string language, `read_filter` the query DSL around it. Both follow what the indexer
does, not what the text looks like:

* AND and OR have no precedence in Lucene. `a AND b OR c` requires a and b, and c changes nothing.
* A wildcard or a regex covers the whole value, so `/cmd/` finds only the value `cmd`.
* A `*` inside quotes is an ordinary character.

Where a filter cannot have worked as written, but leaves no doubt about what was meant (the last case, or `^` in a
regex), it is read as meant and a note says so. Everything else that is not understood raises QueryError.
"""

from __future__ import annotations

import itertools
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .condition import And, Not, Or, push_negations
from .models import FieldMatch

TRUE = And(())                          # matches every event
MAX_DEPTH = 40
MAX_CHOICES = 64
MAX_TESTS = 2000
# Analysed into words by the Wazuh index template; every other string field is one exact value.
TEXT_FIELDS = {"full_log", "previous_output", "previous_log"}
_SPECIAL = set('+-!():^[]"{}~*?\\/')
_BOUNDS = {"gt", "gte", "lt", "lte"}
Note = Tuple[str, str, str]             # code, severity, message


class QueryError(ValueError):
    """Why a filter cannot be converted, in words for the person who owns the rule."""

    def __init__(self, message: str, broken: bool = False):
        super().__init__(message)
        self.broken = broken            # the indexer refuses it too


def _note(notes: List[Note], code: str, message: str, severity: str = "attention") -> None:
    if (code, severity, message) not in notes:
        notes.append((code, severity, message))


# ------------------------------------------------------------------- the tree


def join(kind, nodes: Sequence[Any]):
    """And / Or of `nodes`: nested ones flattened, repeats dropped, values of one field gathered."""
    if len(nodes) > MAX_TESTS:
        raise QueryError(f"it holds more than {MAX_TESTS} conditions")
    flat: List[Any] = []
    for node in nodes:
        for part in (node.nodes if isinstance(node, kind) else (node,)):
            if part not in flat:
                flat.append(part)
    if kind is Or:
        if TRUE in flat or not flat:
            return TRUE
        gathered: List[Any] = []
        for part in flat:
            twin = next((g for g in gathered if isinstance(g, FieldMatch) and isinstance(part, FieldMatch)
                         and (g.field, g.operator, g.flavor) == (part.field, part.operator, part.flavor)
                         and part.operator not in _BOUNDS | {"exists"}), None)
            if twin is None:
                gathered.append(FieldMatch(part.field, part.operator, list(part.values), flavor=part.flavor)
                                if isinstance(part, FieldMatch) else part)
            else:
                twin.values += [v for v in part.values if v not in twin.values]
        flat = gathered
    return flat[0] if len(flat) == 1 else kind(tuple(flat))


def simplify(node):
    """Negation only on single tests, no And in And or Or in Or."""
    def walk(n):
        return join(type(n), [walk(c) for c in n.nodes]) if isinstance(n, (And, Or)) else n
    if _contains_not_true(node):
        raise QueryError("one of its conditions can never be true")
    return walk(push_negations(node))


def _contains_not_true(node) -> bool:
    if isinstance(node, Not):
        return node.node == TRUE or _contains_not_true(node.node)
    return isinstance(node, (And, Or)) and any(_contains_not_true(n) for n in node.nodes)


def leaves(node) -> List[FieldMatch]:
    if isinstance(node, FieldMatch):
        return [node]
    return leaves(node.node) if isinstance(node, Not) else [x for n in node.nodes for x in leaves(n)]


def split(node) -> Tuple[List[FieldMatch], List[Any]]:
    """(tests every match must pass, everything else). ANDed together they are `node`."""
    flat, rest = [], []
    for part in node.nodes if isinstance(node, And) else (node,):
        if isinstance(part, FieldMatch):
            flat.append(part)
        elif isinstance(part, Not):
            m = part.node
            flat.append(FieldMatch(m.field, m.operator, list(m.values), negate=True, flavor=m.flavor))
        else:
            rest.append(part)
    return flat, rest


def alternatives(node) -> List[List[Any]]:
    """`node` as an OR of ANDs. Stops growing shortly after MAX_CHOICES."""
    if isinstance(node, Or):
        return [t for n in node.nodes for t in alternatives(n)]
    if isinstance(node, And):
        out: List[List[Any]] = [[]]
        for n in node.nodes:
            out = [a + b for a in out for b in alternatives(n)]
            if len(out) > MAX_CHOICES:
                break
        return out
    return [[node]]


# ------------------------------------------------------------------ one value


def _field(name: str) -> str:
    return re.sub(r"\.(keyword|raw)$", "", name)


def _literal(char: str) -> str:
    return "\\" + char if char in r"\.^$*+?()[]{}|/" else char


def _text(notes: List[Note], name: str, chars: List[Tuple[str, bool]]) -> FieldMatch:
    """A test on an analysed field: whole words, in order, whatever their case."""
    words = "".join(" " if wild else c for c, wild in chars).strip()
    if not words:
        return FieldMatch(name, "exists", ["true"])
    if any(wild for _c, wild in chars[1:-1]):
        raise QueryError(f"a wildcard in the middle of a word of '{name}', which is indexed word by word")
    _note(notes, "EA-TEXT", f"'{name}' is indexed word by word; the rule now looks for the same text anywhere in the line",
          "info")
    return FieldMatch(name, "contains", [words])


def wildcard(notes: List[Note], name: str, chars: List[Tuple[str, bool]], ci: bool = False) -> FieldMatch:
    """`chars` are (character, is it a wildcard)."""
    name = _field(name)
    if chars and all(c == "*" and wild for c, wild in chars):
        return FieldMatch(name, "exists", ["true"])
    if name in TEXT_FIELDS:
        return _text(notes, name, chars)
    body = list(chars)
    head = tail = False
    while body and body[0] == ("*", True):
        head = bool(body.pop(0))
    while body and body[-1] == ("*", True):
        tail = bool(body.pop())
    if not any(wild for _c, wild in body):
        op = "contains" if head and tail else "endswith" if head else "startswith" if tail else "equals"
        return FieldMatch(name, op, ["".join(c for c, _w in body)], flavor="ci" if ci else None)
    rx = "".join((".*" if c == "*" else ".") if wild else _literal(c) for c, wild in body)
    return FieldMatch(name, "re", [("" if head else "^") + rx + ("" if tail else "$")], flavor="pcre2-ci" if ci else "pcre2")


def _plain_chars(value: Any, wild: bool = False) -> List[Tuple[str, bool]]:
    """`\\*` is a star where `*` is a wildcard."""
    out, text, i = [], str(value).lower() if isinstance(value, bool) else str(value), 0
    while i < len(text):
        if wild and text[i] == "\\" and i + 1 < len(text):
            i += 1
            out.append((text[i], False))
        else:
            out.append((text[i], wild and text[i] in "*?"))
        i += 1
    return out


def _branches(rx: str) -> List[str]:
    """The alternatives of a pattern, also when one pair of brackets holds all of them."""
    out, depth, start, i, in_class, wrapped = [], 0, 0, 0, False, rx.startswith("(")
    while i < len(rx):
        c = rx[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                raise QueryError(f"the regex has a ')' too many: {rx[:60]}", broken=True)
            wrapped = wrapped and (depth > 0 or i == len(rx) - 1)
        elif c == "|" and depth == 0:
            out.append(rx[start:i])
            start = i + 1
        i += 1
    if depth or in_class:
        raise QueryError(f"the regex has a bracket that is never closed: {rx[:60]}", broken=True)
    if out:
        return [b for part in out + [rx[start:]] for b in _branches(part)]
    return _branches(rx[1:-1]) if wrapped else [rx]


def _operators(rx: str) -> str:
    """A Lucene regex in the words of other engines. Raises for what they lack."""
    out: List[str] = []
    i, in_class = 0, False
    while i < len(rx):
        c = rx[i]
        if c == "\\":
            after = rx[i + 1:i + 2]
            if after.isalpha() and after.isascii() and after not in "dDwWsS":
                raise QueryError(f"the indexer does not know '\\{after}' in a regex. If the value holds a backslash there, "
                                 f"write it doubled: {rx[:60]}", broken=True)
            out.append(after if after.isdigit() else rx[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == '"':
            end = rx.find('"', i + 1)
            if end < 0:
                raise QueryError(f"the regex has a quote that is never closed: {rx[:60]}", broken=True)
            out += [_literal(x) for x in rx[i + 1:end]]
            i = end + 1
            continue
        elif c == "@":
            c = ".*"
        elif c == "{" and not re.compile(r"\{\d+(,\d*)?\}").match(rx, i):
            raise QueryError(f"'{{' in a regex needs a number after it. If the character itself is meant, write '\\{{': "
                             f"{rx[:60]}", broken=True)
        elif c in "*+?":
            run = re.compile(r"[*+?]+").match(rx, i).group()
            if not out or out[-1] in ("(", "|", "^"):
                out.append("\\" + c)                           # nothing to repeat: the character itself
                i += 1
                continue
            out.append(c if set(run) == {c} else "*")           # `a+?` is (a+)? there, not a lazy match
            i += len(run)
            continue
        elif c in "#~&<>":
            raise QueryError(f"'{c}' in a regex is a Lucene operator that Wazuh 5 does not have. If the character "
                             f"itself is meant, write '\\{c}': {rx[:60]}")
        out.append(c)
        i += 1
    return "".join(out)


def _any_case(rx: str) -> Optional[str]:
    """`[Cc][Mm][Dd]` as `cmd`, when every letter of the pattern is written that way."""
    pairs = re.compile(r"\[([A-Za-z])([A-Za-z])\]")
    plain = pairs.sub(lambda m: m.group(1).lower() if m.group(1).swapcase() == m.group(2) else m.group(), rx)
    rest = re.sub(r"\\.", "", pairs.sub("", rx))
    return plain if plain != rx and not re.search(r"[A-Za-z]", rest) and not re.search(r"\\[A-Za-z]", rx) else None


def regex(notes: List[Note], name: str, pattern: str, ci: bool = False) -> FieldMatch:
    name, rx = _field(name), str(pattern)
    plain = _any_case(rx)
    if plain:
        rx, ci = plain, True
    flags = re.match(r"\(\?i\)", rx)
    if flags:
        _note(notes, "EA-REGEX-MEANT", "a regex starts with (?i), which the indexer does not know, so this test probably "
                                       "never matched. Converted as meant: upper and lower case are the same")
        rx, ci = rx[flags.end():], True
    if re.search(r"(?<!\\)\(\?", rx):
        raise QueryError(f"the regex uses a (?...) group, which the indexer does not know: {rx[:60]}", broken=True)
    values = []
    for branch in _branches(_operators(rx)):
        bare = re.sub(r"(?<!\\)\$$", "", branch[1:] if branch.startswith("^") else branch)
        if bare != branch:
            _note(notes, "EA-REGEX-MEANT", "a regex uses ^ or $, which the indexer reads as ordinary characters, so this "
                                           "test probably never matched. Converted as meant: start and end of the value")
        for part in _branches(bare) if bare != branch else [bare]:
            head = tail = False
            while part.startswith(".*"):
                part, head = part[2:], True
            while part.endswith(".*") and (len(part) - 2 - len(part[:-2].rstrip("\\"))) % 2 == 0:
                part, tail = part[:-2], True
            if not part and (head or tail):
                return FieldMatch(name, "exists", ["true"])
            if name in TEXT_FIELDS:
                raise QueryError(f"a regex on '{name}' sees one word at a time, not the line")
            part = re.sub(r"(?<!\\)/", r"\\/", part)
            values.append(("" if head else "^") + part + ("" if tail else "$"))
    plain_values = [_plain_text(v) for v in values]
    if all(p and p[0] == plain_values[0][0] for p in plain_values):
        return FieldMatch(name, plain_values[0][0], [p[1] for p in plain_values], flavor="ci" if ci else None)
    return FieldMatch(name, "re", values, flavor="pcre2-ci" if ci else "pcre2")


def _plain_text(rx: str) -> Optional[Tuple[str, str]]:
    """(operator, text) of a pattern without any pattern in it."""
    head, body = rx.startswith("^"), rx.removeprefix("^")
    tail = bool(re.search(r"(?<!\\)(\\\\)*\$$", body))
    body = body[:-1] if tail else body
    if not re.fullmatch(r"(?:\\[^A-Za-z0-9]|[^\\.^$*+?()\[\]{}|])+", body, re.S):
        return None
    op = "equals" if head and tail else "startswith" if head else "endswith" if tail else "contains"
    return op, re.sub(r"\\(.)", r"\1", body, flags=re.S)


# --------------------------------------------------------------- query_string


class _Reader:
    def __init__(self, text: str, default_and: bool, default_field: str, notes: List[Note], ci: bool):
        self.s, self.i, self.notes, self.ci = text, 0, notes, ci
        self.default_and, self.default_field, self.depth = default_and, default_field, 0

    def fail(self, message: str, broken: bool = True):
        raise QueryError(message, broken)

    def space(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n　":
            self.i += 1

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def word(self, *words: str) -> Optional[str]:
        self.space()
        for w in words:
            end = self.i + len(w)
            if self.s.startswith(w, self.i) and (not w.isalpha() or end == len(self.s) or self.s[end] in ' \t\r\n　()"'):
                self.i = end
                return w
        return None

    def query(self, name: str):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            self.fail(f"the query is nested more than {MAX_DEPTH} levels deep")
        clauses: List[List[Any]] = []           # [must | should | not, node, source text]
        while True:
            if len(clauses) > MAX_TESTS:
                self.fail(f"it holds more than {MAX_TESTS} conditions", broken=False)
            self.space()
            if not self.peek() or self.peek() == ")":
                break
            conj = self.word("AND", "&&", "OR", "||")
            if conj and not clauses:
                self.fail(f"it starts with {conj}")
            mod = self.word("NOT", "!", "+", "-")
            self.space()
            together = self.words(name) if name and not conj and not mod else None
            if together:
                clauses.append(["must" if self.default_and else "should", together, name])
                continue
            if not self.peek() or self.peek() == ")":
                self.fail(f"nothing follows {mod or conj}")
            start = self.i
            node = self.clause(name)
            text = " ".join(self.s[start:self.i].split())
            both, either = conj in ("AND", "&&"), conj in ("OR", "||")
            if clauses and clauses[-1][0] != "not":
                if both:
                    clauses[-1][0] = "must"
                elif either and self.default_and:
                    clauses[-1][0] = "should"
            if mod in ("NOT", "!", "-"):
                kind = "not"
                if either:
                    _note(self.notes, "EA-OR-NOT", f"`OR NOT {text[:60]}`: Lucene reads OR NOT as AND NOT. Converted the "
                                                   "way ElastAlert runs it; use brackets if you meant something else")
            else:
                kind = "must" if mod == "+" or both or (self.default_and and not either) else "should"
            clauses.append([kind, node, text])
        self.depth -= 1
        if not clauses:
            self.fail("the query, or a pair of brackets in it, is empty")
        need = [c for c in clauses if c[0] == "must"]
        maybe = [c for c in clauses if c[0] == "should"]
        out = [c[1] for c in need] + [Not(c[1]) for c in clauses if c[0] == "not"]
        if maybe and need:
            _note(self.notes, "EA-PRECEDENCE", f"AND and OR are mixed without brackets. Lucene then requires the parts next "
                  f"to AND and ignores `{maybe[0][2][:60]}`" + (f" and {len(maybe) - 1} more" if len(maybe) > 1 else "")
                  + ". Converted the way ElastAlert runs it. If you meant something else, add brackets")
        elif maybe:
            out.insert(0, join(Or, [c[1] for c in maybe]))
        return join(And, out)

    def words(self, name: str):
        """`field:(one two)`: neighbouring words without an operator are one value, `one two`."""
        if name in TEXT_FIELDS:
            return None
        token = re.compile(r"(?!(?:AND|OR|NOT)[\s()])((?:\\.|[^\s+\-!():^\[\]\"{}~*?\\/])(?:\\.|[^\s!():^\[\]\"{}~*?\\/])*)\s*", re.S)
        stop = re.compile(r"AND[\s(]|OR[\s(]|&&|\|\||[\^~:*?]")
        found, at = [], self.i
        while True:
            m = token.match(self.s, at)
            if not m or stop.match(self.s, m.end()):
                break
            found.append(m.group(1))
            at = m.end()
        if len(found) < 2:
            return None
        if {"and", "or", "not"} & set(found):
            self.fail(f"`{' '.join(found)[:50]}`: AND, OR and NOT work only in capitals; in small letters the indexer looks "
                      "for the whole text as one value")
        self.i = at
        return wildcard(self.notes, name, _plain_chars(" ".join(re.sub(r"\\(.)", r"\1", f) for f in found)), self.ci)

    def boost(self) -> None:
        m = re.compile(r"\^\d+(\.\d+)?").match(self.s, self.i)
        if m:
            self.i = m.end()
        if self.peek() == "~":
            self.fail("it uses a fuzzy or nearby-words search (~)", broken=False)

    def clause(self, name: str):
        if self.peek() == "(":
            return self.group(name)
        if self.peek() not in ('"', "/", "[", "{", "<", ">"):
            start = self.i
            chars = self.term()
            at = self.i
            self.space()
            if self.peek() == ":":
                self.i += 1
                self.space()
                if any(w for _c, w in chars):
                    self.fail(f"a wildcard in a field name: {self.s[start:at]}", broken=False)
                field = "".join(c for c, _w in chars)
                if self.peek() == "(":
                    return self.group(field)
                return self.value(field)
            self.i = at
            self.boost()
            return self.make(name, chars, self.s[start:at])
        return self.value(name)

    def group(self, name: str):
        self.i += 1
        node = self.query(name)
        if self.peek() != ")":
            self.fail("a bracket is never closed")
        self.i += 1
        self.boost()
        return node

    def make(self, name: str, chars, text: str):
        if not name:
            hint = " (AND, OR and NOT work only in capitals)" if text.lower() in ("and", "or", "not") else ""
            self.fail(f"the word `{text[:40]}` has no field name, so ElastAlert looks for it in every field{hint}. If it "
                      "belongs to the value before it, escape the space or use quotes", broken=False)
        if text in ("and", "or", "not"):
            _note(self.notes, "EA-LOWERCASE", f"`{text}` in small letters is a search word to Lucene, not an operator. "
                                              "Converted the way ElastAlert runs it; write it in capitals if it was meant as one")
        if name == "_exists_":
            return FieldMatch(_field("".join(c for c, _w in chars)), "exists", ["true"])
        return wildcard(self.notes, name, chars, self.ci)

    def term(self) -> List[Tuple[str, bool]]:
        chars: List[Tuple[str, bool]] = []
        start = self.i
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == "\\":
                if self.i + 1 >= len(self.s):
                    self.fail("it ends in a backslash")
                code = re.compile(r"\\u([0-9A-Fa-f]{4})?").match(self.s, self.i)
                if code and not code.group(1):
                    self.fail("`\\u` starts a character code and needs four hex digits. For a backslash, write it doubled")
                chars.append((chr(int(code.group(1), 16)) if code else self.s[self.i + 1], False))
                self.i = code.end() if code else self.i + 2
                continue
            if c in " \t\r\n　" or (c in _SPECIAL and c not in "*?" and not (c in "+-" and chars)):
                break
            chars.append((c, c in "*?"))
            self.i += 1
        if not chars:
            self.fail(f"`{self.s[start:start + 25]}` is not valid there")
        if self.peek() == "/":
            self.fail(f"a '/' inside a value must be written '\\/': {self.s[start:self.i + 10]}")
        return chars

    def value(self, name: str):
        c = self.peek()
        start = self.i
        if not c or c == ")":
            self.fail(f"`{name}:` has no value")
        if c == '"':
            chars, wild = [], False
            self.i += 1
            while self.peek() != '"':
                if not self.peek():
                    self.fail("a quote is never closed")
                escaped = self.peek() == "\\"
                self.i += escaped
                if not self.peek():
                    self.fail("a quote is never closed")
                is_wild = not escaped and self.peek() in "*?"
                chars.append((self.peek(), is_wild))
                self.i += 1
            self.i += 1
            self.boost()
            stars = [k for k, (ch, w) in enumerate(chars) if w and ch == "*"]
            wild = bool(stars) and (stars[0] == 0 or stars[-1] == len(chars) - 1)
            if wild and name not in TEXT_FIELDS and len(chars) > 1:
                _note(self.notes, "EA-QUOTED-WILDCARD", f"`{self.s[start:self.i][:60]}`: inside quotes * is an ordinary "
                      "character, so this test probably never matched. Converted as meant: any text")
                chars = [(ch, w and ch == "*") for ch, w in chars]
            elif name not in TEXT_FIELDS:
                chars = [(ch, False) for ch, _w in chars]
            return self.make(name, chars, self.s[start:self.i])
        if c == "/":
            m = re.compile(r"/((?:[^/\\]|\\.)*)/", re.S).match(self.s, self.i)
            if not m:
                self.fail("a regex is never closed with '/'")
            self.i = m.end()
            if not name:
                self.make(name, [], m.group())
            self.boost()
            return regex(self.notes, name, m.group(1).replace("\\/", "/"), self.ci)
        if c in "<>":
            m = re.compile(r"([<>]=?)\s*(\"[^\"]*\"|[^\s()]+)").match(self.s, self.i)
            if not m:
                self.fail(f"`{name}:{c}` has no value")
            self.i = m.end()
            return FieldMatch(_field(name), {">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}[m.group(1)], [m.group(2).strip('"')])
        if c in "[{":
            m = re.compile(r"([\[{])\s*(\"[^\"]*\"|\S+)\s+TO\s+(\"[^\"]*\"|[^\s\]}]+)\s*([\]}])").match(self.s, self.i)
            if not m:
                self.fail(f"a range is not written as [low TO high]: {self.s[start:start + 40]}")
            self.i = m.end()
            low, high = m.group(2).strip('"'), m.group(3).strip('"')
            out = ([FieldMatch(_field(name), "gte" if m.group(1) == "[" else "gt", [low])] if low != "*" else []) + \
                  ([FieldMatch(_field(name), "lte" if m.group(4) == "]" else "lt", [high])] if high != "*" else [])
            return join(And, out) if out else FieldMatch(_field(name), "exists", ["true"])
        chars = self.term()
        text = self.s[start:self.i]
        if self.peek() == ":":
            self.fail(f"a ':' inside a value must be written '\\:': {self.s[start:self.i + 15]}")
        self.boost()
        return self.make(name, chars, text)


def parse(query: str, notes: Optional[List[Note]] = None, default_and: bool = False, default_field: str = "",
          ci: bool = False):
    """The tree of one query_string."""
    reader = _Reader(str(query), default_and, default_field, notes if notes is not None else [], ci)
    node = reader.query(default_field)
    if reader.peek():
        reader.fail("there is a ')' too many")
    return simplify(node)


# ------------------------------------------------------------------ query DSL


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]


def _one(kind: str, body: Any) -> Tuple[str, Any, Dict[str, Any]]:
    """(field, value, options) of `{field: value}` or `{field: {value: ..., option: ...}}`."""
    if not isinstance(body, dict):
        raise QueryError(f"`{kind}` needs a field and a value", broken=True)
    if kind != "terms" and set(body) >= {"field", "value"}:
        raise QueryError(f"`{kind}` is written with `field:` and `value:`; the indexer wants `{kind}: {{name: value}}`", broken=True)
    body = {k: v for k, v in body.items() if k not in ("boost", "_name")}
    if len(body) != 1:
        raise QueryError(f"`{kind}` names {len(body)} fields instead of one", broken=True)
    name, value = next(iter(body.items()))
    options: Dict[str, Any] = {}
    if isinstance(value, dict) and kind != "range":
        options = value
        value = next((value[k] for k in ("value", "query", kind) if k in value), None)
    if value is None or isinstance(value, dict) and kind != "range" or isinstance(value, list) and kind != "terms":
        raise QueryError(f"`{kind}` on '{name}' has no usable value", broken=True)
    return str(name), value, options


def read_filter(entry: Any, notes: List[Note], depth: int = 0):
    """The tree of one entry of an ElastAlert `filter:` list."""
    if depth > MAX_DEPTH:
        raise QueryError(f"the filter is nested more than {MAX_DEPTH} levels deep")
    if not isinstance(entry, dict) or not entry:
        raise QueryError("an entry of the filter is not a query", broken=True)
    kind = next(iter(entry))
    body = entry[kind]
    if body is None and len(entry) > 1:
        _note(notes, "EA-INDENT", f"the lines under `{kind}:` are not indented, so the indexer refuses this filter. Read as "
                                  "if they were")
        body = {k: v for k, v in entry.items() if k != kind}
    elif len(entry) > 1:
        raise QueryError(f"one filter entry holds several queries ({', '.join(str(k) for k in entry)[:80]})", broken=True)

    def several(value: Any) -> List[Any]:
        return [read_filter(e, notes, depth + 1) for e in _list(value)]

    if kind == "query" and isinstance(body, dict):
        return read_filter(body, notes, depth + 1)
    if kind in ("query_string", "simple_query_string", "query"):
        options = body if isinstance(body, dict) else {}
        text = options.get("query") if options else body
        if not isinstance(text, str) or not text.strip() or kind == "simple_query_string":
            raise QueryError(f"`{kind}` holds no query that SigmaForge reads", broken=kind != "simple_query_string")
        if kind == "query" or not options:
            _note(notes, "EA-INDENT", "the query text is not under `query_string: query:`, so the indexer refuses this "
                                      "filter. Read as if it were")
        fields = _list(options.get("fields") or options.get("default_field"))
        return parse(text, notes, str(options.get("default_operator", "")).upper() == "AND",
                     str(fields[0]) if len(fields) == 1 and "*" not in str(fields[0]) else "")
    if kind == "bool":
        if not isinstance(body, dict):
            raise QueryError("`bool` is empty", broken=True)
        odd = set(body) - {"must", "filter", "should", "must_not", "minimum_should_match", "boost", "adjust_pure_negative"}
        if odd:
            raise QueryError(f"`bool` holds `{sorted(map(str, odd))[0]}`, which is not one of its parts", broken=True)
        need = several(body.get("must")) + several(body.get("filter"))
        maybe = several(body.get("should"))
        least = body.get("minimum_should_match", 0 if need else 1)
        if not str(least).isdigit():
            raise QueryError(f"minimum_should_match: {least}")
        least = int(least)
        if maybe and least == 0:
            _note(notes, "EA-PRECEDENCE", "`should` next to `must` changes nothing unless minimum_should_match is set, so it "
                                          "was left out. Set it to 1 if one of those conditions has to be true")
        elif maybe and least == 1:
            need.append(join(Or, maybe))
        elif maybe:
            if least > len(maybe):
                raise QueryError(f"minimum_should_match asks for {least} of {len(maybe)} conditions", broken=True)
            picks = list(itertools.islice(itertools.combinations(maybe, least), MAX_CHOICES + 1))
            if len(picks) > MAX_CHOICES:
                raise QueryError(f"{least} of {len(maybe)} conditions is too many combinations")
            need.append(join(Or, [join(And, p) for p in picks]))
        return join(And, need + [Not(n) for n in several(body.get("must_not"))])
    if kind == "match_all":
        return TRUE
    if kind == "exists":
        if not isinstance(body, dict) or not isinstance(body.get("field"), str):
            raise QueryError("`exists` needs `field: name`", broken=True)
        return FieldMatch(_field(body["field"]), "exists", ["true"])
    if kind in ("term", "terms", "match", "match_phrase", "wildcard", "prefix", "regexp", "range"):
        name, value, options = _one(kind, body)
        ci = bool(options.get("case_insensitive"))
        if kind == "range":
            if not isinstance(value, dict) or not value or not set(value) <= _BOUNDS or name == "@timestamp":
                raise QueryError(f"a range on '{name}' that is not a plain number range")
            return join(And, [FieldMatch(_field(name), op, [v]) for op, v in value.items()])
        if kind == "regexp":
            return regex(notes, name, value, ci)
        if kind == "terms":
            return join(Or, [wildcard(notes, name, _plain_chars(v)) for v in _list(value)])
        chars = _plain_chars(value, wild=kind == "wildcard")
        if kind != "wildcard" and _field(name) not in TEXT_FIELDS and len(chars) > 1 and "*" in (chars[0][0], chars[-1][0]):
            _note(notes, "EA-QUOTED-WILDCARD", f"`{kind}: {str(value)[:50]}`: * is an ordinary character in `{kind}`, so this "
                                               "test probably never matched. Converted as meant: any text")
            chars = [(c, c == "*") for c, _w in chars]
        return wildcard(notes, name, chars + ([("*", True)] if kind == "prefix" else []), ci)
    raise QueryError(f"SigmaForge does not read `{kind}` filters")


def read_filters(entries: Any, notes: List[Note]):
    """ElastAlert requires every entry of the list."""
    if not isinstance(entries, (list, dict)) or not entries:
        raise QueryError("its filter is empty, so it would match every event", broken=True)
    node = simplify(join(And, [read_filter(e, notes) for e in _list(entries)]))
    if node == TRUE:
        raise QueryError("its filter matches every event")
    for name in sorted(_any_value(node)):
        _note(notes, "EA-ANY-VALUE", f"one alternative is `{name}:*`, true for every event that has the field, so this rule can "
                                     "alert on nearly everything. Often a space that was not escaped. Check the query")
    return node


def _any_value(node) -> set:
    """Fields whose mere presence is enough for one side of an OR."""
    if not isinstance(node, (And, Or)):
        return set()
    own = {n.field for n in node.nodes if isinstance(n, FieldMatch) and n.operator == "exists"} if isinstance(node, Or) else set()
    return own.union(*(_any_value(n) for n in node.nodes))
