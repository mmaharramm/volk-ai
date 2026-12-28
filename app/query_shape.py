"""Read the small, simple part of KQL, CQL and Lucene that Volk can fully understand.

Accepted: one named source, then conditions that compare a plain column with fixed values,
then stages that only shape the output. For anything else ``read`` says why it stopped, and
the caller treats the query as unknown. Nothing is skipped silently: a part that is not
recognised ends the reading. Widen the grammar only together with tests.
"""
from __future__ import annotations

import re
from datetime import datetime
from dataclasses import dataclass, field
from typing import Any, Callable

from .known_columns import HUNTED, WHERE

_STRING = r"\"(?:\\.|[^\"\\\n])*\""
_REGEX = r"/(?:[^/\n\\]|\\.)+/[a-zA-Z]*"
_TOKENS = {
    "kql": [("skip", r"\s+|//[^\n]*"), ("string", rf"[hH]?@\"(?:[^\"]|\"\")*\"|[hH]?@'(?:[^']|'')*'|[hH]?{_STRING}|[hH]?'(?:\\.|[^'\\\n])*'"),
            ("number", r"-?\d[\w.]*"), ("word", r"project-\w+|!?[A-Za-z_]\w*~?"), ("op", r"==|=~|!=|!~|<>|<=|>=|\.\.|[<>=!(),|;\[\]{}.+\-*/%:]")],
    "cql": [("skip", r"\s+|//[^\n]*|/\*.*?\*/"), ("string", _STRING), ("regex", _REGEX), ("word", r"[#@]?[\w*][\w.*\-]*"),
            ("op", r":=|=~|!=|<=|>=|[<>=!(),|;\[\]{}+\-/%:]")],
    "lucene": [("skip", r"\s+"), ("string", _STRING), ("regex", _REGEX), ("range", r"[\[{][^\[\]{}]*\bTO\b[^\[\]{}]*[\]}]"),
               ("op", r"&&|\|\||[()!:]"), ("word", r"(?:\\.|[^\s()\[\]{}:\"/!~^\\])+")],
}
_NOT_WORDS = {"or": "or", "and": "and", "||": "or", "&&": "and"}
# Only for a clearer message; every column that is not in known_columns.py is refused.
_WHO = re.compile(r"account|user(?!_?agent)|upn$|usersid|identity|principal|logon_?id|owner|actor|caller", re.IGNORECASE)
_WHEN = re.compile(r"time|(?<!up)date|hour|weekday|month|year|ingest", re.IGNORECASE)
_ATOM = r"(?:[\w :@%=,;'\"<>&~#-]|\\[^\w\s]|\.\*?)"
_PLAIN_REGEX = re.compile(rf"(?:\(\?i\))?\^?(?:(?:{_ATOM}|\({_ATOM}+(?:\|{_ATOM}+)*\))+|{_ATOM}+(?:\|{_ATOM}+)+)\$?")
_SOURCE_FIELDS = {"cql": ("#event_simpleName", "#event.dataset", "#event.module", "#Vendor", "#repo"),
                  "lucene": ("_index", "data_stream.dataset", "event.dataset", "event.module", "event.category")}


class Unread(Exception):
    """The query contains something outside the accepted grammar."""


@dataclass(frozen=True)
class Leaf:
    """One comparison. ``kind`` is exact, contains, pattern (a regular expression), negative, exists or window."""
    field: str
    kind: str
    values: tuple[str, ...]
    text: str


@dataclass(frozen=True)
class Group:
    word: str
    parts: tuple[Any, ...]
    text: str


@dataclass
class Shape:
    language: str
    selector: str = ""                                 # the field that names the source; empty for a KQL table
    sources: list[str] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)    # columns the query needs data in
    needs: dict[str, str] = field(default_factory=dict)  # what to count: a name, and query text that is true for a filled event
    control: list[str] = field(default_factory=list)   # the conditions about where to look, as query text
    written: str = ""                                  # the hunted conditions as written ...
    any_case: str = ""                                 # ... and without regard to upper and lower case; empty when that makes no difference
    control_any: list[str] = field(default_factory=list)  # ``control`` without regard to case
    negated: list[str] = field(default_factory=list)   # columns with no other condition than "not this value"
    why: str = ""                                      # why the query could not be fully read


def _tokens(query: str, language: str) -> list[tuple[str, str]]:
    rules = [(kind, re.compile(rule, re.DOTALL)) for kind, rule in _TOKENS[language]]
    out, pos = [], 0
    while pos < len(query):
        for kind, rule in rules:
            if m := rule.match(query, pos):
                if kind != "skip":
                    out.append((kind, m.group(0)))
                pos = m.end()
                break
        else:
            raise Unread(f"Volk does not understand this part of the query: {query[pos:pos + 30].strip()}")
    return out


def _stages(tokens: list[tuple[str, str]]) -> list[list[tuple[str, str]]]:
    out: list[list[tuple[str, str]]] = [[]]
    depth = 0
    for token in tokens:
        if token[0] == "op" and token[1] in "([{":
            depth += 1
        elif token[0] == "op" and token[1] in ")]}":
            depth -= 1
        if depth < 0:
            raise Unread("The brackets in the query do not match.")
        if token == ("op", "|"):
            if depth:
                raise Unread("The query contains another query inside brackets.")
            out.append([])
        elif token == ("op", ";"):
            raise Unread("The query consists of more than one statement.")
        else:
            out[-1].append(token)
    if depth:
        raise Unread("The brackets in the query do not match.")
    return out


class _Conditions:
    """and / or / not over comparisons. Each language supplies the comparison itself."""

    def __init__(self, tokens: list[tuple[str, str]], language: str) -> None:
        self.tokens, self.language, self.pos = tokens, language, 0
        self.folded: Callable[[str], str] | None = None

    def peek(self, ahead: int = 0) -> tuple[str, str]:
        return self.tokens[self.pos + ahead] if self.pos + ahead < len(self.tokens) else ("end", "")

    def take(self, *expected: str) -> tuple[str, str]:
        token = self.peek()
        if token[0] == "end" or (expected and token[1].lower() not in expected):
            near = " ".join(t for _, t in self.tokens[max(0, self.pos - 2):self.pos + 2])
            raise Unread(f"Volk does not understand this part of the query: {near[:80]}")
        self.pos += 1
        return token

    def joiner(self) -> str:
        kind, text = self.peek()
        if kind == "end" or text == ")":
            return ""
        if kind in ("word", "op") and (word := _NOT_WORDS.get(text if self.language == "lucene" and text not in ("AND", "OR") else text.lower())):
            if self.language != "lucene" or not text.isalpha() or text.isupper():
                self.pos += 1
                return word
        if self.language == "cql":
            return "and"  # a space means "and"
        raise Unread(f"Volk does not understand this part of the query: {text[:40]}")

    def read(self) -> Leaf | Group:
        node = self.expression()
        if self.peek()[0] != "end":
            self.take(" ")
        return node

    def expression(self) -> Leaf | Group:
        parts, words = [self.unary()], []
        while word := self.joiner():
            words.append(word)
            parts.append(self.unary())
        if not words:
            return parts[0]
        if len(set(words)) == 1:
            return self.group(words[0], parts)
        if self.language != "kql":
            raise Unread("The query mixes AND and OR without brackets, which is easy to misread.")
        alternatives, run = [], [parts[0]]
        for word, part in zip(words, parts[1:]):
            if word == "or":
                alternatives.append(run)
                run = []
            run.append(part)
        return self.group("or", [self.group("and", r) if len(r) > 1 else r[0] for r in [*alternatives, run]])

    def group(self, word: str, parts: list[Any]) -> Group:
        shown = word.upper() if self.language == "lucene" else word
        return Group(word, tuple(parts), "(" + f" {shown} ".join(p.text for p in parts) + ")")

    def unary(self) -> Leaf | Group:
        kind, text = self.peek()
        if text == "(" and kind == "op":
            self.take()
            node = self.expression()
            self.take(")")
            return node
        if (kind == "op" and text == "!") or (kind == "word" and (text == "NOT" or (self.language != "lucene" and text.lower() == "not"))):
            self.take()
            node = self.unary()
            if not isinstance(node, Leaf) or node.kind in ("negative", "exists", "window"):
                raise Unread("The query negates more than one simple condition.")
            return Leaf(node.field, "negative", node.values, f"not({node.text})" if self.language == "kql" else f"{'NOT' if self.language == 'lucene' else 'not'} ({node.text})")
        return getattr(self, f"{self.language}_leaf")()

    def literal(self, *kinds: str) -> tuple[str, str]:
        """The text as written and the value inside it. In ``tolower(x) == "A"`` the value can never match."""
        kind, text = self.peek()
        if kind not in kinds:
            self.take(" ")
        self.take()
        if kind == "string":
            value = re.sub(r"^[hH]?@?", "", text)[1:-1]
        else:
            value = text
        if not value:
            raise Unread("The query looks for an empty value.")
        if self.folded and kind == "string" and self.folded(value) != value:
            raise Unread(f"The query changes the letters to {'lower' if self.folded is str.lower else 'upper'} case and then compares with {text[:40]}, which can never match.")
        return text, value

    def values(self, close: str, *kinds: str) -> tuple[list[str], list[str]]:
        written, plain = [], []
        while True:
            text, value = self.literal(*kinds)
            written.append(text)
            plain.append(value)
            if self.take(",", close)[1] == close:
                return written, plain

    @staticmethod
    def pattern(column: str, value: str, text: str, negative: bool = False) -> Leaf:
        """Only patterns made of plain text, ``.*`` and alternatives: those can match something."""
        if not _PLAIN_REGEX.fullmatch(value) or not re.search(r"\w{2}", value):
            raise Unread("The query uses a regular expression that Volk does not evaluate.")
        return Leaf(column, "negative" if negative else "pattern", (value,), text)

    # ------------------------------------------------------------------ KQL
    def kql_leaf(self) -> Leaf:
        name, self.folded = self.take(), None
        if name[0] != "word" or not re.fullmatch(r"[A-Za-z_]\w*", name[1]):
            self.pos -= 1
            self.take(" ")
        column = shown = name[1]
        if self.peek() == ("op", "("):
            function = name[1].lower()
            if function not in ("tolower", "toupper", "tostring", "isnotempty", "isnotnull"):
                raise Unread(f"The query filters with {name[1]}(...), which Volk does not evaluate.")
            self.take()
            column = self.take()[1]
            if not re.fullmatch(r"[A-Za-z_]\w*", column):
                raise Unread(f"The query filters with {name[1]}(...) on something other than a plain column.")
            self.take(")")
            shown = f"{name[1]}({column})"
            if function.startswith("isnot"):
                return Leaf(column, "exists", (), shown)
            self.folded = {"tolower": str.lower, "toupper": str.upper}.get(function)
        op = self.take()[1].lower()
        if op == "matches":
            self.take("regex")
            text, value = self.literal("string")
            return self.pattern(column, value, f"{shown} matches regex {text}")
        if op in (">", ">=") and self.peek()[1].lower() == "ago":
            # The connector compares this time with the requested window and reports a shorter one.
            self.take()
            self.take("(")
            text, _ = self.literal("number")
            self.take(")")
            return Leaf(column, "window", (), f"{shown} {op} ago({text})")
        if op in ("in", "in~", "!in", "!in~", "has_any", "has_all"):
            self.take("(")
            written, plain = self.values(")", "string", "number")
            kind = "negative" if op[0] == "!" else "exact" if op.startswith("in") else "contains"
            return Leaf(column, kind, tuple(plain), f"{shown} {op} ({', '.join(written)})")
        kinds = {**dict.fromkeys(("==", "=~", "<", ">", "<=", ">=", "startswith", "startswith_cs", "endswith", "endswith_cs"), "exact"),
                 **dict.fromkeys(("has", "has_cs", "contains", "contains_cs", "hasprefix", "hasprefix_cs", "hassuffix", "hassuffix_cs"), "contains"),
                 **dict.fromkeys(("!=", "<>", "!~", "!has", "!has_cs", "!contains", "!contains_cs", "!startswith", "!startswith_cs", "!endswith", "!endswith_cs", "!hasprefix", "!hassuffix"), "negative")}
        if op not in kinds:
            self.pos -= 1
            self.take(" ")
        if self.peek()[0] == "word" and self.peek()[1].lower() in ("true", "false"):
            text = value = self.take()[1]
        else:
            text, value = self.literal("string", "number")
        return Leaf(column, kinds[op], (value,), f"{shown} {op} {text}")

    # ------------------------------------------------------------------ CQL
    def _glob(self, column: str, values: list[str], text: str, negative: bool = False) -> Leaf:
        if values == ["*"]:
            if negative:
                raise Unread("The query looks for events without a value.")
            return Leaf(column, "exists", (), text)
        inside = all(v.startswith("*") and v.endswith("*") and len(v) > 2 for v in values)
        return Leaf(column, "negative" if negative else "contains" if inside else "exact", tuple(v.strip("*") if inside else v for v in values), text)

    def cql_leaf(self) -> Leaf:
        name = self.take()
        if name[0] != "word" or "*" in name[1] or not re.match(r"[#@]?[A-Za-z_]", name[1]):
            raise Unread(f"The query searches for free text ({name[1][:40]}), so Volk cannot tell which field has to hold data.")
        if self.peek() == ("op", "("):
            return self.cql_call(name[1].lower())
        column, op = name[1], self.take()[1].lower()
        if op == "like":
            text, value = self.literal("string")
            return Leaf(column, "contains", (value,), f"{column} like {text}")
        if op not in ("=", "!=", "<", ">", "<=", ">="):
            self.pos -= 1
            self.take(" ")
        if self.peek()[0] == "regex":
            text = self.take()[1]
            if op not in ("=", "!="):
                raise Unread("The query compares a regular expression in a way that Volk does not evaluate.")
            return self.pattern(column, text[1:text.rindex("/")], f"{column}{op}{text}", op == "!=")
        text, value = self.literal("string", "word")
        if op in ("=", "!="):
            return self._glob(column, [value], f"{column}{op}{text}", op == "!=")
        return Leaf(column, "exact", (value,), f"{column}{op}{text}")

    def cql_call(self, function: str) -> Leaf:
        if function not in ("in", "wildcard"):
            raise Unread(f"The query filters with {function}(...), which Volk does not evaluate.")
        self.take("(")
        column, values, written, case = "", [], [], ""
        while True:
            name = "field"
            if self.peek(1) == ("op", "="):
                name = self.take()[1].lower()
                self.take("=")
            if name == "field" and not column:
                column = self.literal("word", "string")[1]
            elif name == "values" and function == "in" and not values:
                self.take("[")
                written, values = self.values("]", "string", "word")
            elif name == "pattern" and function == "wildcard" and not values:
                text, value = self.literal("string")
                written, values = [text], [value]
            elif name == "ignorecase":
                case = f", ignoreCase={self.take('true', 'false')[1]}"
            else:
                raise Unread(f"The query uses {function}(...) in a way that Volk does not evaluate.")
            if self.take(",", ")")[1] == ")":
                break
        if not values or not re.fullmatch(r"[#@]?[A-Za-z_][\w.\-]*", column):
            raise Unread(f"The query uses {function}(...) in a way that Volk does not evaluate.")
        given = f"values=[{', '.join(written)}]" if function == "in" else f"pattern={written[0]}"
        return self._glob(column, values, f'{function}(field="{column}", {given}{case})')

    # --------------------------------------------------------------- Lucene
    def lucene_leaf(self) -> Leaf:
        name = self.take()
        if self.peek() != ("op", ":"):
            raise Unread(f"The query searches for free text ({name[1][:40]}), so Volk cannot tell which field has to hold data.")
        if name[0] != "word" or not re.fullmatch(r"[A-Za-z_@][\w.@\-]*", name[1]):
            raise Unread(f"Volk does not understand this field name: {name[1][:40]}")
        self.take()
        column, (kind, text) = name[1], self.peek()
        if column == "_exists_":
            target = self.literal("word")[1]
            return Leaf(target, "exists", (), f"_exists_:{target}")
        if kind == "regex":
            self.take()
            body = text[1:text.rindex("/")]
            if re.search(r'\(\?|(?<!\\)[\^$"@#&~<>]', body) or not text.endswith("/"):
                raise Unread("In Elasticsearch a regular expression always covers the whole value, and ^, $ and (?i) are not supported. This one would match nothing.")
            return self.pattern(column, body, f"{column}:{text}")
        if kind == "range":
            self.take()
            ends = [x.strip() for x in re.split(r"\bTO\b", text[1:-1])]
            numbers = [float(x) for x in ends if re.fullmatch(r"-?\d+(?:\.\d+)?", x)]
            if len(ends) != 2 or len(numbers) + ends.count("*") != 2 or not numbers or (len(numbers) == 2 and not numbers[0] < numbers[1] and not (numbers[0] == numbers[1] and text[0] + text[-1] == "[]")):
                raise Unread(f"The query uses a range that Volk does not evaluate: {text[:40]}")
            return Leaf(column, "exact", (text,), f"{column}:{text}")
        if (kind, text) == ("op", "("):
            self.take()
            written, plain = [], []
            while True:
                w, p = self.literal("string", "word")
                written.append(w)
                plain.append(p)
                if self.peek()[1] == ")":
                    self.take()
                    break
                if self.take()[1] not in ("OR", "||"):
                    raise Unread("The query combines values in a way that Volk does not evaluate.")
            return Leaf(column, "exact", tuple(plain), f"{column}:({' OR '.join(written)})")
        text, value = self.literal("string", "word")
        # A phrase or word in an analysed text field matches a part of it, so two of them can both be true;
        # in a keyword field they cannot. Treating both as exact is the careful reading.
        return self._glob(column, [value], f"{column}:{text}")


def _leaves(node: Leaf | Group) -> list[Leaf]:
    return [node] if isinstance(node, Leaf) else [x for p in node.parts for x in _leaves(p)]


def _conjuncts(node: Leaf | Group) -> list[Leaf | Group]:
    return [x for p in node.parts for x in _conjuncts(p)] if isinstance(node, Group) and node.word == "and" else [node]


def _check_possible(parts: list[Leaf | Group]) -> None:
    """Refuse conditions that together may never be true, such as ``a == 1 and a == 2``."""
    by_field: dict[str, list[tuple[Leaf, bool]]] = {}
    for part in parts:
        for leaf in _leaves(part):
            by_field.setdefault(leaf.field.lower(), []).append((leaf, isinstance(part, Leaf)))
        if isinstance(part, Group):
            for p in part.parts:
                _check_possible(_conjuncts(p))
    for leaves in by_field.values():
        alone = [x for x, single in leaves if single]
        together = len(leaves) > 1 and (len(alone) > 1 or alone and len(leaves) > len(alone))
        groups = sum(1 for part in parts if isinstance(part, Group) and any(x.field.lower() == leaves[0][0].field.lower() for x in _leaves(part)))
        if not together and groups < 2:
            continue
        kinds = [x.kind for x, _ in leaves]
        positive = [v.lower() for x, _ in leaves if x.kind in ("exact", "contains") for v in x.values]
        clash = any(v.lower().strip("*") in p for x, _ in leaves if x.kind == "negative" for v in x.values for p in positive)
        exact = kinds.count("exact")
        if "pattern" in kinds:
            raise Unread(f"The query combines a regular expression with another condition on {leaves[0][0].field}.")
        if exact > 1 or (exact and "contains" in kinds) or clash or (groups and len(set(kinds)) > 1):
            raise Unread(f"The query has several conditions on {leaves[0][0].field}, which may never be true together.")


def _add(shape: Shape, node: Leaf | Group, seen: list[Leaf | Group]) -> None:
    """Sort one filter into source, control and hunted conditions."""
    selectors = [s.lower() for s in _SOURCE_FIELDS.get(shape.language, ())]
    for part in _conjuncts(node):
        seen.append(part)
        leaves = _leaves(part)
        names = {x.field.lower() for x in leaves}
        if len(names) == 1 and (name := next(iter(names))) in selectors:
            values = [v for x in leaves for v in x.values]
            certain = all(x.kind == "exact" for x in leaves)
            if len(leaves) == 1 and leaves[0].kind == "pattern" and (m := re.fullmatch(r"\^\(?([\w.|\-]+)\)?\$", values[0])) and leaves[0].text.endswith("/"):
                values, certain = m.group(1).split("|"), True
            certain = certain and all(re.fullmatch(r"[\w.\-]+", v) for v in values)
            if not certain:
                raise Unread("The query does not name its log source exactly.")
            if not shape.selector:
                shape.selector, shape.sources = leaves[0].field, list(dict.fromkeys(values))
            elif name == shape.selector.lower():
                raise Unread("The query names its log source twice.")
            else:
                shape.control.append(part.text)
                shape.control_any.append(part.text)
            continue
        if names & set(selectors) or any(n.startswith("#") or f"#{n}" in selectors for n in names):
            raise Unread("The query mixes its log source with other conditions.")
        if all(x.kind == "window" for x in leaves):
            if names - {"timestamp", "timegenerated"} or len(leaves) > 1:
                raise Unread("The query filters by time in a way that Volk does not evaluate.")
            continue
        if any(x.kind == "window" for x in leaves):
            raise Unread("The query looks only at a certain time.")
        columns = {x.field for x in leaves}
        for column in sorted(columns - HUNTED[shape.language] - WHERE[shape.language]):
            if _WHO.search(column):
                raise Unread(f"The query looks only at certain users ({column}), so an empty result says nothing about the others.")
            if _WHEN.search(column):
                raise Unread(f"The query looks only at a certain time ({column}).")
            raise Unread(f"Volk does not know what the column {column} describes. It may limit the search to one machine, user or address.")
        if columns <= WHERE[shape.language]:
            shape.control.append(part.text)
            shape.control_any.append(_write(part, shape.language, True))
        elif columns & WHERE[shape.language]:
            raise Unread("The query mixes conditions on hosts with other conditions.")
        else:
            shape.fields += [x.field for x in leaves if x.field not in shape.fields]
    _check_possible(seen)


def _is_filled(language: str, column: str) -> str:
    """Some sensors write a placeholder when they do not know the value. That is not data."""
    return {"kql": f'tostring(column_ifexists("{column}", "")) !in ("", "-", "N/A")', "cql": f'({column}=* and {column}!="" and {column}!="-" and {column}!="N/A")',
            "lucene": f'(_exists_:{column} AND NOT {column}:("" OR "-" OR "N/A"))'}[language]


def _filled(node: Leaf | Group, language: str) -> str:
    """Query text that is true when an event holds the data that these conditions compare. Empty: nothing is needed."""
    if isinstance(node, Leaf):
        return "" if node.kind in ("negative", "window") else _is_filled(language, node.field)
    parts = [_filled(p, language) for p in node.parts]
    if node.word == "or" and "" in parts:
        return ""
    parts = list(dict.fromkeys(p for p in parts if p))
    word = node.word.upper() if language == "lucene" else node.word
    return parts[0] if len(parts) == 1 else "(" + f" {word} ".join(parts) + ")" if parts else ""


def _letters(text: str) -> str:
    """A Lucene pattern for this text in any mix of upper and lower case. Lucene has no option for that."""
    return "".join(f"[{c.lower()}{c.upper()}]" if c.isalpha() and c.lower() != c.upper() and len(c.lower() + c.upper()) == 2 else c if c.isalnum() else f"\\{c}" for c in text)


def _any_case(leaf: Leaf, language: str) -> str:
    """The same condition without regard to upper and lower case. Windows ignores case, many log platforms do not."""
    text = leaf.text
    if leaf.kind not in ("exact", "contains", "pattern") or not any(c.isalpha() for v in leaf.values for c in v):
        return text
    if language == "kql":
        shown, op, rest = text.split(" ", 2)
        if op == "matches":
            return re.sub(r"(matches regex [hH]?@?['\"])(?!\(\?i\))", r"\1(?i)", text)
        if not re.search(r"['\"]", rest):
            return text
        return f"{shown} {({'==': '=~', 'in': 'in~'}).get(op, op.removesuffix('_cs'))} {rest}"
    if language == "cql":
        if re.match(r"(?:in|wildcard)\(", text):
            return re.sub(r"(?:, ignoreCase=\w+)?\)$", ", ignoreCase=true)", text)
        column, op, rest = re.match(r"([#@]?[\w.\-]+)\s*(like |[<>]=?|=)\s*(.*)$", text, re.DOTALL).groups()  # type: ignore[union-attr]
        if leaf.kind == "pattern":
            return text if "i" in rest[rest.rindex("/"):] else text + "i"
        if op[0] in "<>":
            return text
        value = rest if rest.startswith('"') else f'"{rest}"'
        return f'wildcard(field="{column}", pattern={f"{chr(34)}*{value[1:-1]}*{chr(34)}" if op == "like " else value}, ignoreCase=true)'
    out = []
    for kind, part in _tokens(text, "lucene")[2:]:
        if kind == "regex":
            body = part[1:part.rindex("/")]
            out.append("/" + re.sub(r"\\.|[A-Za-z]", lambda m: m.group(0) if m.group(0)[0] == "\\" else _letters(m.group(0)), body) + "/")
        elif kind == "string":
            out.append("/" + _letters(re.sub(r"\\(.)", r"\1", part[1:-1])) + "/")
        elif kind == "word" and part != "OR":
            pieces = re.findall(r"\\.|[*?]|[^\\*?]+", part)
            out.append("/" + "".join(".*" if x == "*" else "." if x == "?" else _letters(x[1:] if x[0] == "\\" else x) for x in pieces) + "/")
        elif kind == "range":
            return text
    return f"{leaf.field}:({' OR '.join(out)})"


def events_near(shape: Shape, host: str, text: str, start: str, end: str) -> str:
    """A query for every event of this source on one host between two UTC times that may hold ``text`` in a hunted field.
    It ignores case and uses only the longest plain part of the text, so it finds at least all events that hold the text."""
    short, piece = host.split(".")[0], max(re.findall(r"[A-Za-z0-9 ._\-]+", text), key=len, default="").strip()[:60]
    if not piece or not shape.fields or not re.fullmatch(r"[\w\-]+", short):
        raise ValueError("the text cannot be searched")
    if shape.language == "kql":
        where = " or ".join(f'{f} contains "{piece}"' for f in shape.fields)
        return (f"{shape.sources[0]} | where Timestamp between (datetime({start}) .. datetime({end})) | where DeviceName =~ \"{short}\" or DeviceName startswith \"{short}.\""
                f" | where {where} | project {', '.join(dict.fromkeys(['Timestamp', 'DeviceName', *shape.fields]))}")
    if shape.language == "cql":
        first, last = (int(datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp() * 1000) for x in (start, end))
        where = " or ".join(f'wildcard(field="{f}", pattern="*{piece}*", ignoreCase=true)' for f in shape.fields)
        named = ", ".join(f'"{v}"' for v in shape.sources)
        return (f'in(field="{shape.selector}", values=[{named}]) | @timestamp >= {first} | @timestamp <= {last} | in(field="ComputerName", values=["{short}", "{short}.*"], ignoreCase=true)'
                f" | ({where}) | table([{', '.join(dict.fromkeys(['@timestamp', 'ComputerName', *shape.fields]))}], limit=2000)")
    where = " OR ".join(f"{f}:/.*{_letters(piece)}.*/" for f in shape.fields)
    named = " OR ".join(f'"{v}"' for v in shape.sources)
    return f'{shape.selector}:({named}) AND @timestamp:["{start}" TO "{end}"] AND host.name:(/{_letters(short)}/ OR /{_letters(short)}\\..*/) AND ({where})'


def _write(node: Leaf | Group, language: str, any_case: bool) -> str:
    if isinstance(node, Leaf):
        return _any_case(node, language) if any_case else node.text
    word = node.word.upper() if language == "lucene" else node.word
    return "(" + f" {word} ".join(_write(p, language, any_case) for p in node.parts) + ")"


def _set_needs(shape: Shape, seen: list[Leaf | Group]) -> None:
    shape.fields = list(dict.fromkeys(shape.fields))
    shape.needs = {name: _is_filled(shape.language, name) for name in shape.fields}
    hunted = [p for p in seen if any(x.field in shape.fields for x in _leaves(p))]
    leaves = [x for p in hunted for x in _leaves(p)]
    shape.negated = sorted({x.field for x in leaves} - {x.field for x in leaves if x.kind != "negative"})
    word = " AND " if shape.language == "lucene" else " and "
    strict, loose = (word.join([*(f"({c})" for c in (shape.control_any if x else shape.control)), *(_write(p, shape.language, x) for p in hunted)]) for x in (False, True))
    if strict != loose:
        shape.written, shape.any_case = strict, loose
    together = _filled(Group("and", tuple(hunted), ""), shape.language) if hunted else ""
    if together and together not in shape.needs.values():
        # Each column may hold data, but never in the same event.
        shape.needs["the filtered fields together in one event"] = together


_KQL_PLAIN = {"project", "project-away", "project-keep", "project-rename", "project-reorder", "distinct", "sort", "order", "take", "limit", "top"}
_KQL_AGGREGATES = {"count", "dcount", "make_set", "make_list", "min", "max", "arg_min", "arg_max", "any", "take_any"}
_CQL_OUTPUT = {"table", "select", "sort", "head", "tail", "count", "groupby", "top"}
_CQL_AGGREGATES = {"count", "collect", "min", "max", "selectlast"}
_CQL_OPTIONS = {"function", "as", "limit", "field", "fields", "sortby", "order", "reverse", "distinct", "type", "include", "multival", "separator"}


def _read_kql(shape: Shape, stages: list[list[tuple[str, str]]]) -> None:
    first = stages[0]
    if len(first) != 1 or first[0][0] != "word" or not re.fullmatch(r"[A-Za-z_]\w*", first[0][1]):
        raise Unread("The query does not start with a single table.")
    shape.sources = [first[0][1]]
    seen: list[Leaf | Group] = []
    output, aggregated = False, False
    for stage in stages[1:]:
        name, rest = (stage[0][1].lower(), stage[1:]) if stage else ("", [])
        if name in ("where", "filter") and not output:
            _add(shape, _Conditions(rest, "kql").read(), seen)
            continue
        if name in ("where", "filter"):
            raise Unread("The query filters again after it changed the columns.")
        output = True
        if name == "count" and not rest:
            aggregated = True
        elif name == "summarize" and not aggregated:
            aggregated = True
            shape.fields += [c for c in _kql_summarize(rest) if c not in shape.fields]
        elif name not in _KQL_PLAIN or any(not (kind in ("word", "number") or text in (",", "=", "*")) for kind, text in rest):
            raise Unread(f"The query uses the step '{name}' in a way that Volk does not evaluate.")
    _set_needs(shape, seen)


def _kql_summarize(tokens: list[tuple[str, str]]) -> list[str]:
    """The columns that a summarize step needs data in. A count over an empty column looks like "nothing found"."""
    columns: list[str] = []
    grouping, pos = False, 0

    def text(ahead: int = 0) -> str:
        return tokens[pos + ahead][1] if pos + ahead < len(tokens) else ""

    refuse = Unread("The query summarizes in a way that Volk does not evaluate.")
    while pos < len(tokens):
        if text(1) == "=" and tokens[pos][0] == "word":
            pos += 2
        if not text() or tokens[pos][0] != "word":
            raise refuse
        if text(1) == "(":
            name, pos, inside = text().lower(), pos + 2, []
            while text() and text() != ")":
                inside.append(tokens[pos])
                pos += 1
            pos += 1
            words = [t for k, t in inside if k == "word"]
            if any(not (k in ("word", "number") or t in (",", "*")) for k, t in inside) or (name != "bin" if grouping else name not in _KQL_AGGREGATES):
                raise refuse
            columns += words
        else:
            if not grouping:
                raise refuse
            columns.append(text())
            pos += 1
        if text() == ",":
            pos += 1
        elif text().lower() == "by" and not grouping:
            grouping, pos = True, pos + 1
        elif text():
            raise refuse
    return [c for c in columns if c not in ("Timestamp", "TimeGenerated")]


def _read_cql(shape: Shape, stages: list[list[tuple[str, str]]]) -> None:
    seen: list[Leaf | Group] = []
    output, aggregated = False, False
    for stage in stages:
        if not stage:
            raise Unread("The query contains an empty step.")
        name = stage[0][1].lower()
        if name in _CQL_OUTPUT and len(stage) > 1 and stage[1] == ("op", "("):
            columns = _cql_output(name, stage)
            if name in ("groupby", "top", "count"):
                if aggregated:
                    raise Unread("The query summarizes more than once.")
                # Events without the grouping field disappear, and a count of an empty field is 0.
                shape.fields += [c for c in columns if c not in shape.fields and not c.startswith(("#", "@"))]
                aggregated = True
            output = True
        elif output:
            raise Unread("The query filters again after it changed the columns.")
        else:
            _add(shape, _Conditions(stage, "cql").read(), seen)
    _set_needs(shape, seen)


def _cql_output(step: str, stage: list[tuple[str, str]]) -> list[str]:
    refuse = Unread(f"The query uses {step}(...) in a way that Volk does not evaluate.")
    columns: list[str] = []
    depth = 0
    for i, (kind, text) in enumerate(stage[1:], 1):
        after = stage[i + 1][1] if i + 1 < len(stage) else ""
        before = stage[i - 1][1]
        if kind == "op":
            if text not in "()[],=":
                raise refuse
            depth += (text == "(") - (text == ")")
            if depth == 0 and after:
                raise refuse
        elif kind == "word" and after == "(":
            if text.lower() not in _CQL_AGGREGATES:
                raise refuse
        elif kind == "word" and after == "=":
            if text.lower() not in _CQL_OPTIONS:
                raise refuse
        elif before == "=" and stage[i - 2][1].lower() not in ("field", "fields"):
            continue  # the value of an option such as limit=max or as=Total
        elif kind in ("word", "string"):
            name = text[1:-1] if kind == "string" else text
            if re.fullmatch(r"\d+", name) or name.startswith("_"):
                continue
            if not re.fullmatch(r"[#@]?[A-Za-z][\w.\-]*", name):
                raise refuse
            columns.append(name)
        else:
            raise refuse
    return columns


def _read_lucene(shape: Shape, query: str) -> None:
    seen: list[Leaf | Group] = []
    _add(shape, _Conditions(_tokens(query, "lucene"), "lucene").read(), seen)
    _set_needs(shape, seen)


_PRIVATE_IP = re.compile(r"(?<![\d.])(?:10(?:\.\d{1,3}){1,3}|192\.168(?:\.\d{1,3}){0,2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){0,2}|127(?:\.\d{1,3}){1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){0,2}|169\.254(?:\.\d{1,3}){0,2})(?!\.?\d)|(?<![\w:])::1(?!\w)|\b(?:f[cd][0-9a-f]{2}|fe80):", re.IGNORECASE)
_PROFILE = re.compile(r"[\\/](?:users|home|documents and settings)[\\/]+(?!public\b|default\b|all users\b)[^\\/\s\"'*.|()\[]", re.IGNORECASE)


# Accounts that exist on every machine. Their names say nothing about one person, and appear in ordinary paths.
_BUILT_IN = {"system", "administrator", "admin", "root", "guest", "network service", "local service", "nt authority", "localhost"}
_DOMAIN_COLUMN = re.compile(r"sender|email\.|url|domain|httphost|dns\.question|client\.server_name", re.IGNORECASE)


def narrow_value(query: str, names: list[str], fields: list[str] | tuple[str, ...] = (), domains: list[str] | None = None) -> str:
    """Why a value in the query points to one machine or person, or "". ``names`` are hosts, users and addresses that Volk
    has seen, ``domains`` the organisation's own ones. This finds common cases only; whether a query fits the question is for a person to judge."""
    if any(_DOMAIN_COLUMN.search(f) for f in fields):
        if not domains:
            return "The query looks for a domain, sender or web address. Enter your own domains under Settings, so Volk can tell whether it is an internal one."
        if own := next((d for d in domains if re.search(rf"(?<![\w-]){re.escape(d.lower())}(?![\w-])", (query or "").lower().replace("\\", ""))), None):
            return f"The query looks for an address in your own domain {own}, so its result says nothing about others."
    text = re.sub(r"\\(?=[.\-$@])", "", query or "")
    if _PRIVATE_IP.search(text):
        return "The query looks for an internal IP address, so its result says nothing about other machines."
    if re.search(r"\bS-1-(?:5-21|12-1)-\d", text, re.IGNORECASE):
        return "The query looks for the ID of one account (SID), so its result says nothing about other users."
    if _PROFILE.search(re.sub(r"\\+", r"\\", text)):
        return "The query looks in the folder of one user, so its result says nothing about other users."
    words = {w for token in re.findall(r"[\w@$.\-]+", text.lower()) for w in (token.strip(".-"), *re.split(r"[.@]", token))}
    for name in names:
        full = str(name).lower().strip()
        short = {full, full.split("\\")[-1], full.split("@")[0], *([full.split(".")[0]] if "@" not in full else [])}
        if any(len(n) >= 3 and n not in _BUILT_IN and not n.isdigit() and n in words for n in short):
            return f"The query names '{name}', a machine or person in the stored evidence, so its result says nothing about the others."
    return ""


def read(query: str | None, language: str) -> Shape:
    """Understand the whole query, or say in ``why`` what stopped the reading."""
    shape, text = Shape(language), (query or "").strip()
    try:
        if not text:
            raise Unread("The query is empty.")
        if language == "lucene":
            _read_lucene(shape, text)
        else:
            reader: Callable[..., None] = _read_kql if language == "kql" else _read_cql
            reader(shape, _stages(_tokens(re.sub(r";\s*$", "", text), language)))
        if not shape.sources:
            raise Unread("Volk could not tell which log source this query reads.")
    except Unread as exc:
        shape.why = str(exc)
    except RecursionError:
        shape.why = "The query is nested too deeply."
    return shape
