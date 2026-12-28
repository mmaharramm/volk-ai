"""Read a hunting query without being fooled by its strings and comments."""
from __future__ import annotations

import re

_TOKEN = re.compile(
    r"```.*?```|~~~.*?~~~"                                  # KQL multi-line strings
    r"|(?:\b[hH])?@(?:\"(?:[^\"]|\"\")*\"|'(?:[^']|'')*')"  # KQL verbatim strings: a backslash is just a backslash
    r"|(?:\b[hH])?(?:\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')"
    r"|//[^\n]*|/\*.*?\*/"
    r"|/(?:[^/\n\\]|\\.)+/[a-zA-Z]*",                       # CQL regular expression, or a KQL division
    re.DOTALL)


def bare_query(query: str | None) -> str:
    """The query with every string and regular expression emptied and every comment removed."""
    text = query or ""

    def plain(m: re.Match[str]) -> str:
        token = m.group(0)
        if token.startswith(("//", "/*")):
            return " "
        return '""'

    out, pos = [], 0
    while m := _TOKEN.search(text, pos):
        before = text[pos:m.start()]
        if m.group(0)[0] == "/" and not m.group(0).startswith(("//", "/*")):
            # After a name, a number or a bracket the slash is a division, not the start of a pattern.
            tail = ("".join(out) + before).rstrip()
            if tail and tail[-1] not in "=(,|{[!:" and not re.search(r"\b(?:and|or|not)$", tail, re.IGNORECASE):
                out.append(before + "/")
                pos = m.start() + 1
                continue
        out += [before, plain(m)]
        pos = m.end()
    return "".join([*out, text[pos:]])
