"""General texts say what a thing does and name no product.

A name may stand where somebody has to choose it, or where a text is about the
connection that was chosen. Each such place is listed below with its reason.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1] / "app"
NAMES = re.compile(
    r"crowdstrike|falcon|ng-?siem|defender|sentinel|elastic|splunk|virustotal|google|mandiant"
    r"|anthropic|claude|openai|ollama|microsoft|\bcql\b|\bkql\b", re.I)

# (file, part of the line): why the name is needed there
ALLOWED = {
    ("connectors.html", 'id="crowdstrikeNote"'): "permissions for the chosen type",
    ("connectors.html", "'crowdstrikeNote'"): "shows that note for the chosen type",
    ("providers.html", "set HOSTS"): "addresses of the types",
    ("providers.html", "set needs_key"): "internal key",
    ("providers.html", "'baseUrlHint'"): "hint for the chosen type",
    ("providers.html", "'tempHint'"): "hint for the chosen type",
    ("providers.html", "kindSel.value ="): "internal key",
    ("query_lab.html", "'crowdstrike_cql'"): "example and hint for the chosen connection",
    ("query_lab.html", "'defender_kql'"): "example and hint for the chosen connection",
    ("query_lab.html", "'elastic_query_string'"): "example and hint for the chosen connection",
    ("case_detail.html", "data-lang="): "query language of the chosen connection",
    ("intel.html", "'google_ti'"): "internal key",
    ("intel.html", "not google"): "variable",
    ("assurance.py", "Search without regard to case"): "advice on the query language itself",
}
PAGES = sorted([*(APP / "templates").glob("*.html"), *(APP / "static").glob("*.js")])
# Files whose messages are general. Connectors, providers and prompts are about one product each.
SERVER = ["methodology.py", "services.py", "assurance.py", "main.py"]


def _allowed(name: str, text: str) -> bool:
    return any(name == file and part in text for file, part in ALLOWED)


@pytest.mark.parametrize("path", PAGES, ids=lambda p: p.name)
def test_pages_name_no_product(path: Path) -> None:
    text = re.sub(r"\{#.*?#\}", lambda m: "\n" * m.group().count("\n"), path.read_text("utf-8"), flags=re.S)
    found = [f"{path.name}:{i}: {line.strip()[:160]}" for i, line in enumerate(text.splitlines(), 1)
             if NAMES.search(line) and not _allowed(path.name, line)]
    assert not found, "\n".join(found)


@pytest.mark.parametrize("name", SERVER)
def test_general_server_messages_name_no_product(name: str) -> None:
    tree = ast.parse((APP / name).read_text("utf-8"))
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and n.body and isinstance(n.body[0], ast.Expr)}
    # A message has words. A key such as "google_ti" has no space.
    found = [f"{name}:{n.lineno}: {n.value[:160]}" for n in ast.walk(tree)
             if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs
             and " " in n.value.strip() and NAMES.search(n.value) and not _allowed(name, n.value)]
    assert not found, "\n".join(found)


def test_no_exception_is_left_over() -> None:
    files = {p.name: p for p in [*PAGES, *(APP / n for n in SERVER)]}
    unused = [k for k in ALLOWED if not any(k[1] in line and NAMES.search(line) for line in files[k[0]].read_text("utf-8").splitlines())]
    assert not unused, unused
