#!/usr/bin/env python3
"""Verify built wheel/sdist manifests before publishing a release.

Usage: python scripts/release_manifest.py dist/*.whl dist/*.tar.gz
Checks required runtime/documentation files, rejects private working material and
obvious local absolute paths, and prints a JSON summary for CI logs.
"""
from __future__ import annotations

import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Iterable

ALLOWED_SDIST_TOP = {
    "app", "scripts", "tests", "docs",
    "README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md",
    "pyproject.toml", "constraints.txt", ".env.example", "Dockerfile", "docker-compose.yml",
    ".gitignore", "PKG-INFO",
}
ALLOWED_DOCS = {
    "ARCHITECTURE.md", "CONNECTORS.md", "DEPLOYMENT.md", "METHODOLOGY.md", "MCP.md", "RELEASING.md", "VOICE.md",
    "ROADMAP.md", "SECURITY.md", "default-skills-sources.md",
    "brand/volk-watch.png", "brand/visibility.png",
    "brand/banner.png", "brand/volk-logo.png", "brand/volk-logo.svg",
    "demo/explore.html", "demo/hunt-summary.png",
    "demo/screenshots/02-report.png", "demo/screenshots/03-hunt.png", "demo/screenshots/05-agents.png",
    "demo/walkthroughs/agents.gif", "demo/walkthroughs/graph.gif", "demo/walkthroughs/hunt.gif", "demo/walkthroughs/intake.gif",
}
RUNTIME_FILENAMES = {"secret.key", "volk.db", ".env"}
RUNTIME_PARTS = (".git/", "__pycache__", ".pytest_cache")
SAFE_NAMES = {".env.example"}
LOCAL_PATH_PATTERNS = (
    re.compile(r"/home/[A-Za-z0-9_.-]+/"),
    re.compile(r"/tmp/(?!volk-|\.)[A-Za-z0-9_.-]+/"),
)
TEXT_SUFFIXES = {".py", ".md", ".txt", ".html", ".js", ".css", ".json", ".toml", ".yml", ".yaml", ".sh", ".example"}
REQUIRED_WHEEL = (
    "app/main.py",
    "app/connectors.py",
    "app/ti.py",
    "app/templates/base.html",
    "app/static/app.css",
    "app/static/app.js",
    "app/default_skills/README.md",
)
REQUIRED_SDIST = (
    "docs/brand/volk-watch.png",
    "docs/brand/visibility.png",
    "docs/demo/explore.html",
    "docs/demo/hunt-summary.png",
    "docs/demo/screenshots/02-report.png",
    "docs/demo/screenshots/03-hunt.png",
    "docs/demo/screenshots/05-agents.png",
    "docs/demo/walkthroughs/agents.gif",
    "docs/demo/walkthroughs/graph.gif",
    "docs/demo/walkthroughs/hunt.gif",
    "docs/demo/walkthroughs/intake.gif",
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "constraints.txt",
    "Dockerfile",
    "docker-compose.yml",
    "app/main.py",
    "app/connectors.py",
    "tests/test_custom_integrations.py",
    "scripts/browser_smoke.py",
    "docs/CONNECTORS.md",
    "docs/DEPLOYMENT.md",
    "docs/RELEASING.md",
    "docs/VOICE.md",
)


def _forbidden(name: str, kind: str = "wheel") -> str | None:
    normalized = name.replace("\\", "/").lstrip("/")
    base = Path(normalized).name
    if base in SAFE_NAMES:
        return None
    for part in RUNTIME_PARTS:
        if part in normalized:
            return f"runtime/private path {part}"
    if base in RUNTIME_FILENAMES:
        return f"runtime/secret file {base}"
    top = normalized.split("/", 1)[0]
    if kind == "wheel":
        if top != "app" and not top.endswith(".dist-info"):
            return f"unexpected wheel path {top}"
        return None
    if top not in ALLOWED_SDIST_TOP:
        return f"unexpected top-level sdist path {top}"
    if top == "docs":
        rel = normalized[len("docs/"):] if normalized.startswith("docs/") else ""
        if rel not in ALLOWED_DOCS:
            return f"unlisted documentation file {rel or normalized}"
    return None


README_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
README_HTML_REF = re.compile(r"(?:src|href)=\"([^\"]+)\"", re.I)


def _scan_readme_links(name: str, data: bytes, names: set[str]) -> list[str]:
    """Every local image/file reference in README must be present in the archive."""
    if Path(name).name != "README.md":
        return []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return []
    problems: list[str] = []
    targets = [m.group(1).strip() for m in README_LINK.finditer(text)]
    targets += [m.group(1).strip() for m in README_HTML_REF.finditer(text)]
    for target in targets:
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rel = target.split("#", 1)[0].lstrip("./")
        if rel and rel not in names:
            problems.append(f"README local reference missing from archive: {rel}")
    return problems


def _scan_text(name: str, data: bytes) -> str | None:
    if Path(name).suffix.lower() not in TEXT_SUFFIXES and not name.endswith(".env.example"):
        return None
    try:
        text = data.decode("utf-8", "ignore")
    except Exception:
        return None
    for rx in LOCAL_PATH_PATTERNS:
        match = rx.search(text)
        if match:
            return f"local absolute path in {name}: {match.group(0)[:80]}"
    return None


def check_artifact(path: Path) -> dict:
    names: list[str] = []
    problems: list[str] = []
    if path.suffix == ".whl" or path.name.endswith(".whl"):
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                names.append(info.filename)
                if bad := _forbidden(info.filename, "wheel"):
                    problems.append(f"forbidden file in wheel: {info.filename} ({bad})")
                if info.filename.endswith("/METADATA"):
                    continue
                if hint := _scan_text(info.filename, archive.read(info)):
                    problems.append(hint)
        required = REQUIRED_WHEEL
        kind = "wheel"
    elif path.name.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(path, "r:*") as archive:
            members = archive.getmembers()
            for member in members:
                if not member.isfile():
                    continue
                # Strip the single root directory that hatchling puts in sdists.
                name = member.name.split("/", 1)[1] if "/" in member.name else member.name
                names.append(name)
                if bad := _forbidden(name, "sdist"):
                    problems.append(f"forbidden file in sdist: {name} ({bad})")
                if member.size > 8 * 1024 * 1024:
                    continue
                extracted = archive.extractfile(member)
                if extracted is not None and (hint := _scan_text(name, extracted.read())):
                    problems.append(hint)
            if "README.md" in names:
                readme = next(m for m in members if m.isfile() and m.name.split("/", 1)[-1] == "README.md")
                extracted = archive.extractfile(readme)
                if extracted is not None:
                    problems.extend(_scan_readme_links("README.md", extracted.read(), set(names)))
        required = REQUIRED_SDIST
        kind = "sdist"
    else:
        return {"path": str(path), "kind": "unknown", "ok": False, "problems": ["not a wheel or sdist"]}
    for req in required:
        if kind == "wheel":
            present = req in names or any(n.startswith("app/") and n.endswith(req) for n in names)
        else:
            present = req in names
        if not present:
            problems.append(f"missing required file: {req}")
    return {"path": str(path), "kind": kind, "files": len(names), "ok": not problems, "problems": problems}


def check(paths: Iterable[str | Path]) -> dict:
    artifacts = [check_artifact(Path(p)) for p in paths]
    return {"ok": bool(artifacts) and all(a["ok"] for a in artifacts), "artifacts": artifacts}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print(__doc__, file=sys.stderr)
        return 2
    result = check(args)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
