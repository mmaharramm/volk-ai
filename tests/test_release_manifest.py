"""Release artifact manifest and packaging constraints."""
from __future__ import annotations

import importlib.util
import io
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_manifest_module():
    spec = importlib.util.spec_from_file_location("release_manifest", ROOT / "scripts" / "release_manifest.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_pyproject_sdist_is_allowlisted_and_excludes_private_material():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    sdist = config["tool"]["hatch"]["build"]["targets"]["sdist"]
    assert "/app" in sdist["include"] and "/tests" in sdist["include"] and "/scripts" in sdist["include"]
    assert "/docs/CONNECTORS.md" in sdist["include"] and "/docs/RELEASING.md" in sdist["include"]
    assert "/docs/DEPLOYMENT.md" in sdist["include"] and "/docs/SECURITY.md" in sdist["include"]
    assert "/constraints.txt" in sdist["include"] and "/README.md" in sdist["include"]
    assert "/benchmark" not in sdist["include"] and "/docs/TENANT-TEST.md" not in sdist["include"]
    assert "/docs/screenshots" not in sdist["include"] and "/scripts/demo.py" not in sdist["include"]
    # Documentation is allow-listed file by file, never as a whole directory.
    docs_entries = [item for item in sdist["include"] if item.startswith("/docs/")]
    assert docs_entries and all(item.endswith((".md", ".png", ".svg", ".gif", ".html")) for item in docs_entries)
    assert "/docs/demo/walkthroughs/hunt.gif" in sdist["include"] and "/docs/demo/explore.html" in sdist["include"]
    assert "/data" in sdist["exclude"]
    wheel = config["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel["packages"] == ["app"]


def test_release_manifest_accepts_clean_and_rejects_private_or_local_files(tmp_path):
    manifest = _load_manifest_module()
    wheel = tmp_path / "volk-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        for name in manifest.REQUIRED_WHEEL:
            z.writestr(name, "placeholder")
        z.writestr("volk-0.1.0.dist-info/METADATA", "Name: volk\nVersion: 0.1.0\n")
    assert manifest.check_artifact(wheel)["ok"] is True

    dirty_wheel = tmp_path / "dirty.whl"
    with zipfile.ZipFile(dirty_wheel, "w") as z:
        for name in manifest.REQUIRED_WHEEL:
            z.writestr(name, "placeholder")
        z.writestr("app/local_hint.py", 'PATH = "/' + 'home/someone/private/volk"\n')
        z.writestr("PRIVATE_NOTES.md", "private notes")
    result = manifest.check_artifact(dirty_wheel)
    assert result["ok"] is False
    assert any("forbidden file" in p for p in result["problems"])
    assert any("local absolute path" in p for p in result["problems"])

    sdist = tmp_path / "volk-0.1.0.tar.gz"
    with tarfile.open(sdist, "w:gz") as tar:
        for name in manifest.REQUIRED_SDIST:
            data = b"placeholder"
            info = tarfile.TarInfo(f"volk-0.1.0/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        bad = tarfile.TarInfo("volk-0.1.0/docs/UNLISTED_NOTES.md")
        bad.size = 3
        tar.addfile(bad, io.BytesIO(b"bad"))
    dirty = manifest.check_artifact(sdist)
    assert dirty["ok"] is False and any("forbidden file in sdist" in p for p in dirty["problems"])

    clean_sdist = tmp_path / "clean.tar.gz"
    with tarfile.open(clean_sdist, "w:gz") as tar:
        for name in manifest.REQUIRED_SDIST:
            data = b"placeholder"
            info = tarfile.TarInfo(f"volk-0.1.0/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    assert manifest.check_artifact(clean_sdist)["ok"] is True

    broken_readme = tmp_path / "missing-demo.tar.gz"
    with tarfile.open(broken_readme, "w:gz") as tar:
        for name in manifest.REQUIRED_SDIST:
            data = (b"![demo](docs/demo/walkthroughs/hunt.gif)\n" if name == "README.md" else b"placeholder")
            if name == "docs/demo/walkthroughs/hunt.gif":
                continue
            info = tarfile.TarInfo(f"volk-0.1.0/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    bad_readme = manifest.check_artifact(broken_readme)
    assert bad_readme["ok"] is False and any("README local reference missing" in p for p in bad_readme["problems"])

    broken_html = tmp_path / "missing-html-shot.tar.gz"
    with tarfile.open(broken_html, "w:gz") as tar:
        for name in manifest.REQUIRED_SDIST:
            data = (b'<img src="docs/demo/missing.png">\n' if name == "README.md" else b"placeholder")
            info = tarfile.TarInfo(f"volk-0.1.0/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    bad_html = manifest.check_artifact(broken_html)
    assert bad_html["ok"] is False and any("docs/demo/missing.png" in p for p in bad_html["problems"])

def test_every_local_readme_reference_exists_and_is_in_the_sdist_allowlist():
    import re
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    include = set(config["tool"]["hatch"]["build"]["targets"]["sdist"]["include"])
    readme = (ROOT / "README.md").read_text()
    targets = [m.group(1).strip() for m in re.finditer(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", readme)]
    targets += [m.group(1).strip() for m in re.finditer(r"(?:src|href)=\"([^\"]+)\"", readme, re.I)]
    refs = []
    for target in targets:
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        refs.append(target.split("#", 1)[0].lstrip("./"))
    assert refs and all((ROOT / rel).is_file() for rel in refs)
    missing = [rel for rel in refs if "/" + rel not in include]
    assert not missing, missing
