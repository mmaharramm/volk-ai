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
    assert docs_entries and all(item.endswith((".md", ".png", ".svg")) for item in docs_entries)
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
