#!/usr/bin/env python3
"""Restore a Volk data-directory backup into a separate directory and verify it.

Usage: python scripts/restore_drill.py --source /var/lib/volk --dest /tmp/volk-restore-drill

Stop Volk before copying the backup directory (or restore an archive made while it was
stopped). The drill copies volk.db and secret.key into --dest, opens the restored
database, checks workspace readiness, verifies the audit chain and checks every case's
evidence/finding seals. It never starts background runs or contacts data sources.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def run_restore_drill(source: Path, dest: Path) -> dict[str, Any]:
    source, dest = Path(source), Path(dest)
    problems: list[str] = []
    db_name = "volk.db"
    if not (source / db_name).is_file():
        return {"ok": False, "problems": [f"source database not found: {source / db_name}"]}
    for side in (db_name + "-wal", db_name + "-journal"):
        if (source / side).exists() and (source / side).stat().st_size > 0:
            return {"ok": False, "problems": [f"source was not stopped cleanly: {side} exists; stop Volk and take a fresh backup"]}
    if dest.exists() and any(dest.iterdir()):
        return {"ok": False, "problems": [f"destination is not empty: {dest}"]}
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source / db_name, dest / db_name)
    copied_key = False
    if (source / "secret.key").is_file():
        shutil.copy2(source / "secret.key", dest / "secret.key")
        try:
            (dest / "secret.key").chmod(0o600)
        except OSError:
            pass
        copied_key = True
    from app.security import SecretBox
    from app.db import Store
    from app.main import workspace_readiness
    from app import services

    box = SecretBox(key_path=dest / "secret.key", env_key="")
    if copied_key:
        try:
            box.fernet  # parses the restored key
        except Exception as exc:  # noqa: BLE001
            problems.append(f"restored secret.key is not readable: {exc}")
    store = Store(dest / db_name, box=box)
    readiness = workspace_readiness(store)
    if not readiness.get("ready"):
        problems.append("restored workspace is not ready: " + json.dumps(readiness.get("checks") or readiness.get("error") or {}))
    audit = store.verify_audit()
    if not audit.get("ok"):
        problems.append("audit chain check failed: " + str((audit.get("first_problem") or {}).get("reason") or "unknown"))
    cases = store.list_cases(limit=-1)
    checked = 0
    for case in cases:
        check = services.verify_case_evidence(store, case["id"])
        checked += 1
        if not check.get("ok"):
            problems.append(f"case {case['id']} failed integrity check")
    return {
        "ok": not problems,
        "source": str(source),
        "destination": str(dest),
        "copied_database": True,
        "copied_key": copied_key,
        "ready": bool(readiness.get("ready")),
        "audit_verified": bool(audit.get("ok")),
        "audit_entries": audit.get("entries"),
        "cases_checked": checked,
        "problems": problems,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Volk data directory of a stopped backup")
    parser.add_argument("--dest", required=True, help="new empty directory for the restored copy")
    args = parser.parse_args(argv)
    result = run_restore_drill(Path(args.source), Path(args.dest))
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
